//go:build integration

package integration

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestServiceOutageThroughRelayWithLostBurst(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	tun := state.DefaultRouterTunables()
	tun.GcDelay, tun.RouteUpdateDelay = time.Minute, time.Minute
	// Get measured link costs before the cut, not the one-second startup
	// estimate per hop that makes the direct standby cheaper than the relay.
	tun.ProbeDelay /= 3
	tun.MinimumConfidenceWindow /= 5
	level := slog.LevelWarn
	// Forward through the relay's actual data plane. The harness's simulated
	// system routing table only knows static prefixes, not this dynamic VIP.
	vh := &VirtualHarness{Tunables: &tun, LogLevel: &level, UntrackedRouting: true}
	vh.NewNode("m1", "10.0.0.1/32")
	vh.NewNode("relay", "10.0.0.4/32")
	vh.NewNode("worker", "10.0.0.3/32")
	vh.NewNode("m2", "10.0.0.2/32")
	const a, r, w, b = "192.0.2.1:25565", "192.0.2.4:25565", "192.0.2.3:25565", "192.0.2.2:25565"
	vh.Endpoints = map[string]state.NodeId{a: "m1", r: "relay", w: "worker", b: "m2"}
	vh.Central.Graph = []string{"m1, relay", "relay, worker", "worker, m2"}
	connect := func(from, to string, delay time.Duration) *VirtualLink {
		vh.AddLink(to, from).WithLatency(delay, 0)
		return vh.AddLink(from, to).WithLatency(delay, 0)
	}
	// Force the first healthy advertisement to precede link activation,
	// independent of scheduling between the HTTP checker and the mesh.
	upstream := connect(a, r, 2*time.Millisecond).WithPacketLoss(1)
	downstream := connect(r, w, 2*time.Millisecond)
	connect(w, b, 12*time.Millisecond)
	vip := netip.MustParsePrefix(healthVIP)
	vh.Central.DynamicPrefixRanges = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	down := seedHealthService(t, vh, "m1", 0)
	backupDown := seedHealthService(t, vh, "m2", healthBackupMetric)
	// Never let the relay learn a usable m2 route through worker at startup.
	backupDown.Store(true)
	errs := vh.Start()
	defer vh.Stop()
	defer mpWatchErrors(t, errs)()
	m1, relay, worker := mpNylon(vh, "m1"), mpNylon(vh, "relay"), mpNylon(vh, "worker")

	received := make(chan state.NodeId, 1)
	capture := func(node state.NodeId, _, dst netip.Addr, data []byte) bool {
		if dst == vip.Addr() && len(data) == 1 && data[0] == mpMarker {
			received <- node
		}
		return true
	}
	vh.Net.SelfHandler, vh.Net.TransitHandler = capture, capture
	deliver := func(want state.NodeId) {
		t.Helper()
		vh.Net.Send("worker", "10.0.0.3", vip.Addr().String(), []byte{mpMarker}, 64)
		select {
		case got := <-received:
			require.Equal(t, want, got)
		case <-time.After(time.Second):
			t.Fatalf("VIP packet did not reach %s", want)
		}
	}

	type transitView struct {
		selected  state.SelRoute
		other     state.PubRoute
		otherCost uint32
		reflected bool
		live      bool
	}
	view := func(n *core.Nylon, primary, other state.NodeId) transitView {
		t.Helper()
		v, err := mpDispatch(n, func() (transitView, error) {
			rs := n.RouterState
			p, o := rs.GetNeighbour(primary), rs.GetNeighbour(other)
			pe, oe := p.BestEndpoint(), o.BestEndpoint()
			selected, alt := rs.Routes[vip], o.Routes[vip].PubRoute
			fd, known := rs.Sources[alt.Source]
			// A worker can echo the primary. Only an unfeasible reflection
			// is harmless: the relay must have no usable alternate path.
			v := transitView{
				selected: selected, other: alt,
				reflected: known && alt.Source == selected.Source && alt.Seqno == fd.Seqno && alt.Metric >= fd.Metric,
			}
			if pe != nil && oe != nil && pe.IsActive() && oe.IsActive() {
				v.otherCost = core.AddMetric(oe.Metric(), rs.HopCost)
				v.live = pe.Metric() != state.INF && v.otherCost != state.INF
			}
			return v, nil
		})
		require.NoError(t, err)
		return v
	}
	var rv, wv transitView
	primaryReady := func() bool {
		rv, wv = view(relay, "m1", "worker"), view(worker, "relay", "m2")
		return rv.live && wv.live && rv.selected.Nh == "m1" && rv.selected.NodeId == "m1" && rv.selected.Metric != state.INF &&
			wv.selected.Nh == "relay" && wv.selected.NodeId == "m1" && wv.selected.Metric != state.INF &&
			wv.selected.Metric < core.AddMetric(wv.otherCost, healthBackupMetric) &&
			(rv.other.NodeId == "" || rv.other.Metric == state.INF || rv.reflected)
	}
	connected := false
	ready := mpWaitFor(t, 15*time.Second, 20*time.Millisecond, func() bool {
		if !connected {
			route, err := mpDispatch(m1, func() (state.SelRoute, error) {
				return m1.RouterState.Routes[vip], nil
			})
			require.NoError(t, err)
			if route.Nh != "m1" || route.NodeId != "m1" || route.Metric != 0 {
				return false
			}
			upstream.SetPacketLoss(0)
			connected = true
		}
		return primaryReady()
	})
	require.Truef(t, connected, "m1 did not select its healthy local VIP before link activation")
	require.Truef(t, ready, "primary path not established: relay=%+v worker=%+v", rv, wv)
	backupDown.Store(false)
	ready = mpWaitFor(t, 5*time.Second, 20*time.Millisecond, func() bool {
		return primaryReady() && wv.other.NodeId == "m2" && wv.other.Metric == healthBackupMetric
	})
	require.Truef(t, ready, "standby must be available only at worker: relay=%+v worker=%+v", rv, wv)
	deliver("m1")

	// Drop only relay -> worker until the relay has retracted and its first
	// send has had time to reach the virtual link. The worker must still be
	// using the old path when the link reopens for redundant copies.
	downstream.SetPacketLoss(1)
	before := downstream.Packets.Load()
	fault := time.Now()
	down.Store(true)
	var retracted time.Time
	lost := mpWaitFor(t, 2*time.Second, mpPoll, func() bool {
		rv = view(relay, "m1", "worker")
		require.True(t, rv.live)
		if rv.selected.Metric != state.INF && rv.selected.NodeId != "" {
			return false
		}
		if retracted.IsZero() {
			retracted = time.Now()
		}
		return downstream.Packets.Load() > before && time.Since(retracted) >= 30*time.Millisecond
	})
	require.Truef(t, lost, "relay did not propagate the withdrawal: %+v", rv)
	require.Equal(t, state.INF, localHealthMetric(t, m1, vip))
	wv = view(worker, "relay", "m2")
	require.Equal(t, state.NodeId("relay"), wv.selected.Nh)
	require.NotEqual(t, state.INF, wv.selected.Metric)
	downstream.SetPacketLoss(0)
	switched := mpWaitFor(t, 500*time.Millisecond, mpPoll, func() bool {
		wv = view(worker, "relay", "m2")
		require.True(t, wv.live)
		return wv.selected.NodeId == "m2" && wv.selected.Nh == "m2" && wv.selected.Metric != state.INF
	})
	require.Truef(t, switched, "worker missed the retransmission: %+v", wv)
	require.Less(t, time.Since(fault), tun.RouteSwitchHold)
	deliver("m2")
}
