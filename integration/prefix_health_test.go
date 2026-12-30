//go:build integration

package integration

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

const (
	healthVIP          = "10.99.0.1/32"
	healthBackupMetric = 1000
)

func TestServiceOutageWithLivePeers(t *testing.T) {
	for _, tc := range []struct {
		name                string
		triangle, loseBurst bool
		metric              uint32
	}{
		{name: "star"},
		{name: "triangle", triangle: true, metric: 200},
		{name: "star_lost_first_burst", loseBurst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { goleak.VerifyNone(t) })
			testServiceOutage(t, tc.triangle, tc.loseBurst, tc.metric)
		})
	}
}

func seedHealthService(t *testing.T, vh *VirtualHarness, id state.NodeId, metric uint32) *atomic.Bool {
	t.Helper()
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	vh.Local[vh.IndexOf(id)].DynamicPrefixesDir = dir
	data := fmt.Sprintf(`{"version":1,"prefixes":[{
		"type":"http","prefix":%q,"metric":%d,"url":%q,
		"delay":"100ms","timeout":"250ms","failure_threshold":2,"success_threshold":2
	}]}`, healthVIP, metric, srv.URL)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "service.json"), []byte(data), 0o600))
	return &down
}

type healthRouteView struct {
	selected        state.SelRoute
	primary, backup state.PubRoute
	live, unrelated bool
}

func (v healthRouteView) via(id state.NodeId) bool {
	return v.selected.NodeId == id && v.selected.Nh == id && v.selected.Metric != state.INF
}

func workerHealthView(t *testing.T, worker *core.Nylon, vip netip.Prefix) healthRouteView {
	t.Helper()
	other := netip.MustParsePrefix("10.0.0.1/32")
	view, err := mpDispatch(worker, func() (healthRouteView, error) {
		rs := worker.RouterState
		m1, m2 := rs.GetNeighbour("m1"), rs.GetNeighbour("m2")
		if m1 == nil || m2 == nil {
			return healthRouteView{}, fmt.Errorf("worker missing a configured neighbour")
		}
		e1, e2 := m1.BestEndpoint(), m2.BestEndpoint()
		r := rs.Routes[other]
		return healthRouteView{
			selected:  rs.Routes[vip],
			primary:   m1.Routes[vip].PubRoute,
			backup:    m2.Routes[vip].PubRoute,
			live:      e1 != nil && e2 != nil && e1.IsActive() && e2.IsActive() && e1.Metric() != state.INF && e2.Metric() != state.INF,
			unrelated: r.NodeId == "m1" && r.Nh == "m1" && r.Metric != state.INF,
		}, nil
	})
	require.NoError(t, err)
	return view
}

func localHealthMetric(t *testing.T, n *core.Nylon, vip netip.Prefix) uint32 {
	t.Helper()
	metric, err := mpDispatch(n, func() (uint32, error) {
		adv, ok := n.RouterState.Advertised[vip]
		if !ok || adv.NodeId != n.Id || adv.MetricFn == nil {
			return 0, fmt.Errorf("missing checked local advertisement for %s on %s", vip, n.Id)
		}
		return adv.MetricFn(), nil
	})
	require.NoError(t, err)
	return metric
}

func testServiceOutage(t *testing.T, triangle, loseBurst bool, metric uint32) {
	t.Helper()
	tun := state.DefaultRouterTunables()
	// Keep the normal route-loss grace. Neither GC nor a periodic full table
	// can rescue a missing event or retransmission during this scenario.
	tun.GcDelay, tun.RouteUpdateDelay = time.Minute, time.Minute
	level := slog.LevelWarn
	vh := &VirtualHarness{Tunables: &tun, LogLevel: &level}
	vh.NewNode("m1", "10.0.0.1/32")
	vh.NewNode("worker", "10.0.0.3/32")
	vh.NewNode("m2", "10.0.0.2/32")
	const a, b, w = "192.0.2.1:25565", "192.0.2.2:25565", "192.0.2.3:25565"
	vh.Endpoints = map[string]state.NodeId{a: "m1", b: "m2", w: "worker"}
	vh.Central.Graph = []string{"m1, worker", "m2, worker"}
	connect := func(from, to string, delay time.Duration) *VirtualLink {
		vh.AddLink(to, from).WithLatency(delay, 0)
		return vh.AddLink(from, to).WithLatency(delay, 0)
	}
	primaryLink := connect(a, w, 2*time.Millisecond)
	connect(b, w, 10*time.Millisecond)
	if triangle {
		vh.Central.Graph = append(vh.Central.Graph, "m1, m2")
		connect(a, b, 30*time.Millisecond)
	}
	vip := netip.MustParsePrefix(healthVIP)
	vh.Central.DynamicPrefixRanges = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	down := seedHealthService(t, vh, "m1", metric)
	seedHealthService(t, vh, "m2", healthBackupMetric)
	errs := vh.Start()
	defer vh.Stop()
	defer mpWatchErrors(t, errs)()
	m1, m2, worker := mpNylon(vh, "m1"), mpNylon(vh, "m2"), mpNylon(vh, "worker")

	// System routing hands packets to the first receiving TUN. Dynamic VIPs
	// are absent from the harness's static self list, so catch both paths.
	received := make(chan state.NodeId, 1)
	capture := func(node state.NodeId, _, _ netip.Addr, data []byte) bool {
		if len(data) == 1 && data[0] == mpMarker {
			received <- node
		}
		return true
	}
	vh.Net.SelfHandler, vh.Net.TransitHandler = capture, capture
	deliver := func(dst string, want state.NodeId) time.Time {
		t.Helper()
		vh.Net.Send("worker", "10.0.0.3", dst, []byte{mpMarker}, 64)
		select {
		case got := <-received:
			require.Equal(t, want, got, "wrong forwarding peer for %s", dst)
			return time.Now()
		case <-time.After(time.Second):
			t.Fatalf("no packet delivered to %s via %s", dst, want)
			return time.Time{}
		}
	}
	var view healthRouteView
	warm := func() bool {
		return view.live && view.unrelated && view.backup.NodeId == "m2" && view.backup.Metric == healthBackupMetric
	}
	ready := mpWaitFor(t, 15*time.Second, 20*time.Millisecond, func() bool {
		view = workerHealthView(t, worker, vip)
		return warm() && view.via("m1") && view.primary.NodeId == "m1" && view.primary.Metric == metric
	})
	require.Truef(t, ready, "no direct primary with warm standby: %+v", view)
	require.Equal(t, metric, localHealthMetric(t, m1, vip))
	require.Equal(t, uint32(healthBackupMetric), localHealthMetric(t, m2, vip))
	deliver(vip.Addr().String(), "m1")

	if loseBurst {
		primaryLink.SetPacketLoss(1)
	}
	before := primaryLink.Packets.Load()
	fault := time.Now()
	down.Store(true)
	var decision time.Time
	switched := mpWaitFor(t, 2*time.Second, mpPoll, func() bool {
		if decision.IsZero() && localHealthMetric(t, m1, vip) == state.INF {
			decision = time.Now()
		}
		view = workerHealthView(t, worker, vip)
		require.Truef(t, warm(), "service failure disrupted a link, unrelated route or backup: %+v", view)
		if decision.IsZero() {
			return false
		}
		if loseBurst && time.Since(decision) >= 30*time.Millisecond {
			require.Greater(t, primaryLink.Packets.Load(), before, "no outbound packet in loss window")
			primaryLink.SetPacketLoss(0)
			loseBurst = false
		}
		return !loseBurst && view.via("m2") && (view.primary.NodeId != "m1" || view.primary.Metric == state.INF)
	})
	workerAt := time.Now()
	require.False(t, decision.IsZero(), "fixed metric masked local withdrawal")
	require.Truef(t, switched, "worker did not switch before route-loss grace: %+v", view)
	firstPacket := deliver(vip.Addr().String(), "m2")
	deliver("10.0.0.1", "m1")
	require.Equal(t, state.INF, localHealthMetric(t, m1, vip))
	require.Equal(t, uint32(healthBackupMetric), localHealthMetric(t, m2, vip))
	require.Less(t, workerAt.Sub(fault), tun.RouteSwitchHold)
	require.Less(t, workerAt.Sub(decision), 500*time.Millisecond)

	restore := time.Now()
	down.Store(false)
	recovered := mpWaitFor(t, 2*time.Second, mpPoll, func() bool {
		view = workerHealthView(t, worker, vip)
		require.Truef(t, warm() && view.via("m2"), "recovery forced a switch or disrupted another route: %+v", view)
		return view.primary.NodeId == "m1" && view.primary.Metric == metric && localHealthMetric(t, m1, vip) == metric
	})
	reannounced := time.Now()
	require.Truef(t, recovered, "primary did not reannounce: %+v", view)
	deliver(vip.Addr().String(), "m2")
	t.Logf("fault=%s local_INF=+%s worker_m2=+%s routing=%s first_m2_packet=+%s restore=+%s reannounce_after_restore=%s",
		fault.Format(time.RFC3339Nano), decision.Sub(fault), workerAt.Sub(fault), workerAt.Sub(decision),
		firstPacket.Sub(fault), restore.Sub(fault), reannounced.Sub(restore))
}
