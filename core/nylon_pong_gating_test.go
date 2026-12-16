package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/jellydator/ttlcache/v3"
)

const (
	pongAddress = "203.0.113.7:45300"
	pongToken   = uint64(9)
)

var pongBogusPrefix = netip.MustParsePrefix("10.9.9.9/32")

func pongNylon(t *testing.T) (*Nylon, *state.Neighbour) {
	t.Helper()
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400})
	n.RouterState.RouterTunables = &n.RouterTunables
	n.HopCost = 0
	n.router.IO = make(map[state.NodeId]*IOPending)
	n.router.Tables.Store(&ForwardingTables{
		Forward: new(bart.Table[RouteTableEntry]),
		Exit:    new(bart.Table[RouteTableEntry]),
	})
	return n, neigh
}

func pongAdvertise(neigh *state.Neighbour, prefix netip.Prefix) {
	neigh.Routes[prefix] = state.NeighRoute{
		PubRoute: state.PubRoute{
			Source: state.Source{NodeId: lidPeer, Prefix: prefix},
			FD:     state.FD{Seqno: 1, Metric: 0},
		},
		ExpireAt: time.Now().Add(time.Hour),
	}
}

func pongSend(n *Nylon, localPort uint16, latency time.Duration) {
	n.PingBuf.Set(pongToken, EpPing{
		TimeSent: time.Now().Add(-latency),
		Complete: func(protocol.EndpointProbeStatus, time.Duration) {},
	}, ttlcache.DefaultTTL)
	handleProbePong(n, lidPeer, pongToken, lidEndpoint{
		dst:       netip.MustParseAddrPort(pongAddress),
		localPort: localPort,
	})
}

func pongSetBogusChallenger(rs *state.RouterState) {
	if rs.RouteChallenger == nil {
		rs.RouteChallenger = make(map[netip.Prefix]state.RouteChallenger)
	}
	rs.RouteChallenger[pongBogusPrefix] = state.RouteChallenger{Nh: lidPeer, Since: time.Now()}
}

func pongBogusSurvived(rs *state.RouterState) bool {
	_, ok := rs.RouteChallenger[pongBogusPrefix]
	return ok
}

func TestHandleProbePongSkipsRecomputeWhenMetricUnchanged(t *testing.T) {
	n, neigh := pongNylon(t)
	n.LossMetricGain = 0
	ep := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	ep.Renew()
	for range 15 {
		ep.UpdatePing(10 * time.Millisecond)
		ep.RecordProbe(true)
	}
	ep.RecordProbe(false)
	neigh.Eps = []state.Endpoint{ep}
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	pongAdvertise(neigh, prefix)
	ComputeRoutes(n.RouterState, n)
	if got := n.RouterState.Routes[prefix].Nh; got != lidPeer {
		t.Fatalf("seeded route nh = %q, want %q", got, lidPeer)
	}
	pongSetBogusChallenger(n.RouterState)

	oldFiltered := ep.FilteredPing()
	oldSuccess := ep.ProbeSuccess()
	oldTimeouts := ep.ProbeTimeouts()
	oldMetric := ep.Metric()
	pongSend(n, 0, 10*time.Millisecond+80*time.Microsecond)

	if !pongBogusSurvived(n.RouterState) {
		t.Fatal("pong recomputed routes although the quantized best metric did not change")
	}
	if !ep.IsActive() {
		t.Fatal("pong left the endpoint inactive")
	}
	if got := ep.Metric(); got != oldMetric {
		t.Fatalf("endpoint metric = %d, want unchanged %d", got, oldMetric)
	}
	if got := ep.FilteredPing(); got == oldFiltered {
		t.Fatalf("filtered ping = %v, want it updated from %v", got, oldFiltered)
	}
	if got := ep.ProbeSuccess(); got <= oldSuccess {
		t.Fatalf("probe success = %v, want it updated from %v", got, oldSuccess)
	}
	if got := ep.ProbeTimeouts(); got != oldTimeouts {
		t.Fatalf("probe timeouts = %d, want unchanged %d", got, oldTimeouts)
	}
}

func TestHandleProbePongRecomputesOnReactivation(t *testing.T) {
	n, neigh := pongNylon(t)
	ep := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	neigh.Eps = []state.Endpoint{ep}
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	pongAdvertise(neigh, prefix)
	ComputeRoutes(n.RouterState, n)
	if _, ok := n.RouterState.Routes[prefix]; ok {
		t.Fatal("inactive endpoint seeded a route")
	}
	pongSetBogusChallenger(n.RouterState)

	pongSend(n, 0, 5*time.Millisecond)

	if !ep.IsActive() {
		t.Fatal("pong did not reactivate the endpoint")
	}
	if pongBogusSurvived(n.RouterState) {
		t.Fatal("reactivation pong did not recompute routes")
	}
	route, ok := n.RouterState.Routes[prefix]
	if !ok || route.Nh != lidPeer {
		t.Fatalf("route after reactivation = %+v, want next hop %q", route, lidPeer)
	}
	if got, want := route.Metric, ep.Metric(); got != want {
		t.Fatalf("route metric = %d, want endpoint metric %d", got, want)
	}
}

func TestHandleProbePongRecomputesOnBestMetricChange(t *testing.T) {
	n, neigh := pongNylon(t)
	n.MinimumConfidenceWindow = 1
	ep := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	ep.Renew()
	neigh.Eps = []state.Endpoint{ep}
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	pongAdvertise(neigh, prefix)
	ComputeRoutes(n.RouterState, n)
	oldRouteMetric := n.RouterState.Routes[prefix].Metric
	pongSetBogusChallenger(n.RouterState)

	pongSend(n, 0, 20*time.Millisecond)

	if pongBogusSurvived(n.RouterState) {
		t.Fatal("best metric change did not recompute routes")
	}
	route, ok := n.RouterState.Routes[prefix]
	if !ok || route.Nh != lidPeer {
		t.Fatalf("route after metric change = %+v, want next hop %q", route, lidPeer)
	}
	if route.Metric >= oldRouteMetric {
		t.Fatalf("route metric = %d, want below %d", route.Metric, oldRouteMetric)
	}
	if got, want := route.Metric, ep.Metric(); got != want {
		t.Fatalf("route metric = %d, want endpoint metric %d", got, want)
	}
}

func TestHandleProbePongRecomputesWhenSecondaryBecomesBest(t *testing.T) {
	n, neigh := pongNylon(t)
	n.MinimumConfidenceWindow = 1
	n.WindowSamples = 1
	primary := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	primary.Renew()
	primary.UpdatePing(95 * time.Millisecond)
	primary.RecordProbe(true)
	secondary := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	secondary.LocalPort = 24400
	secondary.Renew()
	secondary.UpdatePing(100 * time.Millisecond)
	secondary.RecordProbe(true)
	neigh.Eps = []state.Endpoint{primary, secondary}
	if best := neigh.BestEndpoint(); best != primary {
		t.Fatalf("best endpoint before pong = %v, want primary", best)
	}
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	pongAdvertise(neigh, prefix)
	ComputeRoutes(n.RouterState, n)
	oldRouteMetric := n.RouterState.Routes[prefix].Metric
	pongSetBogusChallenger(n.RouterState)

	pongSend(n, 24400, 2*time.Millisecond)

	if best := neigh.BestEndpoint(); best != secondary {
		t.Fatal("secondary endpoint did not become the best endpoint")
	}
	if pongBogusSurvived(n.RouterState) {
		t.Fatal("best endpoint change did not recompute routes")
	}
	route, ok := n.RouterState.Routes[prefix]
	if !ok || route.Nh != lidPeer {
		t.Fatalf("route after best change = %+v, want next hop %q", route, lidPeer)
	}
	if route.Metric >= oldRouteMetric {
		t.Fatalf("route metric = %d, want below %d", route.Metric, oldRouteMetric)
	}
	if got, want := route.Metric, secondary.Metric(); got != want {
		t.Fatalf("route metric = %d, want secondary metric %d", got, want)
	}
}

func TestHandleProbePongLossDemotionAndRecoveryRecompute(t *testing.T) {
	n, neigh := pongNylon(t)
	n.MinimumConfidenceWindow = 1
	n.WindowSamples = 1
	ep := state.NewEndpoint(pongAddress, false, nil, &n.RouterTunables)
	ep.Renew()
	ep.UpdatePing(10 * time.Millisecond)
	ep.RecordProbe(true)
	neigh.Eps = []state.Endpoint{ep}
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	pongAdvertise(neigh, prefix)
	ComputeRoutes(n.RouterState, n)
	if got := n.RouterState.Routes[prefix].Metric; got == state.INF {
		t.Fatal("healthy endpoint seeded an infinite route")
	}

	for range 20 {
		ep.RecordProbe(false)
	}
	if !ep.IsActive() {
		t.Fatal("loss demotion deactivated the endpoint")
	}
	if got := ep.Metric(); got != state.INF {
		t.Fatalf("demoted metric = %d, want INF", got)
	}
	ComputeRoutes(n.RouterState, n)
	if route, ok := n.RouterState.Routes[prefix]; !ok || route.Metric != state.INF {
		t.Fatalf("loss-demoted route = %+v (present %v), want retracted INF blackhole", route, ok)
	}
	pongSetBogusChallenger(n.RouterState)

	stalled := 0
	recovered := false
	for range 20 {
		before := ep.Metric()
		pongSend(n, 0, 10*time.Millisecond)
		after := ep.Metric()
		if after == state.INF {
			stalled++
			if !pongBogusSurvived(n.RouterState) {
				t.Fatalf("pong leaving metric INF (%d -> %d) recomputed routes", before, after)
			}
			continue
		}
		if before != state.INF {
			t.Fatalf("unexpected non-INF transition %d -> %d", before, after)
		}
		if pongBogusSurvived(n.RouterState) {
			t.Fatal("loss recovery crossing INF did not recompute routes")
		}
		route, ok := n.RouterState.Routes[prefix]
		if !ok || route.Nh != lidPeer {
			t.Fatalf("route after recovery = %+v, want next hop %q", route, lidPeer)
		}
		if got, want := route.Metric, ep.Metric(); got != want {
			t.Fatalf("route metric = %d, want endpoint metric %d", got, want)
		}
		recovered = true
		break
	}
	if !recovered {
		t.Fatal("lossy endpoint did not recover within 20 pongs")
	}
	if stalled == 0 {
		t.Fatal("expected at least one pong leaving the metric INF before recovery")
	}
}
