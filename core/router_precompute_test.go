//go:build router_test

package core

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
)

func TestRouter_PrecomputedNeighbourLinkSemantics(t *testing.T) {
	rs := &state.RouterState{
		RouterTunables: ConfigureConstants(),
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: "A", Expiry: maxTime}},
	}
	rs.HopCost = 7
	prefix := netip.MustParsePrefix("10.100.0.0/24")
	_ = AddLink(rs, NewMockEndpoint("B", state.INF))

	info := precomputeNeighLink(rs.GetNeighbour("B"), rs.HopCost)
	assert.True(t, info.hasBest, "an active endpoint exists even with an infinite metric")
	assert.Equal(t, uint32(state.INF), info.bestMetric)
	assert.Equal(t, uint32(state.INF), info.linkCost)
	assert.False(t, info.connected, "an infinite endpoint metric is not connected")

	// An endpoint with an infinite metric cannot be selected, even when it is
	// the lower-indexed neighbour advertising the cheaper route.
	h := &RouterHarness{}
	h.NeighUpdate(rs, "B", "G", prefix, 0, 0)
	_ = AddLink(rs, NewMockEndpoint("C", 5))
	h.NeighUpdate(rs, "C", "G", prefix, 0, 10)
	ComputeRoutes(rs, h)
	route, ok := rs.Routes[prefix]
	assert.True(t, ok)
	assert.Equal(t, state.NodeId("C"), route.Nh)
	assert.Equal(t, uint32(22), route.Metric, "link cost 5+7 plus advertised metric 10")

	// A stale handshake makes the link cost infinite while the endpoint still
	// counts as connected for the retraction hold accounting.
	rs.GetNeighbour("C").HsStale = true
	stale := precomputeNeighLink(rs.GetNeighbour("C"), rs.HopCost)
	assert.Equal(t, uint32(state.INF), stale.linkCost)
	assert.True(t, stale.connected)
}

func TestRouter_SolveStarvationSkipsStaleNeighbour(t *testing.T) {
	rs := &state.RouterState{
		RouterTunables: ConfigureConstants(),
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B"),
		Advertised:     make(map[netip.Prefix]state.Advertisement),
	}
	_ = AddLink(rs, NewMockEndpoint("B", 1))
	src := state.Source{NodeId: "S", Prefix: nodeToPrefix("S")}
	rs.Sources[src] = state.FD{Seqno: 0, Metric: 1}
	rs.GetNeighbour("B").Routes[src.Prefix] = state.NeighRoute{
		PubRoute: MakePubRoute("S", src.Prefix, 0, 5),
		ExpireAt: maxTime,
	}
	rs.GetNeighbour("B").HsStale = true

	h := &RouterHarness{}
	SolveStarvation(rs, h)
	assert.Empty(t, h.GetActions(), "a stale neighbour must not participate in starvation detection")
}
