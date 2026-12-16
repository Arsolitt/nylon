//go:build router_test

package core

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Production regression: a node kept its source-table feasibility distance for
// an aggregate prefix at (seqno 0, metric 1900) while neighbours advertised
// the same seqno at 2450 and 4700. Same-seqno higher metrics are unfeasible
// (RFC 8966 2.4), so they are ignored and trigger a seqno request; a lower
// metric or a newer seqno must recover the route.
func TestRouter_FeasibilityDistanceRecoversOnLowerMetricOrNewerSeqno(t *testing.T) {
	prefix := netip.MustParsePrefix("10.100.0.0/24")
	src := state.Source{NodeId: "G", Prefix: prefix}

	newState := func(t *testing.T) (*state.RouterState, *RouterHarness) {
		t.Helper()
		rs := &state.RouterState{
			RouterTunables: ConfigureConstants(),
			Id:             "A",
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        map[state.Source]state.FD{src: {Seqno: 0, Metric: 1900}},
			Neighbours:     MakeNeighbours("B", "C"),
			Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: "A", Expiry: maxTime}},
		}
		_ = AddLink(rs, NewMockEndpoint("B", 100))
		_ = AddLink(rs, NewMockEndpoint("C", 100))
		return rs, &RouterHarness{}
	}

	t.Run("same seqno higher metric is unfeasible and requests seqno", func(t *testing.T) {
		rs, h := newState(t)
		h.NeighUpdate(rs, "B", "G", prefix, 0, 2450)
		h.NeighUpdate(rs, "C", "G", prefix, 0, 4700)
		actions := h.GetActions()
		actions.AssertContains(t, RequestSeqno("B", src, 1, rs.SeqnoRequestHopCount))
		actions.AssertContains(t, RequestSeqno("C", src, 1, rs.SeqnoRequestHopCount))
		_, onB := rs.GetNeighbour("B").Routes[prefix]
		_, onC := rs.GetNeighbour("C").Routes[prefix]
		assert.False(t, onB, "unfeasible same-seqno update must be ignored")
		assert.False(t, onC, "unfeasible same-seqno update must be ignored")

		ComputeRoutes(rs, h)
		_, exists := rs.Routes[prefix]
		assert.False(t, exists, "no feasible route means the prefix stays unselected")
		assert.Equal(t, state.FD{Seqno: 0, Metric: 1900}, rs.Sources[src])
	})

	t.Run("lower metric with same seqno recovers", func(t *testing.T) {
		rs, h := newState(t)
		h.NeighUpdate(rs, "B", "G", prefix, 0, 2450)
		h.GetActions()
		h.NeighUpdate(rs, "B", "G", prefix, 0, 1500)
		ComputeRoutes(rs, h)
		route, ok := rs.Routes[prefix]
		require.True(t, ok)
		assert.Equal(t, src, route.Source)
		assert.Equal(t, state.NodeId("B"), route.Nh)
		assert.Equal(t, uint32(1600), route.Metric)
	})

	t.Run("newer seqno with higher metric recovers", func(t *testing.T) {
		rs, h := newState(t)
		h.NeighUpdate(rs, "B", "G", prefix, 0, 2450)
		h.GetActions()
		h.NeighUpdate(rs, "B", "G", prefix, 1, 2450)
		ComputeRoutes(rs, h)
		route, ok := rs.Routes[prefix]
		require.True(t, ok)
		assert.Equal(t, src, route.Source)
		assert.Equal(t, uint16(1), route.Seqno)
		assert.Equal(t, uint32(2550), route.Metric)
	})
}

func TestRouter_SeqnoRequestAnycastForwardsOnlyToRequestedSource(t *testing.T) {
	prefix := netip.MustParsePrefix("10.100.0.0/24")
	srcG := state.Source{NodeId: "G", Prefix: prefix}
	srcH := state.Source{NodeId: "H", Prefix: prefix}

	newRouter := func(id state.NodeId, neighs ...state.NodeId) (*state.RouterState, *RouterHarness) {
		rs := &state.RouterState{
			RouterTunables: ConfigureConstants(),
			Id:             id,
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Neighbours:     MakeNeighbours(neighs...),
			Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix(string(id)): {NodeId: id, Expiry: maxTime}},
		}
		for _, neigh := range neighs {
			_ = AddLink(rs, NewMockEndpoint(neigh, 1))
		}
		return rs, &RouterHarness{}
	}

	t.Run("feasible pass ignores alternative source", func(t *testing.T) {
		rs, h := newRouter("B", "A", "H", "G")
		h.NeighUpdate(rs, "G", "G", prefix, 0, 0)
		h.NeighUpdate(rs, "H", "H", prefix, 0, 5)
		ComputeRoutes(rs, h)
		require.Equal(t, srcG, rs.Routes[prefix].Source)
		require.Equal(t, state.NodeId("G"), rs.Routes[prefix].Nh)
		h.GetActions()

		HandleSeqnoRequest(rs, h, "A", srcG, 1, 64)
		actions := h.GetActions()
		actions.AssertContains(t, RequestSeqno("G", srcG, 1, 63))
		actions.AssertNotContains(t, RequestSeqno("H", srcG, 1, 63))
		actions.AssertNotContains(t, RequestSeqno("A", srcG, 1, 63))
	})

	t.Run("fallback pass ignores alternative source", func(t *testing.T) {
		rs, h := newRouter("B", "A", "H", "G")
		rs.Routes[prefix] = state.SelRoute{
			PubRoute: MakePubRoute("G", prefix, 0, 10),
			Nh:       "A",
			ExpireAt: maxTime,
		}
		rs.Sources[srcG] = state.FD{Seqno: 0, Metric: 5}
		rs.Sources[srcH] = state.FD{Seqno: 0, Metric: 1}
		rs.GetNeighbour("H").Routes[prefix] = state.NeighRoute{
			PubRoute: MakePubRoute("H", prefix, 0, 5),
			ExpireAt: maxTime,
		}
		rs.GetNeighbour("G").Routes[prefix] = state.NeighRoute{
			PubRoute: MakePubRoute("G", prefix, 0, 10),
			ExpireAt: maxTime,
		}

		HandleSeqnoRequest(rs, h, "A", srcG, 1, 64)
		actions := h.GetActions()
		actions.AssertContains(t, RequestSeqno("G", srcG, 1, 63))
		actions.AssertNotContains(t, RequestSeqno("H", srcG, 1, 63))
	})

	t.Run("does not forward to alternative-source-only neighbour", func(t *testing.T) {
		rs, h := newRouter("B", "A", "H")
		rs.Routes[prefix] = state.SelRoute{
			PubRoute: MakePubRoute("G", prefix, 0, 10),
			Nh:       "A",
			ExpireAt: maxTime,
		}
		rs.GetNeighbour("H").Routes[prefix] = state.NeighRoute{
			PubRoute: MakePubRoute("H", prefix, 0, 1),
			ExpireAt: maxTime,
		}

		HandleSeqnoRequest(rs, h, "A", srcG, 1, 64)
		assert.Empty(t, h.GetActions(),
			"a source-G request must not be forwarded to an H-only neighbour")
	})

	t.Run("multi-hop anycast recovery reaches origin G", func(t *testing.T) {
		rsA, hA := newRouter("A", "B")
		rsA.Sources[srcG] = state.FD{Seqno: 0, Metric: 1900}
		hA.NeighUpdate(rsA, "B", "G", prefix, 0, 2450)
		hA.GetActions().AssertContains(t, RequestSeqno("B", srcG, 1, 64))

		rsB, hB := newRouter("B", "A", "H", "G")
		hB.NeighUpdate(rsB, "G", "G", prefix, 0, 0)
		hB.NeighUpdate(rsB, "H", "H", prefix, 0, 5)
		ComputeRoutes(rsB, hB)
		require.Equal(t, srcG, rsB.Routes[prefix].Source)
		require.Equal(t, state.NodeId("G"), rsB.Routes[prefix].Nh)
		hB.GetActions()

		HandleSeqnoRequest(rsB, hB, "A", srcG, 1, 64)
		fwd := hB.GetActions()
		fwd.AssertContains(t, RequestSeqno("G", srcG, 1, 63))
		fwd.AssertNotContains(t, RequestSeqno("H", srcG, 1, 63))

		rsG, hG := newRouter("G", "B")
		rsG.Advertised[prefix] = state.Advertisement{NodeId: "G", Expiry: maxTime, MetricFn: func() uint32 { return 0 }}
		ComputeRoutes(rsG, hG)
		require.Equal(t, srcG, rsG.Routes[prefix].Source)
		hG.GetActions()

		HandleSeqnoRequest(rsG, hG, "B", srcG, 1, 63)
		assert.Equal(t, uint16(1), rsG.GetSeqno(prefix))
		hG.GetActions().AssertContains(t, BroadcastUpdateRoute(MakePubRoute("G", prefix, 1, 0)))

		hB.NeighUpdate(rsB, "G", "G", prefix, 1, 0)
		ComputeRoutes(rsB, hB)
		require.Equal(t, uint16(1), rsB.Routes[prefix].Seqno)
		hB.GetActions().AssertContains(t, BroadcastUpdateRoute(MakePubRoute("G", prefix, 1, 1)))

		hA.NeighUpdate(rsA, "B", "G", prefix, 1, rsB.Routes[prefix].Metric)
		ComputeRoutes(rsA, hA)
		routeA, ok := rsA.Routes[prefix]
		require.True(t, ok, "A must recover the aggregate after origin G bumped its seqno")
		assert.Equal(t, srcG, routeA.Source)
		assert.Equal(t, state.NodeId("B"), routeA.Nh)
		assert.Equal(t, uint16(1), routeA.Seqno)
		assert.Equal(t, uint32(2), routeA.Metric)
		assert.Equal(t, state.FD{Seqno: 1, Metric: 2}, rsA.Sources[srcG])
	})
}
