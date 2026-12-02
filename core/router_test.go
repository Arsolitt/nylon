//go:build router_test

package core

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
)

var (
	maxTime = time.Unix(1<<63-62135596801, 999999999)
)

// Helper function to convert test node IDs to prefixes
// Maps single letter IDs to IP addresses in 10.0.0.x/32 range
func nodeToPrefix(nodeId string) netip.Prefix {
	var ipByte byte
	if len(nodeId) > 0 {
		ipByte = strings.ToLower(nodeId)[0] - 'a' + 1
	}
	return netip.MustParsePrefix(fmt.Sprintf("10.0.0.%d/32", ipByte))
}

func TestRouterBasicComputeRoutes(t *testing.T) {
	tunables := ConfigureConstants()
	h := &RouterHarness{}
	aPrefix := nodeToPrefix("a")
	rs := state.RouterState{
		RouterTunables: tunables,
		Id:             "a",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("b", "c", "d"),
		Advertised:     map[netip.Prefix]state.Advertisement{aPrefix: {NodeId: state.NodeId("a"), Expiry: maxTime}},
	}
	ComputeRoutes(&rs, h)
	// we should have only routes to ourselves
	if len(rs.Routes) != 1 {
		t.Errorf("Expected 1 route, got %d", len(rs.Routes))
	}
	if _, ok := rs.Routes[aPrefix]; !ok {
		t.Errorf("Expected route to service 'a', but it was not found")
	}
	out := h.GetActions()
	out.AssertContains(t, BroadcastUpdateRoute(MakePubRoute("a", aPrefix, 0, 0)))
}

func TestRouterNet1A_BasicRetraction(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	//          B
	//       1 /|
	//    1   / |
	// S --- A  |1
	//        \ |
	//       1 \|
	//          C

	h := &RouterHarness{}
	aPrefix := nodeToPrefix("A")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("S", "B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{aPrefix: {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	sr := AddLink(rs, NewMockEndpoint("S", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	// S's advertised routes
	h.NeighUpdate(rs, "S", "S", nodeToPrefix("S"), 0, 0)
	h.NeighUpdate(rs, "S", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "S", "B", nodeToPrefix("B"), 0, 2)
	h.NeighUpdate(rs, "S", "C", nodeToPrefix("C"), 0, 2)

	// B's advertised routes
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 1)
	h.NeighUpdate(rs, "B", "S", nodeToPrefix("S"), 0, 2)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)
	h.NeighUpdate(rs, "C", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 1)
	h.NeighUpdate(rs, "C", "S", nodeToPrefix("S"), 0, 2)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("S"), 0, 1)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.19/32 via (nh: S, router: S, prefix: 10.0.0.19/32, seqno: 0, metric: 1)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: C, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 1)`, rs.StringRoutes())

	// Suppose now the cost to S is increased to 10
	//          B
	//       1 /|
	//    10  / |
	// S --- A  |1
	//        \ |
	//       1 \|
	//          C
	sr.metric = 10
	ComputeRoutes(rs, h)
	// B advertises S to A
	h.NeighUpdate(rs, "B", "S", nodeToPrefix("S"), 0, 2)
	a = h.GetActions()
	a.AssertEqual(t, RequestSeqno("B", state.Source{NodeId: "S", Prefix: nodeToPrefix("S")}, 1, 64))

	// Suppose now the link to S goes down
	//          B
	//       1 /|
	//        / |
	// S     A  |1
	//        \ |
	//       1 \|
	//          C
	RemoveLink(rs, sr)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// We should retract our route to S
	a.AssertContains(t, BroadcastUpdateRoute(state.PubRoute{
		Source: state.Source{
			NodeId: "S",
			Prefix: nodeToPrefix("S"),
		},
		FD: state.FD{
			Seqno:  0,
			Metric: state.INF,
		},
	}))
}

func TestRouterNet2S_SolveStarvation(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being S:
	//    A
	// 1 /|        D(A) = 1
	//  / |       FD(A) = 1
	// S  |1
	//  \ |        D(B) = 2
	// 3 \|       FD(B) = 2
	//    B

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "S",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("A", "B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("S"): {NodeId: state.NodeId("S"), Expiry: maxTime}},
	}

	AS := AddLink(rs, NewMockEndpoint("A", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 3))

	// A's advertised routes
	h.NeighUpdate(rs, "A", "S", nodeToPrefix("S"), 0, 1)
	h.NeighUpdate(rs, "A", "A", nodeToPrefix("A"), 0, 0)
	h.NeighUpdate(rs, "A", "B", nodeToPrefix("B"), 0, 1)

	// B's advertised routes
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "S", nodeToPrefix("S"), 0, 3)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 2)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("S"), 0, 0)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 1)
10.0.0.19/32 via (nh: S, router: S, prefix: 10.0.0.19/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: A, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 2)`, rs.StringRoutes())

	// check feasibility distances
	assert.Equal(t, state.FD{Seqno: 0, Metric: 1}, rs.Sources[state.Source{NodeId: "A", Prefix: nodeToPrefix("A")}])
	assert.Equal(t, state.FD{Seqno: 0, Metric: 2}, rs.Sources[state.Source{NodeId: "B", Prefix: nodeToPrefix("B")}])
	assert.Equal(t, state.FD{Seqno: 0, Metric: 0}, rs.Sources[state.Source{NodeId: "S", Prefix: nodeToPrefix("S")}])

	// Suppose now that the link to A goes down
	//    A
	//    |
	//    |       FD(A) = 1
	// S  |1
	//  \ |        D(B) = 2
	// 3 \|       FD(B) = 2
	//    B

	RemoveLink(rs, AS)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// We should retract our route to A
	a.AssertContains(t, BroadcastUpdateRoute(state.PubRoute{
		Source: state.Source{
			NodeId: "A",
			Prefix: nodeToPrefix("A"),
		},
		FD: state.FD{
			Seqno:  0,
			Metric: state.INF,
		},
	}))
	// B acknowledges the retraction
	HandleAckRetract(rs, h, "B", nodeToPrefix("A"))
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// check that we are indeed starved: no route update may be broadcast
	for _, action := range a {
		if action.Type == eventBroadcastRouteUpdate {
			t.Fatalf("expected no route broadcast while starved, got %v", action.Args)
		}
	}
	SolveStarvation(rs, h)
	a = h.GetActions()
	a.AssertContains(t, BroadcastRequestSeqno(state.Source{NodeId: "A", Prefix: nodeToPrefix("A")}, uint16(1), uint8(64)))

	// suppose now that A receives the seqno request, sends an update to B, and B sends it to S
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 1, 1)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	pr := state.PubRoute{
		Source: state.Source{
			NodeId: "A",
			Prefix: nodeToPrefix("A"),
		},
		FD: state.FD{
			Seqno:  1,
			Metric: 4,
		},
	}
	a.AssertContains(t, BroadcastUpdateRoute(pr))
	assert.Equal(t, pr, rs.Routes[nodeToPrefix("A")].PubRoute)
}

func TestRouterNet3A_HandleRetraction(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	//       2
	//    B ---- D
	// 1 /|     /
	//  / |    /
	// A  |1  / 1
	//  \ |  /
	// 3 \| /
	//    C

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 3))

	// B's advertised routes
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 1)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, 2)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "A", nodeToPrefix("A"), 0, 3)
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 1)
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)
	h.NeighUpdate(rs, "C", "D", nodeToPrefix("D"), 0, 1)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	// check that we converge to the correct table
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 2)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, 3)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: B, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 2)
10.0.0.4/32 via (nh: B, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 3)`, rs.StringRoutes())

	// Suppose now that the link between B and C goes down
	//       2
	//    B ---- D
	// 1 /      /
	//  /      /
	// A      / 1
	//  \    /
	// 3 \  /
	//    C

	// C will retract its route to B
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, state.INF)
	a = h.GetActions()
	a.AssertContains(t, AckRetract(state.NodeId("C"), nodeToPrefix("B")))

	// B will retract its route to C and D
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, state.INF)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, state.INF)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertContains(t, AckRetract(state.NodeId("B"), nodeToPrefix("C")))
	a.AssertContains(t, AckRetract(state.NodeId("B"), nodeToPrefix("D")))

	// D via C is feasible as C advertises D with a cost of 1, which is less than B's 2
	assert.Equal(t, uint32(4), rs.Routes[nodeToPrefix("D")].Metric)
}

func TestRouterNet4A_OverlappingServiceHoldLoop(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	// Note, X is a service that both S and D advertise

	//            C
	//            | 1
	//  (S,X) --- A --- B --- (D,X)
	//         1     1     1

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("S", "B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	SA := AddLink(rs, NewMockEndpoint("S", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))

	// S's advertised routes
	h.NeighUpdate(rs, "S", "S", nodeToPrefix("S"), 0, 0)
	h.NeighUpdateSvc(rs, "S", "S", nodeToPrefix("X"), 0, 0)

	// B's advertised routes
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdateSvc(rs, "B", "D", nodeToPrefix("X"), 0, 1)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("S"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("X"), 0, 1)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.19/32 via (nh: S, router: S, prefix: 10.0.0.19/32, seqno: 0, metric: 1)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.24/32 via (nh: S, router: S, prefix: 10.0.0.24/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: C, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 1)`, rs.StringRoutes())

	// Now, lets cut off both S from A and D from B, to see if we can produce a routing loop
	//            C
	//            | 1
	//  (S,X)     A --- B     (D,X)
	//               1
	RemoveLink(rs, SA)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("X"), 0, 2)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("S"), 0, state.INF)),
	)
	HandleAckRetract(rs, h, "B", nodeToPrefix("S"))
	HandleAckRetract(rs, h, "B", nodeToPrefix("X"))
	ComputeRoutes(rs, h)
	a = h.GetActions()
	assert.Empty(t, a, "Expect S to be held until C also sends ACK. X is now via D, so it is not held.")
	HandleAckRetract(rs, h, "C", nodeToPrefix("S"))
	HandleAckRetract(rs, h, "C", nodeToPrefix("X"))
	ComputeRoutes(rs, h)
	a = h.GetActions()
	assert.Empty(t, a, "S is now fully retracted. X is already active via D.")
	// B retracts D's published routes
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, state.INF)
	h.NeighUpdateSvc(rs, "B", "D", nodeToPrefix("X"), 0, state.INF)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertEqual(t,
		AckRetract("B", nodeToPrefix("X")),
		AckRetract("B", nodeToPrefix("D")),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("X"), 0, state.INF)),
	)
}

func TestRouterNet4A_OverlappingServiceMetricIncrease(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	// Note, X is a service that both S and D advertise

	//            C
	//            | 1
	//  (S,X) --- A --- B --- (D,X)
	//         1     1     4

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("S", "B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	SA := AddLink(rs, NewMockEndpoint("S", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))

	// S's advertised routes
	h.NeighUpdate(rs, "S", "S", nodeToPrefix("S"), 0, 0)
	h.NeighUpdateSvc(rs, "S", "S", nodeToPrefix("X"), 0, 0)

	// B's advertised routes
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdateSvc(rs, "B", "D", nodeToPrefix("X"), 0, 4)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("S"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("X"), 0, 1)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.19/32 via (nh: S, router: S, prefix: 10.0.0.19/32, seqno: 0, metric: 1)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.24/32 via (nh: S, router: S, prefix: 10.0.0.24/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: C, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 1)`, rs.StringRoutes())
	// Suppose now that SA's link cost increases to 2
	//            C
	//            | 1
	//  (S,X) --- A --- B --- (D,X)
	//         3     1     4
	SA.metric = 3
	ComputeRoutes(rs, h)
	a = h.GetActions()
	assert.Empty(t, a, "We should not change routes as S is still feasible")
	// However, for C, Cost(A, S) = 3 > 2, meaning S is no longer feasible via A
	// C should send a seqno request to A
	HandleSeqnoRequest(rs, h, "C", state.Source{NodeId: "S", Prefix: nodeToPrefix("X")}, 1, 64)
	a = h.GetActions()
	// A should forward the request to S, decrementing the TTL by 1
	a.AssertEqual(t, RequestSeqno("S", state.Source{NodeId: "S", Prefix: nodeToPrefix("X")}, 1, 63))

	// Now, S replies with an update with a higher seqno
	h.NeighUpdateSvc(rs, "S", "S", nodeToPrefix("X"), 1, 0)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertEqual(t, BroadcastUpdateRoute(MakePubRoute("S", nodeToPrefix("X"), 1, 3)))

	// Suppose, some other node also requests the seqno for S,X
	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "S", Prefix: nodeToPrefix("X")}, 1, 64)
	// A should not forward the request as we already have a route to S with an equivalent or higher seqno
	a = h.GetActions()
	// Instead, A should just reply with its current route to S,X
	a.AssertEqual(t, UpdateRoute("B", MakePubRoute("S", nodeToPrefix("X"), 1, 3)))

	// Now, suppose some node requests the seqno for A

	// Req 1: A should not increase its seqno
	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "A", Prefix: nodeToPrefix("A")}, 0, 64)
	a = h.GetActions()
	a.AssertEqual(t, UpdateRoute("B", MakePubRoute("A", nodeToPrefix("A"), 0, 0)))

	// Req 2: A should increase its seqno by 1
	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "A", Prefix: nodeToPrefix("A")}, 1, 64)
	a = h.GetActions()
	a.AssertEqual(t, BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 1, 0)))

	// Req 3: A should increase its seqno to 5
	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "A", Prefix: nodeToPrefix("A")}, 5, 64)
	a = h.GetActions()
	a.AssertEqual(t, BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 5, 0)))
}

func TestRouter_SeqnoRequestNotForwardedBackToRequester(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	// A has a stale selected route to S through requester B. In A's neighbour
	// table, B is still the only feasible route for S, while C has an older
	// route to S. If B loses its route and asks A for a newer seqno before A
	// has processed B's retraction, A must not forward the request back to B.
	//
	//      B  (stale route to S at metric 1)
	//      | 1
	//      A
	//      | 1
	//      C  (older route to S at metric 3)
	//
	// A selected route: S via B, seqno 0, metric 2
	// B asks A for:    S seqno 1
	// Expected:        A forwards to C
	// Forbidden:       A forwards back to B

	h := &RouterHarness{}
	sPrefix := nodeToPrefix("S")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "C", "S", sPrefix, 0, 3)
	h.NeighUpdate(rs, "B", "S", sPrefix, 0, 1)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[sPrefix].Nh))
	assert.Equal(t, state.FD{Seqno: 0, Metric: 2}, rs.Sources[state.Source{NodeId: "S", Prefix: sPrefix}])
	h.GetActions()

	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 64)
	a := h.GetActions()
	a.AssertNotContains(t, RequestSeqno("B", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 63))
	a.AssertContains(t, RequestSeqno("C", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 63))
}

func TestRouterNet5A_SelectedUnfeasibleUpdate(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	//       2
	//    B ---- D
	// 1 /|     /
	//  / |    /
	// A  |1  / 1
	//  \ |  /
	// 5 \| /
	//    C

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 5))

	// B's advertised routes
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 1)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, 2)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "A", nodeToPrefix("A"), 0, 5)
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 1)
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)
	h.NeighUpdate(rs, "C", "D", nodeToPrefix("D"), 0, 1)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	// check that we converge to the correct table
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 2)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, 3)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: B, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 2)
10.0.0.4/32 via (nh: B, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 3)`, rs.StringRoutes())

	// Suppose now that the link between B and C increases in metric
	//       2
	//    B ---- D
	// 1 /|     /
	//  / |    /
	// A  |3  / 1
	//  \ |  /
	// 5 \| /
	//    C

	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 3)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, 3)
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 3)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertEqual(t,
		RequestSeqno("B", state.Source{NodeId: "C", Prefix: nodeToPrefix("C")}, 1, 64),
		RequestSeqno("B", state.Source{NodeId: "D", Prefix: nodeToPrefix("D")}, 1, 64),
	)

	// Now, we get the seqno updates from B
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 1, 3)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 1, 3)
	ComputeRoutes(rs, h)
	a = h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 1, 4)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 1, 4)),
	)
}

func TestRouter_BackupRouteOverridesHeldRoute(t *testing.T) {
	tunables := ConfigureConstants()
	// Topology:
	// A --(1)-- C
	// A --(1)-- B --(10)-- C
	// Initially A prefers A-C path.
	// When A-C fails, A should be starved, request a seqno, and then switch to A-B-C.

	h := &RouterHarness{}
	cPrefix := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	AC := AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))

	// C's advertisement via direct link
	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 0)
	// B's advertisement of C (cost 10). This is initially UNFEASIBLE because 10 > 1 (current FD).
	h.NeighUpdate(rs, "B", "C", cPrefix, 0, 10)

	ComputeRoutes(rs, h)

	// Initially A prefers C via direct link
	assert.Equal(t, "C", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(1), rs.Routes[cPrefix].Metric)

	// Now AC link goes down
	RemoveLink(rs, AC)
	ComputeRoutes(rs, h)

	// A-C route should be retracted and held as INF
	assert.Equal(t, state.INF, rs.Routes[cPrefix].Metric)

	// A should realize it's starved and request a higher seqno
	SolveStarvation(rs, h)
	h.GetActions().AssertContains(t, BroadcastRequestSeqno(state.Source{NodeId: "C", Prefix: cPrefix}, uint16(1), uint8(64)))

	// Now B advertises C with the higher seqno (1). This is now FEASIBLE.
	h.NeighUpdate(rs, "B", "C", cPrefix, 1, 10)
	ComputeRoutes(rs, h)

	// A should now successfully switch to B
	assert.Equal(t, "B", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(11), rs.Routes[cPrefix].Metric)
}

func TestRouter_RetractedByClearedWhenHeldRouteRecovers(t *testing.T) {
	tunables := ConfigureConstants()
	// Topology:
	// A --(1)-- C
	// A --(1)-- B --(10)-- C
	// A --(1)-- D
	// D keeps the held route alive after B acknowledges the retraction.

	h := &RouterHarness{}
	cPrefix := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C", "D"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	AC := AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("D", 1))

	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 0)
	h.NeighUpdate(rs, "B", "C", cPrefix, 0, 10)
	ComputeRoutes(rs, h)

	assert.Equal(t, "C", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(1), rs.Routes[cPrefix].Metric)

	RemoveLink(rs, AC)
	ComputeRoutes(rs, h)
	assert.Equal(t, state.INF, rs.Routes[cPrefix].Metric)

	HandleAckRetract(rs, h, "B", cPrefix)
	assert.Equal(t, []state.NodeId{"B"}, rs.Routes[cPrefix].RetractedBy)

	h.NeighUpdate(rs, "B", "C", cPrefix, 1, 10)
	ComputeRoutes(rs, h)

	assert.Equal(t, "B", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(11), rs.Routes[cPrefix].Metric)
	assert.Empty(t, rs.Routes[cPrefix].RetractedBy)
}

func TestRouter_AckRetractIgnoredForFiniteRoute(t *testing.T) {
	tunables := ConfigureConstants()

	h := &RouterHarness{}
	cPrefix := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("B", 1))

	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 0)
	ComputeRoutes(rs, h)

	assert.Equal(t, "C", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(1), rs.Routes[cPrefix].Metric)

	HandleAckRetract(rs, h, "B", cPrefix)
	assert.Empty(t, rs.Routes[cPrefix].RetractedBy)
}

func TestRouter_UnfeasibleUpdatePreferenceUsesTotalMetric(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.HopCost = 5
	// Topology:
	// A --(5, then 20)-- C
	// A --(5)-- B --(10, then 20)-- C
	// B's later update is unfeasible and its advertised metric is lower than
	// the selected total metric, but its total metric through B is worse once
	// link cost and HopCost are included.

	h := &RouterHarness{}
	cPrefix := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	AC := AddLink(rs, NewMockEndpoint("C", 5))
	_ = AddLink(rs, NewMockEndpoint("B", 5))

	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 0)
	h.NeighUpdate(rs, "B", "C", cPrefix, 0, 10)
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(10), rs.Routes[cPrefix].Metric)
	h.GetActions()

	AC.metric = 20
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[cPrefix].Nh))
	assert.Equal(t, uint32(25), rs.Routes[cPrefix].Metric)
	h.GetActions()

	h.NeighUpdate(rs, "B", "C", cPrefix, 0, 20)
	a := h.GetActions()
	a.AssertNotContains(t, RequestSeqno("B", state.Source{NodeId: "C", Prefix: cPrefix}, 1, 64))
}

func TestRouter_KeepsSelectedRouteOnEqualMetric(t *testing.T) {
	tunables := ConfigureConstants()
	// A has two equal-cost paths to S. Once A selects B, a later recompute
	// should not switch to C only because C appears later in the neighbour list.
	//
	//       B
	//     1 | 1
	//       A
	//     1 | 1
	//       C
	//
	// B and C both advertise S at metric 1.

	h := &RouterHarness{}
	sPrefix := nodeToPrefix("S")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "S", sPrefix, 0, 1)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[sPrefix].Nh))
	h.GetActions()

	h.NeighUpdate(rs, "C", "S", sPrefix, 0, 1)
	ComputeRoutes(rs, h)

	assert.Equal(t, "B", string(rs.Routes[sPrefix].Nh))
	assert.Equal(t, uint32(2), rs.Routes[sPrefix].Metric)
	assert.Empty(t, h.GetActions())
}

func TestRouter_HeldRouteInstallsBlackhole(t *testing.T) {
	tunables := ConfigureConstants()
	// A has a covering aggregate through B and a more specific route through C.
	// When C disappears, the specific route must become an exact blackhole while
	// it is held; deleting only the specific route would allow the aggregate to
	// match and forward traffic that should be blackholed.
	//
	//       B advertises 10.0.0.0/24
	//       |
	//       A
	//       |
	//       C advertises 10.0.0.3/32

	h := &RouterHarness{}
	aggregate := netip.MustParsePrefix("10.0.0.0/24")
	specific := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	AC := AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", aggregate, 0, 0)
	h.NeighUpdate(rs, "C", "C", specific, 0, 0)
	ComputeRoutes(rs, h)
	h.GetActions()
	h.GetTableActions()

	RemoveLink(rs, AC)
	ComputeRoutes(rs, h)

	assert.Equal(t, state.INF, rs.Routes[specific].Metric)
	tableActions := h.GetTableActions()
	tableActions.AssertContains(t, TableInsert(specific, rs.Routes[specific]))
	assert.Equal(t, state.INF, rs.Routes[specific].Metric, "held route should be installed as an exact-prefix blackhole")
}

func TestRouter_HeldRouteReleaseDeletesBlackhole(t *testing.T) {
	releaseCases := []struct {
		name    string
		release func(*state.RouterState, *RouterHarness, netip.Prefix)
	}{
		{
			name: "all acknowledgements received",
			release: func(rs *state.RouterState, h *RouterHarness, prefix netip.Prefix) {
				HandleAckRetract(rs, h, "B", prefix)
			},
		},
		{
			name: "hold expires",
			release: func(rs *state.RouterState, h *RouterHarness, prefix netip.Prefix) {
				route := rs.Routes[prefix]
				route.ExpireAt = time.Now().Add(-time.Second)
				rs.Routes[prefix] = route
				ComputeRoutes(rs, h)
			},
		},
	}

	for _, tc := range releaseCases {
		t.Run(tc.name, func(t *testing.T) {
			tunables := ConfigureConstants()
			h := &RouterHarness{}
			aggregate := netip.MustParsePrefix("10.0.0.0/24")
			specific := nodeToPrefix("C")
			rs := &state.RouterState{
				RouterTunables: tunables,
				Id:             "A",
				SelfSeqno:      make(map[netip.Prefix]uint16),
				Routes:         make(map[netip.Prefix]state.SelRoute),
				Sources:        make(map[state.Source]state.FD),
				Neighbours:     MakeNeighbours("B", "C"),
				Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
			}

			_ = AddLink(rs, NewMockEndpoint("B", 1))
			ac := AddLink(rs, NewMockEndpoint("C", 1))

			h.NeighUpdate(rs, "B", "B", aggregate, 0, 0)
			h.NeighUpdate(rs, "C", "C", specific, 0, 0)
			ComputeRoutes(rs, h)
			h.GetActions()
			h.GetTableActions()

			RemoveLink(rs, ac)
			ComputeRoutes(rs, h)
			assert.Equal(t, state.INF, rs.Routes[specific].Metric)
			h.GetActions()
			h.GetTableActions().AssertContains(t, TableInsert(specific, rs.Routes[specific]))

			tc.release(rs, h, specific)

			assert.NotContains(t, rs.Routes, specific, "released held route should leave RouterState")
			assert.Contains(t, rs.Routes, aggregate, "covering route should remain selected")
			h.GetTableActions().AssertContains(t, TableDelete(specific))
		})
	}
}

func TestRouter_SelectedNeighbourUnfeasibleSourceChangeIsUnselected(t *testing.T) {
	tunables := ConfigureConstants()
	// A selected B's route to P with source S. B then changes the source for
	// the same prefix to T, but that update is unfeasible. Since the source no
	// longer matches the selected route, A must not ignore the update as if the
	// selected route was merely becoming unfeasible.
	//
	//   Prefix P is originated by router-id S.
	//
	//          S (origin for P)
	//          |
	//          B
	//        1 |
	//          A
	//
	// Initially, B advertises a route to P whose origin router-id is S at
	// metric 0, so A selects:
	//   P via B, source S, total metric 1.
	//
	// Later, B advertises the same prefix P as source T at metric 5. That update
	// is unfeasible for T, but it is not the selected source S becoming
	// unfeasible; it is a source change and must replace B's neighbour entry.

	h := &RouterHarness{}
	prefix := nodeToPrefix("P")
	oldSrc := state.Source{NodeId: "S", Prefix: prefix}
	newSrc := state.Source{NodeId: "T", Prefix: prefix}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	h.NeighUpdate(rs, "B", oldSrc.NodeId, prefix, 0, 0)
	ComputeRoutes(rs, h)
	assert.Equal(t, oldSrc, rs.Routes[prefix].Source)
	h.GetActions()

	rs.Sources[newSrc] = state.FD{Seqno: 0, Metric: 1}
	h.NeighUpdate(rs, "B", newSrc.NodeId, prefix, 0, 5)
	ComputeRoutes(rs, h)

	assert.NotEqual(t, oldSrc, rs.GetNeighbour("B").Routes[prefix].Source)
	assert.Equal(t, state.INF, rs.Routes[prefix].Metric)
}

func TestRouter_DoesNotSelectInactiveEndpointRoute(t *testing.T) {
	tunables := ConfigureConstants()
	// A has learned a route to S from B, but its only endpoint to B is inactive.
	// An inactive endpoint should be treated as no usable link, so A must not
	// select or install the route.
	//
	//          S
	//          |
	//          B  (advertises S at metric 0)
	//       x  |
	//          A
	//
	// x = inactive A-B endpoint

	h := &RouterHarness{}
	sPrefix := nodeToPrefix("S")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	ep := NewMockEndpoint("B", 1)
	ep.active = false
	_ = AddLink(rs, ep)

	h.NeighUpdate(rs, "B", "S", sPrefix, 0, 0)
	ComputeRoutes(rs, h)

	_, exists := rs.Routes[sPrefix]
	assert.False(t, exists)
}

func TestRouter_SeqnoRequestSkipsInactiveForwardingNeighbour(t *testing.T) {
	tunables := ConfigureConstants()
	// A receives a seqno request from B for S. C and D both have neighbour-table
	// routes for S, but C's endpoint is inactive. A must skip C and forward the
	// request to the reachable neighbour D.
	//
	//          B  (requester)
	//        1 |
	//          A
	//       x / \ 1
	//        C   D
	//
	// C and D both advertise S. x = inactive A-C endpoint.

	h := &RouterHarness{}
	sPrefix := nodeToPrefix("S")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C", "D"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	inactive := NewMockEndpoint("C", 1)
	inactive.active = false
	_ = AddLink(rs, inactive)
	_ = AddLink(rs, NewMockEndpoint("D", 1))

	h.NeighUpdate(rs, "B", "S", sPrefix, 0, 1)
	ComputeRoutes(rs, h)
	h.NeighUpdate(rs, "C", "S", sPrefix, 0, 1)
	h.NeighUpdate(rs, "D", "S", sPrefix, 0, 1)
	h.GetActions()

	HandleSeqnoRequest(rs, h, "B", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 64)
	a := h.GetActions()
	a.AssertNotContains(t, RequestSeqno("C", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 63))
	a.AssertContains(t, RequestSeqno("D", state.Source{NodeId: "S", Prefix: sPrefix}, 1, 63))
}

func TestRouter_FullTableUpdateDoesNotUpdateFeasibilityForRetraction(t *testing.T) {
	tunables := ConfigureConstants()
	// A is holding a retraction for S and must continue advertising that INF
	// route. Sending the retraction should not update A's feasibility distance:
	// FD updates are for finite updates, not retractions.
	//
	//          S  (held as INF)
	//          |
	//          B
	//          |
	//          A
	//
	// Before full-table update: FD(S) = (seqno 0, metric 1)
	// Held retraction sent:     S seqno 1, metric INF
	// Expected after send:      FD(S) remains (seqno 0, metric 1)

	h := &RouterHarness{}
	prefix := nodeToPrefix("S")
	src := state.Source{NodeId: "S", Prefix: prefix}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes: map[netip.Prefix]state.SelRoute{
			prefix: {
				PubRoute: MakePubRoute("S", prefix, 1, state.INF),
				Nh:       "B",
				ExpireAt: maxTime,
			},
		},
		Sources: map[state.Source]state.FD{
			src: {Seqno: 0, Metric: 1},
		},
		Neighbours: MakeNeighbours("B"),
		Advertised: make(map[netip.Prefix]state.Advertisement),
	}

	FullTableUpdate(rs, h)

	assert.Equal(t, state.FD{Seqno: 0, Metric: 1}, rs.Sources[src])
	h.GetActions().AssertContains(t, BroadcastUpdateRoute(MakePubRoute("S", prefix, 1, state.INF)))
}

func TestRouter_SolveStarvationIgnoresRetractedNeighbourRoute(t *testing.T) {
	tunables := ConfigureConstants()
	// A has lost its feasible route to S. The only remaining neighbour-table
	// entry is B's retraction, so it must not satisfy the "has a feasible
	// route" check that suppresses starvation seqno requests.
	//
	//          S
	//          |
	//          B  advertises S at INF
	//        1 |
	//          A

	h := &RouterHarness{}
	prefix := nodeToPrefix("S")
	src := state.Source{NodeId: "S", Prefix: prefix}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        map[state.Source]state.FD{src: {Seqno: 0, Metric: 1}},
		Neighbours:     MakeNeighbours("B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	rs.GetNeighbour("B").Routes[prefix] = state.NeighRoute{
		PubRoute: MakePubRoute("S", prefix, 0, state.INF),
		ExpireAt: maxTime,
	}

	SolveStarvation(rs, h)

	h.GetActions().AssertContains(t, BroadcastRequestSeqno(src, 1, tunables.SeqnoRequestHopCount))
}

func TestRouter_SeqnoRequestDoesNotForwardToRetractedRoute(t *testing.T) {
	tunables := ConfigureConstants()
	// B asks A for a newer seqno for S. A has a held selected route for S and
	// two other neighbour entries: C has only a retraction, while D has a real
	// finite route. A must not forward the request to C just because INF passes
	// the feasibility helper used for accepting retractions.
	//
	//          B  (requester)
	//        1 |
	//          A
	//        1/ \1
	//        C   D
	//
	// C advertises S at INF; D advertises S at metric 1.

	h := &RouterHarness{}
	prefix := nodeToPrefix("S")
	src := state.Source{NodeId: "S", Prefix: prefix}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes: map[netip.Prefix]state.SelRoute{
			prefix: {
				PubRoute: MakePubRoute("S", prefix, 0, state.INF),
				Nh:       "B",
				ExpireAt: maxTime,
			},
		},
		Sources:    map[state.Source]state.FD{src: {Seqno: 0, Metric: 1}},
		Neighbours: MakeNeighbours("B", "C", "D"),
		Advertised: map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))
	_ = AddLink(rs, NewMockEndpoint("D", 1))
	rs.GetNeighbour("C").Routes[prefix] = state.NeighRoute{
		PubRoute: MakePubRoute("S", prefix, 1, state.INF),
		ExpireAt: maxTime,
	}
	rs.GetNeighbour("D").Routes[prefix] = state.NeighRoute{
		PubRoute: MakePubRoute("S", prefix, 1, 1),
		ExpireAt: maxTime,
	}

	HandleSeqnoRequest(rs, h, "B", src, 1, 64)
	a := h.GetActions()
	a.AssertNotContains(t, RequestSeqno("C", src, 1, 63))
	a.AssertContains(t, RequestSeqno("D", src, 1, 63))
}

func TestRouter_UnfeasibleEqualMetricUpdateDoesNotRequestSeqno(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.HopCost = 5
	// A selected C's route to S at total metric 10. The A-C link later worsens,
	// so the selected route's current total metric is 25. B then sends an
	// unfeasible update that would also total 25 if accepted. Equal cost is not
	// a preferable route, so A should not send a seqno request to B.
	//
	// A --(5, then 20)-- C -- S
	// A --(5)-- B -- S

	h := &RouterHarness{}
	prefix := nodeToPrefix("S")
	src := state.Source{NodeId: "S", Prefix: prefix}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	AC := AddLink(rs, NewMockEndpoint("C", 5))
	_ = AddLink(rs, NewMockEndpoint("B", 5))

	h.NeighUpdate(rs, "C", "S", prefix, 0, 0)
	h.NeighUpdate(rs, "B", "S", prefix, 0, 10)
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[prefix].Nh))
	assert.Equal(t, uint32(10), rs.Routes[prefix].Metric)
	h.GetActions()

	AC.metric = 20
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[prefix].Nh))
	assert.Equal(t, uint32(25), rs.Routes[prefix].Metric)
	h.GetActions()

	h.NeighUpdate(rs, "B", "S", prefix, 0, 15)

	h.GetActions().AssertNotContains(t, RequestSeqno("B", src, 1, tunables.SeqnoRequestHopCount))
}

func TestRouter_BroadcastUsesConfiguredNeighbours(t *testing.T) {
	tunables := ConfigureConstants()
	// broadcast must fan out over RouterState.Neighbours. The IO map
	// is only a pending-output cache; if it starts empty, broadcasting over IO
	// silently drops the update/request.

	prefix := nodeToPrefix("S")
	src := state.Source{NodeId: "S", Prefix: prefix}
	n := &Nylon{
		RouterTunables: *tunables,
		RouterState: &state.RouterState{
			RouterTunables: tunables,
			Id:             "A",
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Neighbours:     MakeNeighbours("B", "C"),
			Advertised:     make(map[netip.Prefix]state.Advertisement),
		},
	}
	n.router.IO = make(map[state.NodeId]*IOPending)

	n.BroadcastSendRouteUpdate(MakePubRoute("S", prefix, 0, 1))
	if assert.Contains(t, n.router.IO, state.NodeId("B")) {
		assert.Contains(t, n.router.IO["B"].Updates, prefix)
	}
	if assert.Contains(t, n.router.IO, state.NodeId("C")) {
		assert.Contains(t, n.router.IO["C"].Updates, prefix)
	}

	n.router.IO = make(map[state.NodeId]*IOPending)
	n.BroadcastRequestSeqno(src, 1, 64)
	if assert.Contains(t, n.router.IO, state.NodeId("B")) {
		assert.Contains(t, n.router.IO["B"].SeqnoReq, src)
	}
	if assert.Contains(t, n.router.IO, state.NodeId("C")) {
		assert.Contains(t, n.router.IO["C"].SeqnoReq, src)
	}
}

func TestRouter_HeldRouteDoesNotReinstallBlackholeOnNoopRecompute(t *testing.T) {
	tunables := ConfigureConstants()
	// A holds S as an INF route after losing C. The first transition to held
	// state installs an exact-prefix blackhole; a later recompute with no state
	// change should not reinstall that same blackhole again.
	//
	//          B
	//        1 |
	//          A
	//        1 |
	//          C  advertises S, then disappears

	h := &RouterHarness{}
	prefix := nodeToPrefix("S")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	AC := AddLink(rs, NewMockEndpoint("C", 1))
	h.NeighUpdate(rs, "C", "S", prefix, 0, 0)
	ComputeRoutes(rs, h)
	h.GetActions()
	h.GetTableActions()

	RemoveLink(rs, AC)
	ComputeRoutes(rs, h)
	assert.Equal(t, state.INF, rs.Routes[prefix].Metric)
	h.GetActions()
	h.GetTableActions()

	ComputeRoutes(rs, h)

	assert.Empty(t, h.GetTableActions())
}

func TestRouter5A_GCRoutes(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.RouteExpiryTime = -1 // for testing, we want routes to expire immediately
	// This test is for the following network with our router being A:
	//       3
	//    B ---- D
	// 1 /|     /
	//  / |    /
	// A  |1  / 1
	//  \ |  /
	// 5 \| /
	//    C

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 5))

	// B's advertised routes
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 1)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, 2)

	// C's advertised routes
	h.NeighUpdate(rs, "C", "A", nodeToPrefix("A"), 0, 5)
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 1)
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)
	h.NeighUpdate(rs, "C", "D", nodeToPrefix("D"), 0, 1)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	// check that we converge to the correct table
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 2)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, 3)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: B, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 2)
10.0.0.4/32 via (nh: B, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 3)`, rs.StringRoutes())

	RunGC(rs, h) // expired routes are not held, so we do not need to wait for retraction ACK
	a = h.GetActions()
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, state.INF)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, state.INF)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, state.INF)),
	)

	RunGC(rs, h)
	for _, neigh := range rs.Neighbours {
		assert.Empty(t, neigh.Routes, "Expected all routes to be expired")
	}
}

func TestRouterNet6A_ConvergeOptimal(t *testing.T) {
	tunables := ConfigureConstants()
	// This test is for the following network with our router being A:
	//       3
	//    B ---- D
	// 1 /      /
	//  /      /
	// A      / 1
	//       /
	//      /
	//    C

	h := &RouterHarness{}
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	AB := AddLink(rs, NewMockEndpoint("B", 1))

	// B's advertised routes
	h.NeighUpdate(rs, "B", "A", nodeToPrefix("A"), 0, 1)
	h.NeighUpdate(rs, "B", "B", nodeToPrefix("B"), 0, 0)
	h.NeighUpdate(rs, "B", "C", nodeToPrefix("C"), 0, 4)
	h.NeighUpdate(rs, "B", "D", nodeToPrefix("D"), 0, 3)

	ComputeRoutes(rs, h)
	a := h.GetActions()
	// check that we converge to the correct table
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("A", nodeToPrefix("A"), 0, 0)),
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 1)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 5)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, 4)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: B, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 5)
10.0.0.4/32 via (nh: B, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 4)`, rs.StringRoutes())

	// Suppose now, we introduce a new link
	//       3
	//    B ---- D
	// 1 /      /
	//  /      /
	// A      / 1
	//  \    /
	// 6 \  /
	//    C

	AC := AddLink(rs, NewMockEndpoint("C", 6))
	// C's advertised routes
	h.NeighUpdate(rs, "C", "B", nodeToPrefix("B"), 0, 4)
	h.NeighUpdate(rs, "C", "C", nodeToPrefix("C"), 0, 0)
	h.NeighUpdate(rs, "C", "D", nodeToPrefix("D"), 0, 1)

	// this should not change anything, as this route is not optimal
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// check that we converge to the correct table
	assert.Empty(t, a, "No changes expected")
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: B, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 5)
10.0.0.4/32 via (nh: B, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 4)`, rs.StringRoutes())

	// Now, we improve the cost of AC to 2
	//       3
	//    B ---- D
	// 1 /      /
	//  /      /
	// A      / 1
	//  \    /
	// 2 \  /
	//    C
	AC.metric = 2
	// Now, C and B are closer via C instead of B
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// check that we converge to the correct table
	assert.Equal(t, ``, a.String()) // not a significant change, so we should not broadcast
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 1)
10.0.0.3/32 via (nh: C, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 2)
10.0.0.4/32 via (nh: C, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 3)`, rs.StringRoutes())

	// Now, AC degrades to 10000000, and AB degrades to 12000000
	AC.metric = 10_000_000
	AB.metric = 12_000_000
	ComputeRoutes(rs, h)
	a = h.GetActions()
	// this is a significant change, so we should broadcast
	a.AssertEqual(t,
		BroadcastUpdateRoute(MakePubRoute("B", nodeToPrefix("B"), 0, 12_000_000)),
		BroadcastUpdateRoute(MakePubRoute("C", nodeToPrefix("C"), 0, 10_000_000)),
		BroadcastUpdateRoute(MakePubRoute("D", nodeToPrefix("D"), 0, 10_000_001)),
	)
	assert.Equal(t, `10.0.0.1/32 via (nh: A, router: A, prefix: 10.0.0.1/32, seqno: 0, metric: 0)
10.0.0.2/32 via (nh: B, router: B, prefix: 10.0.0.2/32, seqno: 0, metric: 12000000)
10.0.0.3/32 via (nh: C, router: C, prefix: 10.0.0.3/32, seqno: 0, metric: 10000000)
10.0.0.4/32 via (nh: C, router: D, prefix: 10.0.0.4/32, seqno: 0, metric: 10000001)`, rs.StringRoutes())
}

// TestRouter_DeadbandKeepsIncumbentWhenChallengerIsUnderMargin: B holds the
// committed route to P; C then advertises P only slightly better, which is
// inside LinkSwitchDeadband. The committed next hop must survive — the
// deadband has to be applied against the route that is actually selected,
// not against whichever neighbour enumeration happens to visit first. C is
// listed first specifically to exercise that ordering defect.
//
//	  B  advertises P at 100
//	1 |
//	  A
//	1 |
//	  C  later advertises P at 95
func TestRouter_DeadbandKeepsIncumbentWhenChallengerIsUnderMargin(t *testing.T) {
	tunables := ConfigureConstants()
	h := &RouterHarness{}
	pPrefix := nodeToPrefix("P")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("C", "B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 100)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh))
	h.GetActions()

	h.NeighUpdate(rs, "C", "C", pPrefix, 0, 95)
	ComputeRoutes(rs, h)

	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh),
		"a challenger inside the switch deadband must not unseat the committed next hop")
	assert.Empty(t, h.GetActions())
}

// TestRouter_SwitchesWhenChallengerExceedsDeadband: the same topology, but the
// challenger is more than LinkSwitchDeadband better, so it must take over.
func TestRouter_SwitchesWhenChallengerExceedsDeadband(t *testing.T) {
	tunables := ConfigureConstants()
	h := &RouterHarness{}
	pPrefix := nodeToPrefix("P")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("C", "B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 100)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh))
	h.GetActions()

	h.NeighUpdate(rs, "C", "C", pPrefix, 0, 80)
	ComputeRoutes(rs, h)

	assert.Equal(t, "C", string(rs.Routes[pPrefix].Nh),
		"a challenger beyond the switch deadband should take over")
	assert.Equal(t, uint32(81), rs.Routes[pPrefix].Metric)
}

// TestRouter_HandshakeStaleNeighbourExcluded: a neighbour whose WireGuard
// handshake went stale costs INF, so the prefix moves to the transit peer
// despite it having the worse metric; once the handshake recovers and the
// switch hold expires, the direct neighbour is selected again.
func TestRouter_HandshakeStaleNeighbourExcluded(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.RouteSwitchHold = time.Minute
	h := &RouterHarness{}
	pPrefix := nodeToPrefix("P")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("C", "B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 80)
	h.NeighUpdate(rs, "C", "C", pPrefix, 0, 100)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh))
	h.GetActions()

	rs.GetNeighbour("B").HsStale = true
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[pPrefix].Nh),
		"a neighbour with a stale handshake must be excluded from selection")

	rs.GetNeighbour("B").HsStale = false
	rs.RouteSelectedAt[pPrefix] = time.Now().Add(-time.Hour)
	rs.RouteChallenger[pPrefix] = state.RouteChallenger{Nh: "B", Since: time.Now().Add(-time.Hour)}
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh),
		"a recovered neighbour must be selected again once the hold expires")
}

// TestRouter_HoldDownBlocksSwitchUntilExpiry: with a hold-down, a much better
// challenger waits until the committed route has been in place for
// RouteSwitchHold; once the hold expires the switch happens, and the new
// selection is itself held.
func TestRouter_HoldDownBlocksSwitchUntilExpiry(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.RouteSwitchHold = time.Minute
	h := &RouterHarness{}
	pPrefix := nodeToPrefix("P")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("C", "B"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	_ = AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 100)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh))
	selectedAt, tracked := rs.RouteSelectedAt[pPrefix]
	assert.True(t, tracked, "selecting a route should timestamp it")
	assert.WithinDuration(t, time.Now(), selectedAt, time.Second)
	h.GetActions()

	h.NeighUpdate(rs, "C", "C", pPrefix, 0, 80)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh),
		"the hold-down must keep the committed next hop inside the hold window")
	assert.Equal(t, selectedAt, rs.RouteSelectedAt[pPrefix], "a held switch must not restart the hold")

	rs.RouteSelectedAt[pPrefix] = time.Now().Add(-time.Hour)
	rs.RouteChallenger[pPrefix] = state.RouteChallenger{Nh: "C", Since: time.Now().Add(-time.Hour)}
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[pPrefix].Nh), "an expired hold-down lets the better route through")
	assert.WithinDuration(t, time.Now(), rs.RouteSelectedAt[pPrefix], time.Second,
		"the new selection should start its own hold window")

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 10)
	ComputeRoutes(rs, h)
	assert.Equal(t, "C", string(rs.Routes[pPrefix].Nh),
		"the hold applies to the newest selection as well")
}

// TestRouter_RetractedRouteRecoversWithoutHold: a held black-hole must never
// be protected by the hold-down — the prefix was just selected, yet a feasible
// advertisement has to take over immediately.
func TestRouter_RetractedRouteRecoversWithoutHold(t *testing.T) {
	tunables := ConfigureConstants()
	tunables.RouteSwitchHold = time.Minute
	h := &RouterHarness{}
	pPrefix := nodeToPrefix("P")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}

	ab := AddLink(rs, NewMockEndpoint("B", 1))
	_ = AddLink(rs, NewMockEndpoint("C", 1))

	h.NeighUpdate(rs, "B", "B", pPrefix, 0, 0)
	ComputeRoutes(rs, h)
	assert.Equal(t, "B", string(rs.Routes[pPrefix].Nh))

	RemoveLink(rs, ab)
	ComputeRoutes(rs, h)
	assert.Equal(t, state.INF, rs.Routes[pPrefix].Metric, "the lost link should leave a held black-hole")
	rs.RouteSelectedAt[pPrefix] = time.Now()

	h.NeighUpdate(rs, "C", "C", pPrefix, 0, 500)
	ComputeRoutes(rs, h)

	assert.Equal(t, "C", string(rs.Routes[pPrefix].Nh),
		"recovery from a black-hole must not wait out the hold-down")
	assert.Equal(t, uint32(501), rs.Routes[pPrefix].Metric)
}

func TestRouter_UnfeasibleUpdateWithoutRouteRequestsSeqno(t *testing.T) {
	tunables := ConfigureConstants()
	// The feasibility distance for C's prefix was learned while the direct
	// link still carried it, and the prefix has since lost its route (the
	// retracted entry was released). C's transit advertisement is worse than
	// that distance, hence unfeasible; ignoring it silently leaves the prefix
	// unrouted until C happens to advance its seqno, so the router must ask
	// for a fresh one instead.

	h := &RouterHarness{}
	cPrefix := nodeToPrefix("C")
	rs := &state.RouterState{
		RouterTunables: tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     MakeNeighbours("B", "C"),
		Advertised:     map[netip.Prefix]state.Advertisement{nodeToPrefix("A"): {NodeId: state.NodeId("A"), Expiry: maxTime}},
	}
	_ = AddLink(rs, NewMockEndpoint("B", 5))
	_ = AddLink(rs, NewMockEndpoint("C", 20))

	rs.Sources[state.Source{NodeId: "C", Prefix: cPrefix}] = state.FD{Seqno: 0, Metric: 10}

	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 12)
	a := h.GetActions()
	a.AssertContains(t, RequestSeqno("C", state.Source{NodeId: "C", Prefix: cPrefix}, 1, 64))

	// A feasible update needs no request.
	h.NeighUpdate(rs, "C", "C", cPrefix, 0, 8)
	a = h.GetActions()
	a.AssertNotContains(t, RequestSeqno("C", state.Source{NodeId: "C", Prefix: cPrefix}, 1, 64))
}

func TestRequestSeqnoAdvancesPendingSeqno(t *testing.T) {
	tunables := ConfigureConstants()
	n := &Nylon{
		RouterTunables: *tunables,
		RouterState: &state.RouterState{
			RouterTunables: tunables,
			Id:             "A",
			Neighbours:     MakeNeighbours("B"),
		},
	}
	n.router.IO = make(map[state.NodeId]*IOPending)
	src := state.Source{NodeId: "S", Prefix: nodeToPrefix("S")}

	n.RequestSeqno("B", src, 6, 64)
	nio := n.GetNeighIO("B")
	if got := nio.SeqnoReq[src].V1; got != 6 {
		t.Fatalf("pending seqno after requesting 6 = %d, want 6", got)
	}

	// A fresher request must replace the pending seqno. The numeric
	// comparison used to keep 6 while the dedup cache recorded 8, so the
	// gateway sent a stale request and then dropped the retry.
	n.RequestSeqno("B", src, 8, 64)
	if got := nio.SeqnoReq[src].V1; got != 8 {
		t.Fatalf("pending seqno after requesting 8 = %d, want 8", got)
	}
	item := nio.SeqnoDedup.Get(src)
	if item == nil || item.Value() != 8 {
		t.Fatalf("dedup cache after requesting 8 = %v, want 8", item)
	}

	// Seqnos are modular: a request just past the wrap is fresher than one
	// just below it, and the cache must keep the modular maximum.
	srcWrap := state.Source{NodeId: "S", Prefix: nodeToPrefix("T")}
	n.RequestSeqno("B", srcWrap, 65534, 64)
	n.RequestSeqno("B", srcWrap, 1, 64)
	if got := nio.SeqnoReq[srcWrap].V1; got != 1 {
		t.Fatalf("pending seqno after wraparound request = %d, want 1", got)
	}
	item = nio.SeqnoDedup.Get(srcWrap)
	if item == nil || item.Value() != 1 {
		t.Fatalf("dedup cache after wraparound request = %v, want 1", item)
	}
}

func TestComputeRoutesPrunesSwitchBookkeepingForDepartedPrefixes(t *testing.T) {
	tunables := ConfigureConstants()

	t.Run("neighbour prefix", func(t *testing.T) {
		h := &RouterHarness{}
		p := nodeToPrefix("S")
		rs := &state.RouterState{
			RouterTunables: tunables,
			Id:             "A",
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Neighbours:     MakeNeighbours("B", "C"),
			Advertised:     make(map[netip.Prefix]state.Advertisement),
		}
		ab := AddLink(rs, NewMockEndpoint("B", 10))
		ac := AddLink(rs, NewMockEndpoint("C", 5))

		h.NeighUpdate(rs, "B", "S", p, 0, 0)
		ComputeRoutes(rs, h)
		h.GetActions()
		h.NeighUpdate(rs, "C", "S", p, 0, 0)
		ComputeRoutes(rs, h)
		h.GetActions()

		if got := rs.Routes[p].Nh; got != "C" {
			t.Fatalf("selected next hop = %q, want C", got)
		}
		if got := rs.RouteSwitchCounts[p]; got != 1 {
			t.Fatalf("switch count = %d, want 1", got)
		}
		if _, ok := rs.RouteSwitchStats[p]; !ok {
			t.Fatal("switch stats were not recorded for the switched prefix")
		}

		// Both links die: the first pass retracts and blackholes, the second
		// releases the held route.
		RemoveLink(rs, ab)
		RemoveLink(rs, ac)
		ComputeRoutes(rs, h)
		ComputeRoutes(rs, h)
		h.GetActions()
		h.GetTableActions()

		if _, ok := rs.Routes[p]; ok {
			t.Fatalf("departed prefix %v still routed", p)
		}
		if _, ok := rs.RouteSwitchCounts[p]; ok {
			t.Fatal("switch count for a departed prefix was not pruned")
		}
		if _, ok := rs.RouteSwitchStats[p]; ok {
			t.Fatal("switch stats for a departed prefix were not pruned")
		}
	})

	t.Run("self and passive prefix without RouteSelectedAt", func(t *testing.T) {
		h := &RouterHarness{}
		selfP := nodeToPrefix("A")
		passiveP := netip.MustParsePrefix("10.0.9.9/32")
		rs := &state.RouterState{
			RouterTunables: tunables,
			Id:             "A",
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes: map[netip.Prefix]state.SelRoute{
				selfP: {
					PubRoute: state.PubRoute{Source: state.Source{NodeId: "A", Prefix: selfP}, FD: state.FD{Metric: 0}},
					Nh:       "A",
					ExpireAt: maxTime,
				},
				passiveP: {
					PubRoute: state.PubRoute{Source: state.Source{NodeId: "phone", Prefix: passiveP}, FD: state.FD{Metric: state.INFM / 2}},
					Nh:       "phone",
					ExpireAt: maxTime,
				},
			},
			Sources:    make(map[state.Source]state.FD),
			Neighbours: MakeNeighbours("B"),
			Advertised: make(map[netip.Prefix]state.Advertisement),
			// Seed the history that the old cleanup kept forever: neither
			// prefix ever had a RouteSelectedAt entry.
			RouteSwitchCounts: map[netip.Prefix]uint64{selfP: 4, passiveP: 2},
			RouteSwitchStats:  map[netip.Prefix]state.RouteSwitchStats{selfP: {}, passiveP: {}},
		}

		ComputeRoutes(rs, h)
		ComputeRoutes(rs, h)
		h.GetActions()
		h.GetTableActions()

		for _, p := range []netip.Prefix{selfP, passiveP} {
			if _, ok := rs.Routes[p]; ok {
				t.Fatalf("departed prefix %v still routed", p)
			}
			if _, ok := rs.RouteSwitchCounts[p]; ok {
				t.Fatalf("switch count for departed prefix %v was not pruned", p)
			}
			if _, ok := rs.RouteSwitchStats[p]; ok {
				t.Fatalf("switch stats for departed prefix %v were not pruned", p)
			}
		}
	})
}

func TestTableInsertRouteUnknownNextHopBlackholes(t *testing.T) {
	tunables := ConfigureConstants()
	n := &Nylon{RouterTunables: *tunables}
	n.router.Tables.Store(&ForwardingTables{
		Forward: new(bart.Table[RouteTableEntry]),
		Exit:    new(bart.Table[RouteTableEntry]),
	})
	prefix := netip.MustParsePrefix("10.0.9.0/24")

	// A passive client removed from the config can still be a next hop in a
	// route being installed; the missing node must not panic the lookup.
	n.TableInsertRoute(prefix, state.SelRoute{
		PubRoute: state.PubRoute{Source: state.Source{NodeId: "phone", Prefix: prefix}, FD: state.FD{Metric: 5}},
		Nh:       "departed",
	})

	tables := n.router.Tables.Load()
	entry, ok := tables.Forward.Lookup(prefix.Addr())
	if !ok {
		t.Fatalf("route for %v was not installed", prefix)
	}
	if !entry.Blackhole {
		t.Fatalf("route for %v is not a blackhole: %+v", prefix, entry)
	}
	if entry.Nh != "departed" {
		t.Fatalf("blackhole next hop = %q, want departed", entry.Nh)
	}
	if _, ok := tables.Exit.Lookup(prefix.Addr()); ok {
		t.Fatal("a route whose next hop is not this node must not be installed in the exit table")
	}
}
