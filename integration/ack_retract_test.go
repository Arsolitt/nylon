//go:build integration

package integration

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/state"
	"go.uber.org/goleak"
)

// TestAckRetractSentOnWire verifies that ACK retract messages are actually
// serialized and sent over the wire (not just queued in memory).
//
// Setup: A -- B, where both advertise their own /32. A withdraws its
// advertisement. B has a selected route for A's prefix, so B retracts it back
// to A; A must acknowledge that retraction on the wire. The ACK is observed on
// B: only HandleAckRetract populates RetractedBy, so a held route carrying
// "a" proves the ACK crossed the wire. Route absence proves nothing (the
// advertisement expires on its own), so it is never accepted here.
func TestAckRetractSentOnWire(t *testing.T) {
	defer goleak.VerifyNone(t)
	tunables := state.DefaultRouterTunables()
	tunables.ProbeDelay /= 3
	tunables.RouteUpdateDelay = 500 * time.Millisecond
	tunables.NeighbourIOFlushDelay = 100 * time.Millisecond
	// DefaultRouterTunables derives a 5 s route-switch hold from the original
	// probe delay; fail over immediately instead, so B retracts well inside the
	// unchanged 5 s ACK deadline.
	tunables.RouteSwitchHold = 0
	// The advertisement must not expire before the ACK is observed: an expired
	// held route is deleted even when no ACK was ever sent.
	tunables.RouteExpiryTime = 30 * time.Second

	vh := &VirtualHarness{}
	vh.Tunables = &tunables
	a1 := "192.168.1.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.1.2:1234"
	vh.NewNode("b", "10.0.0.2/32")

	vh.Central.Graph = []string{
		"a, b",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)

	errs := vh.Start()
	defer vh.Stop()

	aPrefix := netip.MustParsePrefix("10.0.0.1/32")
	bPrefix := netip.MustParsePrefix("10.0.0.2/32")
	na := vh.Nylons[vh.IndexOf("a")].Load()
	nb := vh.Nylons[vh.IndexOf("b")].Load()

	// Wait for routes to converge: each node must have a selected route for
	// the other's prefix, and b must learn a's prefix (the route to retract).
	pollNode(t, errs, na, "a to select a route to b's prefix", 30*time.Second, func(rs *state.RouterState) bool {
		route, ok := rs.Routes[bPrefix]
		return ok && route.Metric != state.INF
	})
	pollNode(t, errs, nb, "b to select a route to a's prefix", 30*time.Second, func(rs *state.RouterState) bool {
		route, ok := rs.Routes[aPrefix]
		return ok && route.Metric != state.INF && route.Nh == "a"
	})

	// isHeldRoute keeps a retracted route only while it has fewer acknowledged
	// neighbours than connected ones. With a single neighbour the lone ACK
	// releases the route inside the dispatch that records it, so the
	// RetractedBy entry can never be polled. Count the neighbour twice so the
	// hold survives one acknowledgment, as it would with a second neighbour.
	runOn(t, errs, nb, "the extra neighbour count", func() {
		if neigh := nb.RouterState.GetNeighbour("a"); neigh != nil {
			nb.RouterState.Neighbours = append(nb.RouterState.Neighbours, neigh)
		}
	})

	// B retracts A's prefix (not self-originated): A's withdrawal removes it
	// from Advertised, and ComputeRoutes retracts and broadcasts it.
	runOn(t, errs, na, "a to withdraw its prefix", func() {
		delete(na.RouterState.Advertised, aPrefix)
		core.ComputeRoutes(na.RouterState, na)
	})

	// If ACKs are sent on wire, B receives HandleAckRetract from A, populating
	// RetractedBy. B's held route for A's prefix then keeps "a" in RetractedBy
	// until its advertisement expires.
	ackReceived := make(chan struct{})
	go func() {
		for {
			select {
			case <-vh.Context.Done():
				return
			case <-time.After(50 * time.Millisecond):
				observed := make(chan bool, 1)
				nb.Dispatch(func() error {
					route, ok := nb.RouterState.Routes[aPrefix]
					observed <- ok && route.Metric == state.INF && slices.Contains(route.RetractedBy, "a")
					return nil
				})
				select {
				case seen := <-observed:
					if seen {
						select {
						case <-ackReceived:
						default:
							close(ackReceived)
						}
						return
					}
				case <-vh.Context.Done():
					return
				}
			}
		}
	}()

	select {
	case <-ackReceived:
		t.Log("ACK retract received on wire - held route carries the ACK")
	case <-time.After(5 * time.Second):
		t.Fatal("ACK retract was never received on wire - bug: flushIO does not send ACKs")
	case err := <-errs:
		t.Fatal(err)
	}
}

// pollNode runs check on n's dispatch goroutine until it reports true or the
// timeout lapses. Dispatch failures and node errors fail the test.
func pollNode(t *testing.T, errs <-chan error, n *core.Nylon, desc string, timeout time.Duration, check func(rs *state.RouterState) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		result := make(chan bool, 1)
		n.Dispatch(func() error {
			result <- check(n.RouterState)
			return nil
		})
		select {
		case ok := <-result:
			if ok {
				return
			}
		case err := <-errs:
			t.Fatalf("harness error while waiting for %s: %v", desc, err)
		case <-time.After(500 * time.Millisecond):
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

// runOn runs fn on n's dispatch goroutine and fails when the node cannot run
// it before the timeout.
func runOn(t *testing.T, errs <-chan error, n *core.Nylon, desc string, fn func()) {
	t.Helper()
	done := make(chan struct{}, 1)
	n.Dispatch(func() error {
		fn()
		done <- struct{}{}
		return nil
	})
	select {
	case <-done:
	case err := <-errs:
		t.Fatalf("harness error while running %s: %v", desc, err)
	case <-time.After(5 * time.Second):
		t.Fatalf("main loop did not run %s", desc)
	}
}
