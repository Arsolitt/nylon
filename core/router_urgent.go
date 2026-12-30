package core

import (
	"net/netip"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"google.golang.org/protobuf/proto"
)

const (
	urgentRounds       = 3
	urgentBundleBudget = 32
	urgentUpdateBudget = 512
)

// All fields belong to dispatch. Sender generations order snapshots of one
// neighbour's route slot, not routes from different neighbours or Babel FDs.
type urgentState struct {
	generation uint64
	closed     map[netip.Prefix]struct{}
	changes    map[netip.Prefix]urgentChange
	fences     map[netip.Prefix]withdrawalFence
}

type receivedGeneration struct {
	generation uint64
	expires    time.Time
}

type withdrawalFence struct {
	origin  state.NodeId
	through uint64
	expires time.Time
}

type urgentChange struct {
	withdrawn state.NodeId
	lost      bool // only the matching committed path loses its stickiness
	local     bool
}

func (n *Nylon) markUrgent(prefix netip.Prefix, change urgentChange) {
	if n.urgent.changes == nil {
		n.urgent.changes = make(map[netip.Prefix]urgentChange)
	}
	n.urgent.changes[prefix] = change
}

func (n *Nylon) prefixTransition(prefix netip.Prefix, healthy bool) {
	_, wasClosed := n.urgent.closed[prefix]
	if wasClosed == !healthy {
		return
	}
	if healthy {
		delete(n.urgent.closed, prefix)
		n.RouterState.SetSeqno(prefix, n.RouterState.GetSeqno(prefix)+1)
		n.markUrgent(prefix, urgentChange{local: true})
		return
	}
	if n.urgent.closed == nil {
		n.urgent.closed = make(map[netip.Prefix]struct{})
	}
	n.urgent.closed[prefix] = struct{}{}
	prev := n.RouterState.Routes[prefix]
	n.markUrgent(prefix, urgentChange{local: true, withdrawn: n.Id, lost: prev.Nh == n.Id && prev.Metric != state.INF})
}

func (n *Nylon) nextGeneration() uint64 {
	// Use the sender's clock only as a restart seed. Clock rollback cannot
	// regress a running sender; receive watermarks also have a bounded TTL.
	n.urgent.generation = max(n.urgent.generation+1, uint64(time.Now().UnixNano()))
	return n.urgent.generation
}

func (n *Nylon) routeUpdate(route state.PubRoute) *protocol.Ny_Update {
	prefix, _ := route.MarshalBinary()
	update := &protocol.Ny_Update{
		RouterId: string(route.NodeId), Prefix: prefix, Seqno: uint32(route.Seqno),
		Metric: route.Metric, Generation: n.nextGeneration(),
	}
	// Periodic refreshes also carry the fence in case every triggered copy
	// was lost. A new finite path to that origin supersedes the fence.
	if fence, ok := n.urgent.fences[route.Prefix]; ok {
		if route.NodeId == fence.origin && route.Metric != state.INF {
			delete(n.urgent.fences, route.Prefix)
		} else if route.Metric != state.INF || route.NodeId == fence.origin {
			update.WithdrawnRouterId = string(fence.origin)
			update.WithdrawnGeneration = fence.through
		}
	}
	return update
}

func (n *Nylon) acceptRouteUpdate(node state.NodeId, adv state.PubRoute, update *protocol.Ny_Update) bool {
	prefix := adv.Prefix
	io := n.GetNeighIO(node)
	last := io.received[prefix]
	if update.Generation == 0 {
		return last.generation == 0 // legacy peer; no withdrawal semantics
	}
	if update.Generation <= last.generation || update.WithdrawnGeneration >= update.Generation {
		return false
	}
	withdrawn := state.NodeId(update.WithdrawnRouterId)
	if withdrawn != "" {
		old, ok := n.RouterState.GetNeighbour(node).Routes[prefix]
		matches := last.generation <= update.WithdrawnGeneration && (!ok || old.NodeId == withdrawn)
		if adv.Metric == state.INF && (adv.NodeId != withdrawn || !matches && ok && old.Metric != state.INF) {
			return false
		}
		sel := n.RouterState.Routes[prefix]
		if matches && sel.Nh == node && sel.NodeId == withdrawn && sel.Metric != state.INF {
			n.markUrgent(prefix, urgentChange{withdrawn: withdrawn, lost: true})
		}
	}
	if io.received == nil {
		io.received = make(map[netip.Prefix]receivedGeneration)
	}
	io.received[prefix] = receivedGeneration{update.Generation, time.Now().Add(2 * n.RouteExpiryTime)}
	if update.Triggered && update.Metric != state.INF && !n.urgent.changes[prefix].lost {
		n.markUrgent(prefix, urgentChange{})
	}
	// A restarting origin has forgotten its seqno. Even if an incumbent
	// backup wins on cost, repair the origin's FD before it is needed.
	if node == adv.NodeId && !checkFeasibility(n.RouterState, adv) {
		n.RequestSeqno(node, adv.Source, n.RouterState.Sources[adv.Source].Seqno+1, n.SeqnoRequestHopCount)
	}
	return true
}

func (n *Nylon) queueUrgent(routes map[netip.Prefix]state.SelRoute, now time.Time) {
	for prefix, change := range n.urgent.changes {
		prev, had := n.RouterState.Routes[prefix]
		route, ok := routes[prefix]
		if !ok || (!change.local && !change.lost && had && prev.PubRoute == route.PubRoute) {
			continue
		}
		if change.withdrawn != "" {
			if n.urgent.fences == nil {
				n.urgent.fences = make(map[netip.Prefix]withdrawalFence)
			}
			n.urgent.fences[prefix] = withdrawalFence{change.withdrawn, n.nextGeneration(), now.Add(2 * n.RouteExpiryTime)}
		}
		if route.Metric != state.INF {
			updateFeasibility(n.RouterState, route.PubRoute)
		}
		update := n.routeUpdate(route.PubRoute)
		update.Triggered = true
		for _, neigh := range n.RouterState.Neighbours {
			io := n.GetNeighIO(neigh.Id)
			delete(io.Updates, prefix)
			for i := 1; i < urgentRounds; i++ {
				delete(io.urgent[i], prefix)
			}
			if io.urgent[0] == nil {
				io.urgent[0] = make(map[netip.Prefix]*protocol.Ny_Update)
			}
			io.urgent[0][prefix] = update
		}
	}
	clear(n.urgent.changes)
}

func (n *Nylon) gcUrgent(now time.Time) {
	for prefix, fence := range n.urgent.fences {
		if now.After(fence.expires) {
			delete(n.urgent.fences, prefix)
		}
	}
	for prefix := range n.urgent.closed {
		_, configured := n.RouterState.Advertised[prefix]
		_, retained := n.urgent.fences[prefix]
		if !configured && !retained {
			delete(n.urgent.closed, prefix)
		}
	}
	for _, io := range n.router.IO {
		for prefix, mark := range io.received {
			if now.After(mark.expires) {
				delete(io.received, prefix)
			}
		}
	}
}

func (n *Nylon) hasUrgent() bool {
	for _, io := range n.router.IO {
		for _, pending := range io.urgent {
			if len(pending) > 0 {
				return true
			}
		}
	}
	return false
}

func (n *Nylon) prefixPending(prefix netip.Prefix) bool {
	if _, ok := n.urgent.changes[prefix]; ok {
		return true
	}
	for _, io := range n.router.IO {
		if _, ok := io.urgent[0][prefix]; ok {
			return true
		}
	}
	return false
}

func (n *Nylon) urgentPeer(id state.NodeId) *device.Peer {
	neigh := n.RouterState.GetNeighbour(id)
	if neigh == nil || neigh.HsStale || n.Device == nil {
		return nil
	}
	best := neigh.BestEndpoint()
	if best == nil || !best.IsActive() {
		return nil
	}
	node := n.TryGetNode(id)
	if node == nil {
		return nil
	}
	return n.Device.LookupPeer(device.NoisePublicKey(node.PubKey))
}

func (n *Nylon) flushUrgent() {
	n.flushUrgentAt(time.Now())
}

func (n *Nylon) flushUrgentAt(now time.Time) {
	bundles, updates := urgentBundleBudget, urgentUpdateBudget
	// Initial submissions always take priority over redundant copies. A
	// successful local handoff is not an acknowledgement from the peer.
	for round := range urgentRounds {
		for id, io := range n.router.IO {
			pending := io.urgent[round]
			if len(pending) == 0 || now.Before(io.retryAt[round]) {
				continue
			}
			peer := n.urgentPeer(id)
			if peer == nil {
				// A first pong can activate a cold link without a full-table
				// push. Keep the latest snapshot on the ordinary send path,
				// without making an offline peer hold up maintenance.
				for _, queue := range io.urgent {
					for prefix, update := range queue {
						io.Updates[prefix] = update
					}
				}
				io.urgent = [urgentRounds]map[netip.Prefix]*protocol.Ny_Update{}
				continue
			}
			for len(pending) != 0 {
				if bundles == 0 || updates == 0 {
					return
				}
				bundle := &protocol.TransportBundle{}
				var keys []netip.Prefix
				size := 0
				for prefix, update := range pending {
					pkt := &protocol.Ny{Type: &protocol.Ny_RouteOp{RouteOp: update}}
					// Include the repeated field tag and length delimiter.
					length := proto.Size(pkt) + 4
					if size != 0 && size+length > n.SafeMTU {
						break
					}
					size += length
					keys = append(keys, prefix)
					bundle.Packets = append(bundle.Packets, pkt)
					if len(keys) == updates {
						break
					}
				}
				if err := n.SendNylonBundle(bundle, nil, peer); err != nil {
					return // retain the entire batch, including --wait state
				}
				bundles--
				updates -= len(keys)
				if round+1 < urgentRounds {
					if len(io.urgent[round+1]) == 0 {
						io.retryAt[round+1] = now.Add(time.Duration(round+1) * 100 * time.Millisecond)
					}
					if io.urgent[round+1] == nil {
						io.urgent[round+1] = make(map[netip.Prefix]*protocol.Ny_Update)
					}
					for _, prefix := range keys {
						io.urgent[round+1][prefix] = pending[prefix]
					}
				}
				for _, prefix := range keys {
					delete(pending, prefix)
				}
			}
		}
	}
}
