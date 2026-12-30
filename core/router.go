package core

import (
	"errors"
	"net/netip"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/gaissmai/bart"
	"go4.org/netipx"
	"google.golang.org/protobuf/proto"

	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

type RouteTableEntry struct {
	Nh        state.NodeId
	Peer      *device.Peer
	Blackhole bool
}

type ForwardingTables struct {
	// Forward contains the full routing table.
	Forward *bart.Table[RouteTableEntry]
	// Exit contains only routes to services hosted on this node.
	Exit *bart.Table[RouteTableEntry]
}

func (n *Nylon) GetNeighIO(neigh state.NodeId) *IOPending {
	nio, ok := n.router.IO[neigh]
	if !ok {
		nio = &IOPending{
			SeqnoReq:   make(map[state.Source]state.Pair[uint16, uint8]),
			SeqnoDedup: ttlcache.New[state.Source, uint16](ttlcache.WithTTL[state.Source, uint16](n.SeqnoDedupTTL), ttlcache.WithDisableTouchOnHit[state.Source, uint16]()),
			Acks:       make(map[netip.Prefix]struct{}),
			Updates:    make(map[netip.Prefix]*protocol.Ny_Update),
		}
		n.router.IO[neigh] = nio
	}
	n.router.IO[neigh] = nio
	return nio
}

func (n *Nylon) SendRouteUpdate(neigh state.NodeId, advRoute state.PubRoute) {
	if _, changing := n.urgent.changes[advRoute.Prefix]; changing {
		return // publish only the final selection, including its withdrawal fence
	}
	nio := n.GetNeighIO(neigh)
	update := n.routeUpdate(advRoute)
	for _, round := range nio.urgent {
		if _, ok := round[advRoute.Prefix]; ok {
			update.Triggered = true
			round[advRoute.Prefix] = update
			return
		}
	}
	nio.Updates[advRoute.Prefix] = update
}

func (n *Nylon) SendAckRetract(neigh state.NodeId, prefix netip.Prefix) {
	nio := n.GetNeighIO(neigh)
	nio.Acks[prefix] = struct{}{}
}

func (n *Nylon) BroadcastSendRouteUpdate(advRoute state.PubRoute) {
	for _, neigh := range n.RouterState.Neighbours {
		n.SendRouteUpdate(neigh.Id, advRoute)
	}
}

func (n *Nylon) RequestSeqno(neigh state.NodeId, src state.Source, seqno uint16, hopCnt uint8) {
	nio := n.GetNeighIO(neigh)
	old := nio.SeqnoDedup.Get(src)
	maxSeq := seqno
	if old != nil {
		if SeqnoGe(old.Value(), seqno) {
			return // we have already sent such a request before
		}
		maxSeq = old.Value()
		if SeqnoLt(maxSeq, seqno) {
			maxSeq = seqno
		}
	}
	nio.SeqnoDedup.Set(src, maxSeq, ttlcache.DefaultTTL)
	req, ok := nio.SeqnoReq[src]
	if !ok {
		req = state.Pair[uint16, uint8]{V1: seqno, V2: hopCnt}
	} else {
		// The pending request must carry the freshest seqno the dedup gate
		// accepted; keeping an older one would suppress the newer request.
		req.V1 = seqno
		if hopCnt > req.V2 {
			req.V2 = hopCnt
		}
	}
	nio.SeqnoReq[src] = req
}

func (n *Nylon) BroadcastRequestSeqno(src state.Source, seqno uint16, hopCnt uint8) {
	for _, neigh := range n.RouterState.Neighbours {
		n.RequestSeqno(neigh.Id, src, seqno, hopCnt)
	}
}

// RouterEvent records a routing event at a level based on its severity:
// inconsistent state, a neighbour without any usable endpoint, or a stale
// WireGuard handshake warn; a staleness demotion or recovery transition and a
// committed route switch are info; the route lifecycle and per-route
// bookkeeping stay at Debug.
func (n *Nylon) RouterEvent(event string, desc string, args ...any) {
	args = append([]any{"event", event}, args...)
	switch event {
	case log.EventInconsistentState, log.EventNoEndpointToNeigh, log.EventHandshakeStale, log.EventHandshakeStaleDemoted, log.EventHandshakeStaleRecovered:
		n.router.log.Warn(desc, args...)
	case log.EventRouteSwitched:
		n.router.log.Info(desc, args...)
	default:
		n.router.log.Debug(desc, args...)
	}
}

func (n *Nylon) UpdateNeighbour(neigh state.NodeId) {
	PushFullTable(n.RouterState, n, neigh)
}

// A computation edits a private snapshot, cloning lazily on the first change.
// Readers never see a partially applied set of exits and blackholes.
type forwardingBatch struct {
	*Nylon
	next *ForwardingTables
}

func (b *forwardingBatch) writable() *ForwardingTables {
	if b.next == nil {
		tables := b.router.Tables.Load()
		b.next = &ForwardingTables{Forward: tables.Forward.Clone(), Exit: tables.Exit.Clone()}
	}
	return b.next
}

func (b *forwardingBatch) publish() {
	if b.next != nil {
		b.router.Tables.Store(b.next)
	}
}

func (n *Nylon) TableInsertRoute(prefix netip.Prefix, route state.SelRoute) {
	b := forwardingBatch{Nylon: n}
	b.TableInsertRoute(prefix, route)
	b.publish()
}

func (b *forwardingBatch) TableInsertRoute(prefix netip.Prefix, route state.SelRoute) {
	nh := route.Nh
	n := b.Nylon
	tables := b.writable()
	nf, ne := tables.Forward, tables.Exit
	// A next hop can name a passive client that was removed from the config
	// while its route is still being installed. Such a node has no WireGuard
	// peer, so install a blackhole instead of panicking on the lookup.
	ncfg := n.TryGetNode(nh)
	if route.Metric == state.INF || ncfg == nil {
		nf.Insert(prefix, RouteTableEntry{
			Nh:        nh,
			Blackhole: true,
		})
		ne.Delete(prefix)
		return
	}
	peer := n.Device.LookupPeer(device.NoisePublicKey(ncfg.PubKey))
	nf.Insert(prefix, RouteTableEntry{
		Nh:   nh,
		Peer: peer,
	})
	if route.Nh == n.Id {
		ne.Insert(prefix, RouteTableEntry{
			Nh:   nh,
			Peer: peer,
		})
	} else {
		ne.Delete(prefix)
	}
}

func (n *Nylon) TableDeleteRoute(prefix netip.Prefix) {
	b := forwardingBatch{Nylon: n}
	b.TableDeleteRoute(prefix)
	b.publish()
}

func (b *forwardingBatch) TableDeleteRoute(prefix netip.Prefix) {
	tables := b.writable()
	tables.Forward.Delete(prefix)
	tables.Exit.Delete(prefix)
}

func (n *Nylon) rebindForwardingPeers() {
	if n.Device == nil {
		return
	}

	tables := n.router.Tables.Load()
	if tables == nil {
		return
	}

	peers := make(map[state.NodeId]*device.Peer)
	for _, node := range n.GetNodes() {
		peers[node.Id] = n.Device.LookupPeer(device.NoisePublicKey(node.PubKey))
	}

	forward, forwardChanged := rebindRouteTablePeers(tables.Forward, peers)
	exit, exitChanged := rebindRouteTablePeers(tables.Exit, peers)
	if forwardChanged || exitChanged {
		n.router.Tables.Store(&ForwardingTables{Forward: forward, Exit: exit})
	}
}

func rebindRouteTablePeers(table *bart.Table[RouteTableEntry], peers map[state.NodeId]*device.Peer) (*bart.Table[RouteTableEntry], bool) {
	next := table
	changed := false
	for prefix, entry := range table.All() {
		if entry.Blackhole {
			continue
		}
		peer := peers[entry.Nh]
		if entry.Peer == peer {
			continue
		}
		if !changed {
			next = table.Clone()
			changed = true
		}
		entry.Peer = peer
		next.Insert(prefix, entry)
	}
	return next, changed
}

type IOPending struct {
	// SeqnoReq values represent a pair of (seqno, hop count)
	SeqnoReq   map[state.Source]state.Pair[uint16, uint8]
	SeqnoDedup *ttlcache.Cache[state.Source, uint16]
	Acks       map[netip.Prefix]struct{}
	Updates    map[netip.Prefix]*protocol.Ny_Update
	received   map[netip.Prefix]receivedGeneration
	urgent     [urgentRounds]map[netip.Prefix]*protocol.Ny_Update
	retryAt    [urgentRounds]time.Time
}

func (n *Nylon) CleanupRouter() error {
	n.router.log = nil
	n.router.IO = nil
	return nil
}

func (n *Nylon) GcRouter() error {
	RunGC(n.RouterState, n)
	n.gcUrgent(time.Now())
	for id := range n.router.IO {
		if n.RouterState.GetNeighbour(id) == nil {
			delete(n.router.IO, id)
			continue
		}
	}
	for _, nio := range n.router.IO {
		nio.SeqnoDedup.DeleteExpired()
	}
	for prefix, last := range n.router.unknownPrefixWarns {
		if time.Since(last) >= n.UnknownPrefixWarnInterval {
			delete(n.router.unknownPrefixWarns, prefix)
		}
	}
	return nil
}

func (n *Nylon) InitRouter() error {
	n.router.log = n.Log.With("module", log.ScopeRouter)
	n.router.log.Debug("init router")
	n.router.IO = make(map[state.NodeId]*IOPending)
	n.router.Tables.Store(&ForwardingTables{
		Forward: new(bart.Table[RouteTableEntry]),
		Exit:    new(bart.Table[RouteTableEntry]),
	})
	n.RouterState = &state.RouterState{
		RouterTunables: &n.RouterTunables,
		Id:             n.Id,
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Neighbours:     make([]*state.Neighbour, 0),
		Advertised:     make(map[netip.Prefix]state.Advertisement),
	}
	n.router.log.Debug("schedule router tasks")

	n.RepeatTask(func() error {
		FullTableUpdate(n.RouterState, n)
		return nil
	}, n.RouteUpdateDelay)
	n.RepeatTask(func() error {
		SolveStarvation(n.RouterState, n)
		return nil
	}, n.StarvationDelay)

	n.RepeatTask(func() error {
		return n.flushIO()
	}, n.NeighbourIOFlushDelay)
	return nil
}

// ComputeSysRouteTable computes: computed = (prefixes - exact self-originated prefixes) - ((n.CentralCfg.ExcludeIPs - n.LocalCfg.UnexcludeIPs) U n.LocalCfg.ExcludeIPs)
//
// Prefixes selected with this node as the next hop are self-originated (zone
// aggregates, VIPs); they live as local aliases and are dropped by exact match
// only, so learned more-specifics inside them still install. Configured
// excludes keep address-range semantics.
func (n *Nylon) ComputeSysRouteTable() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0)
	for entry, v := range n.RouterState.Routes {
		if v.Nh == n.Id {
			continue // never install a mesh route to our own prefix
		}
		prefixes = append(prefixes, entry)
	}

	excludes := netipx.IPSetBuilder{}
	excludes.AddSet(state.MakeSet(n.CentralCfg.ExcludeIPs))
	excludes.RemoveSet(state.MakeSet(n.UnexcludeIPs))
	excludes.AddSet(state.MakeSet(n.LocalCfg.ExcludeIPs))

	final := netipx.IPSetBuilder{}
	final.AddSet(state.MakeSet(prefixes))
	excluded, err := excludes.IPSet()
	if err != nil {
		// fail open: install the unfiltered set rather than dropping routes
		n.router.log.Warn("computing ip set", "error", err)
	} else {
		final.RemoveSet(excluded)
	}
	computed, err := final.IPSet()
	if err != nil {
		n.router.log.Warn("computing ip set", "error", err)
		return prefixes
	}
	return computed.Prefixes()
}

func (n *Nylon) updatePassiveClient(prefix state.PrefixHealthWrapper, node state.NodeId, passiveHold bool) {
	// inserts an artificial route into the table

	hasPassiveHold := false
	old, ok := n.RouterState.Advertised[prefix.GetPrefix()]
	if ok && old.NodeId == node {
		hasPassiveHold = old.IsPassiveHold
	}

	if passiveHold && !hasPassiveHold {
		// the first time we enter passive hold, we should increment the seqno to prevent other nodes from switching away from the route
		// this reduces a lot of route flapping when the client wakes up, sends some traffic and then goes back to sleep
		n.RouterState.SetSeqno(prefix.GetPrefix(), n.RouterState.GetSeqno(prefix.GetPrefix())+1)
	}

	metric, ok := prefix.StaticMetric()
	if !ok {
		return
	}
	n.RouterState.Advertised[prefix.GetPrefix()] = state.Advertisement{
		NodeId:        node,
		Expiry:        time.Now().Add(n.ClientKeepaliveInterval),
		IsPassiveHold: passiveHold,
		MetricFn: func() uint32 {
			return metric
		},
		ExpiryFn: func() {
			// we didn't start the prefix monitoring
		},
	}
}

func (n *Nylon) hasRecentlyAdvertised(prefix netip.Prefix) bool {
	adv, ok := n.RouterState.Advertised[prefix]
	if !ok {
		return false
	}
	return time.Now().Before(adv.Expiry)
}

func (n *Nylon) checkNeigh(id state.NodeId) bool {
	for _, node := range n.RouterState.Neighbours {
		if node.Id == id {
			return true
		}
	}
	n.router.log.Warn("received packet from unknown neighbour", "from", id)
	return false
}

func (n *Nylon) checkPrefix(prefix netip.Prefix) bool {
	if n.knownPrefixes == nil {
		for _, p := range n.GetPrefixes() {
			if p == prefix {
				return true
			}
		}
	} else if _, known := n.knownPrefixes[prefix]; known {
		return true
	}
	// dynamic prefixes (design §4.6) exist only in the announcing node's
	// view; accept them when they fall inside a centrally-declared range
	for _, r := range n.DynamicPrefixRanges {
		if prefix.Bits() >= r.Bits() && r.Contains(prefix.Addr()) {
			return true
		}
	}
	// foreign gateways routinely re-advertise their zone-internal prefixes
	// (Babel full-table updates every RouteUpdateDelay); rejecting them is
	// expected, so warn at most once per interval per prefix
	if n.router.unknownPrefixWarns == nil {
		n.router.unknownPrefixWarns = make(map[netip.Prefix]time.Time)
	}
	if last, ok := n.router.unknownPrefixWarns[prefix]; !ok || time.Since(last) >= n.UnknownPrefixWarnInterval {
		n.router.unknownPrefixWarns[prefix] = time.Now()
		n.router.log.Warn("received packet for unknown prefix", "prefix", prefix)
	}
	return false
}

func (n *Nylon) checkNode(id state.NodeId) bool {
	ncfg := n.TryGetNode(id)
	if ncfg == nil {
		n.router.log.Warn("received packet from unknown node", "from", id)
	}
	return ncfg != nil
}

// packet handlers
func (n *Nylon) routerHandleRouteUpdate(node state.NodeId, update *protocol.Ny_Update) error {
	return n.routerHandleRouteUpdates(node, []*protocol.Ny_Update{update})
}

// routerHandleRouteUpdates applies a contiguous burst of route updates from one
// neighbour in order. ComputeRoutes runs once at the end of the burst unless a
// prefix repeats: a repeat flushes first so the intermediate recomputation still
// sees the first update, matching per-update handling.
func (n *Nylon) routerHandleRouteUpdates(node state.NodeId, updates []*protocol.Ny_Update) error {
	var applied map[netip.Prefix]struct{}
	flush := func() {
		if len(applied) == 0 {
			return
		}
		ComputeRoutes(n.RouterState, n)
		applied = nil
	}
	for _, update := range updates {
		prefix := netip.Prefix{}
		err := prefix.UnmarshalBinary(update.Prefix)
		if err != nil {
			n.router.log.Warn("received update with invalid prefix", "prefix", update.Prefix, "err", err)
			continue
		}
		if !n.checkNeigh(node) ||
			!n.checkPrefix(prefix) ||
			!n.checkNode(state.NodeId(update.RouterId)) {
			continue
		}
		if _, ok := applied[prefix]; ok {
			flush()
		}
		adv := state.PubRoute{
			Source: state.Source{NodeId: state.NodeId(update.RouterId), Prefix: prefix},
			FD:     state.FD{Seqno: uint16(update.Seqno), Metric: update.Metric},
		}
		if !n.acceptRouteUpdate(node, adv, update) {
			continue
		}
		if applied == nil {
			applied = make(map[netip.Prefix]struct{})
		}
		HandleNeighbourUpdate(n.RouterState, n, node, adv)
		applied[prefix] = struct{}{}
	}
	flush()
	if n.hasUrgent() {
		n.flushUrgent()
	}
	return nil
}

func (n *Nylon) routerHandleAckRetract(neigh state.NodeId, update *protocol.Ny_AckRetract) error {
	prefix := netip.Prefix{}
	err := prefix.UnmarshalBinary(update.Prefix)
	if err != nil {
		n.router.log.Warn("received ack retract with invalid prefix", "prefix", update.Prefix, "err", err)
		return nil
	}
	if !n.checkPrefix(prefix) ||
		!n.checkNeigh(neigh) {
		return nil
	}
	HandleAckRetract(n.RouterState, n, neigh, prefix)
	return nil
}

func (n *Nylon) routerHandleSeqnoRequest(neigh state.NodeId, pkt *protocol.Ny_SeqnoRequest) error {
	prefix := netip.Prefix{}
	err := prefix.UnmarshalBinary(pkt.Prefix)
	if err != nil {
		n.router.log.Warn("received seqno request with invalid prefix", "prefix", pkt.Prefix, "err", err)
		return nil
	}
	if !n.checkNeigh(neigh) ||
		!n.checkPrefix(prefix) ||
		!n.checkNode(state.NodeId(pkt.RouterId)) {
		return nil
	}
	HandleSeqnoRequest(n.RouterState, n, neigh, state.Source{
		NodeId: state.NodeId(pkt.RouterId),
		Prefix: prefix,
	}, uint16(pkt.Seqno), uint8(pkt.HopCount))
	return nil
}

func (n *Nylon) flushIO() error {
	for _, neigh := range n.RouterState.Neighbours {
		// TODO, investigate effect of packet loss on control messages
		best := neigh.BestEndpoint()
		nio := n.GetNeighIO(neigh.Id)
		if nio == nil {
			continue
		}
		if best != nil && best.IsActive() {
			ncfg := n.TryGetNode(neigh.Id)
			if ncfg == nil {
				continue
			}
			peer := n.Device.LookupPeer(device.NoisePublicKey(ncfg.PubKey))
			if peer == nil {
				// The device peer disappeared before this flush; drop the
				// neighbour's queued control messages instead of dereferencing
				// a nil peer in SendNylonBundle.
				continue
			}
			for {
				bundle := &protocol.TransportBundle{}
				tLength := 0
				var seqnoKeys []state.Source
				var updateKeys []netip.Prefix
				var ackKeys []netip.Prefix

				// we can coalesce messages, but we need to make sure we don't fragment our UDP packet
				// if a single proto message is somehow larger than SafeMTU, we still send it, but it will get fragmented

				for seqR := range nio.SeqnoReq {
					prefixBytes, _ := seqR.MarshalBinary()
					req := &protocol.Ny{Type: &protocol.Ny_SeqnoRequestOp{
						SeqnoRequestOp: &protocol.Ny_SeqnoRequest{
							RouterId: string(seqR.NodeId),
							Prefix:   prefixBytes,
							Seqno:    uint32(nio.SeqnoReq[seqR].V1),
							HopCount: uint32(nio.SeqnoReq[seqR].V2),
						},
					}}
					// Include the repeated field tag and length prefix.
					size := proto.Size(req) + 4
					if tLength != 0 && tLength+size > n.SafeMTU {
						goto send
					}
					seqnoKeys = append(seqnoKeys, seqR)
					bundle.Packets = append(bundle.Packets, req)
					tLength += size
				}

				for id, update := range nio.Updates {
					req := &protocol.Ny{Type: &protocol.Ny_RouteOp{
						RouteOp: update,
					}}
					// Include the repeated field tag and length prefix.
					size := proto.Size(req) + 4
					if tLength != 0 && tLength+size > n.SafeMTU {
						goto send
					}
					updateKeys = append(updateKeys, id)
					bundle.Packets = append(bundle.Packets, req)
					tLength += size
				}

				for prefix := range nio.Acks {
					prefixBytes, _ := prefix.MarshalBinary()
					req := &protocol.Ny{Type: &protocol.Ny_AckRetractOp{
						AckRetractOp: &protocol.Ny_AckRetract{
							Prefix: prefixBytes,
						},
					}}
					// Include the repeated field tag and length prefix.
					size := proto.Size(req) + 4
					if tLength != 0 && tLength+size > n.SafeMTU {
						goto send
					}
					ackKeys = append(ackKeys, prefix)
					bundle.Packets = append(bundle.Packets, req)
					tLength += size
				}

				if tLength == 0 {
					break
				}
			send:
				err := n.SendNylonBundle(bundle, nil, peer)
				if err != nil {
					if errors.Is(err, errMessageBufferBudgetExhausted) {
						// The next scheduled flush retries the pending entries.
						return nil
					}
					return err
				}
				for _, seqR := range seqnoKeys {
					delete(nio.SeqnoReq, seqR)
				}
				for _, id := range updateKeys {
					delete(nio.Updates, id)
				}
				for _, prefix := range ackKeys {
					delete(nio.Acks, prefix)
				}
			}
		}
	}
	return nil
}
