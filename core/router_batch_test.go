//go:build router_test

package core

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/jellydator/ttlcache/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

const (
	rbSelfID   = state.NodeId("batch-self")
	rbOriginID = state.NodeId("batch-origin")
)

var (
	rbSelfKey   = state.NyPrivateKey{201}
	rbOriginKey = state.NyPrivateKey{202}
)

func rbNeighbourID(i int) state.NodeId {
	return state.NodeId(fmt.Sprintf("batch-neigh-%02d", i))
}

func rbNeighbourKey(i int) state.NyPrivateKey {
	key := state.NyPrivateKey{203}
	key[1] = byte(i + 1)
	return key
}

func rbPrefixWrappers(prefixes []netip.Prefix) []state.PrefixHealthWrapper {
	out := make([]state.PrefixHealthWrapper, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = state.PrefixHealthWrapper{
			PrefixHealth: &state.StaticPrefixHealth{Prefix: prefix},
		}
	}
	return out
}

func rbPrefixBytes(t *testing.T, prefix netip.Prefix) []byte {
	t.Helper()
	b, err := prefix.MarshalBinary()
	require.NoError(t, err)
	return b
}

func rbUpdate(t *testing.T, prefix netip.Prefix, routerID state.NodeId, seqno uint16, metric uint32) *protocol.Ny_Update {
	t.Helper()
	return &protocol.Ny_Update{
		RouterId: string(routerID),
		Prefix:   rbPrefixBytes(t, prefix),
		Seqno:    uint32(seqno),
		Metric:   metric,
	}
}

func rbRoutePacket(update *protocol.Ny_Update) *protocol.Ny {
	return &protocol.Ny{Type: &protocol.Ny_RouteOp{RouteOp: update}}
}

func rbMarshalBundle(t *testing.T, packets []*protocol.Ny) []byte {
	t.Helper()
	data, err := proto.Marshal(&protocol.TransportBundle{Packets: packets})
	require.NoError(t, err)
	return data
}

type rbFixture struct {
	n        *Nylon
	prefixes []netip.Prefix
	neighs   []*state.Neighbour
	peers    []*device.Peer
}

// newRbFixture builds a Nylon router fixture with real endpoints, peers and
// forwarding tables. Each neighbour gets one active endpoint with a distinct
// deterministic RTT plus one cold endpoint that never wins selection.
func newRbFixture(t *testing.T, prefixes []netip.Prefix, neighbourCount int, advertised []netip.Prefix, dispatchCap int) *rbFixture {
	t.Helper()
	tunables := state.DefaultRouterTunables()
	tunables.LinkDeadThreshold = time.Hour
	tunables.RouteSwitchHold = 0

	routers := []state.RouterCfg{
		{NodeCfg: state.NodeCfg{
			Id:       rbSelfID,
			PubKey:   rbSelfKey.Pubkey(),
			Prefixes: rbPrefixWrappers(advertised),
		}},
		{NodeCfg: state.NodeCfg{
			Id:       rbOriginID,
			PubKey:   rbOriginKey.Pubkey(),
			Prefixes: rbPrefixWrappers(prefixes),
		}},
	}
	for i := range neighbourCount {
		routers = append(routers, state.RouterCfg{NodeCfg: state.NodeCfg{
			Id:     rbNeighbourID(i),
			PubKey: rbNeighbourKey(i).Pubkey(),
		}})
	}

	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, "router-batch-test: "),
	)
	t.Cleanup(dev.Close)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{Routers: routers},
			LocalCfg:   state.LocalCfg{Id: rbSelfID, Key: rbSelfKey},
		},
		RouterState: &state.RouterState{
			Id:         rbSelfID,
			SelfSeqno:  make(map[netip.Prefix]uint16),
			Routes:     make(map[netip.Prefix]state.SelRoute),
			Sources:    make(map[state.Source]state.FD),
			Advertised: make(map[netip.Prefix]state.Advertisement),
		},
		EndpointResolver: state.NewEndpointResolver(nil),
		Device:           dev,
		DispatchChannel:  make(chan func() error, dispatchCap),
		Log:              logger,
		PingBuf: ttlcache.New[uint64, EpPing](
			ttlcache.WithDisableTouchOnHit[uint64, EpPing](),
		),
	}
	n.RouterState.RouterTunables = &n.RouterTunables
	n.router.log = logger.With("module", "router")
	n.router.IO = make(map[state.NodeId]*IOPending)
	n.router.Tables.Store(&ForwardingTables{
		Forward: new(bart.Table[RouteTableEntry]),
		Exit:    new(bart.Table[RouteTableEntry]),
	})
	for _, prefix := range advertised {
		n.RouterState.Advertised[prefix] = state.Advertisement{
			NodeId: rbSelfID,
			Expiry: time.Now().Add(time.Hour),
		}
	}

	peerMap := make(map[state.NyPublicKey]state.NodeId, neighbourCount+2)
	peerMap[rbSelfKey.Pubkey()] = rbSelfID
	peerMap[rbOriginKey.Pubkey()] = rbOriginID

	peers := make([]*device.Peer, neighbourCount)
	neighbours := make([]*state.Neighbour, neighbourCount)
	pings := []time.Duration{2 * time.Millisecond, 4 * time.Millisecond, 6 * time.Millisecond}
	for i := range neighbourCount {
		id := rbNeighbourID(i)
		key := rbNeighbourKey(i)
		peer, err := dev.NewPeer(device.NoisePublicKey(key.Pubkey()))
		require.NoError(t, err)
		peers[i] = peer
		peerMap[key.Pubkey()] = id

		neigh := &state.Neighbour{
			Id:     id,
			Routes: make(map[netip.Prefix]state.NeighRoute),
		}
		addr := netip.AddrPortFrom(
			netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i)),
			25000,
		)
		active := state.NewEndpoint(addr.String(), false, nil, &n.RouterTunables)
		active.Renew()
		ping := pings[i%len(pings)]
		for range n.MinimumConfidenceWindow {
			active.UpdatePing(ping)
		}
		active.Renew()
		cold := state.NewEndpoint(
			netip.AddrPortFrom(addr.Addr(), 25001).String(),
			false,
			nil,
			&n.RouterTunables,
		)
		neigh.Eps = []state.Endpoint{active, cold}
		neighbours[i] = neigh
	}
	n.RouterState.Neighbours = neighbours
	n.PeerMap.Store(&peerMap)

	return &rbFixture{
		n:        n,
		prefixes: prefixes,
		neighs:   neighbours,
		peers:    peers,
	}
}

type rbRouteView struct {
	Nh          state.NodeId
	Source      state.Source
	Seqno       uint16
	Metric      uint32
	RetractedBy []state.NodeId
}

func rbRoutesView(rs *state.RouterState) map[netip.Prefix]rbRouteView {
	out := make(map[netip.Prefix]rbRouteView, len(rs.Routes))
	for prefix, route := range rs.Routes {
		var retractedBy []state.NodeId
		if len(route.RetractedBy) > 0 {
			retractedBy = slices.Clone(route.RetractedBy)
		}
		out[prefix] = rbRouteView{
			Nh:          route.Nh,
			Source:      route.Source,
			Seqno:       route.Seqno,
			Metric:      route.Metric,
			RetractedBy: retractedBy,
		}
	}
	return out
}

func rbSourcesView(rs *state.RouterState) map[state.Source]state.FD {
	out := make(map[state.Source]state.FD, len(rs.Sources))
	for src, fd := range rs.Sources {
		out[src] = fd
	}
	return out
}

func rbSwitchCountsView(rs *state.RouterState) map[netip.Prefix]uint64 {
	out := make(map[netip.Prefix]uint64, len(rs.RouteSwitchCounts))
	for prefix, count := range rs.RouteSwitchCounts {
		out[prefix] = count
	}
	return out
}

func rbApplySequential(t *testing.T, fx *rbFixture, node state.NodeId, updates []*protocol.Ny_Update) {
	t.Helper()
	for _, update := range updates {
		prefix := netip.Prefix{}
		require.NoError(t, prefix.UnmarshalBinary(update.Prefix))
		HandleNeighbourUpdate(fx.n.RouterState, fx.n, node, state.PubRoute{
			Source: state.Source{
				NodeId: state.NodeId(update.RouterId),
				Prefix: prefix,
			},
			FD: state.FD{
				Seqno:  uint16(update.Seqno),
				Metric: update.Metric,
			},
		})
		ComputeRoutes(fx.n.RouterState, fx.n)
	}
}

func TestRouteUpdateBatchMatchesPerUpdate(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.60.0.0/16")}
	for i := range 20 {
		prefixes = append(prefixes, netip.MustParsePrefix(fmt.Sprintf("10.60.%d.0/24", i)))
	}
	dupPrefix := netip.MustParsePrefix("10.61.1.0/24")
	retractPrefix := netip.MustParsePrefix("10.61.2.0/24")
	prefixes = append(prefixes, dupPrefix, retractPrefix)

	sequential := newRbFixture(t, prefixes, 3, nil, 8)
	batched := newRbFixture(t, prefixes, 3, nil, 8)

	const neighbourCount = 3
	batches := make([][]*protocol.Ny_Update, neighbourCount)

	n0 := rbNeighbourID(0)
	n1 := rbNeighbourID(1)

	for j, prefix := range prefixes[:len(prefixes)-2] {
		batches[0] = append(batches[0], rbUpdate(t, prefix, rbOriginID, 1, 50000+uint32(j)*1000))
		if j%2 == 0 {
			batches[1] = append(batches[1], rbUpdate(t, prefix, rbOriginID, 1, 5000+uint32(j)*100))
		}
		if j%3 == 0 {
			seqno := uint16(1)
			if j%5 == 0 {
				seqno = 2
			}
			batches[2] = append(batches[2], rbUpdate(t, prefix, rbOriginID, seqno, 100000+uint32(j)*1000))
		}
	}

	// A retraction pair in one batch: the finite update must be recomputed
	// before the retraction is handled so the route becomes a held INF entry.
	batches[0] = append(batches[0],
		rbUpdate(t, retractPrefix, rbOriginID, 1, 15000),
		rbUpdate(t, retractPrefix, rbOriginID, 1, state.INF),
	)

	// Duplicate prefix in one batch: the first update becomes selected and
	// raises the source feasibility distance, so the second (higher metric,
	// same seqno) must be ignored exactly as in per-update handling.
	batches[1] = append(batches[1],
		rbUpdate(t, dupPrefix, rbOriginID, 1, 10000),
		rbUpdate(t, dupPrefix, rbOriginID, 1, 50000),
	)

	for i := range neighbourCount {
		node := rbNeighbourID(i)
		rbApplySequential(t, sequential, node, batches[i])
		require.NoError(t, batched.n.routerHandleRouteUpdates(node, batches[i]))
	}

	ackPacket := &protocol.Ny_AckRetract{Prefix: rbPrefixBytes(t, retractPrefix)}
	require.NoError(t, sequential.n.routerHandleAckRetract(n0, ackPacket))
	require.NoError(t, batched.n.routerHandleAckRetract(n0, ackPacket))

	// Sanity checks that the scenario exercised selection, retraction and the
	// duplicate-prefix feasibility gate.
	require.NotEmpty(t, sequential.n.RouterState.Sources)
	require.NotEmpty(t, sequential.n.RouterState.RouteSwitchCounts)
	require.Len(t, sequential.n.RouterState.Routes, len(prefixes))

	dupRoute, ok := sequential.n.RouterState.Routes[dupPrefix]
	require.True(t, ok)
	require.NotEqual(t, state.INF, dupRoute.Metric)
	require.Equal(t, uint32(10000), sequential.n.RouterState.GetNeighbour(n1).Routes[dupPrefix].Metric)

	retractRoute, ok := sequential.n.RouterState.Routes[retractPrefix]
	require.True(t, ok)
	require.Equal(t, state.INF, retractRoute.Metric)
	require.Equal(t, []state.NodeId{n0}, retractRoute.RetractedBy)

	require.Equal(t, rbRoutesView(sequential.n.RouterState), rbRoutesView(batched.n.RouterState))
	require.Equal(t, rbSourcesView(sequential.n.RouterState), rbSourcesView(batched.n.RouterState))
	require.Equal(t, rbSwitchCountsView(sequential.n.RouterState), rbSwitchCountsView(batched.n.RouterState))

	// The single-update entry point must keep matching per-update handling.
	single := newRbFixture(t, []netip.Prefix{dupPrefix, retractPrefix}, 3, nil, 8)
	require.NoError(t, single.n.routerHandleRouteUpdate(n0, rbUpdate(t, dupPrefix, rbOriginID, 1, 10000)))
	require.NoError(t, single.n.routerHandleRouteUpdate(n0, rbUpdate(t, retractPrefix, rbOriginID, 1, 15000)))
	ref := newRbFixture(t, []netip.Prefix{dupPrefix, retractPrefix}, 3, nil, 8)
	rbApplySequential(t, ref, n0, []*protocol.Ny_Update{
		rbUpdate(t, dupPrefix, rbOriginID, 1, 10000),
		rbUpdate(t, retractPrefix, rbOriginID, 1, 15000),
	})
	require.Equal(t, rbRoutesView(ref.n.RouterState), rbRoutesView(single.n.RouterState))
	require.Equal(t, rbSourcesView(ref.n.RouterState), rbSourcesView(single.n.RouterState))
	require.Equal(t, rbSwitchCountsView(ref.n.RouterState), rbSwitchCountsView(single.n.RouterState))
}

func TestRouteUpdateBatchDispatchSingleClosure(t *testing.T) {
	prefixes := make([]netip.Prefix, 0, 47)
	prefixes = append(prefixes, netip.MustParsePrefix("10.200.0.0/16"))
	for i := range 46 {
		prefixes = append(prefixes, netip.MustParsePrefix(fmt.Sprintf("10.200.%d.0/24", i)))
	}

	fx := newRbFixture(t, prefixes, 2, nil, 16)
	node := rbNeighbourID(0)
	packets := make([]*protocol.Ny, 0, len(prefixes))
	for i, prefix := range prefixes {
		update := rbUpdate(t, prefix, rbOriginID, 2, 10000+uint32(i)*100)
		packets = append(packets, rbRoutePacket(update))
	}

	fx.n.handleNylonPacket(rbMarshalBundle(t, packets), nil, fx.peers[0])
	require.Len(t, fx.n.DispatchChannel, 1, "a contiguous route burst must coalesce into one dispatch closure")
	require.Empty(t, fx.n.RouterState.Routes, "routes are applied when the dispatch closure runs")

	fun := <-fx.n.DispatchChannel
	require.NoError(t, fun())
	require.Empty(t, fx.n.DispatchChannel)

	// Convergence is immediate once the single dispatch closure drains: no
	// follow-up closure or timer is required to install the route table.
	require.Len(t, fx.n.RouterState.Routes, len(prefixes))
	for _, prefix := range prefixes {
		route, ok := fx.n.RouterState.Routes[prefix]
		require.True(t, ok, "missing route for %s", prefix)
		require.Equal(t, node, route.Nh)
		require.Equal(t, rbOriginID, route.NodeId)
		require.Equal(t, prefix, route.Prefix)
		require.Equal(t, uint16(2), route.Seqno)
		require.NotEqual(t, state.INF, route.Metric)
		_, ok = fx.n.RouterState.GetNeighbour(node).Routes[prefix]
		require.True(t, ok, "missing neighbour route for %s", prefix)
	}
}

func TestRouteUpdateBatchDispatchMixedFIFO(t *testing.T) {
	pAdv := netip.MustParsePrefix("10.70.0.1/32")
	p0 := netip.MustParsePrefix("10.70.1.0/24")
	p1 := netip.MustParsePrefix("10.70.2.0/24")
	p2 := netip.MustParsePrefix("10.70.3.0/24")
	p3 := netip.MustParsePrefix("10.70.4.0/24")
	p5 := netip.MustParsePrefix("10.70.5.0/24")
	pA := netip.MustParsePrefix("10.70.6.0/24")
	prefixes := []netip.Prefix{pAdv, p0, p1, p2, p3, p5, pA}

	fx := newRbFixture(t, prefixes, 2, []netip.Prefix{pAdv}, 16)
	node0 := rbNeighbourID(0)

	// Pre-stage pA as a held retraction from node0 with two connected
	// neighbours, so node0's retraction ACK is observable as RetractedBy.
	require.NoError(t, fx.n.routerHandleRouteUpdates(node0, []*protocol.Ny_Update{
		rbUpdate(t, pA, rbOriginID, 1, 10000),
		rbUpdate(t, pA, rbOriginID, 1, state.INF),
	}))
	preRoute, ok := fx.n.RouterState.Routes[pA]
	require.True(t, ok)
	require.Equal(t, state.INF, preRoute.Metric)
	require.Empty(t, preRoute.RetractedBy)
	advRoute, ok := fx.n.RouterState.Routes[pAdv]
	require.True(t, ok)
	require.Equal(t, uint16(0), advRoute.Seqno)

	packets := []*protocol.Ny{
		rbRoutePacket(rbUpdate(t, p0, rbOriginID, 3, 11000)),
		rbRoutePacket(rbUpdate(t, p1, rbOriginID, 3, 12000)),
		{Type: &protocol.Ny_AckRetractOp{AckRetractOp: &protocol.Ny_AckRetract{
			Prefix: rbPrefixBytes(t, pA),
		}}},
		rbRoutePacket(rbUpdate(t, p2, rbOriginID, 3, 13000)),
		rbRoutePacket(rbUpdate(t, p3, rbOriginID, 3, 14000)),
		{Type: &protocol.Ny_SeqnoRequestOp{SeqnoRequestOp: &protocol.Ny_SeqnoRequest{
			RouterId: string(rbSelfID),
			Prefix:   rbPrefixBytes(t, pAdv),
			Seqno:    7,
			HopCount: 64,
		}}},
		rbRoutePacket(rbUpdate(t, p5, rbOriginID, 3, 15000)),
	}

	fx.n.handleNylonPacket(rbMarshalBundle(t, packets), nil, fx.peers[0])
	require.Len(t, fx.n.DispatchChannel, 5, "route batches and interleaved control ops must keep FIFO order")

	hasRoute := func(prefix netip.Prefix) bool {
		_, ok := fx.n.RouterState.Routes[prefix]
		return ok
	}

	runNext := func() {
		fun := <-fx.n.DispatchChannel
		require.NoError(t, fun())
	}

	require.False(t, hasRoute(p0))
	require.False(t, hasRoute(p1))

	// 1: [p0, p1] route batch flushed before the retraction ACK.
	runNext()
	require.True(t, hasRoute(p0))
	require.True(t, hasRoute(p1))
	require.False(t, hasRoute(p2))
	require.False(t, hasRoute(p3))
	require.False(t, hasRoute(p5))
	preRoute, ok = fx.n.RouterState.Routes[pA]
	require.True(t, ok)
	require.Empty(t, preRoute.RetractedBy)
	require.Equal(t, uint16(0), fx.n.RouterState.Routes[pAdv].Seqno)

	// 2: retraction ACK for pA.
	runNext()
	ackRoute, ok := fx.n.RouterState.Routes[pA]
	require.True(t, ok)
	require.Equal(t, []state.NodeId{node0}, ackRoute.RetractedBy)
	require.False(t, hasRoute(p2))
	require.False(t, hasRoute(p3))
	require.False(t, hasRoute(p5))
	require.Equal(t, uint16(0), fx.n.RouterState.Routes[pAdv].Seqno)

	// 3: [p2, p3] route batch flushed before the seqno request.
	runNext()
	require.True(t, hasRoute(p2))
	require.True(t, hasRoute(p3))
	require.False(t, hasRoute(p5))
	require.Equal(t, uint16(0), fx.n.RouterState.Routes[pAdv].Seqno)

	// 4: seqno request for our own advertised prefix bumps its seqno.
	runNext()
	require.Equal(t, uint16(7), fx.n.RouterState.Routes[pAdv].Seqno)
	require.False(t, hasRoute(p5))

	// 5: trailing route batch at end of bundle.
	runNext()
	require.True(t, hasRoute(p5))
	require.Empty(t, fx.n.DispatchChannel)
}
