//go:build router_test

package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func dispatchUpdate(t *testing.T, fx *rbFixture, from int, update *protocol.Ny_Update) {
	t.Helper()
	fx.n.handleNylonPacket(rbMarshalBundle(t, []*protocol.Ny{rbRoutePacket(update)}), nil, fx.peers[from])
	select {
	case apply := <-fx.n.DispatchChannel:
		require.NoError(t, apply())
	default:
		t.Fatal("route update not dispatched")
	}
}

func TestUrgentTriangleChoosesDirectBackupBelowSwitchFloor(t *testing.T) {
	vip := netip.MustParsePrefix("10.13.2.1/32")
	m1, m2 := rbNeighbourID(0), rbNeighbourID(1)
	for _, reverse := range []bool{false, true} {
		fx := newRbFixture(t, []netip.Prefix{vip}, 2, nil, 1)
		n := fx.n
		n.RouteSwitchHold = time.Hour
		if reverse {
			fx.neighs[0], fx.neighs[1] = fx.neighs[1], fx.neighs[0]
		}
		old := rbUpdate(t, vip, m1, 65535, 0)
		old.Generation = 10
		dispatchUpdate(t, fx, 0, old)
		dispatchUpdate(t, fx, 1, rbUpdate(t, vip, m2, 8, 0))
		require.Equal(t, m1, n.RouterState.Routes[vip].Nh)
		prior := n.router.Tables.Load()
		// The transit path through m1 costs just 200us more than direct m2.
		replacement := rbUpdate(t, vip, m2, 8, 2200)
		replacement.Generation, replacement.WithdrawnGeneration = 12, 11
		replacement.WithdrawnRouterId = string(m1)
		replacement.Triggered = true
		dispatchUpdate(t, fx, 0, replacement)
		route := n.RouterState.Routes[vip]
		require.Equal(t, m2, route.Nh)
		require.Equal(t, m2, route.NodeId)
		before, ok := prior.Forward.Lookup(vip.Addr())
		require.True(t, ok)
		require.Equal(t, m1, before.Nh)
		after, ok := n.router.Tables.Load().Forward.Lookup(vip.Addr())
		require.True(t, ok)
		require.Equal(t, m2, after.Nh)
		// A downstream relay must see both the substitute and the withdrawn identity.
		forwarded := n.GetNeighIO(m2).urgent[1][vip]
		require.NotNil(t, forwarded)
		require.Equal(t, string(m1), forwarded.WithdrawnRouterId)
		require.Equal(t, string(m2), forwarded.RouterId)
		require.Less(t, forwarded.WithdrawnGeneration, forwarded.Generation)
		dispatchUpdate(t, fx, 0, old)
		dispatchUpdate(t, fx, 0, replacement)
		require.Equal(t, m2, n.RouterState.GetNeighbour(m1).Routes[vip].NodeId)
		recovered := rbUpdate(t, vip, m1, 0, 0)
		recovered.Generation, recovered.Triggered = 13, true
		dispatchUpdate(t, fx, 0, recovered)
		dispatchUpdate(t, fx, 0, replacement)
		require.Equal(t, m1, n.RouterState.GetNeighbour(m1).Routes[vip].NodeId)
		require.Equal(t, m2, n.RouterState.Routes[vip].Nh, "recovery is not forced failback")
	}
}

func TestUrgentWithdrawalBlackholesOnlyMatchingPath(t *testing.T) {
	vip := netip.MustParsePrefix("10.13.2.1/32")
	cover := netip.MustParsePrefix("10.13.2.0/24")
	fx := newRbFixture(t, []netip.Prefix{vip, cover}, 2, nil, 1)
	n := fx.n
	n.RouteSwitchHold = time.Hour
	m1, m2 := rbNeighbourID(0), rbNeighbourID(1)
	dispatchUpdate(t, fx, 1, rbUpdate(t, cover, m2, 9, 0))
	initial := rbUpdate(t, vip, rbOriginID, 24, 0)
	initial.Generation = 7
	dispatchUpdate(t, fx, 0, initial)
	src := n.RouterState.Routes[vip].Source
	fd := n.RouterState.Sources[src]
	withdraw := rbUpdate(t, vip, rbOriginID, 24, state.INF)
	withdraw.Generation, withdraw.WithdrawnGeneration, withdraw.WithdrawnRouterId = 9, 8, string(rbOriginID)
	dispatchUpdate(t, fx, 1, withdraw)
	require.Equal(t, m1, n.RouterState.Routes[vip].Nh)
	require.NotEqual(t, state.INF, n.RouterState.Routes[vip].Metric)
	ordinary := rbUpdate(t, vip, rbOriginID, 24, state.INF)
	ordinary.Generation = 8
	dispatchUpdate(t, fx, 0, ordinary)
	require.NotEqual(t, state.INF, n.RouterState.Routes[vip].Metric, "ordinary INF still has grace")
	dispatchUpdate(t, fx, 0, withdraw)
	dispatchUpdate(t, fx, 0, initial)
	dispatchUpdate(t, fx, 0, withdraw)
	require.Equal(t, state.INF, n.RouterState.Routes[vip].Metric)
	entry, ok := n.router.Tables.Load().Forward.Lookup(vip.Addr())
	require.True(t, ok)
	require.True(t, entry.Blackhole, "must not fall through to covering route")
	require.Equal(t, fd, n.RouterState.Sources[src])
	// GC of the neighbour route must not remove the anti-replay watermark.
	neigh := n.RouterState.GetNeighbour(m1)
	route := neigh.Routes[vip]
	route.ExpireAt = time.Now().Add(-time.Hour)
	neigh.Routes[vip] = route
	require.NoError(t, n.GcRouter())
	dispatchUpdate(t, fx, 0, initial)
	require.NotContains(t, neigh.Routes, vip)
	require.Equal(t, state.INF, n.RouterState.Routes[vip].Metric)
	// A different origin subsequently installed in the very same slot is independent.
	other := rbUpdate(t, vip, m2, 4, 0)
	other.Generation = 11
	dispatchUpdate(t, fx, 0, other)
	dispatchUpdate(t, fx, 0, withdraw)
	require.Equal(t, m2, n.RouterState.Routes[vip].NodeId)
	require.NotEqual(t, state.INF, n.RouterState.Routes[vip].Metric)
}

func TestUrgentWithdrawalNeverSelectsUnfeasibleReplacement(t *testing.T) {
	vip := netip.MustParsePrefix("10.13.2.1/32")
	fx := newRbFixture(t, []netip.Prefix{vip}, 1, nil, 1)
	n := fx.n
	n.RouteSwitchHold = time.Hour
	m1 := rbNeighbourID(0)
	dispatchUpdate(t, fx, 0, rbUpdate(t, vip, m1, 1, 0))
	src := state.Source{NodeId: rbOriginID, Prefix: vip}
	fd := state.FD{Seqno: 10, Metric: 100}
	n.RouterState.Sources[src] = fd
	bad := rbUpdate(t, vip, rbOriginID, 10, 100)
	bad.Generation, bad.WithdrawnGeneration, bad.WithdrawnRouterId = 3, 2, string(m1)
	dispatchUpdate(t, fx, 0, bad)
	require.Equal(t, state.INF, n.RouterState.Routes[vip].Metric)
	require.Equal(t, fd, n.RouterState.Sources[src])
}

func TestUrgentRestartRepairsFDWithoutForcedFailback(t *testing.T) {
	vip := netip.MustParsePrefix("10.13.2.1/32")
	fx := newRbFixture(t, []netip.Prefix{vip}, 2, nil, 1)
	n := fx.n
	m1, m2 := rbNeighbourID(0), rbNeighbourID(1)
	n.RouteSwitchHold = time.Hour
	dispatchUpdate(t, fx, 1, rbUpdate(t, vip, m2, 2, 0))
	src := state.Source{NodeId: m1, Prefix: vip}
	n.RouterState.Sources[src] = state.FD{Seqno: 31, Metric: 2000}
	restart := rbUpdate(t, vip, m1, 0, 5000)
	restart.Generation = 100
	dispatchUpdate(t, fx, 0, restart)
	require.Equal(t, uint16(32), n.GetNeighIO(m1).SeqnoReq[src].V1)
	require.Equal(t, uint16(31), n.RouterState.Sources[src].Seqno)
	fresh := rbUpdate(t, vip, m1, 32, 5000)
	fresh.Generation = 101
	dispatchUpdate(t, fx, 0, fresh)
	require.Equal(t, m2, n.RouterState.Routes[vip].Nh)
	require.True(t, checkFeasibility(n.RouterState, n.RouterState.GetNeighbour(m1).Routes[vip].PubRoute))
}

func TestUrgentMassWithdrawalIsBoundedAndPublishesOneCompleteSnapshot(t *testing.T) {
	prefixes := make([]netip.Prefix, urgentUpdateBudget+1)
	for i := range prefixes {
		prefixes[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 7, byte(i >> 8), byte(i)}), 32)
	}
	fx := newRbFixture(t, prefixes, 2, prefixes, 1)
	n := fx.n
	ComputeRoutes(n.RouterState, n)
	before := n.router.Tables.Load()
	for _, p := range prefixes {
		delete(n.RouterState.Advertised, p)
		n.prefixTransition(p, false)
	}
	ComputeRoutes(n.RouterState, n)
	after := n.router.Tables.Load()
	for _, p := range prefixes {
		old, ok := before.Exit.Lookup(p.Addr())
		require.True(t, ok)
		require.Equal(t, rbSelfID, old.Nh)
		_, ok = after.Exit.Lookup(p.Addr())
		require.False(t, ok)
		drop, ok := after.Forward.Lookup(p.Addr())
		require.True(t, ok)
		require.True(t, drop.Blackhole)
	}
	// A stale peer does not block maintenance on the connected one.
	fx.neighs[1].HsStale = true
	n.flushUrgent()
	active := n.GetNeighIO(rbNeighbourID(0))
	require.NotEmpty(t, active.urgent[0])
	require.NotEmpty(t, active.urgent[1])
	for range len(prefixes) {
		if len(active.urgent[0]) == 0 {
			break
		}
		n.flushUrgent()
	}
	for _, p := range prefixes {
		require.False(t, n.prefixPending(p))
	}
	require.Empty(t, n.GetNeighIO(rbNeighbourID(1)).urgent[0])
}

func TestUrgentLocalSubmissionRetriesAndRecovery(t *testing.T) {
	vip := netip.MustParsePrefix("10.13.2.1/32")
	fx := newRbFixture(t, []netip.Prefix{vip}, 1, []netip.Prefix{vip}, 1)
	n := fx.n
	// Consume EventUp before the device can asynchronously start the peer.
	// Start only the peer so TC stages each copy without a live transport.
	tun := tuntest.NewChannelTUN().TUN()
	<-tun.Events()
	dev := device.NewDeviceWithOptions(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "urgent: "), device.DeviceOptions{MessageBufferBudget: 1})
	t.Cleanup(dev.Close)
	peer, err := dev.NewPeer(device.NoisePublicKey(rbNeighbourKey(0).Pubkey()))
	require.NoError(t, err)
	peer.Start()
	n.Device = dev
	submitAndDrop := func(at time.Time) {
		t.Helper()
		n.flushUrgentAt(at)
		require.NotZero(t, dev.MessageBufferStats().InFlight, "expected a staged copy")
		peer.FlushStagedPackets()
		require.Zero(t, dev.MessageBufferStats().InFlight)
	}
	m2 := rbNeighbourID(0)
	n.RouterState.SetSeqno(vip, 65535)
	n.prefixTransition(vip, true)
	ComputeRoutes(n.RouterState, n)
	require.False(t, n.hasUrgent())
	dispatchUpdate(t, fx, 0, rbUpdate(t, vip, m2, 4, 0))
	adv := n.RouterState.Advertised[vip]
	adv.MetricFn = func() uint32 { return state.INF }
	n.RouterState.Advertised[vip] = adv
	n.prefixTransition(vip, false)
	ComputeRoutes(n.RouterState, n)
	require.Equal(t, m2, n.RouterState.Routes[vip].Nh)
	io := n.GetNeighIO(m2)
	require.NotContains(t, io.Updates, vip)
	first := io.urgent[0][vip]
	require.NotNil(t, first)
	require.Equal(t, string(rbSelfID), first.WithdrawnRouterId)
	require.Equal(t, string(m2), first.RouterId)
	held := dev.GetMessageBuffer()
	require.NotNil(t, held)
	now := time.Now()
	n.flushUrgentAt(now)
	require.True(t, n.prefixPending(vip), "buffer exhaustion is not local handoff")
	dev.PutMessageBuffer(held)
	submitAndDrop(now)
	require.False(t, n.prefixPending(vip))
	require.True(t, n.hasUrgent())
	// The retry must carry the same fence even after a full-table refresh.
	FullTableUpdate(n.RouterState, n)
	submitAndDrop(now.Add(time.Second))
	retry := io.urgent[2][vip]
	require.NotNil(t, retry)
	require.Equal(t, first.WithdrawnGeneration, retry.WithdrawnGeneration)
	require.Equal(t, first.RouterId, retry.RouterId)
	adv.MetricFn = nil
	n.RouterState.Advertised[vip] = adv
	n.prefixTransition(vip, true)
	n.prefixTransition(vip, true)
	ComputeRoutes(n.RouterState, n)
	require.Equal(t, uint16(0), n.RouterState.Routes[vip].Seqno)
	require.Equal(t, rbSelfID, n.RouterState.Routes[vip].NodeId)
	require.NotContains(t, io.urgent[2], vip)
	recovery := io.urgent[0][vip]
	require.NotNil(t, recovery)
	require.Empty(t, recovery.WithdrawnRouterId)
	require.Greater(t, recovery.Generation, retry.Generation)
	for i := range 3 {
		submitAndDrop(now.Add(time.Duration(i+2) * time.Second))
	}
	require.False(t, n.hasUrgent())
}
