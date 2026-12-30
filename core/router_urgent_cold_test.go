//go:build router_test

package core

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestUrgentColdPeerGetsLatestHealthOnFirstFlush(t *testing.T) {
	vip := netip.MustParsePrefix("192.0.2.1/32")
	fx := newRbFixture(t, []netip.Prefix{vip}, 1, []netip.Prefix{vip}, 1)
	n, peer := fx.n, fx.neighs[0]
	endpoints := peer.Eps
	peer.Eps = nil
	io := n.GetNeighIO(peer.Id)
	for _, cost := range []uint32{state.INF, 0, state.INF, 5} {
		adv := n.RouterState.Advertised[vip]
		adv.MetricFn = func() uint32 { return cost }
		n.RouterState.Advertised[vip] = adv
		n.prefixTransition(vip, cost != state.INF)
		ComputeRoutes(n.RouterState, n)
		n.flushUrgent()
		require.False(t, n.prefixPending(vip), "cold peer must not block withdrawal")
		require.NoError(t, n.flushIO())
		require.NotNil(t, io.Updates[vip], "transition before link activation must survive")
		require.Equal(t, cost, io.Updates[vip].Metric)
	}
	peer.Eps = endpoints
	require.NoError(t, n.flushIO())
	require.NotContains(t, io.Updates, vip)
}
