package core

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReconcileAdvertisedPrefixesStartsChangedPrefixHealth(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00::53/128")
	oldPrefix := state.PrefixHealthWrapper{
		PrefixHealth: &state.StaticPrefixHealth{Prefix: prefix},
	}
	n := testNylonWithPrefixes(oldPrefix)
	n.RouterState.Advertised[prefix] = state.Advertisement{
		NodeId:   n.Id,
		Expiry:   maxConfigTime,
		MetricFn: func() uint32 { return 0 },
	}

	delay := time.Millisecond
	next := testCentralConfig(n.Id, state.PrefixHealthWrapper{
		PrefixHealth: &state.HTTPPrefixHealth{
			Prefix: prefix,
			URL:    "http://127.0.0.1:1/healthz",
			Delay:  &delay,
		},
	})

	n.reconcileAdvertisedPrefixes(&next)
	t.Cleanup(n.prefixHealth[prefix].monitor.Stop)

	assert.Equal(t, state.INF, n.RouterState.Advertised[prefix].MetricFn())
}

func TestReconcileAdvertisedPrefixesStartsChangedPingPrefixHealth(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00::54/128")
	oldPrefix := state.PrefixHealthWrapper{
		PrefixHealth: &state.StaticPrefixHealth{Prefix: prefix},
	}
	n := testNylonWithPrefixes(oldPrefix)
	n.RouterState.Advertised[prefix] = state.Advertisement{
		NodeId:   n.Id,
		Expiry:   maxConfigTime,
		MetricFn: func() uint32 { return 0 },
	}

	delay := 100 * time.Millisecond
	next := testCentralConfig(n.Id, state.PrefixHealthWrapper{
		PrefixHealth: &state.PingPrefixHealth{
			Prefix: prefix,
			Addr:   netip.MustParseAddr("127.0.0.1"),
			Delay:  &delay,
		},
	})

	n.reconcileAdvertisedPrefixes(&next)
	t.Cleanup(n.prefixHealth[prefix].monitor.Stop)

	assert.Equal(t, state.INF, n.RouterState.Advertised[prefix].MetricFn())
}

func TestReconcileAdvertisedPrefixesReusesUnchangedMonitor(t *testing.T) {
	prefix := netip.MustParsePrefix("fd00::53/128")
	delay := time.Millisecond
	current := state.PrefixHealthWrapper{
		PrefixHealth: &state.HTTPPrefixHealth{
			Prefix: prefix,
			URL:    "http://127.0.0.1:1/healthz",
			Delay:  &delay,
		},
	}
	n := testNylonWithPrefixes(current)
	monitor := current.NewMonitor(n.Log, &n.RouterTunables, n.DNSResolver)
	t.Cleanup(monitor.Stop)
	n.prefixHealth = map[netip.Prefix]*advertisedPrefixHealth{
		prefix: {
			config:  current,
			monitor: monitor,
		},
	}
	n.RouterState.Advertised[prefix] = state.Advertisement{
		NodeId:   n.Id,
		Expiry:   maxConfigTime,
		MetricFn: monitor.GetMetric,
		ExpiryFn: monitor.Stop,
	}

	next := testCentralConfig(n.Id, state.PrefixHealthWrapper{
		PrefixHealth: &state.HTTPPrefixHealth{
			Prefix: prefix,
			URL:    "http://127.0.0.1:1/healthz",
			Delay:  &delay,
		},
	})

	n.reconcileAdvertisedPrefixes(&next)

	assert.Equal(t, monitor, n.prefixHealth[prefix].monitor)
	assert.Equal(t, state.INF, n.RouterState.Advertised[prefix].MetricFn())
}

func TestRebindForwardingPeersUpdatesUnchangedNextHop(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.0/24")
	nextHop := state.NodeId("next")
	oldPeer := new(device.Peer)
	newPeer := new(device.Peer)
	forward := new(bart.Table[RouteTableEntry])
	forward.Insert(prefix, RouteTableEntry{Nh: nextHop, Peer: oldPeer})

	rebound, changed := rebindRouteTablePeers(forward, map[state.NodeId]*device.Peer{
		nextHop: newPeer,
	})

	assert.True(t, changed)
	forwardEntry, ok := rebound.Lookup(prefix.Addr())
	if assert.True(t, ok) {
		assert.Same(t, newPeer, forwardEntry.Peer)
		assert.Equal(t, nextHop, forwardEntry.Nh)
	}
	oldEntry, ok := forward.Lookup(prefix.Addr())
	if assert.True(t, ok) {
		assert.Same(t, oldPeer, oldEntry.Peer, "published forwarding snapshots must remain immutable")
	}
}

func TestRebindForwardingPeersReusesUnchangedTable(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.0/24")
	nextHop := state.NodeId("next")
	peer := new(device.Peer)
	forward := new(bart.Table[RouteTableEntry])
	forward.Insert(prefix, RouteTableEntry{Nh: nextHop, Peer: peer})

	rebound, changed := rebindRouteTablePeers(forward, map[state.NodeId]*device.Peer{
		nextHop: peer,
	})

	assert.False(t, changed)
	assert.Same(t, forward, rebound)
}

func TestHandleNylonPacketDropsUnknownRetiredPeer(t *testing.T) {
	n := &Nylon{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	peerMap := make(map[state.NyPublicKey]state.NodeId)
	n.PeerMap.Store(&peerMap)

	assert.NotPanics(t, func() {
		n.handleNylonPacket(nil, nil, new(device.Peer))
	})
}

// testNodeKey is a deterministic non-zero node key; central validation rejects
// zero public keys, and the local key must match the router entry.
var testNodeKey = state.NyPrivateKey{1}

func testNylonWithPrefixes(prefixes ...state.PrefixHealthWrapper) *Nylon {
	id := state.NodeId("node")
	tunables := state.DefaultRouterTunables()
	return &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: testCentralConfig(id, prefixes...),
			LocalCfg: state.LocalCfg{
				Id:  id,
				Key: testNodeKey,
			},
		},
		RouterState: &state.RouterState{
			RouterTunables: &tunables,
			Id:             id,
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Advertised:     make(map[netip.Prefix]state.Advertisement),
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func testCentralConfig(id state.NodeId, prefixes ...state.PrefixHealthWrapper) state.CentralCfg {
	return state.CentralCfg{
		Routers: []state.RouterCfg{
			{
				NodeCfg: state.NodeCfg{
					Id:       id,
					PubKey:   testNodeKey.Pubkey(),
					Prefixes: prefixes,
				},
			},
		},
	}
}

const matrixPeerId = state.NodeId("peer")

func matrixCentralConfig(id state.NodeId, peerEndpoints []string) state.CentralCfg {
	return state.CentralCfg{
		Routers: []state.RouterCfg{
			{
				NodeCfg: state.NodeCfg{
					Id:     id,
					PubKey: testNodeKey.Pubkey(),
				},
			},
			{
				NodeCfg: state.NodeCfg{
					Id:     matrixPeerId,
					PubKey: state.NyPrivateKey{64}.Pubkey(),
				},
				Endpoints: peerEndpoints,
			},
		},
		Graph: []string{"node, peer"},
	}
}

// matrixNylon builds a Nylon that listens on ports and peers with one router.
func matrixNylon(ports state.PortSpec, peerEndpoints ...string) *Nylon {
	id := state.NodeId("node")
	tunables := state.DefaultRouterTunables()
	return &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: matrixCentralConfig(id, peerEndpoints),
			LocalCfg: state.LocalCfg{
				Id:   id,
				Key:  testNodeKey,
				Port: ports,
			},
		},
		RouterState: &state.RouterState{
			RouterTunables: &tunables,
			Id:             id,
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Advertised:     make(map[netip.Prefix]state.Advertisement),
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func matrixNeighbour(t *testing.T, n *Nylon) *state.Neighbour {
	t.Helper()
	for _, neigh := range n.RouterState.Neighbours {
		if neigh.Id == matrixPeerId {
			return neigh
		}
	}
	t.Fatalf("neighbour %s missing", matrixPeerId)
	return nil
}

func matrixLinkKeys(neigh *state.Neighbour) []state.LinkKey {
	keys := make([]state.LinkKey, 0, len(neigh.Eps))
	for _, ep := range neigh.Eps {
		keys = append(keys, ep.AsNylonEndpoint().LinkKey())
	}
	return keys
}

func matrixLinkIndex(neigh *state.Neighbour) map[state.LinkKey]state.Endpoint {
	index := make(map[state.LinkKey]state.Endpoint, len(neigh.Eps))
	for _, ep := range neigh.Eps {
		index[ep.AsNylonEndpoint().LinkKey()] = ep
	}
	return index
}

func matrixExpectedLinks(addresses []string, ports ...uint16) []state.LinkKey {
	keys := make([]state.LinkKey, 0, len(addresses)*len(ports))
	for _, address := range addresses {
		for _, port := range ports {
			keys = append(keys, state.LinkKey{Address: address, LocalPort: port})
		}
	}
	return keys
}

func TestMatrixReconcileCreatesLinkPerAddressPortPair(t *testing.T) {
	n := matrixNylon(state.PortSpec{57175, 24400, 24401}, "203.0.113.7:45300-45302", "198.51.100.1")
	require.NoError(t, n.reconcileRouterState(&n.CentralCfg))

	neigh := matrixNeighbour(t, n)
	assert.Equal(t, matrixExpectedLinks([]string{
		"203.0.113.7:45300",
		"203.0.113.7:45301",
		"203.0.113.7:45302",
		"198.51.100.1",
	}, 0, 24400, 24401), matrixLinkKeys(neigh))
}

func TestMatrixSinglePortNodeKeepsOnePrimaryLinkPerAddress(t *testing.T) {
	for name, ports := range map[string]state.PortSpec{
		"single port": {57175},
		"no port":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			n := matrixNylon(ports, "203.0.113.7:45300-45301", "198.51.100.1")
			require.NoError(t, n.reconcileRouterState(&n.CentralCfg))

			neigh := matrixNeighbour(t, n)
			assert.Equal(t, matrixExpectedLinks([]string{
				"203.0.113.7:45300",
				"203.0.113.7:45301",
				"198.51.100.1",
			}, 0), matrixLinkKeys(neigh))
		})
	}
}

func TestMatrixReconcileKeepsLinkIdentity(t *testing.T) {
	n := matrixNylon(state.PortSpec{57175, 24400}, "203.0.113.7:45300-45301")
	require.NoError(t, n.reconcileRouterState(&n.CentralCfg))
	neigh := matrixNeighbour(t, n)
	before := append([]state.Endpoint(nil), neigh.Eps...)

	require.NoError(t, n.reconcileRouterState(&n.CentralCfg))
	after := matrixNeighbour(t, n).Eps
	require.Len(t, after, len(before))
	for i := range before {
		assert.Same(t, before[i], after[i])
	}
}

func TestMatrixApplyShrinksRangeAndKeepsRemoteLinks(t *testing.T) {
	n := matrixNylon(state.PortSpec{57175, 24400}, "203.0.113.7:45300-45302")
	require.NoError(t, n.reconcileRouterState(&n.CentralCfg))
	neigh := matrixNeighbour(t, n)
	remote := state.NewEndpoint("192.0.2.9:45300", true, nil, &n.RouterTunables)
	neigh.Eps = append(neigh.Eps, remote)
	before := matrixLinkIndex(neigh)

	next := matrixCentralConfig(n.Id, []string{"203.0.113.7:45300-45301"})
	result, err := n.ApplyCentralConfig(&next)
	require.NoError(t, err)
	require.Equal(t, ApplyApplied, result)

	neigh = matrixNeighbour(t, n)
	keys := matrixLinkKeys(neigh)
	kept := matrixExpectedLinks([]string{"203.0.113.7:45300", "203.0.113.7:45301"}, 0, 24400)
	for _, key := range kept {
		assert.Contains(t, keys, key)
	}
	for _, key := range matrixExpectedLinks([]string{"203.0.113.7:45302"}, 0, 24400) {
		assert.NotContains(t, keys, key)
	}
	assert.Contains(t, keys, remote.LinkKey())

	after := matrixLinkIndex(neigh)
	for _, key := range kept {
		assert.Same(t, before[key], after[key])
	}
	assert.Same(t, remote, after[remote.LinkKey()])
}

func TestMatrixApplyRejectsCandidateSpaceAboveLimit(t *testing.T) {
	n := matrixNylon(state.PortSpec{57175, 24400, 24401}, "203.0.113.7:45300")
	require.NoError(t, n.reconcileRouterState(&n.CentralCfg))
	neigh := matrixNeighbour(t, n)
	before := append([]state.Endpoint(nil), neigh.Eps...)

	maxCandidates := 4
	n.Tunables = &state.TunablesOverrides{MaxLinkCandidates: &maxCandidates}

	next := matrixCentralConfig(n.Id, []string{"203.0.113.7:45300-45301"})
	result, err := n.ApplyCentralConfig(&next)
	assert.Equal(t, ApplyRejected, result)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "6 link candidates")
	assert.Contains(t, err.Error(), "max_link_candidates = 4")

	after := matrixNeighbour(t, n).Eps
	require.Len(t, after, len(before))
	for i := range before {
		assert.Same(t, before[i], after[i])
	}
}
