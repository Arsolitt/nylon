//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

const (
	// mpScale shortens every probe timing by this factor so a scenario runs in
	// seconds instead of minutes.
	mpScale    = 5
	mpLatency  = 5 * time.Millisecond
	mpPoll     = 5 * time.Millisecond
	mpMarker   = byte(77)
	mpGapSlack = 50 * time.Millisecond
)

var errMPLinkMissing = errors.New("link not found")

func TestMultiPortMeshUsesEveryPortPair(t *testing.T) {
	defer goleak.VerifyNone(t)

	m := mpNewMesh(t, state.PortSpec{25565, 25566}, state.PortSpec{25565, 25567})
	errs := m.vh.Start()
	defer m.vh.Stop()
	defer mpWatchErrors(t, errs)()

	a := mpNylon(m.vh, "a")
	b := mpNylon(m.vh, "b")

	require.True(t, mpWaitFor(t, 20*time.Second, 25*time.Millisecond, func() bool {
		return mpActiveCount(a, "b") == 4 && mpActiveCount(b, "a") == 4
	}), "the mesh did not bring every port pair up")

	mpRequirePortMatrix(t, mpStatus(t, a), "b", m.a.ports, m.b.ports)
	mpRequirePortMatrix(t, mpStatus(t, b), "a", m.b.ports, m.a.ports)

	delivered := mpCountMarkers(m.vh, "b", "10.0.0.1", "10.0.0.2")
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, 0, 10, 20*time.Second),
		"markers from a were not delivered over the multi-port mesh")
}

func TestMultiPortBlockedPairIsLeftWithinDeadThreshold(t *testing.T) {
	defer goleak.VerifyNone(t)

	m := mpNewMesh(t, state.PortSpec{25565, 25566}, state.PortSpec{25565, 25567})
	errs := m.vh.Start()
	defer m.vh.Stop()
	defer mpWatchErrors(t, errs)()

	a := mpNylon(m.vh, "a")
	b := mpNylon(m.vh, "b")

	require.True(t, mpWaitFor(t, 20*time.Second, 25*time.Millisecond, func() bool {
		return mpActiveCount(a, "b") == 4 && mpActiveCount(b, "a") == 4
	}), "the mesh did not bring every port pair up")

	delivered := mpCountMarkers(m.vh, "b", "10.0.0.1", "10.0.0.2")
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, 0, 5, 20*time.Second),
		"baseline markers were not delivered")

	head := mpHeadEndpoint(t, a, "b")
	key := mpLinkKey{address: head.addr.String(), localPort: head.localPort}
	require.True(t, mpLinkActive(a, "b", key), "the pair in use was not active before blocking")
	mpSetPairLoss(t, m.vh, m.a, key, 1)

	// The behavioural bound is LinkDeadThreshold + ProbeDelay, measured from the
	// last renewal before the block. Observation is granular: quarantine lands
	// on the next probe tick (ProbeDelay/8) and the deadline is unobservable
	// until the next 10 ms poll, so two probe ticks are allowed on top.
	deadline := m.tun.LinkDeadThreshold + m.tun.ProbeDelay + 2*(m.tun.ProbeDelay/8)
	require.True(t, mpWaitFor(t, deadline, 10*time.Millisecond, func() bool {
		return !mpEndpointListed(a, "b", key)
	}), "the blocked pair stayed in a's endpoint list for longer than %v", deadline)

	base := delivered.value()
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, base, 10, 10*time.Second),
		"markers stopped after the pair in use was blocked")
}

func TestQuarantinedPairReceivesNoPacketAndIsRetried(t *testing.T) {
	defer goleak.VerifyNone(t)

	m := mpNewMesh(t, state.PortSpec{25565, 25566}, state.PortSpec{25565, 25567})
	errs := m.vh.Start()
	defer m.vh.Stop()
	defer mpWatchErrors(t, errs)()

	a := mpNylon(m.vh, "a")
	b := mpNylon(m.vh, "b")

	require.True(t, mpWaitFor(t, 20*time.Second, 25*time.Millisecond, func() bool {
		return mpActiveCount(a, "b") == 4 && mpActiveCount(b, "a") == 4
	}), "the mesh did not bring every port pair up")

	head := mpHeadEndpoint(t, a, "b")
	key := mpLinkKey{address: head.addr.String(), localPort: head.localPort}
	backKey := mpReverseKey(m.a, m.b, key)
	out, back := mpPairLinks(t, m.vh, m.a, key)
	mpSetPairLoss(t, m.vh, m.a, key, 1)

	aTrace, bTrace := mpTracePair(t, a, b, "b", "a", key, backKey, out, back, m.tun, 3)
	require.Positive(t, aTrace.flatFor, "a side observed no flat window")
	require.Positive(t, bTrace.flatFor, "b side observed no flat window")
	require.GreaterOrEqual(t, len(aTrace.gaps), 3, "a side produced %d retry gaps", len(aTrace.gaps))
	require.GreaterOrEqual(t, len(bTrace.gaps), 3, "b side produced %d retry gaps", len(bTrace.gaps))
}

func TestRediscoveryAfterBlockedSetChanges(t *testing.T) {
	defer goleak.VerifyNone(t)

	m := mpNewMesh(t, state.PortSpec{25565, 25566}, state.PortSpec{25565, 25567})
	mpSetAllLoss(m.vh, 1)

	firstKey := mpLinkKey{address: m.b.addrs[0], localPort: 0}
	secondKey := mpLinkKey{address: m.b.addrs[1], localPort: m.a.ports[1]}
	firstOut, firstBack := mpPairLinks(t, m.vh, m.a, firstKey)
	secondOut, secondBack := mpPairLinks(t, m.vh, m.a, secondKey)
	firstOut.SetPacketLoss(0)
	firstBack.SetPacketLoss(0)

	errs := m.vh.Start()
	defer m.vh.Stop()
	defer mpWatchErrors(t, errs)()

	a := mpNylon(m.vh, "a")
	b := mpNylon(m.vh, "b")

	require.True(t, mpWaitFor(t, 20*time.Second, 25*time.Millisecond, func() bool {
		return mpActiveCount(a, "b") == 1 && mpActiveCount(b, "a") == 1 && mpLinkActive(a, "b", firstKey)
	}), "the single open pair did not come up alone")

	delivered := mpCountMarkers(m.vh, "b", "10.0.0.1", "10.0.0.2")
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, 0, 5, 20*time.Second),
		"baseline markers were not delivered")

	firstOut.SetPacketLoss(1)
	firstBack.SetPacketLoss(1)
	secondOut.SetPacketLoss(0)
	secondBack.SetPacketLoss(0)

	bound := m.tun.LinkDeadThreshold + 2*m.tun.ProbeDelay + 2*m.tun.RouteUpdateDelay
	require.True(t, mpWaitFor(t, bound, 10*time.Millisecond, func() bool {
		return mpLinkActive(a, "b", secondKey) && mpLinkQuarantined(a, "b", firstKey)
	}), "the new pair did not take over within %v", bound)

	require.True(t, mpWaitFor(t, 5*time.Second, 10*time.Millisecond, func() bool {
		eps, err := mpSnapshotEndpoints(a, "b")
		return err == nil && len(eps) == 1 && eps[0].addr.String() == secondKey.address && eps[0].localPort == secondKey.localPort
	}), "a's endpoint list did not move to the new pair")

	base := delivered.value()
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, base, 10, bound),
		"markers did not follow the newly opened pair within %v", bound)

	quarantined := mpFindLink(t, a, "b", firstKey)
	require.True(t, quarantined.quarantined, "the blocked pair was not quarantined before reopening")
	firstOut.SetPacketLoss(0)
	firstBack.SetPacketLoss(0)

	recoverBound := max(time.Until(quarantined.retryAt), 0) + m.tun.ProbeDelay + 500*time.Millisecond
	require.True(t, mpWaitFor(t, recoverBound, 10*time.Millisecond, func() bool {
		return mpLinkActive(a, "b", firstKey)
	}), "the reopened pair was not active within its next retry (bound %v)", recoverBound)

	require.True(t, mpWaitFor(t, 2*m.tun.ProbeDelay+500*time.Millisecond, 10*time.Millisecond, func() bool {
		return mpEndpointListed(a, "b", firstKey)
	}), "the reopened pair did not return to a's endpoint list")
}

func TestSinglePortNodeWithSeveralEndpointsQuarantines(t *testing.T) {
	defer goleak.VerifyNone(t)

	m := mpNewMesh(t, state.PortSpec{25565}, state.PortSpec{25565, 25567})
	errs := m.vh.Start()
	defer m.vh.Stop()
	defer mpWatchErrors(t, errs)()

	a := mpNylon(m.vh, "a")
	b := mpNylon(m.vh, "b")

	require.True(t, mpWaitFor(t, 20*time.Second, 25*time.Millisecond, func() bool {
		return mpActiveCount(a, "b") == 2 && mpActiveCount(b, "a") == 2
	}), "the single-port node did not bring both endpoint pairs up")

	links, err := mpSnapshotLinks(a, "b")
	require.NoError(t, err)
	addresses := make(map[string]struct{}, len(links))
	for _, link := range links {
		if link.active {
			addresses[link.address] = struct{}{}
		}
	}
	require.Equal(t, map[string]struct{}{m.b.addrs[0]: {}, m.b.addrs[1]: {}}, addresses,
		"the single-port node should hold an active link for both endpoint ports of b")

	delivered := mpCountMarkers(m.vh, "b", "10.0.0.1", "10.0.0.2")
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, 0, 5, 20*time.Second),
		"baseline markers were not delivered")

	head := mpHeadEndpoint(t, a, "b")
	key := mpLinkKey{address: head.addr.String(), localPort: head.localPort}
	other := mpLinkKey{address: m.b.addrs[0], localPort: 0}
	if other == key {
		other = mpLinkKey{address: m.b.addrs[1], localPort: 0}
	}
	backKey := mpReverseKey(m.a, m.b, key)
	out, back := mpPairLinks(t, m.vh, m.a, key)
	mpSetPairLoss(t, m.vh, m.a, key, 1)

	// The behavioural bound is LinkDeadThreshold + ProbeDelay, measured from the
	// last renewal before the block. Observation is granular: quarantine lands
	// on the next probe tick (ProbeDelay/8) and the deadline is unobservable
	// until the next 10 ms poll, so two probe ticks are allowed on top.
	deadline := m.tun.LinkDeadThreshold + m.tun.ProbeDelay + 2*(m.tun.ProbeDelay/8)
	require.True(t, mpWaitFor(t, deadline, 10*time.Millisecond, func() bool {
		return !mpEndpointListed(a, "b", key)
	}), "the blocked pair stayed in a's endpoint list for longer than %v", deadline)

	aTrace, bTrace := mpTracePair(t, a, b, "b", "a", key, backKey, out, back, m.tun, 2)
	require.GreaterOrEqual(t, len(aTrace.gaps), 2, "a side produced %d retry gaps", len(aTrace.gaps))
	require.GreaterOrEqual(t, len(bTrace.gaps), 2, "b side produced %d retry gaps", len(bTrace.gaps))

	require.True(t, mpWaitFor(t, 2*time.Second, 10*time.Millisecond, func() bool {
		eps, err := mpSnapshotEndpoints(a, "b")
		return err == nil && len(eps) == 1 && eps[0].addr.String() == other.address && eps[0].localPort == other.localPort
	}), "a's endpoint list did not fall back to the other pair")

	base := delivered.value()
	require.True(t, mpWaitMarkers(t, m.vh, "a", "10.0.0.1", "10.0.0.2", delivered, base, 10, 10*time.Second),
		"markers were not delivered over the remaining pair")
}

type mpNode struct {
	id    state.NodeId
	ip    netip.Addr
	ports state.PortSpec
	addrs []string
}

type mpMesh struct {
	vh  *VirtualHarness
	tun *state.RouterTunables
	a   mpNode
	b   mpNode
}

type mpLinkKey struct {
	address   string
	localPort uint16
}

type mpLinkState struct {
	mpLinkKey
	active      bool
	quarantined bool
	retryAt     time.Time
}

type mpPeerEndpoint struct {
	addr      netip.AddrPort
	localPort uint16
}

type mpTrace struct {
	quarantineAt time.Time
	retryAt      time.Time
	flatFor      time.Duration
	firstRetry   time.Duration
	gaps         []time.Duration
}

func mpTunables() state.RouterTunables {
	tun := state.DefaultRouterTunables()
	tun.ProbeDelay /= mpScale
	tun.ProbeRecoveryDelay /= mpScale
	tun.ProbeDiscoveryDelay /= mpScale
	tun.LinkDeadThreshold /= mpScale
	tun.ProbeTimeout /= mpScale
	tun.LinkQuarantineMaxDelay = 6 * tun.ProbeRecoveryDelay
	tun.RouteUpdateDelay = 500 * time.Millisecond
	tun.GcDelay = 200 * time.Millisecond
	tun.HandshakeStaleDemote = 0
	return tun
}

func mpNewMesh(t *testing.T, aPorts, bPorts state.PortSpec) *mpMesh {
	t.Helper()
	tun := mpTunables()
	vh := &VirtualHarness{Tunables: &tun}
	a := mpNewNode(vh, "a", netip.MustParseAddr("192.168.20.1"), "10.0.0.1/32", aPorts)
	b := mpNewNode(vh, "b", netip.MustParseAddr("192.168.20.2"), "10.0.0.2/32", bPorts)
	vh.Central.Graph = []string{"a, b"}
	vh.Endpoints = make(map[string]state.NodeId, len(a.addrs)+len(b.addrs))
	for _, addr := range a.addrs {
		vh.Endpoints[addr] = a.id
	}
	for _, addr := range b.addrs {
		vh.Endpoints[addr] = b.id
	}
	for _, from := range a.addrs {
		for _, to := range b.addrs {
			vh.AddLink(from, to).WithLatency(mpLatency, 0)
			vh.AddLink(to, from).WithLatency(mpLatency, 0)
		}
	}
	return &mpMesh{vh: vh, tun: vh.Tunables, a: a, b: b}
}

func mpNewNode(vh *VirtualHarness, id state.NodeId, ip netip.Addr, prefix string, ports state.PortSpec) mpNode {
	vh.NewNodePorts(id, prefix, ports)
	addrs := make([]string, 0, ports.Len())
	for _, port := range ports.Ports() {
		addrs = append(addrs, netip.AddrPortFrom(ip, port).String())
	}
	return mpNode{id: id, ip: ip, ports: ports, addrs: addrs}
}

func mpNylon(vh *VirtualHarness, id state.NodeId) *core.Nylon {
	return vh.Nylons[vh.IndexOf(id)].Load()
}

func mpWatchErrors(t *testing.T, errs chan error) func() {
	t.Helper()
	done := make(chan struct{})
	go func() {
		select {
		case err := <-errs:
			if err != nil {
				t.Error(err)
			}
		case <-done:
		}
	}()
	return func() { close(done) }
}

func mpWaitFor(t *testing.T, timeout, interval time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return cond()
		}
		time.Sleep(interval)
	}
}

func mpDispatch[T any](n *core.Nylon, fun func() (T, error)) (T, error) {
	var zero T
	deadline := time.Now().Add(5 * time.Second)
	for {
		future := core.NewDispatchFuture(n, fun)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		value, err := future.Await(ctx)
		cancel()
		if err == nil {
			return value, nil
		}
		if !strings.Contains(err.Error(), "dispatch channel is full") || time.Now().After(deadline) {
			return zero, err
		}
		time.Sleep(mpPoll)
	}
}

func mpSnapshotLinks(n *core.Nylon, peer state.NodeId) ([]mpLinkState, error) {
	return mpDispatch(n, func() ([]mpLinkState, error) {
		neigh := n.RouterState.GetNeighbour(peer)
		if neigh == nil {
			return nil, fmt.Errorf("no neighbour %q", peer)
		}
		links := make([]mpLinkState, 0, len(neigh.Eps))
		for _, ep := range neigh.Eps {
			nep := ep.AsNylonEndpoint()
			if nep == nil {
				continue
			}
			links = append(links, mpLinkState{
				mpLinkKey:   mpLinkKey{address: nep.Address, localPort: nep.LocalPort},
				active:      nep.IsActive(),
				quarantined: nep.IsQuarantined(),
				retryAt:     nep.RetryAt(),
			})
		}
		return links, nil
	})
}

func mpReadLink(n *core.Nylon, peer state.NodeId, key mpLinkKey) (mpLinkState, error) {
	links, err := mpSnapshotLinks(n, peer)
	if err != nil {
		return mpLinkState{}, err
	}
	for _, link := range links {
		if link.mpLinkKey == key {
			return link, nil
		}
	}
	return mpLinkState{}, fmt.Errorf("%w: %s local port %d", errMPLinkMissing, key.address, key.localPort)
}

func mpFindLink(t *testing.T, n *core.Nylon, peer state.NodeId, key mpLinkKey) mpLinkState {
	t.Helper()
	link, err := mpReadLink(n, peer, key)
	require.NoError(t, err)
	return link
}

func mpActiveCount(n *core.Nylon, peer state.NodeId) int {
	links, err := mpSnapshotLinks(n, peer)
	if err != nil {
		return 0
	}
	active := 0
	for _, link := range links {
		if link.active {
			active++
		}
	}
	return active
}

func mpLinkActive(n *core.Nylon, peer state.NodeId, key mpLinkKey) bool {
	link, err := mpReadLink(n, peer, key)
	return err == nil && link.active
}

func mpLinkQuarantined(n *core.Nylon, peer state.NodeId, key mpLinkKey) bool {
	link, err := mpReadLink(n, peer, key)
	return err == nil && link.quarantined
}

func mpSnapshotEndpoints(n *core.Nylon, peer state.NodeId) ([]mpPeerEndpoint, error) {
	return mpDispatch(n, func() ([]mpPeerEndpoint, error) {
		wgPeer := n.Device.LookupPeer(device.NoisePublicKey(n.GetNode(peer).PubKey))
		if wgPeer == nil {
			return nil, fmt.Errorf("wireguard peer %q is missing", peer)
		}
		eps := wgPeer.GetEndpoints()
		out := make([]mpPeerEndpoint, 0, len(eps))
		for _, ep := range eps {
			out = append(out, mpPeerEndpoint{addr: ep.DstIPPort(), localPort: ep.LocalPort()})
		}
		return out, nil
	})
}

func mpHeadEndpoint(t *testing.T, n *core.Nylon, peer state.NodeId) mpPeerEndpoint {
	t.Helper()
	eps, err := mpSnapshotEndpoints(n, peer)
	require.NoError(t, err)
	require.NotEmpty(t, eps, "peer %q has no WireGuard endpoints", peer)
	return eps[0]
}

func mpEndpointListed(n *core.Nylon, peer state.NodeId, key mpLinkKey) bool {
	eps, err := mpSnapshotEndpoints(n, peer)
	if err != nil {
		return false
	}
	for _, ep := range eps {
		if ep.addr.String() == key.address && ep.localPort == key.localPort {
			return true
		}
	}
	return false
}

func mpSenderPort(node mpNode, localPort uint16) uint16 {
	if localPort == 0 {
		return node.ports.Primary()
	}
	return localPort
}

func mpPairLinks(t *testing.T, vh *VirtualHarness, sender mpNode, key mpLinkKey) (out, back *VirtualLink) {
	t.Helper()
	source := netip.AddrPortFrom(sender.ip, mpSenderPort(sender, key.localPort)).String()
	out = mpLink(t, vh, source, key.address)
	back = mpLink(t, vh, key.address, source)
	return out, back
}

func mpSetPairLoss(t *testing.T, vh *VirtualHarness, sender mpNode, key mpLinkKey, loss float64) {
	t.Helper()
	out, back := mpPairLinks(t, vh, sender, key)
	out.SetPacketLoss(loss)
	back.SetPacketLoss(loss)
}

func mpSetAllLoss(vh *VirtualHarness, loss float64) {
	vh.linksMu.RLock()
	defer vh.linksMu.RUnlock()
	for _, link := range vh.Links {
		link.SetPacketLoss(loss)
	}
}

func mpLink(t *testing.T, vh *VirtualHarness, from, to string) *VirtualLink {
	t.Helper()
	fromAddr := netip.MustParseAddrPort(from)
	toAddr := netip.MustParseAddrPort(to)
	vh.linksMu.RLock()
	defer vh.linksMu.RUnlock()
	for _, link := range vh.Links {
		if link.Edge.V1.AddrPort == fromAddr && link.Edge.V2.AddrPort == toAddr {
			return link
		}
	}
	t.Fatalf("no virtual link %s -> %s", from, to)
	return nil
}

// mpReverseKey is the receiver's half of the pair sender holds on key: the
// address is the sender's source endpoint and the local port is the port the
// receiver answers from.
func mpReverseKey(sender, receiver mpNode, key mpLinkKey) mpLinkKey {
	remote := netip.MustParseAddrPort(key.address)
	localPort := uint16(0)
	if remote.Port() != receiver.ports.Primary() {
		localPort = remote.Port()
	}
	return mpLinkKey{
		address:   netip.AddrPortFrom(sender.ip, mpSenderPort(sender, key.localPort)).String(),
		localPort: localPort,
	}
}

func mpBackoff(tun *state.RouterTunables, k int) time.Duration {
	recovery := max(tun.ProbeRecoveryDelay, 0)
	maxDelay := max(tun.LinkQuarantineMaxDelay, 0)
	d := recovery
	if d >= maxDelay {
		return maxDelay
	}
	for range k {
		if d > maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	return min(d, maxDelay)
}

type mpTraceOutcome struct {
	trace mpTrace
	err   error
}

func mpTracePair(t *testing.T, a, b *core.Nylon, aPeer, bPeer state.NodeId, aKey, bKey mpLinkKey, out, back *VirtualLink, tun *state.RouterTunables, wantGaps int) (mpTrace, mpTrace) {
	t.Helper()
	results := make(chan mpTraceOutcome, 2)
	go func() {
		trace, err := mpTraceRetries(a, aPeer, aKey, out, tun, wantGaps)
		results <- mpTraceOutcome{trace: trace, err: err}
	}()
	go func() {
		trace, err := mpTraceRetries(b, bPeer, bKey, back, tun, wantGaps)
		results <- mpTraceOutcome{trace: trace, err: err}
	}()
	aOutcome := <-results
	bOutcome := <-results
	require.NoError(t, aOutcome.err, "a side retry trace")
	require.NoError(t, bOutcome.err, "b side retry trace")
	return aOutcome.trace, bOutcome.trace
}

// mpTraceRetries observes one directed edge of a blocked pair: the counter must
// not move until the quarantined link's first retry, and the retry gaps must
// grow from their nominal backoff bounds.
func mpTraceRetries(n *core.Nylon, peer state.NodeId, key mpLinkKey, edge *VirtualLink, tun *state.RouterTunables, wantGaps int) (mpTrace, error) {
	var trace mpTrace
	quarantineDeadline := time.Now().Add(tun.LinkDeadThreshold + 2*tun.ProbeDelay + tun.ProbeRecoveryDelay)
	var lastErr error
	for {
		link, err := mpReadLink(n, peer, key)
		lastErr = err
		if err == nil && link.quarantined {
			trace.quarantineAt = time.Now()
			trace.retryAt = link.retryAt
			break
		}
		if time.Now().After(quarantineDeadline) {
			return trace, fmt.Errorf("link %s local port %d was not quarantined in time: %w", key.address, key.localPort, lastErr)
		}
		time.Sleep(mpPoll)
	}

	base := edge.Packets.Load()
	edgeName := edge.Edge.V1.DstToString() + " -> " + edge.Edge.V2.DstToString()
	window := tun.ProbeRecoveryDelay / 2
	if headroom := trace.retryAt.Sub(trace.quarantineAt) * 2 / 3; window > headroom {
		window = headroom
	}
	if window <= 0 {
		return trace, fmt.Errorf("observed the quarantine of %s local port %d after its retry time", key.address, key.localPort)
	}
	if window >= tun.ProbeRecoveryDelay {
		return trace, fmt.Errorf("flat window %v is not shorter than the first backoff step %v", window, tun.ProbeRecoveryDelay)
	}
	trace.flatFor = window
	for {
		if got := edge.Packets.Load(); got != base {
			return trace, fmt.Errorf("edge %s carried %d more datagrams within %v of quarantine", edgeName, got-base, window)
		}
		if time.Since(trace.quarantineAt) >= window {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	firstDeadline := trace.retryAt.Add(tun.ProbeDelay)
	var firstAt time.Time
	var firstCount uint64
	for {
		if got := edge.Packets.Load(); got > base {
			firstAt = time.Now()
			firstCount = got
			break
		}
		if time.Now().After(firstDeadline) {
			return trace, fmt.Errorf("no quarantine retry on %s local port %d within %v after its scheduled retry", key.address, key.localPort, tun.ProbeDelay)
		}
		time.Sleep(mpPoll)
	}
	trace.firstRetry = firstAt.Sub(trace.quarantineAt)
	if limit := 2*tun.ProbeRecoveryDelay + tun.ProbeDelay; trace.firstRetry > limit {
		return trace, fmt.Errorf("first retry came %v after the quarantine observation, beyond the largest first gap %v", trace.firstRetry, 2*tun.ProbeRecoveryDelay)
	}

	prevAt, prevCount := firstAt, firstCount
	for i := 1; i <= wantGaps; i++ {
		nextDeadline := prevAt.Add(mpBackoff(tun, i+1) + tun.ProbeDelay + 250*time.Millisecond)
		var at time.Time
		for {
			if got := edge.Packets.Load(); got > prevCount {
				at = time.Now()
				prevCount = got
				break
			}
			if time.Now().After(nextDeadline) {
				return trace, fmt.Errorf("quarantine retry %d of %s local port %d did not arrive within %v", i+1, key.address, key.localPort, mpBackoff(tun, i+1)+tun.ProbeDelay+250*time.Millisecond)
			}
			time.Sleep(mpPoll)
		}
		gap := at.Sub(prevAt)
		if nominal := mpBackoff(tun, i); gap+mpGapSlack < nominal {
			return trace, fmt.Errorf("retry gap %d of %s local port %d is %v, below the nominal bound %v", i, key.address, key.localPort, gap, nominal)
		}
		if i > 1 && gap+mpGapSlack < trace.gaps[i-2] {
			return trace, fmt.Errorf("retry gap %d of %s local port %d is %v, shorter than the previous gap %v", i, key.address, key.localPort, gap, trace.gaps[i-2])
		}
		trace.gaps = append(trace.gaps, gap)
		prevAt = at
	}
	return trace, nil
}

type mpCounter struct {
	mu sync.Mutex
	n  int
}

func (c *mpCounter) add() {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
}

func (c *mpCounter) value() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

func mpCountMarkers(vh *VirtualHarness, node state.NodeId, src, dst string) *mpCounter {
	srcAddr := netip.MustParseAddr(src)
	dstAddr := netip.MustParseAddr(dst)
	counter := &mpCounter{}
	vh.Net.SelfHandler = func(n state.NodeId, s, d netip.Addr, data []byte) bool {
		if n == node && s == srcAddr && d == dstAddr && len(data) > 0 && data[0] == mpMarker {
			counter.add()
		}
		return true
	}
	return counter
}

func mpWaitMarkers(t *testing.T, vh *VirtualHarness, from state.NodeId, src, dst string, counter *mpCounter, base, want int, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if counter.value()-base >= want {
			return true
		}
		if time.Now().After(deadline) {
			return counter.value()-base >= want
		}
		vh.Net.Send(from, src, dst, []byte{mpMarker}, 64)
		time.Sleep(50 * time.Millisecond)
	}
}

func mpStatus(t *testing.T, n *core.Nylon) *protocol.StatusResponse {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := ipcCall(n, &protocol.IpcRequest{
			Request: &protocol.IpcRequest_Status{Status: &protocol.StatusRequest{}},
		})
		if err == nil && resp.GetOk() {
			return resp.GetStatus()
		}
		if time.Now().After(deadline) {
			t.Fatalf("status request failed: err=%v ok=%v", err, resp != nil && resp.GetOk())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func mpRequirePortMatrix(t *testing.T, st *protocol.StatusResponse, peer state.NodeId, own, remote state.PortSpec) {
	t.Helper()
	want := make(map[[2]uint32]struct{}, own.Len()*remote.Len())
	for _, local := range own.Ports() {
		for _, far := range remote.Ports() {
			want[[2]uint32{uint32(far), uint32(local)}] = struct{}{}
		}
	}
	got := make(map[[2]uint32]struct{}, len(want))
	locals := make(map[uint32]struct{}, own.Len())
	neigh := mpNeighbour(t, st, peer)
	for _, ep := range neigh.GetEndpoints() {
		require.Truef(t, ep.GetActive(), "endpoint %s local port %d is not active", ep.GetAddress(), ep.GetLocalPort())
		addr, err := netip.ParseAddrPort(ep.GetAddress())
		require.NoError(t, err)
		locals[ep.GetLocalPort()] = struct{}{}
		got[[2]uint32{uint32(addr.Port()), ep.GetLocalPort()}] = struct{}{}
	}
	require.Equal(t, want, got, "reported remote port / local port pairs")
	for _, port := range own.Ports() {
		require.Contains(t, locals, uint32(port), "no active link uses local port %d", port)
	}
	require.Equal(t, mpUint32s(own), st.GetNode().GetListenPorts())
}

func mpNeighbour(t *testing.T, st *protocol.StatusResponse, peer state.NodeId) *protocol.NeighbourInfo {
	t.Helper()
	for _, neigh := range st.GetNeighbours() {
		if neigh.GetPeerId() == string(peer) {
			return neigh
		}
	}
	t.Fatalf("status has no neighbour %q", peer)
	return nil
}

func mpUint32s(ports state.PortSpec) []uint32 {
	out := make([]uint32, 0, ports.Len())
	for _, port := range ports.Ports() {
		out = append(out, uint32(port))
	}
	return out
}
