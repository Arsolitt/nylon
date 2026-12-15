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
	"github.com/encodeous/nylon/polyamide/conn/bindtest"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

const (
	tickSelf = state.NodeId("tick-self")
	tickPeer = state.NodeId("tick-peer")
	// tickDeadMargin clears LinkDeadThreshold by a wide margin: a link created
	// up to 30 s after the fixture clock was taken is still unambiguously
	// silent after LinkDeadThreshold + tickDeadMargin, so a stalled runner
	// cannot flip a timing-sensitive test.
	tickDeadMargin = 30 * time.Second
)

var (
	tickSelfKey = state.NyPrivateKey{11}
	tickPeerKey = state.NyPrivateKey{12}
)

// tickClock is the injected clock of the fixture planner. Tests move it freely
// so a link goes silent without waiting for wall time.
type tickClock struct {
	now time.Time
}

func (c *tickClock) Now() time.Time { return c.now }

type tickFixture struct {
	t     *testing.T
	n     *Nylon
	neigh *state.Neighbour
	clock *tickClock
	wg    *device.Peer
}

// tickTunables returns the default tunables with the probe timer disabled, so
// a test observes the probes it sends instead of their timeouts.
func tickTunables() state.RouterTunables {
	tun := state.DefaultRouterTunables()
	tun.ProbeTimeout = 0
	return tun
}

func tickNew(t *testing.T, tun state.RouterTunables) *tickFixture {
	t.Helper()
	clock := &tickClock{now: time.Now()}
	binds := bindtest.NewChannelBind2()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), binds[1], device.NewLogger(device.LogLevelSilent, "tick-test: "))
	t.Cleanup(dev.Close)
	if err := dev.Up(); err != nil {
		t.Fatalf("device up: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	neigh := &state.Neighbour{Id: tickPeer, Routes: make(map[netip.Prefix]state.NeighRoute)}
	n := &Nylon{
		RouterTunables: tun,
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{
				Routers: []state.RouterCfg{
					{NodeCfg: state.NodeCfg{Id: tickSelf, PubKey: tickSelfKey.Pubkey()}},
					{NodeCfg: state.NodeCfg{Id: tickPeer, PubKey: tickPeerKey.Pubkey()}},
				},
				Graph: []string{"tick-self, tick-peer"},
			},
			LocalCfg: state.LocalCfg{Id: tickSelf, Key: tickSelfKey, Port: state.PortSpec{57175}},
		},
		RouterState: &state.RouterState{
			Id:         tickSelf,
			SelfSeqno:  make(map[netip.Prefix]uint16),
			Routes:     make(map[netip.Prefix]state.SelRoute),
			Sources:    make(map[state.Source]state.FD),
			Advertised: make(map[netip.Prefix]state.Advertisement),
			Neighbours: []*state.Neighbour{neigh},
		},
		EndpointResolver: state.NewEndpointResolver(nil),
		Device:           dev,
		DispatchChannel:  make(chan func() error, 8),
		Log:              logger,
		PingBuf:          ttlcache.New[uint64, EpPing](ttlcache.WithDisableTouchOnHit[uint64, EpPing]()),
		LinkPlanner:      state.NewLinkPlanner(1, clock.Now),
	}
	n.RouterState.RouterTunables = &n.RouterTunables

	wg, err := dev.NewPeer(device.NoisePublicKey(tickPeerKey.Pubkey()))
	if err != nil {
		t.Fatalf("new peer: %v", err)
	}
	wg.Start()
	return &tickFixture{t: t, n: n, neigh: neigh, clock: clock, wg: wg}
}

// link builds a link that was heard now and carries a fixed smoothed RTT,
// which fixes its metric.
func (f *tickFixture) link(address string, rtt time.Duration) *state.NylonEndpoint {
	ep := state.NewEndpoint(address, false, nil, &f.n.RouterTunables)
	ep.Renew()
	for i := 0; i <= f.n.MinimumConfidenceWindow; i++ {
		ep.UpdatePing(rtt)
	}
	return ep
}

// cold builds a link that was never heard, which makes it a discovery
// candidate rather than a quarantined one.
func (f *tickFixture) cold(address string) *state.NylonEndpoint {
	return state.NewEndpoint(address, false, nil, &f.n.RouterTunables)
}

func (f *tickFixture) advance(d time.Duration) {
	f.clock.now = f.clock.now.Add(d)
}

func (f *tickFixture) tick() {
	f.t.Helper()
	if err := f.n.probeTick(); err != nil {
		f.t.Fatalf("probe tick: %v", err)
	}
}

func (f *tickFixture) sync() {
	f.t.Helper()
	if err := f.n.syncWireGuardEndpoints(); err != nil {
		f.t.Fatalf("sync endpoints: %v", err)
	}
}

// endpoints renders the device's endpoint list as address/local-port pairs.
func (f *tickFixture) endpoints() []string {
	eps := f.wg.GetEndpoints()
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		out = append(out, fmt.Sprintf("%s/%d", ep.DstIPPort(), ep.LocalPort()))
	}
	return out
}

func tickAddr(address string) string {
	return fmt.Sprintf("%s/0", address)
}

func TestTickProbesDueHotLinks(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 4
	f := tickNew(t, tun)

	hot := f.link("203.0.113.10:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{hot}

	// The first tick spreads the probe offsets; the next ProbeDelay window
	// probes the hot link exactly once.
	f.tick()
	f.advance(tun.ProbeDelay)
	before := f.n.PingBuf.Len()
	f.tick()
	if got := f.n.PingBuf.Len() - before; got != 1 {
		t.Fatalf("tick probed %d links, want only the due hot link", got)
	}
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.10:1000")}) {
		t.Fatalf("endpoints = %v, want only the hot link", got)
	}
}

func TestSyncQuarantinesSilentAppliedLinkBeforeDroppingIt(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	silent := f.link("203.0.113.15:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{silent}
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.15:1000")}) {
		t.Fatalf("endpoints = %v, want the applied link", got)
	}

	// The periodic application reconcile can run before the next probe tick
	// after the link crosses LinkDeadThreshold; it must quarantine the link
	// before dropping it from the applied hot set.
	f.advance(tun.LinkDeadThreshold + time.Second)
	f.sync()
	if !silent.IsQuarantined() {
		t.Fatal("the silent applied link was dropped without being quarantined")
	}
	if silent.RetryAt().IsZero() {
		t.Fatal("the quarantined link has no retry time")
	}
	f.tick()
	if !silent.IsQuarantined() {
		t.Fatal("the probe tick unquarantined a link without hearing from it")
	}
}

func TestTickProbesDueRetriesOnly(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	due := f.link("203.0.113.11:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{due}
	f.sync()

	// Quarantine the first link six seconds before the second, so the first
	// retry is due strictly before the second one can be.
	base := f.clock.now
	t1 := base.Add(tun.LinkDeadThreshold + tickDeadMargin)
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, t1) {
		t.Fatal("the silent link was not quarantined")
	}

	// The second link is created and applied while the fixture clock is still
	// within one dead threshold of wall time, so it is alive in the applied
	// set and can be quarantined at its own instant.
	f.clock.now = base.Add(time.Second)
	later := f.link("203.0.113.12:1000", 20*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{later}
	f.sync()
	f.neigh.Eps = []state.Endpoint{due, later}
	t2 := t1.Add(6 * time.Second)
	f.clock.now = t2
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, t2) {
		t.Fatal("the second silent link was not quarantined")
	}
	if !due.IsQuarantined() || !later.IsQuarantined() {
		t.Fatal("both silent hot links must be quarantined")
	}
	if !later.RetryAt().After(due.RetryAt()) {
		t.Fatalf("retries do not straddle the tick: due %s, later %s", due.RetryAt(), later.RetryAt())
	}

	f.clock.now = due.RetryAt()
	before := f.n.PingBuf.Len()
	f.tick()
	if got := f.n.PingBuf.Len() - before; got != 1 {
		t.Fatalf("tick probed %d links, want only the due retry", got)
	}
}

func TestTickRotatesColdBurst(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 3
	f := tickNew(t, tun)

	addresses := []string{
		"203.0.113.20:1000",
		"203.0.113.21:1000",
		"203.0.113.22:1000",
		"203.0.113.23:1000",
		"203.0.113.24:1000",
	}
	f.neigh.Eps = make([]state.Endpoint, 0, len(addresses))
	for _, address := range addresses {
		f.neigh.Eps = append(f.neigh.Eps, f.cold(address))
	}

	before := f.n.PingBuf.Len()
	f.tick()
	first := f.endpoints()
	if got := f.n.PingBuf.Len() - before; got != tun.ProbeHotLinks {
		t.Fatalf("first burst probed %d cold links, want %d", got, tun.ProbeHotLinks)
	}
	if len(first) != tun.ProbeHotLinks {
		t.Fatalf("first burst lists %d endpoints, want %d", len(first), tun.ProbeHotLinks)
	}

	// A tick inside the burst window keeps the applied candidates.
	f.advance(tun.ProbeDelay / 2)
	before = f.n.PingBuf.Len()
	f.tick()
	if got := f.endpoints(); !slices.Equal(got, first) {
		t.Fatalf("endpoints = %v inside the burst window, want %v kept", got, first)
	}
	if got := f.n.PingBuf.Len() - before; got != 0 {
		t.Fatalf("mid-window tick probed %d links, want none", got)
	}

	f.advance(tun.ProbeDelay / 2)
	before = f.n.PingBuf.Len()
	f.tick()
	second := f.endpoints()
	if got := f.n.PingBuf.Len() - before; got != tun.ProbeHotLinks {
		t.Fatalf("second burst probed %d cold links, want %d", got, tun.ProbeHotLinks)
	}
	if len(second) != tun.ProbeHotLinks {
		t.Fatalf("second burst lists %d endpoints, want %d", len(second), tun.ProbeHotLinks)
	}
	if slices.Equal(first, second) {
		t.Fatalf("cold burst stayed on the same candidates: %v", first)
	}
	covered := make(map[string]struct{}, len(first)+len(second))
	for _, got := range append(slices.Clone(first), second...) {
		covered[got] = struct{}{}
	}
	if len(covered) != len(addresses) {
		t.Fatalf("two bursts covered %d of %d candidates: %v", len(covered), len(addresses), covered)
	}
}

func TestTickQuarantinesSilentLink(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	link := f.link("203.0.113.30:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{link}
	f.tick()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.30:1000")}) {
		t.Fatalf("endpoints = %v, want the heard link", got)
	}

	f.advance(tun.LinkDeadThreshold + tickDeadMargin)
	before := f.n.PingBuf.Len()
	f.tick()
	if got := f.endpoints(); len(got) != 0 {
		t.Fatalf("endpoints = %v after the link went silent, want none", got)
	}
	if got := f.n.PingBuf.Len() - before; got != 0 {
		t.Fatalf("the quarantined link was probed %d times before its retry", got)
	}

	f.clock.now = link.RetryAt()
	before = f.n.PingBuf.Len()
	f.tick()
	if got := f.n.PingBuf.Len() - before; got != 1 {
		t.Fatalf("the retry probed %d links, want one", got)
	}
	if got := f.endpoints(); len(got) != 0 {
		t.Fatalf("endpoints = %v while the only link is quarantined, want none", got)
	}
}

// TestTickUnquarantinesLinkWhoseAddressMoved pins the dynamic-endpoint recovery
// path: a link quarantined on an address its hostname no longer resolves to is
// released and probed on the same tick, while a link that did not move keeps
// waiting out its backoff.
func TestTickUnquarantinesLinkWhoseAddressMoved(t *testing.T) {
	tun := tickTunables()
	// The control link's first retry then falls ten or more seconds after its
	// quarantine, outside the three-tick window whatever the planner draws.
	tun.ProbeRecoveryDelay = 10 * time.Second
	f := tickNew(t, tun)

	moved := f.link("203.0.113.120:4000", 10*time.Millisecond)
	stale, err := conn.ParseEndpointOn(f.n.Device.Bind(), 0, "203.0.113.99:4000")
	if err != nil {
		t.Fatalf("parse stale endpoint: %v", err)
	}
	moved.WgEndpoint = stale

	control := f.link("203.0.113.121:4000", 10*time.Millisecond)
	matching, err := conn.ParseEndpointOn(f.n.Device.Bind(), 0, "203.0.113.121:4000")
	if err != nil {
		t.Fatalf("parse control endpoint: %v", err)
	}
	control.WgEndpoint = matching

	f.neigh.Eps = []state.Endpoint{moved, control}
	f.sync()
	// Keep the cached WireGuard endpoint on the old address: the resolver
	// answers with the link's configured address, so the cached one is stale.
	moved.WgEndpoint = stale
	control.WgEndpoint = matching
	f.advance(tun.LinkDeadThreshold + tickDeadMargin)
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, f.clock.now) {
		t.Fatal("the silent links were not quarantined")
	}
	if !moved.IsQuarantined() || !control.IsQuarantined() {
		t.Fatal("both silent hot links must be quarantined")
	}

	// The old address's silence must not return the moved link to quarantine:
	// it stays a cold candidate and is probed once per ProbeDelay window.
	for i := range 3 {
		if i > 0 {
			f.advance(tun.ProbeDelay)
		}
		before := f.n.PingBuf.Len()
		f.tick()
		if moved.IsQuarantined() {
			t.Fatalf("tick %d quarantined the moved link again behind the old backoff", i)
		}
		if got := f.n.PingBuf.Len() - before; got != 1 {
			t.Fatalf("tick %d sent %d probes for the moved link, want one", i, got)
		}
	}
	if !control.IsQuarantined() {
		t.Fatal("the control link left the quarantine without moving")
	}
}

func TestTickColdFallbackAndRecovery(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 1
	f := tickNew(t, tun)

	primary := f.link("203.0.113.40:1000", 10*time.Millisecond)
	cold := f.cold("203.0.113.41:1000")
	f.neigh.Eps = []state.Endpoint{primary, cold}
	f.tick()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.40:1000")}) {
		t.Fatalf("endpoints = %v, want the heard link", got)
	}

	base := f.clock.now
	f.advance(tun.LinkDeadThreshold + tickDeadMargin)
	f.tick()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.41:1000")}) {
		t.Fatalf("endpoints = %v with the head gone, want the cold burst", got)
	}

	f.clock.now = base
	primary.Renew()
	f.tick()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.40:1000")}) {
		t.Fatalf("endpoints = %v after the head recovered, want it back", got)
	}
}

func TestSyncStickyHead(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 2
	tun.RouteSwitchHold = 300 * time.Millisecond
	f := tickNew(t, tun)

	head := f.link("203.0.113.50:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{head}
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.50:1000")}) {
		t.Fatalf("endpoints = %v, want the head", got)
	}

	// A challenger inside the deadband never displaces the head.
	deadband := f.link("203.0.113.51:1000", 9500*time.Microsecond)
	f.neigh.Eps = append(f.neigh.Eps, deadband)
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.50:1000"), tickAddr("203.0.113.51:1000")}) {
		t.Fatalf("endpoints = %v, want the head before the deadband challenger", got)
	}
	f.advance(tun.RouteSwitchHold)
	f.sync()
	if got := f.endpoints(); got[0] != tickAddr("203.0.113.50:1000") {
		t.Fatalf("deadband challenger displaced the head: %v", got)
	}

	// A superior challenger takes over only once its window is sustained.
	superior := f.link("203.0.113.52:1000", 5*time.Millisecond)
	f.neigh.Eps = append(f.neigh.Eps, superior)
	f.sync()
	if got := f.endpoints(); len(got) != tun.ProbeHotLinks || got[0] != tickAddr("203.0.113.50:1000") {
		t.Fatalf("endpoints = %v, want the head plus at most %d links", got, tun.ProbeHotLinks)
	}
	f.advance(tun.RouteSwitchHold - time.Nanosecond)
	f.sync()
	if got := f.endpoints(); got[0] != tickAddr("203.0.113.50:1000") {
		t.Fatalf("superior challenger displaced the head before the hold: %v", got)
	}
	f.advance(time.Nanosecond)
	f.sync()
	if got := f.endpoints(); len(got) != tun.ProbeHotLinks || got[0] != tickAddr("203.0.113.52:1000") {
		t.Fatalf("endpoints = %v, want the superior link to head the list after the hold", got)
	}
}

func TestSyncLeavesUnchangedEndpoints(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 2
	f := tickNew(t, tun)

	fast := f.link("203.0.113.60:1000", 10*time.Millisecond)
	slow := f.link("203.0.113.61:1000", 20*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{fast, slow}
	f.sync()
	first := f.endpoints()
	applied := slices.Clone(f.n.peerEndpoints[tickPeer].endpoints)

	f.sync()
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, first) {
		t.Fatalf("endpoints = %v after an unchanged sync, want %v", got, first)
	}
	if got := f.n.peerEndpoints[tickPeer].endpoints; !slices.Equal(got, applied) {
		t.Fatalf("applied endpoints = %v after an unchanged sync, want %v", got, applied)
	}
}

// TestSyncAppliesRebuiltEndpoint pins the resolved-endpoint cache: a link whose
// hostname answers with another address has its endpoint object rebuilt, and
// the new object must reach the device even though the configured links did not
// move.
func TestSyncAppliesRebuiltEndpoint(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	hot := f.link("203.0.113.130:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{hot}
	f.sync()
	applied := f.wg.GetEndpoints()
	if len(applied) != 1 {
		t.Fatalf("endpoints = %v, want the hot link", f.endpoints())
	}

	// GetWgEndpoint rebuilds the endpoint when the resolver answers elsewhere
	// and caches the new object on the link. Here it is built directly, for the
	// same address, so the configured link key is unchanged while the object is
	// not: exactly the DNS rotation the key cache used to miss.
	fresh, err := conn.NewStdNetBind().ParseEndpoint("203.0.113.130:1000")
	if err != nil {
		t.Fatalf("parse fresh endpoint: %v", err)
	}
	if fresh == applied[0] {
		t.Fatal("the fresh endpoint is the applied object")
	}
	hot.WgEndpoint = fresh

	f.sync()
	got := f.wg.GetEndpoints()
	if len(got) != 1 || got[0] != fresh {
		t.Fatalf("endpoints = %v after the rebuild, want the rebuilt object", got)
	}
}

// TestSyncWireGuardUnpinsPeerThatBecameClient pins the role-change path: a
// device peer reused across a reload that turns its node from a router into a
// client must give the endpoint list back, or passive roaming stays silent.
func TestSyncWireGuardUnpinsPeerThatBecameClient(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	hot := f.link("203.0.113.140:1000", 10*time.Millisecond)
	spare := f.link("203.0.113.141:1000", 20*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{hot, spare}
	if err := f.n.SyncWireGuard(); err != nil {
		t.Fatalf("sync wireguard: %v", err)
	}

	learned, err := conn.ParseEndpointOn(f.n.Device.Bind(), 0, "203.0.113.150:1000")
	if err != nil {
		t.Fatalf("parse learned endpoint: %v", err)
	}
	f.wg.SetEndpointFromPacket(learned)
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.140:1000"), tickAddr("203.0.113.141:1000")}) {
		t.Fatalf("endpoints = %v while the router peer is pinned, want both hot links kept", got)
	}

	// Reload: the peer is now a client, so the device owns its list again.
	f.n.CentralCfg = state.CentralCfg{
		Routers: []state.RouterCfg{{NodeCfg: state.NodeCfg{Id: tickSelf, PubKey: tickSelfKey.Pubkey()}}},
		Clients: []state.ClientCfg{{NodeCfg: state.NodeCfg{Id: tickPeer, PubKey: tickPeerKey.Pubkey()}}},
		Graph:   []string{"tick-self, tick-peer"},
	}
	if err := f.n.SyncWireGuard(); err != nil {
		t.Fatalf("sync wireguard after the role change: %v", err)
	}

	// The controller's list is not left behind on a peer the device owns now.
	if got := f.wg.GetEndpoints(); len(got) != 0 {
		t.Fatalf("endpoints = %v after the role change, want the controller's list dropped", got)
	}

	f.wg.SetEndpointFromPacket(learned)
	got := f.wg.GetEndpoints()
	if len(got) != 1 || got[0].DstIPPort() != learned.DstIPPort() {
		t.Fatalf("endpoints = %v after the role change, want the learned endpoint", got)
	}
}

// TestSyncAppliesHotSetToRecreatedPeer pins the pubkey-rotation path: a fresh
// device peer for the same node starts empty, and the planner's applied set
// must not keep the hot link from reaching it.
func TestSyncAppliesHotSetToRecreatedPeer(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	hot := f.link("203.0.113.100:1000", 10*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{hot}
	f.sync()
	want := []string{tickAddr("203.0.113.100:1000")}
	if got := f.endpoints(); !slices.Equal(got, want) {
		t.Fatalf("endpoints = %v, want the hot link", got)
	}

	// Recreate the peer for the same public key, as a device rebuild does.
	f.n.Device.RemovePeer(device.NoisePublicKey(tickPeerKey.Pubkey()))
	wg, err := f.n.Device.NewPeer(device.NoisePublicKey(tickPeerKey.Pubkey()))
	if err != nil {
		t.Fatalf("recreate peer: %v", err)
	}
	wg.Start()
	f.wg = wg

	f.sync()
	if got := f.endpoints(); !slices.Equal(got, want) {
		t.Fatalf("endpoints = %v after the peer was recreated, want the hot link again", got)
	}
}

// TestReconcileForgetsRemovedNeighbour proves a reload that drops a neighbour
// also drops its cached endpoint list.
func TestReconcileForgetsRemovedNeighbour(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	f.neigh.Eps = []state.Endpoint{f.link("203.0.113.110:1000", 10*time.Millisecond)}
	f.sync()
	if f.n.peerEndpoints[tickPeer] == nil {
		t.Fatal("the synced neighbour has no endpoint cache entry")
	}

	next := &state.CentralCfg{
		Routers: []state.RouterCfg{{NodeCfg: state.NodeCfg{Id: tickSelf, PubKey: tickSelfKey.Pubkey()}}},
	}
	if err := f.n.reconcileRouterState(next); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if entry := f.n.peerEndpoints[tickPeer]; entry != nil {
		t.Fatalf("removed neighbour kept its endpoint cache entry: %+v", entry)
	}
}

func TestSendEndpointProbesSkipsQuarantined(t *testing.T) {
	tun := tickTunables()
	f := tickNew(t, tun)

	quarantined := f.link("203.0.113.70:1000", 10*time.Millisecond)
	live := f.link("203.0.113.71:1000", 20*time.Millisecond)
	f.neigh.Eps = []state.Endpoint{quarantined}
	f.sync()
	f.advance(tun.LinkDeadThreshold + tickDeadMargin)
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, f.clock.now) {
		t.Fatal("the silent link was not quarantined")
	}
	if !quarantined.IsQuarantined() {
		t.Fatal("the applied hot link was not quarantined")
	}
	f.neigh.Eps = append(f.neigh.Eps, live)

	probes, err := f.n.sendEndpointProbes(tickPeer, 0)
	if err != nil {
		t.Fatalf("send endpoint probes: %v", err)
	}
	if got := len(probes); got != 1 {
		t.Fatalf("probed %d links, want the one that is not quarantined", got)
	}

	f.clock.now = quarantined.RetryAt()
	probes, err = f.n.sendEndpointProbes(tickPeer, 0)
	if err != nil {
		t.Fatalf("send endpoint probes: %v", err)
	}
	if got := len(probes); got != 2 {
		t.Fatalf("probed %d links, want both once the retry is due", got)
	}
}

// TestSyncRecoversHeadFromColdFallback pins the schedule's state machine: a
// dead head leaves the endpoint list, a cold link stands in for it, and the
// recovered head must be applied again rather than suppressed as unchanged.
func TestSyncRecoversHeadFromColdFallback(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 1
	f := tickNew(t, tun)

	head := f.link("203.0.113.80:1000", 10*time.Millisecond)
	cold := f.cold("203.0.113.81:1000")
	f.neigh.Eps = []state.Endpoint{head, cold}
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.80:1000")}) {
		t.Fatalf("endpoints = %v, want the head", got)
	}

	// The head dies; the hot set is emptied and applied before any burst.
	base := f.clock.now
	f.clock.now = base.Add(tun.LinkDeadThreshold + tickDeadMargin)
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, f.clock.now) {
		t.Fatal("the silent head was not quarantined")
	}
	f.sync()
	if got := f.endpoints(); len(got) != 0 {
		t.Fatalf("endpoints = %v with the head gone and no burst, want none", got)
	}

	// A cold burst takes its place while the hot set stays empty.
	f.n.setColdBootstrap(tickPeer, []state.Endpoint{cold})
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.81:1000")}) {
		t.Fatalf("endpoints = %v with the head dead, want the cold burst", got)
	}

	// The head returns and must replace the burst.
	f.clock.now = base
	head.Renew()
	f.sync()
	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.80:1000")}) {
		t.Fatalf("endpoints = %v after the head recovered, want it back", got)
	}
}

func TestColdBootstrapDropsQuarantinedLink(t *testing.T) {
	tun := tickTunables()
	tun.ProbeHotLinks = 2
	f := tickNew(t, tun)

	first := f.link("203.0.113.90:1000", 10*time.Millisecond)
	second := f.cold("203.0.113.91:1000")
	f.neigh.Eps = []state.Endpoint{first, second}
	f.sync()
	f.advance(tun.LinkDeadThreshold + tickDeadMargin)
	if !f.n.LinkPlanner.QuarantineSilent(f.neigh, &f.n.RouterTunables, f.clock.now) {
		t.Fatal("silent link was not quarantined")
	}
	f.n.setColdBootstrap(tickPeer, []state.Endpoint{first, second})
	f.sync()

	if got := f.endpoints(); !slices.Equal(got, []string{tickAddr("203.0.113.91:1000")}) {
		t.Fatalf("endpoints = %v, want quarantined link filtered out of cold bootstrap", got)
	}
}
