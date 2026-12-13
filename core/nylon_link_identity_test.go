package core

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

const (
	lidSelf = state.NodeId("self")
	lidPeer = state.NodeId("peer")
)

var (
	lidSelfKey = state.NyPrivateKey{1}
	lidPeerKey = state.NyPrivateKey{2}
)

// lidEndpoint is the probe endpoint fixture: the address the probe arrived
// from plus the local port it arrived on.
type lidEndpoint struct {
	dst       netip.AddrPort
	localPort uint16
}

func (e lidEndpoint) ClearSrc()                 {}
func (e lidEndpoint) SrcToString() string       { return "" }
func (e lidEndpoint) SrcIP() netip.Addr         { return netip.Addr{} }
func (e lidEndpoint) DstToString() string       { return e.dst.String() }
func (e lidEndpoint) DstToBytes() []byte        { b, _ := e.dst.MarshalBinary(); return b }
func (e lidEndpoint) DstIP() netip.Addr         { return e.dst.Addr() }
func (e lidEndpoint) DstIPPort() netip.AddrPort { return e.dst }
func (e lidEndpoint) LocalPort() uint16         { return e.localPort }

// lidNylon builds a router fixture for the probe handlers: the handlers call
// ComputeRoutes and UpdateNeighbour, which need a RouterState but no
// InitRouter.
func lidNylon(t *testing.T, ports state.PortSpec) (*Nylon, *state.Neighbour) {
	t.Helper()
	tunables := state.DefaultRouterTunables()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "lid-test: "))
	t.Cleanup(dev.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	neigh := &state.Neighbour{
		Id:     lidPeer,
		Routes: make(map[netip.Prefix]state.NeighRoute),
	}
	n := &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{
				Routers: []state.RouterCfg{
					{NodeCfg: state.NodeCfg{Id: lidSelf, PubKey: lidSelfKey.Pubkey()}},
					{NodeCfg: state.NodeCfg{Id: lidPeer, PubKey: lidPeerKey.Pubkey()}},
				},
				Graph: []string{"self, peer"},
			},
			LocalCfg: state.LocalCfg{Id: lidSelf, Key: lidSelfKey, Port: ports},
		},
		RouterState: &state.RouterState{
			RouterTunables: &tunables,
			Id:             lidSelf,
			SelfSeqno:      make(map[netip.Prefix]uint16),
			Routes:         make(map[netip.Prefix]state.SelRoute),
			Sources:        make(map[state.Source]state.FD),
			Advertised:     make(map[netip.Prefix]state.Advertisement),
			Neighbours:     []*state.Neighbour{neigh},
		},
		EndpointResolver: state.NewEndpointResolver(nil),
		Device:           dev,
		DispatchChannel:  make(chan func() error, 8),
		Log:              logger,
		PingBuf:          ttlcache.New[uint64, EpPing](ttlcache.WithDisableTouchOnHit[uint64, EpPing]()),
	}
	n.router.log = logger.With("module", "router")
	return n, neigh
}

func lidLinks(t *testing.T, eps []state.Endpoint, address string, localPort uint16) *state.NylonEndpoint {
	t.Helper()
	for _, link := range eps {
		nep := link.AsNylonEndpoint()
		if nep.Address == address && nep.LocalPort == localPort {
			return nep
		}
	}
	t.Fatalf("no link for %s on local port %d", address, localPort)
	return nil
}

func TestHandleProbePingCreatesLinkRow(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400, 24401})

	handleProbePing(n, lidPeer, lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 0})

	if got, want := len(neigh.Eps), 3; got != want {
		t.Fatalf("links = %d, want one per listen port (%d)", got, want)
	}
	for _, link := range neigh.Eps {
		nep := link.AsNylonEndpoint()
		if nep.Address != address {
			t.Fatalf("link address = %q, want %q", nep.Address, address)
		}
		arrived := nep.LocalPort == 0
		if nep.IsActive() != arrived {
			t.Fatalf("link on local port %d active = %v, want %v", nep.LocalPort, nep.IsActive(), arrived)
		}
		if (nep.WgEndpoint != nil) != arrived {
			t.Fatalf("link on local port %d has wg endpoint = %v, want %v", nep.LocalPort, nep.WgEndpoint != nil, arrived)
		}
	}
}

func TestHandleProbePingCreatesArrivingPortLink(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175})

	handleProbePing(n, lidPeer, lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 24400})

	if got, want := len(neigh.Eps), 2; got != want {
		t.Fatalf("links = %d, want the primary plus the arriving port (%d)", got, want)
	}
	if lidLinks(t, neigh.Eps, address, 0).IsActive() {
		t.Fatal("cold link on the primary port became active")
	}
	if !lidLinks(t, neigh.Eps, address, 24400).IsActive() {
		t.Fatal("arriving ping was dropped instead of creating an active link")
	}
}

func TestHandleProbePingMatchesByLocalPort(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400, 24401})
	arriving := lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 24400}
	handleProbePing(n, lidPeer, arriving)

	handleProbePing(n, lidPeer, arriving)

	if got, want := len(neigh.Eps), 3; got != want {
		t.Fatalf("links = %d after the second ping, want %d", got, want)
	}
	if !lidLinks(t, neigh.Eps, address, 24400).IsActive() {
		t.Fatal("matched link is not active")
	}
	for _, port := range []uint16{0, 24401} {
		if nep := lidLinks(t, neigh.Eps, address, port); nep.IsActive() || nep.WgEndpoint != nil {
			t.Fatalf("link on local port %d was touched by the ping for port 24400", port)
		}
	}
}

func TestHandleProbePongMatchesByLocalPort(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400})
	primary := state.NewEndpoint(address, false, nil, &n.RouterTunables)
	primary.Renew()
	primary.UpdatePing(10 * time.Millisecond)
	primary.UpdatePing(10 * time.Millisecond)
	secondary := state.NewEndpoint(address, false, nil, &n.RouterTunables)
	secondary.LocalPort = 24400
	neigh.Eps = []state.Endpoint{primary, secondary}
	wantPing := primary.FilteredPing()

	const token = 7
	n.PingBuf.Set(token, EpPing{
		TimeSent: time.Now().Add(-4 * time.Millisecond),
		Complete: func(protocol.EndpointProbeStatus, time.Duration) {},
	}, ttlcache.DefaultTTL)
	pong := lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 24400}
	handleProbePong(n, lidPeer, token, pong)

	if !secondary.IsActive() {
		t.Fatal("pong did not renew the link of its local port")
	}
	if secondary.WgEndpoint == nil || secondary.WgEndpoint.LocalPort() != 24400 {
		t.Fatalf("pong endpoint stored as %v, want the one for local port 24400", secondary.WgEndpoint)
	}
	if latency := secondary.FilteredPing(); latency <= 0 || latency > time.Second {
		t.Fatalf("pong latency = %v, want the measured round trip", latency)
	}
	if !primary.IsActive() {
		t.Fatal("pong for another local port deactivated the primary link")
	}
	if got := primary.FilteredPing(); got != wantPing {
		t.Fatalf("primary link ping = %v, want its history kept at %v", got, wantPing)
	}
	if primary.WgEndpoint != nil {
		t.Fatal("pong for another local port overwrote the primary link endpoint")
	}
}

func TestHandleProbePingAtCandidateLimitAddsNothing(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400, 24401})
	n.MaxLinkCandidates = 2
	neigh.Eps = []state.Endpoint{
		state.NewEndpoint("198.51.100.1:1111", false, nil, &n.RouterTunables),
		state.NewEndpoint("198.51.100.1:2222", false, nil, &n.RouterTunables),
	}

	handleProbePing(n, lidPeer, lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 24400})

	if got, want := len(neigh.Eps), 2; got != want {
		t.Fatalf("links = %d, want the existing candidates only (%d)", got, want)
	}
	for _, link := range neigh.Eps {
		if nep := link.AsNylonEndpoint(); nep.Address == address {
			t.Fatalf("probe from a full neighbour created a link for %q", address)
		}
	}
}

func TestHandleProbePingPrefersArrivingPortUnderCap(t *testing.T) {
	const address = "203.0.113.7:45300"
	n, neigh := lidNylon(t, state.PortSpec{57175, 24400, 24401})
	n.MaxLinkCandidates = 2
	neigh.Eps = []state.Endpoint{
		state.NewEndpoint("198.51.100.1:1111", false, nil, &n.RouterTunables),
	}

	handleProbePing(n, lidPeer, lidEndpoint{dst: netip.MustParseAddrPort(address), localPort: 24401})

	if got, want := len(neigh.Eps), 2; got != want {
		t.Fatalf("links = %d, want one new link under the cap (%d)", got, want)
	}
	if !lidLinks(t, neigh.Eps, address, 24401).IsActive() {
		t.Fatal("arriving port did not get the single remaining candidate slot")
	}
	for _, link := range neigh.Eps {
		if nep := link.AsNylonEndpoint(); nep.Address == address && nep.LocalPort == 0 {
			t.Fatal("a second link was created past the candidate cap")
		}
	}
}
