//go:build router_test

package core

import (
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/jellydator/ttlcache/v3"
	"google.golang.org/protobuf/proto"
)

// Production profile of the worst node in the 29-node mesh:
//   - 9 neighbours, 47 shared/overlapping route prefixes per neighbour
//   - 17 local listen ports x 17 peer ports = 289 endpoint candidates per neighbour
//   - 4 hot active links and 285 cold never-heard candidates per neighbour
//   - 47 route updates per neighbour every 5s and 4 pongs per neighbour per second
const (
	scaleRouteCount   = 47
	scaleLocalPorts   = 17
	scalePeerPorts    = 17
	scaleEndpointCnt  = scaleLocalPorts * scalePeerPorts
	scaleHotPerNeigh  = 4
	scaleDispatchCap  = 128
	scaleProbeRate    = 36 // hot-link pongs per second across the 9 neighbours
	scaleWindowSecs   = 5.0
	scaleSimWindowSec = 10.0
)

var (
	scaleSelfKey   = state.NyPrivateKey{101}
	scaleOriginKey = state.NyPrivateKey{102}
)

// scaleNoopRouter isolates ComputeRoutes from the test harness action slices.
type scaleNoopRouter struct{}

func (scaleNoopRouter) SendRouteUpdate(state.NodeId, state.PubRoute)           {}
func (scaleNoopRouter) SendAckRetract(state.NodeId, netip.Prefix)              {}
func (scaleNoopRouter) BroadcastSendRouteUpdate(state.PubRoute)                {}
func (scaleNoopRouter) RequestSeqno(state.NodeId, state.Source, uint16, uint8) {}
func (scaleNoopRouter) BroadcastRequestSeqno(state.Source, uint16, uint8)      {}
func (scaleNoopRouter) TableInsertRoute(netip.Prefix, state.SelRoute)          {}
func (scaleNoopRouter) TableDeleteRoute(netip.Prefix)                          {}
func (scaleNoopRouter) RouterEvent(string, string, ...any)                     {}

// scaleProbeEndpoint is a conn.Endpoint for the probe handlers: the address a
// probe came from plus the local port it arrived on.
type scaleProbeEndpoint struct {
	dst       netip.AddrPort
	localPort uint16
}

func (e scaleProbeEndpoint) ClearSrc()                 {}
func (e scaleProbeEndpoint) SrcToString() string       { return "" }
func (e scaleProbeEndpoint) SrcIP() netip.Addr         { return netip.Addr{} }
func (e scaleProbeEndpoint) DstToString() string       { return e.dst.String() }
func (e scaleProbeEndpoint) DstToBytes() []byte        { b, _ := e.dst.MarshalBinary(); return b }
func (e scaleProbeEndpoint) DstIP() netip.Addr         { return e.dst.Addr() }
func (e scaleProbeEndpoint) DstIPPort() netip.AddrPort { return e.dst }
func (e scaleProbeEndpoint) LocalPort() uint16         { return e.localPort }

type scaleHotLink struct {
	peer     state.NodeId
	endpoint conn.Endpoint
}

type scaleFixture struct {
	n          *Nylon
	prefixes   []netip.Prefix
	neighbours []*state.Neighbour
	peers      []*device.Peer
	bundles    [][]byte
	hotLinks   []scaleHotLink
}

func scalePrefixes() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, scaleRouteCount)
	// One covering aggregate plus 46 more-specifics: shared and overlapping.
	prefixes = append(prefixes, netip.MustParsePrefix("10.200.0.0/16"))
	for i := range scaleRouteCount - 1 {
		prefixes = append(prefixes, netip.MustParsePrefix(fmt.Sprintf("10.200.%d.0/24", i)))
	}
	return prefixes
}

func scaleNeighbourID(i int) state.NodeId {
	return state.NodeId(fmt.Sprintf("scale-neigh-%02d", i))
}

func scaleNeighbourKey(i int) state.NyPrivateKey {
	key := state.NyPrivateKey{103}
	key[1] = byte(i + 1)
	return key
}

const scaleOriginID = state.NodeId("scale-origin")
const scaleSelfID = state.NodeId("scale-self")

func newScaleFixture(tb testing.TB, neighbourCount int) *scaleFixture {
	tb.Helper()

	tunables := state.DefaultRouterTunables()
	// Keep the four hot links active across long benchmark iterations and slow
	// CI. Cold links are never heard and remain inactive regardless.
	tunables.LinkDeadThreshold = time.Hour

	ports := make(state.PortSpec, scaleLocalPorts)
	for i := range ports {
		ports[i] = uint16(24000 + i)
	}
	localPorts := ports.LinkPorts()
	if len(localPorts) != scaleLocalPorts {
		tb.Fatalf("local ports = %d, want %d", len(localPorts), scaleLocalPorts)
	}

	prefixes := scalePrefixes()
	originPrefixes := make([]state.PrefixHealthWrapper, len(prefixes))
	for i, prefix := range prefixes {
		originPrefixes[i] = state.PrefixHealthWrapper{
			PrefixHealth: &state.StaticPrefixHealth{Prefix: prefix},
		}
	}

	routers := []state.RouterCfg{
		{NodeCfg: state.NodeCfg{Id: scaleSelfID, PubKey: scaleSelfKey.Pubkey()}},
		{NodeCfg: state.NodeCfg{Id: scaleOriginID, PubKey: scaleOriginKey.Pubkey(), Prefixes: originPrefixes}},
	}
	neighbourCfg := make([]state.RouterCfg, neighbourCount)
	for i := range neighbourCount {
		cfg := state.RouterCfg{NodeCfg: state.NodeCfg{
			Id:     scaleNeighbourID(i),
			PubKey: scaleNeighbourKey(i).Pubkey(),
		}}
		neighbourCfg[i] = cfg
		routers = append(routers, cfg)
	}

	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, "scale-test: "),
	)
	tb.Cleanup(dev.Close)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{Routers: routers},
			LocalCfg:   state.LocalCfg{Id: scaleSelfID, Key: scaleSelfKey, Port: ports},
		},
		RouterState: &state.RouterState{
			Id:         scaleSelfID,
			SelfSeqno:  make(map[netip.Prefix]uint16),
			Routes:     make(map[netip.Prefix]state.SelRoute),
			Sources:    make(map[state.Source]state.FD),
			Advertised: make(map[netip.Prefix]state.Advertisement),
		},
		EndpointResolver: state.NewEndpointResolver(nil),
		Device:           dev,
		DispatchChannel:  make(chan func() error, scaleDispatchCap),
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

	peers := make([]*device.Peer, neighbourCount)
	peerMap := make(map[state.NyPublicKey]state.NodeId, len(routers))
	peerMap[scaleSelfKey.Pubkey()] = scaleSelfID
	peerMap[scaleOriginKey.Pubkey()] = scaleOriginID
	for i := range neighbourCount {
		peer, err := dev.NewPeer(device.NoisePublicKey(neighbourCfg[i].PubKey))
		if err != nil {
			tb.Fatalf("new peer %d: %v", i, err)
		}
		peers[i] = peer
		peerMap[neighbourCfg[i].PubKey] = neighbourCfg[i].Id
		if got := state.NyPublicKey(peer.GetPublicKey()); got != neighbourCfg[i].PubKey {
			tb.Fatalf("peer %d public key mismatch", i)
		}
	}
	n.PeerMap.Store(&peerMap)

	neighbours := make([]*state.Neighbour, neighbourCount)
	hotLinks := make([]scaleHotLink, 0, neighbourCount*scaleHotPerNeigh)
	farFuture := time.Now().Add(365 * 24 * time.Hour)
	for i := range neighbourCount {
		id := scaleNeighbourID(i)
		neigh := &state.Neighbour{
			Id:     id,
			Routes: make(map[netip.Prefix]state.NeighRoute, len(prefixes)),
			Eps:    make([]state.Endpoint, 0, scaleEndpointCnt),
		}
		for p, prefix := range prefixes {
			neigh.Routes[prefix] = state.NeighRoute{
				PubRoute: state.PubRoute{
					Source: state.Source{NodeId: scaleOriginID, Prefix: prefix},
					FD:     state.FD{Seqno: 1, Metric: uint32(500 + (p%5)*250)},
				},
				ExpireAt: farFuture,
			}
		}

		peerAddr := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", 10+i))
		for li, localPort := range localPorts {
			for pi := range scalePeerPorts {
				addrPort := netip.AddrPortFrom(peerAddr, uint16(25000+pi))
				ep := state.NewEndpoint(addrPort.String(), false, nil, &n.RouterTunables)
				ep.LocalPort = localPort
				// Four diagonal links are hot; the other 285 are cold and
				// never heard from.
				if li == pi && li < scaleHotPerNeigh {
					ep.Renew()
					rtt := time.Duration(1500+((i*370+li*130)%2300)) * time.Microsecond
					for range n.MinimumConfidenceWindow {
						ep.UpdatePing(rtt)
						ep.RecordProbe(true)
					}
					ep.Renew()
					hotLinks = append(hotLinks, scaleHotLink{
						peer: id,
						endpoint: scaleProbeEndpoint{
							dst:       addrPort,
							localPort: localPort,
						},
					})
				}
				neigh.Eps = append(neigh.Eps, ep)
			}
		}
		if len(neigh.Eps) != scaleEndpointCnt {
			tb.Fatalf("neighbour %d endpoints = %d, want %d", i, len(neigh.Eps), scaleEndpointCnt)
		}
		neighbours[i] = neigh
	}
	n.RouterState.Neighbours = neighbours

	// Pre-warm the real router state through ComputeRoutes until Sources,
	// Routes and the forwarding tables are populated and steady.
	for range 3 {
		ComputeRoutes(n.RouterState, n)
	}
	if len(n.RouterState.Routes) != scaleRouteCount {
		tb.Fatalf("prewarmed routes = %d, want %d", len(n.RouterState.Routes), scaleRouteCount)
	}
	if len(n.RouterState.Sources) == 0 {
		tb.Fatal("prewarmed source table is empty")
	}

	bundles := make([][]byte, neighbourCount)
	for i, neigh := range neighbours {
		packets := make([]*protocol.Ny, 0, len(prefixes))
		for _, prefix := range prefixes {
			route := neigh.Routes[prefix]
			prefixBytes, err := prefix.MarshalBinary()
			if err != nil {
				tb.Fatalf("marshal prefix %s: %v", prefix, err)
			}
			packets = append(packets, &protocol.Ny{Type: &protocol.Ny_RouteOp{
				RouteOp: &protocol.Ny_Update{
					RouterId: string(route.NodeId),
					Prefix:   prefixBytes,
					Seqno:    uint32(route.Seqno),
					Metric:   route.Metric,
				},
			}})
		}
		bundle := &protocol.TransportBundle{Packets: packets}
		data, err := proto.Marshal(bundle)
		if err != nil {
			tb.Fatalf("marshal bundle %d: %v", i, err)
		}
		bundles[i] = data
	}

	return &scaleFixture{
		n:          n,
		prefixes:   prefixes,
		neighbours: neighbours,
		peers:      peers,
		bundles:    bundles,
		hotLinks:   hotLinks,
	}
}

type scaleWindowMeasurement struct {
	total         time.Duration
	closures      int
	routeClosures int
	pongClosures  int
	routeBundles  [][]time.Duration
	pongTasks     []time.Duration
}

// measureScaleWindow runs one production 5s window sequentially: nine full
// table route-update bundles and 180 hot-link pongs (36/s). DispatchChannel is
// drained between packets/bundles so the baseline 128-entry cap does not drop
// tasks while durations are measured.
func (fx *scaleFixture) measureScaleWindow(recordTasks bool) scaleWindowMeasurement {
	var m scaleWindowMeasurement
	if recordTasks {
		m.routeBundles = make([][]time.Duration, len(fx.neighbours))
	}
	drain := func(dst *[]time.Duration) (count int) {
		for {
			select {
			case fun := <-fx.n.DispatchChannel:
				start := time.Now()
				_ = fun()
				d := time.Since(start)
				m.total += d
				m.closures++
				count++
				if recordTasks && dst != nil {
					*dst = append(*dst, d)
				}
			default:
				return count
			}
		}
	}

	for i := range fx.neighbours {
		fx.n.handleNylonPacket(fx.bundles[i], nil, fx.peers[i])
		var dst *[]time.Duration
		if recordTasks {
			dst = &m.routeBundles[i]
		}
		c := drain(dst)
		m.routeClosures += c
	}

	complete := func(protocol.EndpointProbeStatus, time.Duration) {}
	if recordTasks {
		m.pongTasks = make([]time.Duration, 0, int(scaleProbeRate*scaleWindowSecs))
	}
	for i := range int(scaleProbeRate * scaleWindowSecs) {
		hot := fx.hotLinks[i%len(fx.hotLinks)]
		token := uint64(i + 1)
		fx.n.PingBuf.Set(token, EpPing{
			TimeSent: time.Now().Add(-4 * time.Millisecond),
			Peer:     hot.peer,
			Complete: complete,
		}, ttlcache.DefaultTTL)
		peer := hot.peer
		endpoint := hot.endpoint
		fx.n.Dispatch(func() error {
			handleProbePong(fx.n, peer, token, endpoint)
			return nil
		})
		var dst *[]time.Duration
		if recordTasks {
			dst = &m.pongTasks
		}
		c := drain(dst)
		m.pongClosures += c
	}
	return m
}

func BenchmarkComputeRoutesProductionProfile(b *testing.B) {
	for _, neighbourCount := range []int{9, 17} {
		b.Run(fmt.Sprintf("neighbours=%d", neighbourCount), func(b *testing.B) {
			fx := newScaleFixture(b, neighbourCount)
			router := scaleNoopRouter{}
			b.ReportAllocs()
			for b.Loop() {
				ComputeRoutes(fx.n.RouterState, router)
			}
		})
	}
}

func BenchmarkRouterHandleRouteUpdateProductionProfile(b *testing.B) {
	fx := newScaleFixture(b, 9)
	neigh := fx.neighbours[0]
	prefix := fx.prefixes[0]
	route := neigh.Routes[prefix]
	prefixBytes, err := prefix.MarshalBinary()
	if err != nil {
		b.Fatal(err)
	}
	update := &protocol.Ny_Update{
		RouterId: string(route.NodeId),
		Prefix:   prefixBytes,
		Seqno:    uint32(route.Seqno),
		Metric:   route.Metric,
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := fx.n.routerHandleRouteUpdate(neigh.Id, update); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHandleProbePongProductionProfile(b *testing.B) {
	fx := newScaleFixture(b, 9)
	target := fx.hotLinks[len(fx.hotLinks)-1]
	complete := func(protocol.EndpointProbeStatus, time.Duration) {}
	b.ReportAllocs()
	var token uint64
	for b.Loop() {
		token++
		fx.n.PingBuf.Set(token, EpPing{
			TimeSent: time.Now().Add(-4 * time.Millisecond),
			Peer:     target.peer,
			Complete: complete,
		}, ttlcache.DefaultTTL)
		handleProbePong(fx.n, target.peer, token, target.endpoint)
	}
}

func BenchmarkSteadyStateDispatchLoad(b *testing.B) {
	fx := newScaleFixture(b, 9)
	b.ReportAllocs()
	var totalHandler time.Duration
	var totalClosures int
	var ops int
	for b.Loop() {
		m := fx.measureScaleWindow(false)
		totalHandler += m.total
		totalClosures += m.closures
		ops++
	}
	opsF := float64(ops)
	b.ReportMetric(float64(totalClosures)/opsF, "closures/op")
	b.ReportMetric(float64(totalHandler.Nanoseconds())/opsF, "handler-ns/op")
	b.ReportMetric(float64(totalHandler.Nanoseconds())/opsF/1e6, "handler-ms/window")
}

// simulateScaleDispatch runs the deterministic discrete-event FIFO simulation
// of the measured 5s window workload repeated over a 10s horizon.
func simulateScaleDispatch(m scaleWindowMeasurement) (arrivals, drops, maxQueue int, busyFraction float64) {
	type simTask struct {
		at  float64
		dur float64
		seq int
	}
	var events []simTask
	appendBurst := func(at float64) {
		for _, bundle := range m.routeBundles {
			for _, d := range bundle {
				events = append(events, simTask{at: at, dur: d.Seconds(), seq: len(events)})
			}
		}
	}
	// Full-table bursts at t=0 and t=5s (9 bundles each).
	appendBurst(0)
	appendBurst(scaleWindowSecs)
	// Pongs at 36/s uniformly spread over the 10s simulation window.
	if len(m.pongTasks) > 0 {
		pongs := int(scaleProbeRate * scaleSimWindowSec)
		for k := range pongs {
			at := (float64(k) + 0.5) / scaleProbeRate
			d := m.pongTasks[k%len(m.pongTasks)].Seconds()
			events = append(events, simTask{at: at, dur: d, seq: len(events)})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].seq < events[j].seq
	})

	queue := make([]float64, 0, scaleDispatchCap+1)
	busy := false
	freeAt := 0.0
	busyTime := 0.0
	addBusy := func(start, dur float64) {
		from := math.Max(start, 0)
		to := math.Min(start+dur, scaleSimWindowSec)
		if to > from {
			busyTime += to - from
		}
	}
	for _, ev := range events {
		arrivals++
		// Complete services that finished by this arrival and start waiting
		// tasks FIFO on the single dispatch goroutine.
		for busy && freeAt <= ev.at {
			if len(queue) > 0 {
				d := queue[0]
				queue = queue[1:]
				start := freeAt
				freeAt = start + d
				addBusy(start, d)
			} else {
				busy = false
			}
		}
		if len(queue) >= scaleDispatchCap {
			drops++
			continue
		}
		queue = append(queue, ev.dur)
		if !busy {
			d := queue[0]
			queue = queue[1:]
			busy = true
			freeAt = ev.at + d
			addBusy(ev.at, d)
		}
		if len(queue) > maxQueue {
			maxQueue = len(queue)
		}
	}
	return arrivals, drops, maxQueue, busyTime / scaleSimWindowSec
}

func TestScaleSteadyStateDispatchFitsBudget(t *testing.T) {
	fx := newScaleFixture(t, 9)
	m := fx.measureScaleWindow(true)

	arrivals, drops, maxQueue, busyFraction := simulateScaleDispatch(m)
	t.Logf("measured 5s window: route bundles=%d route closures=%d pong closures=%d total closures=%d handler time=%s",
		len(m.routeBundles), m.routeClosures, m.pongClosures, m.closures, m.total)
	t.Logf("simulation over %.0fs: arrivals=%d drops=%d maxQueue=%d busyFraction=%.4f (budget < 0.10)",
		scaleSimWindowSec, arrivals, drops, maxQueue, busyFraction)

	if drops != 0 {
		t.Errorf("dispatch simulation dropped %d of %d tasks (queue capacity %d)", drops, arrivals, scaleDispatchCap)
	}
	if busyFraction >= 0.10 {
		t.Errorf("steady-state handler CPU fraction %.4f exceeds 0.10 budget", busyFraction)
	}
}
