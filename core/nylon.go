package core

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/encodeous/nylon/perf"
	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

type Nylon struct {
	Trace *NylonTrace

	// tunables and options
	state.RouterTunables
	state.NylonOptions

	// state
	state.ConfigState
	RouterState *state.RouterState
	// LinkPlanner drives probing, quarantine and the hot link lists handed to
	// the WireGuard peers; peerEndpoints caches what the device was last given
	// per neighbour, so a tick whose resolved endpoints did not change leaves
	// the device alone.
	LinkPlanner        *state.LinkPlanner
	peerEndpoints      map[state.NodeId]*peerEndpointList
	AppliedSystem      AppliedSystemState
	PingBuf            *ttlcache.Cache[uint64, EpPing]
	PeerMap            atomic.Pointer[map[state.NyPublicKey]state.NodeId]
	DNSResolver        *state.DNSResolver
	EndpointResolver   *state.EndpointResolver
	prefixHealth       map[netip.Prefix]*advertisedPrefixHealth
	health             prefixHealthRuntime
	urgent             urgentState
	knownPrefixes      map[netip.Prefix]struct{}
	dynamicPrefixes    []state.PrefixHealthWrapper
	centralCfgPristine *state.CentralCfg

	router struct {
		LastStarvationRequest time.Time
		IO                    map[state.NodeId]*IOPending

		// Tables is published atomically so forwarding and exit routes always
		// belong to the same state generation.
		Tables atomic.Pointer[ForwardingTables]
		log    *slog.Logger
		// unknownPrefixWarns tracks the last emitted unknown-prefix warning
		// per prefix. Written only from the dispatch goroutine (all checkPrefix
		// callers are dispatched via n.Dispatch), like the rest of router state.
		unknownPrefixWarns map[netip.Prefix]time.Time
	}

	// runtime/application
	DispatchChannel chan func() error
	Log             *slog.Logger
	ConfigPath      string

	// resources
	Tun           tun.Device
	wgUapi        net.Listener
	Interface     string
	Device        *device.Device
	observability *observabilityServer

	// distFetches guards central-config fetches so a stalled repository never
	// accumulates overlapping requests. Keyed by repository URL.
	distFetches sync.Map

	// system reconciliation (aliases and routes) runs off the dispatch loop
	sysApply struct {
		ops      SysApplyOps
		requests chan sysApplyRequest // cap 1
		outcomes chan sysApplyOutcome // cap 1
		stop     chan struct{}
		stopped  sync.WaitGroup
		inFlight bool // touched only by the dispatch loop
		pending  bool // touched only by the dispatch loop
	}

	// only used for debugging & tests
	AuxConfig map[string]any

	// lifecycle
	Context     context.Context
	Cancel      context.CancelCauseFunc
	cleanupOnce sync.Once
	// readyLast tracks the previous readiness state for transition logging.
	readyLast atomic.Bool
}

// peerEndpointList is the endpoint state last applied to one neighbour's
// device peer. peer identifies the device peer the endpoints were applied to,
// so a recreated peer (pubkey rotation) is noticed and given the list again;
// endpoints stores the resolved objects themselves, so a link that resolves
// elsewhere is applied instead of looking unchanged, and hot is the link list
// they were resolved from, re-resolved on every tick while the hot set holds.
type peerEndpointList struct {
	peer      *device.Peer
	endpoints []conn.Endpoint
	hot       []state.Endpoint
	cold      []state.Endpoint
	hotEmpty  bool
}

type AppliedSystemState struct {
	Routes  []netip.Prefix
	Aliases []netip.Addr
	Peers   map[state.NodeId]state.NyPublicKey
}

func NewNylon(ccfg state.CentralCfg, ncfg state.LocalCfg, logger *slog.Logger, configPath string, aux map[string]any, opts state.NylonOptions, tunables *state.RouterTunables) (*Nylon, error) {
	ctx, cancel := context.WithCancelCause(context.Background())

	dispatch := make(chan func() error, 128)
	runtimeCfg, err := ccfg.Clone()
	if err != nil {
		cancel(err)
		return nil, err
	}
	state.ExpandCentralConfig(runtimeCfg)
	dnsResolver := state.NewDNSResolver(ncfg.DnsResolvers)

	var rt state.RouterTunables
	if tunables != nil {
		rt = *tunables
	} else {
		rt = state.DefaultRouterTunables()
	}

	if ncfg.InterfaceName == "" {
		ncfg.InterfaceName = "nylon"
	}

	// The exploration order of the probe schedule is seeded-random per node.
	plannerSeed := fnv.New64a()
	_, _ = plannerSeed.Write([]byte(ncfg.Id))

	n := &Nylon{
		Trace:          &NylonTrace{},
		RouterTunables: rt,
		NylonOptions:   opts,
		ConfigState: state.ConfigState{
			CentralCfg: *runtimeCfg,
			LocalCfg:   ncfg,
		},
		Context:          ctx,
		Cancel:           cancel,
		DispatchChannel:  dispatch,
		Log:              logger,
		ConfigPath:       configPath,
		AuxConfig:        aux,
		DNSResolver:      dnsResolver,
		EndpointResolver: state.NewEndpointResolver(dnsResolver),
		LinkPlanner:      state.NewLinkPlanner(plannerSeed.Sum64(), time.Now),
	}

	// OS-level reconciliation runs on its own goroutine; dispatch only hands it
	// the desired state, so a slow `ip` invocation never stalls the main loop.
	n.sysApply.ops = defaultSysApplyOps()
	if ops, ok := aux["sys_apply_ops"].(SysApplyOps); ok {
		n.sysApply.ops = ops
	}
	n.sysApply.requests = make(chan sysApplyRequest, 1)
	n.sysApply.outcomes = make(chan sysApplyOutcome, 1)
	n.sysApply.stop = make(chan struct{})

	if ncfg.DynamicPrefixesDir != "" {
		// Load and inject dynamic prefixes before Init so the first
		// reconcile sees the merged view (design §4.3). Never fails startup.
		n.loadDynamicPrefixesDir()
		n.centralCfgPristine = copyLocalPrefixes(&n.CentralCfg, n.Id)
		n.injectDynamicPrefixes(&n.CentralCfg)
	}

	n.Log.Info("init modules")

	err = n.Init()
	if err != nil {
		cancel(err)
		n.stopHealth()
		return nil, err
	}
	return n, nil
}

func (n *Nylon) Init() error {
	n.Log.Debug("init nylon")

	n.sysApply.stopped.Add(1)
	go n.RoutineSystemApply()

	err := n.Trace.Init(n)
	if err != nil {
		return err
	}
	err = n.InitRouter()
	if err != nil {
		return err
	}

	if n.AppliedSystem.Peers == nil {
		n.AppliedSystem.Peers = make(map[state.NodeId]state.NyPublicKey)
	}
	err = n.reconcileRouterState(&n.CentralCfg)
	if err != nil {
		return err
	}

	n.PingBuf = ttlcache.New[uint64, EpPing](
		ttlcache.WithTTL[uint64, EpPing](5*time.Second),
		ttlcache.WithDisableTouchOnHit[uint64, EpPing](),
	)
	go n.PingBuf.Start()

	n.RepeatTask(func() error {
		return nylonGc(n)
	}, n.GcDelay)

	// wireguard configuration
	err = n.initWireGuard()
	if err != nil {
		return err
	}

	// probe schedule and peer endpoint lists
	n.RepeatTask(func() error {
		return n.probeTick()
	}, max(n.ProbeDelay/probeTickDivisor, time.Millisecond))
	n.RepeatTask(func() error {
		// refresh dynamic endpoints
		seen := make(map[string]struct{})
		for _, neigh := range n.RouterState.Neighbours {
			for _, ep := range neigh.Eps {
				address := ep.AsNylonEndpoint().Address
				if _, ok := seen[address]; ok {
					continue
				}
				seen[address] = struct{}{}
				go func() {
					_, err := n.EndpointResolver.Resolve(address, n.EndpointResolveExpiry)
					if err != nil {
						n.Log.Debug("failed to resolve endpoint", "ep", address, "err", err.Error())
					}
				}()
			}
		}
		return nil
	}, n.EndpointResolveDelay)
	if err := n.initPassiveClient(); err != nil {
		return err
	}
	n.reconcileAdvertisedPrefixes(&n.CentralCfg)

	// check for central config updates. The poller is registered
	// unconditionally so that adding or removing dist: on a live reload starts
	// or stops polling instead of requiring a restart.
	if n.CentralCfg.Dist != nil {
		for _, repo := range n.CentralCfg.Dist.Repos {
			n.Log.Info("config source", "repo", redactRepoURL(repo))
		}
	}
	n.RepeatTask(func() error { return checkForConfigUpdates(n) }, n.CentralUpdateDelay)
	if n.DynamicPrefixesDir != "" {
		go n.watchDynamicPrefixes(n.DynamicPrefixesDir)
	}
	return nil
}

// errShutdownSignal marks a cancellation requested by SIGINT/SIGTERM, which is
// a clean shutdown rather than a failure.
var errShutdownSignal = errors.New("received shutdown signal")

// terminationCause maps the context cause recorded at shutdown to the error
// returned by Start: a signal is clean, every other cancellation is reported so
// the process can exit non-zero.
func terminationCause(cause error) error {
	if errors.Is(cause, errShutdownSignal) {
		return nil
	}
	if cause == nil {
		// A nil cause cannot prove a signal shutdown, so it is not clean.
		return context.Canceled
	}
	return cause
}

func (n *Nylon) Start() error {
	n.Log.Info("init modules complete")

	if err := n.startObservability(); err != nil {
		n.Cancel(err)
		return errors.Join(err, n.Cleanup())
	}

	n.Log.Info("Nylon has been initialized. To gracefully exit, send SIGINT or Ctrl+C.")

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(c)
	go func() {
		select {
		case <-c:
			n.drainHealthBeforeStop()
			n.Cancel(errShutdownSignal)
		case <-n.Context.Done():
			return
		}
	}()

	return n.mainLoop()
}

func (n *Nylon) Stop() {
	n.cleanupOnce.Do(func() {
		n.Cancel(context.Canceled)
		if n.Context.Err() == nil {
			select {
			case n.DispatchChannel <- nil: // instead of close(), which can cause a data race
			case <-n.Context.Done():
			}
		}
	})
}

func (n *Nylon) mainLoop() error {
	n.Log.Debug("started main loop")
	var retry *time.Timer
	var retryAt <-chan time.Time
	for {
		if retryAt == nil && n.hasUrgent() {
			if retry == nil {
				retry = time.NewTimer(50 * time.Millisecond)
			} else {
				retry.Reset(50 * time.Millisecond)
			}
			retryAt = retry.C
		}
		select {
		case <-retryAt:
			retryAt = nil
			n.flushUrgent()
		case <-n.health.wake:
			n.applyHealthChanges()
		case fun := <-n.DispatchChannel:
			if fun == nil {
				goto endLoop
			}
			//n.Log.Debug("start")
			start := time.Now()
			err := fun()
			if err != nil {
				n.Log.Error("error occurred during dispatch: ", "error", err)
				n.Cancel(err)
			}
			elapsed := time.Since(start)
			perf.DispatchLatency.Add(float64(elapsed.Microseconds()))
			if elapsed > time.Millisecond*4 {
				n.Log.Warn("dispatch took a long time!", "fun", runtime.FuncForPC(reflect.ValueOf(fun).Pointer()).Name(), "elapsed", elapsed, "len", len(n.DispatchChannel))
			}
			//n.Log.Debug("done", "elapsed", elapsed)
		case out := <-n.sysApply.outcomes:
			n.sysApply.inFlight = false
			n.AppliedSystem.Aliases = out.appliedAliases
			n.AppliedSystem.Routes = out.appliedRoutes
			if out.err != nil {
				// Do not enqueue an immediate retry: a persistent failure would
				// turn into a fork/exec loop. The periodic reconciler retries.
				n.Log.Warn("runtime reconciliation incomplete; will retry", "err", out.err)
			}
			if n.sysApply.pending {
				n.sysApply.pending = false
				n.requestSystemApply()
			}
		case <-n.Context.Done():
			goto endLoop
		}
	}
endLoop:
	if retry != nil {
		retry.Stop()
	}
	cause := context.Cause(n.Context)
	n.Log.Info("stopped main loop", "reason", cause)
	n.Stop()
	n.Log.Info("cleaning up modules")
	err := n.Cleanup()
	if err != nil {
		n.Log.Error("error occurred during Stop: ", "error", err)
	}
	n.Log.Info("stopped")
	return terminationCause(cause)
}

func (n *Nylon) Cleanup() error {
	if n.observability != nil {
		n.observability.close()
	}
	n.PingBuf.Stop()
	n.stopHealth()

	if err := n.CleanupRouter(); err != nil {
		n.Log.Error("cleanup router failed", "error", err)
	}
	if err := n.Trace.Cleanup(); err != nil {
		n.Log.Error("cleanup trace failed", "error", err)
	}

	// Stop the system applier before tearing down the routes below so that the
	// removal sees a settled AppliedSystem state and no reconciliation can
	// overwrite it mid-shutdown.
	close(n.sysApply.stop)
	n.sysApply.stopped.Wait()

	return n.cleanupWireGuard()
}
