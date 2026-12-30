package state

import (
	"context"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// HealthScheduler owns admission and physical check statistics for one node.
type HealthScheduler struct {
	ctx      context.Context
	resolver *DNSResolver
	wake     func()
	jitter   float64
	all      chan struct{}
	general  chan struct{}
	exec     chan struct{}
	workers  sync.WaitGroup

	mu    sync.Mutex
	gates map[healthKey]*healthGate
	stats HealthStats
}

type healthKey struct {
	profile string
	prefix  netip.Prefix
}

// A replacement waits for the old worker's cleanup without blocking dispatch.
type healthGate struct {
	slot chan struct{}
	refs int
}

func NewHealthScheduler(ctx context.Context, limits HealthLimits, resolver *DNSResolver, wake func()) *HealthScheduler {
	total, processes := limits.MaxConcurrency, limits.MaxExecConcurrency
	if total == 0 {
		total = 128
	}
	if processes == 0 {
		processes = 8
	}
	jitter := 0.1
	if limits.Jitter != nil {
		jitter = *limits.Jitter
	}
	// Protect one eighth of capacity (at least one slot when possible) from
	// inline probes and exec. Named network probes can also use spare capacity.
	general := max(1, total-max(1, total/8))
	return &HealthScheduler{
		ctx: ctx, resolver: resolver, wake: wake, jitter: jitter,
		all: make(chan struct{}, total), general: make(chan struct{}, general),
		exec:  make(chan struct{}, min(total, processes)),
		gates: make(map[healthKey]*healthGate),
		stats: HealthStats{Durations: make(map[string]HealthHistogram)},
	}
}

// Start takes a resolved, active check. The caller shares named monitors.
func (s *HealthScheduler) Start(spec HealthSpec) PrefixHealthMonitor {
	var probe healthProbe
	switch spec.Type {
	case "exec":
		probe = newExecProbe(spec)
	case "ping":
		probe = pingHealthProbe{addr: spec.Addr.Unmap(), bindIf: spec.BindIf, attempts: *spec.MaxFailures}
	default:
		probe = newNetworkProbe(spec, s.resolver)
	}
	return s.start(spec, probe)
}

func (s *HealthScheduler) start(spec HealthSpec, probe healthProbe) *scheduledHealth {
	ctx, cancel := context.WithCancel(s.ctx)
	m := &scheduledHealth{
		cancel: cancel,
		state:  HealthSnapshot{Status: "initializing", Metric: INF},
	}
	key := healthKey{profile: spec.Profile}
	if key.profile == "" {
		key.prefix = spec.InlinePrefix
	}
	var gate *healthGate
	if key != (healthKey{}) {
		s.mu.Lock()
		gate = s.gates[key]
		if gate == nil {
			gate = &healthGate{slot: make(chan struct{}, 1)}
			s.gates[key] = gate
		}
		gate.refs++
		s.mu.Unlock()
	}
	s.workers.Go(func() {
		defer cancel()
		if gate != nil {
			defer s.unref(key, gate)
		}
		s.run(ctx, &spec, probe, m, gate)
	})
	return m
}

func (s *HealthScheduler) unref(key healthKey, gate *healthGate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gate.refs--
	if gate.refs == 0 {
		delete(s.gates, key)
	}
}

// Wait drains workers, including canceled generations, after node shutdown.
func (s *HealthScheduler) Wait() { s.workers.Wait() }

func (s *HealthScheduler) Stats() HealthStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.stats
	out.Durations = maps.Clone(out.Durations)
	for kind, hist := range out.Durations {
		hist.Buckets = slices.Clone(hist.Buckets)
		out.Durations[kind] = hist
	}
	return out
}

func (s *HealthScheduler) finish(kind string, elapsed time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.InFlight--
	h := s.stats.Durations[kind]
	if h.Buckets == nil {
		h.Buckets = make([]uint64, len(HealthBucketSeconds))
	}
	h.Count++
	seconds := elapsed.Seconds()
	h.Sum += seconds
	for i, bound := range HealthBucketSeconds {
		if seconds <= bound {
			h.Buckets[i]++
		}
	}
	s.stats.Durations[kind] = h
}

type scheduledHealth struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	state  HealthSnapshot
}

func (m *scheduledHealth) Stop() { m.cancel() }

func (m *scheduledHealth) GetMetric() uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.Metric
}

func (m *scheduledHealth) Snapshot() HealthSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *scheduledHealth) record(spec *HealthSpec, metric uint32, reason string, elapsed time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := &m.state
	old := h.Status
	h.Reason = reason
	h.Duration = elapsed
	h.Checks++
	if reason == "" {
		h.LastSuccess = time.Now()
		h.Failures = 0
		h.Successes++
		if h.Successes >= uint64(*spec.SuccessThreshold) {
			h.Status = "healthy"
		}
		if h.Status == "healthy" {
			h.Metric = metric
		}
	} else {
		h.FailedChecks++
		h.Successes = 0
		h.Failures++
		if h.Failures >= uint64(*spec.FailureThreshold) {
			h.Status = "unhealthy"
			h.Metric = INF
		}
	}
	if h.Status == old {
		return false
	}
	h.Transitions++
	return true
}

func healthInterval(base time.Duration, fraction float64) time.Duration {
	delta := time.Duration(float64(base) * fraction)
	if delta > math.MaxInt64-base {
		return math.MaxInt64
	}
	return max(1, base+delta)
}

func (s *HealthScheduler) run(ctx context.Context, spec *HealthSpec, probe healthProbe, monitor *scheduledHealth, gate *healthGate) {
	ownsGate := false
	defer func() {
		probe.close()
		if ownsGate {
			<-gate.slot
		}
	}()
	delay, initial := *spec.Delay, *spec.InitialDelay
	jitter := s.jitter
	if spec.Legacy {
		jitter = 0
	}
	if jitter > 0 {
		spread := time.Duration(float64(delay) * (rand.Float64() * jitter))
		initial += min(spread, math.MaxInt64-initial)
	}
	timer := time.NewTimer(initial)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		start := time.Now()
		cutoff := start.Add(*spec.Timeout / 2)
		timer.Reset(time.Until(cutoff))
		if gate != nil && !ownsGate {
			ownsGate = acquireHealthSlot(ctx, gate.slot, timer.C)
		}
		var metric uint32
		var reason string
		if gate == nil || ownsGate {
			metric, reason = s.round(ctx, spec, probe, start, cutoff, timer)
		} else {
			metric, reason = s.missed(ctx)
		}
		if ctx.Err() != nil || s.ctx.Err() != nil {
			return
		}
		if monitor.record(spec, metric, reason, time.Since(start)) && s.wake != nil {
			s.wake()
		}
		interval := delay
		if jitter > 0 {
			interval = healthInterval(delay, (2*rand.Float64()-1)*jitter)
		}
		// Missed ticks are never replayed. Keep the next future tick on
		// the start-to-start schedule, rather than adding a post-check delay.
		elapsed := time.Since(start)
		timer.Reset(interval - elapsed%interval)
	}
}

func acquireHealthSlot(ctx context.Context, slot chan struct{}, cutoff <-chan time.Time) bool {
	select {
	case slot <- struct{}{}:
		return true
	case <-ctx.Done():
	case <-cutoff:
	}
	return false
}

func (s *HealthScheduler) round(ctx context.Context, spec *HealthSpec, probe healthProbe, start, cutoff time.Time, timer *time.Timer) (uint32, string) {
	// Wait in FIFO channel queues, narrowest first. In particular, waiting
	// for a process must never consume a network slot. Preserve at least half
	// the budget for I/O; no queue gets a fresh timeout.
	if spec.Type == "exec" {
		if !acquireHealthSlot(ctx, s.exec, timer.C) {
			return s.missed(ctx)
		}
		defer func() { <-s.exec }()
	}
	if spec.Profile == "" || spec.Type == "exec" {
		if !acquireHealthSlot(ctx, s.general, timer.C) {
			return s.missed(ctx)
		}
		defer func() { <-s.general }()
	}
	if !acquireHealthSlot(ctx, s.all, timer.C) {
		return s.missed(ctx)
	}
	defer func() { <-s.all }()
	timer.Stop()
	if ctx.Err() != nil || s.ctx.Err() != nil || !time.Now().Before(cutoff) {
		return s.missed(ctx)
	}
	deadline := start.Add(*spec.Timeout)
	checkCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	s.mu.Lock()
	s.stats.InFlight++
	s.mu.Unlock()
	began := time.Now()
	metric, reason := probe.check(checkCtx)
	end := time.Now()
	s.finish(spec.Type, end.Sub(began))
	if !end.Before(deadline) {
		return INF, "timeout"
	}
	return metric, reason
}

func (s *HealthScheduler) missed(ctx context.Context) (uint32, string) {
	if ctx.Err() == nil && s.ctx.Err() == nil {
		s.mu.Lock()
		s.stats.SchedulerTimeouts++
		s.mu.Unlock()
	}
	return INF, "scheduler_timeout"
}
