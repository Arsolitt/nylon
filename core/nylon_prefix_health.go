package core

import (
	"context"
	"net/netip"
	"reflect"
	"time"

	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/state"
)

// Only dispatch changes a binding. A worker may publish a result at any time,
// but it cannot make a route eligible before dispatch commits the transition.
type advertisedPrefixHealth struct {
	config                        state.PrefixHealthWrapper
	monitor                       state.PrefixHealthMonitor
	kind, profile                 string
	override                      *uint32
	metric                        uint32
	status, reason, addressReason string
	withdrawals                   uint64
}

// Keep latency sampling on the normal routing clock. In particular a worker
// writing INF cannot turn an ordinary recompute into a non-urgent withdrawal.
func (h *advertisedPrefixHealth) routeMetric() uint32 {
	if h.metric != state.INF && h.override == nil {
		if m := h.monitor.GetMetric(); m != state.INF {
			return m
		}
	}
	return h.metric
}

type fixedHealth struct{ state.HealthSnapshot }

func (f fixedHealth) Snapshot() state.HealthSnapshot { return f.HealthSnapshot }
func (f fixedHealth) GetMetric() uint32              { return f.Metric }
func (fixedHealth) Stop()                            {}

type prefixHealthRuntime struct {
	scheduler *state.HealthScheduler
	wake      chan struct{}
	addresses *addressManager
	managed   map[netip.Prefix]bool
	withdrawn map[netip.Prefix]*withdrawal
	unbind    []netip.Prefix
	dirty     bool
	draining  bool
}

func (n *Nylon) initHealth() {
	r := &n.health
	ctx := n.Context
	if ctx == nil {
		ctx = context.Background()
	}
	r.wake = make(chan struct{}, 1)
	wake := func() {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
	r.withdrawn = make(map[netip.Prefix]*withdrawal)
	r.scheduler = state.NewHealthScheduler(ctx, n.HealthChecks, n.DNSResolver, wake)
	if len(n.ManagedAddresses) > 0 {
		r.managed = make(map[netip.Prefix]bool, len(n.ManagedAddresses))
		for _, a := range n.ManagedAddresses {
			r.managed[a.Prefix] = true
		}
		r.addresses = newAddressManager(ctx, string(n.Id), n.ManagedAddresses, wake)
	}
}

func (n *Nylon) stopHealth() {
	for _, h := range n.prefixHealth {
		h.monitor.Stop()
	}
	if n.health.addresses != nil {
		n.health.addresses.Close()
	}
	if n.health.scheduler != nil {
		n.health.scheduler.Wait()
	}
}

// Resolve only local declarations. No resolved TLS or executable data is
// retained in the distributed config, even transiently during a reload.
func (n *Nylon) bindHealth(config state.PrefixHealthWrapper, old *advertisedPrefixHealth, shared map[string]state.PrefixHealthMonitor) *advertisedPrefixHealth {
	prefix := config.GetPrefix()
	spec, override, err := config.Resolve(&n.LocalCfg, &n.RouterTunables)
	if old != nil && old.profile == "" {
		// Changing just the advertised cost must not restart a working check
		// or erase evidence of a partially completed failure streak.
		if err == nil && old.kind == spec.Type && spec.Profile == "" && spec.Type != "static" {
			prior, _, priorErr := old.config.Resolve(&n.LocalCfg, &n.RouterTunables)
			if priorErr == nil && reflect.DeepEqual(prior, spec) {
				old.config, old.override = config, override
				return old
			}
		}
		old.monitor.Stop()
	}
	h := &advertisedPrefixHealth{config: config, metric: state.INF, kind: spec.Type, profile: spec.Profile, override: override}
	switch {
	case err != nil:
		h.kind = "invalid"
		h.profile = ""
		reason := "invalid_configuration"
		if ref, ok := config.PrefixHealth.(*state.ProfilePrefixHealth); ok {
			reason = "profile_not_allowed"
			if _, found := n.HealthProfiles[ref.Profile]; !found {
				reason = "unknown_profile"
			}
		}
		h.monitor = fixedHealth{state.HealthSnapshot{Metric: state.INF, Status: "config_error", Reason: reason}}
	case spec.Type == "static":
		h.monitor = fixedHealth{state.HealthSnapshot{Metric: *override, Status: "healthy"}}
	case spec.Profile != "" && shared[spec.Profile] != nil:
		h.monitor = shared[spec.Profile]
	default:
		if spec.Profile == "" {
			spec.InlinePrefix = prefix
		}
		h.monitor = n.health.scheduler.Start(spec)
		if spec.Profile != "" {
			shared[spec.Profile] = h.monitor
		}
	}
	return h
}

func (n *Nylon) reconcileAdvertisedPrefixes(next *state.CentralCfg) {
	node := next.TryGetNode(n.Id)
	if node == nil {
		return
	}
	if n.health.scheduler == nil {
		n.initHealth()
	}
	n.knownPrefixes = make(map[netip.Prefix]struct{})
	for _, p := range next.GetPrefixes() {
		n.knownPrefixes[p] = struct{}{}
	}
	previous := n.prefixHealth
	n.prefixHealth = make(map[netip.Prefix]*advertisedPrefixHealth, len(node.Prefixes))
	shared := make(map[string]state.PrefixHealthMonitor)
	for _, h := range previous {
		if h.profile != "" {
			shared[h.profile] = h.monitor
		}
	}
	used := make(map[string]bool)
	for _, cfg := range node.Prefixes {
		p := cfg.GetPrefix()
		old := previous[p]
		h := old
		if old == nil || !old.config.SameConfig(cfg, &n.RouterTunables) {
			h = n.bindHealth(cfg, old, shared)
			if old != nil && old != h {
				h.metric, h.withdrawals = old.metric, old.withdrawals
				h.status, h.reason = old.status, old.reason
			}
			n.health.dirty = true
		}
		if h.profile != "" {
			used[h.profile] = true
		}
		n.prefixHealth[p] = h
		n.RouterState.Advertised[p] = state.Advertisement{NodeId: n.Id, Expiry: maxConfigTime, MetricFn: h.routeMetric}
		n.refreshHealth(p, h, old == nil)
	}
	for name, monitor := range shared {
		if !used[name] {
			monitor.Stop()
		}
	}
	for p, old := range previous {
		if n.prefixHealth[p] != nil {
			continue
		}
		if old.profile == "" {
			old.monitor.Stop()
		}
		if old.metric != state.INF {
			n.prefixTransition(p, false)
		}
		if n.health.managed[p] {
			n.health.unbind = append(n.health.unbind, p)
		}
		n.health.dirty = true
	}
	for p, adv := range n.RouterState.Advertised {
		if adv.NodeId == n.Id && n.prefixHealth[p] == nil {
			delete(n.RouterState.Advertised, p)
		}
	}
}

func (n *Nylon) refreshHealth(p netip.Prefix, h *advertisedPrefixHealth, initial bool) {
	s := h.monitor.Snapshot()
	r := &n.health
	want := s.Status == "healthy" && r.withdrawn[p] == nil && (!r.draining || h.kind == "static")
	if r.managed[p] {
		if want {
			r.addresses.Set(p, true)
		} else if h.metric != state.INF {
			// Submit the routing change before asking the OS to unbind.
			r.unbind = append(r.unbind, p)
		} else {
			r.addresses.Set(p, false)
		}
		ready, reason := r.addresses.Status(p)
		h.addressReason = reason
		want = want && ready
		if reason == "address_conflict" || reason == "address_unsupported" {
			s.Status, s.Reason = "config_error", reason
		}
	}
	metric := uint32(state.INF)
	if want && s.Metric != state.INF {
		metric = s.Metric
		if h.override != nil {
			metric = *h.override
		}
	}
	if h.status != s.Status {
		if h.kind != "static" {
			n.Log.Info("prefix health changed", "module", log.ScopeHealth, "event", "prefix_health", "prefix", p.String(), "status", s.Status, "reason", s.Reason)
		}
		h.status = s.Status
	}
	h.reason = s.Reason
	was, now := h.metric != state.INF, metric != state.INF
	h.metric = metric
	if initial || was != now {
		n.prefixTransition(p, now)
		r.dirty = true
		if was && !now {
			h.withdrawals++
		}
		if !initial || (now && h.kind != "static") {
			n.Log.Info("prefix advertisement changed", "module", log.ScopeHealth, "event", "prefix_advertisement", "prefix", p.String(), "advertised", now)
		}
	}
}

func (n *Nylon) applyHealthChanges() {
	for p, h := range n.prefixHealth {
		n.refreshHealth(p, h, false)
	}
	n.commitHealthChanges()
}

func (n *Nylon) commitHealthChanges() {
	if !n.health.dirty || n.Device == nil {
		return
	}
	ComputeRoutes(n.RouterState, n)
	n.finishHealthChanges()
	n.requestSystemApply()
}

func (n *Nylon) finishHealthChanges() {
	if !n.health.dirty {
		return
	}
	n.health.dirty = false
	n.flushUrgent()
	for _, p := range n.health.unbind {
		n.health.addresses.Set(p, false)
	}
	n.health.unbind = n.health.unbind[:0]
}

type healthRow struct {
	Prefix                netip.Prefix
	Kind, Profile         string
	Health                state.HealthSnapshot
	Withdrawn, Advertised bool
	AddressReason         string
	Withdrawals           uint64
}

func (n *Nylon) healthRows() []healthRow {
	rows := make([]healthRow, 0, len(n.prefixHealth))
	for p, h := range n.prefixHealth {
		s := h.monitor.Snapshot()
		if h.status == "config_error" {
			s.Status, s.Reason = h.status, h.reason
		}
		s.Metric = h.routeMetric()
		route, selected := n.RouterState.Routes[p]
		rows = append(rows, healthRow{Prefix: p, Kind: h.kind, Profile: h.profile, Health: s,
			Withdrawn: n.health.withdrawn[p] != nil, Advertised: h.metric != state.INF && selected && route.Nh == n.Id && route.Metric != state.INF,
			AddressReason: h.addressReason, Withdrawals: h.withdrawals})
	}
	for p := range n.health.withdrawn {
		if n.prefixHealth[p] == nil {
			rows = append(rows, healthRow{Prefix: p, Withdrawn: true, Kind: "absent", Health: state.HealthSnapshot{Status: "initializing", Metric: state.INF, Reason: "not_configured"}})
		}
	}
	return rows
}

func (n *Nylon) healthStats() state.HealthStats {
	if n.health.scheduler == nil {
		return state.HealthStats{}
	}
	return n.health.scheduler.Stats()
}

var maxConfigTime = time.Unix(1<<63-62135596801, 999999999)
