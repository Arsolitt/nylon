package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/encodeous/nylon/state"
)

const (
	addressScanInterval = time.Second
	addressRetryDelay   = 100 * time.Millisecond
	addressLeaseSeconds = 60
)

type addressTarget struct {
	state.ManagedAddress
	mark uint32
}

func managedTarget(node string, config state.ManagedAddress) addressTarget {
	// The mark lives on the alias, not in a separate file which can survive
	// deletion and accidentally authorize a new, unrelated address.
	sum := sha256.Sum256([]byte("nylon-address-v1\x00" + node + "\x00" + config.Interface + "\x00" + config.Prefix.String()))
	return addressTarget{config, binary.BigEndian.Uint32(sum[:4]) | 1<<31}
}

type addressLink struct {
	index uint32
	up    bool
}

type addressAlias struct {
	prefix        netip.Prefix
	index, mark   uint32
	usable, renew bool
}

type addressInventory struct {
	links   map[string]addressLink
	aliases map[netip.Addr][]addressAlias
}

type addressOperation uint8

const (
	addressNoop addressOperation = iota
	addressAdd
	addressRemove
	addressRenew
)

// A dump must cover all links in this namespace: a foreign copy anywhere
// can keep host-originated traffic local even after our own alias is gone.
type addressBackend interface {
	scan() (addressInventory, error)
	change(addressTarget, uint32, addressOperation) error
}

type addressResult struct {
	ready  bool
	reason string
}

func (s addressInventory) inspect(t addressTarget, want bool) (addressOperation, addressResult) {
	link := s.links[t.Interface]
	aliases := s.aliases[t.Prefix.Addr()]
	if len(aliases) == 0 {
		if !want {
			return addressNoop, addressResult{}
		}
		if !link.up {
			return addressNoop, addressResult{reason: "address_link_down"}
		}
		return addressAdd, addressResult{reason: "pending"}
	}
	a := aliases[0]
	if len(aliases) != 1 || a.index != link.index || a.prefix != t.Prefix || a.mark != t.mark {
		return addressNoop, addressResult{reason: "address_conflict"}
	}
	if !want {
		return addressRemove, addressResult{reason: "pending"}
	}
	if !link.up || !a.usable {
		return addressNoop, addressResult{reason: "address_unusable"}
	}
	if a.renew {
		return addressRenew, addressResult{ready: true}
	}
	return addressNoop, addressResult{ready: true}
}

type addressEntry struct {
	target     addressTarget
	want       bool
	generation uint64
	result     addressResult
	// Accessed only by the worker.
	checked uint64
	next    time.Time
	retry   time.Duration
}

type addressManager struct {
	mu      sync.Mutex
	entries map[netip.Prefix]*addressEntry
	kick    chan struct{}
	wake    func()
	cancel  context.CancelFunc
	done    chan struct{}
}

func newAddressManager(ctx context.Context, node string, configs []state.ManagedAddress, wake func()) *addressManager {
	var backend addressBackend
	if len(configs) != 0 {
		backend = systemAddressBackend()
	}
	return startAddressManager(ctx, node, configs, wake, backend)
}

func startAddressManager(ctx context.Context, node string, configs []state.ManagedAddress, wake func(), backend addressBackend) *addressManager {
	ctx, cancel := context.WithCancel(ctx)
	m := &addressManager{entries: make(map[netip.Prefix]*addressEntry, len(configs)), kick: make(chan struct{}, 1), wake: wake, cancel: cancel, done: make(chan struct{})}
	for _, cfg := range configs {
		reason := "pending"
		if backend == nil {
			reason = "address_unsupported"
		}
		m.entries[cfg.Prefix] = &addressEntry{target: managedTarget(node, cfg), result: addressResult{reason: reason}}
	}
	if len(configs) == 0 || backend == nil {
		cancel()
		close(m.done)
		return m
	}
	go m.run(ctx, backend)
	return m
}

func (m *addressManager) Set(prefix netip.Prefix, want bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[prefix]
	if e == nil || e.want == want || e.result.reason == "address_unsupported" {
		return
	}
	e.want = want
	e.generation++
	e.result = addressResult{reason: "pending"}
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *addressManager) Status(prefix netip.Prefix) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.entries[prefix]; e != nil {
		return e.result.ready, e.result.reason
	}
	return false, "address_unmanaged"
}

func (m *addressManager) Close() {
	m.cancel()
	<-m.done
}

func (m *addressManager) run(ctx context.Context, backend addressBackend) {
	defer close(m.done)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-m.kick:
		case <-timer.C:
		}
		if ctx.Err() == nil {
			timer.Reset(m.reconcile(ctx, backend, false))
		}
	}
	// Retry transient failures during shutdown, but never hold exit forever.
	// If cleanup cannot finish the kernel lease also bounds the survivor.
	cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for attempt := range 3 {
		if m.reconcile(cleanup, backend, true) == 0 || attempt == 2 {
			return
		}
		timer.Reset(addressRetryDelay << attempt)
		select {
		case <-cleanup.Done():
			return
		case <-timer.C:
		}
	}
}

func (m *addressManager) publish(e *addressEntry, generation uint64, result addressResult, closing bool) {
	m.mu.Lock()
	changed := e.generation == generation && e.result != result
	if changed {
		e.result = result
	}
	m.mu.Unlock()
	if changed && !closing && m.wake != nil {
		m.wake()
	}
}

type addressCheck struct {
	entry      *addressEntry
	generation uint64
	want       bool
}

func (m *addressManager) reconcile(ctx context.Context, backend addressBackend, closing bool) time.Duration {
	now := time.Now()
	delay := addressScanInterval
	if closing {
		delay = 0
	}
	var snapshot addressInventory
	var scanErr error
	var verify []addressCheck
	finish := func(check addressCheck, result addressResult) {
		e := check.entry
		m.publish(e, check.generation, result, closing)
		retry := result.reason != "" && result.reason != "address_conflict"
		if closing {
			if retry {
				delay = addressRetryDelay
			}
			return
		}
		interval := addressScanInterval
		if retry {
			e.retry = min(max(addressRetryDelay, 2*e.retry), addressScanInterval)
			interval = e.retry
		} else {
			e.retry = 0
		}
		e.next = now.Add(interval)
		delay = min(delay, interval)
	}
	for _, e := range m.entries {
		if ctx.Err() != nil {
			return delay
		}
		m.mu.Lock()
		check := addressCheck{e, e.generation, e.want && !closing}
		m.mu.Unlock()
		if !closing && e.checked == check.generation && now.Before(e.next) {
			delay = min(delay, e.next.Sub(now))
			continue
		}
		if check.generation != e.checked {
			e.retry = 0
			e.checked = check.generation
		}
		if snapshot.links == nil && scanErr == nil {
			snapshot, scanErr = backend.scan()
		}
		if scanErr != nil {
			finish(check, addressResult{reason: "address_scan_failed"})
			continue
		}
		op, observed := snapshot.inspect(e.target, check.want)
		if op == addressNoop {
			finish(check, observed)
			continue
		}
		// Invalidate stale readiness immediately, even if repair blocks.
		m.mu.Lock()
		current := closing || e.generation == check.generation
		invalidate := e.result.ready && !observed.ready
		m.mu.Unlock()
		if invalidate {
			m.publish(e, check.generation, observed, closing)
		}
		if !current || ctx.Err() != nil {
			continue
		}
		index := snapshot.links[e.target.Interface].index
		if backend.change(e.target, index, op) != nil {
			finish(check, addressResult{reason: "address_change_failed"})
			continue
		}
		verify = append(verify, check)
	}
	// Neither an ACK nor a stale pre-mutation dump proves usability or
	// absence. Share the verification dump across the changed batch.
	if len(verify) != 0 && ctx.Err() == nil {
		snapshot, scanErr = backend.scan()
		for _, check := range verify {
			if scanErr != nil {
				finish(check, addressResult{reason: "address_scan_failed"})
				continue
			}
			_, observed := snapshot.inspect(check.entry.target, check.want)
			finish(check, observed)
		}
	}
	return delay
}
