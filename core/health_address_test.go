package core

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

type memoryAddresses struct {
	addressInventory
	changes                            []addressOperation
	failScan, failChange, ignoreChange bool
	beforeChange                       func()
}

func (b *memoryAddresses) scan() (addressInventory, error) {
	if b.failScan {
		return addressInventory{}, errors.New("interrupted dump")
	}
	return b.addressInventory, nil
}

func (b *memoryAddresses) change(target addressTarget, index uint32, op addressOperation) error {
	b.changes = append(b.changes, op)
	if b.beforeChange != nil {
		b.beforeChange()
	}
	if b.failChange {
		return errors.New("denied")
	}
	if !b.ignoreChange {
		ip := target.Prefix.Addr()
		if op == addressRemove {
			delete(b.aliases, ip)
		} else {
			b.aliases[ip] = []addressAlias{{prefix: target.Prefix, mark: target.mark, index: index, usable: true}}
		}
	}
	return nil
}

func addressFixture(cidr string) (*addressManager, *memoryAddresses, addressTarget) {
	cfg := state.ManagedAddress{Prefix: netip.MustParsePrefix(cidr), Interface: "lo"}
	target := managedTarget("test-node", cfg)
	m := &addressManager{entries: map[netip.Prefix]*addressEntry{cfg.Prefix: {target: target, result: addressResult{reason: "pending"}}}, kick: make(chan struct{}, 1)}
	b := &memoryAddresses{addressInventory: addressInventory{
		links:   map[string]addressLink{"lo": {index: 1, up: true}},
		aliases: make(map[netip.Addr][]addressAlias),
	}}
	return m, b, target
}

func TestManagedAddressSurvivors(t *testing.T) {
	for _, cidr := range []string{"192.0.2.7/32", "2001:db8::7/128"} {
		t.Run(cidr, func(t *testing.T) {
			m, backend, target := addressFixture(cidr)
			ip := target.Prefix.Addr()
			owned := addressAlias{prefix: target.Prefix, mark: target.mark, index: 1, usable: true}
			backend.aliases[ip] = []addressAlias{owned}
			// No central/dynamic announcement exists on restart.
			m.reconcile(t.Context(), backend, false)
			require.Empty(t, backend.aliases)
			require.Equal(t, []addressOperation{addressRemove}, backend.changes)
			backend.aliases[ip] = []addressAlias{owned}
			m.Set(target.Prefix, true)
			m.reconcile(t.Context(), backend, false)
			ready, reason := m.Status(target.Prefix)
			require.True(t, ready, reason)
			require.Equal(t, []addressOperation{addressRemove}, backend.changes)
			// A replacement on the same link must not inherit ownership.
			backend.aliases[ip][0].mark = 0
			m.reconcile(t.Context(), backend, true)
			ready, reason = m.Status(target.Prefix)
			require.False(t, ready)
			require.Equal(t, "address_conflict", reason)
			require.Zero(t, backend.aliases[ip][0].mark)
			require.Equal(t, []addressOperation{addressRemove}, backend.changes)
		})
	}
}

func TestManagedAddressRejectsAmbiguousOwnership(t *testing.T) {
	m, b, target := addressFixture("192.0.2.9/32")
	ip := target.Prefix.Addr()
	owned := addressAlias{prefix: target.Prefix, mark: target.mark, index: 1, usable: true}
	for _, aliases := range [][]addressAlias{
		{{prefix: target.Prefix, index: 2, usable: true}},
		{{prefix: target.Prefix, mark: managedTarget("other", target.ManagedAddress).mark, index: 1, usable: true}},
		{{prefix: netip.PrefixFrom(ip, 24), mark: target.mark, index: 1, usable: true}},
		{owned, {prefix: target.Prefix, index: 2, usable: true}},
	} {
		b.aliases[ip] = aliases
		for _, want := range []bool{true, false} {
			m.Set(target.Prefix, want)
			m.reconcile(t.Context(), b, false)
			ready, reason := m.Status(target.Prefix)
			require.False(t, ready)
			require.Equal(t, "address_conflict", reason)
			require.Empty(t, b.changes)
		}
	}
}

func TestManagedAddressDriftAndConfirmation(t *testing.T) {
	m, b, target := addressFixture("2001:db8::8/128")
	p := target.Prefix
	ip := p.Addr()
	pass := func(ready bool, reason string) time.Duration {
		t.Helper()
		m.entries[p].next = time.Time{}
		delay := m.reconcile(t.Context(), b, false)
		got, why := m.Status(p)
		require.Equal(t, ready, got)
		require.Equal(t, reason, why)
		return delay
	}
	m.Set(p, true)
	b.failScan = true
	first := pass(false, "address_scan_failed")
	require.Greater(t, pass(false, "address_scan_failed"), first)
	for range 8 {
		require.LessOrEqual(t, pass(false, "address_scan_failed"), addressScanInterval)
	}
	require.Empty(t, b.changes)
	b.failScan = false
	b.failChange = true
	pass(false, "address_change_failed")
	b.failChange = false
	b.ignoreChange = true
	pass(false, "pending")
	b.ignoreChange = false
	pass(true, "")
	b.aliases[ip][0].usable = false
	pass(false, "address_unusable")
	b.aliases[ip][0].usable = true
	b.aliases[ip][0].renew = true
	pass(true, "")
	require.False(t, b.aliases[ip][0].renew)
	delete(b.aliases, ip)
	b.beforeChange = func() {
		ready, reason := m.Status(p)
		require.False(t, ready)
		require.Equal(t, "pending", reason)
	}
	pass(true, "")
	require.Contains(t, b.aliases, ip)
	b.ignoreChange = true
	m.Set(p, false)
	pass(false, "pending")
	b.ignoreChange = false
	pass(false, "")
	require.Empty(t, b.aliases)
}

func TestManagedAddressShutdownReleasesOnlyOwned(t *testing.T) {
	_, b, target := addressFixture("192.0.2.10/32")
	wake := make(chan struct{}, 1)
	m := startAddressManager(t.Context(), "test-node", []state.ManagedAddress{target.ManagedAddress}, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}, b)
	defer m.Close()
	m.Set(target.Prefix, true)
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-wake:
			if ready, _ := m.Status(target.Prefix); ready {
				m.Close()
				require.Empty(t, b.aliases)
				require.Equal(t, []addressOperation{addressAdd, addressRemove}, b.changes)
				return
			}
		case <-deadline.C:
			t.Fatal("address never ready")
		}
	}
}

func TestManagedAddressUnsupportedPlatform(t *testing.T) {
	_, _, target := addressFixture("192.0.2.10/32")
	m := startAddressManager(t.Context(), "test-node", []state.ManagedAddress{target.ManagedAddress}, nil, nil)
	defer m.Close()
	m.Set(target.Prefix, true)
	ready, reason := m.Status(target.Prefix)
	require.False(t, ready)
	require.Equal(t, "address_unsupported", reason)
}

func TestManagedAddressWithdrawalDuringBind(t *testing.T) {
	_, b, target := addressFixture("192.0.2.8/32")
	p := target.Prefix
	started, release := make(chan struct{}), make(chan struct{})
	b.beforeChange = func() {
		b.beforeChange = nil
		close(started)
		<-release
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	wake := make(chan struct{}, 1)
	m := startAddressManager(ctx, "test-node", []state.ManagedAddress{target.ManagedAddress}, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}, b)
	defer m.Close()
	m.Set(p, true)
	select {
	case <-started:
	case <-ctx.Done():
		close(release)
		t.Fatal("bind not issued")
	}
	m.Set(p, false)
	ready, reason := m.Status(p)
	close(release)
	require.False(t, ready)
	require.Equal(t, "pending", reason)
	for {
		select {
		case <-wake:
			ready, reason = m.Status(p)
			require.False(t, ready)
			if reason == "" {
				m.Close()
				require.Empty(t, b.aliases)
				require.Equal(t, []addressOperation{addressAdd, addressRemove}, b.changes)
				return
			}
		case <-ctx.Done():
			t.Fatal("withdrawal never confirmed")
		}
	}
}
