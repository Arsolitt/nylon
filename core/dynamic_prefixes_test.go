package core

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/fsnotify/fsnotify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func staticDynPrefix(prefix netip.Prefix, metric uint32) state.PrefixHealthWrapper {
	return state.PrefixHealthWrapper{PrefixHealth: &state.StaticPrefixHealth{
		Prefix: prefix,
		Metric: metric,
	}}
}

func TestParseDynamicPrefixFileValidEntries(t *testing.T) {
	data := `{
		"version": 1,
		"prefixes": [
			{"type": "static", "prefix": "10.42.1.0/24", "metric": 5},
			{"type": "static", "prefix": "10.42.2.0/24"},
			{"type": "ping", "prefix": "10.1.0.0/24", "addr": "10.1.0.8", "delay": "10s", "max_failures": 3, "bind_if": "eth0", "metric": 5},
			{"type": "http", "prefix": "10.2.0.0/24", "url": "http://example.com/healthz", "delay": "1m30s", "metric": 5}
		]
	}`

	entries, errs := parseDynamicPrefixFile("valid.json", []byte(data))
	assert.Empty(t, errs)
	assert.Len(t, entries, 4)

	static, ok := entries[0].PrefixHealth.(*state.StaticPrefixHealth)
	assert.True(t, ok)
	assert.Equal(t, netip.MustParsePrefix("10.42.1.0/24"), static.Prefix)
	assert.Equal(t, uint32(5), static.Metric)

	staticDefault, ok := entries[1].PrefixHealth.(*state.StaticPrefixHealth)
	assert.True(t, ok)
	assert.Equal(t, uint32(0), staticDefault.Metric)

	ping, ok := entries[2].PrefixHealth.(*state.PingPrefixHealth)
	assert.True(t, ok)
	assert.Equal(t, netip.MustParsePrefix("10.1.0.0/24"), ping.Prefix)
	assert.Equal(t, netip.MustParseAddr("10.1.0.8"), ping.Addr)
	requireDuration(t, ping.Delay, 10*time.Second)
	requireInt(t, ping.MaxFailures, 3)
	assert.Equal(t, "eth0", ping.BindIf)
	requireMetric(t, ping.Metric, 5)

	httpEntry, ok := entries[3].PrefixHealth.(*state.HTTPPrefixHealth)
	assert.True(t, ok)
	assert.Equal(t, netip.MustParsePrefix("10.2.0.0/24"), httpEntry.Prefix)
	assert.Equal(t, "http://example.com/healthz", httpEntry.URL)
	requireDuration(t, httpEntry.Delay, 90*time.Second)
	requireMetric(t, httpEntry.Metric, 5)
}

func TestParseDynamicPrefixFileSkipsWholeFile(t *testing.T) {
	for name, data := range map[string]string{
		"bad json":      `{`,
		"not an object": `[1, 2, 3]`,
		"version 2":     `{"version": 2, "prefixes": [{"type": "static", "prefix": "10.0.0.0/24"}]}`,
		"no version":    `{"prefixes": [{"type": "static", "prefix": "10.0.0.0/24"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			entries, errs := parseDynamicPrefixFile("bad.json", []byte(data))
			assert.Empty(t, entries)
			assert.Len(t, errs, 1)
			assert.Contains(t, errs[0].Error(), "skipping file")
		})
	}
}

func TestParseDynamicPrefixFileRejectsInvalidEntries(t *testing.T) {
	data := `{
		"version": 1,
		"prefixes": [
			{"type": "static", "prefix": "10.0.0.0/24"},
			{"type": "gre", "prefix": "10.0.1.0/24"},
			{"type": "static", "prefix": "10.0.0.1/24"},
			{"type": "static", "prefix": "not-a-prefix"},
			{"type": "ping", "prefix": "10.0.2.0/24"},
			{"type": "ping", "prefix": "10.0.3.0/24", "addr": "not-an-addr"},
			{"type": "ping", "prefix": "10.0.4.0/24", "addr": "10.0.4.8", "delay": "fast"},
			{"type": "http", "prefix": "10.0.5.0/24"},
			{"type": "http", "prefix": "10.0.6.0/24", "url": "http://example.com/", "delay": "nope"}
		]
	}`

	entries, errs := parseDynamicPrefixFile("mixed.json", []byte(data))
	require.Len(t, entries, 8)
	assert.Len(t, errs, 8)
	assert.Equal(t, netip.MustParsePrefix("10.0.0.0/24"), entries[0].GetPrefix())
	for _, entry := range entries[1:] {
		assert.IsType(t, state.InvalidPrefixHealth{}, entry.PrefixHealth)
		assert.Equal(t, entry.GetPrefix().Masked(), entry.GetPrefix())
	}
}

func TestDynamicPrefixInvalidChecksCannotFallBackToStatic(t *testing.T) {
	dir := t.TempDir()
	first := `{"version":1,"prefixes":[
		{"type":"ping","prefix":"10.0.0.1/32","addr":"not-an-ip","metric":"sensitive-value"},
		{"type":"static","prefix":"10.0.0.1/32"},
		{"type":"profile","prefix":"10.0.0.2/32","profile":"service","args":["sensitive-value"]},
		{"type":"tcp","prefix":"10.0.0.3/32","address":"localhost:443","delay":"5s"},
		{"type":"profile","prefix":"10.0.0.4/32","profile":"service","metric":0}
	]}`
	second := `{"version":1,"prefixes":[
		{"type":"static","prefix":"10.0.0.2/32"},
		{"type":"static","prefix":"10.0.0.5/32"}
	]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.json"), []byte(first), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.json"), []byte(second), 0o600))
	var logs strings.Builder
	entries := scanDynamicPrefixDir(slog.New(slog.NewTextHandler(&logs, nil)), dir)
	require.Len(t, entries, 5)
	for _, entry := range entries[:2] {
		assert.IsType(t, state.InvalidPrefixHealth{}, entry.PrefixHealth)
	}
	assert.IsType(t, &state.TCPPrefixHealth{}, entries[2].PrefixHealth)
	require.IsType(t, &state.ProfilePrefixHealth{}, entries[3].PrefixHealth)
	requireMetric(t, entries[3].PrefixHealth.(*state.ProfilePrefixHealth).Metric, 0)
	assert.Equal(t, netip.MustParsePrefix("10.0.0.5/32"), entries[4].GetPrefix())
	assert.NotContains(t, logs.String(), "sensitive-value")
}

func TestDynamicPrefixInvalidReplacementWithdrawsOnlyItsRoute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.json")
	n := newWatchedNylon(t, dir, 1)
	vip := netip.MustParsePrefix("10.99.0.1/32")
	other := netip.MustParsePrefix("10.99.0.2/32")
	shadow := `{"version":1,"prefixes":[
		{"type":"static","prefix":"10.99.0.1/32"},
		{"type":"static","prefix":"10.99.0.2/32","metric":2}
	]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.json"), []byte(shadow), 0o600))
	replace := func(data string) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
		n.applyDynamicPrefixes(scanDynamicPrefixDir(n.Log, dir))
		require.Contains(t, n.RouterState.Advertised, vip)
		require.Contains(t, n.RouterState.Advertised, other)
		assert.Equal(t, uint32(2), n.RouterState.Advertised[other].MetricFn())
	}
	replace(dynamicPrefixVIPFile)
	assert.Equal(t, uint32(5), n.RouterState.Advertised[vip].MetricFn())
	replace(`{"version":1,"prefixes":[{"type":"ping","prefix":"10.99.0.1/32","addr":"invalid"}]}`)
	assert.Equal(t, uint32(state.INF), n.RouterState.Advertised[vip].MetricFn())
	for _, row := range n.healthRows() {
		if row.Prefix == vip {
			assert.Equal(t, "config_error", row.Health.Status)
		}
	}
	replace(dynamicPrefixVIPFile)
	assert.Equal(t, uint32(5), n.RouterState.Advertised[vip].MetricFn())
}

func TestScanDynamicPrefixDir(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("empty dir", func(t *testing.T) {
		assert.Empty(t, scanDynamicPrefixDir(log, t.TempDir()))
	})

	t.Run("missing dir", func(t *testing.T) {
		assert.Nil(t, scanDynamicPrefixDir(log, filepath.Join(t.TempDir(), "missing")))
	})

	t.Run("conflict, union and filtering", func(t *testing.T) {
		dir := t.TempDir()
		// non-json files must be ignored
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(`{"version":1,"prefixes":[]}`), 0o644))
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "10-x.json.swp"), []byte("junk"), 0o644))
		// lexicographic conflict: a.json wins over b.json for 10.0.0.0/24
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"version":1,"prefixes":[{"type":"static","prefix":"10.0.0.0/24","metric":7}]}`), 0o644))
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"version":1,"prefixes":[{"type":"static","prefix":"10.0.0.0/24","metric":9},{"type":"static","prefix":"10.0.1.0/24","metric":3}]}`), 0o644))
		// structurally invalid files are skipped, others still apply
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "c.json"), []byte(`{`), 0o644))
		assert.NoError(t, os.WriteFile(filepath.Join(dir, "d.json"), []byte(`{"version":1,"prefixes":[{"type":"static","prefix":"10.0.2.0/24"}]}`), 0o644))

		entries := scanDynamicPrefixDir(log, dir)
		assert.Len(t, entries, 3)

		metric, ok := entries[0].StaticMetric()
		assert.True(t, ok)
		assert.Equal(t, uint32(7), metric, "a.json must win the 10.0.0.0/24 conflict")
		assert.Equal(t, netip.MustParsePrefix("10.0.0.0/24"), entries[0].GetPrefix())
		assert.Equal(t, netip.MustParsePrefix("10.0.1.0/24"), entries[1].GetPrefix())
		assert.Equal(t, netip.MustParsePrefix("10.0.2.0/24"), entries[2].GetPrefix())
	})
}

func TestInjectDynamicPrefixes(t *testing.T) {
	t.Run("appends non-conflicting and rejects central conflicts", func(t *testing.T) {
		centralPrefix := netip.MustParsePrefix("10.0.0.0/24")
		dynamicPrefix := netip.MustParsePrefix("10.9.0.0/24")
		n := testNylonWithPrefixes(staticDynPrefix(centralPrefix, 42))
		n.dynamicPrefixes = []state.PrefixHealthWrapper{
			staticDynPrefix(centralPrefix, 7), // conflicts with central; central wins
			staticDynPrefix(dynamicPrefix, 5),
		}

		n.injectDynamicPrefixes(&n.CentralCfg)

		node := n.GetNode(n.Id)
		assert.Len(t, node.Prefixes, 2)
		metric, ok := node.Prefixes[0].StaticMetric()
		assert.True(t, ok)
		assert.Equal(t, uint32(42), metric, "central metric must be preserved on conflict")
		metric, ok = node.Prefixes[1].StaticMetric()
		assert.True(t, ok)
		assert.Equal(t, uint32(5), metric)
		assert.Equal(t, dynamicPrefix, node.Prefixes[1].GetPrefix())
	})

	t.Run("reserves implicit and attached passive prefixes but allows anycast", func(t *testing.T) {
		n := testNylonWithPrefixes()
		self := netip.MustParseAddr("10.0.0.1")
		client := netip.MustParseAddr("10.0.0.2")
		passive := netip.MustParsePrefix("10.1.0.0/16")
		remote := netip.MustParsePrefix("10.2.0.0/16")
		moreSpecific := netip.MustParsePrefix("10.1.1.0/24")
		n.Routers[0].Addresses = []netip.Addr{{}, self}
		n.Clients = []state.ClientCfg{
			{NodeCfg: state.NodeCfg{Id: "attached", Addresses: []netip.Addr{client}, Prefixes: []state.PrefixHealthWrapper{staticDynPrefix(passive, 0)}}},
			{NodeCfg: state.NodeCfg{Id: "remote", Prefixes: []state.PrefixHealthWrapper{staticDynPrefix(remote, 0)}}},
		}
		n.Graph = []string{"node, attached"}
		for _, prefix := range []netip.Prefix{state.AddrToPrefix(self), state.AddrToPrefix(client), passive, remote, moreSpecific} {
			n.dynamicPrefixes = append(n.dynamicPrefixes, staticDynPrefix(prefix, 0))
		}
		n.injectDynamicPrefixes(&n.CentralCfg)
		assert.Equal(t, []netip.Prefix{remote, moreSpecific}, readNodePrefixes(n))
	})

	t.Run("nil local node is a no-op", func(t *testing.T) {
		n := testNylonWithPrefixes()
		n.dynamicPrefixes = []state.PrefixHealthWrapper{staticDynPrefix(netip.MustParsePrefix("10.9.0.0/24"), 5)}
		empty := state.CentralCfg{}
		n.injectDynamicPrefixes(&empty) // must not panic
		assert.Empty(t, empty.Routers)
	})
}

func TestApplyCentralConfigDynamicPrefixRoundTrip(t *testing.T) {
	vip := netip.MustParsePrefix("10.99.0.1/32")
	n := testNylonWithPrefixes()
	n.DynamicPrefixesDir = t.TempDir() // enables injection
	n.dynamicPrefixes = []state.PrefixHealthWrapper{staticDynPrefix(vip, 0)}

	result, err := n.ApplyCentralConfig(&n.CentralCfg)
	assert.NoError(t, err)
	assert.Equal(t, ApplyApplied, result)

	// the committed config carries the dynamic prefix and advertises it
	node := n.GetNode(n.Id)
	found := false
	for _, p := range node.Prefixes {
		if p.GetPrefix() == vip {
			found = true
		}
	}
	assert.True(t, found, "committed config must contain the dynamic prefix")
	_, advertised := n.RouterState.Advertised[vip]
	assert.True(t, advertised, "dynamic prefix must be advertised")

	// the pristine snapshot stays free of dynamic state
	assert.NotNil(t, n.centralCfgPristine)
	for _, p := range n.centralCfgPristine.GetNode(n.LocalCfg.Id).Prefixes {
		assert.NotEqual(t, vip, p.GetPrefix())
	}

	// steady state: re-applying the pristine config with unchanged files is a noop
	result, err = n.ApplyCentralConfig(n.centralCfgPristine)
	assert.NoError(t, err)
	assert.Equal(t, ApplyNoop, result)
}

func requireDuration(t *testing.T, got *time.Duration, want time.Duration) {
	t.Helper()
	if assert.NotNil(t, got) {
		assert.Equal(t, want, *got)
	}
}

func requireInt(t *testing.T, got *int, want int) {
	t.Helper()
	if assert.NotNil(t, got) {
		assert.Equal(t, want, *got)
	}
}

func requireMetric(t *testing.T, got *uint32, want uint32) {
	t.Helper()
	if assert.NotNil(t, got) {
		assert.Equal(t, want, *got)
	}
}

func TestCheckPrefixDynamicRanges(t *testing.T) {
	centralPrefix := netip.MustParsePrefix("10.0.0.0/24")
	n := testNylonWithPrefixes(staticDynPrefix(centralPrefix, 0))
	n.router.log = n.Log // checkPrefix warns through the router logger

	// exact central prefixes are always accepted
	assert.True(t, n.checkPrefix(centralPrefix))

	// without ranges, unknown prefixes are rejected (fail-closed default)
	assert.False(t, n.checkPrefix(netip.MustParsePrefix("10.99.0.1/32")))

	n.DynamicPrefixRanges = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}

	// subnets of a declared range are accepted
	assert.True(t, n.checkPrefix(netip.MustParsePrefix("10.99.0.0/24")))
	assert.True(t, n.checkPrefix(netip.MustParsePrefix("10.99.0.1/32")))
	// supernets of a declared range are not
	assert.False(t, n.checkPrefix(netip.MustParsePrefix("10.99.0.0/16")))
	// prefixes outside the range are still rejected
	assert.False(t, n.checkPrefix(netip.MustParsePrefix("10.99.1.0/24")))
}

const dynamicPrefixVIPFile = `{"version":1,"prefixes":[{"type":"static","prefix":"10.99.0.1/32","metric":5}]}`

func TestDynamicPrefixUpdatesCoalesceBeforeDispatch(t *testing.T) {
	n := newWatchedNylon(t, t.TempDir(), 1)
	vip := netip.MustParsePrefix("10.99.0.1/32")
	var updates dynamicPrefixUpdates
	require.True(t, updates.publish([]state.PrefixHealthWrapper{staticDynPrefix(vip, 5)}))
	updates.invalidate()
	require.NoError(t, updates.apply(n))
	assert.NotContains(t, readNodePrefixes(n), vip, "a known stale snapshot must not advertise during debounce")
	require.True(t, updates.publish([]state.PrefixHealthWrapper{staticDynPrefix(vip, 5)}))
	require.False(t, updates.publish(nil))
	require.NoError(t, updates.apply(n))
	assert.NotContains(t, readNodePrefixes(n), vip)
	require.True(t, updates.publish([]state.PrefixHealthWrapper{staticDynPrefix(vip, 7)}))
	require.NoError(t, updates.apply(n))
	assert.Contains(t, readNodePrefixes(n), vip)
	assert.False(t, updates.publish([]state.PrefixHealthWrapper{staticDynPrefix(vip, 7)}))
	require.True(t, updates.publish(nil))
	n.Cancel(nil)
	require.NoError(t, updates.apply(n))
	assert.Contains(t, readNodePrefixes(n), vip, "cancelled dispatch must not mutate router state")
}

// newWatchedNylon builds a Nylon wired for the watcher: cancelled through
// t.Cleanup and never attached to a real main loop.
func newWatchedNylon(t *testing.T, dir string, dispatchCap int) *Nylon {
	t.Helper()
	n := testNylonWithPrefixes()
	n.DynamicPrefixesDir = dir
	pristine, err := n.Clone()
	if err != nil {
		t.Fatalf("clone central config: %v", err)
	}
	n.centralCfgPristine = pristine
	ctx, cancel := context.WithCancelCause(context.Background())
	n.Context = ctx
	n.Cancel = cancel
	n.DispatchChannel = make(chan func() error, dispatchCap)
	t.Cleanup(func() {
		cancel(nil)
		n.stopHealth()
	})
	return n
}

// startDynamicPrefixWatcher runs the watcher in the background and blocks the
// test cleanup until the watcher has observed cancellation and exited.
func startDynamicPrefixWatcher(t *testing.T, n *Nylon, dir string) {
	t.Helper()
	startWatchLoop(t, n, func() { n.watchDynamicPrefixes(dir) })
}

func startWatchLoop(t *testing.T, n *Nylon, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		run()
	}()
	t.Cleanup(func() {
		n.Cancel(nil)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("dynamic prefix watcher did not exit after cancellation")
		}
	})
}

func receiveDynamicPrefixDispatch(t *testing.T, n *Nylon, timeout time.Duration) func() error {
	t.Helper()
	select {
	case fun := <-n.DispatchChannel:
		return fun
	case <-time.After(timeout):
		t.Fatalf("no dynamic prefix rescan dispatched within %s", timeout)
		return nil
	}
}

func readNodePrefixes(n *Nylon) []netip.Prefix {
	node := n.TryGetNode(n.Id)
	if node == nil {
		return nil
	}
	prefixes := make([]netip.Prefix, 0, len(node.Prefixes))
	for _, p := range node.Prefixes {
		prefixes = append(prefixes, p.GetPrefix())
	}
	return prefixes
}

func TestWatchDynamicPrefixesRescansFilesCreatedBeforeAdd(t *testing.T) {
	dir := t.TempDir()
	// The file exists before the watch is registered, so inotify delivers no
	// event for it; only the post-Add rescan can announce it.
	if err := os.WriteFile(filepath.Join(dir, "10-vip.json"), []byte(dynamicPrefixVIPFile), 0o644); err != nil {
		t.Fatalf("write dynamic prefix file: %v", err)
	}

	n := newWatchedNylon(t, dir, 8)
	startDynamicPrefixWatcher(t, n, dir)

	rescan := receiveDynamicPrefixDispatch(t, n, 5*time.Second)
	if err := rescan(); err != nil {
		t.Fatalf("rescan: %v", err)
	}
	assert.Contains(t, readNodePrefixes(n), netip.MustParsePrefix("10.99.0.1/32"))
}

func TestWatchDynamicPrefixesRetriesWhenDispatchChannelFull(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "10-vip.json"), []byte(dynamicPrefixVIPFile), 0o644); err != nil {
		t.Fatalf("write dynamic prefix file: %v", err)
	}

	n := newWatchedNylon(t, dir, 1)
	n.DispatchChannel <- func() error { return nil }
	retried := make(chan struct{})
	startWatchLoop(t, n, func() {
		first := true
		n.runDynamicPrefixWatcher(dir, func() (*fsnotify.Watcher, error) {
			if first {
				first = false
				return nil, os.ErrPermission
			}
			select {
			case <-retried:
			default:
				close(retried)
			}
			return fsnotify.NewWatcher()
		})
	})
	// The fallback scan has finished, and dispatch is still full. Neither
	// backend recovery nor delivery of the pending snapshot may be lost.
	select {
	case <-retried:
	case <-time.After(5 * time.Second):
		t.Fatal("notification backend did not recover while dispatch was full")
	}
	<-n.DispatchChannel // release the blocker
	rescan := receiveDynamicPrefixDispatch(t, n, 5*time.Second)
	require.NoError(t, rescan())
	assert.Contains(t, readNodePrefixes(n), netip.MustParsePrefix("10.99.0.1/32"))
}

func TestWatchDynamicPrefixesWithdrawsAndRecoversAfterDirectoryReplacement(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "prefixes")
	vip := netip.MustParsePrefix("10.99.0.1/32")
	writeVIP := func() {
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "10-vip.json"), []byte(dynamicPrefixVIPFile), 0o600))
	}
	writeVIP()
	n := newWatchedNylon(t, dir, 1)
	startDynamicPrefixWatcher(t, n, dir)
	apply := func() {
		t.Helper()
		require.NoError(t, receiveDynamicPrefixDispatch(t, n, 8*time.Second)())
	}
	apply()
	require.Contains(t, readNodePrefixes(n), vip)

	require.NoError(t, os.Rename(dir, filepath.Join(root, "old")))
	apply()
	assert.NotContains(t, readNodePrefixes(n), vip)
	assert.NotContains(t, n.RouterState.Advertised, vip)
	writeVIP()
	apply()
	assert.Contains(t, readNodePrefixes(n), vip)

	bad := filepath.Join(dir, "replacement.tmp")
	require.NoError(t, os.WriteFile(bad, []byte(`{`), 0o600))
	require.NoError(t, os.Rename(bad, filepath.Join(dir, "10-vip.json")))
	apply()
	assert.NotContains(t, readNodePrefixes(n), vip)
}

func TestWatchDynamicPrefixesRecoversFromNotificationError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vip.json")
	require.NoError(t, os.WriteFile(path, []byte(dynamicPrefixVIPFile), 0o600))
	n := newWatchedNylon(t, dir, 1)
	opened := make(chan *fsnotify.Watcher, 2)
	startWatchLoop(t, n, func() {
		n.runDynamicPrefixWatcher(dir, func() (*fsnotify.Watcher, error) {
			w, err := fsnotify.NewWatcher()
			if err == nil {
				select {
				case opened <- w:
				case <-n.Context.Done():
				}
			}
			return w, err
		})
	})
	require.NoError(t, receiveDynamicPrefixDispatch(t, n, 5*time.Second)())
	vip := netip.MustParsePrefix("10.99.0.1/32")
	require.Contains(t, readNodePrefixes(n), vip)
	nextWatch := func() *fsnotify.Watcher {
		t.Helper()
		select {
		case w := <-opened:
			return w
		case <-time.After(5 * time.Second):
			t.Fatal("notification backend did not open")
			return nil
		}
	}
	first := nextWatch()
	// Simulate missed notifications before an overflow report.
	require.NoError(t, first.Remove(dir))
	require.NoError(t, os.Remove(path))
	select {
	case first.Errors <- fsnotify.ErrEventOverflow:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not process overflow")
	}
	nextWatch()
	require.NoError(t, receiveDynamicPrefixDispatch(t, n, 5*time.Second)())
	assert.NotContains(t, readNodePrefixes(n), vip)
	require.NoError(t, os.WriteFile(path, []byte(dynamicPrefixVIPFile), 0o600))
	require.NoError(t, receiveDynamicPrefixDispatch(t, n, 5*time.Second)())
	assert.Contains(t, readNodePrefixes(n), vip)
}
