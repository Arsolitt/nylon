package core

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/state"
	"github.com/fsnotify/fsnotify"
)

const (
	dynamicPrefixDebounce = 250 * time.Millisecond
	dynamicPrefixRetry    = time.Second
	// Repair lost events and watches still attached to a replaced inode.
	dynamicPrefixReconcile = 5 * time.Second
)

type dynPrefixFile struct {
	Version  int               `json:"version"`
	Prefixes []json.RawMessage `json:"prefixes"`
}

// Decode each entry separately: even a field of the wrong JSON type must not
// withdraw unrelated prefixes. Never log raw decoder errors or probe inputs.
func parseDynamicPrefixFile(name string, data []byte) ([]state.PrefixHealthWrapper, []error) {
	var file dynPrefixFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, []error{fmt.Errorf("%s: skipping file: invalid JSON document", name)}
	}
	if file.Version != 1 {
		return nil, []error{fmt.Errorf("%s: skipping file: unsupported version %d", name, file.Version)}
	}
	if file.Prefixes == nil {
		return nil, []error{fmt.Errorf("%s: skipping file: expected prefixes array", name)}
	}
	entries := make([]state.PrefixHealthWrapper, 0, len(file.Prefixes))
	var errs []error
	for i, raw := range file.Prefixes {
		entry, err := state.DecodeHealthJSON(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: entry %d: invalid prefix health configuration", name, i))
			// An identifiable bad check must still win over a later static
			// duplicate, including one in the same file.
			var key struct {
				Prefix netip.Prefix `json:"prefix"`
			}
			if json.Unmarshal(raw, &key) != nil || !key.Prefix.IsValid() {
				continue
			}
			entry = state.PrefixHealthWrapper{PrefixHealth: state.InvalidPrefixHealth{Prefix: key.Prefix.Masked()}}
		}
		entries = append(entries, entry)
	}
	return entries, errs
}

// os.ReadDir returns lexicographic filename order; first declaration wins.
func scanDynamicPrefixDir(logger *slog.Logger, dir string) []state.PrefixHealthWrapper {
	dirents, err := os.ReadDir(dir)
	if err != nil {
		logger.Error("cannot read dynamic prefixes dir", "dir", dir, "error", err)
		return nil
	}
	var result []state.PrefixHealthWrapper
	seen := make(map[netip.Prefix]string)
	for _, dirent := range dirents {
		if dirent.IsDir() || !strings.HasSuffix(dirent.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, dirent.Name())
		// In particular, never open a named pipe for a blocking read.
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			logger.Error("dynamic prefix file is unavailable or not regular", "file", dirent.Name(), "error", err)
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			logger.Error("cannot read dynamic prefix file", "file", dirent.Name(), "error", err)
			continue
		}
		entries, errs := parseDynamicPrefixFile(dirent.Name(), data)
		for _, parseErr := range errs {
			logger.Error("invalid dynamic prefix file", "error", parseErr)
		}
		for _, entry := range entries {
			prefix := entry.GetPrefix()
			if keptFrom, dup := seen[prefix]; dup {
				logger.Warn("duplicate dynamic prefix; keeping the first entry",
					"prefix", prefix, "kept_from", keptFrom, "dropped_from", dirent.Name())
				continue
			}
			seen[prefix] = dirent.Name()
			result = append(result, entry)
		}
	}
	return result
}

func (n *Nylon) loadDynamicPrefixesDir() {
	n.dynamicPrefixes = scanDynamicPrefixDir(n.Log.With("module", log.ScopePrefixes), n.DynamicPrefixesDir)
}

func (n *Nylon) injectDynamicPrefixes(cfg *state.CentralCfg) {
	node := cfg.TryGetNode(n.Id)
	if node == nil || len(n.dynamicPrefixes) == 0 {
		return
	}
	// Passive peers share our local advertisement table. Remote routers and
	// unattached clients do not: an exact match there may be intentional anycast.
	central := make(map[netip.Prefix]struct{}, len(node.Prefixes))
	reserve := func(owner *state.NodeCfg) {
		for _, existing := range owner.Prefixes {
			central[existing.GetPrefix().Masked()] = struct{}{}
		}
		for _, addr := range owner.Addresses {
			if addr.IsValid() {
				central[state.AddrToPrefix(addr)] = struct{}{}
			}
		}
	}
	reserve(node)
	if len(cfg.Clients) != 0 {
		for _, peer := range cfg.GetPeers(n.Id) {
			if cfg.IsClient(peer) {
				reserve(cfg.TryGetNode(peer))
			}
		}
	}
	for _, entry := range n.dynamicPrefixes {
		prefix := entry.GetPrefix()
		if _, ok := central[prefix]; ok {
			n.Log.With("module", log.ScopePrefixes).Error("dynamic prefix conflicts with central config; rejecting entry", "prefix", prefix)
			continue
		}
		central[prefix] = struct{}{}
		node.Prefixes = append(node.Prefixes, entry)
	}
}

// Only one dispatch can be outstanding. While dispatch is busy the watcher
// replaces its pending snapshot, without blocking event processing.
type dynamicPrefixUpdates struct {
	latest atomic.Pointer[[]state.PrefixHealthWrapper]
	last   *[]state.PrefixHealthWrapper // watcher goroutine only
	stale  []state.PrefixHealthWrapper  // identity marker, distinct from an empty directory
}

func (u *dynamicPrefixUpdates) publish(entries []state.PrefixHealthWrapper) bool {
	if u.last != nil && reflect.DeepEqual(*u.last, entries) {
		return false
	}
	u.last = &entries
	return u.latest.Swap(&entries) == nil
}

// Do not dispatch a known-obsolete advertisement during the debounce window.
// Preserve the queued callback so the next scan can reuse it if still pending.
func (u *dynamicPrefixUpdates) invalidate() {
	if u.last != nil && u.latest.CompareAndSwap(u.last, &u.stale) {
		u.last = nil
	}
}

func (u *dynamicPrefixUpdates) apply(n *Nylon) error {
	entries := u.latest.Swap(nil)
	if entries != &u.stale && n.Context.Err() == nil {
		n.applyDynamicPrefixes(*entries)
	}
	return nil
}

func (n *Nylon) watchDynamicPrefixes(dir string) {
	n.runDynamicPrefixWatcher(dir, fsnotify.NewWatcher)
}

func (n *Nylon) runDynamicPrefixWatcher(dir string, open func() (*fsnotify.Watcher, error)) {
	logger := n.Log.With("module", log.ScopePrefixes)
	dir = filepath.Clean(dir)
	var updates dynamicPrefixUpdates
	apply := func() error { return updates.apply(n) }
	var dispatch chan<- func() error
	var watcher *fsnotify.Watcher
	var watched os.FileInfo
	var events <-chan fsnotify.Event
	var failures <-chan error
	closeWatch := func() {
		if watcher != nil {
			_ = watcher.Close()
			watcher, watched, events, failures = nil, nil, nil, nil
		}
	}
	defer closeWatch()

	// Poll even when the path or notification backend is unavailable. A missing
	// directory is an empty snapshot, never a reason to keep stale routes.
	reconcile := time.NewTimer(0)
	defer reconcile.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-n.Context.Done():
			return
		case dispatch <- apply:
			dispatch = nil
			continue
		case event, ok := <-events:
			updates.invalidate()
			if !ok || (event.Has(fsnotify.Remove|fsnotify.Rename) && filepath.Clean(event.Name) == dir) {
				closeWatch()
			} else {
				// Bound the delay even if a writer produces events continuously.
				if debounce == nil {
					debounce = time.After(dynamicPrefixDebounce)
				}
				continue
			}
		case err, ok := <-failures:
			updates.invalidate()
			if ok {
				logger.Error("dynamic prefixes watcher error", "error", err)
			}
			closeWatch()
		case <-reconcile.C:
		case <-debounce:
		}
		debounce = nil
		info, err := os.Stat(dir)
		if watcher != nil && (err != nil || !os.SameFile(info, watched)) {
			closeWatch()
		}
		if watcher == nil && err == nil && info.IsDir() {
			watcher, err = open()
			if err == nil {
				err = watcher.Add(dir)
			}
			if err != nil {
				logger.Error("cannot watch dynamic prefixes dir; polling", "dir", dir, "error", err)
				closeWatch()
			} else {
				watched, events, failures = info, watcher.Events, watcher.Errors
			}
		}
		// Scan after Add to catch one-shot writers during startup or recovery.
		entries := scanDynamicPrefixDir(logger, dir)
		if updates.publish(entries) {
			dispatch = n.DispatchChannel
		}
		if watcher == nil {
			reconcile.Reset(dynamicPrefixRetry)
		} else {
			reconcile.Reset(dynamicPrefixReconcile)
		}
	}
}
