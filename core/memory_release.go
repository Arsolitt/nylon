package core

import (
	"runtime/debug"
	"time"

	"github.com/encodeous/nylon/state"
)

const defaultMemoryIdleRelease = 5 * time.Minute

// resolveMemoryIdleRelease returns the configured idle release interval, or
// the default when unset. A non-positive interval would otherwise panic in
// time.NewTicker, so it falls back as well.
func resolveMemoryIdleRelease(cfg *state.LocalCfg) time.Duration {
	if cfg != nil && cfg.MemoryIdleRelease != nil && *cfg.MemoryIdleRelease > 0 {
		return *cfg.MemoryIdleRelease
	}
	return defaultMemoryIdleRelease
}

// memoryIdleRelease tracks data-plane activity and releases heap memory once
// after a full idle interval. It re-arms only when the activity counter moves.
type memoryIdleRelease struct {
	interval     time.Duration
	lastActivity uint64
	lastChange   time.Time
	released     bool
	now          func() time.Time
	free         func()
}

func newMemoryIdleRelease(interval time.Duration, activity uint64, now func() time.Time, free func()) *memoryIdleRelease {
	return &memoryIdleRelease{
		interval:     interval,
		lastActivity: activity,
		lastChange:   now(),
		now:          now,
		free:         free,
	}
}

func (m *memoryIdleRelease) tick(activity uint64) {
	if activity != m.lastActivity {
		m.lastActivity = activity
		m.lastChange = m.now()
		m.released = false
		return
	}
	if m.released {
		return
	}
	if m.now().Sub(m.lastChange) >= m.interval {
		m.free()
		m.released = true
	}
}

func (n *Nylon) startMemoryIdleRelease() {
	if n.Device == nil {
		return
	}
	interval := resolveMemoryIdleRelease(&n.LocalCfg)
	period := interval / 4
	if period > time.Second {
		period = time.Second
	}
	if period < 10*time.Millisecond {
		period = 10 * time.Millisecond
	}
	tracker := newMemoryIdleRelease(interval, n.Device.Activity(), time.Now, debug.FreeOSMemory)
	go func() {
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		for {
			select {
			case <-n.Context.Done():
				return
			case <-ticker.C:
			}
			tracker.tick(n.Device.Activity())
		}
	}()
}
