package core

import (
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveMemoryIdleRelease(t *testing.T) {
	assert.Equal(t, 5*time.Minute, resolveMemoryIdleRelease(nil))
	assert.Equal(t, 5*time.Minute, resolveMemoryIdleRelease(&state.LocalCfg{}))

	zero := time.Duration(0)
	assert.Equal(t, 5*time.Minute, resolveMemoryIdleRelease(&state.LocalCfg{MemoryIdleRelease: &zero}))

	configured := 90 * time.Second
	assert.Equal(t, configured, resolveMemoryIdleRelease(&state.LocalCfg{MemoryIdleRelease: &configured}))
}

func TestMemoryIdleReleaseStateMachine(t *testing.T) {
	interval := 5 * time.Minute
	now := time.Unix(0, 0)
	releases := 0
	tracker := newMemoryIdleRelease(interval, 7, func() time.Time { return now }, func() { releases++ })

	// No release before the interval.
	now = now.Add(interval - time.Second)
	tracker.tick(7)
	assert.Equal(t, 0, releases)

	// One release at the interval.
	now = now.Add(time.Second)
	tracker.tick(7)
	assert.Equal(t, 1, releases)

	// Later idle ticks do not release again.
	now = now.Add(interval)
	tracker.tick(7)
	now = now.Add(interval)
	tracker.tick(7)
	assert.Equal(t, 1, releases)

	// Traffic resets the idle timer and clears the released state.
	now = now.Add(time.Second)
	tracker.tick(8)
	assert.Equal(t, 1, releases)
	now = now.Add(interval - time.Second)
	tracker.tick(8)
	assert.Equal(t, 1, releases)

	// A full idle interval after the traffic releases again.
	now = now.Add(time.Second)
	tracker.tick(8)
	assert.Equal(t, 2, releases)
}

func TestMemoryIdleReleaseTrafficClearsReleased(t *testing.T) {
	interval := time.Minute
	now := time.Unix(0, 0)
	released := false
	tracker := newMemoryIdleRelease(interval, 1, func() time.Time { return now }, func() { released = true })

	now = now.Add(interval)
	tracker.tick(1)
	require.True(t, released)

	// A counter change clears released without calling free.
	released = false
	now = now.Add(time.Second)
	tracker.tick(2)
	assert.False(t, released)
	now = now.Add(interval - time.Second)
	tracker.tick(2)
	assert.False(t, released)
	now = now.Add(time.Second)
	tracker.tick(2)
	assert.True(t, released)
}
