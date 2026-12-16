package state

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cacheTestTunables() *RouterTunables {
	tun := DefaultRouterTunables()
	tun.LinkDeadThreshold = time.Hour
	tun.MinimumConfidenceWindow = 2
	tun.WindowSamples = 64
	tun.ProbeDelay = time.Millisecond
	tun.ProbeTimeout = time.Second
	tun.LossDemotionThreshold = 0.4
	return &tun
}

func cacheDrivePing(ep *NylonEndpoint, ping time.Duration) {
	for range 120 {
		ep.UpdatePing(ping)
	}
}

func cacheActiveEndpoint(tun *RouterTunables, ping time.Duration) *NylonEndpoint {
	ep := NewEndpoint("127.0.0.1:0", false, nil, tun)
	ep.Renew()
	cacheDrivePing(ep, ping)
	return ep
}

func cacheColdEndpoint(tun *RouterTunables) *NylonEndpoint {
	return NewEndpoint("127.0.0.1:0", false, nil, tun)
}

func TestBestEndpointCache289Endpoints(t *testing.T) {
	tun := cacheTestTunables()
	eps := make([]Endpoint, 289)
	fast := cacheActiveEndpoint(tun, time.Millisecond)
	mid := cacheActiveEndpoint(tun, 5*time.Millisecond)
	slow := cacheActiveEndpoint(tun, 20*time.Millisecond)
	for i := range eps {
		eps[i] = cacheColdEndpoint(tun)
	}
	eps[3] = mid
	eps[144] = fast
	eps[288] = slow

	n := &Neighbour{Id: "n", Eps: eps}
	assert.Equal(t, Endpoint(fast), n.BestEndpoint())
	require.True(t, n.cacheValid)
	assert.Same(t, fast, n.cacheBest)

	assert.Equal(t, Endpoint(fast), n.BestEndpoint())

	// A cached best is returned without rescanning non-best entries.
	cold := eps[10].AsNylonEndpoint()
	cold.Lock()
	cold.lastHeardBack = time.Now()
	cold.history = []time.Duration{time.Microsecond, time.Microsecond}
	cold.dirty = true
	cold.expRTT = float64(time.Microsecond)
	cold.Unlock()
	assert.Equal(t, Endpoint(fast), n.BestEndpoint())
	cold.Lock()
	cold.lastHeardBack = time.Time{}
	cold.history = nil
	cold.expRTT = 0
	cold.Unlock()

	// A real mutation of a non-best endpoint invalidates the cache.
	eps[200] = cacheActiveEndpoint(tun, 500*time.Microsecond)
	cacheDrivePing(eps[200].AsNylonEndpoint(), 500*time.Microsecond)
	n.InvalidateEndpointCache()
	assert.Equal(t, eps[200], n.BestEndpoint())

	// UpdatePing on an existing non-best endpoint to become fastest.
	cacheDrivePing(fast, 100*time.Millisecond)
	assert.Equal(t, eps[200], n.BestEndpoint())
}

func TestBestEndpointCacheUpdatePingInvalidates(t *testing.T) {
	tun := cacheTestTunables()
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	c := cacheActiveEndpoint(tun, 20*time.Millisecond)
	n := &Neighbour{Id: "n", Eps: []Endpoint{c, a, b}}

	assert.Equal(t, Endpoint(a), n.BestEndpoint())

	// Non-best becomes fastest.
	cacheDrivePing(b, 200*time.Microsecond)
	assert.Equal(t, Endpoint(b), n.BestEndpoint())

	// Best becomes slower than another endpoint.
	cacheDrivePing(b, 50*time.Millisecond)
	got := n.BestEndpoint()
	assert.NotEqual(t, b, got)
	assert.Contains(t, []Endpoint{a, c}, got)

	// Drive the current best slower than the remaining endpoint.
	cur := got.(*NylonEndpoint)
	other := a
	if cur == a {
		other = c
	}
	cacheDrivePing(cur, 200*time.Millisecond)
	assert.Equal(t, Endpoint(other), n.BestEndpoint())
}

func TestBestEndpointCacheRenewActivationInvalidates(t *testing.T) {
	tun := cacheTestTunables()
	a := cacheActiveEndpoint(tun, 2*time.Second)
	b := NewEndpoint("127.0.0.1:0", false, nil, tun)
	cacheDrivePing(b, time.Microsecond)
	assert.False(t, b.IsActive())
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b}}

	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	epoch := n.cacheEpoch.Load()

	b.Renew()
	assert.True(t, b.IsActive())
	assert.Greater(t, n.cacheEpoch.Load(), epoch)
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
}

func TestBestEndpointCacheRecordProbeLossInvalidates(t *testing.T) {
	tun := cacheTestTunables()
	tun.MinimumConfidenceWindow = 5
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	for range 5 {
		a.RecordProbe(true)
		b.RecordProbe(true)
	}
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b}}
	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	epoch := n.cacheEpoch.Load()

	for range 20 {
		a.RecordProbe(false)
	}
	assert.Equal(t, INF, a.Metric())
	assert.Greater(t, n.cacheEpoch.Load(), epoch)
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
}

func TestBestEndpointCacheTimeExpiryRescans(t *testing.T) {
	tun := cacheTestTunables()
	tun.LinkDeadThreshold = 20 * time.Millisecond
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b}}
	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	require.True(t, n.cacheValid)

	a.Lock()
	a.lastHeardBack = time.Now().Add(-2 * tun.LinkDeadThreshold)
	a.Unlock()
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
	assert.Same(t, b, n.cacheBest)

	b.Lock()
	b.lastHeardBack = time.Now().Add(-2 * tun.LinkDeadThreshold)
	b.Unlock()
	assert.Nil(t, n.BestEndpoint())
	assert.True(t, n.cacheValid)
	assert.Nil(t, n.cacheBest)
}

func TestBestEndpointCacheQuarantineInvalidates(t *testing.T) {
	tun := cacheTestTunables()
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b}}
	n.Plan.applied = []LinkKey{a.LinkKey(), b.LinkKey()}
	planner := NewLinkPlanner(1, nil)

	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	epoch := n.cacheEpoch.Load()

	a.Lock()
	a.lastHeardBack = time.Now().Add(-2 * tun.LinkDeadThreshold)
	a.Unlock()
	now := time.Now()
	changed := planner.QuarantineSilent(n, tun, now)
	require.True(t, changed)
	assert.True(t, a.IsQuarantined())
	assert.Greater(t, n.cacheEpoch.Load(), epoch)
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
}

func TestBestEndpointCacheShapeAndInvalidate(t *testing.T) {
	tun := cacheTestTunables()
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	s := cacheActiveEndpoint(tun, 20*time.Millisecond)
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b, s}}
	assert.Equal(t, Endpoint(a), n.BestEndpoint())

	// Append changes shape length without explicit invalidation.
	c := cacheActiveEndpoint(tun, 500*time.Microsecond)
	n.Eps = append(n.Eps, c)
	assert.Equal(t, Endpoint(c), n.BestEndpoint())

	// Reslicing removes c and restores the old length; shape is checked.
	n.Eps = n.Eps[:3]
	assert.Equal(t, Endpoint(a), n.BestEndpoint())

	// Replacing a middle endpoint keeps shape length/first/last, so an
	// explicit invalidation is required.
	d := cacheActiveEndpoint(tun, 500*time.Microsecond)
	n.Eps[1] = d
	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	n.InvalidateEndpointCache()
	assert.Equal(t, Endpoint(d), n.BestEndpoint())

	// Replacing first/last is detected by the shape check.
	e := cacheActiveEndpoint(tun, 500*time.Microsecond)
	n.Eps[0] = e
	assert.Equal(t, Endpoint(e), n.BestEndpoint())

	// Replacement with a new slice of the same length is detected.
	f := cacheActiveEndpoint(tun, 500*time.Microsecond)
	g := cacheActiveEndpoint(tun, 10*time.Millisecond)
	n.Eps = []Endpoint{b, f, g}
	assert.Equal(t, Endpoint(f), n.BestEndpoint())
}

type cacheOpaqueEndpoint struct {
	metric uint32
	active bool
}

func (m *cacheOpaqueEndpoint) UpdatePing(ping time.Duration) {
	m.metric = min(uint32(ping.Microseconds()), INF)
}

func (m *cacheOpaqueEndpoint) Metric() uint32 { return m.metric }

func (m *cacheOpaqueEndpoint) IsRemote() bool { return false }

func (m *cacheOpaqueEndpoint) IsActive() bool { return m.active }

func (m *cacheOpaqueEndpoint) AsNylonEndpoint() *NylonEndpoint { return nil }

func TestBestEndpointNonNylonAlwaysRescans(t *testing.T) {
	a := &cacheOpaqueEndpoint{metric: 1, active: true}
	b := &cacheOpaqueEndpoint{metric: 10, active: true}
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b}}
	assert.Equal(t, Endpoint(a), n.BestEndpoint())
	assert.False(t, n.cacheValid)

	b.metric = 0
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
	assert.False(t, n.cacheValid)

	a.active = false
	b.metric = 50
	c := &cacheOpaqueEndpoint{metric: 100, active: true}
	n.Eps = []Endpoint{a, b, c}
	assert.Equal(t, Endpoint(b), n.BestEndpoint())
}

func TestBestEndpointCacheConcurrentMutation(t *testing.T) {
	tun := cacheTestTunables()
	a := cacheActiveEndpoint(tun, time.Millisecond)
	b := cacheActiveEndpoint(tun, 10*time.Millisecond)
	c := cacheActiveEndpoint(tun, 20*time.Millisecond)
	n := &Neighbour{Id: "n", Eps: []Endpoint{a, b, c}}
	planner := NewLinkPlanner(2, nil)
	n.Plan.applied = []LinkKey{a.LinkKey(), b.LinkKey(), c.LinkKey()}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 400 {
			switch i % 4 {
			case 0:
				a.UpdatePing(time.Duration(i+1) * 10 * time.Microsecond)
			case 1:
				b.Renew()
				b.UpdatePing(time.Duration(i+1) * 10 * time.Microsecond)
			case 2:
				b.RecordProbe(i%3 != 0)
			default:
				planner.QuarantineSilent(n, tun, time.Now())
			}
			if i%50 == 0 {
				n.InvalidateEndpointCache()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 600 {
			got := n.BestEndpoint()
			if got != nil {
				gotEp := got.AsNylonEndpoint()
				if !assert.Contains(t, []*NylonEndpoint{a, b, c}, gotEp) {
					return
				}
			}
		}
	}()
	wg.Wait()
}
