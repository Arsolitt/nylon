package state

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
)

const ewmaAlpha = 0.0836

// lossMetricWindow is the time constant of the probe-loss estimate behind the
// metric penalty. The demotion EWMA above reacts within a dozen probes, so one
// timed-out probe reads as 8.4% loss there for longer than RouteSwitchHold.
const lossMetricWindow = 2 * time.Minute

type Endpoint interface {
	UpdatePing(ping time.Duration)
	Metric() uint32
	IsRemote() bool
	IsActive() bool
	AsNylonEndpoint() *NylonEndpoint
}

// LinkKey identifies a link within one neighbour: two links may share a
// destination address and differ only in the local port they send from.
// LocalPort 0 means the node's primary port.
type LinkKey struct {
	Address   string
	LocalPort uint16
}

type NylonEndpoint struct {
	sync.RWMutex  // this mutex is for rtt smoothing and metric calculation
	t             *RouterTunables
	history       []time.Duration
	histSort      []time.Duration
	dirty         bool
	prevMedian    time.Duration
	lastHeardBack time.Time
	quarantinedAt time.Time
	nextRetry     time.Time
	retries       int
	nextProbe     time.Time
	probeLoss     float64
	lossAlpha     float64
	probeSuccess  float64
	probeSamples  uint32
	probeTimeouts uint64
	expRTT        float64
	remoteInit    bool
	WgEndpoint    conn.Endpoint
	Address       string
	LocalPort     uint16 // own listen port this link sends from; 0 is the primary port
	owner         atomic.Pointer[Neighbour]
}

func (ep *NylonEndpoint) AsNylonEndpoint() *NylonEndpoint {
	return ep
}

func (ep *NylonEndpoint) LinkKey() LinkKey {
	return LinkKey{Address: ep.Address, LocalPort: ep.LocalPort}
}

func (ep *NylonEndpoint) GetWgEndpoint(device *device.Device, resolver *EndpointResolver) (conn.Endpoint, error) {
	ap, err := resolver.Get(ep.Address)
	if err != nil {
		return nil, err
	}

	if ep.WgEndpoint == nil || ep.WgEndpoint.DstIPPort() != ap || ep.WgEndpoint.LocalPort() != ep.LocalPort {
		wgEp, err := conn.ParseEndpointOn(device.Bind(), ep.LocalPort, ap.String())
		if err != nil {
			return nil, fmt.Errorf("failed to parse endpoint %s from local port %d: %w", ap.String(), ep.LocalPort, err)
		}
		ep.WgEndpoint = wgEp
	}
	return ep.WgEndpoint, nil
}

func (n *Neighbour) InvalidateEndpointCache() {
	if n == nil {
		return
	}
	n.cacheEpoch.Add(1)
}

func (n *Neighbour) epsShape() (int, *NylonEndpoint, *NylonEndpoint) {
	length := len(n.Eps)
	if length == 0 {
		return 0, nil, nil
	}
	return length, n.Eps[0].AsNylonEndpoint(), n.Eps[length-1].AsNylonEndpoint()
}

func (n *Neighbour) shapeMatchesLocked() bool {
	length, first, last := n.epsShape()
	return length == n.cacheShapeLen && first == n.cacheShapeFirst && last == n.cacheShapeLast
}

func (n *Neighbour) clearEndpointCacheLocked() {
	n.cacheValid = false
	n.cacheBest = nil
	n.cacheShapeLen = 0
	n.cacheShapeFirst = nil
	n.cacheShapeLast = nil
}

func (u *NylonEndpoint) invalidateOwnerCache() {
	if n := u.owner.Load(); n != nil {
		n.InvalidateEndpointCache()
	}
}

func (n *Neighbour) BestEndpoint() Endpoint {
	if n == nil {
		return nil
	}

	n.cacheMu.Lock()
	defer n.cacheMu.Unlock()

	epoch := n.cacheEpoch.Load()
	if n.cacheValid && n.cacheEpochSnap == epoch && n.shapeMatchesLocked() {
		if n.cacheBest == nil {
			if n.cacheEpoch.Load() == epoch {
				return nil
			}
		} else if n.cacheBest.owner.Load() == n && n.cacheBest.IsActive() && n.cacheEpoch.Load() == epoch {
			return n.cacheBest
		}
	}

	startEpoch := n.cacheEpoch.Load()
	shapeLen, shapeFirst, shapeLast := n.epsShape()
	cacheable := true
	var best Endpoint
	var bestNep *NylonEndpoint
	var bestMetric uint32

	for _, link := range n.Eps {
		nep := link.AsNylonEndpoint()
		if nep != nil {
			if nep.owner.Load() == nil {
				nep.owner.CompareAndSwap(nil, n)
			}
			if nep.owner.Load() != n {
				cacheable = false
			}
		} else {
			cacheable = false
		}
		if !link.IsActive() {
			continue
		}
		metric := link.Metric()
		if best == nil || metric < bestMetric {
			best = link
			bestNep = nep
			bestMetric = metric
		}
	}

	endLen, endFirst, endLast := n.epsShape()
	if !cacheable {
		n.clearEndpointCacheLocked()
		return best
	}
	if n.cacheEpoch.Load() != startEpoch || endLen != shapeLen || endFirst != shapeFirst || endLast != shapeLast {
		n.clearEndpointCacheLocked()
		return best
	}
	n.cacheValid = true
	n.cacheEpochSnap = startEpoch
	n.cacheBest = bestNep
	n.cacheShapeLen = shapeLen
	n.cacheShapeFirst = shapeFirst
	n.cacheShapeLast = shapeLast
	return best
}

func (u *NylonEndpoint) isActiveUnlocked() bool {
	return time.Since(u.lastHeardBack) <= u.t.LinkDeadThreshold
}

// isActiveAtUnlocked is IsActive measured against a caller-supplied clock and
// with a never-heard link counted as dead even when that clock sits near the
// zero time.
func (u *NylonEndpoint) isActiveAtUnlocked(now time.Time) bool {
	return !u.lastHeardBack.IsZero() && now.Sub(u.lastHeardBack) <= u.t.LinkDeadThreshold
}

func (u *NylonEndpoint) isActiveAt(now time.Time) bool {
	u.RLock()
	defer u.RUnlock()
	return u.isActiveAtUnlocked(now)
}

func (u *NylonEndpoint) lossDeadUnlocked() bool {
	return u.t.ProbeTimeout > 0 && u.t.LossDemotionThreshold > 0 &&
		u.probeSamples >= uint32(u.t.MinimumConfidenceWindow) && u.probeSuccess < u.t.LossDemotionThreshold
}

func (u *NylonEndpoint) IsActive() bool {
	u.RLock()
	defer u.RUnlock()
	return u.isActiveUnlocked()
}

func (u *NylonEndpoint) Renew() {
	u.Lock()
	defer u.Unlock()
	if !u.isActiveUnlocked() {
		u.history = u.history[:0]
		u.expRTT = math.Inf(1)
		u.dirty = true
		u.probeSuccess = 1
		u.probeLoss = 0
		u.probeSamples = 0
	}
	u.lastHeardBack = time.Now()
	u.clearQuarantineUnlocked()
	u.invalidateOwnerCache()
}

// clearQuarantineUnlocked drops the quarantine backoff bookkeeping.
func (u *NylonEndpoint) clearQuarantineUnlocked() {
	u.quarantinedAt = time.Time{}
	u.nextRetry = time.Time{}
	u.retries = 0
}

// UnquarantineIfMoved releases a quarantined link at once when its hostname
// resolves to a different address. The quarantine belongs to the 4-tuple that
// went silent, and the link has never been heard from at the new address: it
// is released and its hearing reset, so it becomes a discovery candidate
// instead of walking the backoff of an address it no longer uses. The cached
// WireGuard endpoint still points at the address the link last used, which is
// what makes the comparison possible.
func (u *NylonEndpoint) UnquarantineIfMoved(ap netip.AddrPort) bool {
	u.Lock()
	defer u.Unlock()
	if u.quarantinedAt.IsZero() || u.WgEndpoint == nil || u.WgEndpoint.DstIPPort() == ap {
		return false
	}
	u.clearQuarantineUnlocked()
	u.lastHeardBack = time.Time{}
	u.invalidateOwnerCache()
	return true
}

// IsQuarantined reports whether the link went silent after being heard and no
// probe may be sent until RetryAt.
func (u *NylonEndpoint) IsQuarantined() bool {
	u.RLock()
	defer u.RUnlock()
	return !u.quarantinedAt.IsZero()
}

// RetryAt is when the quarantined link is probed next; it is the zero time when
// the link is not quarantined.
func (u *NylonEndpoint) RetryAt() time.Time {
	u.RLock()
	defer u.RUnlock()
	return u.nextRetry
}

func (u *NylonEndpoint) RecordProbe(success bool) {
	if u.t.ProbeTimeout <= 0 {
		return
	}
	u.Lock()
	defer u.Unlock()
	u.probeSamples++
	if success {
		u.probeSuccess = ewmaAlpha + (1-ewmaAlpha)*u.probeSuccess
		u.probeLoss *= 1 - u.lossAlpha
	} else {
		u.probeSuccess = (1 - ewmaAlpha) * u.probeSuccess
		u.probeLoss = u.lossAlpha + (1-u.lossAlpha)*u.probeLoss
		u.probeTimeouts++
	}
	u.invalidateOwnerCache()
}

func (u *NylonEndpoint) IsAlive() bool {
	return u.IsActive() || !u.remoteInit // we never gc endpoints that we have in our config
}

func NewEndpoint(address string, remoteInit bool, wgEndpoint conn.Endpoint, t *RouterTunables) *NylonEndpoint {
	return &NylonEndpoint{
		t:            t,
		remoteInit:   remoteInit,
		WgEndpoint:   wgEndpoint,
		Address:      address,
		history:      make([]time.Duration, 0),
		expRTT:       math.Inf(1),
		probeSuccess: 1,
		lossAlpha:    min(1, float64(t.ProbeDelay)/float64(lossMetricWindow)),
	}
}

func (u *NylonEndpoint) calcR() (time.Duration, time.Duration, time.Duration) {
	u.Lock()
	defer u.Unlock()
	if len(u.history) < u.t.MinimumConfidenceWindow {
		return time.Second * 1, time.Second * 1, time.Second * 1
	}
	if u.dirty {
		u.histSort = slices.Clone(u.history)
		slices.Sort(u.histSort)
		u.dirty = false
	}
	le := len(u.histSort)
	low := u.histSort[int(float64(le)*u.t.OutlierPercentage)]
	high := u.histSort[int(float64(le)*(1-u.t.OutlierPercentage))]
	med := u.histSort[le/2]
	return low, med, high
}

func (u *NylonEndpoint) LowRange() time.Duration {
	l, _, _ := u.calcR()
	return l
}

func (u *NylonEndpoint) HighRange() time.Duration {
	_, _, h := u.calcR()
	return h
}

func (u *NylonEndpoint) FilteredPing() time.Duration {
	u.RLock()
	defer u.RUnlock()
	if math.IsInf(u.expRTT, 1) {
		return 0
	}
	return time.Duration(int64(u.expRTT))
}

func (u *NylonEndpoint) StabilizedPing() time.Duration {
	l, m, h := u.calcR()
	// don't change median unless it is out of the range of l <= h
	if l > u.prevMedian || h < u.prevMedian {
		u.prevMedian = m
	}
	return u.prevMedian
}

func (u *NylonEndpoint) UpdatePing(ping time.Duration) {
	u.Lock()
	defer u.Unlock()
	// sometimes our system clock is not fast enough, so ping is 0
	if ping == 0 {
		ping = time.Microsecond * 100
	}

	f := float64(ping)
	if u.expRTT == math.Inf(1) {
		u.expRTT = f
	}
	u.expRTT = ewmaAlpha*f + (1-ewmaAlpha)*u.expRTT
	u.history = append(u.history, time.Duration(int64(u.expRTT)))
	if len(u.history) > u.t.WindowSamples {
		u.history = u.history[1:]
	}
	u.dirty = true
	u.invalidateOwnerCache()
}

func (u *NylonEndpoint) Metric() uint32 {
	return u.metricAt(time.Now())
}

// metricAt is Metric evaluated against a caller-supplied clock, so the link
// planner and its caller agree on which links are dead.
func (u *NylonEndpoint) metricAt(now time.Time) uint32 {
	u.RLock()
	lossDead := u.lossDeadUnlocked()
	confident := u.probeSamples >= uint32(u.t.MinimumConfidenceWindow)
	loss := u.probeLoss
	active := u.isActiveAtUnlocked(now)
	u.RUnlock()
	if !active || lossDead {
		return INF
	}
	base := DurationToMetric(u.StabilizedPing())
	if !confident {
		return base
	}
	factor := lossMetricFactor(loss, u.t.LossMetricGain, u.t.LossMetricCap)
	if factor <= 1 {
		return base
	}
	if base < uint32(metricQuantum) {
		base = uint32(metricQuantum)
	}
	return uint32(min(float64(base)*factor, float64(INF)-1))
}

func lossMetricFactor(loss, gain, cap float64) float64 {
	switch {
	case loss <= 0 || gain <= 0:
		return 1
	case loss >= 1:
		return cap
	}
	return min(1+gain*loss/(1-loss), cap)
}

func (u *NylonEndpoint) ProbeSuccess() float64 {
	u.RLock()
	defer u.RUnlock()
	return u.probeSuccess
}

func (u *NylonEndpoint) ProbeTimeouts() uint64 {
	u.RLock()
	defer u.RUnlock()
	return u.probeTimeouts
}

func (u *NylonEndpoint) IsRemote() bool {
	return u.remoteInit
}

// metricQuantum is the bucket size, in microseconds, that DurationToMetric
// rounds RTT-derived metrics to: sub-bucket ping wobble collapses to equal
// metrics and can never reorder paths, and a full bucket (250 µs) is half the
// 500 µs RouteSwitchMinImprovement floor, so drift must cross two buckets
// before a switch is even considered. 250 µs: the smallest measured same-link
// drift band on a production mesh is ~360 µs over 6 minutes (1811→2173 µs),
// while per-probe jitter sits well inside one bucket.
const metricQuantum = int64(250)

func DurationToMetric(d time.Duration) uint32 {
	if d == time.Duration(math.MaxInt64) {
		return INF
	}
	us := (d.Microseconds() + metricQuantum/2) / metricQuantum * metricQuantum
	return uint32(min(us, int64(INF)-1))
}

func MetricToDuration(m uint32) time.Duration {
	if m >= INF {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(m) * time.Microsecond
}
