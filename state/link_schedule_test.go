package state

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
)

var schedBase = time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)

func schedTunables() *RouterTunables {
	t := DefaultRouterTunables()
	return &t
}

func schedPlanner(seed uint64, clock time.Time) *LinkPlanner {
	return NewLinkPlanner(seed, func() time.Time { return clock })
}

func schedSetMetric(ep *NylonEndpoint, metric uint32) {
	d := MetricToDuration(metric)
	ep.Lock()
	defer ep.Unlock()
	ep.history = make([]time.Duration, ep.t.WindowSamples)
	for i := range ep.history {
		ep.history[i] = d
	}
	ep.histSort = slices.Clone(ep.history)
	slices.Sort(ep.histSort)
	ep.expRTT = float64(d)
	ep.dirty = false
}

func schedLink(t *RouterTunables, addr string, port uint16, metric uint32, heard time.Time) *NylonEndpoint {
	ep := NewEndpoint(addr, true, nil, t)
	ep.LocalPort = port
	schedSetMetric(ep, metric)
	ep.lastHeardBack = heard
	return ep
}

func schedKeys(eps []Endpoint) []LinkKey {
	keys := make([]LinkKey, len(eps))
	for i, ep := range eps {
		keys[i] = linkKeyOf(ep)
	}
	return keys
}

// schedBackoff is the d(k) of the contract, capped while doubling so the test
// itself cannot overflow on large k.
func schedBackoff(recovery, maxDelay time.Duration, k int) time.Duration {
	d := recovery
	for range k {
		if d >= maxDelay || d > maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	return min(d, maxDelay)
}

type schedApply struct {
	calls int
	last  []Endpoint
}

func (a *schedApply) fn(links []Endpoint) {
	a.calls++
	a.last = links
}

func TestSchedQuarantineBackoff(t *testing.T) {
	tun := schedTunables()
	cap := tun.LinkQuarantineMaxDelay
	d := func(k int) time.Duration { return schedBackoff(tun.ProbeRecoveryDelay, cap, k) }

	var first, second []time.Duration
	for seed := range uint64(50) {
		p := NewLinkPlanner(seed, func() time.Time { return schedBase })
		seq := make([]time.Duration, 40)
		for k := range 40 {
			g := p.gap(tun, k)
			lo, hi := d(k), d(k+1)
			if g < lo || g > hi {
				t.Fatalf("seed %d attempt %d: gap %s outside [%s, %s]", seed, k, g, lo, hi)
			}
			if g > cap {
				t.Fatalf("seed %d attempt %d: gap %s above cap %s", seed, k, g, cap)
			}
			if lo == cap && g != cap {
				t.Fatalf("seed %d attempt %d: capped bound produced gap %s", seed, k, g)
			}
			seq[k] = g
		}
		switch seed {
		case 0:
			first = seq
		case 1:
			second = seq
		}
	}
	if slices.Equal(first, second) {
		t.Fatal("different seeds produced the same backoff sequence")
	}
}

func TestSchedHotSet(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 2
	p := schedPlanner(1, schedBase)
	dead := schedLink(tun, "dead:1", 0, 500, schedBase.Add(-time.Minute))
	slow := schedLink(tun, "slow:1", 0, 3000, schedBase)
	fast := schedLink(tun, "fast:1", 0, 1000, schedBase)
	mid := schedLink(tun, "mid:1", 0, 2000, schedBase)
	n := &Neighbour{Id: "n", Eps: []Endpoint{dead, slow, fast, mid}}

	var got []Endpoint
	if !p.ApplyHotLinks(n, tun, schedBase, func(links []Endpoint) { got = links }) {
		t.Fatal("the first evaluation must apply the hot set")
	}
	want := []LinkKey{fast.LinkKey(), mid.LinkKey()}
	if keys := schedKeys(got); !slices.Equal(keys, want) {
		t.Fatalf("hot set = %v, want %v", keys, want)
	}
}

func TestSchedStickyHead(t *testing.T) {
	setup := func(t *testing.T, hold time.Duration) (*RouterTunables, *LinkPlanner, *Neighbour, *schedApply) {
		t.Helper()
		tun := schedTunables()
		tun.ProbeHotLinks = 4
		tun.RouteSwitchHold = hold
		return tun, schedPlanner(2, schedBase), &Neighbour{Id: "n"}, &schedApply{}
	}

	t.Run("deadband rejects challenger", func(t *testing.T) {
		tun, p, n, ap := setup(t, 300*time.Millisecond)
		head := schedLink(tun, "head:1", 0, 1000, schedBase)
		n.Eps = []Endpoint{head}
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)
		challenger := schedLink(tun, "chal:1", 0, 950, schedBase)
		n.Eps = append(n.Eps, challenger)
		if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
			t.Fatal("adding a hot link must apply")
		}
		before := ap.calls
		for _, dt := range []time.Duration{0, 150 * time.Millisecond, 300 * time.Millisecond, time.Second} {
			if p.ApplyHotLinks(n, tun, schedBase.Add(dt), ap.fn) {
				t.Fatalf("inferior challenger displaced the head after %s", dt)
			}
		}
		if ap.calls != before {
			t.Fatalf("apply ran %d times without a hot-set change", ap.calls-before)
		}
		if ap.last[0].AsNylonEndpoint() != head {
			t.Fatal("head is no longer first")
		}
	})

	t.Run("superior challenger switches after hold", func(t *testing.T) {
		tun, p, n, ap := setup(t, 300*time.Millisecond)
		head := schedLink(tun, "head:1", 0, 1000, schedBase)
		challenger := schedLink(tun, "chal:1", 0, 500, schedBase)
		n.Eps = []Endpoint{head}
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)
		n.Eps = append(n.Eps, challenger)
		if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
			t.Fatal("adding a hot link must apply")
		}
		if p.ApplyHotLinks(n, tun, schedBase.Add(300*time.Millisecond-time.Nanosecond), ap.fn) {
			t.Fatal("head switched before the hold elapsed")
		}
		if !p.ApplyHotLinks(n, tun, schedBase.Add(300*time.Millisecond), ap.fn) {
			t.Fatal("head did not switch once the hold elapsed")
		}
		if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{challenger.LinkKey(), head.LinkKey()}) {
			t.Fatalf("hot set = %v, want challenger first", keys)
		}
	})

	t.Run("superiority breaking inside the hold restarts it", func(t *testing.T) {
		tun, p, n, ap := setup(t, 300*time.Millisecond)
		head := schedLink(tun, "head:1", 0, 1000, schedBase)
		challenger := schedLink(tun, "chal:1", 0, 500, schedBase)
		n.Eps = []Endpoint{head}
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)
		n.Eps = append(n.Eps, challenger)
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)

		schedSetMetric(challenger, 1000)
		if p.ApplyHotLinks(n, tun, schedBase.Add(150*time.Millisecond), ap.fn) {
			t.Fatal("a challenger inside the deadband must not switch")
		}
		schedSetMetric(challenger, 500)
		if p.ApplyHotLinks(n, tun, schedBase.Add(300*time.Millisecond), ap.fn) {
			t.Fatal("the restarted window must not switch at the old deadline")
		}
		if ap.last[0].AsNylonEndpoint() != head {
			t.Fatal("head changed while the challenger window restarted")
		}
		if !p.ApplyHotLinks(n, tun, schedBase.Add(600*time.Millisecond), ap.fn) {
			t.Fatal("head did not switch after the restarted hold")
		}
		if ap.last[0].AsNylonEndpoint() != challenger {
			t.Fatal("challenger is not the new head")
		}
	})

	t.Run("dead head is replaced at once", func(t *testing.T) {
		tun, p, n, ap := setup(t, 300*time.Millisecond)
		head := schedLink(tun, "head:1", 0, 1000, schedBase)
		other := schedLink(tun, "other:1", 0, 2000, schedBase)
		n.Eps = []Endpoint{head, other}
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)
		head.Lock()
		head.lastHeardBack = schedBase.Add(-time.Minute)
		head.Unlock()
		if !p.ApplyHotLinks(n, tun, schedBase.Add(time.Millisecond), ap.fn) {
			t.Fatal("the death of the head must apply a new hot set")
		}
		if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{other.LinkKey()}) {
			t.Fatalf("hot set = %v, want only the surviving link", keys)
		}
	})

	t.Run("zero hold switches at once", func(t *testing.T) {
		tun, p, n, ap := setup(t, 0)
		head := schedLink(tun, "head:1", 0, 1000, schedBase)
		challenger := schedLink(tun, "chal:1", 0, 500, schedBase)
		n.Eps = []Endpoint{head}
		p.ApplyHotLinks(n, tun, schedBase, ap.fn)
		n.Eps = append(n.Eps, challenger)
		if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
			t.Fatal("zero hold did not switch at once")
		}
		if ap.last[0].AsNylonEndpoint() != challenger {
			t.Fatal("challenger is not the new head")
		}
	})
}

func schedDueHas(due []Endpoint, ep Endpoint) bool {
	key := linkKeyOf(ep)
	count := 0
	for _, got := range due {
		if linkKeyOf(got) == key {
			count++
		}
	}
	return count > 0
}

func schedDueCount(due []Endpoint, ep Endpoint) int {
	key := linkKeyOf(ep)
	count := 0
	for _, got := range due {
		if linkKeyOf(got) == key {
			count++
		}
	}
	return count
}

func TestSchedQuarantine(t *testing.T) {
	tun := schedTunables()
	p := schedPlanner(3, schedBase)
	d := func(k int) time.Duration {
		return schedBackoff(tun.ProbeRecoveryDelay, tun.LinkQuarantineMaxDelay, k)
	}
	heard := schedLink(tun, "heard:1", 0, 1000, schedBase)
	never := schedLink(tun, "never:1", 0, 0, time.Time{})
	n := &Neighbour{Id: "n", Eps: []Endpoint{heard, never}}
	if !p.ApplyHotLinks(n, tun, schedBase, func([]Endpoint) {}) {
		t.Fatal("the heard link must apply as hot")
	}

	now := schedBase.Add(10 * time.Second)
	if !p.QuarantineSilent(n, tun, now) {
		t.Fatal("a silent heard link must be quarantined")
	}
	if !heard.IsQuarantined() {
		t.Fatal("the silent link is not quarantined")
	}
	if never.IsQuarantined() {
		t.Fatal("a never-heard link must not be quarantined")
	}
	retry := heard.RetryAt()
	if retry.Before(now.Add(d(0))) || retry.After(now.Add(d(1))) {
		t.Fatalf("first retry %s is not one first backoff step from %s", retry, now)
	}
	if p.QuarantineSilent(n, tun, now) {
		t.Fatal("re-quarantining the same link must not report a change")
	}
	// The silent tick's apply drops the hot set, as the peer sync does.
	if !p.ApplyHotLinks(n, tun, now, func([]Endpoint) {}) {
		t.Fatal("the silent hot set was not cleared")
	}

	if schedDueHas(p.DueProbes(n, tun, retry.Add(-time.Nanosecond)), heard) {
		t.Fatal("a quarantined link was probed before its retry")
	}
	due := p.DueProbes(n, tun, retry)
	if got := schedDueCount(due, heard); got != 1 {
		t.Fatalf("retry tick returned the quarantined link %d times, want 1", got)
	}
	next := heard.RetryAt()
	if delta := next.Sub(retry); delta < d(1) || delta > d(2) {
		t.Fatalf("second gap %s outside [%s, %s]", delta, d(1), d(2))
	}
	if schedDueHas(p.DueProbes(n, tun, retry), heard) {
		t.Fatal("the retry was returned twice")
	}

	prevLo := d(1)
	prev := next
	for k := 2; k <= 5; k++ {
		due := p.DueProbes(n, tun, prev)
		if got := schedDueCount(due, heard); got != 1 {
			t.Fatalf("retry %d returned the link %d times, want 1", k, got)
		}
		next = heard.RetryAt()
		delta := next.Sub(prev)
		lo, hi := d(k), d(k+1)
		if delta < lo || delta > hi {
			t.Fatalf("gap %d = %s outside [%s, %s]", k, delta, lo, hi)
		}
		if lo < prevLo {
			t.Fatalf("retry %d lowered the backoff bound to %s from %s", k, lo, prevLo)
		}
		if lo == prevLo && lo != tun.LinkQuarantineMaxDelay {
			t.Fatalf("retry %d kept the same backoff bound %s", k, lo)
		}
		prevLo = lo
		prev = next
	}

	heard.Renew()
	if heard.IsQuarantined() {
		t.Fatal("Renew did not clear the quarantine")
	}
	if !heard.RetryAt().IsZero() {
		t.Fatal("Renew left a retry time behind")
	}
	heard.Lock()
	heard.lastHeardBack = schedBase
	heard.Unlock()
	if !p.ApplyHotLinks(n, tun, schedBase, func([]Endpoint) {}) {
		t.Fatal("the revived link must apply as hot again")
	}
	again := schedBase.Add(10 * time.Second)
	if !p.QuarantineSilent(n, tun, again) {
		t.Fatal("the link did not go back to quarantine after Renew")
	}
	if delta := heard.RetryAt().Sub(again); delta < d(0) || delta > d(1) {
		t.Fatalf("backoff after Renew = %s, want the first gap [%s, %s]", delta, d(0), d(1))
	}
	if p.QuarantineSilent(n, tun, again) {
		t.Fatal("a second pass must not quarantine anything")
	}
}

func TestSchedSpread(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 3
	p := schedPlanner(7, schedBase)
	eps := []*NylonEndpoint{
		schedLink(tun, "a:1", 0, 1000, schedBase),
		schedLink(tun, "b:1", 0, 2000, schedBase),
		schedLink(tun, "c:1", 0, 3000, schedBase),
	}
	n := &Neighbour{Id: "n", Eps: []Endpoint{eps[0], eps[1], eps[2]}}

	counts := make(map[LinkKey]int, len(eps))
	firstTick := 0
	for step := range 1001 {
		now := schedBase.Add(time.Duration(step) * time.Millisecond)
		due := p.DueProbes(n, tun, now)
		if step == 0 {
			firstTick = len(due)
		}
		for _, ep := range due {
			counts[linkKeyOf(ep)]++
		}
	}
	for _, ep := range eps {
		if got := counts[ep.LinkKey()]; got != 1 {
			t.Fatalf("link %s probed %d times in one ProbeDelay window, want 1", ep.Address, got)
		}
	}
	if firstTick >= len(eps) {
		t.Fatalf("all %d hot links probed on the first tick", len(eps))
	}
}

func TestSchedExploration(t *testing.T) {
	tun := schedTunables()
	tun.ProbeDiscoveryDelay = 10 * time.Second
	tun.LinkDeadThreshold = time.Hour
	p := schedPlanner(11, schedBase)
	hot := schedLink(tun, "hot:1", 0, 1000, schedBase)
	cold := []*NylonEndpoint{
		schedLink(tun, "c0:1", 0, 0, time.Time{}),
		schedLink(tun, "c1:1", 0, 0, time.Time{}),
		schedLink(tun, "c2:1", 0, 0, time.Time{}),
	}
	n := &Neighbour{Id: "n", Eps: []Endpoint{hot, cold[0], cold[1], cold[2]}}
	coldSet := make(map[LinkKey]struct{}, len(cold))
	for _, ep := range cold {
		coldSet[ep.LinkKey()] = struct{}{}
	}

	var picked []LinkKey
	for step := range 4 {
		now := schedBase.Add(time.Duration(step) * tun.ProbeDiscoveryDelay)
		perTick := 0
		for _, ep := range p.DueProbes(n, tun, now) {
			key := linkKeyOf(ep)
			if _, ok := coldSet[key]; ok {
				picked = append(picked, key)
				perTick++
			}
		}
		if perTick != 1 {
			t.Fatalf("discovery interval %d explored %d cold links, want 1", step, perTick)
		}
	}
	if len(picked) != 4 {
		t.Fatalf("picked %d cold links over four discovery intervals, want 4", len(picked))
	}
	if picked[0] == picked[1] || picked[0] == picked[2] || picked[1] == picked[2] {
		t.Fatalf("cold links repeated before all were explored: %v", picked[:3])
	}
	if picked[3] != picked[0] {
		t.Fatalf("round robin did not wrap: picked %v", picked)
	}
}

func TestSchedBurst(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 3
	p := schedPlanner(5, schedBase)
	eps := make([]Endpoint, 5)
	for i := range eps {
		eps[i] = schedLink(tun, fmt.Sprintf("c%d:1", i), 0, 0, time.Time{})
	}
	n := &Neighbour{Id: "n", Eps: eps}

	due := p.DueProbes(n, tun, schedBase)
	if len(due) != 3 {
		t.Fatalf("first burst probed %d cold links, want 3", len(due))
	}
	if due := p.DueProbes(n, tun, schedBase.Add(tun.ProbeDelay-time.Nanosecond)); len(due) != 0 {
		t.Fatalf("mid-interval tick probed %d links, want 0", len(due))
	}
	if due := p.DueProbes(n, tun, schedBase.Add(tun.ProbeDelay)); len(due) != 3 {
		t.Fatalf("second burst probed %d cold links, want 3", len(due))
	}
}

func TestSchedApplyHotLinks(t *testing.T) {
	tun := schedTunables()
	tun.RouteSwitchHold = 0
	p := schedPlanner(6, schedBase)
	n := &Neighbour{Id: "n"}
	ap := &schedApply{}

	if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("a neighbour without links must apply an empty list first")
	}
	if ap.calls != 1 || len(ap.last) != 0 {
		t.Fatalf("first apply = %d calls, %d links", ap.calls, len(ap.last))
	}
	if p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("an unchanged empty list applied again")
	}

	a := schedLink(tun, "a:1", 0, 1000, schedBase)
	n.Eps = []Endpoint{a}
	if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("a new hot link must apply")
	}
	if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{a.LinkKey()}) {
		t.Fatalf("applied %v, want [a]", keys)
	}
	if p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("an unchanged hot list applied again")
	}

	b := schedLink(tun, "b:1", 0, 500, schedBase)
	n.Eps = []Endpoint{a, b}
	if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("a reordered hot list must apply")
	}
	if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{b.LinkKey(), a.LinkKey()}) {
		t.Fatalf("applied %v, want [b a]", keys)
	}
	if p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("an unchanged reordered list applied again")
	}

	n.Eps = []Endpoint{a}
	if !p.ApplyHotLinks(n, tun, schedBase, ap.fn) {
		t.Fatal("a removed hot link must apply")
	}
	if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{a.LinkKey()}) {
		t.Fatalf("applied %v, want [a]", keys)
	}
}

// TestSchedForgetApplied proves a forgotten applied set makes the identical
// hot list apply again, which is what a recreated device peer needs.
func TestSchedForgetApplied(t *testing.T) {
	tun := schedTunables()
	p := schedPlanner(7, schedBase)
	a := schedLink(tun, "a:1", 0, 1000, schedBase)
	n := &Neighbour{Id: "n", Eps: []Endpoint{a}}

	var got []Endpoint
	apply := func(links []Endpoint) { got = links }
	if !p.ApplyHotLinks(n, tun, schedBase, apply) {
		t.Fatal("a new hot list must apply")
	}
	if p.ApplyHotLinks(n, tun, schedBase, apply) {
		t.Fatal("an unchanged hot list applied without ForgetApplied")
	}

	p.ForgetApplied(n)
	if !p.ApplyHotLinks(n, tun, schedBase, apply) {
		t.Fatal("an identical hot list did not apply after ForgetApplied")
	}
	if keys := schedKeys(got); !slices.Equal(keys, []LinkKey{a.LinkKey()}) {
		t.Fatalf("applied %v after ForgetApplied, want [a]", keys)
	}
	if p.ApplyHotLinks(n, tun, schedBase, apply) {
		t.Fatal("the re-applied hot list applied a third time")
	}
}

// TestSchedPlannerClock proves liveness is read from the instant the planner is
// given, not from the endpoint's wall clock.
func TestSchedPlannerClock(t *testing.T) {
	tun := schedTunables()
	// lastHeardBack sits in 2024, so the wall clock sees a dead link.
	ep := schedLink(tun, "a:1", 0, 1000, schedBase)
	p := schedPlanner(12, time.Now())
	n := &Neighbour{Id: "n", Eps: []Endpoint{ep}}

	var got []Endpoint
	if !p.ApplyHotLinks(n, tun, schedBase.Add(time.Second), func(links []Endpoint) { got = links }) {
		t.Fatal("the caller's clock says the link is alive; the hot set must apply")
	}
	if len(got) != 1 {
		t.Fatalf("planner treated a link alive at its clock as dead: %d hot links", len(got))
	}
	if !p.ApplyHotLinks(n, tun, schedBase.Add(10*time.Second), func(links []Endpoint) { got = links }) {
		t.Fatal("the caller's clock says the link is dead; the hot set must change")
	}
	if len(got) != 0 {
		t.Fatalf("dead link left in the hot set: %d links", len(got))
	}
}

func TestSchedNow(t *testing.T) {
	p := NewLinkPlanner(9, func() time.Time { return schedBase })
	if !p.Now().Equal(schedBase) {
		t.Fatalf("Now() = %s, want %s", p.Now(), schedBase)
	}
	q := NewLinkPlanner(9, nil)
	if q.Now().IsZero() {
		t.Fatal("a nil clock must default to time.Now")
	}
}

// schedWgEndpoint builds the endpoint state a link sent to addr would carry.
func schedWgEndpoint(t *testing.T, addr string) conn.Endpoint {
	t.Helper()
	wgEp, err := conn.NewDefaultBind().ParseEndpoint(addr)
	if err != nil {
		t.Fatalf("parse endpoint %s: %v", addr, err)
	}
	return wgEp
}

// TestSchedUnquarantineIfMoved pins the quarantine to the tuple that went
// silent: a link whose hostname resolves elsewhere is released at once, while
// the same address and a link outside the quarantine are left alone.
func TestSchedUnquarantineIfMoved(t *testing.T) {
	tun := schedTunables()
	p := schedPlanner(4, schedBase)
	moved := schedLink(tun, "node2.example.com:4000", 0, 1000, schedBase)
	moved.WgEndpoint = schedWgEndpoint(t, "203.0.113.99:4000")

	quarantine := func(ep *NylonEndpoint) {
		t.Helper()
		n := &Neighbour{Id: "n", Eps: []Endpoint{ep}}
		if !p.ApplyHotLinks(n, tun, schedBase, func([]Endpoint) {}) {
			t.Fatal("the heard link did not apply as hot")
		}
		if !p.QuarantineSilent(n, tun, schedBase.Add(10*time.Second)) {
			t.Fatal("the silent link was not quarantined")
		}
	}
	quarantine(moved)

	same, other := netip.MustParseAddrPort("203.0.113.99:4000"), netip.MustParseAddrPort("203.0.113.120:4000")
	if moved.UnquarantineIfMoved(same) {
		t.Fatal("the same address released the quarantine")
	}
	if !moved.IsQuarantined() {
		t.Fatal("a matching address dropped the quarantine")
	}
	if !moved.UnquarantineIfMoved(other) {
		t.Fatal("the moved link was not released")
	}
	if moved.IsQuarantined() {
		t.Fatal("the released link is still quarantined")
	}
	if !moved.RetryAt().IsZero() {
		t.Fatalf("the released link kept a retry time: %s", moved.RetryAt())
	}
	if moved.IsActive() {
		t.Fatal("a moved link counts as heard at its new address")
	}

	// The silence it was quarantined for belongs to the old address, so the
	// next pass must not quarantine it again; it is a discovery candidate.
	silent := schedBase.Add(20 * time.Second)
	movedNeigh := &Neighbour{
		Id:   "n",
		Eps:  []Endpoint{moved},
		Plan: LinkPlan{applied: []LinkKey{moved.LinkKey()}, hasApplied: true},
	}
	if p.QuarantineSilent(movedNeigh, tun, silent) {
		t.Fatal("the moved link was quarantined again at its new address")
	}
	if moved.IsQuarantined() {
		t.Fatal("the moved link is quarantined at its new address")
	}
	due := p.DueProbes(movedNeigh, tun, silent)
	if got := schedDueCount(due, moved); got != 1 {
		t.Fatalf("the cold burst returned the moved link %d times, want 1", got)
	}
	if !moved.RetryAt().IsZero() {
		t.Fatalf("the moved link was probed as a retry, retry time %s", moved.RetryAt())
	}

	active := schedLink(tun, "node2.example.com:4000", 0, 1000, schedBase)
	active.WgEndpoint = schedWgEndpoint(t, "203.0.113.99:4000")
	if active.UnquarantineIfMoved(other) {
		t.Fatal("a link that was not quarantined reported a move")
	}

	unresolved := schedLink(tun, "node2.example.com:4000", 0, 1000, schedBase)
	quarantine(unresolved)
	if unresolved.UnquarantineIfMoved(other) {
		t.Fatal("a link with no cached endpoint reported a move")
	}
	if !unresolved.IsQuarantined() {
		t.Fatal("a link with no cached endpoint left the quarantine")
	}
}

// TestSchedExplorationStorm simulates 17 listen ports across 17 remote
// endpoints: exploration probes must not turn every explored link into a
// quarantine retry loop that saturates the dispatch loop.
func TestSchedExplorationStorm(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 4
	tun.ProbeDelay = time.Second
	tun.ProbeDiscoveryDelay = 10 * time.Second
	tun.LinkDeadThreshold = 5 * time.Second
	tun.ProbeRecoveryDelay = 1500 * time.Millisecond
	tun.LinkQuarantineMaxDelay = time.Hour

	const remoteCount, portCount = 17, 17
	links := make([]*NylonEndpoint, 0, remoteCount*portCount)
	metrics := make(map[*NylonEndpoint]uint32, remoteCount*portCount)
	for port := range uint16(portCount) {
		for remote := range uint16(remoteCount) {
			addr := fmt.Sprintf("198.51.100.%d:4000", remote+1)
			metric := uint32(2000 + len(links))
			heard := time.Time{}
			if len(links) < tun.ProbeHotLinks {
				metric = uint32(1000 + 100*len(links))
				heard = schedBase
			}
			ep := schedLink(tun, addr, 57175+port, metric, heard)
			links = append(links, ep)
			metrics[ep] = metric
		}
	}
	eps := make([]Endpoint, len(links))
	for i, ep := range links {
		eps[i] = ep
	}
	n := &Neighbour{Id: "n", Eps: eps}
	p := schedPlanner(17, schedBase)

	const duration = time.Hour
	// One tick per ProbeDelay: at production cadence the hour-long 289-link
	// simulation takes >15s under -race; this cadence still runs every tick
	// path (quarantine, apply, exploration, retries) and catches the storm.
	cadence := tun.ProbeDelay
	steps := int(duration / cadence)
	probes := 0
	warmup := tun.ProbeDiscoveryDelay
	for step := range steps {
		now := schedBase.Add(time.Duration(step) * cadence)
		p.QuarantineSilent(n, tun, now)
		p.ApplyHotLinks(n, tun, now, func([]Endpoint) {})
		due := p.DueProbes(n, tun, now)
		for _, ep := range due {
			probes++
			nep := ep.AsNylonEndpoint()
			nep.Renew()
			nep.Lock()
			nep.lastHeardBack = now
			nep.Unlock()
			schedSetMetric(nep, metrics[nep])
			nep.RecordProbe(true)
		}
		if now.Sub(schedBase) < warmup {
			continue
		}
		active := 0
		for _, nep := range links {
			nep.RLock()
			activeNow := nep.isActiveAtUnlocked(now)
			quarantined := !nep.quarantinedAt.IsZero()
			nep.RUnlock()
			if activeNow {
				active++
			}
			if quarantined {
				t.Fatalf("tick %d (+%s): link %v quarantined while the hot set is healthy", step, now.Sub(schedBase), nep.LinkKey())
			}
		}
		if active > tun.ProbeHotLinks+1 {
			t.Fatalf("tick %d (+%s): %d links alive, want at most %d", step, now.Sub(schedBase), active, tun.ProbeHotLinks+1)
		}
		if active < tun.ProbeHotLinks {
			t.Fatalf("tick %d (+%s): %d links alive, want at least %d", step, now.Sub(schedBase), active, tun.ProbeHotLinks)
		}
	}

	expectedRate := float64(tun.ProbeHotLinks)/tun.ProbeDelay.Seconds() + 1/tun.ProbeDiscoveryDelay.Seconds()
	maxProbes := int(expectedRate*duration.Seconds()) + 100
	if probes > maxProbes {
		t.Fatalf("simulation sent %d probes, want at most %d", probes, maxProbes)
	}
	minProbes := int(0.8 * expectedRate * (duration - warmup).Seconds())
	if probes < minProbes {
		t.Fatalf("simulation sent %d probes, want at least %d", probes, minProbes)
	}
}

// TestSchedExploredLinkReturnsToCold pins the scoped quarantine rule: an
// explored link outside the applied hot set is not quarantined when it goes
// silent and is only probed again on its next exploration turn.
func TestSchedExploredLinkReturnsToCold(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 4
	tun.ProbeDelay = time.Second
	tun.ProbeDiscoveryDelay = 10 * time.Second
	tun.LinkDeadThreshold = 5 * time.Second

	p := schedPlanner(21, schedBase)
	hot := make([]*NylonEndpoint, tun.ProbeHotLinks)
	for i := range hot {
		hot[i] = schedLink(tun, fmt.Sprintf("198.51.100.%d:4000", i+1), 57175, uint32(1000+100*i), schedBase)
	}
	explored := schedLink(tun, "198.51.100.50:4000", 57175, 2000, time.Time{})
	eps := make([]Endpoint, 0, len(hot)+1)
	for _, ep := range hot {
		eps = append(eps, ep)
	}
	eps = append(eps, explored)
	n := &Neighbour{Id: "n", Eps: eps}

	refresh := func(now time.Time) {
		t.Helper()
		for _, ep := range hot {
			ep.Lock()
			ep.lastHeardBack = now
			ep.Unlock()
		}
	}

	// The first tick applies the hot set and explores the only cold link.
	refresh(schedBase)
	if !p.ApplyHotLinks(n, tun, schedBase, func([]Endpoint) {}) {
		t.Fatal("the hot set must apply at the first tick")
	}
	due := p.DueProbes(n, tun, schedBase)
	if got := schedDueCount(due, explored); got != 1 {
		t.Fatalf("exploration returned the cold link %d times, want 1", got)
	}
	explored.Renew()
	explored.Lock()
	explored.lastHeardBack = schedBase
	explored.Unlock()
	schedSetMetric(explored, 2000)
	explored.RecordProbe(true)

	step := func(now time.Time) []Endpoint {
		t.Helper()
		refresh(now)
		p.QuarantineSilent(n, tun, now)
		p.ApplyHotLinks(n, tun, now, func([]Endpoint) {})
		return p.DueProbes(n, tun, now)
	}

	silentAt := schedBase.Add(tun.LinkDeadThreshold + time.Nanosecond)
	due = step(silentAt)
	if explored.IsQuarantined() {
		t.Fatal("an explored link outside the applied hot set was quarantined")
	}
	if explored.isActiveAt(silentAt) {
		t.Fatal("the explored link still counts as alive past the dead threshold")
	}
	if schedDueHas(due, explored) {
		t.Fatal("the explored link was probed before its next exploration turn")
	}
	beforeExplore := schedBase.Add(tun.ProbeDiscoveryDelay - time.Nanosecond)
	due = step(beforeExplore)
	if explored.IsQuarantined() {
		t.Fatal("an explored link outside the applied hot set was quarantined")
	}
	if schedDueHas(due, explored) {
		t.Fatal("the explored link was probed before its next exploration turn")
	}
	exploreAt := schedBase.Add(tun.ProbeDiscoveryDelay)
	due = step(exploreAt)
	if got := schedDueCount(due, explored); got != 1 {
		t.Fatalf("the next exploration turn returned the cold link %d times, want 1", got)
	}
}

// TestSchedQuarantineHotCapAndReset pins the hot-link quarantine behaviour:
// retry gaps grow up to LinkQuarantineMaxDelay, and a successful retry that
// rejoins the applied hot set resets the backoff to the first step.
func TestSchedQuarantineHotCapAndReset(t *testing.T) {
	tun := schedTunables()
	tun.ProbeRecoveryDelay = time.Second
	tun.ProbeDelay = time.Second
	tun.LinkDeadThreshold = 5 * time.Second
	tun.LinkQuarantineMaxDelay = 8 * time.Second
	d := func(k int) time.Duration {
		return schedBackoff(tun.ProbeRecoveryDelay, tun.LinkQuarantineMaxDelay, k)
	}
	p := schedPlanner(31, schedBase)
	hot := schedLink(tun, "hot:1", 0, 1000, schedBase)
	n := &Neighbour{Id: "n", Eps: []Endpoint{hot}}
	noop := func([]Endpoint) {}
	if !p.ApplyHotLinks(n, tun, schedBase, noop) {
		t.Fatal("the alive link must apply as hot")
	}

	now := schedBase.Add(tun.LinkDeadThreshold + time.Second)
	if !p.QuarantineSilent(n, tun, now) {
		t.Fatal("the silent hot link was not quarantined")
	}
	if delta := hot.RetryAt().Sub(now); delta < d(0) || delta > d(1) {
		t.Fatalf("first gap %s outside [%s, %s]", delta, d(0), d(1))
	}
	if !p.ApplyHotLinks(n, tun, now, noop) {
		t.Fatal("the silent hot set was not cleared")
	}

	retryAt := hot.RetryAt()
	for k := range 5 {
		due := p.DueProbes(n, tun, retryAt)
		if got := schedDueCount(due, hot); got != 1 {
			t.Fatalf("retry %d returned the link %d times, want 1", k, got)
		}
		next := hot.RetryAt()
		delta := next.Sub(retryAt)
		lo, hi := d(k+1), d(k+2)
		if delta < lo || delta > hi {
			t.Fatalf("gap after retry %d = %s outside [%s, %s]", k, delta, lo, hi)
		}
		if lo == tun.LinkQuarantineMaxDelay && delta != tun.LinkQuarantineMaxDelay {
			t.Fatalf("capped gap after retry %d = %s, want %s", k, delta, tun.LinkQuarantineMaxDelay)
		}
		retryAt = next
	}

	resetAt := retryAt
	hot.Renew()
	hot.Lock()
	hot.lastHeardBack = resetAt
	hot.Unlock()
	if hot.IsQuarantined() || !hot.RetryAt().IsZero() {
		t.Fatal("Renew did not clear the quarantine")
	}
	if !p.ApplyHotLinks(n, tun, resetAt, noop) {
		t.Fatal("the revived link must apply as hot again")
	}
	later := resetAt.Add(tun.LinkDeadThreshold + time.Second)
	if !p.QuarantineSilent(n, tun, later) {
		t.Fatal("the revived hot link was not quarantined after going silent")
	}
	if delta := hot.RetryAt().Sub(later); delta < d(0) || delta > d(1) {
		t.Fatalf("gap after recovery = %s, want first gap [%s, %s]", delta, d(0), d(1))
	}
}

// TestSchedColdRecoveryIncludesExploredLinks pins the recovery path: once all
// hot links are quarantined, the cold burst recovers explored links that were
// never quarantined, and a live answer becomes the new hot link.
func TestSchedColdRecoveryIncludesExploredLinks(t *testing.T) {
	tun := schedTunables()
	tun.ProbeHotLinks = 3
	tun.ProbeDelay = time.Second
	tun.ProbeDiscoveryDelay = 10 * time.Second
	tun.LinkDeadThreshold = 5 * time.Second

	p := schedPlanner(41, schedBase)
	hot := make([]*NylonEndpoint, tun.ProbeHotLinks)
	for i := range hot {
		hot[i] = schedLink(tun, fmt.Sprintf("198.51.100.%d:4000", i+1), 57175, uint32(1000+100*i), schedBase)
	}
	cold := make([]*NylonEndpoint, 5)
	coldSet := make(map[LinkKey]struct{}, len(cold))
	eps := make([]Endpoint, 0, len(hot)+len(cold))
	for _, ep := range hot {
		eps = append(eps, ep)
	}
	for i := range cold {
		cold[i] = schedLink(tun, fmt.Sprintf("198.51.100.%d:4000", 10+i), 57175, uint32(2000+i), time.Time{})
		coldSet[cold[i].LinkKey()] = struct{}{}
		eps = append(eps, cold[i])
	}
	n := &Neighbour{Id: "n", Eps: eps}
	noop := func([]Endpoint) {}

	p.QuarantineSilent(n, tun, schedBase)
	if !p.ApplyHotLinks(n, tun, schedBase, noop) {
		t.Fatal("the hot set must apply")
	}
	due := p.DueProbes(n, tun, schedBase)
	var explored *NylonEndpoint
	exploredCount := 0
	for _, ep := range due {
		if _, ok := coldSet[linkKeyOf(ep)]; ok {
			explored = ep.AsNylonEndpoint()
			exploredCount++
		}
	}
	if exploredCount != 1 || explored == nil {
		t.Fatalf("first tick explored %d cold links, want 1", exploredCount)
	}
	explored.Renew()
	explored.Lock()
	explored.lastHeardBack = schedBase
	explored.Unlock()
	schedSetMetric(explored, 2000)
	explored.RecordProbe(true)

	silentAt := schedBase.Add(tun.LinkDeadThreshold + time.Millisecond)
	for _, ep := range hot {
		ep.Lock()
		ep.lastHeardBack = silentAt
		ep.Unlock()
	}
	p.QuarantineSilent(n, tun, silentAt)
	if explored.IsQuarantined() {
		t.Fatal("the explored link was quarantined")
	}
	if explored.isActiveAt(silentAt) {
		t.Fatal("the explored link is still alive past the dead threshold")
	}

	for _, ep := range hot {
		ep.Lock()
		ep.lastHeardBack = silentAt.Add(-(tun.LinkDeadThreshold + time.Second))
		ep.Unlock()
	}
	if !p.QuarantineSilent(n, tun, silentAt) {
		t.Fatal("the silent hot links were not quarantined")
	}
	for _, ep := range hot {
		if !ep.IsQuarantined() {
			t.Fatalf("hot link %v stayed unquarantined", ep.LinkKey())
		}
	}
	if explored.IsQuarantined() {
		t.Fatal("the explored link was quarantined with the hot set")
	}
	p.ApplyHotLinks(n, tun, silentAt, noop)

	burst := func(at time.Time) []Endpoint {
		t.Helper()
		due := p.DueProbes(n, tun, at)
		if len(due) != tun.ProbeHotLinks {
			t.Fatalf("cold burst returned %d links, want %d", len(due), tun.ProbeHotLinks)
		}
		return due
	}
	covered := make(map[LinkKey]struct{}, len(cold))
	for _, ep := range burst(silentAt) {
		key := linkKeyOf(ep)
		if _, ok := coldSet[key]; !ok {
			t.Fatalf("cold burst returned non-cold link %v", key)
		}
		if ep.AsNylonEndpoint().IsQuarantined() {
			t.Fatalf("cold burst returned quarantined link %v", key)
		}
		covered[key] = struct{}{}
	}
	for _, ep := range burst(silentAt.Add(tun.ProbeDelay)) {
		key := linkKeyOf(ep)
		if _, ok := coldSet[key]; !ok {
			t.Fatalf("second cold burst returned non-cold link %v", key)
		}
		covered[key] = struct{}{}
	}
	if _, ok := covered[explored.LinkKey()]; !ok {
		t.Fatal("cold recovery never probed the previously explored link")
	}
	if len(covered) != len(cold) {
		t.Fatalf("two cold bursts covered %d of %d cold links", len(covered), len(cold))
	}

	replyAt := silentAt.Add(tun.ProbeDelay)
	explored.Renew()
	explored.Lock()
	explored.lastHeardBack = replyAt
	explored.Unlock()
	schedSetMetric(explored, 1500)
	explored.RecordProbe(true)
	if !explored.isActiveAt(replyAt) || explored.IsQuarantined() {
		t.Fatal("the explored link did not revive on reply")
	}
	ap := &schedApply{}
	if !p.ApplyHotLinks(n, tun, replyAt, ap.fn) {
		t.Fatal("the revived explored link did not apply as hot")
	}
	if keys := schedKeys(ap.last); !slices.Equal(keys, []LinkKey{explored.LinkKey()}) {
		t.Fatalf("applied hot set = %v, want [%v]", keys, explored.LinkKey())
	}
}
