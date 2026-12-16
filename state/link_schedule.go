package state

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

// LinkPlan is the per-neighbour state of the probe schedule: the sticky head,
// the challenger window, the cold round-robin cursor and the last applied hot
// set. It has no lock of its own; the owning LinkPlanner serialises access.
type LinkPlan struct {
	head           LinkKey
	hasHead        bool
	challenger     LinkKey
	hasChallenger  bool
	challengeSince time.Time
	applied        []LinkKey
	hasApplied     bool
	coldKeys       []LinkKey
	coldOrder      []LinkKey
	coldCursor     int
	lastExplore    time.Time
	lastBurst      time.Time
}

// LinkPlanner decides which links of a neighbour are hot and which to probe
// now. It carries the only mutex; every method is safe to call from one
// goroutine (nylon's dispatch loop) and the injected clock keeps tests and
// callers in agreement about liveness.
type LinkPlanner struct {
	mu  sync.Mutex
	rng *rand.Rand
	now func() time.Time
}

func NewLinkPlanner(seed uint64, now func() time.Time) *LinkPlanner {
	if now == nil {
		now = time.Now
	}
	return &LinkPlanner{
		rng: rand.New(rand.NewPCG(seed, 0)),
		now: now,
	}
}

// Now returns the planner's clock, so callers use the same instant for
// liveness decisions and probe scheduling.
func (p *LinkPlanner) Now() time.Time {
	return p.now()
}

// QuarantineSilent quarantines every link in the neighbour's applied hot set
// that was heard from, is silent for longer than LinkDeadThreshold and is not
// quarantined yet. A heard link outside the applied set was only explored; it
// returns to the cold pool instead of entering the quarantine retry loop. The
// first retry is scheduled one first backoff step out.
func (p *LinkPlanner) QuarantineSilent(neigh *Neighbour, t *RouterTunables, now time.Time) (changed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ep := range neigh.Eps {
		nep := ep.AsNylonEndpoint()
		if nep == nil {
			continue
		}
		if !slices.Contains(neigh.Plan.applied, nep.LinkKey()) {
			continue
		}
		nep.Lock()
		if !nep.lastHeardBack.IsZero() && !nep.isActiveAtUnlocked(now) && nep.quarantinedAt.IsZero() {
			nep.quarantinedAt = now
			nep.nextRetry = now.Add(p.gap(t, 0))
			nep.retries = 0
			nep.invalidateOwnerCache()
			changed = true
		}
		nep.Unlock()
	}
	return changed
}

// DueProbes returns the links to probe at now: due hot links, due quarantine
// retries, at most one exploration probe and, while nothing is alive, a burst
// of cold links. A link appears at most once.
func (p *LinkPlanner) DueProbes(neigh *Neighbour, t *RouterTunables, now time.Time) []Endpoint {
	p.mu.Lock()
	defer p.mu.Unlock()

	links := p.evaluate(neigh, now)
	hot := p.computeHot(&neigh.Plan, links, t, now)

	hotKeys := make(map[LinkKey]struct{}, len(hot))
	for _, ep := range hot {
		hotKeys[linkKeyOf(ep)] = struct{}{}
	}
	for _, l := range links {
		if _, ok := hotKeys[l.key]; ok {
			continue
		}
		if nep := l.ep.AsNylonEndpoint(); nep != nil {
			nep.Lock()
			nep.nextProbe = time.Time{}
			nep.Unlock()
		}
	}

	due := make([]Endpoint, 0, len(hot))
	seen := make(map[LinkKey]struct{}, len(hot)+1)
	add := func(ep Endpoint) {
		key := linkKeyOf(ep)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		due = append(due, ep)
	}

	for _, ep := range hot {
		nep := ep.AsNylonEndpoint()
		if nep == nil {
			add(ep)
			continue
		}
		nep.Lock()
		if nep.nextProbe.IsZero() {
			offset := time.Duration(p.rng.Float64() * float64(max(t.ProbeDelay, 0)))
			nep.nextProbe = now.Add(offset)
		}
		if !nep.nextProbe.After(now) {
			add(ep)
			step := max(t.ProbeDelay, time.Nanosecond)
			// One division instead of P/step additions: a starved planner may
			// find nextProbe far in the past.
			advance := (now.Sub(nep.nextProbe)/step + 1) * step
			if advance <= 0 {
				advance = step
			}
			nep.nextProbe = nep.nextProbe.Add(advance)
		}
		nep.Unlock()
	}

	for _, l := range links {
		nep := l.ep.AsNylonEndpoint()
		if nep == nil {
			continue
		}
		nep.Lock()
		if !nep.quarantinedAt.IsZero() && !nep.nextRetry.After(now) {
			nep.retries++
			nep.nextRetry = now.Add(p.gap(t, nep.retries))
			add(l.ep)
		}
		nep.Unlock()
	}

	cold := make([]Endpoint, 0, len(links))
	for _, l := range links {
		if !l.active && !l.quarantined {
			cold = append(cold, l.ep)
		}
	}

	if len(hot) > 0 && now.Sub(neigh.Plan.lastExplore) >= t.ProbeDiscoveryDelay {
		if ep := p.nextCold(&neigh.Plan, cold); ep != nil {
			add(ep)
		}
		neigh.Plan.lastExplore = now
	}

	if len(hot) == 0 && now.Sub(neigh.Plan.lastBurst) >= t.ProbeDelay {
		for range min(t.ProbeHotLinks, len(cold)) {
			ep := p.nextCold(&neigh.Plan, cold)
			if ep == nil {
				break
			}
			add(ep)
		}
		neigh.Plan.lastBurst = now
	}

	return due
}

// ApplyHotLinks hands the neighbour's hot links, head first, to apply when the
// list or its order differs from the one applied last. It reports whether
// apply ran.
func (p *LinkPlanner) ApplyHotLinks(neigh *Neighbour, t *RouterTunables, now time.Time, apply func(links []Endpoint)) (applied bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	links := p.evaluate(neigh, now)
	hot := p.computeHot(&neigh.Plan, links, t, now)
	keys := make([]LinkKey, len(hot))
	for i, ep := range hot {
		keys[i] = linkKeyOf(ep)
	}
	if neigh.Plan.hasApplied && slices.Equal(keys, neigh.Plan.applied) {
		return false
	}
	neigh.Plan.applied = keys
	neigh.Plan.hasApplied = true
	apply(hot)
	return true
}

// ForgetApplied makes the next ApplyHotLinks call apply the hot set again even
// when it is identical to the last one. Callers use it when the device peer the
// list was applied to is replaced; head stickiness is untouched.
func (p *LinkPlanner) ForgetApplied(neigh *Neighbour) {
	p.mu.Lock()
	defer p.mu.Unlock()
	neigh.Plan.hasApplied = false
}

type evalLink struct {
	ep          Endpoint
	key         LinkKey
	metric      uint32
	active      bool
	quarantined bool
}

func (p *LinkPlanner) evaluate(neigh *Neighbour, now time.Time) []evalLink {
	links := make([]evalLink, len(neigh.Eps))
	for i, ep := range neigh.Eps {
		l := evalLink{ep: ep, key: linkKeyOf(ep)}
		if nep := ep.AsNylonEndpoint(); nep != nil {
			l.active = nep.isActiveAt(now)
			l.metric = nep.metricAt(now)
			l.quarantined = nep.IsQuarantined()
		} else {
			l.active = ep.IsActive()
			l.metric = ep.Metric()
		}
		links[i] = l
	}
	return links
}

func (p *LinkPlanner) computeHot(plan *LinkPlan, links []evalLink, t *RouterTunables, now time.Time) []Endpoint {
	slices.SortFunc(links, func(a, b evalLink) int {
		if a.active != b.active {
			if a.active {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.metric, b.metric); c != 0 {
			return c
		}
		return compareLinkKey(a.key, b.key)
	})
	aliveLen := 0
	for aliveLen < len(links) && links[aliveLen].active {
		aliveLen++
	}
	alive := links[:aliveLen]

	if len(alive) == 0 {
		plan.hasHead = false
		plan.hasChallenger = false
		return nil
	}

	head := -1
	if plan.hasHead {
		head = slices.IndexFunc(alive, func(l evalLink) bool { return l.key == plan.head })
	}
	if head < 0 {
		head = 0
		plan.head = alive[0].key
		plan.hasHead = true
		plan.hasChallenger = false
	} else if c, ok := bestChallenger(alive, head); ok && linkSuperior(alive[c], alive[head], t) {
		sameChallenger := plan.hasChallenger && plan.challenger == alive[c].key
		held := sameChallenger && now.Sub(plan.challengeSince) >= t.RouteSwitchHold
		if t.RouteSwitchHold <= 0 || held {
			head = c
			plan.head = alive[c].key
			plan.hasChallenger = false
		} else {
			if !sameChallenger {
				plan.challenger = alive[c].key
				plan.challengeSince = now
			}
			plan.hasChallenger = true
		}
	} else {
		plan.hasChallenger = false
	}

	if t.ProbeHotLinks < 1 {
		return nil
	}
	hot := make([]Endpoint, 0, min(t.ProbeHotLinks, len(alive)))
	hot = append(hot, alive[head].ep)
	for i := range alive {
		if len(hot) >= t.ProbeHotLinks {
			break
		}
		if i == head {
			continue
		}
		hot = append(hot, alive[i].ep)
	}
	return hot
}

// bestChallenger returns the alive link with the best metric other than head.
// alive is sorted by metric, so it is one of the first two entries.
func bestChallenger(alive []evalLink, head int) (int, bool) {
	if len(alive) < 2 {
		return 0, false
	}
	if head == 0 {
		return 1, true
	}
	return 0, true
}

func linkSuperior(challenger, head evalLink, t *RouterTunables) bool {
	if challenger.metric >= INF && head.metric < INF {
		return false
	}
	return float64(challenger.metric)*t.LinkSwitchDeadband <= float64(head.metric)
}

// linkKeyOf keeps a stable identity for endpoints outside the nylon type, which
// carry no address or port; the planner only distinguishes them by pointer.
func linkKeyOf(ep Endpoint) LinkKey {
	if nep := ep.AsNylonEndpoint(); nep != nil {
		return nep.LinkKey()
	}
	return LinkKey{Address: fmt.Sprintf("%p", ep)}
}

func compareLinkKey(a, b LinkKey) int {
	if c := cmp.Compare(a.Address, b.Address); c != 0 {
		return c
	}
	return cmp.Compare(a.LocalPort, b.LocalPort)
}

// nextCold returns the next cold link in the round-robin order, reshuffling it
// with the planner's seed whenever the set of cold links changes.
func (p *LinkPlanner) nextCold(plan *LinkPlan, cold []Endpoint) Endpoint {
	if len(cold) == 0 {
		plan.coldKeys = plan.coldKeys[:0]
		plan.coldOrder = plan.coldOrder[:0]
		plan.coldCursor = 0
		return nil
	}

	keys := make([]LinkKey, len(cold))
	for i, ep := range cold {
		keys[i] = linkKeyOf(ep)
	}
	slices.SortFunc(keys, compareLinkKey)
	if !slices.Equal(keys, plan.coldKeys) {
		plan.coldKeys = keys
		plan.coldOrder = slices.Clone(keys)
		p.rng.Shuffle(len(plan.coldOrder), func(i, j int) {
			plan.coldOrder[i], plan.coldOrder[j] = plan.coldOrder[j], plan.coldOrder[i]
		})
		plan.coldCursor = 0
	}
	if len(plan.coldOrder) == 0 {
		return nil
	}

	byKey := make(map[LinkKey]Endpoint, len(cold))
	for _, ep := range cold {
		byKey[linkKeyOf(ep)] = ep
	}
	for i := range plan.coldOrder {
		idx := (plan.coldCursor + i) % len(plan.coldOrder)
		if ep, ok := byKey[plan.coldOrder[idx]]; ok {
			plan.coldCursor = (idx + 1) % len(plan.coldOrder)
			return ep
		}
	}
	return nil
}

// backoffBase is d(k) = min(recovery << k, maxDelay). It doubles against the
// cap instead of shifting, so a long-lived quarantine cannot overflow.
func backoffBase(recovery, maxDelay time.Duration, k int) time.Duration {
	if recovery < 0 {
		recovery = 0
	}
	if maxDelay < 0 {
		maxDelay = 0
	}
	d := recovery
	if d >= maxDelay {
		return maxDelay
	}
	for range k {
		if d > maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	return min(d, maxDelay)
}

// gap draws the quarantine delay uniformly in [d(k), d(k+1)].
func (p *LinkPlanner) gap(t *RouterTunables, k int) time.Duration {
	lo := backoffBase(t.ProbeRecoveryDelay, t.LinkQuarantineMaxDelay, k)
	hi := backoffBase(t.ProbeRecoveryDelay, t.LinkQuarantineMaxDelay, k+1)
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(p.rng.Float64()*float64(hi-lo))
}
