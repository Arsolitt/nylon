//go:build integration

package integration

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/perf"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/state"
	"go.uber.org/goleak"
)

const (
	mbbTestBudget  = 16
	mbbBurstCount  = 64
	mbbDropPackets = 4
	mbbMTUPayload  = 1420 - 20 // device.DefaultMTU minus the IPv4 header prepended by Send

	mbbWarmMarker            byte = 0x61
	mbbBurstMarker           byte = 0x62
	mbbTunRecoveryMarker     byte = 0x63
	mbbInboundRecoveryMarker byte = 0x64
)

func mbbWaitFor(t *testing.T, vh *VirtualHarness, errs chan error, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if cond() {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		select {
		case err := <-errs:
			t.Fatalf("harness error while waiting for %s: %v", what, err)
		case <-vh.Context.Done():
			t.Fatalf("harness context ended while waiting for %s: %v", what, context.Cause(vh.Context))
		case <-ticker.C:
		}
	}
}

func mbbSendUntilDelivered(t *testing.T, vh *VirtualHarness, errs chan error, node state.NodeId, src, dst string, payload []byte, delivered *atomic.Uint64, what string) {
	t.Helper()
	const (
		maxAttempts = 40
		attemptWait = 250 * time.Millisecond
	)
	target := delivered.Load() + 1
	for range maxAttempts {
		select {
		case err := <-errs:
			t.Fatalf("harness error while waiting for %s: %v", what, err)
		case <-vh.Context.Done():
			t.Fatalf("harness context ended while waiting for %s: %v", what, context.Cause(vh.Context))
		default:
		}
		vh.Net.Send(node, src, dst, payload, 64)
		pollUntil := time.Now().Add(attemptWait)
		for time.Now().Before(pollUntil) {
			if delivered.Load() >= target {
				return
			}
			select {
			case err := <-errs:
				t.Fatalf("harness error while waiting for %s: %v", what, err)
			case <-vh.Context.Done():
				t.Fatalf("harness context ended while waiting for %s: %v", what, context.Cause(vh.Context))
			case <-time.After(5 * time.Millisecond):
			}
		}
		if delivered.Load() >= target {
			return
		}
	}
	t.Fatalf("timed out waiting for %s: delivered %d, want at least %d after %d attempts", what, delivered.Load(), target, maxAttempts)
}

type mbbHeldBuffers struct {
	dev  *device.Device
	bufs []*[device.MaxMessageSize]byte
}

func (h *mbbHeldBuffers) release() {
	for _, buf := range h.bufs {
		h.dev.PutMessageBuffer(buf)
	}
	h.bufs = nil
}

// mbbHoldAllBudget acquires control-budgeted buffers until the device has no
// free tokens left, guaranteeing the test owns every token in the budget.
func mbbHoldAllBudget(t *testing.T, dev *device.Device, budget uint64) *mbbHeldBuffers {
	t.Helper()
	held := &mbbHeldBuffers{dev: dev}
	t.Cleanup(held.release)
	deadline := time.Now().Add(5 * time.Second)
	for len(held.bufs) < int(budget) {
		for len(held.bufs) < int(budget) {
			buf := dev.GetMessageBuffer()
			if buf == nil {
				break
			}
			held.bufs = append(held.bufs, buf)
		}
		if len(held.bufs) == int(budget) {
			break
		}
		if !time.Now().Before(deadline) {
			stats := dev.MessageBufferStats()
			t.Fatalf("acquired %d/%d message buffers, stats=%+v", len(held.bufs), budget, stats)
		}
		time.Sleep(time.Millisecond)
	}
	stats := dev.MessageBufferStats()
	if stats.InFlight != budget || stats.Budget != budget {
		t.Fatalf("after holding %d buffers stats=%+v, want InFlight=%d Budget=%d", len(held.bufs), stats, budget, budget)
	}
	t.Logf("held %d message buffers (budget %d)", len(held.bufs), budget)
	return held
}

func mbbCheckBudgetStats(t *testing.T, name string, dev *device.Device, budget uint64) device.MessageBufferStats {
	t.Helper()
	stats := dev.MessageBufferStats()
	if stats.Budget != budget {
		t.Fatalf("%s: MessageBufferStats.Budget = %d, want %d", name, stats.Budget, budget)
	}
	if stats.InFlight > stats.Budget {
		t.Fatalf("%s: MessageBufferStats.InFlight = %d exceeds Budget %d", name, stats.InFlight, stats.Budget)
	}
	return stats
}

func mbbUpdateMax(dst *atomic.Uint64, v uint64) {
	for {
		cur := dst.Load()
		if v <= cur || dst.CompareAndSwap(cur, v) {
			return
		}
	}
}

type mbbBudgetMonitor struct {
	stopOnce     sync.Once
	stop         chan struct{}
	done         chan struct{}
	samples      atomic.Uint64
	maxInFlightA atomic.Uint64
	maxInFlightB atomic.Uint64
	violations   atomic.Uint64
}

func mbbStartBudgetMonitor(aDev, bDev *device.Device, budget uint64) *mbbBudgetMonitor {
	m := &mbbBudgetMonitor{
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(100 * time.Microsecond)
		defer ticker.Stop()
		for {
			sa := aDev.MessageBufferStats()
			sb := bDev.MessageBufferStats()
			m.samples.Add(1)
			mbbUpdateMax(&m.maxInFlightA, sa.InFlight)
			mbbUpdateMax(&m.maxInFlightB, sb.InFlight)
			if sa.InFlight > sa.Budget || sb.InFlight > sb.Budget || sa.Budget != budget || sb.Budget != budget {
				m.violations.Add(1)
			}
			select {
			case <-m.stop:
				return
			case <-ticker.C:
			}
		}
	}()
	return m
}

func (m *mbbBudgetMonitor) stopAndWait() {
	m.stopOnce.Do(func() { close(m.stop) })
	<-m.done
}

func TestMemoryBufferBudget(t *testing.T) {
	defer goleak.VerifyNone(t)

	vh := &VirtualHarness{}
	const (
		a1 = "192.168.61.1:1234"
		b1 = "192.168.61.2:1234"
	)
	vh.NewNode("a", "10.0.0.1/32")
	vh.NewNode("b", "10.0.0.2/32")
	vh.Central.Graph = []string{"a, b"}
	vh.Endpoints = map[string]state.NodeId{a1: "a", b1: "b"}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	for i := range vh.Local {
		budget := mbbTestBudget
		vh.Local[i].MessageBufferBudget = &budget
	}
	errs := vh.Start()
	defer vh.Stop()

	aDev := vh.Nylons[vh.IndexOf("a")].Load().Device
	bDev := vh.Nylons[vh.IndexOf("b")].Load().Device
	if aDev == nil || bDev == nil {
		t.Fatalf("devices not initialized: a=%v b=%v", aDev, bDev)
	}
	mbbCheckBudgetStats(t, "a", aDev, mbbTestBudget)
	mbbCheckBudgetStats(t, "b", bDev, mbbTestBudget)

	var (
		warmDelivered            atomic.Uint64
		burstDelivered           atomic.Uint64
		tunRecoveryDelivered     atomic.Uint64
		inboundRecoveryDelivered atomic.Uint64
	)
	vn := vh.Net
	vn.SelfHandler = func(node state.NodeId, src, dst netip.Addr, data []byte) bool {
		if node == "b" && src.String() == "10.0.0.1" && dst.String() == "10.0.0.2" && len(data) > 0 {
			switch data[0] {
			case mbbWarmMarker:
				warmDelivered.Add(1)
			case mbbBurstMarker:
				burstDelivered.Add(1)
			case mbbTunRecoveryMarker:
				tunRecoveryDelivered.Add(1)
			case mbbInboundRecoveryMarker:
				inboundRecoveryDelivered.Add(1)
			}
		}
		return true
	}

	mbbSendUntilDelivered(t, vh, errs, "a", "10.0.0.1", "10.0.0.2", []byte{mbbWarmMarker}, &warmDelivered, "initial marker delivery")

	monitor := mbbStartBudgetMonitor(aDev, bDev, mbbTestBudget)
	defer monitor.stopAndWait()

	burstPayload := make([]byte, mbbMTUPayload)
	burstPayload[0] = mbbBurstMarker
	for i := range mbbBurstCount {
		select {
		case err := <-errs:
			t.Fatalf("harness error before burst packet %d: %v", i, err)
		case <-vh.Context.Done():
			t.Fatalf("harness context ended before burst packet %d: %v", i, context.Cause(vh.Context))
		default:
		}
		vn.Send("a", "10.0.0.1", "10.0.0.2", burstPayload, 64)
	}
	mbbWaitFor(t, vh, errs, 5*time.Second, "burst delivery", func() bool {
		return burstDelivered.Load() > 0
	})
	if burstDelivered.Load() == 0 {
		t.Fatal("burst delivered no packets")
	}
	mbbWaitFor(t, vh, errs, 5*time.Second, "burst traffic to drain", func() bool {
		return aDev.MessageBufferStats().InFlight == 0 && bDev.MessageBufferStats().InFlight == 0
	})
	sa := mbbCheckBudgetStats(t, "a", aDev, mbbTestBudget)
	sb := mbbCheckBudgetStats(t, "b", bDev, mbbTestBudget)
	t.Logf("burst delivered %d/%d packets; after burst in-flight a=%d b=%d; monitor samples=%d max a=%d b=%d",
		burstDelivered.Load(), mbbBurstCount, sa.InFlight, sb.InFlight,
		monitor.samples.Load(), monitor.maxInFlightA.Load(), monitor.maxInFlightB.Load())
	if monitor.violations.Load() != 0 {
		t.Fatalf("in-flight exceeded budget in %d monitor samples (max a=%d b=%d, budget=%d)",
			monitor.violations.Load(), monitor.maxInFlightA.Load(), monitor.maxInFlightB.Load(), mbbTestBudget)
	}
	if monitor.samples.Load() == 0 {
		t.Fatal("budget monitor collected no samples during burst")
	}

	// Exhaust node a's budget from the TUN reader side.
	tunBefore := perf.MessageBufferDropsTun.Load()
	inboundBeforeTun := perf.MessageBufferDropsInbound.Load()
	heldA := mbbHoldAllBudget(t, aDev, mbbTestBudget)
	if got := mbbCheckBudgetStats(t, "a", aDev, mbbTestBudget).InFlight; got != mbbTestBudget {
		t.Fatalf("a: InFlight = %d after holding all buffers, want %d", got, mbbTestBudget)
	}
	for i := range mbbDropPackets {
		select {
		case err := <-errs:
			t.Fatalf("harness error before tun-drop packet %d: %v", i, err)
		case <-vh.Context.Done():
			t.Fatalf("harness context ended before tun-drop packet %d: %v", i, context.Cause(vh.Context))
		default:
		}
		vn.Send("a", "10.0.0.1", "10.0.0.2", []byte{mbbWarmMarker}, 64)
	}
	mbbWaitFor(t, vh, errs, 5*time.Second, "TUN budget drops", func() bool {
		return perf.MessageBufferDropsTun.Load() >= tunBefore+uint64(mbbDropPackets)
	})
	tunDelta := perf.MessageBufferDropsTun.Load() - tunBefore
	inboundDeltaTun := perf.MessageBufferDropsInbound.Load() - inboundBeforeTun
	if tunDelta == 0 {
		t.Fatal("TUN budget exhaustion did not increase the tun drop counter")
	}
	if got := mbbCheckBudgetStats(t, "a", aDev, mbbTestBudget).InFlight; got != mbbTestBudget {
		t.Fatalf("a: InFlight = %d after TUN drops, want %d", got, mbbTestBudget)
	}
	heldA.release()
	mbbWaitFor(t, vh, errs, 5*time.Second, "node a in-flight to fall after release", func() bool {
		return aDev.MessageBufferStats().InFlight == 0
	})
	mbbSendUntilDelivered(t, vh, errs, "a", "10.0.0.1", "10.0.0.2", []byte{mbbTunRecoveryMarker}, &tunRecoveryDelivered, "delivery after releasing node a budget")

	// Exhaust node b's budget so its receive path cannot reserve a data token.
	mbbWaitFor(t, vh, errs, 5*time.Second, "both nodes idle before inbound exhaustion", func() bool {
		return aDev.MessageBufferStats().InFlight == 0 && bDev.MessageBufferStats().InFlight == 0
	})
	inboundBefore := perf.MessageBufferDropsInbound.Load()
	heldB := mbbHoldAllBudget(t, bDev, mbbTestBudget)
	if got := mbbCheckBudgetStats(t, "b", bDev, mbbTestBudget).InFlight; got != mbbTestBudget {
		t.Fatalf("b: InFlight = %d after holding all buffers, want %d", got, mbbTestBudget)
	}
	for i := range mbbDropPackets {
		select {
		case err := <-errs:
			t.Fatalf("harness error before inbound-drop packet %d: %v", i, err)
		case <-vh.Context.Done():
			t.Fatalf("harness context ended before inbound-drop packet %d: %v", i, context.Cause(vh.Context))
		default:
		}
		vn.Send("a", "10.0.0.1", "10.0.0.2", []byte{mbbWarmMarker}, 64)
	}
	mbbWaitFor(t, vh, errs, 5*time.Second, "inbound budget drops", func() bool {
		return perf.MessageBufferDropsInbound.Load() >= inboundBefore+uint64(mbbDropPackets)
	})
	inboundDelta := perf.MessageBufferDropsInbound.Load() - inboundBefore
	if got := mbbCheckBudgetStats(t, "b", bDev, mbbTestBudget).InFlight; got != mbbTestBudget {
		t.Fatalf("b: InFlight = %d after inbound drops, want %d", got, mbbTestBudget)
	}
	heldB.release()
	mbbWaitFor(t, vh, errs, 5*time.Second, "node b in-flight to fall after release", func() bool {
		return bDev.MessageBufferStats().InFlight == 0
	})
	mbbSendUntilDelivered(t, vh, errs, "a", "10.0.0.1", "10.0.0.2", []byte{mbbInboundRecoveryMarker}, &inboundRecoveryDelivered, "delivery after releasing node b budget")

	monitor.stopAndWait()
	if monitor.samples.Load() == 0 {
		t.Fatal("budget monitor collected no samples")
	}
	if monitor.violations.Load() != 0 {
		t.Fatalf("in-flight exceeded budget in %d of %d monitor samples (max a=%d b=%d, budget=%d)",
			monitor.violations.Load(), monitor.samples.Load(),
			monitor.maxInFlightA.Load(), monitor.maxInFlightB.Load(), mbbTestBudget)
	}
	if got := monitor.maxInFlightA.Load(); got > mbbTestBudget {
		t.Fatalf("a max in-flight = %d, exceeds budget %d", got, mbbTestBudget)
	}
	if got := monitor.maxInFlightB.Load(); got > mbbTestBudget {
		t.Fatalf("b max in-flight = %d, exceeds budget %d", got, mbbTestBudget)
	}
	mbbCheckBudgetStats(t, "a", aDev, mbbTestBudget)
	mbbCheckBudgetStats(t, "b", bDev, mbbTestBudget)
	t.Logf("monitor samples=%d max a=%d b=%d; tun scenario drops tun=+%d inbound=+%d; inbound scenario drops inbound=+%d",
		monitor.samples.Load(), monitor.maxInFlightA.Load(), monitor.maxInFlightB.Load(),
		tunDelta, inboundDeltaTun, inboundDelta)
}
