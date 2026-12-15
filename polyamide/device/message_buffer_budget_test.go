package device

import (
	"bytes"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/perf"
	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

func newBudgetTestDevice(budget int) *Device {
	dev := &Device{Log: NewLogger(LogLevelError, "budget: ")}
	dev.net.bind = &fakeBindSized{size: conn.IdealBatchSize}
	dev.tun.device = &fakeTUNDeviceSized{size: 1}
	dev.messageBuffers.budget = normalizeMessageBufferBudget(budget)
	dev.PopulatePools()
	return dev
}

func TestMessageBufferBudgetConfiguration(t *testing.T) {
	t.Run("PopulatePools default", func(t *testing.T) {
		dev := &Device{Log: NewLogger(LogLevelError, "budget: ")}
		dev.net.bind = &fakeBindSized{size: conn.IdealBatchSize}
		dev.tun.device = &fakeTUNDeviceSized{size: 1}
		dev.PopulatePools()

		stats := dev.MessageBufferStats()
		if stats.Budget != 1024 {
			t.Fatalf("default budget is %d, want 1024", stats.Budget)
		}
		if stats.InFlight != 0 {
			t.Fatalf("fresh device has %d buffers in flight, want 0", stats.InFlight)
		}
	})

	t.Run("NewDeviceWithOptions override", func(t *testing.T) {
		dev := NewDeviceWithOptions(
			tuntest.NewChannelTUN().TUN(),
			&fakeBindSized{size: conn.IdealBatchSize},
			NewLogger(LogLevelError, "budget: "),
			DeviceOptions{MessageBufferBudget: 64},
		)
		defer dev.Close()

		stats := dev.MessageBufferStats()
		if stats.Budget != 64 {
			t.Fatalf("overridden budget is %d, want 64", stats.Budget)
		}
		if stats.InFlight != 0 {
			t.Fatalf("fresh device has %d buffers in flight, want 0", stats.InFlight)
		}
	})
}

func TestMessageBufferDataCapAndControlReserve(t *testing.T) {
	const (
		budget  = 40
		dataCap = 30 // budget - min(32, budget/4)
	)
	dev := newBudgetTestDevice(budget)

	for range dataCap {
		if !dev.tryReserveMessageBufferData() {
			t.Fatal("data-plane reservation failed below the data cap")
		}
	}
	if dev.tryReserveMessageBufferData() {
		t.Fatal("data-plane reservation succeeded at the data cap")
	}
	if stats := dev.MessageBufferStats(); stats.InFlight != dataCap || stats.Budget != budget {
		t.Fatalf("stats = %+v, want InFlight %d Budget %d", stats, dataCap, budget)
	}

	for range budget - dataCap {
		if !dev.tryReserveMessageBufferControl() {
			t.Fatal("control reservation failed inside the control reserve")
		}
	}
	if dev.tryReserveMessageBufferControl() {
		t.Fatal("control reservation succeeded at the budget")
	}
	stats := dev.MessageBufferStats()
	if stats.InFlight != budget {
		t.Fatalf("in-flight tokens are %d, want %d", stats.InFlight, budget)
	}
	if stats.InFlight > stats.Budget {
		t.Fatalf("in-flight tokens %d exceed budget %d", stats.InFlight, stats.Budget)
	}

	dev.releaseMessageBufferToken()
	if dev.tryReserveMessageBufferData() {
		t.Fatal("data-plane reservation succeeded while above the data cap")
	}
	if !dev.tryReserveMessageBufferControl() {
		t.Fatal("control reservation failed after a release")
	}

	for dev.MessageBufferStats().InFlight > dataCap-1 {
		dev.releaseMessageBufferToken()
	}
	if !dev.tryReserveMessageBufferData() {
		t.Fatal("data-plane reservation failed after dropping below the data cap")
	}
	if dev.tryReserveMessageBufferData() {
		t.Fatal("data-plane reservation succeeded past the data cap after a release")
	}
	if stats := dev.MessageBufferStats(); stats.InFlight != dataCap {
		t.Fatalf("in-flight tokens are %d, want %d after reacquiring", stats.InFlight, dataCap)
	}

	for range dataCap {
		dev.releaseMessageBufferToken()
	}
	if got := dev.MessageBufferStats().InFlight; got != 0 {
		t.Fatalf("in-flight tokens are %d after releasing all, want 0", got)
	}
}

func TestPrepareGROBatchFallsBackWhenBudgetExhausted(t *testing.T) {
	dev := newBudgetTestDevice(4) // data cap 3
	rec := newRecordingTun()
	rec.gro = true
	dev.tun.device = rec

	if !dev.tryReserveMessageBufferData() || !dev.tryReserveMessageBufferData() {
		t.Fatal("failed to pre-fill the data-plane budget")
	}

	batch := make([]tunWriteFrame, 3)
	for i := range batch {
		buf := make([]byte, MessageTransportHeaderSize+4)
		buf[MessageTransportHeaderSize] = byte(i + 1)
		batch[i] = tunWriteFrame{buf: buf, offset: MessageTransportHeaderSize}
	}

	beforeInFlight := dev.MessageBufferStats().InFlight
	beforeInbound := perf.MessageBufferDropsInbound.Load()
	beforeTun := perf.MessageBufferDropsTun.Load()

	prepared, pooled := dev.prepareGROBatch(batch, nil, nil)
	if got := dev.MessageBufferStats().InFlight; got != beforeInFlight {
		t.Fatalf("in-flight tokens changed from %d to %d on GRO fallback", beforeInFlight, got)
	}
	if len(pooled) != 0 {
		t.Fatalf("GRO fallback returned %d pooled buffers, want 0", len(pooled))
	}
	if len(prepared) != len(batch) {
		t.Fatalf("GRO fallback returned %d frames, want %d", len(prepared), len(batch))
	}
	for i := range batch {
		if &prepared[i].buf[0] != &batch[i].buf[0] {
			t.Fatalf("GRO fallback frame %d was copied instead of returned unchanged", i)
		}
		if prepared[i].offset != batch[i].offset {
			t.Fatalf("GRO fallback frame %d offset is %d, want %d", i, prepared[i].offset, batch[i].offset)
		}
	}
	if perf.MessageBufferDropsInbound.Load() != beforeInbound || perf.MessageBufferDropsTun.Load() != beforeTun {
		t.Fatal("GRO fallback counted a message-buffer drop")
	}

	dev.releaseMessageBufferToken()
	dev.releaseMessageBufferToken()

	prepared, pooled = dev.prepareGROBatch(batch, prepared, pooled)
	if got := dev.MessageBufferStats().InFlight; got != 3 {
		t.Fatalf("GRO copies hold %d tokens, want 3", got)
	}
	if len(pooled) != 3 {
		t.Fatalf("GRO path took %d pooled buffers, want 3", len(pooled))
	}
	if len(prepared) != len(batch) {
		t.Fatalf("GRO path prepared %d frames, want %d", len(prepared), len(batch))
	}
	for i := range batch {
		if &prepared[i].buf[0] == &batch[i].buf[0] {
			t.Fatalf("GRO path frame %d was not copied", i)
		}
		if cap(prepared[i].buf) != MaxMessageSize {
			t.Fatalf("GRO path frame %d has capacity %d, want %d", i, cap(prepared[i].buf), MaxMessageSize)
		}
		if !bytes.Equal(prepared[i].buf, batch[i].buf) {
			t.Fatalf("GRO path frame %d contents differ", i)
		}
		if prepared[i].offset != batch[i].offset {
			t.Fatalf("GRO path frame %d offset is %d, want %d", i, prepared[i].offset, batch[i].offset)
		}
	}
	for _, mb := range pooled {
		dev.PutMessageBuffer(mb)
	}
	if got := dev.MessageBufferStats().InFlight; got != 0 {
		t.Fatalf("in-flight tokens are %d after releasing GRO copies, want 0", got)
	}
}

// TestSequentialSenderRecyclesOnPartitionError sends a container of outbound
// elements whose peer has no endpoints, so partitioning fails before
// transmission. The sender must still return every message buffer token and
// recycle the elements and container instead of leaking them.
func TestSequentialSenderRecyclesOnPartitionError(t *testing.T) {
	goroutineLeakCheck(t)
	dev := newBudgetTestDevice(64)
	pools := []*WaitPool{
		dev.pool.messageBuffers,
		dev.pool.outboundElements,
		dev.pool.outboundElementsContainer,
	}
	for _, p := range pools {
		p.max = 1 << 20
	}
	baseline := poolCounts(pools)

	peer := &Peer{device: dev}
	peer.queue.outbound = &autodrainingOutboundQueue{c: make(chan *QueueOutboundElementsContainer, 1)}
	peer.isRunning.Store(true)
	peer.stopping.Add(1)
	done := make(chan struct{})
	stop := sync.OnceFunc(func() {
		peer.isRunning.Store(false)
		close(peer.queue.outbound.c)
	})
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("sequential sender goroutine did not exit during cleanup")
		}
	})
	go func() {
		peer.RoutineSequentialSender(dev.BatchSize())
		close(done)
	}()

	container := dev.GetOutboundElementsContainer()
	for range 2 {
		elem := dev.NewOutboundElement()
		if elem == nil {
			t.Fatal("NewOutboundElement returned nil")
		}
		elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+16]
		container.elems = append(container.elems, elem)
	}
	if got := dev.MessageBufferStats().InFlight; got != 2 {
		t.Fatalf("in-flight tokens are %d before sending, want 2", got)
	}
	peer.queue.outbound.c <- container

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s (in-flight %d, pools %v, baseline %v)",
					desc, dev.MessageBufferStats().InFlight, poolCounts(pools), baseline)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor("partition error", func() bool { return dev.sendErrors.other.Load() > 0 })
	waitFor("elements and buffers recycled", func() bool {
		return dev.MessageBufferStats().InFlight == 0 &&
			slices.Equal(poolCounts(pools), baseline)
	})

	peer.queue.outbound.c <- nil
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RoutineSequentialSender did not exit")
	}
	peer.isRunning.Store(false)
}

func TestNewElementBudget(t *testing.T) {
	const budget = 4 // data cap 3
	dev := newBudgetTestDevice(budget)

	for range budget - 1 {
		if !dev.tryReserveMessageBufferData() {
			t.Fatal("data-plane reservation failed below the data cap")
		}
	}

	tce := dev.NewTCElement()
	if tce == nil {
		t.Fatal("NewTCElement returned nil while the control reserve was available")
	}
	if tce.Buffer == nil {
		t.Fatal("NewTCElement returned an element without a buffer")
	}
	if got := dev.MessageBufferStats().InFlight; got != budget {
		t.Fatalf("in-flight tokens are %d, want %d", got, budget)
	}
	if got := dev.NewTCElement(); got != nil {
		t.Fatal("NewTCElement succeeded at the full budget")
	}
	if got := dev.NewOutboundElement(); got != nil {
		t.Fatal("NewOutboundElement succeeded at the full budget")
	}
	if got := dev.GetMessageBuffer(); got != nil {
		t.Fatal("GetMessageBuffer succeeded at the full budget")
	}

	dev.PutMessageBuffer(tce.Buffer)
	dev.PutTCElement(tce)
	out := dev.NewOutboundElement()
	if out == nil {
		t.Fatal("NewOutboundElement returned nil after a release")
	}
	dev.PutMessageBuffer(out.buffer)
	dev.PutOutboundElement(out)

	tce = dev.NewTCElement()
	if tce == nil {
		t.Fatal("NewTCElement returned nil after a release")
	}
	dev.PutMessageBuffer(tce.Buffer)
	dev.PutTCElement(tce)

	for range budget - 1 {
		dev.releaseMessageBufferToken()
	}
	if got := dev.MessageBufferStats().InFlight; got != 0 {
		t.Fatalf("in-flight tokens are %d after releasing all reservations, want 0", got)
	}
}
