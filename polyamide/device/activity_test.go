package device

import (
	"encoding/binary"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
)

// activityTestTUN returns a fixed batch on the first read, then parks the
// reader on its second read until the test closes the device state.
type activityTestTUN struct {
	fakeTUNDeviceSized
	frames        [][]byte
	secondStarted chan struct{}
	proceed       chan struct{}
	firstRead     bool
}

func (t *activityTestTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if !t.firstRead {
		t.firstRead = true
		for i, frame := range t.frames {
			copy(bufs[i][offset:], frame)
			sizes[i] = len(frame)
		}
		return len(t.frames), nil
	}
	close(t.secondStarted)
	<-t.proceed
	return 0, os.ErrClosed
}

func testIPv4Packet() []byte {
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	return p
}

func testIPv6Packet() []byte {
	p := make([]byte, 40)
	p[0] = 0x60
	return p
}

func TestReadFromTUNActivityCountsReadBatch(t *testing.T) {
	goroutineLeakCheck(t)
	frames := [][]byte{testIPv4Packet(), testIPv4Packet(), testIPv4Packet()}
	tunDev := &activityTestTUN{
		fakeTUNDeviceSized: fakeTUNDeviceSized{size: len(frames)},
		frames:             frames,
		secondStarted:      make(chan struct{}),
		proceed:            make(chan struct{}),
	}
	dev := &Device{Log: NewLogger(LogLevelError, "activity: ")}
	dev.net.bind = &fakeBindSized{size: conn.IdealBatchSize}
	dev.tun.device = tunDev
	dev.TCFilters = []TCFilter{TCFDrop}
	dev.queue.encryption = &outboundQueue{}
	dev.PopulatePools()

	before := dev.Activity()
	dev.state.stopping.Add(1)
	dev.queue.encryption.wg.Add(1)
	done := make(chan struct{})
	stop := sync.OnceFunc(func() {
		dev.state.state.Store(uint32(deviceStateClosed))
		close(tunDev.proceed)
	})
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("TUN reader goroutine did not exit during cleanup")
		}
	})
	go func() {
		dev.RoutineReadFromTUN(0)
		close(done)
	}()

	select {
	case <-tunDev.secondStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("TUN reader did not consume the first batch and loop")
	}
	if got, want := dev.Activity()-before, uint64(len(frames)); got != want {
		t.Fatalf("Activity advanced by %d after a %d-frame TUN read, want %d", got, len(frames), want)
	}

	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("TUN reader did not stop after the device was marked closed")
	}
}

func TestSequentialReceiverActivityCountsDataOnly(t *testing.T) {
	goroutineLeakCheck(t)
	dev := newBudgetTestDevice(64)
	dev.TCFilters = []TCFilter{TCFDrop}
	peer := &Peer{device: dev}
	peer.queue.inbound = &autodrainingInboundQueue{c: make(chan *QueueInboundElementsContainer, 4)}
	peer.queue.stagedNotify = make(chan struct{}, 1)

	keypair := &Keypair{}
	keepalive := []byte{0}
	control := []byte{byte(ProtoVersion << 4), 0, 0}
	packets := [][]byte{
		testIPv4Packet(),
		testIPv6Packet(),
		keepalive,
		control,
	}

	container := dev.GetInboundElementsContainer()
	for i, packet := range packets {
		buf := dev.GetMessageBuffer()
		if buf == nil {
			t.Fatalf("GetMessageBuffer returned nil for element %d", i)
		}
		copy(buf[MessageTransportHeaderSize:], packet)
		elem := dev.GetInboundElement()
		elem.buffer = buf
		elem.packet = buf[MessageTransportHeaderSize : MessageTransportHeaderSize+len(packet)]
		elem.counter = uint64(i)
		elem.keypair = keypair
		container.elems = append(container.elems, elem)
	}

	before := dev.Activity()
	peer.stopping.Add(1)
	done := make(chan struct{})
	stop := sync.OnceFunc(func() {
		close(peer.queue.inbound.c)
	})
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("sequential receiver goroutine did not exit during cleanup")
		}
	})
	go func() {
		peer.RoutineSequentialReceiver(8)
		close(done)
	}()
	peer.queue.inbound.c <- container
	peer.queue.inbound.c <- nil

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sequential receiver did not drain the batch")
	}
	if got, want := dev.Activity()-before, uint64(2); got != want {
		t.Fatalf("Activity advanced by %d for 1 IPv4 + 1 IPv6 + keepalive + control packet, want %d", got, want)
	}
}
