//go:build linux

package conn

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type batchReaderFunc func([]ipv6.Message, int) (int, error)

func (f batchReaderFunc) ReadBatch(msgs []ipv6.Message, flags int) (int, error) {
	return f(msgs, flags)
}

// groKernelSupported reports whether the kernel is new enough to read the
// UDP_GRO option back, which is the condition the listen config uses to
// enable it.
func groKernelSupported() bool {
	major, minor := kernelVersion()
	return major > 5 || (major == 5 && minor >= 12)
}

// udpGROOption reads the UDP_GRO socket option of conn.
func udpGROOption(conn *net.UDPConn) (int, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var opt int
	var optErr error
	err = rc.Control(func(fd uintptr) {
		opt, optErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
	})
	if err != nil {
		return 0, err
	}
	return opt, optErr
}

func TestLightStdNetBindDeliversEqualSizeDatagramsSeparately(t *testing.T) {
	light := newLightStdNetBind(0)
	if light.BatchSize() >= IdealBatchSize {
		t.Skip("the platform has no light bind")
	}
	fns, port, err := light.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if groKernelSupported() {
		light.mu.Lock()
		conns := []*net.UDPConn{light.ipv4, light.ipv6}
		light.mu.Unlock()
		for _, conn := range conns {
			if conn == nil {
				continue
			}
			opt, err := udpGROOption(conn)
			if err != nil {
				light.Close()
				t.Fatalf("reading UDP_GRO on the light bind: %v", err)
			}
			if opt != 0 {
				light.Close()
				t.Fatalf("light bind has UDP_GRO=%d, want 0", opt)
			}
		}
	}
	const (
		segment   = 1400
		perBatch  = 16
		batches   = 4
		datagrams = perBatch * batches
	)
	payload := bytes.Repeat([]byte{0x5a}, segment)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		light.Close()
		t.Fatal(err)
	}
	defer peer.Close()

	sizes := make(chan int, datagrams*2)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	batch := light.BatchSize()
	for _, fn := range fns {
		wg.Add(1)
		go func(fn ReceiveFunc) {
			defer wg.Done()
			bufs := make([][]byte, batch)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			recvSizes := make([]int, batch)
			eps := make([]Endpoint, batch)
			for {
				n, err := fn(bufs, recvSizes, eps)
				if err != nil {
					return
				}
				for i := range n {
					if recvSizes[i] == 0 {
						continue
					}
					select {
					case sizes <- recvSizes[i]:
					case <-stop:
						return
					}
				}
			}
		}(fn)
	}
	defer func() {
		close(stop)
		light.Close()
		wg.Wait()
	}()

	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	oob := make([]byte, 0, gsoControlSize)
	setGSOSize(&oob, segment)
	gsoPayload := bytes.Repeat(payload, perBatch)
	for range batches {
		if _, _, err := peer.WriteMsgUDPAddrPort(gsoPayload, oob, dst); err != nil {
			t.Fatalf("sending %d GSO segments of %d bytes: %v", perBatch, segment, err)
		}
	}

	got := make([]int, 0, datagrams)
	deadline := time.After(5 * time.Second)
	for len(got) < datagrams {
		select {
		case size := <-sizes:
			got = append(got, size)
		case <-deadline:
			t.Fatalf("received %d of %d datagrams, sizes %v", len(got), datagrams, got)
		}
	}
	for i, size := range got {
		if size != segment {
			t.Fatalf("datagram %d has %d bytes, want %d (coalesced group?)", i, size, segment)
		}
	}
}

func TestStdNetBindReceiveCleansAllMessages(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	msgs := make([]ipv6.Message, IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 1)
		msgs[i].OOB = make([]byte, 0, stickyControlSize+gsoControlSize)
	}
	bind.msgsPool = sync.Pool{
		New: func() any {
			return &msgs
		},
	}

	wantErr := errors.New("stop after touching tail descriptor")
	reader := batchReaderFunc(func(readMsgs []ipv6.Message, _ int) (int, error) {
		if len(readMsgs) != IdealBatchSize/udpSegmentMaxDatagrams {
			t.Fatalf("ReadBatch received %d messages, want %d", len(readMsgs), IdealBatchSize/udpSegmentMaxDatagrams)
		}
		msg := &readMsgs[len(readMsgs)-1]
		msg.N = 23
		msg.NN = 1
		msg.Addr = &net.UDPAddr{}
		msg.Flags = 1
		msg.OOB = append(msg.OOB, 1)
		return 0, wantErr
	})

	_, err := bind.receiveIP(
		reader,
		nil,
		true,
		[][]byte{make([]byte, 64)},
		make([]int, 1),
		make([]Endpoint, 1),
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("receiveIP error = %v, want %v", err, wantErr)
	}

	got := msgs[len(msgs)-1]
	if got.N != 0 || got.NN != 0 || got.Addr != nil || got.Flags != 0 || len(got.OOB) != 0 {
		t.Fatalf("tail message was not reset: %+v", got)
	}
}
