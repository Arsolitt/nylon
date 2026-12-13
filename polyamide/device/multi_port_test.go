/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

// mpBatch is one receive call: the index of the receive function and the
// number of buffers it was handed.
type mpBatch struct {
	index int
	bufs  int
}

// mpSizedBind reports one receive function per entry of sizes, blocks each of
// them until Close, and records the batch size it was called with.
type mpSizedBind struct {
	mtx     sync.Mutex
	sizes   []int
	closed  chan struct{}
	batches chan mpBatch
}

func (b *mpSizedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	closed := make(chan struct{})
	b.mtx.Lock()
	b.closed = closed
	b.mtx.Unlock()

	fns := make([]conn.ReceiveFunc, len(b.sizes))
	for i := range b.sizes {
		fns[i] = func(packets [][]byte, _ []int, _ []conn.Endpoint) (int, error) {
			select {
			case b.batches <- mpBatch{index: i, bufs: len(packets)}:
			case <-closed:
				return 0, net.ErrClosed
			}
			<-closed
			return 0, net.ErrClosed
		}
	}
	return fns, port, nil
}

func (b *mpSizedBind) Close() error {
	b.mtx.Lock()
	defer b.mtx.Unlock()
	if b.closed != nil {
		select {
		case <-b.closed:
		default:
			close(b.closed)
		}
	}
	return nil
}

func (b *mpSizedBind) SetMark(mark uint32) error                     { return nil }
func (b *mpSizedBind) Send(bufs [][]byte, ep conn.Endpoint) error    { return nil }
func (b *mpSizedBind) ParseEndpoint(s string) (conn.Endpoint, error) { return nil, nil }

func (b *mpSizedBind) BatchSize() int {
	max := 0
	for _, size := range b.sizes {
		if size > max {
			max = size
		}
	}
	return max
}

func (b *mpSizedBind) ReceiveBatchSizes() []int { return b.sizes }

func TestMPReceiveBatchPerFunc(t *testing.T) {
	bind := &mpSizedBind{sizes: []int{1, 2}, batches: make(chan mpBatch, 2)}
	dev := &Device{Log: NewLogger(LogLevelError, "mp: ")}
	dev.net.bind = bind
	dev.tun.device = &fakeTUNDeviceSized{size: 1}
	dev.queue.handshake = newHandshakeQueue()
	dev.queue.encryption = newOutboundQueue()
	dev.queue.decryption = newInboundQueue()
	dev.PopulatePools()
	dev.state.state.Store(uint32(deviceStateUp))

	if err := dev.BindUpdate(); err != nil {
		t.Fatalf("BindUpdate: %v", err)
	}
	defer dev.BindClose()

	got := make(map[int]int, 2)
	for range 2 {
		select {
		case rec := <-bind.batches:
			got[rec.index] = rec.bufs
		case <-time.After(5 * time.Second):
			t.Fatalf("receive functions reported %v, want two batches", got)
		}
	}
	if got[0] != 1 || got[1] != 2 {
		t.Fatalf("receive buffers are %v, want 1 for function 0 and 2 for function 1", got)
	}
}

// mpFreePort returns a UDP port that is free on both address families.
func mpFreePort(t *testing.T) uint16 {
	t.Helper()
	b := conn.NewStdNetBind()
	_, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("open probe bind: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("close probe bind: %v", err)
	}
	return port
}

func TestMPSecondaryPortRoundTrip(t *testing.T) {
	goroutineLeakCheck(t)

	secondary := mpFreePort(t)
	cfg, _ := genConfigs(t)
	binds := [2]conn.Bind{conn.NewMultiBind([]uint16{0, secondary}), conn.NewDefaultBind()}
	var pair testPair
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		p.dev = NewDevice(p.tun.TUN(), binds[i], NewLogger(LogLevelError, fmt.Sprintf("mpdev%d: ", i)))
		if err := p.dev.IpcSet(cfg[i]); err != nil {
			t.Fatalf("configure device %d: %v", i, err)
		}
		if err := p.dev.Up(); err != nil {
			t.Fatalf("bring up device %d: %v", i, err)
		}
		t.Cleanup(p.dev.Close)
	}

	ep, err := conn.ParseEndpointOn(pair[0].dev.Bind(), secondary, fmt.Sprintf("127.0.0.1:%d", pair[1].dev.net.port))
	if err != nil {
		t.Fatalf("endpoint leaving through port %d: %v", secondary, err)
	}
	peers := pair[0].dev.GetPeers()
	if len(peers) != 1 {
		t.Fatalf("first device has %d peers, want 1", len(peers))
	}
	peers[0].SetEndpoints([]conn.Endpoint{ep})

	// Pong sends from the first device, so its handshake leaves through the
	// secondary port and the second device learns that source port.
	pair.Send(t, Pong, nil)

	learned := pair[1].dev.GetPeers()[0].GetEndpoints()
	if len(learned) == 0 {
		t.Fatal("second device has no endpoint for the first one")
	}
	if got := learned[0].DstIPPort().Port(); got != secondary {
		t.Fatalf("second device learned source port %d, want %d", got, secondary)
	}
	local := pair[0].dev.GetPeers()[0].GetEndpoints()[0].LocalPort()
	if local != secondary {
		t.Fatalf("first device's endpoint uses local port %d after the reply, want %d", local, secondary)
	}
}

func TestMPRouteListenerMultiBind(t *testing.T) {
	if !conn.StdNetSupportsStickySockets {
		t.Skip("sticky sockets are not supported on this platform")
	}
	bind := conn.NewMultiBind([]uint16{0, mpFreePort(t)})
	dev := &Device{Log: NewLogger(LogLevelError, "mp: ")}
	cancel, err := dev.startRouteListener(bind)
	if err != nil {
		t.Fatalf("startRouteListener: %v", err)
	}
	if cancel == nil {
		t.Fatal("startRouteListener returned no cancel for a multi bind with a std primary")
	}
	cancel.Cancel()
}
