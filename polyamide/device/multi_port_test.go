/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/perf"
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

// TestMPSendBuffersExplicitEndpoint checks that an empty endpoint list rejects
// default-endpoint traffic while an explicitly addressed datagram still leaves.
func TestMPSendBuffersExplicitEndpoint(t *testing.T) {
	goroutineLeakCheck(t)

	received, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { received.Close() })

	cfg, _ := genConfigs(t)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "mpsend: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfg[0]); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}

	peers := dev.GetPeers()
	if len(peers) != 1 {
		t.Fatalf("device has %d peers, want 1", len(peers))
	}
	peer := peers[0]
	peer.SetEndpoints(nil)

	err = peer.SendBuffers([][]byte{[]byte("dropped")}, nil)
	if err == nil || !strings.Contains(err.Error(), "no known endpoints for peer") {
		t.Fatalf("SendBuffers without an endpoint returned %v, want the no-endpoints error", err)
	}

	ep, err := dev.Bind().ParseEndpoint(received.LocalAddr().String())
	if err != nil {
		t.Fatalf("endpoint for the receiver: %v", err)
	}
	if err := peer.SendBuffers([][]byte{[]byte("delivered")}, []conn.Endpoint{ep}); err != nil {
		t.Fatalf("SendBuffers through the explicit endpoint: %v", err)
	}

	if err := received.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 64)
	n, _, err := received.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("datagram did not arrive: %v", err)
	}
	if got := string(buf[:n]); got != "delivered" {
		t.Fatalf("receiver saw %q, want the explicitly addressed datagram", got)
	}
}

// TestMPStagedExplicitEndpointAfterQuarantine stages a packet for an address
// the peer knows while its endpoint list is empty: the handshake and the data
// packet must reach the other device anyway.
func TestMPStagedExplicitEndpointAfterQuarantine(t *testing.T) {
	goroutineLeakCheck(t)

	cfg, _ := genConfigs(t)
	var pair testPair
	for i := range pair {
		p := &pair[i]
		p.tun = tuntest.NewChannelTUN()
		p.ip = netip.AddrFrom4([4]byte{1, 0, 0, byte(i + 1)})
		p.dev = NewDevice(p.tun.TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, fmt.Sprintf("mpq%d: ", i)))
		if err := p.dev.IpcSet(cfg[i]); err != nil {
			t.Fatalf("configure device %d: %v", i, err)
		}
		if err := p.dev.Up(); err != nil {
			t.Fatalf("bring up device %d: %v", i, err)
		}
		t.Cleanup(p.dev.Close)
	}

	peers := pair[0].dev.GetPeers()
	if len(peers) != 1 {
		t.Fatalf("first device has %d peers, want 1", len(peers))
	}
	peer := peers[0]
	// A quarantined link list is owned by the controller: nothing learned from
	// the wire may repopulate it.
	peer.PinEndpoints()
	peer.SetEndpoints(nil)

	ep, err := pair[0].dev.Bind().ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", pair[1].dev.net.port))
	if err != nil {
		t.Fatalf("endpoint for the second device: %v", err)
	}

	msg := tuntest.Ping(pair[1].ip, pair[0].ip)
	tce := pair[0].dev.NewTCElement()
	tce.Padding = 0
	start := MessageTransportHeaderSize
	tce.Packet = tce.Buffer[start : start+len(msg)]
	copy(tce.Packet, msg)
	tce.ToPeer = peer
	tce.ToEp = ep
	tce.Priority = TcHighPriority
	pair[0].dev.TCBatch([]*TCElement{tce}, NewTCState())

	select {
	case got := <-pair[1].tun.Inbound:
		if !bytes.Equal(got, msg) {
			t.Fatalf("second device got a different packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("staged packet never arrived through the explicit endpoint")
	}

	if got := len(peers[0].GetEndpoints()); got != 0 {
		t.Fatalf("first device repopulated its endpoint list with %d entries", got)
	}
}

// TestMPPinnedEndpointsIgnoreWire pins the controller-owned list of one device
// and drives a handshake and data through it from the other. Without the pin,
// SetEndpointFromPacket would append the source of the authenticated packets
// to the empty list.
func TestMPPinnedEndpointsIgnoreWire(t *testing.T) {
	goroutineLeakCheck(t)

	pair := genTestPair(t, true)
	peer := pair[0].dev.GetPeers()[0]
	peer.PinEndpoints()
	peer.SetEndpoints(nil)

	pair.Send(t, Ping, nil)

	if got := peer.GetEndpoints(); len(got) != 0 {
		t.Fatalf("the pinned peer learned %d endpoints from the wire: %v", len(got), got)
	}
}

// TestMPSendBuffersCountsOnlySent checks that a batch the device refuses to
// send costs nothing, while an explicitly addressed batch is accounted.
func TestMPSendBuffersCountsOnlySent(t *testing.T) {
	goroutineLeakCheck(t)

	received, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { received.Close() })

	cfg, _ := genConfigs(t)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "mpcount: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfg[0]); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}

	peer := dev.GetPeers()[0]
	peer.SetEndpoints(nil)

	counter := func(m interface{ String() string }, name string) float64 {
		v, err := strconv.ParseFloat(m.String(), 64)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		return v
	}
	sentPackets := func() float64 { return counter(perf.SentPacketPerSecond, "sent packets") }
	sentBytes := func() float64 { return counter(perf.SentBytesPerSecond, "sent bytes") }

	packetsBefore, bytesBefore := sentPackets(), sentBytes()
	if err := peer.SendBuffers([][]byte{[]byte("dropped")}, nil); err == nil {
		t.Fatal("SendBuffers without an endpoint unexpectedly succeeded")
	}
	if got := sentPackets() - packetsBefore; got != 0 {
		t.Fatalf("a dropped send counted %v packets", got)
	}
	if got := sentBytes() - bytesBefore; got != 0 {
		t.Fatalf("a dropped send counted %v bytes", got)
	}
	if got := peer.txBytes.Load(); got != 0 {
		t.Fatalf("a dropped send counted %d peer bytes", got)
	}

	ep, err := dev.Bind().ParseEndpoint(received.LocalAddr().String())
	if err != nil {
		t.Fatalf("endpoint for the receiver: %v", err)
	}
	payload := []byte("delivered")
	packetsBefore, bytesBefore = sentPackets(), sentBytes()
	if err := peer.SendBuffers([][]byte{payload}, []conn.Endpoint{ep}); err != nil {
		t.Fatalf("SendBuffers through the explicit endpoint: %v", err)
	}
	if got := sentPackets() - packetsBefore; got != 1 {
		t.Fatalf("the sent batch counted %v packets, want 1", got)
	}
	if got := sentBytes() - bytesBefore; got != float64(len(payload)) {
		t.Fatalf("the sent batch counted %v bytes, want %d", got, len(payload))
	}
	if got := peer.txBytes.Load(); got != uint64(len(payload)) {
		t.Fatalf("the sent batch counted %d peer bytes, want %d", got, len(payload))
	}
}

// mpStage builds a staged container carrying msg with an explicitly addressed
// element, and records the endpoint as the staged drain would.
func mpStage(t *testing.T, dev *Device, peer *Peer, msg []byte, ep conn.Endpoint) {
	t.Helper()
	elem := dev.NewOutboundElement()
	elem.packet = elem.buffer[MessageTransportHeaderSize:]
	copy(elem.packet, msg)
	elem.packet = elem.packet[:len(msg)]
	elem.endpoint = ep
	container := dev.GetOutboundElementsContainer()
	container.elems = append(container.elems, elem)
	peer.recordStagedEndpoint(container)
	peer.queue.staged <- container
}

// TestMPStagedEndpointSurvivesRateLimit proves a staged endpoint taken for an
// initiation that the rate-limit guard cancels is put back for the next try.
func TestMPStagedEndpointSurvivesRateLimit(t *testing.T) {
	goroutineLeakCheck(t)

	received, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { received.Close() })

	cfg, _ := genConfigs(t)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "mprate: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfg[0]); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}

	// Replace the configured peer with an unstarted one for the same key: its
	// staged pump would otherwise drain concurrently with this test's
	// synchronous drains and use a stale handshake timestamp.
	configured := dev.GetPeers()[0]
	publicKey := configured.GetPublicKey()
	dev.RemovePeer(publicKey)
	peer, err := dev.NewPeer(publicKey)
	if err != nil {
		t.Fatalf("new peer: %v", err)
	}
	peer.SetEndpoints(nil)
	ep, err := dev.Bind().ParseEndpoint(received.LocalAddr().String())
	if err != nil {
		t.Fatalf("endpoint for the receiver: %v", err)
	}
	mpStage(t, dev, peer, []byte("staged"), ep)

	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.SendStagedPackets()

	staged := func() conn.Endpoint {
		peer.stagedEndpoint.Lock()
		defer peer.stagedEndpoint.Unlock()
		return peer.stagedEndpoint.val
	}
	if staged() == nil {
		t.Fatal("the rate-limited attempt consumed the staged endpoint")
	}
	if err := received.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, _, err := received.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Fatal("the rate-limited attempt still sent an initiation")
	}

	// Once the guard expires, the same endpoint starts the handshake.
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now().Add(-2 * RekeyTimeout)
	peer.handshake.mutex.Unlock()
	peer.SendStagedPackets()

	if err := received.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	if _, _, err := received.ReadFromUDP(make([]byte, 2048)); err != nil {
		t.Fatalf("the retried initiation did not leave: %v", err)
	}
	if staged() != nil {
		t.Fatal("the sent initiation did not consume the staged endpoint")
	}
}

// TestMPStagedEndpointDroppedWithSession proves a drain under a live session
// drops a recorded endpoint so it cannot start a later handshake.
func TestMPStagedEndpointDroppedWithSession(t *testing.T) {
	goroutineLeakCheck(t)

	pair := genTestPair(t, true)
	pair.Send(t, Ping, nil)

	peer := pair[0].dev.GetPeers()[0]
	ep, err := pair[0].dev.Bind().ParseEndpoint(fmt.Sprintf("127.0.0.1:%d", pair[1].dev.net.port))
	if err != nil {
		t.Fatalf("endpoint for the second device: %v", err)
	}
	peer.stagedEndpoint.Lock()
	peer.stagedEndpoint.val = ep
	peer.stagedEndpoint.Unlock()

	msg := tuntest.Ping(pair[1].ip, pair[0].ip)
	mpStage(t, pair[0].dev, peer, msg, nil)
	peer.SendStagedPackets()

	select {
	case got := <-pair[1].tun.Inbound:
		if !bytes.Equal(got, msg) {
			t.Fatal("the second device got a different packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the staged packet never drained through the live session")
	}

	peer.stagedEndpoint.Lock()
	left := peer.stagedEndpoint.val
	peer.stagedEndpoint.Unlock()
	if left != nil {
		t.Fatal("a live-session drain kept the staged endpoint for a later handshake")
	}
}

// TestMPPinnedPeerRefusesUapiEndpoint proves a controller-owned endpoint list
// survives `wg set <if> peer <pub> endpoint X` while pinned, and is writable
// again once the list is handed back to the device.
func TestMPPinnedPeerRefusesUapiEndpoint(t *testing.T) {
	goroutineLeakCheck(t)

	cfg, _ := genConfigs(t)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "mppin: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfg[0]); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}

	peer := dev.GetPeers()[0]
	managed, err := conn.ParseEndpointOn(dev.Bind(), 0, "127.0.0.1:31001")
	if err != nil {
		t.Fatalf("parse managed endpoint: %v", err)
	}
	peer.SetEndpoints([]conn.Endpoint{managed})
	peer.PinEndpoints()

	publicKey := peer.GetPublicKey()
	setEndpoint := uapiCfg(
		"public_key", hex.EncodeToString(publicKey[:]),
		"endpoint", "127.0.0.1:31002",
	)
	err = dev.IpcSet(setEndpoint)
	if err == nil {
		t.Fatal("a pinned peer accepted a UAPI endpoint")
	}
	if !strings.Contains(err.Error(), "managed by nylon") {
		t.Fatalf("error = %q, want it to name the endpoint list owner", err)
	}
	if got := peer.GetEndpoints(); len(got) != 1 || got[0] != managed {
		t.Fatalf("endpoints = %v after the refused set, want the managed endpoint kept", got)
	}

	peer.UnpinEndpoints()
	if err := dev.IpcSet(setEndpoint); err != nil {
		t.Fatalf("an unpinned peer refused a UAPI endpoint: %v", err)
	}
	got := peer.GetEndpoints()
	if len(got) != 1 || got[0].DstIPPort() != netip.MustParseAddrPort("127.0.0.1:31002") {
		t.Fatalf("endpoints = %v after unpinning, want the UAPI endpoint", got)
	}
}

// TestMPUnpinEndpointsRestoresRoaming proves a pinned, empty peer ignores a
// wire-learned endpoint until the list is handed back to the device.
func TestMPUnpinEndpointsRestoresRoaming(t *testing.T) {
	goroutineLeakCheck(t)

	cfg, _ := genConfigs(t)
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, "mpunpin: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfg[0]); err != nil {
		t.Fatalf("configure device: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("bring up device: %v", err)
	}

	peer := dev.GetPeers()[0]
	peer.SetEndpoints(nil)
	peer.PinEndpoints()

	learned, err := conn.ParseEndpointOn(dev.Bind(), 0, "127.0.0.1:31003")
	if err != nil {
		t.Fatalf("parse learned endpoint: %v", err)
	}
	peer.SetEndpointFromPacket(learned)
	if got := peer.GetEndpoints(); len(got) != 0 {
		t.Fatalf("a pinned peer took the wire-learned endpoint: %v", got)
	}

	peer.UnpinEndpoints()
	peer.SetEndpointFromPacket(learned)
	got := peer.GetEndpoints()
	if len(got) != 1 || got[0] != learned {
		t.Fatalf("endpoints = %v after unpinning, want the learned endpoint", got)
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
