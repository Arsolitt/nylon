package conn

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"testing"
	"time"
)

const multiTimeout = 2 * time.Second

type multiPacket struct {
	ep   Endpoint
	data []byte
}

func multiFreePorts(t *testing.T, n int) []uint16 {
	t.Helper()
	holders := make([]Bind, 0, n)
	ports := make([]uint16, 0, n)
	for len(ports) < n {
		b := NewStdNetBind()
		_, port, err := b.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		dup := false
		for _, p := range ports {
			if p == port {
				dup = true
				break
			}
		}
		if dup {
			b.Close()
			continue
		}
		ports = append(ports, port)
		holders = append(holders, b)
	}
	for _, b := range holders {
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return ports
}

// multiUnknownPort returns a port that is not in ports.
func multiUnknownPort(ports []uint16) uint16 {
	for candidate := uint16(1); ; candidate++ {
		used := false
		for _, p := range ports {
			if p == candidate {
				used = true
				break
			}
		}
		if !used {
			return candidate
		}
	}
}

func multiPeer(t *testing.T) *net.UDPConn {
	t.Helper()
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

// multiStartReceivers reads one packet with every receive function and hands it
// back over the returned channel.
func multiStartReceivers(b Bind, fns []ReceiveFunc) <-chan multiPacket {
	results := make(chan multiPacket, len(fns))
	for _, fn := range fns {
		batch := b.BatchSize()
		go func(fn ReceiveFunc, batch int) {
			bufs := make([][]byte, batch)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			sizes := make([]int, batch)
			eps := make([]Endpoint, batch)
			for {
				n, err := fn(bufs, sizes, eps)
				if err != nil {
					return
				}
				for i := range n {
					if sizes[i] == 0 {
						continue
					}
					results <- multiPacket{
						ep:   eps[i],
						data: append([]byte(nil), bufs[i][:sizes[i]]...),
					}
					return
				}
			}
		}(fn, batch)
	}
	return results
}

func multiRecv(t *testing.T, results <-chan multiPacket) multiPacket {
	t.Helper()
	select {
	case pkt := <-results:
		return pkt
	case <-time.After(multiTimeout):
		t.Fatal("timed out waiting for a packet")
		return multiPacket{}
	}
}

func multiProbe(t *testing.T, peer *net.UDPConn, port uint16, payload []byte) {
	t.Helper()
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
	if _, err := peer.WriteToUDPAddrPort(payload, dst); err != nil {
		t.Fatal(err)
	}
}

// multiReply sends payload through ep and reports the source port the peer saw.
func multiReply(t *testing.T, b Bind, peer *net.UDPConn, ep Endpoint, payload []byte) uint16 {
	t.Helper()
	if err := b.Send([][]byte{payload}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if err := peer.SetReadDeadline(time.Now().Add(multiTimeout)); err != nil {
		t.Fatal(err)
	}
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("reply payload is %q, want %q", buf[:n], payload)
	}
	return uint16(from.Port)
}

func TestMultiBindReceivesOnEveryPort(t *testing.T) {
	ports := multiFreePorts(t, 3)
	b := NewMultiBind(ports)
	fns, actual, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if len(fns) < 3 {
		t.Fatalf("Open returned %d receive functions, want at least 3", len(fns))
	}
	if actual != ports[0] {
		t.Fatalf("primary port is %d, want %d", actual, ports[0])
	}
	if _, ok := NewDefaultBind().(*StdNetBind); ok && !UsesStdNetSockets(b) {
		t.Fatal("multi bind does not report std net sockets")
	}
	results := multiStartReceivers(b, fns)
	peer := multiPeer(t)
	defer peer.Close()
	for i, want := range []uint16{0, ports[1], ports[2]} {
		payload := []byte{byte(i)}
		multiProbe(t, peer, ports[i], payload)
		pkt := multiRecv(t, results)
		if got := pkt.ep.LocalPort(); got != want {
			t.Fatalf("datagram to port %d arrived with local port %d, want %d", ports[i], got, want)
		}
		if string(pkt.data) != string(payload) {
			t.Fatalf("payload is %v, want %v", pkt.data, payload)
		}
	}
}

func TestMultiBindRepliesFromArrivalPort(t *testing.T) {
	ports := multiFreePorts(t, 3)
	b := NewMultiBind(ports)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	results := multiStartReceivers(b, fns)
	peer := multiPeer(t)
	defer peer.Close()
	for _, port := range ports {
		multiProbe(t, peer, port, []byte("probe"))
		pkt := multiRecv(t, results)
		if got := multiReply(t, b, peer, pkt.ep, []byte("reply")); got != port {
			t.Fatalf("reply to a datagram from port %d left through port %d", port, got)
		}
	}
}

func TestMultiBindParseEndpoint(t *testing.T) {
	ports := multiFreePorts(t, 3)
	b := NewMultiBind(ports)
	ep, err := b.ParseEndpoint("127.0.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	if got := ep.LocalPort(); got != 0 {
		t.Fatalf("ParseEndpoint reports local port %d, want 0", got)
	}
	for _, port := range ports {
		want := port
		if port == ports[0] {
			want = 0
		}
		ep, err := ParseEndpointOn(b, port, "127.0.0.1:51820")
		if err != nil {
			t.Fatal(err)
		}
		if got := ep.LocalPort(); got != want {
			t.Fatalf("ParseEndpointOn(%d) reports local port %d, want %d", port, got, want)
		}
	}
	unknown := multiUnknownPort(ports)
	if _, err := ParseEndpointOn(b, unknown, "127.0.0.1:51820"); !errors.Is(err, ErrPortNotBound) {
		t.Fatalf("ParseEndpointOn(%d) error is %v, want %v", unknown, err, ErrPortNotBound)
	}
	if err := b.Send(nil, &StdNetEndpoint{localPort: unknown}); !errors.Is(err, ErrPortNotBound) {
		t.Fatalf("Send to local port %d returned %v, want %v", unknown, err, ErrPortNotBound)
	}
}

func TestParseEndpointOnSinglePortBind(t *testing.T) {
	b := NewDefaultBind()
	if _, err := ParseEndpointOn(b, 0, "127.0.0.1:51820"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEndpointOn(b, 51821, "127.0.0.1:51820"); !errors.Is(err, ErrPortNotBound) {
		t.Fatalf("ParseEndpointOn(51821) error is %v, want %v", err, ErrPortNotBound)
	}
}

func TestMultiBindReceiveFuncAfterClose(t *testing.T) {
	ports := multiFreePorts(t, 3)
	b := NewMultiBind(ports)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	batches := b.(ReceiveBatchSizer).ReceiveBatchSizes()
	if len(batches) != len(fns) {
		t.Fatalf("ReceiveBatchSizes returned %d sizes for %d receive functions", len(batches), len(fns))
	}
	for i, fn := range fns {
		batch := batches[i]
		bufs := make([][]byte, batch)
		for j := range bufs {
			bufs[j] = make([]byte, 1)
		}
		sizes := make([]int, batch)
		eps := make([]Endpoint, batch)
		if _, err := fn(bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("receive after Close on function %d returned %v, want %v", i, err, net.ErrClosed)
		}
	}
}

func TestNewMultiBindSinglePort(t *testing.T) {
	ports := multiFreePorts(t, 1)
	want := reflect.TypeOf(NewDefaultBind())
	for _, b := range []Bind{NewMultiBind(nil), NewMultiBind(ports)} {
		if got := reflect.TypeOf(b); got != want {
			t.Fatalf("single-port multi bind is %v, want %v", got, want)
		}
		if UsesStdNetSockets(b) != UsesStdNetSockets(NewDefaultBind()) {
			t.Fatalf("single-port multi bind does not match the default bind's socket type")
		}
	}
}

func TestNewMultiBindCopiesPorts(t *testing.T) {
	ports := multiFreePorts(t, 2)
	b := NewMultiBind(ports)
	secondary := ports[1]
	ports[1] = multiUnknownPort(ports)
	pb, ok := b.(PortBinder)
	if !ok {
		t.Fatal("multi bind is not a PortBinder")
	}
	ep, err := pb.ParseEndpointOn(secondary, "127.0.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	if got := ep.LocalPort(); got != secondary {
		t.Fatalf("local port is %d, want %d", got, secondary)
	}
}

// multiPrimaryFnCount returns the number of receive functions a default bind
// opens, which is how many of a multi bind's functions belong to its primary.
func multiPrimaryFnCount(t *testing.T) int {
	t.Helper()
	b := NewDefaultBind()
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	return len(fns)
}

func TestMultiBindReceiveBatchSizes(t *testing.T) {
	ports := multiFreePorts(t, 2)
	b := NewMultiBind(ports)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sizes := b.(ReceiveBatchSizer).ReceiveBatchSizes()
	if len(sizes) != len(fns) {
		t.Fatalf("ReceiveBatchSizes returned %d sizes for %d receive functions", len(sizes), len(fns))
	}
	primaryFns := multiPrimaryFnCount(t)
	if primaryFns >= len(sizes) {
		t.Fatalf("bind reported %d receive functions with %d belonging to the primary, want a secondary too", len(sizes), primaryFns)
	}
	wantSecondary := min(SecondaryBatchSize, NewStdNetBind().BatchSize())
	for i, size := range sizes {
		if i < primaryFns {
			if want := b.BatchSize(); size != want {
				t.Fatalf("primary receive function %d has batch %d, want %d", i, size, want)
			}
			continue
		}
		if size != wantSecondary {
			t.Fatalf("secondary receive function %d has batch %d, want %d", i, size, wantSecondary)
		}
	}
}

func TestMultiBindSecondaryBurstWithSmallBatch(t *testing.T) {
	ports := multiFreePorts(t, 2)
	b := NewMultiBind(ports)
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	primaryFns := multiPrimaryFnCount(t)
	if len(fns) <= primaryFns {
		t.Fatal("multi bind opened no secondary receive function")
	}
	batch := b.(ReceiveBatchSizer).ReceiveBatchSizes()[primaryFns]
	if batch > SecondaryBatchSize {
		t.Fatalf("secondary batch is %d, want at most %d", batch, SecondaryBatchSize)
	}
	const datagrams = 40
	peer := multiPeer(t)
	defer peer.Close()
	for i := range datagrams {
		multiProbe(t, peer, ports[1], []byte{byte(i)})
	}
	recv := fns[primaryFns]
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 512)
	}
	sizes := make([]int, len(bufs))
	eps := make([]Endpoint, len(bufs))
	seen := make([]bool, datagrams)
	received := 0
	for received < datagrams {
		done := make(chan error, 1)
		var n int
		go func() {
			var err error
			n, err = recv(bufs, sizes, eps)
			done <- err
		}()
		var err error
		select {
		case err = <-done:
		case <-time.After(multiTimeout):
			t.Fatalf("timed out after %d of %d datagrams", received, datagrams)
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 || n > batch {
			t.Fatalf("one call returned %d datagrams, want 1 to %d", n, batch)
		}
		for i := range n {
			payload := bufs[i][:sizes[i]]
			if len(payload) != 1 {
				t.Fatalf("datagram has payload %v, want one byte", payload)
			}
			idx := int(payload[0])
			if idx >= datagrams {
				t.Fatalf("unexpected payload byte %d", idx)
			}
			if seen[idx] {
				t.Fatalf("datagram %d arrived twice", idx)
			}
			seen[idx] = true
			received++
		}
	}
}

func TestMultiBindSecondarySendFullBatch(t *testing.T) {
	ports := multiFreePorts(t, 2)
	b := NewMultiBind(ports)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	peer := multiPeer(t)
	defer peer.Close()
	ep, err := ParseEndpointOn(b, ports[1], peer.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = []byte(strconv.Itoa(i))
	}
	if err := b.Send(bufs, ep); err != nil {
		t.Fatalf("sending %d datagrams through the secondary port: %v", len(bufs), err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(multiTimeout)); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool, len(bufs))
	buf := make([]byte, 64)
	for len(seen) < len(bufs) {
		n, from, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read %d of %d datagrams: %v", len(seen), len(bufs), err)
		}
		if int(from.Port) != int(ports[1]) {
			t.Fatalf("datagram left through port %d, want %d", from.Port, ports[1])
		}
		seen[string(buf[:n])] = true
	}
}

func TestMultiBindSecondaryDisablesReceiveOffload(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("receive offload is enabled on Linux only")
	}
	if !groKernelSupported() {
		t.Skip("the kernel does not support UDP GRO")
	}
	probe := NewStdNetBind().(*StdNetBind)
	if _, _, err := probe.Open(0); err != nil {
		t.Fatal(err)
	}
	probe.mu.Lock()
	rx4, rx6 := probe.ipv4RxOffload, probe.ipv6RxOffload
	probeConns := []*net.UDPConn{probe.ipv4, probe.ipv6}
	probe.mu.Unlock()
	if !rx4 && !rx6 {
		t.Fatal("full bind does not enable receive offload")
	}
	for _, conn := range probeConns {
		if conn == nil {
			continue
		}
		opt, err := udpGROOption(conn)
		if err != nil {
			t.Fatalf("reading UDP_GRO on the full bind: %v", err)
		}
		if opt != 1 {
			t.Fatalf("full bind has UDP_GRO=%d, want 1", opt)
		}
	}
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	ports := multiFreePorts(t, 2)
	b := NewMultiBind(ports)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	mb := b.(*MultiBind)
	for i, sub := range mb.binds[1:] {
		sb := sub.(*StdNetBind)
		sb.mu.Lock()
		rx4, rx6 := sb.ipv4RxOffload, sb.ipv6RxOffload
		conns := []*net.UDPConn{sb.ipv4, sb.ipv6}
		sb.mu.Unlock()
		if rx4 || rx6 {
			t.Fatalf("secondary bind %d enables receive offload", i+1)
		}
		for _, conn := range conns {
			if conn == nil {
				continue
			}
			opt, err := udpGROOption(conn)
			if err != nil {
				t.Fatalf("secondary bind %d: reading UDP_GRO: %v", i+1, err)
			}
			if opt != 0 {
				t.Fatalf("secondary bind %d has UDP_GRO=%d, want 0", i+1, opt)
			}
		}
	}
}

func TestStdNetBindLocalPort(t *testing.T) {
	b := NewStdNetBind()
	ep, err := b.ParseEndpoint("127.0.0.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	if got := ep.LocalPort(); got != 0 {
		t.Fatalf("parsed endpoint reports local port %d, want 0", got)
	}
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	results := multiStartReceivers(b, fns)
	peer := multiPeer(t)
	defer peer.Close()
	multiProbe(t, peer, port, []byte("probe"))
	if got := multiRecv(t, results).ep.LocalPort(); got != 0 {
		t.Fatalf("received endpoint reports local port %d, want 0", got)
	}
}
