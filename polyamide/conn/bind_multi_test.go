package conn

import (
	"errors"
	"net"
	"net/netip"
	"reflect"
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
	bufs := make([][]byte, b.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, 1)
	}
	sizes := make([]int, len(bufs))
	eps := make([]Endpoint, len(bufs))
	for _, fn := range fns {
		if _, err := fn(bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("receive after Close returned %v, want %v", err, net.ErrClosed)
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
