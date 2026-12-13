package core

import (
	"bufio"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
)

// statusTestNylon builds a status fixture whose device listens on 57175 while
// the configured port list and the neighbour links use different primary and
// secondary ports.
func statusTestNylon(t *testing.T, ports state.PortSpec, localPorts []uint16) *Nylon {
	t.Helper()
	tunables := state.DefaultRouterTunables()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "status-test: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet("listen_port=57175\n"); err != nil {
		t.Fatalf("set device listen port: %v", err)
	}

	eps := make([]state.Endpoint, 0, len(localPorts))
	for i, localPort := range localPorts {
		address := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), uint16(45300+i)).String()
		ep := state.NewEndpoint(address, false, nil, &tunables)
		ep.LocalPort = localPort
		eps = append(eps, ep)
	}

	n := &Nylon{
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{
				Routers: []state.RouterCfg{
					{NodeCfg: state.NodeCfg{Id: "alice"}},
					{NodeCfg: state.NodeCfg{Id: "bob"}},
				},
				Graph: []string{"alice, bob"},
			},
			LocalCfg: state.LocalCfg{Id: "alice", Port: ports},
		},
		RouterState: &state.RouterState{
			RouterTunables: &tunables,
			Id:             "alice",
			SelfSeqno:      map[netip.Prefix]uint16{},
			Routes:         map[netip.Prefix]state.SelRoute{},
			Sources:        map[state.Source]state.FD{},
			Advertised:     map[netip.Prefix]state.Advertisement{},
			Neighbours: []*state.Neighbour{{
				Id:     "bob",
				Routes: map[netip.Prefix]state.NeighRoute{},
				Eps:    eps,
			}},
		},
		EndpointResolver: state.NewEndpointResolver(nil),
		Device:           dev,
	}
	n.router.Tables.Store(&ForwardingTables{
		Forward: &bart.Table[RouteTableEntry]{},
		Exit:    &bart.Table[RouteTableEntry]{},
	})
	return n
}

func TestHandleStatusReportsListenAndLocalPorts(t *testing.T) {
	n := statusTestNylon(t, state.PortSpec{57175, 24400}, []uint16{0, 24400})
	resp := handleStatus(n, &protocol.StatusRequest{})
	if !resp.Ok {
		t.Fatalf("status failed: %s", resp.Error)
	}
	node := resp.GetStatus().GetNode()
	if want := []uint32{57175, 24400}; !slices.Equal(node.ListenPorts, want) {
		t.Fatalf("listen ports = %v, want %v", node.ListenPorts, want)
	}
	if node.ListenPort != 57175 {
		t.Fatalf("listen port = %d, want 57175", node.ListenPort)
	}

	endpoints := resp.GetStatus().GetNeighbours()[0].Endpoints
	localPorts := make([]uint32, 0, len(endpoints))
	for _, endpoint := range endpoints {
		localPorts = append(localPorts, endpoint.LocalPort)
	}
	if want := []uint32{57175, 24400}; !slices.Equal(localPorts, want) {
		t.Fatalf("endpoint local ports = %v, want %v", localPorts, want)
	}
}

func TestHandleStatusReportsSingleDevicePortWhenUnconfigured(t *testing.T) {
	n := statusTestNylon(t, nil, []uint16{0})
	resp := handleStatus(n, &protocol.StatusRequest{})
	if !resp.Ok {
		t.Fatalf("status failed: %s", resp.Error)
	}
	node := resp.GetStatus().GetNode()
	if want := []uint32{57175}; !slices.Equal(node.ListenPorts, want) {
		t.Fatalf("listen ports = %v, want %v", node.ListenPorts, want)
	}
	endpoints := resp.GetStatus().GetNeighbours()[0].Endpoints
	if got := endpoints[0].LocalPort; got != 57175 {
		t.Fatalf("endpoint local port = %d, want 57175", got)
	}
}

func TestIPCProbeTimeout(t *testing.T) {
	tests := []struct {
		name      string
		timeoutMs uint32
		want      time.Duration
	}{
		{
			name: "default",
			want: defaultIPCProbeTimeout,
		},
		{
			name:      "user value",
			timeoutMs: 1500,
			want:      1500 * time.Millisecond,
		},
		{
			name:      "capped",
			timeoutMs: uint32((maxIPCProbeTimeout + time.Second) / time.Millisecond),
			want:      maxIPCProbeTimeout,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ipcProbeTimeout(&protocol.ProbeRequest{TimeoutMs: tt.timeoutMs})
			if got != tt.want {
				t.Fatalf("expected %s, got %s", tt.want, got)
			}
		})
	}
}

// newIPCStreamTrace builds an open trace for handleTrace tests. The trace is
// closed at cleanup so a test failure cannot leak a forwarding goroutine.
func newIPCStreamTrace(t *testing.T) *NylonTrace {
	t.Helper()
	tr := &NylonTrace{}
	if err := tr.Init(nil); err != nil {
		t.Fatalf("init trace: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// traceOrderConn records how many trace subscribers were registered at the
// moment handleTrace made its first write (the OK acknowledgment).
type traceOrderConn struct {
	net.Conn
	trace *NylonTrace

	mu               sync.Mutex
	writes           int
	subsAtFirstWrite int
}

func (c *traceOrderConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.writes == 0 {
		c.trace.mu.RLock()
		c.subsAtFirstWrite = len(c.trace.subs)
		c.trace.mu.RUnlock()
	}
	c.writes++
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *traceOrderConn) subsOnFirstWrite() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.subsAtFirstWrite
}

// TestHandleTraceRegistersBeforeAck proves the subscription exists before the
// client can observe the OK response, so an event emitted immediately after
// the ack reaches the client instead of being dropped in the registration gap.
func TestHandleTraceRegistersBeforeAck(t *testing.T) {
	tr := newIPCStreamTrace(t)
	n := &Nylon{Trace: tr}
	n.DBG_trace_tc = true

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &traceOrderConn{Conn: server, trace: tr}
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	done := make(chan error, 1)
	go func() { done <- handleTrace(n, rw) }()

	if err := client.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	clientRW := bufio.NewReader(client)

	ackLine, err := clientRW.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	ack := &protocol.IpcResponse{}
	if err := pjUnmarshal.Unmarshal(ackLine, ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if !ack.Ok {
		t.Fatalf("trace request failed: %s", ack.Error)
	}
	if got := conn.subsOnFirstWrite(); got != 1 {
		t.Fatalf("trace had %d subscribers when OK was written, want 1 (register must precede ack)", got)
	}

	// Emit right after the client observes the ack: registration is already
	// complete, so this event must be delivered rather than lost.
	tr.Submit("trace-event-after-ack")
	eventLine, err := clientRW.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read trace event: %v", err)
	}
	event := &protocol.IpcResponse{}
	if err := pjUnmarshal.Unmarshal(eventLine, event); err != nil {
		t.Fatalf("unmarshal trace event: %v", err)
	}
	if got := event.GetTrace().GetLine(); got != "trace-event-after-ack" {
		t.Fatalf("trace event line = %q, want %q", got, "trace-event-after-ack")
	}

	_ = client.Close()
	select {
	case err := <-done:
		if !errors.Is(err, device.ErrIPCStatusHandled) {
			t.Fatalf("handleTrace returned %v, want %v", err, device.ErrIPCStatusHandled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handleTrace did not return after client disconnect")
	}

	tr.mu.RLock()
	subs := len(tr.subs)
	tr.mu.RUnlock()
	if subs != 0 {
		t.Fatalf("%d trace subscribers left registered after handler returned", subs)
	}
}

// TestHandleTraceClosedTraceReturnsError proves a registration attempt during
// shutdown is reported to the client instead of being acknowledged and then
// silently dropped.
func TestHandleTraceClosedTraceReturnsError(t *testing.T) {
	tr := newIPCStreamTrace(t)
	if err := tr.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	n := &Nylon{Trace: tr}
	n.DBG_trace_tc = true

	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	rw := bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server))

	done := make(chan error, 1)
	go func() { done <- handleTrace(n, rw) }()

	if err := client.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	line, err := bufio.NewReader(client).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp := &protocol.IpcResponse{}
	if err := pjUnmarshal.Unmarshal(line, resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Ok {
		t.Fatal("trace request acknowledged even though the trace was closed")
	}
	if resp.Error == "" {
		t.Fatal("expected an error message for a closed trace")
	}

	select {
	case err := <-done:
		if !errors.Is(err, device.ErrIPCStatusHandled) {
			t.Fatalf("handleTrace returned %v, want %v", err, device.ErrIPCStatusHandled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handleTrace did not return for a closed trace")
	}
}
