package core

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
)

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
