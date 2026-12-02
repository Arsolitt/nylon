package core

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/encodeous/nylon/protocol"
)

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) {
	return 0, r.err
}

func traceStreamRequest() *protocol.IpcRequest {
	return &protocol.IpcRequest{
		Request: &protocol.IpcRequest_Trace{Trace: &protocol.TraceRequest{}},
	}
}

func encodeStreamResponse(t *testing.T, resp *protocol.IpcResponse) []byte {
	t.Helper()
	line, err := pjMarshal.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	return line
}

func TestSendIPCStreamCleanEOFSucceeds(t *testing.T) {
	line := encodeStreamResponse(t, &protocol.IpcResponse{
		Ok:       true,
		Response: &protocol.IpcResponse_Trace{Trace: &protocol.TraceEvent{Line: "hello"}},
	})
	rw := bufio.NewReadWriter(
		bufio.NewReader(bytes.NewReader(append(line, '\n'))),
		bufio.NewWriter(io.Discard),
	)

	var lines []string
	err := sendIPCStream(rw, traceStreamRequest(), func(resp *protocol.IpcResponse) error {
		lines = append(lines, resp.GetTrace().GetLine())
		return nil
	})
	if err != nil {
		t.Fatalf("clean stream end must not fail: %v", err)
	}
	if len(lines) != 1 || lines[0] != "hello" {
		t.Fatalf("unexpected delivered lines: %v", lines)
	}
}

func TestSendIPCStreamReadErrorIsReported(t *testing.T) {
	boom := errors.New("connection reset")
	rw := bufio.NewReadWriter(bufio.NewReader(failingReader{err: boom}), bufio.NewWriter(io.Discard))

	err := sendIPCStream(rw, traceStreamRequest(), func(*protocol.IpcResponse) error { return nil })
	if err == nil {
		t.Fatal("expected an error for a broken stream")
	}
	if !errors.Is(err, boom) {
		t.Fatalf("error does not wrap the read failure: %v", err)
	}
	if !strings.Contains(err.Error(), "read stream:") {
		t.Fatalf("error lacks read context: %v", err)
	}
}

func TestSendIPCStreamTruncatedLineIsReported(t *testing.T) {
	line := encodeStreamResponse(t, &protocol.IpcResponse{Ok: true})
	rw := bufio.NewReadWriter(
		bufio.NewReader(bytes.NewReader(line)), // no trailing newline
		bufio.NewWriter(io.Discard),
	)

	err := sendIPCStream(rw, traceStreamRequest(), func(*protocol.IpcResponse) error { return nil })
	if err == nil {
		t.Fatal("expected an error for a truncated response")
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated response reported as %v, want io.ErrUnexpectedEOF", err)
	}
}
