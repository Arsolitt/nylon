package cli

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/encodeous/nylon/protocol"
)

// cliCaptureStdout runs fn with os.Stdout replaced by a pipe and returns what
// it wrote. renderStatus prints through fmt, so the pipe must be closed and
// os.Stdout restored before the captured bytes are read.
func cliCaptureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = old
	}()
	fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	var b strings.Builder
	if _, err := io.Copy(&b, r); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close stdout reader: %v", err)
	}
	return b.String()
}

func cliStatusResponse() *protocol.StatusResponse {
	return &protocol.StatusResponse{
		Node: &protocol.NodeStatus{
			NodeId:      "alice",
			ListenPort:  57175,
			ListenPorts: []uint32{57175, 24400},
			Stats:       &protocol.NodeStats{},
		},
		Neighbours: []*protocol.NeighbourInfo{{
			PeerId:    "bob",
			PublicKey: "bob-key",
			Wireguard: &protocol.WireGuardPeerStats{},
			Endpoints: []*protocol.EndpointInfo{{
				Address:   "203.0.113.7:45300",
				LocalPort: 24400,
				Active:    true,
				Metric:    1500,
			}},
		}},
		Routes: &protocol.RouteTables{},
	}
}

func TestRenderStatusReportsListenAndLocalPorts(t *testing.T) {
	out := cliCaptureStdout(t, func() {
		renderStatus(cliStatusResponse(), statusRenderOptions{})
	})
	for _, want := range []string{"listening ports: 57175, 24400", "local port", "24400"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderStatusFallsBackToListenPort(t *testing.T) {
	status := cliStatusResponse()
	status.Node.ListenPorts = nil
	out := cliCaptureStdout(t, func() {
		renderStatus(status, statusRenderOptions{})
	})
	if !strings.Contains(out, "listening ports: 57175") {
		t.Fatalf("status output missing the listen port fallback:\n%s", out)
	}
}
