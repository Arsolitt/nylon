//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/protobuf/encoding/protojson"
)

func setupTwoNodeHarness(t *testing.T) (*VirtualHarness, chan error) {
	t.Helper()
	vh := &VirtualHarness{}
	a1 := "192.168.50.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.50.2:1234"
	b2 := "192.168.50.3:1234"
	vh.NewNode("b", "10.0.0.2/32")
	vh.Central.Graph = []string{"a, b"}
	vh.Endpoints = map[string]state.NodeId{a1: "a", b1: "b", b2: "b"}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	vh.AddLink(a1, b2)
	vh.AddLink(b2, a1)
	errs := vh.Start()
	return vh, errs
}

// ipcCall performs one IPC request and hands the outcome back to the caller so
// that assertions run on the test goroutine, never on a dispatch or spawned
// goroutine where require would call Goexit.
func ipcCall(n *core.Nylon, req *protocol.IpcRequest) (*protocol.IpcResponse, error) {
	m := protojson.MarshalOptions{EmitUnpopulated: true}
	data, err := m.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	data = append(data, '\n')

	var outBuf bytes.Buffer
	rw := bufio.NewReadWriter(
		bufio.NewReader(bytes.NewReader(data)),
		bufio.NewWriter(&outBuf),
	)
	err = core.HandleNylonIPC(n, rw)
	if !errors.Is(err, device.ErrIPCStatusHandled) {
		return nil, fmt.Errorf("handle ipc call: expected %v, got %v", device.ErrIPCStatusHandled, err)
	}

	resp := &protocol.IpcResponse{}
	um := protojson.UnmarshalOptions{DiscardUnknown: true}
	if err := um.Unmarshal(outBuf.Bytes(), resp); err != nil {
		return nil, fmt.Errorf("unmarshal response: %w", err)
	}
	return resp, nil
}

type ipcOutcome struct {
	resp *protocol.IpcResponse
	err  error
}

func TestIPCStatus(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, _ := setupTwoNodeHarness(t)
	defer vh.Stop()

	// Wait for links to come up
	time.Sleep(3 * time.Second)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	resp, err := ipcCall(a, &protocol.IpcRequest{
		Request: &protocol.IpcRequest_Status{Status: &protocol.StatusRequest{}},
	})
	require.NoError(t, err)

	assert.True(t, resp.Ok)
	s := resp.GetStatus()
	require.NotNil(t, s.GetNode())
	assert.Equal(t, "a", s.GetNode().NodeId)
	assert.NotEmpty(t, s.GetNode().PublicKey)
	assert.Equal(t, int32(1), s.GetNode().GetStats().NeighbourCount)
	assert.GreaterOrEqual(t, s.GetNode().GetStats().SelectedRouteCount, int32(1))
	assert.GreaterOrEqual(t, s.GetNode().GetStats().AdvertisedPrefixCount, int32(1))

	require.Len(t, s.GetNeighbours(), 1)
	peer := s.GetNeighbours()[0]
	assert.Equal(t, "b", peer.PeerId)
	assert.NotEmpty(t, peer.PublicKey)
	require.NotEmpty(t, peer.GetEndpoints())
	assert.GreaterOrEqual(t, len(peer.GetEndpoints()), 2)
	assert.NotEmpty(t, peer.GetEndpoints()[0].Address)

	assert.GreaterOrEqual(t, len(s.GetRoutes().GetSelected()), 1)
	assert.GreaterOrEqual(t, len(s.GetRoutes().GetForward()), 1)
	assert.GreaterOrEqual(t, len(s.GetFeasibilityDistances()), 1)
}

func TestIPCProbeReportsTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh := &VirtualHarness{}
	a1 := "192.168.52.1:1234"
	b1 := "192.168.52.2:1234"
	vh.NewNode("a", "10.0.0.1/32")
	vh.NewNode("b", "10.0.0.2/32")
	vh.Central.Graph = []string{"a, b"}
	vh.Endpoints = map[string]state.NodeId{a1: "a", b1: "b"}
	vh.AddLink(a1, b1).WithPacketLoss(1)
	vh.AddLink(b1, a1).WithPacketLoss(1)
	errs := vh.Start()
	defer vh.Stop()

	time.Sleep(500 * time.Millisecond)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	resp, err := ipcCall(a, &protocol.IpcRequest{
		Request: &protocol.IpcRequest_Probe{Probe: &protocol.ProbeRequest{PeerId: "b", TimeoutMs: 100}},
	})
	require.NoError(t, err)

	require.True(t, resp.Ok, resp.Error)
	results := resp.GetProbe().GetResults()
	require.NotEmpty(t, results)
	for _, result := range results {
		assert.Equal(t, protocol.EndpointProbeStatus_ENDPOINT_PROBE_TIMEOUT, result.Status)
		assert.Zero(t, result.LatencyNs)
	}

	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}

func TestIPCReloadConfig(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, errs := setupTwoNodeHarness(t)
	defer vh.Stop()

	time.Sleep(1 * time.Second)

	// Write the current central config to a temp file
	cfgData, err := yaml.Marshal(&vh.Central)
	require.NoError(t, err)
	tmpFile := t.TempDir() + "/central.yaml"
	require.NoError(t, os.WriteFile(tmpFile, cfgData, 0600))

	a := vh.Nylons[vh.IndexOf("a")].Load()
	a.ConfigPath = tmpFile
	done := make(chan ipcOutcome, 1)
	go func() {
		resp, err := ipcCall(a, &protocol.IpcRequest{
			Request: &protocol.IpcRequest_Reload{Reload: &protocol.ReloadRequest{}},
		})
		done <- ipcOutcome{resp: resp, err: err}
	}()

	select {
	case out := <-done:
		require.NoError(t, out.err)
		assert.True(t, out.resp.Ok)
		r := out.resp.GetReload()
		assert.Equal(t, protocol.ReloadResult_NOOP, r.Result)
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
}

func TestIPCProbeNonNeighbour(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, _ := setupTwoNodeHarness(t)
	defer vh.Stop()

	time.Sleep(1 * time.Second)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	resp, err := ipcCall(a, &protocol.IpcRequest{
		Request: &protocol.IpcRequest_Probe{Probe: &protocol.ProbeRequest{PeerId: "nonexistent"}},
	})
	require.NoError(t, err)

	assert.False(t, resp.Ok)
	assert.Contains(t, resp.Error, "not a neighbour")
}

func TestIPCTraceDisabled(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, errs := setupTwoNodeHarness(t)
	defer vh.Stop()

	time.Sleep(1 * time.Second)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	done := make(chan ipcOutcome, 1)
	a.Dispatch(func() error {
		// Trace should fail since DBG_trace_tc is false by default
		resp, err := ipcCall(a, &protocol.IpcRequest{
			Request: &protocol.IpcRequest_Trace{Trace: &protocol.TraceRequest{}},
		})
		done <- ipcOutcome{resp: resp, err: err}
		return nil
	})

	select {
	case out := <-done:
		require.NoError(t, out.err)
		assert.False(t, out.resp.Ok)
		assert.Contains(t, out.resp.Error, "tracing not enabled")
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
}

func TestIPCMalformedRequest(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, errs := setupTwoNodeHarness(t)
	defer vh.Stop()

	time.Sleep(1 * time.Second)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	type malformedOutcome struct {
		handleErr    error
		unmarshalErr error
		resp         *protocol.IpcResponse
	}
	done := make(chan malformedOutcome, 1)
	a.Dispatch(func() error {
		// Send garbage
		var outBuf bytes.Buffer
		rw := bufio.NewReadWriter(
			bufio.NewReader(bytes.NewReader([]byte("not json\n"))),
			bufio.NewWriter(&outBuf),
		)
		err := core.HandleNylonIPC(a, rw)
		// Should write an error response, not crash
		resp := &protocol.IpcResponse{}
		um := protojson.UnmarshalOptions{DiscardUnknown: true}
		unmarshalErr := um.Unmarshal(outBuf.Bytes(), resp)
		done <- malformedOutcome{handleErr: err, unmarshalErr: unmarshalErr, resp: resp}
		return nil
	})

	select {
	case out := <-done:
		assert.True(t, errors.Is(out.handleErr, device.ErrIPCStatusHandled), "unexpected error: %v", out.handleErr)
		assert.NoError(t, out.unmarshalErr)
		assert.False(t, out.resp.Ok)
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
}

func TestIPCSocketResponseHasNoUAPIErrnoTrailer(t *testing.T) {
	defer goleak.VerifyNone(t)
	vh, errs := setupTwoNodeHarness(t)
	defer vh.Stop()

	time.Sleep(1 * time.Second)

	a := vh.Nylons[vh.IndexOf("a")].Load()
	client, server := net.Pipe()
	defer client.Close()
	go a.Device.IpcHandle(server)

	m := protojson.MarshalOptions{EmitUnpopulated: true}
	data, err := m.Marshal(&protocol.IpcRequest{
		Request: &protocol.IpcRequest_Status{Status: &protocol.StatusRequest{}},
	})
	require.NoError(t, err)

	_, err = client.Write(append(append([]byte("get=nylon\n"), data...), '\n'))
	require.NoError(t, err)

	reader := bufio.NewReader(client)
	line, err := reader.ReadBytes('\n')
	require.NoError(t, err)

	resp := &protocol.IpcResponse{}
	um := protojson.UnmarshalOptions{DiscardUnknown: true}
	require.NoError(t, um.Unmarshal(line, resp))
	require.True(t, resp.Ok)

	require.NoError(t, client.SetReadDeadline(time.Now().Add(100*time.Millisecond)))
	extra, err := reader.ReadString('\n')
	require.Error(t, err)
	require.NotContains(t, extra, "errno=")

	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}
