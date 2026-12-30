package core

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestPrefixHealthIPCReportsIndependentGates(t *testing.T) {
	rows := []healthRow{
		{Prefix: netip.MustParsePrefix("192.0.2.2/32"), Kind: "http", Profile: "web", Withdrawn: true,
			Health: state.HealthSnapshot{Status: "healthy", Metric: 0, Checks: 6, FailedChecks: 2, Successes: 4,
				Transitions: 3, Duration: 12 * time.Millisecond, LastSuccess: time.Unix(12345, 0)}, Withdrawals: 2},
		{Prefix: netip.MustParsePrefix("192.0.2.1/32"), Kind: "exec", AddressReason: "pending",
			Health: state.HealthSnapshot{Status: "unhealthy", Reason: "exec_failed", Failures: 3, Metric: state.INF}},
	}
	entries := prefixHealthProto(rows)
	require.Len(t, entries, 2)
	require.Equal(t, "192.0.2.1/32", entries[0].Prefix)
	require.Equal(t, "pending", entries[0].AddressReason)
	require.Equal(t, "exec_failed", entries[0].Reason)
	require.Zero(t, entries[0].LastSuccessUnix)
	require.Equal(t, uint64(3), entries[0].ConsecutiveFailures)
	healthy := entries[1]
	require.Equal(t, "healthy", healthy.Status)
	require.True(t, healthy.AdminWithdrawn)
	require.False(t, healthy.Advertised)
	require.Zero(t, healthy.Metric)
	require.Equal(t, uint64(4), healthy.ConsecutiveSuccesses)
	require.Equal(t, uint64(6), healthy.Checks)
	require.Equal(t, uint64(2), healthy.FailedChecks)
	require.Equal(t, uint64(3), healthy.Transitions)
	require.Equal(t, uint64(2), healthy.Withdrawals)
	require.Equal(t, int64(12345), healthy.LastSuccessUnix)
	require.Equal(t, int64(12*time.Millisecond), healthy.DurationNs)
}

func TestPrefixStatusIPCIncludesUnadvertisedBindings(t *testing.T) {
	n := newObservabilityHarness(t, state.CentralCfg{})
	prefix := netip.MustParsePrefix("192.0.2.1/32")
	n.prefixHealth = map[netip.Prefix]*advertisedPrefixHealth{
		prefix: {
			kind: "http", profile: "web", metric: state.INF, addressReason: "pending",
			monitor: fixedHealth{state.HealthSnapshot{Status: "healthy", Successes: 9}},
		},
	}
	var out bytes.Buffer
	rw := bufio.NewReadWriter(bufio.NewReader(strings.NewReader("{\"prefixStatus\":{}}\n")), bufio.NewWriter(&out))
	require.ErrorIs(t, HandleNylonIPC(n, rw), device.ErrIPCStatusHandled)
	var resp protocol.IpcResponse
	require.NoError(t, pjUnmarshal.Unmarshal(out.Bytes(), &resp))
	require.True(t, resp.Ok)
	rows := resp.GetPrefixStatus().GetPrefixHealth()
	require.Len(t, rows, 1)
	require.Equal(t, prefix.String(), rows[0].Prefix)
	require.Equal(t, "healthy", rows[0].Status)
	require.Equal(t, "pending", rows[0].AddressReason)
	require.False(t, rows[0].Advertised)
}

func TestPrefixMaintenanceRejectsInvalidRequestsBeforeDispatch(t *testing.T) {
	const cidr = "192.0.2.1/32"
	for _, req := range []*protocol.PrefixMaintenanceRequest{
		{Prefix: "192.0.2.1/24", Action: protocol.PrefixMaintenanceRequest_WITHDRAW},
		{Prefix: "not-a-prefix", Action: protocol.PrefixMaintenanceRequest_WITHDRAW},
		{Prefix: cidr},
		{Prefix: cidr, Action: protocol.PrefixMaintenanceRequest_RESUME, WaitNs: 1},
		{Prefix: cidr, Action: protocol.PrefixMaintenanceRequest_WITHDRAW, WaitNs: -1},
		{Prefix: cidr, Action: protocol.PrefixMaintenanceRequest_WITHDRAW, WaitNs: int64(MaxPrefixWait) + 1},
	} {
		resp := handlePrefixMaintenance(&Nylon{}, req)
		require.False(t, resp.Ok)
		require.NotEmpty(t, resp.Error)
		require.NotContains(t, resp.Error, req.Prefix)
	}
}

func TestPrefixMaintenanceWaitBoundsStalledDispatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	n := &Nylon{Context: ctx, RouterTunables: state.DefaultRouterTunables(), DispatchChannel: make(chan func() error, 1)}
	n.IPCDispatchTimeout = time.Minute
	resp := handlePrefixMaintenance(n, &protocol.PrefixMaintenanceRequest{
		Prefix: "192.0.2.1/32", Action: protocol.PrefixMaintenanceRequest_WITHDRAW, WaitNs: int64(time.Millisecond),
	})
	require.NoError(t, ctx.Err())
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "timed out")
}

func TestPrefixIPCDeadlineBoundsStalledSocket(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	stop := time.AfterFunc(time.Second, func() { _ = server.Close() })
	defer stop.Stop()
	req := &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixStatus{PrefixStatus: &protocol.PrefixStatusRequest{}}}
	_, err := sendIPCRequest(client, req, time.Now().Add(-time.Second))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestPrefixIPCDoesNotEchoInvalidInput(t *testing.T) {
	var logs, out bytes.Buffer
	n := &Nylon{Log: slog.New(slog.NewTextHandler(&logs, nil))}
	const input = `{"prefixMaintenance":{"prefix":"192.0.2.1/32","waitNs":"sensitive-value"}}`
	rw := bufio.NewReadWriter(bufio.NewReader(strings.NewReader(input+"\n")), bufio.NewWriter(&out))
	err := HandleNylonIPC(n, rw)
	require.ErrorIs(t, err, device.ErrIPCStatusHandled)
	require.Contains(t, out.String(), "unmarshal request")
	require.NotContains(t, logs.String()+out.String(), "sensitive-value")
}

func TestIPCReloadOmitsInvalidYAMLSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "central.yaml")
	require.NoError(t, os.WriteFile(path, []byte("routers: [sensitive-value\n"), 0o600))
	n := &Nylon{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	n.ConfigPath = path
	resp := handleIPCReload(n, &protocol.ReloadRequest{})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "cannot parse central config")
	require.NotContains(t, resp.Error, "sensitive-value")
}
