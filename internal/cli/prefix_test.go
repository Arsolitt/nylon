package cli

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/protocol"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestPrefixMaintenanceCLI(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		action protocol.PrefixMaintenanceRequest_Action
		wait   time.Duration
	}{
		{[]string{"withdraw", "2001:db8::1/128", "--wait", "500us"}, protocol.PrefixMaintenanceRequest_WITHDRAW, 500 * time.Microsecond},
		{[]string{"withdraw", "2001:db8::1/128"}, protocol.PrefixMaintenanceRequest_WITHDRAW, 0},
		{[]string{"resume", "2001:db8::1/128"}, protocol.PrefixMaintenanceRequest_RESUME, 0},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			cmd := newPrefixCommand(func(itf string, req *protocol.IpcRequest) (*protocol.IpcResponse, error) {
				require.Equal(t, "test0", itf)
				maintenance := req.GetPrefixMaintenance()
				require.Equal(t, "2001:db8::1/128", maintenance.GetPrefix())
				require.Equal(t, tc.action, maintenance.GetAction())
				require.Equal(t, int64(tc.wait), maintenance.GetWaitNs())
				return &protocol.IpcResponse{Error: "prefix maintenance timed out"}, nil
			})
			cmd.SetArgs(append(tc.args, "-i", "test0"))
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			require.EqualError(t, cmd.Execute(), "prefix maintenance timed out")
		})
	}
}

func TestPrefixMaintenanceCLIRejectsAmbiguousTargetsAndWait(t *testing.T) {
	for _, args := range [][]string{
		{"withdraw", "192.0.2.1/24"}, {"resume", "192.0.2.1"},
		{"withdraw", "192.0.2.1/32", "--wait", "-1s"},
		{"withdraw", "192.0.2.1/32", "--wait", "0s"},
		{"withdraw", "192.0.2.1/32", "--wait", "2h"},
		{"resume", "192.0.2.1/32", "--wait", "5s"},
	} {
		cmd := newPrefixCommand(func(string, *protocol.IpcRequest) (*protocol.IpcResponse, error) {
			t.Fatalf("invalid arguments reached daemon: %v", args)
			return nil, nil
		})
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		require.Error(t, cmd.Execute(), "%v", args)
	}
}

func TestPrefixCLIStatusSeparatesHealthFromWithdrawal(t *testing.T) {
	entries := []*protocol.PrefixHealth{{Prefix: "192.0.2.1/32", Type: "http", Profile: "web", Status: "healthy",
		AdminWithdrawn: true, ConsecutiveSuccesses: 42, DurationNs: int64(8 * time.Millisecond), AddressReason: "pending"}}
	run := func(args ...string) string {
		cmd := newPrefixCommand(func(_ string, req *protocol.IpcRequest) (*protocol.IpcResponse, error) {
			require.NotNil(t, req.GetPrefixStatus())
			return &protocol.IpcResponse{Ok: true, Response: &protocol.IpcResponse_PrefixStatus{PrefixStatus: &protocol.PrefixStatusResponse{PrefixHealth: entries}}}, nil
		})
		cmd.SetArgs(args)
		return cliCaptureStdout(t, func() { require.NoError(t, cmd.Execute()) })
	}
	status := cliStatusResponse()
	status.PrefixHealth = entries
	for _, out := range []string{run("status"), cliCaptureStdout(t, func() { renderStatus(status, statusRenderOptions{}) })} {
		require.Contains(t, strings.Join(strings.Fields(out), " "), "192.0.2.1/32 http web healthy withdrawn no 0 42 8ms pending")
	}
	var resp protocol.IpcResponse
	require.NoError(t, protojson.Unmarshal([]byte(run("status", "--json")), &resp))
	rows := resp.GetPrefixStatus().GetPrefixHealth()
	require.Len(t, rows, 1)
	require.Equal(t, "healthy", rows[0].Status)
	require.True(t, rows[0].AdminWithdrawn)
	require.False(t, rows[0].Advertised)
}
