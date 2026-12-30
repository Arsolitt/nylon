//go:build integration

package integration

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestPrefixMaintenanceSurvivesReconciliation(t *testing.T) {
	defer goleak.VerifyNone(t)
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	level := slog.LevelWarn
	v := &VirtualHarness{LogLevel: &level}
	v.NewNode("a", "10.0.0.1/32")
	v.NewNode("b", "10.0.0.2/32")
	v.Central.Graph = []string{"a, b"}
	const a, b = "192.0.2.1:1234", "192.0.2.2:1234"
	v.Endpoints = map[string]state.NodeId{a: "a", b: "b"}
	v.AddLink(a, b)
	v.AddLink(b, a)
	const vip = "10.87.0.1/32"
	const other = "10.87.0.2/32"
	v.Central.DynamicPrefixRanges = []netip.Prefix{netip.MustParsePrefix("10.87.0.0/24")}
	local := &v.Local[v.IndexOf("a")]
	dir := t.TempDir()
	local.DynamicPrefixesDir = dir
	local.HealthProfiles = map[string]state.HealthProfile{"api": {
		Type: "http", URL: srv.URL, Delay: new(40 * time.Millisecond), Timeout: new(time.Second),
		AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix(vip), netip.MustParsePrefix(other)},
	}}
	const first = `{"type":"profile","profile":"api","prefix":"10.87.0.1/32","metric":0}`
	const second = `{"type":"profile","profile":"api","prefix":"10.87.0.2/32","metric":1}`
	publish := func(entries string) {
		t.Helper()
		path := filepath.Join(dir, "staging")
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"version":1,"prefixes":[%s]}`, entries)), 0600))
		require.NoError(t, os.Rename(path, filepath.Join(dir, "services.json")))
	}
	publish(first + "," + second)
	errs := v.Start()
	defer v.Stop()
	defer mpWatchErrors(t, errs)()
	n := mpNylon(v, "a")
	maintenance := func(action protocol.PrefixMaintenanceRequest_Action) {
		t.Helper()
		cmd := &protocol.PrefixMaintenanceRequest{Action: action, Prefix: vip}
		if action == protocol.PrefixMaintenanceRequest_WITHDRAW {
			cmd.WaitNs = int64(2 * time.Second)
		}
		resp, err := ipcCall(n, &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixMaintenance{PrefixMaintenance: cmd}})
		require.NoError(t, err)
		require.True(t, resp.Ok, resp.Error)
	}
	var x, y *protocol.PrefixHealth
	await := func(check func() bool) {
		t.Helper()
		ok := mpWaitFor(t, 4*time.Second, 10*time.Millisecond, func() bool {
			resp, err := ipcCall(n, &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixStatus{PrefixStatus: &protocol.PrefixStatusRequest{}}})
			require.NoError(t, err)
			require.True(t, resp.Ok, resp.Error)
			x, y = nil, nil
			for _, p := range resp.GetPrefixStatus().PrefixHealth {
				switch p.Prefix {
				case vip:
					x = p
				case other:
					y = p
				}
			}
			return x != nil && y != nil && check()
		})
		require.True(t, ok, "VIP: %v; unrelated binding: %v", x, y)
	}
	await(func() bool { return x.Advertised && y.Advertised })
	maintenance(protocol.PrefixMaintenanceRequest_WITHDRAW)
	maintenance(protocol.PrefixMaintenanceRequest_WITHDRAW)
	before := x.Checks
	await(func() bool {
		return x.Checks > before+2 && x.AdminWithdrawn && x.Status == "healthy" && !x.Advertised && y.Advertised
	})
	require.Equal(t, uint64(1), x.Withdrawals)
	publish(second)
	await(func() bool { return x.AdminWithdrawn && x.Type == "absent" && y.Advertised })
	publish(`{"prefix":"10.87.0.1/32","type":"ping","addr":"127.0.0.1","max_failures":0},` + second)
	await(func() bool { return x.Status == "config_error" && x.AdminWithdrawn && !x.Advertised && y.Advertised })
	publish(first + "," + second)
	await(func() bool {
		return x.Status == "healthy" && x.AdminWithdrawn && !x.Advertised && y.Advertised && y.Checks > before
	})
	down.Store(true)
	await(func() bool { return x.Status == "unhealthy" && !y.Advertised })
	maintenance(protocol.PrefixMaintenanceRequest_RESUME)
	await(func() bool { return !x.AdminWithdrawn && !x.Advertised && x.Status == "unhealthy" })
	down.Store(false)
	await(func() bool { return x.Advertised && y.Advertised })
}
