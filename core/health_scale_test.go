package core

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/require"
)

const scaleHealthTimeout = 10 * time.Second

type healthScaleFixture struct {
	n        *Nylon
	prefixes []netip.Prefix
	replies  chan int
	requests atomic.Uint64
}

func newHealthScaleFixture(tb testing.TB, count int) *healthScaleFixture {
	tb.Helper()
	f := &healthScaleFixture{replies: make(chan int), prefixes: make([]netip.Prefix, count)}
	// Hold each request until the test releases exactly one round. The next
	// tick may start during a slow dispatch but cannot change its snapshot.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		select {
		case status := <-f.replies:
			w.WriteHeader(status)
		case <-r.Context().Done():
		}
	}))
	tb.Cleanup(server.Close)
	entries := make([]state.PrefixHealthWrapper, count)
	addr := netip.MustParseAddr("198.18.0.1")
	for i := range entries {
		p := netip.PrefixFrom(addr, 32)
		f.prefixes[i] = p
		entries[i].PrefixHealth = &state.ProfilePrefixHealth{Prefix: p, Profile: "web", Metric: new(uint32(i))}
		addr = addr.Next()
	}
	n := testNylonWithPrefixes(entries...)
	f.n = n
	n.Context, n.Cancel = context.WithCancelCause(tb.Context())
	tb.Cleanup(func() {
		n.Cancel(nil)
		n.stopHealth()
	})
	n.Log = slog.New(slog.DiscardHandler)
	n.router.log = n.Log
	n.NoNetConfigure = true
	// The isolated router needs only an empty peer map, not a TUN or workers.
	n.Device = new(device.Device)
	n.router.Tables.Store(&ForwardingTables{Forward: new(bart.Table[RouteTableEntry]), Exit: new(bart.Table[RouteTableEntry])})
	n.HealthChecks.Jitter = new(0.0)
	n.HealthProfiles = map[string]state.HealthProfile{
		"web": {Type: "http", URL: server.URL, AllowedPrefixes: f.prefixes, Delay: new(time.Millisecond), Timeout: new(scaleHealthTimeout)},
	}
	n.reconcileAdvertisedPrefixes(&n.CentralCfg)
	n.applyHealthChanges()
	return f
}

func (f *healthScaleFixture) round(tb testing.TB, status int) {
	tb.Helper()
	timer := time.NewTimer(scaleHealthTimeout)
	defer timer.Stop()
	select {
	case f.replies <- status:
	case <-timer.C:
		tb.Fatal("shared probe did not reach the server")
	}
	select {
	case <-f.n.health.wake:
	case <-timer.C:
		tb.Fatalf("no health transition after HTTP %d", status)
	}
}

func (f *healthScaleFixture) checkRoutes(t *testing.T, status string, checks uint64, firstMetric uint32) {
	t.Helper()
	n := f.n
	stats := n.healthStats()
	require.Equal(t, checks, stats.Durations["http"].Count)
	require.Zero(t, stats.SchedulerTimeouts)
	require.LessOrEqual(t, stats.InFlight, int64(1))
	require.LessOrEqual(t, f.requests.Load(), checks+1)
	monitor := n.prefixHealth[f.prefixes[0]].monitor
	snapshot := monitor.Snapshot()
	require.Equal(t, status, snapshot.Status)
	require.Equal(t, checks, snapshot.Checks)
	tables := n.router.Tables.Load()
	for i, p := range f.prefixes {
		if n.prefixHealth[p].monitor != monitor {
			t.Fatalf("%s is not sharing the web monitor", p)
		}
		want := uint32(i)
		if i == 0 {
			want = firstMetric
		}
		if status != "healthy" {
			want = state.INF
		}
		metric := n.RouterState.Advertised[p].MetricFn()
		route, selected := n.RouterState.Routes[p]
		_, exit := tables.Exit.Lookup(p.Addr())
		if metric != want || exit != (want != state.INF) || (selected && route.Metric != want) || (!selected && exit) {
			t.Fatalf("%s %s: advertisement=%d selected=%t route=%d exit=%t, want metric=%d", p, status, metric, selected, route.Metric, exit, want)
		}
	}
}

type healthScaleResources struct {
	goroutines, fds int
	heapBytes       uint64
}

func sampleHealthResources(t *testing.T) healthScaleResources {
	t.Helper()
	fds := -1
	if runtime.GOOS == "linux" {
		files, err := os.ReadDir("/proc/self/fd")
		require.NoError(t, err)
		fds = len(files)
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return healthScaleResources{runtime.NumGoroutine(), fds, mem.HeapAlloc}
}

func TestSharedProfileBulkWithdrawalAndRecovery(t *testing.T) {
	for _, count := range []int{100, 1000, 3000} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			before := sampleHealthResources(t)
			// Registered before the fixture so the listener and scheduler have
			// both shut down before measuring retained process resources.
			t.Cleanup(func() {
				deadline := time.Now().Add(2 * time.Second)
				after := sampleHealthResources(t)
				for after.goroutines > before.goroutines+2 || after.fds > before.fds+2 {
					if time.Now().After(deadline) {
						t.Fatalf("shared profile leaked resources: before=%+v after=%+v", before, after)
					}
					time.Sleep(10 * time.Millisecond)
					after = sampleHealthResources(t)
				}
				t.Logf("before=%+v after=%+v", before, after)
			})
			f := newHealthScaleFixture(t, count)
			n := f.n
			f.checkRoutes(t, "initializing", 0, 0)
			f.round(t, http.StatusOK)
			n.applyHealthChanges()
			f.checkRoutes(t, "healthy", 1, 0)
			monitor := n.prefixHealth[f.prefixes[0]].monitor
			n.reconcileAdvertisedPrefixes(&n.CentralCfg)
			require.Same(t, monitor, n.prefixHealth[f.prefixes[0]].monitor)
			entries := n.Routers[0].Prefixes
			entries[0].PrefixHealth = &state.ProfilePrefixHealth{Prefix: f.prefixes[0], Profile: "web", Metric: new(uint32(count))}
			n.reconcileAdvertisedPrefixes(&n.CentralCfg)
			n.applyHealthChanges()
			require.Same(t, monitor, n.prefixHealth[f.prefixes[0]].monitor)
			f.checkRoutes(t, "healthy", 1, uint32(count))

			f.round(t, http.StatusServiceUnavailable)
			start := time.Now()
			n.applyHealthChanges()
			withdraw := time.Since(start)
			f.checkRoutes(t, "unhealthy", 2, uint32(count))
			require.Equal(t, "unexpected_status", monitor.Snapshot().Reason)
			f.round(t, http.StatusOK)
			start = time.Now()
			n.applyHealthChanges()
			recoverTime := time.Since(start)
			f.checkRoutes(t, "healthy", 3, uint32(count))
			bytes := checkScalePrefixIPC(t, n, f.prefixes)
			if count >= 1000 {
				require.Greater(t, bytes, 64<<10)
			}
			live := sampleHealthResources(t)
			t.Logf("withdraw=%s recover=%s status_bytes=%d live=%+v", withdraw, recoverTime, bytes, live)
			require.LessOrEqual(t, live.goroutines, before.goroutines+16)
			require.LessOrEqual(t, live.fds, before.fds+10)

			one := testCentralConfig(n.Id, entries[0])
			n.reconcileAdvertisedPrefixes(&one)
			n.applyHealthChanges()
			require.Len(t, n.RouterState.Advertised, 1)
			require.Same(t, monitor, n.prefixHealth[f.prefixes[0]].monitor)
			empty := testCentralConfig(n.Id)
			n.reconcileAdvertisedPrefixes(&empty)
			n.applyHealthChanges()
			require.Empty(t, n.healthRows())
			require.Empty(t, n.RouterState.Advertised)
			drained := make(chan struct{})
			go func() { n.health.scheduler.Wait(); close(drained) }()
			select {
			case <-drained:
				require.Zero(t, n.healthStats().InFlight)
			case <-time.After(scaleHealthTimeout):
				t.Fatal("last reference removed but shared probe is still running")
			}
		})
	}
}

type healthStatusConn struct {
	net.Conn
	bytes int
}

func (c *healthStatusConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.bytes += n
	return n, err
}

// Exercise the CLI's actual newline reader, including the UAPI operation line.
func checkScalePrefixIPC(t *testing.T, n *Nylon, prefixes []netip.Prefix) int {
	t.Helper()
	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	n.DispatchChannel = make(chan func() error, 1)
	n.IPCDispatchTimeout = scaleHealthTimeout
	done := make(chan error, 1)
	go func() {
		rw := bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server))
		header, err := rw.ReadString('\n')
		if err != nil || header != "get=nylon\n" {
			done <- fmt.Errorf("unexpected IPC header %q: %v", header, err)
			return
		}
		done <- HandleNylonIPC(n, rw)
	}()
	go func() {
		select {
		case dispatch := <-n.DispatchChannel:
			_ = dispatch()
		case <-n.Context.Done():
		}
	}()
	req := &protocol.IpcRequest{Request: &protocol.IpcRequest_PrefixStatus{PrefixStatus: &protocol.PrefixStatusRequest{}}}
	conn := &healthStatusConn{Conn: client}
	resp, err := sendIPCRequest(conn, req, time.Now().Add(scaleHealthTimeout))
	require.NoError(t, err)
	require.ErrorIs(t, <-done, device.ErrIPCStatusHandled)
	require.True(t, resp.Ok, "%s", resp.Error)
	rows := resp.GetPrefixStatus().GetPrefixHealth()
	require.Len(t, rows, len(prefixes))
	remaining := make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		remaining[p.String()] = true
	}
	for _, row := range rows {
		if !remaining[row.Prefix] || row.Type != "http" || row.Profile != "web" || row.Status != "healthy" || !row.Advertised ||
			row.Checks != 3 || row.FailedChecks != 1 || row.Withdrawals != 1 || row.LastSuccessUnix == 0 {
			t.Fatalf("unexpected/duplicate status: %v", row)
		}
		delete(remaining, row.Prefix)
	}
	return conn.bytes - 1 // newline framing
}

func BenchmarkSharedProfileBulkTransition(b *testing.B) {
	for _, count := range []int{100, 1000, 3000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			f := newHealthScaleFixture(b, count)
			b.ReportAllocs()
			status := http.StatusOK
			for b.Loop() {
				b.StopTimer()
				f.round(b, status)
				if status == http.StatusOK {
					status = http.StatusServiceUnavailable
				} else {
					status = http.StatusOK
				}
				b.StartTimer()
				f.n.applyHealthChanges()
			}
			b.ReportMetric(float64(count), "prefixes/op")
		})
	}
}
