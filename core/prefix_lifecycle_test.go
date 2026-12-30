package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestPrefixHealthReplacementCancelsOnlyChangedOperation(t *testing.T) {
	started, stopped := make(chan struct{}), make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(started)
			<-r.Context().Done()
			close(stopped)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	p := netip.MustParsePrefix("192.0.2.1/32")
	config := func(path string, cost uint32) *state.CentralCfg {
		c := testCentralConfig("node", state.PrefixHealthWrapper{PrefixHealth: &state.HTTPPrefixHealth{
			Prefix: p, URL: server.URL + path, Delay: new(time.Minute), Timeout: new(30 * time.Second), Metric: &cost,
		}})
		return &c
	}
	n := testNylonWithPrefixes()
	n.Context, n.Cancel = context.WithCancelCause(t.Context())
	n.HealthChecks.Jitter = new(0.0)
	defer n.Cancel(nil)
	defer n.stopHealth()
	n.reconcileAdvertisedPrefixes(config("/first", 5))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first probe never started")
	}
	monitor := n.prefixHealth[p].monitor
	n.reconcileAdvertisedPrefixes(config("/first", 0))
	require.Same(t, monitor, n.prefixHealth[p].monitor)
	require.Equal(t, state.INF, n.RouterState.Advertised[p].MetricFn())
	n.reconcileAdvertisedPrefixes(config("/second", 0))
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("replaced request was not canceled")
	}
	select {
	case <-n.health.wake:
		n.applyHealthChanges()
	case <-time.After(2 * time.Second):
		t.Fatal("replacement did not publish its result")
	}
	require.Equal(t, int32(2), requests.Load())
	require.Equal(t, "unhealthy", n.prefixHealth[p].status)
	require.Equal(t, uint64(0), monitor.Snapshot().Checks)
	require.Equal(t, state.INF, n.RouterState.Advertised[p].MetricFn())
}
