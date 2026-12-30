package core

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/encodeous/nylon/internal/promtext"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestReadyNeedsOnlyResponsiveDispatch(t *testing.T) {
	n := newObservabilityHarness(t, state.CentralCfg{})
	// No router snapshot is available yet, but the control loop is responsive.
	n.RouterState = nil
	rec := httptest.NewRecorder()
	n.handleReady(n.Log, rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "ok\n", rec.Body.String())
}

func TestPrometheusSharedHealthCountsPhysicalChecksOnce(t *testing.T) {
	rows := []*protocol.PrefixHealth{
		{Prefix: "192.0.2.1/32", Type: "http", Profile: "shared-web", Status: "healthy", Advertised: true, Checks: 3, ConsecutiveSuccesses: 3, LastSuccessUnix: 99},
		{Prefix: "192.0.2.2/32", Type: "http", Profile: "shared-web", Status: "healthy", AdminWithdrawn: true, Checks: 3, Withdrawals: 1},
		{Prefix: "192.0.2.3/32", Type: "exec", Status: "unhealthy", Reason: "exec_failed", ConsecutiveFailures: 1, Transitions: 2},
	}
	buckets := make([]uint64, len(state.HealthBucketSeconds))
	for i := range buckets {
		buckets[i] = 2
	}
	buckets[0] = 1
	stats := state.HealthStats{InFlight: 4, SchedulerTimeouts: 5, Durations: map[string]state.HealthHistogram{
		"http": {Count: 3, Sum: 31.005, Buckets: buckets},
		"exec": {Count: 1, Sum: 50, Buckets: make([]uint64, len(buckets))},
	}}
	var buf bytes.Buffer
	writeHealthMetrics(promtext.New(&buf), rows, stats)
	out := buf.String()
	require.NotContains(t, out, "shared-web")
	require.Equal(t, []string{`nylon_prefix_health_checks_total{type="exec"} 1`, `nylon_prefix_health_checks_total{type="http"} 3`}, metricSamples(out, "nylon_prefix_health_checks_total"))
	const duration = "nylon_prefix_health_check_duration_seconds"
	require.Equal(t, 1, strings.Count(out, "# TYPE "+duration+" histogram\n"))
	require.Len(t, metricSamples(out, duration+"_bucket"), 2*(len(buckets)+1))
	for _, want := range []string{
		`nylon_health_checks_in_flight 4`,
		`nylon_health_checks_scheduler_timeouts_total 5`,
		duration + `_bucket{le="0.001",type="http"} 1`,
		duration + `_bucket{le="0.005",type="http"} 2`,
		duration + `_bucket{le="+Inf",type="http"} 3`,
		duration + `_sum{type="http"} 31.005`,
		duration + `_count{type="http"} 3`,
		`nylon_prefix_health_status{prefix="192.0.2.2/32",status="healthy",type="http"} 1`,
		`nylon_prefix_health_admin_withdrawn{prefix="192.0.2.2/32",type="http"} 1`,
		`nylon_prefix_health_advertised{prefix="192.0.2.2/32",type="http"} 0`,
		`nylon_prefix_health_advertised{prefix="192.0.2.1/32",type="http"} 1`,
		`nylon_prefix_health_consecutive_successes{prefix="192.0.2.1/32",type="http"} 3`,
		`nylon_prefix_health_consecutive_failures{prefix="192.0.2.3/32",type="exec"} 1`,
		`nylon_prefix_health_transitions_total{prefix="192.0.2.3/32",type="exec"} 2`,
		`nylon_prefix_health_withdrawals_total{prefix="192.0.2.2/32",type="http"} 1`,
		`nylon_prefix_health_last_success_timestamp_seconds{prefix="192.0.2.1/32",type="http"} 99`,
	} {
		require.Contains(t, out, want+"\n")
	}
}
