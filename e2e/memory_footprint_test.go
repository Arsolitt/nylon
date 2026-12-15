//go:build e2e

package e2e

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
)

// TestMemoryFootprint covers the memory-return acceptance criterion on two
// unconstrained nodes: burst traffic through nylon0, stay idle for the release
// interval, and require each daemon's RSS to fall back near its warm idle
// baseline while the new memory metrics are exposed on /metrics.
func TestMemoryFootprint(t *testing.T) {
	t.Parallel()

	const (
		mfReleaseInterval = 2 * time.Second
		mfWarmupSeconds   = 1
		mfBurstParallel   = 4
		mfBurstSeconds    = 3
		mfPollTimeout     = 20 * time.Second
		mfRSSFactor       = 1.25
	)

	h := NewHarness(t)

	node1Key := state.GenerateKey()
	node2Key := state.GenerateKey()

	node1IP := GetIP(h.Subnet, 10)
	node2IP := GetIP(h.Subnet, 11)

	const node1NylonIP = "10.0.0.1"
	const node2NylonIP = "10.0.0.2"

	configDir := h.SetupTestDir()

	// node2 carries the real endpoint so node1 can resolve and reach it.
	central := state.CentralCfg{
		Routers: []state.RouterCfg{
			SimpleRouter("node1", node1Key.Pubkey(), node1NylonIP, ""),
			SimpleRouter("node2", node2Key.Pubkey(), node2NylonIP, node2IP),
		},
		Graph: []string{
			"node1, node2",
		},
		Timestamp: time.Now().UnixNano(),
	}

	release := mfReleaseInterval
	node1Cfg := SimpleLocal("node1", node1Key)
	node1Cfg.ObservabilityAddr = "127.0.0.1:9090"
	node1Cfg.MemoryIdleRelease = &release
	node2Cfg := SimpleLocal("node2", node2Key)
	node2Cfg.ObservabilityAddr = "127.0.0.1:9090"
	node2Cfg.MemoryIdleRelease = &release

	centralPath := h.WriteConfig(configDir, "central.yaml", central)
	node1Path := h.WriteConfig(configDir, "node1.yaml", node1Cfg)
	node2Path := h.WriteConfig(configDir, "node2.yaml", node2Cfg)

	t.Logf("Starting 2-node topology: idle_release=%s iperf3_parallel=%d duration=%ds", mfReleaseInterval, mfBurstParallel, mfBurstSeconds)
	h.StartNodes(
		NodeSpec{Name: "node1", IP: node1IP, CentralConfigPath: centralPath, NodeConfigPath: node1Path},
		NodeSpec{Name: "node2", IP: node2IP, CentralConfigPath: centralPath, NodeConfigPath: node2Path},
	)

	h.WaitForMatch("node1", `installing new route.*prefix=10\.0\.0\.2`)
	h.WaitForMatch("node2", `installing new route.*prefix=10\.0\.0\.1`)
	waitForNylonPing(t, h, "node1", node2NylonIP)

	// Reader scratch buffers are pinned at startup but become resident only when
	// traffic touches them. A burst before the baseline faults the daemon's
	// steady-state idle working set; waiting for its scheduled idle release
	// avoids comparing a post-burst RSS against untouched zero pages.
	warm := runIperf3(t, h, "node2", "node1", node2NylonIP, mfBurstParallel, mfWarmupSeconds)
	if got := warm.End.SumReceived.BitsPerSecond; got < minMeasuredBitsPerSecond {
		h.PrintLogs("node1")
		h.PrintLogs("node2")
		t.Fatalf("warm-up burst invalid: iperf3 delivered only %.0f bits/s (floor %.0f bits/s, sent %.0f bits/s)",
			got, minMeasuredBitsPerSecond, warm.End.SumSent.BitsPerSecond)
	}
	warmPeak1 := mfScrapeMetrics(t, h, "node1")
	warmPeak2 := mfScrapeMetrics(t, h, "node2")
	baseline1, baseline2 := mfWaitIdleRelease(t, h, warmPeak1, warmPeak2, mfReleaseInterval, mfPollTimeout)
	t.Logf("baseline: node1 rss=%.0f heap=%.0f in_flight=%.0f node2 rss=%.0f heap=%.0f in_flight=%.0f",
		baseline1.rss, baseline1.heapInUse, baseline1.buffersInFlight,
		baseline2.rss, baseline2.heapInUse, baseline2.buffersInFlight)

	res := runIperf3(t, h, "node2", "node1", node2NylonIP, mfBurstParallel, mfBurstSeconds)
	if got := res.End.SumReceived.BitsPerSecond; got < minMeasuredBitsPerSecond {
		h.PrintLogs("node1")
		h.PrintLogs("node2")
		t.Fatalf("burst invalid: iperf3 delivered only %.0f bits/s (floor %.0f bits/s, sent %.0f bits/s)",
			got, minMeasuredBitsPerSecond, res.End.SumSent.BitsPerSecond)
	}
	burstEnd := time.Now()

	postBurst1 := mfScrapeMetrics(t, h, "node1")
	postBurst2 := mfScrapeMetrics(t, h, "node2")
	t.Logf("post-burst: node1 rss=%.0f heap=%.0f node2 rss=%.0f heap=%.0f",
		postBurst1.rss, postBurst1.heapInUse, postBurst2.rss, postBurst2.heapInUse)

	time.Sleep(mfReleaseInterval)

	limit1 := baseline1.rss * mfRSSFactor
	limit2 := baseline2.rss * mfRSSFactor
	peak1, peak2 := postBurst1, postBurst2
	deadline := time.Now().Add(mfPollTimeout)
	var (
		last1 mfMetrics
		last2 mfMetrics
		trail []string
	)
	for {
		last1 = mfScrapeMetrics(t, h, "node1")
		last2 = mfScrapeMetrics(t, h, "node2")
		if last1.rss > peak1.rss {
			peak1 = last1
		}
		if last2.rss > peak2.rss {
			peak2 = last2
		}
		trail = append(trail, fmt.Sprintf("t=%s node1 rss=%.0f heap=%.0f; node2 rss=%.0f heap=%.0f",
			time.Since(burstEnd).Round(100*time.Millisecond),
			last1.rss, last1.heapInUse, last2.rss, last2.heapInUse))
		if last1.rss <= limit1 && last2.rss <= limit2 {
			if peak1.rss <= limit1 || peak2.rss <= limit2 {
				h.PrintLogs("node1")
				h.PrintLogs("node2")
				t.Fatalf("burst did not raise RSS above the %.0f%% baseline limit on both nodes; cannot validate idle release (idle_release=%s): "+
					"node1 baseline=%.0f peak=%.0f final=%.0f limit=%.0f heap=%.0f; "+
					"node2 baseline=%.0f peak=%.0f final=%.0f limit=%.0f heap=%.0f\ntrajectory:\n%s",
					(mfRSSFactor-1)*100, mfReleaseInterval,
					baseline1.rss, peak1.rss, last1.rss, limit1, last1.heapInUse,
					baseline2.rss, peak2.rss, last2.rss, limit2, last2.heapInUse,
					strings.Join(trail, "\n"))
			}
			t.Logf("final: node1 rss=%.0f (baseline %.0f, peak %.0f, limit %.0f) node2 rss=%.0f (baseline %.0f, peak %.0f, limit %.0f) idle_release=%s elapsed=%s",
				last1.rss, baseline1.rss, peak1.rss, limit1,
				last2.rss, baseline2.rss, peak2.rss, limit2,
				mfReleaseInterval, time.Since(burstEnd).Round(100*time.Millisecond))
			return
		}
		if time.Now().After(deadline) {
			h.PrintLogs("node1")
			h.PrintLogs("node2")
			t.Fatalf("RSS did not return within %.0f%% of baseline after %s idle (idle_release=%s): "+
				"node1 baseline=%.0f peak=%.0f final=%.0f limit=%.0f heap=%.0f; "+
				"node2 baseline=%.0f peak=%.0f final=%.0f limit=%.0f heap=%.0f\ntrajectory:\n%s",
				(mfRSSFactor-1)*100, mfPollTimeout, mfReleaseInterval,
				baseline1.rss, peak1.rss, last1.rss, limit1, last1.heapInUse,
				baseline2.rss, peak2.rss, last2.rss, limit2, last2.heapInUse,
				strings.Join(trail, "\n"))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

type mfMetrics struct {
	rss             float64
	heapInUse       float64
	buffersInFlight float64
}

func mfScrapeMetrics(t *testing.T, h *Harness, node string) mfMetrics {
	t.Helper()

	stdout, stderr, err := h.Exec(node, []string{"curl", "-s", "http://127.0.0.1:9090/metrics"})
	if err != nil {
		h.PrintLogs(node)
		t.Fatalf("failed to scrape /metrics on %s: %v\nStderr: %s", node, err, stderr)
	}
	if strings.TrimSpace(stdout) == "" {
		h.PrintLogs(node)
		t.Fatalf("empty /metrics response from %s", node)
	}

	samples := mfParseMetrics(t, node, stdout)
	required := []string{
		"nylon_process_rss_bytes",
		"nylon_process_heap_inuse_bytes",
		"nylon_message_buffers_in_flight",
		`nylon_message_buffer_drops_total{reason="inbound"}`,
		`nylon_message_buffer_drops_total{reason="tun"}`,
	}
	for _, name := range required {
		if _, ok := samples[name]; !ok {
			h.PrintLogs(node)
			t.Fatalf("/metrics on %s is missing sample %s", node, name)
		}
	}

	return mfMetrics{
		rss:             samples["nylon_process_rss_bytes"],
		heapInUse:       samples["nylon_process_heap_inuse_bytes"],
		buffersInFlight: samples["nylon_message_buffers_in_flight"],
	}
}

func mfWaitIdleRelease(t *testing.T, h *Harness, peak1, peak2 mfMetrics, interval, timeout time.Duration) (mfMetrics, mfMetrics) {
	t.Helper()

	// The daemon's idle-release ticker period is capped at one second, so wait a
	// full ticker period past the configured interval before trusting RSS to be
	// settled after the scheduled release. The baseline must also show a real
	// drop from the warm peak; otherwise a flat or broken release would set an
	// artificially high baseline and loosen the post-burst limit.
	const (
		mfReleaseTickerMargin = time.Second
		mfSettleFraction      = 0.01
		mfBaselineDropFactor  = 0.90
	)
	minWait := interval + mfReleaseTickerMargin
	start := time.Now()
	deadline := start.Add(timeout)
	prev1, prev2 := peak1, peak2
	stable1, stable2 := 0, 0
	got1, got2 := false, false
	ceiling1 := peak1.rss * mfBaselineDropFactor
	ceiling2 := peak2.rss * mfBaselineDropFactor
	var (
		baseline1 mfMetrics
		baseline2 mfMetrics
		last1     mfMetrics
		last2     mfMetrics
		trail     []string
	)
	settled := func(prev, cur float64) bool {
		diff := cur - prev
		if diff < 0 {
			diff = -diff
		}
		return diff <= prev*mfSettleFraction
	}
	for {
		last1 = mfScrapeMetrics(t, h, "node1")
		last2 = mfScrapeMetrics(t, h, "node2")
		elapsed := time.Since(start)
		trail = append(trail, fmt.Sprintf("t=%s node1 rss=%.0f heap=%.0f; node2 rss=%.0f heap=%.0f",
			elapsed.Round(100*time.Millisecond),
			last1.rss, last1.heapInUse, last2.rss, last2.heapInUse))
		if elapsed >= minWait {
			if last1.rss <= ceiling1 && settled(prev1.rss, last1.rss) {
				stable1++
			} else {
				stable1 = 0
			}
			if last2.rss <= ceiling2 && settled(prev2.rss, last2.rss) {
				stable2++
			} else {
				stable2 = 0
			}
			if !got1 && stable1 >= 2 {
				baseline1 = last1
				got1 = true
			}
			if !got2 && stable2 >= 2 {
				baseline2 = last2
				got2 = true
			}
		}
		if got1 && got2 {
			return baseline1, baseline2
		}
		prev1, prev2 = last1, last2
		if time.Now().After(deadline) {
			h.PrintLogs("node1")
			h.PrintLogs("node2")
			t.Fatalf("warm-up RSS did not settle at or below %.0f%% of peak after idle wait %s (idle_release=%s + ticker margin %s; peaks node1=%.0f node2=%.0f; ceilings node1=%.0f node2=%.0f; last node1 rss=%.0f heap=%.0f node2 rss=%.0f heap=%.0f)\ntrajectory:\n%s",
				mfBaselineDropFactor*100, elapsed.Round(100*time.Millisecond), interval, mfReleaseTickerMargin,
				peak1.rss, peak2.rss, ceiling1, ceiling2, last1.rss, last1.heapInUse, last2.rss, last2.heapInUse,
				strings.Join(trail, "\n"))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func mfParseMetrics(t *testing.T, node, body string) map[string]float64 {
	t.Helper()

	samples := make(map[string]float64)
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			t.Fatalf("malformed /metrics line from %s: %q", node, line)
		}
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			t.Fatalf("invalid metric value from %s on %q: %v", node, line, err)
		}
		samples[fields[0]] = value
	}
	return samples
}
