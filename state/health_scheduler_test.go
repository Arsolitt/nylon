package state

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type controlledHealthProbe struct {
	run     func(context.Context) (uint32, string)
	cleanup func()
}

func (p controlledHealthProbe) check(ctx context.Context) (uint32, string) { return p.run(ctx) }
func (p controlledHealthProbe) close() {
	if p.cleanup != nil {
		p.cleanup()
	}
}

func scheduleSpec(kind, name string) HealthSpec {
	initial, delay, timeout := time.Duration(0), time.Second, 10*time.Second
	fail, recoverAfter := 1, 1
	return HealthSpec{
		Profile: name,
		HealthProfile: HealthProfile{
			Type: kind, InitialDelay: &initial, Delay: &delay, Timeout: &timeout,
			FailureThreshold: &fail, SuccessThreshold: &recoverAfter,
		},
	}
}

func controlledScheduler(total, processes int, wake func()) *HealthScheduler {
	zero := 0.0
	return NewHealthScheduler(context.Background(), HealthLimits{
		MaxConcurrency: total, MaxExecConcurrency: processes, Jitter: &zero,
	}, nil, wake)
}

func TestHealthSchedulerThresholdsAndGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wakes atomic.Int64
		s := controlledScheduler(4, 1, func() { wakes.Add(1) })
		defer s.Wait()
		spec := scheduleSpec("tcp", "api")
		*spec.FailureThreshold, *spec.SuccessThreshold = 3, 2
		*spec.InitialDelay = time.Second
		steps := []struct {
			got                 uint32
			status              string
			want                uint32
			failures, successes uint64
			wakes               int
		}{
			{1, "initializing", INF, 0, 1, 0},
			{INF, "initializing", INF, 1, 0, 0},
			{0, "initializing", INF, 0, 1, 0},
			{0, "healthy", 0, 0, 2, 1},
			{7, "healthy", 7, 0, 3, 1},
			{INF, "healthy", 7, 1, 0, 1},
			{INF, "healthy", 7, 2, 0, 1},
			{8, "healthy", 8, 0, 1, 1},
			{INF, "healthy", 8, 1, 0, 1},
			{INF, "healthy", 8, 2, 0, 1},
			{INF, "unhealthy", INF, 3, 0, 2},
			{3, "unhealthy", INF, 0, 1, 2},
			{4, "healthy", 4, 0, 2, 3},
		}
		i := 0
		m := s.start(spec, controlledHealthProbe{run: func(context.Context) (uint32, string) {
			metric := steps[i].got
			i++
			if metric == INF {
				return INF, "refused"
			}
			return metric, ""
		}})
		defer m.Stop()
		synctest.Wait()
		if m.GetMetric() != INF || m.Snapshot().Checks != 0 {
			t.Fatal("advertised or ran before initial delay")
		}
		var last time.Time
		for index, step := range steps {
			time.Sleep(time.Second)
			synctest.Wait()
			if step.got != INF {
				last = time.Now()
			}
			h := m.Snapshot()
			if h.Status != step.status || m.GetMetric() != step.want || h.Failures != step.failures || h.Successes != step.successes || h.Transitions != uint64(step.wakes) || wakes.Load() != int64(step.wakes) || h.Checks != uint64(index+1) || !last.Equal(h.LastSuccess) {
				t.Fatalf("round %d: snapshot %+v, wakes %d; want %+v", index+1, h, wakes.Load(), step)
			}
		}
	})
}

func blockedHealthProbe(ctx context.Context) (uint32, string) {
	<-ctx.Done()
	return INF, "timeout"
}

func TestHealthSchedulerProtectsNamedNetworkCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := controlledScheduler(4, 1, nil)
		defer s.Wait()
		first := s.start(scheduleSpec("exec", "first"), controlledHealthProbe{run: blockedHealthProbe})
		defer first.Stop()
		synctest.Wait()
		second := s.start(scheduleSpec("exec", "second"), controlledHealthProbe{run: blockedHealthProbe})
		defer second.Stop()
		synctest.Wait()
		if got := s.Stats().InFlight; got != 1 {
			t.Fatalf("exec in flight = %d, want 1", got)
		}
		for range 10 {
			m := s.start(scheduleSpec("http", ""), controlledHealthProbe{run: blockedHealthProbe})
			defer m.Stop()
		}
		synctest.Wait()
		if got := s.Stats().InFlight; got != 3 {
			t.Fatalf("exec waiter consumed a slot or inline burst exhausted reserve: %d active", got)
		}
		api := s.start(scheduleSpec("http", "api"), controlledHealthProbe{run: blockedHealthProbe})
		defer api.Stop()
		synctest.Wait()
		if got := s.Stats().InFlight; got != 4 {
			t.Fatalf("named network probe not admitted: %d active", got)
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		stats := s.Stats()
		if h := second.Snapshot(); h.Status != "unhealthy" || h.Reason != "scheduler_timeout" || h.FailedChecks != 1 || stats.SchedulerTimeouts != 9 || len(stats.Durations) != 0 {
			t.Fatalf("admission failures counted as physical checks or not surfaced: %+v %+v", h, stats)
		}
	})
}

func TestHealthSchedulerOverloadWithdrawsAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := controlledScheduler(1, 1, nil)
		defer s.Wait()
		spec := scheduleSpec("tcp", "api")
		*spec.Timeout = 500 * time.Millisecond
		*spec.FailureThreshold = 2
		m := s.start(spec, controlledHealthProbe{run: func(context.Context) (uint32, string) { return 7, "" }})
		defer m.Stop()
		synctest.Wait()
		block := s.start(scheduleSpec("tcp", "other"), controlledHealthProbe{run: blockedHealthProbe})
		defer block.Stop()
		time.Sleep(1250 * time.Millisecond)
		synctest.Wait()
		if h := m.Snapshot(); h.Metric != 7 || h.Failures != 1 || h.Reason != "scheduler_timeout" {
			t.Fatalf("first queue expiration bypassed grace: %+v", h)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if h := m.Snapshot(); h.Metric != INF || h.Status != "unhealthy" || h.Failures != 2 {
			t.Fatalf("kept advertising during overload: %+v", h)
		}
		block.Stop()
		time.Sleep(750 * time.Millisecond)
		synctest.Wait()
		if h := m.Snapshot(); h.Metric != 7 || h.Failures != 0 || h.Reason != "" || h.Transitions != 3 {
			t.Fatalf("failed to recover after pressure subsided: %+v", h)
		}
	})
}

func TestHealthSchedulerLegacyTiming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := NewHealthScheduler(context.Background(), HealthLimits{}, nil, nil)
		spec := scheduleSpec("http", "")
		spec.Legacy = true
		*spec.InitialDelay = *spec.Delay
		start := time.Now()
		var starts []time.Duration
		m := s.start(spec, controlledHealthProbe{run: func(context.Context) (uint32, string) {
			starts = append(starts, time.Since(start))
			return 0, ""
		}})
		time.Sleep(3500 * time.Millisecond)
		m.Stop()
		s.Wait()
		if len(starts) != 3 || starts[0] != time.Second || starts[1] != 2*time.Second || starts[2] != 3*time.Second {
			t.Fatalf("legacy checks jittered or started early: %v", starts)
		}
	})
}

func TestHealthSchedulerJitterKeepsProbeBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offset := 0.1
		s := NewHealthScheduler(context.Background(), HealthLimits{Jitter: &offset}, nil, nil)
		spec := scheduleSpec("tcp", "api")
		start := time.Now()
		var starts, budgets []time.Duration
		m := s.start(spec, controlledHealthProbe{run: func(ctx context.Context) (uint32, string) {
			starts = append(starts, time.Since(start))
			deadline, _ := ctx.Deadline()
			budgets = append(budgets, time.Until(deadline))
			return 0, ""
		}})
		time.Sleep(3500 * time.Millisecond)
		m.Stop()
		s.Wait()
		if len(starts) != 4 || starts[0] > 100*time.Millisecond {
			t.Fatalf("unexpected start spread: %v", starts)
		}
		for i, budget := range budgets {
			if budget != *spec.Timeout {
				t.Fatalf("jitter changed timeout to %v", budget)
			}
			if i > 0 {
				delta := starts[i] - starts[i-1]
				if delta < 900*time.Millisecond || delta > 1100*time.Millisecond {
					t.Fatalf("interval outside jitter range: %v", delta)
				}
			}
		}
	})
}

func TestHealthSchedulerShutdownCancelsWaitingAndRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		zero := 0.0
		s := NewHealthScheduler(ctx, HealthLimits{MaxConcurrency: 1, Jitter: &zero}, nil, nil)
		var entered, cleaned atomic.Int32
		probe := controlledHealthProbe{
			run: func(ctx context.Context) (uint32, string) {
				entered.Add(1)
				return blockedHealthProbe(ctx)
			},
			cleanup: func() { cleaned.Add(1) },
		}
		first := s.start(scheduleSpec("tcp", "api"), probe)
		synctest.Wait()
		second := s.start(scheduleSpec("tcp", "other"), probe)
		idle := scheduleSpec("tcp", "idle")
		*idle.InitialDelay = time.Hour
		third := s.start(idle, probe)
		synctest.Wait()
		cancel()
		s.Wait()
		stats := s.Stats()
		if entered.Load() != 1 || cleaned.Load() != 3 || stats.InFlight != 0 || stats.SchedulerTimeouts != 0 {
			t.Fatalf("shutdown: %d entered, %d cleaned, %+v", entered.Load(), cleaned.Load(), stats)
		}
		for _, m := range []*scheduledHealth{first, second, third} {
			if h := m.Snapshot(); h.Checks != 0 || h.Status != "initializing" {
				t.Fatalf("shutdown counted as health result: %+v", h)
			}
		}
	})
}

func TestHealthSchedulerAdmissionOrderAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := controlledScheduler(1, 1, nil)
		defer s.Wait()
		block := s.start(scheduleSpec("http", "block"), controlledHealthProbe{run: blockedHealthProbe})
		defer block.Stop()
		synctest.Wait()
		var order []int
		var budgets []time.Duration
		for i := range 3 {
			m := s.start(scheduleSpec("tcp", fmt.Sprint(i)), controlledHealthProbe{run: func(ctx context.Context) (uint32, string) {
				deadline, _ := ctx.Deadline()
				order = append(order, i)
				budgets = append(budgets, time.Until(deadline))
				time.Sleep(10 * time.Millisecond)
				return 0, ""
			}})
			defer m.Stop()
			synctest.Wait()
		}
		time.Sleep(2 * time.Second)
		block.Stop()
		time.Sleep(30 * time.Millisecond)
		synctest.Wait()
		if len(order) != 3 {
			t.Fatalf("admitted %v", order)
		}
		for i, admitted := range order {
			if admitted != i || budgets[i] != 8*time.Second-time.Duration(i)*10*time.Millisecond {
				t.Fatalf("order %v; budgets %v", order, budgets)
			}
		}
		hist := s.Stats().Durations["tcp"]
		if hist.Count != 3 || hist.Sum != 0.03 || hist.Buckets[1] != 0 || hist.Buckets[2] != 3 || hist.Buckets[len(hist.Buckets)-1] != 3 {
			t.Fatalf("physical check durations include queue wait or are not cumulative: %+v", hist)
		}
	})
}

func TestHealthSchedulerReplacementWaitsForCleanup(t *testing.T) {
	for _, profile := range []string{"api", ""} {
		synctest.Test(t, func(t *testing.T) {
			s := controlledScheduler(8, 1, nil)
			spec := scheduleSpec("tcp", profile)
			spec.InlinePrefix = netip.MustParsePrefix("192.0.2.1/32")
			release := make(chan struct{})
			old := s.start(spec, controlledHealthProbe{
				run: func(ctx context.Context) (uint32, string) {
					<-ctx.Done()
					return 0, ""
				},
				cleanup: func() { <-release },
			})
			synctest.Wait()
			old.Stop()
			old.Stop()
			spec.Type = "http"
			replacement := controlledHealthProbe{run: func(context.Context) (uint32, string) { return 7, "" }}
			intermediate := s.start(spec, replacement)
			synctest.Wait()
			intermediate.Stop()
			current := s.start(spec, replacement)
			synctest.Wait()
			if old.GetMetric() != INF || current.GetMetric() != INF || intermediate.GetMetric() != INF {
				t.Fatal("canceled result published or generations overlapped")
			}
			close(release)
			synctest.Wait()
			current.Stop()
			s.Wait()
			if current.GetMetric() != 7 || s.Stats().InFlight != 0 || len(s.gates) != 0 {
				t.Fatal("replacement not admitted or shutdown leaked workers")
			}
		})
	}
}

func TestHealthSchedulerSkipsMissedTicksAndRejectsLateSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := controlledScheduler(4, 1, nil)
		spec := scheduleSpec("tcp", "slow")
		*spec.Timeout = 2 * time.Second
		defer s.Wait()
		var calls atomic.Int32
		m := s.start(spec, controlledHealthProbe{run: func(ctx context.Context) (uint32, string) {
			calls.Add(1)
			<-ctx.Done()
			time.Sleep(500 * time.Millisecond)
			return 1, ""
		}})
		defer m.Stop()
		time.Sleep(2900 * time.Millisecond)
		synctest.Wait()
		if h := m.Snapshot(); calls.Load() != 1 || h.Metric != INF || h.Reason != "timeout" || h.Duration != 2500*time.Millisecond {
			t.Fatalf("late result or catch-up burst: %d calls, %+v", calls.Load(), h)
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("missed next future tick")
		}
	})
}

func TestHealthSchedulerPingAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		calls := 0
		start := time.Now()
		metric, reason := pingAttempts(ctx, &net.IPAddr{}, 3, func(attempt context.Context, _ *net.IPAddr) (time.Duration, error) {
			calls++
			if calls == 3 {
				return 7 * time.Millisecond, nil
			}
			<-attempt.Done()
			return 0, attempt.Err()
		})
		if calls != 3 || metric != DurationToMetric(7*time.Millisecond) || reason != "" || time.Since(start) != 2*time.Second {
			t.Fatalf("unexpected ping attempts: %d metric %d reason %q", calls, metric, reason)
		}
		calls = 0
		_, reason = pingAttempts(ctx, &net.IPAddr{}, 3, func(attempt context.Context, _ *net.IPAddr) (time.Duration, error) {
			calls++
			cancel()
			<-attempt.Done()
			return 0, attempt.Err()
		})
		if calls != 1 || reason == "" {
			t.Fatalf("continued after cancellation: %d, %q", calls, reason)
		}
	})
}

func BenchmarkHealthSchedulerFailureBurst(b *testing.B) {
	for _, count := range []int{100, 1000, 4000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			b.ReportAllocs()
			spec := scheduleSpec("tcp", "")
			*spec.Delay = time.Hour
			var peak atomic.Int64
			var active atomic.Int64
			probe := controlledHealthProbe{run: func(context.Context) (uint32, string) {
				n := active.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				runtime.Gosched()
				active.Add(-1)
				return INF, "refused"
			}}
			var workers int
			for b.Loop() {
				baseline := runtime.NumGoroutine()
				var changed sync.WaitGroup
				changed.Add(count)
				s := controlledScheduler(128, 8, changed.Done)
				monitors := make([]*scheduledHealth, count)
				for i := range monitors {
					spec.InlinePrefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)
					monitors[i] = s.start(spec, probe)
				}
				changed.Wait()
				workers = max(workers, runtime.NumGoroutine()-baseline)
				for _, m := range monitors {
					m.Stop()
				}
				s.Wait()
			}
			b.ReportMetric(float64(peak.Load()), "peak-checks")
			b.ReportMetric(float64(workers), "worker-goroutines")
		})
	}
}
