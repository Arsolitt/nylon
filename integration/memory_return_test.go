//go:build integration

package integration

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"go.uber.org/goleak"
)

func mbrReadRSS() (int64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || pages < 0 {
		return 0, false
	}
	return pages * int64(os.Getpagesize()), true
}

func mbrWaitError(t *testing.T, errs chan error) {
	t.Helper()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
}

func TestMemoryIdleRelease(t *testing.T) {
	defer goleak.VerifyNone(t)

	const (
		burstPayload = 1200
		burstWorkers = 4
		burstPeriod  = 15 * time.Millisecond
		markerByte   = 0xab
		burstByte    = 0xbb
	)

	interval := time.Second
	vh := &VirtualHarness{}
	a1 := "192.168.20.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.20.2:1234"
	vh.NewNode("b", "10.0.0.2/32")
	vh.Central.Graph = []string{
		"a, b",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	for i := range vh.Local {
		vh.Local[i].MemoryIdleRelease = &interval
	}

	errs := vh.Start()
	defer vh.Stop()

	vn := vh.Net
	marker := make(chan struct{}, 1)
	var burstActive atomic.Bool
	var burstReceived atomic.Uint64
	vn.SelfHandler = func(node state.NodeId, src, dst netip.Addr, data []byte) bool {
		if node != "b" || src.String() != "10.0.0.1" || dst.String() != "10.0.0.2" {
			return false
		}
		if len(data) > 0 && data[0] == markerByte {
			select {
			case marker <- struct{}{}:
			default:
			}
			return true
		}
		if burstActive.Load() {
			time.Sleep(100 * time.Millisecond)
		}
		burstReceived.Add(1)
		return true
	}

	stopMarker := make(chan struct{})
	var markerWG sync.WaitGroup
	markerWG.Add(1)
	go func() {
		defer markerWG.Done()
		for {
			select {
			case <-stopMarker:
				return
			default:
			}
			vn.Send("a", "10.0.0.1", "10.0.0.2", []byte{markerByte}, 64)
			select {
			case <-stopMarker:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	select {
	case <-marker:
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		close(stopMarker)
		markerWG.Wait()
		t.Fatal("timed out waiting for marker packet after convergence")
	}
	close(stopMarker)
	markerWG.Wait()
	mbrWaitError(t, errs)

	baseline, ok := mbrReadRSS()
	if !ok {
		t.Skip("mbr: /proc/self/statm unavailable; cannot measure RSS")
	}
	threshold := baseline * 5 / 4
	t.Logf("baseline RSS %d bytes, threshold %d bytes (interval %s)", baseline, threshold, interval)

	payload := make([]byte, burstPayload)
	payload[0] = burstByte
	stopBurst := make(chan struct{})
	var sendWG sync.WaitGroup
	for range burstWorkers {
		sendWG.Add(1)
		go func() {
			defer sendWG.Done()
			for {
				select {
				case <-stopBurst:
					return
				default:
				}
				vn.Send("a", "10.0.0.1", "10.0.0.2", payload, 64)
				select {
				case <-stopBurst:
					return
				case <-time.After(burstPeriod):
				}
			}
		}()
	}

	burstActive.Store(true)
	peak := baseline
	var trajectory []int64
	burstDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(burstDeadline) {
		mbrWaitError(t, errs)
		rss, ok := mbrReadRSS()
		if !ok {
			burstActive.Store(false)
			close(stopBurst)
			sendWG.Wait()
			t.Skip("mbr: /proc/self/statm unavailable; cannot measure RSS")
		}
		if rss > peak {
			peak = rss
		}
		trajectory = append(trajectory, rss)
		if peak > threshold {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	burstActive.Store(false)
	close(stopBurst)
	sendWG.Wait()
	mbrWaitError(t, errs)
	idleStart := time.Now()

	if peak <= threshold {
		t.Fatalf("burst did not raise RSS above threshold: baseline=%d peak=%d threshold=%d packets=%d trajectory=%v",
			baseline, peak, threshold, burstReceived.Load(), trajectory)
	}
	t.Logf("burst peak RSS %d bytes (baseline %d, threshold %d, packets=%d)",
		peak, baseline, threshold, burstReceived.Load())

	final := peak
	deadline := idleStart.Add(15 * time.Second)
	for {
		mbrWaitError(t, errs)
		rss, ok := mbrReadRSS()
		if !ok {
			t.Skip("mbr: /proc/self/statm unavailable; cannot measure RSS")
		}
		final = rss
		trajectory = append(trajectory, rss)
		if time.Since(idleStart) >= interval && rss <= threshold {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("RSS did not return to baseline after idle release: baseline=%d peak=%d final=%d threshold=%d interval=%s trajectory=%v",
				baseline, peak, final, threshold, interval, trajectory)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Logf("final RSS %d bytes (baseline %d, peak %d, threshold %d) after %s",
		final, baseline, peak, threshold, time.Since(idleStart))
}
