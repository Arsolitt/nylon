package core

import (
	"sync"
	"testing"
	"time"
)

func newTestTrace(t *testing.T) *NylonTrace {
	t.Helper()
	tr := &NylonTrace{}
	if err := tr.Init(nil); err != nil {
		t.Fatalf("init trace: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

func TestNylonTraceSlowSubscriberDoesNotBlock(t *testing.T) {
	tr := newTestTrace(t)
	slow := make(chan interface{}) // registered but never read
	tr.Register(slow)

	const total = 4 * traceQueueSize
	submitted := make(chan struct{})
	go func() {
		defer close(submitted)
		for i := range total {
			tr.Submit(i)
		}
	}()

	select {
	case <-submitted:
	case <-time.After(10 * time.Second):
		t.Fatal("Submit blocked on a subscriber that never reads")
	}

	accepted := total - int(tr.DroppedEvents())
	if accepted < traceQueueSize || accepted > traceQueueSize+1 {
		t.Fatalf("accepted %d events, want a bounded backlog of about %d", accepted, traceQueueSize)
	}
}

func TestNylonTraceDeliversToFastSubscriber(t *testing.T) {
	tr := newTestTrace(t)
	fast := make(chan interface{}, traceQueueSize)
	tr.Register(fast)

	const total = traceQueueSize / 2
	for i := range total {
		tr.Submit(i)
	}

	for i := range total {
		select {
		case got := <-fast:
			if got != i {
				t.Fatalf("event %d delivered as %v", i, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	if dropped := tr.DroppedEvents(); dropped != 0 {
		t.Fatalf("fast subscriber lost %d events", dropped)
	}
}

func TestNylonTraceCloseRacingRegistration(t *testing.T) {
	tr := newTestTrace(t)

	blocked := make(chan interface{}) // forces a forwarder to block on send
	tr.Register(blocked)
	tr.Submit("blocked")

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := range 100 {
				ch := make(chan interface{}, 1)
				tr.Register(ch)
				tr.Submit(j)
				tr.Unregister(ch)
			}
		}()
	}
	close(start)
	time.Sleep(time.Millisecond)

	if err := tr.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("second close must be a no-op: %v", err)
	}

	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("registration goroutines did not finish after Close")
	}

	late := make(chan interface{}, 1)
	tr.Register(late)
	tr.Submit("late")
	select {
	case ev := <-late:
		t.Fatalf("received %v after Close", ev)
	default:
	}
}
