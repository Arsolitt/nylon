package core

import (
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/encodeous/nylon/log"
)

// traceQueueSize bounds each subscriber's event backlog. It is large enough
// that a healthy trace client absorbs routine bursts and small enough that a
// stalled client cannot grow the queue without bound.
const traceQueueSize = 1024

// NylonTrace fans trace events out to IPC subscribers. Submit never blocks on
// a subscriber: each one owns a bounded queue drained by its own goroutine, and
// a full queue drops the event instead of stalling the caller. Callers include
// the WireGuard dataplane goroutines, so blocking here stalls forwarding.
type NylonTrace struct {
	mu      sync.RWMutex
	closed  bool
	subs    map[chan<- interface{}]*traceSubscriber
	dropped atomic.Uint64
	log     *slog.Logger
}

// traceSubscriber forwards queued events to the channel registered by the IPC
// handler. Its goroutine exits when done is closed, even while blocked on a
// send to a client that stopped reading.
type traceSubscriber struct {
	queue chan interface{}
	done  chan struct{}
	wg    sync.WaitGroup
}

func (n *NylonTrace) Init(core *Nylon) error {
	n.mu.Lock()
	n.closed = false
	n.subs = make(map[chan<- interface{}]*traceSubscriber)
	n.dropped.Store(0)
	if core != nil && core.Log != nil {
		n.log = core.Log.With("module", log.ScopeIPC)
	} else {
		n.log = nil
	}
	n.mu.Unlock()
	return nil
}

func (n *NylonTrace) Cleanup() error {
	return n.Close()
}

// Submit delivers msg to every subscriber without blocking. Events submitted
// after Close are discarded.
func (n *NylonTrace) Submit(msg interface{}) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.closed {
		return
	}
	for _, sub := range n.subs {
		select {
		case sub.queue <- msg:
		default:
			total := n.dropped.Add(1)
			if n.log != nil {
				n.log.Debug("trace event dropped: subscriber queue full", "dropped", total)
			}
		}
	}
}

// Register attaches ch to the broadcast. It is a no-op once the trace has been
// closed, which keeps late IPC connections safe during shutdown.
func (n *NylonTrace) Register(ch chan<- interface{}) {
	_ = n.register(ch)
}

// register attaches ch and reports whether the trace was still open. It is
// used by the handler so a connection accepted during shutdown can return
// instead of waiting for events that will never arrive.
func (n *NylonTrace) register(ch chan<- interface{}) bool {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return false
	}
	if n.subs == nil {
		n.subs = make(map[chan<- interface{}]*traceSubscriber)
	}
	if _, exists := n.subs[ch]; exists {
		n.mu.Unlock()
		return true
	}
	sub := &traceSubscriber{
		queue: make(chan interface{}, traceQueueSize),
		done:  make(chan struct{}),
	}
	sub.wg.Add(1)
	n.subs[ch] = sub
	n.mu.Unlock()

	go sub.forward(ch)
	return true
}

// Unregister detaches ch and waits for its forwarding goroutine to exit. It is
// safe to call before or after Close and for channels that were never
// registered. The subscriber channel itself is never closed here: the handler
// owns it and may still be draining it.
func (n *NylonTrace) Unregister(ch chan<- interface{}) {
	n.mu.Lock()
	sub, ok := n.subs[ch]
	if ok {
		delete(n.subs, ch)
	}
	n.mu.Unlock()
	if ok {
		sub.stop()
	}
}

// Close stops all subscribers and is idempotent. Register and Unregister
// remain safe after it returns.
func (n *NylonTrace) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	subs := n.subs
	n.subs = nil
	n.mu.Unlock()

	for _, sub := range subs {
		sub.stop()
	}
	return nil
}

// DroppedEvents reports how many events were discarded because a subscriber
// could not keep up.
func (n *NylonTrace) DroppedEvents() uint64 {
	return n.dropped.Load()
}

func (s *traceSubscriber) forward(ch chan<- interface{}) {
	defer s.wg.Done()
	for {
		select {
		case <-s.done:
			return
		case msg := <-s.queue:
			select {
			case ch <- msg:
			case <-s.done:
				return
			}
		}
	}
}

func (s *traceSubscriber) stop() {
	close(s.done)
	s.wg.Wait()
}
