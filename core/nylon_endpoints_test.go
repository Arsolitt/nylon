package core

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

func TestProbeBufTTL(t *testing.T) {
	t.Run("fire-and-forget keeps the default reap", func(t *testing.T) {
		if got := probeBufTTL(0); got != ttlcache.DefaultTTL {
			t.Fatalf("probeBufTTL(0) = %v, want %v", got, ttlcache.DefaultTTL)
		}
	})
	t.Run("buffer outlives the probe timer", func(t *testing.T) {
		for _, tc := range []struct {
			timeout time.Duration
			want    time.Duration
		}{
			{3 * time.Second, 4 * time.Second},
			{10 * time.Second, 11 * time.Second},
		} {
			if got := probeBufTTL(tc.timeout); got != tc.want {
				t.Fatalf("probeBufTTL(%v) = %v, want %v", tc.timeout, got, tc.want)
			}
		}
	})
}

func TestProbeDeadlinePongRaceRecordsOneOutcome(t *testing.T) {
	tunables := state.DefaultRouterTunables()
	newNylon := func() *Nylon {
		n := &Nylon{
			RouterTunables:  tunables,
			DispatchChannel: make(chan func() error, 4),
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		n.PingBuf = ttlcache.New[uint64, EpPing](ttlcache.WithDisableTouchOnHit[uint64, EpPing]())
		return n
	}

	t.Run("pong wins", func(t *testing.T) {
		n := newNylon()
		ep := state.NewEndpoint("127.0.0.1:1", false, nil, &tunables)
		const token = 1
		n.PingBuf.Set(token, EpPing{TimeSent: time.Now()}, ttlcache.DefaultTTL)

		completed := 0
		complete := func(protocol.EndpointProbeStatus, time.Duration) { completed++ }

		// The pong consumes the token before the deadline fires.
		if _, ok := n.PingBuf.GetAndDelete(token); !ok {
			t.Fatal("pong expected to consume the pending token")
		}
		finishProbeTimeout(n, token, ep, complete)

		if completed != 0 {
			t.Fatalf("deadline completed %d times after the pong won, want 0", completed)
		}
		if got := len(n.DispatchChannel); got != 0 {
			t.Fatalf("deadline queued %d failure records after the pong won, want 0", got)
		}
		if got := ep.ProbeTimeouts(); got != 0 {
			t.Fatalf("probe timeouts = %d after the pong won, want 0", got)
		}
	})

	t.Run("deadline wins", func(t *testing.T) {
		n := newNylon()
		ep := state.NewEndpoint("127.0.0.1:1", false, nil, &tunables)
		const token = 2
		n.PingBuf.Set(token, EpPing{TimeSent: time.Now()}, ttlcache.DefaultTTL)

		var statuses []protocol.EndpointProbeStatus
		complete := func(status protocol.EndpointProbeStatus, _ time.Duration) {
			statuses = append(statuses, status)
		}
		finishProbeTimeout(n, token, ep, complete)

		if len(statuses) != 1 || statuses[0] != protocol.EndpointProbeStatus_ENDPOINT_PROBE_TIMEOUT {
			t.Fatalf("completed statuses = %v, want one timeout", statuses)
		}
		if got := len(n.DispatchChannel); got != 1 {
			t.Fatalf("deadline queued %d failure records, want 1", got)
		}

		// The late pong finds no token, and a repeated deadline records nothing.
		if _, ok := n.PingBuf.GetAndDelete(token); ok {
			t.Fatal("token still pending after the deadline consumed it")
		}
		finishProbeTimeout(n, token, ep, complete)
		if len(statuses) != 1 {
			t.Fatalf("completed statuses = %v, want exactly one", statuses)
		}

		if err := (<-n.DispatchChannel)(); err != nil {
			t.Fatalf("recording probe failure: %v", err)
		}
		if got := ep.ProbeTimeouts(); got != 1 {
			t.Fatalf("probe timeouts = %d, want 1", got)
		}
	})
}
