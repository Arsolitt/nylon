package device

import (
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

// failingBind keeps the inner bind's receive path and fails every send,
// standing in for an underlay that rejects the batch.
type failingBind struct {
	conn.Bind
	err error
}

func (b *failingBind) Send(bufs [][]byte, ep conn.Endpoint) error { return b.err }

func waitSendErrors(t *testing.T, dev *Device, want SendErrors) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := dev.SendErrors()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("send errors did not reach %+v: got %+v", want, got)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestSendErrorsCounted drops one data packet per reason and checks that only
// the matching counter moves.
func TestSendErrorsCounted(t *testing.T) {
	goroutineLeakCheck(t)
	cases := []struct {
		name string
		err  error
		want SendErrors
	}{
		{"message too long", syscall.EMSGSIZE, SendErrors{MessageTooLong: 1}},
		{"unreachable", syscall.ENETUNREACH, SendErrors{Unreachable: 1}},
		{"other", errors.New("send failed"), SendErrors{Other: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pair := genTestPair(t, false)
			pair.Send(t, Ping, nil)

			dev := pair[1].dev
			dev.net.Lock()
			dev.net.bind = &failingBind{Bind: dev.net.bind, err: tc.err}
			dev.net.Unlock()

			pair[1].tun.Outbound <- tuntest.Ping(pair[0].ip, pair[1].ip)
			waitSendErrors(t, dev, tc.want)
		})
	}
}
