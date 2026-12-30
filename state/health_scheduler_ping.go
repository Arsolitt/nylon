package state

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/digineo/go-ping"
)

type pingHealthProbe struct {
	addr     netip.Addr
	bindIf   string
	attempts int
}

func (pingHealthProbe) close() {}

func (p pingHealthProbe) check(ctx context.Context) (uint32, string) {
	bind4, bind6 := "0.0.0.0", ""
	if p.addr.Is6() {
		bind4, bind6 = "", "::"
	}
	if p.bindIf != "" {
		addr, err := GetIfIP(p.bindIf, p.addr.Is6())
		if err != nil {
			return INF, "ping_bind"
		}
		if p.addr.Is6() {
			bind6 = addr
		} else {
			bind4 = addr
		}
	}
	pinger, err := ping.New(bind4, bind6)
	if err != nil {
		return INF, "ping_socket"
	}
	// PingContext cancels the reply wait, but a blocked socket write also
	// needs Close. Join the receiver before returning the admission slot.
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		pinger.Close()
		close(closed)
	})
	defer func() {
		if stop() {
			pinger.Close()
		} else {
			<-closed
		}
	}()
	dst := &net.IPAddr{IP: p.addr.AsSlice(), Zone: p.addr.Zone()}
	return pingAttempts(ctx, dst, p.attempts, pinger.PingContext)
}

func pingAttempts(ctx context.Context, dst *net.IPAddr, attempts int, send func(context.Context, *net.IPAddr) (time.Duration, error)) (uint32, string) {
	deadline, _ := ctx.Deadline()
	for left := attempts; left > 0 && ctx.Err() == nil; left-- {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		attempt, cancel := context.WithTimeout(ctx, remaining/time.Duration(left))
		rtt, err := send(attempt, dst)
		cancel()
		if err == nil {
			return DurationToMetric(rtt), ""
		}
	}
	return INF, "ping_failed"
}
