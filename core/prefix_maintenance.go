package core

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/encodeous/nylon/state"
)

// Identity distinguishes a repeated request from a resume followed by another
// withdrawal. Keep this nonzero-sized so two live tokens cannot alias.
type withdrawal struct{ prefix netip.Prefix }

func (n *Nylon) changeMaintenance(p netip.Prefix, withdraw bool) (*withdrawal, error) {
	r := &n.health
	if r.draining {
		return nil, errors.New("nylon shutting down")
	}
	current := r.withdrawn[p]
	if current == nil && n.prefixHealth[p] == nil {
		return nil, errors.New("prefix is not a local advertisement")
	}
	if withdraw == (current != nil) {
		return current, nil
	}
	if withdraw {
		current = &withdrawal{prefix: p}
		r.withdrawn[p] = current
	} else {
		delete(r.withdrawn, p)
		current = nil
	}
	n.Log.Info("prefix maintenance changed", "event", "prefix_maintenance", "prefix", p.String(), "withdrawn", withdraw)
	n.applyHealthChanges()
	return current, nil
}

// Submitted means accepted by the local send path, NOT acknowledged by any
// peer. It deliberately says nothing about a remote FIB or active TCP flows.
func (n *Nylon) withdrawalSubmitted(p netip.Prefix) bool {
	if h := n.prefixHealth[p]; h != nil && h.metric != state.INF {
		return false
	}
	if n.prefixPending(p) {
		return false
	}
	if n.health.managed[p] {
		present, reason := n.health.addresses.Status(p)
		if present || reason != "" {
			return false
		}
	}
	return true
}

func (n *Nylon) setMaintenance(ctx context.Context, p netip.Prefix, withdraw, wait bool) error {
	if !p.IsValid() || p != p.Masked() {
		return errors.New("expected a masked prefix")
	}
	type outcome struct {
		token *withdrawal
		err   error
	}
	result, err := dispatchResult(n, ctx, func() outcome {
		if ctx.Err() != nil {
			return outcome{err: ctx.Err()}
		}
		token, e := n.changeMaintenance(p, withdraw)
		return outcome{token: token, err: e}
	})
	if err != nil {
		return err
	}
	if result.err != nil || !withdraw || !wait {
		return result.err
	}
	return n.waitForWithdrawal(ctx, func() (bool, error) {
		if n.health.withdrawn[p] != result.token {
			return false, errors.New("withdrawal superseded")
		}
		return n.withdrawalSubmitted(p), nil
	})
}

// Run the wait on the IPC (or signal) goroutine. Dispatch must stay free to
// finish address reconciliation, route updates and buffer-budget retries.
func (n *Nylon) waitForWithdrawal(ctx context.Context, check func() (bool, error)) error {
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		type status struct {
			done bool
			err  error
		}
		res, err := dispatchResult(n, ctx, func() status {
			done, e := check()
			return status{done, e}
		})
		if err != nil {
			return err
		}
		if res.done || res.err != nil {
			return res.err
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return ctx.Err()
		case <-n.Context.Done():
			return n.Context.Err()
		}
	}
}

// SIGTERM is a last opportunity for checked services to retract. Planned
// maintenance should use explicit withdraw before stopping the service.
func (n *Nylon) drainHealthBeforeStop() {
	ctx, cancel := context.WithTimeout(n.Context, time.Second)
	defer cancel()
	prefixes, err := dispatchResult(n, ctx, func() []netip.Prefix {
		n.health.draining = true
		var prefixes []netip.Prefix
		for p, h := range n.prefixHealth {
			if h.kind != "static" {
				prefixes = append(prefixes, p)
			}
		}
		if len(prefixes) > 0 {
			n.applyHealthChanges()
		}
		return prefixes
	})
	if err == nil && len(prefixes) > 0 {
		err = n.waitForWithdrawal(ctx, func() (bool, error) {
			for _, p := range prefixes {
				if !n.withdrawalSubmitted(p) {
					return false, nil
				}
			}
			return true, nil
		})
	}
	if err != nil && n.Context.Err() == nil {
		n.Log.Warn("local service drain incomplete at shutdown")
	}
}
