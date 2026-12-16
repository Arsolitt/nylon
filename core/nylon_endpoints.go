package core

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/jellydator/ttlcache/v3"
)

type EpPing struct {
	TimeSent time.Time
	Peer     state.NodeId
	Complete func(protocol.EndpointProbeStatus, time.Duration)
}

func (n *Nylon) sendEndpointProbes(peer state.NodeId, timeout time.Duration) ([]Future[*protocol.EndpointProbeResult], error) {
	neigh := n.RouterState.GetNeighbour(peer)
	if neigh == nil {
		return nil, fmt.Errorf("peer %q is not a neighbour", peer)
	}
	now := time.Now()
	if n.LinkPlanner != nil {
		now = n.LinkPlanner.Now()
	}
	eps := slices.Clone(neigh.Eps)
	slices.SortFunc(eps, func(a, b state.Endpoint) int {
		an, bn := a.AsNylonEndpoint(), b.AsNylonEndpoint()
		return cmp.Or(cmp.Compare(an.Address, bn.Address), cmp.Compare(an.LocalPort, bn.LocalPort))
	})
	probes := make([]Future[*protocol.EndpointProbeResult], 0, len(eps))
	for _, ep := range eps {
		nep := ep.AsNylonEndpoint()
		if nep.IsQuarantined() && nep.RetryAt().After(now) {
			continue
		}
		result, _ := n.sendEndpointProbe(neigh.Id, nep, timeout)
		probes = append(probes, result)
	}
	return probes, nil
}

// probeBufTTL keeps the leak-safety TTL of a probe token ahead of the
// probe timer: the AfterFunc deletes the token at exactly `timeout`, so the
// cache TTL only needs to outlive it. Fire-and-forget probes (timeout 0)
// keep the 5s default.
func probeBufTTL(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return ttlcache.DefaultTTL
	}
	return timeout + time.Second
}

// finishProbeTimeout records a probe deadline only if the probe token is
// still pending. A pong consumes the token with GetAndDelete; when the pong
// wins the race this deadline must not count a second outcome for that probe.
func finishProbeTimeout(n *Nylon, token uint64, ep *state.NylonEndpoint, complete func(protocol.EndpointProbeStatus, time.Duration)) {
	if _, ok := n.PingBuf.GetAndDelete(token); !ok {
		return
	}
	complete(protocol.EndpointProbeStatus_ENDPOINT_PROBE_TIMEOUT, 0)
	n.Dispatch(func() error { ep.RecordProbe(false); return nil })
}

func (n *Nylon) sendEndpointProbe(node state.NodeId, ep *state.NylonEndpoint, timeout time.Duration) (Future[*protocol.EndpointProbeResult], error) {
	address := ep.Address
	resolved := ""
	resultFuture, completeResult := NewFuture[*protocol.EndpointProbeResult]()
	completeEndpoint := func(status protocol.EndpointProbeStatus, latency time.Duration, err error) {
		result := &protocol.EndpointProbeResult{
			Address:   address,
			Status:    status,
			LatencyNs: int64(latency),
		}
		if resolved != "" {
			result.Resolved = new(resolved)
		}
		completeResult(result, err)
	}
	fail := func(status protocol.EndpointProbeStatus, err error) (Future[*protocol.EndpointProbeResult], error) {
		completeEndpoint(status, 0, err)
		return resultFuture, err
	}

	peer := n.Device.LookupPeer(device.NoisePublicKey(n.GetNode(node).PubKey))
	if peer == nil {
		return fail(protocol.EndpointProbeStatus_ENDPOINT_PROBE_SEND_ERROR, fmt.Errorf("wireguard peer %q is not configured", node))
	}
	nep, err := ep.GetWgEndpoint(n.Device, n.EndpointResolver)
	if err != nil {
		return fail(protocol.EndpointProbeStatus_ENDPOINT_PROBE_RESOLVE_ERROR, err)
	}
	resolved = nep.DstIPPort().String()
	token := rand.Uint64()
	sentAt := time.Now()
	ping := &protocol.Ny{
		Type: &protocol.Ny_ProbeOp{
			ProbeOp: &protocol.Ny_Probe{
				Token:         token,
				ResponseToken: nil,
			},
		},
	}
	var timeoutTimer *time.Timer
	if timeout > 0 {
		timeoutTimer = time.AfterFunc(timeout, func() {
			finishProbeTimeout(n, token, ep, func(status protocol.EndpointProbeStatus, latency time.Duration) {
				completeEndpoint(status, latency, nil)
			})
		})
	}

	n.PingBuf.Set(token, EpPing{
		TimeSent: sentAt,
		Peer:     node,
		Complete: func(status protocol.EndpointProbeStatus, latency time.Duration) {
			if timeoutTimer != nil {
				timeoutTimer.Stop()
			}
			completeEndpoint(status, latency, nil)
		},
	}, probeBufTTL(timeout))

	go func() {
		err := n.SendNylon(ping, nep, peer)
		if err != nil {
			if timeoutTimer != nil && timeoutTimer.Stop() {
				n.Dispatch(func() error { ep.RecordProbe(false); return nil })
			}
			n.PingBuf.Delete(token)
			completeEndpoint(protocol.EndpointProbeStatus_ENDPOINT_PROBE_SEND_ERROR, 0, err)
		}
	}()

	return resultFuture, nil
}

func handleProbe(n *Nylon, pkt *protocol.Ny_Probe, endpoint conn.Endpoint, peer *device.Peer, node state.NodeId) {
	if pkt.ResponseToken == nil {
		// ping
		// build pong response
		responseToken := pkt.Token
		res := &protocol.Ny_Probe{
			Token:         pkt.Token,
			ResponseToken: &responseToken,
		}

		// send pong
		err := n.SendNylon(&protocol.Ny{Type: &protocol.Ny_ProbeOp{ProbeOp: res}}, endpoint, peer)
		if err != nil {
			n.Log.Error("Failed to send nylon packet to node", "node", node, "error", err)
			return
		}

		n.Dispatch(func() error {
			handleProbePing(n, node, endpoint)
			return nil
		})
	} else {
		// pong
		n.Dispatch(func() error {
			handleProbePong(n, node, pkt.Token, endpoint)
			return nil
		})
	}
}

func handleProbePing(n *Nylon, node state.NodeId, wgEndpoint conn.Endpoint) {
	if node == n.Id {
		return
	}
	// check if link exists
	for _, neigh := range n.RouterState.Neighbours {
		if neigh.Id != node {
			continue
		}
		for _, dep := range neigh.Eps {
			dep := dep.AsNylonEndpoint()
			if dep.LocalPort != wgEndpoint.LocalPort() {
				continue
			}
			ap, err := n.EndpointResolver.Get(dep.Address)
			if err == nil && ap == wgEndpoint.DstIPPort() {
				// we have a link

				// refresh wireguard ep
				dep.WgEndpoint = wgEndpoint

				wasInactive := !dep.IsActive()
				dep.Renew()
				if wasInactive {
					ComputeRoutes(n.RouterState, n)
					n.UpdateNeighbour(node)
					n.syncEndpointsAfterRecovery()
				}

				if n.DBG_log_probe {
					n.Log.Debug("probe from", "addr", ap.String())
				}
				return
			}
		}
	}
	// create the missing links of this address: one per listen port, plus the
	// arriving port when it is not one of ours. The source of a probe is
	// decided by the wire, so the links a peer can grow this way are capped:
	// rotating or spoofed sources must not enlarge the candidate list without
	// bound.
	address := wgEndpoint.DstIPPort().String()
	for _, neigh := range n.RouterState.Neighbours {
		if neigh.Id != node {
			continue
		}
		if n.MaxLinkCandidates > 0 && len(neigh.Eps) >= n.MaxLinkCandidates {
			n.Log.Debug("Dropping probe from unknown address", "addr", address, "node", node, "reason", "link candidates full")
			return
		}
		arrivingPort := wgEndpoint.LocalPort()
		ports := n.Port.LinkPorts()
		if !slices.Contains(ports, arrivingPort) {
			ports = append(ports, arrivingPort)
		}
		// When the remaining slots cannot hold every link, try the arriving
		// port first: a warm probe must create its active link whenever one
		// slot is left.
		if n.MaxLinkCandidates > 0 && n.MaxLinkCandidates-len(neigh.Eps) < len(ports) {
			ordered := make([]uint16, 0, len(ports))
			ordered = append(ordered, arrivingPort)
			for _, port := range ports {
				if port != arrivingPort {
					ordered = append(ordered, port)
				}
			}
			ports = ordered
		}
		for _, port := range ports {
			if n.MaxLinkCandidates > 0 && len(neigh.Eps) >= n.MaxLinkCandidates {
				break
			}
			if slices.ContainsFunc(neigh.Eps, func(link state.Endpoint) bool {
				nep := link.AsNylonEndpoint()
				return nep.Address == address && nep.LocalPort == port
			}) {
				continue
			}
			newEp := state.NewEndpoint(address, true, nil, &n.RouterTunables)
			newEp.LocalPort = port
			if port == arrivingPort {
				newEp.WgEndpoint = wgEndpoint
				newEp.Renew()
			}
			neigh.Eps = append(neigh.Eps, newEp)
		}
		// push route update to improve convergence time
		ComputeRoutes(n.RouterState, n)
		n.UpdateNeighbour(node)
		n.syncEndpointsAfterRecovery()
		return
	}
}

func handleProbePong(n *Nylon, node state.NodeId, token uint64, ep conn.Endpoint) {
	linkHealth, ok := n.PingBuf.GetAndDelete(token)
	if !ok {
		return
	}
	health := linkHealth.Value()
	if health.Peer != "" && health.Peer != node {
		n.Log.Warn("probe came back from wrong peer", "expected", health.Peer, "actual", node)
		return
	}
	receivedAt := time.Now()
	latency := receivedAt.Sub(health.TimeSent)
	health.Complete(protocol.EndpointProbeStatus_ENDPOINT_PROBE_REPLIED, latency)

	// check if link exists
	for _, neigh := range n.RouterState.Neighbours {
		if neigh.Id != node {
			continue
		}
		for _, dep := range neigh.Eps {
			dpLink := dep.AsNylonEndpoint()
			if dpLink.LocalPort != ep.LocalPort() {
				continue
			}
			ap, err := n.EndpointResolver.Get(dpLink.Address)
			if err == nil && ap == ep.DstIPPort() {
				// we have a link
				if n.DBG_log_probe {
					n.Log.Debug("probe back", "peer", node, "ping", latency)
				}
				wasInactive := !dpLink.IsActive()
				oldBest := neigh.BestEndpoint()
				wasBest := oldBest != nil && oldBest.AsNylonEndpoint() == dpLink
				var oldBestMetric uint32
				if oldBest != nil {
					oldBestMetric = oldBest.Metric()
				}

				dpLink.Renew()
				dpLink.UpdatePing(latency)
				dpLink.RecordProbe(true)
				dpLink.WgEndpoint = ep

				newMetric := dpLink.Metric()
				recompute := wasInactive
				if !recompute {
					if wasBest {
						recompute = newMetric != oldBestMetric
					} else if oldBest != nil {
						recompute = newMetric < oldBestMetric
					}
				}
				if recompute {
					ComputeRoutes(n.RouterState, n)
					if wasInactive {
						n.syncEndpointsAfterRecovery()
					}
				}
				return
			}
		}
	}
	n.Log.Warn("probe came back and couldn't find link", "from", ep.DstToString(), "node", node)
}

// syncEndpointsAfterRecovery applies the peer lists once a link revives, so the
// hot set replaces any cold burst at once. A device failure leaves the previous
// list in place; the periodic tick retries it.
func (n *Nylon) syncEndpointsAfterRecovery() {
	if err := n.syncWireGuardEndpoints(); err != nil {
		n.Log.Debug("failed to sync endpoints after link recovery", "error", err)
	}
}

// probeTickDivisor splits ProbeDelay into the cadence of probeTick: quarantine
// and the peer endpoint lists move promptly, while the planner still probes a
// link at most once per ProbeDelay.
const probeTickDivisor = 8

// probeTick drives the probe schedule: quarantine the links that went silent,
// apply the resulting hot lists, then send the probes the planner considers
// due. Applying first matters because a probe only starts a handshake to an
// endpoint the peer already holds while it has no session.
func (n *Nylon) probeTick() error {
	if n.Device == nil || n.LinkPlanner == nil || n.RouterState == nil {
		return nil
	}
	now := n.LinkPlanner.Now()
	for _, neigh := range n.RouterState.Neighbours {
		n.LinkPlanner.QuarantineSilent(neigh, &n.RouterTunables, now)
	}
	// After the quarantine pass, so a link the pass has just quarantined is
	// released on the same tick. A released link counts as never heard, so the
	// next pass leaves it alone and DueProbes treats it as a cold candidate.
	n.unquarantineMovedLinks()
	if err := n.syncWireGuardEndpoints(); err != nil {
		return err
	}
	for _, neigh := range n.RouterState.Neighbours {
		due := n.LinkPlanner.DueProbes(neigh, &n.RouterTunables, now)
		if n.peerHotEmpty(neigh.Id) {
			// Only a fresh burst replaces the stored one: between burst windows
			// the candidates already applied stay the target of the handshakes.
			burst := make([]state.Endpoint, 0, len(due))
			for _, ep := range due {
				if nep := ep.AsNylonEndpoint(); nep != nil && !nep.IsQuarantined() {
					burst = append(burst, ep)
				}
			}
			if len(burst) > 0 && n.setColdBootstrap(neigh.Id, burst) {
				n.syncPeerEndpoints(neigh.Id, now)
			}
		}
		for _, ep := range due {
			if _, err := n.sendEndpointProbe(neigh.Id, ep.AsNylonEndpoint(), n.ProbeTimeout); err != nil {
				n.Log.Debug("probe failed", "error", err)
			}
		}
	}
	return nil
}

// unquarantineMovedLinks releases the quarantined links whose hostname now
// resolves to a different address. The backoff belongs to the address that
// went silent, so a moved link must be probed at once instead of waiting it
// out.
func (n *Nylon) unquarantineMovedLinks() {
	if n.EndpointResolver == nil {
		return
	}
	for _, neigh := range n.RouterState.Neighbours {
		for _, link := range neigh.Eps {
			nep := link.AsNylonEndpoint()
			if nep == nil || !nep.IsQuarantined() {
				continue
			}
			ap, err := n.EndpointResolver.Get(nep.Address)
			if err != nil {
				continue
			}
			nep.UnquarantineIfMoved(ap)
		}
	}
}

// setColdBootstrap records the cold candidates of a neighbour with no hot link
// and reports whether the burst changed. It is only called with a non-empty
// burst, for a peer whose endpoint cache entry already exists (probeTick checks
// peerHotEmpty and the burst length first). A quarantined link gets no traffic
// at all, so a burst without cold candidates leaves the list empty.
func (n *Nylon) setColdBootstrap(peer state.NodeId, burst []state.Endpoint) bool {
	entry := n.peerEndpoints[peer]
	if sameLinkSet(entry.cold, burst) {
		return false
	}
	entry.cold = burst
	return true
}

// peerHotEmpty reports whether the list last applied to a peer is a cold burst
// rather than the hot set, which makes probeTick its source of candidates.
func (n *Nylon) peerHotEmpty(peer state.NodeId) bool {
	entry := n.peerEndpoints[peer]
	return entry != nil && entry.hotEmpty
}

// sameLinkSet reports whether two link lists hold the same links in any order.
func sameLinkSet(a, b []state.Endpoint) bool {
	if len(a) != len(b) {
		return false
	}
	for _, link := range a {
		key := link.AsNylonEndpoint().LinkKey()
		if !slices.ContainsFunc(b, func(candidate state.Endpoint) bool {
			return candidate.AsNylonEndpoint().LinkKey() == key
		}) {
			return false
		}
	}
	return true
}
