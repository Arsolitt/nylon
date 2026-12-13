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
	eps := slices.Clone(neigh.Eps)
	slices.SortFunc(eps, func(a, b state.Endpoint) int {
		an, bn := a.AsNylonEndpoint(), b.AsNylonEndpoint()
		return cmp.Or(cmp.Compare(an.Address, bn.Address), cmp.Compare(an.LocalPort, bn.LocalPort))
	})
	probes := make([]Future[*protocol.EndpointProbeResult], 0, len(eps))
	for _, ep := range eps {
		result, _ := n.sendEndpointProbe(neigh.Id, ep.AsNylonEndpoint(), timeout)
		probes = append(probes, result)
	}
	return probes, nil
}

func (n *Nylon) Probe(node state.NodeId, ep *state.NylonEndpoint) error {
	_, err := n.sendEndpointProbe(node, ep, 0)
	return err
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
			ap, err := n.EndpointResolver.Get(dep.Address)
			if err == nil && ap == wgEndpoint.DstIPPort() && dep.LocalPort == wgEndpoint.LocalPort() {
				// we have a link

				// refresh wireguard ep
				dep.WgEndpoint = wgEndpoint

				wasInactive := !dep.IsActive()
				dep.Renew()
				if wasInactive {
					ComputeRoutes(n.RouterState, n)
					n.UpdateNeighbour(node)
				}

				if n.DBG_log_probe {
					n.Log.Debug("probe from", "addr", ap.String())
				}
				return
			}
		}
	}
	// create the missing links of this address: one per listen port, plus the
	// arriving port when it is not one of ours
	address := wgEndpoint.DstIPPort().String()
	for _, neigh := range n.RouterState.Neighbours {
		if neigh.Id != node {
			continue
		}
		arrivingPort := wgEndpoint.LocalPort()
		ports := n.Port.LinkPorts()
		if !slices.Contains(ports, arrivingPort) {
			ports = append(ports, arrivingPort)
		}
		for _, port := range ports {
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
		for _, dep := range neigh.Eps {
			dpLink := dep.AsNylonEndpoint()
			ap, err := n.EndpointResolver.Get(dpLink.Address)
			if err == nil && ap == ep.DstIPPort() && dpLink.LocalPort == ep.LocalPort() && neigh.Id == node {
				// we have a link
				if n.DBG_log_probe {
					n.Log.Debug("probe back", "peer", node, "ping", latency)
				}
				dpLink.Renew()
				dpLink.UpdatePing(latency)
				if nep := dpLink.AsNylonEndpoint(); nep != nil {
					nep.RecordProbe(true)
				}

				// update wireguard endpoint
				dpLink.WgEndpoint = ep

				ComputeRoutes(n.RouterState, n)
				return
			}
		}
	}
	n.Log.Warn("probe came back and couldn't find link", "from", ep.DstToString(), "node", node)
}

func (n *Nylon) probeLinks(active bool) error {
	// probe links
	for _, neigh := range n.RouterState.Neighbours {
		for _, ep := range neigh.Eps {
			if ep.IsActive() == active {
				_, err := n.sendEndpointProbe(neigh.Id, ep.AsNylonEndpoint(), n.ProbeTimeout)
				if err != nil {
					n.Log.Debug("probe failed", "error", err)
				}
			}
		}
	}
	return nil
}

func (n *Nylon) probeNew() error {
	// probe for new dp links
	for _, peer := range n.GetPeers(n.Id) {
		if !n.IsRouter(peer) {
			continue
		}
		neigh := n.RouterState.GetNeighbour(peer)
		if neigh == nil {
			continue
		}
		cfg := n.GetRouter(peer)
		endpoints, err := state.ExpandEndpoints(cfg.Endpoints)
		if err != nil {
			n.Log.Debug("failed to expand endpoints", "peer", peer, "error", err)
			continue
		}
		for _, address := range endpoints {
			idx := slices.IndexFunc(neigh.Eps, func(link state.Endpoint) bool {
				nep := link.AsNylonEndpoint()
				return !link.IsRemote() && nep.Address == address && nep.LocalPort == 0
			})
			if idx == -1 {
				// add the link to the neighbour
				dpl := state.NewEndpoint(address, false, nil, &n.RouterTunables)
				neigh.Eps = append(neigh.Eps, dpl)
				idx = len(neigh.Eps) - 1
			}
			dpl := neigh.Eps[idx].AsNylonEndpoint()
			if _, err := n.EndpointResolver.Get(dpl.Address); err != nil {
				continue
			}
			if err := n.Probe(peer, dpl); err != nil {
				n.Log.Debug("discovery probe failed", "peer", peer, "address", dpl.Address, "error", err)
			}
		}
	}
	return nil
}
