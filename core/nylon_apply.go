package core

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"

	"github.com/encodeous/nylon/state"
)

type ApplyResult string

const (
	ApplyNoop            ApplyResult = "noop"
	ApplyApplied         ApplyResult = "applied"
	ApplyRejected        ApplyResult = "rejected"
	ApplyRestartRequired ApplyResult = "restart_required"
)

func (n *Nylon) ApplyCentralConfig(cfg *state.CentralCfg) (ApplyResult, error) {
	candidate, err := normalizeCentralConfig(cfg)
	if err != nil {
		return ApplyRejected, err
	}
	if err := state.LinkCandidateValidator(candidate, &n.LocalCfg); err != nil {
		return ApplyRejected, err
	}
	if !candidate.IsRouter(n.Id) {
		return ApplyRestartRequired, errors.New("local node is not a router in the new central config")
	}
	if err := state.ValidateManagedAddressConflicts(candidate, &n.LocalCfg); err != nil {
		return ApplyRejected, err
	}
	var pristine *state.CentralCfg
	if n.DynamicPrefixesDir != "" {
		pristine = copyLocalPrefixes(candidate, n.Id)
		n.injectDynamicPrefixes(candidate)
	}
	if reflect.DeepEqual(&n.CentralCfg, candidate) {
		n.centralCfgPristine = pristine
		// A previous apply may have committed the desired config while external
		// reconciliation was incomplete. Make an explicit retry useful even
		// before the periodic reconciler runs again.
		return ApplyNoop, n.SyncApplicationState()
	}
	if err := n.reconcileRouterState(candidate); err != nil {
		return ApplyRejected, err
	}
	n.centralCfgPristine = pristine
	n.CentralCfg = *candidate
	n.reconcileAdvertisedPrefixes(candidate)

	// From here on the candidate is the accepted desired state. Failures while
	// converging WireGuard or OS state are retryable and must not describe the
	// already-committed config as rejected.
	return ApplyApplied, n.SyncApplicationState()
}

func (n *Nylon) SyncApplicationState() error {
	if n.Device == nil {
		return nil
	}
	if err := n.SyncWireGuard(); err != nil {
		// A failed peer sync must not keep a withdrawn service in the FIB.
		n.commitHealthChanges()
		return err
	}
	ComputeRoutes(n.RouterState, n)
	n.finishHealthChanges()
	// OS-level work is handed to the applier goroutine: this function runs on
	// the dispatch loop, which must never fork/exec `ip`.
	n.requestSystemApply()
	return nil
}

// Dynamic updates only replace the local router's prefix slice. All other
// configuration is immutable and shared with the last accepted central file.
func copyLocalPrefixes(cfg *state.CentralCfg, id state.NodeId) *state.CentralCfg {
	next := *cfg
	next.Routers = slices.Clone(cfg.Routers)
	if node := next.TryGetNode(id); node != nil {
		node.Prefixes = slices.Clone(node.Prefixes)
	}
	return &next
}

func (n *Nylon) applyDynamicPrefixes(entries []state.PrefixHealthWrapper) {
	if n.centralCfgPristine == nil || reflect.DeepEqual(n.dynamicPrefixes, entries) {
		return
	}
	n.dynamicPrefixes = entries
	next := copyLocalPrefixes(n.centralCfgPristine, n.Id)
	n.injectDynamicPrefixes(next)
	if reflect.DeepEqual(n.GetNode(n.Id).Prefixes, next.GetNode(n.Id).Prefixes) {
		return
	}
	n.CentralCfg = *next
	n.reconcileAdvertisedPrefixes(next)
	n.commitHealthChanges()
}

func normalizeCentralConfig(cfg *state.CentralCfg) (*state.CentralCfg, error) {
	normalized, err := cfg.Clone()
	if err != nil {
		return nil, err
	}
	state.ExpandCentralConfig(normalized)
	if err := state.CentralConfigValidator(normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}

func (n *Nylon) reconcileRouterState(next *state.CentralCfg) error {
	desired := make(map[state.NodeId]state.RouterCfg)
	for _, peer := range next.GetPeers(n.Id) {
		if !next.IsRouter(peer) {
			continue
		}
		desired[peer] = next.GetRouter(peer)
	}

	neighs := make([]*state.Neighbour, 0, len(desired))
	for _, neigh := range n.RouterState.Neighbours {
		cfg, ok := desired[neigh.Id]
		if !ok {
			// remove old neighbours
			delete(n.router.IO, neigh.Id)
			n.forgetPeerEndpoints(neigh.Id, neigh)
			continue
		}
		// configure existing neighbours
		if err := reconcileConfiguredEndpoints(neigh, cfg.Endpoints, n.Port, &n.RouterTunables); err != nil {
			return err
		}
		neighs = append(neighs, neigh)
		delete(desired, neigh.Id)
	}

	// create new neighbours
	ids := make([]state.NodeId, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		cfg := desired[id]
		stNeigh := &state.Neighbour{
			Id:     id,
			Routes: make(map[netip.Prefix]state.NeighRoute),
		}
		if err := reconcileConfiguredEndpoints(stNeigh, cfg.Endpoints, n.Port, &n.RouterTunables); err != nil {
			return err
		}
		neighs = append(neighs, stNeigh)
	}
	n.RouterState.Neighbours = neighs
	if n.EndpointResolver != nil {
		addresses := make(map[string]struct{})
		for _, neigh := range neighs {
			for _, endpoint := range neigh.Eps {
				addresses[endpoint.AsNylonEndpoint().Address] = struct{}{}
			}
		}
		n.EndpointResolver.Retain(addresses)
	}

	// rebuild pubkey to peer's id mapping
	pubkeyMap := make(map[state.NyPublicKey]state.NodeId)
	for _, x := range next.Routers {
		pubkeyMap[x.PubKey] = x.Id
	}
	for _, x := range next.Clients {
		pubkeyMap[x.PubKey] = x.Id
	}
	n.PeerMap.Store(new(pubkeyMap))
	return nil
}

func reconcileConfiguredEndpoints(neigh *state.Neighbour, desired []string, ports state.PortSpec, t *state.RouterTunables) error {
	addresses, err := state.ExpandEndpoints(desired)
	if err != nil {
		return err
	}
	linkPorts := ports.LinkPorts()
	desiredLinks := make(map[state.LinkKey]struct{}, len(addresses)*len(linkPorts))
	for _, address := range addresses {
		for _, port := range linkPorts {
			desiredLinks[state.LinkKey{Address: address, LocalPort: port}] = struct{}{}
		}
	}

	eps := make([]state.Endpoint, 0, len(neigh.Eps)+len(desiredLinks))
	seen := make(map[state.LinkKey]struct{}, len(desiredLinks))
	for _, ep := range neigh.Eps {
		if ep.IsRemote() {
			eps = append(eps, ep)
			continue
		}
		// only keep if desired
		key := ep.AsNylonEndpoint().LinkKey()
		if _, ok := desiredLinks[key]; ok {
			eps = append(eps, ep)
			seen[key] = struct{}{}
		}
	}
	for _, address := range addresses {
		for _, port := range linkPorts {
			key := state.LinkKey{Address: address, LocalPort: port}
			if _, ok := seen[key]; ok {
				continue
			}
			ep := state.NewEndpoint(address, false, nil, t)
			ep.LocalPort = port
			eps = append(eps, ep)
			seen[key] = struct{}{}
		}
	}
	neigh.Eps = eps
	neigh.InvalidateEndpointCache()
	return nil
}
