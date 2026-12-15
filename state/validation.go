package state

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/encodeous/nylon/polyamide/device"
)

var namePattern, _ = regexp.Compile("^[0-9a-z._/-]+$")

func NameValidator(s string) error {
	if !namePattern.MatchString(s) {
		return fmt.Errorf("%s is not a valid name, must match pattern %s", s, namePattern.String())
	}
	if len(s) > 100 {
		return fmt.Errorf("len(\"%s\") = %d > 100 is too long", s, len(s))
	}
	return nil
}

const maxInterfaceNameLen = 15 // IFNAMSIZ - 1

func validateInterfaceName(s string) error {
	if len(s) == 0 || len(s) > maxInterfaceNameLen {
		return fmt.Errorf("must be 1-%d bytes, got %d", maxInterfaceNameLen, len(s))
	}
	if strings.ContainsAny(s, "/:") {
		return fmt.Errorf("must not contain '/' or ':'")
	}
	if strings.ContainsFunc(s, unicode.IsSpace) {
		return fmt.Errorf("must not contain whitespace")
	}
	return nil
}

func NodeConfigValidator(central *CentralCfg, node *LocalCfg) error {
	err := NameValidator(string(node.Id))
	if err != nil {
		return err
	}
	if node.Port.Len() == 0 {
		return fmt.Errorf("port must be greater than 0")
	}
	if err := node.Port.Validate(); err != nil {
		return err
	}
	if err := LinkCandidateValidator(central, node); err != nil {
		return err
	}
	if node.Key == [32]byte{} {
		return fmt.Errorf("private key must not be empty")
	}
	if node.NoTun && node.UseSystemRouting {
		return fmt.Errorf("no_tun cannot be used with use_system_routing")
	}
	if node.InterfaceName != "" {
		if err = validateInterfaceName(node.InterfaceName); err != nil {
			return fmt.Errorf("interface name is invalid: %w", err)
		}
	}
	if node.TunQueues != nil && (*node.TunQueues < 1 || *node.TunQueues > 32) {
		return fmt.Errorf("tun_queues must be between 1 and 32, got %d", *node.TunQueues)
	}
	if node.TunTxQueueLen != nil && (*node.TunTxQueueLen < 0 || *node.TunTxQueueLen > 1<<20) {
		return fmt.Errorf("tun_txqueuelen must be between 0 and %d, got %d", 1<<20, *node.TunTxQueueLen)
	}
	if node.MessageBufferBudget != nil && *node.MessageBufferBudget < 1 {
		return fmt.Errorf("message_buffer_budget must be at least 1, got %d", *node.MessageBufferBudget)
	}
	if node.MemoryIdleRelease != nil && *node.MemoryIdleRelease <= 0 {
		return fmt.Errorf("memory_idle_release must be greater than 0, got %s", *node.MemoryIdleRelease)
	}
	// SendNylonBundle sizes the transport packet as MTU plus the transport
	// padding (S4) and MessageTransportOffsetContent + PolyHeaderSize, and
	// stores the total in a uint16 length field. An unset MTU falls back to
	// device.DefaultMTU, so the same budget applies to it.
	mtu := int64(device.DefaultMTU)
	if node.MTU != nil {
		mtu = int64(*node.MTU)
	}
	maxS4 := uint32(0)
	if central != nil && central.Obf != nil {
		maxS4 = central.Obf.S4
	}
	maxMTU := int64(device.MaxMessageSize-nylonTransportOverhead) - int64(maxS4)
	if mtu < 576 || mtu > maxMTU {
		return fmt.Errorf("mtu must be between 576 and %d, got %d", maxMTU, mtu)
	}
	if central != nil && central.Obf != nil && central.Obf.UnderlayMTU != 0 {
		total := mtu + int64(central.Obf.S4) + int64(TransportWireOverhead)
		if total > int64(central.Obf.UnderlayMTU) {
			return fmt.Errorf("mtu %d + s4 %d + %d bytes of framing is %d bytes, more than the %d-byte underlay (obf.underlay_mtu): full-size packets would be dropped as too long",
				mtu, central.Obf.S4, TransportWireOverhead, total, central.Obf.UnderlayMTU)
		}
	}
	if err := validateTunablesOverrides(node.Tunables); err != nil {
		return err
	}
	if node.ObservabilityAddr != "" {
		if _, _, err := net.SplitHostPort(node.ObservabilityAddr); err != nil {
			return fmt.Errorf("observability address must be a valid host:port: %v", err)
		}
	}
	if node.Dist != nil {
		if node.Dist.Key == (NyPublicKey{}) {
			return fmt.Errorf("dist.key must not be empty")
		}
		_, err := url.Parse(node.Dist.Url)
		if err != nil {
			return err
		}
	}
	if len(node.DnsResolvers) != 0 {
		for _, resolver := range node.DnsResolvers {
			if _, err := netip.ParseAddrPort(resolver); err != nil {
				return fmt.Errorf("dns resolver %s is not a valid ip:port: %v", resolver, err)
			}
		}
	}
	// validate prefixes
	for _, p := range append(node.UnexcludeIPs, node.ExcludeIPs...) {
		if !p.IsValid() {
			return fmt.Errorf("invalid prefix %s", p)
		}
	}
	// check that node is in central config and allowed to run routing code
	if central != nil {
		if !central.IsRouter(node.Id) {
			return fmt.Errorf("node %s must be configured as a router in central config", node.Id)
		}
		centralNode := central.GetRouter(node.Id)
		if centralNode.PubKey != node.Key.Pubkey() {
			return fmt.Errorf("node %s public key does not match central router %s", node.Id, centralNode.Id)
		}
		if node.NoTun && (len(centralNode.Addresses) != 0 || len(centralNode.Prefixes) != 0) {
			return fmt.Errorf("no_tun node %s cannot advertise addresses or prefixes", node.Id)
		}
	}
	return nil
}

// LinkCandidateValidator rejects a node whose own listen ports times the
// endpoint ports of one of its router peers would exceed max_link_candidates.
func LinkCandidateValidator(central *CentralCfg, node *LocalCfg) error {
	if central == nil || node.Port.Len() == 0 {
		return nil
	}
	tunables := DefaultRouterTunables()
	ApplyTunablesOverrides(&tunables, node.Tunables)
	// A non-positive override is reported by validateTunablesOverrides.
	if tunables.MaxLinkCandidates < 1 {
		return nil
	}
	for _, peer := range central.GetPeers(node.Id) {
		if !central.IsRouter(peer) {
			continue
		}
		endpoints, err := ExpandEndpoints(central.GetRouter(peer).Endpoints)
		if err != nil {
			return err
		}
		candidates := node.Port.Len() * len(endpoints)
		if candidates > tunables.MaxLinkCandidates {
			return fmt.Errorf("router %s has %d link candidates (%d listen ports x %d endpoint ports), more than max_link_candidates = %d",
				peer, candidates, node.Port.Len(), len(endpoints), tunables.MaxLinkCandidates)
		}
	}
	return nil
}

func validateTunablesOverrides(o *TunablesOverrides) error {
	if o == nil {
		return nil
	}
	floats := map[string]*float64{
		"loss_metric_gain":        o.LossMetricGain,
		"loss_metric_cap":         o.LossMetricCap,
		"loss_demotion_threshold": o.LossDemotionThreshold,
		"link_switch_deadband":    o.LinkSwitchDeadband,
	}
	for name, f := range floats {
		if f != nil && (math.IsNaN(*f) || math.IsInf(*f, 0)) {
			return fmt.Errorf("%s must be a finite number, got %v", name, *f)
		}
	}
	positive := map[string]*time.Duration{
		"probe_delay":                   o.ProbeDelay,
		"probe_recovery_delay":          o.ProbeRecoveryDelay,
		"probe_discovery_delay":         o.ProbeDiscoveryDelay,
		"gc_delay":                      o.GcDelay,
		"link_dead_threshold":           o.LinkDeadThreshold,
		"route_expiry_time":             o.RouteExpiryTime,
		"no_endpoint_warn_interval":     o.NoEndpointWarnInterval,
		"handshake_stale_debounce":      o.HandshakeStaleDebounce,
		"handshake_stale_warn_interval": o.HandshakeStaleWarnInterval,
		"link_quarantine_max_delay":     o.LinkQuarantineMaxDelay,
	}
	for name, d := range positive {
		if d != nil && *d <= 0 {
			return fmt.Errorf("%s must be greater than 0, got %s", name, *d)
		}
	}
	if o.ProbeTimeout != nil && (*o.ProbeTimeout < 0 || *o.ProbeTimeout > 10*time.Second) {
		return fmt.Errorf("probe_timeout must be between 0 and 10s, got %s", *o.ProbeTimeout)
	}
	if o.LossMetricGain != nil && (*o.LossMetricGain < 0 || *o.LossMetricGain > 100) {
		return fmt.Errorf("loss_metric_gain must be between 0 and 100, got %g", *o.LossMetricGain)
	}
	if o.LossMetricCap != nil && *o.LossMetricCap < 1 {
		return fmt.Errorf("loss_metric_cap must be at least 1, got %g", *o.LossMetricCap)
	}
	if o.LossDemotionThreshold != nil && (*o.LossDemotionThreshold < 0 || *o.LossDemotionThreshold >= 1) {
		return fmt.Errorf("loss_demotion_threshold must be in [0, 1), got %g", *o.LossDemotionThreshold)
	}
	if o.LinkSwitchDeadband != nil && *o.LinkSwitchDeadband < 1 {
		return fmt.Errorf("link_switch_deadband must be at least 1, got %g", *o.LinkSwitchDeadband)
	}
	if o.RouteSwitchMinImprovement != nil && *o.RouteSwitchMinImprovement > 10_000_000 {
		return fmt.Errorf("route_switch_min_improvement must be at most 10000000 (10s of metric), got %d", *o.RouteSwitchMinImprovement)
	}
	if o.RouteSwitchHold != nil && *o.RouteSwitchHold < 0 {
		return fmt.Errorf("route_switch_hold must be at least 0, got %s", *o.RouteSwitchHold)
	}
	if o.ProbeHotLinks != nil && *o.ProbeHotLinks < 1 {
		return fmt.Errorf("probe_hot_links must be at least 1, got %d", *o.ProbeHotLinks)
	}
	if o.MaxLinkCandidates != nil && *o.MaxLinkCandidates < 1 {
		return fmt.Errorf("max_link_candidates must be at least 1, got %d", *o.MaxLinkCandidates)
	}
	def := DefaultRouterTunables()
	ApplyTunablesOverrides(&def, o)
	if def.HandshakeStaleWarn > 0 && def.HandshakeStaleDemote > 0 && def.HandshakeStaleWarn > def.HandshakeStaleDemote {
		return fmt.Errorf("effective handshake_stale_warn (%s) must not exceed handshake_stale_demote (%s)", def.HandshakeStaleWarn, def.HandshakeStaleDemote)
	}
	if def.LinkDeadThreshold <= def.ProbeDelay {
		return fmt.Errorf("effective link_dead_threshold (%s) must be greater than probe_delay (%s)", def.LinkDeadThreshold, def.ProbeDelay)
	}
	if def.LinkQuarantineMaxDelay < def.ProbeRecoveryDelay {
		return fmt.Errorf("effective link_quarantine_max_delay (%s) must be at least probe_recovery_delay (%s)", def.LinkQuarantineMaxDelay, def.ProbeRecoveryDelay)
	}
	return nil
}

func AddrToPrefix(addr netip.Addr) netip.Prefix {
	res, err := addr.Prefix(addr.BitLen())
	if err != nil {
		panic(err)
	}
	if !res.IsValid() {
		panic("invalid prefix")
	}
	return res
}

func CentralConfigValidator(cfg *CentralCfg) error {
	if cfg.Obf != nil {
		if err := cfg.Obf.Validate(); err != nil {
			return fmt.Errorf("invalid obf profile: %w", err)
		}
	}
	nodes := make([]string, 0)
	pubKeys := make(map[NyPublicKey]NodeId, len(cfg.Routers)+len(cfg.Clients))
	for _, node := range cfg.Routers {
		err := NameValidator(string(node.Id))
		if err != nil {
			return err
		}
		if slices.Contains(nodes, string(node.Id)) {
			return fmt.Errorf("duplicate router id %s", node.Id)
		}
		if err := validateNodeEntries("router", &node.NodeCfg); err != nil {
			return err
		}
		if node.Obf != nil {
			if err := node.Obf.Validate(); err != nil {
				return fmt.Errorf("router %s has invalid obf params: %w", node.Id, err)
			}
		}
		if node.PubKey == (NyPublicKey{}) {
			return fmt.Errorf("router %s has an empty public key", node.Id)
		}
		if prev, ok := pubKeys[node.PubKey]; ok {
			return fmt.Errorf("duplicate public key shared by %s and router %s", prev, node.Id)
		}
		pubKeys[node.PubKey] = node.Id
		for _, endpoint := range node.Endpoints {
			if _, _, err := parseEndpointSpec(endpoint); err != nil {
				return fmt.Errorf("router %s has invalid endpoint: %w", node.Id, err)
			}
		}
		nodes = append(nodes, string(node.Id))
	}
	for _, node := range cfg.Clients {
		err := NameValidator(string(node.Id))
		if err != nil {
			return err
		}
		if slices.Contains(nodes, string(node.Id)) {
			return fmt.Errorf("duplicate client id %s", node.Id)
		}
		if err := validateNodeEntries("client", &node.NodeCfg); err != nil {
			return err
		}
		if node.Obf != nil {
			if err := node.Obf.Validate(); err != nil {
				return fmt.Errorf("client %s has invalid obf params: %w", node.Id, err)
			}
		}
		if node.PubKey == (NyPublicKey{}) {
			return fmt.Errorf("client %s has an empty public key", node.Id)
		}
		if prev, ok := pubKeys[node.PubKey]; ok {
			return fmt.Errorf("duplicate public key shared by %s and client %s", prev, node.Id)
		}
		pubKeys[node.PubKey] = node.Id
		nodes = append(nodes, string(node.Id))
	}
	_, err := ParseGraph(cfg.Graph, nodes)
	if err != nil {
		return err
	}

	// ensure each node contains unique prefixes (anycast routing allows duplicate prefixes across nodes)
	for _, router := range cfg.Routers {
		routerPrefixes := make(map[netip.Prefix]struct{})
		for _, p := range router.Prefixes {
			if _, ok := routerPrefixes[p.GetPrefix()]; ok {
				return fmt.Errorf("router %s has duplicate prefix %s", router.Id, p)
			}
			routerPrefixes[p.GetPrefix()] = struct{}{}
		}
		for _, peer := range cfg.GetPeers(router.Id) {
			if cfg.IsClient(peer) {
				client := cfg.GetClient(peer)
				for _, cp := range client.Prefixes {
					if _, ok := routerPrefixes[cp.GetPrefix()]; ok {
						return fmt.Errorf("router %s has duplicate prefix %s (provided by client %s)", router.Id, cp, client.Id)
					}
					routerPrefixes[cp.GetPrefix()] = struct{}{}
				}
			}
		}
	}

	if cfg.Dist != nil {
		if cfg.Dist.Key == (NyPublicKey{}) {
			return fmt.Errorf("dist.key must not be empty")
		}
		// validate repos
		for _, repo := range cfg.Dist.Repos {
			_, err := url.Parse(repo)
			if err != nil {
				return err
			}
		}
	}
	// validate excludes
	for _, p := range cfg.ExcludeIPs {
		if !p.IsValid() {
			return fmt.Errorf("invalid prefix %s", p)
		}
	}
	// validate dynamic prefix ranges (design §4.6)
	for _, r := range cfg.DynamicPrefixRanges {
		if !r.IsValid() || r != r.Masked() {
			return fmt.Errorf("invalid dynamic prefix range %s", r)
		}
	}
	// ensure that passive nodes only advertise static prefixes
	for _, client := range cfg.Clients {
		for _, prefix := range client.Prefixes {
			switch prefix.PrefixHealth.(type) {
			case *StaticPrefixHealth:
				// ok
			default:
				return fmt.Errorf("passive clients may not advertise non-static prefixes")
			}
		}
	}
	return nil
}

// validateNodeEntries checks the per-node address and prefix-health entries.
// Addresses are checked before prefix health so malformed entries fail with
// the node id and list index instead of panicking in AddrToPrefix.
func validateNodeEntries(kind string, node *NodeCfg) error {
	for i, addr := range node.Addresses {
		if !addr.IsValid() {
			return fmt.Errorf("%s %s has invalid address at index %d: %s", kind, node.Id, i, addr)
		}
	}
	for i, p := range node.Prefixes {
		if p.PrefixHealth == nil {
			return fmt.Errorf("%s %s has nil prefix health at index %d", kind, node.Id, i)
		}
		var prefix netip.Prefix
		switch v := p.PrefixHealth.(type) {
		case *StaticPrefixHealth:
			if v == nil {
				return fmt.Errorf("%s %s has nil prefix health at index %d", kind, node.Id, i)
			}
			prefix = v.Prefix
		case *PingPrefixHealth:
			if v == nil {
				return fmt.Errorf("%s %s has nil prefix health at index %d", kind, node.Id, i)
			}
			prefix = v.Prefix
			if !v.Addr.IsValid() {
				return fmt.Errorf("%s %s has invalid ping address %s for prefix at index %d", kind, node.Id, v.Addr, i)
			}
			if v.Delay != nil && *v.Delay <= 0 {
				return fmt.Errorf("%s %s ping delay must be greater than 0 for prefix at index %d", kind, node.Id, i)
			}
			if v.MaxFailures != nil && *v.MaxFailures <= 0 {
				return fmt.Errorf("%s %s ping max_failures must be greater than 0 for prefix at index %d", kind, node.Id, i)
			}
		case *HTTPPrefixHealth:
			if v == nil {
				return fmt.Errorf("%s %s has nil prefix health at index %d", kind, node.Id, i)
			}
			prefix = v.Prefix
			if _, err := url.Parse(v.URL); err != nil {
				return fmt.Errorf("%s %s has invalid HTTP URL %s for prefix at index %d: %v", kind, node.Id, v.URL, i, err)
			}
			if v.Delay != nil && *v.Delay <= 0 {
				return fmt.Errorf("%s %s HTTP delay must be greater than 0 for prefix at index %d", kind, node.Id, i)
			}
		default:
			return fmt.Errorf("%s %s has unknown prefix health type for prefix at index %d", kind, node.Id, i)
		}
		if !prefix.IsValid() {
			return fmt.Errorf("%s %s has invalid prefix at index %d: %s", kind, node.Id, i, prefix)
		}
	}
	return nil
}
