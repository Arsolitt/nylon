package core

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun"
	"github.com/encodeous/nylon/state"
)

// resolveMTU returns the configured TUN MTU or the device default.
func resolveMTU(cfg *state.LocalCfg) int {
	if cfg.MTU != nil {
		return int(*cfg.MTU)
	}
	return device.DefaultMTU
}

// resolveTunOptions returns the configured TUN link options or the defaults.
func resolveTunOptions(cfg *state.LocalCfg) tun.CreateOptions {
	opts := tun.DefaultCreateOptions()
	if cfg.TunQueues != nil {
		opts.Queues = *cfg.TunQueues
	}
	if cfg.TunTxQueueLen != nil {
		opts.TxQueueLen = *cfg.TunTxQueueLen
	}
	if cfg.TunBackpressure != nil {
		opts.Backpressure = *cfg.TunBackpressure
	}
	return opts
}

// obfDeviceIPC renders the device-level AWG UAPI knobs for the active central
// config. A nil profile yields the vanilla-compat default: AWG with every
// parameter unset picks message type 0 (PickOne over a zero range), which is
// NOT vanilla WireGuard — pinning H1..H4 to the WG message types preserves
// byte-level vanilla behavior for existing meshes and the version-skew window
// (design §2.4). I-packets are sender-local: only this node's own
// ObfPeerParams apply.
//
// The UAPI setter merges omitted device keys with the current device state, so
// every knob is rendered with an explicit value on every call. A switch to the
// vanilla profile must overwrite junk/padding/I-chain state left by the
// previous profile instead of inheriting it. The four AWG 3.x knobs follow the
// same rule: reloading a 3.1 profile as 2.0 has to clear header protection,
// content padding, trailers and cookies, and a zero header-protection key is
// the 64-character hex form the UAPI accepts as a clear.
func obfDeviceIPC(obf *state.ObfProfile, local *state.ObfPeerParams) string {
	var b strings.Builder
	headerKey := strings.Repeat("0", device.HeaderCipherKeySize*2)
	contentPadding := "0-0"
	var randomTrailers, disableCookies bool
	if obf == nil {
		b.WriteString("jc=0\njmin=0\njmax=0\n")
		b.WriteString("s1=0\ns2=0\ns3=0\ns4=0\n")
		b.WriteString("h1=1-1\nh2=2-2\nh3=3-3\nh4=4-4\n")
	} else {
		fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\n", obf.Jc, obf.Jmin, obf.Jmax)
		fmt.Fprintf(&b, "s1=%d\ns2=%d\ns3=%d\ns4=%d\n", obf.S1, obf.S2, obf.S3, obf.S4)
		// An unset (0-0) range means the vanilla WireGuard message type for that
		// slot. Emit the effective range: the device rejects any overlap among
		// the four H ranges, and 0-0 overlaps 0-0.
		for i, h := range obf.EffectiveHeaders() {
			fmt.Fprintf(&b, "h%d=%d-%d\n", i+1, h.Min, h.Max)
		}
		// The profile stores the header-protection key as base64 (the form
		// amnezigo emits); the UAPI line carries exactly 64 hex characters.
		if key, err := base64.StdEncoding.DecodeString(obf.HeaderProtectionKey); err == nil &&
			len(key) == device.HeaderCipherKeySize {
			headerKey = hex.EncodeToString(key)
		}
		if cp := obf.ContentPaddingAddition; cp.Min > 0 && cp.Max > 0 {
			contentPadding = fmt.Sprintf("%d-%d", cp.Min, cp.Max)
		}
		randomTrailers = obf.RandomTrailers
		disableCookies = obf.DisableCookies
	}
	fmt.Fprintf(&b, "header_protection_key=%s\n", headerKey)
	fmt.Fprintf(&b, "content_padding_addition=%s\n", contentPadding)
	fmt.Fprintf(&b, "random_trailers=%t\ndisable_cookies=%t\n", randomTrailers, disableCookies)
	var specs [5]string
	if local != nil {
		specs = [5]string{local.I1, local.I2, local.I3, local.I4, local.I5}
	}
	// An empty value clears the slot; a removed spec must not survive the merge.
	for i, spec := range specs {
		fmt.Fprintf(&b, "i%d=%s\n", i+1, sanitizeObfSpec(spec))
	}
	return b.String()
}

// sanitizeObfSpec returns spec when every byte is printable ASCII and "" when
// it is not. Specs are interpolated into the line-based UAPI stream, so a CR,
// LF or NUL would terminate the i%d line and let the remainder be parsed as
// further device or peer directives. Config validation rejects such specs;
// this is the last-line defense on the emitter itself.
func sanitizeObfSpec(spec string) string {
	for i := range len(spec) {
		if spec[i] < 0x20 || spec[i] > 0x7e {
			return ""
		}
	}
	return spec
}

// localRouterNode returns the local node's config when the local id has the
// router role. A local id that exists only as a client (or is absent) is a
// configuration error, not a panic: programmatic callers may reach this
// before startup validation runs.
func (n *Nylon) localRouterNode() (*state.NodeCfg, error) {
	id := n.Id
	node := n.TryGetNode(id)
	if node == nil || !n.IsRouter(id) {
		return nil, fmt.Errorf("local id %q is not a router", id)
	}
	return node, nil
}

func (n *Nylon) obfDeviceIPC() string {
	return obfDeviceIPC(n.Obf, n.GetNode(n.LocalCfg.Id).Obf)
}

func (n *Nylon) initWireGuard() error {
	localNode, err := n.localRouterNode()
	if err != nil {
		return err
	}

	dev, tdev, itfName, err := NewWireGuardDevice(n)
	if err != nil {
		return err
	}

	err = dev.Up()
	if err != nil {
		return err
	}

	n.Device = dev
	n.Tun = tdev
	n.Interface = itfName

	n.InstallTC()
	n.Log.Info("installed nylon traffic control filter for polysock")

	dev.IpcHandler["get=nylon\n"] = func(writer *bufio.ReadWriter) error {
		return HandleNylonIPC(n, writer)
	}

	// TODO: fully convert to code-based api
	err = dev.IpcSet(
		fmt.Sprintf(
			`private_key=%s
listen_port=%d
`,
			hex.EncodeToString(n.Key[:]),
			n.Port.Primary(),
		) + n.obfDeviceIPC(),
	)
	if err != nil {
		return fmt.Errorf("failed to configure wg device: %v", err)
	}

	// add peers
	err = n.SyncWireGuard()
	if err != nil {
		return err
	}

	// configure system networking

	// run pre-up commands
	for _, cmd := range n.PreUp {
		err = ExecSplit(n.Log, cmd)
		if err != nil {
			n.Log.Error("failed to run pre-up command", "err", err)
		}
	}

	if !n.NoNetConfigure && !n.NoTun {
		for _, addr := range localNode.Addresses {
			err := ConfigureAlias(n.Log, itfName, addr)
			if err != nil {
				n.Log.Error("failed to configure alias", "err", err)
			} else if !slices.Contains(n.AppliedSystem.Aliases, addr) {
				n.AppliedSystem.Aliases = append(n.AppliedSystem.Aliases, addr)
			}
		}

		err = InitInterface(n.Log, itfName)
		if err != nil {
			return err
		}
	}

	// run post-up commands
	for _, cmd := range n.PostUp {
		err = ExecSplit(n.Log, cmd)
		if err != nil {
			n.Log.Error("failed to run post-up command", "err", err)
		}
	}

	// schedule application state reconciliation: the periodic tick re-applies
	// wireguard endpoints and recomputes routes, then hands the OS-level route
	// and alias programming to the applier goroutine
	n.RepeatTask(func() error {
		if err := n.SyncApplicationState(); err != nil {
			n.Log.Warn("runtime reconciliation incomplete; will retry", "err", err)
		}
		return nil
	}, n.ProbeDelay)

	n.startTunStatsPolling()
	n.startMemoryIdleRelease()

	return nil
}

func (n *Nylon) cleanupWireGuard() error {
	// remove routes
	for _, route := range n.AppliedSystem.Routes {
		err := RemoveRoute(n.Log, n.Tun, n.Interface, route)
		if err != nil {
			n.Log.Error("failed to remove route", "err", err)
		}
	}
	for _, addr := range n.AppliedSystem.Aliases {
		err := RemoveAlias(n.Log, n.Interface, addr)
		if err != nil {
			n.Log.Error("failed to remove alias", "err", err)
		}
	}
	// run pre-down commands
	for _, cmd := range n.PreDown {
		err := ExecSplit(n.Log, cmd)
		if err != nil {
			n.Log.Error("failed to run pre-down command", "err", err)
		}
	}
	err := CleanupWireGuardDevice(n)
	if err != nil {
		return err
	}
	// run post-down commands
	for _, cmd := range n.PostDown {
		err = ExecSplit(n.Log, cmd)
		if err != nil {
			n.Log.Error("failed to run post-down command", "err", err)
		}
	}
	return nil
}

func (n *Nylon) SyncWireGuard() error {
	if n.Device == nil {
		return nil
	}
	if n.AppliedSystem.Peers == nil {
		n.AppliedSystem.Peers = make(map[state.NodeId]state.NyPublicKey)
	}

	// (re-)apply the AWG obfuscation knobs; a config reload may switch the

	// S/H profile live. In-flight handshakes can fail for one rekey window —
	// maintenance-action semantics (design §2.4). A rejected profile must not
	// freeze reconciliation: the remaining sync still converges, and the next
	// tick retries the knob merge.
	if err := n.Device.IpcSet(n.obfDeviceIPC()); err != nil {
		n.Log.Warn("failed to apply obf profile; continuing WireGuard sync", "config", n.ConfigPath, "err", err)
	}
	desired := make(map[state.NodeId]state.NyPublicKey)
	for _, peer := range n.GetPeers(n.Id) {
		ncfg := n.GetNode(peer)
		desired[peer] = ncfg.PubKey
	}

	// Prepare every desired peer before removing any old peer. In particular,
	// public-key rotation must keep the old peer alive until the forwarding
	// table has been rebound to the replacement.
	for _, peer := range slices.Sorted(slices.Values(n.GetPeers(n.Id))) {
		ncfg := n.GetNode(peer)
		wgPeer := n.Device.LookupPeer(device.NoisePublicKey(ncfg.PubKey))
		if wgPeer == nil {
			n.Log.Debug("adding", "peer", peer)
			var err error
			wgPeer, err = n.Device.NewPeer(device.NoisePublicKey(ncfg.PubKey))
			if err != nil {
				return err
			}
			wgPeer.Start()
		}
		if n.IsClient(peer) {
			wgPeer.SetPreferRoaming(true)
			// A device peer is reused by public key across reloads. One that
			// stops being a router hands its list back: roaming may write it
			// again, and the controller's list goes with its cache.
			wgPeer.UnpinEndpoints()
			if n.forgetPeerEndpoints(peer, nil) {
				wgPeer.SetEndpoints(nil)
			}
		} else {
			// Router lists belong to the controller: a quarantined neighbour's
			// list can be left empty, and inbound roaming must not refill it.
			wgPeer.PinEndpoints()
		}
	}

	if err := n.syncWireGuardEndpoints(); err != nil {
		return err
	}

	// The forwarding table caches concrete peers for the one-lookup hot path.
	// Rebind every entry before stopping peers from the previous generation.
	n.rebindForwardingPeers()

	desiredKeys := make(map[state.NyPublicKey]struct{}, len(desired))
	for _, key := range desired {
		desiredKeys[key] = struct{}{}
	}
	for _, wgPeer := range n.Device.GetPeers() {
		key := state.NyPublicKey(wgPeer.GetPublicKey())
		if _, ok := desiredKeys[key]; ok {
			continue
		}
		n.Log.Debug("removing obsolete WireGuard peer", "key", key)
		n.Device.RemovePeer(wgPeer.GetPublicKey())
	}

	n.AppliedSystem.Peers = desired
	return nil
}

func (n *Nylon) syncWireGuardEndpoints() error {
	if n.Device == nil || n.RouterState == nil || n.LinkPlanner == nil {
		return nil
	}
	now := n.LinkPlanner.Now()
	for _, peer := range slices.Sorted(slices.Values(n.GetPeers(n.Id))) {
		if n.IsClient(peer) {
			continue
		}
		n.syncPeerEndpoints(peer, now)
	}
	return nil
}

// syncPeerEndpoints hands the peer the planner's hot links, head first, or the
// current cold burst while it has no hot link. The list last handed over is
// re-resolved on every tick, because a probe from a rotated address rewrites a
// link's endpoint without changing its key; applyPeerEndpoints compares the
// resolved objects, so an unchanged tick still does not touch the device.
func (n *Nylon) syncPeerEndpoints(peer state.NodeId, now time.Time) {
	wgPeer := n.Device.LookupPeer(device.NoisePublicKey(n.GetRouter(peer).PubKey))
	neigh := n.RouterState.GetNeighbour(peer)
	if wgPeer == nil {
		n.forgetPeerEndpoints(peer, neigh)
		return
	}
	if cached := n.peerEndpoints[peer]; cached != nil && cached.peer != nil && cached.peer != wgPeer {
		// The device peer was recreated: its list is empty, and the planner
		// still believes the old one is applied. Forget both so the hot set is
		// handed to the new identity.
		n.forgetPeerEndpoints(peer, neigh)
	}
	entry, created := n.endpointEntry(peer, wgPeer)
	if neigh == nil {
		entry.hot = nil
		entry.cold = nil
		entry.hotEmpty = true
		n.applyPeerEndpoints(peer, wgPeer, nil)
		return
	}

	// Quarantine before ApplyHotLinks can drop a silent link from Plan.applied.
	// Periodic reconcile runs independently of probeTick; without this, it can
	// narrow applied first and the link would never enter quarantine.
	n.LinkPlanner.QuarantineSilent(neigh, &n.RouterTunables, now)

	// Always let the planner evaluate the hot set, even when it stays empty:
	// it is what keeps Plan.applied in step with the device, so a link that
	// recovers after every hot link died still gets applied.
	applied := n.LinkPlanner.ApplyHotLinks(neigh, &n.RouterTunables, now, func(links []state.Endpoint) {
		if len(links) > 0 {
			entry.hot = links
			entry.cold = nil
			entry.hotEmpty = false
			n.applyPeerEndpoints(peer, wgPeer, links)
			return
		}
		entry.hot = nil
		entry.hotEmpty = true
		n.applyPeerEndpoints(peer, wgPeer, coldBootstrapLinks(neigh, entry.cold))
	})
	// A fresh entry has no list to re-resolve; the planner applies the hot set
	// to it on a key change.
	if !applied && !created {
		if entry.hotEmpty {
			n.applyPeerEndpoints(peer, wgPeer, coldBootstrapLinks(neigh, entry.cold))
			return
		}
		n.applyPeerEndpoints(peer, wgPeer, entry.hot)
	}
}

// forgetPeerEndpoints drops the cached list of a peer whose device peer is
// gone or replaced, and lets the planner apply the hot set again. It reports
// whether a cached list existed, and tolerates fixtures that build a Nylon
// literal without a map or a planner.
func (n *Nylon) forgetPeerEndpoints(peer state.NodeId, neigh *state.Neighbour) bool {
	cached := false
	if n.peerEndpoints != nil {
		_, cached = n.peerEndpoints[peer]
		delete(n.peerEndpoints, peer)
	}
	if neigh != nil && n.LinkPlanner != nil {
		n.LinkPlanner.ForgetApplied(neigh)
	}
	return cached
}

// endpointEntry returns the cache entry of a peer, creating it and recording
// the device peer it belongs to. created reports a fresh entry, whose list has
// never been handed to the device peer.
func (n *Nylon) endpointEntry(peer state.NodeId, wgPeer *device.Peer) (entry *peerEndpointList, created bool) {
	if n.peerEndpoints == nil {
		n.peerEndpoints = make(map[state.NodeId]*peerEndpointList)
	}
	entry = n.peerEndpoints[peer]
	if entry == nil {
		entry = &peerEndpointList{}
		n.peerEndpoints[peer] = entry
		created = true
	}
	entry.peer = wgPeer
	return entry, created
}

// applyPeerEndpoints resolves links and calls SetEndpoints only when the list
// of resolvable endpoints differs from the one the peer already has. A link
// that does not resolve is retried on the next call instead of being cached,
// and a link that resolves elsewhere yields a new endpoint object, so a rotated
// DNS answer reaches the device even though the configured links did not move.
func (n *Nylon) applyPeerEndpoints(peer state.NodeId, wgPeer *device.Peer, links []state.Endpoint) {
	endpoints := make([]conn.Endpoint, 0, len(links))
	for _, link := range links {
		nep, err := link.AsNylonEndpoint().GetWgEndpoint(n.Device, n.EndpointResolver)
		if err != nil {
			continue
		}
		endpoints = append(endpoints, nep)
	}
	entry, created := n.endpointEntry(peer, wgPeer)
	if !created && len(endpoints) == len(links) && slices.Equal(entry.endpoints, endpoints) {
		return
	}
	entry.endpoints = endpoints
	wgPeer.SetEndpoints(endpoints)
}

// coldBootstrapLinks keeps the burst only while its links still exist and are
// not quarantined: a quarantined link must see no traffic at all.
func coldBootstrapLinks(neigh *state.Neighbour, burst []state.Endpoint) []state.Endpoint {
	if len(burst) == 0 {
		return nil
	}
	kept := make([]state.Endpoint, 0, len(burst))
	for _, link := range burst {
		nep := link.AsNylonEndpoint()
		if nep == nil || nep.IsQuarantined() {
			continue
		}
		if !slices.ContainsFunc(neigh.Eps, func(candidate state.Endpoint) bool {
			return candidate.AsNylonEndpoint().LinkKey() == nep.LinkKey()
		}) {
			continue
		}
		kept = append(kept, link)
	}
	return kept
}
