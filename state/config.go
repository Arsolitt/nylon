package state

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/goccy/go-yaml"
	"go4.org/netipx"
)

const (
	// nylonTransportOverhead is the framing between an MTU-sized payload and
	// the device transport message buffer: the transport content offset plus
	// the poly header. The per-node MTU budget in validation.go and the
	// s1..s4 budget below both derive from it.
	nylonTransportOverhead = device.MessageTransportOffsetContent + device.PolyHeaderSize

	// TransportWireOverhead is what a full-size transport packet spends beyond
	// the node MTU and s4: 32 bytes of WireGuard transport header and tag, 3
	// nylon header, 20 outer IPv4, 8 UDP. A full-size packet is the node MTU
	// plus s4 plus this.
	TransportWireOverhead = int(device.MessageTransportSize) + device.PolyHeaderSize + 20 + 8

	// The device allocates Jc junk datagrams of Jmin..Jmax bytes before every
	// handshake leaves (JunkPackets), so unbounded values turn one handshake
	// into an allocation burst. nylon-genesis emits Jc <= 10 (amnezigo draws
	// 0..10 and the presets top out at 10) and Jmin/Jmax <= 1100 (presets;
	// random draws stay in 64..1024). These caps accept all of that with
	// headroom while keeping the worst case bounded.
	maxObfJunkCount = 64
	maxObfJunkSize  = 4096

	// maxObfSpecFixedLen bounds the fixed (zero-payload) length of one
	// I-packet spec. The device renders the whole chain into a single
	// datagram sized by its message buffer, and genesis emits under 1.2 KB.
	maxObfSpecFixedLen = device.MaxMessageSize
)

// maxObfSPrefix returns the largest s1..s4 value that still leaves room for a
// device.DefaultMTU transport message in the device message buffer, using the
// same overhead as the per-node MTU budget check.
func maxObfSPrefix() uint32 {
	return uint32(device.MaxMessageSize - device.DefaultMTU - nylonTransportOverhead)
}

// ObfHeaderRange is an inclusive uint32 range mapping to the UAPI "min-max" form.
type ObfHeaderRange struct {
	Min uint32
	Max uint32
}

// ObfRange16 is an inclusive uint16 range, the width of the AWG 3.x
// content padding addition.
type ObfRange16 struct {
	Min uint16 `yaml:"min"`
	Max uint16 `yaml:"max"`
}

// ObfProfile is the mesh-wide shared AWG obfuscation profile (S/H/J plus the
// optional 3.x knobs). Presence of a 3.x key switches that knob on; their
// absence is exactly the AWG 2.0 wire format. Living at CentralCfg level
// makes S/H uniform across the full mesh by construction, which wire
// compatibility requires (design §2.4).
type ObfProfile struct {
	Jc   uint32         `yaml:",omitempty"`
	Jmin uint32         `yaml:",omitempty"`
	Jmax uint32         `yaml:",omitempty"`
	S1   uint32         `yaml:",omitempty"`
	S2   uint32         `yaml:",omitempty"`
	S3   uint32         `yaml:",omitempty"`
	S4   uint32         `yaml:",omitempty"`
	H1   ObfHeaderRange `yaml:",omitempty"`
	H2   ObfHeaderRange `yaml:",omitempty"`
	H3   ObfHeaderRange `yaml:",omitempty"`
	H4   ObfHeaderRange `yaml:",omitempty"`

	HeaderProtectionKey    string     `yaml:"header_protection_key,omitempty"`
	ContentPaddingAddition ObfRange16 `yaml:"content_padding_addition,omitempty"`
	RandomTrailers         bool       `yaml:"random_trailers,omitempty"`
	DisableCookies         bool       `yaml:"disable_cookies,omitempty"`
	UnderlayMTU            uint32     `yaml:"underlay_mtu,omitempty"`
}

// Validate performs structural load-time checks. Deep parameter validation
// (padding collisions) belongs to the genesis tool.
func (p *ObfProfile) Validate() error {
	if p.Jmin > p.Jmax {
		return fmt.Errorf("jmin (%d) must not exceed jmax (%d)", p.Jmin, p.Jmax)
	}
	if p.Jc > maxObfJunkCount {
		return fmt.Errorf("jc (%d) must not exceed %d (device junk datagram count per handshake)", p.Jc, maxObfJunkCount)
	}
	if p.Jmin > maxObfJunkSize {
		return fmt.Errorf("jmin (%d) must not exceed %d (device junk datagram size)", p.Jmin, maxObfJunkSize)
	}
	if p.Jmax > maxObfJunkSize {
		return fmt.Errorf("jmax (%d) must not exceed %d (device junk datagram size)", p.Jmax, maxObfJunkSize)
	}
	if p.UnderlayMTU != 0 && (p.UnderlayMTU < 1280 || p.UnderlayMTU > 65535) {
		return fmt.Errorf("underlay_mtu must be 0 or between 1280 and 65535, got %d", p.UnderlayMTU)
	}
	maxS := maxObfSPrefix()
	for i, s := range [4]uint32{p.S1, p.S2, p.S3, p.S4} {
		if s > maxS {
			return fmt.Errorf("s%d (%d) must not exceed %d (device message buffer %d minus default mtu %d and %d bytes of transport overhead)",
				i+1, s, maxS, device.MaxMessageSize, device.DefaultMTU, nylonTransportOverhead)
		}
	}
	for i, h := range [4]ObfHeaderRange{p.H1, p.H2, p.H3, p.H4} {
		if h.Min > h.Max {
			return fmt.Errorf("h%d min (%d) must not exceed max (%d)", i+1, h.Min, h.Max)
		}
	}
	// An unset (0-0) header range means the vanilla WireGuard message type for
	// that slot. The device rejects any overlap among the ranges it is given,
	// including two unset ranges, so compare the effective ranges that
	// obfDeviceIPC actually sends rather than the raw zeros.
	ranges := p.EffectiveHeaders()
	for i := range ranges {
		for j := i + 1; j < len(ranges); j++ {
			if ranges[i].Min <= ranges[j].Max && ranges[j].Min <= ranges[i].Max {
				return fmt.Errorf("h%d (%d-%d) overlaps h%d (%d-%d)",
					i+1, ranges[i].Min, ranges[i].Max, j+1, ranges[j].Min, ranges[j].Max)
			}
		}
	}
	if p.HeaderProtectionKey != "" {
		key, err := base64.StdEncoding.DecodeString(p.HeaderProtectionKey)
		if err != nil {
			return fmt.Errorf("header_protection_key must be standard base64: %w", err)
		}
		if len(key) != device.HeaderCipherKeySize {
			return fmt.Errorf("header_protection_key must decode to %d bytes, got %d", device.HeaderCipherKeySize, len(key))
		}
		// The device reads a zero key as header protection switched off, so an
		// all-zero key would leave the type word in plaintext while the config
		// claims otherwise.
		var hpk device.HeaderCipherKey
		copy(hpk[:], key)
		if hpk.IsZero() {
			return errors.New("header_protection_key must not be all zeroes: the device treats a zero key as header protection switched off")
		}
		// Header protection runs a ChaCha20 pass over the first s bytes, so
		// every S prefix must cover the nonce (amnezigo HPK001).
		for i, s := range [4]uint32{p.S1, p.S2, p.S3, p.S4} {
			if s < device.HeaderCipherNonceSize {
				return fmt.Errorf("s%d (%d) must be at least %d when header_protection_key is set",
					i+1, s, device.HeaderCipherNonceSize)
			}
		}
	}
	if cp := p.ContentPaddingAddition; cp.Min != 0 || cp.Max != 0 {
		if cp.Max < cp.Min {
			return fmt.Errorf("content_padding_addition max (%d) must not be less than min (%d)", cp.Max, cp.Min)
		}
		if cp.Min == 0 || cp.Max == 0 {
			return fmt.Errorf("content_padding_addition must set both min and max or neither, got min %d, max %d", cp.Min, cp.Max)
		}
	}
	// The receive-side classifier tests each packet class's padding offset in
	// order; with unequal S a trailer-carrying packet can be read as an earlier
	// class and dropped, so uniform prefixes are required, not merely advised.
	if p.RandomTrailers && (p.S1 != p.S2 || p.S2 != p.S3 || p.S3 != p.S4) {
		return fmt.Errorf("random_trailers requires uniform s1..s4, got %d/%d/%d/%d", p.S1, p.S2, p.S3, p.S4)
	}
	return nil
}

// EffectiveHeaders returns the header range configured for each slot. An unset
// (0-0) range resolves to the vanilla WireGuard message type for that slot
// (h1=1-1, h2=2-2, h3=3-3, h4=4-4), which is what the device receives.
func (p *ObfProfile) EffectiveHeaders() [4]ObfHeaderRange {
	ranges := [4]ObfHeaderRange{p.H1, p.H2, p.H3, p.H4}
	for i := range ranges {
		if ranges[i].Min == 0 && ranges[i].Max == 0 {
			slot := uint32(i + 1)
			ranges[i] = ObfHeaderRange{Min: slot, Max: slot}
		}
	}
	return ranges
}

// ObfPeerParams carries the sender-local I-packet (CPS) parameters of one
// node. Receivers ignore I/junk; only this node's sender path uses them.
type ObfPeerParams struct {
	Protocol string `yaml:",omitempty"` // amnezigo template name, informational
	I1       string `yaml:",omitempty"`
	I2       string `yaml:",omitempty"`
	I3       string `yaml:",omitempty"`
	I4       string `yaml:",omitempty"`
	I5       string `yaml:",omitempty"`
}

// Validate checks the sender-local I-packet specs. The device parses each
// "<tag args>" component into a slice length, so a negative length would
// panic on the first handshake instead of failing at config load.
func (p *ObfPeerParams) Validate() error {
	if p == nil {
		return nil
	}
	for i, spec := range [5]string{p.I1, p.I2, p.I3, p.I4, p.I5} {
		if spec == "" {
			continue
		}
		if err := validateObfSpec(spec); err != nil {
			return fmt.Errorf("i%d: %w", i+1, err)
		}
	}
	return nil
}

// validateObfSpec checks the grammar of one I-packet spec. Specs are emitted
// verbatim into the line-based UAPI stream (i%d=<spec>), so anything outside
// printable ASCII could terminate the line and inject further directives, and
// text outside a <...> tag is silently ignored by the device parser. Accept
// only a sequence of well-formed <tag [arg]> components with spaces between
// them, and bound the fixed length the chain allocates at handshake time.
func validateObfSpec(spec string) error {
	for i := range len(spec) {
		if spec[i] < 0x20 || spec[i] > 0x7e {
			return fmt.Errorf("byte 0x%02x at offset %d is not printable ASCII", spec[i], i)
		}
	}
	fixedLen := 0
	for i := 0; i < len(spec); {
		switch spec[i] {
		case ' ':
			i++
		case '<':
			end := strings.IndexByte(spec[i:], '>')
			if end == -1 {
				return fmt.Errorf("missing enclosing >")
			}
			end += i

			parts := strings.Fields(spec[i+1 : end])
			if len(parts) == 0 {
				return fmt.Errorf("empty tag")
			}
			if len(parts) > 2 {
				return fmt.Errorf("<%s>: unexpected extra arguments", parts[0])
			}
			arg := ""
			if len(parts) == 2 {
				arg = parts[1]
			}
			n, err := obfComponentFixedLen(parts[0], arg)
			if err != nil {
				return err
			}
			if n > math.MaxInt-fixedLen {
				return fmt.Errorf("<%s>: computed fixed length overflows", parts[0])
			}
			fixedLen += n
			if fixedLen > maxObfSpecFixedLen {
				return fmt.Errorf("fixed length %d exceeds the %d-byte device message limit", fixedLen, maxObfSpecFixedLen)
			}
			i = end + 1
		default:
			return fmt.Errorf("unexpected byte %q outside a tag", spec[i])
		}
	}
	return nil
}

// obfComponentFixedLen returns the length a component contributes to a
// zero-length source packet, mirroring the device's obf builders.
func obfComponentFixedLen(tag, arg string) (int, error) {
	switch tag {
	case "b":
		hexArg := strings.TrimPrefix(arg, "0x")
		if len(hexArg) == 0 {
			return 0, fmt.Errorf("<b>: empty argument")
		}
		if len(hexArg)%2 != 0 {
			return 0, fmt.Errorf("<b>: odd amount of symbols")
		}
		if len(hexArg)/2 > maxObfSpecFixedLen {
			return 0, fmt.Errorf("<b>: %d bytes exceed the %d-byte device message limit", len(hexArg)/2, maxObfSpecFixedLen)
		}
		if _, err := hex.DecodeString(hexArg); err != nil {
			return 0, fmt.Errorf("<b>: %w", err)
		}
		return len(hexArg) / 2, nil
	case "t":
		return 4, nil
	case "r", "rc", "rd", "dz":
		if arg == "" {
			return 0, fmt.Errorf("<%s>: missing length argument", tag)
		}
		length, err := strconv.Atoi(arg)
		if err != nil {
			return 0, fmt.Errorf("<%s>: %w", tag, err)
		}
		if length < 0 {
			return 0, fmt.Errorf("<%s>: length must not be negative, got %d", tag, length)
		}
		return length, nil
	case "d", "ds":
		return 0, nil
	default:
		return 0, fmt.Errorf("unknown tag <%s>", tag)
	}
}

type NodeCfg struct {
	Id        NodeId
	PubKey    NyPublicKey
	Addresses []netip.Addr          `yaml:",omitempty"`
	Prefixes  []PrefixHealthWrapper `yaml:",omitempty"`
	Obf       *ObfPeerParams        `yaml:"obf,omitempty"`
}

// RouterCfg represents a central representation of a node that can route
type RouterCfg struct {
	NodeCfg   `yaml:",inline"`
	Endpoints []string
}
type ClientCfg struct {
	NodeCfg `yaml:",inline"`
}

type DistributionCfg struct {
	Key   NyPublicKey // also used as shared secret, so, although its "public", it's not a good idea to share it.
	Repos []string
}

type LocalDistributionCfg struct {
	Key NyPublicKey
	Url string
}

type CentralCfg struct {
	Dist                *DistributionCfg `yaml:",omitempty"`
	Routers             []RouterCfg
	Clients             []ClientCfg
	Graph               []string
	Timestamp           int64
	ExcludeIPs          []netip.Prefix `yaml:"exclude_ips,omitempty"`           // split tunnel, default excluded ip ranges for the whole network, if empty, all advertised prefixes will be included
	DynamicPrefixRanges []netip.Prefix `yaml:"dynamic_prefix_ranges,omitempty"` // ranges dynamic prefixes may be announced from (design §4.6); receivers drop announcements for prefixes outside their central prefixes and these ranges
	Obf                 *ObfProfile    `yaml:"obf,omitempty"`                   // mesh-wide shared AWG profile; nil = vanilla-compat

}

// TunablesOverrides carries optional router tunable overrides from the local
// node config; nil fields keep the DefaultRouterTunables value.
type TunablesOverrides struct {
	ProbeDelay                 *time.Duration `yaml:"probe_delay,omitempty"`
	ProbeRecoveryDelay         *time.Duration `yaml:"probe_recovery_delay,omitempty"`
	ProbeDiscoveryDelay        *time.Duration `yaml:"probe_discovery_delay,omitempty"`
	ProbeHotLinks              *int           `yaml:"probe_hot_links,omitempty"`
	MaxLinkCandidates          *int           `yaml:"max_link_candidates,omitempty"`
	LinkQuarantineMaxDelay     *time.Duration `yaml:"link_quarantine_max_delay,omitempty"`
	GcDelay                    *time.Duration `yaml:"gc_delay,omitempty"`
	LinkDeadThreshold          *time.Duration `yaml:"link_dead_threshold,omitempty"`
	ProbeTimeout               *time.Duration `yaml:"probe_timeout,omitempty"`
	RouteExpiryTime            *time.Duration `yaml:"route_expiry_time,omitempty"`
	RouteSwitchHold            *time.Duration `yaml:"route_switch_hold,omitempty"`
	NoEndpointWarnInterval     *time.Duration `yaml:"no_endpoint_warn_interval,omitempty"`
	HandshakeStaleWarn         *time.Duration `yaml:"handshake_stale_warn,omitempty"`
	HandshakeStaleDemote       *time.Duration `yaml:"handshake_stale_demote,omitempty"`
	HandshakeStaleDebounce     *time.Duration `yaml:"handshake_stale_debounce,omitempty"`
	HandshakeStaleWarnInterval *time.Duration `yaml:"handshake_stale_warn_interval,omitempty"`
	LossMetricGain             *float64       `yaml:"loss_metric_gain,omitempty"`
	LossMetricCap              *float64       `yaml:"loss_metric_cap,omitempty"`
	LossDemotionThreshold      *float64       `yaml:"loss_demotion_threshold,omitempty"`
	LinkSwitchDeadband         *float64       `yaml:"link_switch_deadband,omitempty"`
	HopCost                    *uint32        `yaml:"hop_cost,omitempty"`
	RouteSwitchMinImprovement  *uint32        `yaml:"route_switch_min_improvement,omitempty"`
}

// LocalCfg represents local node-level configuration
type LocalCfg struct {
	// Node Private Key
	Key                 NyPrivateKey
	Id                  NodeId                   // unique id for this node
	Port                PortSpec                 // UDP ports the data plane listens on; the first is the primary
	Dist                *LocalDistributionCfg    `yaml:",omitempty"`                      // distribution configuration
	UseSystemRouting    bool                     `yaml:"use_system_routing,omitempty"`    // all packets from peers will come out of the TUN interface
	NoTun               bool                     `yaml:"no_tun,omitempty"`                // relay-only mode; requires no advertised addresses or prefixes
	NoNetConfigure      bool                     `yaml:"no_net_configure,omitempty"`      // do not configure system networking at all
	DnsResolvers        []string                 `yaml:"dns_resolvers,omitempty"`         // DNS resolvers used for endpoints and config repositories
	InterfaceName       string                   `yaml:"interface_name,omitempty"`        // the name of the nylon interface
	LogPath             string                   `yaml:"log_path,omitempty"`              // if not empty, nylon will write to this file
	ObservabilityAddr   string                   `yaml:"observability_addr,omitempty"`    // HTTP address for metrics, health, readiness, and service discovery
	UnexcludeIPs        []netip.Prefix           `yaml:"unexclude_ips,omitempty"`         // split tunnel, subtracts from centrally excluded ip ranges
	ExcludeIPs          []netip.Prefix           `yaml:"exclude_ips,omitempty"`           // split tunnel, adds to the centrally excluded ip ranges
	PreUp               []string                 `yaml:"pre_up,omitempty"`                // a list of commands executed in order before the nylon interface is brought up
	PreDown             []string                 `yaml:"pre_down,omitempty"`              // a list of commands executed in order before the nylon interface is brought down
	PostUp              []string                 `yaml:"post_up,omitempty"`               // a list of commands executed in order after the nylon interface is brought up
	PostDown            []string                 `yaml:"post_down,omitempty"`             // a list of commands executed in order after the nylon interface is brought down
	MTU                 *uint16                  `yaml:"mtu,omitempty"`                   // TUN MTU; nil = device default (1420)
	TunQueues           *int                     `yaml:"tun_queues,omitempty"`            // TUN queue count; nil = min(NumCPU, 4); Linux only
	TunTxQueueLen       *int                     `yaml:"tun_txqueuelen,omitempty"`        // TUN tx queue length; nil = 10000; 0 = keep the kernel default
	TunBackpressure     *bool                    `yaml:"tun_backpressure,omitempty"`      // request IFF_BACKPRESSURE; nil = false (kernel support required)
	MessageBufferBudget *int                     `yaml:"message_buffer_budget,omitempty"` // max in-flight message buffers; nil = device default (1024)
	MemoryIdleRelease   *time.Duration           `yaml:"memory_idle_release,omitempty"`   // idle duration before releasing heap to the OS; nil = core default (5m)
	DynamicPrefixesDir  string                   `yaml:"dynamic_prefixes_dir,omitempty"`  // directory of dynamic prefix JSON files (design §4); empty = disabled
	HealthProfiles      map[string]HealthProfile `yaml:"health_profiles,omitempty"`
	HealthChecks        HealthLimits             `yaml:"health_checks,omitempty"`
	ManagedAddresses    []ManagedAddress         `yaml:"managed_addresses,omitempty"`
	Tunables            *TunablesOverrides       `yaml:"router_tunables,omitempty"` // router tunables overrides; nil = defaults
}

func (c *CentralCfg) Clone() (*CentralCfg, error) {
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	var dst CentralCfg
	if err = yaml.Unmarshal(data, &dst); err != nil {
		return nil, err
	}
	return &dst, nil
}

// GetPrefixes returns all unique prefixes from all nodes
func (c *CentralCfg) GetPrefixes() []netip.Prefix {
	prefixMap := make(map[netip.Prefix]bool)

	// Collect from routers
	for _, router := range c.Routers {
		for _, prefix := range router.Prefixes {
			prefixMap[prefix.GetPrefix()] = true
		}
	}

	// Collect from clients
	for _, client := range c.Clients {
		for _, prefix := range client.Prefixes {
			prefixMap[prefix.GetPrefix()] = true
		}
	}

	// Convert to slice
	prefixes := make([]netip.Prefix, 0, len(prefixMap))
	for prefix := range prefixMap {
		prefixes = append(prefixes, prefix)
	}

	return prefixes
}

func (c *CentralCfg) GetNodes() []NodeCfg {
	nodes := make([]NodeCfg, 0)
	for _, n := range c.Routers {
		nodes = append(nodes, n.NodeCfg)
	}
	for _, n := range c.Clients {
		nodes = append(nodes, n.NodeCfg)
	}
	return nodes
}

func parseSymbolList(s string, validSymbols []string) ([]string, error) {
	spl := strings.Split(strings.TrimSpace(s), ",")
	line := make([]string, 0)
	for _, s := range spl {
		x := strings.TrimSpace(s)
		if x == "" {
			continue
		}
		if !slices.Contains(validSymbols, x) {
			return nil, fmt.Errorf(`invalid graph: %s is not a valid node/group`, x)
		}
		line = append(line, x)
	}
	if len(line) == 0 {
		return nil, fmt.Errorf(`invalid graph: node/group list must not be empty`)
	}
	slices.Sort(line)
	return line, nil
}

func MakeSet(prefix []netip.Prefix) *netipx.IPSet {
	builder := netipx.IPSetBuilder{}
	for _, pfx := range prefix {
		builder.AddPrefix(pfx)
	}
	res, err := builder.IPSet()
	if err != nil {
		panic(err)
	}
	return res
}

/*
ParseGraph Graph syntax is something like this:

Group1 = node1, node2, node3

Group2 = node4, node5

Group1, Group2, OtherNode // Group1, Group2, OtherNode will all be interconnected, but not within Group1 or Group2

Group1, Group1 // every node is connected to every other node

node8, node9 // node8 and node9 will be connected

graph represents the above graph
nodes represents a set of unique terminal nodes that the graph will evaluate down to
*/
func ParseGraph(graph []string, nodes []string) ([]Pair[NodeId, NodeId], error) {
	// why can't we just have unordered_set<Pair<NodeId, NodeId>> :(

	parsedPairings := make([]Pair[string, string], 0)

	groups := make(map[string][]string)

	symbols := slices.Clone(nodes)

	// pass 0, collect all symbols

	for _, line := range graph {
		line = strings.ToLower(strings.TrimSpace(line))
		if strings.Contains(line, "=") {
			// group definition
			spl := strings.Split(line, "=")
			if len(spl) != 2 {
				return nil, fmt.Errorf("invalid graph: %s. group definition must contain one '='", line)
			}
			grp := strings.TrimSpace(spl[0])
			if slices.Contains(nodes, grp) {
				return nil, fmt.Errorf("invalid graph: group name must not be a node name: %s", grp)
			}
			symbols = append(symbols, grp)
		}
	}
	slices.Sort(symbols)
	symbols = slices.Compact(symbols)

	// used for topological sorting
	// map: group -> []<groups that the node depends on>
	topo := make(map[string][]string)
	expansion := make(map[string][]string)

	// pass 1, parse graph
	for _, line := range graph {
		line = strings.ToLower(strings.TrimSpace(line))
		if strings.Contains(line, "=") {
			spl := strings.Split(line, "=")
			grp := strings.TrimSpace(spl[0])
			if _, ok := groups[grp]; ok {
				return nil, fmt.Errorf("invalid graph: duplicate group name: %s", grp)
			}
			lst, err := parseSymbolList(spl[1], symbols)
			if err != nil {
				return nil, err
			}
			// track dependencies
			deps := make([]string, 0)
			for _, l := range lst {
				if !slices.Contains(nodes, l) {
					// depends on a group
					deps = append(deps, l)
				} else {
					expansion[grp] = append(expansion[grp], l)
				}
			}
			slices.Sort(deps)
			deps = slices.Compact(deps)

			topo[grp] = deps
			groups[grp] = lst
		} else {
			names, err := parseSymbolList(line, symbols)
			if err != nil {
				return nil, err
			}
			if len(names) < 2 {
				return nil, fmt.Errorf("invalid graph: invalid pairing, %v", names)
			}
			interconnectNodes := make([]NodeId, 0)
			for _, name := range names {
				for _, node := range interconnectNodes {
					parsedPairings = append(parsedPairings, MakeSortedPair(string(node), name))
				}
				interconnectNodes = append(interconnectNodes, NodeId(name))
			}
			SortPairs(parsedPairings)
			parsedPairings = slices.Compact(parsedPairings)
		}
	}

	// pass 2, expand group names
	// just topological sorting
	for len(topo) > 0 {
		// find free group
		var group string
		for k, v := range topo {
			if len(v) == 0 {
				group = k
				break
			}
		}
		if group == "" {
			cycleNodes := make([]string, 0)
			for node := range topo {
				cycleNodes = append(cycleNodes, node)
			}
			slices.Sort(cycleNodes)
			return nil, fmt.Errorf("invalid graph: cycle detected in graph: %v", cycleNodes)
		}
		delete(topo, group)

		// remove and expand the group for every dependent
		for k, deps := range topo {
			if slices.Contains(deps, group) {
				// remove it from the group and copy the value to the expansion
				expansion[k] = append(expansion[k], expansion[group]...)
				slices.Sort(expansion[k])
				expansion[k] = slices.Compact(expansion[k])

				// remove group from deps
				x := 0
				for _, dep := range deps {
					if dep == group {
						// remove
					} else {
						deps[x] = dep
						x++
					}
				}
				deps = deps[:x]
				topo[k] = deps
			}
		}
	}

	// pass 3, rewrite pairings
	pairings := make([]Pair[NodeId, NodeId], 0)
	for _, pair := range parsedPairings {
		x := make([]NodeId, 0)
		if slices.Contains(nodes, pair.V1) {
			x = append(x, NodeId(pair.V1))
		} else {
			for _, exp := range expansion[pair.V1] {
				x = append(x, NodeId(exp))
			}
		}
		y := make([]NodeId, 0)
		if slices.Contains(nodes, pair.V2) {
			y = append(y, NodeId(pair.V2))
		} else {
			for _, exp := range expansion[pair.V2] {
				y = append(y, NodeId(exp))
			}
		}
		for _, x1 := range x {
			for _, y1 := range y {
				if x1 != y1 {
					pairings = append(pairings, MakeSortedPair(x1, y1))
				}
			}
		}
		SortPairs(pairings)
		pairings = slices.Compact(pairings)
	}
	return pairings, nil
}

func MakeSortedPair[T cmp.Ordered](a, b T) Pair[T, T] {
	if a < b {
		return Pair[T, T]{a, b}
	} else {
		return Pair[T, T]{b, a}
	}
}

func (e *CentralCfg) GetPeers(curId NodeId) []NodeId {
	allNodes := make([]string, 0)
	for _, node := range e.Routers {
		allNodes = append(allNodes, string(node.Id))
	}
	for _, node := range e.Clients {
		allNodes = append(allNodes, string(node.Id))
	}
	graph, err := ParseGraph(e.Graph, allNodes)
	if err != nil {
		panic(err)
	}
	nodes := make([]NodeId, 0)
	for _, edge := range graph {
		var neighNode NodeId
		if edge.V1 == curId {
			neighNode = edge.V2
		}
		if edge.V2 == curId {
			neighNode = edge.V1
		}
		if neighNode != curId && neighNode != "" {
			nodes = append(nodes, neighNode)
		}
	}
	return nodes
}

func (e *CentralCfg) FindNodeBy(pkey NyPublicKey) *NodeId {
	for _, n := range e.Routers {
		if n.PubKey == pkey {
			return &n.Id
		}
	}
	for _, n := range e.Clients {
		if n.PubKey == pkey {
			return &n.Id
		}
	}
	return nil
}

func ExpandCentralConfig(cfg *CentralCfg) {
	// compatibility & convenience: advertise address as a host address (/32 or /128)
	for idx, node := range cfg.Routers {
		expandNodeAddresses(&node.NodeCfg)
		cfg.Routers[idx] = node
	}
	for idx, node := range cfg.Clients {
		expandNodeAddresses(&node.NodeCfg)
		cfg.Clients[idx] = node
	}
}

func expandNodeAddresses(node *NodeCfg) {
	prefixes := make(map[netip.Prefix]struct{}, len(node.Prefixes))
	for _, prefix := range node.Prefixes {
		prefixes[prefix.GetPrefix()] = struct{}{}
	}
	for _, addr := range node.Addresses {
		// Invalid entries are reported by CentralConfigValidator; AddrToPrefix
		// panics on them.
		if !addr.IsValid() {
			continue
		}
		prefix := AddrToPrefix(addr)
		if _, ok := prefixes[prefix]; ok {
			continue
		}
		advAddress := StaticPrefixHealth{
			Prefix: prefix,
			Metric: 0,
		}
		node.Prefixes = append([]PrefixHealthWrapper{{&advAddress}}, node.Prefixes...)
		prefixes[prefix] = struct{}{}
	}
}

func (e *CentralCfg) IsRouter(node NodeId) bool {
	idx := slices.IndexFunc(e.Routers, func(cfg RouterCfg) bool {
		return cfg.Id == node
	})
	return idx != -1
}

func (e *CentralCfg) IsClient(node NodeId) bool {
	idx := slices.IndexFunc(e.Clients, func(cfg ClientCfg) bool {
		return cfg.Id == node
	})
	return idx != -1
}

func (e *CentralCfg) IsNode(node NodeId) bool {
	return e.IsRouter(node) || e.IsClient(node)
}

func (e *CentralCfg) GetNode(node NodeId) NodeCfg {
	val := e.TryGetNode(node)
	if val == nil {
		panic("node " + string(node) + " not found")
	}
	return *val
}

func (e *CentralCfg) TryGetNode(node NodeId) *NodeCfg {
	idx := slices.IndexFunc(e.Routers, func(cfg RouterCfg) bool {
		return cfg.Id == node
	})
	if idx == -1 {
		idx = slices.IndexFunc(e.Clients, func(cfg ClientCfg) bool {
			return cfg.Id == node
		})
		if idx == -1 {
			return nil
		}
		return &e.Clients[idx].NodeCfg
	}
	return &e.Routers[idx].NodeCfg
}

func (e *CentralCfg) GetRouter(node NodeId) RouterCfg {
	idx := slices.IndexFunc(e.Routers, func(cfg RouterCfg) bool {
		return cfg.Id == node
	})
	if idx == -1 {
		panic("router " + string(node) + " not found")
	}

	return e.Routers[idx]
}

func (e *CentralCfg) GetClient(node NodeId) ClientCfg {
	idx := slices.IndexFunc(e.Clients, func(cfg ClientCfg) bool {
		return cfg.Id == node
	})
	if idx == -1 {
		panic("client " + string(node) + " not found")
	}

	return e.Clients[idx]
}
