package state

import (
	"encoding/base64"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
)

func TestParseGraph_SimpleGraph(t *testing.T) {
	nodes := []string{"1", "2", "3", "4", "5"}
	input := `1, 2
3, 4
1,3,5`
	pairs, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.NoError(t, err)
	assert.ElementsMatch(t, pairs, []Pair[NodeId, NodeId]{
		{"1", "2"},
		{"3", "4"},
		{"1", "3"},
		{"3", "5"},
		{"1", "5"},
	})
}

func TestParseGraph_Groups(t *testing.T) {
	nodes := []string{"1", "2", "3", "4", "5", "6", "7"}
	input := `a = 1,2
b=3,,,4
c=5,6
d=a,b
d,d
7,d`
	pairs, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.NoError(t, err)
	assert.ElementsMatch(t, pairs, []Pair[NodeId, NodeId]{
		// d,d
		{"1", "2"},
		{"1", "3"},
		{"1", "4"},
		{"2", "3"},
		{"2", "4"},
		{"3", "4"},
		// 7,d
		{"1", "7"},
		{"2", "7"},
		{"3", "7"},
		{"4", "7"},
	})
}

func TestParseGraph_Cycle(t *testing.T) {
	nodes := []string{}
	input := `a = b
b = c
c = a`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "cycle detected in graph: [a b c]")
}

func TestParseGraph_DupGroupName(t *testing.T) {
	nodes := []string{}
	input := `a = b
a = b
b = b`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "duplicate group name: a")
}

func TestParseGraph_SymbolError(t *testing.T) {
	nodes := []string{"1"}
	input := `a = 1
b = 2`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "2 is not a valid node/group")
}

func TestParseGraph_EmptyGroup(t *testing.T) {
	nodes := []string{"1"}
	input := `a =`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "node/group list must not be empty")
}

func TestParseGraph_GroupNameIsNodeName(t *testing.T) {
	nodes := []string{"1"}
	input := `1 = 1`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "group name must not be a node name: 1")
}

func TestParseGraph_InvalidGroupDefinition(t *testing.T) {
	nodes := []string{"1"}
	input := `a = 1 = b`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, ". group definition must contain one '='")
}

func TestParseGraph_Single(t *testing.T) {
	nodes := []string{"1", "2", "3", "4", "5"}
	input := `1`
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "invalid pairing, [1]")
}

func TestParseGraph_None(t *testing.T) {
	nodes := []string{"1", "2", "3", "4", "5"}
	input := ``
	_, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.ErrorContains(t, err, "node/group list must not be empty")
}

func TestParseGraph_GroupsDeep(t *testing.T) {
	nodes := []string{"1", "2", "3", "4", "5", "6", "7"}
	input := `a = 1,2
b = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
c = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
d = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
e = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
f = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
g = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
h = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
i = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
j = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
k = a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a
k,k,3`
	pairs, err := ParseGraph(strings.Split(input, "\n"), nodes)
	assert.NoError(t, err)
	assert.ElementsMatch(t, pairs, []Pair[NodeId, NodeId]{
		{"1", "2"},
		{"1", "3"},
		{"2", "3"},
	})
}

func failGraph(t *testing.T, graph string) {
	_, err := ParseGraph(strings.Split(graph, "\n"), []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"})
	assert.Error(t, err)
}

func TestParseGraph_InvalidGraph(t *testing.T) {
	failGraph(t, `this graph is a baddie`)
	failGraph(t, `=========,,,,`)
	failGraph(t, `#`)
	failGraph(t, `\n\n\n\n\n\n`)
	failGraph(t, `1`)
	failGraph(t, `1,2,3,4,5,6,a`)
	failGraph(t, `1,2,3,4,5,6,7,8,9,10,11,12,13,14,15`)
	failGraph(t, `,,,,,,,,,,,,,,,,`)
	failGraph(t, `a=a`)
}

func TestExpandCentralConfigIsIdempotent(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	cfg := CentralCfg{
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{
				Id:        "router",
				Addresses: []netip.Addr{addr},
			},
		}},
	}

	ExpandCentralConfig(&cfg)
	ExpandCentralConfig(&cfg)

	if assert.Len(t, cfg.Routers[0].Prefixes, 1) {
		assert.Equal(t, AddrToPrefix(addr), cfg.Routers[0].Prefixes[0].GetPrefix())
	}
}

func TestTunablesOverridesParse(t *testing.T) {
	var cfg LocalCfg
	src := `
router_tunables:
  probe_delay: 1500ms
  probe_recovery_delay: 2s
  probe_discovery_delay: 15s
  probe_hot_links: 6
  max_link_candidates: 128
  link_quarantine_max_delay: 30m
  gc_delay: 2s
  link_dead_threshold: 8s
  probe_timeout: 3s
  route_expiry_time: 30s
  route_switch_hold: 4s
  no_endpoint_warn_interval: 2h
  handshake_stale_warn: 130s
  handshake_stale_demote: 145s
  handshake_stale_debounce: 10s
  handshake_stale_warn_interval: 30m
  loss_metric_gain: 0.9
  loss_metric_cap: 12.5
  loss_demotion_threshold: 0.5
  link_switch_deadband: 1.25
  hop_cost: 7
  route_switch_min_improvement: 600
`
	assert.NoError(t, yaml.Unmarshal([]byte(src), &cfg))
	tr := cfg.Tunables
	if assert.NotNil(t, tr) {
		assert.Equal(t, 1500*time.Millisecond, *tr.ProbeDelay)
		assert.Equal(t, 2*time.Second, *tr.ProbeRecoveryDelay)
		assert.Equal(t, 15*time.Second, *tr.ProbeDiscoveryDelay)
		assert.Equal(t, 6, *tr.ProbeHotLinks)
		assert.Equal(t, 128, *tr.MaxLinkCandidates)
		assert.Equal(t, 30*time.Minute, *tr.LinkQuarantineMaxDelay)
		assert.Equal(t, 2*time.Second, *tr.GcDelay)
		assert.Equal(t, 8*time.Second, *tr.LinkDeadThreshold)
		assert.Equal(t, 3*time.Second, *tr.ProbeTimeout)
		assert.Equal(t, 30*time.Second, *tr.RouteExpiryTime)
		assert.Equal(t, 4*time.Second, *tr.RouteSwitchHold)
		assert.Equal(t, 2*time.Hour, *tr.NoEndpointWarnInterval)
		assert.Equal(t, 130*time.Second, *tr.HandshakeStaleWarn)
		assert.Equal(t, 145*time.Second, *tr.HandshakeStaleDemote)
		assert.Equal(t, 10*time.Second, *tr.HandshakeStaleDebounce)
		assert.Equal(t, 30*time.Minute, *tr.HandshakeStaleWarnInterval)
		assert.Equal(t, 0.9, *tr.LossMetricGain)
		assert.Equal(t, 12.5, *tr.LossMetricCap)
		assert.Equal(t, 0.5, *tr.LossDemotionThreshold)
		assert.Equal(t, 1.25, *tr.LinkSwitchDeadband)
		assert.Equal(t, uint32(7), *tr.HopCost)
		assert.Equal(t, uint32(600), *tr.RouteSwitchMinImprovement)
	}
}

func TestTunablesOverridesAbsentNil(t *testing.T) {
	var cfg LocalCfg
	assert.NoError(t, yaml.Unmarshal([]byte("id: node\nport: 1\n"), &cfg))
	assert.Nil(t, cfg.Tunables)
	def := DefaultRouterTunables()
	ApplyTunablesOverrides(&def, cfg.Tunables)
	assert.Equal(t, DefaultRouterTunables(), def)
}

func TestMemoryKnobsYAML(t *testing.T) {
	var cfg LocalCfg
	src := `
message_buffer_budget: 2048
memory_idle_release: 2m30s
`
	assert.NoError(t, yaml.Unmarshal([]byte(src), &cfg))
	if assert.NotNil(t, cfg.MessageBufferBudget) {
		assert.Equal(t, 2048, *cfg.MessageBufferBudget)
	}
	if assert.NotNil(t, cfg.MemoryIdleRelease) {
		assert.Equal(t, 2*time.Minute+30*time.Second, *cfg.MemoryIdleRelease)
	}

	var absent LocalCfg
	assert.NoError(t, yaml.Unmarshal([]byte("id: node\nport: 1\n"), &absent))
	assert.Nil(t, absent.MessageBufferBudget)
	assert.Nil(t, absent.MemoryIdleRelease)

	out, err := yaml.Marshal(LocalCfg{})
	assert.NoError(t, err)
	assert.NotContains(t, string(out), "message_buffer_budget")
	assert.NotContains(t, string(out), "memory_idle_release")
}

func TestTunablesOverridesRejected(t *testing.T) {
	cases := []string{
		"router_tunables:\n  probe_delay: 0s\n",
		"router_tunables:\n  probe_recovery_delay: -1s\n",
		"router_tunables:\n  probe_discovery_delay: 0s\n",
		"router_tunables:\n  gc_delay: -1s\n",
		"router_tunables:\n  route_expiry_time: 0s\n",
		"router_tunables:\n  no_endpoint_warn_interval: 0s\n",
		"router_tunables:\n  handshake_stale_debounce: 0s\n",
		"router_tunables:\n  handshake_stale_warn_interval: -1s\n",
		"router_tunables:\n  probe_timeout: 11s\n",
		"router_tunables:\n  probe_timeout: -1s\n",
		"router_tunables:\n  loss_metric_gain: 101\n",
		"router_tunables:\n  loss_metric_gain: -0.1\n",
		"router_tunables:\n  loss_metric_cap: 0.9\n",
		"router_tunables:\n  loss_demotion_threshold: 1\n",
		"router_tunables:\n  loss_demotion_threshold: -0.1\n",
		"router_tunables:\n  link_switch_deadband: 0.9\n",
		"router_tunables:\n  route_switch_min_improvement: 10000001\n",
		"router_tunables:\n  route_switch_hold: -1s\n",
		"router_tunables:\n  probe_hot_links: 0\n",
		"router_tunables:\n  max_link_candidates: 0\n",
		"router_tunables:\n  link_quarantine_max_delay: 0s\n",
		"router_tunables:\n  link_quarantine_max_delay: 1s\n",
		"router_tunables:\n  handshake_stale_warn: 151s\n  handshake_stale_demote: 150s\n",
		"router_tunables:\n  handshake_stale_warn: 160s\n",
		"router_tunables:\n  link_dead_threshold: 1ms\n",
		"router_tunables:\n  loss_metric_gain: .nan\n",
		"router_tunables:\n  loss_metric_cap: .inf\n",
		"router_tunables:\n  loss_demotion_threshold: -.inf\n",
		"router_tunables:\n  link_switch_deadband: .nan\n",
	}
	for _, src := range cases {
		var cfg LocalCfg
		if !assert.NoError(t, yaml.Unmarshal([]byte(src), &cfg), src) {
			continue
		}
		node := LocalCfg{Id: "node", Port: PortSpec{1}, Key: NyPrivateKey{1}}
		node.Tunables = cfg.Tunables
		assert.Error(t, NodeConfigValidator(nil, &node), src)
	}
}

func TestTunablesOverridesHappyPath(t *testing.T) {
	var cfg LocalCfg
	src := "router_tunables:\n  probe_timeout: 5s\n  loss_demotion_threshold: 0.25\n"
	assert.NoError(t, yaml.Unmarshal([]byte(src), &cfg))
	node := LocalCfg{Id: "node", Port: PortSpec{1}, Key: NyPrivateKey{1}}
	node.Tunables = cfg.Tunables
	assert.NoError(t, NodeConfigValidator(nil, &node))
	def := DefaultRouterTunables()
	ApplyTunablesOverrides(&def, cfg.Tunables)
	assert.Equal(t, 5*time.Second, def.ProbeTimeout)
	assert.Equal(t, 0.25, def.LossDemotionThreshold)
	assert.Equal(t, DefaultRouterTunables().LossMetricGain, def.LossMetricGain)
	assert.Equal(t, uint32(500), DefaultRouterTunables().RouteSwitchMinImprovement)
	assert.Equal(t, uint32(200), DefaultRouterTunables().HopCost)
	var cfg2 LocalCfg
	src2 := "router_tunables:\n  handshake_stale_warn: 160s\n  handshake_stale_demote: 0s\n"
	assert.NoError(t, yaml.Unmarshal([]byte(src2), &cfg2))
	node2 := LocalCfg{Id: "node", Port: PortSpec{1}, Key: NyPrivateKey{1}}
	node2.Tunables = cfg2.Tunables
	assert.NoError(t, NodeConfigValidator(nil, &node2))
}

func TestTunablesDefaultsLossMetric(t *testing.T) {
	def := DefaultRouterTunables()
	assert.Equal(t, 10.0, def.LossMetricGain)
	assert.Equal(t, 10.0, def.LossMetricCap)
	assert.Equal(t, 1.1, def.LinkSwitchDeadband, "the deadband default is unchanged")
}

func goldenObfProfile() *ObfProfile {
	return &ObfProfile{
		Jc:   5,
		Jmin: 250,
		Jmax: 800,
		S1:   32,
		S2:   28,
		S3:   20,
		S4:   16,
		H1:   ObfHeaderRange{Min: 100, Max: 5000000},
		H2:   ObfHeaderRange{Min: 10000000, Max: 200000000},
		H3:   ObfHeaderRange{Min: 400000000, Max: 800000000},
		H4:   ObfHeaderRange{Min: 1000000000, Max: 2100000000},
	}
}

func awg31ObfProfile() *ObfProfile {
	p := goldenObfProfile()
	p.S1, p.S2, p.S3, p.S4 = 16, 16, 16, 16
	p.HeaderProtectionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n", device.HeaderCipherKeySize)))
	p.ContentPaddingAddition = ObfRange16{Min: 2, Max: 8}
	p.RandomTrailers = true
	p.DisableCookies = true
	return p
}

func TestObfProfileValidateAWG31(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n", device.HeaderCipherKeySize)))

	t.Run("full 3.1 profile is accepted", func(t *testing.T) {
		assert.NoError(t, awg31ObfProfile().Validate())
	})
	t.Run("header protection key is accepted over 2.0 prefixes", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = key
		assert.NoError(t, p.Validate())
	})
	t.Run("header protection key of the wrong length", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n", device.HeaderCipherKeySize-1)))
		assert.ErrorContains(t, p.Validate(), "header_protection_key")
	})
	t.Run("header protection key that is not base64", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = "not base64!"
		assert.ErrorContains(t, p.Validate(), "header_protection_key")
	})
	t.Run("header protection key that is all zeroes", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = base64.StdEncoding.EncodeToString(make([]byte, device.HeaderCipherKeySize))
		err := p.Validate()
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), "header_protection_key")
			assert.Contains(t, err.Error(), "all zeroes")
		}
	})
	t.Run("header protection key below the s nonce floor", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = key
		p.S3 = device.HeaderCipherNonceSize - 1
		assert.ErrorContains(t, p.Validate(), "s3")
	})
	t.Run("header protection key at the s nonce floor", func(t *testing.T) {
		p := goldenObfProfile()
		p.HeaderProtectionKey = key
		p.S3 = device.HeaderCipherNonceSize
		assert.NoError(t, p.Validate())
	})
	t.Run("s prefixes below the nonce floor stay valid without header protection", func(t *testing.T) {
		p := goldenObfProfile()
		p.S1, p.S2, p.S3, p.S4 = 0, 0, 0, 0
		assert.NoError(t, p.Validate())
	})
	t.Run("content padding range is accepted", func(t *testing.T) {
		p := goldenObfProfile()
		p.ContentPaddingAddition = ObfRange16{Min: 2, Max: 8}
		assert.NoError(t, p.Validate())
	})
	t.Run("unset content padding is accepted", func(t *testing.T) {
		p := goldenObfProfile()
		assert.Equal(t, ObfRange16{}, p.ContentPaddingAddition)
		assert.NoError(t, p.Validate())
	})
	t.Run("inverted content padding", func(t *testing.T) {
		p := goldenObfProfile()
		p.ContentPaddingAddition = ObfRange16{Min: 8, Max: 2}
		assert.ErrorContains(t, p.Validate(), "content_padding_addition")
	})
	t.Run("content padding with only a lower bound", func(t *testing.T) {
		p := goldenObfProfile()
		p.ContentPaddingAddition = ObfRange16{Min: 2, Max: 0}
		assert.ErrorContains(t, p.Validate(), "content_padding_addition")
	})
	t.Run("content padding with only an upper bound", func(t *testing.T) {
		p := goldenObfProfile()
		p.ContentPaddingAddition = ObfRange16{Min: 0, Max: 8}
		assert.ErrorContains(t, p.Validate(), "content_padding_addition")
	})
	t.Run("random trailers with uniform s", func(t *testing.T) {
		p := goldenObfProfile()
		p.S1, p.S2, p.S3, p.S4 = 16, 16, 16, 16
		p.RandomTrailers = true
		assert.NoError(t, p.Validate())
	})
	t.Run("random trailers with unequal s", func(t *testing.T) {
		p := goldenObfProfile()
		p.RandomTrailers = true
		assert.ErrorContains(t, p.Validate(), "random_trailers")
	})
	t.Run("underlay mtu is accepted at its bounds", func(t *testing.T) {
		for _, underlayMTU := range []uint32{1280, 1500, 65535} {
			p := goldenObfProfile()
			p.UnderlayMTU = underlayMTU
			assert.NoError(t, p.Validate())
		}
	})
	t.Run("unset underlay mtu is accepted", func(t *testing.T) {
		p := goldenObfProfile()
		assert.Equal(t, uint32(0), p.UnderlayMTU)
		assert.NoError(t, p.Validate())
	})
	t.Run("underlay mtu below the ipv4 minimum", func(t *testing.T) {
		p := goldenObfProfile()
		p.UnderlayMTU = 1279
		assert.ErrorContains(t, p.Validate(), "underlay_mtu must be 0 or between 1280 and 65535")
	})
	t.Run("underlay mtu above uint16 max", func(t *testing.T) {
		p := goldenObfProfile()
		p.UnderlayMTU = 65536
		assert.ErrorContains(t, p.Validate(), "underlay_mtu must be 0 or between 1280 and 65535")
	})
}

func TestObfProfileYAML(t *testing.T) {
	awg31Keys := []string{
		"header_protection_key",
		"content_padding_addition",
		"random_trailers",
		"disable_cookies",
	}

	t.Run("2.0 profile omits 3.x keys", func(t *testing.T) {
		out, err := yaml.Marshal(goldenObfProfile())
		assert.NoError(t, err)
		for _, key := range awg31Keys {
			assert.NotContains(t, string(out), key)
		}
	})
	t.Run("3.1 profile round-trips", func(t *testing.T) {
		p := awg31ObfProfile()
		out, err := yaml.Marshal(p)
		assert.NoError(t, err)
		for _, key := range awg31Keys {
			assert.Contains(t, string(out), key)
		}
		assert.Contains(t, string(out), "content_padding_addition:\n  min: 2\n  max: 8\n")
		var got ObfProfile
		assert.NoError(t, yaml.Unmarshal(out, &got))
		assert.Equal(t, *p, got)
	})
}

func TestObfProfileValidate(t *testing.T) {
	assert.NoError(t, goldenObfProfile().Validate())
	assert.NoError(t, (&ObfProfile{}).Validate())

	t.Run("s1 above uint16", func(t *testing.T) {
		p := goldenObfProfile()
		p.S1 = 70000
		assert.ErrorContains(t, p.Validate(), "s1")
	})
	t.Run("s4 above uint16", func(t *testing.T) {
		p := goldenObfProfile()
		p.S4 = 65536
		assert.ErrorContains(t, p.Validate(), "s4")
	})
	t.Run("s4 at uint16 max exceeds the default-mtu budget", func(t *testing.T) {
		p := goldenObfProfile()
		p.S4 = 65535
		err := p.Validate()
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), "s4")
			assert.Contains(t, err.Error(), "default mtu")
		}
	})
	t.Run("s prefix at the budget boundary is accepted", func(t *testing.T) {
		p := goldenObfProfile()
		p.S1 = maxObfSPrefix()
		assert.NoError(t, p.Validate())
	})
	t.Run("jc above the junk count cap", func(t *testing.T) {
		p := goldenObfProfile()
		p.Jc = 4000000000
		assert.ErrorContains(t, p.Validate(), "jc")
	})
	t.Run("jmin above the junk size cap", func(t *testing.T) {
		p := goldenObfProfile()
		p.Jmin = maxObfJunkSize + 1
		p.Jmax = maxObfJunkSize + 1
		assert.ErrorContains(t, p.Validate(), "jmin")
	})
	t.Run("jmax above the junk size cap", func(t *testing.T) {
		p := goldenObfProfile()
		p.Jmax = 4000000000
		assert.ErrorContains(t, p.Validate(), "jmax")
	})
	t.Run("junk caps are inclusive", func(t *testing.T) {
		p := goldenObfProfile()
		p.Jc = maxObfJunkCount
		p.Jmin = 64
		p.Jmax = maxObfJunkSize
		assert.NoError(t, p.Validate())
	})
	t.Run("largest genesis preset is accepted", func(t *testing.T) {
		// amnezigo's presets top out at Jc=10, Jmin=300, Jmax=1100, S4=40;
		// random draws stay in Jc<11 and junk 64..1024.
		p := goldenObfProfile()
		p.Jc = 10
		p.Jmin = 300
		p.Jmax = 1100
		p.S4 = 40
		assert.NoError(t, p.Validate())
	})
	t.Run("overlapping headers", func(t *testing.T) {
		p := goldenObfProfile()
		p.H4 = ObfHeaderRange{Min: 1, Max: 150}
		assert.ErrorContains(t, p.Validate(), "overlaps")
	})
	t.Run("adjacent headers", func(t *testing.T) {
		p := goldenObfProfile()
		p.H4 = ObfHeaderRange{Min: 200000001, Max: 300000000}
		assert.NoError(t, p.Validate())
	})
	t.Run("zero ranges are unset", func(t *testing.T) {
		p := &ObfProfile{
			H1: ObfHeaderRange{},
			H2: ObfHeaderRange{},
			H3: ObfHeaderRange{},
			H4: ObfHeaderRange{},
		}
		assert.NoError(t, p.Validate())
	})
	t.Run("empty profile resolves to vanilla headers", func(t *testing.T) {
		assert.NoError(t, (&ObfProfile{}).Validate())
	})
	t.Run("vanilla slot mapping is slot indexed", func(t *testing.T) {
		p := &ObfProfile{H1: ObfHeaderRange{Min: 1, Max: 1}}
		assert.NoError(t, p.Validate())
	})
	t.Run("configured range collides with an unset slot", func(t *testing.T) {
		p := &ObfProfile{H1: ObfHeaderRange{Min: 2, Max: 2}}
		err := p.Validate()
		if assert.Error(t, err) {
			assert.Contains(t, err.Error(), "h1 (2-2) overlaps h2 (2-2)")
		}
	})
}

func TestObfPeerParamsValidate(t *testing.T) {
	validSpec := "<b 0xc0ff><b 0x00000001><b 0x08><r 8><b 0x00><b 0x00><b 0x0040><b 0x00><b 0x01><t><r 40>"
	assert.NoError(t, (&ObfPeerParams{
		Protocol: "quic",
		I1:       validSpec,
		I2:       "<b 0xff><d><t>",
		I3:       "<ds><dz 2><rc 4><rd 6>",
	}).Validate())
	assert.NoError(t, (&ObfPeerParams{}).Validate())

	for _, spec := range []string{"<r -8>", "<rc -1>", "<rd -2>", "<dz -3>", "<b 0xff><r -1>"} {
		p := &ObfPeerParams{I4: spec}
		assert.Error(t, p.Validate(), spec)
	}
	for _, spec := range []string{"<r>", "<r x>", "<nope 1>", "<>", "<b>", "<b 0xabc>", "<b zz>", "<r 8"} {
		p := &ObfPeerParams{I5: spec}
		assert.Error(t, p.Validate(), spec)
	}

	overflow := fmt.Sprintf("<r %d><r 1>", math.MaxInt)
	p := &ObfPeerParams{I1: overflow}
	assert.Error(t, p.Validate())

	// The chain is rendered into one datagram, so the fixed length is bounded
	// by the device message buffer (genesis emits under 1.2 KB).
	for _, spec := range []string{
		"<r 2000000000>",
		"<r 40000><r 40000>",
		fmt.Sprintf("<r %d>", maxObfSpecFixedLen+1),
		"<b 0x" + strings.Repeat("00", maxObfSpecFixedLen+1) + ">",
	} {
		p := &ObfPeerParams{I2: spec}
		assert.ErrorContains(t, p.Validate(), "device message limit", spec)
	}
	assert.NoError(t, (&ObfPeerParams{I1: fmt.Sprintf("<r %d>", maxObfSpecFixedLen)}).Validate())

	// Specs are interpolated verbatim into the line-based UAPI stream, so
	// control/non-ASCII bytes and text outside <...> tags are rejected.
	for _, spec := range []string{
		"\nprivate_key=0000000000000000000000000000000000000000000000000000000000000000",
		"<r 8>\nprivate_key=00",
		"<r 8>\r",
		"<r 8>\x00",
		"<r 8>\t",
		"<r\t8>",
		"привет",
		"16-28-100-4",
		"<r 8>text",
		">",
		"<r 8><",
		"<r 8 9>",
	} {
		p := &ObfPeerParams{I3: spec}
		assert.Error(t, p.Validate(), spec)
	}
	assert.NoError(t, (&ObfPeerParams{I3: " <r 8> <rc 4><rd 2> "}).Validate())
}

func TestExpandCentralConfigSkipsInvalidAddresses(t *testing.T) {
	valid := netip.MustParseAddr("192.0.2.1")
	cfg := CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:        "router",
			Addresses: []netip.Addr{{}, valid},
		},
	}}}

	assert.NotPanics(t, func() { ExpandCentralConfig(&cfg) })
	if assert.Len(t, cfg.Routers[0].Prefixes, 1) {
		assert.Equal(t, AddrToPrefix(valid), cfg.Routers[0].Prefixes[0].GetPrefix())
	}
}

func TestTunablesDefaultsMultiPort(t *testing.T) {
	def := DefaultRouterTunables()
	assert.Equal(t, 4, def.ProbeHotLinks)
	assert.Equal(t, 512, def.MaxLinkCandidates)
	assert.Equal(t, time.Hour, def.LinkQuarantineMaxDelay)
}
