package state

import (
	"encoding/base64"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/stretchr/testify/assert"
)

func TestNameValidator_Valid(t *testing.T) {
	assert.NoError(t, NameValidator("1"))
	assert.NoError(t, NameValidator("ab_cd"))
	assert.NoError(t, NameValidator("abcd-a.com"))
}

func TestNameValidator_Invalid(t *testing.T) {
	assert.Error(t, NameValidator("1A"))
	assert.Error(t, NameValidator("node name"))
	assert.Error(t, NameValidator(""))
	assert.Error(t, NameValidator("\t"))
	assert.Error(t, NameValidator("abcd-a.com\\hi"))
	assert.Error(t, NameValidator(strings.Repeat("a", 200)))
}

func TestNodeConfigValidator_DnsResolver(t *testing.T) {
	assert.NoError(t, NodeConfigValidator(nil, &LocalCfg{
		Id:           "valid-node",
		Port:         PortSpec{5},
		Key:          [32]byte{1},
		DnsResolvers: []string{"1.1.1.1:53"},
	}))
	assert.NoError(t, NodeConfigValidator(nil, &LocalCfg{
		Id:   "valid-node",
		Port: PortSpec{5},
		Key:  [32]byte{1},
	}))
	assert.Error(t, NodeConfigValidator(nil, &LocalCfg{
		Id:           "invalid-node",
		Port:         PortSpec{5},
		Key:          [32]byte{1},
		DnsResolvers: []string{"google.com"},
	}))
	assert.Error(t, NodeConfigValidator(nil, &LocalCfg{
		Id:           "invalid-node",
		Port:         PortSpec{5},
		Key:          [32]byte{1},
		DnsResolvers: []string{"google.com:53"},
	}))
	assert.Error(t, NodeConfigValidator(nil, &LocalCfg{
		Id:           "invalid-node",
		Port:         PortSpec{5},
		Key:          [32]byte{1},
		DnsResolvers: []string{"1.1.1.1"},
	}))
}

func TestNodeConfigValidator_RejectsEmptyDistributionKey(t *testing.T) {
	err := NodeConfigValidator(nil, &LocalCfg{
		Id:   "valid-node",
		Port: PortSpec{5},
		Key:  [32]byte{1},
		Dist: &LocalDistributionCfg{Url: "https://example.com/bundle"},
	})
	assert.ErrorContains(t, err, "dist.key must not be empty")
}

func TestCentralConfigValidator_RejectsEmptyDistributionKey(t *testing.T) {
	err := CentralConfigValidator(&CentralCfg{
		Dist: &DistributionCfg{Repos: []string{"https://example.com/bundle"}},
	})
	assert.ErrorContains(t, err, "dist.key must not be empty")
}

func TestNodeConfigValidator_TunlessMode(t *testing.T) {
	base := LocalCfg{
		Id:    "relay",
		Port:  PortSpec{57175},
		Key:   [32]byte{1},
		NoTun: true,
	}
	assert.NoError(t, NodeConfigValidator(nil, &base))

	base.UseSystemRouting = true
	assert.ErrorContains(t, NodeConfigValidator(nil, &base), "no_tun cannot be used with use_system_routing")

	base.UseSystemRouting = false
	central := CentralCfg{
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{Id: base.Id, PubKey: base.Key.Pubkey()},
		}},
	}
	assert.NoError(t, NodeConfigValidator(&central, &base))

	central.Routers[0].Addresses = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	assert.ErrorContains(t, NodeConfigValidator(&central, &base), "cannot advertise addresses or prefixes")

	central.Routers[0].Addresses = nil
	central.Routers[0].Prefixes = []PrefixHealthWrapper{{
		PrefixHealth: &StaticPrefixHealth{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
	}}
	assert.ErrorContains(t, NodeConfigValidator(&central, &base), "cannot advertise addresses or prefixes")
}

func TestCentralConfigValidator_OverlappingPrefix(t *testing.T) {
	cfg := &CentralCfg{
		Routers: []RouterCfg{
			{
				NodeCfg: NodeCfg{
					Id:     "node1",
					PubKey: GenerateKey().Pubkey(),
					Prefixes: []PrefixHealthWrapper{
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/32"),
								Metric: 0,
							},
						},
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.0/24"),
								Metric: 0,
							},
						},
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/8"),
								Metric: 0,
							},
						},
					},
				},
			},
		},
	}
	assert.NoError(t, CentralConfigValidator(cfg))
}

func TestCentralConfigValidator_Endpoint(t *testing.T) {
	cfg := &CentralCfg{
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{Id: "node1", PubKey: GenerateKey().Pubkey()},
			Endpoints: []string{
				"example.com",
				"example.com:57175",
				"192.0.2.1",
				"[2001:db8::1]:57175",
				"203.0.113.7:45300-45320",
			},
		}},
	}
	assert.NoError(t, CentralConfigValidator(cfg))

	cfg.Routers[0].Endpoints = []string{"203.0.113.7:45320-45300"}
	assert.ErrorContains(t, CentralConfigValidator(cfg), "invalid endpoint")

	cfg.Routers[0].Endpoints = []string{"http://example.com"}
	assert.ErrorContains(t, CentralConfigValidator(cfg), "invalid endpoint")
}

func TestNodeConfigValidator_LinkCandidates(t *testing.T) {
	key := GenerateKey()
	peerKey := GenerateKey()
	nonPeerKey := GenerateKey()

	central := func(peerEndpoints, nonPeerEndpoints []string) *CentralCfg {
		return &CentralCfg{
			Graph: []string{"node1, node2"},
			Routers: []RouterCfg{
				{NodeCfg: NodeCfg{Id: "node1", PubKey: key.Pubkey()}},
				{NodeCfg: NodeCfg{Id: "node2", PubKey: peerKey.Pubkey()}, Endpoints: peerEndpoints},
				{NodeCfg: NodeCfg{Id: "node3", PubKey: nonPeerKey.Pubkey()}, Endpoints: nonPeerEndpoints},
			},
		}
	}
	node := func(ports PortSpec, tunables *TunablesOverrides) *LocalCfg {
		return &LocalCfg{Id: "node1", Port: ports, Key: key, Tunables: tunables}
	}

	t.Run("limit reached", func(t *testing.T) {
		cfg := central([]string{candPortRange("203.0.113.7", 45300, 45555)}, nil)
		assert.NoError(t, NodeConfigValidator(cfg, node(PortSpec{57175, 57176}, nil)))
	})

	t.Run("over the limit", func(t *testing.T) {
		cfg := central([]string{candPortRange("203.0.113.7", 45300, 45556)}, nil)
		err := NodeConfigValidator(cfg, node(PortSpec{57175, 57176}, nil))
		assert.ErrorContains(t, err, "router node2 has 514 link candidates (2 listen ports x 257 endpoint ports), more than max_link_candidates = 512")
	})

	t.Run("override raises the limit", func(t *testing.T) {
		cfg := central([]string{candPortRange("203.0.113.7", 45300, 45556)}, nil)
		tunables := &TunablesOverrides{MaxLinkCandidates: new(1024)}
		assert.NoError(t, NodeConfigValidator(cfg, node(PortSpec{57175, 57176}, tunables)))
	})

	t.Run("non-peer router is not counted", func(t *testing.T) {
		cfg := central(
			[]string{candPortRange("203.0.113.7", 45300, 45555)},
			[]string{candPortRange("203.0.113.8", 45300, 46000)},
		)
		assert.NoError(t, NodeConfigValidator(cfg, node(PortSpec{57175, 57176}, nil)))
	})

	t.Run("range counts by its size", func(t *testing.T) {
		cfg := central([]string{"example.com:45300-45302"}, nil)
		assert.NoError(t, NodeConfigValidator(cfg, node(PortSpec{57175, 57176, 57177}, nil)))

		cfg = central([]string{"example.com:45300-45302"}, nil)
		tunables := &TunablesOverrides{MaxLinkCandidates: new(8)}
		err := NodeConfigValidator(cfg, node(PortSpec{57175, 57176, 57177}, tunables))
		assert.ErrorContains(t, err, "9 link candidates (3 listen ports x 3 endpoint ports)")
	})
}

func candPortRange(host string, minPort, maxPort int) string {
	return host + ":" + strconv.Itoa(minPort) + "-" + strconv.Itoa(maxPort)
}

func TestCentralConfigValidator_PassiveClientNonStaticPrefix(t *testing.T) {
	cfg := &CentralCfg{
		Clients: []ClientCfg{
			{
				NodeCfg: NodeCfg{
					Id:     "client1",
					PubKey: GenerateKey().Pubkey(),
					Prefixes: []PrefixHealthWrapper{
						{
							PrefixHealth: &PingPrefixHealth{
								Prefix: netip.MustParsePrefix("10.0.0.0/24"),
								Addr:   netip.MustParseAddr("10.0.0.1"),
							},
						},
					},
				},
			},
		},
	}
	assert.Error(t, CentralConfigValidator(cfg))
	assert.Contains(t, CentralConfigValidator(cfg).Error(), "passive clients may not advertise non-static prefixes")

	cfg.Clients[0].Prefixes[0] = PrefixHealthWrapper{
		PrefixHealth: &StaticPrefixHealth{
			Prefix: netip.MustParsePrefix("10.0.0.0/24"),
			Metric: 0,
		},
	}
	assert.NoError(t, CentralConfigValidator(cfg))
}

func TestCentralConfigValidator_DuplicatePrefix(t *testing.T) {
	cfg := &CentralCfg{
		Routers: []RouterCfg{
			{
				NodeCfg: NodeCfg{
					Id:     "node1",
					PubKey: GenerateKey().Pubkey(),
					Prefixes: []PrefixHealthWrapper{
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/32"),
								Metric: 0,
							},
						},
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/24"),
								Metric: 0,
							},
						},
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/32"),
								Metric: 0,
							},
						},
					},
				},
			},
		},
	}
	assert.Error(t, CentralConfigValidator(cfg))
}

func TestNodeConfigValidator_TunKnobs(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	tests := []struct {
		name      string
		tunQueues *int
		txQueueLn *int
		wantErr   string
	}{
		{name: "unset"},
		{name: "tun_queues lower bound", tunQueues: intPtr(1)},
		{name: "tun_queues upper bound", tunQueues: intPtr(32)},
		{name: "tun_queues zero", tunQueues: intPtr(0), wantErr: "tun_queues must be between 1 and 32, got 0"},
		{name: "tun_queues above upper bound", tunQueues: intPtr(33), wantErr: "tun_queues must be between 1 and 32, got 33"},
		{name: "tun_queues negative", tunQueues: intPtr(-1), wantErr: "tun_queues must be between 1 and 32, got -1"},
		{name: "tun_txqueuelen kernel default", txQueueLn: intPtr(0)},
		{name: "tun_txqueuelen upper bound", txQueueLn: intPtr(1 << 20)},
		{name: "tun_txqueuelen negative", txQueueLn: intPtr(-1), wantErr: "tun_txqueuelen must be between 0 and 1048576, got -1"},
		{name: "tun_txqueuelen above upper bound", txQueueLn: intPtr(1<<20 + 1), wantErr: "tun_txqueuelen must be between 0 and 1048576, got 1048577"},
		{name: "both at bounds", tunQueues: intPtr(32), txQueueLn: intPtr(1 << 20)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NodeConfigValidator(nil, &LocalCfg{
				Id:            "valid-node",
				Port:          PortSpec{5},
				Key:           [32]byte{1},
				TunQueues:     tt.tunQueues,
				TunTxQueueLen: tt.txQueueLn,
			})
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestNodeConfigValidator_MemoryKnobs(t *testing.T) {
	intPtr := func(v int) *int { return &v }
	durPtr := func(v time.Duration) *time.Duration { return &v }
	tests := []struct {
		name        string
		budget      *int
		idleRelease *time.Duration
		wantErr     string
	}{
		{name: "unset"},
		{name: "valid budget", budget: intPtr(1024)},
		{name: "budget minimum", budget: intPtr(1)},
		{name: "budget zero", budget: intPtr(0), wantErr: "message_buffer_budget must be at least 1, got 0"},
		{name: "budget negative", budget: intPtr(-5), wantErr: "message_buffer_budget must be at least 1, got -5"},
		{name: "valid idle release", idleRelease: durPtr(time.Minute)},
		{name: "idle release zero", idleRelease: durPtr(0), wantErr: "memory_idle_release must be greater than 0, got 0s"},
		{name: "idle release negative", idleRelease: durPtr(-time.Second), wantErr: "memory_idle_release must be greater than 0, got -1s"},
		{name: "both valid", budget: intPtr(4096), idleRelease: durPtr(10 * time.Minute)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NodeConfigValidator(nil, &LocalCfg{
				Id:                  "valid-node",
				Port:                PortSpec{5},
				Key:                 [32]byte{1},
				MessageBufferBudget: tt.budget,
				MemoryIdleRelease:   tt.idleRelease,
			})
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestCentralConfigValidator_AnycastPrefix(t *testing.T) {
	// Anycast routing allows the same prefix to be advertised by multiple nodes
	cfg := &CentralCfg{
		Routers: []RouterCfg{
			{
				NodeCfg: NodeCfg{
					Id:     "node1",
					PubKey: GenerateKey().Pubkey(),
					Prefixes: []PrefixHealthWrapper{
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/32"),
								Metric: 0,
							},
						},
					},
				},
			},
			{
				NodeCfg: NodeCfg{
					Id:     "node2",
					PubKey: GenerateKey().Pubkey(),
					Prefixes: []PrefixHealthWrapper{
						{
							&StaticPrefixHealth{
								Prefix: netip.MustParsePrefix("10.5.0.1/32"), // same prefix as node1 - this is valid for anycast
								Metric: 0,
							},
						},
					},
				},
			},
		},
	}
	assert.NoError(t, CentralConfigValidator(cfg))
}

func TestNodeConfigValidator_RejectsNonFiniteTunables(t *testing.T) {
	values := map[string]float64{
		"nan":  math.NaN(),
		"+inf": math.Inf(1),
		"-inf": math.Inf(-1),
	}
	fields := map[string]func(*TunablesOverrides, float64){
		"loss_metric_gain":        func(o *TunablesOverrides, v float64) { o.LossMetricGain = &v },
		"loss_metric_cap":         func(o *TunablesOverrides, v float64) { o.LossMetricCap = &v },
		"loss_demotion_threshold": func(o *TunablesOverrides, v float64) { o.LossDemotionThreshold = &v },
		"link_switch_deadband":    func(o *TunablesOverrides, v float64) { o.LinkSwitchDeadband = &v },
	}
	for field, set := range fields {
		for valueName, value := range values {
			t.Run(field+" "+valueName, func(t *testing.T) {
				o := &TunablesOverrides{}
				set(o, value)
				err := NodeConfigValidator(nil, &LocalCfg{
					Id:       "valid-node",
					Port:     PortSpec{5},
					Key:      [32]byte{1},
					Tunables: o,
				})
				assert.ErrorContains(t, err, field)
			})
		}
	}
}

func TestNodeConfigValidator_InterfaceName(t *testing.T) {
	validate := func(name string) error {
		return NodeConfigValidator(nil, &LocalCfg{
			Id:            "valid-node",
			Port:          PortSpec{5},
			Key:           [32]byte{1},
			InterfaceName: name,
		})
	}
	assert.NoError(t, validate("nylon0"))
	assert.NoError(t, validate("abcdefghijklmno"))
	assert.Error(t, validate("abcdefghijklmnop"))
	assert.Error(t, validate("nylon/0"))
	assert.Error(t, validate("nylon:0"))
	assert.Error(t, validate("nylon 0"))
	assert.Error(t, validate("nylon\t0"))
}

func TestNodeConfigValidator_MTU(t *testing.T) {
	key := GenerateKey()
	central := &CentralCfg{
		Obf: &ObfProfile{S4: 10},
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{Id: "router", PubKey: key.Pubkey()},
		}},
	}
	largeS4 := &CentralCfg{
		Obf: &ObfProfile{S4: 65506},
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{Id: "router", PubKey: key.Pubkey()},
		}},
	}
	mtu := func(v uint16) *uint16 { return &v }
	tests := []struct {
		name    string
		mtu     *uint16
		central *CentralCfg
		wantErr bool
	}{
		{name: "unset"},
		{name: "unset with s4", central: central},
		{name: "unset with s4 above the default-mtu budget", central: largeS4, wantErr: true},
		{name: "zero", mtu: mtu(0), wantErr: true},
		{name: "below minimum", mtu: mtu(575), wantErr: true},
		{name: "minimum", mtu: mtu(576)},
		{name: "maximum without obf", mtu: mtu(65516)},
		{name: "above maximum without obf", mtu: mtu(65517), wantErr: true},
		{name: "maximum with s4", mtu: mtu(65506), central: central},
		{name: "above maximum with s4", mtu: mtu(65507), central: central, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &LocalCfg{Id: "router", Port: PortSpec{5}, Key: key, MTU: tt.mtu}
			err := NodeConfigValidator(tt.central, cfg)
			if tt.wantErr {
				assert.ErrorContains(t, err, "mtu must be between 576")
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestNodeConfigValidator_UnderlayMTU(t *testing.T) {
	key := GenerateKey()
	central := func(s4, underlayMTU uint32) *CentralCfg {
		return &CentralCfg{
			Obf: &ObfProfile{S4: s4, UnderlayMTU: underlayMTU},
			Routers: []RouterCfg{{
				NodeCfg: NodeCfg{Id: "router", PubKey: key.Pubkey()},
			}},
		}
	}
	mtu := func(v uint16) *uint16 { return &v }
	tests := []struct {
		name    string
		mtu     *uint16
		central *CentralCfg
		wantErr string
	}{
		{name: "undeclared key with s4 27", central: central(27, 0)},
		{name: "default mtu with s4 27", central: central(27, 1500), wantErr: "obf.underlay_mtu"},
		{name: "default mtu with s4 16", central: central(16, 1500)},
		{name: "1280-byte mtu with s4 27", mtu: mtu(1280), central: central(27, 1500)},
		{name: "1400-byte underlay with s4 12", central: central(12, 1400), wantErr: "obf.underlay_mtu"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &LocalCfg{Id: "router", Port: PortSpec{5}, Key: key, MTU: tt.mtu}
			err := NodeConfigValidator(tt.central, cfg)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestCentralConfigValidator_ObfAWG31(t *testing.T) {
	cfg := &CentralCfg{
		Obf: &ObfProfile{
			S1:             16,
			S2:             16,
			S3:             16,
			S4:             16,
			RandomTrailers: true,
		},
		Routers: []RouterCfg{{
			NodeCfg: NodeCfg{Id: "router1", PubKey: GenerateKey().Pubkey()},
		}},
	}
	assert.NoError(t, CentralConfigValidator(cfg))

	cfg.Obf.S3 = 15
	assert.ErrorContains(t, CentralConfigValidator(cfg), "invalid obf profile")
	assert.ErrorContains(t, CentralConfigValidator(cfg), "random_trailers")

	cfg.Obf.S3 = 16
	cfg.Obf.HeaderProtectionKey = base64.StdEncoding.EncodeToString(make([]byte, device.HeaderCipherKeySize))
	err := CentralConfigValidator(cfg)
	assert.ErrorContains(t, err, "invalid obf profile")
	assert.ErrorContains(t, err, "header_protection_key")
	assert.ErrorContains(t, err, "all zeroes")
}

func TestNodeConfigValidator_CentralKeyAndRole(t *testing.T) {
	key := GenerateKey()
	other := GenerateKey()

	matching := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{Id: "node1", PubKey: key.Pubkey()},
	}}}
	assert.NoError(t, NodeConfigValidator(matching, &LocalCfg{Id: "node1", Port: PortSpec{5}, Key: key}))

	wrongKey := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{Id: "node1", PubKey: other.Pubkey()},
	}}}
	err := NodeConfigValidator(wrongKey, &LocalCfg{Id: "node1", Port: PortSpec{5}, Key: key})
	assert.ErrorContains(t, err, "node1")
	assert.ErrorContains(t, err, "public key")

	clientOnly := &CentralCfg{Clients: []ClientCfg{{
		NodeCfg: NodeCfg{Id: "node1", PubKey: key.Pubkey()},
	}}}
	err = NodeConfigValidator(clientOnly, &LocalCfg{Id: "node1", Port: PortSpec{5}, Key: key})
	assert.ErrorContains(t, err, "must be configured as a router")
}

func TestCentralConfigValidator_PublicKeys(t *testing.T) {
	key := GenerateKey().Pubkey()

	err := CentralConfigValidator(&CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{Id: "router1"},
	}}})
	assert.ErrorContains(t, err, "router router1")
	assert.ErrorContains(t, err, "empty public key")

	err = CentralConfigValidator(&CentralCfg{Clients: []ClientCfg{{
		NodeCfg: NodeCfg{Id: "client1"},
	}}})
	assert.ErrorContains(t, err, "client client1")
	assert.ErrorContains(t, err, "empty public key")

	err = CentralConfigValidator(&CentralCfg{
		Routers: []RouterCfg{{NodeCfg: NodeCfg{Id: "router1", PubKey: key}}},
		Clients: []ClientCfg{{NodeCfg: NodeCfg{Id: "client1", PubKey: key}}},
	})
	assert.ErrorContains(t, err, "duplicate public key")
}

func TestCentralConfigValidator_InvalidAddresses(t *testing.T) {
	key := GenerateKey().Pubkey()
	cfg := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:        "router1",
			PubKey:    key,
			Addresses: []netip.Addr{{}},
		},
	}}}

	assert.NotPanics(t, func() { ExpandCentralConfig(cfg) })
	assert.Empty(t, cfg.Routers[0].Prefixes)

	err := CentralConfigValidator(cfg)
	assert.ErrorContains(t, err, "router1")
	assert.ErrorContains(t, err, "index 0")
	assert.ErrorContains(t, err, "invalid address")
}

func TestCentralConfigValidator_NilPrefixHealth(t *testing.T) {
	key := GenerateKey().Pubkey()
	cfg := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:       "router1",
			PubKey:   key,
			Prefixes: []PrefixHealthWrapper{{}},
		},
	}}}

	var err error
	assert.NotPanics(t, func() { err = CentralConfigValidator(cfg) })
	assert.ErrorContains(t, err, "router1")
	assert.ErrorContains(t, err, "index 0")
	assert.ErrorContains(t, err, "nil prefix health")
}

func TestCentralConfigValidator_RejectsNegativeObfSpec(t *testing.T) {
	cfg := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:     "router1",
			PubKey: GenerateKey().Pubkey(),
			Obf:    &ObfPeerParams{I1: "<b 0xc0ff><r -8>"},
		},
	}}}
	err := CentralConfigValidator(cfg)
	assert.ErrorContains(t, err, "router1")
	assert.ErrorContains(t, err, "i1")
	assert.ErrorContains(t, err, "negative")
}

// TestCentralConfigValidator_RejectsInjectedObfSpec pins the UAPI injection
// boundary: an I-spec containing a control byte would terminate the line-based
// IpcSet stream and let the remainder run as device directives.
func TestCentralConfigValidator_RejectsInjectedObfSpec(t *testing.T) {
	cfg := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:     "router1",
			PubKey: GenerateKey().Pubkey(),
			Obf:    &ObfPeerParams{I1: "<r 8>\nprivate_key=00"},
		},
	}}}
	err := CentralConfigValidator(cfg)
	assert.ErrorContains(t, err, "router1")
	assert.ErrorContains(t, err, "i1")
	assert.ErrorContains(t, err, "printable ASCII")
}

// TestCentralConfigValidator_RejectsOversizedObfSpec pins the fixed-length
// budget that keeps handshakeObfBuffers from allocating gigabytes.
func TestCentralConfigValidator_RejectsOversizedObfSpec(t *testing.T) {
	cfg := &CentralCfg{Routers: []RouterCfg{{
		NodeCfg: NodeCfg{
			Id:     "router1",
			PubKey: GenerateKey().Pubkey(),
			Obf:    &ObfPeerParams{I1: "<r 2000000000>"},
		},
	}}}
	err := CentralConfigValidator(cfg)
	assert.ErrorContains(t, err, "router1")
	assert.ErrorContains(t, err, "i1")
	assert.ErrorContains(t, err, "device message limit")
}
