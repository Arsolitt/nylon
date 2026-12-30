package state

import (
	"encoding/json"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/require"
)

func TestHealthInlineDefaultsAndRoundTrip(t *testing.T) {
	tunables := DefaultRouterTunables()
	for _, tc := range []struct {
		entry  string
		legacy bool
	}{
		{`{"type":"ping","prefix":"10.0.0.0/24","addr":"::1","bind_if":"lo"}`, true},
		{`{"type":"http","prefix":"10.0.0.1/32","url":"https://localhost/ready"}`, true},
		{`{"type":"ping","prefix":"10.0.0.1/32","addr":"192.0.2.1","initial_delay":"0s","max_failures":4}`, false},
		{`{"type":"http","prefix":"10.0.0.1/32","url":"http://localhost/ready","expected_status":204,"metric":0}`, false},
		{`{"type":"tcp","prefix":"10.0.0.1/32","address":"[::1]:5432","timeout":"2s","connect_timeout":"100ms"}`, false},
	} {
		p, err := DecodeHealthJSON([]byte(tc.entry))
		require.NoError(t, err)
		data, err := yaml.Marshal(p)
		require.NoError(t, err)
		var decoded PrefixHealthWrapper
		require.NoError(t, yaml.Unmarshal(data, &decoded))
		require.Equal(t, p, decoded)
		s, metric, err := decoded.Resolve(nil, &tunables)
		require.NoError(t, err)
		require.Equal(t, tc.legacy, s.Legacy)
		require.Equal(t, 15*time.Second, *s.Delay)
		require.Equal(t, 1, *s.FailureThreshold)
		require.Equal(t, 1, *s.SuccessThreshold)
		if tc.legacy {
			require.Equal(t, *s.Delay, *s.InitialDelay)
			require.Equal(t, *s.Delay, *s.Timeout)
		} else {
			require.Zero(t, *s.InitialDelay)
		}
		switch s.Type {
		case "ping":
			if tc.legacy {
				require.Equal(t, 3, *s.MaxFailures)
			} else {
				require.Equal(t, 4, *s.MaxFailures)
			}
		case "http":
			require.Equal(t, "GET", s.Method)
			require.Equal(t, "none", s.Redirects)
			require.Equal(t, 64<<10, *s.MaxBodyBytes)
			require.Equal(t, *s.Timeout, *s.ConnectTimeout)
			if tc.legacy {
				require.Equal(t, HealthStatuses{200}, s.ExpectedStatus)
			} else {
				require.Equal(t, HealthStatuses{204}, s.ExpectedStatus)
				require.Equal(t, new(uint32(0)), metric)
			}
		case "tcp":
			require.Equal(t, 2*time.Second, *s.Timeout)
			require.Equal(t, 100*time.Millisecond, *s.ConnectTimeout)
		}
	}
}

func TestHealthLegacyYAMLDoesNotRewriteRouteKey(t *testing.T) {
	const entry = `{"type":"static","prefix":"192.0.2.1/24","metric":5}`
	var p PrefixHealthWrapper
	require.NoError(t, yaml.Unmarshal([]byte(entry), &p))
	require.NoError(t, ValidateHealthEntry(p))
	require.Equal(t, netip.MustParsePrefix("192.0.2.1/24"), p.GetPrefix())
	require.Equal(t, uint32(5), p.NewMonitor(nil, nil, nil).GetMetric())
	_, err := DecodeHealthJSON([]byte(entry))
	require.Error(t, err)
}

func TestHealthNamedProfileBinding(t *testing.T) {
	var local LocalCfg
	require.NoError(t, yaml.Unmarshal([]byte(`health_checks: {max_concurrency: 40, max_exec_concurrency: 2, jitter: 0}
managed_addresses:
  - prefix: 10.0.0.2/32
    interface: lo
health_profiles:
  ready:
    type: http
    allowed_prefixes: [10.0.0.2/32, 10.0.1.0/24]
    url: https://localhost/ready
    expected_status: [200, 201]
    expected_body: ok
    failure_threshold: 3
    success_threshold: 2
    tls: {server_name: api.example, ca_file: /local/ca.pem, cert_file: /local/client.pem, key_file: /local/key.pem}
  echo:
    type: ping
    allowed_prefixes: [10.0.0.3/32]
    addr: 127.0.0.1
`), &local))
	local.Key, local.Id, local.Port = GenerateKey(), "router", PortSpec{5}
	require.NoError(t, NodeConfigValidator(nil, &local))
	require.Zero(t, *local.HealthChecks.Jitter)
	data, err := yaml.Marshal(local)
	require.NoError(t, err)
	var roundTrip LocalCfg
	require.NoError(t, yaml.Unmarshal(data, &roundTrip))
	require.Equal(t, local.HealthProfiles, roundTrip.HealthProfiles)
	require.Equal(t, local.HealthChecks, roundTrip.HealthChecks)
	require.Equal(t, local.ManagedAddresses, roundTrip.ManagedAddresses)

	p, err := DecodeHealthJSON([]byte(`{"type":"profile","prefix":"10.0.0.2/32","profile":"ready","metric":0}`))
	require.NoError(t, err)
	s, metric, err := p.Resolve(&local, nil)
	require.NoError(t, err)
	require.Equal(t, "ready", s.Profile)
	require.Equal(t, "http", s.Type)
	require.Equal(t, []netip.Addr{p.GetPrefix().Addr()}, s.Managed)
	require.Equal(t, new(uint32(0)), metric)
	require.Equal(t, HealthStatuses{200, 201}, s.ExpectedStatus)
	require.Equal(t, "api.example", s.TLS.ServerName)
	require.Equal(t, 3, *s.FailureThreshold)
	require.Equal(t, 2, *s.SuccessThreshold)
	require.False(t, s.Legacy)
	require.Zero(t, *s.InitialDelay)
	require.Nil(t, local.HealthProfiles["ready"].InitialDelay)
	data, err = yaml.Marshal(p)
	require.NoError(t, err)
	require.NotContains(t, string(data), "/local/")
	var ref PrefixHealthWrapper
	require.NoError(t, yaml.Unmarshal(data, &ref))
	require.Equal(t, p, ref)

	for _, entry := range []string{
		`{"type":"profile","prefix":"10.0.1.5/32","profile":"ready"}`,
		`{"type":"profile","prefix":"10.0.0.2/32","profile":"missing"}`,
		`{"type":"static","prefix":"10.0.0.2/32"}`,
		`{"type":"ping","prefix":"10.0.0.2/32","addr":"127.0.0.1"}`,
		`{"type":"ping","prefix":"10.0.0.3/32","addr":"10.0.0.2"}`,
		`{"type":"http","prefix":"10.0.0.3/32","url":"https://[::ffff:10.0.0.2]/"}`,
		`{"type":"tcp","prefix":"10.0.0.3/32","address":"10.0.0.2:443"}`,
	} {
		ref, err := DecodeHealthJSON([]byte(entry))
		require.NoError(t, err)
		_, _, err = ref.Resolve(&local, nil)
		require.Error(t, err, entry)
	}
}

func TestHealthNodeValidationIsSeparateFromProfileResolution(t *testing.T) {
	local := LocalCfg{Id: "router", Key: GenerateKey(), Port: PortSpec{5}}
	vip := netip.MustParsePrefix("192.0.2.1/32")
	local.ManagedAddresses = []ManagedAddress{{Prefix: vip, Interface: "lo"}}
	ref := PrefixHealthWrapper{&ProfilePrefixHealth{Prefix: vip, Profile: "missing"}}
	central := &CentralCfg{Routers: []RouterCfg{{NodeCfg: NodeCfg{Id: local.Id, PubKey: local.Key.Pubkey(), Prefixes: []PrefixHealthWrapper{ref}}}}}
	require.NoError(t, CentralConfigValidator(central))
	require.NoError(t, NodeConfigValidator(central, &local))
	_, _, err := ref.Resolve(&local, nil)
	require.Error(t, err)
	require.Equal(t, uint32(INF), ref.NewMonitor(nil, nil, nil).GetMetric())
	central.Routers[0].Addresses = []netip.Addr{vip.Addr()}
	require.Error(t, NodeConfigValidator(central, &local))
	central.Routers[0].Addresses = nil
	central.Routers[0].Prefixes = nil
	central.Clients = []ClientCfg{{NodeCfg: NodeCfg{Id: "client", PubKey: GenerateKey().Pubkey(), Addresses: []netip.Addr{vip.Addr()}}}}
	central.Graph = []string{"router, client"}
	require.Error(t, ValidateManagedAddressConflicts(central, &local))
}

func TestHealthInvalidDistributedFields(t *testing.T) {
	for _, fields := range []string{
		`"type":"profile","profile":"x","timeout":"1s"`,
		`"type":"profile","profile":"x","url":"secret"`,
		`"type":"profile","profile":"x","args":[]`,
		`"type":"profile","profile":"x","tls":null`,
		`"type":"profile","profile":"x","metric":"0"`,
		`"type":"exec","executable":"/secret"`,
		`"type":"static","Metric":5`,
		`"type":"static","metric":4294967296`,
		`"type":"ping","addr":"::1","max_failures":0`,
		`"type":"ping","addr":"::1","delay":1500`,
		`"type":"tcp","address":"localhost:0"`,
		`"type":"tcp","address":"127.0.0.1:65536"`,
		`"type":"tcp","address":"::1:443"`,
		`"type":"tcp","address":"localhost:80","tls":{}`,
		`"type":"http","url":"https://secret/%XY"`,
		`"type":"http","url":"https://secret:99999/"`,
		`"type":"http","url":"https:///secret"`,
		`"type":"http","url":"ftp://secret/"`,
		`"type":"http","url":"http://secret/","method":"POST"`,
		`"type":"http","url":"http://secret/","method":"HEAD","expected_body":""`,
		`"type":"http","url":"http://secret/","expected_status":[]`,
		`"type":"http","url":"http://secret/","expected_status":[200,600]`,
		`"type":"http","url":"http://secret/","expected_status":"200"`,
		`"type":"http","url":"http://secret/","max_body_bytes":1048577`,
		`"type":"http","url":"http://secret/","redirects":"all"`,
		`"type":"http","url":"http://secret/","delay":"0s"`,
		`"type":"http","url":"http://secret/","timeout":"-1s"`,
		`"type":"http","url":"http://secret/","initial_delay":"-1s"`,
		`"type":"http","url":"http://secret/","timeout":"1s","connect_timeout":"2s"`,
		`"type":"http","url":"http://secret/","failure_threshold":0`,
		`"type":"http","url":"http://secret/","success_threshold":0`,
	} {
		data := []byte(`{"prefix":"10.0.0.1/32",` + fields + `}`)
		_, err := DecodeHealthJSON(data)
		require.Error(t, err, fields)
		require.NotContains(t, err.Error(), "secret")
		var p PrefixHealthWrapper
		err = yaml.Unmarshal(data, &p)
		if err == nil {
			err = ValidateHealthEntry(p)
		}
		require.Error(t, err, fields)
		require.NotContains(t, err.Error(), "secret")
	}
	for _, input := range []string{
		`{"type":"profile","type":"static","prefix":"10.0.0.1/32"}`,
		`{"type":"static","prefix":"10.0.0.1/32"} {}`,
		`{"type":"static","prefix":"10.0.0.1/32","metric":1.0}`,
	} {
		_, err := DecodeHealthJSON([]byte(input))
		require.Error(t, err)
	}
}

func TestHealthInvalidLocalConfig(t *testing.T) {
	for _, input := range []string{
		`health_checks: {jitter: 1}`,
		`health_checks: {max_concurrency: 0}`,
		`health_checks: {max_exec_concurrency: -1}`,
		`health_checks: {unknown: true}`,
		`managed_addresses: [{prefix: 192.0.2.0/24, interface: lo}]`,
		`managed_addresses: [{prefix: 192.0.2.1/32, interface: lo, adopt: true}]`,
		`managed_addresses: [{prefix: 192.0.2.1/32, interface: lo}, {prefix: 192.0.2.1/32, interface: other}]`,
		"no_tun: true\nmanaged_addresses: [{prefix: 192.0.2.1/32, interface: lo}]",
		"no_net_configure: true\nmanaged_addresses: [{prefix: 192.0.2.1/32, interface: lo}]",
		`health_profiles: {x: {type: ping, addr: 127.0.0.1}}`,
		`health_profiles: {x: {type: ping, addr: 127.0.0.1, allowed_prefixes: [10.0.0.1/24]}}`,
		`health_profiles: {x: {type: ping, addr: 127.0.0.1, allowed_prefixes: [10.0.0.1/32], metric: 0}}`,
		`health_profiles: {x: {type: tcp, address: 'localhost:80', allowed_prefixes: [10.0.0.1/32], tls: {insecure_skip_verify: true}}}`,
		`health_profiles: {x: {type: http, url: 'http://localhost', allowed_prefixes: [10.0.0.1/32], tls: {ca_file: /secret}}}`,
		`health_profiles: {x: {type: http, url: 'https://localhost', allowed_prefixes: [10.0.0.1/32], tls: {key_file: /secret}}}`,
		`health_profiles: {x: {type: http, url: 'https://localhost', allowed_prefixes: [10.0.0.1/32], tls: {key_file: /secret, cert_file: /secret}, redirects: same_origin}}`,
	} {
		var local LocalCfg
		err := yaml.Unmarshal([]byte(input), &local)
		if err == nil {
			local.Key, local.Id, local.Port = GenerateKey(), "router", PortSpec{5}
			err = NodeConfigValidator(nil, &local)
		}
		require.Error(t, err, input)
		require.NotContains(t, err.Error(), "secret")
	}
	for _, jitter := range []float64{math.NaN(), math.Inf(1), -0.1} {
		local := LocalCfg{Id: "router", Key: GenerateKey(), Port: PortSpec{5}, HealthChecks: HealthLimits{Jitter: &jitter}}
		require.Error(t, NodeConfigValidator(nil, &local))
	}
}

func TestHealthStatusCodecs(t *testing.T) {
	for _, data := range []string{"204", "[204]"} {
		var a, b HealthStatuses
		require.NoError(t, yaml.Unmarshal([]byte(data), &a))
		require.NoError(t, json.Unmarshal([]byte(data), &b))
		require.Equal(t, HealthStatuses{204}, a)
		require.Equal(t, a, b)
	}
}

func TestHealthExecExplicitEmptyArgsRoundTrip(t *testing.T) {
	var p HealthProfile
	require.NoError(t, yaml.Unmarshal([]byte(`type: exec
allowed_prefixes: [192.0.2.1/32]
executable: /usr/bin/true
args: []
`), &p))
	require.NotNil(t, p.Args)
	data, err := yaml.Marshal(p)
	require.NoError(t, err)
	var dst HealthProfile
	require.NoError(t, yaml.Unmarshal(data, &dst))
	require.Equal(t, p, dst)
}
