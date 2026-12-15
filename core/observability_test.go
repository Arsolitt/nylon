package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestObservabilityHealth(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	n := &Nylon{Context: ctx}

	rec := httptest.NewRecorder()
	n.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "ok\n", rec.Body.String())

	cancel(context.Canceled)
	rec = httptest.NewRecorder()
	n.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestObservabilityDiscovery(t *testing.T) {
	n := newObservabilityHarness(t, state.CentralCfg{
		Routers: []state.RouterCfg{{
			NodeCfg: state.NodeCfg{
				Id:        "alice",
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")},
			},
		}},
		Clients: []state.ClientCfg{{
			NodeCfg: state.NodeCfg{
				Id:        "phone",
				Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			},
		}},
	})
	rec := httptest.NewRecorder()
	n.handleDiscovery(rec, httptest.NewRequest(http.MethodGet, "/discovery", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `[
		{"targets":["10.0.0.1:9090","[fd00::1]:9090"],"labels":{"nylon_node":"alice","nylon_node_type":"router"}},
		{"targets":["10.0.0.2:9090"],"labels":{"nylon_node":"phone","nylon_node_type":"passive"}}
	]`, rec.Body.String())
}

// TestObservabilityDiscoveryApplyRace scrapes /discovery while the dispatch
// loop applies two different central configs. Every response must match one
// complete config, never a mix; the race detector must stay quiet.
func TestObservabilityDiscoveryApplyRace(t *testing.T) {
	cfgA := state.CentralCfg{
		Routers: []state.RouterCfg{
			discoveryTestRouter("alice", "10.0.0.1"),
			discoveryTestRouter("bob", "10.0.0.3"),
		},
		Clients: []state.ClientCfg{{
			NodeCfg: state.NodeCfg{Id: "phone", PubKey: testPubKey("phone"), Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		}},
	}
	cfgB := state.CentralCfg{
		Routers: []state.RouterCfg{
			discoveryTestRouter("alice", "10.0.0.1"),
			discoveryTestRouter("carol", "10.0.0.4"),
		},
		Clients: []state.ClientCfg{{
			NodeCfg: state.NodeCfg{Id: "tablet", PubKey: testPubKey("tablet"), Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		}},
	}
	group := func(node, nodeType, target string) discoveryGroup {
		return discoveryGroup{
			Targets: []string{target},
			Labels:  map[string]string{"nylon_node": node, "nylon_node_type": nodeType},
		}
	}
	expectedA := discoveryJSON(t, []discoveryGroup{
		group("alice", "router", "10.0.0.1:9090"),
		group("bob", "router", "10.0.0.3:9090"),
		group("phone", "passive", "10.0.0.2:9090"),
	})
	expectedB := discoveryJSON(t, []discoveryGroup{
		group("alice", "router", "10.0.0.1:9090"),
		group("carol", "router", "10.0.0.4:9090"),
		group("tablet", "passive", "10.0.0.5:9090"),
	})

	n := newObservabilityHarness(t, cfgA)

	var (
		mu   sync.Mutex
		seen = make(map[string]int)
	)
	stop := make(chan struct{})
	var scrapers sync.WaitGroup
	var stopOnce sync.Once
	stopScrapers := func() {
		stopOnce.Do(func() { close(stop) })
		scrapers.Wait()
	}
	defer stopScrapers()
	for range 4 {
		scrapers.Add(1)
		go func() {
			defer scrapers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec := httptest.NewRecorder()
				n.handleDiscovery(rec, httptest.NewRequest(http.MethodGet, "/discovery", nil))
				body := strings.TrimSpace(rec.Body.String())
				if rec.Code != http.StatusOK {
					body = fmt.Sprintf("status %d: %s", rec.Code, body)
				}
				mu.Lock()
				seen[body]++
				mu.Unlock()
			}
		}()
	}

	deadline := time.Now().Add(250 * time.Millisecond)
	for i := 0; time.Now().Before(deadline); i++ {
		cfg := &cfgA
		if i%2 == 1 {
			cfg = &cfgB
		}
		applied := make(chan error, 1)
		select {
		case n.DispatchChannel <- func() error {
			_, err := n.ApplyCentralConfig(cfg)
			applied <- err
			return nil
		}:
		case <-n.Context.Done():
			t.Fatal("dispatch loop stopped before the race test finished")
		}
		require.NoError(t, <-applied)
	}
	stopScrapers()

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, seen)
	for body, count := range seen {
		require.Truef(t, body == expectedA || body == expectedB,
			"incoherent /discovery response observed %d times: %s", count, body)
	}
}

func TestObservabilityServerDeadlines(t *testing.T) {
	server := observabilityHTTPServer(http.NewServeMux())
	require.Equal(t, 30*time.Second, server.WriteTimeout)
	require.Equal(t, 60*time.Second, server.IdleTimeout)
	require.Equal(t, 5*time.Second, server.ReadHeaderTimeout)
}

// newObservabilityHarness builds a Nylon whose dispatch channel is drained by
// a single goroutine, mirroring the daemon main loop that owns shared state.
func newObservabilityHarness(t *testing.T, cfg state.CentralCfg) *Nylon {
	t.Helper()
	ctx, cancel := context.WithCancelCause(context.Background())
	n := &Nylon{
		RouterTunables: state.DefaultRouterTunables(),
		ConfigState: state.ConfigState{
			CentralCfg: cfg,
			LocalCfg: state.LocalCfg{
				Id:                "alice",
				ObservabilityAddr: "0.0.0.0:9090",
			},
		},
		Context:         ctx,
		Cancel:          cancel,
		DispatchChannel: make(chan func() error, 128),
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	n.RouterState = &state.RouterState{
		RouterTunables: &n.RouterTunables,
		Id:             "alice",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		Advertised:     make(map[netip.Prefix]state.Advertisement),
	}
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			select {
			case fun := <-n.DispatchChannel:
				if fun == nil {
					return
				}
				_ = fun()
			case <-ctx.Done():
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel(context.Canceled)
		<-loopDone
		for _, health := range n.prefixHealth {
			health.monitor.Stop()
		}
	})
	return n
}

// testPubKey derives a deterministic non-zero key per node id; central
// validation rejects empty and duplicate public keys.
func testPubKey(id string) state.NyPublicKey {
	var key state.NyPrivateKey
	copy(key[:], id)
	return key.Pubkey()
}

func discoveryTestRouter(id state.NodeId, addr string) state.RouterCfg {
	return state.RouterCfg{
		NodeCfg: state.NodeCfg{
			Id:        id,
			PubKey:    testPubKey(string(id)),
			Addresses: []netip.Addr{netip.MustParseAddr(addr)},
		},
	}
}

func discoveryJSON(t *testing.T, groups []discoveryGroup) string {
	t.Helper()
	data, err := json.Marshal(groups)
	require.NoError(t, err)
	return string(data)
}

func TestPrometheusMetrics(t *testing.T) {
	status := &protocol.StatusResponse{
		Node: &protocol.NodeStatus{
			ConfigTimestamp: 1731117600 * int64(time.Second),
			Stats:           &protocol.NodeStats{TxBytes: 12},
		},
		Neighbours: []*protocol.NeighbourInfo{
			{
				PeerId: "bob",
				Wireguard: &protocol.WireGuardPeerStats{
					TxBytes:             7,
					LatestHandshakeUnix: 1786226710556904600,
				},
			},
			{PeerId: "eve", Wireguard: &protocol.WireGuardPeerStats{TxBytes: 5}},
		},
	}
	var buf bytes.Buffer
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{})
	output := buf.String()
	require.Contains(t, output, "# TYPE nylon_wireguard_transmit_bytes_total counter")
	require.Contains(t, output, "nylon_config_timestamp_seconds 1731117600\n")
	require.Contains(t, output, `nylon_wireguard_peer_transmit_bytes_total{peer="bob"} 7`)
	require.Contains(t, output, `nylon_wireguard_peer_latest_handshake_seconds{peer="bob"} 1786226710`)
	require.NotContains(t, output, `nylon_wireguard_peer_latest_handshake_seconds{peer="bob"} 1.786`)
	require.Equal(t, 1, strings.Count(output, "# HELP nylon_wireguard_peer_transmit_bytes_total "))
}

// TestPrometheusDeviceSendErrors: every reason is exported on every scrape, so
// the series exist before the first dropped batch.
func TestPrometheusDeviceSendErrors(t *testing.T) {
	status := &protocol.StatusResponse{
		Node: &protocol.NodeStatus{Stats: &protocol.NodeStats{}},
	}
	var buf bytes.Buffer
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{})
	require.Equal(t, []string{
		`nylon_device_send_errors_total{reason="message_too_long"} 0`,
		`nylon_device_send_errors_total{reason="unreachable"} 0`,
		`nylon_device_send_errors_total{reason="other"} 0`,
	}, metricSamples(buf.String(), "nylon_device_send_errors_total"))

	buf.Reset()
	writePrometheusMetrics(&buf, status, device.SendErrors{MessageTooLong: 1, Unreachable: 2, Other: 3}, device.MessageBufferStats{})
	require.Equal(t, []string{
		`nylon_device_send_errors_total{reason="message_too_long"} 1`,
		`nylon_device_send_errors_total{reason="unreachable"} 2`,
		`nylon_device_send_errors_total{reason="other"} 3`,
	}, metricSamples(buf.String(), "nylon_device_send_errors_total"))
}

// TestPrometheusMessageBuffersInFlight: the in-flight gauge is always present,
// zero without a device and the device's current value otherwise.
func TestPrometheusMessageBuffersInFlight(t *testing.T) {
	status := &protocol.StatusResponse{
		Node: &protocol.NodeStatus{Stats: &protocol.NodeStats{}},
	}
	var buf bytes.Buffer
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{})
	require.Equal(t, []string{`nylon_message_buffers_in_flight 0`},
		metricSamples(buf.String(), "nylon_message_buffers_in_flight"))
	require.Contains(t, buf.String(), "# TYPE nylon_message_buffers_in_flight gauge")

	buf.Reset()
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{InFlight: 7, Budget: 1024})
	require.Equal(t, []string{`nylon_message_buffers_in_flight 7`},
		metricSamples(buf.String(), "nylon_message_buffers_in_flight"))
}

// metricSamples returns the rendered sample lines of one metric, without its
// HELP and TYPE headers.
func metricSamples(output, name string) []string {
	var samples []string
	for _, line := range strings.Split(output, "\n") {
		if rest, ok := strings.CutPrefix(line, name); ok && (rest == "" || rest[0] == '{' || rest[0] == ' ') {
			samples = append(samples, line)
		}
	}
	return samples
}

// TestPrometheusEndpointLocalPort: every endpoint series carries the local
// port the link sends from, so two links to the same peer stay distinct.
func TestPrometheusEndpointLocalPort(t *testing.T) {
	status := &protocol.StatusResponse{
		Node: &protocol.NodeStatus{Stats: &protocol.NodeStats{}},
		Neighbours: []*protocol.NeighbourInfo{{
			PeerId:    "bob",
			Wireguard: &protocol.WireGuardPeerStats{},
			Endpoints: []*protocol.EndpointInfo{
				{Address: "203.0.113.7:45300", LocalPort: 24400, Active: true, Metric: 1500},
				{Address: "203.0.113.8:45300", LocalPort: 57175},
			},
		}},
	}
	var buf bytes.Buffer
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{})
	output := buf.String()
	require.Equal(t, []string{
		`nylon_endpoint_active{endpoint="203.0.113.7:45300",local_port="24400",peer="bob"} 1`,
		`nylon_endpoint_active{endpoint="203.0.113.8:45300",local_port="57175",peer="bob"} 0`,
	}, metricSamples(output, "nylon_endpoint_active"))
	require.Equal(t, []string{
		`nylon_endpoint_metric{endpoint="203.0.113.7:45300",local_port="24400",peer="bob"} 1500`,
		`nylon_endpoint_metric{endpoint="203.0.113.8:45300",local_port="57175",peer="bob"} 0`,
	}, metricSamples(output, "nylon_endpoint_metric"))
}

// TestPrometheusRouteSwitchDeltaMetrics: the decisions recorded for a
// selected route render as a cumulative histogram whose top bucket equals the
// count, plus sum, count and sorted reason counters. A route without recorded
// decisions renders none of them, and nylon_route_switch_total is unchanged.
func TestPrometheusRouteSwitchDeltaMetrics(t *testing.T) {
	status := &protocol.StatusResponse{
		Node: &protocol.NodeStatus{
			Stats: &protocol.NodeStats{},
		},
		Routes: &protocol.RouteTables{
			Selected: []*protocol.SelRoute{
				{
					PubRoute: &protocol.PubRoute{
						Source: &protocol.Source{NodeId: "a", Prefix: "10.0.0.0/24"},
						Fd:     &protocol.FD{Metric: 1578},
					},
					Nh:       "a",
					Switches: 2,
					SwitchStats: &protocol.RouteSwitchStats{
						DeltaBins:  []uint64{0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
						DeltaSum:   -123,
						DeltaCount: 2,
						Reasons:    map[string]uint64{"reinsert_after_loss": 1, "better_metric": 1},
					},
				},
				{
					PubRoute: &protocol.PubRoute{
						Source: &protocol.Source{NodeId: "b", Prefix: "10.0.1.0/24"},
						Fd:     &protocol.FD{Metric: 1622},
					},
					Nh: "b",
				},
			},
		},
	}
	var buf bytes.Buffer
	writePrometheusMetrics(&buf, status, device.SendErrors{}, device.MessageBufferStats{})
	output := buf.String()
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "nylon_route_switch") {
			t.Log(line)
		}
	}

	require.Equal(t, []string{
		`nylon_route_switch_delta_bucket{le="-5000",prefix="10.0.0.0/24"} 0`,
		`nylon_route_switch_delta_bucket{le="-2000",prefix="10.0.0.0/24"} 0`,
		`nylon_route_switch_delta_bucket{le="-1000",prefix="10.0.0.0/24"} 0`,
		`nylon_route_switch_delta_bucket{le="-500",prefix="10.0.0.0/24"} 0`,
		`nylon_route_switch_delta_bucket{le="-250",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="-100",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="-50",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="0",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="50",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="100",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="250",prefix="10.0.0.0/24"} 1`,
		`nylon_route_switch_delta_bucket{le="500",prefix="10.0.0.0/24"} 2`,
		`nylon_route_switch_delta_bucket{le="1000",prefix="10.0.0.0/24"} 2`,
		`nylon_route_switch_delta_bucket{le="2000",prefix="10.0.0.0/24"} 2`,
		`nylon_route_switch_delta_bucket{le="5000",prefix="10.0.0.0/24"} 2`,
		`nylon_route_switch_delta_bucket{le="+Inf",prefix="10.0.0.0/24"} 2`,
	}, metricSamples(output, "nylon_route_switch_delta_bucket"))
	require.Equal(t, []string{`nylon_route_switch_delta_sum{prefix="10.0.0.0/24"} -123`},
		metricSamples(output, "nylon_route_switch_delta_sum"))
	require.Equal(t, []string{`nylon_route_switch_delta_count{prefix="10.0.0.0/24"} 2`},
		metricSamples(output, "nylon_route_switch_delta_count"))
	require.Equal(t, []string{
		`nylon_route_switch_reasons_total{prefix="10.0.0.0/24",reason="better_metric"} 1`,
		`nylon_route_switch_reasons_total{prefix="10.0.0.0/24",reason="reinsert_after_loss"} 1`,
	}, metricSamples(output, "nylon_route_switch_reasons_total"))
	require.Equal(t, []string{
		`nylon_route_switch_total{prefix="10.0.0.0/24"} 2`,
		`nylon_route_switch_total{prefix="10.0.1.0/24"} 0`,
	}, metricSamples(output, "nylon_route_switch_total"))
}
