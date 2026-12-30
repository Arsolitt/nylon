package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/encodeous/nylon/internal/buildinfo"
	"github.com/encodeous/nylon/internal/promtext"
	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/perf"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
)

const observabilityTimeout = time.Second

type observabilityServer struct {
	server    *http.Server
	listener  net.Listener
	logger    *slog.Logger
	closeOnce sync.Once
}

type discoveryGroup struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

func (n *Nylon) startObservability() error {
	if n.ObservabilityAddr == "" {
		return nil
	}
	obsLog := n.Log.With("module", log.ScopeObservability)

	listener, err := net.Listen("tcp", n.ObservabilityAddr)
	if err != nil {
		return fmt.Errorf("listen on observability address %q: %w", n.ObservabilityAddr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", n.handleHealth)
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		n.handleReady(obsLog, w, r)
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		n.handleMetrics(obsLog, w, r)
	})
	mux.HandleFunc("/discovery", n.handleDiscovery)

	obs := &observabilityServer{
		listener: listener,
		logger:   obsLog,
		server:   observabilityHTTPServer(mux),
	}
	n.observability = obs
	obsLog.Info("observability server started", "address", listener.Addr())

	go func() {
		if err := obs.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			obsLog.Error("observability server failed", "error", err)
			n.Cancel(fmt.Errorf("observability server failed: %w", err))
		}
	}()
	go func() {
		<-n.Context.Done()
		obs.close()
	}()
	return nil
}

// observabilityHTTPServer bounds request headers, response writes, and idle
// keep-alives so a stalled scrape cannot pin a handler forever.
func observabilityHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (o *observabilityServer) close() {
	o.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := o.server.Shutdown(ctx); err != nil {
			o.logger.Warn("observability server shutdown incomplete", "error", err)
		}
	})
}

func (n *Nylon) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if n.Context.Err() != nil {
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

// dispatchResult runs fn on the dispatch loop and returns its value, bounded
// by ctx and daemon shutdown. Shared router state must only be read inside fn:
// ApplyCentralConfig rewrites it from the same loop without a lock.
func dispatchResult[T any](n *Nylon, ctx context.Context, fn func() T) (T, error) {
	var zero T
	result := make(chan T, 1)
	select {
	case n.DispatchChannel <- func() error {
		result <- fn()
		return nil
	}:
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-n.Context.Done():
		return zero, context.Cause(n.Context)
	}

	select {
	case value := <-result:
		return value, nil
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-n.Context.Done():
		return zero, context.Cause(n.Context)
	}
}

type metricsSnapshot struct {
	status *protocol.StatusResponse
	health state.HealthStats
}

func (n *Nylon) handleReady(logger *slog.Logger, w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), observabilityTimeout)
	defer cancel()
	if _, err := dispatchResult(n, ctx, func() struct{} { return struct{}{} }); err != nil {
		// only surface state transitions, not every failed probe
		if n.readyLast.Swap(false) {
			logger.Warn("readiness failed", "error", err)
		} else {
			logger.Debug("readiness failed", "error", err)
		}
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	if !n.readyLast.Swap(true) {
		logger.Info("readiness recovered")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "ok\n")
}

func (n *Nylon) handleMetrics(logger *slog.Logger, w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), observabilityTimeout)
	defer cancel()
	snapshot, err := dispatchResult(n, ctx, func() metricsSnapshot {
		return metricsSnapshot{
			status: handleStatus(n, &protocol.StatusRequest{}).GetStatus(),
			health: n.healthStats(),
		}
	})
	if err != nil {
		logger.Debug("metrics snapshot failed", "error", err)
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	var sendErrors device.SendErrors
	bufferStats := device.MessageBufferStats{}
	if n.Device != nil {
		sendErrors = n.Device.SendErrors()
		bufferStats = n.Device.MessageBufferStats()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	writePrometheusMetrics(w, snapshot.status, sendErrors, bufferStats)
	perfMetrics := promtext.New(w)
	writeHealthMetrics(perfMetrics, snapshot.status.PrefixHealth, snapshot.health)
	for _, sample := range perf.Snapshot() {
		perfMetrics.Metric(sample.Name, sample.Help, sample.Type, sample.Labels, sample.Value)
	}
	perfMetrics.Metric("nylon_build_info", "Nylon build information.", "gauge", map[string]string{
		"version": buildinfo.Version,
		"commit":  buildinfo.Commit,
	}, 1)
}

func (n *Nylon) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	_, port, err := net.SplitHostPort(n.ObservabilityAddr)
	if err != nil {
		http.Error(w, "service discovery unavailable", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), observabilityTimeout)
	defer cancel()
	groups, err := dispatchResult(n, ctx, func() []discoveryGroup {
		groups := make([]discoveryGroup, 0)
		for _, node := range n.GetNodes() {
			targets := make([]string, 0, len(node.Addresses))
			for _, addr := range node.Addresses {
				targets = append(targets, net.JoinHostPort(addr.String(), port))
			}
			if len(targets) == 0 {
				continue
			}
			nodeType := "router"
			if n.IsClient(node.Id) {
				nodeType = "passive"
			}
			groups = append(groups, discoveryGroup{
				Targets: targets,
				Labels: map[string]string{
					"nylon_node":      string(node.Id),
					"nylon_node_type": nodeType,
				},
			})
		}
		return groups
	})
	if err != nil {
		http.Error(w, "service discovery unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(groups)
}

func writePrometheusMetrics(w io.Writer, status *protocol.StatusResponse, sendErrors device.SendErrors, bufferStats device.MessageBufferStats) {
	metrics := promtext.New(w)
	node := status.GetNode()
	stats := node.GetStats()
	metrics.Metric("nylon_up", "Whether the nylon daemon is ready.", "gauge", nil, 1)
	metrics.Metric("nylon_config_timestamp_seconds", "Unix timestamp of the active central configuration.", "gauge", nil, float64(node.ConfigTimestamp/int64(time.Second)))
	metrics.Metric("nylon_neighbours", "Number of configured neighbours.", "gauge", nil, float64(stats.NeighbourCount))
	metrics.Metric("nylon_active_endpoints", "Number of active peer endpoints.", "gauge", nil, float64(stats.ActiveEndpointCount))
	metrics.Metric("nylon_selected_routes", "Number of selected Babel routes.", "gauge", nil, float64(stats.SelectedRouteCount))
	metrics.Metric("nylon_advertised_prefixes", "Number of locally advertised prefixes.", "gauge", nil, float64(stats.AdvertisedPrefixCount))
	metrics.Metric("nylon_wireguard_transmit_bytes_total", "WireGuard bytes transmitted by this node.", "counter", nil, float64(stats.TxBytes))
	metrics.Metric("nylon_wireguard_receive_bytes_total", "WireGuard bytes received by this node.", "counter", nil, float64(stats.RxBytes))
	metrics.Metric("nylon_device_send_errors_total", "Packet batches the device failed to send, by reason.", "counter", map[string]string{"reason": device.SendErrorReasonMessageTooLong}, float64(sendErrors.MessageTooLong))
	metrics.Metric("nylon_device_send_errors_total", "Packet batches the device failed to send, by reason.", "counter", map[string]string{"reason": device.SendErrorReasonUnreachable}, float64(sendErrors.Unreachable))
	metrics.Metric("nylon_device_send_errors_total", "Packet batches the device failed to send, by reason.", "counter", map[string]string{"reason": device.SendErrorReasonOther}, float64(sendErrors.Other))
	metrics.Metric("nylon_message_buffers_in_flight", "Message buffers currently in flight against the configured budget.", "gauge", nil, float64(bufferStats.InFlight))

	for _, neigh := range status.Neighbours {
		labels := map[string]string{"peer": neigh.PeerId}
		wg := neigh.GetWireguard()
		metrics.Metric("nylon_wireguard_peer_transmit_bytes_total", "WireGuard bytes transmitted to a peer.", "counter", labels, float64(wg.TxBytes))
		metrics.Metric("nylon_wireguard_peer_receive_bytes_total", "WireGuard bytes received from a peer.", "counter", labels, float64(wg.RxBytes))
		handshake := float64(0)
		if wg.LatestHandshakeUnix > 0 {
			handshake = float64(wg.LatestHandshakeUnix / int64(time.Second))
		}
		metrics.Metric("nylon_wireguard_peer_latest_handshake_seconds", "Unix time of the latest WireGuard handshake.", "gauge", labels, handshake)
		stale := float64(0)
		if neigh.HandshakeStale {
			stale = 1
		}
		metrics.Metric("nylon_peer_handshake_stale", "Whether a peer's WireGuard handshake is stale.", "gauge", labels, stale)
		if wg.LatestHandshakeUnix > 0 {
			metrics.Metric("nylon_peer_handshake_staleness_seconds", "Seconds since the latest WireGuard handshake.", "gauge", labels, time.Since(time.Unix(0, wg.LatestHandshakeUnix)).Seconds())
		}
		for _, endpoint := range neigh.Endpoints {
			epLabels := map[string]string{
				"peer":       neigh.PeerId,
				"endpoint":   endpoint.Address,
				"local_port": strconv.FormatUint(uint64(endpoint.LocalPort), 10),
			}
			active := float64(0)
			if endpoint.Active {
				active = 1
			}
			metrics.Metric("nylon_endpoint_active", "Whether a peer endpoint is active.", "gauge", epLabels, active)
			metrics.Metric("nylon_endpoint_metric", "Current Babel endpoint metric.", "gauge", epLabels, float64(endpoint.Metric))
			metrics.Metric("nylon_endpoint_rtt_seconds", "Filtered endpoint round-trip time.", "gauge", epLabels, float64(endpoint.FilteredRttNs)/float64(time.Second))
			metrics.Metric("nylon_endpoint_probe_success", "EWMA success ratio of endpoint liveness probes.", "gauge", epLabels, endpoint.ProbeSuccess)
			metrics.Metric("nylon_endpoint_probe_timeouts_total", "Total timed-out endpoint liveness probes.", "counter", epLabels, float64(endpoint.ProbeTimeouts))
		}
	}
	for _, route := range status.GetRoutes().GetSelected() {
		pub := route.GetPubRoute()
		labels := map[string]string{
			"prefix":   pub.GetSource().GetPrefix(),
			"router":   pub.GetSource().GetNodeId(),
			"next_hop": route.GetNh(),
		}
		metrics.Metric("nylon_route_metric", "Metric of a selected Babel route.", "gauge", labels, float64(pub.GetFd().GetMetric()))
		metrics.Metric("nylon_route_switch_total",
			"Committed next-hop changes for a selected Babel route.",
			"counter",
			map[string]string{"prefix": pub.GetSource().GetPrefix()},
			float64(route.GetSwitches()))
		writeRouteSwitchMetrics(metrics, pub.GetSource().GetPrefix(), route.GetSwitchStats())
	}
}

func writeHealthMetrics(metrics *promtext.Writer, rows []*protocol.PrefixHealth, stats state.HealthStats) {
	metrics.Metric("nylon_health_checks_in_flight", "Physical prefix checks currently running.", "gauge", nil, float64(stats.InFlight))
	metrics.Metric("nylon_health_checks_scheduler_timeouts_total", "Prefix checks that timed out waiting for capacity.", "counter", nil, float64(stats.SchedulerTimeouts))

	// One physical check can update multiple logical prefixes.
	for _, kind := range slices.Sorted(maps.Keys(stats.Durations)) {
		h := stats.Durations[kind]
		labels := map[string]string{"type": kind}
		metrics.Metric("nylon_prefix_health_checks_total", "Completed physical prefix checks.", "counter", labels, float64(h.Count))
		metrics.Histogram("nylon_prefix_health_check_duration_seconds", "Duration of completed physical prefix checks in seconds.",
			labels, state.HealthBucketSeconds[:], h.Buckets, h.Count, h.Sum)
	}

	for _, row := range rows {
		labels := map[string]string{"prefix": row.Prefix, "type": row.Type}
		metrics.Metric("nylon_prefix_health_advertised", "Whether this local prefix is advertised.", "gauge", labels, healthFlag(row.Advertised))
		metrics.Metric("nylon_prefix_health_admin_withdrawn", "Whether the administrator has withdrawn this prefix.", "gauge", labels, healthFlag(row.AdminWithdrawn))
		metrics.Metric("nylon_prefix_health_consecutive_failures", "Consecutive failed checks.", "gauge", labels, float64(row.ConsecutiveFailures))
		metrics.Metric("nylon_prefix_health_consecutive_successes", "Consecutive successful checks.", "gauge", labels, float64(row.ConsecutiveSuccesses))
		metrics.Metric("nylon_prefix_health_transitions_total", "Health state changes for this prefix.", "counter", labels, float64(row.Transitions))
		metrics.Metric("nylon_prefix_health_withdrawals_total", "Local advertisement withdrawals.", "counter", labels, float64(row.Withdrawals))
		metrics.Metric("nylon_prefix_health_last_success_timestamp_seconds", "Unix time of the last successful check, or zero if none.", "gauge", labels, float64(row.LastSuccessUnix))
		labels["status"] = row.Status
		metrics.Metric("nylon_prefix_health_status", "Current health state, independent of administrative withdrawal.", "gauge", labels, 1)
	}
}

func healthFlag(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

const routeSwitchDeltaBucketHelp = "Committed route switches by metric delta (old-new, microseconds), cumulative buckets. Switches from an infinite (lost) old metric are excluded."

// writeRouteSwitchMetrics renders the decisions recorded for a selected
// route: the cumulative histogram, sum and count of metric deltas once any
// finite delta exists, and the reason counts once any decision exists. The
// series vanish with the prefix, like nylon_route_switch_total.
func writeRouteSwitchMetrics(metrics *promtext.Writer, prefix string, stats *protocol.RouteSwitchStats) {
	if stats.GetDeltaCount() > 0 {
		var cumulative uint64
		for i, edge := range state.RouteDeltaEdges {
			cumulative += stats.GetDeltaBins()[i]
			metrics.Metric("nylon_route_switch_delta_bucket", routeSwitchDeltaBucketHelp, "counter",
				map[string]string{"prefix": prefix, "le": strconv.FormatInt(edge, 10)}, float64(cumulative))
		}
		cumulative += stats.GetDeltaBins()[len(state.RouteDeltaEdges)]
		metrics.Metric("nylon_route_switch_delta_bucket", routeSwitchDeltaBucketHelp, "counter",
			map[string]string{"prefix": prefix, "le": "+Inf"}, float64(cumulative))
		metrics.Metric("nylon_route_switch_delta_sum",
			"Sum of metric deltas (old-new, microseconds) over committed route switches with finite old and new metrics.",
			"counter", map[string]string{"prefix": prefix}, float64(stats.GetDeltaSum()))
		metrics.Metric("nylon_route_switch_delta_count", "Committed route switches with finite old and new metrics.",
			"counter", map[string]string{"prefix": prefix}, float64(stats.GetDeltaCount()))
	}
	for _, reason := range slices.Sorted(maps.Keys(stats.GetReasons())) {
		metrics.Metric("nylon_route_switch_reasons_total",
			"Route switch decisions by reason: better_metric, reinsert_after_loss, first_route, seqno_change.",
			"counter", map[string]string{"prefix": prefix, "reason": reason}, float64(stats.GetReasons()[reason]))
	}
}
