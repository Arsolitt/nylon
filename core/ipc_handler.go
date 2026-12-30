package core

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"google.golang.org/protobuf/encoding/protojson"
)

var pjMarshal = protojson.MarshalOptions{EmitUnpopulated: true}
var pjUnmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}

const (
	defaultIPCProbeTimeout = 2 * time.Second
	maxIPCProbeTimeout     = 10 * time.Second
	// MaxPrefixWait bounds maintenance handlers even for direct IPC clients.
	MaxPrefixWait = time.Hour
)

func writeResponse(rw *bufio.ReadWriter, resp *protocol.IpcResponse) error {
	data, err := pjMarshal.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal response: %w", err)
	}
	_, err = rw.Write(data)
	if err != nil {
		return err
	}
	_, err = rw.WriteString("\n")
	if err != nil {
		return err
	}
	return rw.Flush()
}

func errResponse(msg string) *protocol.IpcResponse {
	return &protocol.IpcResponse{Ok: false, Error: msg}
}

// errUnmarshalRequest marks requests that arrived but could not be decoded;
// transport errors (e.g. the client hanging up) are returned unwrapped.
var errUnmarshalRequest = errors.New("unmarshal request")

func readRequest(rw *bufio.ReadWriter) (*protocol.IpcRequest, error) {
	line, err := rw.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	req := &protocol.IpcRequest{}
	if err := pjUnmarshal.Unmarshal(line, req); err != nil {
		// Parser errors can include arbitrary input, including credentials.
		return nil, errUnmarshalRequest
	}
	return req, nil
}

func HandleNylonIPC(n *Nylon, rw *bufio.ReadWriter) error {
	ipcLog := n.Log.With("module", log.ScopeIPC)
	start := time.Now()
	req, err := readRequest(rw)
	if err != nil {
		if errors.Is(err, errUnmarshalRequest) {
			ipcLog.Warn("ipc request failed", "method", "unknown", "error", err)
		}
		if err := writeResponse(rw, errResponse(err.Error())); err != nil {
			return err
		}
		return device.ErrIPCStatusHandled
	}
	m := ipcMethod(req)

	// trace is blocking, so we dont dispatch
	if _, ok := req.Request.(*protocol.IpcRequest_Trace); ok {
		err := handleTrace(n, rw)
		ipcLog.Debug("ipc request", "method", m, "dur", time.Since(start))
		return err
	}
	var blockingResponse *protocol.IpcResponse
	switch req.Request.(type) {
	case *protocol.IpcRequest_Probe:
		blockingResponse = handleIPCProbe(n, req.GetProbe())
	case *protocol.IpcRequest_PrefixMaintenance:
		blockingResponse = handlePrefixMaintenance(n, req.GetPrefixMaintenance())
	}
	if resp := blockingResponse; resp != nil {
		if err := writeResponse(rw, resp); err != nil {
			return err
		}
		ipcLog.Debug("ipc request", "method", m, "dur", time.Since(start))
		return device.ErrIPCStatusHandled
	}

	done := make(chan *protocol.IpcResponse, 1)
	n.Dispatch(func() error {
		var resp *protocol.IpcResponse
		switch req.Request.(type) {
		case *protocol.IpcRequest_Status:
			resp = handleStatus(n, req.GetStatus())
		case *protocol.IpcRequest_PrefixStatus:
			resp = &protocol.IpcResponse{
				Ok: true,
				Response: &protocol.IpcResponse_PrefixStatus{PrefixStatus: &protocol.PrefixStatusResponse{
					PrefixHealth: prefixHealthProto(n.healthRows()),
				}},
			}
		case *protocol.IpcRequest_Reload:
			resp = handleIPCReload(n, req.GetReload())
		default:
			resp = errResponse("unknown method")
		}
		done <- resp
		return nil
	})

	var resp *protocol.IpcResponse
	timedOut := false
	select {
	case resp = <-done:
	case <-n.Context.Done():
		resp = errResponse("nylon shutting down")
	case <-time.After(n.IPCDispatchTimeout):
		// nylon is too busy to handle IPC requests
		resp = errResponse("timed out waiting for dispatch")
		timedOut = true
	}
	if err := writeResponse(rw, resp); err != nil {
		return err
	}
	if timedOut {
		ipcLog.Warn("ipc dispatch timed out", "method", m)
	} else {
		ipcLog.Debug("ipc request", "method", m, "dur", time.Since(start))
	}
	return device.ErrIPCStatusHandled
}

// ipcMethod names the IPC method carried by req, for log records.
func ipcMethod(req *protocol.IpcRequest) string {
	switch req.Request.(type) {
	case *protocol.IpcRequest_Status:
		return "status"
	case *protocol.IpcRequest_PrefixStatus:
		return "prefix_status"
	case *protocol.IpcRequest_PrefixMaintenance:
		return "prefix_maintenance"
	case *protocol.IpcRequest_Probe:
		return "probe"
	case *protocol.IpcRequest_Reload:
		return "reload"
	case *protocol.IpcRequest_Trace:
		return "trace"
	default:
		return "unknown"
	}
}

func handlePrefixMaintenance(n *Nylon, req *protocol.PrefixMaintenanceRequest) *protocol.IpcResponse {
	prefix, err := netip.ParsePrefix(req.GetPrefix())
	if err != nil || prefix != prefix.Masked() {
		return errResponse("expected a network CIDR without host bits")
	}
	withdraw := req.Action == protocol.PrefixMaintenanceRequest_WITHDRAW
	if !withdraw && req.Action != protocol.PrefixMaintenanceRequest_RESUME {
		return errResponse("unknown prefix maintenance action")
	}
	wait := time.Duration(req.WaitNs)
	if wait < 0 || wait > MaxPrefixWait || (!withdraw && wait != 0) {
		return errResponse("invalid prefix withdrawal wait")
	}
	timeout := n.IPCDispatchTimeout
	if wait > 0 {
		timeout = wait
	}
	ctx, cancel := context.WithTimeout(n.Context, timeout)
	defer cancel()
	if err := n.setMaintenance(ctx, prefix, withdraw, wait > 0); err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return errResponse("prefix maintenance timed out; check prefix status before retrying")
		case n.Context.Err() != nil:
			return errResponse("nylon shutting down")
		default:
			return errResponse(err.Error())
		}
	}
	return &protocol.IpcResponse{
		Ok:       true,
		Response: &protocol.IpcResponse_PrefixMaintenance{PrefixMaintenance: &protocol.PrefixMaintenanceResponse{}},
	}
}

// Only expose the health snapshot and reason codes, never probe configuration.
func prefixHealthProto(rows []healthRow) []*protocol.PrefixHealth {
	entries := make([]*protocol.PrefixHealth, 0, len(rows))
	for _, row := range rows {
		h := row.Health
		entry := &protocol.PrefixHealth{
			Prefix: row.Prefix.String(), Type: row.Kind, Profile: row.Profile,
			Status: h.Status, Reason: h.Reason, Metric: h.Metric,
			AdminWithdrawn: row.Withdrawn, Advertised: row.Advertised, AddressReason: row.AddressReason,
			ConsecutiveFailures: h.Failures, ConsecutiveSuccesses: h.Successes,
			Checks: h.Checks, FailedChecks: h.FailedChecks, Transitions: h.Transitions,
			Withdrawals: row.Withdrawals, DurationNs: int64(h.Duration),
		}
		if !h.LastSuccess.IsZero() {
			entry.LastSuccessUnix = h.LastSuccess.Unix()
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b *protocol.PrefixHealth) int {
		return cmp.Compare(a.Prefix, b.Prefix)
	})
	return entries
}

func handleStatus(n *Nylon, req *protocol.StatusRequest) *protocol.IpcResponse {
	activeEps := 0
	for _, neigh := range n.RouterState.Neighbours {
		for _, ep := range neigh.Eps {
			if ep.IsActive() {
				activeEps++
			}
		}
	}

	txBytes := uint64(0)
	rxBytes := uint64(0)
	wgStats := wireGuardPeerStats(n)
	for _, stat := range wgStats {
		txBytes += stat.TxBytes
		rxBytes += stat.RxBytes
	}

	listenPort := uint32(n.Port.Primary())
	if n.Device != nil {
		listenPort = uint32(n.Device.ListenPort())
	}
	listenPorts := make([]uint32, 0, max(1, n.Port.Len()))
	for _, port := range n.Port.Ports() {
		listenPorts = append(listenPorts, uint32(port))
	}
	if len(listenPorts) == 0 {
		if listenPort > 0 {
			listenPorts = append(listenPorts, listenPort)
		}
	} else {
		listenPorts[0] = listenPort
	}

	return &protocol.IpcResponse{
		Ok: true,
		Response: &protocol.IpcResponse_Status{Status: &protocol.StatusResponse{
			Node: &protocol.NodeStatus{
				NodeId:          string(n.Id),
				Interface:       n.Interface,
				PublicKey:       keyString(n.Key.Pubkey()),
				ListenPort:      listenPort,
				ListenPorts:     listenPorts,
				ConfigTimestamp: n.Timestamp,
				TraceEnabled:    n.DBG_trace_tc,
				Advertised:      buildAdvertisements(n),
				Seqnos:          buildSeqnos(n),
				Stats: &protocol.NodeStats{
					NeighbourCount:        int32(len(n.RouterState.Neighbours)),
					ActiveEndpointCount:   int32(activeEps),
					SelectedRouteCount:    int32(len(n.RouterState.Routes)),
					AdvertisedPrefixCount: int32(len(n.RouterState.Advertised)),
					TxBytes:               txBytes,
					RxBytes:               rxBytes,
				},
			},
			Neighbours:           buildNeighbours(n, wgStats),
			Routes:               buildRouteTables(n),
			FeasibilityDistances: buildFeasibilityDistances(n),
			PrefixHealth:         prefixHealthProto(n.healthRows()),
		}},
	}
}

func buildAdvertisements(n *Nylon) []*protocol.Advertisement {
	entries := make([]*protocol.Advertisement, 0, len(n.RouterState.Advertised))
	for prefix, adv := range n.RouterState.Advertised {
		entries = append(entries, &protocol.Advertisement{
			Prefix:      prefix.String(),
			NodeId:      string(adv.NodeId),
			Metric:      adv.MetricFn(),
			ExpiryUnix:  adv.Expiry.Unix(),
			PassiveHold: adv.IsPassiveHold,
		})
	}
	sortAdvertisements(entries)
	return entries
}

func buildSeqnos(n *Nylon) []*protocol.SeqnoEntry {
	entries := make([]*protocol.SeqnoEntry, 0, len(n.RouterState.SelfSeqno))
	for prefix, seqno := range n.RouterState.SelfSeqno {
		entries = append(entries, &protocol.SeqnoEntry{
			Prefix: prefix.String(),
			Seqno:  uint32(seqno),
		})
	}
	slices.SortFunc(entries, func(a, b *protocol.SeqnoEntry) int {
		return cmp.Compare(a.Prefix, b.Prefix)
	})
	return entries
}

func buildNeighbours(n *Nylon, wgStats map[state.NyPublicKey]device.PeerStatus) []*protocol.NeighbourInfo {
	ids := slices.Clone(n.GetPeers(n.Id))
	slices.Sort(ids)
	neighbours := make([]*protocol.NeighbourInfo, 0, len(ids))
	for _, id := range ids {
		cfg := n.GetNode(id)
		neigh := n.RouterState.GetNeighbour(id)
		eps := make([]*protocol.EndpointInfo, 0)
		routes := make([]*protocol.NeighRoute, 0)
		hsStale := false
		if neigh != nil {
			eps = n.buildEndpoints(neigh)
			routes = buildNeighRoutes(neigh)
			hsStale = neigh.HsStale
		}
		stat := wgStats[cfg.PubKey]
		neighbours = append(neighbours, &protocol.NeighbourInfo{
			PeerId:         string(id),
			PublicKey:      keyString(cfg.PubKey),
			PassiveClient:  n.IsClient(id),
			Endpoints:      eps,
			Routes:         routes,
			Advertised:     advertisementsForNode(n, id),
			Wireguard:      wireGuardPeerStatsProto(stat),
			HandshakeStale: hsStale,
		})
	}
	return neighbours
}

func (n *Nylon) buildEndpoints(neigh *state.Neighbour) []*protocol.EndpointInfo {
	primaryPort := uint32(n.Port.Primary())
	if n.Device != nil {
		primaryPort = uint32(n.Device.ListenPort())
	}
	eps := make([]*protocol.EndpointInfo, 0, len(neigh.Eps))
	for _, ep := range neigh.Eps {
		nep := ep.AsNylonEndpoint()
		localPort := uint32(nep.LocalPort)
		if localPort == 0 {
			localPort = primaryPort
		}
		var resolved *string
		if ap, err := n.EndpointResolver.Get(nep.Address); err == nil {
			resolved = new(ap.String())
		}
		eps = append(eps, &protocol.EndpointInfo{
			Address:         nep.Address,
			LocalPort:       localPort,
			Resolved:        resolved,
			Active:          ep.IsActive(),
			RemoteInit:      ep.IsRemote(),
			Metric:          ep.Metric(),
			FilteredRttNs:   int64(nep.FilteredPing()),
			StabilizedRttNs: int64(nep.StabilizedPing()),
			ProbeSuccess:    nep.ProbeSuccess(),
			ProbeTimeouts:   nep.ProbeTimeouts(),
		})
	}
	slices.SortFunc(eps, func(a, b *protocol.EndpointInfo) int {
		if cmpMetric := cmp.Compare(a.Metric, b.Metric); cmpMetric != 0 {
			return cmpMetric
		}
		if cmpAddress := cmp.Compare(a.Address, b.Address); cmpAddress != 0 {
			return cmpAddress
		}
		return cmp.Compare(a.LocalPort, b.LocalPort)
	})
	return eps
}

func buildNeighRoutes(neigh *state.Neighbour) []*protocol.NeighRoute {
	routes := make([]*protocol.NeighRoute, 0, len(neigh.Routes))
	for _, route := range neigh.Routes {
		routes = append(routes, neighRouteProto(route))
	}
	slices.SortFunc(routes, func(a, b *protocol.NeighRoute) int {
		return comparePubRoute(a.PubRoute, b.PubRoute)
	})
	return routes
}

func buildRouteTables(n *Nylon) *protocol.RouteTables {
	tables := &protocol.RouteTables{}
	forwarding := n.router.Tables.Load()
	for prefix, route := range n.RouterState.Routes {
		stats := n.RouterState.RouteSwitchStats[prefix]
		tables.Selected = append(tables.Selected, selRouteProto(route, n.RouterState.RouteSwitchCounts[prefix], stats))
	}
	slices.SortFunc(tables.Selected, func(a, b *protocol.SelRoute) int {
		return comparePubRoute(a.PubRoute, b.PubRoute)
	})
	for prefix, route := range forwarding.Forward.All() {
		tables.Forward = append(tables.Forward, &protocol.RouteTableEntry{
			Prefix:    prefix.String(),
			Nh:        string(route.Nh),
			Blackhole: route.Blackhole,
		})
	}
	sortRouteTableEntries(tables.Forward)
	for prefix, route := range forwarding.Exit.All() {
		tables.Exit = append(tables.Exit, &protocol.RouteTableEntry{
			Prefix:    prefix.String(),
			Nh:        string(route.Nh),
			Blackhole: route.Blackhole,
		})
	}
	sortRouteTableEntries(tables.Exit)
	return tables
}

func buildFeasibilityDistances(n *Nylon) []*protocol.FeasibilityDistance {
	entries := make([]*protocol.FeasibilityDistance, 0, len(n.RouterState.Sources))
	for source, fd := range n.RouterState.Sources {
		entries = append(entries, &protocol.FeasibilityDistance{
			Source: sourceProto(source),
			Fd:     fdProto(fd),
		})
	}
	slices.SortFunc(entries, func(a, b *protocol.FeasibilityDistance) int {
		if c := cmp.Compare(a.Source.Prefix, b.Source.Prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.Source.NodeId, b.Source.NodeId)
	})
	return entries
}

func advertisementsForNode(n *Nylon, id state.NodeId) []*protocol.Advertisement {
	ads := make([]*protocol.Advertisement, 0)
	for prefix, adv := range n.RouterState.Advertised {
		if adv.NodeId != id {
			continue
		}
		ads = append(ads, &protocol.Advertisement{
			NodeId:      string(adv.NodeId),
			Prefix:      prefix.String(),
			Metric:      adv.MetricFn(),
			ExpiryUnix:  adv.Expiry.Unix(),
			PassiveHold: adv.IsPassiveHold,
		})
	}
	sortAdvertisements(ads)
	return ads
}

func wireGuardPeerStats(n *Nylon) map[state.NyPublicKey]device.PeerStatus {
	stats := make(map[state.NyPublicKey]device.PeerStatus)
	if n.Device == nil {
		return stats
	}
	for _, peer := range n.Device.GetPeers() {
		stat := peer.Status()
		stats[state.NyPublicKey(stat.PublicKey)] = stat
	}
	return stats
}

func wireGuardPeerStatsProto(stat device.PeerStatus) *protocol.WireGuardPeerStats {
	return &protocol.WireGuardPeerStats{
		LatestHandshakeUnix:         stat.LatestHandshakeTime().UnixNano(),
		TxBytes:                     stat.TxBytes,
		RxBytes:                     stat.RxBytes,
		PersistentKeepaliveInterval: stat.PersistentKeepaliveInterval,
		Endpoint:                    &stat.Endpoint,
	}
}

func sourceProto(source state.Source) *protocol.Source {
	return &protocol.Source{
		NodeId: string(source.NodeId),
		Prefix: source.Prefix.String(),
	}
}

func fdProto(fd state.FD) *protocol.FD {
	return &protocol.FD{
		Seqno:  uint32(fd.Seqno),
		Metric: fd.Metric,
	}
}

func pubRouteProto(route state.PubRoute) *protocol.PubRoute {
	return &protocol.PubRoute{
		Source: sourceProto(route.Source),
		Fd:     fdProto(route.FD),
	}
}

func neighRouteProto(route state.NeighRoute) *protocol.NeighRoute {
	return &protocol.NeighRoute{
		PubRoute:     pubRouteProto(route.PubRoute),
		ExpireAtUnix: route.ExpireAt.Unix(),
	}
}

func selRouteProto(route state.SelRoute, switches uint64, stats state.RouteSwitchStats) *protocol.SelRoute {
	retractedBy := make([]string, 0, len(route.RetractedBy))
	for _, id := range route.RetractedBy {
		retractedBy = append(retractedBy, string(id))
	}
	slices.Sort(retractedBy)
	return &protocol.SelRoute{
		PubRoute:     pubRouteProto(route.PubRoute),
		Nh:           string(route.Nh),
		ExpireAtUnix: route.ExpireAt.Unix(),
		RetractedBy:  retractedBy,
		Switches:     switches,
		SwitchStats:  switchStatsProto(stats),
	}
}

// switchStatsProto returns nil for a prefix without any recorded decision, so
// an untouched route adds no empty message to the status output.
func switchStatsProto(stats state.RouteSwitchStats) *protocol.RouteSwitchStats {
	if stats.DeltaCount == 0 && len(stats.Reasons) == 0 {
		return nil
	}
	reasons := make(map[string]uint64, len(stats.Reasons))
	for reason, count := range stats.Reasons {
		reasons[string(reason)] = count
	}
	return &protocol.RouteSwitchStats{
		DeltaBins:  stats.DeltaBins[:],
		DeltaSum:   stats.DeltaSum,
		DeltaCount: stats.DeltaCount,
		Reasons:    reasons,
	}
}

func keyString(key state.NyPublicKey) string {
	text, err := key.MarshalText()
	if err != nil {
		return ""
	}
	return string(text)
}

func comparePubRoute(a, b *protocol.PubRoute) int {
	if c := cmp.Compare(a.Source.Prefix, b.Source.Prefix); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Source.NodeId, b.Source.NodeId); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Fd.Seqno, b.Fd.Seqno); c != 0 {
		return c
	}
	return cmp.Compare(a.Fd.Metric, b.Fd.Metric)
}

func sortAdvertisements(entries []*protocol.Advertisement) {
	slices.SortFunc(entries, func(a, b *protocol.Advertisement) int {
		if c := cmp.Compare(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.NodeId, b.NodeId)
	})
}

func sortRouteTableEntries(entries []*protocol.RouteTableEntry) {
	slices.SortFunc(entries, func(a, b *protocol.RouteTableEntry) int {
		if c := cmp.Compare(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.Nh, b.Nh)
	})
}

func handleIPCProbe(n *Nylon, req *protocol.ProbeRequest) *protocol.IpcResponse {
	probeTimeout := ipcProbeTimeout(req)

	dispatchCtx, dispatchCancel := context.WithTimeout(n.Context, n.IPCDispatchTimeout)
	defer dispatchCancel()
	probes, err := NewDispatchFuture(n, func() ([]Future[*protocol.EndpointProbeResult], error) {
		return n.sendEndpointProbes(state.NodeId(req.PeerId), probeTimeout)
	}).Await(dispatchCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errResponse("timed out waiting for dispatch")
		}
		return errResponse(err.Error())
	}

	probeCtx, probeCancel := context.WithTimeout(n.Context, probeTimeout+n.IPCDispatchTimeout)
	defer probeCancel()
	results, err := AwaitAll(probeCtx, probes)
	if err != nil {
		if ctxErr := probeCtx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
			return errResponse(err.Error())
		}
	}
	return &protocol.IpcResponse{
		Ok:       true,
		Response: &protocol.IpcResponse_Probe{Probe: &protocol.ProbeResponse{Results: results}},
	}
}

func ipcProbeTimeout(req *protocol.ProbeRequest) time.Duration {
	if req.TimeoutMs == 0 {
		return defaultIPCProbeTimeout
	}
	return min(time.Duration(req.TimeoutMs)*time.Millisecond, maxIPCProbeTimeout)
}

func handleIPCReload(n *Nylon, req *protocol.ReloadRequest) *protocol.IpcResponse {
	data, err := os.ReadFile(n.ConfigPath)
	if err != nil {
		return errResponse("cannot read central config")
	}
	var cfg state.CentralCfg
	if err = yaml.Unmarshal(data, &cfg); err != nil {
		return errResponse(configParseError("central", err).Error())
	}
	// We're running on the dispatch goroutine, so call ApplyCentralConfig
	// directly rather than re-dispatching (which would deadlock).
	result, err := n.ApplyCentralConfig(&cfg)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	var protoResult protocol.ReloadResult
	switch result {
	case ApplyNoop:
		protoResult = protocol.ReloadResult_NOOP
	case ApplyApplied:
		protoResult = protocol.ReloadResult_APPLIED
	case ApplyRejected:
		protoResult = protocol.ReloadResult_REJECTED
	case ApplyRestartRequired:
		protoResult = protocol.ReloadResult_RESTART_REQUIRED
	}
	if result == ApplyRejected {
		n.Log.With("module", log.ScopeIPC).Warn("config reload rejected", "reason", msg)
	}
	return &protocol.IpcResponse{
		Ok: result != ApplyRejected,
		Response: &protocol.IpcResponse_Reload{Reload: &protocol.ReloadResponse{
			Result:  protoResult,
			Message: msg,
		}},
	}
}

func handleTrace(n *Nylon, rw *bufio.ReadWriter) error {
	if !n.DBG_trace_tc {
		if err := writeResponse(rw, errResponse("tracing not enabled; restart with --dbg-trace-tc")); err != nil {
			return err
		}
		return device.ErrIPCStatusHandled
	}
	// Register before acknowledging: events emitted in the window between the
	// OK response and registration would otherwise be lost, because the client
	// starts producing them as soon as it observes the ack. Registration also
	// fails once the trace has closed (shutdown); report that rather than
	// acknowledging a stream that will never carry events.
	// Socket writes stay on this handler goroutine. The queue plus buffered
	// channel keep a client that stops reading from blocking Submit callers.
	ch := make(chan interface{}, traceQueueSize)
	if !n.Trace.register(ch) {
		if err := writeResponse(rw, errResponse("tracing unavailable: trace closed")); err != nil {
			return err
		}
		return device.ErrIPCStatusHandled
	}
	defer n.Trace.Unregister(ch)
	// Send initial OK once the subscription is live.
	if err := writeResponse(rw, &protocol.IpcResponse{Ok: true}); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = rw.ReadByte() // wait for EOF / disconnect
		cancel()
	}()
	for {
		select {
		case <-ctx.Done():
			return device.ErrIPCStatusHandled
		case msg := <-ch:
			if str, ok := msg.(string); ok {
				resp := &protocol.IpcResponse{
					Ok:       true,
					Response: &protocol.IpcResponse_Trace{Trace: &protocol.TraceEvent{Line: str}},
				}
				if err := writeResponse(rw, resp); err != nil {
					return device.ErrIPCStatusHandled
				}
			}
		}
	}
}
