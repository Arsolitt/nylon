//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/log"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	serviceVIP = "10.99.0.1"
	serviceV4  = serviceVIP + "/32"
	serviceV6  = "fd00:99::1/128"
)

// A single listener serves the VIP and loopback readiness. It never serves files
// from the daemon's working directory. Timestamp the actual listen/close events.
const healthService = `
import http.server, sys, time
class Service(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1' if sys.argv[1] == 'm2' else 'HTTP/1.0'
    def log_message(self, *args): pass
    def do_GET(self):
        data = str(started).encode() if self.path == '/started' else sys.argv[1].encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        if self.path != '/stop' or self.client_address[0] != '10.0.0.3':
            self.send_error(403)
            return
        self.server.stopping = True
        self.send_response(204)
        self.end_headers()
server_class = http.server.ThreadingHTTPServer if sys.argv[1] == 'm2' else http.server.HTTPServer
with server_class(('0.0.0.0', 18080), Service) as server:
    started = time.time_ns()
    server.stopping = False
    while not server.stopping:
        server.handle_request()
print(time.time_ns())
`

// Each request dials afresh. Stop only the primary application via its node
// address, not the VIP. All containers share the same kernel realtime clock.
const healthClient = `
import http.client, sys, time
def request(host, method='GET', path='/'):
    conn = http.client.HTTPConnection(host, 18080, timeout=.2)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()
# This connection uses the unrelated node address, not the anycast route.
direct = http.client.HTTPConnection('10.0.0.2', 18080, timeout=2)
def check_direct():
    direct.request('GET', '/')
    if direct.getresponse().read() != b'm2' or direct.sock is None:
        sys.exit('direct connection unavailable')
check_direct()
original = direct.sock
if request(sys.argv[1]) != (200, b'm1'):
    sys.exit('primary did not serve initial request')
if request('10.0.0.1', 'POST', '/stop')[0] != 204:
    sys.exit('failed to stop primary service')
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    try:
        if request(sys.argv[1]) != (200, b'm2'):
            sys.exit('unexpected VIP response after primary stopped')
        print(time.time_ns())
        break
    except (OSError, http.client.HTTPException):
        time.sleep(.01)
else:
    sys.exit('no successful backup request')
check_direct()
if direct.sock is not original: sys.exit('unrelated TCP connection was replaced')
direct.close()
`

func TestManagedPrefixFailover(t *testing.T) {
	h := NewHarness(t)
	dir := h.SetupTestDir()
	prefixes := []netip.Prefix{netip.MustParsePrefix(serviceV4), netip.MustParsePrefix(serviceV6)}
	central := state.CentralCfg{
		Graph:               []string{"worker, m1", "worker, m2"},
		DynamicPrefixRanges: prefixes,
		Timestamp:           time.Now().UnixNano(),
	}
	var specs []NodeSpec
	for i, name := range []string{"m1", "m2", "worker"} {
		ip := GetIP(h.Subnet, 20+i)
		key := state.GenerateKey()
		central.Routers = append(central.Routers, SimpleRouter(name, key.Pubkey(), fmt.Sprintf("10.0.0.%d", i+1), ip))
		cfg := SimpleLocal(name, key)
		cfg.UseSystemRouting = true
		if name != "worker" {
			cfg.DynamicPrefixesDir = "/app/config"
			cfg.HealthChecks.Jitter = new(0.0)
			cfg.HealthProfiles = map[string]state.HealthProfile{
				"service": {
					Type:             "http",
					AllowedPrefixes:  prefixes,
					URL:              "http://127.0.0.1:18080/ready",
					ExpectedBody:     &name,
					Delay:            new(2 * time.Second),
					Timeout:          new(time.Second),
					FailureThreshold: new(3),
					SuccessThreshold: new(2),
				},
			}
			for _, prefix := range prefixes {
				cfg.ManagedAddresses = append(cfg.ManagedAddresses, state.ManagedAddress{Prefix: prefix, Interface: "lo"})
			}
		}
		specs = append(specs, NodeSpec{Name: name, IP: ip, NodeConfigPath: h.WriteConfig(dir, name+".yaml", cfg), ExtraArgs: []string{"--json"}})
	}
	centralPath := h.WriteConfig(dir, "central.yaml", central)
	for i := range specs {
		specs[i].CentralConfigPath = centralPath
	}
	h.StartNodes(specs...)
	// The worker must actually forward M1's local traffic through its TUN to M2.
	healthExec(t, h, "worker", "sh", "-ec", "echo 1 > /proc/sys/net/ipv4/ip_forward")
	for i, name := range []string{"m1", "m2"} {
		healthExec(t, h, name, "sh", "-ec", "echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6")
		// The metric advantage is deliberately inside the default deadband.
		// Establish M1 first; neither recovery nor a delayed table refresh
		// should dislodge a working M2 for this tiny improvement.
		data := fmt.Sprintf(`{"version":1,"prefixes":[
			{"type":"profile","profile":"service","prefix":%q,"metric":%d},
			{"type":"profile","profile":"service","prefix":%q,"metric":%d}
		]}`, serviceV4, 10000000+i, serviceV6, 10000000+i)
		require.NoError(t, h.Nodes[name].CopyToContainer(h.ctx, []byte(data), "/app/config/service.json", 0600))
	}

	start := func(name string) *BackgroundExec {
		bg := h.ExecBackground(name, []string{"python3", "-c", healthService, name})
		h.WaitForTCPListener(t, name, 18080)
		return bg
	}
	primary := start("m1")
	waitServiceRoute(t, h, "m1", "")
	start("m2")
	waitServiceRoute(t, h, "m1", "m2")
	checkServiceAddresses(t, h, "m1", true, true)
	checkServiceAddresses(t, h, "m2", true, true)
	checkServicePeers(t, h)

	events := observeServiceEvents(t, h)
	firstBackup := serviceTime(t, healthExec(t, h, "worker", "python3", "-c", healthClient, serviceVIP))
	out, _, err := primary.Wait()
	require.NoError(t, err)
	stopped := serviceTime(t, out)
	failed := events.wait(t, stopped, "prefix_health", "unhealthy")
	withdrawn := events.wait(t, stopped, "prefix_advertisement", "false")
	switched := events.wait(t, stopped, log.EventRouteSwitched, "m2")
	t.Logf("stop to failure %s; failure to withdrawal %s; withdrawal to worker switch %s; stop to first M2 response %s",
		failed.Sub(stopped), withdrawn.Sub(failed), switched.Sub(withdrawn), firstBackup.Sub(stopped))
	require.False(t, withdrawn.Before(failed))
	require.False(t, switched.Before(withdrawn))
	require.Less(t, switched.Sub(withdrawn), 500*time.Millisecond)
	require.False(t, firstBackup.Before(withdrawn))
	waitServiceRoute(t, h, "m2", "")
	checkServicePeers(t, h)
	checkServiceAddresses(t, h, "m1", false, false)
	checkPrefixHealth(t, h, "unhealthy", false, false)
	checkServiceReply(t, h, "m1", "m2")

	start("m1")
	started := serviceTime(t, healthExec(t, h, "m1", "curl", "-fsS", "--max-time", "2", "http://127.0.0.1:18080/started"))
	recovered := events.wait(t, started, "prefix_advertisement", "true")
	t.Logf("restart to local re-advertisement %s", recovered.Sub(started))
	waitServiceRoute(t, h, "m2", "m1")
	checkServiceAddresses(t, h, "m1", true, true)
	checkServiceReply(t, h, "m1", "m1")
	tun := state.DefaultRouterTunables()
	events.requireStable(t, recovered, tun.RouteSwitchHold+tun.ProbeDelay)
	checkServiceReply(t, h, "worker", "m2")

	// Restore M1 as the incumbent before draining it without a service outage.
	maintenance := func(node, action string) {
		args := []string{"nylon", "prefix", action, serviceV4, "-i", "nylon0"}
		if action == "withdraw" {
			args = append(args, "--wait", "5s")
		}
		healthExec(t, h, node, args...)
	}
	maintenance("m2", "withdraw")
	waitServiceRoute(t, h, "m1", "")
	maintenance("m2", "resume")
	waitServiceRoute(t, h, "m1", "m2")
	checkServiceReply(t, h, "worker", "m1")
	maintenance("m1", "withdraw")
	checkServiceAddresses(t, h, "m1", false, true)
	checkPrefixHealth(t, h, "healthy", true, false)
	waitServiceRoute(t, h, "m2", "")
	checkServiceReply(t, h, "worker", "m2")
	checkServiceReply(t, h, "m1", "m2")
	require.Equal(t, "m1", healthExec(t, h, "m1", "curl", "-fsS", "--max-time", "2", "http://127.0.0.1:18080/ready"))
	maintenance("m1", "resume")
	waitServiceRoute(t, h, "m2", "m1")
	checkPrefixHealth(t, h, "healthy", false, true)
	checkServiceAddresses(t, h, "m1", true, true)
	checkServiceReply(t, h, "m1", "m1")
}

func healthExec(t *testing.T, h *Harness, node string, args ...string) string {
	t.Helper()
	out, _, err := h.Exec(node, args)
	require.NoError(t, err, "%s on %s", args[0], node)
	return strings.TrimSpace(out)
}

func serviceTime(t *testing.T, output string) time.Time {
	t.Helper()
	ns, err := strconv.ParseInt(strings.TrimSpace(output), 10, 64)
	require.NoError(t, err)
	return time.Unix(0, ns)
}

func checkServiceReply(t *testing.T, h *Harness, node, want string) {
	t.Helper()
	require.Equal(t, want, healthExec(t, h, node, "curl", "-fsS", "--max-time", "2", "http://"+serviceVIP+":18080/"))
}

func waitServiceRoute(t *testing.T, h *Harness, selected, standby string) {
	t.Helper()
	h.WaitForStatus(t, "worker", func(status *protocol.StatusResponse) bool {
		if !HasSelectedRoute(status, serviceV4, selected, selected) {
			return false
		}
		if standby == "" {
			return true
		}
		for _, peer := range status.GetNeighbours() {
			if peer.GetPeerId() != standby {
				continue
			}
			for _, route := range peer.GetRoutes() {
				pub := route.GetPubRoute()
				if pub.GetSource().GetPrefix() == serviceV4 && pub.GetSource().GetNodeId() == standby && pub.GetFd().GetMetric() != state.INF {
					return true
				}
			}
		}
		return false
	})
}

func checkPrefixHealth(t *testing.T, h *Harness, status string, withdrawn, advertised bool) {
	t.Helper()
	out := healthExec(t, h, "m1", "nylon", "prefix", "status", "-i", "nylon0", "--json")
	var resp protocol.IpcResponse
	require.NoError(t, protojson.Unmarshal([]byte(out), &resp))
	for _, row := range resp.GetPrefixStatus().GetPrefixHealth() {
		if row.GetPrefix() == serviceV4 {
			require.Equal(t, status, row.GetStatus())
			require.Equal(t, withdrawn, row.GetAdminWithdrawn())
			require.Equal(t, advertised, row.GetAdvertised())
			return
		}
	}
	t.Fatalf("no prefix status for %s", serviceV4)
}

func checkServicePeers(t *testing.T, h *Harness) {
	t.Helper()
	for _, name := range []string{"m1", "m2"} {
		resp, _, _, err := runProbeJSON(h, "worker", name, 2*time.Second)
		require.NoError(t, err)
		require.True(t, resp.GetOk())
		require.NotEmpty(t, resp.GetProbe().GetResults())
		for _, result := range resp.GetProbe().GetResults() {
			require.Equal(t, protocol.EndpointProbeStatus_ENDPOINT_PROBE_REPLIED, result.GetStatus(), name)
		}
	}
}

// iproute2 versions differ in which ownership attributes they print. Read
// RTM_GETADDR directly to verify both address families round-trip both tags.
func checkServiceAddresses(t *testing.T, h *Harness, node string, v4, v6 bool) {
	t.Helper()
	const addresses = `
import socket, struct, sys
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
s.settimeout(2)
s.send(struct.pack('=IHHII8x', 24, 22, 0x301, 1, 0))
lo = socket.if_nametoindex('lo')
while True:
    data = s.recv(65536)
    while data:
        size, kind = struct.unpack_from('=IH', data)
        msg, data = data[16:size], data[(size+3)&~3:]
        if kind == 3: sys.exit(0)
        if kind != 20: sys.exit('unexpected RTM_GETADDR response')
        family, bits, index = struct.unpack_from('=BBxxI', msg)
        if index != lo: continue
        attrs, rest = {}, msg[8:]
        while rest:
            n, key = struct.unpack_from('=HH', rest)
            attrs[key], rest = rest[4:n], rest[(n+3)&~3:]
        addr = socket.inet_ntop(family, attrs.get(2) or attrs[1])
        if addr in sys.argv[1:]:
            print(f'{addr}/{bits}', int.from_bytes(attrs.get(11,b''), sys.byteorder), int.from_bytes(attrs.get(9,b''), sys.byteorder))
`
	out := healthExec(t, h, node, "python3", "-c", addresses, serviceVIP, "fd00:99::1")
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		var prefix string
		var proto, priority uint32
		_, err := fmt.Sscan(line, &prefix, &proto, &priority)
		require.NoError(t, err)
		require.Equal(t, uint32(253), proto, prefix)
		require.NotZero(t, priority, prefix)
		seen[prefix] = true
	}
	require.Equal(t, v4, seen[serviceV4], "%s IPv4", node)
	require.Equal(t, v6, seen[serviceV6], "%s IPv6", node)
}

// Compare daemon event timestamps, not the order of delivery over Docker's
// independent log streams. Only the readiness gates above use status polling.
type serviceEvents struct {
	incoming chan serviceEvent
	pending  []serviceEvent
}

type serviceEvent struct {
	at    time.Time
	kind  string
	value string
}

func observeServiceEvents(t *testing.T, h *Harness) *serviceEvents {
	t.Helper()
	events := &serviceEvents{incoming: make(chan serviceEvent, 32)}
	id := h.LogManager.Observe(func(e LogEvent) {
		if (e.Node != "m1" && e.Node != "worker") || !strings.Contains(e.Content, serviceV4) {
			return
		}
		for line := range strings.SplitSeq(e.Content, "\n") {
			var entry struct {
				Time       time.Time `json:"time"`
				Event      string    `json:"event"`
				Prefix     string    `json:"prefix"`
				Status     string    `json:"status"`
				Advertised bool      `json:"advertised"`
				Next       string    `json:"new_nh"`
			}
			if json.Unmarshal([]byte(line), &entry) != nil || entry.Prefix != serviceV4 {
				continue
			}
			var value string
			switch {
			case e.Node == "m1" && entry.Event == "prefix_health":
				value = entry.Status
			case e.Node == "m1" && entry.Event == "prefix_advertisement":
				value = strconv.FormatBool(entry.Advertised)
			case e.Node == "worker" && entry.Event == log.EventRouteSwitched:
				value = entry.Next
			default:
				continue
			}
			select {
			case events.incoming <- serviceEvent{entry.Time, entry.Event, value}:
			default:
				t.Error("excessive VIP transitions")
			}
		}
	})
	t.Cleanup(func() { h.LogManager.RemoveObserver(id) })
	return events
}

func (events *serviceEvents) wait(t *testing.T, after time.Time, kind, value string) time.Time {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		for _, e := range events.pending {
			if !e.at.Before(after) && e.kind == kind && e.value == value {
				return e.at
			}
		}
		select {
		case e := <-events.incoming:
			events.pending = append(events.pending, e)
		case <-timeout:
			t.Fatalf("no %s=%s event after %s; observed %+v", kind, value, after, events.pending)
		}
	}
}

func (events *serviceEvents) requireStable(t *testing.T, after time.Time, duration time.Duration) {
	t.Helper()
	check := func(e serviceEvent) {
		if !e.at.Before(after) && e.kind == log.EventRouteSwitched {
			t.Fatalf("worker switched to %s for an insufficient improvement", e.value)
		}
	}
	for _, e := range events.pending {
		check(e)
	}
	deadline := time.After(duration)
	for {
		select {
		case e := <-events.incoming:
			check(e)
		case <-deadline:
			return
		}
	}
}
