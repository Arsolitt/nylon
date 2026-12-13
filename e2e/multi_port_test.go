//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
)

// The multi-port scenarios share one port layout: the primary port of the
// original single-port data plane plus secondary ports that only a node with a
// multi-port config opens.
const (
	mpPrimaryPort   uint16 = 57175
	mpSecondaryPort uint16 = 45300
)

// mpMoveSlack is the scheduling allowance on top of LinkDeadThreshold and
// ProbeDelay in the blocked-pair loss bound. It covers the quarantine tick, the
// route recompute, and the WireGuard handshake on the surviving pair.
const mpMoveSlack = 2 * time.Second

type mpPair struct {
	node1IP      string
	node2IP      string
	node1NylonIP string
	node2NylonIP string
}

// mpStartPair starts a two-router topology with the given listen ports and
// endpoint lists and returns the addresses the scenarios assert on.
func mpStartPair(t *testing.T, h *Harness, node1Ports, node2Ports state.PortSpec, node1Endpoints, node2Endpoints []string) mpPair {
	t.Helper()

	pair := mpPair{
		node1IP:      GetIP(h.Subnet, 10),
		node2IP:      GetIP(h.Subnet, 11),
		node1NylonIP: "10.0.0.1",
		node2NylonIP: "10.0.0.2",
	}
	node1Key := state.GenerateKey()
	node2Key := state.GenerateKey()

	configDir := h.SetupTestDir()
	central := state.CentralCfg{
		Routers: []state.RouterCfg{
			mpRouter("node1", node1Key.Pubkey(), pair.node1NylonIP, node1Endpoints...),
			mpRouter("node2", node2Key.Pubkey(), pair.node2NylonIP, node2Endpoints...),
		},
		Graph:     []string{"node1, node2"},
		Timestamp: time.Now().UnixNano(),
	}
	centralPath := h.WriteConfig(configDir, "central.yaml", central)
	node1Path := h.WriteConfig(configDir, "node1.yaml", mpLocal("node1", node1Key, node1Ports))
	node2Path := h.WriteConfig(configDir, "node2.yaml", mpLocal("node2", node2Key, node2Ports))

	h.StartNodes(
		NodeSpec{Name: "node1", IP: pair.node1IP, CentralConfigPath: centralPath, NodeConfigPath: node1Path},
		NodeSpec{Name: "node2", IP: pair.node2IP, CentralConfigPath: centralPath, NodeConfigPath: node2Path},
	)
	return pair
}

func mpRouter(id string, pub state.NyPublicKey, nylonIP string, endpoints ...string) state.RouterCfg {
	cfg := SimpleRouter(id, pub, nylonIP, "")
	cfg.Endpoints = endpoints
	return cfg
}

func mpLocal(id string, key state.NyPrivateKey, ports state.PortSpec) state.LocalCfg {
	cfg := SimpleLocal(id, key)
	cfg.Port = ports
	return cfg
}

func mpAddr(ip string, port uint16) string {
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

// mpLink is one endpoint the status of a node must report with the given
// liveness.
type mpLink struct {
	peer      string
	address   string
	localPort uint32
	active    bool
}

// mpWaitForLinks waits until the status predicate holds for every link and
// returns the status it settled on.
func mpWaitForLinks(t *testing.T, h *Harness, node string, links []mpLink) *protocol.StatusResponse {
	t.Helper()

	h.WaitForStatus(t, node, func(status *protocol.StatusResponse) bool {
		for _, link := range links {
			active, found := mpEndpointActive(status, link.peer, link.address, link.localPort)
			if !found || active != link.active {
				return false
			}
		}
		return true
	})
	status := mpMustStatus(t, h, node)
	t.Logf("status of %s: %s", node, mpEndpointSummary(status))
	return status
}

func mpEndpointActive(status *protocol.StatusResponse, peer, address string, localPort uint32) (active bool, found bool) {
	for _, neigh := range status.GetNeighbours() {
		if neigh.GetPeerId() != peer {
			continue
		}
		for _, ep := range neigh.GetEndpoints() {
			if ep.GetAddress() == address && ep.GetLocalPort() == localPort {
				return ep.GetActive(), true
			}
		}
	}
	return false, false
}

func mpMustStatus(t *testing.T, h *Harness, node string) *protocol.StatusResponse {
	t.Helper()

	status, err := h.ReadStatus(node)
	if err != nil {
		h.PrintLogs(node)
		t.Fatalf("failed to read status of %s: %v", node, err)
	}
	return status
}

func mpEndpointSummary(status *protocol.StatusResponse) string {
	var b strings.Builder
	for _, neigh := range status.GetNeighbours() {
		for _, ep := range neigh.GetEndpoints() {
			fmt.Fprintf(&b, "%s %s local=%d active=%t metric=%d; ",
				neigh.GetPeerId(), ep.GetAddress(), ep.GetLocalPort(), ep.GetActive(), ep.GetMetric())
		}
	}
	if b.Len() == 0 {
		return "<no endpoints>"
	}
	return strings.TrimSuffix(b.String(), "; ")
}

// mpDropPrimaryPair blackholes the 57175 <-> 57175 4-tuple in both directions
// and returns the instant the second rule landed. Both rules are required:
// OUTPUT removes node2's own sends from the pair, INPUT removes node1's sends
// toward node2's primary port.
func mpDropPrimaryPair(t *testing.T, h *Harness, node, peerIP string) time.Time {
	t.Helper()

	rules := [][]string{
		{"iptables", "-I", "OUTPUT", "1", "-p", "udp", "--sport", strconv.Itoa(int(mpPrimaryPort)), "-d", peerIP, "-j", "DROP"},
		{"iptables", "-I", "INPUT", "1", "-p", "udp", "--dport", strconv.Itoa(int(mpPrimaryPort)), "-s", peerIP, "-j", "DROP"},
	}
	for _, rule := range rules {
		if stdout, stderr, err := h.Exec(node, rule); err != nil {
			h.PrintLogs(node)
			t.Fatalf("failed to install %v on %s: %v\nStdout: %s\nStderr: %s", rule, node, err, stdout, stderr)
		}
	}
	return time.Now()
}

// mpPingReplyTimes parses the reply receive timestamps of iputils ping -D
// output. The timestamps share the host clock with the test process.
func mpPingReplyTimes(t *testing.T, node, stdout string) []time.Time {
	t.Helper()

	var times []time.Time
	for _, line := range strings.Split(stdout, "\n") {
		if !strings.HasPrefix(line, "[") || !strings.Contains(line, "bytes from") {
			continue
		}
		end := strings.IndexByte(line, ']')
		if end < 0 {
			continue
		}
		sec, err := strconv.ParseFloat(line[1:end], 64)
		if err != nil {
			t.Logf("unparseable ping timestamp on %s: %q (%v)", node, line, err)
			continue
		}
		times = append(times, time.Unix(0, int64(sec*float64(time.Second))))
	}
	if len(times) == 0 {
		t.Fatalf("ping on %s reported no replies; stdout:\n%s", node, stdout)
	}
	return times
}

// mpDumpDiagnostics prints the state needed to explain a failed scenario.
func mpDumpDiagnostics(t *testing.T, h *Harness, nodes ...string) {
	t.Helper()

	for _, node := range nodes {
		if stdout, stderr, err := h.Exec(node, []string{"iptables", "-S"}); err != nil {
			t.Logf("iptables -S on %s failed: %v\nStdout: %s\nStderr: %s", node, err, stdout, stderr)
		} else {
			t.Logf("iptables -S on %s:\n%s", node, stdout)
		}
		if stdout, stderr, err := h.Exec(node, []string{"iptables", "-L", "-v", "-n"}); err != nil {
			t.Logf("iptables -L -v -n on %s failed: %v\nStdout: %s\nStderr: %s", node, err, stdout, stderr)
		} else {
			t.Logf("iptables -L -v -n on %s:\n%s", node, stdout)
		}
		if status, err := h.ReadStatus(node); err != nil {
			t.Logf("status of %s failed: %v", node, err)
		} else {
			t.Logf("status of %s: %s", node, mpEndpointSummary(status))
		}
		h.PrintLogs(node)
	}
}

// TestMultiPortAnswersOnEveryPort listens on a primary port and a three-port
// range on node2, lists both endpoint entries on node1, and verifies that all
// four links answer.
func TestMultiPortAnswersOnEveryPort(t *testing.T) {
	t.Parallel()

	h := NewHarness(t)
	node1IP := GetIP(h.Subnet, 10)
	node2IP := GetIP(h.Subnet, 11)
	node2Ports := state.PortSpec{mpPrimaryPort, 45300, 45301, 45302}

	pair := mpStartPair(t, h,
		state.PortSpec{mpPrimaryPort},
		node2Ports,
		[]string{mpAddr(node1IP, mpPrimaryPort)},
		[]string{mpAddr(node2IP, mpPrimaryPort), net.JoinHostPort(node2IP, "45300-45302")},
	)
	defer func() {
		if t.Failed() {
			mpDumpDiagnostics(t, h, "node1", "node2")
		}
	}()

	links := make([]mpLink, 0, len(node2Ports))
	for _, port := range node2Ports {
		links = append(links, mpLink{
			peer:      "node2",
			address:   mpAddr(node2IP, port),
			localPort: uint32(mpPrimaryPort),
			active:    true,
		})
	}
	mpWaitForLinks(t, h, "node1", links)

	node2Links := make([]mpLink, 0, len(node2Ports))
	for _, port := range node2Ports {
		node2Links = append(node2Links, mpLink{
			peer:      "node1",
			address:   mpAddr(node1IP, mpPrimaryPort),
			localPort: uint32(port),
			active:    true,
		})
	}
	mpWaitForLinks(t, h, "node2", node2Links)

	node2Status := mpMustStatus(t, h, "node2")
	wantPorts := []uint32{uint32(mpPrimaryPort), 45300, 45301, 45302}
	if got := node2Status.GetNode().GetListenPorts(); !slices.Equal(got, wantPorts) {
		t.Fatalf("node2 reports listen ports %v, want %v", got, wantPorts)
	}

	waitForNylonPing(t, h, "node1", pair.node2NylonIP)
	stdout, stderr, err := h.Exec("node1", []string{"ping", "-n", "-c", "3", pair.node2NylonIP})
	if err != nil {
		t.Fatalf("ping from node1 to node2 failed: %v\nStdout: %s\nStderr: %s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "3 received") {
		t.Fatalf("ping from node1 to node2 lost packets:\n%s", stdout)
	}
	t.Logf("ping across all four ports:\n%s", stdout)
}

// TestMultiPortMovesOffBlockedPair blackholes the primary 4-tuple after both
// pairs are alive and bounds the ping loss until traffic returns on the
// secondary pair.
func TestMultiPortMovesOffBlockedPair(t *testing.T) {
	t.Parallel()

	h := NewHarness(t)
	pair := mpStartPairWithSecondary(t, h)
	defer func() {
		if t.Failed() {
			mpDumpDiagnostics(t, h, "node1", "node2")
		}
	}()

	waitForNylonPing(t, h, "node1", pair.node2NylonIP)

	ping := h.ExecBackground("node1", []string{"ping", "-n", "-D", "-i", "0.25", "-c", "60", pair.node2NylonIP})
	time.Sleep(2 * time.Second)
	blockedAt := mpDropPrimaryPair(t, h, "node2", pair.node1IP)

	stdout, stderr, err := ping.Wait()
	t.Logf("ping across the block (err=%v):\n%s%s", err, stdout, stderr)

	replies := mpPingReplyTimes(t, "node1", stdout)
	var lastBefore time.Time
	afterReplies := make([]time.Time, 0, len(replies))
	for _, ts := range replies {
		if ts.Before(blockedAt) {
			lastBefore = ts
			continue
		}
		afterReplies = append(afterReplies, ts)
	}
	if lastBefore.IsZero() {
		t.Fatalf("no ping reply before the rules went in, so the loss window cannot be measured:\n%s", stdout)
	}
	if len(afterReplies) == 0 {
		t.Fatalf("traffic never returned after the primary pair was blocked:\n%s", stdout)
	}

	tun := state.DefaultRouterTunables()
	bound := tun.LinkDeadThreshold + tun.ProbeDelay + mpMoveSlack
	loss := afterReplies[0].Sub(blockedAt)
	for i := 1; i < len(afterReplies); i++ {
		if gap := afterReplies[i].Sub(afterReplies[i-1]); gap > loss {
			loss = gap
		}
	}
	t.Logf("last reply before the block: %s; first reply after: %s; longest loss %.3fs (bound %.3fs)",
		lastBefore.Format(time.RFC3339Nano), afterReplies[0].Format(time.RFC3339Nano), loss.Seconds(), bound.Seconds())
	if loss > bound {
		t.Fatalf("traffic was lost for %s after the primary pair was blocked, longer than the bound %s (LinkDeadThreshold %s + ProbeDelay %s + %s)",
			loss, bound, tun.LinkDeadThreshold, tun.ProbeDelay, mpMoveSlack)
	}

	node1Blocked := mpLink{peer: "node2", address: mpAddr(pair.node2IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: false}
	node1Secondary := mpLink{peer: "node2", address: mpAddr(pair.node2IP, mpSecondaryPort), localPort: uint32(mpPrimaryPort), active: true}
	mpWaitForLinks(t, h, "node1", []mpLink{node1Blocked, node1Secondary})

	node2Blocked := mpLink{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: false}
	node2Secondary := mpLink{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpSecondaryPort), active: true}
	mpWaitForLinks(t, h, "node2", []mpLink{node2Blocked, node2Secondary})

	waitForNylonPing(t, h, "node1", pair.node2NylonIP)
	t.Logf("traffic flows on the secondary pair while the primary pair stays inactive")
}

// TestMultiPortSecondarySocketThroughput pushes bulk TCP over the secondary
// socket after the primary pair is blocked and proves the outer datagrams leave
// node2 through that socket.
func TestMultiPortSecondarySocketThroughput(t *testing.T) {
	t.Parallel()

	h := NewHarness(t)
	pair := mpStartPairWithSecondary(t, h)
	defer func() {
		if t.Failed() {
			mpDumpDiagnostics(t, h, "node1", "node2")
		}
	}()

	waitForNylonPing(t, h, "node1", pair.node2NylonIP)
	mpDropPrimaryPair(t, h, "node2", pair.node1IP)

	mpWaitForLinks(t, h, "node1", []mpLink{
		{peer: "node2", address: mpAddr(pair.node2IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: false},
		{peer: "node2", address: mpAddr(pair.node2IP, mpSecondaryPort), localPort: uint32(mpPrimaryPort), active: true},
	})
	mpWaitForLinks(t, h, "node2", []mpLink{
		{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: false},
		{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpSecondaryPort), active: true},
	})
	waitForNylonPing(t, h, "node1", pair.node2NylonIP)

	capture := h.ExecBackground("node1", []string{"timeout", "20", "tcpdump", "-nn", "-i", "any", "-c", "20", "udp and greater 600"})
	time.Sleep(time.Second)
	res := runIperf3(t, h, "node1", "node2", pair.node1NylonIP, 4, 8)
	captured, captureStderr, captureErr := capture.Wait()
	t.Logf("tcpdump on node1 (err=%v):\n%s%s", captureErr, captured, captureStderr)

	want := fmt.Sprintf("%s.%d > %s.%d", pair.node2IP, mpSecondaryPort, pair.node1IP, mpPrimaryPort)
	if !strings.Contains(captured, want) {
		t.Fatalf("no UDP frame matching %q arrived on node1 during the run; tcpdump output:\n%s%s", want, captured, captureStderr)
	}
	if got := res.End.SumReceived.BitsPerSecond; got < minMeasuredBitsPerSecond {
		t.Fatalf("secondary socket carried %.0f bits/s, below the floor %.0f bits/s (sent %.0f bits/s)",
			got, minMeasuredBitsPerSecond, res.End.SumSent.BitsPerSecond)
	}
	t.Logf("secondary socket carried %.0f bits/s with outer source port %d", res.End.SumReceived.BitsPerSecond, mpSecondaryPort)
}

// mpStartPairWithSecondary converges a node2 with one secondary listen port and
// both pairs active, which every blocked-pair scenario starts from.
func mpStartPairWithSecondary(t *testing.T, h *Harness) mpPair {
	t.Helper()

	node1IP := GetIP(h.Subnet, 10)
	node2IP := GetIP(h.Subnet, 11)
	pair := mpStartPair(t, h,
		state.PortSpec{mpPrimaryPort},
		state.PortSpec{mpPrimaryPort, mpSecondaryPort},
		[]string{mpAddr(node1IP, mpPrimaryPort)},
		[]string{mpAddr(node2IP, mpPrimaryPort), mpAddr(node2IP, mpSecondaryPort)},
	)

	mpWaitForLinks(t, h, "node1", []mpLink{
		{peer: "node2", address: mpAddr(pair.node2IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: true},
		{peer: "node2", address: mpAddr(pair.node2IP, mpSecondaryPort), localPort: uint32(mpPrimaryPort), active: true},
	})
	mpWaitForLinks(t, h, "node2", []mpLink{
		{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpPrimaryPort), active: true},
		{peer: "node1", address: mpAddr(pair.node1IP, mpPrimaryPort), localPort: uint32(mpSecondaryPort), active: true},
	})
	return pair
}
