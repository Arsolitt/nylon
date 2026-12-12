//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

// obfFixture mirrors the nylon-genesis output fragment so the committed
// fixtures (e2e/testdata/obf-profile*.yaml) round-trip into the obf fields
// of state.CentralCfg/state.NodeCfg.
type obfFixture struct {
	Obf     *state.ObfProfile `yaml:"obf"`
	Routers []struct {
		Id  string               `yaml:"id"`
		Obf *state.ObfPeerParams `yaml:"obf"`
	} `yaml:"routers"`
}

func (f obfFixture) peerObf(id string) *state.ObfPeerParams {
	for _, r := range f.Routers {
		if r.Id == id {
			return r.Obf
		}
	}
	return nil
}

// TestObfProfileConnectivity proves that two nylon nodes with a generated
// AWG 2.0 obfuscation profile (shared S/H/J + per-node sender-local I)
// establish a mesh and pass traffic over the obfuscated wire format.
func TestObfProfileConnectivity(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	obfProfileMesh(t, h, loadObfFixture(t, h.RootDir, "obf-profile.yaml"))
}

// TestObfProfileAWG31Connectivity proves the same mesh over a full AWG 3.1
// profile: header protection, content padding, random trailers and cookie
// suppression all active on the wire.
func TestObfProfileAWG31Connectivity(t *testing.T) {
	t.Parallel()
	h := NewHarness(t)
	fixture := loadObfFixture(t, h.RootDir, "obf-profile-awg31.yaml")
	requireAWG31Profile(t, fixture.Obf)
	obfProfileMesh(t, h, fixture)
}

func loadObfFixture(t *testing.T, rootDir, name string) obfFixture {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(rootDir, "e2e", "testdata", name))
	if err != nil {
		t.Fatalf("reading obf fixture %s: %v", name, err)
	}
	var fixture obfFixture
	if err := yaml.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parsing obf fixture %s: %v", name, err)
	}
	if fixture.Obf == nil {
		t.Fatalf("obf fixture %s carries no profile", name)
	}
	if err := fixture.Obf.Validate(); err != nil {
		t.Fatalf("obf fixture %s profile invalid: %v", name, err)
	}
	for _, id := range []string{"node1", "node2"} {
		if fixture.peerObf(id) == nil {
			t.Fatalf("obf fixture %s missing %s peer params", name, id)
		}
	}
	return fixture
}

func requireAWG31Profile(t *testing.T, profile *state.ObfProfile) {
	t.Helper()

	if profile.HeaderProtectionKey == "" {
		t.Fatal("awg 3.1 fixture missing header_protection_key")
	}
	if cp := profile.ContentPaddingAddition; cp.Min == 0 || cp.Max == 0 {
		t.Fatalf("awg 3.1 fixture missing content_padding_addition: %+v", cp)
	}
	if !profile.RandomTrailers {
		t.Fatal("awg 3.1 fixture missing random_trailers")
	}
	if !profile.DisableCookies {
		t.Fatal("awg 3.1 fixture missing disable_cookies")
	}
	if profile.S1 != profile.S2 || profile.S2 != profile.S3 || profile.S3 != profile.S4 {
		t.Fatalf("awg 3.1 fixture s1..s4 not uniform: %d/%d/%d/%d", profile.S1, profile.S2, profile.S3, profile.S4)
	}
	if profile.S1 < device.HeaderCipherNonceSize {
		t.Fatalf("awg 3.1 fixture s1 (%d) below header protection nonce size %d", profile.S1, device.HeaderCipherNonceSize)
	}
}

func obfProfileMesh(t *testing.T, h *Harness, fixture obfFixture) {
	t.Helper()

	node1Key := state.GenerateKey()
	node2Key := state.GenerateKey()

	// IPs in the docker network
	node1IP := GetIP(h.Subnet, 10)
	node2IP := GetIP(h.Subnet, 11)

	// Internal Nylon IPs
	node1NylonIP := "10.0.0.1"
	node2NylonIP := "10.0.0.2"

	configDir := h.SetupTestDir()

	// The shared mesh profile lives at CentralCfg level; each node's own
	// sender-local I-packet params sit on its router entry.
	router1 := SimpleRouter("node1", node1Key.Pubkey(), node1NylonIP, "")
	router1.Obf = fixture.peerObf("node1")
	router2 := SimpleRouter("node2", node2Key.Pubkey(), node2NylonIP, node2IP)
	router2.Obf = fixture.peerObf("node2")
	central := state.CentralCfg{
		Routers: []state.RouterCfg{
			router1,
			router2,
		},
		Graph: []string{
			"node1, node2",
		},
		Timestamp: time.Now().UnixNano(),
		Obf:       fixture.Obf,
	}

	centralPath := h.WriteConfig(configDir, "central.yaml", central)
	node1Path := h.WriteConfig(configDir, "node1.yaml", SimpleLocal("node1", node1Key))
	node2Path := h.WriteConfig(configDir, "node2.yaml", SimpleLocal("node2", node2Key))

	h.StartNodes(
		NodeSpec{Name: "node1", IP: node1IP, CentralConfigPath: centralPath, NodeConfigPath: node1Path},
		NodeSpec{Name: "node2", IP: node2IP, CentralConfigPath: centralPath, NodeConfigPath: node2Path},
	)

	// With a two-node graph each node announces its own /32, so each peer
	// installs the other's nylon address as a route.
	t.Log("Waiting for convergence...")
	h.WaitForMatch("node1", `installing new route.*prefix=10\.0\.0\.2`)
	h.WaitForMatch("node2", `installing new route.*prefix=10\.0\.0\.1`)

	obfPing(t, h, "node1", node2NylonIP)
	obfCheckFullSize(t, h, fixture, node2NylonIP)
}

func obfPing(t *testing.T, h *Harness, from, target string) {
	t.Helper()

	t.Logf("Pinging %s from %s...", target, from)
	stdout, err := execPing(h, from, target)
	if err != nil {
		// A packet sealed with the pre-profile layout is misclassified and
		// dropped by the peer, then retransmitted — benign startup window
		// (design §2.4). Retry the ping once before declaring failure.
		t.Logf("First ping attempt failed (startup retransmit window?): %v", err)
		h.PrintLogs("node1")
		h.PrintLogs("node2")
		stdout, err = execPing(h, from, target)
		if err != nil {
			h.PrintLogs("node1")
			h.PrintLogs("node2")
			t.Fatalf("Ping failed after retry: %v", err)
		}
	}
	t.Logf("Ping output:\n%s", stdout)
}

func execPing(h *Harness, from, target string) (string, error) {
	stdout, stderr, err := h.Exec(from, []string{"ping", "-c", "3", target})
	if err != nil {
		return stdout, fmt.Errorf("ping from %s to %s: %w (stderr: %s)", from, target, err, stderr)
	}
	return stdout, nil
}

// fullSizePingPayload fills the default 1420-byte TUN MTU: 1392 payload bytes
// plus the 8-byte ICMP and 20-byte IPv4 headers of the inner packet.
const fullSizePingPayload = 1392

// fragmentationCheckMTU is the smallest underlay on which the fragmentation
// check is meaningful: below it the whole datapath is narrower than the
// 1500-byte Ethernet MTU these profiles are sized for.
const fragmentationCheckMTU = 1500

// obfCheckFullSize pushes one full-size packet through the mesh and fails when
// the underlay IP stack had to fragment it. The Docker bridge reassembles such
// fragments at the peer, so without this check a profile whose full-size packets
// exceed the underlay MTU would look healthy here and lose traffic on a real mesh.
func obfCheckFullSize(t *testing.T, h *Harness, fixture obfFixture, target string) {
	t.Helper()

	mtu, err := underlayMTU(h, "node1")
	if err != nil {
		t.Fatalf("%v", err)
	}
	if mtu < fragmentationCheckMTU {
		t.Logf("Skipping the full-size fragmentation check: it needs a %d-byte underlay, node1 has MTU %d", fragmentationCheckMTU, mtu)
		return
	}

	cmd := []string{"ping", "-M", "do", "-s", strconv.Itoa(fullSizePingPayload), "-c", "3", target}
	const attempts = 2
	for attempt := 1; attempt <= attempts; attempt++ {
		// The counters are read around each attempt so the fragments of a failed
		// attempt are not attributed to the retry that succeeds.
		before, err := ipFragCreates(h, "node1")
		if err != nil {
			t.Fatalf("%v", err)
		}
		stdout, stderr, pingErr := h.Exec("node1", cmd)
		after, err := ipFragCreates(h, "node1")
		if err != nil {
			t.Fatalf("%v", err)
		}

		if pingErr != nil || !strings.Contains(stdout, ", 0% packet loss") {
			h.PrintLogs("node1")
			h.PrintLogs("node2")
			if attempt == attempts {
				t.Fatalf("full-size ping from node1 to %s failed: %v\nstdout:\n%s\nstderr:\n%s", target, pingErr, stdout, stderr)
			}
			t.Logf("Full-size ping attempt %d failed (startup retransmit window?): %v\n%s", attempt, pingErr, stdout)
			continue
		}
		if after != before {
			h.PrintLogs("node1")
			h.PrintLogs("node2")
			t.Fatalf("s4=%d: a full-size packet is fragmented on the %d-byte underlay (Ip FragCreates %d -> %d), so this profile's full-size packets exceed the underlay MTU and a real mesh drops them",
				fixture.Obf.S4, mtu, before, after)
		}
		t.Logf("Full-size ping output (Ip FragCreates %d -> %d):\n%s", before, after, stdout)
		return
	}
}

// underlayMTU reads the MTU of the container interface that carries the
// obfuscated datagrams onto the Docker bridge.
func underlayMTU(h *Harness, node string) (int, error) {
	stdout, stderr, err := h.Exec(node, []string{"cat", "/sys/class/net/eth0/mtu"})
	if err != nil {
		return 0, fmt.Errorf("reading eth0 mtu on %s: %w (stdout=%q stderr=%q)", node, err, stdout, stderr)
	}
	mtu, err := strconv.Atoi(strings.TrimSpace(stdout))
	if err != nil {
		return 0, fmt.Errorf("parsing eth0 mtu on %s: %w (stdout=%q)", node, err, stdout)
	}
	return mtu, nil
}

// ipFragCreates reads the Ip: FragCreates counter, the number of IP fragments
// the namespace created, from /proc/net/snmp.
func ipFragCreates(h *Harness, node string) (int, error) {
	stdout, stderr, err := h.Exec(node, []string{"cat", "/proc/net/snmp"})
	if err != nil {
		return 0, fmt.Errorf("reading /proc/net/snmp on %s: %w (stdout=%q stderr=%q)", node, err, stdout, stderr)
	}
	lines := strings.Split(stdout, "\n")
	for i := 0; i+1 < len(lines); i++ {
		names, ok := strings.CutPrefix(lines[i], "Ip:")
		if !ok {
			continue
		}
		fields := strings.Fields(names)
		if len(fields) == 0 || fields[0] != "Forwarding" || !strings.HasPrefix(lines[i+1], "Ip:") {
			continue
		}
		values := strings.Fields(strings.TrimPrefix(lines[i+1], "Ip:"))
		for j, name := range fields {
			if name != "FragCreates" {
				continue
			}
			if j >= len(values) {
				break
			}
			v, err := strconv.Atoi(values[j])
			if err != nil {
				return 0, fmt.Errorf("parsing Ip FragCreates on %s: %w (value=%q)", node, err, values[j])
			}
			return v, nil
		}
		break
	}
	return 0, fmt.Errorf("no Ip FragCreates counter in /proc/net/snmp on %s", node)
}
