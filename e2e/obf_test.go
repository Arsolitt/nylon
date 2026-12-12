//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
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

	// The device logs this only after the device-level obf block passed
	// validation; two nodes that both fall back to vanilla would still ping.
	for _, node := range []string{"node1", "node2"} {
		h.WaitForMatch(node, "UAPI: Updating header protection key")
	}

	// With a two-node graph each node announces its own /32, so each peer
	// installs the other's nylon address as a route.
	t.Log("Waiting for convergence...")
	h.WaitForMatch("node1", `installing new route.*prefix=10\.0\.0\.2`)
	h.WaitForMatch("node2", `installing new route.*prefix=10\.0\.0\.1`)

	obfPing(t, h, "node1", node2NylonIP)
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
