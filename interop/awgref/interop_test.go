//go:build awg_ref_interop

// Package awgref proves wire-format compatibility between nylon's ported AWG
// stack (polyamide/device, ported from amneziawg-go commit 1b86b2a and
// re-synced to v3.1.20261116) and the upstream reference implementation
// github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116.
//
// How to run:
//
//	go test -tags awg_ref_interop ./interop/awgref/ -v -count=1
//
// Both legs are fully in-process: a nylon device and a reference device, each
// backed by its own tuntest.ChannelTUN and a real UDP socket on 127.0.0.1, are
// configured through their respective UAPI IpcSet implementations with
// identical device-level obfuscation knobs — the same lines core.initWireGuard
// synthesizes from a CentralCfg obf profile, which must precede the first
// public_key line in both parsers. The legs run sequentially on distinct ports:
//
//   - AWG 2.0 (nylon 127.0.0.1:57310, reference 127.0.0.1:57311): jc/jmin/jmax,
//     unequal s1-s4 and h1-h4 ranges.
//   - AWG 3.1 (nylon 127.0.0.1:57312, reference 127.0.0.1:57313): uniform
//     s1-s4 at 16, a non-zero 64-hex header_protection_key,
//     content_padding_addition=2-8, random_trailers and disable_cookies.
//
// Only nylon initiates, and only after both devices are configured: no peer
// enables a persistent keepalive, so no handshake starts on its own. This rules
// out the symmetric-initiation race, where each side overwrites its initiator
// state with the other's initiation and both handshake responses are rejected.
//
// What it proves: with obfuscation active on both ends, the two independent
// implementations complete a Noise handshake and exchange byte-identical IPv4
// packets in both directions, the 3.1 leg across several packet sizes. That exercises — and
// pins — the 2.0 wire format across implementations (obfuscated message-type
// selection from the h1-h4 ranges, S-padding and its removal, junk-packet
// tolerance) and the 3.1 additions (header protection, content padding
// addition, random trailers), as specified in docs/design.md §2.4.
//
// Retargeting: bump the amneziawg-go version in go.mod (and re-audit
// docs/design.md §2.3 verdicts for that tree), then update knobLines and
// knobLines31 with whatever device-level knobs that reference adds. The two
// devices of a leg are fed from the same profile string, so one edit retargets
// both sides.
package awgref

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"

	refconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	refdev "github.com/amnezia-vpn/amneziawg-go/v3/device"
	reftuntest "github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

const (
	nylonPort = 57310 // UDP port of the AWG 2.0 nylon device's bind
	refPort   = 57311 // UDP port of the AWG 2.0 reference device's bind

	nylonPort31 = 57312 // UDP port of the AWG 3.1 nylon device's bind
	refPort31   = 57313 // UDP port of the AWG 3.1 reference device's bind

	nylonIP = "10.0.0.1" // tunnel address of the nylon side
	refIP   = "10.0.0.2" // tunnel address of the reference side

	handshakeTimeout = 10 * time.Second
	dataTimeout      = 5 * time.Second

	// A fixed non-zero 32-byte header-protection key: the UAPI line carries
	// its 64-character hex form, and both parsers derive the same ChaCha20
	// header cipher from it.
	headerProtectionKeyHex = "000102030405060708090a0b0c0d0e0f" +
		"101112131415161718191a1b1c1d1e1f"
)

// knobLines are the device-level obfuscation UAPI lines shared by both
// implementations in the 2.0 leg. They match the fixed test profile of
// e2e/testdata/obf-profile.yaml and must appear before any public_key line:
// both IpcSet parsers switch from device configuration to peer configuration
// at the first public_key they encounter.
const knobLines = "jc=5\n" +
	"jmin=250\n" +
	"jmax=800\n" +
	"s1=32\n" +
	"s2=28\n" +
	"s3=20\n" +
	"s4=16\n" +
	"h1=100-5000000\n" +
	"h2=10000000-200000000\n" +
	"h3=400000000-800000000\n" +
	"h4=1000000000-2100000000\n"

// knobLines31 are the AWG 3.1 device-level knobs, also placed before the first
// public_key line. S1..S4 must be uniform (and at least the 12-byte ChaCha20
// nonce offset) for random trailers: unequal S makes packet-type detection
// ambiguous and drops a measurable fraction of bulk traffic, while uniform S
// puts the true type word at the same offset for every message class.
const knobLines31 = "s1=16\n" +
	"s2=16\n" +
	"s3=16\n" +
	"s4=16\n" +
	"h1=100-5000000\n" +
	"h2=10000000-200000000\n" +
	"h3=400000000-800000000\n" +
	"h4=1000000000-2100000000\n" +
	"header_protection_key=" + headerProtectionKeyHex + "\n" +
	"content_padding_addition=2-8\n" +
	"random_trailers=true\n" +
	"disable_cookies=true\n"

// ipcDevice is the UAPI surface both implementations expose.
type ipcDevice interface {
	IpcSet(string) error
	IpcGet() (string, error)
}

// interopLeg identifies one wire-format leg: its UAPI profile and the distinct
// UDP ports it binds, so legs can run sequentially in one test binary.
type interopLeg struct {
	name      string
	knobs     string
	nylonPort int
	refPort   int
}

// interopPair is a configured device pair; tests drive it and await the
// handshake themselves so the first probe doubles as the handshake trigger.
type interopPair struct {
	nylonTun  *tuntest.ChannelTUN
	refTun    *reftuntest.ChannelTUN
	nylonDev  *device.Device
	refDev    *refdev.Device
	nylonAddr netip.Addr
	refAddr   netip.Addr
}

type keyPair struct {
	priv [32]byte
	pub  [32]byte
}

// genKeyPair generates a curve25519 keypair the same way both stacks derive
// public keys internally: X25519 clamps the private scalar, so the hex we
// hand to either IpcSet parser yields the same static public key.
func genKeyPair(t *testing.T) keyPair {
	t.Helper()
	var kp keyPair
	if _, err := rand.Read(kp.priv[:]); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub, err := curve25519.X25519(kp.priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	copy(kp.pub[:], pub)
	return kp
}

// uapiCfg mirrors the helper in polyamide/device/device_test.go: alternating
// key/value strings joined into an IpcSet payload. It exists to keep editors
// and humans from inserting whitespace that IpcSet would silently misparse.
func uapiCfg(cfg ...string) string {
	if len(cfg)%2 != 0 {
		panic("odd number of args to uapiCfg")
	}
	var b strings.Builder
	for i, s := range cfg {
		b.WriteString(s)
		if i%2 == 0 {
			b.WriteByte('=')
		} else {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// waitForHandshake polls the device's UAPI get output until the peer reports
// a completed handshake (last_handshake_time_sec > 0).
func waitForHandshake(t *testing.T, d ipcDevice, name string) {
	t.Helper()
	deadline := time.Now().Add(handshakeTimeout)
	for {
		out, err := d.IpcGet()
		if err != nil {
			t.Fatalf("%s: IpcGet: %v", name, err)
		}
		for _, line := range strings.Split(out, "\n") {
			value, ok := strings.CutPrefix(line, "last_handshake_time_sec=")
			if !ok {
				continue
			}
			secs, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				t.Fatalf("%s: bad last_handshake_time_sec %q: %v", name, value, err)
			}
			if secs > 0 {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no handshake within %v", name, handshakeTimeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// expectPacket asserts that want arrives byte-identical on the channel within
// dataTimeout.
func expectPacket(t *testing.T, inbound <-chan []byte, want []byte, direction string) {
	t.Helper()
	timer := time.NewTimer(dataTimeout)
	defer timer.Stop()
	select {
	case got := <-inbound:
		if !bytes.Equal(want, got) {
			t.Fatalf("%s: packet corrupted on transit\nwant: %x\ngot:  %x", direction, want, got)
		}
	case <-timer.C:
		t.Fatalf("%s: packet did not transit within %v", direction, dataTimeout)
	}
}

// checksum is the internet checksum from RFC 1071, computed with the
// checksum field zeroed.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// icmpEcho builds an IPv4 ICMP echo request carrying size bytes of a
// deterministic payload, so probes differ in both length and content. The
// device does not validate checksums, but realistic packets keep the wire
// format comparison honest.
func icmpEcho(dst, src netip.Addr, size int) []byte {
	pkt := make([]byte, 20+8+size)
	ip, icmp := pkt[:20], pkt[20:]

	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(pkt)))
	ip[8] = 64
	ip[9] = 1
	copy(ip[12:], src.AsSlice())
	copy(ip[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))

	icmp[0] = 8
	for i := range icmp[8:] {
		icmp[8+i] = byte(i)
	}
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	return pkt
}

// setupInteropLeg configures and starts one nylon/reference device pair under
// the leg's profile. The test's first routed packet triggers the handshake via
// awaitHandshake.
func setupInteropLeg(t *testing.T, leg interopLeg) *interopPair {
	t.Helper()

	nylonAddr := netip.MustParseAddr(nylonIP)
	refAddr := netip.MustParseAddr(refIP)

	nylonKey := genKeyPair(t)
	refKey := genKeyPair(t)

	nylonLevel, refLevel := device.LogLevelError, refdev.LogLevelError
	if testing.Verbose() {
		nylonLevel, refLevel = device.LogLevelVerbose, refdev.LogLevelVerbose
	}

	nylonTun := tuntest.NewChannelTUN()
	nylonDev := device.NewDevice(nylonTun.TUN(), conn.NewDefaultBind(), device.NewLogger(nylonLevel, "nylon: "))
	refTun := reftuntest.NewChannelTUN()
	refDev := refdev.NewDevice(refTun.TUN(), refconn.NewDefaultBind(), refdev.NewLogger(refLevel, "awgref: "))
	t.Cleanup(nylonDev.Close)
	t.Cleanup(refDev.Close)

	// Neither peer carries a persistent_keepalive_interval. Setting one stages
	// a keepalive that immediately initiates a handshake, possibly before the
	// far side's IpcSet has applied its peer; two simultaneous initiations then
	// overwrite each other's initiator state, both responses fail their MAC
	// check, and the peers stay wedged on mismatched sessions. Instead nylon
	// initiates from the test's first routed packet, which is pushed only after
	// both configurations are applied, so the reference never initiates.
	nylonCfg := leg.knobs + uapiCfg(
		"private_key", hex.EncodeToString(nylonKey.priv[:]),
		"listen_port", strconv.Itoa(leg.nylonPort),
		"replace_peers", "true",
		"public_key", hex.EncodeToString(refKey.pub[:]),
		"replace_allowed_ips", "true",
		"allowed_ip", refAddr.String()+"/32",
		"endpoint", fmt.Sprintf("127.0.0.1:%d", leg.refPort),
	)
	refCfg := leg.knobs + uapiCfg(
		"private_key", hex.EncodeToString(refKey.priv[:]),
		"listen_port", strconv.Itoa(leg.refPort),
		"replace_peers", "true",
		"public_key", hex.EncodeToString(nylonKey.pub[:]),
		"replace_allowed_ips", "true",
		"allowed_ip", nylonAddr.String()+"/32",
		"endpoint", fmt.Sprintf("127.0.0.1:%d", leg.nylonPort),
	)

	if err := nylonDev.IpcSet(nylonCfg); err != nil {
		t.Fatalf("%s: failed to configure nylon device: %v", leg.name, err)
	}
	if err := refDev.IpcSet(refCfg); err != nil {
		t.Fatalf("%s: failed to configure reference device: %v", leg.name, err)
	}
	// The reference listens before nylon starts, so nylon's opening handshake
	// initiation reaches a live socket instead of being dropped.
	if err := refDev.Up(); err != nil {
		t.Fatalf("%s: failed to bring up reference device: %v", leg.name, err)
	}
	if err := nylonDev.Up(); err != nil {
		t.Fatalf("%s: failed to bring up nylon device: %v", leg.name, err)
	}

	// Both stacks start RoutineReadFromTUN inside NewDevice, before any
	// obfuscation profile is configured. The reader computes its read offset
	// (message header + S4 prefix) once per loop iteration and then blocks in
	// Read, so a reader parked before IpcSet would consume the first packet
	// with the vanilla (prefix-less) layout and emit an unclassifiable
	// near-vanilla transport message. Push one unrouted sacrificial packet
	// (destination outside every allowed_ip) into each side so the stale read
	// iteration completes and is dropped by the routing lookup; every
	// subsequent packet is then read with the obfuscated layout. Same trick as
	// polyamide/device/obf_test.go.
	unrouted := netip.MustParseAddr("9.9.9.9")
	nylonTun.Outbound <- tuntest.Ping(unrouted, nylonAddr)
	refTun.Outbound <- reftuntest.Ping(unrouted, refAddr)

	return &interopPair{
		nylonTun:  nylonTun,
		refTun:    refTun,
		nylonDev:  nylonDev,
		refDev:    refDev,
		nylonAddr: nylonAddr,
		refAddr:   refAddr,
	}
}

// awaitHandshake blocks until both devices report a completed handshake.
func (pair *interopPair) awaitHandshake(t *testing.T, leg string) {
	t.Helper()
	waitForHandshake(t, pair.nylonDev, leg+" nylon")
	waitForHandshake(t, pair.refDev, leg+" awgref")
	t.Logf("%s: handshake complete between nylon and amneziawg-go reference", leg)
}

// TestNylonAwgInteropWithReference runs a nylon device against the upstream
// amneziawg-go reference over real UDP sockets under the AWG 2.0 profile and
// asserts a full handshake plus bidirectional byte-identical data flow.
func TestNylonAwgInteropWithReference(t *testing.T) {
	pair := setupInteropLeg(t, interopLeg{
		name:      "awg2.0",
		knobs:     knobLines,
		nylonPort: nylonPort,
		refPort:   refPort,
	})

	// The first routed packet both triggers nylon's handshake initiation and,
	// once the session exists, transits as the first transport packet.
	ping := tuntest.Ping(pair.refAddr, pair.nylonAddr)
	pair.nylonTun.Outbound <- ping
	pair.awaitHandshake(t, "awg2.0")
	expectPacket(t, pair.refTun.Inbound, ping, "awg2.0 nylon->reference")

	pong := tuntest.Ping(pair.nylonAddr, pair.refAddr)
	pair.refTun.Outbound <- pong
	expectPacket(t, pair.nylonTun.Inbound, pong, "awg2.0 reference->nylon")
}

// TestNylonAwg31InteropWithReference runs the same bidirectional exchange
// under the AWG 3.1 profile: uniform S, header protection, content padding
// addition, random trailers and disabled cookies. Several packet sizes keep
// the padding and trailer paths exercised on real UDP datagrams in both
// directions; all sizes stay inside the default UDP window so every transport
// packet is eligible for content padding and a random trailer.
func TestNylonAwg31InteropWithReference(t *testing.T) {
	pair := setupInteropLeg(t, interopLeg{
		name:      "awg3.1",
		knobs:     knobLines31,
		nylonPort: nylonPort31,
		refPort:   refPort31,
	})

	probeSizes := []int{32, 200, 400}

	for i, size := range probeSizes {
		request := icmpEcho(pair.refAddr, pair.nylonAddr, size)
		pair.nylonTun.Outbound <- request
		if i == 0 {
			pair.awaitHandshake(t, "awg3.1")
		}
		expectPacket(t, pair.refTun.Inbound, request, fmt.Sprintf("awg3.1 nylon->reference %dB", size))
	}
	for _, size := range probeSizes {
		reply := icmpEcho(pair.nylonAddr, pair.refAddr, size)
		pair.refTun.Outbound <- reply
		expectPacket(t, pair.nylonTun.Inbound, reply, fmt.Sprintf("awg3.1 reference->nylon %dB", size))
	}
}
