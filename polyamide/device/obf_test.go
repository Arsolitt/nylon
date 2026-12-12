package device

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

// obfTestProfile returns device-level UAPI lines with non-trivial S/H values
// whose padded handshake sizes are pairwise distinct (S+148, S+92, S+64,
// S+32) and whose H ranges sit far outside the vanilla WG type-id window.
func obfTestProfile() []string {
	return []string{
		"jc", "2",
		"jmin", "50",
		"jmax", "90",
		"s1", "30",
		"s2", "25",
		"s3", "15",
		"s4", "10",
		"h1", "100-200",
		"h2", "300-400",
		"h3", "500-600",
		"h4", "700-800",
	}
}

func TestUAPISetGetObfKnobs(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	if err := dev.IpcSet(uapiCfg(obfTestProfile()...)); err != nil {
		t.Fatalf("failed to set obf knobs: %v", err)
	}
	if err := dev.IpcSet(uapiCfg("i1", "<r 12>")); err != nil {
		t.Fatalf("failed to set i1: %v", err)
	}

	var buf bytes.Buffer
	if err := dev.IpcGetOperation(&buf); err != nil {
		t.Fatalf("get operation failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"jc=2\n", "jmin=50\n", "jmax=90\n",
		"s1=30\n", "s2=25\n", "s3=15\n", "s4=10\n",
		"h1=100-200\n", "h2=300-400\n", "h3=500-600\n", "h4=700-800\n",
		"i1=<r 12>\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("UAPI get output missing %q; got:\n%s", want, out)
		}
	}
}

func TestUAPISetOverlappingHeadersRejected(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	err := dev.IpcSet(uapiCfg(
		"h1", "100-300",
		"h2", "200-400",
	))
	if err == nil {
		t.Fatal("expected overlapping H ranges to be rejected")
	}
	if !strings.Contains(err.Error(), "overlap") {
		t.Fatalf("expected overlap error, got: %v", err)
	}
}

func ipcGet(t *testing.T, dev *Device) string {
	t.Helper()
	var buf bytes.Buffer
	if err := dev.IpcGetOperation(&buf); err != nil {
		t.Fatalf("get operation failed: %v", err)
	}
	return buf.String()
}

// TestUAPISetGet3xKnobs asserts the four AWG 3.1 wire-format knobs survive a
// set/get round trip and clear back to the 2.0 wire format.
func TestUAPISetGet3xKnobs(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	key := strings.Repeat("ab", 32)
	if err := dev.IpcSet(uapiCfg(
		"s1", "12", "s2", "12", "s3", "12", "s4", "12",
		"header_protection_key", key,
		"content_padding_addition", "2-8",
		"random_trailers", "true",
		"disable_cookies", "true",
	)); err != nil {
		t.Fatalf("failed to set 3.x knobs: %v", err)
	}

	out := ipcGet(t, dev)
	for _, want := range []string{
		"header_protection_key=" + key + "\n",
		"content_padding_addition=2-8\n",
		"random_trailers=1\n",
		"disable_cookies=1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("UAPI get output missing %q; got:\n%s", want, out)
		}
	}

	if err := dev.IpcSet(uapiCfg("content_padding_addition", "3")); err != nil {
		t.Fatalf("failed to set single-value content padding: %v", err)
	}
	if out := ipcGet(t, dev); !strings.Contains(out, "content_padding_addition=3\n") {
		t.Errorf("single-value content padding not reported as such; got:\n%s", out)
	}

	if err := dev.IpcSet(uapiCfg(
		"header_protection_key", strings.Repeat("0", 64),
		"content_padding_addition", "0-0",
		"random_trailers", "false",
		"disable_cookies", "false",
	)); err != nil {
		t.Fatalf("failed to clear 3.x knobs: %v", err)
	}

	out = ipcGet(t, dev)
	for _, gone := range []string{"header_protection_key", "content_padding_addition"} {
		if strings.Contains(out, gone) {
			t.Errorf("UAPI get still reports cleared knob %q; got:\n%s", gone, out)
		}
	}
	for _, want := range []string{"random_trailers=0\n", "disable_cookies=0\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("UAPI get output missing %q after clearing; got:\n%s", want, out)
		}
	}
}

// TestUAPISetHeaderProtectionKeyNeedsSFloor asserts a header protection key is
// rejected while any S value is below the ChaCha20 nonce offset, because the
// key is applied to each message's leading nonce-size padding.
func TestUAPISetHeaderProtectionKeyNeedsSFloor(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	key := strings.Repeat("ab", 32)
	if err := dev.IpcSet(uapiCfg(
		"s1", "12", "s2", "12", "s3", "12", "s4", "12",
		"header_protection_key", key,
	)); err != nil {
		t.Fatalf("failed to set header protection key at the S floor: %v", err)
	}

	err := dev.IpcSet(uapiCfg("s1", "11", "header_protection_key", key))
	if err == nil {
		t.Fatal("expected S1 below the header cipher nonce size to be rejected")
	}
	if !strings.Contains(err.Error(), "at least 12") {
		t.Fatalf("expected the nonce-size floor error, got: %v", err)
	}

	out := ipcGet(t, dev)
	for _, want := range []string{"s1=12\n", "header_protection_key=" + key + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("rejected set changed device state, missing %q; got:\n%s", want, out)
		}
	}
}

// TestUAPISetRejects3xTimerKnobs asserts the five AWG 3.x timer ranges stay
// rejected: timers are per-node state, not wire format, and polyamide excludes
// the timings plumbing (design §2.3).
func TestUAPISetRejects3xTimerKnobs(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	for _, knob := range []string{
		"rekey_after_time",
		"rekey_timeout",
		"reject_after_time",
		"keepalive_timeout",
		"max_handshake_attempts",
	} {
		err := dev.IpcSet(uapiCfg(knob, "120"))
		if err == nil {
			t.Errorf("timer knob %q was accepted; expected rejection", knob)
		} else if !strings.Contains(err.Error(), "timer knob") {
			t.Errorf("timer knob %q rejected with unclear error: %v", knob, err)
		}
	}
}

// TestUAPISetJunkRangeRejected asserts the junk range is validated as a pair,
// so a set cannot leave jmin above jmax.
func TestUAPISetJunkRangeRejected(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	if err := dev.IpcSet(uapiCfg("jmin", "90", "jmax", "50")); err == nil {
		t.Fatal("expected jmin above jmax to be rejected")
	}
}

// TestPairObfHandshake runs a full ping exchange with identical non-trivial
// S/H on both endpoints.
func TestPairObfHandshake(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true)
	profile := uapiCfg(obfTestProfile()...)
	for i := range pair {
		if err := pair[i].dev.IpcSet(profile); err != nil {
			t.Fatalf("failed to set obf profile on device %d: %v", i, err)
		}
		// The TUN reader computes its read offset per iteration and may be
		// blocked inside Read on the pre-profile offset. Push one sacrificial
		// packet (unrouted destination, dropped by traffic control) so the
		// reader completes an iteration AFTER the profile landed; the next
		// packet is then read with the obfuscated layout. Channel FIFO makes
		// this deterministic.
		pair[i].tun.Outbound <- tuntest.Ping(pair[i].ip, netip.MustParseAddr("9.9.9.9"))
	}
	t.Run("ping 1.0.0.1", func(t *testing.T) {
		pair.Send(t, Ping, nil)
	})
	t.Run("ping 1.0.0.2", func(t *testing.T) {
		pair.Send(t, Pong, nil)
	})
}

// TestPairObfHeaderMismatch asserts mismatched H ranges classify the peer's
// handshakes as unknown type and drop them (design §2.4).
func TestPairObfHeaderMismatch(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true)
	if err := pair[0].dev.IpcSet(uapiCfg(
		"h1", "100-200", "h2", "300-400", "h3", "500-600", "h4", "700-800",
	)); err != nil {
		t.Fatalf("failed to set H on device 0: %v", err)
	}
	if err := pair[1].dev.IpcSet(uapiCfg(
		"h1", "1000-1100", "h2", "1200-1300", "h3", "1400-1500", "h4", "1600-1700",
	)); err != nil {
		t.Fatalf("failed to set H on device 1: %v", err)
	}

	p0, p1 := pair[0], pair[1]
	p1.tun.Outbound <- tuntest.Ping(p1.ip, p0.ip)

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case msgRecv := <-p0.tun.Inbound:
		t.Fatalf("packet transited despite mismatched H ranges: %v", msgRecv)
	case <-timer.C:
		// expected: classification drop
	}
}

// TestObfChainRejectsNegativeLengths checks that every length-taking builder
// refuses negative values; negatives otherwise reach make() with a negative
// size during handshake setup.
func TestObfChainRejectsNegativeLengths(t *testing.T) {
	for _, spec := range []string{"<r -8>", "<rc -8>", "<rd -8>", "<dz -1>"} {
		if chain, err := newObfChain(spec); err == nil {
			t.Errorf("newObfChain(%q) = %+v, want error", spec, chain)
		}
	}
	for _, spec := range []string{"<r 0>", "<rc 1>", "<rd 2>", "<dz 4>"} {
		if _, err := newObfChain(spec); err != nil {
			t.Errorf("newObfChain(%q) failed: %v", spec, err)
		}
	}
}

// TestObfChainRejectsOversizedLengths checks the fixed-length budget: the
// chain is rendered into a single MaxMessageSize datagram, so a larger spec
// would allocate that many bytes on every handshake.
func TestObfChainRejectsOversizedLengths(t *testing.T) {
	for _, spec := range []string{
		"<r 2000000000>",
		"<r 40000><r 40000>",
		"<rc 70000>",
		// Two MaxInt components plus one byte wrap the int sum back to 1;
		// the per-component bound must reject this before Obfuscate slices.
		"<r 9223372036854775807><r 9223372036854775807><r 3>",
	} {
		if chain, err := newObfChain(spec); err == nil {
			t.Errorf("newObfChain(%q) = %+v, want error", spec, chain)
		}
	}
	if _, err := newObfChain(fmt.Sprintf("<r %d>", maxObfChainLen)); err != nil {
		t.Errorf("newObfChain at the length boundary failed: %v", err)
	}
}

// TestUAPISetRejectsOversizedObfLength drives the real UAPI setter: an
// oversized I-chain must fail to parse instead of reaching make().
func TestUAPISetRejectsOversizedObfLength(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	if err := dev.IpcSet(uapiCfg("i1", "<r 2000000000>")); err == nil {
		t.Fatal("IpcSet accepted an oversized I-chain")
	}
	if err := dev.IpcSet(uapiCfg("i1", "<r 8>")); err != nil {
		t.Fatalf("valid chain rejected after a failed one: %v", err)
	}
}
