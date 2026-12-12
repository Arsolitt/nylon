package core

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

// obf31ClearLines renders the four device lines an absent or 2.0 profile emits
// so that a previous 3.1 configuration is cleared on the same device.
func obf31ClearLines() string {
	return "header_protection_key=" + strings.Repeat("0", device.HeaderCipherKeySize*2) + "\n" +
		"content_padding_addition=0-0\n" +
		"random_trailers=false\ndisable_cookies=false\n"
}

func testObfProfile() *state.ObfProfile {
	return &state.ObfProfile{
		Jc:   2,
		Jmin: 50,
		Jmax: 90,
		S1:   30,
		S2:   25,
		S3:   15,
		S4:   10,
		H1:   state.ObfHeaderRange{Min: 100, Max: 200},
		H2:   state.ObfHeaderRange{Min: 300, Max: 400},
		H3:   state.ObfHeaderRange{Min: 500, Max: 600},
		H4:   state.ObfHeaderRange{Min: 700, Max: 800},
	}
}

func TestObfDeviceIPCNilProfileEmitsCompatDefaults(t *testing.T) {
	want := "jc=0\njmin=0\njmax=0\n" +
		"s1=0\ns2=0\ns3=0\ns4=0\n" +
		"h1=1-1\nh2=2-2\nh3=3-3\nh4=4-4\n" +
		obf31ClearLines() +
		"i1=\ni2=\ni3=\ni4=\ni5=\n"
	if got := obfDeviceIPC(nil, nil); got != want {
		t.Errorf("obfDeviceIPC(nil, nil) = %q, want %q", got, want)
	}
}

func TestObfDeviceIPCFullProfile(t *testing.T) {
	want := "jc=2\njmin=50\njmax=90\n" +
		"s1=30\ns2=25\ns3=15\ns4=10\n" +
		"h1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\n" +
		obf31ClearLines() +
		"i1=\ni2=\ni3=\ni4=\ni5=\n"
	if got := obfDeviceIPC(testObfProfile(), nil); got != want {
		t.Errorf("obfDeviceIPC(profile, nil) = %q, want %q", got, want)
	}
}

// TestObfDeviceIPCEmptyProfile pins the vanilla slot semantics for a non-nil
// profile with every header range unset: the device receives the vanilla
// message types and must accept the body. Two raw 0-0 ranges would instead be
// rejected as overlapping at startup.
func TestObfDeviceIPCEmptyProfile(t *testing.T) {
	want := "jc=0\njmin=0\njmax=0\n" +
		"s1=0\ns2=0\ns3=0\ns4=0\n" +
		"h1=1-1\nh2=2-2\nh3=3-3\nh4=4-4\n" +
		obf31ClearLines() +
		"i1=\ni2=\ni3=\ni4=\ni5=\n"
	got := obfDeviceIPC(&state.ObfProfile{}, nil)
	if got != want {
		t.Errorf("obfDeviceIPC(empty profile, nil) = %q, want %q", got, want)
	}

	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer dev.Close()
	if err := dev.IpcSet(got); err != nil {
		t.Fatalf("device rejected empty-profile obf IPC: %v", err)
	}
}

func TestObfDeviceIPCPartialProfilePinsVanillaSlots(t *testing.T) {
	profile := &state.ObfProfile{H1: state.ObfHeaderRange{Min: 100, Max: 200}}
	want := "jc=0\njmin=0\njmax=0\n" +
		"s1=0\ns2=0\ns3=0\ns4=0\n" +
		"h1=100-200\nh2=2-2\nh3=3-3\nh4=4-4\n" +
		obf31ClearLines() +
		"i1=\ni2=\ni3=\ni4=\ni5=\n"
	got := obfDeviceIPC(profile, nil)
	if got != want {
		t.Errorf("obfDeviceIPC(partial profile, nil) = %q, want %q", got, want)
	}

	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer dev.Close()
	if err := dev.IpcSet(got); err != nil {
		t.Fatalf("device rejected partial-profile obf IPC: %v", err)
	}
	ipc, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("read device state: %v", err)
	}
	// The device folds equal Min/Max ranges back to a single value on read.
	for _, want := range []string{"h1=100-200\n", "h2=2\n", "h3=3\n", "h4=4\n"} {
		if !strings.Contains(ipc, want) {
			t.Errorf("device state missing %q:\n%s", want, ipc)
		}
	}
}

func TestObfDeviceIPCLocalParams(t *testing.T) {
	local := &state.ObfPeerParams{
		Protocol: "quic",
		I1:       "16-28-100-4",
		I3:       "150-3-1",
	}

	t.Run("compat profile keeps h lines before i lines", func(t *testing.T) {
		want := "jc=0\njmin=0\njmax=0\n" +
			"s1=0\ns2=0\ns3=0\ns4=0\n" +
			"h1=1-1\nh2=2-2\nh3=3-3\nh4=4-4\n" +
			obf31ClearLines() +
			"i1=16-28-100-4\ni2=\ni3=150-3-1\ni4=\ni5=\n"
		if got := obfDeviceIPC(nil, local); got != want {
			t.Errorf("obfDeviceIPC(nil, local) = %q, want %q", got, want)
		}
	})

	t.Run("full profile keeps h lines before i lines", func(t *testing.T) {
		want := "jc=2\njmin=50\njmax=90\n" +
			"s1=30\ns2=25\ns3=15\ns4=10\n" +
			"h1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\n" +
			obf31ClearLines() +
			"i1=16-28-100-4\ni2=\ni3=150-3-1\ni4=\ni5=\n"
		if got := obfDeviceIPC(testObfProfile(), local); got != want {
			t.Errorf("obfDeviceIPC(profile, local) = %q, want %q", got, want)
		}
	})

	t.Run("empty specs emit explicit empty values", func(t *testing.T) {
		got := obfDeviceIPC(nil, local)
		for _, want := range []string{"i2=\n", "i4=\n", "i5=\n"} {
			if !strings.Contains(got, want) {
				t.Errorf("obfDeviceIPC missed %q line for an empty spec: %q", want, got)
			}
		}
	})

	t.Run("removing a spec clears its slot", func(t *testing.T) {
		got := obfDeviceIPC(nil, &state.ObfPeerParams{Protocol: "quic", I3: "150-3-1"})
		if strings.Contains(got, "i1=16-28-100-4") {
			t.Errorf("obfDeviceIPC kept the removed i1 spec: %q", got)
		}
		if !strings.Contains(got, "i1=\n") {
			t.Errorf("obfDeviceIPC did not emit an empty i1 slot: %q", got)
		}
	})

	t.Run("empty local params emit empty i lines", func(t *testing.T) {
		want := "jc=0\njmin=0\njmax=0\n" +
			"s1=0\ns2=0\ns3=0\ns4=0\n" +
			"h1=1-1\nh2=2-2\nh3=3-3\nh4=4-4\n" +
			obf31ClearLines() +
			"i1=\ni2=\ni3=\ni4=\ni5=\n"
		if got := obfDeviceIPC(nil, &state.ObfPeerParams{Protocol: "quic"}); got != want {
			t.Errorf("obfDeviceIPC(nil, empty local) = %q, want %q", got, want)
		}
	})
}

// TestObfDeviceIPCSanitizesSpecInjection pins the emitter-side guard: a spec
// containing a control byte must not terminate the line-based UAPI stream, and
// the remaining valid slots must still apply through the real device.
func TestObfDeviceIPCSanitizesSpecInjection(t *testing.T) {
	local := &state.ObfPeerParams{
		I1: "<r 8>\nprivate_key=" + strings.Repeat("11", 32),
		I2: "<r 8>\r\nlisten_port=9",
		I3: "привет",
		I4: "<r 8>",
	}
	ipc := obfDeviceIPC(nil, local)
	if strings.Contains(ipc, "private_key") || strings.Contains(ipc, "listen_port=9") {
		t.Fatalf("obfDeviceIPC emitted an injected directive: %q", ipc)
	}
	for _, want := range []string{"i1=\n", "i2=\n", "i3=\n", "i4=<r 8>\n"} {
		if !strings.Contains(ipc, want) {
			t.Errorf("obfDeviceIPC missing %q: %q", want, ipc)
		}
	}

	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer dev.Close()
	if err := dev.IpcSet(ipc); err != nil {
		t.Fatalf("device rejected sanitized IPC: %v", err)
	}
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("read device state: %v", err)
	}
	if strings.Contains(got, "private_key") || strings.Contains(got, "listen_port=9") {
		t.Fatalf("injected directive reached the device: %q", got)
	}
	if !strings.Contains(got, "i4=<r 8>\n") {
		t.Errorf("valid sibling spec was not applied: %q", got)
	}
}

// TestObfDeviceIPCResetsVanillaAfterProfile drives the real UAPI setter: the
// merge must overwrite the previous profile's junk/padding/I-chain state when
// the config switches back to the vanilla profile.
func TestObfDeviceIPCResetsVanillaAfterProfile(t *testing.T) {
	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer dev.Close()

	local := &state.ObfPeerParams{I1: "<r 12>", I2: "<b 0102>"}
	if err := dev.IpcSet(obfDeviceIPC(testObfProfile(), local)); err != nil {
		t.Fatalf("apply non-trivial profile: %v", err)
	}
	before, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("read device state after profile: %v", err)
	}
	for _, want := range []string{
		"jc=2\n", "jmin=50\n", "jmax=90\n",
		"s1=30\n", "s2=25\n", "s3=15\n", "s4=10\n",
		"i1=<r 12>\n", "i2=<b 0102>\n",
	} {
		if !strings.Contains(before, want) {
			t.Fatalf("device state after profile missing %q:\n%s", want, before)
		}
	}

	if err := dev.IpcSet(obfDeviceIPC(nil, nil)); err != nil {
		t.Fatalf("apply vanilla profile: %v", err)
	}
	after, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("read device state after vanilla: %v", err)
	}
	for _, forbidden := range []string{
		"jc=", "jmin=", "jmax=",
		"s1=", "s2=", "s3=", "s4=",
		"i1=", "i2=", "i3=", "i4=", "i5=",
	} {
		if strings.Contains(after, forbidden) {
			t.Errorf("vanilla switch left %q in device state:\n%s", forbidden, after)
		}
	}
	// The device folds equal Min/Max header ranges back to a single value on read.
	for _, want := range []string{"h1=1\n", "h2=2\n", "h3=3\n", "h4=4\n"} {
		if !strings.Contains(after, want) {
			t.Errorf("vanilla switch did not pin %q:\n%s", want, after)
		}
	}
}

// TestObfDeviceIPC31Profile covers the AWG 3.1 device knobs: the base64 header
// protection key becomes the 64 hex characters the UAPI expects, the padding
// range keeps the min-max form, and an absent or 2.0 profile emits explicit
// clearing lines for all four.
func TestObfDeviceIPC31Profile(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0x0a, 0xf1}, device.HeaderCipherKeySize/2)
	hexKey := hex.EncodeToString(rawKey)
	new31Profile := func() *state.ObfProfile {
		return &state.ObfProfile{
			Jc:                     3,
			Jmin:                   50,
			Jmax:                   90,
			S1:                     16,
			S2:                     16,
			S3:                     16,
			S4:                     16,
			H1:                     state.ObfHeaderRange{Min: 100, Max: 200},
			H2:                     state.ObfHeaderRange{Min: 300, Max: 400},
			H3:                     state.ObfHeaderRange{Min: 500, Max: 600},
			H4:                     state.ObfHeaderRange{Min: 700, Max: 800},
			HeaderProtectionKey:    base64.StdEncoding.EncodeToString(rawKey),
			ContentPaddingAddition: state.ObfRange16{Min: 2, Max: 8},
			RandomTrailers:         true,
			DisableCookies:         true,
		}
	}

	t.Run("renders the four knobs", func(t *testing.T) {
		want := "jc=3\njmin=50\njmax=90\n" +
			"s1=16\ns2=16\ns3=16\ns4=16\n" +
			"h1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\n" +
			"header_protection_key=" + hexKey + "\n" +
			"content_padding_addition=2-8\n" +
			"random_trailers=true\ndisable_cookies=true\n" +
			"i1=\ni2=\ni3=\ni4=\ni5=\n"
		if got := obfDeviceIPC(new31Profile(), nil); got != want {
			t.Errorf("obfDeviceIPC(3.1 profile, nil) = %q, want %q", got, want)
		}
	})

	t.Run("clears on a 2.0 profile", func(t *testing.T) {
		got := obfDeviceIPC(testObfProfile(), nil)
		for _, want := range []string{
			"header_protection_key=" + strings.Repeat("0", device.HeaderCipherKeySize*2) + "\n",
			"content_padding_addition=0-0\n",
			"random_trailers=false\n",
			"disable_cookies=false\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("2.0 profile missed clearing line %q: %q", want, got)
			}
		}
	})

	t.Run("clears on a nil profile", func(t *testing.T) {
		got := obfDeviceIPC(nil, nil)
		for _, want := range []string{
			"header_protection_key=" + strings.Repeat("0", device.HeaderCipherKeySize*2) + "\n",
			"content_padding_addition=0-0\n",
			"random_trailers=false\n",
			"disable_cookies=false\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("nil profile missed clearing line %q: %q", want, got)
			}
		}
	})

	t.Run("one-sided padding range clears", func(t *testing.T) {
		profile := new31Profile()
		profile.ContentPaddingAddition = state.ObfRange16{Min: 0, Max: 8}
		got := obfDeviceIPC(profile, nil)
		if !strings.Contains(got, "content_padding_addition=0-0\n") {
			t.Errorf("one-sided range did not clear content padding: %q", got)
		}
	})

	t.Run("equal padding bounds keep the min-max form", func(t *testing.T) {
		profile := new31Profile()
		profile.ContentPaddingAddition = state.ObfRange16{Min: 4, Max: 4}
		got := obfDeviceIPC(profile, nil)
		if !strings.Contains(got, "content_padding_addition=4-4\n") {
			t.Errorf("equal bounds did not render as 4-4: %q", got)
		}
	})

	t.Run("absent or malformed key clears", func(t *testing.T) {
		zeroLine := "header_protection_key=" + strings.Repeat("0", device.HeaderCipherKeySize*2) + "\n"
		for name, key := range map[string]string{
			"empty":      "",
			"not base64": "not-base64!",
			"short":      base64.StdEncoding.EncodeToString([]byte("too short")),
		} {
			profile := new31Profile()
			profile.HeaderProtectionKey = key
			got := obfDeviceIPC(profile, nil)
			if !strings.Contains(got, zeroLine) {
				t.Errorf("%s key did not clear header protection: %q", name, got)
			}
			if strings.Contains(got, hexKey+"\n") {
				t.Errorf("%s key leaked the previous hex value: %q", name, got)
			}
		}
	})
}

// TestObfDeviceIPC31RoundTripOnDevice drives the real UAPI setter through a
// 3.1 profile and back, proving the emitted clearing lines retire header
// protection, content padding, trailers and cookies on a live device.
func TestObfDeviceIPC31RoundTripOnDevice(t *testing.T) {
	dev := device.NewDevice(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, ""),
	)
	defer dev.Close()

	rawKey := bytes.Repeat([]byte{0xab, 0x0f}, device.HeaderCipherKeySize/2)
	hexKey := hex.EncodeToString(rawKey)
	profile := &state.ObfProfile{
		Jc:                     3,
		Jmin:                   50,
		Jmax:                   90,
		S1:                     16,
		S2:                     16,
		S3:                     16,
		S4:                     16,
		H1:                     state.ObfHeaderRange{Min: 100, Max: 200},
		H2:                     state.ObfHeaderRange{Min: 300, Max: 400},
		H3:                     state.ObfHeaderRange{Min: 500, Max: 600},
		H4:                     state.ObfHeaderRange{Min: 700, Max: 800},
		HeaderProtectionKey:    base64.StdEncoding.EncodeToString(rawKey),
		ContentPaddingAddition: state.ObfRange16{Min: 2, Max: 8},
		RandomTrailers:         true,
		DisableCookies:         true,
	}

	apply := func(label, ipc string) string {
		t.Helper()
		if err := dev.IpcSet(ipc); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		got, err := dev.IpcGet()
		if err != nil {
			t.Fatalf("%s: read device state: %v", label, err)
		}
		return got
	}

	ipc := apply("apply 3.1 profile", obfDeviceIPC(profile, nil))
	for _, want := range []string{
		"header_protection_key=" + hexKey + "\n",
		"content_padding_addition=2-8\n",
		"random_trailers=1\n",
		"disable_cookies=1\n",
	} {
		if !strings.Contains(ipc, want) {
			t.Fatalf("3.1 device state missing %q:\n%s", want, ipc)
		}
	}

	ipc = apply("apply 2.0 profile", obfDeviceIPC(testObfProfile(), nil))
	for _, gone := range []string{"header_protection_key", "content_padding_addition"} {
		if strings.Contains(ipc, gone) {
			t.Errorf("2.0 switch left %q in device state:\n%s", gone, ipc)
		}
	}
	for _, want := range []string{"random_trailers=0\n", "disable_cookies=0\n"} {
		if !strings.Contains(ipc, want) {
			t.Errorf("2.0 switch did not render %q:\n%s", want, ipc)
		}
	}

	ipc = apply("reapply 3.1 profile", obfDeviceIPC(profile, nil))
	for _, want := range []string{"header_protection_key=" + hexKey + "\n", "content_padding_addition=2-8\n"} {
		if !strings.Contains(ipc, want) {
			t.Fatalf("reapplied 3.1 device state missing %q:\n%s", want, ipc)
		}
	}

	ipc = apply("apply nil profile", obfDeviceIPC(nil, nil))
	for _, gone := range []string{"header_protection_key", "content_padding_addition"} {
		if strings.Contains(ipc, gone) {
			t.Errorf("nil switch left %q in device state:\n%s", gone, ipc)
		}
	}
	for _, want := range []string{"random_trailers=0\n", "disable_cookies=0\n"} {
		if !strings.Contains(ipc, want) {
			t.Errorf("nil switch did not render %q:\n%s", want, ipc)
		}
	}
}

func TestLocalRouterRoleGuard(t *testing.T) {
	newClientNylon := func() *Nylon {
		n := testNylonWithPrefixes()
		n.Clients = []state.ClientCfg{{NodeCfg: n.Routers[0].NodeCfg}}
		n.Routers = nil
		return n
	}
	want := `local id "node" is not a router`

	t.Run("wireguard init", func(t *testing.T) {
		err := newClientNylon().initWireGuard()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("initWireGuard error = %v, want %q", err, want)
		}
	})

	t.Run("system apply", func(t *testing.T) {
		err := newClientNylon().enqueueSystemApply()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("enqueueSystemApply error = %v, want %q", err, want)
		}
	})

	t.Run("system apply call site logs instead of panicking", func(t *testing.T) {
		var buf bytes.Buffer
		n := newClientNylon()
		n.Log = slog.New(slog.NewTextHandler(&buf, nil))
		n.requestSystemApply()
		if !strings.Contains(buf.String(), "is not a router") {
			t.Fatalf("requestSystemApply log = %q, want the descriptive role error", buf.String())
		}
	})
}

func TestResolveMTU(t *testing.T) {
	cfg := &state.LocalCfg{}
	if got := resolveMTU(cfg); got != device.DefaultMTU {
		t.Errorf("resolveMTU(nil MTU) = %d, want device.DefaultMTU (%d)", got, device.DefaultMTU)
	}

	mtu := uint16(1280)
	cfg.MTU = &mtu
	if got := resolveMTU(cfg); got != 1280 {
		t.Errorf("resolveMTU(MTU=1280) = %d, want 1280", got)
	}
}

func TestCentralCfgObfYAMLShape(t *testing.T) {
	cfg := state.CentralCfg{Obf: testObfProfile()}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal CentralCfg: %v", err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal marshaled CentralCfg into map: %v", err)
	}
	obf, ok := doc["obf"].(map[string]any)
	if !ok {
		t.Fatalf("marshaled YAML lacks an obf mapping:\n%s", data)
	}

	wantKeys := []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"}
	if len(obf) != len(wantKeys) {
		t.Errorf("obf mapping has %d keys, want %d: %v", len(obf), len(wantKeys), obf)
	}
	for _, k := range wantKeys {
		if _, ok := obf[k]; !ok {
			t.Errorf("obf mapping missing key %q", k)
		}
	}
	for _, k := range []string{"h1", "h2", "h3", "h4"} {
		h, ok := obf[k].(map[string]any)
		if !ok {
			t.Fatalf("obf.%s is not a mapping: %v", k, obf[k])
		}
		if len(h) != 2 {
			t.Errorf("obf.%s has %d keys, want exactly min and max: %v", k, len(h), h)
		}
		if _, ok := h["min"]; !ok {
			t.Errorf("obf.%s missing key %q", k, "min")
		}
		if _, ok := h["max"]; !ok {
			t.Errorf("obf.%s missing key %q", k, "max")
		}
	}

	var round state.CentralCfg
	if err := yaml.Unmarshal(data, &round); err != nil {
		t.Fatalf("unmarshal marshaled CentralCfg: %v", err)
	}
	if round.Obf == nil {
		t.Fatalf("round-trip lost the obf profile:\n%s", data)
	}
	if *round.Obf != *cfg.Obf {
		t.Errorf("round-trip mismatch: got %+v, want %+v", *round.Obf, *cfg.Obf)
	}
}
