package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	amnezigo "github.com/Arsolitt/amnezigo"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

// generate runs the generator into a temp file and unmarshals the output
// into state.CentralCfg, proving the fragment is paste-ready. The raw YAML is
// returned too so tests can assert which keys were emitted.
//
// Generation is driven by package-global crypto/rand, so the checks below
// are structural only: exact output bytes are never asserted.
func generate(t *testing.T, presetName string, random bool, protocol string, mtu, underlayMTU int, peerIds string, compat bool, awgVersion string) (state.CentralCfg, []byte) {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "out.yaml")
	if err := run(presetName, random, protocol, mtu, underlayMTU, peerIds, compat, awgVersion, outPath, false); err != nil {
		t.Fatalf("run(preset=%q, random=%v, protocol=%q, mtu=%d, underlay-mtu=%d, peers=%q, compat=%v, awg=%q) failed: %v",
			presetName, random, protocol, mtu, underlayMTU, peerIds, compat, awgVersion, err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("reading generated output: %v", err)
	}
	var cfg state.CentralCfg
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("generated output does not unmarshal into state.CentralCfg: %v\noutput:\n%s", err, data)
	}
	return cfg, data
}

// assertYAMLKeys checks which obf keys the emitted fragment carries.
func assertYAMLKeys(t *testing.T, data []byte, want, notWant []string) {
	t.Helper()
	for _, key := range want {
		if !strings.Contains(string(data), key+":") {
			t.Errorf("generated output is missing %q\noutput:\n%s", key, data)
		}
	}
	for _, key := range notWant {
		if strings.Contains(string(data), key+":") {
			t.Errorf("generated output unexpectedly carries %q\noutput:\n%s", key, data)
		}
	}
}

// assertAWG31Profile checks the shared 3.1 knobs that a standard-1420 profile
// must carry at the default version.
func assertAWG31Profile(t *testing.T, profile *state.ObfProfile, data []byte) {
	t.Helper()
	if profile == nil {
		t.Fatal("central obf profile is nil")
	}
	key, err := base64.StdEncoding.DecodeString(profile.HeaderProtectionKey)
	if err != nil {
		t.Fatalf("header_protection_key is not standard base64: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("header_protection_key decodes to %d bytes, want 32", len(key))
	}
	if want := (state.ObfRange16{Min: 2, Max: 8}); profile.ContentPaddingAddition != want {
		t.Errorf("content_padding_addition = %+v, want %+v", profile.ContentPaddingAddition, want)
	}
	if !profile.RandomTrailers {
		t.Error("random_trailers = false, want true for standard-1420")
	}
	if !profile.DisableCookies {
		t.Error("disable_cookies = false, want true for standard-1420")
	}
	if profile.S1 != profile.S2 || profile.S2 != profile.S3 || profile.S3 != profile.S4 {
		t.Errorf("S prefixes are not uniform: %d/%d/%d/%d", profile.S1, profile.S2, profile.S3, profile.S4)
	}
	if profile.S1 < headerProtectionMinS {
		t.Errorf("uniform S = %d, want at least %d", profile.S1, headerProtectionMinS)
	}
	assertYAMLKeys(t, data,
		[]string{"header_protection_key", "content_padding_addition", "random_trailers", "disable_cookies"},
		nil,
	)
}

// validateProfile re-runs the state and amnezigo obfuscation validators over a
// generated (non-compat) profile: the D4 config rules, per-H range viability,
// and the size invariant for every peer's I-packet lengths. It also asserts
// the GenerateHeaderRanges invariant: generated ranges stay clear of the
// vanilla WG message type-ids 1..4.
func validateProfile(t *testing.T, profile *state.ObfProfile, peers []*state.ObfPeerParams) {
	t.Helper()
	if profile == nil {
		t.Fatal("central obf profile is nil")
	}
	if err := profile.Validate(); err != nil {
		t.Fatalf("state.ObfProfile.Validate() failed: %v", err)
	}
	for i, h := range [4]state.ObfHeaderRange{profile.H1, profile.H2, profile.H3, profile.H4} {
		if err := amnezigo.ValidateHeaderRange(amnezigo.HeaderRange{Min: h.Min, Max: h.Max}); err != nil {
			t.Errorf("h%d failed ValidateHeaderRange: %v", i+1, err)
		}
		if h.Min <= 4 {
			t.Errorf("h%d min (%d) must exceed the vanilla WG type-id window 1..4", i+1, h.Min)
		}
	}
	for _, p := range peers {
		iSizes := []int{
			amnezigo.CPSLength(p.I1),
			amnezigo.CPSLength(p.I2),
			amnezigo.CPSLength(p.I3),
			amnezigo.CPSLength(p.I4),
			amnezigo.CPSLength(p.I5),
		}
		if err := amnezigo.ValidatePacketSizes(
			int(profile.S1), int(profile.S2), int(profile.S3), int(profile.S4),
			iSizes, int(profile.Jmin), int(profile.Jmax),
		); err != nil {
			t.Errorf("packet sizes invalid for peer I-set %q: %v", p.I1, err)
		}
	}
}

func TestDefaultFlagsEmitAWG31(t *testing.T) {
	cmd := newRootCmd()
	flag := cmd.Flags().Lookup("awg-version")
	if flag == nil {
		t.Fatal("--awg-version flag is missing")
	}
	if flag.DefValue != defaultAWGVersion {
		t.Fatalf("--awg-version default = %q, want %q", flag.DefValue, defaultAWGVersion)
	}

	outPath := filepath.Join(t.TempDir(), "out.yaml")
	cmd.SetArgs([]string{"--out", outPath, "--peers", "node-a"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("executing the default command failed: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("reading generated output: %v", err)
	}
	var cfg state.CentralCfg
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("generated output does not unmarshal into state.CentralCfg: %v\noutput:\n%s", err, data)
	}
	assertAWG31Profile(t, cfg.Obf, data)
	if len(cfg.Routers) != 1 || cfg.Routers[0].Obf == nil {
		t.Fatalf("expected one router with an I-set, got %+v", cfg.Routers)
	}
	validateProfile(t, cfg.Obf, []*state.ObfPeerParams{cfg.Routers[0].Obf})
}

func TestGeneratePresetProfileValidates(t *testing.T) {
	cfg, data := generate(t, "standard-1420", false, "quic", 1420, 1500, "node-a,node-b", false, "3.1")

	if len(cfg.Routers) != 2 {
		t.Fatalf("expected exactly 2 routers, got %d", len(cfg.Routers))
	}
	for i, want := range []string{"node-a", "node-b"} {
		if got := string(cfg.Routers[i].Id); got != want {
			t.Errorf("routers[%d].Id = %q, want %q", i, got, want)
		}
	}

	var peers []*state.ObfPeerParams
	for i, r := range cfg.Routers {
		if r.Obf == nil {
			t.Fatalf("routers[%d].Obf is nil", i)
		}
		if r.Obf.Protocol != "quic" {
			t.Errorf("routers[%d].Obf.Protocol = %q, want %q", i, r.Obf.Protocol, "quic")
		}
		// Named protocol templates fill I1-I4; I5 is intentionally left
		// empty by the amnezigo oracle (see DNSTemplate et al.).
		for j, seq := range []string{r.Obf.I1, r.Obf.I2, r.Obf.I3, r.Obf.I4} {
			if seq == "" {
				t.Errorf("routers[%d].Obf.I%d is empty", i, j+1)
			}
		}
		peers = append(peers, r.Obf)
	}

	assertAWG31Profile(t, cfg.Obf, data)
	validateProfile(t, cfg.Obf, peers)
}

func TestGenerateAWG20PresetMatchesBaseline(t *testing.T) {
	cfg, data := generate(t, "standard-1420", false, "quic", 1420, 1500, "node-a", false, "2.0")
	profile := cfg.Obf
	if profile == nil {
		t.Fatal("central obf profile is nil")
	}

	for i, want := range [4]uint32{32, 28, 20, 16} {
		if got := [4]uint32{profile.S1, profile.S2, profile.S3, profile.S4}[i]; got != want {
			t.Errorf("s%d = %d, want %d (amnezigo v1.0.0 standard-1420)", i+1, got, want)
		}
	}
	for i, want := range [3]uint32{5, 250, 800} {
		if got := [3]uint32{profile.Jc, profile.Jmin, profile.Jmax}[i]; got != want {
			t.Errorf("junk[%d] = %d, want %d (amnezigo v1.0.0 standard-1420)", i, got, want)
		}
	}
	wantHeaders := [4]state.ObfHeaderRange{
		{Min: 100, Max: 5000000},
		{Min: 10000000, Max: 200000000},
		{Min: 400000000, Max: 800000000},
		{Min: 1000000000, Max: 2100000000},
	}
	for i, want := range wantHeaders {
		if got := [4]state.ObfHeaderRange{profile.H1, profile.H2, profile.H3, profile.H4}[i]; got != want {
			t.Errorf("h%d = %+v, want %+v", i+1, got, want)
		}
	}

	if profile.HeaderProtectionKey != "" {
		t.Error("2.0 profile unexpectedly carries header_protection_key")
	}
	if profile.ContentPaddingAddition != (state.ObfRange16{}) {
		t.Errorf("2.0 profile unexpectedly carries content_padding_addition: %+v", profile.ContentPaddingAddition)
	}
	if profile.RandomTrailers {
		t.Error("2.0 profile unexpectedly enables random_trailers")
	}
	if profile.DisableCookies {
		t.Error("2.0 profile unexpectedly enables disable_cookies")
	}
	assertYAMLKeys(t, data, nil,
		[]string{"header_protection_key", "content_padding_addition", "random_trailers", "disable_cookies"},
	)

	validateProfile(t, profile, []*state.ObfPeerParams{cfg.Routers[0].Obf})
}

func TestGenerateAWG30(t *testing.T) {
	cfg, data := generate(t, "standard-1420", false, "quic", 1420, 1500, "node-a", false, "3.0")
	profile := cfg.Obf
	if profile == nil {
		t.Fatal("central obf profile is nil")
	}

	key, err := base64.StdEncoding.DecodeString(profile.HeaderProtectionKey)
	if err != nil || len(key) != 32 {
		t.Fatalf("header_protection_key = %q is not 32-byte base64 (err %v, len %d)", profile.HeaderProtectionKey, err, len(key))
	}
	if want := (state.ObfRange16{Min: 2, Max: 8}); profile.ContentPaddingAddition != want {
		t.Errorf("content_padding_addition = %+v, want %+v", profile.ContentPaddingAddition, want)
	}
	if profile.RandomTrailers {
		t.Error("3.0 profile unexpectedly enables random_trailers")
	}
	if profile.DisableCookies {
		t.Error("3.0 profile unexpectedly enables disable_cookies")
	}

	// The preset already satisfies the header-protection floor, so its S
	// values must survive unchanged.
	for i, want := range [4]uint32{32, 28, 20, 16} {
		if got := [4]uint32{profile.S1, profile.S2, profile.S3, profile.S4}[i]; got != want {
			t.Errorf("s%d = %d, want %d", i+1, got, want)
		}
	}

	assertYAMLKeys(t, data,
		[]string{"header_protection_key", "content_padding_addition"},
		[]string{"random_trailers", "disable_cookies"},
	)
	validateProfile(t, profile, []*state.ObfPeerParams{cfg.Routers[0].Obf})
}

func TestGenerateAWG30RandomKeepsSFloor(t *testing.T) {
	// The AWG 2.0 random draw uses minS 0; several runs are needed to hit a
	// draw below the header-protection floor and exercise the redraw.
	for range 8 {
		cfg, data := generate(t, defaultPreset, true, "quic", 1420, 1500, "node-a", false, "3.0")
		profile := cfg.Obf
		if profile == nil {
			t.Fatal("central obf profile is nil")
		}
		if profile.HeaderProtectionKey == "" {
			t.Fatal("3.0 random profile is missing header_protection_key")
		}
		for i, s := range [4]uint32{profile.S1, profile.S2, profile.S3, profile.S4} {
			if s < headerProtectionMinS {
				t.Errorf("s%d = %d, want at least %d", i+1, s, headerProtectionMinS)
			}
		}
		if profile.RandomTrailers || profile.DisableCookies {
			t.Errorf("3.0 random profile enables 3.1 knobs: trailers=%v cookies=%v", profile.RandomTrailers, profile.DisableCookies)
		}
		assertYAMLKeys(t, data,
			[]string{"header_protection_key", "content_padding_addition"},
			[]string{"random_trailers", "disable_cookies"},
		)
		validateProfile(t, profile, []*state.ObfPeerParams{cfg.Routers[0].Obf})
	}
}

func TestGenerateAWG31UniformTrailers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		random bool
	}{
		{name: "preset shared profile"},
		{name: "random shared profile", random: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := generate(t, defaultPreset, tc.random, "quic", 1420, 1500, "n1,n2", false, "3.1")
			assertAWG31Profile(t, cfg.Obf, data)

			var peers []*state.ObfPeerParams
			for i, r := range cfg.Routers {
				if r.Obf == nil {
					t.Fatalf("routers[%d].Obf is nil", i)
				}
				peers = append(peers, r.Obf)
			}
			validateProfile(t, cfg.Obf, peers)
		})
	}
}

func TestGenerateAWG31WithoutTrailersKeepsPresetS(t *testing.T) {
	cfg, data := generate(t, "low-overhead", false, "dns", 0, 1500, "node-a", false, "3.1")
	profile := cfg.Obf
	if profile == nil {
		t.Fatal("central obf profile is nil")
	}

	if profile.RandomTrailers {
		t.Error("random_trailers = true, want false for low-overhead")
	}
	if !profile.DisableCookies {
		t.Error("disable_cookies = false, want true for low-overhead")
	}
	if want := (state.ObfRange16{Min: 2, Max: 4}); profile.ContentPaddingAddition != want {
		t.Errorf("content_padding_addition = %+v, want %+v", profile.ContentPaddingAddition, want)
	}
	// low-overhead sits at the header-protection floor and has no random
	// trailers, so its equal S values survive unchanged.
	for i, got := range [4]uint32{profile.S1, profile.S2, profile.S3, profile.S4} {
		if got != 12 {
			t.Errorf("s%d = %d, want 12", i+1, got)
		}
	}

	assertYAMLKeys(t, data,
		[]string{"header_protection_key", "content_padding_addition", "disable_cookies"},
		[]string{"random_trailers"},
	)
	validateProfile(t, profile, []*state.ObfPeerParams{cfg.Routers[0].Obf})
}

func TestGenerateCompatProfile(t *testing.T) {
	// --compat keeps the fixed vanilla profile even at the default 3.1
	// version: no 3.x key may leak and the pinned H1..H4 must not fail the
	// versioned validation path.
	cfg, data := generate(t, defaultPreset, false, "quic", 0, 1500, "node-a", true, "3.1")

	if cfg.Obf == nil {
		t.Fatal("central obf profile is nil")
	}
	if err := cfg.Obf.Validate(); err != nil {
		t.Fatalf("compat profile failed state.ObfProfile.Validate(): %v", err)
	}
	want := [4]state.ObfHeaderRange{
		{Min: 1, Max: 1}, {Min: 2, Max: 2}, {Min: 3, Max: 3}, {Min: 4, Max: 4},
	}
	for i, h := range [4]state.ObfHeaderRange{cfg.Obf.H1, cfg.Obf.H2, cfg.Obf.H3, cfg.Obf.H4} {
		if h != want[i] {
			t.Errorf("h%d = {%d,%d}, want {%d,%d}", i+1, h.Min, h.Max, want[i].Min, want[i].Max)
		}
	}
	for name, v := range map[string]uint32{
		"jc": cfg.Obf.Jc, "jmin": cfg.Obf.Jmin, "jmax": cfg.Obf.Jmax,
		"s1": cfg.Obf.S1, "s2": cfg.Obf.S2, "s3": cfg.Obf.S3, "s4": cfg.Obf.S4,
	} {
		if v != 0 {
			t.Errorf("%s = %d, want 0 in compat profile", name, v)
		}
	}
	if cfg.Obf.HeaderProtectionKey != "" {
		t.Errorf("compat profile carries header_protection_key %q", cfg.Obf.HeaderProtectionKey)
	}
	if cfg.Obf.ContentPaddingAddition != (state.ObfRange16{}) {
		t.Errorf("compat profile carries content_padding_addition %+v", cfg.Obf.ContentPaddingAddition)
	}
	if cfg.Obf.RandomTrailers || cfg.Obf.DisableCookies {
		t.Errorf("compat profile enables 3.x knobs: trailers=%v cookies=%v", cfg.Obf.RandomTrailers, cfg.Obf.DisableCookies)
	}
	assertYAMLKeys(t, data, nil,
		[]string{"header_protection_key", "content_padding_addition", "random_trailers", "disable_cookies"},
	)

	if len(cfg.Routers) != 1 {
		t.Fatalf("expected exactly 1 router, got %d", len(cfg.Routers))
	}
	if cfg.Routers[0].Obf != nil {
		t.Errorf("compat routers[0].Obf = %+v, want nil (no I blocks)", cfg.Routers[0].Obf)
	}
}

func TestGenerateRandomProfileValidates(t *testing.T) {
	cfg, data := generate(t, "standard-1420", true, "dns", 1420, 1500, "x", false, "3.1")

	if len(cfg.Routers) != 1 {
		t.Fatalf("expected exactly 1 router, got %d", len(cfg.Routers))
	}
	if cfg.Routers[0].Obf == nil {
		t.Fatal("routers[0].Obf is nil")
	}
	assertAWG31Profile(t, cfg.Obf, data)
	validateProfile(t, cfg.Obf, []*state.ObfPeerParams{cfg.Routers[0].Obf})
}

// TestGenerateFivePeerProfilesValidate drives both shared-profile sources
// with enough peers that the per-peer redraw in generatePeerI is
// load-bearing. With protocol "random" every peer's I lengths are drawn
// independently (measured ~11% collision per peer at mtu 1420), so a single
// unpreconditioned draw with five peers is invalid ~45% of the time: the
// preset case failed 9 of 20 runs before the redraw existed, and the
// 64-attempt budget leaves a ~0.45^64 residual failure probability.
func TestGenerateFivePeerProfilesValidate(t *testing.T) {
	ids := []string{"n1", "n2", "n3", "n4", "n5"}
	for _, tc := range []struct {
		name         string
		randomShared bool
	}{
		{name: "random shared profile", randomShared: true},
		{name: "preset shared profile", randomShared: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := generate(t, "standard-1420", tc.randomShared, amnezigo.ProtocolRandom, 1420, 1500, strings.Join(ids, ","), false, "3.1")

			if len(cfg.Routers) != len(ids) {
				t.Fatalf("expected exactly %d routers, got %d", len(ids), len(cfg.Routers))
			}
			var peers []*state.ObfPeerParams
			for i, want := range ids {
				if got := string(cfg.Routers[i].Id); got != want {
					t.Errorf("routers[%d].Id = %q, want %q", i, got, want)
				}
				obf := cfg.Routers[i].Obf
				if obf == nil {
					t.Fatalf("routers[%d].Obf is nil", i)
				}
				if obf.Protocol != amnezigo.ProtocolRandom {
					t.Errorf("routers[%d].Obf.Protocol = %q, want %q", i, obf.Protocol, amnezigo.ProtocolRandom)
				}
				// Random mode fills every interval; named templates leave I5 empty.
				for j, seq := range []string{obf.I1, obf.I2, obf.I3, obf.I4, obf.I5} {
					if seq == "" {
						t.Errorf("routers[%d].Obf.I%d is empty", i, j+1)
					}
				}
				peers = append(peers, obf)
			}
			validateProfile(t, cfg.Obf, peers)

			// Each peer must keep its own draw: reusing one I-set for every peer
			// would still satisfy the validators but violates the per-sender
			// obfuscation contract this generator exists to produce.
			shared := true
			for _, p := range peers[1:] {
				if *p != *peers[0] {
					shared = false
					break
				}
			}
			if shared {
				t.Error("all peers share one I-set; per-peer I1-I5 draws collapsed into a single draw")
			}
		})
	}
}

func TestGenerateUnknownProtocolFails(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.yaml")
	err := run("standard-1420", false, "smtp", 1420, 1500, "node-a", false, "3.1", outPath, false)
	if err == nil {
		t.Fatal("expected an error for unknown protocol, got nil")
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("no output file should be created on error; stat err = %v", statErr)
	}
}

func TestGenerateRejectsInvalidAWGVersion(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.yaml")
	err := run(defaultPreset, false, "quic", 1420, 1500, "node-a", false, "9.9", outPath, false)
	if err == nil {
		t.Fatal("expected an error for an unknown awg version, got nil")
	}
	if !strings.Contains(err.Error(), "unsupported awg_version") {
		t.Errorf("error should explain the unsupported version: %v", err)
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("no output file should be created on error; stat err = %v", statErr)
	}
}

func TestGenerateRejectsNegativeMTU(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "out.yaml")
	err := run(defaultPreset, false, "quic", -1, 1500, "node-a", false, "3.1", outPath, false)
	if err == nil {
		t.Fatal("expected an error for negative mtu, got nil")
	}
	if !strings.Contains(err.Error(), "must be >= 0") {
		t.Errorf("error should explain the negative mtu: %v", err)
	}
	if _, statErr := os.Stat(outPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("no output file should be created on error; stat err = %v", statErr)
	}
}

func TestGenerateRejectsTinyMTU(t *testing.T) {
	for _, random := range []bool{false, true} {
		name := "preset profile"
		if random {
			name = "random profile"
		}
		t.Run(name, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "out.yaml")
			err := run(defaultPreset, random, "quic", 100, 1500, "node-a", false, "3.1", outPath, false)
			if err == nil {
				t.Fatal("expected an error for mtu 100, got nil")
			}
			for _, want := range []string{"100", "maximum I-packet size"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error should contain %q: %v", want, err)
				}
			}
			if _, statErr := os.Stat(outPath); !errors.Is(statErr, fs.ErrNotExist) {
				t.Errorf("no output file should be created on error; stat err = %v", statErr)
			}
		})
	}
}

func TestGenerateAWG30RandomBorderlineMTU(t *testing.T) {
	// The draw is random, so 12 runs are needed to hit a drawn S1 that breaks
	// the MTU budget and exercise the per-attempt redraw.
	for range 12 {
		cfg, _ := generate(t, defaultPreset, true, "quic", 240, 1500, "node-a", false, "3.0")
		validateProfile(t, cfg.Obf, []*state.ObfPeerParams{cfg.Routers[0].Obf})
	}
}

func TestGenerateDefaultMTUProducesNonFallbackChains(t *testing.T) {
	// mtu 0 selects the preset default; the chains must still be real.
	cfg, _ := generate(t, defaultPreset, false, "quic", 0, 1500, "node-a,node-b", false, "3.1")

	if len(cfg.Routers) != 2 {
		t.Fatalf("expected exactly 2 routers, got %d", len(cfg.Routers))
	}
	for i, r := range cfg.Routers {
		if r.Obf == nil {
			t.Fatalf("routers[%d].Obf is nil", i)
		}
		for j, seq := range []string{r.Obf.I1, r.Obf.I2, r.Obf.I3, r.Obf.I4, r.Obf.I5} {
			if seq == "" {
				continue
			}
			if seq == fallbackCPS {
				t.Errorf("routers[%d].Obf.I%d is the bare %q fallback", i, j+1, fallbackCPS)
			}
			if n := amnezigo.CPSLength(seq); n <= minChainBytes {
				t.Errorf("routers[%d].Obf.I%d is %d bytes, not a real chain", i, j+1, n)
			}
		}
	}
}

func TestValidateServerConfigWarningsAndErrors(t *testing.T) {
	validHeaders := func(s amnezigo.ServerObfuscationConfig) amnezigo.ServerObfuscationConfig {
		s.H1 = amnezigo.HeaderRange{Min: 100, Max: 5000000}
		s.H2 = amnezigo.HeaderRange{Min: 10000000, Max: 200000000}
		s.H3 = amnezigo.HeaderRange{Min: 400000000, Max: 800000000}
		s.H4 = amnezigo.HeaderRange{Min: 1000000000, Max: 2100000000}
		s.Jmin = 250
		s.Jmax = 800
		return s
	}

	for _, tc := range []struct {
		name     string
		server   amnezigo.ServerObfuscationConfig
		wantCode string
		wantWarn bool
	}{
		{
			name: "error severity blocks",
			server: validHeaders(amnezigo.ServerObfuscationConfig{
				S1: 32, S2: 32, S3: 32, S4: 32,
				HeaderProtectionKey: "not-base64",
			}),
			wantCode: "HPK003",
		},
		{
			name: "warning severity does not block",
			// Random trailers with unequal S is amnezigo TRL001: a warning,
			// even though a profile fragment has no [Interface] section.
			server: validHeaders(amnezigo.ServerObfuscationConfig{
				S1: 16, S2: 20, S3: 16, S4: 16,
				RandomTrailers: true,
			}),
			wantCode: "TRL001",
			wantWarn: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warn bytes.Buffer
			err := validateServerConfig(tc.server, &warn)
			if tc.wantWarn {
				if err != nil {
					t.Fatalf("warning-only findings must not fail, got %v", err)
				}
				if !strings.Contains(warn.String(), tc.wantCode) {
					t.Errorf("stderr should report %s, got %q", tc.wantCode, warn.String())
				}
				return
			}
			if err == nil {
				t.Fatal("error-severity findings must fail, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantCode) {
				t.Errorf("error should name %s: %v", tc.wantCode, err)
			}
			if warn.Len() != 0 {
				t.Errorf("no warning expected alongside a blocking error, got %q", warn.String())
			}
		})
	}
}

func TestValidatePeerChainsRejectsFallback(t *testing.T) {
	valid := "<b 0x01020304><rd 4>"
	for _, tc := range []struct {
		name    string
		params  *state.ObfPeerParams
		wantErr bool
	}{
		{
			name:    "bare fallback",
			params:  &state.ObfPeerParams{I1: valid, I2: fallbackCPS, I3: valid, I4: valid, I5: valid},
			wantErr: true,
		},
		{
			name:    "chain at fallback length",
			params:  &state.ObfPeerParams{I1: valid, I2: "<rd 4>", I3: valid, I4: valid, I5: valid},
			wantErr: true,
		},
		{
			name:    "empty template I5 is allowed",
			params:  &state.ObfPeerParams{I1: valid, I2: valid, I3: valid, I4: valid, I5: ""},
			wantErr: false,
		},
		{
			name:    "fallback embedded in a larger chain is allowed",
			params:  &state.ObfPeerParams{I1: "<rd 5><t>", I2: valid, I3: valid, I4: valid, I5: valid},
			wantErr: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePeerChains([]string{"node-a"}, map[string]*state.ObfPeerParams{"node-a": tc.params})
			if tc.wantErr && err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGenerateAWG31KeepsPresetTransportFootprint(t *testing.T) {
	presets := amnezigo.ListPresets()
	if len(presets) == 0 {
		t.Fatal("amnezigo.ListPresets() returned no presets")
	}
	for _, preset := range presets {
		t.Run(preset.Name, func(t *testing.T) {
			for range 100 {
				cfg, _ := generate(t, preset.Name, false, "quic", 0, 1500, "node-a", false, "3.1")
				profile := cfg.Obf
				if profile == nil {
					t.Fatal("central obf profile is nil")
				}
				s := [4]uint32{profile.S1, profile.S2, profile.S3, profile.S4}
				if preset.RandomTrailers {
					if s[0] != s[1] || s[1] != s[2] || s[2] != s[3] {
						t.Fatalf("S prefixes are not uniform: %d/%d/%d/%d", s[0], s[1], s[2], s[3])
					}
				} else if want := [4]uint32{uint32(preset.S1), uint32(preset.S2), uint32(preset.S3), uint32(preset.S4)}; s != want {
					t.Fatalf("S prefixes = %v, want the preset's %v for a preset without trailers", s, want)
				}
				for i, v := range s {
					if v < headerProtectionMinS {
						t.Errorf("s%d = %d, want at least %d", i+1, v, headerProtectionMinS)
					}
				}
				if s[3] > uint32(preset.S4) {
					t.Fatalf("s4 = %d, want at most the preset's %d", s[3], preset.S4)
				}
				if total := preset.MTU + int(profile.S4) + state.TransportWireOverhead; total > 1500 {
					t.Fatalf("full-size transport packet = %d bytes, more than the 1500-byte underlay", total)
				}
			}
		})
	}
}

func TestGenerateAWG31UniformSIsDrawn(t *testing.T) {
	seen := make(map[uint32]bool)
	for range 300 {
		cfg, _ := generate(t, "standard-1420", false, "quic", 0, 1500, "node-a", false, "3.1")
		if cfg.Obf == nil {
			t.Fatal("central obf profile is nil")
		}
		seen[cfg.Obf.S4] = true
	}
	for v := uint32(headerProtectionMinS); v <= 16; v++ {
		if !seen[v] {
			t.Errorf("uniform S %d was never drawn in 300 runs", v)
		}
	}
	if len(seen) != 5 {
		t.Errorf("uniform S values = %v, want exactly {12, 13, 14, 15, 16}", seen)
	}
}

func TestGenerateRejectsTransportBudgetOverflow(t *testing.T) {
	// errorRun drives the generator into a temp file and returns the error
	// with the output path so a failure can prove nothing was written.
	errorRun := func(mtu, underlayMTU int, compat bool, awgVersion string) (string, error) {
		outPath := filepath.Join(t.TempDir(), "out.yaml")
		return outPath, run(defaultPreset, false, "quic", mtu, underlayMTU, "node-a", compat, awgVersion, outPath, false)
	}

	t.Run("3.0 keeps the preset s4 and overflows", func(t *testing.T) {
		outPath, err := errorRun(1425, 1500, false, "3.0")
		if err == nil {
			t.Fatal("expected an error for a 1504-byte full-size packet, got nil")
		}
		for _, want := range []string{"s4 16", "1504", "too long", "--underlay-mtu"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error should contain %q: %v", want, err)
			}
		}
		if _, statErr := os.Stat(outPath); !errors.Is(statErr, fs.ErrNotExist) {
			t.Errorf("no output file should be created on error; stat err = %v", statErr)
		}
	})

	t.Run("3.0 fits a 1510-byte underlay", func(t *testing.T) {
		cfg, _ := generate(t, defaultPreset, false, "quic", 1425, 1510, "node-a", false, "3.0")
		if cfg.Obf == nil {
			t.Fatal("central obf profile is nil")
		}
		if cfg.Obf.S4 != 16 {
			t.Errorf("s4 = %d, want the unchanged preset value 16", cfg.Obf.S4)
		}
	})

	t.Run("2.0 overflows a 1400-byte underlay", func(t *testing.T) {
		_, err := errorRun(1420, 1400, false, "2.0")
		if err == nil {
			t.Fatal("expected an error for a 1499-byte full-size packet on a 1400-byte underlay, got nil")
		}
		if !strings.Contains(err.Error(), "too long") {
			t.Errorf("error should explain the oversize packet: %v", err)
		}
	})

	t.Run("3.1 draws the only s4 that fits", func(t *testing.T) {
		cfg, _ := generate(t, defaultPreset, false, "quic", 1425, 1500, "node-a", false, "3.1")
		if cfg.Obf == nil {
			t.Fatal("central obf profile is nil")
		}
		for i, s := range [4]uint32{cfg.Obf.S1, cfg.Obf.S2, cfg.Obf.S3, cfg.Obf.S4} {
			if s != 12 {
				t.Errorf("s%d = %d, want 12 (the only s4 that fits 1425 + s4 + 63 <= 1500)", i+1, s)
			}
		}
	})

	t.Run("3.1 has no room for a uniform s", func(t *testing.T) {
		_, err := errorRun(1426, 1500, false, "3.1")
		if err == nil {
			t.Fatal("expected an error for mtu 1426 on a 1500-byte underlay, got nil")
		}
		if !strings.Contains(err.Error(), "no s4 fits") {
			t.Errorf("error should explain the missing room: %v", err)
		}
	})

	t.Run("non-positive underlay mtu", func(t *testing.T) {
		for _, underlayMTU := range []int{0, -5} {
			_, err := errorRun(1420, underlayMTU, false, "3.1")
			if err == nil {
				t.Fatalf("expected an error for --underlay-mtu %d, got nil", underlayMTU)
			}
			if !strings.Contains(err.Error(), "--underlay-mtu must be greater than 0") {
				t.Errorf("error should reject the underlay MTU: %v", err)
			}
		}
	})

	t.Run("compat fits the default underlay", func(t *testing.T) {
		cfg, _ := generate(t, defaultPreset, false, "quic", 0, 1500, "node-a", true, "3.1")
		if cfg.Obf == nil {
			t.Fatal("central obf profile is nil")
		}
		if cfg.Obf.S4 != 0 {
			t.Errorf("s4 = %d, want 0 in the compat profile", cfg.Obf.S4)
		}
	})

	t.Run("compat overflows", func(t *testing.T) {
		_, err := errorRun(1440, 1500, true, "3.1")
		if err == nil {
			t.Fatal("expected an error for a 1503-byte full-size packet in the compat profile, got nil")
		}
		if !strings.Contains(err.Error(), "too long") {
			t.Errorf("error should explain the oversize packet: %v", err)
		}
	})
}

func TestGenerateRandomFitsTransportBudget(t *testing.T) {
	t.Run("3.1", func(t *testing.T) {
		for range 50 {
			cfg, _ := generate(t, defaultPreset, true, "quic", 1420, 1500, "node-a", false, "3.1")
			profile := cfg.Obf
			if profile == nil {
				t.Fatal("central obf profile is nil")
			}
			if profile.S1 != profile.S2 || profile.S2 != profile.S3 || profile.S3 != profile.S4 {
				t.Fatalf("S prefixes are not uniform: %d/%d/%d/%d", profile.S1, profile.S2, profile.S3, profile.S4)
			}
			if profile.S4 < headerProtectionMinS || profile.S4 > 17 {
				t.Fatalf("s4 = %d, want [%d, 17] for mtu 1420 on a 1500-byte underlay", profile.S4, headerProtectionMinS)
			}
			validateProfile(t, profile, []*state.ObfPeerParams{cfg.Routers[0].Obf})
		}
	})
	t.Run("2.0", func(t *testing.T) {
		for range 30 {
			cfg, _ := generate(t, defaultPreset, true, "quic", 1420, 1500, "node-a", false, "2.0")
			if cfg.Obf == nil {
				t.Fatal("central obf profile is nil")
			}
			if cfg.Obf.S4 > 17 {
				t.Fatalf("s4 = %d, want at most 17 for mtu 1420 on a 1500-byte underlay", cfg.Obf.S4)
			}
			validateProfile(t, cfg.Obf, []*state.ObfPeerParams{cfg.Routers[0].Obf})
		}
	})
}

func TestWithAWGVersionClampsS4ToTheBudget(t *testing.T) {
	base := amnezigo.ServerObfuscationConfig{
		Jc: 5, Jmin: 250, Jmax: 800,
		S1: 8, S2: 30, S3: 40, S4: 20,
		H1: amnezigo.HeaderRange{Min: 100, Max: 5000000},
		H2: amnezigo.HeaderRange{Min: 10000000, Max: 200000000},
		H3: amnezigo.HeaderRange{Min: 400000000, Max: 800000000},
		H4: amnezigo.HeaderRange{Min: 1000000000, Max: 2100000000},
	}
	preset := amnezigo.Preset{ContentPadding: amnezigo.U16Range{Min: 2, Max: 8}}

	for range 64 {
		server, err := withAWGVersion(base, preset, amnezigo.AWG30, transportBudget{mtu: 1420, underlayMTU: 1500})
		if err != nil {
			t.Fatalf("withAWGVersion failed: %v", err)
		}
		for i, s := range [4]int{server.S1, server.S2, server.S3, server.S4} {
			if s < headerProtectionMinS {
				t.Errorf("s%d = %d, want at least %d", i+1, s, headerProtectionMinS)
			}
		}
		if server.S4 < headerProtectionMinS || server.S4 > 17 {
			t.Errorf("s4 = %d, want [%d, 17]", server.S4, headerProtectionMinS)
		}
		padded := amnezigo.PaddedSizes(server.S1, server.S2, server.S3, server.S4)
		for i := range padded {
			for j := i + 1; j < len(padded); j++ {
				if padded[i] == padded[j] {
					t.Fatalf("padded sizes are not pairwise distinct after clamping: %v", padded)
				}
			}
		}
		profile := profileFromServer(server)
		if err := validateGenerated(&profile, server); err != nil {
			t.Fatalf("validateGenerated rejected the clamped profile: %v", err)
		}
	}
}
