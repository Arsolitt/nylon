// nylon-genesis generates AWG 2.0/3.0/3.1 obfuscation profiles for nylon meshes.
//
// This binary links the GPL-3.0 amnezigo parameter oracle, so distributed
// builds of it are conveyed under the GPL-3.0 (see LICENSE.GPL-3.0): anyone
// redistributing the binary must pass on the license and the corresponding
// source. The nylon daemon links only MIT device code and Apache-2.0 nylon
// code and carries no copyleft obligations.
package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"os"
	"slices"
	"strings"

	amnezigo "github.com/Arsolitt/amnezigo"
	"github.com/encodeous/nylon/internal/buildinfo"
	"github.com/encodeous/nylon/internal/logging"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"github.com/spf13/cobra"
)

const (
	defaultPreset     = "standard-1420"
	defaultAWGVersion = "3.1"
	// headerProtectionMinS is the smallest S prefix AWG 3.x header protection
	// accepts: the header cipher nonce is the first S bytes of the packet.
	headerProtectionMinS = 12
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	var (
		presetName  string
		random      bool
		protocol    string
		mtu         int
		underlayMTU int
		peerIds     string
		compat      bool
		awgVersion  string
		outPath     string
		verbose     bool
		topology    string
		outDir      string
	)

	cmd := &cobra.Command{
		Use:   "nylon-genesis",
		Short: "Generate an AWG 2.0/3.0/3.1 obfuscation profile fragment for a nylon central config",
		Long: `Generates a paste-ready YAML fragment: a mesh-wide shared obf profile
(S/H/J, uniform by construction) plus per-node obf blocks with sender-local
I1-I5 CPS sequences. Parameters come from the amnezigo oracle and are
validated before anything is emitted.

--awg-version selects the wire generation (default 3.1). 3.0 adds a
header-protection key and the content-padding range; 3.1 also enables random
trailers and cookie suppression. Random trailers force uniform S1..S4, so the
junk range and the per-peer I-chains are drawn against the uniform S.

--compat emits the fixed vanilla-compat profile (H1..H4 pinned to the
WireGuard message types, no padding/junk/I) for the version-skew window
where plain-WireGuard peers must interoperate.`,
		Version:      buildinfo.Version,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWithOptions(presetName, random, protocol, mtu, underlayMTU, peerIds, compat, awgVersion, outPath, verbose, topologyOptions{manifestPath: topology, outDir: outDir})
		},
	}

	cmd.Flags().StringVar(&presetName, "preset", defaultPreset, "amnezigo preset name for the shared profile")
	cmd.Flags().BoolVar(&random, "random", false, "generate a random profile via amnezigo GenerateConfig instead of a preset")
	cmd.Flags().StringVar(&protocol, "protocol", amnezigo.ProtocolRandom, "protocol template for per-peer I1-I5 (quic|dns|dtls|stun|sip|rtp|random)")
	cmd.Flags().IntVar(&mtu, "mtu", 0, "MTU the mesh's nodes run with; sizes the I-packet budget and, with s4, the transport budget (0 = preset default)")
	cmd.Flags().IntVar(&underlayMTU, "underlay-mtu", 1500, "MTU of the path between nylon nodes; a full-size packet needs the node MTU plus s4 plus 63 bytes of it")
	cmd.Flags().StringVar(&peerIds, "peers", "", "comma-separated node ids to generate per-node I1-I5 for")
	cmd.Flags().BoolVar(&compat, "compat", false, "emit the fixed vanilla-compat profile (ignores preset/protocol/awg-version)")
	cmd.Flags().StringVar(&awgVersion, "awg-version", defaultAWGVersion, "AWG wire generation to emit (2.0|3.0|3.1)")
	cmd.Flags().StringVar(&outPath, "out", "", "write to FILE instead of stdout")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "log debug detail to stderr")
	cmd.Flags().StringVar(&topology, "topology", "", "write per-router endpoints and per-node port fragments from a topology manifest")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "directory for the per-node fragments (required with --topology)")

	return cmd
}

// peerFragment mirrors the CentralCfg/NodeCfg yaml shape so the output is
// paste-ready and unmarshals into state.CentralCfg without noise fields.
type peerFragment struct {
	Id        string               `yaml:"id"`
	Endpoints []string             `yaml:"endpoints,omitempty"`
	Obf       *state.ObfPeerParams `yaml:"obf,omitempty"`
}

type outputFragment struct {
	Obf     *state.ObfProfile `yaml:"obf,omitempty"`
	Routers []peerFragment    `yaml:"routers,omitempty"`
}

func run(presetName string, random bool, protocol string, mtu, underlayMTU int, peerIds string, compat bool, awgVersion, outPath string, verbose bool) error {
	return runWithOptions(presetName, random, protocol, mtu, underlayMTU, peerIds, compat, awgVersion, outPath, verbose, topologyOptions{})
}

// runWithOptions runs the generator; a zero topologyOptions keeps the
// --peers behaviour.
func runWithOptions(presetName string, random bool, protocol string, mtu, underlayMTU int, peerIds string, compat bool, awgVersion, outPath string, verbose bool, topology topologyOptions) error {
	level, err := logging.Resolve("", verbose)
	if err != nil {
		return err
	}
	log, closer, err := logging.New(logging.Config{Component: "nylon-genesis", Level: level, JSON: false})
	if err != nil {
		return err
	}
	defer closer()
	if !slices.Contains(amnezigo.ListProtocols(), protocol) {
		return fmt.Errorf("unknown protocol %q; valid: %v", protocol, amnezigo.ListProtocols())
	}
	version, err := amnezigo.ParseAWGVersion(awgVersion)
	if err != nil {
		return fmt.Errorf("--awg-version: %w", err)
	}

	var manifest topologyManifest
	if topology.manifestPath != "" {
		if peerIds != "" {
			return fmt.Errorf("--peers cannot be combined with --topology: the manifest lists every router")
		}
		if topology.outDir == "" {
			return fmt.Errorf("--out-dir is required with --topology")
		}
		manifest, err = readTopology(topology.manifestPath)
		if err != nil {
			return err
		}
	}

	preset, err := amnezigo.GetPreset(presetName)
	if err != nil {
		return err
	}
	if underlayMTU <= 0 {
		return fmt.Errorf("--underlay-mtu must be greater than 0, got %d", underlayMTU)
	}
	if mtu < 0 {
		return fmt.Errorf("--mtu must be >= 0, got %d (0 selects the preset default %d)", mtu, preset.MTU)
	}
	if mtu == 0 {
		mtu = preset.MTU
	}
	budget := transportBudget{mtu: mtu, underlayMTU: underlayMTU}

	var peers []string
	if topology.manifestPath != "" {
		for _, router := range manifest.Routers {
			peers = append(peers, router.Id)
		}
	} else {
		for _, id := range strings.Split(peerIds, ",") {
			if id = strings.TrimSpace(id); id != "" {
				peers = append(peers, id)
			}
		}
	}

	var profile state.ObfProfile
	var server amnezigo.ServerObfuscationConfig
	var peerParams map[string]*state.ObfPeerParams

	switch {
	case compat:
		// The compat profile deliberately pins H1..H4 to the vanilla WG
		// message type ids; header-range validation is skipped because
		// excluding 1..4 is exactly what it would reject.
		profile = state.ObfProfile{
			H1: state.ObfHeaderRange{Min: 1, Max: 1},
			H2: state.ObfHeaderRange{Min: 2, Max: 2},
			H3: state.ObfHeaderRange{Min: 3, Max: 3},
			H4: state.ObfHeaderRange{Min: 4, Max: 4},
		}
		if err := profile.Validate(); err != nil {
			return fmt.Errorf("internal error: compat profile invalid: %w", err)
		}
		if err := budget.validate(0); err != nil {
			return err
		}
	case random:
		// One attempt draws the shared S/H/J (mesh-uniform by construction),
		// layers the requested version's knobs on top, and draws one I-set
		// per peer; a draw can collide a peer's I-packet length with a padded
		// handshake size, so the whole attempt is redrawn until it validates.
		profile, server, peerParams, err = generateRandomProfile(version, preset, protocol, budget, peers)
		if err != nil {
			return err
		}
		if err := validateServerConfig(server, os.Stderr); err != nil {
			return err
		}
		log.Debug("validated profile", "awg_version", version.String())
		for _, id := range peers {
			p := peerParams[id]
			log.Debug("peer profile", "peer", id, "protocol", p.Protocol, "I1", p.I1, "I2", p.I2, "I3", p.I3, "I4", p.I4, "I5", p.I5)
		}
	default:
		server, err = withAWGVersion(presetServerConfig(preset), preset, version, budget)
		if err != nil {
			return err
		}
		profile = profileFromServer(server)
		if err := validateMTUBudget(mtu, int(profile.S1)); err != nil {
			return err
		}
		if err := budget.validate(int(profile.S4)); err != nil {
			return err
		}
		if err := validateGenerated(&profile, server); err != nil {
			return err
		}
		if err := validateServerConfig(server, os.Stderr); err != nil {
			return err
		}
		log.Debug("validated profile", "awg_version", version.String())

		peerParams, err = generatePeerParams(&profile, protocol, mtu, peers)
		if err != nil {
			return err
		}
		for _, id := range peers {
			p := peerParams[id]
			log.Debug("peer profile", "peer", id, "protocol", p.Protocol, "I1", p.I1, "I2", p.I2, "I3", p.I3, "I4", p.I4, "I5", p.I5)
		}
	}

	frag := outputFragment{Obf: &profile}
	if topology.manifestPath != "" {
		for _, router := range manifest.Routers {
			frag.Routers = append(frag.Routers, peerFragment{
				Id:        router.Id,
				Endpoints: router.Endpoints(),
				Obf:       peerParams[router.Id],
			})
		}
	} else {
		for _, id := range peers {
			pf := peerFragment{Id: id}
			if peerParams != nil {
				pf.Obf = peerParams[id]
			}
			frag.Routers = append(frag.Routers, pf)
		}
	}

	output := outPath
	if output == "" {
		output = "stdout"
	}
	log.Info("generated profile", "preset", presetName, "awg_version", version.String(), "protocol", protocol, "mtu", mtu, "peers", len(peers), "output", output)

	data, err := yaml.Marshal(frag)
	if err != nil {
		return err
	}

	if outPath != "" {
		if err := os.WriteFile(outPath, data, 0o644); err != nil {
			return err
		}
	} else if _, err := os.Stdout.Write(data); err != nil {
		return err
	}
	if topology.manifestPath == "" {
		return nil
	}
	return writeNodeFragments(topology.outDir, manifest.Routers)
}

// randomProfileAttempts bounds both redraw loops: generateRandomProfile
// redraws the shared S/H/J, and generatePeerI redraws one peer's I-set. A
// draw fails when a peer's I-packet length collides with one of the four
// padded handshake sizes. Protocol "random" with 5 peers was measured to fail
// ~45% of runs per attempt, and the worst realistic profiles stay below that,
// so 64 attempts put the residual failure probability under 1e-20 (the two
// loops nest, so a peer draw that needs several attempts still gets a fresh
// shared profile afterwards).
const randomProfileAttempts = 64

// generateRandomProfile draws an amnezigo random profile: one shared
// mesh-uniform S/H/J per attempt with the requested AWG version's knobs
// layered on top, plus a distinct per-peer I1-I5 draw, the same shape the
// preset path emits. Every attempt is validated with the same validators as
// the preset path (validateGenerated, then validatePeerI per peer); the first
// fully valid attempt wins, and an invalid attempt is redrawn rather than
// surfaced, because a padded-size collision is an artifact of a single random
// draw and not a property of the inputs. The MTU and transport budgets depend
// on the drawn S1 and s4, so they are validated per attempt like the rest and
// a borderline MTU is retried with the next draw.
func generateRandomProfile(version amnezigo.AWGVersion, preset amnezigo.Preset, protocol string, budget transportBudget, peers []string) (state.ObfProfile, amnezigo.ServerObfuscationConfig, map[string]*state.ObfPeerParams, error) {
	var lastErr error
	for range randomProfileAttempts {
		base := amnezigo.GenerateConfig(protocol, budget.mtu, preset.S1, preset.Jc).ServerObfuscationConfig
		server, err := withAWGVersion(base, preset, version, budget)
		if err != nil {
			lastErr = err
			continue
		}
		profile := profileFromServer(server)
		if err := validateMTUBudget(budget.mtu, int(profile.S1)); err != nil {
			lastErr = err
			continue
		}
		if err := budget.validate(int(profile.S4)); err != nil {
			lastErr = err
			continue
		}
		if err := validateGenerated(&profile, server); err != nil {
			lastErr = err
			continue
		}

		peerParams, err := generatePeerParams(&profile, protocol, budget.mtu, peers)
		if err != nil {
			lastErr = err
			continue
		}
		return profile, server, peerParams, nil
	}
	return state.ObfProfile{}, amnezigo.ServerObfuscationConfig{}, nil, fmt.Errorf("no valid random profile after %d attempts: %w", randomProfileAttempts, lastErr)
}

// generatePeerParams draws one I-set per peer and validates it against the
// shared profile, redrawing a peer's draw while it collides with one of the
// profile's four padded handshake sizes.
func generatePeerParams(profile *state.ObfProfile, protocol string, mtu int, peers []string) (map[string]*state.ObfPeerParams, error) {
	peerParams := make(map[string]*state.ObfPeerParams, len(peers))
	for _, id := range peers {
		params, err := generatePeerI(profile, protocol, mtu, id)
		if err != nil {
			return nil, err
		}
		peerParams[id] = params
	}
	if err := validatePeerChains(peers, peerParams); err != nil {
		return nil, err
	}
	return peerParams, nil
}

const (
	// maxISize mirrors amnezigo's unexported calculateMaxISize
	// (amnezigo/cps.go): mtu - reserve(49) - handshakeSize(149) - s1. The
	// handshake budget is WGInitiationSize plus one guard byte; neither
	// amnezigo constant is exported.
	mtuReserve = 49

	// minChainBytes is amnezigo's smallest CPS length: the bare "<t>"
	// timestamp tag. A real I-interval must be longer than this.
	minChainBytes = 4
	fallbackCPS   = "<t>"
)

// maxIPacketSize returns the largest I-packet byte length amnezigo can build
// for the given MTU and S1.
func maxIPacketSize(mtu, s1 int) int {
	return mtu - mtuReserve - amnezigo.WGInitiationSize - 1 - s1
}

// validateMTUBudget rejects an MTU too small for any I-interval: with a
// maximum at or below the fallback size every candidate collapses to "<t>",
// silently disabling payload camouflage.
func validateMTUBudget(mtu, s1 int) error {
	maxI := maxIPacketSize(mtu, s1)
	if maxI <= minChainBytes {
		return fmt.Errorf("--mtu %d is too small: maximum I-packet size would be %d (mtu - %d - %d - s1 %d), which must exceed %d to build a real I1-I5 chain instead of the bare %q fallback",
			mtu, maxI, mtuReserve, amnezigo.WGInitiationSize+1, s1, minChainBytes, fallbackCPS)
	}
	return nil
}

// transportBudget is the room the underlay leaves for a full-size transport
// packet: the node MTU and s4 share it with state.TransportWireOverhead.
type transportBudget struct {
	mtu, underlayMTU int
}

// maxS4 is the largest s4 whose full-size transport packet still fits.
func (b transportBudget) maxS4() int {
	return b.underlayMTU - state.TransportWireOverhead - b.mtu
}

// validate rejects an s4 whose full-size transport packet would not fit the
// underlay, which drops it as too long.
func (b transportBudget) validate(s4 int) error {
	total := b.mtu + s4 + state.TransportWireOverhead
	if total > b.underlayMTU {
		return fmt.Errorf("--mtu %d + s4 %d + %d bytes of framing is %d bytes, more than the %d-byte underlay (--underlay-mtu): full-size packets would be dropped as too long",
			b.mtu, s4, state.TransportWireOverhead, total, b.underlayMTU)
	}
	return nil
}

// validatePeerChains rejects a generated I-set whose intervals are the bare
// "<t>" fallback or no longer than it, which carries no payload camouflage.
// Empty intervals are skipped because named templates intentionally leave I5
// empty; only a requested (non-empty) interval must be a real chain.
func validatePeerChains(peers []string, peerParams map[string]*state.ObfPeerParams) error {
	for _, id := range peers {
		p := peerParams[id]
		if p == nil {
			return fmt.Errorf("peer %s: no I-set generated", id)
		}
		for i, seq := range []string{p.I1, p.I2, p.I3, p.I4, p.I5} {
			if seq == "" {
				continue
			}
			n := amnezigo.CPSLength(seq)
			if seq == fallbackCPS {
				return fmt.Errorf("peer %s: I%d is the bare %q fallback; refusing to seal a profile without payload camouflage", id, i+1, fallbackCPS)
			}
			if n <= minChainBytes {
				return fmt.Errorf("peer %s: I%d is %d bytes, at most the %d-byte fallback size; refusing to seal a degenerate I-chain", id, i+1, n, minChainBytes)
			}
		}
	}
	return nil
}

// generatePeerI draws one peer's I1-I5 until it satisfies the size invariant
// against profile. Public amnezigo GenerateCPS draws against an empty
// forbidden set — its documentation defers collision avoidance to
// GenerateConfig — so a draw collides with a padded handshake size now and
// then. With the random protocol the I lengths vary per draw and a redraw
// resolves it; a named template has one fixed length per (protocol, mtu, S1),
// so an incompatible combination simply never validates and the budget turns
// it into one clear error instead of a coin flip.
func generatePeerI(profile *state.ObfProfile, protocol string, mtu int, id string) (*state.ObfPeerParams, error) {
	var lastErr error
	for range randomProfileAttempts {
		i1, i2, i3, i4, i5 := amnezigo.GenerateCPS(protocol, mtu, int(profile.S1), 0)
		params := &state.ObfPeerParams{
			Protocol: protocol,
			I1:       i1, I2: i2, I3: i3, I4: i4, I5: i5,
		}
		if err := validatePeerI(profile, params); err != nil {
			lastErr = err
			continue
		}
		return params, nil
	}
	return nil, fmt.Errorf("peer %s: no collision-free I-set in %d draws: %w", id, randomProfileAttempts, lastErr)
}

func profileFromServer(s amnezigo.ServerObfuscationConfig) state.ObfProfile {
	hr := func(h amnezigo.HeaderRange) state.ObfHeaderRange {
		return state.ObfHeaderRange{Min: h.Min, Max: h.Max}
	}
	profile := state.ObfProfile{
		Jc:   uint32(s.Jc),
		Jmin: uint32(s.Jmin),
		Jmax: uint32(s.Jmax),
		S1:   uint32(s.S1),
		S2:   uint32(s.S2),
		S3:   uint32(s.S3),
		S4:   uint32(s.S4),
		H1:   hr(s.H1),
		H2:   hr(s.H2),
		H3:   hr(s.H3),
		H4:   hr(s.H4),
	}
	// Gate every 3.x field on the target version: a 2.0 profile must emit
	// exactly the legacy key set even if its source carried 3.x knobs.
	if s.Version >= amnezigo.AWG30 {
		profile.HeaderProtectionKey = s.HeaderProtectionKey
		profile.ContentPaddingAddition = state.ObfRange16{Min: s.ContentPadding.Min, Max: s.ContentPadding.Max}
	}
	if s.Version >= amnezigo.AWG31 {
		profile.RandomTrailers = s.RandomTrailers
		profile.DisableCookies = s.DisableCookies
	}
	return profile
}

// presetServerConfig returns the AWG 2.0 subset of a preset. withAWGVersion
// layers the requested generation's knobs on top, so a 2.0 target emits no
// 3.x key.
func presetServerConfig(preset amnezigo.Preset) amnezigo.ServerObfuscationConfig {
	return amnezigo.ServerObfuscationConfig{
		Jc: preset.Jc, Jmin: preset.Jmin, Jmax: preset.Jmax,
		S1: preset.S1, S2: preset.S2, S3: preset.S3, S4: preset.S4,
		H1: preset.H1, H2: preset.H2, H3: preset.H3, H4: preset.H4,
	}
}

// withAWGVersion layers the requested AWG generation onto an AWG 2.0 shared
// config. 3.0 adds header protection and the content-padding range; 3.1 also
// takes random trailers and cookie suppression from the preset. Header
// protection needs every S prefix at or above its ChaCha20 nonce, and random
// trailers need all four equal, so either redraws S and regenerates the junk
// range against the new padded handshake sizes. Both redraws cap s4 at what
// the transport budget allows, so a redrawn S never costs more underlay than
// the s4 it replaces.
func withAWGVersion(base amnezigo.ServerObfuscationConfig, preset amnezigo.Preset, version amnezigo.AWGVersion, budget transportBudget) (amnezigo.ServerObfuscationConfig, error) {
	base.Version = version
	if version == amnezigo.AWG20 {
		return base, nil
	}

	base.HeaderProtectionKey = amnezigo.GenerateHeaderProtectionKey()
	base.ContentPadding = preset.ContentPadding
	if version >= amnezigo.AWG31 {
		base.RandomTrailers = preset.RandomTrailers
		base.DisableCookies = preset.DisableCookies
	}

	if !base.RandomTrailers && min(base.S1, base.S2, base.S3, base.S4) >= headerProtectionMinS {
		return base, nil
	}
	hi := min(max(base.S4, headerProtectionMinS), budget.maxS4())
	if hi < headerProtectionMinS {
		return amnezigo.ServerObfuscationConfig{}, fmt.Errorf("no s4 fits: header protection needs at least %d and --mtu %d leaves %d of a %d-byte underlay after %d bytes of framing; lower --mtu or raise --underlay-mtu",
			headerProtectionMinS, budget.mtu, budget.maxS4(), budget.underlayMTU, state.TransportWireOverhead)
	}

	var s amnezigo.SPrefixes
	if base.RandomTrailers {
		uniform, err := uniformSPrefixes(headerProtectionMinS, hi)
		if err != nil {
			return amnezigo.ServerObfuscationConfig{}, err
		}
		s = uniform
	} else {
		s = amnezigo.GenerateSPrefixes(headerProtectionMinS)
		s.S4 = min(max(s.S4, headerProtectionMinS), hi)
	}
	base.S1, base.S2, base.S3, base.S4 = s.S1, s.S2, s.S3, s.S4
	if err := regenerateJunk(&base); err != nil {
		return amnezigo.ServerObfuscationConfig{}, err
	}
	return base, nil
}

// uniformSPrefixes draws one s-prefix in [minS, maxS] and returns it as S1-S4.
// A single draw keeps the four equal, which random trailers require.
func uniformSPrefixes(minS, maxS int) (amnezigo.SPrefixes, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxS-minS+1)))
	if err != nil {
		return amnezigo.SPrefixes{}, fmt.Errorf("drawing uniform s-prefix: %w", err)
	}
	s := int(n.Int64()) + minS
	return amnezigo.SPrefixes{S1: s, S2: s, S3: s, S4: s}, nil
}

// regenerateJunk redraws the junk range so it excludes the padded handshake
// sizes of a redrawn S and the raw WireGuard message sizes.
func regenerateJunk(server *amnezigo.ServerObfuscationConfig) error {
	j, err := amnezigo.GenerateJunkParamsWithForbidden(amnezigo.PaddedSizes(server.S1, server.S2, server.S3, server.S4))
	if err != nil {
		return fmt.Errorf("regenerating junk range: %w", err)
	}
	server.Jmin, server.Jmax = j.Jmin, j.Jmax
	return nil
}

// validateServerConfig runs amnezigo's server validator over the generated
// obfuscation block. Error findings fail the run; warnings are reported to
// warn one line each and never block. The [Interface] required fields are
// absent by design in a profile fragment, so their FLD001 findings are out of
// scope here.
func validateServerConfig(server amnezigo.ServerObfuscationConfig, warn io.Writer) error {
	findings := amnezigo.ValidateServerConfig(&amnezigo.ServerConfig{Obfuscation: server})
	var errs []string
	for _, f := range findings {
		if f.Code == "FLD001" {
			continue
		}
		if f.Severity == amnezigo.SeverityError {
			errs = append(errs, f.OneLine())
			continue
		}
		_, _ = fmt.Fprintln(warn, f.OneLine())
	}
	if len(errs) > 0 {
		return fmt.Errorf("amnezigo server validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// validateGenerated runs the amnezigo validators over the shared profile:
// header-range viability plus the size-classification invariant for the
// S-padded handshake sizes and the junk range.
func validateGenerated(profile *state.ObfProfile, server amnezigo.ServerObfuscationConfig) error {
	if err := profile.Validate(); err != nil {
		return fmt.Errorf("invalid obf profile: %w", err)
	}
	for i, h := range []amnezigo.HeaderRange{server.H1, server.H2, server.H3, server.H4} {
		if err := amnezigo.ValidateHeaderRange(h); err != nil {
			return fmt.Errorf("h%d: %w", i+1, err)
		}
	}
	if err := amnezigo.ValidatePacketSizes(
		int(profile.S1), int(profile.S2), int(profile.S3), int(profile.S4),
		nil, int(profile.Jmin), int(profile.Jmax),
	); err != nil {
		return fmt.Errorf("profile sizes: %w", err)
	}
	return nil
}

// validatePeerI re-checks the size-classification invariant with the freshly
// generated per-peer I lengths.
func validatePeerI(profile *state.ObfProfile, params *state.ObfPeerParams) error {
	iSizes := []int{
		amnezigo.CPSLength(params.I1),
		amnezigo.CPSLength(params.I2),
		amnezigo.CPSLength(params.I3),
		amnezigo.CPSLength(params.I4),
		amnezigo.CPSLength(params.I5),
	}
	return amnezigo.ValidatePacketSizes(
		int(profile.S1), int(profile.S2), int(profile.S3), int(profile.S4),
		iSizes, int(profile.Jmin), int(profile.Jmax),
	)
}
