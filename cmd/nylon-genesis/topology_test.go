package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	amnezigo "github.com/Arsolitt/amnezigo"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const topoTestManifest = `routers:
  - id: ruf
    address: 203.0.113.7
    ports: [24445, 24460-24462]
  - id: flb
    address: flb.example.org
    ports: [45288, 45300-45302]
`

// topoRun writes the manifest into a temp dir and runs the generator with
// --topology; it returns the error without unwrapping so failure cases can
// inspect what was written.
func topoRun(t *testing.T, manifest, peerIds, outPath, outDir string) error {
	t.Helper()
	manifestPath := filepath.Join(t.TempDir(), "mesh.yaml")
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0o644))
	return runWithOptions(defaultPreset, false, amnezigo.ProtocolRandom, 0, 1500, peerIds, false, defaultAWGVersion, outPath, false, topologyOptions{manifestPath: manifestPath, outDir: outDir})
}

// topoGenerate runs the generator over a valid manifest and returns the
// central fragment, its raw YAML and the node fragment directory.
func topoGenerate(t *testing.T, manifest string) (state.CentralCfg, []byte, string) {
	t.Helper()
	base := t.TempDir()
	outPath := filepath.Join(base, "central.yaml")
	outDir := filepath.Join(base, "nodes")
	require.NoError(t, topoRun(t, manifest, "", outPath, outDir))

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	var cfg state.CentralCfg
	require.NoError(t, yaml.Unmarshal(data, &cfg))
	return cfg, data, outDir
}

func TestTopoCentralFragment(t *testing.T) {
	cfg, data, _ := topoGenerate(t, topoTestManifest)

	require.NotNil(t, cfg.Obf)
	require.Len(t, cfg.Routers, 2)
	routers := make(map[state.NodeId]state.RouterCfg, len(cfg.Routers))
	for _, router := range cfg.Routers {
		require.NotNilf(t, router.Obf, "router %q carries no obf block", router.Id)
		routers[router.Id] = router
	}

	assert.Equal(t, []string{
		"203.0.113.7:24445",
		"203.0.113.7:24460",
		"203.0.113.7:24461",
		"203.0.113.7:24462",
	}, routers["ruf"].Endpoints)
	assert.Equal(t, []string{
		"flb.example.org:45288",
		"flb.example.org:45300",
		"flb.example.org:45301",
		"flb.example.org:45302",
	}, routers["flb"].Endpoints)
	assert.Contains(t, string(data), "endpoints:")
}

func TestTopoNodeFragments(t *testing.T) {
	_, _, outDir := topoGenerate(t, topoTestManifest)

	want := map[string]state.PortSpec{
		"ruf": {24445, 24460, 24461, 24462},
		"flb": {45288, 45300, 45301, 45302},
	}
	for id, ports := range want {
		data, err := os.ReadFile(filepath.Join(outDir, id+".yaml"))
		require.NoErrorf(t, err, "node fragment for %q", id)
		var cfg state.LocalCfg
		require.NoError(t, yaml.Unmarshal(data, &cfg))
		assert.Equal(t, ports, cfg.Port, "node fragment for %q", id)
		// A range is written back as one list item per port, never "min-max".
		assert.True(t, strings.HasPrefix(string(data), "port:\n- "), "node fragment for %q is not an expanded list:\n%s", id, data)
	}
}

func TestTopoEndpoints(t *testing.T) {
	tests := []struct {
		name    string
		address string
		ports   state.PortSpec
		want    []string
	}{
		{
			name:    "sorted ascending",
			address: "203.0.113.7",
			ports:   state.PortSpec{24445, 24441, 24440},
			want:    []string{"203.0.113.7:24440", "203.0.113.7:24441", "203.0.113.7:24445"},
		},
		{
			name:    "IPv6 in brackets",
			address: "2001:db8::7",
			ports:   state.PortSpec{24445},
			want:    []string{"[2001:db8::7]:24445"},
		},
		{
			name:    "bracketed IPv6 is not double-bracketed",
			address: "[2001:db8::7]",
			ports:   state.PortSpec{24445},
			want:    []string{"[2001:db8::7]:24445"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := topologyRouter{Id: "n", Address: tt.address, Ports: tt.ports}
			assert.Equal(t, tt.want, router.Endpoints())
		})
	}
}

func TestTopoFlags(t *testing.T) {
	cmd := newRootCmd()
	assert.NotNil(t, cmd.Flags().Lookup("topology"))
	assert.NotNil(t, cmd.Flags().Lookup("out-dir"))
}

func TestTopoFlagsRejected(t *testing.T) {
	base := t.TempDir()
	outPath := filepath.Join(base, "central.yaml")
	outDir := filepath.Join(base, "nodes")

	err := topoRun(t, topoTestManifest, "ruf", outPath, outDir)
	assert.ErrorContains(t, err, "--peers cannot be combined with --topology")

	err = topoRun(t, topoTestManifest, "", outPath, "")
	assert.ErrorContains(t, err, "--out-dir is required with --topology")
}

func TestTopoInvalidManifestWritesNothing(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		wantErr  string
	}{
		{
			name: "duplicate id",
			manifest: `routers:
  - {id: ruf, address: 203.0.113.7, ports: [24445]}
  - {id: ruf, address: 203.0.113.8, ports: [24446]}
`,
			wantErr: "listed more than once",
		},
		{
			name: "id outside the name rule",
			manifest: `routers:
  - {id: Ruf, address: 203.0.113.7, ports: [24445]}
`,
			wantErr: "not a valid name",
		},
		{
			name: "id with a path separator",
			manifest: `routers:
  - {id: bad/id, address: 203.0.113.7, ports: [24445]}
`,
			wantErr: "path separator",
		},
		{
			name: "address with a port",
			manifest: `routers:
  - {id: ruf, address: "203.0.113.7:24445", ports: [24445]}
`,
			wantErr: "must be a bare host or IP",
		},
		{
			name: "address with a scheme",
			manifest: `routers:
  - {id: ruf, address: "https://203.0.113.7", ports: [24445]}
`,
			wantErr: "not a URL",
		},
		{
			name: "empty address",
			manifest: `routers:
  - {id: ruf, address: "", ports: [24445]}
`,
			wantErr: "address must not be empty",
		},
		{
			name: "empty ports",
			manifest: `routers:
  - {id: ruf, address: 203.0.113.7, ports: []}
`,
			wantErr: "ports must not be empty",
		},
		{
			name: "range of more than 32 ports",
			manifest: `routers:
  - {id: ruf, address: 203.0.113.7, ports: [24400-24432]}
`,
			wantErr: "at most 32 listen ports",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			outPath := filepath.Join(base, "central.yaml")
			outDir := filepath.Join(base, "nodes")

			err := topoRun(t, tt.manifest, "", outPath, outDir)
			require.Error(t, err)
			assert.ErrorContains(t, err, tt.wantErr)

			_, statErr := os.Stat(outPath)
			assert.ErrorIs(t, statErr, fs.ErrNotExist, "central fragment must not be written")
			entries, readErr := os.ReadDir(outDir)
			if readErr != nil {
				assert.ErrorIs(t, readErr, fs.ErrNotExist, "out-dir must not be created")
				return
			}
			assert.Empty(t, entries, "out-dir must stay empty")
		})
	}
}
