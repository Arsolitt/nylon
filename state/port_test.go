package state

import (
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPortSpecUnmarshal(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want PortSpec
	}{
		{name: "scalar", src: "port: 57175\n", want: PortSpec{57175}},
		{name: "integers", src: "port: [57175, 51820]\n", want: PortSpec{57175, 51820}},
		{name: "single range", src: "port: [24400-24403]\n", want: PortSpec{24400, 24401, 24402, 24403}},
		{name: "several ranges", src: "port: [24400-24402, 51820-51821]\n", want: PortSpec{24400, 24401, 24402, 51820, 51821}},
		{name: "mixed", src: "port: [57175, 24400-24402, 9]\n", want: PortSpec{57175, 24400, 24401, 24402, 9}},
		{name: "empty list", src: "port: []\n", want: nil},
		{name: "null", src: "port: null\n", want: nil},
		{name: "zero is unset", src: "port: 0\n", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg LocalCfg
			require.NoError(t, yaml.Unmarshal([]byte(tt.src), &cfg))
			assert.Equal(t, tt.want, cfg.Port)
		})
	}
}

func TestPortSpecUnmarshalRejects(t *testing.T) {
	listed := make([]string, MaxListenPorts+1)
	for i := range listed {
		listed[i] = strconv.Itoa(1000 + i)
	}
	tests := []struct {
		name    string
		src     string
		wantErr string
	}{
		{name: "non-integer scalar", src: "port: abcd\n", wantErr: "cannot unmarshal string"},
		{name: "malformed list item", src: "port: [57175, 24400-]\n", wantErr: "not of the form"},
		{name: "reversed range", src: "port: [51820-51819]\n", wantErr: "is reversed"},
		{name: "zero item", src: "port: [0]\n", wantErr: "port must be between 1 and 65535, got 0"},
		{name: "above the bound", src: "port: 65536\n", wantErr: "port must be between 1 and 65535, got 65536"},
		{name: "duplicate", src: "port: [57175, 57175]\n", wantErr: "port 57175 is listed more than once"},
		{
			name:    "33-port list",
			src:     "port: [" + strings.Join(listed, ", ") + "]\n",
			wantErr: "at most 32 listen ports are allowed, got 33",
		},
		{name: "40-port range", src: "port: [24400-24439]\n", wantErr: "at most 32 listen ports are allowed, got 40"},
		{
			name:    "102 ports",
			src:     "port: [57175, 24400-24500]\n",
			wantErr: "at most 32 listen ports are allowed, got 102",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg LocalCfg
			assert.ErrorContains(t, yaml.Unmarshal([]byte(tt.src), &cfg), tt.wantErr)
		})
	}
}

func TestPortSpecValidate(t *testing.T) {
	assert.NoError(t, PortSpec(nil).Validate())
	assert.NoError(t, PortSpec{1}.Validate())
	assert.NoError(t, PortSpec{1, 65535}.Validate())
	assert.ErrorContains(t, PortSpec{0}.Validate(), "port must be between 1 and 65535, got 0")
	assert.ErrorContains(t, PortSpec{5, 5}.Validate(), "port 5 is listed more than once")

	tooMany := make(PortSpec, MaxListenPorts+1)
	for i := range tooMany {
		tooMany[i] = uint16(1000 + i)
	}
	assert.ErrorContains(t, tooMany.Validate(), "at most 32 listen ports are allowed, got 33")
}

func TestPortSpecAccessors(t *testing.T) {
	spec := PortSpec{57175, 24400, 24401}
	assert.Equal(t, uint16(57175), spec.Primary())
	assert.Equal(t, 3, spec.Len())
	assert.True(t, spec.Contains(24400))
	assert.False(t, spec.Contains(1))
	assert.Equal(t, []uint16{57175, 24400, 24401}, spec.Ports())

	assert.Equal(t, uint16(0), PortSpec(nil).Primary())
	assert.Equal(t, 0, PortSpec(nil).Len())
	assert.False(t, PortSpec(nil).Contains(1))
}

func TestPortSpecMarshalRoundTrip(t *testing.T) {
	for _, spec := range []PortSpec{nil, {51820}, {57175, 24400, 24401}} {
		data, err := yaml.Marshal(spec)
		require.NoError(t, err)
		var back PortSpec
		require.NoError(t, yaml.Unmarshal(data, &back))
		assert.Equal(t, spec, back)
	}
}

func TestLocalCfgPortMarshal(t *testing.T) {
	data, err := yaml.Marshal(LocalCfg{Id: "node", Port: PortSpec{57175}})
	require.NoError(t, err)
	assert.Contains(t, string(data), "port: 57175\n")
}

func TestLocalCfgPortRoundTripExpanded(t *testing.T) {
	var cfg LocalCfg
	require.NoError(t, yaml.Unmarshal([]byte("id: node\nport: [57175, 24400-24430]\n"), &cfg))

	want := PortSpec{57175}
	for port := uint16(24400); port <= 24430; port++ {
		want = append(want, port)
	}
	require.Equal(t, MaxListenPorts, cfg.Port.Len())
	assert.Equal(t, want, cfg.Port)
	assert.Equal(t, uint16(57175), cfg.Port.Primary())

	data, err := yaml.Marshal(&cfg)
	require.NoError(t, err)
	var reparsed struct {
		Port []uint16 `yaml:"port"`
	}
	require.NoError(t, yaml.Unmarshal(data, &reparsed))
	assert.Equal(t, []uint16(want), reparsed.Port)
}
