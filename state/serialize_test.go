package state

import (
	"encoding/base64"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
)

func TestSerialize(t *testing.T) {
	cfg, ks := SampleNetwork(t, 50, 50, true)
	cs := SampleConfigState(&cfg, ks, "router-1")

	// test node local config
	x1, err := yaml.Marshal(cs.LocalCfg)
	assert.NoError(t, err)
	y1 := LocalCfg{}
	err = yaml.Unmarshal(x1, &y1)
	assert.NoError(t, err)
	assert.EqualValues(t, cs.LocalCfg, y1)

	// test central config
	x2, err := yaml.Marshal(cs.CentralCfg)
	assert.NoError(t, err)
	y2 := CentralCfg{}
	err = yaml.Unmarshal(x2, &y2)
	assert.NoError(t, err)
	assert.EqualValues(t, cs.CentralCfg, y2)
}

func TestDeserializeInvalid(t *testing.T) {
	// test node local config
	x1 := `key: 6NJn1youOZPElIzmzzios2JA3bZjiGWg8blU/IGowHc=
id: router-1
port: abcd
`
	y1 := LocalCfg{}
	err := yaml.Unmarshal([]byte(x1), &y1)
	assert.ErrorContains(t, err, "cannot unmarshal string")
}

func TestKeyUnmarshalRejectsInvalidLength(t *testing.T) {
	for _, size := range []int{31, 33} {
		text := base64.StdEncoding.EncodeToString(make([]byte, size))

		var priv NyPrivateKey
		err := priv.UnmarshalText([]byte(text))
		assert.ErrorContains(t, err, "invalid key length")

		var pub NyPublicKey
		err = pub.UnmarshalText([]byte(text))
		assert.ErrorContains(t, err, "invalid key length")
	}

	var priv NyPrivateKey
	valid := base64.StdEncoding.EncodeToString(make([]byte, 32))
	assert.NoError(t, priv.UnmarshalText([]byte(valid)))
	assert.Equal(t, NyPrivateKey{}, priv)
}
