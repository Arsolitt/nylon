package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerminationCause(t *testing.T) {
	assert.NoError(t, terminationCause(errShutdownSignal))
	assert.ErrorIs(t, terminationCause(nil), context.Canceled)

	internal := errors.New("dispatch failed")
	assert.ErrorIs(t, terminationCause(internal), internal)
	assert.ErrorIs(t, terminationCause(context.Canceled), context.Canceled)
}

func TestReadNodeConfigParseErrorOmitsSourceLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.yaml")
	secret := "SUPERSECRETPRIVATEKEYMATERIAL"
	// The secret sits on the line that fails to parse, so a formatter that
	// includes the source line would echo it.
	require.NoError(t, os.WriteFile(path, []byte("key: ["+secret+"\n"), 0600))

	_, err := readNodeConfig(path)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret)
}
