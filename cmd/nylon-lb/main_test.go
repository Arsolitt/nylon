package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/encodeous/nylon/internal/buildinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
)

func TestVersionOutputIncludesCommit(t *testing.T) {
	oldVersion, oldCommit := buildinfo.Version, buildinfo.Commit
	t.Cleanup(func() {
		buildinfo.Version, buildinfo.Commit = oldVersion, oldCommit
	})
	buildinfo.Version = "v9.9.9"
	buildinfo.Commit = "deadbeefcafe"

	cmd := newRootCmd()
	require.Equal(t, buildinfo.String(), cmd.Version)
	assert.Contains(t, cmd.Version, "deadbeefcafe")

	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--version"})
	require.NoError(t, cmd.Execute())
	assert.Equal(t, "Version: v9.9.9 (commit deadbeefcafe)\n", out.String())
}

func TestLeadershipLossIsFatalOnlyOutsideShutdown(t *testing.T) {
	assert.True(t, leadershipLossIsFatal(context.Background()))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.False(t, leadershipLossIsFatal(ctx))
}

func TestKubeConfigBoundsRequestScopedCalls(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(path, []byte(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
  name: c
contexts:
- context:
    cluster: c
    user: u
  name: x
current-context: x
users:
- name: u
  user: {}
`), 0o600))

	cfg, err := kubeConfig(path)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, cfg.Timeout)
}

func TestNewSpeakerForSkipsSpeakerAndPrefixesDirWhenDisabled(t *testing.T) {
	pools, err := ParsePoolSet([]string{"shared=10.110.0.0/24"}, nil)
	require.NoError(t, err)
	clientset := fake.NewSimpleClientset()
	factory := informers.NewSharedInformerFactory(clientset, 0)

	dir := filepath.Join(t.TempDir(), "absent")
	opts := &lbOptions{speaker: false, prefixesDir: dir, bindInterface: "lo"}
	speaker, err := newSpeakerFor(opts, clientset, factory, pools, "node-a", slog.Default(), nil)
	require.NoError(t, err)
	assert.Nil(t, speaker)
	_, statErr := os.Stat(dir)
	assert.True(t, os.IsNotExist(statErr), "disabled speaker must not create the prefixes dir")

	// An empty --prefixes-dir is what an allocator-only replica passes when
	// the node has no prefixes.d; it must not fail startup.
	opts.prefixesDir = ""
	speaker, err = newSpeakerFor(opts, clientset, factory, pools, "node-a", slog.Default(), nil)
	require.NoError(t, err)
	assert.Nil(t, speaker)
}

func TestNewSpeakerForCreatesPrefixesDirWhenEnabled(t *testing.T) {
	pools, err := ParsePoolSet([]string{"shared=10.110.0.0/24"}, nil)
	require.NoError(t, err)
	clientset := fake.NewSimpleClientset()
	factory := informers.NewSharedInformerFactory(clientset, 0)

	dir := filepath.Join(t.TempDir(), "prefixes.d")
	opts := &lbOptions{speaker: true, prefixesDir: dir}
	speaker, err := newSpeakerFor(opts, clientset, factory, pools, "node-a", slog.Default(), nil)
	require.NoError(t, err)
	assert.NotNil(t, speaker)
	assert.DirExists(t, dir)
}
