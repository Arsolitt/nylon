package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckForConfigUpdatesReturnsNilWithoutDist(t *testing.T) {
	n := &Nylon{}
	require.NoError(t, checkForConfigUpdates(n))
}

func TestRedactRepoURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "strips userinfo query and fragment",
			in:   "https://user:pass@example.com/bundle.yaml?sig=secret&other=1#frag",
			want: "https://example.com/bundle.yaml",
		},
		{
			name: "keeps plain url",
			in:   "https://example.com/bundle.yaml",
			want: "https://example.com/bundle.yaml",
		},
		{
			name: "keeps port",
			in:   "https://example.com:8443/path?token=abc",
			want: "https://example.com:8443/path",
		},
		{
			name: "strips query from file url",
			in:   "file:/etc/nylon/central.yaml?x=1",
			want: "file:/etc/nylon/central.yaml",
		},
		{
			name: "invalid url is not echoed",
			in:   "http://user:pass@[::1",
			want: "<invalid repo url>",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, redactRepoURL(tt.in))
		})
	}
}

func TestWriteFileAtomicReplacesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "central.yaml")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0600))

	require.NoError(t, writeFileAtomic(path, []byte("new"), 0640))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(data))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "temporary file must not be left behind")
}

func TestWriteFileAtomicFailureKeepsDestination(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "readonly")
	require.NoError(t, os.Mkdir(sub, 0700))
	path := filepath.Join(sub, "central.yaml")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0600))

	require.NoError(t, os.Chmod(sub, 0500))
	t.Cleanup(func() { _ = os.Chmod(sub, 0700) })
	if err := os.WriteFile(filepath.Join(sub, "probe"), []byte("x"), 0600); err == nil {
		_ = os.Remove(filepath.Join(sub, "probe"))
		t.Skip("directory permissions are not enforced for this user")
	}

	require.Error(t, writeFileAtomic(path, []byte("new"), 0600))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "old", string(data), "failed write must not truncate the old file")

	entries, err := os.ReadDir(sub)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "temporary file must be removed on failure")
}

func TestWriteFileAtomicRenameFailureCleansTemp(t *testing.T) {
	dir := t.TempDir()
	// Renaming a regular file over a non-empty directory fails on every
	// platform supported by the test suite, including when running as root.
	dst := filepath.Join(dir, "central.yaml")
	require.NoError(t, os.Mkdir(dst, 0700))
	keep := filepath.Join(dst, "keep")
	require.NoError(t, os.WriteFile(keep, []byte("old"), 0600))

	require.Error(t, writeFileAtomic(dst, []byte("new"), 0600))

	data, err := os.ReadFile(keep)
	require.NoError(t, err)
	assert.Equal(t, "old", string(data))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "temporary file must be removed on failure")
}

func TestFetchConfigRejectsRedirect(t *testing.T) {
	var followed atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bundle" {
			followed.Store(true)
			_, _ = w.Write([]byte("bundle"))
			return
		}
		http.Redirect(w, r, "/bundle", http.StatusFound)
	}))
	defer ts.Close()

	_, err := fetchConfig(context.Background(), ts.URL+"/repo", state.NyPublicKey{}, 1<<20, state.NewDNSResolver(nil))
	require.Error(t, err)
	assert.False(t, followed.Load(), "redirect target must not be fetched")
	assert.Contains(t, err.Error(), "unexpected status")
}

func TestFetchConfigContextDeadlineCancelsFetch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := fetchConfig(ctx, ts.URL+"/bundle", state.NyPublicKey{}, 1<<20, state.NewDNSResolver(nil))
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)
}

func TestFetchConfigErrorRedactsURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	repo := strings.Replace(ts.URL, "http://", "http://user:pass@", 1) + "/bundle?token=supersecret"
	_, err := fetchConfig(context.Background(), repo, state.NyPublicKey{}, 1<<20, state.NewDNSResolver(nil))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "pass")
	assert.NotContains(t, err.Error(), "supersecret")
}

func TestFetchConfigParseErrorRedactsURL(t *testing.T) {
	_, err := fetchConfig(context.Background(), "http://user:pass@[::1/bundle?token=supersecret", state.NyPublicKey{}, 1<<20, state.NewDNSResolver(nil))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "pass")
	assert.NotContains(t, err.Error(), "supersecret")
}

func TestFetchConfigTransportErrorRedactsURL(t *testing.T) {
	// 127.0.0.1:1 is not served; the transport error must not echo the
	// userinfo or the query string that net/http embeds in *url.Error.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	repo := "http://user:pass@127.0.0.1:1/bundle?token=supersecret"
	_, err := fetchConfig(ctx, repo, state.NyPublicKey{}, 1<<20, state.NewDNSResolver(nil))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "pass")
	assert.NotContains(t, err.Error(), "supersecret")
}

// distClientCacheEntriesForTest counts cached config clients stored under key.
func distClientCacheEntriesForTest(key string) int {
	count := 0
	configClients.Range(func(k, _ any) bool {
		if cachedKey, ok := k.(string); ok && cachedKey == key {
			count++
		}
		return true
	})
	return count
}

func TestConfigFetchClientReusesClientForEqualResolvers(t *testing.T) {
	servers := []string{"192.0.2.53:53", "192.0.2.54:53"}
	first := configFetchClient(state.NewDNSResolver(servers))
	second := configFetchClient(state.NewDNSResolver(servers))
	assert.Same(t, first, second, "equal resolver configurations must share one client")
}

func TestConfigFetchClientSeparatesDistinctResolvers(t *testing.T) {
	first := configFetchClient(state.NewDNSResolver([]string{"192.0.2.53:53"}))
	second := configFetchClient(state.NewDNSResolver([]string{"192.0.2.54:53"}))
	defaultClient := configFetchClient(state.NewDNSResolver(nil))

	assert.NotSame(t, first, second, "distinct server lists must not share a client")
	assert.NotSame(t, first, defaultClient, "the default resolver must not share a configured client's cache entry")
	assert.Equal(t, 1, distClientCacheEntriesForTest(state.NewDNSResolver([]string{"192.0.2.53:53"}).CacheKey()))
	assert.Equal(t, 1, distClientCacheEntriesForTest(state.NewDNSResolver([]string{"192.0.2.54:53"}).CacheKey()))
}

func TestConfigFetchClientCacheBoundedForRepeatedFetches(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bundle"))
	}))
	defer ts.Close()

	servers := []string{"192.0.2.100:53", "192.0.2.101:53"}
	key := state.NewDNSResolver(servers).CacheKey()

	var client *http.Client
	for i := 0; i < 25; i++ {
		// fetchConfig builds a fresh resolver per fetch; the cache must not
		// accumulate an entry per call.
		_, _ = fetchConfig(context.Background(), ts.URL+"/bundle", state.NyPublicKey{}, 1<<20, state.NewDNSResolver(servers))
		current := configFetchClient(state.NewDNSResolver(servers))
		if client == nil {
			client = current
			continue
		}
		assert.Same(t, client, current)
	}
	assert.Equal(t, 1, distClientCacheEntriesForTest(key), "repeated fetches must reuse a single cache entry")
}
