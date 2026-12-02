package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

const configFetchTimeout = 30 * time.Second

// configClients caches one bounded HTTP client per DNS resolver
// configuration. Config fetches reuse the same client instead of building one
// per tick, and the map is bounded by the number of distinct configurations
// rather than by the number of fetches.
var configClients sync.Map

func configFetchClient(resolver *state.DNSResolver) *http.Client {
	key := resolver.CacheKey()
	if client, ok := configClients.Load(key); ok {
		return client.(*http.Client)
	}
	client := &http.Client{
		Timeout: configFetchTimeout,
		Transport: &http.Transport{
			DialContext: resolver.DialContext,
		},
		// Config bundles are signed for an exact repository URL: following a
		// redirect could downgrade the scheme or move to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	actual, _ := configClients.LoadOrStore(key, client)
	return actual.(*http.Client)
}

// redactRepoURL strips credentials and the query string before a repository
// URL reaches a log line or an error message.
func redactRepoURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid repo url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// fetchError renders a fetch failure with the redacted URL while keeping the
// underlying cause for errors.Is/As. net/http wraps transport failures in
// *url.Error, whose message embeds the full request URL, query string included.
type fetchError struct {
	msg   string
	cause error
}

func (e *fetchError) Error() string { return e.msg }

func (e *fetchError) Unwrap() error { return e.cause }

func newFetchError(action, redacted string, err error) error {
	cause := err
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		cause = urlErr.Err
	}
	return &fetchError{
		msg:   fmt.Sprintf("%s %s: %v", action, redacted, cause),
		cause: cause,
	}
}

// fetches and unbundles central config from url
func FetchConfig(repoStr string, key state.NyPublicKey, maxSize int64) (*state.CentralCfg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), configFetchTimeout)
	defer cancel()
	return fetchConfig(ctx, repoStr, key, maxSize, state.NewDNSResolver(nil))
}

func fetchConfig(ctx context.Context, repoStr string, key state.NyPublicKey, maxSize int64, resolver *state.DNSResolver) (*state.CentralCfg, error) {
	redacted := redactRepoURL(repoStr)
	repo, err := url.Parse(repoStr)
	if err != nil {
		return nil, newFetchError("failed to parse repo URL", redacted, err)
	}
	var cfgBody []byte

	switch repo.Scheme {
	case "file":
		file, err := os.ReadFile(repo.Opaque)
		if err != nil {
			return nil, fmt.Errorf("failed to read file %s: %w", redacted, err)
		}
		cfgBody = file
	case "http", "https":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, repo.String(), nil)
		if err != nil {
			return nil, newFetchError("failed to build config request for", redacted, err)
		}
		res, err := configFetchClient(resolver).Do(req)
		if err != nil {
			return nil, newFetchError("failed to fetch", redacted, err)
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			return nil, fmt.Errorf("failed to fetch %s: unexpected status %s", redacted, res.Status)
		}
		cfgBody, err = io.ReadAll(io.LimitReader(res.Body, maxSize))
		if err != nil {
			_ = res.Body.Close()
			return nil, fmt.Errorf("failed to read response from %s: %w", redacted, err)
		}
		err = res.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to close response from %s: %w", redacted, err)
		}
	default:
		return nil, fmt.Errorf("unsupported config repo scheme %q in %s", repo.Scheme, redacted)
	}

	config, err := state.UnbundleConfig(string(cfgBody), key)
	if err != nil {
		return nil, fmt.Errorf("failed to unbundle config from %s: %w", redacted, err)
	}
	return config, nil
}

// writeFileAtomic writes data to path via a synced temporary file in the same
// directory and renames it into place, so an interrupted write never leaves a
// truncated config behind. The rename replaces a symlink at path with a
// regular file instead of following it.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nylon-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	removeTemp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		removeTemp()
		return err
	}
	if err := tmp.Sync(); err != nil {
		removeTemp()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// responsible for central config distribution
func checkForConfigUpdates(n *Nylon) error {
	if n.CentralCfg.Dist == nil {
		return nil
	}
	key := n.CentralCfg.Dist.Key
	currentTimestamp := n.Timestamp
	repos := slices.Clone(n.CentralCfg.Dist.Repos)
	for _, repoStr := range repos {
		// A stalled repository must not accumulate one goroutine and socket
		// per tick: skip it while its previous fetch is still running.
		if _, running := n.distFetches.LoadOrStore(repoStr, struct{}{}); running {
			n.Log.Debug("config update fetch already in progress, skipping", "repo", redactRepoURL(repoStr))
			continue
		}
		go func(repo string) {
			defer n.distFetches.Delete(repo)
			redacted := redactRepoURL(repo)
			err := func() error {
				config, err := fetchConfig(n.Context, repo, key, n.MaxConfigSize, n.DNSResolver)
				if err != nil {
					return err
				}
				if config.Timestamp <= currentTimestamp {
					if n.DBG_log_repo_updates {
						n.Log.Debug("found old update bundle, skipping", "repo", redacted)
					}
					return nil
				}
				n.Dispatch(func() error {
					if config.Timestamp <= n.Timestamp {
						return nil
					}
					n.Log.Info("Found a new config update in repo", "repo", redacted)
					result, err := n.ApplyCentralConfig(config)
					if err != nil {
						if result != ApplyApplied {
							n.Log.Error("failed to apply central config update", "repo", redacted, "result", result, "err", err)
							return nil
						}
						n.Log.Warn("central config applied with incomplete runtime reconciliation; will retry", "repo", redacted, "err", err)
					}
					if n.ConfigPath != "" {
						bytes, err := yaml.Marshal(config)
						if err != nil {
							n.Log.Error("Error marshalling new config", "err", err.Error())
							return nil
						}
						if err := writeFileAtomic(n.ConfigPath, bytes, 0600); err != nil {
							n.Log.Error("Error writing new config", "err", err.Error())
						}
					}
					return nil
				})
				return nil
			}()
			if err != nil {
				n.Log.Error("Error updating config", "err", err.Error())
			}
		}(repoStr)
	}
	return nil
}
