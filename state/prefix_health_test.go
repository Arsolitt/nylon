package state

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/stretchr/testify/assert"
)

func TestPrefixHealthSerialization(t *testing.T) {
	tests := []struct {
		name    string
		wrapper PrefixHealthWrapper
		yamlStr string
	}{
		{
			name: "StaticPrefixHealth",
			wrapper: PrefixHealthWrapper{
				PrefixHealth: &StaticPrefixHealth{
					Prefix: netip.MustParsePrefix("10.0.0.0/24"),
					Metric: 100,
				},
			},
			yamlStr: `type: static
prefix: 10.0.0.0/24
metric: 100
`,
		},
		{
			name: "PingPrefixHealth",
			wrapper: PrefixHealthWrapper{
				PrefixHealth: &PingPrefixHealth{
					Prefix:      netip.MustParsePrefix("192.168.1.0/24"),
					Addr:        netip.MustParseAddr("8.8.8.8"),
					MaxFailures: new(3),
					Delay:       new(10 * time.Second),
				},
			},
			yamlStr: `type: ping
prefix: 192.168.1.0/24
addr: 8.8.8.8
max_failures: 3
delay: 10s
`,
		},
		{
			name: "HTTPPrefixHealth",
			wrapper: PrefixHealthWrapper{
				PrefixHealth: &HTTPPrefixHealth{
					Prefix: netip.MustParsePrefix("172.16.0.0/16"),
					URL:    "http://example.com/health",
					Delay:  new(5 * time.Second),
				},
			},
			yamlStr: `type: http
prefix: 172.16.0.0/16
url: http://example.com/health
delay: 5s
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name+" Marshal", func(t *testing.T) {
			data, err := yaml.Marshal(&tt.wrapper)
			assert.NoError(t, err)
			assert.YAMLEq(t, tt.yamlStr, string(data))
		})

		t.Run(tt.name+" Unmarshal", func(t *testing.T) {
			var wrapper PrefixHealthWrapper
			err := yaml.Unmarshal([]byte(tt.yamlStr), &wrapper)
			assert.NoError(t, err)
			assert.NotNil(t, wrapper.PrefixHealth)
			assert.Equal(t, tt.wrapper.GetPrefix(), wrapper.GetPrefix())
		})

		t.Run(tt.name+" RoundTrip", func(t *testing.T) {
			// Marshal
			data, err := yaml.Marshal(&tt.wrapper)
			assert.NoError(t, err)

			// Unmarshal
			var wrapper PrefixHealthWrapper
			err = yaml.Unmarshal(data, &wrapper)
			assert.NoError(t, err)

			// Verify
			assert.Equal(t, tt.wrapper.GetPrefix(), wrapper.GetPrefix())

			switch orig := tt.wrapper.PrefixHealth.(type) {
			case *StaticPrefixHealth:
				result, ok := wrapper.PrefixHealth.(*StaticPrefixHealth)
				assert.True(t, ok)
				assert.Equal(t, orig.Metric, result.Metric)
			case *PingPrefixHealth:
				result, ok := wrapper.PrefixHealth.(*PingPrefixHealth)
				assert.True(t, ok)
				assert.Equal(t, orig.Addr, result.Addr)
				assert.Equal(t, orig.MaxFailures, result.MaxFailures)
				assert.Equal(t, orig.Delay, result.Delay)
			case *HTTPPrefixHealth:
				result, ok := wrapper.PrefixHealth.(*HTTPPrefixHealth)
				assert.True(t, ok)
				assert.Equal(t, orig.URL, result.URL)
				assert.Equal(t, orig.Delay, result.Delay)
			}
		})
	}
}

func TestHTTPPrefixHealthMetricOverridePreservesFailures(t *testing.T) {
	var healthy atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte("ready"))
	}))
	defer server.Close()

	for _, metric := range []uint32{0, 10} {
		healthy.Store(false)
		cfg := PrefixHealthWrapper{&HTTPPrefixHealth{
			Prefix: netip.MustParsePrefix("172.16.0.0/16"), URL: server.URL,
			Delay: new(10 * time.Millisecond), Timeout: new(time.Second), Metric: &metric,
		}}
		m := cfg.NewMonitor(nil, nil, NewDNSResolver(nil))
		defer m.Stop()
		for _, up := range []bool{false, true, false} {
			healthy.Store(up)
			want, status := uint32(INF), "unhealthy"
			if up {
				want, status = metric, "healthy"
			}
			assert.Eventually(t, func() bool {
				s := m.Snapshot()
				return s.Status == status && s.Metric == want && m.GetMetric() == want
			}, time.Second, time.Millisecond)
		}
		m.Stop()
	}
}

func TestHTTPPrefixHealthReleasesUnconsumedBody(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			released := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte("oversize"))
				w.(http.Flusher).Flush()
				<-req.Context().Done()
				close(released)
			}))
			defer server.Close()
			cfg := PrefixHealthWrapper{&HTTPPrefixHealth{
				Prefix: netip.MustParsePrefix("192.0.2.1/32"), URL: server.URL,
				Delay: new(30 * time.Second), Timeout: new(10 * time.Second), MaxBodyBytes: new(1),
			}}
			spec, _, err := cfg.Resolve(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			scheduler := NewHealthScheduler(t.Context(), HealthLimits{Jitter: new(0.0)}, NewDNSResolver(nil), nil)
			m := scheduler.Start(spec)
			defer scheduler.Wait()
			defer m.Stop()
			select {
			case <-released:
			case <-time.After(time.Second):
				t.Fatal("server still waiting for the client to release the response")
			}
		})
	}
}

func TestPingPrefixHealthSetupErrorDemotes(t *testing.T) {
	cfg := PrefixHealthWrapper{&PingPrefixHealth{
		Prefix: netip.MustParsePrefix("10.0.0.0/24"), Addr: netip.MustParseAddr("10.0.0.1"),
		BindIf: "nylon-test0", Delay: new(10 * time.Millisecond), MaxFailures: new(1), Metric: new(uint32(10)),
	}}
	m := cfg.NewMonitor(nil, nil, NewDNSResolver(nil))
	defer m.Stop()
	assert.Eventually(t, func() bool {
		s := m.Snapshot()
		return s.Status == "unhealthy" && s.Failures > 0 && m.GetMetric() == INF
	}, time.Second, time.Millisecond)
}

func TestPrefixHealthWrapperNilGetPrefix(t *testing.T) {
	assert.Equal(t, netip.Prefix{}, PrefixHealthWrapper{}.GetPrefix())
}
