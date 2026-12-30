package state

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func networkHTTPSpec(target string) HealthSpec {
	return HealthSpec{HealthProfile: HealthProfile{
		Type: "http", URL: target, Method: http.MethodGet,
		ConnectTimeout: new(time.Second), MaxBodyBytes: new(4096),
		ExpectedStatus: HealthStatuses{200}, Redirects: "none",
	}}
}

func checkNetwork(t *testing.T, probe healthProbe, reason string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	metric, got := probe.check(ctx)
	require.Equal(t, reason, got)
	if reason == "" {
		require.NotEqual(t, uint32(INF), metric)
	} else {
		require.Equal(t, uint32(INF), metric)
	}
}

func TestNetworkHTTPResponse(t *testing.T) {
	for _, code := range []int{401, 403, 500, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(code)
			}))
			defer srv.Close()
			spec := networkHTTPSpec(srv.URL)
			p := newNetworkProbe(spec, nil)
			defer p.close()
			checkNetwork(t, p, "unexpected_status")
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, " ok\n")
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name   string
		method string
		body   *string
		limit  int
		reason string
	}{
		{"trimmed exact limit", "GET", new("ok"), 4, ""},
		{"not substring", "GET", new("o"), 4, "body_mismatch"},
		{"oversized matching prefix", "GET", new("ok"), 3, "body_too_large"},
		{"status only", "GET", nil, 1, ""},
		{"head", "HEAD", nil, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := networkHTTPSpec(srv.URL)
			spec.Method, spec.ExpectedBody, spec.MaxBodyBytes = tc.method, tc.body, &tc.limit
			if tc.method == "HEAD" {
				spec.ExpectedStatus = HealthStatuses{201, 204}
			}
			p := newNetworkProbe(spec, nil)
			defer p.close()
			checkNetwork(t, p, tc.reason)
		})
	}
}

func TestNetworkHTTPStalledBody(t *testing.T) {
	started := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
		w.(http.Flusher).Flush()
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	spec := networkHTTPSpec(srv.URL)
	spec.ExpectedBody = new("ok")
	p := newNetworkProbe(spec, nil)
	defer p.close()
	for _, reason := range []string{"canceled", "timeout"} {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		done := make(chan string, 1)
		go func() {
			_, got := p.check(ctx)
			done <- got
		}()
		select {
		case <-started:
		case <-ctx.Done():
			cancel()
			t.Fatal("server did not send response headers")
		}
		if reason == "canceled" {
			cancel()
		}
		select {
		case got := <-done:
			cancel()
			require.Equal(t, reason, got)
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("stalled body kept probe running")
		}
	}
}

func TestNetworkHTTPRedirects(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/other":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/":
			w.WriteHeader(http.StatusOK)
		default:
			http.Redirect(w, r, r.URL.Path[:len(r.URL.Path)-1], http.StatusFound)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct{ path, redirects, reason string }{
		{"/a", "none", "unexpected_status"},
		{"/abc", "same_origin", ""},
		{"/abcd", "same_origin", "unexpected_status"},
		{"/other", "same_origin", "unexpected_status"},
	} {
		spec := networkHTTPSpec(srv.URL + tc.path)
		spec.Redirects = tc.redirects
		p := newNetworkProbe(spec, nil)
		checkNetwork(t, p, tc.reason)
		p.close()
	}
	require.Zero(t, otherHits.Load())
	spec := networkHTTPSpec(srv.URL + "/other")
	spec.Legacy = true
	p := newNetworkProbe(spec, nil)
	defer p.close()
	checkNetwork(t, p, "")
	require.Equal(t, int32(1), otherHits.Load())
}

func TestNetworkLocalProfileIgnoresProxy(t *testing.T) {
	// ProxyFromEnvironment snapshots the first environment process-wide.
	if target := os.Getenv("NYLON_HEALTH_TEST_TARGET"); target != "" {
		dns := NewDNSResolver([]string{os.Getenv("NYLON_HEALTH_TEST_DNS")})
		spec := networkHTTPSpec(target)
		spec.Profile = "local"
		p := newNetworkProbe(spec, dns)
		defer p.close()
		checkNetwork(t, p, "")
		spec.Profile, spec.Legacy = "", true
		legacy := newNetworkProbe(spec, dns)
		defer legacy.close()
		checkNetwork(t, legacy, "unexpected_status")
		return
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	server := startDNSResponder(t, netip.MustParseAddr("127.0.0.1"))
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestNetworkLocalProfileIgnoresProxy$")
	cmd.Env = []string{
		"HTTP_PROXY=" + proxy.URL, "NYLON_HEALTH_TEST_DNS=" + server,
		"NYLON_HEALTH_TEST_TARGET=" + strings.Replace(srv.URL, "127.0.0.1", "service.test", 1),
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
}

func TestNetworkManagedDNSAndRedirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer srv.Close()
	loopback := netip.MustParseAddr("127.0.0.1")
	dns := NewDNSResolver([]string{startDNSResponder(t, loopback)})
	target := strings.Replace(srv.URL, "127.0.0.1", "service.test", 1)
	for _, kind := range []string{"http", "tcp"} {
		spec := networkHTTPSpec(target)
		spec.Type, spec.Address = kind, strings.TrimPrefix(target, "http://")
		spec.Managed = []netip.Addr{loopback}
		p := newNetworkProbe(spec, dns)
		checkNetwork(t, p, "managed_target")
		p.close()
	}
	require.Zero(t, hits.Load())

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}))
	defer redirect.Close()
	spec := networkHTTPSpec(redirect.URL)
	spec.Legacy = true
	spec.Managed = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	managedDNS := NewDNSResolver([]string{startDNSResponder(t, spec.Managed[0])})
	p := newNetworkProbe(spec, managedDNS)
	defer p.close()
	checkNetwork(t, p, "managed_target")
}

func TestNetworkTCPFamilies(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(addr, func(t *testing.T) {
			ln, err := net.Listen("tcp", addr)
			if err != nil && addr == "[::1]:0" {
				t.Skipf("no IPv6 loopback: %v", err)
			}
			require.NoError(t, err)
			defer func() { _ = ln.Close() }()
			spec := HealthSpec{HealthProfile: HealthProfile{Type: "tcp", Address: ln.Addr().String(), ConnectTimeout: new(time.Second)}}
			p := newNetworkProbe(spec, nil)
			defer p.close()
			checkNetwork(t, p, "")
			conn, err := ln.Accept()
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
			_, err = conn.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			spec.TLS, spec.ConnectTimeout = &HealthTLS{}, new(100*time.Millisecond)
			secure := newNetworkProbe(spec, nil)
			defer secure.close()
			checkNetwork(t, secure, "timeout")
		})
	}
}
