package state

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

type networkProbe struct {
	spec     HealthSpec
	resolver *DNSResolver
	client   *http.Client
	creds    healthCredentials
}

func newNetworkProbe(spec HealthSpec, resolver *DNSResolver) healthProbe {
	if resolver == nil {
		resolver = NewDNSResolver(nil)
	}
	return &networkProbe{spec: spec, resolver: resolver}
}

func (p *networkProbe) close() {
	if p.client != nil {
		p.client.CloseIdleConnections()
		p.client = nil
	}
}

func (p *networkProbe) check(ctx context.Context) (uint32, string) {
	if p.spec.TLS != nil {
		changed, err := p.creds.refresh(p.spec.TLS)
		if changed || err != nil {
			p.close()
		}
		if err != nil {
			return INF, "tls_error"
		}
	}
	start := time.Now()
	var reason string
	if p.spec.Type == "tcp" {
		conn, err := p.connect(ctx, "tcp", p.spec.Address, p.creds.config)
		if err != nil {
			reason = networkFailure(err)
		} else {
			_ = conn.Close()
		}
	} else {
		reason = p.request(ctx)
	}
	if ctx.Err() != nil {
		return INF, networkFailure(ctx.Err())
	}
	if reason != "" {
		return INF, reason
	}
	return DurationToMetric(time.Since(start)), ""
}

var (
	errManagedTarget = errors.New("managed health target")
	errHealthTLS     = errors.New("health TLS handshake failed")
)

func networkFailure(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, errManagedTarget):
		return "managed_target"
	case errors.Is(err, errHealthTLS):
		return "tls_error"
	default:
		return "network_error"
	}
}

// net/http detaches pending dials from request cancellation to populate its
// idle pool. A health round instead owns its entire connection budget.
type healthRoundKey struct{}

func (p *networkProbe) connect(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error) {
	if round, ok := ctx.Value(healthRoundKey{}).(context.Context); ok {
		ctx = round
	}
	ctx, cancel := context.WithTimeout(ctx, *p.spec.ConnectTimeout)
	defer cancel()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := p.resolver.ResolveName(ctx, host)
	if err != nil {
		return nil, err
	}
	// Reject the whole answer before dialing, then pin the checked IPs. A
	// second hostname lookup could yield a managed VIP after the check.
	for _, addr := range addrs {
		if slices.Contains(p.spec.Managed, addr.WithZone("").Unmap()) {
			return nil, errManagedTarget
		}
	}
	var dialer net.Dialer
	for _, addr := range addrs {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if dialErr != nil {
			err = dialErr
			continue
		}
		if config == nil {
			return conn, nil
		}
		if config.ServerName == "" {
			config = config.Clone()
			config.ServerName = host
		}
		secure := tls.Client(conn, config)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, errors.Join(errHealthTLS, err)
		}
		return secure, nil
	}
	if err == nil {
		err = errors.New("no health target addresses")
	}
	return nil, err
}

func (p *networkProbe) httpClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.connect(ctx, network, address, nil)
	}
	transport.TLSHandshakeTimeout = *p.spec.ConnectTimeout
	client := &http.Client{Transport: transport}
	// A proxy performs its own target resolution, bypassing the VIP guard.
	if p.spec.Legacy && len(p.spec.Managed) == 0 {
		return client
	}
	transport.Proxy = nil
	config := p.creds.config
	if config == nil {
		config = &tls.Config{}
	}
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return p.connect(ctx, network, address, config)
	}
	if !p.spec.Legacy {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if p.spec.Redirects == "same_origin" && len(via) <= 3 && sameHealthOrigin(via[0].URL, req.URL) {
				return nil
			}
			return http.ErrUseLastResponse
		}
	}
	return client
}

func sameHealthOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if v := u.Port(); v != "" {
			return v
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return b.User == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func (p *networkProbe) request(ctx context.Context) string {
	if p.client == nil {
		p.client = p.httpClient()
	}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, healthRoundKey{}, ctx), p.spec.Method, p.spec.URL, nil)
	if err != nil {
		return "config_error"
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return networkFailure(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS != nil && time.Now().After(resp.TLS.PeerCertificates[0].NotAfter) {
		p.close()
		return "tls_error"
	}
	if !slices.Contains(p.spec.ExpectedStatus, resp.StatusCode) {
		return "unexpected_status"
	}
	limit := *p.spec.MaxBodyBytes
	if p.spec.ExpectedBody == nil {
		// Status-only probes may accept a larger body, but never drain it
		// indefinitely just to reuse the socket.
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(limit)+1)); err != nil {
			return networkFailure(err)
		}
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return networkFailure(err)
	}
	if len(body) > limit {
		return "body_too_large"
	}
	if string(bytes.TrimSpace(body)) != *p.spec.ExpectedBody {
		return "body_mismatch"
	}
	return ""
}
