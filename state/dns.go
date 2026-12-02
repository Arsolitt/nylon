package state

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// defaultDNSAttemptTimeout bounds a single server attempt so a blackholed
// server cannot consume the budget of the servers that follow it.
const defaultDNSAttemptTimeout = 3 * time.Second

// DNSResolver performs Nylon's DNS lookups without changing net.DefaultResolver.
// A Nylon instance can therefore use its configured DNS servers independently
// from other instances in the same process.
type DNSResolver struct {
	resolver       *net.Resolver
	servers        []string
	perServer      []*net.Resolver
	attemptTimeout time.Duration // zero means defaultDNSAttemptTimeout
}

// CacheKey identifies the resolver's configuration. Two resolvers constructed
// with an equal server list and attempt timeout behave identically, so callers
// may use this key to share connection pools or HTTP clients between them.
func (r *DNSResolver) CacheKey() string {
	return fmt.Sprintf("%q|%d", r.servers, r.attemptTimeout)
}

func NewDNSResolver(servers []string) *DNSResolver {
	if len(servers) == 0 {
		return &DNSResolver{resolver: net.DefaultResolver}
	}

	servers = slices.Clone(servers)
	dns := &DNSResolver{
		servers:   servers,
		perServer: make([]*net.Resolver, len(servers)),
	}
	for i, server := range servers {
		dns.perServer[i] = &net.Resolver{
			PreferGo:     true,
			StrictErrors: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, server)
			},
		}
	}
	return dns
}

func (r *DNSResolver) ResolveName(ctx context.Context, host string) ([]netip.Addr, error) {
	if len(r.perServer) == 0 {
		ips, err := r.resolver.LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		return parseHostAddresses(ips), nil
	}

	var errs []error
	for i, resolver := range r.perServer {
		attemptCtx, cancel := context.WithTimeout(ctx, r.attemptTimeoutOrDefault())
		ips, err := resolver.LookupHost(attemptCtx, host)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("server %s: %w", r.servers[i], err))
			continue
		}
		return parseHostAddresses(ips), nil
	}
	return nil, fmt.Errorf("DNS lookup for %q failed on all servers: %w", host, errors.Join(errs...))
}

func (r *DNSResolver) ResolveSRV(ctx context.Context, service, proto, name string) (string, uint16, error) {
	if len(r.perServer) == 0 {
		_, records, err := r.resolver.LookupSRV(ctx, service, proto, name)
		if err != nil {
			return "", 0, err
		}
		if len(records) == 0 {
			return "", 0, fmt.Errorf("no SRV records found")
		}
		return strings.TrimSuffix(records[0].Target, "."), records[0].Port, nil
	}

	var errs []error
	for i, resolver := range r.perServer {
		attemptCtx, cancel := context.WithTimeout(ctx, r.attemptTimeoutOrDefault())
		_, records, err := resolver.LookupSRV(attemptCtx, service, proto, name)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("server %s: %w", r.servers[i], err))
			continue
		}
		if len(records) == 0 {
			errs = append(errs, fmt.Errorf("server %s: no SRV records found", r.servers[i]))
			continue
		}
		return strings.TrimSuffix(records[0].Target, "."), records[0].Port, nil
	}
	return "", 0, fmt.Errorf("SRV lookup for %s.%s.%s failed on all servers: %w", service, proto, name, errors.Join(errs...))
}

// DialContext resolves address through this Nylon instance's configured DNS
// servers before dialing it.
func (r *DNSResolver) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := r.ResolveName(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", host)
	}

	var dialErr error
	var dialer net.Dialer
	for _, addr := range addrs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErr = errors.Join(dialErr, err)
	}
	return nil, fmt.Errorf("failed to dial %s: %w", address, dialErr)
}

func (r *DNSResolver) attemptTimeoutOrDefault() time.Duration {
	if r.attemptTimeout > 0 {
		return r.attemptTimeout
	}
	return defaultDNSAttemptTimeout
}

func parseHostAddresses(ips []string) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if addr, err := netip.ParseAddr(ip); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}
