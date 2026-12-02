package state

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type dnsLookup interface {
	ResolveName(ctx context.Context, host string) ([]netip.Addr, error)
	ResolveSRV(ctx context.Context, service, proto, name string) (string, uint16, error)
}

// EndpointResolver centrally owns resolved endpoint state for a Nylon instance.
// Cache entries are shared by every link configured with the same address.
type EndpointResolver struct {
	dns     dnsLookup
	mu      sync.RWMutex
	cache   map[string]*endpointResolution
	timeout time.Duration // zero means defaultEndpointResolveTimeout
}

// defaultEndpointResolveTimeout bounds the SRV phase and the A/AAAA fallback
// separately, so a slow SRV query cannot expire the fallback budget.
const defaultEndpointResolveTimeout = 5 * time.Second

type endpointResolution struct {
	mu      sync.RWMutex
	refresh sync.Mutex
	value   netip.AddrPort
	updated time.Time
}

func NewEndpointResolver(dns *DNSResolver) *EndpointResolver {
	if dns == nil {
		dns = NewDNSResolver(nil)
	}
	return newEndpointResolver(dns)
}

func newEndpointResolver(dns dnsLookup) *EndpointResolver {
	return &EndpointResolver{
		dns:   dns,
		cache: make(map[string]*endpointResolution),
	}
}

func (r *EndpointResolver) Resolve(endpoint string, expiry time.Duration) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddrPort(endpoint); err == nil {
		return addr, nil
	}

	entry := r.entry(endpoint)
	entry.mu.RLock()
	value, updated := entry.value, entry.updated
	entry.mu.RUnlock()
	if value.IsValid() && time.Since(updated) < expiry {
		return value, nil
	}

	host, port, err := parseEndpoint(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}

	// Only one goroutine refreshes an endpoint at a time, but do not hold the
	// value lock while doing DNS I/O. Dispatch-path readers must be able to keep
	// using the last successful resolution while a refresh is in flight.
	entry.refresh.Lock()
	defer entry.refresh.Unlock()
	entry.mu.RLock()
	value, updated = entry.value, entry.updated
	entry.mu.RUnlock()
	if value.IsValid() && time.Since(updated) < expiry {
		return value, nil
	}

	srvCtx, srvCancel := context.WithTimeout(context.Background(), r.timeoutOrDefault())
	if target, srvPort, err := r.dns.ResolveSRV(srvCtx, "nylon", "udp", host); err == nil {
		if addrs, err := r.dns.ResolveName(srvCtx, target); err == nil && len(addrs) > 0 {
			srvCancel()
			value = netip.AddrPortFrom(addrs[0], srvPort)
			entry.mu.Lock()
			entry.updated = time.Now()
			entry.value = value
			entry.mu.Unlock()
			return value, nil
		}
	}
	srvCancel()

	nameCtx, nameCancel := context.WithTimeout(context.Background(), r.timeoutOrDefault())
	defer nameCancel()
	addrs, err := r.dns.ResolveName(nameCtx, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no addresses found for %s", host)
	}

	value = netip.AddrPortFrom(addrs[0], port)
	entry.mu.Lock()
	entry.updated = time.Now()
	entry.value = value
	entry.mu.Unlock()
	return value, nil
}

func (r *EndpointResolver) Get(endpoint string) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddrPort(endpoint); err == nil {
		return addr, nil
	}

	r.mu.RLock()
	entry := r.cache[endpoint]
	r.mu.RUnlock()
	if entry == nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint not resolved")
	}

	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if entry.value.IsValid() {
		return entry.value, nil
	}
	return netip.AddrPort{}, fmt.Errorf("endpoint not resolved")
}

// Expire makes the next Resolve refresh an endpoint while preserving the last
// usable value until that refresh succeeds.
func (r *EndpointResolver) Expire(endpoint string) {
	r.mu.RLock()
	entry := r.cache[endpoint]
	r.mu.RUnlock()
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.updated = time.Time{}
	entry.mu.Unlock()
}

// Retain removes cached resolutions for addresses no longer present in runtime
// state. In-flight resolutions may finish using a removed entry, but it will no
// longer be reachable from the central cache.
func (r *EndpointResolver) Retain(addresses map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for address := range r.cache {
		if _, ok := addresses[address]; !ok {
			delete(r.cache, address)
		}
	}
}

func (r *EndpointResolver) entry(endpoint string) *endpointResolution {
	r.mu.RLock()
	entry := r.cache[endpoint]
	r.mu.RUnlock()
	if entry != nil {
		return entry
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if entry = r.cache[endpoint]; entry == nil {
		entry = new(endpointResolution)
		r.cache[endpoint] = entry
	}
	return entry
}

func parseEndpoint(value string) (host string, port uint16, err error) {
	if value == "" {
		return "", 0, fmt.Errorf("endpoint is empty")
	}
	if strings.Contains(value, "://") {
		return "", 0, fmt.Errorf("invalid endpoint %q", value)
	}
	if addr, err := netip.ParseAddrPort(value); err == nil {
		if addr.Port() == 0 {
			return "", 0, fmt.Errorf("invalid endpoint %q: port must be between 1 and 65535", value)
		}
		return addr.Addr().String(), addr.Port(), nil
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.String(), uint16(DefaultPort), nil
	}

	host, portString, splitErr := net.SplitHostPort(value)
	if splitErr != nil {
		if strings.Contains(value, ":") {
			return "", 0, fmt.Errorf("invalid endpoint %q: %w", value, splitErr)
		}
		if err := validateEndpointHost(value); err != nil {
			return "", 0, fmt.Errorf("invalid endpoint %q: %w", value, err)
		}
		return value, uint16(DefaultPort), nil
	}
	portValue, err := strconv.ParseUint(portString, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port: %w", err)
	}
	if portValue == 0 {
		return "", 0, fmt.Errorf("invalid endpoint %q: port must be between 1 and 65535", value)
	}
	if err := validateEndpointHost(host); err != nil {
		return "", 0, fmt.Errorf("invalid endpoint %q: %w", value, err)
	}
	return host, uint16(portValue), nil
}

func validateEndpointHost(host string) error {
	if host == "" {
		return fmt.Errorf("host is empty")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}

	name := strings.TrimSuffix(host, ".")
	if name == "" {
		return fmt.Errorf("invalid hostname")
	}
	if len(name) > 253 {
		return fmt.Errorf("invalid hostname: longer than 253 bytes")
	}
	numeric := true
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid hostname: label length must be between 1 and 63 bytes")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname: label must not start or end with a hyphen")
		}
		for i := range label {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				numeric = false
			case c >= '0' && c <= '9':
			default:
				return fmt.Errorf("invalid hostname: character %q is not allowed", c)
			}
		}
	}
	if numeric {
		return fmt.Errorf("invalid hostname: numeric host is not an IP address")
	}
	return nil
}

func (r *EndpointResolver) timeoutOrDefault() time.Duration {
	if r.timeout > 0 {
		return r.timeout
	}
	return defaultEndpointResolveTimeout
}
