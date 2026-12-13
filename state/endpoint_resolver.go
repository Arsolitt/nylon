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
// Cache entries are keyed by host, so every port of a host shares one
// resolution.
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
	addr    netip.Addr
	// srvPort is the port of the SRV record the address was resolved through,
	// 0 when the resolution used A/AAAA. An SRV record outranks the explicit
	// port of every endpoint of the host.
	srvPort uint16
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

	host, port, err := parseEndpoint(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}

	entry := r.entry(host)
	entry.mu.RLock()
	addr, srvPort, updated := entry.addr, entry.srvPort, entry.updated
	entry.mu.RUnlock()
	if addr.IsValid() && time.Since(updated) < expiry {
		return resolvedEndpoint(addr, srvPort, port), nil
	}

	// Only one goroutine refreshes a host at a time, but do not hold the value
	// lock while doing DNS I/O. Dispatch-path readers must be able to keep
	// using the last successful resolution while a refresh is in flight.
	entry.refresh.Lock()
	defer entry.refresh.Unlock()
	entry.mu.RLock()
	addr, srvPort, updated = entry.addr, entry.srvPort, entry.updated
	entry.mu.RUnlock()
	if addr.IsValid() && time.Since(updated) < expiry {
		return resolvedEndpoint(addr, srvPort, port), nil
	}

	srvCtx, srvCancel := context.WithTimeout(context.Background(), r.timeoutOrDefault())
	if target, recordPort, err := r.dns.ResolveSRV(srvCtx, "nylon", "udp", host); err == nil {
		if addrs, err := r.dns.ResolveName(srvCtx, target); err == nil && len(addrs) > 0 {
			srvCancel()
			entry.mu.Lock()
			entry.addr = addrs[0]
			entry.srvPort = recordPort
			entry.updated = time.Now()
			entry.mu.Unlock()
			return netip.AddrPortFrom(addrs[0], recordPort), nil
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

	entry.mu.Lock()
	entry.addr = addrs[0]
	entry.srvPort = 0
	entry.updated = time.Now()
	entry.mu.Unlock()
	return netip.AddrPortFrom(addrs[0], port), nil
}

// resolvedEndpoint picks the endpoint port: an SRV record outranks the port
// written in the endpoint.
func resolvedEndpoint(addr netip.Addr, srvPort, port uint16) netip.AddrPort {
	if srvPort != 0 {
		port = srvPort
	}
	return netip.AddrPortFrom(addr, port)
}

func (r *EndpointResolver) Get(endpoint string) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddrPort(endpoint); err == nil {
		return addr, nil
	}

	host, port, err := parseEndpoint(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}

	r.mu.RLock()
	entry := r.cache[host]
	r.mu.RUnlock()
	if entry == nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint not resolved")
	}

	entry.mu.RLock()
	defer entry.mu.RUnlock()
	if !entry.addr.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("endpoint not resolved")
	}
	return resolvedEndpoint(entry.addr, entry.srvPort, port), nil
}

// Expire makes the next Resolve refresh an endpoint while preserving the last
// usable value until that refresh succeeds.
func (r *EndpointResolver) Expire(endpoint string) {
	host, _, err := parseEndpoint(endpoint)
	if err != nil {
		return
	}
	r.mu.RLock()
	entry := r.cache[host]
	r.mu.RUnlock()
	if entry == nil {
		return
	}
	entry.mu.Lock()
	entry.updated = time.Time{}
	entry.mu.Unlock()
}

// Retain removes cached resolutions for hosts no longer present in runtime
// state. In-flight resolutions may finish using a removed entry, but it will no
// longer be reachable from the central cache.
func (r *EndpointResolver) Retain(addresses map[string]struct{}) {
	hosts := make(map[string]struct{}, len(addresses))
	for address := range addresses {
		if host, _, err := parseEndpoint(address); err == nil {
			hosts[host] = struct{}{}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for host := range r.cache {
		if _, ok := hosts[host]; !ok {
			delete(r.cache, host)
		}
	}
}

func (r *EndpointResolver) entry(host string) *endpointResolution {
	r.mu.RLock()
	entry := r.cache[host]
	r.mu.RUnlock()
	if entry != nil {
		return entry
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if entry = r.cache[host]; entry == nil {
		entry = new(endpointResolution)
		r.cache[host] = entry
	}
	return entry
}

// parseEndpoint parses an endpoint that dials a single address. A port range is
// accepted only in routers[].endpoints, so it is rejected here.
func parseEndpoint(value string) (host string, port uint16, err error) {
	host, port, _, ranged, err := parseEndpointValue(value)
	if err != nil {
		return "", 0, err
	}
	if ranged {
		return "", 0, fmt.Errorf("invalid endpoint %q: a port range is only allowed in routers[].endpoints", value)
	}
	return host, port, nil
}

// parseEndpointSpec parses an endpoint whose port position may be a "min-max"
// range, as allowed in routers[].endpoints.
func parseEndpointSpec(value string) (host string, ports []uint16, err error) {
	host, minPort, maxPort, ranged, err := parseEndpointValue(value)
	if err != nil {
		return "", nil, err
	}
	if !ranged {
		return host, []uint16{minPort}, nil
	}
	ports = make([]uint16, 0, int(maxPort-minPort)+1)
	for port := int(minPort); port <= int(maxPort); port++ {
		ports = append(ports, uint16(port))
	}
	return host, ports, nil
}

// ExpandEndpoints returns one host:port endpoint per candidate port of every
// entry. Entries without a port range are returned unchanged, so configs that
// predate ranges keep their exact link addresses.
func ExpandEndpoints(endpoints []string) ([]string, error) {
	expanded := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		host, minPort, maxPort, ranged, err := parseEndpointValue(endpoint)
		if err != nil {
			return nil, err
		}
		if !ranged {
			expanded = append(expanded, endpoint)
			continue
		}
		for port := int(minPort); port <= int(maxPort); port++ {
			expanded = append(expanded, net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	return expanded, nil
}

// parseEndpointValue parses one endpoint into its host and the port position:
// a single port or the inclusive bounds of a "min-max" range.
func parseEndpointValue(value string) (host string, minPort, maxPort uint16, ranged bool, err error) {
	if value == "" {
		return "", 0, 0, false, fmt.Errorf("endpoint is empty")
	}
	if strings.Contains(value, "://") {
		return "", 0, 0, false, fmt.Errorf("invalid endpoint %q", value)
	}
	if addr, err := netip.ParseAddrPort(value); err == nil {
		if addr.Port() == 0 {
			return "", 0, 0, false, fmt.Errorf("invalid endpoint %q: port must be between 1 and 65535", value)
		}
		return addr.Addr().String(), addr.Port(), addr.Port(), false, nil
	}

	// Split before trying a bare address: a host:port endpoint must not pay for
	// a second failed literal parse on the resolve dispatch path.
	host, portString, splitErr := net.SplitHostPort(value)
	if splitErr != nil {
		if !strings.Contains(value, ":") {
			if err := validateEndpointHost(value); err != nil {
				return "", 0, 0, false, fmt.Errorf("invalid endpoint %q: %w", value, err)
			}
			return value, uint16(DefaultPort), uint16(DefaultPort), false, nil
		}
		// A colon that survives without splitting is an unbracketed IPv6
		// literal; netip rejects anything else.
		if addr, err := netip.ParseAddr(value); err == nil {
			return addr.String(), uint16(DefaultPort), uint16(DefaultPort), false, nil
		}
		return "", 0, 0, false, fmt.Errorf("invalid endpoint %q: %w", value, splitErr)
	}
	minPort, maxPort, ranged, err = parseEndpointPorts(value, portString)
	if err != nil {
		return "", 0, 0, false, err
	}
	if err := validateEndpointHost(host); err != nil {
		return "", 0, 0, false, fmt.Errorf("invalid endpoint %q: %w", value, err)
	}
	return host, minPort, maxPort, ranged, nil
}

// parseEndpointPorts parses the port position of an endpoint value.
func parseEndpointPorts(value, portString string) (minPort, maxPort uint16, ranged bool, err error) {
	low, high, isRange := strings.Cut(portString, "-")
	if !isRange {
		port, err := parseEndpointPort(value, portString)
		return port, port, false, err
	}
	lo, loErr := strconv.ParseUint(strings.TrimSpace(low), 10, 32)
	hi, hiErr := strconv.ParseUint(strings.TrimSpace(high), 10, 32)
	if loErr != nil || hiErr != nil || lo < 1 || hi > 65535 || lo > hi {
		return 0, 0, false, fmt.Errorf("invalid endpoint %q: port range must be \"min-max\" with 1 <= min <= max <= 65535", value)
	}
	return uint16(lo), uint16(hi), true, nil
}

func parseEndpointPort(value, portString string) (uint16, error) {
	portValue, err := strconv.ParseUint(portString, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid port: %w", err)
	}
	if portValue == 0 {
		return 0, fmt.Errorf("invalid endpoint %q: port must be between 1 and 65535", value)
	}
	return uint16(portValue), nil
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
	for rest := name; ; {
		label, tail, more := strings.Cut(rest, ".")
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
		if !more {
			break
		}
		rest = tail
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
