package state

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ValidateHealthEntry checks distributed declarations without assuming that
// the reader has access to any particular node's local profiles.
func ValidateHealthEntry(p PrefixHealthWrapper) error {
	_, _, err := p.entry(nil)
	return err
}

func (p PrefixHealthWrapper) entry(t *RouterTunables) (HealthSpec, *uint32, error) {
	v := reflect.ValueOf(p.PrefixHealth)
	if !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil() {
		return HealthSpec{}, nil, errors.New("nil prefix health")
	}
	if !p.GetPrefix().IsValid() {
		return HealthSpec{}, nil, errors.New("invalid prefix")
	}
	var spec HealthSpec
	var metric *uint32
	switch c := p.PrefixHealth.(type) {
	case *StaticPrefixHealth:
		spec.Type, metric = "static", &c.Metric
	case *ProfilePrefixHealth:
		if !validHealthName(c.Profile) {
			return HealthSpec{}, nil, errors.New("invalid health profile name")
		}
		spec.Type, spec.Profile, metric = "profile", c.Profile, c.Metric
	case *PingPrefixHealth:
		metric = c.Metric
		spec.HealthProfile = HealthProfile{
			Type: "ping", Addr: c.Addr, BindIf: c.BindIf, MaxFailures: c.MaxFailures,
			Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay,
			FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
		}
	case *HTTPPrefixHealth:
		metric = c.Metric
		spec.HealthProfile = HealthProfile{
			Type: "http", URL: c.URL, Method: c.Method, ExpectedBody: c.ExpectedBody,
			ExpectedStatus: c.ExpectedStatus, MaxBodyBytes: c.MaxBodyBytes, Redirects: c.Redirects,
			Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay, ConnectTimeout: c.ConnectTimeout,
			FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
		}
	case *TCPPrefixHealth:
		metric = c.Metric
		spec.HealthProfile = HealthProfile{
			Type: "tcp", Address: c.Address, ConnectTimeout: c.ConnectTimeout,
			Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay,
			FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
		}
	default:
		return HealthSpec{}, nil, errors.New("invalid prefix health configuration")
	}
	if metric != nil && *metric == INF {
		return HealthSpec{}, nil, errors.New("health metric must be finite")
	}
	if spec.Type != "static" && spec.Type != "profile" {
		spec.Legacy = (spec.Type == "ping" || spec.Type == "http") && spec.Timeout == nil &&
			spec.InitialDelay == nil && spec.FailureThreshold == nil && spec.SuccessThreshold == nil &&
			spec.ConnectTimeout == nil && spec.ExpectedStatus == nil && spec.ExpectedBody == nil &&
			spec.Method == "" && spec.Redirects == "" && spec.MaxBodyBytes == nil
		if err := spec.normalize(t); err != nil {
			return HealthSpec{}, nil, err
		}
	}
	return spec, metric, nil
}

// Resolve binds a single advertisement. Missing/unauthorized profiles do not
// invalidate other routes, and only this node's immutable config grants access.
func (p PrefixHealthWrapper) Resolve(local *LocalCfg, t *RouterTunables) (HealthSpec, *uint32, error) {
	spec, metric, err := p.entry(t)
	if err != nil {
		return HealthSpec{}, nil, err
	}
	if spec.Profile != "" {
		var ok bool
		if local != nil {
			spec.HealthProfile, ok = local.HealthProfiles[spec.Profile]
		}
		if !ok {
			return HealthSpec{}, nil, errors.New("unknown health profile")
		}
		if !slices.Contains(spec.AllowedPrefixes, p.GetPrefix()) {
			return HealthSpec{}, nil, errors.New("prefix not allowed by health profile")
		}
		if err := spec.normalize(t); err != nil {
			return HealthSpec{}, nil, err
		}
	}
	if local != nil && len(local.ManagedAddresses) != 0 {
		for _, a := range local.ManagedAddresses {
			if a.Prefix == p.GetPrefix() && spec.Profile == "" {
				return HealthSpec{}, nil, errors.New("managed address requires a health profile")
			}
		}
		if spec.Type != "static" && spec.Type != "exec" {
			spec.Managed = make([]netip.Addr, len(local.ManagedAddresses))
			target := spec.literalTarget()
			for i, a := range local.ManagedAddresses {
				spec.Managed[i] = a.Prefix.Addr().Unmap()
				if target.IsValid() && target.WithZone("").Unmap() == spec.Managed[i] {
					return HealthSpec{}, nil, errors.New("managed address cannot be a health target")
				}
			}
		}
	}
	return spec, metric, nil
}

func (s HealthSpec) literalTarget() netip.Addr {
	var host string
	switch s.Type {
	case "ping":
		return s.Addr
	case "http":
		u, _ := url.Parse(s.URL) // already validated
		host = u.Hostname()
	case "tcp":
		host, _, _ = net.SplitHostPort(s.Address)
	}
	addr, _ := netip.ParseAddr(host)
	return addr
}

func (s *HealthSpec) normalize(t *RouterTunables) error {
	if t == nil {
		t = new(DefaultRouterTunables())
	}
	if s.Delay == nil {
		s.Delay = new(t.HealthCheckDelay)
	}
	if s.Timeout == nil {
		s.Timeout = s.Delay
	}
	if s.InitialDelay == nil {
		if s.Legacy {
			s.InitialDelay = s.Delay
		} else {
			s.InitialDelay = new(time.Duration)
		}
	}
	if *s.Delay <= 0 || *s.Timeout <= 0 || *s.InitialDelay < 0 {
		return errors.New("health delay and timeout must be positive; initial_delay must be nonnegative")
	}
	if s.FailureThreshold == nil {
		s.FailureThreshold = new(1)
	}
	if s.SuccessThreshold == nil {
		s.SuccessThreshold = new(1)
	}
	if *s.FailureThreshold <= 0 || *s.SuccessThreshold <= 0 {
		return errors.New("health thresholds must be positive")
	}
	if s.Type == "http" || s.Type == "tcp" {
		if s.ConnectTimeout == nil {
			s.ConnectTimeout = s.Timeout
		}
		if *s.ConnectTimeout <= 0 || *s.ConnectTimeout > *s.Timeout {
			return errors.New("connect_timeout must be positive and no longer than timeout")
		}
		if tls := s.TLS; tls != nil {
			if (tls.CertFile == "") != (tls.KeyFile == "") {
				return errors.New("TLS cert_file and key_file must be specified together")
			}
			if strings.ContainsRune(tls.CAFile, 0) || strings.ContainsRune(tls.CertFile, 0) || strings.ContainsRune(tls.KeyFile, 0) ||
				tls.ServerName != "" && !validHealthHost(tls.ServerName) {
				return errors.New("invalid TLS configuration")
			}
		}
	}
	switch s.Type {
	case "ping":
		if !s.Addr.IsValid() || s.BindIf != "" && !validHealthInterface(s.BindIf) {
			return errors.New("invalid ping address or bind_if")
		}
		if s.MaxFailures == nil {
			s.MaxFailures = new(t.HealthCheckMaxFailures)
		}
		if *s.MaxFailures <= 0 {
			return errors.New("ping max_failures must be positive")
		}
	case "http":
		return s.normalizeHTTP()
	case "tcp":
		host, port, err := net.SplitHostPort(s.Address)
		if err != nil || !validHealthHost(host) || !validHealthPort(port) {
			return errors.New("invalid TCP address: expected host:port")
		}
	case "exec":
		return validateHealthExec(s.HealthProfile)
	default:
		return errors.New("unknown health profile type")
	}
	return nil
}

func (s *HealthSpec) normalizeHTTP() error {
	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !validHealthHost(u.Hostname()) ||
		strings.HasSuffix(u.Host, ":") || u.Port() != "" && !validHealthPort(u.Port()) {
		// Neither url.Error nor the raw URL is safe to log.
		return errors.New("invalid HTTP URL")
	}
	if s.TLS != nil && u.Scheme != "https" {
		return errors.New("HTTP TLS settings require HTTPS")
	}
	if s.Method == "" {
		s.Method = "GET"
	}
	if s.Method != "GET" && s.Method != "HEAD" {
		return errors.New("health method must be GET or HEAD")
	}
	if s.ExpectedStatus == nil {
		s.ExpectedStatus = HealthStatuses{200}
	}
	if len(s.ExpectedStatus) == 0 {
		return errors.New("expected_status must not be empty")
	}
	for _, status := range s.ExpectedStatus {
		if status < 100 || status > 599 {
			return errors.New("HTTP status must be between 100 and 599")
		}
	}
	if s.MaxBodyBytes == nil {
		s.MaxBodyBytes = new(64 << 10)
	}
	if *s.MaxBodyBytes < 1 || *s.MaxBodyBytes > 1<<20 {
		return errors.New("max_body_bytes must be between 1 and 1048576")
	}
	if s.ExpectedBody != nil && (s.Method == "HEAD" || len(*s.ExpectedBody) > *s.MaxBodyBytes) {
		return errors.New("expected_body requires GET and must fit max_body_bytes")
	}
	if s.Redirects == "" {
		s.Redirects = "none"
	}
	if s.Redirects != "none" && (s.Redirects != "same_origin" || s.TLS != nil && s.TLS.CertFile != "") {
		return errors.New("invalid redirects policy; mTLS requires none")
	}
	return nil
}

func validHealthPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func validHealthHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for part := range strings.SplitSeq(host, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			switch {
			case c >= '0' && c <= '9', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

func validHealthInterface(name string) bool {
	return name != "." && name != ".." && !strings.ContainsRune(name, 0) && validateInterfaceName(name) == nil
}

func validHealthName(name string) bool {
	return len(name) <= 100 && namePattern.MatchString(name)
}

func validateLocalHealth(node *LocalCfg) error {
	limits := node.HealthChecks
	if limits.MaxConcurrency < 0 || limits.MaxExecConcurrency < 0 {
		return errors.New("invalid health concurrency")
	}
	if j := limits.Jitter; j != nil && (math.IsNaN(*j) || *j < 0 || *j >= 1) {
		return errors.New("health jitter must be in [0,1)")
	}
	for name, profile := range node.HealthProfiles {
		if !validHealthName(name) {
			return errors.New("invalid health profile name")
		}
		if len(profile.AllowedPrefixes) == 0 {
			return errors.New("health profile requires allowed_prefixes")
		}
		seen := make(map[netip.Prefix]bool, len(profile.AllowedPrefixes))
		for _, p := range profile.AllowedPrefixes {
			if !p.IsValid() || p != p.Masked() || seen[p] {
				return errors.New("allowed_prefixes must contain unique masked prefixes")
			}
			seen[p] = true
		}
		spec := HealthSpec{HealthProfile: profile, Profile: name}
		if err := spec.normalize(nil); err != nil {
			return fmt.Errorf("invalid health profile: %w", err)
		}
	}
	if len(node.ManagedAddresses) > 0 && (node.NoTun || node.NoNetConfigure) {
		return errors.New("managed_addresses cannot be used with no_tun or no_net_configure")
	}
	seen := make(map[netip.Prefix]bool, len(node.ManagedAddresses))
	for _, a := range node.ManagedAddresses {
		if !a.Prefix.IsSingleIP() || a.Prefix.Addr().Is4In6() || !a.Prefix.Addr().IsGlobalUnicast() || seen[a.Prefix] {
			return errors.New("managed_addresses requires unique unicast /32 or /128 prefixes")
		}
		if !validHealthInterface(a.Interface) {
			return errors.New("invalid managed address interface")
		}
		seen[a.Prefix] = true
	}
	return nil
}

// ValidateManagedAddressConflicts runs at startup and on central replacement.
// Local addresses and passive clients bypass the profile binding path.
func ValidateManagedAddressConflicts(central *CentralCfg, node *LocalCfg) error {
	if len(node.ManagedAddresses) == 0 || central == nil {
		return nil
	}
	managed := make(map[netip.Prefix]bool, len(node.ManagedAddresses))
	for _, a := range node.ManagedAddresses {
		managed[a.Prefix] = true
	}
	local := central.TryGetNode(node.Id)
	if local == nil {
		return errors.New("managed address owner is not in central config")
	}
	for _, addr := range local.Addresses {
		if managed[AddrToPrefix(addr.Unmap())] {
			return errors.New("managed address overlaps a local node address")
		}
	}
	for _, peer := range central.GetPeers(node.Id) {
		if !central.IsClient(peer) {
			continue
		}
		client := central.GetClient(peer)
		for _, addr := range client.Addresses {
			if managed[AddrToPrefix(addr.Unmap())] {
				return errors.New("managed address overlaps a passive client address")
			}
		}
		for _, p := range client.Prefixes {
			if managed[p.GetPrefix()] {
				return errors.New("managed address overlaps a passive client prefix")
			}
		}
	}
	return nil
}
