package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"strconv"
	"time"
)

var errHealthDecode = errors.New("invalid health configuration field or value")

// DecodeHealthJSON accepts exactly one object. Keep duplicate keys, numeric
// coercions and case-insensitive matches out of the dynamic trust boundary.
func DecodeHealthJSON(data []byte) (PrefixHealthWrapper, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return PrefixHealthWrapper{}, errHealthDecode
	}
	fields := make(map[string]any)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return PrefixHealthWrapper{}, errHealthDecode
		}
		if _, exists := fields[key]; exists {
			return PrefixHealthWrapper{}, errHealthDecode
		}
		var value any
		if d.Decode(&value) != nil {
			return PrefixHealthWrapper{}, errHealthDecode
		}
		fields[key] = value
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') {
		return PrefixHealthWrapper{}, errHealthDecode
	}
	if _, err := d.Token(); err != io.EOF {
		return PrefixHealthWrapper{}, errHealthDecode
	}
	p, err := decodeHealthEntry(fields)
	if err != nil {
		return PrefixHealthWrapper{}, err
	}
	if p.GetPrefix() != p.GetPrefix().Masked() {
		return PrefixHealthWrapper{}, errors.New("unmasked dynamic prefix")
	}
	if err := ValidateHealthEntry(p); err != nil {
		return PrefixHealthWrapper{}, err
	}
	return p, nil
}

func (p *PrefixHealthWrapper) UnmarshalYAML(unmarshal func(any) error) error {
	var fields map[string]any
	if unmarshal(&fields) != nil {
		return errHealthDecode
	}
	entry, err := decodeHealthEntry(fields)
	if err == nil {
		*p = entry
	}
	return err
}

func decodeHealthEntry(fields map[string]any) (PrefixHealthWrapper, error) {
	kind, _ := fields["type"].(string)
	cidr, _ := fields["prefix"].(string)
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return PrefixHealthWrapper{}, errors.New("invalid prefix")
	}
	delete(fields, "type")
	delete(fields, "prefix")
	var metric *uint32
	if v, ok := fields["metric"]; ok {
		metric, err = healthUint32(v)
		if err != nil {
			return PrefixHealthWrapper{}, err
		}
		delete(fields, "metric")
	}
	switch kind {
	case "static":
		if len(fields) != 0 {
			return PrefixHealthWrapper{}, errHealthDecode
		}
		c := &StaticPrefixHealth{Prefix: prefix}
		if metric != nil {
			c.Metric = *metric
		}
		return PrefixHealthWrapper{c}, nil
	case "profile":
		name, ok := fields["profile"].(string)
		if !ok || len(fields) != 1 {
			return PrefixHealthWrapper{}, errHealthDecode
		}
		return PrefixHealthWrapper{&ProfilePrefixHealth{Prefix: prefix, Profile: name, Metric: metric}}, nil
	case "ping", "http", "tcp":
		c := HealthProfile{Type: kind}
		if err := c.decodeFields(fields, false); err != nil {
			return PrefixHealthWrapper{}, err
		}
		switch kind {
		case "ping":
			return PrefixHealthWrapper{&PingPrefixHealth{
				Prefix: prefix, Metric: metric, Addr: c.Addr, BindIf: c.BindIf, MaxFailures: c.MaxFailures,
				Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay,
				FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
			}}, nil
		case "http":
			return PrefixHealthWrapper{&HTTPPrefixHealth{
				Prefix: prefix, Metric: metric, URL: c.URL, Method: c.Method, ExpectedBody: c.ExpectedBody,
				ExpectedStatus: c.ExpectedStatus, MaxBodyBytes: c.MaxBodyBytes, Redirects: c.Redirects,
				Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay, ConnectTimeout: c.ConnectTimeout,
				FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
			}}, nil
		default:
			return PrefixHealthWrapper{&TCPPrefixHealth{
				Prefix: prefix, Metric: metric, Address: c.Address, ConnectTimeout: c.ConnectTimeout,
				Delay: c.Delay, Timeout: c.Timeout, InitialDelay: c.InitialDelay,
				FailureThreshold: c.FailureThreshold, SuccessThreshold: c.SuccessThreshold,
			}}, nil
		}
	default:
		return PrefixHealthWrapper{}, errors.New("unknown prefix health type")
	}
}

// netip.Addr has only unexported fields, so go-yaml's struct omitempty
// check would discard even a configured ping address.
func (p HealthProfile) MarshalYAML() (any, error) {
	type Fields HealthProfile
	var addr *netip.Addr
	if p.Addr.IsValid() {
		addr = &p.Addr
	}
	return struct {
		Fields `yaml:",inline"`
		Addr   *netip.Addr `yaml:"addr,omitempty"`
	}{Fields(p), addr}, nil
}

func (p *HealthProfile) UnmarshalYAML(unmarshal func(any) error) error {
	var fields map[string]any
	if unmarshal(&fields) != nil {
		return errHealthDecode
	}
	kind, _ := fields["type"].(string)
	delete(fields, "type")
	profile := HealthProfile{Type: kind}
	if err := profile.decodeFields(fields, true); err != nil {
		return err
	}
	*p = profile
	return nil
}

// Both formats use the same field allowlist. Check presence, not merely
// non-zero values: even empty overrides must not change profile semantics.
func (p *HealthProfile) decodeFields(fields map[string]any, local bool) error {
	for key, value := range fields {
		var err error
		s, isString := value.(string)
		switch {
		case local && key == "allowed_prefixes":
			list, ok := value.([]any)
			if !ok {
				return errHealthDecode
			}
			for _, v := range list {
				cidr, _ := v.(string)
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil {
					return errors.New("invalid allowed_prefixes")
				}
				p.AllowedPrefixes = append(p.AllowedPrefixes, prefix)
			}
		case key == "delay":
			p.Delay, err = healthDuration(s)
		case key == "timeout":
			p.Timeout, err = healthDuration(s)
		case key == "initial_delay":
			p.InitialDelay, err = healthDuration(s)
		case key == "failure_threshold":
			p.FailureThreshold, err = healthInt(value)
		case key == "success_threshold":
			p.SuccessThreshold, err = healthInt(value)
		case key == "connect_timeout" && (p.Type == "http" || p.Type == "tcp"):
			p.ConnectTimeout, err = healthDuration(s)
		case key == "tls" && local && (p.Type == "http" || p.Type == "tcp"):
			p.TLS, err = decodeHealthTLS(value)
		case p.Type == "ping" && key == "addr":
			p.Addr, err = netip.ParseAddr(s)
		case p.Type == "ping" && key == "bind_if" && isString:
			p.BindIf = s
		case p.Type == "ping" && key == "max_failures":
			p.MaxFailures, err = healthInt(value)
		case p.Type == "tcp" && key == "address" && isString:
			p.Address = s
		case p.Type == "http" && key == "url" && isString:
			p.URL = s
		case p.Type == "http" && key == "method" && s != "":
			p.Method = s
		case p.Type == "http" && key == "expected_status":
			p.ExpectedStatus, err = healthStatuses(value)
		case p.Type == "http" && key == "expected_body" && isString:
			p.ExpectedBody = &s
		case p.Type == "http" && key == "redirects" && s != "":
			p.Redirects = s
		case p.Type == "http" && key == "max_body_bytes":
			p.MaxBodyBytes, err = healthInt(value)
		case local && p.Type == "exec" && key == "executable" && isString:
			p.Executable = s
		case local && p.Type == "exec" && key == "args":
			list, ok := value.([]any)
			if !ok {
				return errHealthDecode
			}
			p.Args = make([]string, len(list))
			for i, v := range list {
				if p.Args[i], ok = v.(string); !ok {
					return errHealthDecode
				}
			}
		case local && p.Type == "exec" && key == "uid":
			p.UID, err = healthUint32(value)
		case local && p.Type == "exec" && key == "gid":
			p.GID, err = healthUint32(value)
		default:
			return errHealthDecode
		}
		if err != nil {
			return errHealthDecode
		}
	}
	return nil
}

func decodeHealthTLS(value any) (*HealthTLS, error) {
	fields, ok := value.(map[string]any)
	if !ok {
		return nil, errHealthDecode
	}
	var tls HealthTLS
	for key, value := range fields {
		s, ok := value.(string)
		if !ok || s == "" {
			return nil, errHealthDecode
		}
		switch key {
		case "ca_file":
			tls.CAFile = s
		case "cert_file":
			tls.CertFile = s
		case "key_file":
			tls.KeyFile = s
		case "server_name":
			tls.ServerName = s
		default:
			return nil, errHealthDecode
		}
	}
	return &tls, nil
}

func healthDuration(s string) (*time.Duration, error) {
	duration, err := time.ParseDuration(s)
	if err != nil {
		return nil, errHealthDecode
	}
	return &duration, nil
}

func healthNumber(value any) (uint64, error) {
	switch n := value.(type) {
	case uint64:
		return n, nil
	case int64:
		if n >= 0 {
			return uint64(n), nil
		}
	case json.Number:
		u, err := strconv.ParseUint(string(n), 10, 64)
		if err == nil {
			return u, nil
		}
	}
	return 0, errHealthDecode
}

func healthUint32(value any) (*uint32, error) {
	n, err := healthNumber(value)
	if err != nil || n > math.MaxUint32 {
		return nil, errHealthDecode
	}
	return new(uint32(n)), nil
}

func healthInt(value any) (*int, error) {
	n, err := healthNumber(value)
	if err != nil || n > math.MaxInt {
		return nil, errHealthDecode
	}
	return new(int(n)), nil
}

func healthStatuses(value any) (HealthStatuses, error) {
	list, ok := value.([]any)
	if !ok {
		list = []any{value}
	}
	if len(list) == 0 {
		return nil, errHealthDecode
	}
	statuses := make(HealthStatuses, len(list))
	for i, v := range list {
		n, err := healthInt(v)
		if err != nil {
			return nil, err
		}
		statuses[i] = *n
	}
	return statuses, nil
}

func (s *HealthStatuses) UnmarshalYAML(unmarshal func(any) error) error {
	var v any
	if unmarshal(&v) != nil {
		return errHealthDecode
	}
	statuses, err := healthStatuses(v)
	if err == nil {
		*s = statuses
	}
	return err
}

func (s *HealthStatuses) UnmarshalJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return s.UnmarshalYAML(d.Decode)
}

func (a *ManagedAddress) UnmarshalYAML(unmarshal func(any) error) error {
	var fields map[string]any
	if unmarshal(&fields) != nil || len(fields) != 2 {
		return errHealthDecode
	}
	cidr, _ := fields["prefix"].(string)
	prefix, err := netip.ParsePrefix(cidr)
	iface, ok := fields["interface"].(string)
	if err != nil || !ok {
		return errHealthDecode
	}
	*a = ManagedAddress{Prefix: prefix, Interface: iface}
	return nil
}

func (l *HealthLimits) UnmarshalYAML(unmarshal func(any) error) error {
	var fields map[string]any
	if unmarshal(&fields) != nil {
		return errHealthDecode
	}
	var limits HealthLimits
	for key, value := range fields {
		switch key {
		case "max_concurrency", "max_exec_concurrency":
			n, err := healthInt(value)
			if err != nil || *n < 1 {
				return errors.New("health concurrency must be positive")
			}
			if key == "max_concurrency" {
				limits.MaxConcurrency = *n
			} else {
				limits.MaxExecConcurrency = *n
			}
		case "jitter":
			f, ok := value.(float64)
			if !ok {
				n, err := healthNumber(value)
				if err != nil {
					return err
				}
				f = float64(n)
			}
			limits.Jitter = &f
		default:
			return errHealthDecode
		}
	}
	*l = limits
	return nil
}
