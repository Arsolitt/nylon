package state

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"time"
)

// PrefixHealthConfig is immutable configuration stored in CentralCfg.
// Local credentials and runtime monitor state never belong here.
type PrefixHealthConfig interface {
	GetPrefix() netip.Prefix
}

type PrefixHealthMonitor interface {
	GetMetric() uint32
	Snapshot() HealthSnapshot
	Stop()
}

type StaticPrefixHealth struct {
	Prefix netip.Prefix `yaml:"prefix"`
	Metric uint32       `yaml:"metric,omitempty"`
}

type PingPrefixHealth struct {
	Prefix           netip.Prefix   `yaml:"prefix"`
	Addr             netip.Addr     `yaml:"addr"`
	MaxFailures      *int           `yaml:"max_failures,omitempty"`
	Delay            *time.Duration `yaml:"delay,omitempty"`
	BindIf           string         `yaml:"bind_if,omitempty"`
	Metric           *uint32        `yaml:"metric,omitempty"`
	Timeout          *time.Duration `yaml:"timeout,omitempty"`
	InitialDelay     *time.Duration `yaml:"initial_delay,omitempty"`
	FailureThreshold *int           `yaml:"failure_threshold,omitempty"`
	SuccessThreshold *int           `yaml:"success_threshold,omitempty"`
}

type HTTPPrefixHealth struct {
	Prefix           netip.Prefix   `yaml:"prefix"`
	URL              string         `yaml:"url"`
	Delay            *time.Duration `yaml:"delay,omitempty"`
	Metric           *uint32        `yaml:"metric,omitempty"`
	Timeout          *time.Duration `yaml:"timeout,omitempty"`
	InitialDelay     *time.Duration `yaml:"initial_delay,omitempty"`
	FailureThreshold *int           `yaml:"failure_threshold,omitempty"`
	SuccessThreshold *int           `yaml:"success_threshold,omitempty"`
	Method           string         `yaml:"method,omitempty"`
	ExpectedStatus   HealthStatuses `yaml:"expected_status,omitempty"`
	ExpectedBody     *string        `yaml:"expected_body,omitempty"`
	ConnectTimeout   *time.Duration `yaml:"connect_timeout,omitempty"`
	Redirects        string         `yaml:"redirects,omitempty"`
	MaxBodyBytes     *int           `yaml:"max_body_bytes,omitempty"`
}

type TCPPrefixHealth struct {
	Prefix           netip.Prefix   `yaml:"prefix"`
	Address          string         `yaml:"address"`
	Delay            *time.Duration `yaml:"delay,omitempty"`
	Metric           *uint32        `yaml:"metric,omitempty"`
	Timeout          *time.Duration `yaml:"timeout,omitempty"`
	InitialDelay     *time.Duration `yaml:"initial_delay,omitempty"`
	FailureThreshold *int           `yaml:"failure_threshold,omitempty"`
	SuccessThreshold *int           `yaml:"success_threshold,omitempty"`
	ConnectTimeout   *time.Duration `yaml:"connect_timeout,omitempty"`
}

type ProfilePrefixHealth struct {
	Prefix  netip.Prefix `yaml:"prefix"`
	Profile string       `yaml:"profile"`
	Metric  *uint32      `yaml:"metric,omitempty"`
}

// InvalidPrefixHealth reserves an identifiable invalid dynamic entry against
// a lower-priority advertisement. It is never a valid central declaration.
type InvalidPrefixHealth struct{ Prefix netip.Prefix }

func (s *StaticPrefixHealth) GetPrefix() netip.Prefix  { return s.Prefix }
func (p *PingPrefixHealth) GetPrefix() netip.Prefix    { return p.Prefix }
func (h *HTTPPrefixHealth) GetPrefix() netip.Prefix    { return h.Prefix }
func (t *TCPPrefixHealth) GetPrefix() netip.Prefix     { return t.Prefix }
func (p *ProfilePrefixHealth) GetPrefix() netip.Prefix { return p.Prefix }
func (i InvalidPrefixHealth) GetPrefix() netip.Prefix  { return i.Prefix }

func GetIfIP(itf string, is6 bool) (string, error) {
	ifp, err := net.InterfaceByName(itf)
	if err != nil {
		return "", err
	}
	addrs, err := ifp.Addrs()
	if err != nil {
		return "", err
	}
	for _, address := range addrs {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is6() == is6 {
			return prefix.Addr().String(), nil
		}
	}
	return "", fmt.Errorf("no address found for interface %s", itf)
}

type PrefixHealthWrapper struct {
	PrefixHealth PrefixHealthConfig
}

func (p PrefixHealthWrapper) GetPrefix() netip.Prefix {
	if p.PrefixHealth == nil {
		return netip.Prefix{}
	}
	return p.PrefixHealth.GetPrefix()
}

// SameConfig compares effective defaults, preserving legacy startup semantics.
func (p PrefixHealthWrapper) SameConfig(other PrefixHealthWrapper, tunables *RouterTunables) bool {
	if reflect.DeepEqual(p.PrefixHealth, other.PrefixHealth) {
		return true
	}
	if p.GetPrefix() != other.GetPrefix() {
		return false
	}
	a, am, err := p.Resolve(nil, tunables)
	if err != nil {
		return false
	}
	b, bm, err := other.Resolve(nil, tunables)
	return err == nil && reflect.DeepEqual(am, bm) && reflect.DeepEqual(a, b)
}

func (p PrefixHealthWrapper) StaticMetric() (uint32, bool) {
	config, ok := p.PrefixHealth.(*StaticPrefixHealth)
	if !ok || config == nil {
		return 0, false
	}
	return config.Metric, true
}

// NewMonitor starts a standalone inline check. Named operations require a
// node-local binding and therefore fail closed without one.
func (p PrefixHealthWrapper) NewMonitor(_ *slog.Logger, tunables *RouterTunables, resolver *DNSResolver) PrefixHealthMonitor {
	spec, metric, err := p.Resolve(nil, tunables)
	if err != nil {
		return fixedHealthMonitor{Status: "config_error", Reason: err.Error(), Metric: INF}
	}
	if spec.Type == "static" {
		return fixedHealthMonitor{Status: "healthy", Metric: *metric}
	}
	monitor := NewHealthScheduler(context.Background(), HealthLimits{}, resolver, nil).Start(spec)
	if metric == nil {
		return monitor
	}
	return overrideHealthMonitor{monitor, *metric}
}

type fixedHealthMonitor HealthSnapshot

func (s fixedHealthMonitor) GetMetric() uint32        { return s.Metric }
func (s fixedHealthMonitor) Snapshot() HealthSnapshot { return HealthSnapshot(s) }
func (fixedHealthMonitor) Stop()                      {}

type overrideHealthMonitor struct {
	PrefixHealthMonitor
	metric uint32
}

func (m overrideHealthMonitor) GetMetric() uint32 { return m.Snapshot().Metric }
func (m overrideHealthMonitor) Snapshot() HealthSnapshot {
	s := m.PrefixHealthMonitor.Snapshot()
	if s.Status == "healthy" && s.Metric != INF {
		s.Metric = m.metric
	}
	return s
}

func (p PrefixHealthWrapper) MarshalYAML() (any, error) {
	switch v := p.PrefixHealth.(type) {
	case *StaticPrefixHealth:
		return struct {
			Type                string `yaml:"type"`
			*StaticPrefixHealth `yaml:",inline"`
		}{"static", v}, nil
	case *PingPrefixHealth:
		return struct {
			Type              string `yaml:"type"`
			*PingPrefixHealth `yaml:",inline"`
		}{"ping", v}, nil
	case *HTTPPrefixHealth:
		return struct {
			Type              string `yaml:"type"`
			*HTTPPrefixHealth `yaml:",inline"`
		}{"http", v}, nil
	case *TCPPrefixHealth:
		return struct {
			Type             string `yaml:"type"`
			*TCPPrefixHealth `yaml:",inline"`
		}{"tcp", v}, nil
	case *ProfilePrefixHealth:
		return struct {
			Type                 string `yaml:"type"`
			*ProfilePrefixHealth `yaml:",inline"`
		}{"profile", v}, nil
	default:
		return nil, errors.New("invalid prefix health configuration")
	}
}
