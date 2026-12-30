package state

import (
	"context"
	"net/netip"
	"time"
)

// HealthProfile is a node-local operation. Never embed a resolved profile in CentralCfg.
type HealthProfile struct {
	Type             string         `yaml:"type"`
	AllowedPrefixes  []netip.Prefix `yaml:"allowed_prefixes"`
	Delay            *time.Duration `yaml:"delay,omitempty"`
	Timeout          *time.Duration `yaml:"timeout,omitempty"`
	InitialDelay     *time.Duration `yaml:"initial_delay,omitempty"`
	FailureThreshold *int           `yaml:"failure_threshold,omitempty"`
	SuccessThreshold *int           `yaml:"success_threshold,omitempty"`
	Addr             netip.Addr     `yaml:"addr,omitempty"`
	BindIf           string         `yaml:"bind_if,omitempty"`
	MaxFailures      *int           `yaml:"max_failures,omitempty"`
	URL              string         `yaml:"url,omitempty"`
	Address          string         `yaml:"address,omitempty"`
	Method           string         `yaml:"method,omitempty"`
	ExpectedStatus   HealthStatuses `yaml:"expected_status,omitempty"`
	ExpectedBody     *string        `yaml:"expected_body,omitempty"`
	ConnectTimeout   *time.Duration `yaml:"connect_timeout,omitempty"`
	Redirects        string         `yaml:"redirects,omitempty"`
	MaxBodyBytes     *int           `yaml:"max_body_bytes,omitempty"`
	TLS              *HealthTLS     `yaml:"tls,omitempty"`
	Executable       string         `yaml:"executable,omitempty"`
	Args             []string       `yaml:"args,omitzero"`
	UID              *uint32        `yaml:"uid,omitempty"`
	GID              *uint32        `yaml:"gid,omitempty"`
}

type HealthStatuses []int

type HealthTLS struct {
	CAFile     string `yaml:"ca_file,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	ServerName string `yaml:"server_name,omitempty"`
}

type ManagedAddress struct {
	Prefix    netip.Prefix `yaml:"prefix"`
	Interface string       `yaml:"interface"`
}

type HealthLimits struct {
	MaxConcurrency     int      `yaml:"max_concurrency,omitempty"`
	MaxExecConcurrency int      `yaml:"max_exec_concurrency,omitempty"`
	Jitter             *float64 `yaml:"jitter,omitempty"`
}

// HealthSpec holds normalized defaults; a profile can serve many prefixes.
// Metrics and administrative policy belong to individual advertisements.
type HealthSpec struct {
	HealthProfile
	InlinePrefix netip.Prefix
	Profile      string
	Legacy       bool
	Managed      []netip.Addr
}

type HealthSnapshot struct {
	Status                            string
	Reason                            string
	Metric                            uint32
	Failures, Successes               uint64
	Checks, FailedChecks, Transitions uint64
	LastSuccess                       time.Time
	Duration                          time.Duration
}

type healthProbe interface {
	// An empty reason denotes success. Never return raw errors as reasons.
	check(context.Context) (metric uint32, reason string)
	close()
}

type HealthStats struct {
	InFlight          int64
	SchedulerTimeouts uint64
	Durations         map[string]HealthHistogram
}

type HealthHistogram struct {
	Count   uint64
	Sum     float64
	Buckets []uint64
}

var HealthBucketSeconds = [...]float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}
