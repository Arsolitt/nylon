package state

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxListenPorts bounds how many UDP ports one node may listen on.
const MaxListenPorts = 32

// PortSpec is the list of UDP ports a node listens on; the first one is the primary.
type PortSpec []uint16

// portSpecError marks an error produced by port parsing, so UnmarshalYAML can
// tell its own diagnostics from the yaml library's structural errors.
type portSpecError struct {
	msg string
}

func (e *portSpecError) Error() string { return e.msg }

func portSpecErrorf(format string, args ...interface{}) error {
	return &portSpecError{msg: fmt.Sprintf(format, args...)}
}

func (p PortSpec) Primary() uint16 {
	if len(p) == 0 {
		return 0
	}
	return p[0]
}

func (p PortSpec) Len() int {
	return len(p)
}

func (p PortSpec) Contains(port uint16) bool {
	return slices.Contains(p, port)
}

// Ports returns the listen ports in config order; callers must treat the
// result as read-only.
func (p PortSpec) Ports() []uint16 {
	return p
}

// LinkPorts returns the local ports of a link as NylonEndpoint.LocalPort
// values: 0 for the primary port, then every other port.
func (p PortSpec) LinkPorts() []uint16 {
	ports := make([]uint16, 0, max(1, len(p)))
	ports = append(ports, 0)
	if len(p) < 2 {
		return ports
	}
	return append(ports, p[1:]...)
}

func (p PortSpec) Validate() error {
	if len(p) > MaxListenPorts {
		return portSpecErrorf("at most %d listen ports are allowed, got %d", MaxListenPorts, len(p))
	}
	seen := make(map[uint16]struct{}, len(p))
	for _, port := range p {
		if port < 1 {
			return portSpecErrorf("port must be between 1 and 65535, got %d", port)
		}
		if _, ok := seen[port]; ok {
			return portSpecErrorf("port %d is listed more than once", port)
		}
		seen[port] = struct{}{}
	}
	return nil
}

func (p PortSpec) MarshalYAML() (interface{}, error) {
	switch len(p) {
	case 0:
		return uint16(0), nil
	case 1:
		return p[0], nil
	default:
		return []uint16(p), nil
	}
}

func (p *PortSpec) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var scalar string
	scalarErr := unmarshal(&scalar)
	if scalarErr == nil {
		spec, err := parsePortScalar(scalar)
		if err != nil {
			return err
		}
		*p = spec
		return p.Validate()
	}
	var items []portSpecItem
	if err := unmarshal(&items); err != nil {
		var specErr *portSpecError
		if errors.As(err, &specErr) {
			return err
		}
		return scalarErr
	}
	var spec PortSpec
	for _, item := range items {
		spec = append(spec, item.ports...)
	}
	*p = spec
	return p.Validate()
}

// portSpecItem decodes one list element: an integer or a "min-max" range.
type portSpecItem struct {
	ports []uint16
}

func (i *portSpecItem) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var scalar string
	if err := unmarshal(&scalar); err != nil {
		return portSpecErrorf("listen port must be an integer or a \"min-max\" range")
	}
	ports, err := parsePortItem(scalar)
	if err != nil {
		return err
	}
	i.ports = ports
	return nil
}

// parsePortScalar decodes the single-value form; 0 is the empty list, which is
// what MarshalYAML writes for it.
func parsePortScalar(value string) (PortSpec, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return nil, portSpecErrorf("cannot unmarshal string %q into a listen port: must be an integer between 1 and 65535", value)
	}
	if n == 0 {
		return nil, nil
	}
	if n < 1 || n > 65535 {
		return nil, portSpecErrorf("port must be between 1 and 65535, got %d", n)
	}
	return PortSpec{uint16(n)}, nil
}

func parsePortItem(value string) ([]uint16, error) {
	lo, hi, ok := strings.Cut(value, "-")
	if !ok {
		port, err := parsePortNumber(value)
		if err != nil {
			return nil, err
		}
		return []uint16{port}, nil
	}
	minPort, err := strconv.ParseInt(strings.TrimSpace(lo), 10, 32)
	if err != nil {
		return nil, portSpecErrorf("port range %q is not of the form \"min-max\" with integer bounds", value)
	}
	maxPort, err := strconv.ParseInt(strings.TrimSpace(hi), 10, 32)
	if err != nil {
		return nil, portSpecErrorf("port range %q is not of the form \"min-max\" with integer bounds", value)
	}
	if minPort < 1 || maxPort > 65535 {
		return nil, portSpecErrorf("port range %q must stay between 1 and 65535", value)
	}
	if minPort > maxPort {
		return nil, portSpecErrorf("port range %q is reversed", value)
	}
	ports := make([]uint16, 0, maxPort-minPort+1)
	for port := minPort; port <= maxPort; port++ {
		ports = append(ports, uint16(port))
	}
	return ports, nil
}

func parsePortNumber(value string) (uint16, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return 0, portSpecErrorf("cannot unmarshal string %q into a listen port: must be an integer between 1 and 65535", value)
	}
	if n < 1 || n > 65535 {
		return 0, portSpecErrorf("port must be between 1 and 65535, got %d", n)
	}
	return uint16(n), nil
}
