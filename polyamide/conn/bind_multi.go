package conn

import (
	"errors"
	"fmt"
	"sync/atomic"
)

// ErrPortNotBound is returned when an operation names a local port that the
// bind does not listen on.
var ErrPortNotBound = errors.New("the bind does not listen on this local port")

// PortBinder is implemented by Bind objects that listen on several ports.
type PortBinder interface {
	// ParseEndpointOn is ParseEndpoint for datagrams that leave through the
	// given local port; 0 is the primary port.
	ParseEndpointOn(port uint16, s string) (Endpoint, error)
}

// ParseEndpointOn creates an endpoint to s whose datagrams leave b through the
// given local port.
func ParseEndpointOn(b Bind, port uint16, s string) (Endpoint, error) {
	if port == 0 {
		return b.ParseEndpoint(s)
	}
	if pb, ok := b.(PortBinder); ok {
		return pb.ParseEndpointOn(port, s)
	}
	return nil, fmt.Errorf("local port %d: %w", port, ErrPortNotBound)
}

// MultiBind listens on several UDP ports at once. The first port is the primary.
type MultiBind struct {
	binds []Bind
	ports []uint16

	// primaryPort is the primary's actual port: ports[0] before Open, the
	// kernel's choice after Open when ports[0] was zero. It is read from other
	// goroutines than the one that opens the bind.
	primaryPort atomic.Uint32

	// batchSizes is the receive batch size of each function the last Open
	// returned, in order.
	batchSizes atomic.Pointer[[]int]
}

var (
	_ Bind              = (*MultiBind)(nil)
	_ PortBinder        = (*MultiBind)(nil)
	_ ReceiveBatchSizer = (*MultiBind)(nil)
)

// NewMultiBind returns a bind that listens on every given port, with the first
// as the primary. Fewer than two ports keep the single-port default bind.
func NewMultiBind(ports []uint16) Bind {
	if len(ports) < 2 {
		return NewDefaultBind()
	}
	ports = append([]uint16(nil), ports...)
	binds := make([]Bind, len(ports))
	binds[0] = NewDefaultBind()
	for i, port := range ports[1:] {
		binds[i+1] = newLightStdNetBind(port)
	}
	m := &MultiBind{binds: binds, ports: ports}
	m.primaryPort.Store(uint32(ports[0]))
	return m
}

// Open ignores port: the ports are fixed by NewMultiBind, so a changed list
// needs a new bind. It returns the primary's receive functions first.
func (m *MultiBind) Open(uint16) ([]ReceiveFunc, uint16, error) {
	var fns []ReceiveFunc
	var batchSizes []int
	var primaryPort uint16
	for i, b := range m.binds {
		bfns, actualPort, err := b.Open(m.ports[i])
		if err != nil {
			for _, opened := range m.binds[:i] {
				opened.Close()
			}
			return nil, 0, err
		}
		if i == 0 {
			primaryPort = actualPort
		}
		fns = append(fns, bfns...)
		batch := b.BatchSize()
		for range bfns {
			batchSizes = append(batchSizes, batch)
		}
	}
	m.primaryPort.Store(uint32(primaryPort))
	m.batchSizes.Store(&batchSizes)
	return fns, primaryPort, nil
}

func (m *MultiBind) Close() error {
	var firstErr error
	for _, b := range m.binds {
		if err := b.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *MultiBind) SetMark(mark uint32) error {
	var firstErr error
	for _, b := range m.binds {
		if err := b.SetMark(mark); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *MultiBind) Send(bufs [][]byte, ep Endpoint) error {
	b, err := m.bindForPort(ep.LocalPort())
	if err != nil {
		return err
	}
	return b.Send(bufs, ep)
}

func (m *MultiBind) ParseEndpoint(s string) (Endpoint, error) {
	return m.binds[0].ParseEndpoint(s)
}

func (m *MultiBind) ParseEndpointOn(port uint16, s string) (Endpoint, error) {
	b, err := m.bindForPort(port)
	if err != nil {
		return nil, err
	}
	return b.ParseEndpoint(s)
}

func (m *MultiBind) BatchSize() int {
	return m.binds[0].BatchSize()
}

func (m *MultiBind) ReceiveBatchSizes() []int {
	sizes := m.batchSizes.Load()
	if sizes == nil {
		return nil
	}
	return *sizes
}

func (m *MultiBind) bindForPort(port uint16) (Bind, error) {
	if port == 0 || port == uint16(m.primaryPort.Load()) {
		return m.binds[0], nil
	}
	for i, p := range m.ports {
		if p == port {
			return m.binds[i], nil
		}
	}
	return nil, fmt.Errorf("local port %d: %w", port, ErrPortNotBound)
}

// UsesStdNetSockets reports whether datagrams leave through StdNetBind sockets,
// whose sticky source addresses follow route changes.
func UsesStdNetSockets(b Bind) bool {
	switch b := b.(type) {
	case *StdNetBind:
		return true
	case *MultiBind:
		_, ok := b.binds[0].(*StdNetBind)
		return ok
	}
	return false
}
