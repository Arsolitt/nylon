//go:build integration

package integration

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/conn/bindtest"
	"github.com/encodeous/nylon/state"
)

// hpRecordingBind records what the in-memory network delivers to a node.
type hpRecordingBind struct {
	eps [][]conn.Endpoint
}

func (b *hpRecordingBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (b *hpRecordingBind) Close() error                                    { return nil }
func (b *hpRecordingBind) SetMark(uint32) error                            { return nil }
func (b *hpRecordingBind) BatchSize() int                                  { return 1 }

func (b *hpRecordingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.eps = append(b.eps, append([]conn.Endpoint(nil), ep))
	return nil
}

func (b *hpRecordingBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return bindtest.NewChannelEndpoint2(ap, 0), nil
}

func hpNetwork(endpoints map[string]state.NodeId, portA, portB state.PortSpec) *InMemoryNetwork {
	return &InMemoryNetwork{cfg: &VirtualHarness{
		Central: state.CentralCfg{Routers: []state.RouterCfg{
			{NodeCfg: state.NodeCfg{Id: "a"}},
			{NodeCfg: state.NodeCfg{Id: "b"}},
		}},
		Local: []state.LocalCfg{
			{Id: "a", Port: portA},
			{Id: "b", Port: portB},
		},
		Endpoints: endpoints,
	}}
}

func hpMustAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func hpCheckEndpoint(t *testing.T, name string, got bindtest.ChannelEndpoint2, wantAddrPort string, wantLocalPort uint16) {
	t.Helper()
	if addrp := hpMustAddrPort(t, wantAddrPort); got.DstIPPort() != addrp {
		t.Fatalf("%s: DstIPPort() = %v, want %v", name, got.DstIPPort(), addrp)
	}
	if got.LocalPort() != wantLocalPort {
		t.Fatalf("%s: LocalPort() = %d, want %d", name, got.LocalPort(), wantLocalPort)
	}
}

func TestHPSourceEndpoint(t *testing.T) {
	net := hpNetwork(map[string]state.NodeId{
		"192.168.1.1:25565": "a",
		"192.168.1.2:1234":  "b",
	}, state.PortSpec{25565}, state.PortSpec{25565})

	hpCheckEndpoint(t, "a primary", net.sourceEndpoint("a", 0), "192.168.1.1:25565", 0)
	hpCheckEndpoint(t, "a secondary", net.sourceEndpoint("a", 25566), "192.168.1.1:25566", 0)
	hpCheckEndpoint(t, "b legacy primary", net.sourceEndpoint("b", 0), "192.168.1.2:1234", 0)
	hpCheckEndpoint(t, "b legacy secondary", net.sourceEndpoint("b", 1235), "192.168.1.2:1235", 0)
}

func TestHPArrivalEndpoint(t *testing.T) {
	net := hpNetwork(map[string]state.NodeId{
		"192.168.1.1:25565": "a",
		"192.168.1.2:1234":  "b",
	}, state.PortSpec{25565}, state.PortSpec{25565})

	from := net.sourceEndpoint("a", 0)
	primary := bindtest.NewChannelEndpoint2(hpMustAddrPort(t, "192.168.1.2:1234"), 0)
	hpCheckEndpoint(t, "legacy primary arrival", net.arrivalEndpoint(from, primary), "192.168.1.1:25565", 0)

	multi := hpNetwork(map[string]state.NodeId{
		"192.168.1.1:25565": "a",
		"192.168.1.2:25565": "b",
		"192.168.1.2:25567": "b",
	}, state.PortSpec{25565}, state.PortSpec{25565, 25567})

	fromSecondary := multi.sourceEndpoint("a", 25566)
	secondary := bindtest.NewChannelEndpoint2(hpMustAddrPort(t, "192.168.1.2:25567"), 25566)
	hpCheckEndpoint(t, "secondary arrival", multi.arrivalEndpoint(fromSecondary, secondary), "192.168.1.1:25566", 25567)

	primaryMulti := bindtest.NewChannelEndpoint2(hpMustAddrPort(t, "192.168.1.2:25565"), 0)
	hpCheckEndpoint(t, "multi primary arrival", multi.arrivalEndpoint(from, primaryMulti), "192.168.1.1:25565", 0)
}

func TestHPPortRouting(t *testing.T) {
	harness := &VirtualHarness{
		Central: state.CentralCfg{Routers: []state.RouterCfg{
			{NodeCfg: state.NodeCfg{Id: "a"}},
			{NodeCfg: state.NodeCfg{Id: "b"}},
		}},
		Local: []state.LocalCfg{
			{Id: "a", Port: state.PortSpec{25565, 25566}},
			{Id: "b", Port: state.PortSpec{25565, 25567}},
		},
		Endpoints: map[string]state.NodeId{
			"192.168.1.1:25565": "a",
			"192.168.1.1:25566": "a",
			"192.168.1.2:25565": "b",
			"192.168.1.2:25567": "b",
		},
	}
	primaryLink := harness.AddLink("192.168.1.1:25565", "192.168.1.2:25565")
	secondaryLink := harness.AddLink("192.168.1.1:25566", "192.168.1.2:25567")

	recv := &hpRecordingBind{}
	net := &InMemoryNetwork{cfg: harness, binds: []conn.Bind{nil, recv}}

	from := net.sourceEndpoint("a", 25566)
	to := bindtest.NewChannelEndpoint2(hpMustAddrPort(t, "192.168.1.2:25567"), 25566)
	net.virtualInternet([]byte("probe"), 5, from, to)

	if got := secondaryLink.Packets.Load(); got != 1 {
		t.Fatalf("secondary link carried %d packets, want 1", got)
	}
	if got := primaryLink.Packets.Load(); got != 0 {
		t.Fatalf("primary link carried %d packets, want 0", got)
	}
	if len(recv.eps) != 1 || len(recv.eps[0]) != 1 {
		t.Fatalf("receiver got %v, want one datagram", recv.eps)
	}
	arrival := recv.eps[0][0].(bindtest.ChannelEndpoint2)
	hpCheckEndpoint(t, "routed arrival", arrival, "192.168.1.1:25566", 25567)
}

func TestHPChannelBindLocalPorts(t *testing.T) {
	bind := bindtest.NewChannelBind2()[0]
	b, ok := bind.(conn.PortBinder)
	if !ok {
		t.Fatal("channel bind is not a conn.PortBinder")
	}

	ep, err := bind.ParseEndpoint("192.168.1.1:25565")
	if err != nil {
		t.Fatal(err)
	}
	if got := ep.LocalPort(); got != 0 {
		t.Fatalf("ParseEndpoint LocalPort() = %d, want 0", got)
	}

	ep, err = b.ParseEndpointOn(25566, "192.168.1.1:25565")
	if err != nil {
		t.Fatal(err)
	}
	hpCheckEndpoint(t, "ParseEndpointOn", ep.(bindtest.ChannelEndpoint2), "192.168.1.1:25565", 25566)
}
