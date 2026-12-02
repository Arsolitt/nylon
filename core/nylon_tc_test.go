package core

import (
	"fmt"
	"math"
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tcTestNylon builds a Nylon with Forward/Exit tables mirroring
// TableInsertRoute semantics: every route enters Forward, self routes
// additionally enter Exit.
func tcTestNylon(id state.NodeId, routes map[netip.Prefix]RouteTableEntry) *Nylon {
	n := &Nylon{
		ConfigState: state.ConfigState{
			LocalCfg: state.LocalCfg{Id: id},
		},
	}
	forward := new(bart.Table[RouteTableEntry])
	exit := new(bart.Table[RouteTableEntry])
	for prefix, entry := range routes {
		forward.Insert(prefix, entry)
		if entry.Nh == id {
			exit.Insert(prefix, entry)
		}
	}
	n.router.Tables.Store(&ForwardingTables{Forward: forward, Exit: exit})
	return n
}

func TestTCLocalExitForwardsLearnedSpecificsInsideSelfAggregates(t *testing.T) {
	// gateway scenario in a two-zone test mesh: the node originates a zone
	// aggregate, a shared slice, a VIP and its own address, and learns
	// own-zone peer /32s plus foreign aggregates
	n := tcTestNylon("node-b", map[netip.Prefix]RouteTableEntry{
		pfx("10.100.0.0/24"):   {Nh: "node-b"}, // self zone aggregate
		pfx("10.100.0.100/32"): {Nh: "node-b"}, // self VIP
		pfx("10.100.0.2/32"):   {Nh: "node-b"}, // own address
		pfx("10.110.0.0/24"):   {Nh: "node-b"}, // self shared slice
		pfx("10.100.0.1/32"):   {Nh: "node-a"}, // learned own-zone peer
		pfx("10.100.0.3/32"):   {Nh: "node-c"}, // learned own-zone peer
		pfx("10.100.1.0/24"):   {Nh: "node-d"}, // foreign aggregate
		pfx("10.100.1.2/32"):   {Nh: "node-d"}, // foreign gateway address
	})

	// learned more-specifics inside the self aggregate must forward to their
	// nexthops, not bounce as locally destined
	for dst, wantNh := range map[string]state.NodeId{
		"10.100.0.1": "node-a",
		"10.100.0.3": "node-c",
		"10.100.1.2": "node-d",
	} {
		addr := netip.MustParseAddr(dst)
		assert.False(t, n.tcLocalExit(addr), "dst %s must not be a local exit", dst)
		entry, ok := n.router.Tables.Load().Forward.Lookup(addr)
		if assert.True(t, ok, "dst %s must have a forward route", dst) {
			assert.Equal(t, wantNh, entry.Nh, "dst %s must forward to %s", dst, wantNh)
		}
	}

	// the node's own address and VIP stay local exits
	assert.True(t, n.tcLocalExit(netip.MustParseAddr("10.100.0.2")))
	assert.True(t, n.tcLocalExit(netip.MustParseAddr("10.100.0.100")))
}

func TestTCLocalExitDoesNotBounceHeldBlackholedSpecifics(t *testing.T) {
	// a retracted /32 is held as an exact-prefix blackhole (Babel hold time);
	// the covering self aggregate must not resurrect delivery for it
	n := tcTestNylon("node-b", map[netip.Prefix]RouteTableEntry{
		pfx("10.100.0.0/24"): {Nh: "node-b"},
		pfx("10.100.0.1/32"): {Nh: "node-a", Blackhole: true},
	})

	addr := netip.MustParseAddr("10.100.0.1")
	assert.False(t, n.tcLocalExit(addr), "held blackholed dst must not bounce via the covering aggregate")
	entry, ok := n.router.Tables.Load().Forward.Lookup(addr)
	if assert.True(t, ok) {
		assert.True(t, entry.Blackhole, "the forward filter drops this dst")
	}
}

func TestTCLocalExitUncoveredSelfAggregateDstIsTerminal(t *testing.T) {
	// a dst inside a self-originated aggregate with no selected more-specific
	// is terminal on this node: it bounces to the system, which has no such
	// address configured (only /32s are on lo/nylon0) and answers
	// unreachable; it must never be forwarded into the mesh. Aggregate
	// bounces are load-bearing for pod CIDRs (bounce -> kernel -> cni0).
	n := tcTestNylon("node-b", map[netip.Prefix]RouteTableEntry{
		pfx("10.100.0.0/24"): {Nh: "node-b"},
		pfx("10.100.0.1/32"): {Nh: "node-a"},
	})

	addr := netip.MustParseAddr("10.100.0.77")
	assert.True(t, n.tcLocalExit(addr), "uncovered dst inside a self aggregate is terminal here")
	entry, ok := n.router.Tables.Load().Forward.Lookup(addr)
	if assert.True(t, ok) {
		assert.Equal(t, state.NodeId("node-b"), entry.Nh, "no mesh nexthop for an uncovered dst")
	}
}

// tcControlDevice returns a bare Device (no I/O, no default filters) so tests
// can replay the Nylon-installed traffic-control filters in isolation.
func tcControlDevice() *device.Device {
	return &device.Device{Log: device.NewLogger(device.LogLevelSilent, "tc-test: ")}
}

// tcRunFilters mirrors TCBatch: filters run in reverse install order and the
// first non-pass action wins.
func tcRunFilters(dev *device.Device, elem *device.TCElement) device.TCAction {
	if !elem.ParsePacket() || !elem.Validate() {
		return device.TcDrop
	}
	for i := len(dev.TCFilters) - 1; i >= 0; i-- {
		act, err := dev.TCFilters[i](dev, elem)
		if err != nil {
			return device.TcDrop
		}
		if act != device.TcPass {
			return act
		}
	}
	return device.TcPass
}

// tcControlElement builds a NyProtoId frame shaped like SendNylonBundle's.
func tcControlElement() *device.TCElement {
	elem := &device.TCElement{Buffer: new([device.MaxMessageSize]byte)}
	elem.InitPacket(NyProtoId, device.PolyHeaderSize)
	return elem
}

// tcIPv4Element builds a minimal outbound IPv4 packet for dst.
func tcIPv4Element(dst [4]byte) *device.TCElement {
	elem := &device.TCElement{Buffer: new([device.MaxMessageSize]byte)}
	elem.Packet = elem.Buffer[device.MessageTransportHeaderSize : device.MessageTransportHeaderSize+20]
	elem.Packet[0] = 4 << 4
	elem.Packet[3] = 20 // total length
	elem.Packet[8] = 64 // TTL
	copy(elem.Packet[16:20], dst[:])
	return elem
}

func TestTCRoutingFiltersSkipNylonControlFrames(t *testing.T) {
	controlPeer := new(device.Peer)
	defaultPeer := new(device.Peer)

	for _, nh := range []state.NodeId{"node-b", "node-a"} {
		for _, systemRouting := range []bool{false, true} {
			t.Run(fmt.Sprintf("nh=%s/systemRouting=%v", nh, systemRouting), func(t *testing.T) {
				n := tcTestNylon("node-b", map[netip.Prefix]RouteTableEntry{
					pfx("0.0.0.0/0"):     {Nh: nh, Peer: defaultPeer},
					pfx("10.100.0.2/32"): {Nh: "node-b"},
				})
				n.UseSystemRouting = systemRouting
				n.Device = tcControlDevice()
				n.InstallTC()

				// The control frame's GetDst() is 0.0.0.0, inside the route.
				entry, ok := n.router.Tables.Load().Forward.Lookup(netip.IPv4Unspecified())
				require.True(t, ok)
				require.Same(t, defaultPeer, entry.Peer)
				assert.Equal(t, nh == "node-b", n.tcLocalExit(netip.IPv4Unspecified()),
					"0.0.0.0 is a local exit only for a self-originated default route")

				// An outgoing probe/route update must pass the Nylon filters so
				// the device's own AllowedIPs filter can send it to its peer; it
				// must not be bounced or rewritten to the default next hop.
				out := tcControlElement()
				out.ToPeer = controlPeer
				assert.Equal(t, device.TcPass, tcRunFilters(n.Device, out))
				assert.Same(t, controlPeer, out.ToPeer)

				// An incoming control frame is consumed by the protocol
				// consumer before any routing filter can see it.
				in := tcControlElement()
				in.FromPeer = controlPeer
				assert.Equal(t, device.TcDrop, tcRunFilters(n.Device, in))

				// Ordinary IPv4 traffic still follows the covering route. A
				// self-originated default is an exit route and bounces instead.
				if nh != "node-b" {
					v4 := tcIPv4Element([4]byte{8, 8, 8, 8})
					assert.Equal(t, device.TcForward, tcRunFilters(n.Device, v4))
					assert.Same(t, defaultPeer, v4.ToPeer)
				}
			})
		}
	}
}

func TestSendNylonBundleRejectsOversizedPadding(t *testing.T) {
	n := &Nylon{}
	dev := &device.Device{Log: device.NewLogger(device.LogLevelSilent, "tc-test: ")}
	dev.PopulatePools()
	require.NoError(t, dev.IpcSet(fmt.Sprintf("s4=%d\nh1=1\nh2=2\nh3=3\nh4=4\n\n", math.MaxUint16)))
	require.Equal(t, uint32(math.MaxUint16), dev.TransportPadding())
	n.Device = dev

	err := n.SendNylonBundle(&protocol.TransportBundle{}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "padding")
}

// TestNyProtoIdAliasesDeviceProtoVersion pins the single source of truth for
// the pseudo IP version used by polyamide control frames.
func TestNyProtoIdAliasesDeviceProtoVersion(t *testing.T) {
	require.Equal(t, device.ProtoVersion, NyProtoId)
}
