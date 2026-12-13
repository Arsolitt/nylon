package state

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
)

func lpTestDevice(t *testing.T, bind conn.Bind) (*device.Device, *EndpointResolver) {
	t.Helper()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), bind, device.NewLogger(device.LogLevelError, ""))
	t.Cleanup(func() { dev.Close() })
	return dev, NewEndpointResolver(nil)
}

func lpTestEndpoint(t *testing.T, address string, localPort uint16) *NylonEndpoint {
	t.Helper()
	tunables := DefaultRouterTunables()
	ep := NewEndpoint(address, false, nil, &tunables)
	ep.LocalPort = localPort
	return ep
}

func lpMustWgEndpoint(t *testing.T, dev *device.Device, resolver *EndpointResolver, ep *NylonEndpoint) conn.Endpoint {
	t.Helper()
	wgEp, err := ep.GetWgEndpoint(dev, resolver)
	if err != nil {
		t.Fatalf("GetWgEndpoint(%s, local port %d): %v", ep.Address, ep.LocalPort, err)
	}
	return wgEp
}

func TestGetWgEndpointUsesLinkLocalPort(t *testing.T) {
	const secondaryPort uint16 = 51821
	dev, resolver := lpTestDevice(t, conn.NewMultiBind([]uint16{51820, secondaryPort}))

	primary := lpTestEndpoint(t, "127.0.0.1:51111", 0)
	wgEp := lpMustWgEndpoint(t, dev, resolver, primary)
	if got := wgEp.LocalPort(); got != 0 {
		t.Errorf("primary link reports local port %d, want 0", got)
	}
	if want := netip.MustParseAddrPort("127.0.0.1:51111"); wgEp.DstIPPort() != want {
		t.Errorf("primary link destination = %v, want %v", wgEp.DstIPPort(), want)
	}

	secondary := lpTestEndpoint(t, "127.0.0.1:51111", secondaryPort)
	if got := lpMustWgEndpoint(t, dev, resolver, secondary).LocalPort(); got != secondaryPort {
		t.Errorf("secondary link reports local port %d, want %d", got, secondaryPort)
	}
}

func TestGetWgEndpointRecreatesOnAddressOrLocalPortChange(t *testing.T) {
	const secondaryPort uint16 = 51821
	dev, resolver := lpTestDevice(t, conn.NewMultiBind([]uint16{51820, secondaryPort}))

	ep := lpTestEndpoint(t, "127.0.0.1:51111", 0)
	first := lpMustWgEndpoint(t, dev, resolver, ep)
	if again := lpMustWgEndpoint(t, dev, resolver, ep); again != first {
		t.Error("cached endpoint replaced while address and local port are unchanged")
	}

	ep.LocalPort = secondaryPort
	portChanged := lpMustWgEndpoint(t, dev, resolver, ep)
	if portChanged == first {
		t.Error("endpoint not re-created after the local port changed")
	}
	if got := portChanged.LocalPort(); got != secondaryPort {
		t.Errorf("endpoint after local port change reports %d, want %d", got, secondaryPort)
	}

	ep.Address = "127.0.0.1:51112"
	addrChanged := lpMustWgEndpoint(t, dev, resolver, ep)
	if addrChanged == portChanged {
		t.Error("endpoint not re-created after the destination address changed")
	}
	if want := netip.MustParseAddrPort("127.0.0.1:51112"); addrChanged.DstIPPort() != want {
		t.Errorf("endpoint after address change points at %v, want %v", addrChanged.DstIPPort(), want)
	}
}

func TestGetWgEndpointOnSinglePortBind(t *testing.T) {
	dev, resolver := lpTestDevice(t, conn.NewDefaultBind())

	primary := lpTestEndpoint(t, "127.0.0.1:51111", 0)
	wgEp := lpMustWgEndpoint(t, dev, resolver, primary)
	if got := wgEp.LocalPort(); got != 0 {
		t.Errorf("primary link reports local port %d, want 0", got)
	}

	const unboundPort uint16 = 51821
	secondary := lpTestEndpoint(t, "127.0.0.1:51111", unboundPort)
	_, err := secondary.GetWgEndpoint(dev, resolver)
	if !errors.Is(err, conn.ErrPortNotBound) {
		t.Fatalf("single-port bind accepted local port %d: %v", unboundPort, err)
	}
	if !strings.Contains(err.Error(), "51821") {
		t.Errorf("error %q does not name the local port %d", err, unboundPort)
	}
}

func TestNylonEndpointLinkKey(t *testing.T) {
	const secondaryPort uint16 = 51821
	primary := lpTestEndpoint(t, "10.0.0.1:51820", 0)
	secondary := lpTestEndpoint(t, "10.0.0.1:51820", secondaryPort)
	samePrimary := lpTestEndpoint(t, "10.0.0.1:51820", 0)

	if primary.LinkKey() == secondary.LinkKey() {
		t.Errorf("links sharing an address but not a local port have equal keys %+v", primary.LinkKey())
	}
	if primary.LinkKey() != samePrimary.LinkKey() {
		t.Errorf("equal links have different keys: %+v vs %+v", primary.LinkKey(), samePrimary.LinkKey())
	}
}

func TestPortSpecLinkPorts(t *testing.T) {
	cases := []struct {
		name string
		spec PortSpec
		want []uint16
	}{
		{"empty", nil, []uint16{0}},
		{"single", PortSpec{51820}, []uint16{0}},
		{"three", PortSpec{51820, 51821, 51822}, []uint16{0, 51821, 51822}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.spec.LinkPorts(); !slices.Equal(got, tc.want) {
				t.Errorf("LinkPorts() = %v, want %v", got, tc.want)
			}
		})
	}
}
