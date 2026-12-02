package core

import (
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/encodeous/nylon/polyamide/ipc"
	"github.com/encodeous/nylon/polyamide/tun"
	"github.com/kmahyyg/go-network-compo/wintypes"
)

func InitUAPI(logger *slog.Logger, itfName string) (net.Listener, error) {
	uapi, err := ipc.UAPIListen(itfName)
	if err != nil && strings.Contains(err.Error(), "This security ID may not be assigned as the owner of this object") {
		logger.Warn("UAPI not started. Nylon needs to be run with SYSTEM privileges. See: https://github.com/WireGuard/wgctrl-go/issues/141")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return uapi, nil
}

func InitInterface(logger *slog.Logger, ifName string) error {
	return nil
}

func ConfigureAlias(logger *slog.Logger, ifName string, addr netip.Addr) error {
	if addr.Is6() {
		return Exec(logger, "netsh", "interface", "ipv6", "add", "address", ifName, addr.String())
	}
	return Exec(logger, "netsh", "interface", "ip", "add", "address", ifName, addr.String())
}

func RemoveAlias(logger *slog.Logger, ifName string, addr netip.Addr) error {
	if addr.Is6() {
		return Exec(logger, "netsh", "interface", "ipv6", "delete", "address", ifName, addr.String())
	}
	return Exec(logger, "netsh", "interface", "ip", "delete", "address", ifName, addr.String())
}

// routeInterfaceIndex resolves the Windows interface index of the TUN device.
func routeInterfaceIndex(dev tun.Device) (string, error) {
	ifID := wintypes.LUID((dev.(*tun.NativeTun)).LUID())
	itf, err := ifID.Interface()
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(uint64(itf.InterfaceIndex), 10), nil
}

// routeFamily selects the netsh address family: route.exe only understands
// IPv4 address/mask syntax, so IPv6 goes through netsh as well.
func routeFamily(route netip.Prefix) string {
	if route.Addr().Is6() {
		return "ipv6"
	}
	return "ipv4"
}

func ConfigureRoute(logger *slog.Logger, dev tun.Device, itfName string, route netip.Prefix) error {
	ifIndex, err := routeInterfaceIndex(dev)
	if err != nil {
		return err
	}
	return Exec(logger, "netsh", "interface", routeFamily(route), "add", "route", route.String(), "interface="+ifIndex)
}

func RemoveRoute(logger *slog.Logger, dev tun.Device, itfName string, route netip.Prefix) error {
	ifIndex, err := routeInterfaceIndex(dev)
	if err != nil {
		return err
	}
	return Exec(logger, "netsh", "interface", routeFamily(route), "delete", "route", route.String(), "interface="+ifIndex)
}

func defaultSysApplyOps() SysApplyOps {
	return SysApplyOps{
		ConfigureAlias: ConfigureAlias,
		RemoveAlias:    RemoveAlias,
		ConfigureRoute: ConfigureRoute,
		RemoveRoute:    RemoveRoute,
	}
}
