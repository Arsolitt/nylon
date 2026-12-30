package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// netlink.Addr drops both ownership attributes. Use the same library's
// low-level requests so creation, lifetime and ownership are atomic.
const (
	ifaProto        = 11 // linux/if_addr.h IFA_PROTO; not in x/sys yet
	addressProtocol = 253
)

type linuxAddressBackend struct{}

func systemAddressBackend() addressBackend {
	var name unix.Utsname
	if unix.Uname(&name) != nil {
		return nil
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(name.Release[:]), "%d.%d", &major, &minor); err != nil || major < 6 || (major == 6 && minor < 1) {
		return nil
	}
	return linuxAddressBackend{}
}

func addressRequest(req *nl.NetlinkRequest, response uint16) ([][]byte, error) {
	// Never change the package-wide socket timeout used by the router.
	socket, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer socket.Close()
	timeout := unix.Timeval{Usec: 250000}
	if err := socket.SetSendTimeout(&timeout); err != nil {
		return nil, err
	}
	if err := socket.SetReceiveTimeout(&timeout); err != nil {
		return nil, err
	}
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: socket}}
	return req.Execute(unix.NETLINK_ROUTE, response)
}

func (linuxAddressBackend) scan() (addressInventory, error) {
	var s addressInventory
	links := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_DUMP)
	links.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	messages, err := addressRequest(links, unix.RTM_NEWLINK)
	if err != nil {
		return s, err
	}
	s.links = make(map[string]addressLink, len(messages))
	for _, data := range messages {
		if len(data) < unix.SizeofIfInfomsg {
			return s, unix.EINVAL
		}
		msg := nl.DeserializeIfInfomsg(data)
		attrs, err := nl.ParseRouteAttr(data[msg.Len():])
		if err != nil {
			return s, err
		}
		for _, attr := range attrs {
			if attr.Attr.Type == unix.IFLA_IFNAME {
				const running = unix.IFF_UP | unix.IFF_RUNNING
				s.links[unix.ByteSliceToString(attr.Value)] = addressLink{uint32(msg.Index), msg.Flags&running == running}
				break
			}
		}
	}
	addresses := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
	addresses.AddData(nl.NewIfAddrmsg(unix.AF_UNSPEC))
	messages, err = addressRequest(addresses, unix.RTM_NEWADDR)
	if err != nil {
		return s, err
	}
	s.aliases = make(map[netip.Addr][]addressAlias, len(messages))
	for _, data := range messages {
		a, err := parseAddressAlias(data)
		if err != nil {
			return s, err
		}
		if a.prefix.IsValid() {
			ip := a.prefix.Addr()
			s.aliases[ip] = append(s.aliases[ip], a)
		}
	}
	return s, nil
}

func parseAddressAlias(data []byte) (addressAlias, error) {
	var a addressAlias
	if len(data) < unix.SizeofIfAddrmsg {
		return a, unix.EINVAL
	}
	msg := nl.DeserializeIfAddrmsg(data)
	if msg.Family != unix.AF_INET && msg.Family != unix.AF_INET6 {
		return a, nil
	}
	attrs, err := nl.ParseRouteAttr(data[msg.Len():])
	if err != nil {
		return a, err
	}
	var local, destination netip.Addr
	var protocol byte
	var valid, preferred uint32
	flags := uint32(msg.Flags)
	for _, attr := range attrs {
		value := attr.Value
		switch attr.Attr.Type {
		case unix.IFA_LOCAL, unix.IFA_ADDRESS:
			ip, ok := netip.AddrFromSlice(value)
			if !ok || ip.Is4() != (msg.Family == unix.AF_INET) {
				return a, unix.EINVAL
			}
			if attr.Attr.Type == unix.IFA_LOCAL {
				local = ip
			} else {
				destination = ip
			}
		case unix.IFA_RT_PRIORITY, unix.IFA_FLAGS:
			if len(value) != 4 {
				return a, unix.EINVAL
			}
			if attr.Attr.Type == unix.IFA_RT_PRIORITY {
				a.mark = binary.NativeEndian.Uint32(value)
			} else {
				flags = binary.NativeEndian.Uint32(value)
			}
		case ifaProto:
			if len(value) != 1 {
				return a, unix.EINVAL
			}
			protocol = value[0]
		case unix.IFA_CACHEINFO:
			if len(value) < unix.SizeofIfaCacheinfo {
				return a, unix.EINVAL
			}
			cache := nl.DeserializeIfaCacheInfo(value)
			valid, preferred = cache.Valid, cache.Prefered
		}
	}
	if !local.IsValid() {
		local = destination
	}
	a.prefix = netip.PrefixFrom(local, int(msg.Prefixlen))
	if !a.prefix.IsValid() {
		return a, unix.EINVAL
	}
	if protocol != addressProtocol || (destination.IsValid() && destination != local) {
		a.mark = 0
	}
	a.index = msg.Index
	const unusable = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED | unix.IFA_F_OPTIMISTIC
	a.usable = flags&unusable == 0 && valid > 0 && preferred > 0
	a.renew = valid <= addressLeaseSeconds/2
	return a, nil
}

func (b linuxAddressBackend) change(t addressTarget, index uint32, op addressOperation) error {
	if !t.Prefix.IsValid() || !t.Prefix.IsSingleIP() || index == 0 {
		return unix.EINVAL
	}
	if op != addressAdd {
		// Linux does not offer a conditional delete by tag. Re-read just
		// before modifying, never using a previous pass's ownership cache.
		current, err := b.scan()
		if err != nil {
			return err
		}
		actual, _ := current.inspect(t, op == addressRenew)
		if actual != op || current.links[t.Interface].index != index {
			return unix.ESTALE
		}
	}
	_, err := addressRequest(addressMutation(t, index, op), 0)
	return err
}

func addressMutation(t addressTarget, index uint32, op addressOperation) *nl.NetlinkRequest {
	kind, flags := unix.RTM_NEWADDR, unix.NLM_F_ACK
	switch op {
	case addressAdd:
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	case addressRenew:
		flags |= unix.NLM_F_REPLACE // no CREATE if it disappeared
	case addressRemove:
		kind = unix.RTM_DELADDR
	}
	req := nl.NewNetlinkRequest(kind, flags)
	ip := t.Prefix.Addr()
	family := unix.AF_INET6
	if ip.Is4() {
		family = unix.AF_INET
	}
	msg := nl.NewIfAddrmsg(family)
	msg.Index, msg.Prefixlen = index, uint8(t.Prefix.Bits())
	req.AddData(msg)
	addr := ip.AsSlice()
	req.AddData(nl.NewRtAttr(unix.IFA_ADDRESS, addr))
	if ip.Is4() {
		req.AddData(nl.NewRtAttr(unix.IFA_LOCAL, addr))
	}
	if op != addressRemove {
		req.AddData(nl.NewRtAttr(ifaProto, []byte{addressProtocol}))
		req.AddData(nl.NewRtAttr(unix.IFA_RT_PRIORITY, nl.Uint32Attr(t.mark)))
		// A finite lease also bounds stale aliases after loss of privileges,
		// ignored attributes, or removal of the local grant during downtime.
		cache := nl.IfaCacheInfo{IfaCacheinfo: unix.IfaCacheinfo{Valid: addressLeaseSeconds, Prefered: addressLeaseSeconds}}
		req.AddData(nl.NewRtAttr(unix.IFA_CACHEINFO, cache.Serialize()))
	}
	return req
}
