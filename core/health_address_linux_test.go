package core

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestManagedAddressNetlinkOwnership(t *testing.T) {
	for _, cidr := range []string{"192.0.2.9/32", "2001:db8::9/128"} {
		t.Run(cidr, func(t *testing.T) {
			_, _, target := addressFixture(cidr)
			req := addressMutation(target, 7, addressAdd)
			require.NotZero(t, req.Flags&unix.NLM_F_EXCL)
			require.Zero(t, req.Flags&unix.NLM_F_REPLACE)
			payload := req.Serialize()[unix.SizeofNlMsghdr:]
			alias, err := parseAddressAlias(payload)
			require.NoError(t, err)
			require.Equal(t, target.Prefix, alias.prefix)
			require.Equal(t, uint32(7), alias.index)
			require.Equal(t, target.mark, alias.mark)
			require.True(t, alias.usable)
			require.False(t, alias.renew)
			// Simulate a kernel/other owner retaining only the metric.
			req.AddData(nl.NewRtAttr(ifaProto, []byte{0}))
			alias, err = parseAddressAlias(req.Serialize()[unix.SizeofNlMsghdr:])
			require.NoError(t, err)
			require.Zero(t, alias.mark)
			renew := addressMutation(target, 7, addressRenew)
			require.Zero(t, renew.Flags&unix.NLM_F_CREATE)
		})
	}
}

func TestManagedAddressIPv6Usability(t *testing.T) {
	_, _, target := addressFixture("2001:db8::9/128")
	for _, flags := range []uint32{unix.IFA_F_TENTATIVE, unix.IFA_F_DADFAILED, unix.IFA_F_DEPRECATED, unix.IFA_F_OPTIMISTIC} {
		req := addressMutation(target, 1, addressAdd)
		req.AddData(nl.NewRtAttr(unix.IFA_FLAGS, nl.Uint32Attr(flags)))
		alias, err := parseAddressAlias(req.Serialize()[unix.SizeofNlMsghdr:])
		require.NoError(t, err)
		require.False(t, alias.usable)
		require.Equal(t, target.mark, alias.mark)
	}
}
