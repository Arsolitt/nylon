package core

import (
	"net/netip"
	"testing"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestFlushIOKeepsPendingEntriesWhenBudgetExhausted(t *testing.T) {
	peerKey := state.NyPrivateKey{2}
	dev := device.NewDeviceWithOptions(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, "router-budget-test: "),
		device.DeviceOptions{MessageBufferBudget: 1},
	)
	defer dev.Close()

	_, err := dev.NewPeer(device.NoisePublicKey(peerKey.Pubkey()))
	require.NoError(t, err)

	const peerId = state.NodeId("peer")
	tunables := state.DefaultRouterTunables()
	ep := state.NewEndpoint("127.0.0.1:1", false, nil, &tunables)
	ep.Renew()

	n := &Nylon{
		RouterTunables: tunables,
		ConfigState: state.ConfigState{
			CentralCfg: state.CentralCfg{
				Routers: []state.RouterCfg{
					{NodeCfg: state.NodeCfg{Id: "self"}},
					{NodeCfg: state.NodeCfg{Id: peerId, PubKey: peerKey.Pubkey()}},
				},
			},
		},
		RouterState: &state.RouterState{
			RouterTunables: &tunables,
			Neighbours: []*state.Neighbour{
				{Id: peerId, Eps: []state.Endpoint{ep}},
			},
		},
		Device: dev,
	}
	n.RouterState.RouterTunables = &n.RouterTunables
	n.router.IO = make(map[state.NodeId]*IOPending)

	seqSource := state.Source{NodeId: peerId, Prefix: netip.MustParsePrefix("10.0.0.0/24")}
	updatePrefix := netip.MustParsePrefix("10.0.0.0/24")
	ackPrefix := netip.MustParsePrefix("10.0.0.0/24")
	nio := n.GetNeighIO(peerId)
	nio.SeqnoReq[seqSource] = state.Pair[uint16, uint8]{V1: 1, V2: 1}
	nio.Updates[updatePrefix] = &protocol.Ny_Update{RouterId: string(peerId)}
	nio.Acks[ackPrefix] = struct{}{}

	held := dev.GetMessageBuffer()
	require.NotNil(t, held)

	require.NoError(t, n.flushIO())
	require.Contains(t, nio.SeqnoReq, seqSource)
	require.Contains(t, nio.Updates, updatePrefix)
	require.Contains(t, nio.Acks, ackPrefix)

	dev.PutMessageBuffer(held)

	require.NoError(t, n.flushIO())
	require.Empty(t, nio.SeqnoReq)
	require.Empty(t, nio.Updates)
	require.Empty(t, nio.Acks)
}
