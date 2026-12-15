package core

import (
	"testing"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/require"
)

func TestResolveMessageBufferBudget(t *testing.T) {
	require.Equal(t, device.DefaultMessageBufferBudget, resolveMessageBufferBudget(&state.LocalCfg{}))

	budget := 2048
	require.Equal(t, budget, resolveMessageBufferBudget(&state.LocalCfg{MessageBufferBudget: &budget}))
}

func TestSendNylonBundleReportsExhaustedBudget(t *testing.T) {
	dev := device.NewDeviceWithOptions(
		tuntest.NewChannelTUN().TUN(),
		conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelSilent, "budget-test: "),
		device.DeviceOptions{MessageBufferBudget: 1},
	)
	defer dev.Close()

	held := dev.GetMessageBuffer()
	require.NotNil(t, held)

	n := &Nylon{Device: dev}
	err := n.SendNylonBundle(&protocol.TransportBundle{}, nil, nil)
	require.Error(t, err)
	require.ErrorIs(t, err, errMessageBufferBudgetExhausted)
	require.Contains(t, err.Error(), "message buffer budget exhausted")

	dev.PutMessageBuffer(held)
}
