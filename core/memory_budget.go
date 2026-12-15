package core

import (
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/state"
)

func resolveMessageBufferBudget(cfg *state.LocalCfg) int {
	if cfg != nil && cfg.MessageBufferBudget != nil {
		return *cfg.MessageBufferBudget
	}
	return device.DefaultMessageBufferBudget
}
