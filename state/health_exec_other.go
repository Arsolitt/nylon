//go:build !linux

package state

import (
	"context"
	"errors"
)

func validateHealthExec(HealthProfile) error {
	return errors.New("exec health checks require Linux")
}

type unsupportedExecProbe struct{}

func newExecProbe(HealthSpec) healthProbe { return unsupportedExecProbe{} }
func (unsupportedExecProbe) close()       {}
func (unsupportedExecProbe) check(context.Context) (uint32, string) {
	return INF, "config_error"
}
