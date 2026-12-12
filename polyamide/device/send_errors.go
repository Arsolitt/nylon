package device

import (
	"errors"
	"syscall"
)

// Reasons reported by the device send-error metric.
const (
	SendErrorReasonMessageTooLong = "message_too_long"
	SendErrorReasonUnreachable    = "unreachable"
	SendErrorReasonOther          = "other"
)

// SendErrors counts the packet batches a device failed to send, by reason.
type SendErrors struct {
	MessageTooLong uint64
	Unreachable    uint64
	Other          uint64
}

// SendErrors returns the failed send batches, accumulated since the device
// started.
func (device *Device) SendErrors() SendErrors {
	return SendErrors{
		MessageTooLong: device.sendErrors.messageTooLong.Load(),
		Unreachable:    device.sendErrors.unreachable.Load(),
		Other:          device.sendErrors.other.Load(),
	}
}

// sendErrorReason maps a failed batch to the metric's closed reason set.
func sendErrorReason(err error) string {
	switch {
	case errors.Is(err, syscall.EMSGSIZE):
		return SendErrorReasonMessageTooLong
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return SendErrorReasonUnreachable
	default:
		return SendErrorReasonOther
	}
}

func (device *Device) countSendError(err error) {
	switch sendErrorReason(err) {
	case SendErrorReasonMessageTooLong:
		device.sendErrors.messageTooLong.Add(1)
	case SendErrorReasonUnreachable:
		device.sendErrors.unreachable.Add(1)
	default:
		device.sendErrors.other.Add(1)
	}
}
