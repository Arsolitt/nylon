//go:build !linux

package core

func systemAddressBackend() addressBackend { return nil }
