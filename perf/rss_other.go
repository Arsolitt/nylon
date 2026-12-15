//go:build !linux

package perf

func readRSS() (uint64, bool) { return 0, false }
