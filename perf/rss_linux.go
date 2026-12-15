//go:build linux

package perf

import (
	"os"
	"strconv"
	"strings"
)

// readRSS reads the resident page count from /proc/self/statm and converts it
// to bytes. It reports false on any read or parse failure.
func readRSS() (uint64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return pages * uint64(os.Getpagesize()), true
}
