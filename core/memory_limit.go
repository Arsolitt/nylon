package core

import (
	"os"
	"strconv"
	"strings"
)

const cgroupMemoryMaxPath = "/sys/fs/cgroup/memory.max"

// parseCgroupMemoryMax parses a cgroup v2 memory.max value. Only finite
// positive byte counts are accepted; "max", empty, invalid and non-positive
// values report no limit.
func parseCgroupMemoryMax(data []byte) (int64, bool) {
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || value <= 0 {
		return 0, false
	}
	return value, true
}

// applyMemoryLimit sets the Go soft memory limit to 80% of the finite cgroup
// v2 memory.max value when GOMEMLIMIT is unset.
func applyMemoryLimit(path string, lookupEnv func(string) (string, bool), setLimit func(int64)) (int64, bool) {
	if _, ok := lookupEnv("GOMEMLIMIT"); ok {
		return 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	total, ok := parseCgroupMemoryMax(data)
	if !ok {
		return 0, false
	}
	// floor(total * 4 / 5) without overflowing int64.
	limit := total/5*4 + total%5*4/5
	if limit == 0 {
		return 0, false
	}
	setLimit(limit)
	return limit, true
}
