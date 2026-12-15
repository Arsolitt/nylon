//go:build linux

package perf

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestReadRSSReadsResidentPages(t *testing.T) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Fatalf("reading /proc/self/statm: %v", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		t.Fatalf("/proc/self/statm has %d fields, want at least 2", len(fields))
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		t.Fatalf("parsing resident pages %q: %v", fields[1], err)
	}
	pageSize := uint64(os.Getpagesize())
	want := pages * pageSize

	got, ok := readRSS()
	if !ok {
		t.Fatal("readRSS returned ok=false on Linux")
	}
	if got == 0 {
		t.Fatal("readRSS returned 0 bytes; the test process has resident pages")
	}
	if got%pageSize != 0 {
		t.Fatalf("readRSS = %d, not a multiple of page size %d", got, pageSize)
	}
	// RSS can move while other runtime threads fault pages; allow generous drift
	// but still pin the unit conversion against /proc/self/statm.
	const tolerance = 64 << 20
	if got+tolerance < want || want+tolerance < got {
		t.Fatalf("readRSS = %d bytes, /proc/self/statm reports %d bytes", got, want)
	}

	for _, s := range Snapshot() {
		if s.Name != "nylon_process_rss_bytes" {
			continue
		}
		if s.Value <= 0 {
			t.Fatalf("nylon_process_rss_bytes = %v, want a positive Linux RSS", s.Value)
		}
		return
	}
	t.Fatal("Snapshot is missing nylon_process_rss_bytes")
}
