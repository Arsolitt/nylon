//go:build linux

package perf

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

func statmResidentPages(t *testing.T) uint64 {
	t.Helper()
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
	return pages
}

func TestReadRSSReadsResidentPages(t *testing.T) {
	before := statmResidentPages(t)
	got, ok := readRSS()
	after := statmResidentPages(t)

	pageSize := uint64(os.Getpagesize())
	if !ok {
		t.Fatal("readRSS returned ok=false on Linux")
	}
	if got == 0 {
		t.Fatal("readRSS returned 0 bytes; the test process has resident pages")
	}
	// /proc/self/statm reads bracket readRSS so only page faults from the
	// microsecond interval matter, not arbitrary drift. A small margin keeps
	// runtime page churn deterministic while rejecting unit bugs (raw pages or
	// a doubled page size).
	loPages, hiPages := before, after
	if loPages > hiPages {
		loPages, hiPages = hiPages, loPages
	}
	const pageMargin = 64
	margin := uint64(pageMargin) * pageSize
	low := loPages * pageSize
	if low < margin {
		low = 0
	} else {
		low -= margin
	}
	high := hiPages*pageSize + margin
	if got < low || got > high {
		t.Fatalf("readRSS = %d bytes, bracketed /proc/self/statm resident range is [%d, %d] bytes (%d..%d pages of %d bytes)",
			got, low, high, loPages, hiPages, pageSize)
	}
	if got%pageSize != 0 {
		t.Fatalf("readRSS = %d, not a multiple of page size %d", got, pageSize)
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
