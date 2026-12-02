//go:build integration

package integration

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/encodeous/nylon/core"
	"github.com/encodeous/nylon/state"
	"github.com/stretchr/testify/assert"
	"go.uber.org/goleak"
)

// TestDynamicPrefixAnnounceAndWithdraw exercises the prefixes.d contract end
// to end (design §4.5): writing a file to the watched directory must announce
// the prefix through the routing protocol, and deleting it must retract the
// announcement again.
func TestDynamicPrefixAnnounceAndWithdraw(t *testing.T) {
	defer goleak.VerifyNone(t)

	vh := &VirtualHarness{}
	a1 := "192.168.10.1:1234"
	vh.NewNode("a", "10.0.0.1/32")
	b1 := "192.168.10.2:1234"
	vh.NewNode("b", "10.0.0.2/32")
	c1 := "192.168.10.3:1234"
	vh.NewNode("c", "10.0.0.3/32")
	vh.Central.Graph = []string{
		"a, b, c",
	}
	vh.Endpoints = map[string]state.NodeId{
		a1: "a",
		b1: "b",
		c1: "c",
	}
	vh.AddLink(a1, b1)
	vh.AddLink(b1, a1)
	vh.AddLink(a1, c1)
	vh.AddLink(c1, a1)
	vh.AddLink(b1, c1)
	vh.AddLink(c1, b1)

	vh.Central.DynamicPrefixRanges = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	dir := t.TempDir()
	vh.Local[vh.IndexOf("a")].DynamicPrefixesDir = dir

	errs := vh.Start()
	defer vh.Stop()

	a := vh.Nylons[vh.IndexOf("a")].Load()
	b := vh.Nylons[vh.IndexOf("b")].Load()

	vip := netip.MustParsePrefix("10.99.0.1/32")

	// announce
	assert.NoError(t, os.WriteFile(filepath.Join(dir, "10-vip.json"),
		[]byte(`{"version":1,"prefixes":[{"type":"static","prefix":"10.99.0.1/32","metric":0}]}`), 0o644))
	waitForDynamicPrefix(t, errs, a, b, vip, true)

	// withdraw
	assert.NoError(t, os.Remove(filepath.Join(dir, "10-vip.json")))
	waitForDynamicPrefix(t, errs, a, b, vip, false)
}

type dynamicPrefixObservation int

const (
	// dynamicPrefixPresent means a advertises the prefix and b routes it.
	dynamicPrefixPresent dynamicPrefixObservation = iota
	// dynamicPrefixAbsent means both nodes confirmed the prefix is gone:
	// node a no longer advertises it and node b no longer routes it.
	dynamicPrefixAbsent
	// dynamicPrefixMixed means exactly one probe still observes the prefix
	// (e.g. a withdrawn its advertisement but b's route lingers, or
	// vice versa). Nothing can be concluded yet, so callers retry.
	dynamicPrefixMixed
	// dynamicPrefixTimeout means a probe never ran, so nothing was learned.
	dynamicPrefixTimeout
)

// waitForDynamicPrefix polls (via Dispatch, so reads race-free) until node a
// has/hasn't advertised the prefix and node b has/hasn't selected a route
// for it. A dispatch that never runs is a failure, not an absence.
func waitForDynamicPrefix(t *testing.T, errs <-chan error, a, b *core.Nylon, prefix netip.Prefix, want bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errs:
			t.Fatal(err)
		default:
		}
		switch dynamicPrefixState(a, b, prefix) {
		case dynamicPrefixTimeout:
			t.Fatalf("timed out observing dynamic prefix %s: main loop did not dispatch", prefix)
		case dynamicPrefixPresent:
			if want {
				return
			}
		case dynamicPrefixAbsent:
			if !want {
				return
			}
		case dynamicPrefixMixed:
			// Only one side changed yet: half-removed (or half-installed)
			// prefix. Keep polling so absence requires both probes.
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for dynamic prefix %s want=%v", prefix, want)
}

func dynamicPrefixState(a, b *core.Nylon, prefix netip.Prefix) dynamicPrefixObservation {
	aState := make(chan bool, 1)
	bState := make(chan bool, 1)
	a.Dispatch(func() error {
		_, ok := a.RouterState.Advertised[prefix]
		aState <- ok
		return nil
	})
	b.Dispatch(func() error {
		_, ok := b.RouterState.Routes[prefix]
		bState <- ok
		return nil
	})
	var advertised bool
	select {
	case advertised = <-aState:
	case <-time.After(2 * time.Second):
		return dynamicPrefixTimeout
	}
	var routed bool
	select {
	case routed = <-bState:
	case <-time.After(2 * time.Second):
		return dynamicPrefixTimeout
	}
	switch {
	case advertised && routed:
		return dynamicPrefixPresent
	case !advertised && !routed:
		return dynamicPrefixAbsent
	default:
		return dynamicPrefixMixed
	}
}
