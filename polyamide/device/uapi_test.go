package device

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

// TestUAPISetRejectsNegativeObfLengths checks that negative component lengths
// are rejected while parsing, before a chain can reach make() with a negative
// size during handshake setup.
func TestUAPISetRejectsNegativeObfLengths(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	for _, spec := range []string{"<r -8>", "<rc -8>", "<rd -8>", "<dz -1>"} {
		err := dev.IpcSet(uapiCfg("i1", spec))
		if err == nil {
			t.Errorf("IpcSet accepted negative length %q", spec)
			continue
		}
		if !strings.Contains(err.Error(), "negative") {
			t.Errorf("IpcSet(%q) rejected with unclear error: %v", spec, err)
		}
	}

	if err := dev.IpcSet(uapiCfg("i1", "<r 8>")); err != nil {
		t.Fatalf("valid chain rejected after a failed one: %v", err)
	}
}

// TestIPacketsConcurrentIpcAndHandshakeRead races the UAPI writer against the
// handshake read path; go test -race must stay clean.
func TestIPacketsConcurrentIpcAndHandshakeRead(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		for range 100 {
			if err := dev.IpcSet(uapiCfg("i1", "<r 12>")); err != nil {
				t.Errorf("IpcSet failed: %v", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		var buf bytes.Buffer
		for range 100 {
			buf.Reset()
			if err := dev.IpcGetOperation(&buf); err != nil {
				t.Errorf("IpcGetOperation failed: %v", err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for range 100 {
			if bufs := dev.handshakeObfBuffers(); len(bufs) > 1 {
				t.Errorf("unexpected number of handshake obf buffers: %d", len(bufs))
				return
			}
		}
	}()

	wg.Wait()
}
