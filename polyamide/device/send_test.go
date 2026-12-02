package device

import (
	"crypto/rand"
	"slices"
	"sync"
	"testing"
	"time"
)

// blockingAEAD lets a test observe the encryption worker owning a container:
// Seal blocks until the test releases it.
type blockingAEAD struct {
	entered chan struct{}
	release chan struct{}
}

func (a *blockingAEAD) NonceSize() int { return 12 }
func (a *blockingAEAD) Overhead() int  { return 16 }

func (a *blockingAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	close(a.entered)
	<-a.release
	return append(dst, plaintext...)
}

func (a *blockingAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return nil, nil
}

func poolCount(p *WaitPool) uint32 {
	p.lock.Lock()
	defer p.lock.Unlock()
	return p.count
}

func poolCounts(pools []*WaitPool) []uint32 {
	counts := make([]uint32, len(pools))
	for i, p := range pools {
		counts[i] = poolCount(p)
	}
	return counts
}

func waitPoolCountsEqual(t *testing.T, pools []*WaitPool, want []uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if got := poolCounts(pools); slices.Equal(got, want) {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("pools did not return to baseline: got %v, want %v", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestSendStagedPacketsFailedHandoffRecycles stops a peer between the encryption
// handoff and the outbound handoff and checks that the container, its elements
// and their buffers are recycled once the encryption worker releases them.
func TestSendStagedPacketsFailedHandoffRecycles(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	// Only the outbound pools are safe to instrument: NewDevice already runs
	// the TUN and receive routines, which get message buffers concurrently and
	// would race with a write of WaitPool.max.
	pools := []*WaitPool{
		dev.pool.outboundElements,
		dev.pool.outboundElementsContainer,
	}
	// Enable accounting so Get/Put imbalances are observable.
	for _, p := range pools {
		p.max = 1 << 20
	}

	if err := dev.Up(); err != nil {
		t.Fatalf("failed to bring device up: %v", err)
	}

	var pk NoisePublicKey
	if _, err := rand.Read(pk[:]); err != nil {
		t.Fatal(err)
	}
	peer, err := dev.NewPeer(pk)
	if err != nil {
		t.Fatalf("failed to create peer: %v", err)
	}

	aead := &blockingAEAD{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(aead.release) }) }
	defer release()
	peer.keypairs.Lock()
	peer.keypairs.current = &Keypair{send: aead, created: time.Now()}
	peer.keypairs.Unlock()

	// No sequential sender consumes this queue in the test, so the outbound
	// handoff can only end through the stop channel.
	peer.queue.outbound.c = make(chan *QueueOutboundElementsContainer)

	baseline := poolCounts(pools)

	elem := dev.NewOutboundElement()
	elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+16]
	elemsContainer := dev.GetOutboundElementsContainer()
	elemsContainer.elems = append(elemsContainer.elems, elem)
	peer.queue.staged <- elemsContainer

	peer.isRunning.Store(true)
	defer peer.isRunning.Store(false)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		peer.sendStagedPackets(stop)
		close(done)
	}()

	select {
	case <-aead.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("encryption worker never processed the container")
	}

	close(stop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sendStagedPackets did not return after the peer stopped")
	}

	// The encryption worker is still inside Seal, so nothing may have been
	// recycled yet.
	held := make([]uint32, len(baseline))
	for i, n := range baseline {
		held[i] = n + 1
	}
	if got := poolCounts(pools); !slices.Equal(got, held) {
		t.Fatalf("elements recycled before the encryption worker released the container: got %v, want %v", got, held)
	}

	release()
	waitPoolCountsEqual(t, pools, baseline, 5*time.Second)
}

// TestHandshakeObfBuffersSkipsOversizedChain checks the allocation guard at
// the handshake site: a chain that bypassed newObfChain must never reach
// make() with a multi-gigabyte length.
func TestHandshakeObfBuffersSkipsOversizedChain(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	dev.ipackets[0].Store(&obfChain{
		Spec: "<r 2000000000>",
		obfs: []obf{&randObf{length: 2000000000}},
	})
	if bufs := dev.handshakeObfBuffers(); len(bufs) != 0 {
		t.Fatalf("handshakeObfBuffers rendered %d oversized buffers", len(bufs))
	}
	dev.ipackets[0].Store(nil)
}
