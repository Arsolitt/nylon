/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/encodeous/nylon/perf"
	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/tun"
	"golang.org/x/crypto/chacha20poly1305"
)

/* Outbound flow
 *
 * 1. TUN queue
 * 1.5 Traffic Control (sequential)
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 *
 * The functions in this file occur (roughly) in the order in
 * which the packets are processed.
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * the content is preceded by enough "junk" to contain the transport header
 * (to allow the construction of transport messages in-place)
 */

type QueueOutboundElement struct {
	buffer      *[MaxMessageSize]byte // slice holding the packet data
	packet      []byte                // slice of "buffer" (always!)
	nonce       uint64                // nonce for encryption
	keypair     *Keypair              // keypair for encryption
	peer        *Peer                 // related peer
	endpoint    conn.Endpoint         // if the element is bound for a specific endpoint
	padding     uint32
	isKeepalive bool
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

func (device *Device) NewOutboundElement() *QueueOutboundElement {
	buffer, ok := device.tryAcquireMessageBufferControl()
	if !ok {
		return nil
	}
	elem := device.GetOutboundElement()
	elem.buffer = buffer
	elem.nonce = 0
	elem.padding = device.paddings.transport.Load()
	elem.isKeepalive = false
	// keypair and peer were cleared (if necessary) by clearPointers.
	return elem
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = nil
	elem.packet = nil
	elem.keypair = nil
	elem.peer = nil
	elem.endpoint = nil
	elem.isKeepalive = false
}

/* Queues a keepalive if no packets are queued for peer
 */
func (peer *Peer) SendKeepalive() {
	if len(peer.queue.staged) == 0 && peer.isRunning.Load() {
		elem := peer.device.NewOutboundElement()
		if elem != nil {
			elem.isKeepalive = true
			elemsContainer := peer.device.GetOutboundElementsContainer()
			elemsContainer.elems = append(elemsContainer.elems, elem)
			select {
			case peer.queue.staged <- elemsContainer:
				peer.device.Log.Verbosef("%v - Sending keepalive packet", peer)
			default:
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}
		}
	}
	peer.notifyStaged()
}

// handshakeObfBuffers renders the configured handshake obfuscation chains into
// fresh buffers. Published chains are immutable, so this does not need the IPC
// lock.
func (device *Device) handshakeObfBuffers() [][]byte {
	var bufs [][]byte
	for i := range device.ipackets {
		ipacket := device.ipackets[i].Load()
		if ipacket == nil {
			continue
		}
		n := ipacket.ObfuscatedLen(0)
		if n < 0 || n > maxObfChainLen {
			// newObfChain rejects such chains; never allocate an oversized
			// buffer at handshake time if an invalid chain reaches here.
			device.Log.Errorf("I%d obf chain has invalid fixed length %d, skipping", i+1, n)
			continue
		}
		buf := make([]byte, n)
		ipacket.Obfuscate(buf, nil)
		bufs = append(bufs, buf)
	}
	return bufs
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {
	return peer.sendHandshakeInitiation(isRetry, nil)
}

// sendHandshakeInitiation sends an initiation to the peer's endpoints. An
// explicit endpoint is used only while the list is empty: a data packet staged
// for a known address is a valid way back in after a full quarantine. It is
// consumed exactly once and only when an initiation to it is actually sent, so
// a rate-limited attempt does not lose it and a timer retry never reuses it.
// lastSentHandshake is stamped only when an initiation is sent.
func (peer *Peer) sendHandshakeInitiation(isRetry bool, explicitEp conn.Endpoint) error {
	tookStaged := false
	peer.endpoints.Lock()
	empty := len(peer.endpoints.val) == 0
	peer.endpoints.Unlock()
	if empty && explicitEp == nil {
		explicitEp = peer.takeStagedEndpoint()
		tookStaged = explicitEp != nil
	}
	if empty && explicitEp == nil {
		peer.device.Log.Verbosef("%v - Cannot send handshake initiation, no endpoints available", peer)
		return nil
	}

	if !isRetry {
		peer.timers.handshakeAttempts.Store(0)
	}

	peer.handshake.mutex.RLock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.RUnlock()
		if tookStaged {
			peer.restoreStagedEndpoint(explicitEp)
		}
		return nil
	}
	peer.handshake.mutex.RUnlock()

	peer.handshake.mutex.Lock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.Unlock()
		if tookStaged {
			peer.restoreStagedEndpoint(explicitEp)
		}
		return nil
	}
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.Log.Verbosef("%v - Sending handshake initiation", peer)

	msg, err := peer.device.CreateMessageInitiation(peer)
	if err != nil {
		peer.device.Log.Errorf("%v - Failed to create initiation message: %v", peer, err)
		return err
	}

	sendBuffer := peer.device.handshakeObfBuffers()
	sendBuffer = append(sendBuffer, peer.device.JunkPackets()...)

	padding := int(peer.device.paddings.init.Load())
	trailerLen := max(peer.randomTrailer(padding+MessageInitiationSize), 0)

	buf := make([]byte, padding+MessageInitiationSize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, msg)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	peer.timersAnyAuthenticatedPacketTraversal(false)
	peer.timersAnyAuthenticatedPacketSent()

	cip, err := peer.device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageInitiationSize:]
	rand.Read(trailer)

	sendBuffer = append(sendBuffer, buf)

	// try a different index every time
	peer.endpoints.Lock()
	var selEp conn.Endpoint
	if len(peer.endpoints.val) == 0 {
		selEp = explicitEp
	} else {
		peer.endpoints.lastInitIndex = (peer.endpoints.lastInitIndex + 1) % len(peer.endpoints.val)
		selEp = peer.endpoints.val[peer.endpoints.lastInitIndex]
	}
	peer.endpoints.Unlock()

	eps := make([]conn.Endpoint, len(sendBuffer))
	for i := range eps {
		eps[i] = selEp
	}
	err = peer.SendBuffers(sendBuffer, eps)
	if err != nil {
		peer.device.Log.Verbosef("%v - Failed to send handshake initiation: %v", peer, err)
	}
	peer.timersHandshakeInitiated()

	return err
}

func (peer *Peer) SendHandshakeResponse(srcEndpoint conn.Endpoint) error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.Log.Verbosef("%v - Sending handshake response", peer)

	response, err := peer.device.CreateMessageResponse(peer)
	if err != nil {
		peer.device.Log.Errorf("%v - Failed to create response message: %v", peer, err)
		return err
	}

	padding := int(peer.device.paddings.response.Load())
	trailerLen := max(peer.randomTrailer(padding+MessageResponseSize), 0)

	buf := make([]byte, padding+MessageResponseSize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, response)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	err = peer.BeginSymmetricSession()
	if err != nil {
		peer.device.Log.Errorf("%v - Failed to derive keypair: %v", peer, err)
		return err
	}

	peer.timersSessionDerived()
	peer.timersAnyAuthenticatedPacketTraversal(false)
	peer.timersAnyAuthenticatedPacketSent()

	cip, err := peer.device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageResponseSize:]
	rand.Read(trailer)

	// TODO: allocation could be avoided
	err = peer.SendBuffers([][]byte{buf}, []conn.Endpoint{srcEndpoint})
	if err != nil {
		peer.device.Log.Errorf("%v - Failed to send handshake response: %v", peer, err)
	}
	return err
}

func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
	device.Log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
	msgType := device.headers.cookie.Load().PickOne()

	reply, err := device.cookieChecker.CreateReply(
		initiatingElem.packet,
		sender,
		initiatingElem.endpoint.DstToBytes(),
		msgType,
	)
	if err != nil {
		device.Log.Errorf("Failed to create cookie reply: %v", err)
		return err
	}

	padding := int(device.paddings.cookie.Load())
	trailerLen := max(device.randomTrailer(padding+MessageCookieReplySize), 0)

	buf := make([]byte, padding+MessageCookieReplySize+trailerLen)

	crypt := buf[:padding]
	rand.Read(crypt)

	writer := bytes.NewBuffer(buf[padding:padding])
	binary.Write(writer, binary.LittleEndian, reply)
	packet := writer.Bytes()

	cip, err := device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
	if err != nil {
		return err
	}
	if cip != nil {
		cip.XORKeyStream(packet, packet)
	}

	trailer := buf[padding+MessageCookieReplySize:]
	rand.Read(trailer)

	// TODO: allocation could be avoided
	device.net.bind.Send([][]byte{buf}, initiatingElem.endpoint)

	return nil
}

func (peer *Peer) keepKeyFreshSending() {
	keypair := peer.keypairs.Current()
	if keypair == nil {
		return
	}
	nonce := keypair.sendNonce.Load()
	if nonce > RekeyAfterMessages || (keypair.isInitiator && time.Since(keypair.created) > RekeyAfterTime) {
		peer.SendHandshakeInitiation(false)
	}
}

// RoutineReadFromTUN drains one TUN queue. Devices that expose several queues
// run one reader each, which is what keeps a single stalled downstream peer from
// parking every queue.
func (device *Device) RoutineReadFromTUN(q int) {
	defer func() {
		device.Log.Verbosef("Routine: TUN reader %d - stopped", q)
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.Log.Verbosef("Routine: TUN reader %d - started", q)

	var (
		batchSize = device.BatchSize()
		readErr   error
		rBufs     = make([][]byte, batchSize)
		bufs      = make([]*[MaxMessageSize]byte, batchSize)
		count     = batchSize
		sizes     = make([]int, batchSize)
		tcBufs    = make([]*TCElement, 0, batchSize)
		tcs       = NewTCState()
	)

	for i := 0; i < batchSize; i++ {
		bufs[i] = device.getScratchMessageBuffer()
		rBufs[i] = bufs[i][:]
	}
	defer func() {
		for i := range bufs {
			if bufs[i] != nil {
				device.putScratchMessageBuffer(bufs[i])
				bufs[i] = nil
			}
		}
	}()

	for {
		padding := device.paddings.transport.Load()
		offset := MessageTransportHeaderSize + int(padding)

		// read packets
		if device.tun.multi != nil {
			count, readErr = device.tun.multi.ReadQueue(q, rBufs, sizes, offset)
		} else {
			count, readErr = device.tun.device.Read(rBufs, sizes, offset)
		}
		// A zero-count read is the idle poll of a non-blocking TUN
		// implementation; sampling it would skew the histogram.
		if count > 0 {
			perf.TunReadBatchSize.Add(float64(count))
			perf.TunReadFramesTotal.Add(uint64(count))
			device.dataActivity.Add(uint64(count))
		}

		for i := 0; i < count; i++ {
			if sizes[i] < 1 {
				continue
			}
			if !device.tryReserveMessageBufferData() {
				perf.MessageBufferDropsTun.Add(1)
				continue
			}
			tce := device.GetTCElement()
			tce.Buffer = bufs[i]
			tce.Packet = bufs[i][offset : offset+sizes[i]]
			tce.Padding = padding
			tcBufs = append(tcBufs, tce)

			bufs[i] = device.getScratchMessageBuffer()
			rBufs[i] = bufs[i][:]
		}

		// pass to traffic control
		device.TCBatch(tcBufs, tcs)

		tcBufs = tcBufs[:0]

		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.Log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.Log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
	peer.recordStagedEndpoint(elems)
	for {
		select {
		case peer.queue.staged <- elems:
			peer.notifyStaged()
			return
		default:
		}
		select {
		case tooOld := <-peer.queue.staged:
			perf.TunStagedDropsTotal.Add(uint64(len(tooOld.elems)))
			for _, elem := range tooOld.elems {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(tooOld)
		default:
		}
	}
}

// recordStagedEndpoint remembers the endpoint of an explicitly addressed
// staged packet, so the handshake that packet needs can leave while the peer
// has no known endpoint. takeStagedEndpoint clears it on the next drain.
func (peer *Peer) recordStagedEndpoint(elems *QueueOutboundElementsContainer) {
	for _, elem := range elems.elems {
		if elem.endpoint == nil {
			continue
		}
		peer.stagedEndpoint.Lock()
		peer.stagedEndpoint.val = elem.endpoint
		peer.stagedEndpoint.Unlock()
		return
	}
}

// takeStagedEndpoint returns and clears the endpoint recorded by
// recordStagedEndpoint.
func (peer *Peer) takeStagedEndpoint() conn.Endpoint {
	peer.stagedEndpoint.Lock()
	ep := peer.stagedEndpoint.val
	peer.stagedEndpoint.val = nil
	peer.stagedEndpoint.Unlock()
	return ep
}

// restoreStagedEndpoint puts back an endpoint taken for an attempt that never
// left. A newer endpoint recorded meanwhile wins over the restored one.
func (peer *Peer) restoreStagedEndpoint(ep conn.Endpoint) {
	peer.stagedEndpoint.Lock()
	if peer.stagedEndpoint.val == nil {
		peer.stagedEndpoint.val = ep
	}
	peer.stagedEndpoint.Unlock()
}

// SendStagedPackets drains the peer's staged packets, blocking until they are
// handed off. Callers on the datapath notify RoutineStagedPump instead.
func (peer *Peer) SendStagedPackets() {
	peer.sendStagedPackets(nil)
}

// handoff pushes c onto ch, reporting false when the pump is stopping first.
func handoff(ch chan *QueueOutboundElementsContainer, c *QueueOutboundElementsContainer, stop <-chan struct{}) bool {
	select {
	case ch <- c:
		return true
	case <-stop: // nil channel for callers that must block (SendStagedPackets)
		return false
	}
}

// notifyStaged wakes RoutineStagedPump without blocking. A dropped
// notification is safe: the pump drains the staged queue until it is empty.
func (peer *Peer) notifyStaged() {
	select {
	case peer.queue.stagedNotify <- struct{}{}:
	default:
	}
}

// RoutineStagedPump drains the peer's staged packets into the encryption and
// outbound queues. It is the only consumer of peer.queue.staged, so the nonce
// order is assigned by exactly one goroutine per peer.
func (peer *Peer) RoutineStagedPump() {
	defer peer.stopping.Done()
	for {
		if !peer.isRunning.Load() {
			return
		}
		select {
		case <-peer.queue.stagedNotify:
		case <-peer.queue.stagedStop:
			// A stop token from a previous Stop() must not end this cycle.
			continue
		}
		peer.sendStagedPackets(peer.queue.stagedStop)
	}
}

func (peer *Peer) sendStagedPackets(stop <-chan struct{}) {
top:
	if len(peer.queue.staged) == 0 || !peer.device.isUp() {
		return
	}

	keypair := peer.keypairs.Current()
	if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= RejectAfterTime {
		// The initiation consults the staged endpoint itself: it may only be
		// consumed by this drain if the handshake is actually sent.
		peer.sendHandshakeInitiation(false, nil)
		return
	}

	// A session is live, so a recorded endpoint is stale: it must not start a
	// later handshake after the session expires.
	peer.takeStagedEndpoint()

	for {
		var elemsContainerOOO *QueueOutboundElementsContainer
		select {
		case elemsContainer := <-peer.queue.staged:
			i := 0
			for _, elem := range elemsContainer.elems {
				elem.peer = peer
				elem.nonce = keypair.sendNonce.Add(1) - 1
				if elem.nonce >= RejectAfterMessages {
					keypair.sendNonce.Store(RejectAfterMessages)
					if elemsContainerOOO == nil {
						elemsContainerOOO = peer.device.GetOutboundElementsContainer()
					}
					elemsContainerOOO.elems = append(elemsContainerOOO.elems, elem)
					continue
				} else {
					elemsContainer.elems[i] = elem
					i++
				}

				elem.keypair = keypair
			}
			elemsContainer.Lock()
			elemsContainer.elems = elemsContainer.elems[:i]

			if elemsContainerOOO != nil {
				peer.StagePackets(elemsContainerOOO) // XXX: Out of order, but we can't front-load go chans
			}

			if len(elemsContainer.elems) == 0 {
				peer.device.PutOutboundElementsContainer(elemsContainer)
				goto top
			}

			// add to parallel and sequential queue
			if peer.isRunning.Load() {
				// The encryption handoff must come first: a container that is
				// queued for transmission is then always unlocked when the
				// encryption worker is done with it, so a stopping peer can
				// never strand RoutineSequentialSender on Lock().
				if !handoff(peer.device.queue.encryption.c, elemsContainer, stop) {
					for _, elem := range elemsContainer.elems {
						peer.device.PutMessageBuffer(elem.buffer)
						peer.device.PutOutboundElement(elem)
					}
					peer.device.PutOutboundElementsContainer(elemsContainer)
					return
				}
				if !handoff(peer.queue.outbound.c, elemsContainer, stop) {
					// The peer is stopping and no sender will consume the
					// container, but the encryption worker still owns it and
					// releases the lock when done. Recycle only after that
					// unlock, otherwise the elements and their buffers are
					// stranded with the container.
					go func() {
						elemsContainer.Lock()
						for _, elem := range elemsContainer.elems {
							peer.device.PutMessageBuffer(elem.buffer)
							peer.device.PutOutboundElement(elem)
						}
						elemsContainer.Unlock()
						peer.device.PutOutboundElementsContainer(elemsContainer)
					}()
					return
				}
			} else {
				for _, elem := range elemsContainer.elems {
					peer.device.PutMessageBuffer(elem.buffer)
					peer.device.PutOutboundElement(elem)
				}
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}

			if elemsContainerOOO != nil {
				goto top
			}
		default:
			return
		}
	}
}

func (peer *Peer) FlushStagedPackets() {
	for {
		select {
		case elemsContainer := <-peer.queue.staged:
			for _, elem := range elemsContainer.elems {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(elemsContainer)
		default:
			return
		}
	}
}

func calculatePaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1))
	if paddedSize > mtu {
		paddedSize = mtu
	}
	return paddedSize - lastUnit
}

func (peer *Peer) randomPaddingAddition(packetSize int) int {
	addition := peer.device.contentPaddingAddition.Load()

	if addition.IsZero() {
		return -1
	}

	udpWindow := int(peer.udpWindow.Load())
	if udpWindow < packetSize {
		return 0
	}

	add := int(addition.PickOne())
	space := udpWindow - packetSize
	if add > space {
		add = space
	}
	return add
}

func (device *Device) randomTrailer(packetSize int) int {
	if !device.randomTrailers.Load() {
		return -1
	}

	if DefaultUdpWindow < packetSize {
		return 0
	}
	return int(fastrandn(uint32(DefaultUdpWindow - packetSize)))
}

func (peer *Peer) randomTrailer(packetSize int) int {
	if !peer.device.randomTrailers.Load() {
		return -1
	}

	udpWindow := int(peer.udpWindow.Load())
	if udpWindow < packetSize {
		return 0
	}
	return int(fastrandn(uint32(udpWindow - packetSize)))
}

/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.Log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.Log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		for _, elem := range elemsContainer.elems {
			// shift packet offset in case of S4 changes
			if p := device.paddings.transport.Load(); p != elem.padding {
				oldOffset := int(elem.padding) + MessageTransportHeaderSize
				newOffset := int(p) + MessageTransportHeaderSize
				if newOffset+len(elem.packet) > len(elem.buffer) {
					elem.packet = nil
					continue
				}
				n := copy(elem.buffer[newOffset:], elem.buffer[oldOffset:oldOffset+len(elem.packet)])
				elem.packet = elem.buffer[newOffset : newOffset+n]
				elem.padding = p
			}

			udpWindow := elem.padding + MinMessageSize + uint32(len(elem.packet))
			if elem.peer.udpWindow.Load() < udpWindow {
				elem.peer.udpWindow.Store(udpWindow)
			}

			// fill crypto padding
			crypt := elem.buffer[:elem.padding]
			rand.Read(crypt)

			// populate header fields
			header := elem.buffer[elem.padding : elem.padding+MessageTransportHeaderSize]

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, device.headers.transport.Load().PickOne())
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			packetSize := len(elem.packet) + MinMessageSize + int(elem.padding)
			mtu := int(device.tun.mtu.Load())

			paddingSize := elem.peer.randomPaddingAddition(packetSize)
			if paddingSize < 0 {
				paddingSize = elem.peer.randomTrailer(packetSize)
			}
			if paddingSize < 0 {
				// pad content to multiple of 16
				paddingSize = calculatePaddingSize(len(elem.packet), mtu)
			}

			// append trailing zeroes
			oldLen := len(elem.packet)
			elem.packet = slices.Grow(elem.packet, paddingSize)
			elem.packet = elem.packet[:oldLen+paddingSize]
			clear(elem.packet[oldLen:])

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				elem.buffer[:elem.padding+MessageTransportHeaderSize],
				nonce[:],
				elem.packet,
				nil,
			)

			cip, err := device.HeaderProtectionCipher(crypt[:HeaderCipherNonceSize])
			if err != nil {
				device.Log.Errorf("Routing: header obfuscation failed - packet dropped")
				elem.packet = nil
				continue
			}
			if cip != nil {
				cip.XORKeyStream(header, header)
			}
		}
		elemsContainer.Unlock()
	}
}

/*
This function arranges buffers and endpoints by endpoint, into contiguous
segments of endpoints. It ensures that packets within the same endpoint group
are stable-ordered.
*/
func partitionBuffersByEndpoint(bufs [][]byte, eps []conn.Endpoint, outBufs *[][]byte, outEps *[]conn.Endpoint, peer *Peer) error {
	// use a naive O(n^2) algorithm since n is expected to be small

	// replace nil endpoints with the first known endpoint
	peer.endpoints.Lock()
	for i := 0; i < len(eps); i++ {
		if eps[i] == nil {
			if len(peer.endpoints.val) == 0 {
				peer.endpoints.Unlock()
				return errors.New("no known endpoints for peer")
			}
			eps[i] = peer.endpoints.val[0]
		}
	}
	peer.endpoints.Unlock()

	for i := 0; i < len(bufs); i++ {
		// If endpoint is nil, it has already been processed
		// as part of an earlier group.
		if eps[i] == nil {
			continue
		}

		// This is the first item of a new group.
		currentEp := eps[i]
		*outBufs = append(*outBufs, bufs[i])
		*outEps = append(*outEps, currentEp)
		eps[i] = nil // Mark as visited

		// Scan the rest of the array for other items in this group
		for j := i + 1; j < len(bufs); j++ {
			// Check if it's the same endpoint
			if eps[j] == currentEp {
				// It's part of the same group. Add it.
				*outBufs = append(*outBufs, bufs[j])
				*outEps = append(*outEps, currentEp)
				eps[j] = nil // Mark as visited
			}
		}
	}
	return nil
}

func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.Log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.Log.Verbosef("%v - Routine: sequential sender - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)
	parBufs := make([][]byte, 0, maxBatchSize)
	eps := make([]conn.Endpoint, 0)
	parEps := make([]conn.Endpoint, 0)

	for elemsContainer := range peer.queue.outbound.c {
		bufs = bufs[:0]
		eps = eps[:0]
		parBufs = parBufs[:0]
		parEps = parEps[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// peer has been stopped; return re-usable Elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		elemsContainer.Lock()
		for _, elem := range elemsContainer.elems {
			if elem.packet == nil {
				// encryption failed
				continue
			}
			if !elem.isKeepalive {
				dataSent = true
			}

			bufs = append(bufs, elem.packet)
			eps = append(eps, elem.endpoint)
		}

		peer.timersAnyAuthenticatedPacketTraversal(false)
		peer.timersAnyAuthenticatedPacketSent()

		err := partitionBuffersByEndpoint(bufs, eps, &parBufs, &parEps, peer)
		if err != nil {
			device.countSendError(err)
			device.Log.Errorf("%v - Failed to send data packets: %v", peer, err)
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		err = peer.SendBuffers(parBufs, parEps)
		if dataSent {
			peer.timersDataSent()
		}
		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			var errGSO conn.ErrUDPGSODisabled
			if errors.As(err, &errGSO) {
				device.Log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.countSendError(err)
			device.Log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}
