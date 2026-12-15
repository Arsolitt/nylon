package device

import (
	"slices"

	"github.com/encodeous/nylon/polyamide/conn"
)

// polyamide traffic control provides a facility to re-order, manipulate, and redirect packets between nylon/polyamide nodes
// this facility operates at the IP/polysock level

type TCAction int
type TCPriority int

const (
	// TcPass will pass the packet on to the next layer
	TcPass TCAction = iota
	// TcBounce will bounce the packet back to the system for handling
	TcBounce
	// TcForward will send the packet through nylon/polyamide. toPeer must be set in TCElement
	TcForward
	// TcDrop will completely drop the packet
	TcDrop
)

const (
	TcNormalPriority TCPriority = iota
	TcMediumPriority
	TcHighPriority
	TcMaxPriority
)

type TCFilter func(dev *Device, packet *TCElement) (TCAction, error)

// ProtoVersion is the pseudo IP version used for polyamide control frames.
// Only version 4 and 6 frames carry a destination that AllowedIPs.Lookup
// accepts. core.NyProtoId aliases this value so the two cannot drift.
const ProtoVersion = 8

// polyProtoVersion retains the unexported name used by package tests.
const polyProtoVersion = ProtoVersion

func TCFAllowedip(dev *Device, packet *TCElement) (TCAction, error) {
	if packet == nil || len(packet.Packet) == 0 {
		return TcDrop, nil
	}
	if packet.ToPeer != nil {
		return TcForward, nil
	}
	switch packet.GetIPVersion() {
	case 4, 6:
		peer := dev.Allowedips.Lookup(packet.GetDstBytes())
		if peer != nil {
			packet.ToPeer = peer
			//fmt.Printf("fw: %s -> %s\n", packet.GetDst().String(), peer)
			return TcForward, nil
		}

		//fmt.Printf("nfw addr: %s\n", packet.GetDst().String())
		return TcPass, nil
	case ProtoVersion:
		// poly control frames are consumed by a later filter; passing them on
		// keeps control traffic working. Other versions must never reach
		// TCFBounce, which would inject them into the TUN.
		return TcPass, nil
	default:
		return TcDrop, nil
	}
}

func TCFDrop(dev *Device, packet *TCElement) (TCAction, error) {
	//dev.Log.Verbosef("TCFDrop packet: %v -> %v", packet.GetSrc(), packet.GetDst())
	return TcDrop, nil
}

func TCFBounce(dev *Device, packet *TCElement) (TCAction, error) {
	if packet.Incoming() {
		//dev.Log.Verbosef("TCFBounce packet: %v -> %v", packet.GetSrc(), packet.GetDst())
		return TcBounce, nil
	}
	return TcPass, nil
}

type TCElement struct {
	Buffer   *[MaxMessageSize]byte // slice holding the packet data
	Packet   []byte                // slice of "buffer" (always!)
	FromEp   conn.Endpoint         // what the source wireguard UDP endpoint (if any) is
	ToEp     conn.Endpoint         // which wireguard UDP endpoint to send this Packet to
	FromPeer *Peer                 // which peer (if any) sent us this Packet
	ToPeer   *Peer                 // which peer to send this Packet to
	Priority TCPriority            // Priority, higher is better

	// Padding is the AWG crypto padding (S4-class) prefixing the transport
	// header in Buffer; it defines the wire layout [padding][header][packet].
	Padding uint32
}

func (elem *TCElement) clearPointers() {
	elem.Buffer = nil
	elem.Packet = nil
	elem.FromEp = nil
	elem.ToEp = nil
	elem.FromPeer = nil
	elem.ToPeer = nil
	elem.Padding = 0
}

func (device *Device) NewTCElement() *TCElement {
	buffer, ok := device.tryAcquireMessageBufferControl()
	if !ok {
		return nil
	}
	elem := device.GetTCElement()
	elem.Buffer = buffer
	return elem
}

func (device *Device) InstallFilter(filter TCFilter) {
	device.TCFilters = append(device.TCFilters, filter)
}

type TCState struct {
	priority     [][]*TCElement
	bouncePkts   []*TCElement
	bounceGroups [][]*TCElement // per-writer scratch, grown to the TUN queue count
	elemsForPeer map[*Peer][]*TCElement
}

func NewTCState() *TCState {
	return &TCState{
		priority:     make([][]*TCElement, TcMaxPriority+1),
		bouncePkts:   make([]*TCElement, 0, conn.IdealBatchSize),
		elemsForPeer: make(map[*Peer][]*TCElement),
	}
}

func (device *Device) TCBatch(batch []*TCElement, tcs *TCState) {
	for i, elem := range batch {
		// process TC Filters
		act := TcPass
		if !elem.ParsePacket() || !elem.Validate() {
			device.Log.Errorf("Found malformed packet, dropping packet")
			act = TcDrop
		} else {
			for _, filter := range slices.Backward(device.TCFilters) {
				nAct, err := filter(device, elem)
				act = nAct
				if err != nil {
					device.Log.Errorf("Error on filter action: %v", err)
					act = TcDrop
				}
				if act != TcPass {
					break
				}
			}
		}
		if act == TcPass {
			device.Log.Errorf("Unexpectedly passed all filters!")
			act = TcDrop
		}

		batch[i] = nil

		switch act {
		case TcDrop:
			// cleanup
			device.PutMessageBuffer(elem.Buffer)
			device.PutTCElement(elem)
		case TcBounce:
			// bounce back to system
			tcs.bouncePkts = append(tcs.bouncePkts, elem)
		case TcForward:
			// reroute/forward packet
			if elem.ToPeer == nil {
				device.Log.Errorf("Failed to forward packet to destination, toPeer not set")
				device.PutMessageBuffer(elem.Buffer)
				device.PutTCElement(elem)
				continue
			}
			tcs.priority[elem.Priority] = append(tcs.priority[elem.Priority], elem)
		default:
			panic("unreachable default case")
		}
	}

	// bounce packets back to the system
	if len(tcs.bouncePkts) > 0 {
		device.enqueueBounceWrite(tcs, tcs.bouncePkts)
		for i := range tcs.bouncePkts {
			tcs.bouncePkts[i] = nil
		}
		tcs.bouncePkts = tcs.bouncePkts[:0]
	}

	// forward packets to peers based on priority
	for p, elems := range slices.Backward(tcs.priority) {
		for i, elem := range elems {
			if elem == nil {
				continue
			}
			tcs.elemsForPeer[elem.ToPeer] = append(tcs.elemsForPeer[elem.ToPeer], elem)
			elems[i] = nil
		}
		tcs.priority[p] = tcs.priority[p][:0]
	}

	// stage packets to peers
	for peer, elems := range tcs.elemsForPeer {
		if len(elems) == 0 {
			continue
		}
		if peer.isRunning.Load() {
			obec := device.GetOutboundElementsContainer()
			for i, elem := range elems {
				obe := device.GetOutboundElement()
				obe.nonce = 0
				obe.endpoint = elem.ToEp
				obe.packet = elem.Packet
				obe.buffer = elem.Buffer
				obe.padding = elem.Padding
				obec.elems = append(obec.elems, obe)
				device.PutTCElement(elem)
				elems[i] = nil
			}
			peer.StagePackets(obec)
		} else {
			for i, elem := range elems {
				device.PutMessageBuffer(elem.Buffer)
				device.PutTCElement(elem)
				elems[i] = nil
			}
		}
		tcs.elemsForPeer[peer] = elems[:0]
	}
}
