package core

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"google.golang.org/protobuf/proto"
)

// NyProtoId is the pseudo IP version carried by nylon control frames; it
// aliases the device constant so the two definitions cannot drift.
const NyProtoId = device.ProtoVersion

// errMessageBufferBudgetExhausted marks a transient SendNylonBundle failure
// when the control message-buffer budget has no free buffer. Callers that
// retry on a schedule must leave pending work queued and not treat it as
// fatal.
var errMessageBufferBudgetExhausted = errors.New("message buffer budget exhausted")

// isIPVersion reports whether ver carries an IPv4 or IPv6 packet. NyProtoId
// frames use a different version and must not enter IP routing: GetDst reports
// 0.0.0.0 for them, which a covering default route would match.
func isIPVersion(ver int) bool {
	return ver == 4 || ver == 6
}

// polyamide traffic control for nylon

func (n *Nylon) InstallTC() {
	t := n.Trace

	if n.DBG_trace_tc {
		n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
			if packet.Validate() { // make sure it's an IP packet
				peer := packet.FromPeer
				if peer == nil {
					peer = packet.ToPeer
				}
				src := packet.GetSrc()
				dst := packet.GetDst()
				if src.IsValid() &&
					dst.IsValid() &&
					peer != nil &&
					src != netip.IPv4Unspecified() && src != netip.IPv6Unspecified() &&
					dst != netip.IPv4Unspecified() && dst != netip.IPv6Unspecified() {
					t.Submit(fmt.Sprintf("Unhandled TC packet: %v -> %v, peer %s\n", packet.GetSrc(), packet.GetDst(), peer))
				}
			}
			return device.TcPass, nil
		})
	}

	// bounce back packets if using system routing
	if n.UseSystemRouting {
		n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
			if !isIPVersion(packet.GetIPVersion()) {
				return device.TcPass, nil
			}
			if packet.Incoming() {
				// bounce incoming packets
				//dev.Log.Verbosef("BounceFwd packet: %v -> %v", packet.GetSrc(), packet.GetDst())
				return device.TcBounce, nil
			}
			return device.TcPass, nil
		})
		// forward only outgoing packets based on the routing table
		n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
			if !isIPVersion(packet.GetIPVersion()) {
				return device.TcPass, nil
			}
			entry, ok := n.router.Tables.Load().Forward.Lookup(packet.GetDst())
			if ok && !packet.Incoming() {
				if entry.Blackhole {
					return device.TcDrop, nil
				}
				packet.ToPeer = entry.Peer
				if n.DBG_trace_tc {
					t.Submit(fmt.Sprintf("Fwd packet: %v -> %v, via %s\n", packet.GetSrc(), packet.GetDst(), entry.Nh))
				}
				return device.TcForward, nil
			}
			return device.TcPass, nil
		})
	} else {
		// forward packets based on the routing table
		n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
			if !isIPVersion(packet.GetIPVersion()) {
				return device.TcPass, nil
			}
			entry, ok := n.router.Tables.Load().Forward.Lookup(packet.GetDst())
			if ok {
				if entry.Blackhole {
					return device.TcDrop, nil
				}
				packet.ToPeer = entry.Peer
				if n.DBG_trace_tc {
					t.Submit(fmt.Sprintf("Fwd packet: %v -> %v, via %s\n", packet.GetSrc(), packet.GetDst(), entry.Nh))
				}
				return device.TcForward, nil
			}
			return device.TcPass, nil
		})

		// handle TTL
		n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
			if !isIPVersion(packet.GetIPVersion()) {
				return device.TcPass, nil
			}
			if packet.Incoming() {
				// allow traceroute to figure out the route
				ttl := packet.GetTTL()
				if ttl >= 1 {
					ttl--
					packet.DecrementTTL()
				}
				if ttl == 0 {
					if n.DBG_trace_tc {
						t.Submit(fmt.Sprintf("TTL Expired: %v -> %v\n", packet.GetSrc(), packet.GetDst()))
					}
					return device.TcBounce, nil
				}
			}
			return device.TcPass, nil
		})
	}

	// handle passive client traffic separately

	// bounce back packets destined for the current node
	n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
		// NyProtoId frames carry no address; GetDst would report 0.0.0.0, which
		// a self-originated default route makes a local exit.
		if !isIPVersion(packet.GetIPVersion()) {
			return device.TcPass, nil
		}
		// we should only accept packets destined to us, but not our passive clients
		if n.tcLocalExit(packet.GetDst()) {
			if n.DBG_trace_tc {
				t.Submit(fmt.Sprintf("Exit: %v -> %v\n", packet.GetSrc(), packet.GetDst()))
			}
			return device.TcBounce, nil
		}
		//dev.Log.Verbosef("pass packet: %v -> %v", packet.GetSrc(), packet.GetDst())
		return device.TcPass, nil
	})

	// handle incoming nylon packets
	n.Device.InstallFilter(func(dev *device.Device, packet *device.TCElement) (device.TCAction, error) {
		if packet.Incoming() && packet.GetIPVersion() == NyProtoId {
			n.handleNylonPacket(packet.Payload(), packet.FromEp, packet.FromPeer)
			return device.TcDrop, nil
		}
		return device.TcPass, nil
	})
}

// tcLocalExit reports whether dst terminates on this node: the longest match
// over the full forwarding table is a route this node itself originates (own
// address, VIPs, pod CIDRs and other statics). Forward is a superset of Exit,
// so a learned more-specific inside a self-originated aggregate wins
// longest-match and forwards instead of bouncing. Held (blackholed)
// more-specifics are excluded so the forward filter drops them rather than
// letting a covering aggregate resurrect delivery.
//
// Callers must only pass IPv4/IPv6 destinations: non-IP frames report
// 0.0.0.0 and are filtered by protocol version before this lookup.
func (n *Nylon) tcLocalExit(dst netip.Addr) bool {
	entry, ok := n.router.Tables.Load().Forward.Lookup(dst)
	return ok && entry.Nh == n.Id && !entry.Blackhole
}

func (n *Nylon) SendNylon(pkt *protocol.Ny, endpoint conn.Endpoint, peer *device.Peer) error {
	return n.SendNylonBundle(&protocol.TransportBundle{Packets: []*protocol.Ny{pkt}}, endpoint, peer)
}

func (n *Nylon) SendNylonBundle(pkt *protocol.TransportBundle, endpoint conn.Endpoint, peer *device.Peer) error {
	tce := n.Device.NewTCElement()
	if tce == nil {
		return errMessageBufferBudgetExhausted
	}
	padding := n.Device.TransportPadding()
	tce.Padding = padding
	offset := int(padding) + device.MessageTransportOffsetContent + device.PolyHeaderSize
	// InitPacket slices the frame at padding+MessageTransportHeaderSize and the
	// marshal below writes at offset, so padding+19 plus the payload must fit
	// the message buffer (its length is device.MaxMessageSize). A padding this
	// large would otherwise panic on the first control send.
	if offset > len(tce.Buffer) {
		n.Device.PutMessageBuffer(tce.Buffer)
		n.Device.PutTCElement(tce)
		return fmt.Errorf("transport padding %d exceeds the %d-byte message limit", padding, device.MaxMessageSize)
	}
	if size := proto.Size(pkt); offset+size > len(tce.Buffer) {
		n.Device.PutMessageBuffer(tce.Buffer)
		n.Device.PutTCElement(tce)
		return fmt.Errorf("transport bundle of %d bytes with padding %d exceeds the %d-byte message limit", size, padding, device.MaxMessageSize)
	}
	buf, err := proto.MarshalOptions{
		Deterministic: true,
	}.MarshalAppend(tce.Buffer[offset:offset], pkt)
	if err != nil {
		n.Device.PutMessageBuffer(tce.Buffer)
		n.Device.PutTCElement(tce)
		return err
	}
	tce.InitPacket(NyProtoId, uint16(len(buf)+device.PolyHeaderSize))
	tce.Priority = device.TcHighPriority

	tce.ToEp = endpoint
	tce.ToPeer = peer

	// TODO: Optimize? is it worth it?

	tcs := device.NewTCState()

	n.Device.TCBatch([]*device.TCElement{tce}, tcs)
	return nil
}

func (n *Nylon) handleNylonPacket(packet []byte, endpoint conn.Endpoint, peer *device.Peer) {
	// we need to be careful here, since this function is called on the dataplane
	defer func() {
		err := recover()
		if err != nil {
			n.Log.Error("panic while handling poly socket", "err", err)
		}
	}()

	bundle := &protocol.TransportBundle{}
	err := proto.Unmarshal(packet, bundle)
	if err != nil {
		// log skipped message
		n.Log.Debug("Failed to unmarshal packet", "err", err)
		return
	}

	nt := n.PeerMap.Load()
	if nt == nil {
		return // not loaded yet
	}
	if peer == nil {
		n.Log.Debug("dropping nylon packet without an authenticated peer")
		return
	}
	neigh, ok := (*nt)[state.NyPublicKey(peer.GetPublicKey())]
	if !ok {
		// This is expected briefly while a peer is being retired after a config
		// change. The packet was authenticated under an obsolete generation.
		n.Log.Debug("dropping nylon packet from an unknown peer", "key", peer.GetPublicKey())
		return
	}

	var routeBatch []*protocol.Ny_Update
	flushRoutes := func() {
		if len(routeBatch) == 0 {
			return
		}
		updates := routeBatch
		routeBatch = nil
		if len(updates) == 1 {
			update := updates[0]
			n.Dispatch(func() error {
				return n.routerHandleRouteUpdate(neigh, update)
			})
			return
		}
		n.Dispatch(func() error {
			return n.routerHandleRouteUpdates(neigh, updates)
		})
	}
	for _, pkt := range bundle.Packets {
		switch pkt.Type.(type) {
		case *protocol.Ny_SeqnoRequestOp:
			flushRoutes()
			n.Dispatch(func() error {
				return n.routerHandleSeqnoRequest(neigh, pkt.GetSeqnoRequestOp())
			})
		case *protocol.Ny_RouteOp:
			routeBatch = append(routeBatch, pkt.GetRouteOp())
		case *protocol.Ny_AckRetractOp:
			flushRoutes()
			n.Dispatch(func() error {
				return n.routerHandleAckRetract(neigh, pkt.GetAckRetractOp())
			})
		case *protocol.Ny_ProbeOp:
			flushRoutes()
			// we don't want to wait for dispatch before responding to this packet
			handleProbe(n, pkt.GetProbeOp(), endpoint, peer, neigh)
		}
	}
	flushRoutes()
}
