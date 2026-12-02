package device

import (
	"net/netip"
	"testing"
)

// tcPacketForVersion builds a minimally valid frame for the pseudo IP version.
func tcPacketForVersion(ver int) []byte {
	var n int
	switch ver {
	case 4:
		n = 20
	case 6:
		n = 40
	default:
		n = 8
	}
	p := make([]byte, n)
	p[0] = byte(ver) << 4
	return p
}

// TestTCFAllowedipNonIPVersions checks that frames which cannot be looked up in
// the allowed-IPs table are rejected without panicking, while poly control
// frames (version 8) still pass through to the consumer.
func TestTCFAllowedipNonIPVersions(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	for ver := range 9 {
		elem := &TCElement{Packet: tcPacketForVersion(ver)}
		act, err := TCFAllowedip(dev, elem)
		if err != nil {
			t.Fatalf("version %d: unexpected error: %v", ver, err)
		}
		switch ver {
		case 4, 6, polyProtoVersion:
			if act != TcPass {
				t.Errorf("version %d: got action %d, want TcPass", ver, act)
			}
		default:
			if act != TcDrop {
				t.Errorf("version %d: got action %d, want TcDrop", ver, act)
			}
		}
	}

	if act, _ := TCFAllowedip(dev, &TCElement{}); act != TcDrop {
		t.Errorf("empty packet: got action %d, want TcDrop", act)
	}
	if act, _ := TCFAllowedip(dev, nil); act != TcDrop {
		t.Errorf("nil element: got action %d, want TcDrop", act)
	}
}

func TestTCFAllowedipForwardsKnownIPv4(t *testing.T) {
	goroutineLeakCheck(t)
	dev := randDevice(t)
	defer dev.Close()

	peer := &Peer{}
	dev.Allowedips.Insert(netip.MustParsePrefix("10.0.0.0/24"), peer)

	packet := tcPacketForVersion(4)
	copy(packet[IPv4offsetDst:], netip.MustParseAddr("10.0.0.7").AsSlice())

	elem := &TCElement{Packet: packet}
	act, err := TCFAllowedip(dev, elem)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if act != TcForward {
		t.Fatalf("got action %d, want TcForward", act)
	}
	if elem.ToPeer != peer {
		t.Fatalf("got ToPeer %v, want the allowed-IPs peer", elem.ToPeer)
	}
}
