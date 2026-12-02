package core

import (
	"net/netip"
	"testing"
	"time"

	"github.com/encodeous/nylon/polyamide/conn"
	"github.com/encodeous/nylon/polyamide/device"
	"github.com/encodeous/nylon/polyamide/tun/tuntest"
	"github.com/encodeous/nylon/state"
)

func TestScanPassivePeersHoldsPerPrefix(t *testing.T) {
	tunables := state.DefaultRouterTunables()

	var pk device.NoisePublicKey
	for i := range pk {
		pk[i] = byte(i + 1)
	}

	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "passive-test: "))
	t.Cleanup(dev.Close)
	if _, err := dev.NewPeer(pk); err != nil {
		t.Fatalf("adding peer: %v", err)
	}

	exclusiveP := netip.MustParsePrefix("10.0.1.1/32")
	anycastP := netip.MustParsePrefix("10.0.1.2/32")

	ccfg := state.CentralCfg{
		Routers: []state.RouterCfg{{NodeCfg: state.NodeCfg{Id: "A"}}},
		Clients: []state.ClientCfg{{NodeCfg: state.NodeCfg{
			Id:     "phone",
			PubKey: state.NyPublicKey(pk),
			Prefixes: []state.PrefixHealthWrapper{
				{PrefixHealth: &state.StaticPrefixHealth{Prefix: exclusiveP}},
				{PrefixHealth: &state.StaticPrefixHealth{Prefix: anycastP}},
			},
		}}},
	}

	rs := &state.RouterState{
		RouterTunables: &tunables,
		Id:             "A",
		SelfSeqno:      make(map[netip.Prefix]uint16),
		Routes:         make(map[netip.Prefix]state.SelRoute),
		Sources:        make(map[state.Source]state.FD),
		// The client is still advertised only for its exclusive prefix; the
		// anycast prefix is advertised by another router, so it should not be
		// held.
		Advertised: map[netip.Prefix]state.Advertisement{
			exclusiveP: {NodeId: "phone", Expiry: time.Now().Add(time.Hour)},
		},
		Neighbours: []*state.Neighbour{{
			Id: "B",
			Routes: map[netip.Prefix]state.NeighRoute{
				anycastP: {PubRoute: state.PubRoute{
					Source: state.Source{NodeId: "B", Prefix: anycastP},
					FD:     state.FD{Metric: 1},
				}},
			},
		}},
	}

	n := &Nylon{
		RouterTunables: tunables,
		ConfigState:    state.ConfigState{CentralCfg: ccfg},
		RouterState:    rs,
		Device:         dev,
	}

	if err := scanPassivePeers(n); err != nil {
		t.Fatalf("scanPassivePeers: %v", err)
	}

	adv, ok := rs.Advertised[exclusiveP]
	if !ok {
		t.Fatalf("exclusive prefix %v was not re-advertised", exclusiveP)
	}
	if !adv.IsPassiveHold {
		t.Fatalf("exclusive prefix %v was not held for the passive client", exclusiveP)
	}
	if adv, ok := rs.Advertised[anycastP]; ok && adv.IsPassiveHold {
		t.Fatalf("anycast prefix %v must not be held, another node advertises it", anycastP)
	}
}
