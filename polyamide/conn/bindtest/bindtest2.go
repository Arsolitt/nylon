/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package bindtest

import (
	"github.com/encodeous/nylon/polyamide/conn"
	"net"
	"net/netip"
)

type chanPkt struct {
	data   []byte
	remote ChannelEndpoint2
}

type ChannelBind2 struct {
	rx, tx      *chan chanPkt
	closeSignal chan bool
}

// ChannelEndpoint2 is an AddrPort endpoint that remembers the local port
// datagrams leave through; 0 is the primary port.
type ChannelEndpoint2 struct {
	netip.AddrPort
	localPort uint16
}

func NewChannelEndpoint2(ap netip.AddrPort, localPort uint16) ChannelEndpoint2 {
	return ChannelEndpoint2{AddrPort: ap, localPort: localPort}
}

var (
	_ conn.Bind       = (*ChannelBind2)(nil)
	_ conn.PortBinder = (*ChannelBind2)(nil)
	_ conn.Endpoint   = (*ChannelEndpoint2)(nil)
)

func NewChannelBind2() [2]conn.Bind {
	arx4 := make(chan chanPkt, 8192)
	brx4 := make(chan chanPkt, 8192)
	var binds [2]ChannelBind2
	binds[0].rx = &arx4
	binds[0].tx = &brx4

	binds[1].rx = &brx4
	binds[1].tx = &arx4

	return [2]conn.Bind{&binds[0], &binds[1]}
}

func (c ChannelEndpoint2) ClearSrc() {}

func (c ChannelEndpoint2) SrcToString() string { return "" }

func (c ChannelEndpoint2) DstToString() string {
	return c.AddrPort.String()
}

func (c ChannelEndpoint2) DstToBytes() []byte {
	b, _ := c.AddrPort.MarshalBinary()
	return b
}

func (c ChannelEndpoint2) DstIP() netip.Addr {
	return c.AddrPort.Addr()
}

func (c ChannelEndpoint2) SrcIP() netip.Addr { return netip.Addr{} }
func (c ChannelEndpoint2) DstIPPort() netip.AddrPort {
	return c.AddrPort
}

func (c ChannelEndpoint2) LocalPort() uint16 { return c.localPort }

func (c *ChannelBind2) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	c.closeSignal = make(chan bool)
	fns = append(fns, c.makeReceiveFunc(*c.rx))
	return fns, port, nil
}

func (c *ChannelBind2) Close() error {
	if c.closeSignal != nil {
		select {
		case <-c.closeSignal:
		default:
			close(c.closeSignal)
		}
	}
	return nil
}

func (c *ChannelBind2) BatchSize() int { return 1 }

func (c *ChannelBind2) SetMark(mark uint32) error { return nil }

func (c *ChannelBind2) makeReceiveFunc(ch chan chanPkt) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
		select {
		case <-c.closeSignal:
			return 0, net.ErrClosed
		case rx := <-ch:
			copied := copy(bufs[0], rx.data)
			sizes[0] = copied
			eps[0] = rx.remote
			return 1, nil
		}
	}
}

func (c *ChannelBind2) Send(bufs [][]byte, ep conn.Endpoint) error {
	for _, b := range bufs {
		select {
		case <-c.closeSignal:
			return net.ErrClosed
		default:
			bc := make([]byte, len(b))
			copy(bc, b)
			*c.tx <- chanPkt{
				data:   bc,
				remote: ep.(ChannelEndpoint2),
			}
		}
	}
	return nil
}

func (c *ChannelBind2) ParseEndpoint(s string) (conn.Endpoint, error) {
	return c.ParseEndpointOn(0, s)
}

func (c *ChannelBind2) ParseEndpointOn(port uint16, s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return NewChannelEndpoint2(ap, port), nil
}
