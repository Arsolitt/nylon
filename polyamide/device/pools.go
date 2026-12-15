/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"sync"
)

type WaitPool struct {
	pool  sync.Pool
	cond  sync.Cond
	lock  sync.Mutex
	count uint32 // Get calls not yet Put back
	max   uint32
}

func NewWaitPool(max uint32, new func() any) *WaitPool {
	p := &WaitPool{pool: sync.Pool{New: new}, max: max}
	p.cond = sync.Cond{L: &p.lock}
	return p
}

func (p *WaitPool) Get() any {
	if p.max != 0 {
		p.lock.Lock()
		for p.count >= p.max {
			p.cond.Wait()
		}
		p.count++
		p.lock.Unlock()
	}
	return p.pool.Get()
}

func (p *WaitPool) Put(x any) {
	p.pool.Put(x)
	if p.max == 0 {
		return
	}
	p.lock.Lock()
	defer p.lock.Unlock()
	p.count--
	p.cond.Signal()
}

func (device *Device) PopulatePools() {
	if device.messageBuffers.budget == 0 {
		device.messageBuffers.budget = DefaultMessageBufferBudget
	}
	device.pool.inboundElementsContainer = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		s := make([]*QueueInboundElement, 0, device.BatchSize())
		return &QueueInboundElementsContainer{elems: s}
	})
	device.pool.outboundElementsContainer = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		s := make([]*QueueOutboundElement, 0, device.BatchSize())
		return &QueueOutboundElementsContainer{elems: s}
	})
	device.pool.messageBuffers = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new([MaxMessageSize]byte)
	})
	device.pool.inboundElements = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new(QueueInboundElement)
	})
	device.pool.outboundElements = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new(QueueOutboundElement)
	})
	device.pool.tcElements = NewWaitPool(PreallocatedBuffersPerPool, func() any {
		return new(TCElement)
	})
}

func (device *Device) GetInboundElementsContainer() *QueueInboundElementsContainer {
	c := device.pool.inboundElementsContainer.Get().(*QueueInboundElementsContainer)
	c.Mutex = sync.Mutex{}
	return c
}

func (device *Device) PutInboundElementsContainer(c *QueueInboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.inboundElementsContainer.Put(c)
}

func (device *Device) GetOutboundElementsContainer() *QueueOutboundElementsContainer {
	c := device.pool.outboundElementsContainer.Get().(*QueueOutboundElementsContainer)
	c.Mutex = sync.Mutex{}
	return c
}

func (device *Device) PutOutboundElementsContainer(c *QueueOutboundElementsContainer) {
	for i := range c.elems {
		c.elems[i] = nil
	}
	c.elems = c.elems[:0]
	device.pool.outboundElementsContainer.Put(c)
}

const DefaultMessageBufferBudget = 1024

// DeviceOptions configures optional device limits.
type DeviceOptions struct {
	// MessageBufferBudget caps the message buffers in flight. Values <= 0
	// use DefaultMessageBufferBudget.
	MessageBufferBudget int
}

// MessageBufferStats reports the current message-buffer token usage.
type MessageBufferStats struct {
	InFlight uint64
	Budget   uint64
}

func normalizeMessageBufferBudget(budget int) uint64 {
	if budget <= 0 {
		return DefaultMessageBufferBudget
	}
	return uint64(budget)
}

func (device *Device) messageBufferBudgetValue() uint64 {
	if device.messageBuffers.budget == 0 {
		return DefaultMessageBufferBudget
	}
	return device.messageBuffers.budget
}

func (device *Device) messageBufferDataLimit() uint64 {
	budget := device.messageBufferBudgetValue()
	reserve := budget / 4
	if reserve > 32 {
		reserve = 32
	}
	return budget - reserve
}

func (device *Device) reserveMessageBuffer(limit uint64) bool {
	inFlight := &device.messageBuffers.inFlight
	for {
		current := inFlight.Load()
		if current >= limit {
			return false
		}
		if inFlight.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

func (device *Device) tryReserveMessageBufferData() bool {
	return device.reserveMessageBuffer(device.messageBufferDataLimit())
}

func (device *Device) tryReserveMessageBufferControl() bool {
	return device.reserveMessageBuffer(device.messageBufferBudgetValue())
}

func (device *Device) tryAcquireMessageBufferData() (*[MaxMessageSize]byte, bool) {
	if !device.tryReserveMessageBufferData() {
		return nil, false
	}
	return device.getScratchMessageBuffer(), true
}

func (device *Device) tryAcquireMessageBufferControl() (*[MaxMessageSize]byte, bool) {
	if !device.tryReserveMessageBufferControl() {
		return nil, false
	}
	return device.getScratchMessageBuffer(), true
}

func (device *Device) releaseMessageBufferToken() {
	device.messageBuffers.inFlight.Add(^uint64(0))
}

func (device *Device) getScratchMessageBuffer() *[MaxMessageSize]byte {
	return device.pool.messageBuffers.Get().(*[MaxMessageSize]byte)
}

func (device *Device) putScratchMessageBuffer(msg *[MaxMessageSize]byte) {
	if msg == nil {
		return
	}
	device.pool.messageBuffers.Put(msg)
}

func (device *Device) MessageBufferStats() MessageBufferStats {
	return MessageBufferStats{
		InFlight: device.messageBuffers.inFlight.Load(),
		Budget:   device.messageBufferBudgetValue(),
	}
}

func (device *Device) GetMessageBuffer() *[MaxMessageSize]byte {
	msg, _ := device.tryAcquireMessageBufferControl()
	return msg
}

func (device *Device) PutMessageBuffer(msg *[MaxMessageSize]byte) {
	if msg == nil {
		return
	}
	device.releaseMessageBufferToken()
	device.pool.messageBuffers.Put(msg)
}

func (device *Device) GetTCElement() *TCElement {
	return device.pool.tcElements.Get().(*TCElement)
}

func (device *Device) PutTCElement(elem *TCElement) {
	elem.clearPointers()
	elem.Priority = 0
	device.pool.tcElements.Put(elem)
}

func (device *Device) GetInboundElement() *QueueInboundElement {
	return device.pool.inboundElements.Get().(*QueueInboundElement)
}

func (device *Device) PutInboundElement(elem *QueueInboundElement) {
	elem.clearPointers()
	device.pool.inboundElements.Put(elem)
}

func (device *Device) GetOutboundElement() *QueueOutboundElement {
	return device.pool.outboundElements.Get().(*QueueOutboundElement)
}

func (device *Device) PutOutboundElement(elem *QueueOutboundElement) {
	elem.clearPointers()
	device.pool.outboundElements.Put(elem)
}
