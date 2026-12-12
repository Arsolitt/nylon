package device

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func parseObfLen(val string) (int, error) {
	length, err := strconv.Atoi(val)
	if err != nil {
		return 0, err
	}
	if length < 0 {
		return 0, fmt.Errorf("length must not be negative, got %d", length)
	}
	return length, nil
}

type obfBuilder func(val string) (obf, error)

var obfBuilders = map[string]obfBuilder{
	"b":  newBytesObf,
	"t":  newTimestampObf,
	"r":  newRandObf,
	"rc": newRandCharObf,
	"rd": newRandDigitsObf,
	"d":  newDataObf,
	"ds": newDataStringObf,
	"dz": newDataSizeObf,
}

type obf interface {
	Obfuscate(dst, src []byte)
	Deobfuscate(dst, src []byte) bool
	ObfuscatedLen(srcLen int) int
	DeobfuscatedLen(srcLen int) int
}

type obfChain struct {
	Spec string
	obfs []obf
}

// maxObfChainLen bounds the fixed (zero-payload) length of one I-packet
// chain. Handshake I-packets are rendered into a single datagram built in a
// MaxMessageSize buffer, so a larger chain cannot be sent and would allocate
// that many bytes on every handshake; genesis emits under 1.2 KB.
const maxObfChainLen = MaxMessageSize

func newObfChain(spec string) (*obfChain, error) {
	var (
		obfs []obf
		errs []error
	)

	remaining := spec[:]
	for {
		start := strings.IndexByte(remaining, '<')
		if start == -1 {
			break
		}

		end := strings.IndexByte(remaining[start:], '>')
		if end == -1 {
			return nil, errors.New("missing enclosing >")
		}
		end += start

		tag := remaining[start+1 : end]
		parts := strings.Fields(tag)
		if len(parts) == 0 {
			errs = append(errs, errors.New("empty tag"))
			remaining = remaining[end+1:]
			continue
		}

		key := parts[0]
		builder, ok := obfBuilders[key]
		if !ok {
			errs = append(errs, fmt.Errorf("unknown tag <%s>", key))
			remaining = remaining[end+1:]
			continue
		}

		val := ""
		if len(parts) > 1 {
			val = parts[1]
		}

		o, err := builder(val)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to build <%s>: %w", key, err))
			remaining = remaining[end+1:]
			continue
		}

		// Bound each component before summing: ObfuscatedLen accumulates in
		// an int, so an unbounded component (e.g. <r MaxInt>) could wrap the
		// chain total below the limit and then panic in Obfuscate.
		if n := o.ObfuscatedLen(0); n < 0 || n > maxObfChainLen {
			errs = append(errs, fmt.Errorf("<%s>: fixed length %d is outside the allowed 0-%d bytes", key, n, maxObfChainLen))
			remaining = remaining[end+1:]
			continue
		}

		obfs = append(obfs, o)
		remaining = remaining[end+1:]
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(obfs) == 0 {
		return nil, nil
	}

	chain := &obfChain{
		Spec: spec,
		obfs: obfs,
	}
	// Dynamic (zero-payload) length is the minimum size of every obfuscated
	// buffer; a negative value would panic downstream make/slice calls and an
	// oversized one would allocate far beyond what a handshake can carry.
	fixedLen := chain.ObfuscatedLen(0)
	if fixedLen < 0 {
		return nil, fmt.Errorf("obf chain %q has a negative length", spec)
	}
	if fixedLen > maxObfChainLen {
		return nil, fmt.Errorf("obf chain %q fixed length %d exceeds the %d-byte message limit", spec, fixedLen, maxObfChainLen)
	}
	return chain, nil
}

func (c *obfChain) Obfuscate(dst, src []byte) {
	written := 0
	for _, o := range c.obfs {
		obfLen := o.ObfuscatedLen(len(src))
		o.Obfuscate(dst[written:written+obfLen], src)
		written += obfLen
	}
}

func (c *obfChain) Deobfuscate(dst, src []byte) bool {
	dynamicLen := len(src) - c.ObfuscatedLen(0)

	written, read := 0, 0

	for _, o := range c.obfs {
		deobfLen := o.DeobfuscatedLen(dynamicLen)
		obfLen := o.ObfuscatedLen(deobfLen)

		if !o.Deobfuscate(dst[written:written+deobfLen], src[read:read+obfLen]) {
			return false
		}

		written += deobfLen
		read += obfLen
	}

	return true
}

func (c *obfChain) ObfuscatedLen(n int) int {
	total := 0
	for _, o := range c.obfs {
		total += o.ObfuscatedLen(n)
	}
	return total
}

func (c *obfChain) DeobfuscatedLen(n int) int {
	dynamicLen := n - c.ObfuscatedLen(0)

	total := 0
	for _, o := range c.obfs {
		total += o.DeobfuscatedLen(dynamicLen)
	}
	return total
}
