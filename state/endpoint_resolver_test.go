package state

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEndpointResolverSharesResolutionByAddress(t *testing.T) {
	dns := &countingDNSResolver{}
	resolver := newEndpointResolver(dns)

	const workers = 8
	type resolveResult struct {
		addr netip.AddrPort
		err  error
	}
	results := make(chan resolveResult, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr, err := resolver.Resolve("router.example.com:1234", time.Hour)
			results <- resolveResult{addr: addr, err: err}
		}()
	}
	wg.Wait()
	close(results)

	expected := netip.MustParseAddrPort("192.0.2.1:1234")
	for result := range results {
		require.NoError(t, result.err)
		assert.Equal(t, expected, result.addr)
	}
	assert.Equal(t, 1, dns.NameCalls())

	resolver.Expire("router.example.com:1234")
	result, err := resolver.Resolve("router.example.com:1234", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
	assert.Equal(t, 2, dns.NameCalls())
}

func TestEndpointResolverDoesNotCacheLiteralAddrPort(t *testing.T) {
	dns := &countingDNSResolver{}
	resolver := newEndpointResolver(dns)

	expected := netip.MustParseAddrPort("[2001:db8::1]:57175")
	result, err := resolver.Resolve(expected.String(), time.Hour)
	require.NoError(t, err)
	assert.Equal(t, expected, result)

	result, err = resolver.Get(expected.String())
	require.NoError(t, err)
	assert.Equal(t, expected, result)
	assert.Zero(t, dns.NameCalls())
}

func TestEndpointResolverPrunesUnusedAddresses(t *testing.T) {
	resolver := newEndpointResolver(&countingDNSResolver{})
	const address = "router.example.com:1234"

	_, err := resolver.Resolve(address, time.Hour)
	require.NoError(t, err)
	resolver.Retain(map[string]struct{}{})

	_, err = resolver.Get(address)
	assert.ErrorContains(t, err, "not resolved")
}

func TestEndpointResolverSharesResolutionAcrossPortRange(t *testing.T) {
	dns := &countingDNSResolver{}
	resolver := newEndpointResolver(dns)

	const host = "router.example.com"
	const firstPort, lastPort = 45300, 45320

	type resolveResult struct {
		addr netip.AddrPort
		err  error
	}
	results := make([]resolveResult, lastPort-firstPort+1)
	var wg sync.WaitGroup
	for port := firstPort; port <= lastPort; port++ {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			addr, err := resolver.Resolve(net.JoinHostPort(host, strconv.Itoa(port)), time.Hour)
			results[port-firstPort] = resolveResult{addr: addr, err: err}
		}(port)
	}
	wg.Wait()

	for port := firstPort; port <= lastPort; port++ {
		require.NoError(t, results[port-firstPort].err)
		assert.Equal(t, netip.MustParseAddrPort(net.JoinHostPort("192.0.2.1", strconv.Itoa(port))), results[port-firstPort].addr)
	}
	assert.Equal(t, 1, dns.NameCalls())

	addr, err := resolver.Get(host + ":45400")
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:45400"), addr)
	assert.Equal(t, 1, dns.NameCalls())

	resolver.Retain(map[string]struct{}{host + ":45310": {}})
	_, err = resolver.Get(host + ":45310")
	require.NoError(t, err)

	resolver.Retain(map[string]struct{}{})
	_, err = resolver.Get(host + ":45310")
	assert.ErrorContains(t, err, "not resolved")

	srv := &expandSRVDNSResolver{target: "router-srv.example.com", port: 7777}
	srvResolver := newEndpointResolver(srv)
	for _, port := range []int{45300, 45301} {
		addr, err := srvResolver.Resolve(net.JoinHostPort(host, strconv.Itoa(port)), time.Hour)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:7777"), addr)
	}
	assert.Equal(t, 1, srv.srvCalls)
	assert.Equal(t, 1, srv.nameCalls)
}

func TestEndpointResolverGetDoesNotWaitForRefresh(t *testing.T) {
	dns := &blockingDNSResolver{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	resolver := newEndpointResolver(dns)
	const endpoint = "router.example.com:1234"

	expected, err := resolver.Resolve(endpoint, time.Hour)
	require.NoError(t, err)
	resolver.Expire(endpoint)
	dns.block = true
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			close(dns.release)
		})
	}
	t.Cleanup(release)

	refreshDone := make(chan error, 1)
	go func() {
		_, err := resolver.Resolve(endpoint, time.Hour)
		refreshDone <- err
	}()
	<-dns.started

	type getResult struct {
		addr netip.AddrPort
		err  error
	}
	getDone := make(chan getResult, 1)
	go func() {
		addr, err := resolver.Get(endpoint)
		getDone <- getResult{addr: addr, err: err}
	}()

	select {
	case result := <-getDone:
		require.NoError(t, result.err)
		assert.Equal(t, expected, result.addr)
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Get blocked behind an in-flight DNS refresh")
	}

	release()
	require.NoError(t, <-refreshDone)
}

type countingDNSResolver struct {
	mu        sync.Mutex
	nameCalls int
}

func (r *countingDNSResolver) ResolveName(context.Context, string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.nameCalls++
	r.mu.Unlock()
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

func (*countingDNSResolver) ResolveSRV(context.Context, string, string, string) (string, uint16, error) {
	return "", 0, errors.New("no SRV record")
}

func (r *countingDNSResolver) NameCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.nameCalls
}

type blockingDNSResolver struct {
	block   bool
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingDNSResolver) ResolveName(context.Context, string) ([]netip.Addr, error) {
	if r.block {
		r.once.Do(func() {
			close(r.started)
		})
		<-r.release
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

func (*blockingDNSResolver) ResolveSRV(context.Context, string, string, string) (string, uint16, error) {
	return "", 0, errors.New("no SRV record")
}

type expandSRVDNSResolver struct {
	target    string
	port      uint16
	srvCalls  int
	nameCalls int
}

func (r *expandSRVDNSResolver) ResolveName(context.Context, string) ([]netip.Addr, error) {
	r.nameCalls++
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

func (r *expandSRVDNSResolver) ResolveSRV(context.Context, string, string, string) (string, uint16, error) {
	r.srvCalls++
	return r.target, r.port, nil
}

type srvTimeoutDNSResolver struct {
	srvCalls  int
	nameCalls int
}

func (r *srvTimeoutDNSResolver) ResolveName(ctx context.Context, _ string) ([]netip.Addr, error) {
	r.nameCalls++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
}

func (r *srvTimeoutDNSResolver) ResolveSRV(ctx context.Context, _, _, _ string) (string, uint16, error) {
	r.srvCalls++
	<-ctx.Done()
	return "", 0, ctx.Err()
}

func TestEndpointResolverFallbackAfterSRVTimeout(t *testing.T) {
	dns := &srvTimeoutDNSResolver{}
	resolver := newEndpointResolver(dns)
	resolver.timeout = 100 * time.Millisecond

	result, err := resolver.Resolve("router.example.com:1234", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.0.2.7:1234"), result)
	assert.Equal(t, 1, dns.srvCalls)
	assert.Equal(t, 1, dns.nameCalls)
}

func TestDNSResolverFailsOverToResponsiveServer(t *testing.T) {
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = blackhole.Close() })

	answer := netip.MustParseAddr("192.0.2.55")
	responder := startDNSResponder(t, answer)

	dns := NewDNSResolver([]string{blackhole.LocalAddr().String(), responder})
	dns.attemptTimeout = 200 * time.Millisecond

	addrs, err := dns.ResolveName(context.Background(), "failover.example.com.")
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{answer}, addrs)
}

func TestDNSResolverReportsServersOnTotalFailure(t *testing.T) {
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = blackhole.Close() })

	server := blackhole.LocalAddr().String()
	dns := NewDNSResolver([]string{server})
	dns.attemptTimeout = 100 * time.Millisecond

	_, err = dns.ResolveName(context.Background(), "failover.example.com.")
	require.Error(t, err)
	assert.Contains(t, err.Error(), server)
}

func startDNSResponder(t *testing.T, answer netip.Addr) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			resp, err := dnsResponse(buf[:n], answer.As4())
			if err != nil {
				continue
			}
			_, _ = conn.WriteTo(resp, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func dnsResponse(query []byte, answer [4]byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("short DNS query")
	}
	offset := 12
	for range int(binary.BigEndian.Uint16(query[4:6])) {
		for {
			if offset >= len(query) {
				return nil, errors.New("truncated DNS question")
			}
			length := int(query[offset])
			offset++
			if length == 0 {
				break
			}
			if length&0xc0 != 0 {
				return nil, errors.New("compressed DNS question")
			}
			offset += length
			if offset > len(query) {
				return nil, errors.New("truncated DNS label")
			}
		}
		offset += 4
		if offset > len(query) {
			return nil, errors.New("truncated DNS question")
		}
	}

	response := make([]byte, 12, offset+28)
	copy(response[0:2], query[0:2])
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[4:6], 1)
	qtype := binary.BigEndian.Uint16(query[offset-4 : offset-2])
	if qtype == 1 {
		binary.BigEndian.PutUint16(response[6:8], 1)
	}
	response = append(response, query[12:offset]...)
	if qtype != 1 {
		return response, nil
	}
	response = append(response,
		0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		answer[0], answer[1], answer[2], answer[3],
	)
	return response, nil
}
