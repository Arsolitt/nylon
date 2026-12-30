//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/encodeous/nylon/protocol"
	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"google.golang.org/protobuf/encoding/protojson"
)

var (
	ImageName   = "nylon-debug:latest"
	AppPort     = "57175/udp"
	WaitTimeout = 2 * time.Minute
	networkMu   sync.Mutex
)

type Harness struct {
	t          *testing.T
	mu         sync.Mutex
	ctx        context.Context
	Network    *testcontainers.DockerNetwork
	Nodes      map[string]testcontainers.Container
	LogManager *LogManager
	ImageName  string
	RootDir    string
	Subnet     string
	Gateway    string

	traceWG   sync.WaitGroup
	traceErrs []error
	closing   atomic.Bool
}

// NewHarness creates a test harness with a unique subnet
func NewHarness(t *testing.T) *Harness {
	ctx := context.Background()
	// Find root directory (assuming we are in e2e/<test_name>)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// Traversing up to find go.mod
	rootDir := wd
	for {
		if _, err := os.Stat(filepath.Join(rootDir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(rootDir)
		if parent == rootDir {
			t.Fatal("could not find project root")
		}
		rootDir = parent
	}

	networkMu.Lock()
	defer networkMu.Unlock()

	subnet, gateway, err := AllocateDockerSubnet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Allocated subnet: %s, gateway: %s", subnet, gateway)

	// Create network with a Docker-checked non-overlapping explicit subnet.
	newNetwork, err := tcnetwork.New(ctx,
		tcnetwork.WithAttachable(),
		tcnetwork.WithDriver("bridge"),
		tcnetwork.WithIPAM(&network.IPAM{
			Driver: "default",
			Config: []network.IPAMConfig{
				{
					Subnet:  netip.MustParsePrefix(subnet),
					Gateway: netip.MustParseAddr(gateway),
				},
			},
		}))
	if err != nil {
		t.Fatal(err)
	}

	h := &Harness{
		t:          t,
		ctx:        ctx,
		Network:    newNetwork,
		Nodes:      make(map[string]testcontainers.Container),
		LogManager: NewLogManager(),
		RootDir:    rootDir,
		Subnet:     subnet,
		Gateway:    gateway,
	}
	// Image building is handled in MainTest
	t.Cleanup(func() {
		h.Cleanup()
	})
	return h
}

type NodeSpec struct {
	Name              string
	IP                string
	CentralConfigPath string
	NodeConfigPath    string
	ExtraArgs         []string
	CPUs              float64 // container CPU limit in CPUs; 0 = unlimited
}

type nodeStartOutcome struct {
	name string
	cont testcontainers.Container
	err  error
}

// startNodesParallel starts every spec concurrently and returns one outcome per
// spec. It never reports through testing.T; callers report failures on the test
// goroutine.
func startNodesParallel(specs []NodeSpec, start func(NodeSpec) (testcontainers.Container, error)) []nodeStartOutcome {
	outcomes := make(chan nodeStartOutcome, len(specs))
	var wg sync.WaitGroup
	wg.Add(len(specs))
	for _, spec := range specs {
		go func(s NodeSpec) {
			defer wg.Done()
			cont, err := start(s)
			outcomes <- nodeStartOutcome{name: s.Name, cont: cont, err: err}
		}(spec)
	}
	wg.Wait()
	close(outcomes)

	results := make([]nodeStartOutcome, 0, len(specs))
	for outcome := range outcomes {
		results = append(results, outcome)
	}
	return results
}

func (h *Harness) StartNodes(specs ...NodeSpec) {
	outcomes := startNodesParallel(specs, func(spec NodeSpec) (testcontainers.Container, error) {
		return h.startNode(spec.Name, spec.IP, spec.CentralConfigPath, spec.NodeConfigPath, spec.CPUs, spec.ExtraArgs...)
	})

	var failures []error
	for _, outcome := range outcomes {
		if outcome.err != nil {
			failures = append(failures, fmt.Errorf("node %s: %w", outcome.name, outcome.err))
		}
	}
	if len(failures) == 0 {
		return
	}

	// A failed batch must not leave its successfully started containers behind.
	h.mu.Lock()
	for _, outcome := range outcomes {
		if outcome.cont == nil {
			continue
		}
		delete(h.Nodes, outcome.name)
		if err := outcome.cont.Terminate(h.ctx); err != nil {
			h.t.Logf("failed to terminate node %s after a startup failure: %v", outcome.name, err)
		}
	}
	h.mu.Unlock()

	for _, err := range failures {
		h.t.Logf("node startup failed: %v", err)
	}
	h.t.Fatalf("%d of %d nodes failed to start", len(failures), len(specs))
}

func (h *Harness) terminateFailedStart(cont testcontainers.Container) {
	if cont == nil {
		return
	}
	if err := cont.Terminate(h.ctx); err != nil {
		h.t.Logf("failed to terminate partially started container: %v", err)
	}
}

// StartNodeSpec starts a node from a full NodeSpec, including resource limits
// that the positional StartNode entry point cannot carry.
func (h *Harness) StartNodeSpec(spec NodeSpec) testcontainers.Container {
	cont, err := h.startNode(spec.Name, spec.IP, spec.CentralConfigPath, spec.NodeConfigPath, spec.CPUs, spec.ExtraArgs...)
	if err != nil {
		h.terminateFailedStart(cont)
		h.t.Fatalf("failed to start node %s: %v", spec.Name, err)
	}
	return cont
}

func (h *Harness) StartNode(name string, ip string, centralConfigPath, nodeConfigPath string, extraArgs ...string) testcontainers.Container {
	cont, err := h.startNode(name, ip, centralConfigPath, nodeConfigPath, 0, extraArgs...)
	if err != nil {
		h.terminateFailedStart(cont)
		h.t.Fatalf("failed to start node %s: %v", name, err)
	}
	return cont
}

func (h *Harness) startNode(name string, ip string, centralConfigPath, nodeConfigPath string, cpus float64, extraArgs ...string) (testcontainers.Container, error) {
	h.t.Logf("Starting node %s at %s", name, ip)
	req := testcontainers.ContainerRequest{
		Image:    ImageName,
		Networks: []string{h.Network.Name},
		NetworkAliases: map[string][]string{
			h.Network.Name: {name},
		},
		Files: []testcontainers.ContainerFile{
			{
				HostFilePath:      centralConfigPath,
				ContainerFilePath: "/app/config/central.yaml",
				FileMode:          0644,
			},
			{
				HostFilePath:      nodeConfigPath,
				ContainerFilePath: "/app/config/node.yaml",
				FileMode:          0600,
			},
		},
		Cmd: extraArgs,
		Env: map[string]string{
			"NYLON_LOG_LEVEL": "debug",
		},
		WaitingFor: wait.ForLog("Nylon has been initialized").WithStartupTimeout(30 * time.Second),
		HostConfigModifier: func(hostConfig *container.HostConfig) {
			hostConfig.Privileged = true
			hostConfig.CapAdd = []string{"NET_ADMIN"}
			if cpus > 0 {
				hostConfig.NanoCPUs = int64(cpus * 1e9)
			}
		},
		EndpointSettingsModifier: func(m map[string]*network.EndpointSettings) {
			if ip != "" {
				if s, ok := m[h.Network.Name]; ok {
					s.IPAMConfig = &network.EndpointIPAMConfig{
						IPv4Address: netip.MustParseAddr(ip),
					}
				}
			}
		},
		LogConsumerCfg: &testcontainers.LogConsumerConfig{
			Consumers: []testcontainers.LogConsumer{
				&UnifiedLogConsumer{Node: name, Manager: h.LogManager},
			},
		},
	}
	cont, err := testcontainers.GenericContainer(h.ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		return cont, fmt.Errorf("failed to start container %s: %w", name, err)
	}
	h.mu.Lock()
	h.Nodes[name] = cont
	h.mu.Unlock()
	return cont, nil
}

// WaitForLog waits for a daemon log line. The daemon writes slog output to
// os.Stderr, so daemon lines arrive as SourceStderr.
func (h *Harness) WaitForLog(nodeName string, pattern string) {
	h.waitFor(nodeName, SourceStderr, pattern, false)
}

// WaitForMatch waits for a daemon log line matching a regular expression.
func (h *Harness) WaitForMatch(nodeName string, pattern string) {
	h.waitFor(nodeName, SourceStderr, pattern, true)
}
func (h *Harness) WaitForStatus(t *testing.T, nodeName string, check func(*protocol.StatusResponse) bool) {
	t.Helper()
	start := time.Now()
	for {
		if time.Since(start) > WaitTimeout {
			status, err := h.ReadStatus(nodeName)
			h.t.Fatalf("timed out waiting for status predicate in node %s; status error: %v; routes: %v", nodeName, err, status.GetRoutes())
		}
		status, err := h.ReadStatus(nodeName)
		if err == nil && check(status) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (h *Harness) WaitForTCPListener(t *testing.T, nodeName string, port int) {
	t.Helper()
	deadline := time.Now().Add(WaitTimeout)
	var stdout, stderr string
	var err error
	for {
		stdout, stderr, err = h.Exec(nodeName, []string{"ss", "-H", "-ltn", "sport", "=", fmt.Sprintf(":%d", port)})
		if err == nil && stdout != "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for TCP listener on node %s port %d: %v\nStdout: %s\nStderr: %s", nodeName, port, err, stdout, stderr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (h *Harness) ReadStatus(nodeName string) (*protocol.StatusResponse, error) {
	stdout, _, err := h.Exec(nodeName, []string{"nylon", "status", "-i", "nylon0", "--json"})
	if err != nil {
		return nil, err
	}
	resp := &protocol.IpcResponse{}
	if err := protojson.Unmarshal([]byte(stdout), resp); err != nil {
		return nil, err
	}
	return resp.GetStatus(), nil
}

func HasSelectedRoute(status *protocol.StatusResponse, prefix, nh, router string) bool {
	for _, route := range status.GetRoutes().GetSelected() {
		// A retracted route stays in Selected with an INF metric; it is not a
		// usable route even though its prefix, next hop, and router match.
		if route.GetPubRoute().GetFd().GetMetric() == state.INF {
			continue
		}
		source := route.GetPubRoute().GetSource()
		if source.GetPrefix() == prefix && route.GetNh() == nh && source.GetNodeId() == router {
			return true
		}
	}
	return false
}

func HasResolvedEndpoint(status *protocol.StatusResponse, address, resolved string) bool {
	for _, neigh := range status.GetNeighbours() {
		for _, ep := range neigh.GetEndpoints() {
			if ep.GetAddress() == address && ep.GetResolved() == resolved {
				return true
			}
		}
	}
	return false
}
func (h *Harness) WaitForTrace(nodeName string, pattern string) {
	h.waitFor(nodeName, SourceTrace, pattern, false)
}
func (h *Harness) waitFor(nodeName string, source LogSource, pattern string, isRegex bool) {
	sub, err := h.LogManager.Subscribe(nodeName, source, pattern, isRegex)
	if err != nil {
		h.t.Fatalf("failed to subscribe: %v", err)
	}
	defer h.LogManager.Unsubscribe(sub)

	select {
	case <-sub.MatchCh:
		return
	case <-time.After(WaitTimeout):
		h.t.Fatalf("timed out waiting for %s pattern %q in node %s", source, pattern, nodeName)
	case <-h.ctx.Done():
		h.t.Fatal("context canceled")
	}
}

type managerWriter struct {
	node    string
	source  LogSource
	manager *LogManager
}

func (w *managerWriter) Write(p []byte) (n int, err error) {
	content := StripAnsi(string(p))
	ts := time.Since(w.manager.start).Truncate(time.Millisecond)
	fmt.Printf("[+%s][%s:%s] %s", ts, w.node, w.source, content)
	w.manager.Accept(w.node, w.source, content)
	return len(p), nil
}

func GetUnexportedField(field reflect.Value) interface{} {
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface()
}

func (h *Harness) StartTrace(nodeName string) {
	h.mu.Lock()
	cont, ok := h.Nodes[nodeName]
	h.mu.Unlock()

	if !ok {
		h.t.Fatalf("node %s not found", nodeName)
	}

	h.t.Logf("Started trace for %s", nodeName)
	time.Sleep(time.Second)

	// Keep the fallible setup on the test goroutine; a failure here cannot be
	// reported safely from the streaming goroutine.
	execOptions := client.ExecCreateOptions{
		Cmd:          []string{"nylon", "trace", "-i", "nylon0"},
		AttachStdout: true,
		AttachStderr: true,
		TTY:          false,
	}

	docker := cont.(*testcontainers.DockerContainer)
	// this is very sketchy, but testcontainers doesn't provide any API
	v := reflect.ValueOf(docker)
	y := GetUnexportedField(v.Elem().FieldByName("provider")).(*testcontainers.DockerProvider)
	cli := y.Client()

	execIDResp, err := cli.ExecCreate(h.ctx, cont.GetContainerID(), execOptions)
	if err != nil {
		h.t.Fatalf("Failed to start trace for %s: %v", nodeName, err)
	}

	resp, err := cli.ExecAttach(h.ctx, execIDResp.ID, client.ExecAttachOptions{})
	if err != nil {
		h.t.Fatalf("Failed to start trace for %s: %v", nodeName, err)
	}

	h.traceWG.Add(1)
	go func() {
		defer h.traceWG.Done()
		defer resp.Close()

		stdoutWriter := &managerWriter{node: nodeName, source: SourceTrace, manager: h.LogManager}
		if _, err := stdcopy.StdCopy(stdoutWriter, stdoutWriter, resp.Reader); err != nil && !h.closing.Load() {
			h.mu.Lock()
			h.traceErrs = append(h.traceErrs, fmt.Errorf("trace stream for %s failed: %w", nodeName, err))
			h.mu.Unlock()
		}
	}()
}
func (h *Harness) Cleanup() {
	h.closing.Store(true)
	h.mu.Lock()
	for name, c := range h.Nodes {
		if err := c.Terminate(h.ctx); err != nil {
			h.t.Logf("failed to terminate container %s: %v", name, err)
		}
	}
	h.mu.Unlock()

	// Container termination unblocks the trace streams; collect their errors
	// here, on the test goroutine, before the test ends.
	h.traceWG.Wait()
	h.mu.Lock()
	errs := h.traceErrs
	h.traceErrs = nil
	h.mu.Unlock()
	for _, err := range errs {
		h.t.Errorf("background harness error: %v", err)
	}

	if err := h.Network.Remove(context.Background()); err != nil {
		h.t.Logf("failed to remove network: %v", err)
	}
}
func (h *Harness) Exec(nodeName string, cmd []string) (string, string, error) {
	h.mu.Lock()
	container, ok := h.Nodes[nodeName]
	h.mu.Unlock()

	if !ok {
		return "", "", fmt.Errorf("node %s not found", nodeName)
	}

	code, r, err := container.Exec(h.ctx, cmd)
	if err != nil {
		return "", "", err
	}

	stdoutBuf := new(bytes.Buffer)
	stderrBuf := new(bytes.Buffer)

	// Demultiplex the stream using stdcopy
	_, err = stdcopy.StdCopy(stdoutBuf, stderrBuf, r)
	if err != nil {
		return "", "", fmt.Errorf("failed to copy output: %w", err)
	}

	stdout := StripAnsi(stdoutBuf.String())
	stderr := StripAnsi(stderrBuf.String())

	if code != 0 {
		return stdout, stderr, fmt.Errorf("command exited with code %d: %s\nStderr: %s", code, stdout, stderr)
	}

	return stdout, stderr, nil
}

type BackgroundExec struct {
	Stdout string
	Stderr string
	Err    error
	done   chan struct{}
}

func (e *BackgroundExec) Wait() (string, string, error) {
	select {
	case <-e.done:
		break
	case <-time.After(WaitTimeout):
		return "", "", fmt.Errorf("timed out waiting for command to finish")
	}
	return e.Stdout, e.Stderr, e.Err
}

func (h *Harness) ExecBackground(nodeName string, cmd []string) *BackgroundExec {
	bg := &BackgroundExec{
		done: make(chan struct{}),
	}
	go func() {
		defer close(bg.done)
		bg.Stdout, bg.Stderr, bg.Err = h.Exec(nodeName, cmd)
	}()
	return bg
}

// GetIP returns the IP address of the node in the test network
func (h *Harness) GetIP(nodeName string) (string, error) {
	h.mu.Lock()
	container, ok := h.Nodes[nodeName]
	h.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("node %s not found", nodeName)
	}
	return container.ContainerIP(h.ctx)
}
func (h *Harness) PrintLogs(nodeName string) {
	h.mu.Lock()
	container, ok := h.Nodes[nodeName]
	h.mu.Unlock()
	if !ok {
		h.t.Logf("node %s not found for logging", nodeName)
		return
	}
	r, err := container.Logs(h.ctx)
	if err != nil {
		h.t.Logf("failed to get logs for %s: %v", nodeName, err)
		return
	}
	defer func() {
		if err := r.Close(); err != nil {
			h.t.Logf("failed to close log stream for %s: %v", nodeName, err)
		}
	}()
	buf := new(bytes.Buffer)
	if _, err := io.Copy(buf, r); err != nil {
		h.t.Logf("failed to read logs for %s: %v", nodeName, err)
	}
	h.t.Logf("Logs for %s:\n%s", nodeName, buf.String())
}

func (h *Harness) CopyFile(nodeName string, hostPath string, containerPath string) {
	h.mu.Lock()
	c, ok := h.Nodes[nodeName]
	h.mu.Unlock()
	if !ok {
		h.t.Fatalf("node %s not found", nodeName)
	}
	err := c.CopyFileToContainer(h.ctx, hostPath, containerPath, 0644)
	if err != nil {
		h.t.Fatalf("failed to copy file to container %s: %v", nodeName, err)
	}
}

func (h *Harness) StartDNS(name string, ip string, corefile string, zones map[string]string) testcontainers.Container {
	h.t.Logf("Starting DNS server %s at %s", name, ip)

	tempDir := h.SetupTestDir()
	dnsDir := filepath.Join(tempDir, "dns")
	os.MkdirAll(dnsDir, 0755)

	corefilePath := filepath.Join(dnsDir, "Corefile")
	os.WriteFile(corefilePath, []byte(corefile), 0644)

	files := []testcontainers.ContainerFile{
		{
			HostFilePath:      corefilePath,
			ContainerFilePath: "/etc/coredns/Corefile",
			FileMode:          0644,
		},
	}

	for zoneName, zoneContent := range zones {
		zonePath := filepath.Join(dnsDir, zoneName)
		os.WriteFile(zonePath, []byte(zoneContent), 0644)
		files = append(files, testcontainers.ContainerFile{
			HostFilePath:      zonePath,
			ContainerFilePath: "/etc/coredns/" + zoneName,
			FileMode:          0644,
		})
	}

	req := testcontainers.ContainerRequest{
		Image:    "coredns/coredns:latest",
		Networks: []string{h.Network.Name},
		NetworkAliases: map[string][]string{
			h.Network.Name: {name},
		},
		Cmd:        []string{"-conf", "/etc/coredns/Corefile"},
		Files:      files,
		WaitingFor: wait.ForListeningPort("53/udp"),
		EndpointSettingsModifier: func(m map[string]*network.EndpointSettings) {
			if ip != "" {
				if s, ok := m[h.Network.Name]; ok {
					s.IPAMConfig = &network.EndpointIPAMConfig{
						IPv4Address: netip.MustParseAddr(ip),
					}
				}
			}
		},
	}

	container, err := testcontainers.GenericContainer(h.ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		h.t.Fatalf("failed to start coredns container %s: %v", name, err)
	}

	h.mu.Lock()
	h.Nodes[name] = container
	h.mu.Unlock()

	return container
}

// SetupTestDir creates a private directory without replacing previous runs.
func (h *Harness) SetupTestDir() string {
	root := os.Getenv("NYLON_E2E_RUN_ROOT")
	if root == "" {
		root = filepath.Join(h.RootDir, "e2e", "runs")
	}
	parent := filepath.Join(root, h.t.Name())
	if err := os.MkdirAll(parent, 0700); err != nil {
		h.t.Fatal(err)
	}
	dir, err := os.MkdirTemp(parent, "run-")
	if err != nil {
		h.t.Fatal(err)
	}
	return dir
}

// WriteConfig marshals the config to YAML and writes it to the specified directory with the given filename
func (h *Harness) WriteConfig(dir, filename string, cfg any) string {
	path := filepath.Join(dir, filename)
	data, err := yaml.Marshal(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		h.t.Fatal(err)
	}
	return path
}

// SimpleRouter creates a basic RouterCfg with the given parameters
func SimpleRouter(id string, pubKey state.NyPublicKey, nylonIP string, endpointIP string) state.RouterCfg {
	cfg := state.RouterCfg{
		NodeCfg: state.NodeCfg{
			Id:     state.NodeId(id),
			PubKey: pubKey,
			Addresses: []netip.Addr{
				netip.MustParseAddr(nylonIP),
			},
		},
	}
	if endpointIP != "" {
		cfg.Endpoints = []string{
			fmt.Sprintf("%s:57175", endpointIP),
		}
	}
	return cfg
}

// SimpleLocal creates a basic LocalCfg with the given parameters and defaults
func SimpleLocal(id string, key state.NyPrivateKey) state.LocalCfg {
	return state.LocalCfg{
		Id:             state.NodeId(id),
		Key:            key,
		Port:           state.PortSpec{57175},
		NoNetConfigure: false,
		InterfaceName:  "nylon0",
	}
}
