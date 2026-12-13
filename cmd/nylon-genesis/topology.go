package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/encodeous/nylon/state"
	"github.com/goccy/go-yaml"
)

// topologyRouter is one mesh node as the manifest describes it: the listen
// ports are the single source of truth for both the central endpoints and the
// node's local config.
type topologyRouter struct {
	Id      string         `yaml:"id"`
	Address string         `yaml:"address"`
	Ports   state.PortSpec `yaml:"ports"`
}

type topologyManifest struct {
	Routers []topologyRouter `yaml:"routers"`
}

// topologyOptions selects the manifest mode: manifestPath empty keeps the
// --peers behaviour.
type topologyOptions struct {
	manifestPath string
	outDir       string
}

// nodeFragment is the per-node local config genesis writes; only the listen
// ports come from the manifest.
type nodeFragment struct {
	Port state.PortSpec `yaml:"port"`
}

func readTopology(path string) (topologyManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return topologyManifest{}, fmt.Errorf("read --topology: %w", err)
	}
	var manifest topologyManifest
	if err := yaml.Unmarshal(data, &manifest); err != nil {
		return topologyManifest{}, fmt.Errorf("parse --topology %s: %w", path, err)
	}
	seen := make(map[string]struct{}, len(manifest.Routers))
	for i, router := range manifest.Routers {
		if err := state.NameValidator(router.Id); err != nil {
			return topologyManifest{}, fmt.Errorf("router %d: %w", i, err)
		}
		if strings.ContainsAny(router.Id, `/\`) {
			return topologyManifest{}, fmt.Errorf("router %d: id %q contains a path separator and cannot name a fragment file", i, router.Id)
		}
		if _, dup := seen[router.Id]; dup {
			return topologyManifest{}, fmt.Errorf("router %d: id %q is listed more than once", i, router.Id)
		}
		seen[router.Id] = struct{}{}
		if err := validateTopologyAddress(router.Address); err != nil {
			return topologyManifest{}, fmt.Errorf("router %q: %w", router.Id, err)
		}
		if len(router.Ports) == 0 {
			return topologyManifest{}, fmt.Errorf("router %q: ports must not be empty", router.Id)
		}
	}
	return manifest, nil
}

// validateTopologyAddress rejects anything but a bare host or IP: Endpoints
// appends ":<port>", so an address that already carries a port or a scheme
// would produce an endpoint the daemon cannot parse.
func validateTopologyAddress(addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("address must not be empty")
	}
	if strings.Contains(addr, "://") {
		return fmt.Errorf("address %q must be a bare host or IP, not a URL", addr)
	}
	if strings.ContainsAny(addr, " \t\r\n") {
		return fmt.Errorf("address %q must not contain whitespace", addr)
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")); err == nil {
		return nil
	}
	if strings.ContainsAny(addr, ":/") {
		return fmt.Errorf("address %q must be a bare host or IP, not host:port", addr)
	}
	return nil
}

// Endpoints returns "<address>:<port>" for every listen port, ascending, with
// an IPv6 address in brackets.
func (r topologyRouter) Endpoints() []string {
	ports := slices.Clone(r.Ports)
	slices.Sort(ports)
	host := strings.TrimSuffix(strings.TrimPrefix(r.Address, "["), "]")
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		host = "[" + host + "]"
	}
	endpoints := make([]string, 0, len(ports))
	for _, port := range ports {
		endpoints = append(endpoints, host+":"+strconv.Itoa(int(port)))
	}
	return endpoints
}

func writeNodeFragments(dir string, routers []topologyRouter) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create --out-dir: %w", err)
	}
	for _, router := range routers {
		data, err := yaml.Marshal(nodeFragment{Port: router.Ports})
		if err != nil {
			return err
		}
		path := filepath.Join(dir, router.Id+".yaml")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return fmt.Errorf("write node fragment %s: %w", path, err)
		}
	}
	return nil
}
