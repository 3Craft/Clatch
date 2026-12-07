package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
)

const (
	// BypassMark is the fwmark (0x80) every standalone proxy backend must attach to its
	// outbound sockets so Clatch's capture tables bypass proxied egress without looping.
	BypassMark = 128

	// ManagedTUNDevice is the standard TUN interface name owned by Clatch in managed-TUN mode.
	ManagedTUNDevice = "clatch-tun"
)

// Contract describes the runtime data-plane parameters a proxy core exposes to Clatch.
// Regardless of which core is used, Clatch's capture rules, routing tables, nftables guard,
// and TCX eBPF program consume only this minimal contract.
type Contract struct {
	Kind       string `json:"kind"`
	Mode       string `json:"mode"` // "tproxy" or "tun"
	TPROXYPort uint16 `json:"tproxy_port,omitempty"`
	TUNDevice  string `json:"tun_device,omitempty"`
	BypassMark int    `json:"bypass_mark"`
}

// NodeExtractResult holds non-secret upstream proxy endpoints extracted read-only
// from a proxy core configuration file.
type NodeExtractResult struct {
	Kind          string   `json:"kind"`
	ConfigPath    string   `json:"config_path"`
	ProxyCount    int      `json:"proxy_count"`
	ProviderFiles []string `json:"provider_files,omitempty"`
	ProxyIPv4s    []string `json:"proxy_ipv4s"`
	ProxyDomains  []string `json:"proxy_domains"`
	TUNMatchCIDRs []string `json:"tun_match_cidrs,omitempty"`
	Nameservers   []string `json:"nameservers,omitempty"`
}

// BinaryCheckSpec declaratively describes how Linux preflight verifies a core binary
// and runs its native configuration dry-run test.
type BinaryCheckSpec struct {
	Skip         bool
	VersionArgs  []string
	CheckVersion func(output string) bool
	TestArgs     []string
}

// Adapter is the thin per-core verification and node-extraction plugin registered with Clatch.
type Adapter interface {
	Kind() string
	SupportsMode(mode string) bool
	InspectContract(cfg policy.Config) (Contract, error)
	ValidateServiceArgs(cfg policy.Config, args []string) error
	BinaryCheck(cfg policy.Config, args []string) (BinaryCheckSpec, error)
	ForbiddenEnvVars() []string
	DropInUnsetEnv() []string
	ExtractNodes(configPath string) (NodeExtractResult, error)
}

var adapters = map[string]Adapter{}

func registerAdapter(a Adapter) {
	adapters[a.Kind()] = a
}

// Lookup returns the registered proxy core adapter for kind.
func Lookup(kind string) (Adapter, error) {
	a, ok := adapters[kind]
	if !ok {
		return nil, fmt.Errorf("unknown standalone backend %q", kind)
	}
	return a, nil
}

// SupportedKinds returns all registered standalone backend names in sorted order.
func SupportedKinds() []string {
	out := make([]string, 0, len(adapters))
	for k := range adapters {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// InspectContract validates the standalone proxy configuration against Clatch's minimal
// data-plane contract and returns the resolved TPROXY port or TUN device.
func InspectContract(cfg policy.Config) (Contract, error) {
	if cfg.Proxy == nil {
		return Contract{}, fmt.Errorf("proxy backend is not configured")
	}
	adapter, err := Lookup(cfg.Proxy.Kind)
	if err != nil {
		return Contract{}, err
	}
	mode := cfg.Proxy.Mode
	if mode == "" {
		mode = "tproxy"
	}
	if !adapter.SupportsMode(mode) {
		return Contract{}, fmt.Errorf("backend %s does not support %s mode", cfg.Proxy.Kind, mode)
	}
	return adapter.InspectContract(cfg)
}

// DropInUnsetEnv returns systemd UnsetEnvironment variables required for backend kind.
func DropInUnsetEnv(kind string) []string {
	if a, ok := adapters[kind]; ok {
		return a.DropInUnsetEnv()
	}
	return nil
}

// ExtractNodes extracts non-secret upstream proxy endpoints from configPath.
// Passing kind="" or "auto" detects the proxy core format automatically.
func ExtractNodes(kind, configPath string) (NodeExtractResult, error) {
	resolved := strings.TrimSpace(strings.ToLower(kind))
	if resolved == "" || resolved == "auto" {
		detected, err := DetectConfigKind(configPath)
		if err != nil {
			return NodeExtractResult{}, err
		}
		resolved = detected
	}
	adapter, err := Lookup(resolved)
	if err != nil {
		return NodeExtractResult{}, err
	}
	return adapter.ExtractNodes(configPath)
}

// DetectConfigKind inspects a proxy config file to determine whether it belongs to
// mihomo (YAML), sing-box (JSON with typed inbounds/outbounds), or xray-core/v2ray-core (JSON with protocol).
func DetectConfigKind(configPath string) (string, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return "", err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("proxy config %s is empty", configPath)
	}
	ext := strings.ToLower(filepath.Ext(configPath))
	if trimmed[0] == '{' {
		var probe struct {
			Inbounds  []map[string]json.RawMessage `json:"inbounds"`
			Outbounds []map[string]json.RawMessage `json:"outbounds"`
			Endpoints []map[string]json.RawMessage `json:"endpoints"`
		}
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return "", fmt.Errorf("parse JSON proxy config %s: %w", configPath, err)
		}
		for _, item := range probe.Outbounds {
			if _, hasType := item["type"]; hasType {
				return "sing-box", nil
			}
			if _, hasProto := item["protocol"]; hasProto {
				return "xray-core", nil
			}
		}
		for _, item := range probe.Inbounds {
			if _, hasType := item["type"]; hasType {
				return "sing-box", nil
			}
			if _, hasProto := item["protocol"]; hasProto {
				return "xray-core", nil
			}
		}
		if len(probe.Endpoints) > 0 {
			return "sing-box", nil
		}
		return "", fmt.Errorf("could not detect proxy core kind from JSON config %s (pass --proxy-kind explicitly)", configPath)
	}
	if ext == ".yaml" || ext == ".yml" || bytes.Contains(trimmed, []byte("proxies:")) || bytes.Contains(trimmed, []byte("proxy-providers:")) {
		return "mihomo", nil
	}
	return "", fmt.Errorf("could not detect proxy core kind from %s (pass --proxy-kind explicitly)", configPath)
}

type nodeCollector struct {
	seenIP     map[netip.Addr]bool
	seenDomain map[string]bool
	prefixes   []netip.Prefix
	domains    []string
}

func newNodeCollector() *nodeCollector {
	return &nodeCollector{
		seenIP:     make(map[netip.Addr]bool),
		seenDomain: make(map[string]bool),
	}
}

// addHost accepts a bare IPv4/IPv6/domain or host:port endpoint and records real IPv4 /32s or domains.
func (c *nodeCollector) addHost(raw string) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return
	}
	if ap, err := netip.ParseAddrPort(host); err == nil {
		c.addAddr(ap.Addr())
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		c.addAddr(addr)
		return
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
		if addr, err := netip.ParseAddr(host); err == nil {
			c.addAddr(addr)
			return
		}
	}
	host = strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		c.addAddr(addr)
		return
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "" || lower == "localhost" {
		return
	}
	if !c.seenDomain[lower] {
		c.seenDomain[lower] = true
		c.domains = append(c.domains, lower)
	}
}

func (c *nodeCollector) addAddr(addr netip.Addr) {
	addr = addr.Unmap()
	if !addr.Is4() || policy.FakeIPPool.Contains(addr) || addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return
	}
	if !c.seenIP[addr] {
		c.seenIP[addr] = true
		c.prefixes = append(c.prefixes, netip.PrefixFrom(addr, 32))
	}
}

func (c *nodeCollector) results() (ipv4s []string, domains []string) {
	slices.SortFunc(c.prefixes, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	ipv4s = policy.Strings(c.prefixes)
	if ipv4s == nil {
		ipv4s = []string{}
	}
	slices.Sort(c.domains)
	domains = c.domains
	if domains == nil {
		domains = []string{}
	}
	return ipv4s, domains
}
