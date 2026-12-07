package proxy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/policy"
)

func init() {
	registerAdapter(singboxAdapter{})
}

type singboxAdapter struct{}

func (singboxAdapter) Kind() string { return "sing-box" }

func (singboxAdapter) SupportsMode(mode string) bool { return mode == "tproxy" || mode == "tun" }

func (singboxAdapter) ForbiddenEnvVars() []string { return nil }

func (singboxAdapter) DropInUnsetEnv() []string { return nil }

func (singboxAdapter) ValidateServiceArgs(cfg policy.Config, args []string) error {
	if len(args) < 2 || args[0] != "run" {
		return fmt.Errorf("sing-box service must use the run command")
	}
	values, err := commandValues(args[1:], "-c", "--config", "-D", "--directory")
	if err != nil {
		return fmt.Errorf("invalid sing-box service arguments: %w", err)
	}
	configPath := values["-c"]
	if configPath == "" {
		configPath = values["--config"]
	} else if values["--config"] != "" {
		return fmt.Errorf("sing-box service specifies duplicate config flags")
	}
	if configPath != cfg.Proxy.Config {
		return fmt.Errorf("sing-box service must load the approved configuration file")
	}
	dir := values["-D"]
	if dir == "" {
		dir = values["--directory"]
	} else if values["--directory"] != "" {
		return fmt.Errorf("sing-box service specifies duplicate directory flags")
	}
	if dir != "" && (!filepath.IsAbs(dir) || filepath.Clean(dir) != dir) {
		return fmt.Errorf("sing-box working directory must be canonical and absolute")
	}
	return nil
}

func (singboxAdapter) BinaryCheck(cfg policy.Config, args []string) (BinaryCheckSpec, error) {
	values, _ := commandValues(args[1:], "-c", "--config", "-D", "--directory")
	dir := values["-D"]
	if dir == "" {
		dir = values["--directory"]
	}
	testArgs := []string{"check", "-c", cfg.Proxy.Config}
	if dir != "" {
		testArgs = append(testArgs, "-D", dir)
	}
	return BinaryCheckSpec{
		VersionArgs: []string{"version"},
		CheckVersion: func(out string) bool {
			return strings.HasPrefix(strings.ToLower(strings.TrimSpace(out)), "sing-box version ")
		},
		TestArgs: testArgs,
	}, nil
}

type singboxConfig struct {
	Route struct {
		DefaultMark int `json:"default_mark"`
	} `json:"route"`
	Inbounds []struct {
		Type          string          `json:"type"`
		Listen        string          `json:"listen"`
		ListenPort    uint16          `json:"listen_port"`
		Network       string          `json:"network"`
		InterfaceName string          `json:"interface_name"`
		Address       json.RawMessage `json:"address"`
		Inet4Address  json.RawMessage `json:"inet4_address"`
		Inet6Address  json.RawMessage `json:"inet6_address"`
		MTU           int             `json:"mtu"`
		Stack         string          `json:"stack"`
		AutoRoute     bool            `json:"auto_route"`
		AutoRedirect  bool            `json:"auto_redirect"`
		StrictRoute   bool            `json:"strict_route"`
	} `json:"inbounds"`
	Outbounds []struct {
		Type        string `json:"type"`
		RoutingMark int    `json:"routing_mark"`
		Server      string `json:"server"`
		Peers       []struct {
			Server  string `json:"server"`
			Address string `json:"address"`
		} `json:"peers"`
	} `json:"outbounds"`
	Endpoints []struct {
		Type        string `json:"type"`
		RoutingMark int    `json:"routing_mark"`
		Address     string `json:"address"`
		Peers       []struct {
			Address string `json:"address"`
		} `json:"peers"`
	} `json:"endpoints"`
}

func parseStringOrSlice(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		if s == "" {
			return nil, nil
		}
		return []string{s}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (singboxAdapter) InspectContract(cfg policy.Config) (Contract, error) {
	raw, err := os.ReadFile(cfg.Proxy.Config)
	if err != nil {
		return Contract{}, err
	}
	var doc singboxConfig
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Outbounds) == 0 {
		return Contract{}, fmt.Errorf("invalid sing-box configuration or missing outbounds")
	}

	// Verify bypass mark=128 via route.default_mark or explicit routing_mark on every network outbound.
	defaultMarkOK := doc.Route.DefaultMark == BypassMark
	if doc.Route.DefaultMark != 0 && !defaultMarkOK {
		return Contract{}, fmt.Errorf("sing-box route.default_mark must be %d (got %d)", BypassMark, doc.Route.DefaultMark)
	}
	for _, ob := range doc.Outbounds {
		switch strings.ToLower(strings.TrimSpace(ob.Type)) {
		case "block", "dns", "selector", "urltest":
			continue
		}
		if ob.RoutingMark != 0 && ob.RoutingMark != BypassMark {
			return Contract{}, fmt.Errorf("sing-box outbound %q routing_mark must be %d (got %d)", ob.Type, BypassMark, ob.RoutingMark)
		}
		if !defaultMarkOK && ob.RoutingMark != BypassMark {
			return Contract{}, fmt.Errorf("sing-box requires route.default_mark=%d or routing_mark=%d on every network outbound", BypassMark, BypassMark)
		}
	}
	for _, ep := range doc.Endpoints {
		if ep.RoutingMark != 0 && ep.RoutingMark != BypassMark {
			return Contract{}, fmt.Errorf("sing-box endpoint %q routing_mark must be %d", ep.Type, BypassMark)
		}
		if !defaultMarkOK && ep.RoutingMark != BypassMark {
			return Contract{}, fmt.Errorf("sing-box endpoint %q requires route.default_mark=%d or routing_mark=%d", ep.Type, BypassMark, BypassMark)
		}
	}

	if cfg.IsTUN() {
		tunCount := 0
		for _, in := range doc.Inbounds {
			switch in.Type {
			case "tproxy":
				return Contract{}, fmt.Errorf("sing-box managed TUN cannot enable a tproxy inbound simultaneously")
			case "tun":
				tunCount++
				if in.InterfaceName != ManagedTUNDevice {
					return Contract{}, fmt.Errorf("sing-box managed TUN must use interface_name=%q", ManagedTUNDevice)
				}
				if in.AutoRoute || in.AutoRedirect || in.StrictRoute {
					return Contract{}, fmt.Errorf("sing-box managed TUN must disable auto_route, auto_redirect, and strict_route")
				}
				if in.MTU != 0 && in.MTU != 1500 {
					return Contract{}, fmt.Errorf("sing-box managed TUN MTU must be 1500 (or omitted)")
				}
				if in.Stack != "" && in.Stack != "system" && in.Stack != "gvisor" && in.Stack != "mixed" {
					return Contract{}, fmt.Errorf("unsupported sing-box TUN stack %q", in.Stack)
				}
				v6List, err := parseStringOrSlice(in.Inet6Address)
				if err != nil {
					return Contract{}, fmt.Errorf("invalid sing-box tun inet6_address: %w", err)
				}
				if len(v6List) > 0 {
					return Contract{}, fmt.Errorf("sing-box managed TUN must not configure IPv6 addresses")
				}
				addrList, err := parseStringOrSlice(in.Address)
				if err != nil {
					return Contract{}, fmt.Errorf("invalid sing-box tun address: %w", err)
				}
				v4List, err := parseStringOrSlice(in.Inet4Address)
				if err != nil {
					return Contract{}, fmt.Errorf("invalid sing-box tun inet4_address: %w", err)
				}
				allAddrs := append(addrList, v4List...)
				hasV4 := false
				for _, item := range allAddrs {
					p, err := netip.ParsePrefix(strings.TrimSpace(item))
					if err != nil {
						return Contract{}, fmt.Errorf("invalid sing-box TUN CIDR %q", item)
					}
					if !p.Addr().Is4() {
						return Contract{}, fmt.Errorf("sing-box managed TUN must be IPv4-only (found %q)", item)
					}
					hasV4 = true
				}
				if !hasV4 {
					return Contract{}, fmt.Errorf("sing-box managed TUN requires an IPv4 interface address")
				}
			}
		}
		if tunCount != 1 {
			return Contract{}, fmt.Errorf("sing-box managed TUN requires exactly one tun inbound (found %d)", tunCount)
		}
		return Contract{
			Kind:       "sing-box",
			Mode:       "tun",
			TUNDevice:  ManagedTUNDevice,
			BypassMark: BypassMark,
		}, nil
	}

	// TPROXY mode
	var port uint16
	protocols := map[string]bool{}
	for _, in := range doc.Inbounds {
		if in.Type == "tun" {
			return Contract{}, fmt.Errorf("sing-box TPROXY mode cannot enable a tun inbound")
		}
		if in.Type != "tproxy" {
			continue
		}
		if in.ListenPort < 1024 || (port != 0 && port != in.ListenPort) ||
			(in.Listen != "" && in.Listen != "0.0.0.0" && in.Listen != "127.0.0.1") {
			return Contract{}, fmt.Errorf("sing-box TPROXY requires one local IPv4 port >= 1024 for TCP and UDP")
		}
		port = in.ListenPort
		if strings.TrimSpace(in.Network) == "" {
			protocols["tcp"] = true
			protocols["udp"] = true
		} else {
			for proto := range strings.SplitSeq(in.Network, ",") {
				protocols[strings.ToLower(strings.TrimSpace(proto))] = true
			}
		}
	}
	if !protocols["tcp"] || !protocols["udp"] {
		return Contract{}, fmt.Errorf("sing-box TPROXY requires both TCP and UDP interception")
	}
	if cfg.Proxy.TPROXYPort != 0 && cfg.Proxy.TPROXYPort != port {
		return Contract{}, fmt.Errorf("sing-box configured tproxy_port %d differs from %s port %d", cfg.Proxy.TPROXYPort, cfg.Proxy.Config, port)
	}
	return Contract{
		Kind:       "sing-box",
		Mode:       "tproxy",
		TPROXYPort: port,
		BypassMark: BypassMark,
	}, nil
}

func (singboxAdapter) ExtractNodes(configPath string) (NodeExtractResult, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return NodeExtractResult{}, err
	}
	var doc singboxConfig
	if err := json.Unmarshal(raw, &doc); err != nil {
		return NodeExtractResult{}, fmt.Errorf("parse sing-box JSON %s: %w", configPath, err)
	}
	col := newNodeCollector()
	count := 0
	for _, ob := range doc.Outbounds {
		switch strings.ToLower(strings.TrimSpace(ob.Type)) {
		case "", "direct", "block", "dns", "selector", "urltest":
			continue
		}
		if ob.Server != "" {
			col.addHost(ob.Server)
			count++
		}
		for _, peer := range ob.Peers {
			if peer.Server != "" {
				col.addHost(peer.Server)
				count++
			}
			if peer.Address != "" {
				col.addHost(peer.Address)
				count++
			}
		}
	}
	for _, ep := range doc.Endpoints {
		if ep.Address != "" {
			col.addHost(ep.Address)
			count++
		}
		for _, peer := range ep.Peers {
			if peer.Address != "" {
				col.addHost(peer.Address)
				count++
			}
		}
	}
	ipv4s, domains := col.results()
	return NodeExtractResult{
		Kind:         "sing-box",
		ConfigPath:   configPath,
		ProxyCount:   count,
		ProxyIPv4s:   ipv4s,
		ProxyDomains: domains,
	}, nil
}
