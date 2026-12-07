package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"clatch-gateway/internal/policy"
)

func init() {
	registerAdapter(v2rayFamilyAdapter{kind: "xray-core"})
	registerAdapter(v2rayFamilyAdapter{kind: "v2ray-core"})
}

type v2rayFamilyAdapter struct {
	kind string
}

func (a v2rayFamilyAdapter) Kind() string { return a.kind }

func (a v2rayFamilyAdapter) SupportsMode(mode string) bool { return mode == "tproxy" }

func (a v2rayFamilyAdapter) InspectContract(cfg policy.Config) (Contract, error) {
	port, err := inspectCoreConfig(cfg.Proxy)
	if err != nil {
		return Contract{}, err
	}
	if cfg.Proxy.TPROXYPort != 0 && cfg.Proxy.TPROXYPort != port {
		return Contract{}, fmt.Errorf("%s configured tproxy_port %d differs from %s port %d", a.kind, cfg.Proxy.TPROXYPort, cfg.Proxy.Config, port)
	}
	return Contract{
		Kind:       a.kind,
		Mode:       "tproxy",
		TPROXYPort: port,
		BypassMark: BypassMark,
	}, nil
}

func (a v2rayFamilyAdapter) ValidateServiceArgs(cfg policy.Config, args []string) error {
	if len(args) < 2 || args[0] != "run" {
		return fmt.Errorf("standalone core service must use the run command")
	}
	values, err := commandValues(args[1:], "-c", "-config")
	config := values["-c"]
	if config == "" {
		config = values["-config"]
	}
	if err != nil || len(values) != 1 || config != cfg.Proxy.Config {
		return fmt.Errorf("standalone core service must load the approved configuration file")
	}
	return nil
}

func (a v2rayFamilyAdapter) BinaryCheck(cfg policy.Config, _ []string) (BinaryCheckSpec, error) {
	if a.kind == "xray-core" {
		return BinaryCheckSpec{
			VersionArgs: []string{"version"},
			CheckVersion: func(out string) bool {
				return strings.HasPrefix(out, "Xray ")
			},
			TestArgs: []string{"run", "-test", "-config", cfg.Proxy.Config},
		}, nil
	}
	return BinaryCheckSpec{
		VersionArgs: []string{"version"},
		CheckVersion: func(out string) bool {
			return strings.HasPrefix(out, "V2Ray ") && strings.Contains(out, "V2Fly")
		},
		TestArgs: []string{"test", "-config", cfg.Proxy.Config},
	}, nil
}

func (a v2rayFamilyAdapter) ForbiddenEnvVars() []string {
	if a.kind == "xray-core" {
		return []string{"XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG", "xray.location.confdir", "xray.location.config"}
	}
	return nil
}

func (a v2rayFamilyAdapter) DropInUnsetEnv() []string {
	if a.kind == "xray-core" {
		return []string{"XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG"}
	}
	return nil
}

func (a v2rayFamilyAdapter) ExtractNodes(configPath string) (NodeExtractResult, error) {
	return extractV2RayFamilyNodes(a.kind, configPath)
}

func commandValues(args []string, allowed ...string) (map[string]string, error) {
	values := make(map[string]string, len(allowed))
	for i := 0; i < len(args); i++ {
		key, value, joined := strings.Cut(args[i], "=")
		if !joined && i+1 < len(args) {
			i++
			value = args[i]
		}
		ok := false
		for _, flag := range allowed {
			ok = ok || flag == key
		}
		if !ok || value == "" || values[key] != "" {
			return nil, fmt.Errorf("unsupported or repeated proxy command argument")
		}
		values[key] = value
	}
	return values, nil
}

type coreStream struct {
	Socket struct {
		TPROXY string `json:"tproxy"`
		Mark   int    `json:"mark"`
	} `json:"sockopt"`
}

func inspectCoreConfig(backend *policy.Proxy) (uint16, error) {
	var config struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Listen   string `json:"listen"`
			Port     uint16 `json:"port"`
			Settings struct {
				Follow  bool   `json:"followRedirect"`
				Network string `json:"network"`
				Allowed string `json:"allowedNetwork"`
			} `json:"settings"`
			Stream coreStream `json:"streamSettings"`
		} `json:"inbounds"`
		Outbounds []struct {
			Protocol string     `json:"protocol"`
			Stream   coreStream `json:"streamSettings"`
		} `json:"outbounds"`
	}
	raw, err := os.ReadFile(backend.Config)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(raw, &config); err != nil || len(config.Outbounds) == 0 {
		return 0, fmt.Errorf("invalid private core configuration or missing outbounds")
	}
	var port uint16
	protocols := map[string]bool{}
	for _, inbound := range config.Inbounds {
		if inbound.Protocol != "dokodemo-door" || !inbound.Settings.Follow || inbound.Stream.Socket.TPROXY != "tproxy" {
			continue
		}
		if inbound.Port < 1024 || port != 0 && port != inbound.Port ||
			inbound.Listen != "" && inbound.Listen != "0.0.0.0" && inbound.Listen != "127.0.0.1" {
			return 0, fmt.Errorf("core TPROXY requires the same local IPv4 port for TCP and UDP")
		}
		port = inbound.Port
		network := inbound.Settings.Network
		if network == "" {
			network = inbound.Settings.Allowed
		}
		if network == "" {
			network = "tcp"
		}
		for protocol := range strings.SplitSeq(network, ",") {
			protocols[strings.TrimSpace(protocol)] = true
		}
	}
	if !protocols["tcp"] || !protocols["udp"] {
		return 0, fmt.Errorf("core requires transparent TCP and UDP inbounds")
	}
	// Both xray-core and v2ray-core require sockopt.mark=128 on network outbounds
	// so outbound proxy connections bypass TPROXY interception without looping.
	if backend.Kind == "xray-core" || backend.Kind == "v2ray-core" {
		for _, outbound := range config.Outbounds {
			if outbound.Protocol != "blackhole" && outbound.Protocol != "loopback" && outbound.Stream.Socket.Mark != BypassMark {
				return 0, fmt.Errorf("%s network outbounds must set sockopt.mark=%d", backend.Kind, BypassMark)
			}
		}
	}
	return port, nil
}

func extractV2RayFamilyNodes(kind, configPath string) (NodeExtractResult, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return NodeExtractResult{}, err
	}
	var doc struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				Address string `json:"address"`
				VNext   []struct {
					Address string `json:"address"`
				} `json:"vnext"`
				Servers []struct {
					Address string `json:"address"`
				} `json:"servers"`
				Peers []struct {
					Endpoint string `json:"endpoint"`
				} `json:"peers"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return NodeExtractResult{}, fmt.Errorf("parse %s JSON %s: %w", kind, configPath, err)
	}
	col := newNodeCollector()
	count := 0
	for _, ob := range doc.Outbounds {
		proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
		switch proto {
		case "", "freedom", "blackhole", "loopback", "dns":
			continue
		}
		added := 0
		if ob.Settings.Address != "" {
			col.addHost(ob.Settings.Address)
			added++
		}
		for _, v := range ob.Settings.VNext {
			if v.Address != "" {
				col.addHost(v.Address)
				added++
			}
		}
		for _, s := range ob.Settings.Servers {
			if s.Address != "" {
				col.addHost(s.Address)
				added++
			}
		}
		for _, p := range ob.Settings.Peers {
			if p.Endpoint != "" {
				col.addHost(p.Endpoint)
				added++
			}
		}
		count += added
	}
	ipv4s, domains := col.results()
	return NodeExtractResult{
		Kind:         kind,
		ConfigPath:   configPath,
		ProxyCount:   count,
		ProxyIPv4s:   ipv4s,
		ProxyDomains: domains,
	}, nil
}
