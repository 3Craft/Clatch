package proxy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"clatch-gateway/internal/policy"
)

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
			if outbound.Protocol != "blackhole" && outbound.Protocol != "loopback" && outbound.Stream.Socket.Mark != 128 {
				return 0, fmt.Errorf("%s network outbounds must set sockopt.mark=128", backend.Kind)
			}
		}
	}
	return port, nil
}
