package main

import (
	"fmt"
	"strings"

	"clatch-gateway/internal/policy"
)

func runConfig(args []string) (any, error) {
	if len(args) == 0 || args[0] != "check" {
		return nil, errUsage
	}
	options, err := readOptions("config check", args[1:], true)
	if err != nil {
		return nil, err
	}
	target, err := resolveGatewayTarget(options.config, options.explicit, "")
	if err != nil {
		return nil, err
	}
	if target.Mode == modeRouted {
		return checkRoutedConfig(options, target.Path)
	}
	if target.Mode == modeMacOS {
		return checkMacOSConfig(options, target.Path)
	}
	result, err := checkConfig(target.Path)
	return checkReport(options, result, formatConfigCheck(target.Path, result, err), err)
}

func checkRoutedConfig(options inspectionOptions, path string) (any, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	data := map[string]any{}
	if err == nil {
		data["lan_devices"] = cfg.LANDevices
		data["lan"] = cfg.LAN
		data["uplinks"] = cfg.Uplinks
		data["policy"] = cfg.Policy
		data["direct_networks"] = len(cfg.DirectPrefixes())
		if cfg.ProxyDevice != "" {
			data["proxy_device"] = cfg.ProxyDevice
		}
		if len(cfg.UnmanagedEgressDevices) > 0 {
			data["unmanaged_egress_devices"] = cfg.UnmanagedEgressDevices
		}
	}
	var out strings.Builder
	if err == nil {
		fmt.Fprintln(&out, "Configuration is valid")
	} else {
		fmt.Fprintln(&out, "Configuration check failed")
	}
	fmt.Fprintf(&out, "Configuration  %s\n", path)
	if err == nil {
		fmt.Fprintf(&out, "LAN devices    %s\n", strings.Join(cfg.LANDevices, ", "))
		fmt.Fprintf(&out, "Policy         %s (%d direct networks)\n", cfg.Policy, len(cfg.DirectPrefixes()))
		for _, u := range cfg.Uplinks {
			fmt.Fprintf(&out, "Uplink         %s (%s)\n", u.Network, u.Device)
		}
	} else {
		fmt.Fprintf(&out, "Error          %v\n", err)
	}
	return checkReport(options, data, out.String(), err)
}

func checkMacOSConfig(options inspectionOptions, path string) (any, error) {
	cfg, err := policy.ReadMacOSConfig(path)
	data := map[string]any{}
	if err == nil {
		data["mode"] = "macos"
		data["guard_mode"] = "pf-single-layer"
		data["anchor"] = cfg.Anchor
		data["policy"] = cfg.Policy
		data["direct_networks"] = len(cfg.DirectPrefixes())
		data["allow_lan"] = cfg.AllowLANEnabled()
		data["block_lan_dns"] = cfg.BlockLANDNSEnabled()
		data["tun"] = cfg.TUN
		if cfg.ProxyConfig != "" {
			data["proxy_config"] = cfg.ProxyConfig
		}
	}
	var out strings.Builder
	if err == nil {
		fmt.Fprintln(&out, "Configuration is valid")
	} else {
		fmt.Fprintln(&out, "Configuration check failed")
	}
	fmt.Fprintf(&out, "Configuration  %s (macos / pf-single-layer)\n", path)
	if err == nil {
		fmt.Fprintf(&out, "Anchor         %s\n", cfg.Anchor)
		fmt.Fprintf(&out, "Policy         %s (%d direct networks)\n", cfg.Policy, len(cfg.DirectPrefixes()))
		if cfg.TUN.Device != "" {
			fmt.Fprintf(&out, "TUN            device=%s\n", cfg.TUN.Device)
		} else {
			fmt.Fprintf(&out, "TUN            auto-detect (%s)\n", strings.Join(cfg.TUN.MatchCIDRs, ", "))
		}
		fmt.Fprintf(&out, "LAN            allow=%t (block_dns=%t)\n", cfg.AllowLANEnabled(), cfg.BlockLANDNSEnabled())
	} else {
		fmt.Fprintf(&out, "Error          %v\n", err)
	}
	return checkReport(options, data, out.String(), err)
}

func formatConfigCheck(path string, result map[string]any, err error) string {
	var out strings.Builder
	if err == nil {
		fmt.Fprintf(&out, "Configuration is valid\n")
	} else {
		fmt.Fprintf(&out, "Configuration check failed\n")
	}
	fmt.Fprintf(&out, "Configuration  %s\n", path)
	if iface, ok := result["interface"].(string); ok && iface != "" {
		fmt.Fprintf(&out, "Interface      %s\n", iface)
	}
	if backend, ok := result["backend"].(string); ok && backend != "" {
		mode, _ := result["mode"].(string)
		fmt.Fprintf(&out, "Proxy          %s (%s)\n", backend, mode)
	}
	if networks, ok := result["networks"].(int); ok {
		entries, _ := result["policy_entries"].(int)
		fmt.Fprintf(&out, "Policy         %d direct networks (%d / %d TCX entries)\n", networks, entries, policy.MaxPolicyEntries)
	}
	if sha, ok := result["network_sha256"].(string); ok && sha != "" {
		short := sha
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(&out, "Policy SHA     %s\n", short)
	}
	if err != nil {
		fmt.Fprintf(&out, "Error          %v\n", err)
	}
	return out.String()
}

func checkConfig(path string) (map[string]any, error) {
	config, err := policy.ReadConfig(path)
	if err != nil {
		return nil, err
	}
	backend := config.NativeService
	if config.Proxy != nil {
		backend = config.Proxy.Kind
	}
	mode := "tproxy"
	if config.IsTUN() {
		mode = "tun"
	}
	result := map[string]any{"interface": config.Interface, "backend": backend, "mode": mode}
	approved, err := config.ReadApproved()
	if err != nil {
		return result, err
	}
	entries := config.Entries(approved)
	result["network_sha256"], result["networks"] = approved.NetworkSHA256, len(approved.Prefixes)
	result["policy_entries"] = len(entries)
	if len(entries) > policy.MaxPolicyEntries {
		return result, fmt.Errorf("policy plus LAN and diagnostic exceptions exceeds TCX capacity (%d)", policy.MaxPolicyEntries)
	}
	return result, nil
}
