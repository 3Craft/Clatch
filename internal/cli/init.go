package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func writeInitFile(path string, value any, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("file already exists: %s (re-run with --force to overwrite)", path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return system.WriteAtomic(path, append(data, '\n'), 0600)
}

func runInit(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch init profile|policy|health|routed|openwrt|macos [flags]")
	}
	target, rest := args[0], args[1:]
	switch target {
	case "profile":
		return runInitProfile(rest)
	case "policy":
		return runInitPolicy(rest)
	case "health":
		return runInitHealth(rest)
	case "routed", "openwrt":
		return runInitRouted(rest)
	case "macos":
		return runInitMacOS(rest)
	default:
		return inspection{}, usageError(fmt.Sprintf("unknown init target %q (expected profile, policy, health, routed, openwrt, or macos)", target))
	}
}

func runInitProfile(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var output, backend, mode, iface, addr, gw, policySrc string
	var lan []string
	var tproxyPort int
	var force bool
	fs := newFlagSet("init profile")
	fmtOpts.bind(fs)
	fs.StringVar(&output, "output", "/root/gateway-profile.json", "output path")
	fs.BoolVar(&force, "force", false, "overwrite")
	fs.StringVar(&backend, "backend", "xray-core", "proxy backend")
	fs.StringVar(&mode, "mode", "tproxy", "interception mode")
	fs.IntVar(&tproxyPort, "tproxy-port", 0, "explicit TPROXY port (required for generic TPROXY)")
	fs.StringVar(&iface, "interface", "", "egress interface")
	fs.StringVar(&addr, "address", "", "host IPv4 CIDR")
	fs.StringVar(&gw, "gateway", "", "gateway IPv4")
	fs.StringVar(&policySrc, "policy", "/root/gateway-policy.json", "policy source path")
	addCSVFlag(fs, "lan", "protected LAN CIDR(s)", &lan)
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--output": true, "--backend": true, "--mode": true, "--tproxy-port": true,
		"--interface": true, "--address": true, "--gateway": true, "--lan": true, "--policy": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("init profile takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if iface == "" || addr == "" || gw == "" || len(lan) == 0 {
		dIface, dAddr, dGW, dLAN := detectHostNetwork()
		if iface == "" {
			iface = dIface
		}
		if addr == "" {
			addr = dAddr
		}
		if gw == "" {
			gw = dGW
		}
		if len(lan) == 0 && dLAN != "" {
			lan = []string{dLAN}
		}
	}
	if iface == "" {
		iface = "eth0"
	}
	if addr == "" {
		addr = "192.168.1.2/24"
	}
	if gw == "" {
		gw = "192.168.1.1"
	}
	if len(lan) == 0 {
		lan = []string{"192.168.1.0/24"}
	}

	prof := deploy.InstallProfile{Schema: 1, Interface: iface, Address: addr, Gateway: gw, LAN: lan}
	if tproxyPort < 0 || tproxyPort > 65535 {
		return inspection{}, usageError("tproxy-port must be between 0 and 65535")
	}
	if backend == "generic" {
		if mode != "tproxy" && mode != "tun" {
			return inspection{}, usageError("generic mode must be tproxy or tun")
		}
		port := uint16(tproxyPort)
		if mode == "tproxy" && port == 0 {
			port = 12345
		}
		if mode == "tun" && port != 0 {
			return inspection{}, usageError("TUN mode cannot set --tproxy-port")
		}
		prof.Proxy = &policy.Proxy{
			Kind: "generic", Mode: mode, Service: "proxy.service", TPROXYPort: port,
			PolicySource: policySrc, DNSAddress: "127.0.0.1", DNSPort: 53,
		}
	} else {
		defaults := map[string][3]string{
			"xray-core":  {"xray.service", "/usr/local/bin/xray", "/usr/local/etc/xray/config.json"},
			"v2ray-core": {"v2ray.service", "/usr/local/bin/v2ray", "/usr/local/etc/v2ray/config.json"},
			"mihomo":     {"mihomo.service", "/usr/local/bin/mihomo", "/etc/mihomo/config.yaml"},
			"sing-box":   {"sing-box.service", "/usr/local/bin/sing-box", "/etc/sing-box/config.json"},
		}
		d, ok := defaults[backend]
		if !ok {
			return inspection{}, usageError(fmt.Sprintf("unsupported backend %q", backend))
		}
		if mode == "tun" && tproxyPort != 0 {
			return inspection{}, usageError("TUN mode cannot set --tproxy-port")
		}
		prof.Proxy = &policy.Proxy{
			Kind: backend, Mode: mode, Service: d[0], Binary: d[1], Config: d[2],
			TPROXYPort: uint16(tproxyPort), PolicySource: policySrc, DNSAddress: "127.0.0.1", DNSPort: 53,
		}
	}
	if err := writeInitFile(output, prof, force); err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return initDone(jsonMode, "profile", output, []string{"clatch doctor --profile " + output, "clatch install plan " + output})
}

func runInitPolicy(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var output, mihomoPath, proxyPath, proxyKind, geoipPath, dnsServer string
	var networks, geoipCodes []string
	var digest string
	var force, resolve bool
	fs := newFlagSet("init policy")
	fmtOpts.bind(fs)
	fs.StringVar(&output, "output", "/etc/clatch/policy.json", "output path")
	fs.BoolVar(&force, "force", false, "overwrite")
	addCSVFlag(fs, "networks", "approved direct CIDR(s)", &networks)
	fs.StringVar(&mihomoPath, "from-mihomo", "", "Mihomo YAML path")
	fs.StringVar(&proxyPath, "from-proxy", "", "proxy config path (xray-core, v2ray-core, mihomo, or sing-box)")
	fs.StringVar(&proxyKind, "proxy-kind", "auto", "proxy config kind")
	fs.BoolVar(&resolve, "resolve", false, "resolve proxy domains")
	fs.StringVar(&dnsServer, "dns", "", "DNS server")
	fs.StringVar(&geoipPath, "geoip", "", "geoip.dat path")
	fs.Func("geoip-sha256", "initialize a managed GeoIP snapshot", func(value string) error {
		if _, err := hex.DecodeString(value); len(value) != 64 || err != nil || value != strings.ToLower(value) {
			return fmt.Errorf("expected a lowercase SHA-256 digest")
		}
		digest = value
		return nil
	})
	addCSVFlag(fs, "geoip-code", "GeoIP country code(s)", &geoipCodes)
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--output": true, "--networks": true, "--from-mihomo": true,
		"--from-proxy": true, "--proxy-kind": true,
		"--dns": true, "--geoip": true, "--geoip-code": true, "--geoip-sha256": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("init policy takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	staticGeoIP := geoipPath
	if digest != "" {
		if force || geoipPath == "" || len(networks) == 0 {
			return inspection{}, usageError("--geoip-sha256 requires --geoip and --networks without --force")
		}
		staticGeoIP = ""
	}
	inputs, _, err := resolvePolicyInputs(context.Background(), networks, "", mihomoPath, proxyPath, proxyKind, staticGeoIP, geoipCodes, resolve, dnsServer)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	if len(inputs) == 0 {
		inputs = []string{"192.0.2.0/24"}
	}
	prefixes, err := policy.ParseIPv4Entries(inputs)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	prefixes, err = policy.NormalizePrefixes(prefixes)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	src := policy.Source{Schema: 1, Networks: policy.Strings(prefixes)}
	if digest != "" {
		err = initManagedPolicy(output, src, policy.GeoIPRefreshRequest{GeoIPPath: geoipPath, Codes: geoipCodes, SHA256: digest, Apply: true})
	} else {
		err = writeInitFile(output, src, force)
	}
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return initDone(jsonMode, "policy", output, []string{"clatch config check"})
}

// Build both files privately before publishing. Hard links provide exclusive
// creation even if another install races us. Never reload PF during init.
func initManagedPolicy(output string, src policy.Source, req policy.GeoIPRefreshRequest) error {
	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".clatch-init-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "policy.json")
	if err := writeInitFile(path, src, false); err != nil {
		return err
	}
	if _, err := policy.RefreshPolicyFileGeoIP(context.Background(), path, nil, req, nil); err != nil {
		return err
	}
	return system.WithLock(output+".lock", func() error {
		if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return fmt.Errorf("policy already exists: %s", output)
		}
		state := policy.GeoIPStatePath(output)
		if err := os.Link(policy.GeoIPStatePath(path), state); err != nil {
			return err
		}
		if err := os.Link(path, output); err != nil {
			return errors.Join(err, os.Remove(state))
		}
		return nil
	})
}

func runInitHealth(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var output, dns, directURL, proxyURL string
	var exits []string
	var force, conntrack, emptyAAAA bool
	fs := newFlagSet("init health")
	fmtOpts.bind(fs)
	fs.StringVar(&output, "output", "/etc/clatch/health.json", "output path")
	fs.BoolVar(&force, "force", false, "overwrite")
	fs.StringVar(&dns, "dns", "", "default DNS endpoint")
	fs.StringVar(&directURL, "direct-url", "", "direct probe URL")
	fs.StringVar(&proxyURL, "proxy-url", "", "proxy probe URL")
	addCSVFlag(fs, "expected-exit", "expected exit IP(s)", &exits)
	fs.BoolVar(&conntrack, "conntrack", false, "enable conntrack")
	fs.BoolVar(&emptyAAAA, "expect-empty-aaaa", false, "require empty AAAA")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--output": true, "--dns": true, "--direct-url": true, "--proxy-url": true, "--expected-exit": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("init health takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	var exitAddrs []netip.Addr
	for _, raw := range exits {
		a, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			return inspection{}, usageError(fmt.Sprintf("invalid --expected-exit IP %q", raw))
		}
		exitAddrs = append(exitAddrs, a)
	}
	doc := health.Defaults{
		DNS: dns, DirectURL: directURL, ProxyURL: proxyURL, ExpectedExits: exitAddrs,
		Conntrack: conntrack, EmptyAAAA: emptyAAAA,
	}
	if err := writeInitFile(output, doc, force); err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return initDone(jsonMode, "health", output, []string{"clatch health"})
}

func runInitRouted(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var output, policyPath, proxyDev string
	var lanDevs, lanCIDRs, uplinkSpecs, unmanaged []string
	var force bool
	fs := newFlagSet("init routed")
	fmtOpts.bind(fs)
	fs.StringVar(&output, "output", policy.DefaultConfigPath, "output path")
	fs.BoolVar(&force, "force", false, "overwrite")
	addCSVFlag(fs, "lan-device", "LAN bridge/device(s)", &lanDevs)
	addCSVFlag(fs, "lan", "LAN CIDR(s)", &lanCIDRs)
	addCSVFlag(fs, "uplink", "uplink network:device", &uplinkSpecs)
	addCSVFlag(fs, "unmanaged-egress", "unmanaged egress device(s)", &unmanaged)
	fs.StringVar(&policyPath, "policy", "/etc/clatch/policy.json", "policy.json path")
	fs.StringVar(&proxyDev, "proxy-device", "", "optional proxy TUN device")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--output": true, "--lan-device": true, "--lan": true,
		"--uplink": true, "--unmanaged-egress": true, "--policy": true, "--proxy-device": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("init routed takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(lanDevs) == 0 {
		lanDevs = []string{"br-lan"}
	}
	if len(lanCIDRs) == 0 {
		lanCIDRs = []string{"192.168.1.0/24"}
	}
	if len(uplinkSpecs) == 0 {
		uplinkSpecs = []string{"wan:eth1"}
	}
	uplinks := make([]policy.Uplink, 0, len(uplinkSpecs))
	for _, spec := range uplinkSpecs {
		netName, dev, ok := strings.Cut(spec, ":")
		if !ok || netName == "" || dev == "" {
			return inspection{}, usageError(fmt.Sprintf("invalid --uplink %q (expected network:device)", spec))
		}
		uplinks = append(uplinks, policy.Uplink{Network: netName, Device: dev})
	}
	cfg := policy.RoutedConfig{
		Schema: 1, LANDevices: lanDevs, LAN: lanCIDRs, Uplinks: uplinks,
		Policy: policyPath, ProxyDevice: proxyDev, UnmanagedEgressDevices: unmanaged,
	}
	if err := writeInitFile(output, cfg, force); err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return initDone(jsonMode, "routed", output, []string{"clatch config check --config " + output, "clatch install plan --config " + output})
}

func runInitMacOS(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var output, policyPath, anchor, tunDevice, proxyCfg string
	var lan, tunCIDRs []string
	var force, allowAWDL bool
	fs := newFlagSet("init macos")
	fmtOpts.bind(fs)
	fs.StringVar(&output, "output", policy.DefaultConfigPath, "output path")
	fs.BoolVar(&force, "force", false, "overwrite")
	fs.StringVar(&policyPath, "policy", "/etc/clatch/policy.json", "policy.json path")
	fs.StringVar(&anchor, "anchor", policy.DefaultMacOSAnchor, "PF anchor name")
	fs.StringVar(&tunDevice, "tun-device", "", "pinned utun device")
	addCSVFlag(fs, "tun-cidr", "TUN match CIDR(s)", &tunCIDRs)
	addCSVFlag(fs, "lan", "LAN CIDR(s)", &lan)
	fs.StringVar(&proxyCfg, "proxy-config", "", "Mihomo YAML path")
	fs.BoolVar(&allowAWDL, "allow-awdl", false, "allow AirDrop/AWDL")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--output": true, "--policy": true, "--anchor": true,
		"--tun-device": true, "--tun-cidr": true, "--lan": true, "--proxy-config": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("init macos takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if proxyCfg == "" {
		proxyCfg = detectDefaultMihomoConfig()
	}
	if anchor == "" {
		anchor = policy.DefaultMacOSAnchor
	}
	if !policy.ValidMacOSAnchor(anchor) {
		return inspection{jsonMode: jsonMode}, usageError("invalid macOS PF anchor")
	}
	if tunDevice == "" && len(tunCIDRs) == 0 {
		tunCIDRs = policy.DefaultMacOSTUNMatchCIDRs()
	}
	if len(lan) == 0 {
		lan = policy.DefaultMacOSLAN()
	}
	cfg := policy.MacOSConfig{
		Schema: 1, Platform: "macos", Policy: policyPath, Anchor: anchor,
		TUN:      policy.MacOSTUNConfig{Device: tunDevice, MatchCIDRs: tunCIDRs},
		AllowLAN: policy.BoolPtr(true), LAN: lan, BlockLANDNS: policy.BoolPtr(true),
		AllowDHCP: policy.BoolPtr(true), AllowAWDL: allowAWDL, LogDenied: policy.BoolPtr(true),
		ProxyConfig: proxyCfg,
	}
	if err := writeInitFile(output, cfg, force); err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return initDone(jsonMode, "macos", output, []string{"clatch doctor --config " + output, "clatch install plan --config " + output})
}

func initDone(jsonMode bool, kind, path string, next []string) (inspection, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Wrote %s template to %s\n", kind, path)
	writeNextSteps(&b, next)
	return inspection{
		jsonMode: jsonMode,
		value:    map[string]any{"ok": true, "kind": kind, "output": path, "next_steps": next},
		text:     b.String(),
	}, nil
}
