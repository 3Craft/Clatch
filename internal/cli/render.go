package cli

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func runNFT(args []string) (inspection, error) {
	if len(args) == 0 || args[0] != "render" {
		return inspection{}, usageError("usage: clatch nft render CONFIG [TUN_IFINDEX] [--json]")
	}
	var fmtOpts formatOptions
	fs := newFlagSet("nft render")
	fmtOpts.bind(fs)
	fArgs, pos := splitMixedFlags(args[1:], map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return inspection{}, usageError("usage: clatch nft render CONFIG [TUN_IFINDEX] [--json]")
	}
	cfg, err := policy.LoadConfig(pos[0])
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var rules string
	switch cfg.Mode {
	case policy.ModeMacOS:
		return inspection{jsonMode: jsonMode}, fmt.Errorf("config %s is a macOS PF config; use `clatch pf render` instead", cfg.Path)
	case policy.ModeRouted:
		if len(pos) > 1 {
			return inspection{}, usageError("routed nft render does not accept TUN_IFINDEX")
		}
		rules, err = firewall.RenderRoutedGuard(*cfg.Routed)
	default:
		var tunIfindex uint32
		if len(pos) == 2 {
			v, parseErr := strconv.ParseUint(pos[1], 10, 32)
			if parseErr != nil {
				return inspection{}, usageError("invalid TUN_IFINDEX")
			}
			tunIfindex = uint32(v)
		}
		approved, aErr := cfg.Single.ReadApproved()
		if aErr != nil {
			return inspection{jsonMode: jsonMode}, aErr
		}
		rules, err = firewall.RenderGuard(*cfg.Single, approved, tunIfindex)
	}
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return inspection{jsonMode: jsonMode, value: map[string]any{"config": cfg.Path, "mode": string(cfg.Mode), "rules": rules}, text: rules}, nil
}

func runPF(args []string, stdout, stderr io.Writer) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch pf render|launchd|log ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "render":
		var fmtOpts formatOptions
		var cfgFlag, tableFile string
		var tuns []string
		var mainPF bool
		fs := newFlagSet("pf render")
		fmtOpts.bind(fs)
		fs.StringVar(&cfgFlag, "config", "", "macOS config path")
		addCSVFlag(fs, "tun", "override utun device(s)", &tuns)
		fs.BoolVar(&mainPF, "main", false, "render main PF wrapper")
		fs.StringVar(&tableFile, "table-file", "", "external table file path")
		fArgs, pos := splitMixedFlags(rest, map[string]bool{"--format": true, "--config": true, "--tun": true, "--table-file": true})
		if err := fs.Parse(fArgs); err != nil {
			return inspection{}, usageError(err.Error())
		}
		jsonMode, err := fmtOpts.resolve()
		if err != nil {
			return inspection{}, err
		}
		if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
			return inspection{}, usageError("pass a single configuration path via argument or --config")
		}
		cfgPath := policy.DefaultConfigPath
		if cfgFlag != "" {
			cfgPath = cfgFlag
		} else if len(pos) == 1 {
			cfgPath = pos[0]
		}
		if policy.DetectConfigMode(cfgPath) != policy.ModeMacOS {
			return inspection{jsonMode: jsonMode}, fmt.Errorf("config %s is not a macOS PF config; use `clatch nft render` for Linux/OpenWrt", cfgPath)
		}
		cfg, err := policy.ReadMacOSConfig(cfgPath)
		if err != nil {
			return inspection{jsonMode: jsonMode}, err
		}
		var out string
		if mainPF {
			out = firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)
		} else {
			if len(tuns) == 0 {
				tuns = detectMacOSTUNDevices(cfg)
			}
			out, err = firewall.RenderMacOSPF(cfg, tuns, tableFile)
			if err != nil {
				return inspection{jsonMode: jsonMode}, err
			}
		}
		return inspection{jsonMode: jsonMode, value: map[string]any{"config": cfgPath, "anchor": cfg.Anchor, "rules": out}, text: out}, nil

	case "launchd":
		var fmtOpts formatOptions
		var cfgFlag, label, output, dnsServer string
		var interval int
		var force, syncMihomo bool
		fs := newFlagSet("pf launchd")
		fmtOpts.bind(fs)
		fs.StringVar(&cfgFlag, "config", "", "macOS config path")
		fs.StringVar(&label, "label", identity.Watch, "LaunchDaemon label")
		fs.StringVar(&output, "output", "", "write plist to file")
		fs.BoolVar(&force, "force", false, "overwrite output file")
		fs.BoolVar(&syncMihomo, "sync-mihomo", false, "pass --sync-mihomo")
		fs.IntVar(&interval, "interval", 3, "watch interval seconds")
		fs.StringVar(&dnsServer, "dns", "", "DNS server")
		fArgs, pos := splitMixedFlags(rest, map[string]bool{
			"--format": true, "--config": true, "--label": true, "--output": true, "--interval": true, "--dns": true,
		})
		if err := fs.Parse(fArgs); err != nil {
			return inspection{}, usageError(err.Error())
		}
		jsonMode, err := fmtOpts.resolve()
		if err != nil {
			return inspection{}, err
		}
		if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
			return inspection{}, usageError("pass a single configuration path via argument or --config")
		}
		cfgPath := policy.DefaultConfigPath
		if cfgFlag != "" {
			cfgPath = cfgFlag
		} else if len(pos) == 1 {
			cfgPath = pos[0]
		}
		if label == "" {
			label = identity.Watch
		}
		plist := firewall.RenderMacOSLaunchDaemon(label, "/usr/local/bin/clatch", cfgPath, time.Duration(interval)*time.Second, syncMihomo, dnsServer)
		if output != "" {
			if !force {
				if _, err := os.Stat(output); err == nil {
					return inspection{jsonMode: jsonMode}, fmt.Errorf("file already exists: %s (use --force)", output)
				}
			}
			if err := system.WriteAtomic(output, []byte(plist), 0644); err != nil {
				return inspection{jsonMode: jsonMode}, err
			}
		}
		return inspection{jsonMode: jsonMode, value: map[string]any{"label": label, "output": output, "plist": plist}, text: plist}, nil

	case "log":
		return runPFLog(rest, stdout, stderr)
	default:
		return inspection{}, usageError(fmt.Sprintf("unknown pf subcommand %q", sub))
	}
}

func (c Command) runHealth(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag, dnsFlag, directURL, proxyURL string
	var expectedExits []string
	var conntrack bool
	fs := newFlagSet("health")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&dnsFlag, "dns", "", "DNS server")
	fs.StringVar(&directURL, "direct-url", "", "direct probe URL")
	fs.StringVar(&proxyURL, "proxy-url", "", "proxy probe URL")
	addCSVFlag(fs, "expected-exit", "expected exit IP(s)", &expectedExits)
	fs.BoolVar(&conntrack, "conntrack", false, "verify Linux conntrack")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--config": true, "--dns": true, "--direct-url": true, "--proxy-url": true, "--expected-exit": true,
	})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
		return inspection{}, usageError("pass a single configuration path via argument or --config")
	}
	explicit := cfgFlag != "" || len(pos) == 1
	cfgPath := policy.DefaultConfigPath
	if cfgFlag != "" {
		cfgPath = cfgFlag
	} else if len(pos) == 1 {
		cfgPath = pos[0]
	}

	resolved, mode, exists := policy.ResolveConfigPath(cfgPath, explicit)
	if !exists {
		if !explicit {
			mode = engine.DefaultHostMode()
		}
		if _, dErr := c.Engine.Driver("health", mode); dErr != nil {
			return inspection{jsonMode: jsonMode}, dErr
		}
		return failedHealthInspection(jsonMode, resolved, netip.AddrPort{}, nil, fmt.Errorf("config file not found: %s", resolved))
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return failedHealthInspection(jsonMode, resolved, netip.AddrPort{}, nil, err)
	}
	if _, dErr := c.Engine.Driver("health", cfg.Mode); dErr != nil {
		return inspection{jsonMode: jsonMode}, dErr
	}

	req := health.Request{
		ConfigPath: resolved, DirectURL: directURL, ProxyURL: proxyURL,
		Marks: conntrack, UseSystemDNS: cfg.Mode == policy.ModeMacOS,
	}
	for _, raw := range expectedExits {
		a, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			return inspection{}, usageError(fmt.Sprintf("invalid --expected-exit IP %q", raw))
		}
		req.Exits = append(req.Exits, a)
	}
	dnsStr := dnsFlag
	defaults, dErr := health.ReadDefaults(resolved)
	if dErr != nil {
		return failedHealthInspection(jsonMode, resolved, netip.AddrPort{}, req.Exits, dErr)
	}
	if dnsStr == "" {
		dnsStr = defaults.DNS
	}
	if req.DirectURL == "" {
		req.DirectURL = defaults.DirectURL
	}
	if req.ProxyURL == "" {
		req.ProxyURL = defaults.ProxyURL
	}
	if len(req.Exits) == 0 {
		req.Exits = defaults.ExpectedExits
	}
	if !req.Marks && defaults.Conntrack && cfg.Mode != policy.ModeMacOS {
		req.Marks = true
	}
	req.EmptyAAAA = defaults.EmptyAAAA
	req.DNSProbes = defaults.DNSProbes
	if dnsStr == "" && !req.UseSystemDNS && cfg.Mode == policy.ModeSingleArm && cfg.Single != nil {
		if local := health.LocalResolver(*cfg.Single); local.IsValid() {
			dnsStr = local.String()
		}
	}
	if !req.UseSystemDNS {
		if dnsStr == "" {
			return failedHealthInspection(jsonMode, resolved, netip.AddrPort{}, req.Exits,
				fmt.Errorf("no DNS endpoint configured (pass --dns or configure health.json)"))
		}
		resolver, rErr := health.ParseResolver(dnsStr)
		if rErr != nil {
			return inspection{}, usageError(rErr.Error())
		}
		req.Resolver = resolver
	}

	rep, err := runPlatformHealth(context.Background(), cfg, req)
	var b strings.Builder
	if err == nil && rep.Passed {
		b.WriteString("Clatch health: PASSED\n")
	} else {
		b.WriteString("Clatch health: FAILED\n")
	}
	for _, d := range rep.DNS {
		fmt.Fprintf(&b, "  DNS %-20s %-4s %-4s %s %s\n", d.Domain, d.TypeName, d.Transport, d.State, d.Error)
	}
	for _, h := range rep.HTTP {
		fmt.Fprintf(&b, "  HTTP %-7s %-20s status=%d %s %s\n", h.Role, h.Domain, h.Status, h.State, h.Error)
	}
	if err != nil {
		return inspection{jsonMode: jsonMode, value: rep, text: b.String(), exitCode: 1}, err
	}
	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}, nil
}

func failedHealthInspection(jsonMode bool, configPath string, resolver netip.AddrPort, exits []netip.Addr, err error) (inspection, error) {
	rep := health.Report{
		Time:          time.Now().UTC(),
		ConfigPath:    configPath,
		Resolver:      resolver,
		ExpectedExits: exits,
		Error:         err.Error(),
	}
	var b strings.Builder
	b.WriteString("Clatch health: FAILED\n")
	if configPath != "" {
		fmt.Fprintf(&b, "  Configuration  %s\n", configPath)
	}
	fmt.Fprintf(&b, "  Error          %s\n", err.Error())
	return inspection{jsonMode: jsonMode, value: rep, text: b.String(), exitCode: 1}, err
}
