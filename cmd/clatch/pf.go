package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func runPF(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	switch args[0] {
	case "render":
		return runPFRender(args[1:])
	case "launchd":
		return runPFLaunchd(args[1:])
	case "log":
		return runPFLog(args[1:])
	default:
		return nil, errUsage
	}
}

func runPFRender(args []string) (any, error) {
	var options inspectionOptions
	flags := options.flags("pf render")
	tableFile := flags.String("table-file", "", "render <clatch_direct4> referencing an external PF table file instead of inline entries")
	mainWrapper := flags.Bool("main", false, "render the non-invasive main PF wrapper file instead of the guard anchor")
	var tunDevices []string
	flags.Func("tun", "trusted proxy utun device name (repeatable; defaults to auto-detection on macOS)", func(v string) error {
		for item := range strings.SplitSeq(v, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				tunDevices = append(tunDevices, trimmed)
			}
		}
		return nil
	})

	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			if (arg == "--config" || arg == "-config" || arg == "--format" || arg == "-format" ||
				arg == "--table-file" || arg == "-table-file" || arg == "--tun" || arg == "-tun") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	if err := flags.Parse(flagArgs); err != nil {
		return nil, usageError("%v", err)
	}
	if err := options.resolveFormat(flags); err != nil {
		return nil, err
	}
	if len(positional) > 1 {
		return nil, errUsage
	}
	configPath := options.config
	if len(positional) == 1 {
		configPath = positional[0]
	}
	if configPath == "" {
		configPath = policy.DefaultConfigPath
	}

	cfg, err := policy.ReadMacOSConfig(configPath)
	if err != nil {
		return nil, err
	}
	if *mainWrapper {
		rules := firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)
		res := inspection{
			value: map[string]any{
				"config":      configPath,
				"mode":        "macos",
				"anchor":      cfg.Anchor,
				"anchor_file": cfg.AnchorFile,
				"rules":       rules,
			},
		}
		if !options.json {
			res.text = rules
		}
		return res, nil
	}

	if len(tunDevices) == 0 {
		tunDevices = detectMacOSTUNDevices(cfg)
	}
	rules, err := firewall.RenderMacOSPF(cfg, tunDevices, *tableFile)
	if err != nil {
		return nil, err
	}
	res := inspection{
		value: map[string]any{
			"config":          configPath,
			"mode":            "macos",
			"guard_mode":      "pf-single-layer",
			"anchor":          cfg.Anchor,
			"tun_devices":     tunDevices,
			"direct_networks": len(cfg.DirectPrefixes()),
			"rules":           rules,
		},
	}
	if !options.json {
		res.text = rules
	}
	return res, nil
}

func runPFLaunchd(args []string) (any, error) {
	var options inspectionOptions
	flags := options.flags("pf launchd")
	label := flags.String("label", policy.DefaultMacOSAnchor, "LaunchDaemon plist Label")
	binaryPath := flags.String("binary", "/usr/local/bin/clatch", "installed clatch binary path")
	interval := flags.Duration("interval", 3*time.Second, "watch reconciliation interval")
	syncMihomo := flags.Bool("sync-mihomo", false, "also watch proxy_config for new Mihomo nodes")
	dnsServer := flags.String("dns", "223.5.5.5", "IPv4 DNS server used when --sync-mihomo resolves node domains")
	output := flags.String("output", "", "write generated plist to path (e.g. /Library/LaunchDaemons/com.clatch.guard.plist)")
	force := flags.Bool("force", false, "overwrite existing output file")

	flagArgs, positionals := splitPFArgs(args, map[string]bool{
		"config": true, "format": true, "label": true, "binary": true,
		"interval": true, "dns": true, "output": true,
	})
	if err := flags.Parse(flagArgs); err != nil {
		return nil, usageError("%v", err)
	}
	if len(positionals) > 1 {
		return nil, errUsage
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	cfgPath := options.config
	if len(positionals) == 1 {
		cfgPath = positionals[0]
	}
	if cfgPath == "" {
		cfgPath = policy.DefaultConfigPath
	}

	plist := firewall.RenderMacOSLaunchDaemon(*label, *binaryPath, cfgPath, *interval, *syncMihomo, *dnsServer)
	if *output != "" {
		if !*force {
			if _, err := os.Lstat(*output); err == nil {
				return nil, fmt.Errorf("refusing to overwrite existing file %s (pass --force to replace)", *output)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if err := os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
			return nil, err
		}
		if err := system.WriteAtomic(*output, []byte(plist), 0644); err != nil {
			return nil, err
		}
		payload := map[string]any{
			"written": true,
			"path":    *output,
			"label":   *label,
			"next_steps": []string{
				fmt.Sprintf("sudo launchctl bootstrap system %s", *output),
				fmt.Sprintf("sudo launchctl kickstart -k system/%s", *label),
			},
		}
		res := inspection{value: payload}
		if !options.json {
			res.text = fmt.Sprintf("Wrote LaunchDaemon plist to %s\nNext step      sudo launchctl bootstrap system %s\n", *output, *output)
		}
		return res, nil
	}
	res := inspection{
		value: map[string]any{
			"label":       *label,
			"config":      cfgPath,
			"binary":      *binaryPath,
			"interval":    interval.String(),
			"sync_mihomo": *syncMihomo,
			"plist":       plist,
		},
	}
	if !options.json {
		res.text = plist
	}
	return res, nil
}

func splitPFArgs(args []string, valueFlags map[string]bool) (flagArgs, positionals []string) {
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDoubleDash {
			positionals = append(positionals, arg)
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			name, _, hasEq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if !hasEq && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return flagArgs, positionals
}
