package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"clatch-gateway/internal/policy"
)

const maxWhitelistImportBytes = 1 << 20 // 1 MiB

type policyImportMeta struct {
	Mihomo         *policy.MihomoExtractResult `json:"mihomo,omitempty"`
	ResolvedIPv4s  []string                    `json:"resolved_ipv4s,omitempty"`
	Unresolved     map[string]string           `json:"unresolved_domains,omitempty"`
	GeoIPPrefixes  int                         `json:"geoip_prefixes,omitempty"`
	GeoIPCodes     []string                    `json:"geoip_codes,omitempty"`
}

func readCIDRFile(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxWhitelistImportBytes {
		return nil, fmt.Errorf("import file %s exceeds %d byte limit", path, maxWhitelistImportBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("parse JSON array %s: %w", path, err)
		}
		return list, nil
	}
	var out []string
	for line := range strings.SplitSeq(trimmed, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		for tok := range strings.SplitSeq(line, ",") {
			if s := strings.TrimSpace(tok); s != "" {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// resolvePolicyInputs aggregates CIDRs from positional/CLI entries, --file, --from-mihomo (+ --resolve), and --geoip.
func resolvePolicyInputs(ctx context.Context, direct []string, filePath, mihomoPath, geoipPath string, geoipCodes []string, resolve bool, dnsServer string) ([]string, policyImportMeta, error) {
	var inputs []string
	inputs = append(inputs, direct...)
	var meta policyImportMeta
	if filePath != "" {
		fromFile, err := readCIDRFile(filePath)
		if err != nil {
			return nil, meta, err
		}
		inputs = append(inputs, fromFile...)
	}
	if mihomoPath != "" {
		ext, err := policy.ExtractMihomoNodes(mihomoPath)
		if err != nil {
			return nil, meta, err
		}
		meta.Mihomo = &ext
		inputs = append(inputs, ext.ProxyIPv4s...)
		if resolve && len(ext.ProxyDomains) > 0 {
			dns := dnsServer
			if dns == "" && len(ext.Nameservers) > 0 {
				dns = ext.Nameservers[0]
			}
			resolved, unresolved := policy.ResolveDomainsIPv4(ctx, ext.ProxyDomains, dns)
			meta.ResolvedIPv4s = resolved
			meta.Unresolved = unresolved
			inputs = append(inputs, resolved...)
		}
	}
	if geoipPath != "" {
		codes := geoipCodes
		if len(codes) == 0 {
			codes = []string{"CN"}
		}
		prefixes, err := policy.ExtractGeoIPv4(geoipPath, codes)
		if err != nil {
			return nil, meta, err
		}
		meta.GeoIPPrefixes = len(prefixes)
		meta.GeoIPCodes = codes
		inputs = append(inputs, policy.Strings(prefixes)...)
	}
	return inputs, meta, nil
}

type whitelistCLIOpts struct {
	formatOptions
	config     string
	explicit   bool
	action     string
	inputs     []string
	apply      bool
	replace    bool
	all        bool
	file       string
	fromMihomo string
	resolve    bool
	dns        string
	dnsServer  string
	geoip      string
	geoipCodes []string
	backups    string
	confdir    string
	service    string
}

func parseUnifiedWhitelistArgs(args []string) (whitelistCLIOpts, error) {
	var o whitelistCLIOpts
	o.config = policy.DefaultConfigPath
	var cfgFlag, owrtFlag string
	fs := newFlagSet("whitelist")
	o.formatOptions.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for --config")
	fs.BoolVar(&o.apply, "apply", false, "apply changes")
	fs.BoolVar(&o.replace, "replace", false, "replace existing entries")
	fs.BoolVar(&o.all, "all", false, "show all networks")
	fs.StringVar(&o.file, "file", "", "import CIDR file")
	fs.StringVar(&o.fromMihomo, "from-mihomo", "", "import Mihomo YAML")
	fs.BoolVar(&o.resolve, "resolve", false, "resolve proxy domains")
	fs.StringVar(&o.dns, "dns", "", "DNS server")
	fs.StringVar(&o.dnsServer, "dns-server", "", "native DNS server")
	fs.StringVar(&o.geoip, "geoip", "", "geoip.dat path")
	addCSVFlag(fs, "geoip-code", "GeoIP country code(s)", &o.geoipCodes)
	fs.StringVar(&o.backups, "backups", "", "native backups dir")
	fs.StringVar(&o.confdir, "confdir", "", "v2rayA confdir")
	fs.StringVar(&o.service, "service", "", "v2rayA service")

	valued := map[string]bool{
		"--format": true, "--config": true, "--openwrt": true, "--file": true,
		"--from-mihomo": true, "--dns": true, "--dns-server": true, "--geoip": true,
		"--geoip-code": true, "--backups": true, "--confdir": true, "--service": true,
	}
	fArgs, pos := splitMixedFlags(args, valued)
	if err := fs.Parse(fArgs); err != nil {
		return o, usageError(err.Error())
	}
	jsonMode, err := o.formatOptions.resolve()
	if err != nil {
		return o, err
	}
	o.json = jsonMode
	if cfgFlag != "" && owrtFlag != "" {
		return o, usageError("pass either --config or --openwrt, not both")
	}
	if cfgFlag != "" {
		o.config, o.explicit = cfgFlag, true
	} else if owrtFlag != "" {
		o.config, o.explicit = owrtFlag, true
	}
	if len(pos) == 0 {
		o.action = "show"
	} else {
		o.action = pos[0]
		o.inputs = pos[1:]
	}
	if o.dnsServer == "" && o.dns != "" {
		o.dnsServer = o.dns
	}
	return o, nil
}

func runWhitelist(args []string) (inspection, error) {
	o, err := parseUnifiedWhitelistArgs(args)
	if err != nil {
		return inspection{jsonMode: wantJSON(args)}, err
	}
	resolved, mode, exists := policy.ResolveConfigPath(o.config, o.explicit)
	o.config = resolved

	// Native v2rayA on Linux uses SQLite-backed whitelist workflow.
	if mode == policy.ModeSingleArm && exists {
		if cfg, loadErr := policy.LoadConfig(resolved); loadErr == nil && cfg.Single != nil && cfg.Single.IsNative() {
			return runNativeWhitelist(o)
		}
	}
	if mode == policy.ModeSingleArm && !exists {
		return runNativeWhitelist(o)
	}

	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return inspection{jsonMode: o.json}, err
	}
	// If --apply is requested, verify the host supports live reload for this topology before mutating disk!
	var reloadFn policy.LiveReloadFunc
	if o.apply {
		if _, err := defaultEngine().Driver("whitelist --apply", cfg.Mode); err != nil {
			return inspection{jsonMode: o.json}, err
		}
		reloadFn = func(path string) (policy.ReloadResult, error) {
			return defaultEngine().Reload(context.Background(), path, true)
		}
	}

	var inputs []string
	var meta policyImportMeta
	if o.action != "show" {
		inputs, meta, err = resolvePolicyInputs(context.Background(), o.inputs, o.file, o.fromMihomo, o.geoip, o.geoipCodes, o.resolve, o.dns)
		if err != nil {
			return inspection{jsonMode: o.json}, err
		}
	}

	res, err := policy.ManageLoadedWhitelist(cfg, policy.DirectWhitelistRequest{
		ConfigPath: cfg.Path, Action: o.action, Inputs: inputs, Replace: o.replace, Apply: o.apply,
	}, reloadFn)
	if err != nil {
		return inspection{jsonMode: o.json}, err
	}

	var b strings.Builder
	modeLabel := "applied"
	if !res.Applied {
		modeLabel = "preview (dry run)"
	}
	if o.action == "show" {
		fmt.Fprintf(&b, "Direct whitelist (%s, %d total networks, %d /32 hosts)\n", cfg.Mode, res.TotalNetworks, len(res.HostEntries))
		list := res.HostEntries
		if o.all {
			list = res.Networks
		}
		for _, item := range list {
			fmt.Fprintf(&b, "  %s\n", item)
		}
	} else {
		fmt.Fprintf(&b, "Whitelist %s %s (%d total networks)\n", res.Action, modeLabel, res.TotalNetworks)
		for _, a := range res.Added {
			fmt.Fprintf(&b, "  + %s\n", a)
		}
		for _, r := range res.Removed {
			fmt.Fprintf(&b, "  - %s\n", r)
		}
		for _, c := range res.AlreadyCovered {
			fmt.Fprintf(&b, "  = %s\n", c)
		}
		if !res.Applied && !res.Unchanged {
			b.WriteString("Re-run with --apply to persist and live-reload.\n")
		}
	}

	var jsonVal any = res
	if meta.Mihomo != nil || meta.GeoIPPrefixes > 0 {
		jsonVal = map[string]any{
			"whitelist": res, "mihomo": meta.Mihomo, "resolved_ipv4s": meta.ResolvedIPv4s,
			"unresolved_domains": meta.Unresolved, "geoip_prefixes": meta.GeoIPPrefixes,
		}
	}
	return inspection{jsonMode: o.json, value: jsonVal, text: b.String()}, nil
}
