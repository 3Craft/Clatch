package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

const maxWhitelistImportBytes = 1 << 20 // 1 MiB

type policyImportMeta struct {
	Mihomo        *policy.MihomoExtractResult `json:"mihomo,omitempty"`
	ProxyExtract  *proxy.NodeExtractResult    `json:"proxy_extract,omitempty"`
	ResolvedIPv4s []string                    `json:"resolved_ipv4s,omitempty"`
	Unresolved    map[string]string           `json:"unresolved_domains,omitempty"`
	GeoIPPrefixes int                         `json:"geoip_prefixes,omitempty"`
	GeoIPCodes    []string                    `json:"geoip_codes,omitempty"`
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

// resolvePolicyInputs aggregates CIDRs from positional/CLI entries, --file, --from-mihomo,
// --from-proxy (+ --proxy-kind, --resolve), and --geoip.
func resolvePolicyInputs(ctx context.Context, direct []string, filePath, mihomoPath, proxyPath, proxyKind, geoipPath string, geoipCodes []string, resolve bool, dnsServer string) ([]string, policyImportMeta, error) {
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
	resolveDomains := func(domains, fallbackNS []string) {
		if !resolve || len(domains) == 0 {
			return
		}
		dns := dnsServer
		if dns == "" && len(fallbackNS) > 0 {
			dns = fallbackNS[0]
		}
		resolved, unresolved := policy.ResolveDomainsIPv4(ctx, domains, dns)
		meta.ResolvedIPv4s = append(meta.ResolvedIPv4s, resolved...)
		if len(unresolved) > 0 {
			if meta.Unresolved == nil {
				meta.Unresolved = make(map[string]string, len(unresolved))
			}
			for k, v := range unresolved {
				meta.Unresolved[k] = v
			}
		}
		inputs = append(inputs, resolved...)
	}
	if mihomoPath != "" {
		ext, err := policy.ExtractMihomoNodes(mihomoPath)
		if err != nil {
			return nil, meta, err
		}
		meta.Mihomo = &ext
		inputs = append(inputs, ext.ProxyIPv4s...)
		resolveDomains(ext.ProxyDomains, ext.Nameservers)
	}
	if proxyPath != "" {
		ext, err := proxy.ExtractNodes(proxyKind, proxyPath)
		if err != nil {
			return nil, meta, err
		}
		meta.ProxyExtract = &ext
		inputs = append(inputs, ext.ProxyIPv4s...)
		resolveDomains(ext.ProxyDomains, ext.Nameservers)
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
	config          string
	explicit        bool
	action          string
	inputs          []string
	apply           bool
	replace         bool
	all             bool
	file            string
	fromMihomo      string
	fromProxy       string
	proxyKind       string
	resolve         bool
	dns             string
	geoip           string
	geoipCodes      []string
	source          string
	url             string
	sha256          string
	expectStateHash string
	sha256URL       string
	proxy           string
	saveGeoIP       string
	minPrefixes     int
	minPrefixBits   int
	maxChurnPercent int
	force           bool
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
	fs.StringVar(&o.fromProxy, "from-proxy", "", "import proxy nodes from xray/v2ray/mihomo/sing-box config")
	fs.StringVar(&o.proxyKind, "proxy-kind", "auto", "proxy config kind (auto, xray-core, v2ray-core, mihomo, sing-box)")
	fs.BoolVar(&o.resolve, "resolve", false, "resolve proxy domains")
	fs.StringVar(&o.dns, "dns", "", "DNS server")
	fs.StringVar(&o.geoip, "geoip", "", "geoip.dat path")
	addCSVFlag(fs, "geoip-code", "GeoIP country code(s)", &o.geoipCodes)
	fs.StringVar(&o.source, "source", "", "GeoIP HTTPS preset (v2fly, loyalsoldier)")
	fs.StringVar(&o.url, "url", "", "GeoIP HTTPS download URL")
	fs.StringVar(&o.sha256, "sha256", "", "expected SHA-256 hex digest for geoip.dat")
	fs.Func("expect-geoip-state", "require the previous GeoIP snapshot SHA-256 or absent", func(value string) error {
		if value == policy.AbsentGeoIPState {
			o.expectStateHash = value
			return nil
		}
		if _, err := hex.DecodeString(value); len(value) != 64 || err != nil {
			return fmt.Errorf("expected 64 hexadecimal digits")
		}
		o.expectStateHash = strings.ToLower(value)
		return nil
	})
	fs.StringVar(&o.sha256URL, "sha256-url", "", "HTTPS URL to .sha256sum file")
	fs.StringVar(&o.proxy, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL for GeoIP download")
	fs.StringVar(&o.saveGeoIP, "save-geoip", "", "save verified downloaded geoip.dat to path")
	fs.IntVar(&o.minPrefixes, "min-prefixes", 0, "minimum required extracted GeoIP prefixes")
	fs.IntVar(&o.minPrefixBits, "min-prefix-bits", 0, "minimum allowed IPv4 prefix mask length (default 7)")
	fs.IntVar(&o.maxChurnPercent, "max-churn", 0, "maximum allowed GeoIP churn percentage (default 35; -1 disables)")
	fs.BoolVar(&o.force, "force", false, "override churn guardrail after reviewing diff")

	valued := map[string]bool{
		"--format": true, "--config": true, "--openwrt": true, "--file": true,
		"--from-mihomo": true, "--from-proxy": true, "--proxy-kind": true,
		"--dns": true, "--geoip": true, "--geoip-code": true,
		"--source": true, "--url": true, "--sha256": true, "--sha256-url": true,
		"--expect-geoip-state": true,
		"--proxy":              true, "--save-geoip": true, "--min-prefixes": true,
		"--min-prefix-bits": true, "--max-churn": true,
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
	if o.expectStateHash != "" && o.action != "refresh" {
		return o, usageError("--expect-geoip-state requires whitelist refresh")
	}
	return o, nil
}

func (c Command) runWhitelist(args []string) (inspection, error) {
	o, err := parseUnifiedWhitelistArgs(args)
	if err != nil {
		return inspection{jsonMode: wantJSON(args)}, err
	}
	resolved, _, _ := policy.ResolveConfigPath(o.config, o.explicit)
	o.config = resolved

	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return inspection{jsonMode: o.json}, err
	}
	// If --apply is requested, verify the host supports live reload for this topology before mutating disk!
	var reloadFn policy.LiveReloadFunc
	if o.apply {
		if _, err := c.Engine.Driver("whitelist --apply", cfg.Mode); err != nil {
			return inspection{jsonMode: o.json}, err
		}
		reloadFn = func(path string) (policy.ReloadResult, error) {
			return c.Engine.Reload(context.Background(), path, true)
		}
	}

	if o.action == "follow" || o.action == "unfollow" {
		if cfg.Mode != policy.ModeMacOS || len(o.inputs) != 1 || !policy.ValidNodeDomain(o.inputs[0]) || o.replace || o.file != "" || o.fromProxy != "" || o.fromMihomo != "" || o.resolve || o.dns != "" || o.geoip != "" {
			return inspection{jsonMode: o.json}, usageError("macOS node sync requires one lowercase domain")
		}
		host := o.inputs[0]
		answers := policy.NodeBindings{}
		if o.action == "follow" {
			answers[host] = policy.ResolveNode(context.Background(), host, net.DefaultResolver.LookupNetIP)
		}
		res, err := policy.ChangeNodes(cfg, o.action, host, answers, o.apply, reloadFn)
		if err != nil {
			return inspection{jsonMode: o.json}, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s (applied=%t, unchanged=%t)\n", o.action, host, res.Applied, res.Unchanged)
		writeRevocationImpact(&b, res.Impact)
		return inspection{jsonMode: o.json, value: res, text: b.String()}, nil
	}
	if o.action == "refresh" {
		if len(o.inputs) > 0 {
			return inspection{jsonMode: o.json}, usageError("whitelist refresh takes no positional CIDR arguments (use --geoip, --source, or --url)")
		}
		res, err := policy.RefreshLoadedGeoIP(context.Background(), cfg, policy.GeoIPRefreshRequest{
			ConfigPath:      cfg.Path,
			GeoIPPath:       o.geoip,
			SourcePreset:    o.source,
			URL:             o.url,
			SHA256:          o.sha256,
			ExpectStateHash: o.expectStateHash,
			SHA256URL:       o.sha256URL,
			ProxyURL:        o.proxy,
			SaveGeoIP:       o.saveGeoIP,
			Codes:           o.geoipCodes,
			MinPrefixes:     o.minPrefixes,
			MinPrefixBits:   o.minPrefixBits,
			MaxChurnPercent: o.maxChurnPercent,
			Force:           o.force,
			Apply:           o.apply,
		}, reloadFn)
		if err != nil {
			return inspection{jsonMode: o.json, value: res}, err
		}
		var b strings.Builder
		modeLabel := "preview (dry run)"
		if res.Applied {
			modeLabel = "applied"
		} else if res.Unchanged {
			modeLabel = "unchanged"
		}
		fmt.Fprintf(&b, "Whitelist GeoIP refresh %s (%s, codes=%s)\n", modeLabel, cfg.Mode, strings.Join(res.Codes, ","))
		fmt.Fprintf(&b, "  Source:     %s\n", res.Source)
		fmt.Fprintf(&b, "  SHA-256:    %s (verified=%t)\n", res.GeoIPSHA256, res.SHA256Verified)
		fmt.Fprintf(&b, "  GeoIP sets: %d -> %d (+%d / -%d, churn=%.1f%%)\n",
			res.PreviousGeoIP, res.NewGeoIP, res.GeoIPAdded, res.GeoIPRemoved, res.Guardrails.ChurnPercent)
		fmt.Fprintf(&b, "  Preserved:  %d custom/node/LAN network(s)\n", res.PreservedCustom)
		fmt.Fprintf(&b, "  Total:      %d direct network(s) (+%d / -%d policy diff)\n",
			res.TotalNetworks, len(res.PolicyAdded), len(res.PolicyRemoved))
		for _, w := range res.Guardrails.Warnings {
			fmt.Fprintf(&b, "  Warning:    %s\n", w)
		}
		if res.SavedGeoIPPath != "" {
			fmt.Fprintf(&b, "  Saved file: %s\n", res.SavedGeoIPPath)
		}
		if !res.Applied && !res.Unchanged {
			b.WriteString("Re-run with --apply to persist and live-reload.\n")
		}
		return inspection{jsonMode: o.json, value: res, text: b.String()}, nil
	}

	var inputs []string
	var meta policyImportMeta
	if o.action != "show" {
		inputs, meta, err = resolvePolicyInputs(context.Background(), o.inputs, o.file, o.fromMihomo, o.fromProxy, o.proxyKind, o.geoip, o.geoipCodes, o.resolve, o.dns)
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
		writeRevocationImpact(&b, res.Impact)
		if !res.Applied && !res.Unchanged {
			b.WriteString("Re-run with --apply to persist and live-reload.\n")
		}
	}

	for name, ips := range res.FollowedNodes {
		fmt.Fprintf(&b, "  %s → %s\n", name, strings.Join(ips, ", "))
	}
	var jsonVal any = res
	if meta.Mihomo != nil || meta.ProxyExtract != nil || meta.GeoIPPrefixes > 0 {
		jsonVal = map[string]any{
			"whitelist": res, "mihomo": meta.Mihomo, "proxy_extract": meta.ProxyExtract,
			"resolved_ipv4s": meta.ResolvedIPv4s, "unresolved_domains": meta.Unresolved,
			"geoip_prefixes": meta.GeoIPPrefixes,
		}
	}
	return inspection{jsonMode: o.json, value: jsonVal, text: b.String()}, nil
}

func writeRevocationImpact(b *strings.Builder, impact *policy.RevocationImpact) {
	if impact == nil {
		return
	}
	fmt.Fprintf(b, "Direct list preview (snapshot only, live rules not checked)\n  IPv4 addresses: %d removed, %d still covered\n", impact.Revoked, impact.Retained)
	for _, e := range impact.Entries {
		fmt.Fprintf(b, "  %s: %d removed, %d retained\n", e.Prefix, e.Revoked, e.Retained)
		for _, src := range e.CoveredBy {
			fmt.Fprintf(b, "    %s %s", src.Source, src.Prefix)
			if src.Domain != "" {
				fmt.Fprintf(b, " (%s)", src.Domain)
			}
			b.WriteByte('\n')
		}
	}
}
