package main

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"clatch-gateway/internal/policy"
)

func runRoutedWhitelist(args []string) (any, error) {
	return runDirectPolicyWhitelist(args, modeRouted)
}

func runMacOSWhitelist(args []string) (any, error) {
	return runDirectPolicyWhitelist(args, modeMacOS)
}

func runDirectPolicyWhitelist(args []string, mode targetMode) (any, error) {
	parsed, err := parseDirectWhitelistArgs(args)
	if err != nil {
		return nil, err
	}
	req := parsed.req
	if req.Apply {
		if mode == modeRouted && runtime.GOOS != "linux" {
			return nil, unsupportedPlatformFor("whitelist --apply", "Linux")
		}
		if mode == modeMacOS && runtime.GOOS != "darwin" {
			return nil, unsupportedPlatformFor("whitelist --apply", "macOS")
		}
	}
	var mihomoMeta *policy.MihomoExtractResult
	var unresolvedDomains map[string]string
	var geoipCount int
	if req.Action == "import" {
		var combined []string
		if parsed.file != "" {
			entries, err := readWhitelistImportEntries(parsed.file)
			if err != nil {
				return nil, err
			}
			combined = append(combined, entries...)
		}
		if parsed.geoipPath != "" {
			codes := parsed.geoipCodes
			if len(codes) == 0 {
				codes = []string{"CN"}
			}
			geoPrefixes, err := policy.ExtractGeoIPv4(parsed.geoipPath, codes)
			if err != nil {
				return nil, fmt.Errorf("extract GeoIP from %s: %w", parsed.geoipPath, err)
			}
			geoipCount = len(geoPrefixes)
			combined = append(combined, policy.Strings(geoPrefixes)...)
		}
		if parsed.fromMihomo != "" {
			extracted, err := policy.ExtractMihomoNodes(parsed.fromMihomo)
			if err != nil {
				return nil, err
			}
			mihomoMeta = &extracted
			combined = append(combined, extracted.ProxyIPv4s...)
			if parsed.resolveDomains && len(extracted.ProxyDomains) > 0 {
				resolved, unresolved := policy.ResolveDomainsIPv4(context.Background(), extracted.ProxyDomains, parsed.dnsServer)
				combined = append(combined, resolved...)
				if len(unresolved) > 0 {
					unresolvedDomains = unresolved
				}
			}
			if len(combined) == 0 {
				if !parsed.resolveDomains && len(extracted.ProxyDomains) > 0 {
					return nil, fmt.Errorf("found %d proxy domain(s) and 0 literal IPv4s in %s; re-run with --resolve (and optionally --dns 223.5.5.5) to resolve A records",
						len(extracted.ProxyDomains), parsed.fromMihomo)
				}
				return nil, fmt.Errorf("no usable IPv4 proxy endpoints found in %s", parsed.fromMihomo)
			}
		}
		req.Inputs = combined
	}
	var result policy.DirectWhitelistResult
	if mode == modeMacOS {
		result, err = policy.ManageMacOSDirectWhitelist(req, applyMacOSLiveReload)
	} else {
		result, err = policy.ManageDirectWhitelist(req, applyRoutedLiveReload)
	}
	if err != nil {
		return nil, err
	}
	var payload any = result
	if mihomoMeta != nil || geoipCount > 0 {
		payload = map[string]any{
			"whitelist":          result,
			"mihomo":             mihomoMeta,
			"geoip_prefixes":     geoipCount,
			"unresolved_domains": unresolvedDomains,
		}
	}
	res := inspection{value: payload}
	if !parsed.asJSON {
		text := formatRoutedWhitelistResult(result, parsed.showAll)
		var extra strings.Builder
		if geoipCount > 0 {
			codes := parsed.geoipCodes
			if len(codes) == 0 {
				codes = []string{"CN"}
			}
			fmt.Fprintf(&extra, "GeoIP source   %s (%s: %d IPv4 prefixes)\n",
				parsed.geoipPath, strings.Join(codes, ","), geoipCount)
		}
		if mihomoMeta != nil {
			fmt.Fprintf(&extra, "Mihomo source  %s (%d proxies, %d literal IPv4s, %d domains)\n",
				mihomoMeta.ConfigPath, mihomoMeta.ProxyCount, len(mihomoMeta.ProxyIPv4s), len(mihomoMeta.ProxyDomains))
			if !parsed.resolveDomains && len(mihomoMeta.ProxyDomains) > 0 {
				fmt.Fprintf(&extra, "Skipped domains %d (pass --resolve --dns 223.5.5.5 to include real A records)\n", len(mihomoMeta.ProxyDomains))
			}
			if len(unresolvedDomains) > 0 {
				fmt.Fprintf(&extra, "Unresolved     %d domain(s) failed DNS lookup\n", len(unresolvedDomains))
			}
		}
		res.text = extra.String() + text
	}
	return res, nil
}

type parsedDirectWhitelistArgs struct {
	req            policy.DirectWhitelistRequest
	file           string
	fromMihomo     string
	geoipPath      string
	geoipCodes     []string
	resolveDomains bool
	dnsServer      string
	showAll        bool
	asJSON         bool
}

func parseDirectWhitelistArgs(args []string) (parsedDirectWhitelistArgs, error) {
	var out parsedDirectWhitelistArgs
	explicitConfig := false
	var formatStr string
	jsonSet := false
	jsonVal := false
	formatSet := false

	var positionals []string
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
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		name, val, hasEq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		nextValue := func() (string, error) {
			if hasEq {
				return val, nil
			}
			i++
			if i >= len(args) {
				return "", usageError("flag -%s requires a value", name)
			}
			return args[i], nil
		}

		switch name {
		case "config":
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			out.req.ConfigPath = v
			explicitConfig = true
		case "file":
			if out.file != "" {
				return out, usageError("duplicate --file flag")
			}
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			out.file = v
		case "from-mihomo":
			if out.fromMihomo != "" {
				return out, usageError("duplicate --from-mihomo flag")
			}
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			out.fromMihomo = v
		case "geoip":
			if out.geoipPath != "" {
				return out, usageError("duplicate --geoip flag")
			}
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			out.geoipPath = v
		case "geoip-code":
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			for item := range strings.SplitSeq(v, ",") {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					out.geoipCodes = append(out.geoipCodes, trimmed)
				}
			}
		case "dns":
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			out.dnsServer = v
		case "resolve":
			if hasEq {
				b, err := parseBoolFlag(name, val)
				if err != nil {
					return out, err
				}
				out.resolveDomains = b
			} else {
				out.resolveDomains = true
			}
		case "apply":
			if hasEq {
				b, err := parseBoolFlag(name, val)
				if err != nil {
					return out, err
				}
				out.req.Apply = b
			} else {
				out.req.Apply = true
			}
		case "replace":
			if hasEq {
				b, err := parseBoolFlag(name, val)
				if err != nil {
					return out, err
				}
				out.req.Replace = b
			} else {
				out.req.Replace = true
			}
		case "all":
			if hasEq {
				b, err := parseBoolFlag(name, val)
				if err != nil {
					return out, err
				}
				out.showAll = b
			} else {
				out.showAll = true
			}
		case "json":
			jsonSet = true
			if hasEq {
				b, err := parseBoolFlag(name, val)
				if err != nil {
					return out, err
				}
				jsonVal = b
			} else {
				jsonVal = true
			}
		case "format":
			formatSet = true
			v, err := nextValue()
			if err != nil {
				return out, err
			}
			formatStr = v
		default:
			return out, usageError("unknown flag %q", arg)
		}
	}

	out.asJSON = defaultJSONOutput()
	if formatSet {
		switch strings.ToLower(strings.TrimSpace(formatStr)) {
		case "json":
			if jsonSet && !jsonVal {
				return out, usageError("conflicting --json=false and --format=json")
			}
			out.asJSON = true
		case "text":
			if jsonSet && jsonVal {
				return out, usageError("conflicting --json and --format=text")
			}
			out.asJSON = false
		default:
			return out, usageError("invalid --format %q (expected text or json)", formatStr)
		}
	} else if jsonSet {
		out.asJSON = jsonVal
	}

	if len(positionals) == 0 {
		return out, usageError("missing whitelist action (show, add, remove, import)")
	}
	out.req.Action, out.req.Inputs = positionals[0], positionals[1:]
	if out.req.Replace && out.req.Action != "import" {
		return out, usageError("--replace is only valid with `whitelist import`")
	}
	if out.file != "" && out.req.Action != "import" {
		return out, usageError("--file is only valid with `whitelist import`")
	}
	if out.fromMihomo != "" && out.req.Action != "import" {
		return out, usageError("--from-mihomo is only valid with `whitelist import`")
	}
	if out.geoipPath != "" && out.req.Action != "import" {
		return out, usageError("--geoip is only valid with `whitelist import`")
	}
	if len(out.geoipCodes) > 0 && out.geoipPath == "" {
		return out, usageError("--geoip-code requires --geoip")
	}
	if out.resolveDomains && out.fromMihomo == "" {
		return out, usageError("--resolve requires --from-mihomo")
	}
	if out.dnsServer != "" && !out.resolveDomains {
		return out, usageError("--dns requires --resolve")
	}
	if out.showAll && out.req.Action != "show" {
		return out, usageError("--all is only valid with `whitelist show`")
	}

	switch out.req.Action {
	case "show":
		if len(out.req.Inputs) != 0 {
			return out, usageError("`whitelist show` does not accept positional arguments")
		}
	case "add", "remove":
		if len(out.req.Inputs) == 0 {
			return out, usageError("`whitelist %s` requires at least one IP or CIDR", out.req.Action)
		}
	case "import":
		if (out.file == "" && out.fromMihomo == "" && out.geoipPath == "") || len(out.req.Inputs) != 0 {
			return out, usageError("`whitelist import` requires --file, --from-mihomo, and/or --geoip with no positional arguments")
		}
	default:
		return out, usageError("unknown whitelist action %q", out.req.Action)
	}
	if !explicitConfig {
		if target, tErr := resolveGatewayTarget("", false, ""); tErr == nil {
			out.req.ConfigPath = target.Path
		} else {
			out.req.ConfigPath = policy.DefaultConfigPath
		}
	}
	return out, nil
}

func formatRoutedWhitelistResult(r policy.DirectWhitelistResult, showAll bool) string {
	var out strings.Builder
	switch {
	case r.Action == "show":
		fmt.Fprintln(&out, "Direct whitelist")
	case r.Applied:
		fmt.Fprintf(&out, "Whitelist %s applied\n", r.Action)
	case r.Unchanged:
		fmt.Fprintf(&out, "Whitelist %s unchanged (already up to date)\n", r.Action)
	default:
		fmt.Fprintf(&out, "Whitelist %s preview (dry run)\n", r.Action)
	}
	fmt.Fprintf(&out, "Configuration  %s\n", r.Config)
	fmt.Fprintf(&out, "Policy         %s (%d direct networks, %d /32 hosts)\n",
		r.Policy, r.TotalNetworks, len(r.HostEntries))

	if r.Action == "show" {
		if showAll || r.TotalNetworks <= 64 {
			out.WriteString("\nDirect networks:\n")
			for _, cidr := range r.Networks {
				fmt.Fprintf(&out, "  %s\n", cidr)
			}
		} else {
			out.WriteString("\nHost entries (/32):\n")
			if len(r.HostEntries) == 0 {
				out.WriteString("  (none)\n")
			} else {
				for _, host := range r.HostEntries {
					fmt.Fprintf(&out, "  %s\n", host)
				}
			}
			fmt.Fprintf(&out, "\nHint           Showing %d /32 host entries; pass --all to list all %d direct CIDRs.\n",
				len(r.HostEntries), r.TotalNetworks)
		}
		return out.String()
	}

	if len(r.Added) > 0 {
		fmt.Fprintf(&out, "Add            %s\n", strings.Join(r.Added, ", "))
	}
	if len(r.Removed) > 0 {
		fmt.Fprintf(&out, "Remove         %s\n", strings.Join(r.Removed, ", "))
	}
	if len(r.AlreadyCovered) > 0 {
		fmt.Fprintf(&out, "Covered        %s\n", strings.Join(r.AlreadyCovered, ", "))
	}
	if r.Reload != nil {
		if r.Reload.PFApplied {
			fmt.Fprintf(&out, "PF guard       reloaded=%t anchor=%s tun=%s\n",
				r.Reload.PFApplied, r.Reload.Anchor, strings.Join(r.Reload.TUNDevices, ","))
		} else {
			for _, u := range r.Reload.Uplinks {
				if u.Status == "reloaded" {
					fmt.Fprintf(&out, "Uplink         %s (%s) reloaded (link=%d prog=%d)\n", u.Network, u.Device, u.LinkID, u.ProgramID)
				} else {
					fmt.Fprintf(&out, "Uplink         %s (%s) %s\n", u.Network, u.Device, u.Status)
				}
			}
			fmt.Fprintf(&out, "nftables       reloaded=%t\n", r.Reload.NFTApplied)
		}
	}
	if !r.Applied && !r.Unchanged {
		fmt.Fprintln(&out, "Next step      Re-run with --apply to write policy.json and hot-reload active guard.")
	}
	return out.String()
}
