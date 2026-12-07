package main

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
)

type flagSpec struct {
	Name        string   `json:"name"`
	Type        string   `json:"type,omitempty"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description"`
	Values      []string `json:"values,omitempty"`
	IsPath      bool     `json:"is_path,omitempty"`
}

type commandSpec struct {
	Name         string     `json:"name"`
	Usage        string     `json:"usage"`
	Summary      string     `json:"summary"`
	Category     string     `json:"category"`
	Mutating     bool       `json:"mutating"`
	RequiresRoot bool       `json:"requires_root"`
	LinuxOnly    bool       `json:"linux_only"`
	Platforms    []string   `json:"platforms"`
	Subcommands  []string   `json:"subcommands,omitempty"`
	Flags        []flagSpec `json:"flags,omitempty"`
}

type helpManifest struct {
	Tool             string        `json:"tool"`
	CLISchemaVersion int           `json:"cli_schema_version"`
	Version          string        `json:"version"`
	DefaultConfig    string        `json:"default_config"`
	ExitCodes        map[string]string `json:"exit_codes"`
	Commands         []commandSpec `json:"commands"`
}

var (
	allPlatforms  = []string{"linux", "darwin", "offline"}
	hostPlatforms = []string{"linux", "darwin"}
	linuxOnlyPlat = []string{"linux"}
	macosOnlyPlat = []string{"darwin"}

	fmtFlags = []flagSpec{
		{Name: "--json", Type: "bool", Description: "Emit structured JSON output"},
		{Name: "--format", Type: "string", Default: "text", Description: "Output format (text or json)", Values: []string{"text", "json"}},
	}
	cfgFlagSpec = flagSpec{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Path to config.json", IsPath: true}
)

func withFlags(base []flagSpec, extra ...flagSpec) []flagSpec {
	out := make([]flagSpec, 0, len(base)+len(extra))
	out = append(out, base...)
	return append(out, extra...)
}

var commandCatalog = []commandSpec{
	{Name: "status", Usage: "clatch status [CONFIG] [--config CONFIG] [--strict] [--json]", Summary: "Show local guard, policy, and service status", Category: "Inspect", Platforms: hostPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec, flagSpec{Name: "--strict", Type: "bool", Description: "Exit 1 unless status is healthy"})},
	{Name: "doctor", Usage: "clatch doctor [--config CONFIG] [--profile PROFILE] [--openwrt CONFIG] [--json]", Summary: "Run non-destructive host and config readiness checks", Category: "Inspect", Platforms: allPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--profile", Type: "path", Description: "Install profile JSON to validate", IsPath: true},
			flagSpec{Name: "--openwrt", Type: "path", Description: "Legacy alias for routed config", IsPath: true})},
	{Name: "explain", Usage: "clatch explain IP [--config CONFIG] [--live] [--json]", Summary: "Explain why an IP is allowed direct egress or blocked", Category: "Inspect", Platforms: allPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--openwrt", Type: "path", Description: "Legacy alias for routed config", IsPath: true},
			flagSpec{Name: "--live", Type: "bool", Description: "Cross-check live kernel TCX or macOS PF state"})},
	{Name: "stats", Usage: "clatch stats [CONFIG] [--config CONFIG] [--json]", Summary: "Show allow/deny packet counters across TCX or PF", Category: "Inspect", Platforms: hostPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec, flagSpec{Name: "--openwrt", Type: "path", Description: "Legacy alias for routed config", IsPath: true})},
	{Name: "health", Usage: "clatch health [CONFIG] [--config CONFIG] [--dns ADDR] [--conntrack] [--json]", Summary: "Run DNS and direct/proxied HTTPS health probes", Category: "Inspect", Platforms: hostPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--dns", Type: "string", Description: "DNS server IP[:PORT]"},
			flagSpec{Name: "--direct-url", Type: "string", Description: "Direct HTTPS probe URL"},
			flagSpec{Name: "--proxy-url", Type: "string", Description: "Proxied HTTPS probe URL"},
			flagSpec{Name: "--expected-exit", Type: "string", Description: "Expected proxy exit IP"},
			flagSpec{Name: "--conntrack", Type: "bool", Description: "Verify Linux conntrack flows"})},
	{Name: "config", Usage: "clatch config check [CONFIG] [--config CONFIG] [--json]", Summary: "Validate configuration and policy files", Category: "Inspect", Platforms: allPlatforms, Subcommands: []string{"check"}, Flags: withFlags(fmtFlags, cfgFlagSpec)},
	{Name: "config check", Usage: "clatch config check [CONFIG] [--config CONFIG] [--json]", Summary: "Validate configuration and approved policy capacity", Category: "Inspect", Platforms: allPlatforms, Flags: withFlags(fmtFlags, cfgFlagSpec)},
	{Name: "guard", Usage: "clatch guard verify|ensure|prepare [CONFIG] [--config CONFIG] [--json]", Summary: "Verify or enforce live egress guard", Category: "Operate", Platforms: hostPlatforms, Subcommands: []string{"verify", "ensure", "prepare"}, Flags: withFlags(fmtFlags, cfgFlagSpec)},
	{Name: "guard verify", Usage: "clatch guard verify [CONFIG] [--config CONFIG] [--json]", Summary: "Verify live nftables+TCX or macOS PF enforcement", Category: "Operate", Platforms: hostPlatforms, Flags: withFlags(fmtFlags, cfgFlagSpec)},
	{Name: "whitelist", Usage: "clatch whitelist show|add|remove|import|refresh|restore|recover [CIDR...] [--apply] [--json]", Summary: "Inspect or update direct egress whitelist across all platforms", Category: "Operate", Mutating: true, Platforms: hostPlatforms,
		Subcommands: []string{"show", "add", "remove", "import", "refresh", "restore", "recover"},
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--apply", Type: "bool", Description: "Persist changes and live-reload guard"},
			flagSpec{Name: "--replace", Type: "bool", Description: "Replace existing entries on import"},
			flagSpec{Name: "--all", Type: "bool", Description: "Display all direct CIDRs"},
			flagSpec{Name: "--file", Type: "path", Description: "Read CIDRs from file", IsPath: true},
			flagSpec{Name: "--from-mihomo", Type: "path", Description: "Import proxy nodes from Mihomo YAML", IsPath: true},
			flagSpec{Name: "--resolve", Type: "bool", Description: "Resolve proxy domains to IPv4 /32"},
			flagSpec{Name: "--dns", Type: "string", Description: "DNS server for domain resolution or checks"},
			flagSpec{Name: "--dns-server", Type: "string", Description: "Native v2rayA DNS verification endpoint"},
			flagSpec{Name: "--geoip", Type: "path", Description: "Path to geoip.dat", IsPath: true},
			flagSpec{Name: "--geoip-code", Type: "string", Default: "CN", Description: "GeoIP country code(s) to extract"},
			flagSpec{Name: "--backups", Type: "path", Description: "Native whitelist backup directory", IsPath: true},
			flagSpec{Name: "--confdir", Type: "path", Description: "v2rayA configuration directory", IsPath: true},
			flagSpec{Name: "--service", Type: "string", Description: "v2rayA systemd service name"})},
	{Name: "reload", Usage: "clatch reload [CONFIG] [--config CONFIG] [--json]", Summary: "Atomically reload live guard policy across Linux, OpenWrt, or macOS", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlatforms, Flags: withFlags(fmtFlags, cfgFlagSpec)},
	{Name: "watch", Usage: "clatch watch [CONFIG] [--config CONFIG] [--interval SECS] [--once] [--sync-mihomo] [--json]", Summary: "Continuously reconcile live guard drift and dynamic TUN/Mihomo state", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--interval", Type: "int", Default: "3", Description: "Polling interval in seconds"},
			flagSpec{Name: "--once", Type: "bool", Description: "Run a single reconciliation pass"},
			flagSpec{Name: "--sync-mihomo", Type: "bool", Description: "Auto-import new Mihomo proxy nodes"},
			flagSpec{Name: "--dns", Type: "string", Description: "DNS server for resolving Mihomo domains"})},
	{Name: "install", Usage: "clatch install plan|apply|confirm|rollback|recover [PROFILE|CONFIG] [BACKUP] [--trial SECS] [--json]", Summary: "Plan, apply, confirm, or roll back Clatch guard installation", Category: "Lifecycle", Mutating: true, RequiresRoot: true, Platforms: hostPlatforms,
		Subcommands: []string{"plan", "apply", "confirm", "rollback", "recover"},
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--profile", Type: "path", Description: "Linux install profile path", IsPath: true},
			flagSpec{Name: "--trial", Type: "int", Default: "600", Description: "Rollback trial window in seconds (macOS)"},
			flagSpec{Name: "--proto-dir", Type: "path", Default: "/lib/netifd/proto", Description: "OpenWrt netifd proto script directory", IsPath: true})},
	{Name: "uninstall", Usage: "clatch uninstall [--config CONFIG] [--keep-config] [--yes] [--json]", Summary: "Preview or remove Clatch guard cleanly on Linux, OpenWrt, or macOS", Category: "Lifecycle", Mutating: true, RequiresRoot: true, Platforms: hostPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--keep-config", Type: "bool", Description: "Retain /etc/clatch configuration files"},
			flagSpec{Name: "--yes", Type: "bool", Description: "Apply uninstall instead of dry-run preview"})},
	{Name: "upgrade", Usage: "clatch upgrade [--check] [--to VERSION] [--from FILE] [--proxy URL] [--json]", Summary: "Check or self-upgrade the Clatch binary with SHA-256 verification", Category: "Lifecycle", Mutating: true, Platforms: allPlatforms,
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--check", Type: "bool", Description: "Check latest release without installing"},
			flagSpec{Name: "--to", Type: "string", Description: "Target release tag"},
			flagSpec{Name: "--from", Type: "path", Description: "Local binary path for offline upgrade", IsPath: true},
			flagSpec{Name: "--proxy", Type: "string", Description: "HTTP/HTTPS/SOCKS5 proxy URL"},
			flagSpec{Name: "--target", Type: "path", Description: "Target binary path to replace", IsPath: true},
			flagSpec{Name: "--backup-dir", Type: "path", Description: "Backup directory for previous binary", IsPath: true},
			flagSpec{Name: "--force", Type: "bool", Description: "Reinstall even when SHA-256 matches"},
			flagSpec{Name: "--skip-verify", Type: "bool", Description: "Skip live guard verification"})},
	{Name: "init", Usage: "clatch init profile|policy|health|routed|openwrt|macos [--output PATH] [--force] [--json]", Summary: "Generate validated starter config, policy, or health files", Category: "Setup", Mutating: true, Platforms: allPlatforms,
		Subcommands: []string{"profile", "policy", "health", "routed", "openwrt", "macos"},
		Flags: withFlags(fmtFlags,
			flagSpec{Name: "--output", Type: "path", Description: "Output JSON file path", IsPath: true},
			flagSpec{Name: "--force", Type: "bool", Description: "Overwrite existing output file"},
			flagSpec{Name: "--backend", Type: "string", Default: "xray-core", Description: "Linux proxy backend", Values: []string{"xray-core", "v2ray-core", "mihomo", "v2raya"}},
			flagSpec{Name: "--mode", Type: "string", Default: "tproxy", Description: "Interception mode", Values: []string{"tproxy", "tun"}},
			flagSpec{Name: "--interface", Type: "string", Description: "Primary egress interface"},
			flagSpec{Name: "--address", Type: "string", Description: "Static host IPv4 CIDR"},
			flagSpec{Name: "--gateway", Type: "string", Description: "Default IPv4 gateway"},
			flagSpec{Name: "--lan", Type: "string", Description: "Protected LAN CIDR(s)"},
			flagSpec{Name: "--lan-device", Type: "string", Description: "Routed LAN bridge/device(s)"},
			flagSpec{Name: "--uplink", Type: "string", Description: "Routed uplink network:device"},
			flagSpec{Name: "--policy", Type: "path", Description: "Path to policy.json", IsPath: true},
			flagSpec{Name: "--networks", Type: "string", Description: "Direct CIDR(s) for policy.json"},
			flagSpec{Name: "--from-mihomo", Type: "path", Description: "Extract proxy nodes from Mihomo YAML", IsPath: true},
			flagSpec{Name: "--proxy-config", Type: "path", Description: "Mihomo YAML path for macOS config", IsPath: true},
			flagSpec{Name: "--resolve", Type: "bool", Description: "Resolve extracted domains to IPv4 /32"},
			flagSpec{Name: "--dns", Type: "string", Description: "DNS server endpoint"},
			flagSpec{Name: "--geoip", Type: "path", Description: "Path to geoip.dat", IsPath: true},
			flagSpec{Name: "--geoip-code", Type: "string", Default: "CN", Description: "GeoIP country code(s)"},
			flagSpec{Name: "--anchor", Type: "string", Default: policy.DefaultMacOSAnchor, Description: "macOS PF anchor name"},
			flagSpec{Name: "--tun-device", Type: "string", Description: "Pinned macOS utun device"},
			flagSpec{Name: "--tun-cidr", Type: "string", Description: "macOS TUN match CIDR(s)"},
			flagSpec{Name: "--allow-awdl", Type: "bool", Description: "Allow macOS AirDrop/AWDL"},
			flagSpec{Name: "--expected-exit", Type: "string", Description: "Expected proxy exit IP"},
			flagSpec{Name: "--conntrack", Type: "bool", Description: "Enable Linux conntrack health check"},
			flagSpec{Name: "--expect-empty-aaaa", Type: "bool", Description: "Require empty AAAA DNS reply"})},
	{Name: "schema", Usage: "clatch schema [--list] [NAME] [--json]", Summary: "Export Draft 2020-12 JSON schemas for all Clatch files", Category: "Setup", Platforms: allPlatforms,
		Flags: withFlags(fmtFlags, flagSpec{Name: "--list", Type: "bool", Description: "List all available schemas"})},
	{Name: "completion", Usage: "clatch completion bash|zsh|fish [--json]", Summary: "Generate dynamic shell completion script", Category: "Setup", Platforms: allPlatforms, Subcommands: []string{"bash", "zsh", "fish"}, Flags: fmtFlags},
	{Name: "version", Usage: "clatch version [--short] [--json]", Summary: "Show build version, target, and embedded BPF status", Category: "Setup", Platforms: allPlatforms,
		Flags: withFlags(fmtFlags, flagSpec{Name: "--short", Type: "bool", Description: "Print version string only"})},
	{Name: "nft", Usage: "clatch nft render CONFIG [TUN_IFINDEX] [--json]", Summary: "Render Linux or OpenWrt nftables ruleset offline", Category: "Low-Level", Platforms: allPlatforms, Subcommands: []string{"render"}, Flags: fmtFlags},
	{Name: "pf", Usage: "clatch pf render|launchd|log [CONFIG] [--config CONFIG] [--json]", Summary: "Render macOS PF rules, LaunchDaemon plist, or stream pflog", Category: "Low-Level", Platforms: allPlatforms,
		Subcommands: []string{"render", "launchd", "log"},
		Flags: withFlags(fmtFlags, cfgFlagSpec,
			flagSpec{Name: "--tun", Type: "string", Description: "Override utun device(s)"},
			flagSpec{Name: "--main", Type: "bool", Description: "Render non-invasive main PF wrapper"},
			flagSpec{Name: "--table-file", Type: "path", Description: "External PF direct table file", IsPath: true},
			flagSpec{Name: "--label", Type: "string", Default: "com.clatch.guard", Description: "LaunchDaemon label"},
			flagSpec{Name: "--output", Type: "path", Description: "Write output to file", IsPath: true},
			flagSpec{Name: "--force", Type: "bool", Description: "Overwrite existing file"},
			flagSpec{Name: "--sync-mihomo", Type: "bool", Description: "Enable Mihomo sync in LaunchDaemon"},
			flagSpec{Name: "--interval", Type: "int", Default: "3", Description: "Watch interval in seconds"},
			flagSpec{Name: "--dns", Type: "string", Description: "DNS server for Mihomo resolution"},
			flagSpec{Name: "--interface", Type: "string", Default: "pflog0", Description: "PF log interface"},
			flagSpec{Name: "--limit", Type: "int", Description: "Stop after N log lines"})},
	{Name: "policy", Usage: "clatch policy stage|commit|rollback CONFIG TX_DIR [SOURCE]", Summary: "Run two-phase intersection policy transactions (Linux standalone)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat, Subcommands: []string{"stage", "commit", "rollback"}, Flags: fmtFlags},
	{Name: "diagnostic", Usage: "clatch diagnostic ping|traceroute ...", Summary: "Run restricted diagnostic probes under dedicated UID (Linux)", Category: "Low-Level", RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat, Subcommands: []string{"ping", "traceroute"}},
	{Name: "bpf", Usage: "clatch bpf attach|attach-wan|prepare|verify|verify-wan|replace|detach|dump|update|stats|check|repin ...", Summary: "Low-level TCX eBPF map and link management (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat},
	{Name: "native", Usage: "clatch native inspect|bind|unbind|hook ...", Summary: "Low-level v2rayA transparent hook integration (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat,
		Subcommands: []string{"inspect", "bind", "unbind", "hook"},
		Flags: []flagSpec{
			cfgFlagSpec,
			{Name: "--stage", Type: "string", Description: "v2rayA hook stage"},
			{Name: "--transparent-type", Type: "string", Description: "Transparent proxy type"},
			{Name: "--v2raya-confdir", Type: "path", Description: "v2rayA config directory", IsPath: true},
			{Name: "--check", Type: "bool", Description: "Validate hook state without mutating"},
		}},
	{Name: "tproxy", Usage: "clatch tproxy start|stop [CONFIG] [PORT] [--json]", Summary: "Start or stop LAN TPROXY capture (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat, Subcommands: []string{"start", "stop"}, Flags: fmtFlags},
	{Name: "managed-tun", Usage: "clatch managed-tun start|stop CONFIG", Summary: "Start or stop managed TUN capture (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxOnlyPlat, Subcommands: []string{"start", "stop"}},
}

var (
	commandIndex      = buildCommandIndex()
	catalogValueFlags = buildValueFlags()
)

func buildCommandIndex() map[string]commandSpec {
	m := make(map[string]commandSpec, len(commandCatalog))
	for _, c := range commandCatalog {
		m[c.Name] = c
	}
	return m
}

func buildValueFlags() map[string]bool {
	m := map[string]bool{"--config": true, "--format": true, "--openwrt": true}
	for _, c := range commandCatalog {
		for _, f := range c.Flags {
			if f.Type != "" && f.Type != "bool" {
				m[f.Name] = true
			}
		}
	}
	return m
}

func topicFor(args []string) string {
	var words []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && catalogValueFlags[a] && i+1 < len(args) {
				i++
			}
			continue
		}
		words = append(words, a)
		if len(words) == 2 {
			break
		}
	}
	if len(words) >= 2 {
		pair := words[0] + " " + words[1]
		if _, ok := commandIndex[pair]; ok {
			return pair
		}
	}
	if len(words) >= 1 {
		if _, ok := commandIndex[words[0]]; ok {
			return words[0]
		}
	}
	return ""
}

func renderRootHelp() string {
	var b strings.Builder
	b.WriteString("Usage: clatch <command> [args] [--json]\n\n")
	b.WriteString("Fail-closed egress protection for Linux gateways, OpenWrt routers, and macOS hosts.\n")
	b.WriteString("Default config: " + policy.DefaultConfigPath + " (override with --config).\n\n")
	cats := []string{"Inspect", "Operate", "Lifecycle", "Setup", "Low-Level"}
	for _, cat := range cats {
		fmt.Fprintf(&b, "%s:\n", cat)
		for _, c := range commandCatalog {
			if c.Category != cat || strings.Contains(c.Name, " ") {
				continue
			}
			fmt.Fprintf(&b, "  %-14s %s\n", c.Name, c.Summary)
		}
		b.WriteByte('\n')
	}
	b.WriteString("Run `clatch help <command>` or `clatch help --json` for full details.\n")
	return b.String()
}

func commandHelp(topic string) string {
	spec, ok := commandIndex[topic]
	if !ok {
		return renderRootHelp()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: %s\n\n%s\n", spec.Usage, spec.Summary)
	if len(spec.Subcommands) > 0 {
		fmt.Fprintf(&b, "\nSubcommands: %s\n", strings.Join(spec.Subcommands, ", "))
	}
	if len(spec.Flags) > 0 {
		b.WriteString("\nFlags:\n")
		for _, f := range spec.Flags {
			def := ""
			if f.Default != "" {
				def = fmt.Sprintf(" (default: %s)", f.Default)
			}
			fmt.Fprintf(&b, "  %-18s %s%s\n", f.Name, f.Description, def)
		}
	}
	return b.String()
}

func runHelp(args []string) (inspection, error) {
	var fmtOpts formatOptions
	fs := newFlagSet("help")
	fmtOpts.bind(fs)
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	topic := strings.Join(pos, " ")
	if topic == "" {
		manifest := helpManifest{
			Tool: "clatch", CLISchemaVersion: cliSchemaVersion, Version: resolvedVersion().Version,
			DefaultConfig: policy.DefaultConfigPath,
			ExitCodes:     map[string]string{"0": "succeeded", "1": "operation or check failed", "2": "invalid arguments or unknown command"},
			Commands:      commandCatalog,
		}
		return inspection{jsonMode: jsonMode, value: manifest, text: renderRootHelp()}, nil
	}
	spec, ok := commandIndex[topic]
	if !ok {
		return inspection{}, usageError(fmt.Sprintf("unknown help topic %q", topic))
	}
	return inspection{jsonMode: jsonMode, value: map[string]any{"command": spec}, text: commandHelp(topic)}, nil
}

// --- Completion (bash, zsh, fish, and __complete dynamic engine) ---

var completionScripts = map[string]string{
	"bash": `__clatch_complete() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local out dir line
  out="$(clatch __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)" || return
  dir="$(printf '%s\n' "$out" | tail -n1)"
  COMPREPLY=()
  while IFS= read -r line; do
    [[ -z "$line" || "$line" == :* ]] && continue
    COMPREPLY+=("${line%%$'\t'*}")
  done <<< "$out"
  [[ "$dir" == ":0" ]] && compopt -o default 2>/dev/null || true
}
complete -F __clatch_complete clatch
`,
	"zsh": `#compdef clatch
_clatch() {
  local -a lines completions
  local out dir item val desc
  out=("${(@f)$(clatch __complete "${words[@]:1}" 2>/dev/null)}")
  dir="${out[-1]}"
  for item in "${out[@]:0:-1}"; do
    [[ -z "$item" ]] && continue
    val="${item%%$'\t'*}"
    desc="${item#*$'\t'}"
    if [[ "$item" == *$'\t'* ]]; then completions+=("${val}:${desc}"); else completions+=("${val}"); fi
  done
  if (( ${#completions} )); then _describe 'clatch' completions; fi
  [[ "$dir" == ":0" ]] && _files
}
compdef _clatch clatch
`,
	"fish": `function __clatch_complete
  set -l tokens (commandline -opc)
  set -e tokens[1]
  set -l cur (commandline -ct)
  clatch __complete $tokens $cur 2>/dev/null | string match -rv '^:'
end
complete -c clatch -f -a '(__clatch_complete)'
`,
}

func runCompletion(args []string) (inspection, error) {
	var fmtOpts formatOptions
	fs := newFlagSet("completion")
	fmtOpts.bind(fs)
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) != 1 {
		return inspection{}, usageError("usage: clatch completion bash|zsh|fish")
	}
	script, ok := completionScripts[pos[0]]
	if !ok {
		return inspection{}, usageError(fmt.Sprintf("unsupported shell %q (expected bash, zsh, or fish)", pos[0]))
	}
	return inspection{jsonMode: jsonMode, value: map[string]string{"shell": pos[0], "script": script}, text: script}, nil
}

func runDynamicComplete(args []string) string {
	var cur string
	var prev []string
	if len(args) > 0 {
		cur = args[len(args)-1]
		prev = args[:len(args)-1]
	}
	// Handle bash split `--flag = val`.
	if len(prev) >= 2 && prev[len(prev)-1] == "=" && strings.HasPrefix(prev[len(prev)-2], "-") {
		return completeFlagValue(prev[:len(prev)-2], prev[len(prev)-2], "", cur)
	}
	// Handle `--flag=val` form (zsh/fish).
	if strings.HasPrefix(cur, "-") {
		if flagName, valPart, ok := strings.Cut(cur, "="); ok {
			return completeFlagValue(prev, flagName, flagName+"=", valPart)
		}
	}
	// Handle value for previous flag (`--flag <Tab>`).
	if len(prev) > 0 && strings.HasPrefix(prev[len(prev)-1], "-") && !strings.Contains(prev[len(prev)-1], "=") {
		if f, ok := findFlag(prev[:len(prev)-1], prev[len(prev)-1]); ok && f.Type != "" && f.Type != "bool" {
			return completeFlagValue(prev[:len(prev)-1], f.Name, "", cur)
		}
	}

	// Extract command + subcommand + --config path from prev.
	var words []string
	cfgPath := ""
	for i := 0; i < len(prev); i++ {
		tok := prev[i]
		if tok == "--config" && i+1 < len(prev) {
			cfgPath = prev[i+1]
			i++
			continue
		}
		if strings.HasPrefix(tok, "--config=") {
			cfgPath = strings.TrimPrefix(tok, "--config=")
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && catalogValueFlags[tok] && i+1 < len(prev) {
				i++
			}
			continue
		}
		words = append(words, tok)
	}

	var out []string
	add := func(val, desc string) {
		if strings.HasPrefix(val, cur) {
			if desc != "" {
				out = append(out, val+"\t"+desc)
			} else {
				out = append(out, val)
			}
		}
	}

	// Top-level command completion.
	if len(words) == 0 && !strings.HasPrefix(cur, "-") {
		for _, c := range commandCatalog {
			if !strings.Contains(c.Name, " ") {
				add(c.Name, c.Summary)
			}
		}
		return formatComp(out, 4)
	}

	cmdName := ""
	if len(words) > 0 {
		cmdName = words[0]
	}
	spec, hasSpec := commandIndex[cmdName]

	// Flag completion.
	if strings.HasPrefix(cur, "-") && hasSpec {
		for _, f := range spec.Flags {
			add(f.Name, f.Description)
		}
		return formatComp(out, 4)
	}

	// Dynamic completions by command.
	if cmdName == "schema" && len(words) == 1 {
		for k, e := range schemaCatalog {
			add(k, e.Description)
		}
		add("routed", "Alias for openwrt schema")
		slices.Sort(out)
		return formatComp(out, 4)
	}
	if cmdName == "whitelist" {
		mode := policy.ModeSingleArm
		if cfgPath != "" {
			mode = policy.DetectConfigMode(cfgPath)
		}
		if len(words) == 1 {
			subs := spec.Subcommands
			if mode == policy.ModeRouted || mode == policy.ModeMacOS {
				subs = []string{"show", "add", "remove", "import"}
			}
			for _, s := range subs {
				add(s, "whitelist "+s)
			}
			return formatComp(out, 4)
		}
		if len(words) >= 2 && words[1] == "remove" && cfgPath != "" {
			if loaded, err := policy.LoadConfig(cfgPath); err == nil {
				if prefixes, err := loaded.DirectPrefixes(); err == nil {
					typed := map[string]bool{}
					for _, w := range words[2:] {
						typed[w] = true
						typed[w+"/32"] = true
					}
					for _, p := range prefixes {
						if p.Addr().Is4() && p.Bits() == 32 {
							s := p.String()
							if !typed[s] && !typed[p.Addr().String()] {
								add(s, "direct /32 entry")
							}
						}
					}
					return formatComp(out, 4)
				}
			}
		}
	}
	if hasSpec && len(words) == 1 && len(spec.Subcommands) > 0 {
		for _, sub := range spec.Subcommands {
			add(sub, cmdName+" "+sub)
		}
		return formatComp(out, 4)
	}
	return formatComp(out, 0)
}

func findFlag(prev []string, name string) (flagSpec, bool) {
	topic := topicFor(prev)
	if spec, ok := commandIndex[topic]; ok {
		for _, f := range spec.Flags {
			if f.Name == name {
				return f, true
			}
		}
	}
	for _, c := range commandCatalog {
		for _, f := range c.Flags {
			if f.Name == name {
				return f, true
			}
		}
	}
	return flagSpec{}, false
}

func completeFlagValue(prev []string, flagName, prefix, cur string) string {
	f, ok := findFlag(prev, flagName)
	if !ok {
		return ":0\n"
	}
	if f.IsPath {
		return ":0\n"
	}
	if flagName == "--interface" || flagName == "--lan-device" {
		var out []string
		if ifaces, err := net.Interfaces(); err == nil {
			for _, iface := range ifaces {
				if iface.Name != "lo" && strings.HasPrefix(iface.Name, cur) {
					out = append(out, prefix+iface.Name)
				}
			}
		}
		return formatComp(out, 4)
	}
	if len(f.Values) > 0 {
		var out []string
		for _, v := range f.Values {
			if strings.HasPrefix(v, cur) {
				out = append(out, prefix+v)
			}
		}
		return formatComp(out, 4)
	}
	return ":4\n"
}

func formatComp(lines []string, directive int) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, ":%d\n", directive)
	return b.String()
}
