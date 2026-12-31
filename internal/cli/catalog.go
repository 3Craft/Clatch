package cli

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"clatch-gateway/internal/identity"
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
	Tool             string            `json:"tool"`
	CLISchemaVersion int               `json:"cli_schema_version"`
	Version          string            `json:"version"`
	DefaultConfig    string            `json:"default_config"`
	ExitCodes        map[string]string `json:"exit_codes"`
	Commands         []commandSpec     `json:"commands"`
}

// fl builds a flagSpec from "name|type|default|desc|v1,v2" (trailing parts optional).
func fl(spec string) flagSpec {
	p := strings.Split(spec, "|")
	get := func(i int) string {
		if i < len(p) {
			return p[i]
		}
		return ""
	}
	f := flagSpec{Name: get(0), Type: get(1), Default: get(2), Description: get(3), IsPath: get(1) == "path"}
	if vals := get(4); vals != "" {
		f.Values = strings.Split(vals, ",")
	}
	return f
}

func fls(base []flagSpec, specs ...string) []flagSpec {
	out := make([]flagSpec, len(base), len(base)+len(specs))
	copy(out, base)
	for _, s := range specs {
		out = append(out, fl(s))
	}
	return out
}

var (
	allPlat   = []string{"linux", "darwin", "windows", "offline"}
	winPlat   = []string{"windows"}
	hostPlat  = []string{"linux", "darwin"}
	linuxPlat = []string{"linux"}
	fmtFlags  = []flagSpec{fl("--json|bool||Emit structured JSON"), fl("--format|string|text|Output format (text or json)|text,json")}
	cfgFlags  = fls(fmtFlags, "--config|path|/etc/clatch/config.json|Path to config.json")
)

var commandCatalog = []commandSpec{
	{Name: "windows", Usage: "clatch windows plan|explain|apply|verify|remove [flags]", Summary: "Manage Windows host egress protection for local HTTP/SOCKS proxies", Category: "Operate", Platforms: allPlat, Mutating: true, Subcommands: []string{"plan", "explain", "apply", "verify", "remove"}, Flags: fls(fmtFlags, "--config|path||Windows guard JSON file", "--yes|bool||Confirm a change to the host guard")},
	{Name: "windows plan", Usage: "clatch windows plan --config FILE [--json]", Summary: "Preview allowed destinations without touching the host", Category: "Operate", Platforms: allPlat, Flags: fls(fmtFlags, "--config|path||Windows guard JSON file")},
	{Name: "windows explain", Usage: "clatch windows explain IP --config FILE [--proto tcp|udp --port PORT [--source-port PORT]] [--json]", Summary: "Explain a Windows plan on protected adapters, without a live WFP check", Category: "Inspect", Platforms: allPlat, Flags: fls(fmtFlags, "--config|path||Windows guard JSON file", "--proto|string||Transport (requires --port)|tcp,udp", "--port|int||Destination port 1-65535", "--source-port|int||Optional source port")},
	{Name: "windows apply", Usage: "clatch windows apply --config FILE --yes [--json]", Summary: "Install or update the persistent Windows host guard", Category: "Operate", Platforms: winPlat, Mutating: true, RequiresRoot: true, Flags: fls(fmtFlags, "--config|path||Windows guard JSON file", "--yes|bool||Confirm host-wide filtering")},
	{Name: "windows verify", Usage: "clatch windows verify --config FILE [--json]", Summary: "Check installed Windows filters against the configuration", Category: "Inspect", Platforms: winPlat, Flags: fls(fmtFlags, "--config|path||Windows guard JSON file")},
	{Name: "windows remove", Usage: "clatch windows remove --yes [--json]", Summary: "Remove the Clatch Windows host guard", Category: "Lifecycle", Platforms: winPlat, Mutating: true, RequiresRoot: true, Flags: fls(fmtFlags, "--yes|bool||Confirm removal of host protection")},
	{Name: "status", Usage: "clatch status [CONFIG] [--config CONFIG] [--strict] [--json]", Summary: "Show local guard, policy, and service status", Category: "Inspect", Platforms: hostPlat,
		Flags: fls(cfgFlags, "--strict|bool||Exit 1 unless status is healthy")},
	{Name: "doctor", Usage: "clatch doctor [--config CONFIG] [--profile PROFILE] [--openwrt CONFIG] [--json]", Summary: "Run non-destructive host and config readiness checks", Category: "Inspect", Platforms: allPlat,
		Flags: fls(cfgFlags, "--profile|path||Install profile JSON to validate", "--openwrt|path||Legacy alias for routed config")},
	{Name: "explain", Usage: "clatch explain IP [--proto tcp|udp --port PORT [--source-port PORT]] [--interface DEVICE] [--config CONFIG] [--live] [--json]", Summary: "Explain outbound policy for an address or connection", Category: "Inspect", Platforms: allPlat,
		Flags: fls(cfgFlags, "--openwrt|path||Legacy alias for routed config", "--live|bool||Compare against live TCX policy or PF direct table", "--proto|string||Transport (requires --port)|tcp,udp", "--port|int||Destination port 1-65535", "--source-port|int||Optional source port (DHCP)", "--interface|string||Outgoing interface")},
	{Name: "stats", Usage: "clatch stats [CONFIG] [--config CONFIG] [--json]", Summary: "Show allow/deny packet counters across TCX or PF", Category: "Inspect", Platforms: hostPlat,
		Flags: fls(cfgFlags, "--openwrt|path||Legacy alias for routed config")},
	{Name: "health", Usage: "clatch health [CONFIG] [--config CONFIG] [--dns ADDR] [--conntrack] [--json]", Summary: "Run DNS and direct/proxied HTTPS health probes", Category: "Inspect", Platforms: hostPlat,
		Flags: fls(cfgFlags, "--dns|string||DNS server IP[:PORT]", "--direct-url|string||Direct HTTPS probe URL", "--proxy-url|string||Proxied HTTPS probe URL", "--expected-exit|string||Expected proxy exit IP", "--conntrack|bool||Verify Linux conntrack flows")},
	{Name: "config", Usage: "clatch config check [CONFIG] [--config CONFIG] [--json]", Summary: "Validate configuration and policy files", Category: "Inspect", Platforms: allPlat, Subcommands: []string{"check"}, Flags: cfgFlags},
	{Name: "config check", Usage: "clatch config check [CONFIG] [--config CONFIG] [--json]", Summary: "Validate configuration and approved policy capacity", Category: "Inspect", Platforms: allPlat, Flags: cfgFlags},
	{Name: "guard", Usage: "clatch guard verify|ensure|prepare|gc [CONFIG] [--config CONFIG] [--json]", Summary: "Verify or enforce live egress guard", Category: "Operate", Platforms: hostPlat, Subcommands: []string{"verify", "ensure", "prepare", "gc"}, Flags: cfgFlags},
	{Name: "guard gc", Usage: "clatch guard gc [CONFIG] [--config CONFIG] [--dry-run|--apply] [--json]", Summary: "Inspect or unpin detached routed WAN guards", Category: "Operate", Platforms: linuxPlat, LinuxOnly: true, Mutating: true, RequiresRoot: true, Flags: fls(cfgFlags, "--dry-run|bool||Preview only (default)", "--apply|bool||Unpin verified detached WAN objects")},
	{Name: "guard verify", Usage: "clatch guard verify [CONFIG] [--config CONFIG] [--json]", Summary: "Verify live nftables+TCX or macOS PF enforcement", Category: "Operate", Platforms: hostPlat, Flags: cfgFlags},
	{Name: "whitelist", Usage: "clatch whitelist show|add|remove|import|refresh|follow|unfollow [CIDR...|DOMAIN] [--apply] [--json]", Summary: "Inspect or update direct egress rules. On macOS, follow or unfollow a node domain using system DNS.", Category: "Operate", Mutating: true, Platforms: hostPlat,
		Subcommands: []string{"show", "add", "remove", "import", "refresh", "follow", "unfollow"},
		Flags: fls(cfgFlags,
			"--apply|bool||Persist changes and live-reload guard", "--replace|bool||Replace existing entries on import",
			"--all|bool||Display all direct CIDRs", "--file|path||Read CIDRs from file",
			"--from-mihomo|path||Import proxy nodes from Mihomo YAML",
			"--from-proxy|path||Import proxy nodes from xray/v2ray/mihomo/sing-box config",
			"--proxy-kind|string|auto|Proxy config kind for --from-proxy|auto,xray-core,v2ray-core,mihomo,sing-box",
			"--resolve|bool||Resolve proxy domains to IPv4 /32",
			"--dns|string||DNS server for resolution or checks",
			"--geoip|path||Path to geoip.dat", "--geoip-code|string|CN|GeoIP country code(s)",
			"--source|string||GeoIP HTTPS preset for refresh|v2fly,loyalsoldier",
			"--url|string||Explicit HTTPS URL to geoip.dat for refresh",
			"--sha256|string||Expected SHA-256 hex digest for geoip.dat",
			"--expect-geoip-state|string||Require the previous GeoIP snapshot SHA-256 or absent for first import",
			"--sha256-url|string||HTTPS URL to .sha256sum file for refresh",
			"--proxy|string||HTTP/HTTPS/SOCKS5 proxy URL for GeoIP download",
			"--save-geoip|path||Save verified downloaded geoip.dat to path",
			"--min-prefixes|int||Minimum required GeoIP prefixes guardrail",
			"--min-prefix-bits|int|7|Minimum allowed IPv4 prefix mask length guardrail",
			"--max-churn|int|35|Maximum allowed GeoIP churn percentage guardrail",
			"--force|bool||Override churn guardrail after reviewing diff")},
	{Name: "reload", Usage: "clatch reload [CONFIG] [--config CONFIG] [--json]", Summary: "Atomically reload live guard policy across Linux, OpenWrt, or macOS", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlat, Flags: cfgFlags},
	{Name: "pause", Usage: "clatch pause [CONFIG] [--config CONFIG] [--for DURATION] [--until-resume] [--persist] [--stop-capture] [--reason TEXT] [--json]", Summary: "Temporarily pause egress guard enforcement across Linux, OpenWrt, or macOS", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlat,
		Flags: fls(cfgFlags,
			"--for|string|15m|Auto-resume timeout duration (e.g. 15m, 1h)",
			"--until-resume|bool||Pause indefinitely until `clatch resume` is run",
			"--persist|bool||Keep pause lease across reboots (default resets on reboot)",
			"--stop-capture|bool||Also stop Clatch-managed TPROXY/TUN capture and restore on resume",
			"--reason|string||Optional reason recorded in pause state")},
	{Name: "resume", Usage: "clatch resume [CONFIG] [--config CONFIG] [--json]", Summary: "Restore egress guard enforcement after a pause across Linux, OpenWrt, or macOS", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlat, Flags: cfgFlags},
	{Name: "reconnect", Usage: "clatch reconnect --config FILE [--once | --apply] [--json]", Summary: "Observe WAN changes or retire old external Mihomo TCP sockets (opt-in)", Category: "Operate", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat,
		Flags: fls(fmtFlags, "--config|path||Private reconnect JSON", "--once|bool||Inspect current sockets and exit", "--apply|bool||Shut down matching old upstream TCP sockets after route changes")},
	{Name: "watch", Usage: "clatch watch [CONFIG] [--config CONFIG] [--interval SECS] [--once] [--sync-mihomo] [--json]", Summary: "Continuously reconcile live guard drift and dynamic TUN/Mihomo state", Category: "Operate", Mutating: true, RequiresRoot: true, Platforms: hostPlat,
		Flags: fls(cfgFlags, "--interval|int|3|Polling interval in seconds", "--once|bool||Run a single pass", "--sync-mihomo|bool||Auto-import Mihomo proxy nodes", "--dns|string||DNS server for Mihomo resolution")},
	{Name: "handoff", Usage: "clatch handoff status|run|probe [CONFIG] [--config CONFIG] [--json]", Summary: "Observe or coordinate routed-WAN uplink transitions with external Mihomo (Linux/OpenWrt)", Category: "Operate", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat,
		Subcommands: []string{"status", "run", "probe"},
		Flags:       fls(cfgFlags, "--openwrt|path||Legacy alias for routed config", "--mode|string||Override handoff mode|observe,active", "--poll-interval|int|5|Fallback reconciliation interval in seconds", "--once|bool||Run a single baseline pass and exit")},
	{Name: "handoff status", Usage: "clatch handoff status [CONFIG] [--config CONFIG] [--json]", Summary: "Inspect routed uplink protection, proxy route, and external Mihomo attribution support", Category: "Inspect", LinuxOnly: true, Platforms: linuxPlat,
		Flags: fls(cfgFlags, "--openwrt|path||Legacy alias for routed config")},
	{Name: "handoff run", Usage: "clatch handoff run [CONFIG] [--config CONFIG] [--mode observe|active] [--poll-interval SECS] [--once] [--json]", Summary: "Run the routed-WAN uplink handoff coordinator loop", Category: "Operate", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat,
		Flags: fls(cfgFlags, "--openwrt|path||Legacy alias for routed config", "--mode|string||Override handoff mode|observe,active", "--poll-interval|int|5|Fallback reconciliation interval in seconds", "--once|bool||Run a single baseline pass and exit")},
	{Name: "handoff probe", Usage: "clatch handoff probe [CONFIG] [--config CONFIG] [--json]", Summary: "Verify business recovery through the proxy against a direct-forbidden target", Category: "Inspect", LinuxOnly: true, Platforms: linuxPlat,
		Flags: fls(cfgFlags, "--openwrt|path||Legacy alias for routed config")},
	{Name: "install", Usage: "clatch install plan|apply|confirm|rollback|recover [PROFILE|CONFIG] [BACKUP] [--trial SECS] [--json]\n       clatch install enable-watch|disable-watch [--json] (macOS)\n       clatch install migrate-identity [--yes] [--json] (macOS)", Summary: "Manage guard installation or the macOS watch service", Category: "Lifecycle", Mutating: true, RequiresRoot: true, Platforms: hostPlat,
		Subcommands: []string{"plan", "apply", "confirm", "rollback", "recover", "enable-watch", "disable-watch", "migrate-identity"},
		Flags: fls(cfgFlags, "--yes|bool||Apply migrate-identity (macOS only)", "--profile|path||Linux install profile path", "--trial|int|600|Rollback trial window (macOS)",
			"--require-inactive|bool||Apply only to an inactive guard (macOS)", "--expect-plan|string||Require a matching installation plan SHA-256 before applying (macOS)",
			"--reset-policy|bool||Try a replacement direct list, restoring the previous list on rollback (macOS)",
			"--add-geoip-cn|path||Add a first managed GeoIP CN dataset before a guarded macOS trial (retained on rollback)",
			"--geoip-sha256|string||Expected SHA-256 of the selected GeoIP dataset",
			"--add-server-ips|string||Save additional server IPv4 addresses before a guarded macOS trial (comma-separated, retained on rollback)",
			"--pending-until|string||Confirm or roll back only a pending trial with this RFC3339 deadline (macOS)",
			"--proto-dir|path|/lib/netifd/proto|OpenWrt netifd proto dir")},
	{Name: "install migrate-identity", Usage: "clatch install migrate-identity [--yes] [--json]", Summary: "Preview or migrate the default macOS PF anchor and managed watch job", Category: "Lifecycle", Mutating: true, RequiresRoot: true, Platforms: []string{"darwin"},
		Flags: fls(fmtFlags, "--yes|bool||Apply the migration instead of previewing it")},
	{Name: "uninstall", Usage: "clatch uninstall [--config CONFIG] [--keep-config] [--yes] [--json]", Summary: "Preview or remove Clatch guard cleanly on Linux, OpenWrt, or macOS", Category: "Lifecycle", Mutating: true, RequiresRoot: true, Platforms: hostPlat,
		Flags: fls(cfgFlags, "--keep-config|bool||Retain /etc/clatch config files", "--yes|bool||Apply uninstall instead of preview")},
	{Name: "upgrade", Usage: "clatch upgrade [--check] [--to VERSION] [--from FILE] [--proxy URL] [--json]", Summary: "Check or self-upgrade the Clatch binary with SHA-256 verification", Category: "Lifecycle", Mutating: true, Platforms: allPlat,
		Flags: fls(cfgFlags, "--check|bool||Check latest release", "--to|string||Target release tag", "--from|path||Local binary path", "--proxy|string||Proxy URL", "--target|path||Target binary path", "--backup-dir|path||Backup directory", "--force|bool||Force reinstall", "--skip-verify|bool||Skip guard verification")},
	{Name: "init", Usage: "clatch init profile|policy|health|routed|openwrt|macos [--output PATH] [--force] [--json]", Summary: "Generate validated starter config, policy, or health files", Category: "Setup", Mutating: true, Platforms: allPlat,
		Subcommands: []string{"profile", "policy", "health", "routed", "openwrt", "macos"},
		Flags: fls(fmtFlags,
			"--output|path||Output JSON file path", "--force|bool||Overwrite existing file",
			"--backend|string|xray-core|Linux proxy backend|xray-core,v2ray-core,mihomo,sing-box,generic",
			"--mode|string|tproxy|Interception mode|tproxy,tun",
			"--tproxy-port|int||Explicit TPROXY port (required for generic TPROXY)",
			"--interface|string||Primary egress interface", "--address|string||Static host IPv4 CIDR", "--gateway|string||Default IPv4 gateway",
			"--lan|string||Protected LAN CIDR(s)", "--lan-device|string||Routed LAN device(s)", "--uplink|string||Routed uplink network:device",
			"--policy|path||Path to policy.json", "--networks|string||Direct CIDR(s)",
			"--from-mihomo|path||Extract proxy nodes from Mihomo YAML",
			"--from-proxy|path||Extract proxy nodes from xray/v2ray/mihomo/sing-box config",
			"--proxy-kind|string|auto|Proxy config kind for --from-proxy|auto,xray-core,v2ray-core,mihomo,sing-box",
			"--proxy-config|path||Mihomo YAML path (macOS)",
			"--resolve|bool||Resolve extracted domains", "--dns|string||DNS server endpoint",
			"--geoip-sha256|string||Initialize a new policy with a managed GeoIP snapshot pinned to this SHA-256",
			"--geoip|path||Path to geoip.dat", "--geoip-code|string|CN|GeoIP country code(s)",
			"--anchor|string|"+policy.DefaultMacOSAnchor+"|macOS PF anchor", "--tun-device|string||Pinned macOS utun",
			"--tun-cidr|string||macOS TUN match CIDR(s)", "--allow-awdl|bool||Allow AirDrop/AWDL",
			"--expected-exit|string||Expected proxy exit IP", "--conntrack|bool||Enable conntrack check", "--expect-empty-aaaa|bool||Require empty AAAA reply")},
	{Name: "schema", Usage: "clatch schema [--list] [NAME] [--json]", Summary: "Export Draft 2020-12 JSON schemas for all Clatch files", Category: "Setup", Platforms: allPlat,
		Flags: fls(fmtFlags, "--list|bool||List available schemas")},
	{Name: "completion", Usage: "clatch completion bash|zsh|fish [--json]", Summary: "Generate dynamic shell completion script", Category: "Setup", Platforms: allPlat, Subcommands: []string{"bash", "zsh", "fish"}, Flags: fmtFlags},
	{Name: "version", Usage: "clatch version [--short] [--json]", Summary: "Show build version, target, and embedded BPF status", Category: "Setup", Platforms: allPlat, Flags: fls(fmtFlags, "--short|bool||Version string only")},
	{Name: "nft", Usage: "clatch nft render CONFIG [TUN_IFINDEX] [--json]", Summary: "Render Linux or OpenWrt nftables ruleset offline", Category: "Low-Level", Platforms: allPlat, Subcommands: []string{"render"}, Flags: fmtFlags},
	{Name: "pf", Usage: "clatch pf render|launchd|log [CONFIG] [--config CONFIG] [--json]", Summary: "Render macOS PF rules, LaunchDaemon plist, or stream pflog", Category: "Low-Level", Platforms: allPlat,
		Subcommands: []string{"render", "launchd", "log"},
		Flags: fls(cfgFlags, "--tun|string||Override utun device(s)", "--main|bool||Render main PF wrapper", "--table-file|path||External PF table file",
			"--label|string|"+identity.Watch+"|LaunchDaemon label", "--output|path||Write output to file", "--force|bool||Overwrite output",
			"--sync-mihomo|bool||Enable Mihomo sync", "--interval|int|3|Watch interval", "--dns|string||DNS server",
			"--interface|string|pflog0|PF log interface", "--limit|int||Stop after N lines")},
	{Name: "policy", Usage: "clatch policy stage|commit|rollback CONFIG TX_DIR [SOURCE]", Summary: "Two-phase intersection policy transactions (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat, Subcommands: []string{"stage", "commit", "rollback"}, Flags: fmtFlags},
	{Name: "diagnostic", Usage: "clatch diagnostic ping|traceroute ...", Summary: "Run restricted diagnostic probes under dedicated UID (Linux)", Category: "Low-Level", RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat, Subcommands: []string{"ping", "traceroute"}},
	{Name: "bpf", Usage: "clatch bpf attach|attach-wan|prepare|verify|verify-wan|replace|detach|dump|update|stats|prune ...", Summary: "Low-level TCX eBPF map and link management (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat},
	{Name: "tproxy", Usage: "clatch tproxy start|stop [CONFIG] [PORT] [--json]", Summary: "Start or stop LAN TPROXY capture (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat, Subcommands: []string{"start", "stop"}, Flags: fmtFlags},
	{Name: "managed-tun", Usage: "clatch managed-tun start|stop [CONFIG]", Summary: "Start or stop managed TUN capture (Linux)", Category: "Low-Level", Mutating: true, RequiresRoot: true, LinuxOnly: true, Platforms: linuxPlat, Subcommands: []string{"start", "stop"}},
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
		if _, ok := commandIndex[words[0]+" "+words[1]]; ok {
			return words[0] + " " + words[1]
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
	b.WriteString("Usage: clatch <command> [args] [--json]\n\nEgress protection for Linux gateways, OpenWrt routers, macOS and Windows hosts.\nLinux/macOS default config: " + policy.DefaultConfigPath + ". Windows guard: clatch windows --help.\n\n")
	for _, cat := range []string{"Inspect", "Operate", "Lifecycle", "Setup", "Low-Level"} {
		fmt.Fprintf(&b, "%s:\n", cat)
		for _, c := range commandCatalog {
			if c.Category == cat && !strings.Contains(c.Name, " ") {
				fmt.Fprintf(&b, "  %-14s %s\n", c.Name, c.Summary)
			}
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
				def = " (default: " + f.Default + ")"
			}
			fmt.Fprintf(&b, "  %-18s %s%s\n", f.Name, f.Description, def)
		}
	}
	return b.String()
}

func (c Command) runHelp(args []string) (inspection, error) {
	jsonMode, pos, err := parseFormatOnly("help", args)
	if err != nil {
		return inspection{}, err
	}
	topic := strings.Join(pos, " ")
	if topic == "" {
		return inspection{jsonMode: jsonMode, value: helpManifest{
			Tool: "clatch", CLISchemaVersion: cliSchemaVersion, Version: c.Build.resolvedVersion().Version,
			DefaultConfig: policy.DefaultConfigPath,
			ExitCodes:     map[string]string{"0": "succeeded", "1": "operation or check failed", "2": "invalid arguments or unknown command"},
			Commands:      commandCatalog,
		}, text: renderRootHelp()}, nil
	}
	spec, ok := commandIndex[topic]
	if !ok {
		return inspection{}, usageError(fmt.Sprintf("unknown help topic %q", topic))
	}
	return inspection{jsonMode: jsonMode, value: map[string]any{"command": spec}, text: commandHelp(topic)}, nil
}

var completionScripts = map[string]string{
	"bash": `__clatch_complete() {
  local out dir line
  out="$(clatch __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)" || return
  dir="$(printf '%s\n' "$out" | tail -n1)"; COMPREPLY=()
  while IFS= read -r line; do [[ -z "$line" || "$line" == :* ]] && continue; COMPREPLY+=("${line%%$'\t'*}"); done <<< "$out"
  [[ "$dir" == ":0" ]] && compopt -o default 2>/dev/null || true
}
complete -F __clatch_complete clatch
`,
	"zsh": `#compdef clatch
_clatch() {
  local -a completions; local out dir item val desc
  out=("${(@f)$(clatch __complete "${words[@]:1}" 2>/dev/null)}"); dir="${out[-1]}"
  for item in "${out[@]:0:-1}"; do
    [[ -z "$item" ]] && continue; val="${item%%$'\t'*}"; desc="${item#*$'\t'}"
    if [[ "$item" == *$'\t'* ]]; then completions+=("${val}:${desc}"); else completions+=("${val}"); fi
  done
  (( ${#completions} )) && _describe 'clatch' completions
  [[ "$dir" == ":0" ]] && _files
}
compdef _clatch clatch
`,
	"fish": `function __clatch_complete
  set -l tokens (commandline -opc); set -e tokens[1]
  clatch __complete $tokens (commandline -ct) 2>/dev/null | string match -rv '^:'
end
complete -c clatch -f -a '(__clatch_complete)'
`,
}

func runCompletion(args []string) (inspection, error) {
	jsonMode, pos, err := parseFormatOnly("completion", args)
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
		cur, prev = args[len(args)-1], args[:len(args)-1]
	}
	if len(prev) >= 2 && prev[len(prev)-1] == "=" && strings.HasPrefix(prev[len(prev)-2], "-") {
		return completeFlagValue(prev[:len(prev)-2], prev[len(prev)-2], "", cur)
	}
	if strings.HasPrefix(cur, "-") {
		if flagName, valPart, ok := strings.Cut(cur, "="); ok {
			return completeFlagValue(prev, flagName, flagName+"=", valPart)
		}
	}
	if len(prev) > 0 && strings.HasPrefix(prev[len(prev)-1], "-") && !strings.Contains(prev[len(prev)-1], "=") {
		if f, ok := findFlag(prev[:len(prev)-1], prev[len(prev)-1]); ok && f.Type != "" && f.Type != "bool" {
			return completeFlagValue(prev[:len(prev)-1], f.Name, "", cur)
		}
	}
	var words []string
	cfgPath := ""
	for i := 0; i < len(prev); i++ {
		tok := prev[i]
		if tok == "--config" && i+1 < len(prev) {
			cfgPath = prev[i+1]
			i++
		} else if strings.HasPrefix(tok, "--config=") {
			cfgPath = strings.TrimPrefix(tok, "--config=")
		} else if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && catalogValueFlags[tok] && i+1 < len(prev) {
				i++
			}
		} else {
			words = append(words, tok)
		}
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
	if strings.HasPrefix(cur, "-") && hasSpec {
		for _, f := range spec.Flags {
			add(f.Name, f.Description)
		}
		return formatComp(out, 4)
	}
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
			if mode == policy.ModeMacOS {
				subs = append(subs, "follow", "unfollow")
			}
			for _, s := range subs {
				if mode != policy.ModeMacOS && (s == "follow" || s == "unfollow") {
					continue
				}
				add(s, "whitelist "+s)
			}
			return formatComp(out, 4)
		}
		if len(words) >= 2 && words[1] == "remove" && cfgPath != "" {
			if loaded, err := policy.LoadConfig(cfgPath); err == nil {
				if prefixes, err := loaded.DirectPrefixes(); err == nil {
					typed := map[string]bool{}
					for _, w := range words[2:] {
						typed[w], typed[w+"/32"] = true, true
					}
					for _, p := range prefixes {
						if p.Addr().Is4() && p.Bits() == 32 && !typed[p.String()] && !typed[p.Addr().String()] {
							add(p.String(), "direct /32 entry")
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
	if spec, ok := commandIndex[topicFor(prev)]; ok {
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
	if !ok || f.IsPath {
		return ":0\n"
	}
	var out []string
	if flagName == "--interface" || flagName == "--lan-device" {
		if ifaces, err := net.Interfaces(); err == nil {
			for _, iface := range ifaces {
				if iface.Name != "lo" && strings.HasPrefix(iface.Name, cur) {
					out = append(out, prefix+iface.Name)
				}
			}
		}
		return formatComp(out, 4)
	}
	for _, v := range f.Values {
		if strings.HasPrefix(v, cur) {
			out = append(out, prefix+v)
		}
	}
	return formatComp(out, 4)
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
