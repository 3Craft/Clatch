package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

type flagSpec struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Default     string   `json:"default,omitempty"`
	Values      []string `json:"values,omitempty"`
	Repeatable  bool     `json:"repeatable,omitempty"`
	Description string   `json:"description"`
}

type subcommandSpec struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

type commandSpec struct {
	Name         string           `json:"name"`
	Group        string           `json:"group"`
	Summary      string           `json:"summary"`
	Usage        []string         `json:"usage"`
	Description  string           `json:"description,omitempty"`
	Mutating     bool             `json:"mutating"`
	RequiresRoot bool             `json:"requires_root"`
	LinuxOnly    bool             `json:"linux_only,omitempty"`
	Platforms    []string         `json:"platforms,omitempty"`
	Subcommands  []subcommandSpec `json:"subcommands,omitempty"`
	Flags        []flagSpec       `json:"flags,omitempty"`
	Examples     []string         `json:"examples,omitempty"`
}

type helpManifest struct {
	Tool             string            `json:"tool"`
	Version          string            `json:"version"`
	Platform         string            `json:"platform"`
	CLISchemaVersion int               `json:"cli_schema_version"`
	Environment      map[string]string `json:"environment"`
	ExitCodes        map[string]string `json:"exit_codes"`
	Commands         []commandSpec     `json:"commands"`
}

var exitCodeDocs = map[string]string{
	"0": "Success (for status without --strict, includes degraded/pending reports)",
	"1": "Operation or verification check failed (or unsupported platform)",
	"2": "Invalid CLI arguments or unknown command",
}

var commandCatalog = []commandSpec{
	{
		Name:      "status",
		Group:     "inspect",
		Summary:   "Show local guard, proxy, policy, and deployment status",
		Usage:     []string{"clatch status [--config CONFIG] [--strict] [--json|--format text|json]"},
		Platforms: []string{"linux", "darwin"},
		Description: "Inspect local guard state without sending external network probes. " +
			"Reads " + policy.DefaultConfigPath + " and auto-detects Linux single-arm, routed-WAN, or macOS PF mode.",
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--strict", Type: "bool", Description: "Exit with code 1 unless gateway state is healthy"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json (or set CLATCH_FORMAT=json)"},
		},
		Examples: []string{
			"clatch status",
			"clatch status --json",
			"clatch status --strict",
		},
	},
	{
		Name:      "health",
		Group:     "inspect",
		Summary:   "Run DNS and HTTPS probes",
		Usage:     []string{"clatch health [options]"},
		Platforms: []string{"linux", "darwin"},
		Description: "Run UDP/TCP DNS probes and direct/proxied HTTPS probes. " +
			"Reads defaults from the gateway config and its sibling health.json. Explicit flags override saved values.",
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--dns", Type: "addr[:port]", Description: "IPv4 resolver address or address:port"},
			{Name: "--expected-exit", Type: "ipv4", Repeatable: true, Description: "Expected proxy exit IPv4 address"},
			{Name: "--conntrack", Type: "bool", Description: "Verify tracked HTTPS flows on this gateway (Linux)"},
			{Name: "--expect-empty-aaaa", Type: "bool", Description: "Require a successful empty AAAA reply"},
			{Name: "--direct-url", Type: "url", Default: health.DefaultDirectURL, Description: "Direct HTTPS probe URL"},
			{Name: "--proxy-url", Type: "url", Default: health.DefaultProxyURL, Description: "Exit-IP HTTPS probe URL"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON report (including failed or skipped probes)"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch health",
			"clatch health --json --dns 192.0.2.1 --expected-exit 203.0.113.10",
		},
	},
	{
		Name:    "doctor",
		Group:   "inspect",
		Summary: "Run non-destructive environment, profile, and config readiness checks",
		Usage:   []string{"clatch doctor [--profile FILE] [--config FILE] [--openwrt FILE] [--json]"},
		Description: "On Linux: check kernel TCX readiness (>= 6.6), systemd, network stack (ifupdown or systemd-networkd), " +
			"required utilities, bpffs mount, privileges, and optional profile/config files. " +
			"On macOS: inspect PF readiness, active utun interfaces, Clash Verge/Mihomo paths, and validate configs.",
		Flags: []flagSpec{
			{Name: "--profile", Type: "path", Description: "Validate an install profile JSON (and host network alignment on Linux)"},
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration to inspect if present"},
			{Name: "--openwrt", Type: "path", Description: "OpenWrt configuration to validate if present"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON checklist"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch doctor",
			"clatch doctor --profile /root/gateway-profile.json --json",
		},
	},
	{
		Name:    "explain",
		Group:   "inspect",
		Summary: "Explain whether an IP address is allowed direct egress or blocked",
		Usage:   []string{"clatch explain IP [--config CONFIG] [--live] [--json]"},
		Description: "Evaluate longest-prefix match against the approved policy (auto-detects Linux, OpenWrt, or macOS config; works offline) " +
			"and optionally compare against live kernel state (--live: Linux TCX trie or macOS PF direct table).",
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration (auto-detects Linux, OpenWrt, or macOS)"},
			{Name: "--openwrt", Type: "path", Description: "Explicit OpenWrt configuration path (alias for --config)"},
			{Name: "--live", Type: "bool", Description: "Also inspect live kernel state (Linux TCX LPM trie or macOS PF table; requires root)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON verdict"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch explain 1.1.1.1",
			"clatch explain 192.0.2.50 --live --json",
		},
	},
	{
		Name:         "stats",
		Group:        "inspect",
		Summary:      "Show TCX (Linux) or PF (macOS) packet allow/deny counters",
		Usage:        []string{"clatch stats [CONFIG] [--config CONFIG] [--json]"},
		Description:  "Read per-CPU TCX packet counters on Linux or PF label counters on macOS.",
		RequiresRoot: true,
		Platforms:    []string{"linux", "darwin"},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration (auto-detects Linux, routed-WAN, or macOS)"},
			{Name: "--openwrt", Type: "path", Description: "Explicit OpenWrt configuration path (alias for --config)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON counters"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch stats",
			"clatch stats --json",
		},
	},
	{
		Name:      "guard",
		Group:     "inspect",
		Summary:   "Verify or enforce nftables/TCX (Linux) or PF (macOS) protection",
		Platforms: []string{"linux", "darwin"},
		Usage: []string{
			"clatch guard verify [CONFIG] [--config CONFIG] [--json]",
			"clatch guard verify CONFIG LOGICAL DEVICE [--json]",
			"clatch guard prepare CONFIG LOGICAL DEVICE [--json]",
			"clatch guard ensure CONFIG IFACE",
		},
		Description: "Verify or establish egress guard layers (nftables+TCX on Linux; PF anchor on macOS). Auto-detects topology from config.",
		Subcommands: []subcommandSpec{
			{Name: "verify", Summary: "Verify live nftables/TCX (Linux) or PF (macOS) enforcement"},
			{Name: "prepare", Summary: "Attach guarded WAN protection before bringing up a routed uplink (Linux)"},
			{Name: "ensure", Summary: "Apply or restore single-arm guard enforcement on a trusted interface (Linux)"},
		},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file (for verify)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:         "guard verify",
		Group:        "inspect",
		Summary:      "Verify nftables/TCX (Linux) or PF (macOS) enforcement",
		Usage:        []string{"clatch guard verify [CONFIG] [--config CONFIG] [--json]", "clatch guard verify CONFIG LOGICAL DEVICE [--json]"},
		Description:  "Verify live guard rules, policy parity, and proxy TUN binding. Auto-detects Linux single-arm, routed-WAN, or macOS PF configs.",
		RequiresRoot: true,
		Platforms:    []string{"linux", "darwin"},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:         "guard prepare",
		Group:        "advanced",
		Summary:      "Attach guarded WAN protection before bringing up a routed OpenWrt uplink",
		Usage:        []string{"clatch guard prepare CONFIG LOGICAL DEVICE [--json]"},
		Description:  "Invoked by netifd protocol handlers (clatch_dhcp / clatch_static) before publishing a WAN address or lease.",
		Mutating:     true,
		RequiresRoot: true,
		LinuxOnly:    true,
		Platforms:    []string{"linux"},
		Flags: []flagSpec{
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:         "guard ensure",
		Group:        "advanced",
		Summary:      "Apply or restore guard enforcement on a trusted interface",
		Usage:        []string{"clatch guard ensure CONFIG IFACE"},
		Description:  "Establish or verify both nftables and TCX layers before enabling IPv4 forwarding.",
		Mutating:     true,
		RequiresRoot: true,
		LinuxOnly:    true,
		Platforms:    []string{"linux"},
	},
	{
		Name:    "config",
		Group:   "inspect",
		Summary: "Validate a gateway configuration and approved policy (works offline)",
		Usage:   []string{"clatch config check [CONFIG] [--config CONFIG] [--json]"},
		Subcommands: []subcommandSpec{
			{Name: "check", Summary: "Validate gateway configuration and policy without touching kernel state"},
		},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:        "config check",
		Group:       "inspect",
		Summary:     "Validate a gateway configuration and approved policy (works offline)",
		Usage:       []string{"clatch config check [CONFIG] [--config CONFIG] [--json]"},
		Description: "Validate a gateway configuration and its approved policy without touching kernel state. Default config " + policy.DefaultConfigPath + ".",
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:    "init",
		Group:   "setup",
		Summary: "Generate starter configuration and profile files (works offline)",
		Usage: []string{
			"clatch init profile [--backend xray-core|mihomo|v2ray-core|v2raya] [--mode tproxy|tun] [options]",
			"clatch init policy [--networks CIDR,...] [--output FILE]",
			"clatch init health [--dns ADDR] [--expected-exit IP] [--conntrack] [--output FILE]",
			"clatch init routed [--lan-device DEV] [--lan CIDR] [--uplink NET:DEV] [--output FILE]",
			"clatch init macos [--policy FILE] [--tun-cidr CIDR] [--proxy-config YAML] [--output FILE]",
		},
		Description: "Generate schema-compliant starter files. Auto-detects local network settings on Linux and Clash Verge/Mihomo TUN settings on macOS.",
		Subcommands: []subcommandSpec{
			{Name: "profile", Summary: "Generate a single-arm Linux install profile template"},
			{Name: "policy", Summary: "Generate a direct IPv4 CIDR policy source template"},
			{Name: "health", Summary: "Generate a health.json probe defaults template"},
			{Name: "routed", Summary: "Generate a routed-WAN gateway config template"},
			{Name: "openwrt", Summary: "Alias for `init routed`"},
			{Name: "macos", Summary: "Generate a macOS host fail-closed PF guard config template"},
		},
		Flags: []flagSpec{
			{Name: "--backend", Type: "string", Default: "xray-core", Values: []string{"xray-core", "mihomo", "v2ray-core", "v2raya"}, Description: "Proxy backend: xray-core, mihomo, v2ray-core, or v2raya (profile)"},
			{Name: "--mode", Type: "string", Default: "tproxy", Values: []string{"tproxy", "tun"}, Description: "Interception mode: tproxy or tun (profile)"},
			{Name: "--name", Type: "string", Description: "Gateway profile name (profile)"},
			{Name: "--interface", Type: "string", Description: "Egress Ethernet interface (auto-detected on Linux if omitted)"},
			{Name: "--address", Type: "cidr", Description: "Static IPv4 host CIDR, e.g. 192.0.2.10/24"},
			{Name: "--gateway", Type: "ipv4", Description: "Upstream IPv4 gateway address"},
			{Name: "--lan", Type: "cidr", Repeatable: true, Description: "Protected LAN IPv4 prefix (repeatable)"},
			{Name: "--networks", Type: "cidr", Repeatable: true, Description: "Direct IPv4 CIDR(s), comma-separated or repeatable (policy)"},
			{Name: "--policy", Type: "path", Default: policy.DefaultConfigDir + "/policy.json", Description: "Policy source JSON path (routed, macos)"},
			{Name: "--from-mihomo", Type: "path", Description: "Extract proxy server IPv4s from a Mihomo/Clash Verge YAML file (policy)"},
			{Name: "--resolve", Type: "bool", Description: "Resolve proxy server domains to IPv4 A records when --from-mihomo is set (policy)"},
			{Name: "--geoip", Type: "path", Description: "Extract direct IPv4 CIDRs from a geoip.dat file (policy)"},
			{Name: "--geoip-code", Type: "string", Default: "CN", Repeatable: true, Description: "GeoIP country/group code to extract (policy)"},
			{Name: "--dns", Type: "addr[:port]", Description: "DNS endpoint for health.json or --resolve (health, policy)"},
			{Name: "--expected-exit", Type: "ipv4", Repeatable: true, Description: "Expected proxy exit IPv4 (health)"},
			{Name: "--conntrack", Type: "bool", Description: "Enable conntrack verification in health.json (health)"},
			{Name: "--expect-empty-aaaa", Type: "bool", Description: "Require empty AAAA replies in health.json (health)"},
			{Name: "--direct-url", Type: "url", Description: "Custom direct HTTPS probe URL (health)"},
			{Name: "--proxy-url", Type: "url", Description: "Custom proxy exit-IP HTTPS probe URL (health)"},
			{Name: "--lan-device", Type: "string", Repeatable: true, Description: "OpenWrt LAN bridge/device, default br-lan (routed)"},
			{Name: "--uplink", Type: "net:dev", Repeatable: true, Description: "OpenWrt uplink mapping, e.g. wan:eth1 (routed)"},
			{Name: "--anchor", Type: "string", Default: policy.DefaultMacOSAnchor, Description: "macOS PF anchor name (macos)"},
			{Name: "--tun-device", Type: "string", Description: "Explicit macOS proxy utun device (macos)"},
			{Name: "--tun-cidr", Type: "cidr", Default: policy.FakeIPPool.String(), Repeatable: true, Description: "IPv4 CIDR(s) used to auto-detect macOS proxy utun (macos)"},
			{Name: "--proxy-config", Type: "path", Description: "Mihomo/Clash Verge YAML path for auto-sync (macos)"},
			{Name: "--allow-lan", Type: "bool", Default: "true", Description: "Allow private LAN access on macOS (macos)"},
			{Name: "--block-lan-dns", Type: "bool", Default: "true", Description: "Block TCP/UDP 53 and 853 to LAN addresses on macOS (macos)"},
			{Name: "--allow-dhcp", Type: "bool", Default: "true", Description: "Allow DHCPv4 client traffic on macOS (macos)"},
			{Name: "--allow-awdl", Type: "bool", Description: "Allow Apple AWDL/AirDrop on macOS (macos)"},
			{Name: "--log-denied", Type: "bool", Default: "true", Description: "Emit pflog records for denied macOS egress (macos)"},
			{Name: "--output", Type: "path", Description: "Write output to file instead of stdout"},
			{Name: "--force", Type: "bool", Description: "Overwrite existing file when --output is set"},
			{Name: "--json", Type: "bool", Description: "Wrap result metadata as JSON (when writing to --output)"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch init profile --backend xray-core --output /root/gateway-profile.json",
			"clatch init profile --backend mihomo --mode tun",
			"clatch init policy --networks 192.0.2.0/24,198.51.100.10/32 --output /root/gateway-policy.json",
			"clatch init health --expected-exit 203.0.113.10 --conntrack --output /etc/clatch/health.json",
		},
	},
	{
		Name:        "schema",
		Group:       "setup",
		Summary:     "Print JSON Schemas for Clatch configuration files (works offline)",
		Usage:       []string{"clatch schema [--list] [NAME]"},
		Description: "Output Draft 2020-12 JSON Schema definitions for Clatch input files (install-profile, config, policy-source, health, openwrt, macos).",
		Flags: []flagSpec{
			{Name: "--list", Type: "bool", Description: "List available schema names"},
			{Name: "--json", Type: "bool", Description: "Output schema list as JSON"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch schema --list",
			"clatch schema install-profile",
			"clatch schema health",
		},
	},
	{
		Name:        "completion",
		Group:       "setup",
		Summary:     "Generate shell autocompletion script (bash, zsh, fish)",
		Usage:       []string{"clatch completion bash|zsh|fish"},
		Description: "Output a lightweight shell completion bridge backed by Clatch's built-in dynamic completion engine. Upgrades to the clatch binary automatically keep completions up to date.",
		Subcommands: []subcommandSpec{
			{Name: "bash", Summary: "Generate Bash completion script"},
			{Name: "zsh", Summary: "Generate Zsh completion script"},
			{Name: "fish", Summary: "Generate Fish completion script"},
		},
		Flags: []flagSpec{
			{Name: "--json", Type: "bool", Description: "Write completion script wrapped in JSON"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch completion bash > /etc/bash_completion.d/clatch",
			"eval \"$(clatch completion zsh)\"",
			"clatch completion fish > ~/.config/fish/completions/clatch.fish",
		},
	},
	{
		Name:      "install",
		Group:     "manage",
		Summary:   "Install Clatch on a Linux systemd gateway, OpenWrt router, or macOS host",
		Platforms: []string{"linux", "darwin"},
		Usage: []string{
			"clatch install plan [PROFILE|CONFIG] [--json]",
			"clatch install apply [PROFILE BACKUP | CONFIG] [--proto-dir DIR] [--trial SECS] [--json]",
			"clatch install confirm [BACKUP] [--config CONFIG] [--json]",
			"clatch install rollback [BACKUP] [--config CONFIG] [--json]",
			"clatch install recover [BACKUP] [--json]",
		},
		Description:  "Plan, apply, confirm, or roll back a Clatch installation. Supports Linux systemd gateways, routed-WAN OpenWrt routers, and macOS PF hosts (with automatic rollback timer).",
		Mutating:     true,
		RequiresRoot: true,
		Subcommands: []subcommandSpec{
			{Name: "plan", Summary: "Preview installation files and checks without modifying the system"},
			{Name: "apply", Summary: "Apply installation (with rollback timer on systemd and macOS hosts)"},
			{Name: "confirm", Summary: "Confirm a staged installation and disarm rollback timer"},
			{Name: "rollback", Summary: "Roll back an unconfirmed installation"},
			{Name: "recover", Summary: "Recover an interrupted systemd installation on boot (Linux)"},
		},
		Flags: []flagSpec{
			{Name: "--profile", Type: "path", Description: "Install profile JSON path (Linux systemd)"},
			{Name: "--backup", Type: "path", Description: "Absolute backup directory path (Linux systemd)"},
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Routed or macOS configuration path"},
			{Name: "--proto-dir", Type: "path", Default: "/lib/netifd/proto", Description: "Target netifd proto directory (OpenWrt)"},
			{Name: "--trial", Type: "int", Default: "600", Description: "Auto-rollback trial duration in seconds (macOS install apply)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch install plan /root/gateway-profile.json",
			"clatch install apply /root/gateway-profile.json /root/clatch-install",
			"clatch install plan",
			"clatch install apply",
			"clatch install confirm",
			"clatch install rollback",
		},
	},
	{
		Name:         "upgrade",
		Group:        "manage",
		Summary:      "Check for or safely self-upgrade the Clatch binary (GitHub Releases or local file)",
		Usage:        []string{"clatch upgrade [--check] [--to VERSION] [--from FILE] [--proxy URL] [--backup DIR] [--json]"},
		Description:  "Download the matching platform release from GitHub Releases, verify SHA256SUMS, smoke-test the binary, atomically replace the installed executable (Debian /usr/local/sbin/clatch, OpenWrt /usr/sbin/clatch, or current path), and verify live guard state with automatic rollback on failure.",
		Mutating:     true,
		RequiresRoot: false,
		Flags: []flagSpec{
			{Name: "--check", Type: "bool", Description: "Check latest GitHub release without downloading or modifying disk"},
			{Name: "--to", Type: "string", Description: "Target release tag (e.g. v0.1.2; default latest)"},
			{Name: "--from", Type: "path", Description: "Offline upgrade from a local clatch binary file"},
			{Name: "--proxy", Type: "url", Description: "HTTP/HTTPS/SOCKS5 proxy URL (also respects HTTPS_PROXY/ALL_PROXY)"},
			{Name: "--repo", Type: "string", Default: "3Craft/Clatch", Description: "GitHub repository owner/name"},
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file for live guard verification"},
			{Name: "--backup", Type: "path", Description: "Backup directory for previous binary"},
			{Name: "--force", Type: "bool", Description: "Re-apply even if version or checksum already matches"},
			{Name: "--skip-verify", Type: "bool", Description: "Skip live guard verification after replacing binary"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch upgrade --check",
			"clatch upgrade",
			"clatch upgrade --to v0.1.2",
			"clatch upgrade --proxy socks5://127.0.0.1:1080",
			"clatch upgrade --from /tmp/clatch-linux-arm64",
		},
	},
	{
		Name:         "uninstall",
		Group:        "manage",
		Summary:      "Preview or cleanly remove a Clatch installation",
		Usage:        []string{"clatch uninstall [--config CONFIG] [--keep-config] [--yes] [--json]"},
		Description:  "Without --yes, previews all services, hooks, TCX links, nftables/PF rules, and files that will be removed. Pass --yes to perform removal.",
		Mutating:     true,
		RequiresRoot: true,
		Platforms:    []string{"linux", "darwin"},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--keep-config", Type: "bool", Description: "Keep /etc/clatch configuration and policy files"},
			{Name: "--yes", Type: "bool", Description: "Execute removal (omit for dry-run preview)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:      "whitelist",
		Group:     "manage",
		Summary:   "Inspect or change direct whitelist IPs",
		Platforms: []string{"linux", "darwin"},
		Usage: []string{
			"clatch whitelist show [--all] [options]",
			"clatch whitelist add CIDR|IP... [--apply] [options]",
			"clatch whitelist remove CIDR|IP... [--apply] [options]",
			"clatch whitelist import --file PATH|- [--replace] [--apply] [options]",
			"clatch whitelist import --from-mihomo YAML [--resolve] [--dns IP] [--geoip DAT] [--geoip-code CN] [--replace] [--apply] [options]",
			"clatch whitelist refresh [--apply] [options]",
			"clatch whitelist restore BACKUP [--apply] [options]",
			"clatch whitelist recover BACKUP [options]",
		},
		Description:  "Preview or atomically apply whitelist changes using /etc/clatch/config.json. Auto-detects routed-WAN, macOS PF, or native v2rayA mode. Flags may appear before or after the subcommand.",
		Mutating:     true,
		RequiresRoot: true,
		Subcommands: []subcommandSpec{
			{Name: "show", Summary: "Show current direct whitelist entries"},
			{Name: "add", Summary: "Add IPv4 addresses or CIDRs to direct whitelist"},
			{Name: "remove", Summary: "Remove exact IPv4 addresses or CIDRs from direct whitelist"},
			{Name: "import", Summary: "Import whitelist entries from a file, stdin, Mihomo YAML, or geoip.dat"},
			{Name: "refresh", Summary: "Refresh native v2rayA GeoIP/approved policy snapshot"},
			{Name: "restore", Summary: "Restore native v2rayA whitelist from a backup directory"},
			{Name: "recover", Summary: "Recover an interrupted native v2rayA whitelist transaction"},
		},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file"},
			{Name: "--apply", Type: "bool", Description: "Commit the previewed change (omit for dry-run preview)"},
			{Name: "--all", Type: "bool", Description: "List all direct CIDRs instead of only /32 host entries (routed/macOS show)"},
			{Name: "--file", Type: "path", Description: "Import whitelist entries from file or - for stdin (import only)"},
			{Name: "--from-mihomo", Type: "path", Description: "Import proxy server IPv4s from a Mihomo/Clash Verge YAML file (import only)"},
			{Name: "--resolve", Type: "bool", Description: "Resolve Mihomo proxy server domains to IPv4 A records (with --from-mihomo)"},
			{Name: "--dns", Type: "addr[:port]", Description: "IPv4 DNS server for domain resolution or readiness check"},
			{Name: "--geoip", Type: "path", Description: "Explicit GeoIP database path (geoip.dat)"},
			{Name: "--geoip-code", Type: "string", Repeatable: true, Description: "GeoIP country/group code to import, default CN (import only)"},
			{Name: "--replace", Type: "bool", Description: "Replace existing entries instead of merging (import only)"},
			{Name: "--backups", Type: "path", Default: "/root/backups/gateway", Description: "Private backup root directory (native v2rayA)"},
			{Name: "--confdir", Type: "path", Description: "Override v2rayA configuration directory (native v2rayA)"},
			{Name: "--service", Type: "string", Description: "Override v2rayA systemd service name (native v2rayA)"},
			{Name: "--dns-server", Type: "addr[:port]", Description: "IPv4 DNS endpoint for readiness check (native v2rayA)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch whitelist show",
			"clatch whitelist add 198.51.100.10",
			"clatch whitelist add 198.51.100.10 --apply",
			"clatch whitelist remove 198.51.100.10 --apply",
		},
	},
	{
		Name:         "reload",
		Group:        "manage",
		Summary:      "Atomically hot-reload live policy maps/tables from policy.json",
		Usage:        []string{"clatch reload [CONFIG] [--config CONFIG] [--json]"},
		Description:  "Hot-reload active routed-WAN TCX eBPF LPM maps and nftables on Linux, or PF anchor/table and utun bindings on macOS.",
		Mutating:     true,
		RequiresRoot: true,
		Platforms:    []string{"linux", "darwin"},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration path"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
		Examples: []string{
			"clatch reload",
			"clatch reload --json",
		},
	},
	{
		Name:      "policy",
		Group:     "manage",
		Summary:   "Stage, commit, or roll back an approved standalone policy",
		LinuxOnly: true,
		Platforms: []string{"linux"},
		Usage: []string{
			"clatch policy stage CONFIG DIRECTORY SOURCE [--json]",
			"clatch policy commit CONFIG DIRECTORY [--json]",
			"clatch policy rollback CONFIG DIRECTORY [--json]",
		},
		Description:  "Run a two-phase policy update through the intersection of old and new CIDRs.",
		Mutating:     true,
		RequiresRoot: true,
		Subcommands: []subcommandSpec{
			{Name: "stage", Summary: "Stage a candidate policy source into a transaction directory"},
			{Name: "commit", Summary: "Commit a staged policy transaction"},
			{Name: "rollback", Summary: "Roll back a staged policy transaction"},
		},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Description: "Gateway configuration path (alternative to positional CONFIG)"},
			{Name: "--dir", Type: "path", Description: "Transaction directory (alternative to positional DIRECTORY)"},
			{Name: "--source", Type: "path", Description: "Candidate policy source JSON (for stage)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:         "diagnostic",
		Group:        "manage",
		Summary:      "Run restricted ping or traceroute",
		Usage:        []string{"clatch diagnostic ping|traceroute CONFIG [options]"},
		Description:  "Run ping or traceroute under the restricted diagnostic account allowed by the egress guard.",
		RequiresRoot: true,
		LinuxOnly:    true,
		Platforms:    []string{"linux"},
		Subcommands: []subcommandSpec{
			{Name: "ping", Summary: "Run restricted ICMP ping"},
			{Name: "traceroute", Summary: "Run restricted traceroute"},
		},
	},
	{
		Name:        "version",
		Group:       "inspect",
		Summary:     "Show Clatch build and CLI schema version",
		Usage:       []string{"clatch version [--short] [--json]", "clatch --version | -v | -V"},
		Description: "Display Clatch release version, VCS commit, build timestamp, target platform, embedded BPF status, and CLI schema version.",
		Flags: []flagSpec{
			{Name: "--short", Type: "bool", Description: "Print only the concise version string (e.g. v0.1.0 or dev+abc1234)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:        "nft",
		Group:       "advanced",
		Summary:     "Render the single-arm or routed-WAN IPv4 nftables guard ruleset (works offline)",
		Usage:       []string{"clatch nft render CONFIG [TUN_IFINDEX] [--json]"},
		Description: "Render the deterministic nftables ruleset from the gateway config and approved policy.",
		Subcommands: []subcommandSpec{
			{Name: "render", Summary: "Render nftables guard ruleset to stdout"},
		},
		Flags: []flagSpec{
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:        "pf",
		Group:       "advanced",
		Summary:     "Render macOS PF rules, LaunchDaemon plist, or stream pflog0 denied packets",
		Usage: []string{
			"clatch pf render [CONFIG] [--tun utunN] [--table-file PATH] [--main] [--json]",
			"clatch pf launchd [CONFIG] [--binary PATH] [--interval 3s] [--sync-mihomo] [--dns IP] [--output FILE]",
			"clatch pf log [--interface pflog0] [--limit N]",
		},
		Description: "Operate on macOS PF artifacts: render the guard anchor or non-invasive main PF wrapper (offline), generate a LaunchDaemon plist for `clatch watch`, or stream blocked egress packets from pflog0.",
		Subcommands: []subcommandSpec{
			{Name: "render", Summary: "Render macOS PF guard ruleset to stdout"},
			{Name: "launchd", Summary: "Generate a macOS LaunchDaemon plist for `clatch watch`"},
			{Name: "log", Summary: "Stream denied egress packets from pflog0 (macOS root)"},
		},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "macOS host guard configuration file"},
			{Name: "--tun", Type: "string", Repeatable: true, Description: "Trusted proxy utun interface (defaults to auto-detection on macOS)"},
			{Name: "--table-file", Type: "path", Description: "Reference an external PF table file instead of inline CIDRs"},
			{Name: "--main", Type: "bool", Description: "Render the non-invasive main PF wrapper instead of the anchor"},
			{Name: "--label", Type: "string", Default: policy.DefaultMacOSAnchor, Description: "LaunchDaemon plist Label (launchd)"},
			{Name: "--binary", Type: "path", Default: "/usr/local/bin/clatch", Description: "Installed clatch binary path (launchd)"},
			{Name: "--interval", Type: "duration", Default: "3s", Description: "Watchdog interval (launchd)"},
			{Name: "--sync-mihomo", Type: "bool", Description: "Enable Mihomo node sync in LaunchDaemon"},
			{Name: "--dns", Type: "ipv4", Default: "223.5.5.5", Description: "DNS server for resolving Mihomo domains (launchd)"},
			{Name: "--output", Type: "path", Description: "Write LaunchDaemon plist to file (launchd)"},
			{Name: "--force", Type: "bool", Description: "Overwrite existing output file (launchd)"},
			{Name: "--interface", Type: "string", Default: "pflog0", Description: "pflog interface (log)"},
			{Name: "--limit", Type: "int", Default: "0", Description: "Stop after N packets (log)"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output (render, launchd)"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json (render, launchd)"},
		},
	},
	{
		Name:         "watch",
		Group:        "manage",
		Summary:      "Continuously verify and self-heal macOS PF anchor and dynamic proxy utun",
		Usage:        []string{"sudo clatch watch [--config CONFIG] [--interval 3s] [--once] [--sync-mihomo] [--dns IP] [--json]"},
		Description:  "Poll macOS PF state and active proxy utun interfaces, automatically re-attaching the anchor or reloading when utun numbering changes, PF is flushed, or Mihomo proxy_config updates.",
		Mutating:     true,
		RequiresRoot: true,
		Platforms:    []string{"darwin"},
		Flags: []flagSpec{
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "macOS host guard configuration file"},
			{Name: "--interval", Type: "duration", Default: "3s", Description: "Reconciliation interval"},
			{Name: "--once", Type: "bool", Description: "Run a single verify+heal pass and exit"},
			{Name: "--sync-mihomo", Type: "bool", Description: "Watch proxy_config and sync new Mihomo node IPv4s automatically"},
			{Name: "--dns", Type: "ipv4", Description: "IPv4 DNS server for resolving Mihomo node domains (bypasses Fake-IP)"},
			{Name: "--json", Type: "bool", Description: "Emit JSON events"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:      "native",
		Group:     "advanced",
		Summary:   "Inspect or drive native v2rayA integration hooks",
		LinuxOnly: true,
		Platforms: []string{"linux"},
		Usage: []string{
			"clatch native inspect|bind|unbind CONFIG",
			"clatch native hook --stage STAGE [--transparent-type MODE] [--v2raya-confdir DIR] [--config CONFIG] [--check]",
		},
		Mutating:     true,
		RequiresRoot: true,
		Subcommands: []subcommandSpec{
			{Name: "inspect", Summary: "Inspect native v2rayA state"},
			{Name: "bind", Summary: "Bind native v2rayA TUN interface"},
			{Name: "unbind", Summary: "Unbind native v2rayA TUN interface"},
			{Name: "hook", Summary: "Invoke native v2rayA lifecycle hook"},
		},
		Flags: []flagSpec{
			{Name: "--stage", Type: "string", Description: "v2rayA lifecycle hook stage (hook)"},
			{Name: "--transparent-type", Type: "string", Description: "v2rayA transparent mode type (hook)"},
			{Name: "--v2raya-confdir", Type: "path", Description: "v2rayA configuration directory (hook)"},
			{Name: "--config", Type: "path", Default: policy.DefaultConfigPath, Description: "Gateway configuration file (hook)"},
			{Name: "--check", Type: "bool", Description: "Validate hook state without mutating rules (hook)"},
		},
	},
	{
		Name:         "tproxy",
		Group:        "advanced",
		Summary:      "Start or stop standalone IPv4 TPROXY interception",
		Usage:        []string{"clatch tproxy start CONFIG [PORT] [--json]", "clatch tproxy stop [--json]"},
		Mutating:     true,
		RequiresRoot: true,
		LinuxOnly:    true,
		Platforms:    []string{"linux"},
		Subcommands: []subcommandSpec{
			{Name: "start", Summary: "Start TPROXY interception"},
			{Name: "stop", Summary: "Stop TPROXY interception"},
		},
		Flags: []flagSpec{
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Default: "text", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		},
	},
	{
		Name:         "managed-tun",
		Group:        "advanced",
		Summary:      "Start or stop managed mihomo TUN interception",
		Usage:        []string{"clatch managed-tun start CONFIG", "clatch managed-tun stop"},
		Mutating:     true,
		RequiresRoot: true,
		LinuxOnly:    true,
		Platforms:    []string{"linux"},
		Subcommands: []subcommandSpec{
			{Name: "start", Summary: "Start managed TUN interception"},
			{Name: "stop", Summary: "Stop managed TUN interception"},
		},
	},
	{
		Name:      "bpf",
		Group:     "advanced",
		Summary:   "Low-level TCX eBPF link, map, and counter operations",
		LinuxOnly: true,
		Platforms: []string{"linux"},
		Subcommands: []subcommandSpec{
			{Name: "attach", Summary: "Attach single-arm TCX egress program"},
			{Name: "attach-wan", Summary: "Attach routed-WAN TCX egress program"},
			{Name: "prepare", Summary: "Prepare next TCX generation"},
			{Name: "replace", Summary: "Replace active TCX generation"},
			{Name: "prune", Summary: "Prune old TCX generation"},
			{Name: "verify", Summary: "Verify single-arm TCX attachment"},
			{Name: "verify-wan", Summary: "Verify routed-WAN TCX attachment"},
			{Name: "policy", Summary: "Update TCX policy map"},
			{Name: "stats", Summary: "Read TCX per-CPU counters"},
			{Name: "dump", Summary: "Dump active TCX policy map"},
			{Name: "detach", Summary: "Detach single-arm TCX attachment"},
			{Name: "detach-wan", Summary: "Detach routed-WAN TCX attachment"},
		},
		Usage: []string{
			"clatch bpf attach|attach-wan IFACE OBJECT PINS POLICY UID 0 [TUN]",
			"clatch bpf prepare OBJECT PINS POLICY UID 0 [TUN]",
			"clatch bpf replace IFACE ACTIVE_PINS NEXT_PINS",
			"clatch bpf prune IFACE ACTIVE_PINS OLD_PINS",
			"clatch bpf verify|verify-wan IFACE PINS",
			"clatch bpf policy PINS POLICY",
			"clatch bpf stats PINS",
			"clatch bpf dump PINS",
			"clatch bpf detach|detach-wan IFACE PINS",
		},
		Description:  "Operate directly on TCX interfaces and bpffs pin directories. Use - as OBJECT to load the embedded eBPF object.",
		Mutating:     true,
		RequiresRoot: true,
	},
}

var commandIndex = func() map[string]commandSpec {
	m := make(map[string]commandSpec, len(commandCatalog))
	for _, spec := range commandCatalog {
		m[spec.Name] = spec
	}
	return m
}()

func buildHelpManifest(topic string) (any, bool) {
	if topic == "" {
		return helpManifest{
			Tool:             "clatch",
			Version:          version,
			Platform:         runtime.GOOS + "/" + runtime.GOARCH,
			CLISchemaVersion: 1,
			Environment: map[string]string{
				"CLATCH_FORMAT": "Default output format when --json/--format is omitted (text or json)",
			},
			ExitCodes: exitCodeDocs,
			Commands:  commandCatalog,
		}, true
	}
	spec, ok := commandIndex[topic]
	if !ok {
		return nil, false
	}
	return map[string]any{
		"tool":               "clatch",
		"version":            version,
		"platform":           runtime.GOOS + "/" + runtime.GOARCH,
		"cli_schema_version": 1,
		"exit_codes":         exitCodeDocs,
		"command":            spec,
	}, true
}

func renderRootHelp() string {
	var out strings.Builder
	out.WriteString("Usage: clatch COMMAND [options]\n\n")
	switch runtime.GOOS {
	case "darwin":
		fmt.Fprintf(&out, "Platform note: running macOS PF host guard & offline verifier on %s/%s.\n", runtime.GOOS, runtime.GOARCH)
		out.WriteString("Offline commands: doctor, explain, config check, nft render, pf render/launchd, whitelist show/dry-run, init, schema, completion, upgrade, version, help.\n\n")
	case "linux":
	default:
		fmt.Fprintf(&out, "Platform note: running offline verifier on %s/%s.\n", runtime.GOOS, runtime.GOARCH)
		out.WriteString("Offline commands: doctor, explain, config check, nft render, pf render/launchd, whitelist show/dry-run, init, schema, completion, upgrade, version, help.\n\n")
	}
	out.WriteString("Inspect & diagnose\n")
	writeGroupHelp(&out, []string{"status", "health", "doctor", "explain", "stats", "guard verify", "config check", "version"})
	out.WriteString("\nSetup & schemas\n")
	writeGroupHelp(&out, []string{"init", "schema", "completion"})
	out.WriteString("\nManage a gateway / host guard\n")
	writeGroupHelp(&out, []string{"install", "upgrade", "uninstall", "whitelist", "reload", "watch", "policy", "diagnostic"})
	out.WriteString("\nAdvanced commands: bpf, nft, pf, native, tproxy, managed-tun.\n")
	out.WriteString("Global output options: --json, --format text|json, or CLATCH_FORMAT=json.\n")
	out.WriteString("Run `clatch COMMAND --help` for details, or `clatch help --json` for a machine-readable catalog.\n")
	return out.String()
}

func platformBadge(spec commandSpec) string {
	if len(spec.Platforms) == 0 {
		if spec.LinuxOnly && runtime.GOOS != "linux" {
			return " [Linux only]"
		}
		return ""
	}
	for _, p := range spec.Platforms {
		if p == runtime.GOOS {
			return ""
		}
	}
	if len(spec.Platforms) == 1 {
		switch spec.Platforms[0] {
		case "linux":
			return " [Linux only]"
		case "darwin":
			return " [macOS only]"
		}
	}
	return " [" + strings.Join(spec.Platforms, "/") + " only]"
}

func writeGroupHelp(out *strings.Builder, names []string) {
	for _, name := range names {
		spec, ok := commandIndex[name]
		if !ok {
			continue
		}
		summary := spec.Summary + platformBadge(spec)
		fmt.Fprintf(out, "  %-14s %s\n", spec.Name, summary)
	}
}

func renderCommandHelp(spec commandSpec) string {
	var out strings.Builder
	for i, u := range spec.Usage {
		if i == 0 {
			fmt.Fprintf(&out, "Usage: %s\n", u)
		} else {
			fmt.Fprintf(&out, "       %s\n", u)
		}
	}
	if spec.Description != "" {
		fmt.Fprintf(&out, "\n%s\n", spec.Description)
	} else if spec.Summary != "" {
		fmt.Fprintf(&out, "\n%s.\n", spec.Summary)
	}
	if badge := platformBadge(spec); badge != "" {
		fmt.Fprintf(&out, "\nPlatform note: this command is restricted to%s (current host: %s/%s).\n", badge, runtime.GOOS, runtime.GOARCH)
	}
	if len(spec.Flags) > 0 {
		out.WriteString("\nOptions:\n")
		for _, f := range spec.Flags {
			label := f.Name
			if f.Type != "" && f.Type != "bool" {
				label += " " + strings.ToUpper(f.Type)
			}
			desc := f.Description
			var meta []string
			if f.Default != "" {
				meta = append(meta, "default "+f.Default)
			}
			if f.Repeatable {
				meta = append(meta, "repeatable")
			}
			if len(meta) > 0 {
				desc += " (" + strings.Join(meta, ", ") + ")"
			}
			fmt.Fprintf(&out, "  %-24s %s\n", label, desc)
		}
	}
	if len(spec.Examples) > 0 {
		out.WriteString("\nExamples:\n")
		for _, ex := range spec.Examples {
			fmt.Fprintf(&out, "  %s\n", ex)
		}
	}
	return out.String()
}

func commandHelp(topic string) string {
	if topic == "" {
		return renderRootHelp()
	}
	spec, ok := commandIndex[topic]
	if !ok {
		return ""
	}
	return renderCommandHelp(spec)
}

var catalogValueFlags = func() map[string]bool {
	flags := map[string]bool{
		"config": true,
		"format": true,
		"nonce":  true,
		"trial":  true,
	}
	for _, spec := range commandCatalog {
		for _, f := range spec.Flags {
			if f.Type != "" && f.Type != "bool" {
				name := strings.TrimLeft(f.Name, "-")
				if name != "" {
					flags[name] = true
				}
			}
		}
	}
	return flags
}()

func topicFor(args []string) string {
	if filepath.Base(os.Args[0]) == "guardctl" {
		return "bpf"
	}
	var words []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			name, _, hasEq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if !hasEq && catalogValueFlags[name] && i+1 < len(args) {
				i++
			}
			continue
		}
		words = append(words, arg)
		if len(words) == 2 {
			break
		}
	}
	if len(words) >= 2 {
		if _, ok := commandIndex[words[0]+" "+words[1]]; ok {
			return words[0] + " " + words[1]
		}
	}
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

func helpTopic(args []string) (string, bool) {
	if len(args) == 0 {
		return topicFor(args), true
	}
	if args[0] == "help" {
		return topicFor(args[1:]), true
	}
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--help" || arg == "-h" {
			return topicFor(args[:i]), true
		}
	}
	return "", false
}
