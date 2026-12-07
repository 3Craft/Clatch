# Operating Clatch with AI Agents

Clatch is designed for both human operators and autonomous coding/ops agents.
This guide summarizes the machine-readable CLI contract, discovery commands,
and safety boundaries.

## Machine Contract

- **Structured JSON everywhere**: Pass `--json` (or `--format json`), or export
  `CLATCH_FORMAT=json` in the agent environment.
- **Deterministic failure output**: In JSON mode, failures, invalid arguments,
  and unsupported-platform calls emit a single valid JSON object on stdout
  containing `error`, `passed: false`, and `error_detail` (`code`, `message`,
  `hint`, `retryable`, `next_steps`).
- **Exit codes**:
  - `0`: Success (`clatch status` without `--strict` returns `0` even when `degraded` or `pending`; pass `--strict` to fail non-healthy states).
  - `1`: Operation or verification check failed, or platform-restricted command called on an unsupported OS (`UNSUPPORTED_PLATFORM`, e.g. Linux-only commands on macOS or macOS-only commands such as `watch` / `pf log` on Linux).
  - `2`: Invalid CLI arguments or unknown command.

## Zero-Hallucination Discovery

Do not guess flags or JSON schema fields. Query the binary directly (works on
both Linux and macOS):

```sh
# Full CLI catalog (commands, flags, defaults, mutating/root/platform metadata, exit codes)
clatch help --json

# Single command metadata
clatch help whitelist --json

# Build version and embedded BPF capability
clatch version --json

# Strict JSON Schemas (Draft 2020-12) for every Clatch config file
clatch schema --list --json
clatch schema install-profile
clatch schema config
clatch schema policy-source
clatch schema health
clatch schema openwrt
clatch schema macos
```

## Offline Verification & macOS Host Guard

On macOS or any non-Linux workstation, agents can validate configs, render
nftables/PF rules, explain LPM policy decisions, and generate templates offline:

```sh
CLATCH_FORMAT=json clatch doctor --profile ./gateway-profile.json --config ./config.json
CLATCH_FORMAT=json clatch config check ./config.json
CLATCH_FORMAT=json clatch nft render ./config.json
CLATCH_FORMAT=json clatch pf render ./macos.json --tun utun1024
CLATCH_FORMAT=json clatch explain 1.1.1.1 --config ./config.json
CLATCH_FORMAT=json clatch config check ./openwrt.json
```

On macOS hosts running a `platform: "macos"` config, agents can also inspect and
manage the live PF guard using the same top-level commands (`status`, `guard
verify`, `explain --live`, `stats`, `health`, `whitelist`, `reload`, `watch`,
`install plan|apply|confirm|rollback`, `uninstall`).

## Read-Only Triage Playbook (Linux Gateway)

Start with non-destructive inspection commands before proposing any change:

```sh
CLATCH_FORMAT=json clatch doctor
CLATCH_FORMAT=json clatch status
CLATCH_FORMAT=json clatch config check
CLATCH_FORMAT=json clatch guard verify
CLATCH_FORMAT=json clatch explain 1.1.1.1 --live
CLATCH_FORMAT=json clatch stats
CLATCH_FORMAT=json clatch health
```

For OpenWrt / routed-WAN gateways, the same top-level commands read `/etc/clatch/config.json` automatically:

```sh
CLATCH_FORMAT=json clatch status
CLATCH_FORMAT=json clatch whitelist show
CLATCH_FORMAT=json clatch explain 198.18.0.1 --live
CLATCH_FORMAT=json clatch stats
CLATCH_FORMAT=json clatch health
```

To update OpenWrt direct whitelist entries atomically (writes `policy.json` and hot-reloads active TCX eBPF maps and nftables without detaching uplinks):

```sh
clatch whitelist add 203.0.113.10 --json
clatch whitelist add 203.0.113.10 --apply --json
clatch whitelist remove 203.0.113.10 --apply --json
clatch reload --json
```

## Safe Mutation Playbooks

### 1. Fresh Linux systemd installation (`ifupdown` or `systemd-networkd`)

1. Generate starter files (or validate user-provided ones):
   ```sh
   clatch init profile --backend xray-core --output /root/gateway-profile.json --json
   clatch init policy --output /root/gateway-policy.json --json
   ```
2. Run full non-destructive preflight checks:
   ```sh
   clatch doctor --profile /root/gateway-profile.json --json
   clatch install plan /root/gateway-profile.json --json
   ```
3. Apply with a persistent local backup directory (arms automatic rollback timer):
   ```sh
   clatch install apply /root/gateway-profile.json /root/clatch-install --json
   ```
   The JSON output includes `confirm_command`, `rollback_command`, `network_stack`, and `rollback_timer`.
4. Verify before confirming:
   ```sh
   clatch guard verify --json
   clatch health --json
   clatch install confirm --json
   ```

### 2. Upgrade & Uninstall

```sh
# Check latest GitHub Release or safely self-upgrade (auto-restores previous binary if verify fails)
clatch upgrade --check --json
clatch upgrade --json
clatch upgrade --to v0.1.3 --proxy socks5://127.0.0.1:1080 --json
clatch upgrade --from /tmp/clatch-linux-amd64 --json

# Dry-run uninstall preview first, then confirm explicitly with --yes
clatch uninstall --json
clatch uninstall --yes --json
```

### 3. OpenWrt installation

```sh
clatch config check --json
clatch install plan --json
clatch install apply --json
```

### 4. Whitelist and controlled CN GeoIP updates

Across Linux systemd gateways, OpenWrt routers, and macOS hosts, always preview first (dry run is the default), review diffs and `guardrails`, then commit with `--apply`:

```sh
# Extract upstream proxy server IPs automatically and update live guard + capture tables
clatch whitelist import --from-proxy /etc/sing-box/config.json --apply --json
clatch whitelist add 203.0.113.10 --apply --json

# Guarded CN GeoIP refresh (preserves custom/proxy-node/LAN entries, verifies SHA-256)
clatch whitelist refresh --geoip /etc/clatch/geoip.dat --json
clatch whitelist refresh --source v2fly --proxy socks5://127.0.0.1:1080 --apply --json

# Or drive the two-phase intersection transaction manually:
clatch policy stage /etc/clatch/config.json /root/policy-tx /root/new-policy.json --json
# Update proxy routing to match, verify DNS/health, then commit or roll back:
clatch policy commit /etc/clatch/config.json /root/policy-tx --json
```

### 6. macOS PF host guard

1. Generate policy and macOS host config (write under `/etc/clatch/` with `sudo`):
   ```sh
   sudo clatch init policy --from-mihomo ~/path/to/clash-verge.yaml --resolve --dns 223.5.5.5 --output /etc/clatch/policy.json --json
   sudo clatch init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json --json
   ```
2. Validate config, PF syntax, and plan non-destructively:
   ```sh
   clatch doctor --json
   clatch install plan --json
   ```
3. Apply with automatic rollback watchdog (`--trial 600`), verify, and confirm:
   ```sh
   sudo clatch install apply --trial 600 --json
   sudo clatch guard verify --json
   clatch health --json
   sudo clatch install confirm --json
   ```
4. Update direct whitelist or `dns_upstreams` and live-reload (or run `watch` / `pf launchd`):
   ```sh
   sudo clatch whitelist import --from-mihomo ~/path/to/clash-verge.yaml --resolve --dns 223.5.5.5 --apply --json
   sudo clatch reload --json
   sudo clatch pf launchd --sync-mihomo --output /Library/LaunchDaemons/com.clatch.guard.plist --json
   ```
   Note: `clatch pf log` streams raw `tcpdump` output from `pflog0` and intentionally rejects `--json` (exit code `2`).

## Hard Safety Boundaries

- Never flush nftables or detach pinned TCX links to "work around" a blocked IP;
  use `clatch explain <IP> --live` to diagnose and update the approved policy cleanly.
  When temporary maintenance genuinely requires suspending egress enforcement, use
  `clatch pause [--for 15m] [--stop-capture] [--persist] [--reason "..."]` and
  `clatch resume` instead of stopping `clatch-guard.service` or manually editing firewall tables.
- On macOS, never run `pfctl -d` or manually edit `/etc/pf.conf` to bypass the
  guard; use `sudo clatch install rollback` or update `policy.json` / `dns_upstreams`
  and run `sudo clatch reload`.
- Never pass `--yes` to `clatch uninstall` without inspecting the dry-run preview first.
- Never delete an unconfirmed install backup directory before `confirm` succeeds.
