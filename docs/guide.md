# Clatch installation and operations guide

[Project overview](../README.md) · [简体中文指南](guide.zh_CN.md)

**Install**  [Requirements](#requirements) · [Linux gateway](#linux) · [OpenWrt router](#openwrt) · [macOS host](#macos) · [Windows host](#windows)

**Desktop**  [Using Clatch](#desktop) · [Linux gateway](#linux-desktop) · [Mac app](#macos-menu) · [Windows app](#windows-desktop) · [Upgrade and rollback](#desktop-rollback) · [Desktop development](../apps/desktop/README.md)

**Operate**  [Status and diagnostics](#operations) · [Health checks](#health) · [Direct whitelist](#whitelist) · [Upgrade and uninstall](#upgrade)

**Reference**  [CLI](#cli) · [Build from source](#build) · [Verification](#verification)

Clatch protects Linux proxy gateways (systemd and OpenWrt), Macs and Windows PCs. On Linux, `nftables` and a pinned TCX eBPF egress program enforce
approved direct destinations independently so the kernel keeps protection
attached across process exits and `nftables` reloads. On macOS, a dedicated PF
anchor (`work.ontology.clatch.guard`) enforces fail-closed IPv4 egress with automatic
`utun` tracking and rollback timers. On Windows, persistent Windows Filtering Platform (WFP) filters restrict direct connections across all interfaces.

```
LAN clients ─▶ Proxy (TPROXY / TUN) ─▶ nftables guard ─▶ TCX eBPF egress ─▶ WAN
                                            │                  │
                                     drops unapproved   independent kernel
                                     direct egress      fail-closed LPM check
```

Clatch uses Go for configuration, kernel state, and operations, and C for the
eBPF packet classifier. The desktop clients for macOS, Windows and Linux single-arm gateways share a MyGo interface. Project source is licensed under GPL-2.0-only. Dependencies retain their upstream licenses.

<a id="requirements"></a>

## Prerequisites

- **Linux kernel 6.6 or newer** with pinned TCX eBPF support and `bpffs`.
- **Host utilities**: `nft`, `ip`, `tc`, `sysctl` (plus `conntrack` for optional
  `clatch health --conntrack`).
- **Linux systemd gateway target** (Debian 13+, Ubuntu 24.04+/26.04+, etc.):
  static IPv4 configured via either `ifupdown` (`/etc/network/interfaces`) or
  `systemd-networkd` / Netplan, `systemd`, `ping`, `traceroute`, and one
  supported proxy core backend (`xray-core`, `v2ray-core`, `mihomo` TPROXY/TUN,
  `sing-box` TPROXY/TUN, or `generic` TPROXY/TUN obeying `SO_MARK=128`;
  Managed-TUN backends use `clatch-tun`).
- **OpenWrt target** (25.12+): `netifd`, `firewall4`, `ip-full`, `tc-tiny`, and
  optionally `kmod-nft-tproxy` for LAN capture.
- **macOS host guard & offline verifier**: `clatch` ships native macOS binaries
  (`clatch-darwin-arm64` / `clatch-darwin-amd64`, or build locally via `make`)
  both as a fail-closed PF host guard (`init macos`, `install`, `status`,
  `guard verify`, `explain --live`, `reload`, `watch`, `pf render/launchd/log`,
  `stats`, `health`, `whitelist`, `upgrade`, `uninstall`) and as an offline
  validator/renderer for Linux and OpenWrt configs (`config check`, `nft render`,
  `explain`, `schema`, `doctor`). Linux-only TCX/nftables commands display a clear
  platform hint.
- **Windows x64 or ARM64** needs a local HTTP or SOCKS proxy and administrator access to change WFP filters. You can edit the whitelist without elevation.
- **IPv4-only egress**: public IPv6 egress is intentionally disabled.

Run `clatch doctor` on Linux, OpenWrt or macOS to check prerequisites. For Windows, see [preview and verify](#windows-cli).

<a id="linux"></a>

## Quickstart (Linux systemd gateway)

Prepare your static IPv4 interface (`ifupdown` or `systemd-networkd`) and proxy
service first, then:

```sh
# 1. Generate starter profile and policy files (auto-detects local IPv4 network on Linux)
./clatch-linux-amd64 init profile --backend xray-core --output /root/gateway-profile.json
./clatch-linux-amd64 init policy --output /root/gateway-policy.json

# 2. Edit both files for your proxy paths and approved direct CIDRs, then check readiness
./clatch-linux-amd64 doctor --profile /root/gateway-profile.json

# 3. Review the installation plan (no changes written yet)
./clatch-linux-amd64 install plan /root/gateway-profile.json

# 4. Apply with a persistent local backup directory (arms a 10-minute rollback timer)
./clatch-linux-amd64 install apply /root/gateway-profile.json /root/clatch-install

# 5. Verify guard enforcement and DNS/HTTPS health, then confirm
clatch guard verify
clatch health
clatch install confirm
```

Example templates for all supported backends are provided in `deploy/debian/`:
- [standalone.example.json](../deploy/debian/standalone.example.json) (Xray TPROXY)
- [mihomo-tun.example.json](../deploy/debian/mihomo-tun.example.json) (Mihomo managed TUN, `device: clatch-tun`)
- [singbox-tproxy.example.json](../deploy/debian/singbox-tproxy.example.json) (sing-box TPROXY, `default_mark: 128`)
- [singbox-tun.example.json](../deploy/debian/singbox-tun.example.json) (sing-box managed TUN, `interface_name: clatch-tun`)
- [generic-tproxy.example.json](../deploy/debian/generic-tproxy.example.json) (Generic contract TPROXY, `tproxy_port` + `SO_MARK=128`)
- [policy.example.json](../deploy/debian/policy.example.json) (Standalone CIDR policy source)
- [health.example.json](../deploy/debian/health.example.json) (Health check defaults)

`install apply` leaves an originally stopped proxy service stopped; start it and
verify DNS before confirming. To roll back manually (even after confirmation):

```sh
/root/clatch-install/clatch-recover install rollback /root/clatch-install
```

<a id="upgrade"></a>

### Upgrade and Uninstall

```sh
# Check latest GitHub Release or safely self-upgrade with SHA-256 verification and auto-rollback
clatch upgrade --check
clatch upgrade
clatch upgrade --to v0.1.3 --proxy socks5://127.0.0.1:1080
clatch upgrade --from /tmp/clatch-linux-amd64

# Preview uninstall actions (dry run), then remove cleanly with --yes
clatch uninstall
clatch uninstall --yes
clatch uninstall --keep-config --yes
```

<a id="operations"></a>

## Inspect, Diagnose, and Operate

On Linux, OpenWrt and macOS, these commands default to `/etc/clatch/config.json` (override with
`--config`), print human-readable output by default, and emit structured JSON
with `--json` or `CLATCH_FORMAT=json`.

```sh
clatch status                       # Local service, guard, policy, tunnel & pending state
clatch doctor                       # Full non-destructive host & config readiness checklist
clatch guard verify                 # Verify live nftables ruleset and pinned TCX program
clatch config check                 # Validate config.json and approved policy capacity
clatch explain 1.1.1.1 --live       # Explain why an IP is allowed direct egress or blocked
clatch stats                        # Show TCX allow/deny packet counters
clatch health                       # Run UDP/TCP DNS and direct/proxied HTTPS probes
clatch pause                        # Temporarily pause guard for 15m (auto-resumes; resets on reboot)
clatch pause --for 1h --reason "debug"
clatch pause --until-resume --persist --stop-capture
clatch resume                       # Restore guard enforcement (and any paused capture) immediately
```

`clatch pause` works uniformly across Linux systemd gateways, OpenWrt routed routers, and macOS hosts without breaking `systemd` dependencies, UCI `netifd` protocols, or `launchd` watch loops. By default it pauses only the egress guard for 15 minutes (stored in ephemeral runtime state so a reboot returns to fail-closed). Pass `--for <duration>` to adjust the auto-resume timer, `--until-resume` to pause indefinitely, `--persist` to keep the pause across reboots, and `--stop-capture` to also stop Clatch-managed TPROXY/TUN capture and restore it on `clatch resume`.

### Explain an outbound connection

```sh
clatch explain 192.168.1.1 --proto udp --port 53 --source-port 54321 --interface en0 --json
clatch explain 192.168.1.1 --proto tcp --port 443 --interface en0 --live
clatch windows explain 192.0.2.1 --config windows.json --proto tcp --port 443
```

Supply an IP for an address lookup. TCP and UDP require a destination port. The source port and outgoing interface are optional. On Mac, loopback and trusted tunnel rules come first. With LAN DNS protection enabled, TCP and UDP ports 53 and 853 to LAN addresses are blocked before LAN access, configured upstreams and direct exceptions. An address alone can leave a port-specific exception undecided.

`verdict` describes the configured policy. When available, `config_origins` identifies static, GeoIP, synced node or Windows loopback grants. With `--live`, compare `live_verdict` and `live_matches_config`. Mac checks the PF direct table and the loaded tunnels for a utun query, simulating other conditions from configuration. Linux reads TCX policy. Windows evaluates a file offline for protected adapters regardless of port. The lookup sends no probe to the address. It cannot verify the entire kernel ruleset, routes or existing connections.

<a id="health"></a>

### Health probes (`health.json`)

`clatch health` reads defaults from the sibling `health.json` next to
`config.json` (for example `/etc/clatch/health.json`). Explicit CLI flags
override saved values.

```json
{
  "expected_exits": ["203.0.113.10"],
  "conntrack": true,
  "direct_url": "https://www.baidu.com/",
  "proxy_url": "https://ip.fm/myip",
  "dns_probes": [
    {"domain": "www.baidu.com", "type": "A"},
    {"domain": "ip.fm", "type": "A"},
    {"domain": "www.google.com", "type": "A"},
    {"domain": "www.google.com", "type": "AAAA"}
  ]
}
```

- When `config.json` has one local IPv4 address, `health` uses it on port 53 as
  the default DNS endpoint unless `dns` or `--dns` is set.
- `direct_url`, `proxy_url`, and `dns_probes` are optional; omit them to use
  Clatch's built-in defaults, or customize them for your region and routing rules.
- Run health probes from a host whose traffic follows the gateway under test.
  On the gateway itself, `--conntrack` verifies tracked HTTPS flows (including
  TUN reply tuples).

<a id="whitelist"></a>

### Whitelist and CN GeoIP updates

Preview an exact removal with `clatch whitelist remove 192.0.2.1/32 --json`, or stop syncing a Mac node with a preview of `clatch whitelist unfollow node.example.org --json`. Substitute your actual entry and leave out `--apply`. The preview counts distinct IPv4 addresses losing direct grants in `impact.revoked_ipv4`, those still covered in `retained_ipv4`, and remaining grants in `entries[].covered_by`. The desktop uses its list snapshot or the Windows draft and flags missing evidence. The list can change before application. The preview does not inspect live rules, routes or active connections.

Across Linux systemd gateways, OpenWrt routed-WAN routers, and macOS hosts,
`clatch whitelist` is dry-run by default and applies atomically with `--apply`
(updating `policy.json`, live eBPF/nftables or PF guard, and active TPROXY/TUN
capture tables):

```sh
clatch whitelist show
clatch whitelist add 198.51.100.10/32 --apply
clatch whitelist import --from-proxy /etc/sing-box/config.json --apply
clatch whitelist import --file /root/direct-cidrs.txt --apply

# Controlled CN GeoIP refresh (preserves custom/proxy-node/LAN entries, enforces
# SHA-256 verification, /7 supernet block, minimum prefix count, and churn guardrails):
clatch whitelist refresh --geoip /usr/local/share/xray/geoip.dat
clatch whitelist refresh --geoip /usr/local/share/xray/geoip.dat --apply
clatch whitelist refresh --source v2fly --proxy socks5://127.0.0.1:1080 --apply
clatch whitelist refresh --source loyalsoldier --save-geoip /etc/clatch/geoip.dat --apply
```

To protect an update against concurrent refreshes, pass the `sources.geoip_state_sha256` value from `clatch whitelist show --json` to `clatch whitelist refresh --expect-geoip-state HASH` along with the source options. The CLI checks the snapshot under the policy lock before applying the update.

Manual two-phase intersection transactions remain available for Linux gateways:

```sh
clatch policy stage /etc/clatch/config.json /root/policy-tx /root/new-policy.json
clatch policy commit /etc/clatch/config.json /root/policy-tx
```

<a id="cli"></a>

## CLI Design: Human-Friendly and Agent-Friendly

- **Dual-mode output**: Clean aligned text by default; add `--json`,
  `--format json`, or set `CLATCH_FORMAT=json` for strict machine-readable JSON
  on every command (including structured error envelopes on failure).
- **Self-describing CLI**:
  - `clatch version --json` reports build version, target, and embedded BPF status.
  - `clatch help --json` (and `clatch help COMMAND --json`) exports the full
    command catalog, flags, defaults, mutating/root/platform metadata, and exit codes.
  - `clatch schema --list` and `clatch schema <NAME>` print Draft 2020-12 JSON
    Schemas for `install-profile`, `config`, `policy-source`, `health`,
    `openwrt` (alias `routed`), `macos`, and `windows`.
  - `clatch completion bash|zsh|fish` generates dynamic shell completion bridges.
- **Cross-platform support (Linux & macOS)**:
  - Run `config check`, `nft render`, `pf render/launchd`, `explain` (offline on
    any host; `--live` against Linux TCX or macOS PF), `whitelist show`/dry-run,
    `init`, `schema`, `completion`, `upgrade`, `doctor`, `version`, and `help`
    across platforms.
  - Official GitHub Releases publish static Linux (`amd64`, `arm64`, `armv7`,
    `riscv64`) and macOS (`arm64`, `amd64`) binaries with `SHA256SUMS` so
    `clatch upgrade` works online on both Linux and macOS.
  - On macOS, live PF host guard commands run natively when configured with a
    `macos` config (`clatch init macos`). Platform-restricted commands exit
    cleanly with exit code `1` and an `UNSUPPORTED_PLATFORM` hint.
- **Exit codes**: `0` succeeded (`status` without `--strict` returns `0` even on
  degraded reports; add `--strict` to fail non-healthy states), `1` check or
  operation failed (or unsupported platform), `2` invalid arguments or unknown
  command.

Use [`clatch windows`](#windows-cli) for the Windows host guard. Run `clatch help --json` and `clatch schema --list --json` for machine-readable CLI and config contracts.

<a id="openwrt"></a>

## Set up an OpenWrt router

The routed WAN profile uses `netifd`, `firewall4`, `ip-full`, and `tc-tiny` on a
kernel with pinned TCX egress support. It is intentionally IPv4-only. Run the
proxy as a separate service and add each proxy server endpoint to the direct
policy.

1. Install the static release binary matching your router architecture
   (`clatch-linux-amd64` for `x86/64`, `clatch-linux-arm64` for `aarch64`,
   `clatch-linux-armv7` for 32-bit ARMv7, or `clatch-linux-riscv64` for
   `riscv64`) as `/usr/sbin/clatch`, then generate and validate the
   configuration files:
   ```sh
   clatch init routed --lan-device br-lan --lan 192.168.56.0/24 --uplink wan:eth1 --output /etc/clatch/config.json
   clatch init policy --networks 198.18.0.1/32,198.18.0.3/32 --output /etc/clatch/policy.json
   clatch config check
   ```
   See also [deploy/openwrt/openwrt.example.json](../deploy/openwrt/openwrt.example.json)
   and [deploy/openwrt/policy.example.json](../deploy/openwrt/policy.example.json).
   Use `unmanaged_egress_devices` for interfaces whose egress remains under the
   existing firewall (for example, a primary uplink during a guarded backup trial).
2. Install the embedded `netifd` protocol handlers (`clatch_static.sh` and
   auto-generated `clatch_dhcp.sh`; standalone shell references are also kept in
   `deploy/openwrt/clatch_static.sh` and `deploy/openwrt/generate-dhcp.sh`):
   ```sh
   clatch install plan
   clatch install apply
   ```
3. From the local console, configure each external IPv4 interface with
   `proto=clatch_static` or `proto=clatch_dhcp` and its exact UCI `device`.
   Disable separate WAN IPv6 interfaces and flow offloading before bringing up
   guarded uplinks.
4. Inspect, verify, and manage the direct whitelist using the same top-level commands as Linux gateways (both default to `/etc/clatch/config.json`):
   ```sh
   clatch status
   clatch guard verify
   clatch whitelist show
   clatch whitelist add 203.0.113.10 --apply
   clatch whitelist remove 203.0.113.10 --apply
   clatch reload
   clatch explain 198.18.0.1 --live
   clatch stats
   clatch health
   ```

   USB reconnects can reuse the device name with a new interface index.
   After successful guard preparation (including DHCP renew) and on netifd
   teardown, Clatch checks configured WAN pins under the routed lock. Only
   detached TCX egress links with verified program and map identities are
   collected. Shared, unknown and current uplink pins are preserved.
   Collection errors do not relax the guard or block DHCP. Install the
   updated protocol scripts with `clatch install apply` to enable teardown GC.

   Check `clatch status --json` under `details.wan_pins` or run `clatch doctor`.
   Use `clatch guard gc --dry-run --json` to inspect individual decisions
   (preview is the default). Use `clatch guard gc --apply` to rescan and
   collect. Interrupted removals under `clatch-gc-*` are revalidated on retry.
   Inspect skipped paths and reasons before taking further action.

5. For LAN TCP and UDP capture, install `kmod-nft-tproxy` and configure a
   transparent listener on `127.0.0.1`:
   ```sh
   clatch tproxy start /etc/clatch/config.json 12345
   clatch tproxy stop
   ```

<a id="desktop"></a>

## Using the desktop app

**Protection** shows the protection status, connectivity checks, address lookup, and system rules on one page. **Verify rules** reads system state. **Check connection** separately issues DNS and HTTPS requests. Default targets are `www.baidu.com` and `ip.fm`. Some platforms support configured targets. Policy can intentionally block the direct test. Missing evidence of a proxy exit can leave the proxy test untested. Check your everyday apps as well.

Enter an IPv4 or IPv6 address under **Can this address connect directly?** on the **Protection** page. Select TCP or UDP and enter a destination port for a connection lookup. Mac and Linux compare the live rule with the configured policy. Windows uses the current draft, including unapplied edits. **Review in list** only fills in the address. Allowing a network affects all apps and ports, including clients behind a Linux gateway.

On Mac, **System rules** lists every proxy tunnel allowed by the active PF rules. If detected interfaces and loaded rules disagree, the list follows the loaded rules. **None** means no tunnel is allowed. A dash means Clatch could not verify the list.

In the Mac and Windows block log, select **Grouped**. Clatch searches individual events first and groups by process and PID, source IP, destination IP and port, protocol, interface and rule or filter ID. Retries with different source ports can share one row. **Events** opens matching records. **Explain** checks the latest matching event and falls back to an address lookup when ports are unavailable. The original event stays separate from the current lookup, which uses the draft on Windows. Counts cover the latest 500 records retained by this window.

On Mac you can also enter a domain. **Look up** or Enter uses system DNS and checks each public IPv4 address. Clatch rejects answers containing nonpublic or Fake-IP addresses or more than eight addresses. A lookup leaves preferences and rules unchanged. An allowed address does not guarantee that the website is reachable.

Domain results can offer **Allow IP…** or a rules reload. Each requires confirmation. To sync a proxy domain you control, enable the watch service under **Settings → Protection**, look up the domain and confirm **Follow domain…**. This trusts future public IPv4 answers from system DNS. Manage or stop synced domains under **Direct list** or directly in a lookup result.

On macOS and Windows, **Direct list → Import from local proxy…** reads server addresses and node names from Clash Verge, Mihomo Party (Clash Party) and FlClash without saving subscription links or credentials. When multiple clients have usable configurations, choose a source. Activate the desired profile in the proxy client and refresh after switching profiles. Filter by node name, domain, or IP. On an already configured Mac, choose **Look up** to resolve an individual domain. On Windows, public IPv4 servers can be added directly to the draft.

Use **System rules** on the **Protection** page to verify protection and review the protected scope. On macOS, Clatch protects all network interfaces on the Mac while allowing the detected proxy tunnel. Mac and Windows collect blocks while the log window is open and clear them on close. Linux shows the gateway’s cumulative drop count when available.

Choose **Pause protection** on **Protection** (or from the tray / menu bar) to pick a pause duration (5, 15, 30, or 60 minutes, or a custom number of minutes) directly in the confirmation dialog. Open the gear for language, appearance, login, notifications, the Mac watch service, and desktop updates. Login starts the client.

Both icons are visible by default. In **Settings**, you can hide the Dock icon and turn off the menu bar icon independently. Changes take effect immediately and persist across launches. On macOS, closing all windows while the menu bar icon is enabled also hides the Dock icon until you reopen a window. On Windows, these options control the taskbar and system tray icons. On Ubuntu, hiding the Dock icon works only on X11 and has no effect on Wayland. The top bar icon requires AppIndicator or another compatible tray host.

Use the tray or menu bar to check connectivity, pause or resume, and open the list or settings. With the tray icon off or unavailable, Clatch shows its window at login and quits when you close the main window. On Linux, use the tray menu at least once before closing to keep the client running. If both icons are hidden, launch Clatch again to restore a minimized window.

| Action | macOS | Windows / Linux |
| --- | --- | --- |
| Protection, direct list | ⌘1, ⌘2 | Ctrl+1, Ctrl+2 |
| Settings | ⌘, | Ctrl+, |
| Search the direct list or focus the lookup field on Protection | ⌘F | Ctrl+F |
| Verify rules | ⌘R | Ctrl+R |
| Cancel a confirmation, close a dialog, or return to Protection | Esc | Esc |

[Settings](./assets/desktop/settings-en.png), [Pause](./assets/desktop/paused-en.png) and [Setup](./assets/desktop/setup-en.png) show sample data. The operating system draws the window controls separately.

<a id="linux-desktop"></a>

### Linux gateway desktop app

Use the app on a local systemd single-arm gateway with GTK 4.14 or newer, a Vulkan driver or software renderer, `pkexec` and a desktop polkit authentication agent. Choose `clatch-desktop-linux-amd64.tar.gz` or `clatch-desktop-linux-arm64.tar.gz` for your CPU and check the archive against the same release’s `SHA256SUMS`. Alternatively, run `make linux-desktop` in the repository. This example uses amd64.

```sh
tar -xzf clatch-desktop-linux-amd64.tar.gz
cd clatch-desktop-linux-amd64
./install.sh --check
sudo ./install.sh
clatch-desktop
```

Launch the app as your regular user. The script installs the app, desktop entry, icon, restricted helper and a private installer CLI. Existing gateway installations and configurations stay intact. For an installed gateway, choose **Authorize verification** and **Refresh** in the direct list. Approve explicit reads, lookups, probes and changes through the system prompt. List edits apply immediately after confirmation and authorization.

For a new gateway, have an administrator [prepare and check](#linux) `/root/gateway-profile.json`, the policy and proxy configuration. The files and parent directories must be root-owned with no group or other write access. Leave `/usr/local/sbin/clatch` and `/root/clatch-install` unused. From the local console, choose **Open setup**, review the interface, network and proxy settings, then confirm a 10-minute trial. The system schedules rollback for unconfirmed trials. Run the connection check and test client devices. Once rules are verified and probe results are available, choose **Keep protection…** and confirm, or **Roll back…**. Rollback preserves backups and may retain emergency protection. Have the administrator review recovery and backups before retrying. Manage trials with other backup paths through their original installer.

[View the Linux gateway](./assets/desktop/linux-en.png)

<a id="macos"></a>

## macOS Host Guard (PF)

On macOS, Clatch enforces fail-closed IPv4 egress via a non-invasive PF anchor
(`work.ontology.clatch.guard`, leaving `/etc/pf.conf` untouched) that permits loopback,
configured LAN/DHCP, approved direct CIDRs (`<clatch_direct4>`), and active
proxy `utun` interfaces while dropping all other outbound IPv4/IPv6 traffic.

```sh
# 1. Generate policy.json (optionally importing Mihomo nodes / geoip.dat) and macOS config
sudo clatch init policy --from-mihomo ~/path/to/clash-verge.yaml --resolve --dns 223.5.5.5 --output /etc/clatch/policy.json
sudo clatch init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json

# 2. Preview PF rules, syntax validation, and install plan
clatch doctor
clatch install plan

# 3. Apply with automatic rollback watchdog, verify, then confirm
sudo clatch install apply --trial 600
sudo clatch guard verify
clatch health
sudo clatch install confirm

# 4. Optionally register the watch service and check that it loaded
sudo /usr/local/bin/clatch install enable-watch
sudo /usr/local/bin/clatch status
```

New registrations use the fixed launchd label `work.ontology.clatch.watch`. The job runs `clatch watch` against `/etc/clatch/config.json`, even when you choose a custom PF anchor. Enable it after confirming the installation and verifying protection. It starts immediately and at boot, checks PF and proxy interfaces every 3 seconds, and compares the full direct table at startup, on network or policy changes and every 20 scheduled checks. It honors pauses and leaves automatic Mihomo imports off. At boot the job may load before its first repair completes. Check `sudo clatch guard verify` to confirm enforcement. Run `sudo /usr/local/bin/clatch install disable-watch` to stop it and remove the startup job. Current PF rules stay in place. A manual or timed installation rollback removes the Clatch-managed watch job first, so automatic repair cannot undo the rollback.

For manual management, run `sudo clatch watch --sync-mihomo --dns 223.5.5.5` in the foreground or use `clatch pf launchd --sync-mihomo` to generate a custom plist. Generation alone does not load the service. Use only one watcher at a time. The menu leaves custom jobs under their original owner's control.

See [deploy/macos/macos.example.json](../deploy/macos/macos.example.json) and
[deploy/macos/policy.example.json](../deploy/macos/policy.example.json).

Set `dns_upstreams` in the macOS config for resolvers that the host or proxy
needs to reach directly. Each entry permits one IPv4 address, protocol, and
destination port. The LAN DNS block takes precedence. The list is empty by
default. For example, a DNS-over-TLS resolver can use
`{"address":"1.1.1.1","protocol":"tcp","port":853}`. Run `sudo clatch reload`
after editing the list.

TUN pass rules bind new PF states to the interface that created them. After
upgrading an active installation that used floating TUN states, reload Clatch
before clearing the old floating states. On macOS, `sudo pfctl -i all -F states`
clears the floating state table entries and can interrupt existing connections.

<a id="macos-identity"></a>

### Upgrade an existing Mac

New configurations created by `clatch init macos` explicitly use `work.ontology.clatch.guard`. Schema 1 files with an omitted or empty `anchor` continue to use `com.clatch.guard`. Upgrading the binaries alone keeps the current anchor and any managed job under its old label.

#### Update components in the app

Open the verified new `Clatch.app`. At startup the app checks the installed versions of the CLI and **Clatch Sentinel** without asking for permission. **Overview** shows installed and bundled versions when updates are available. Choose **Update components…** and approve one administrator prompt. You can cancel and retry. Open **Settings → Local components** to see both versions and recheck them.

The app compares each component separately, upgrades older versions and installs missing tools. Older versions of Clatch Sentinel without version metadata appear as “Legacy”. Equal and newer versions stay in place. The component check only reads local versions. To update the app itself, use [Settings → Check for updates](#desktop-rollback). Finish the trial or resume protection before updating. Resolve protection issues in Overview and Diagnostics if guard verification blocks a CLI update.

The installer checks that Clatch Sentinel responds to the desktop user before running the bundled CLI’s local upgrade. With an existing configuration, the CLI verifies protection before and after replacement. If the CLI upgrade fails, the installer attempts to restore the previous version of Clatch Sentinel. The app checks both versions and protection again upon completion. The PF anchor and watch job keep their names. See the manual upgrade steps below for optional migration.

#### Upgrade from a local checkout

For an existing installation using `/usr/local/bin/clatch` and `/etc/clatch/config.json`, back up the configuration and policy and keep a local console available. Run these commands at the root of a trusted checkout as the original desktop user, **without sudo on make**. The build requires Go 1.27.3 or later and the Apple Command Line Tools.

```sh
make macos-upgrade-plan   # Build in dist/macos-local and check signatures and versions without elevation or installation
# Quit Clatch (formerly ClatchMenu) and stop any foreground clatch watch you started yourself
make macos-upgrade        # Approve the terminal and macOS prompts to upgrade and open the new menu
sudo /usr/local/bin/clatch guard verify
```

Use `make macos-local-build` for a build only. All three targets include uncommitted changes, use `git describe --tags --always --dirty` for the CLI version unless you set `VERSION`, and skip notarization.

The upgrade rebuilds from source, uses `clatch upgrade --from` for CLI backup and verification, runs the bundled Clatch Sentinel installer and installs `~/Applications/Clatch.app`. If only `ClatchMenu.app` is present in that directory, the upgrade replaces it with `Clatch.app`. If both names are present, only `Clatch.app` is updated. Copies elsewhere stay in place. If you cancel authorization for Clatch Sentinel or its installation fails, the CLI has already been upgraded and the previous app stays in place. Resolve the error and rerun the upgrade. This leaves guard configuration, PF anchors and running watch jobs alone. For optional migration, see step 4 below.

#### Manual upgrade and optional identifier migration

1. Back up the configuration and policy. Quit the old menu app. Upgrade the CLI at `/usr/local/bin/clatch` and replace the entire menu app. Keep a local console available. Stop any foreground `clatch watch` you started yourself.
2. As the same desktop user, run `bash Clatch.app/Contents/Resources/install-reader.sh` from the directory containing the verified app. After authorization the installer checks the new `work.ontology.clatch.reader` through the user's socket before retiring the matching `org.3craft.clatch.reader`. Conflicting accounts or changed files require manual review. The menu can query the legacy Clatch Sentinel installation while the new job and socket are absent.
3. Open Clatch. It copies valid language and pause settings from `org.3craft.clatch.menu` only for missing keys in `work.ontology.clatch.menu`. It leaves the previous domain intact.
4. Optionally migrate the PF anchor and watch job with the following commands. This uses only `/etc/clatch/config.json`. Finish the trial installation, resume protection and verify the guard first. Review the preview before adding `--yes`.

```sh
sudo /usr/local/bin/clatch guard verify
sudo /usr/local/bin/clatch install migrate-identity --json
sudo /usr/local/bin/clatch install migrate-identity --yes
sudo /usr/local/bin/clatch guard verify
sudo /usr/local/bin/clatch status --json
```

Migration changes only the old default PF name and Clatch-managed watch labels. It preserves custom anchors, the PF enable token and the existing watch load state. An absent job stays absent. An occupied target, an external job under a checked label, or mismatched PF files blocks the change. Review the conflict with the original installer. Clatch tries to restore the original files, rules and job on failure. If recovery is incomplete, inspect `status` and `guard verify` from the console before retrying. `install rollback` removes protection and is unrelated to renaming.

<a id="macos-menu"></a>

### Mac desktop app

On macOS 13 or later, open the verified `Clatch.app`. On first use, choose **Install CLI and Clatch Sentinel…** in **Overview** and approve one macOS administrator prompt. Both components are bundled with the app. You can cancel and retry at any time.

The app checks that Clatch Sentinel responds to the current desktop user and refreshes protection status automatically. Installation leaves protection, PF configuration and the watch job unchanged. Choose **Open setup** to preview and try protection separately.

If a [release](https://github.com/3Craft/Clatch/releases) includes a desktop ZIP for your Mac, select `clatch-desktop-darwin-arm64` for Apple silicon or `clatch-desktop-darwin-amd64` for Intel. Compare `shasum -a 256` on that ZIP with the matching line in `SHA256SUMS` before extracting it. Archives ending in `-adhoc.zip` lack a Developer ID signature and Apple notarization. For a trusted local build, use the source instructions below. See [signing and packaging](../apps/desktop/README.md).

To build from source, install Go 1.27.3 or newer and the Apple Command Line Tools, then run these commands at the repository root.

```sh
make macos-menu
open dist/Clatch.app
```

The installer places the CLI at `/usr/local/bin/clatch`. An existing CLI must have the expected signing identifier and `cli_schema_version` 1 in `version --json`. The executable, `/usr/local` and `/usr/local/bin` must be root-owned, free of symlinks and extended ACLs, and unwritable by group and others. Conflicts require review by the original installer. Clatch will not overwrite conflicting files or take over another account’s Clatch Sentinel installation. For updates, see [Upgrade an existing Mac](#macos-identity).

**Clatch Sentinel** provides read-only access on macOS. It starts on demand and exits when idle. Local processes running as this account can query protection and the whitelist and stream host-wide Clatch blocks through a Unix socket. This includes blocked traffic from other accounts. Clatch Sentinel opens no network port, accepts no changes and never starts automatic repairs. If it is unavailable, queries report an error without asking for elevation.

**Retry after rollback.** If Overview shows **Off** and a saved configuration, you can update components before enabling protection. Keep TUN connected and check which server each proxy group uses. In **Open setup**, leave the field empty to try the saved list or choose **Import from local proxy…** to add missing servers. Import from the direct list also opens setup. Preview the selected IPv4 addresses. Starting the trial saves the addresses marked with `+` for all apps. Rolling back the trial removes the active guard and keeps the saved list, including these additions.

**Keep your list or start over.** When protection is **Off**, open Setup. To add mainland China IPv4 ranges for the first time, turn on **Download GeoIP CN**. You can leave the server field blank. Preview downloads and verifies V2Fly data. Ordinary additions, including GeoIP CN, stay on the direct list after rollback and apply to all apps. Leave the switch off to keep an existing GeoIP selection.

Choose **Start over** to select servers and optional GeoIP CN from scratch. **Use saved list** discards this draft. Preview and cancellation leave your settings untouched. When you authorize the trial, Clatch backs up the list and GeoIP state under `before-setup-*` in the state directory. The new selection replaces all prior entries, including followed domains. Tunnel settings, CLI and Sentinel stay in place. Confirm protection to keep the replacement. A successful manual or timed rollback restores the previous list. If competing changes are detected, Clatch retains the backup and stops before overwriting them. Roll back a pending trial before starting over. If **Trial expired** appears, verify the rules and choose **Roll back** if automatic rollback has not completed.

**Protection is off** at startup means PF is running but its main ruleset no longer calls the installed Clatch anchor. Apps may connect directly. At the Mac, connect your TUN proxy and choose **Recheck**. If protection is still off, choose **Restore protection…**. After confirmation and authorization, Clatch reloads PF from the saved configuration and verifies the result, keeping the direct list intact. Reloading may interrupt connections or replace other live PF rules. If you use other PF tools, review **Diagnostics → PF verification details** first. During a pause or trial, use the existing resume or rollback controls.

1. Startup verifies protection. **Overview** shows the last read and direct network count. **Diagnostics** shows PF status and proxy interfaces. For first use, connect your TUN proxy and choose **Open setup**. Choose **Import from local proxy…**, select a client if several appear, filter by name, select the servers you use and choose **Close**. You can also enter server IPv4 addresses or domains separated by commas. You do not need your exit IP. Preview uses system DNS for the listed domains only. For Fake-IP answers in 198.18.0.0/15, Clatch can query the local Clash Verge service for this account. If FlClash returns Fake-IP addresses, temporarily set **Tools → DNS → DNS mode** to **redir-host** and preview again. You can restore your previous mode once the preview lists the real addresses. Alternatively, enter the real server IPv4. With FlClash’s default Mac TUN, Clatch uses 28.0.0.0/32 only to identify the interface. It never adds the Fake-IP pool to the direct list. The trial allows the reviewed IPv4 addresses without tracking future changes. Existing configurations are reused. Review the preview and confirm a 10-minute trial. Check connectivity and test your apps, then confirm verified protection or roll back. Unconfirmed trials are scheduled to roll back at expiry. Upgrade the CLI, app and Clatch Sentinel together for preview and IP lookup.
2. In **Settings**, under **Watch service**, choose **Enable…**, confirm and authorize registration. **Loaded** describes the system job. Check protection separately at the top of the panel. **Disable…** removes only the watch service. Upgrade the CLI, menu app and Clatch Sentinel together.
3. Choose **Direct list** to view, refresh and search without administrator authorization. Add one IPv4 address or an aligned CIDR, or select an exact entry to remove. **Changes take effect immediately** after confirmation and authorization. Keep at least one entry. Removing a proxy endpoint may break connectivity. A message will identify an existing network that already covers the address. Reopen the panel after a change.
4. To allow direct connections temporarily, open **Settings**, enter a positive number of minutes and confirm **Pause protection**. The default is 15 minutes. Quitting leaves both the guard and any pause schedule in place. An open panel checks recovery automatically after expiry. Choose **Resume now** before editing a paused policy. If recovery fails, run `sudo /usr/local/bin/clatch resume` and check `sudo /usr/local/bin/clatch status`.

The app remembers the last valid pause duration and language preference. The whitelist editor groups GeoIP networks from the last refresh by region. Search and removal apply to custom entries. The panel still counts all networks. Without a reliable GeoIP snapshot, the editor retains the full list. Use `clatch whitelist show --all` to see all networks.

To allow all apps to reach mainland China IPv4 networks directly, turn on **Download GeoIP CN** during setup. It is off by default. **Preview changes** downloads V2Fly data and verifies the SHA-256 checksum before any policy is written. If the download fails, turn this option off and try again. With protection active and no imported regions, choose **Direct list → GeoIP CN → Download…** to import later.

If CN is the only imported region, choose **Update…** beside **GeoIP CN** and confirm the source. Clatch reuses a recognized V2Fly or Loyalsoldier source and defaults to V2Fly otherwise. Download and SHA-256 verification run without elevation. If Clatch Sentinel confirms that the complete snapshot matches the download, Clatch reports that it is up to date. Otherwise, applying the update may require Touch ID or administrator approval. The update preserves custom entries and uses the same network checks as the CLI.

Upgrade the CLI, menu app and Clatch Sentinel together. With older versions of Clatch Sentinel, the CN group is read-only. Other regions and multi-region groups are always read-only. If another refresh changes the snapshot during download or authorization, Clatch stops the update. Refresh the whitelist and check the group before trying again.

To uninstall Clatch Sentinel, quit the menu bar app. From the directory containing the verified app, run `bash Clatch.app/Contents/Resources/install-reader.sh --uninstall` as the original desktop user. The script checks ownership and removes Clatch Sentinel and its socket. The PF rules, watch job and policy remain in place.

#### Switch between Wi-Fi, Ethernet and phone hotspots

With the background guard enabled in **Settings → Protection**, macOS interface, address and route changes trigger a full check of PF rules, the direct table and trusted tunnels. The guard groups related notifications. With both Ethernet and Wi-Fi active, changes on either link can trigger a check even when the default route stays the same. The guard continues running after you quit the desktop app.

Checks use the installed policy and require no proxy control API. The guard leaves route selection and proxy connections alone. It respects pauses and keeps running scheduled checks if system notifications are unavailable.

#### Inspect blocked traffic

Open **Block log…** before reproducing a connection problem. Each row represents one outbound packet blocked by Clatch. Retries can appear more than once. Press ⌘F to search by app, IP address, port or rule. Select a row for both endpoints, protocol, interface, packet size, timestamp to the millisecond and matching PF rule.

The app name and PID come from a live socket lookup. Clatch requires a unique process matching the protocol and both IP addresses and ports. Short-lived connections, shared sockets and unconnected UDP can show **Unknown**. Connections made through a proxy may show the proxy process.

The window keeps the latest 500 records in memory and saves no payloads. **Stop logging** retains the list and leaves protection running. **Clear** or close the window to discard the records. In the new app, choose **Settings → Local components → Update components…** to upgrade Clatch Sentinel. If you turned off `log_denied` (enabled by default), enable it and reapply the rules. If `pflog0` is missing, choose **Enable interface…** and authorize the change. The interface stays up and firewall rules stay unchanged. To see raw PF logs, including possible entries from other rules, use `sudo clatch pf log --limit 20`.

[<img src="./assets/desktop/blocks-en.png" width="640" alt="Sample Mac block log with app, destination, port and selected rule">](./assets/desktop/blocks-en.png)

#### Administrator authorization and Touch ID

For administrators on Macs with Apple's `pam_tid.so` enabled for `sudo`, Clatch checks Touch ID availability before each change. If available, it uses the system's `sudo` policy without using or extending cached credentials. A passwordless policy may skip the prompt. When Touch ID is unavailable, for example with the lid closed and no external sensor, Clatch uses the macOS administrator dialog directly. Apple Watch approval depends on the system settings and the type of request.

Clatch never reads passwords or fingerprints or changes system authentication settings. A cancellation, failure or timeout ends the request. Clatch checks availability again on the next explicit action.

| Protection panel | Direct whitelist |
| :---: | :---: |
| [<img src="./assets/desktop/menu-en.png" width="360" alt="Mac watch service settings">](./assets/desktop/menu-en.png) | [<img src="./assets/desktop/whitelist-en.png" width="360" alt="Mac whitelist with example IPv4 entries">](./assets/desktop/whitelist-en.png) |

<a id="windows"></a>

## Protect a Windows host

Use this mode when applications connect to an HTTP or SOCKS proxy on the same PC. Windows Filtering Platform (WFP) filters outbound IP packets across all interfaces. IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), and the IPv4 destinations you list are exempt from Clatch's blocks. Other firewall policies still apply.

When the proxy uses a TUN or VPN adapter, add an optional `excluded_interface` object to `windows.json` so destination blocks apply to other adapters while traffic leaving that adapter is handled by the proxy:

```json
{
  "direct_cidrs": ["203.0.113.10/32"],
  "excluded_interface": {"index": 37, "luid": 123456789}
}
```

Both values identify the same current Windows adapter. Obtain the interface index and LUID from your TUN/VPN tool or an adapter inspection command, and record them together. Clatch checks both values before `apply` and `verify`. If the adapter is removed, recreated, or either value changes, the operation stops and leaves the existing policy untouched. Leaving out `excluded_interface` preserves the legacy all-interface behavior. Fake-IP ranges are not added to the global direct whitelist.

<a id="windows-desktop"></a>

### Windows desktop app

Choose `clatch-desktop-windows-amd64.exe` for Intel/AMD or `clatch-desktop-windows-arm64.exe` for Windows on Arm. Compare the file's `Get-FileHash -Algorithm SHA256` result with the same [release](https://github.com/3Craft/Clatch/releases)'s `SHA256SUMS` before opening it. The desktop app runs independently of the CLI. You can also [build it from source](#build).

| Protection panel | Direct whitelist |
| :---: | :---: |
| [<img src="./assets/desktop/windows-en.png" width="360" alt="Windows protection status and pause controls">](./assets/desktop/windows-en.png) | [<img src="./assets/desktop/windows-list-en.png" width="360" alt="Windows whitelist search, add and remove controls">](./assets/desktop/windows-list-en.png) |

> [!WARNING]
> Apply from the local PC. Windows has no trial rollback timer. A missing exception can cut off remote access immediately. An empty list permits loopback only.

1. Confirm that your browser can use the local HTTP or SOCKS proxy. In a TUN-only setup, Clatch may block the destination or Fake-IP before the proxy sees it.
2. Choose **Direct list** or press Ctrl+F. Add the **remote proxy server's IPv4 address**, then any direct DNS, DHCP or LAN services you need. The app reads `%LOCALAPPDATA%\Clatch\windows.json`. It imports an adjacent `windows.json` only when the saved file is absent. A broken saved file is reported.
3. Search for an address or network, select a row and choose **Remove selected…** to remove all exact matches after confirmation. Press Ctrl+E for bulk editing, with one IPv4 address or aligned CIDR per line. Switching pages keeps your edits for this session.
4. To allow direct connections to mainland Chinese IPv4 networks, choose **Update…** next to **GeoIP CN**. The initial state is **Not imported**. After confirmation, Clatch downloads the data from V2Fly and verifies its SHA-256 checksum. Updating replaces only the CN group. **Remove…** removes just that group. Both keep your custom entries. If protection is active, make sure Clatch can reach GitHub through your local proxy. You can set `HTTPS_PROXY` before launching Clatch.
5. Choose **Apply changes…** to review the allowed networks and confirm. If Windows asks for elevation, the app saves the list before reopening. Check it again in the administrator window, open Settings, choose **Enable protection…** and confirm. Elevation alone does not apply any rules.
6. Check the protection panel for verification results. Choose **Retry** if verification fails, or **Administrator…** in Settings if access is denied. **Refresh** in the direct list reloads the saved list and verifies protection. It is disabled while you have unsaved edits. The panel counts loopback and skips entries already covered by other networks. The list may be saved even if applying the filters fails. Resolve any error, verify again and test a proxied connection.

When the tray icon is available, closing the main window hides it. Click the icon near the clock to reopen the panel or right-click for **Direct list**, **Block log**, **Pause protection** and **Quit Clatch**. If the whitelist has unsaved edits or a pause is in progress, Clatch asks for confirmation before quitting. The app remembers your language and pause duration (15 minutes by default).

Pause is available for a verified policy with no unsaved edits. Confirming a pause temporarily permits direct connections, subject to other firewall rules. Hiding the window keeps the timer running. **Resume now**, expiry or exiting the process ends the temporary WFP session. If recovery is retrying, check the final status before relying on protection.

Installed filters persist when the client exits and across Windows restarts. If a change breaks connectivity, **Remove protection…** removes Clatch's filters after confirmation and allows direct connections subject to other firewall rules. This also works with a damaged configuration. The [Windows CLI](#windows-cli) offers the same recovery action.

#### Inspect Windows blocks

Choose **Block log…** on the panel before reproducing the problem. If access is denied, use **Administrator…** in Settings and reopen the log. Only WFP drops attributed to Clatch filters during this session appear. Use Ctrl+F to search by application, address, port or filter ID. Select a row to inspect the event. An application or port may be missing from a Windows event.

The window keeps the latest 500 events in memory. **Stop logging** keeps the list. **Clear** or closing the window discards it. If the rules have changed, verify protection and choose **Retry**. Clatch leaves system event collection settings unchanged. Windows uses persistent WFP rules. The watch service controls are specific to the Mac app.

<a id="windows-cli"></a>

### Windows command line

Choose `clatch-windows-amd64.exe` (x64) or `clatch-windows-arm64.exe` from a release containing Windows assets. Compare `Get-FileHash -Algorithm SHA256` for your download with the matching entry in `SHA256SUMS`, then rename it to `clatch.exe`. To build from this checkout before a release, run `go build -o clatch.exe ./cmd/clatch` with Go 1.26 or later.

Copy the [example configuration](../deploy/windows/windows.example.json) to `windows.json`. Replace the documentation address with the IPv4 address of your proxy server using a `/32` prefix. Add any other direct destinations you rely on, including DNS, DHCP and local network services. For a TUN or VPN proxy, add the optional `excluded_interface` object with the adapter's current `index` and `luid` as shown above. You can inspect the format with `clatch.exe schema windows`.

> [!WARNING]
> Apply the guard from a local console. An incomplete whitelist can interrupt remote access immediately. Windows has no trial timer. Keep an elevated console and the executable available for removal.

```powershell
.\clatch.exe windows plan --config .\windows.json
# In an elevated PowerShell, after reviewing the plan
.\clatch.exe windows apply --config .\windows.json --yes
.\clatch.exe windows verify --config .\windows.json
```

`verify` compares installed WFP filters with your configuration. Test a proxied connection and a direct destination separately. The filters persist after the CLI exits and load when the Base Filtering Engine starts. Edit the file and apply again to replace the policy transactionally. To restore the previous host filtering, run `.\clatch.exe windows remove --yes` in an elevated console. Removal works even if the configuration file has been lost.

<a id="desktop-rollback"></a>

## Upgrade or roll back the desktop app

### Update from the app

Desktop releases starting with v0.14.0 can update themselves. If you run an earlier version, install a current build from [GitHub Releases](https://github.com/3Craft/Clatch/releases/latest) once. The app only checks for releases when you ask.

1. Choose **Settings → Check for updates**. Settings shows the installed version. When a newer stable release is available for your device, review its size and release notes. [See an example](./assets/desktop/update-en.png)
2. Save any direct list draft, finish any trial and resume paused protection. Choose **Update and restart…**, check the version and filename, then confirm **Download and restart**. You can cancel during the check or download.
3. Clatch verifies the download against the GitHub asset digest and the release’s `SHA256SUMS`, installs it and restarts. Check the version in Settings. Avoid force-quitting during installation. Preferences and protection rules stay in place. Development builds can only check for updates. Stable builds never downgrade automatically.

- **macOS** — Run the complete `Clatch.app` from a writable folder such as `~/Applications`. Clatch checks signatures and identifiers. A Developer ID installation requires the same signing team for updates. After restarting, [update the CLI and Clatch Sentinel separately in Overview](#macos-identity) if needed.
- **Windows** — Run the app from a writable folder as a standard user. Administrator windows cannot install app updates.
- **Linux** — Run the installed `/usr/local/bin/clatch-desktop` and authorize the update in the polkit dialog. The helper needs its own access to `api.github.com` to verify the release. Only the desktop app, its supporting tools and desktop resources change. The installed gateway CLI stays in place.

### Manual upgrades and rollback

After an in-app update, macOS and Windows keep the previous version in a `.clatch-previous-<version>-*` subdirectory beside the app. To roll back, quit and back up your configuration as described below, then restore the saved bundle or executable to the original path.

On Linux, finish any trial and verify the gateway before rerunning the target version’s [desktop installer](#linux-desktop) to update the app and helper. Upgrade the installed gateway CLI separately.

The Windows app stores imported CN networks in an optional `geoip_cn` array alongside `direct_cidrs`. Older versions reject that field. Before downgrading, remove the group and apply the change, or restore a compatible backup and verify the installed rules.

Keep one writer at a time. Finish or cancel pending operations, resume any paused policy and quit the running client before opening another version. Avoid concurrent CLI writes. Back up the current configuration and policy. On Windows include `%LOCALAPPDATA%\Clatch\windows.json` if present. Keep the Mac CLI and installed protection in place.

For an upgrade, replace the entire app bundle or executable with the verified build for your architecture. Keep the existing Windows configuration. On the Mac, follow [the identifier migration steps](#macos-identity). Open the client and check the loaded policy before making any changes. `clatch upgrade` handles the CLI separately.

To return to the previous user interface, use [v0.5.0](https://github.com/3Craft/Clatch/releases/tag/v0.5.0).

- **Windows** — Download that release's `clatch-desktop-windows-amd64.exe` or `clatch-desktop-windows-arm64.exe`, verify it against that release's `SHA256SUMS` and open it under the same Windows account.
- **macOS** — Build the Swift app from the tag with Go and Swift 6 Command Line Tools. The Mac ZIP attached to v0.5.0 is absent from that release's checksum file. In a checkout with the tag available, extract a separate source tree and build there.

```sh
legacy="$(mktemp -d)"
git archive v0.5.0 | tar -x -C "$legacy"
make -C "$legacy" macos-menu
open "$legacy/dist/ClatchMenu.app"
```

Refresh in the older app and verify connectivity. Switching clients does not restore earlier policy contents or require removing the guard.

<a id="build"></a>

## Build from source

The root module requires Go 1.26 or newer. Linux and OpenWrt binaries embed the eBPF object. Native compilation uses Clang with a BPF target, Linux UAPI headers and `libbpf` headers. By default `make` uses native tools on Linux and the included Debian container elsewhere. Select `BPF_MODE=container` to use Docker explicitly.

```sh
make                      # CLI for the current host in dist/
make -j4 linux            # Linux and OpenWrt CLI, amd64, arm64, armv7, riscv64
make darwin               # Both macOS CLI binaries
make -j4 release-cli      # Eight CLI binaries including both Windows architectures
make help                 # All targets and configurable variables
```

The [MyGo desktop module](../apps/desktop/README.md) requires Go 1.27.3 or newer. Run Make targets at the repository root in a Unix shell. Mac packaging requires macOS and Apple Command Line Tools.

```sh
make linux-desktop        # Linux gateway app for amd64 and arm64
make windows-desktop      # Windows app for amd64 and arm64
make windows              # Windows CLI and desktop app
make macos-menu           # dist/Clatch.app for this Mac
make macos-packages       # Two Mac desktop ZIPs, ad hoc by default
make -j4 release          # Eight CLI binaries, two Windows apps and intermediate SHA256SUMS
```

See [release packaging](../apps/desktop/README.md) for signing requirements and the final checksum manifest covering all 14 assets.

<a id="verification"></a>

## Verification and low-level tools

- `make verify` checks the root module, including formatting, cross-platform vet and builds, race tests, shell syntax and CLI JSON contracts.
- `make desktop-verify` checks the desktop module, including tests and cross-builds for macOS, Windows and Linux on amd64 and arm64. `make verify-all` runs both sets of checks. `make desktop-preview` renders sample views under `dist/previews`. These checks cannot confirm actual kernel enforcement.
- Low-level subcommands (`bpf`, `nft render`, `pf`, `tproxy`,
  `managed-tun`) remain available for advanced diagnostics and custom wiring.
  In `clatch bpf`, passing `-` as the object path selects the embedded eBPF
  object.
