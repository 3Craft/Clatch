# Clatch installation and operations guide

[Project overview](../README.md) · [简体中文指南](guide.zh_CN.md)

**Install**  [Requirements](#requirements) · [Linux gateway](#linux) · [OpenWrt router](#openwrt) · [macOS host](#macos) · [Windows host](#windows)

**Operate**  [Status and diagnostics](#operations) · [Health checks](#health) · [Direct whitelist](#whitelist) · [Upgrade and uninstall](#upgrade)

**Reference**  [CLI](#cli) · [Build from source](#build) · [Verification](#verification)

Fail-closed egress protection for Linux proxy gateways (systemd & OpenWrt) and
macOS hosts. On Linux, `nftables` and a pinned TCX eBPF egress program enforce
approved direct destinations independently so the kernel keeps protection
attached across process exits and `nftables` reloads. On macOS, a dedicated PF
anchor (`com.clatch.guard`) enforces fail-closed IPv4 egress with automatic
`utun` tracking and rollback timers.

```
LAN clients ─▶ Proxy (TPROXY / TUN) ─▶ nftables guard ─▶ TCX eBPF egress ─▶ WAN
                                            │                  │
                                     drops unapproved   independent kernel
                                     direct egress      fail-closed LPM check
```

Clatch uses Go for configuration, kernel state, and operations, and C for the
eBPF packet classifier. Project source is licensed under GPL-2.0-only;
dependencies retain their upstream licenses.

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
- **IPv4-only egress**: public IPv6 egress is intentionally disabled.

Run `clatch doctor` on any target host to verify all prerequisites in one pass.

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

All operational commands default to `/etc/clatch/config.json` (override with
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
    `openwrt` (alias `routed`), and `macos`.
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

Run `clatch help --json` and `clatch schema --list --json` for machine-readable CLI and config contracts.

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
4. Inspect, verify, and manage the direct whitelist using the same top-level commands as Linux gateways (all platforms share `/etc/clatch/config.json`):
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
5. For LAN TCP and UDP capture, install `kmod-nft-tproxy` and configure a
   transparent listener on `127.0.0.1`:
   ```sh
   clatch tproxy start /etc/clatch/config.json 12345
   clatch tproxy stop
   ```

<a id="macos"></a>

## macOS Host Guard (PF)

On macOS, Clatch enforces fail-closed IPv4 egress via a non-invasive PF anchor
(`com.clatch.guard`, leaving `/etc/pf.conf` untouched) that permits loopback,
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

# 4. Keep dynamic proxy utun / PF anchor aligned (or generate a LaunchDaemon plist)
sudo clatch watch --sync-mihomo --dns 223.5.5.5
sudo clatch pf launchd --sync-mihomo --output /Library/LaunchDaemons/com.clatch.guard.plist
```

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

<a id="macos-menu"></a>

### Use the menu bar client

On macOS 13 or later, run `make macos-menu` with Swift 6 Command Line Tools
to build the optional menu bar client at `dist/ClatchMenu.app`. Open the app
and click its shield to refresh the PF status, view the detected TUN interfaces
and direct network count, pause enforcement for a configurable number of minutes, or resume it early.
The duration defaults to 15 minutes and remembers the last valid value.
Actions request macOS administrator authorization and use the existing CLI at
`/usr/local/bin/clatch`. The CLI and its parent directories must be root-owned
without symlinks, group/other write permissions or extended ACLs.
Use the language picker in the menu panel to follow the system language or switch
between English and Simplified Chinese. The app remembers the selection.

Choose **Manage whitelist…** to search direct networks and add an IPv4 address or
canonical CIDR. Select an exact entry to remove it. The confirmation names the
entry and warns about losing access to a proxy endpoint. Edits use the CLI's
existing policy lock, live reload and rollback behavior.

Refresh manually for a new snapshot. Quitting the client leaves the guard running.

![Clatch Menu displaying sample guard status](../macos/ClatchMenu/preview.png)

<a id="windows"></a>

## Protect a Windows host

Use this mode when applications connect to an HTTP or SOCKS proxy on the same PC. Windows Filtering Platform (WFP) filters outbound IP packets across all interfaces. IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), and the IPv4 destinations you list are exempt from Clatch's blocks. Other firewall policies still apply. Proxy TUN or VPN interfaces have no automatic exemption.

<a id="windows-desktop"></a>

### Windows desktop app

Double-click `clatch-desktop-windows-amd64.exe` on an Intel or AMD PC, or `clatch-desktop-windows-arm64.exe` on a Windows on Arm PC. The standalone app uses the Windows display language (Chinese or English). If your release predates the desktop app, build it with Go 1.26 or newer from the repository root:

```powershell
go build -ldflags="-H=windowsgui" -o ClatchDesktop.exe ./cmd/clatch-desktop
.\ClatchDesktop.exe
```

1. With protection off, check that your browser can reach a site through the local HTTP or SOCKS proxy. In a TUN-only setup, Clatch can block the site's address or fake IP before the proxy sees it.
2. Enter the **remote proxy server’s IPv4 address** in the whitelist, one address or CIDR per line. Loopback is already included. If you use local services directly, add their IPv4 addresses too. The app reads `%LOCALAPPDATA%\Clatch\windows.json` first. To reuse a CLI configuration on first launch, place `windows.json` beside the desktop executable.
3. On the local PC, choose **Preview**, check the list, then choose **Enable**. If Windows asks for administrator access, approve the prompt and choose **Enable** again in the new window. Choose **Refresh status** to compare the installed rules with the list, then open a site through your proxy to test the connection.

Closing or minimizing the window hides it in the taskbar notification area. Click the Clatch icon near the clock to reopen the window. If the icon is hidden, click the up arrow (`^`) first. To quit the app, right-click the Clatch icon and choose **Exit**.

Use the tray menu or the window to pause a verified policy for a positive number of minutes (15 by default). Closing the window keeps the timer in the tray. Choose **Resume now** to end the pause early. Exiting the client releases the temporary WFP session, so the original protection resumes even if the client stops unexpectedly. Other firewall providers continue to apply their own rules.

**Language / 语言** selects the system default, Simplified Chinese, or English. The client remembers the language and pause duration for the current Windows user. The address field finds text in the whitelist, adds an IPv4 address or canonical CIDR, or deletes an exact entry after confirmation. Choose **Enable protection** to apply the updated draft.

**If a connection stops working**, reopen the window and choose **Remove protection**. Installed rules stay active after you exit the app or restart Windows. You can also remove them from an elevated PowerShell with the CLI command below.

<a id="windows-cli"></a>

### Windows command line

Choose `clatch-windows-amd64.exe` (x64) or `clatch-windows-arm64.exe` from a release containing Windows assets. Compare `Get-FileHash -Algorithm SHA256` for your download with the matching entry in `SHA256SUMS`, then rename it to `clatch.exe`. To build from this checkout before a release, run `go build -o clatch.exe ./cmd/clatch` with Go 1.26 or later.

Copy the [example configuration](../deploy/windows/windows.example.json) to `windows.json`. Replace the documentation address with the IPv4 address of your proxy server using a `/32` prefix. Add any other direct destinations you rely on, including DNS, DHCP and local network services. You can inspect the format with `clatch.exe schema windows`.

> [!WARNING]
> Apply the guard from a local console. An incomplete whitelist can interrupt remote access immediately. Windows has no trial timer. Keep an elevated console and the executable available for removal.

```powershell
.\clatch.exe windows plan --config .\windows.json
# In an elevated PowerShell, after reviewing the plan
.\clatch.exe windows apply --config .\windows.json --yes
.\clatch.exe windows verify --config .\windows.json
```

`verify` compares installed WFP filters with your configuration. Test a proxied connection and a direct destination separately. The filters persist after the CLI exits and load when the Base Filtering Engine starts. Edit the file and apply again to replace the policy transactionally. To restore the previous host filtering, run `.\clatch.exe windows remove --yes` in an elevated console. Removal works even if the configuration file has been lost.

<a id="build"></a>

## Build from Source

Go 1.26 or newer builds both static Linux release binaries (`CGO_ENABLED=0`,
embedded eBPF object) and native macOS binaries (`make` / `make build`).
Rebuilding the eBPF object natively requires Clang with a BPF target, Linux UAPI
headers, and `libbpf` headers; on macOS or any host without that toolchain,
`make` automatically builds the eBPF object inside the included Debian container
(`BPF_MODE=auto`, or pass `BPF_MODE=container` / `BPF_MODE=native` explicitly).

```sh
make                      # Native binary for the current host (dist/clatch-<os>-<arch>)
make -j4 linux            # All Linux & OpenWrt binaries (amd64, arm64, armv7, riscv64) with embedded eBPF
make darwin               # Both macOS release binaries (arm64, amd64)
make windows              # Windows CLI and desktop app (amd64, arm64)
make -j4 release          # Linux/OpenWrt, macOS and Windows release binaries + dist/SHA256SUMS
make verify               # Full local verification gate (matches CI)
make help                 # List all targets and configurable variables
```

For reproducible release builds from any host (always compiling the eBPF object
in the included Debian container):

```sh
make -j4 release BPF_MODE=container VERSION=v0.2.0
```

Release artifacts are written to `dist/clatch-linux-amd64`,
`dist/clatch-linux-arm64`, `dist/clatch-linux-armv7`, `dist/clatch-linux-riscv64`,
`dist/clatch-darwin-arm64`, `dist/clatch-darwin-amd64`, `dist/clatch-windows-amd64.exe`, `dist/clatch-windows-arm64.exe`, `dist/clatch-desktop-windows-amd64.exe`, `dist/clatch-desktop-windows-arm64.exe`, and `dist/SHA256SUMS`.

<a id="verification"></a>

## Verification and Low-Level Tools

- Run `make verify` for the full offline verification gate (cross-platform `go vet`, race tests, cross-builds, shell checks, and CLI JSON smoke checks).
- Low-level subcommands (`bpf`, `nft render`, `pf`, `tproxy`,
  `managed-tun`) remain available for advanced diagnostics and custom wiring.
  In `clatch bpf`, passing `-` as the object path selects the embedded eBPF
  object.
