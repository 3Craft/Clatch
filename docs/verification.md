# Implementation verification

The Go CLI and embedded C/eBPF object cross-compile into static Linux
`amd64`, `arm64`, `armv7`, and `riscv64` binaries, and the CLI also builds
macOS release binaries (`darwin/arm64` and `darwin/amd64`). The standalone Go
tests exercise canonical CIDRs, GeoIP decoding, recursive JSON schema/struct
parity, all `deploy/*/*.example.json` files, firewall rendering (nftables and
macOS PF/LaunchDaemon), PF output parsing and staged syntax checks, capture
route/rule parsing, netifd script generation parity, health probes, and the
eBPF `Key`/`Settings` ABI layout. An amd64 Linux test exercises SQLite
compare-and-swap and backup integrity. CI runs `gofmt`, static analysis (`go vet`
including `-tags embedded_bpf`), race-enabled unit tests, and cross-builds across
Linux multi-arch, macOS, FreeBSD, and Windows targets.

| Environment | Exercise | Observed result |
| --- | --- | --- |
| Isolated Debian 13 VM | TCX generations and legacy 8-byte settings upgrade | 12 checks passed, including upgrade and inverse replacement on the same link |
| Five isolated Debian 13 VMs | Existing packet suite using the Go loader | 500 checks passed across v2rayA, mihomo TPROXY, Xray, V2Fly and managed mihomo TUN |
| Three standalone TPROXY clones | Go guard and interception takeover, stop/start and nft drift | Existing link, program and policy verified; all three interception modes resumed |
| Managed mihomo TUN clone | Go guard and TUN routing takeover | Capture stopped and resumed with the same trusted device and TCX link |
| Native v2rayA TUN clone | Go unbind/rebind and manager restart using the Go hook | Same TCX link and approved policy; native interception and LAN DNS tables restored |
| Xray clone | Standalone policy staging, refusal and rollback | The restriction survived startup gate reapplication; a mismatched source prevented commit |
| Xray clone after a real VM reboot | Interrupted standalone policy recovery | Old approved source restored and the Go guard completed before networking started |
| Xray clone with an isolated receiver | Restricted ping and traceroute | Both reached the test receiver; ordinary ping was denied and interrupt left no diagnostic unit |
| Native v2rayA TUN clone | Whitelist add and restore with isolated UDP/TCP DNS replies | The approved digest changed and returned to the original value on the same TCX link. Backups passed SQLite integrity checks. |
| Native v2rayA TUN clone | Whitelist change when DNS times out | Application refused, with the approved policy, TCX link and backup path unchanged. |
| Native v2rayA TUN clone after a real VM reboot | Interrupted whitelist update after the SQLite key changed | Boot recovery restored the original SQLite key and policy, then the native TUN capture matched the original whitelist. |
| Five isolated Debian 13 VMs | Migration and actual restart | All five started with the approved policy. Manual rollback restored v2rayA and mihomo; starting the rollback timer's service restored V2Fly. |
| Five isolated Debian 13 VMs | Migrated egress during backend stop, nftables flush, actual reboot and recovery | Calibrated WAN receivers observed 90 control packets and zero unapproved packets from 3,120 probe attempts. |
| Debian 13 Xray clone without an installed guard | Fresh plan, apply, repeat and confirmation | The plan left gateway files absent. Apply restored the previously active Xray, repeating it returned `unchanged`, and UDP/TCP loopback DNS passed with a LAN-only direct policy. |
| Fresh Debian 13 Xray install | Backend stop, nft reload, nft flush and actual reboot | The calibrated receiver saw all 18 control packets and zero unapproved packets from 192 probe attempts. The approved digest and DNS returned after boot. |
| Fresh Debian 13 Xray install | Manual rollback | The backup executable restored ifupdown, forwarding and nftables enablement, then DNS passed on the restored original Xray service. |
| Fresh Debian 13 install with Xray initially stopped | Systemd timer expiry after a refused confirmation | Original files returned, Xray stayed stopped, forwarding stayed disabled, and both guard layers remained attached. |
| Fresh Debian 13 v2rayA 2.5.13 native TUN clone | Install, confirm, repeat and reboot with the reference gateway's installed binaries and GeoIP | The TUN bound on the same TCX link during startup. The live capture matched the approved data, repeat returned `unchanged`, and the reboot re-established the approved digest and native TUN identity. DNS confirmation used the isolated UDP/TCP fixture. |
| Fresh Debian 13 v2rayA native TUN clone | Rollback with the backend initially stopped and with it initially running | The stopped baseline held forwarding disabled. The running baseline returned with the original forwarding setting and fixture DNS, and installer-owned TCX generations were pruned. |
| Native v2rayA TUN clone with the reference gateway's exact old and new executables and GeoIP files | Recover from replaced running executable inodes and a changed GeoIP file | Restoring the approved GeoIP and restarting v2rayA recovered capture on the same TCX link with the original approved digest. The calibrated WAN receiver saw zero unapproved packets from 165 attempts spanning the repair. |
| Recovered native v2rayA TUN clone | Approve the current GeoIP with a whitelist transaction | The installed and approved GeoIP digests matched, native capture verified on the same link, and the calibrated WAN receiver saw zero unapproved packets from 174 attempts during and after refresh. The transaction checked fixture UDP/TCP DNS. |
| Legacy native v2rayA TUN clone with byte-matched executables and data files | Refuse migration during drift, restore the approved GeoIP, restart the backend, adopt with Clatch, and reboot | Recovery and adoption kept the original TCX link and approved digest. The calibrated WAN receiver saw zero unapproved packets from 285 attempts spanning repair and adoption and 291 more during and after reboot. Native capture and fixture UDP/TCP DNS verification passed after boot. |
| Legacy native v2rayA TUN clone with the reference gateway's approved whitelist | Exercise inverse migration and readopt the original link | The Python guard and Clatch both verified the exact reference policy digest with the current executables and approved GeoIP. The calibrated WAN receiver saw zero unapproved packets from 141 attempts during and after readoption. |
| Legacy native v2rayA TPROXY clone | Adopt the legacy TCX link, check the hook, and edit and restore the whitelist | Adoption retained the link, program and policy. The check preserved the live nftables rules and handles. Whitelist add and restore passed over fixture UDP/TCP DNS and kept the TCX link. |
| Legacy native v2rayA TPROXY clone | LAN DNS redirect, nftables reload and flush, backend stop, actual reboot and migration rollback | nftables counters and conntrack verified both UDP and TCP rewrites to the generated DNS listener. The calibrated WAN receiver saw zero unapproved packets from 249 attempts. Rollback after boot restored the legacy entry points and original policy. |
| Fresh native v2rayA TPROXY clone | Install, confirm, repeat and interrupt a whitelist transaction | The initially stopped backend remained stopped until started explicitly. Confirmation passed using the isolated DNS fixture, and repeat returned `unchanged`. A real reboot after the SQLite change restored the approved database value and capture. |
| Isolated Debian 13 fixture | Application health probe and conntrack | Eight A and two empty AAAA checks over UDP and TCP passed. The application probes reported the expected exit and socket marks, and wrong exit and unexpected empty AAAA were refused. |
| OpenWrt 25.12.6 x86/64 and armsr/armv8 virtual machines | Embedded TCX load, inspect, map/counter reads and detach on loopback | Both smoke tests exited successfully |
| OpenWrt 25.12.6 x86/64 and armsr/armv8 virtual machines | Routed static WAN, SNAT, nftables removal and full nftables flush | Each WAN receiver saw all 72 approved probes and zero of 72 unapproved probes. Removing SNAT exposed the LAN source for the approved probes as expected. |
| OpenWrt 25.12.6 x86/64 and armsr/armv8 virtual machines | Guarded DHCP startup | Both installed the synthetic lease after the gate attached. The x86/64 guest withheld the address when the policy file was absent and recovered when it returned. |
| OpenWrt 25.12.6 x86/64 and armsr/armv8 virtual machines | Reboot with guarded DHCP | Both boot IDs changed. The WAN receivers observed zero unapproved packets from 321 x86/64 and 672 armv8 probe attempts. An approved destination replied after each reboot. |
| OpenWrt 25.12.6 x86/64 and armsr/armv8 virtual machines | Xray TPROXY with an approved upstream SOCKS endpoint | TCP and UDP reached the synthetic origin. Stopping Xray or flushing nftables cut access, and the WAN capture saw zero direct packets to the unapproved destination. Both protocols recovered. |
| Isolated Debian 13 Xray-core VM (kernel 6.12) | Fresh `doctor`, `install plan/apply/confirm`, `explain --live` (IPv4 + IPv6 ULA/link-local), `health.json` custom DNS probe positive & negative rollback, `v2ray-core` `sockopt.mark=128` gate, and over-SSH `uninstall` | All checks passed. `policy commit` honored `health.json` while default `www.baidu.com.` returned NXDOMAIN and rolled back on unanswered probes. `v2ray-core` without `sockopt.mark=128` was rejected and with `128` passed. `uninstall` removed rollback timers, pending journals, BPF pins, and nftables without dropping `ens18` or SSH. |
| Isolated Debian 13 native v2rayA TUN VM (kernel 6.12) | Fresh `install apply`, `whitelist add/remove` with custom `health.json` DNS probe, `explain --live`, and over-SSH `uninstall` | `whitelist add/remove` updated SQLite CAS and live eBPF LPM maps cleanly; `uninstall` removed `V2RAYA_TRANSPARENT_HOOK` while preserving custom lines in `/etc/default/v2raya`, removed `pending-native-tun-generation.json`, rollback timers, BPF pins, and nftables without dropping `ens18` or SSH. |
| Isolated Ubuntu 24.04.4 LTS `systemd-networkd` VM (kernel 6.8) | Fresh `doctor`, `install plan/apply/confirm`, `explain --live`, real VM reboot, post-reboot `guard verify`, and over-SSH `uninstall` | All 15 `doctor --profile` checks passed (`network_stack=systemd-networkd`). After a real reboot (`boot_id` changed), `clatch-guard.service`, `systemd-networkd.service`, and `xray.service` came up active with matching digest and live eBPF map. Over-SSH `uninstall` removed the `systemd-networkd` drop-in, BPF pins, and nftables while keeping `systemd-networkd` active and `eth0` up. |
| Isolated OpenWrt 25.12.6 x86/64 VM (kernel 6.12) | Live BusyBox `ash`/`awk` `generate-dhcp.sh` (valid + missing/duplicate hook zero-stdout), `install apply`, `clatch_static` WAN attach, `ubus` JSON `status`, `explain --live`, `reload`, routed `whitelist add/remove`, empty-policy rejection, and real VM reboot | All checks passed. `generate-dhcp.sh` emitted 0 bytes on invalid inputs; `reload` and routed `whitelist` updated both `clatch_routed_wan` nftables and live eBPF maps; empty policy reload was rejected without disturbing live state; after a real reboot (`boot_id` changed), `status`, `guard verify`, and `explain --live` all passed. |

The initial packet suite used the Python reference harness for packet
generation, capture and controls. The migration acceptance used separate
client and receiver namespaces, sending TCP, UDP and ICMP while the gateway
was down or restarting. Receiver captures were filtered on the receiver's
Ethernet destination to exclude unrelated traffic flooded by the switch.

The Debian tests used copies of existing gateway configurations and local
DNS fixtures where noted (`ifupdown`), and the Ubuntu 24.04 `systemd-networkd`
verification used an isolated Xray-core VM with a local DNS fixture. The
OpenWrt tests cover a single routed WAN per guest and a software Ethernet
device. Dual WAN failover, OpenWrt TUN integration, a physical router
comparison, and live macOS PF kernel verification (`pfctl` anchor/table
enforcement, interface-bound `utun` state tracking, watchdog rollback under
concurrent `confirm`, and `dns_upstreams` filtering) remain pending outside
automated unit/syntax tests.
