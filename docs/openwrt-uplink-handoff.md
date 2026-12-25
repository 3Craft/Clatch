# OpenWrt Dual-Uplink Handoff & Fail-Closed Guard Guide

This document covers configuration, CLI usage, legacy failover handover, generic structured event logging, isolated fault-injection testing, and rollback for Clatch's routed-WAN uplink handoff feature on OpenWrt.

## Scope & Safety Defaults

- **Target topology**: OpenWrt routed-WAN gateways with two or more physical uplinks sharing one Clatch direct whitelist (`policy.json`), running an externally managed Mihomo core (such as OpenClash).
- **Disabled by default**: Omitting `handoff` or setting `"mode": "disabled"` keeps legacy Clatch routed-WAN behavior completely unchanged.
- **Observe-first & handover gate**: Setting `"mode": "observe"` never modifies routes, sockets, conntrack, firewall tables, or proxy state. Even if `"mode": "active"` is configured, Clatch enforces `"handover_confirmed": true` before executing any active cleanup; otherwise it safely downgrades to read-only observation (`action="skipped_handover_unconfirmed"`).
- **External Mihomo isolation**: External OpenClash/Mihomo is never validated against Clatch's single-arm managed-proxy contract (`routing-mark=128` / `clatch-tun`). Clatch talks only to a loopback controller endpoint, reads credentials from a restricted local file (`0600`/`0640`) or local UCI option without exposing secrets in CLI arguments or logs, and never calls bulk `DELETE /connections`.

## P0 Fail-Closed Guarantees Across Hotplug & Switchovers

1. **Dual-layer kernel enforcement**: Both `wan_egress` (TCX eBPF) and `inet clatch_routed_wan` (nftables `forward` + `postrouting` default drop) inspect destination IPv4 on every packet of both new and existing flows (TCP, UDP, QUIC, DNS) and reject non-link-control IPv6 regardless of proxy process, port, mark, or conntrack state.
2. **Pre-address attach**: Each uplink uses `clatch_dhcp` or `clatch_static` so `clatch guard prepare` installs TCX and nftables before netifd publishes an IP address or default route.
3. **Independent shared + per-uplink verification**:
   - `VerifyRoutedTarget` and `RoutedStatus` separate shared rules (`clatch_routed_wan`, UCI offloading, `bridger`, kernel flowtables) from each uplink's physical state (`verified`, `absent`, `unprotected`).
   - An unplugged primary USB device (`absent`) does not block verification, stats, resume, or operation of a healthy verified backup uplink.
   - Same-name USB re-enumeration allocates a new `ifindex`-keyed bpffs pin directory and validates `LinkInfo.Ifindex == current ifindex`.
4. **Independent fail-closed quarantine**: If a **present** configured uplink fails guard preparation or target verification, Clatch installs `table inet clatch_routed_quarantine` dropping `forward` and `postrouting` traffic solely on that unprotected interface while keeping healthy verified uplinks unaffected. Quarantine for that device is cleared only after `clatch guard prepare` or verification succeeds.

## Configuration

See [deploy/openwrt/openwrt-handoff.example.json](../deploy/openwrt/openwrt-handoff.example.json) and inspect the machine schema with:

```sh
clatch schema openwrt
```

Key fields under `handoff`:

| Field | Purpose | Default |
|---|---|---|
| `mode` | `disabled`, `observe`, or `active` | `disabled` |
| `primary_network` / `backup_network` | Logical UCI network names from `uplinks` used to classify `failover` vs `failback` | unset (`switch`) |
| `handover_confirmed` | Must be `true` after disabling legacy script cleanup before `active` mutates connections | `false` |
| `protected_prefixes` | Destination CIDRs never terminated (e.g., corporate intranet, management, log collectors) | empty |
| `proxy_endpoints` | Approved IPv4 proxy upstream endpoints used to verify actual proxy routing and scope failback drain cleanup | empty |
| `proxy_processes` | External proxy process names matched when inspecting kernel sockets | `["mihomo", "clash"]` |
| `debounce_ms` | Coalescing window for rapid link/route flaps (`50..10000`) | `250` |
| `failback_drain_sec` | Bounded drain window on failback (`0` disables failback cleanup, max `600`) | `0` |
| `event_log` / `event_log_max_bytes` | Optional local rotated NDJSON event file (`0600`, `.1` rotation) | unset / `131072` |
| `mihomo` | Loopback controller (`controller`, `secret_file` or `secret_uci_option`, `timeout_ms`, `max_retries`) | unset |
| `readiness_probe` | Controlled proxy probe (`proxy_url`, `target_url`, `target_ip`, `timeout_ms`, `max_window_ms`, `retry_interval_ms`); target must be outside the direct whitelist | unset |

## CLI Usage

```sh
# Read-only status: guard state, active uplink, proxy route, and Mihomo attribution capability
clatch handoff status --config /etc/clatch/config.json --json

# Single baseline check
clatch handoff run --config /etc/clatch/config.json --mode observe --once --json

# Long-running Netlink + fallback coordinator (observe mode)
clatch handoff run --config /etc/clatch/config.json --mode observe --json

# Verify controlled proxy readiness probe (verifies target is direct-forbidden first)
clatch handoff probe --config /etc/clatch/config.json --json
```

## Mihomo Attribution & Honest Degradation

Standard Mihomo builds (for example `meta` `alpha-gbc76c13`) return downstream client metadata in `GET /connections` (`sourceIP`, `destinationIP`, `host`, `chains`, `rule`) without exposing the upstream outbound interface or upstream local source IP.

Clatch enforces the following rules:
1. **Kernel-level precision cleanup (high confidence)**: Matches exact IPv4 4-tuples from `ss` owned by `proxy_processes` with `src == old_uplink_ip` (excluding `protected_prefixes`, and on failback additionally restricted to `proxy_endpoints`) and destroys them in batches via `ss -K`, followed by destination-scoped `conntrack -D` entries. New-uplink connections and protected intranet/management sessions are never touched. Note: `ss -K` requires Linux kernel `CONFIG_INET_DIAG_DESTROY=y`; if the running kernel omits `inet_diag_destroy`, Clatch detects `Operation not supported` and reports `skip_reason="sock_destroy_unsupported"` + `confidence="degraded"` rather than silently ignoring it.
2. **Mihomo API evidence-only deletion**: Only calls per-ID `DELETE /connections/{id}` when a connection carries explicit outbound interface or source IP attribution matching the old uplink, then re-queries `GET /connections` to verify closure.
3. **Never guess, never bulk-delete**: When `/connections` lacks egress attribution fields, Clatch skips API deletion and explicitly records `skip_reason="mihomo_attribution_unavailable"` and `confidence="degraded"` rather than misreporting skipped entries as successful.

## Legacy Failover Script Handover & Mutual Exclusion

Existing router failover scripts (such as `uplink-failover`) keep owning **route selection** in v1, while Clatch owns **guard verification and connection cleanup** once `active` mode is enabled.

> **Important**: Simply setting `CLASH_FLUSH_ON_FAILOVER=0` in `uplink-failover` is **insufficient**, because `flush_stale_connections()` still unconditionally executes `ss -K` and `conntrack -D`.

### Handover Procedure

1. **Stage 1 (Observe-only validation)**:
   - Keep `uplink-failover` unchanged.
   - Configure Clatch with `"mode": "observe"`, `"handover_confirmed": false`.
   - Start `clatch handoff run` and confirm zero side effects (`action="observe_only"`).
2. **Stage 2 (Disable ALL legacy connection cleanup)**:
   - Add an explicit guard in `uplink-failover` (e.g., `FLUSH_STALE_ON_FAILOVER=0` guarding the entire `flush_stale_connections` body, plus `CLASH_FLUSH_ON_FAILOVER=0`) so `uplink-failover` only manages default-route metrics and never runs `ss -K`, `conntrack -D`, or `DELETE /connections`.
   - Verify with a test transition in `observe` mode that `uplink-failover` logs route switch only and does not flush sockets/conntrack/Mihomo.
3. **Stage 3 (Enable Clatch active handoff)**:
   - Set `"mode": "active"` and `"handover_confirmed": true` in `/etc/clatch/config.json`.
   - Validate config: `clatch config check --config /etc/clatch/config.json`.
   - Restart the Clatch handoff service and verify `clatch handoff status --json` shows `"effective_mode": "active"`.

### Rollback Procedure

1. Stop the Clatch handoff daemon (or set `"mode": "observe"` / `"disabled"` and `"handover_confirmed": false`).
2. Existing Clatch P0 guard (`clatch_routed_wan` nftables + WAN TCX eBPF) remains continuously active throughout rollback.
3. If needed, restore `uplink-failover`'s previous cleanup toggle (`FLUSH_STALE_ON_FAILOVER=1`) and restart `uplink-failover`.
4. Verify guard integrity: `clatch status --config /etc/clatch/config.json --strict`.

## Generic Structured Event Log Contract (NDJSON)

Clatch emits self-contained, collector-agnostic NDJSON lines to stdout (`--json`) and/or `handoff.event_log`. It does **not** embed or couple to any specific log backend; any local log forwarder may tail the rotated file independently.

Sanitized sample event:

```json
{
  "schema": 1,
  "timestamp": "2026-12-25T06:02:56.185Z",
  "clock_domain": "monotonic",
  "observation_origin": "netlink_link_down",
  "event_id": "hf-1798178576-1",
  "generation": 2,
  "direction": "failover",
  "trigger_reason": "link_down_or_removed",
  "mode": "active",
  "effective_mode": "active",
  "old_uplink": {"network": "wan_primary", "device": "eth2", "ifindex": 7},
  "new_uplink": {"network": "wan", "device": "eth0", "ifindex": 2},
  "guard_status": "verified",
  "action": "targeted_cleanup",
  "candidate_count": 6,
  "closed_count": 6,
  "remaining_count": 12,
  "socket_closed_count": 3,
  "conntrack_closed_count": 3,
  "mihomo_closed_count": 0,
  "skip_reason": "mihomo_attribution_unavailable",
  "route_seen_ms": 14,
  "proxy_tcp_ms": 112,
  "proxy_ready_ms": 384,
  "confidence": "degraded",
  "confidence_reason": "mihomo_attribution_unavailable",
  "kernel_guard_drops_delta": 3,
  "external_leak_verification": "unverified"
}
```

Key contract guarantees:
- **No secrets or user payloads**: Bearer tokens, subscription URLs, client IPs, user destination hosts/IPs, and full connection tuples are never written.
- **No zero-imputation**: Missing timings (`proxy_tcp_ms`, `proxy_ready_ms`, `drain_ms`) are omitted (`null`), never recorded as `0`.
- **No false leak claims**: `kernel_guard_drops_delta` reports local TCX drop counter deltas; `external_leak_verification` remains `"unverified"` unless proven by external packet capture outside both WAN interfaces.

## Isolated Lab Verification & Acceptance Procedure

Offline unit tests (`make verify`) prove configuration validation, state machine transitions, debounce/flap cancellation, quarantine rendering, Mihomo API client behavior, attribution refusal, socket/conntrack filtering, and NDJSON sanitization.

Live Linux/OpenWrt kernel paths (**cannot be proven offline**) must be verified in an isolated dual-WAN lab before production enablement:

1. **P0 Zero-Leak Capture Proof**:
   - Place passive packet capture (`tcpdump` / `leak-catcher`) outside **both** physical WAN uplinks.
   - Continuously transmit known whitelisted (positive control confirming zero capture drops) and non-whitelisted TCP/UDP/QUIC/DNS/IPv6 flows from both LAN clients and the router itself.
   - Exercise: primary physical unplug, primary soft blackhole failover, failback, both uplinks down, USB same-name re-enumeration (`ifindex` increment), Mihomo crash/stop, Mihomo `DIRECT` misrouting, and controller timeout.
   - **Pass criterion**: Positive control captured cleanly on active uplink; unauthorized direct packets outside both physical WANs = **0 packets**.
2. **P0 Guard Failure & Hotplug Isolation**:
   - Confirm unplugging primary USB keeps backup uplink verified (`clatch handoff status` / `clatch status`) and uninterrupted.
   - Inject guard prepare failure on one interface; confirm `inet clatch_routed_quarantine` blocks only the unprotected device while verified backup remains usable.
3. **P1 Recovery & Flapping Comparison**:
   - Compare legacy `uplink-failover` cleanup vs Clatch `active` handoff under identical load across repeated failover/failback cycles using a continuously retrying client through the proxy targeting a direct-forbidden endpoint.
   - Report sample count, success rate, timeout count, P50/P95 recovery latency (target: physical disconnect to first successful proxied response P95 < 2s, measured without dropping failed samples), and residual connections.
   - Verify rapid flapping, duplicate notifications, controller timeouts, and protected corporate/management sessions suffer zero duplicate cleanups and zero collateral drops.
