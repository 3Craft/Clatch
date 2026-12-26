# OpenWrt Dual-Uplink Handoff & Fail-Closed Guard Guide

Use `clatch handoff` to observe which uplink the kernel selects, check the Clatch guard and preview old proxy connections. An external route manager such as kmwan remains responsible for choosing the WAN and deciding when to switch back.

**Handoff never closes connections**, including when configured as active. The separate [reconnect helper](openwrt-reconnect.md) can retire confirmed TCP sockets with explicit authorization, a pinned core executable and exact IP and port pairs. Run only one connection retirement service.

## Operating modes

- Omit `handoff` or set `mode` to `disabled` to retain the usual routed guard.
- Use `observe` to preview transitions. The coordinator reads link state, routes, guard status and optional proxy metadata. It may write its own event log. It never changes network policy or initiates a readiness probe in this mode.
- Set both `mode` to `active` and `handover_confirmed` to `true` only on a prepared routed gateway. This permits independent guard quarantine and optional HTTP probes after a verified switch. Missing confirmation keeps the coordinator in observation mode. A CLI override may reduce privileges but cannot elevate an observe configuration to active.

## Guard prerequisites

Use `clatch_dhcp` or `clatch_static` on every managed WAN. Both the TCX egress guard and the shared `inet clatch_routed_wan` nftables policy must be installed before netifd publishes addresses. Verify the physical devices, disable incompatible acceleration and configure the same approved direct policy on both uplinks. Listing a peer under `proxy_endpoints` grants no permission to connect to it.

A missing USB interface can coexist with a verified wired uplink. After hotplug, check the replacement ifindex and the corresponding TCX pin. A confirmed active configuration permits `inet clatch_routed_quarantine` to block unverified devices. A shared failure can affect both uplinks. An error applying quarantine requires investigation. Do not infer egress safety from a log entry or the presence of a route.

The daemon monitors transitions. Starting it records a baseline. Always run a separate guard status check before enabling traffic.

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
| `handover_confirmed` | Explicit consent for active guard and readiness operations | `false` |
| `protected_prefixes` | Destination CIDRs never terminated (e.g., corporate intranet, management, log collectors) | empty |
| `proxy_endpoints` | Proxy IPv4 /32 hosts used for route checks and candidate inspection | empty |
| `proxy_processes` | External proxy process names matched when inspecting kernel sockets | `["mihomo", "clash"]` |
| `debounce_ms` | Coalescing window for rapid link/route flaps (`20..10000`) | `250` |
| `failback_drain_sec` | Delay before a residual socket preview on failback (`0` disables the preview, max `600`) | `0` |
| `event_log` / `event_log_max_bytes` | Optional local rotated NDJSON event file (`0600`, `.1` rotation) | unset / `131072` |
| `mihomo` | Loopback controller (`controller`, `secret_file` or `secret_uci_option`, `timeout_ms`, `max_retries`) | unset |
| `readiness_probe` | Controlled proxy probe (`proxy_url`, optional `proxy_auth_file` or `proxy_username_uci_option` + `proxy_password_uci_option`, `target_url`, `target_ip`, `timeout_ms`, `max_window_ms`, `retry_interval_ms`); target must be outside the direct whitelist | unset |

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

## Interpreting evidence

- `proxy_endpoints` takes individual IPv4 /32 entries for route checks. Configure a small representative list of dedicated peers. If any route is missing, split across devices or unsupported, the coordinator withholds the proxy route. Without configured peers, the default route remains observable but socket preview is unavailable.
- `candidate_count` counts socket rows attributed by process name, old local IP and configured peer, excluding protected destinations. `remaining_count` mirrors this preview. `conntrack_matches` counts exact original five-tuples matching those rows. The NAT reply address alone proves no affiliation. These counts overlap.
- `mihomo_hints` records logical sessions with consistent explicit outbound metadata. A generic interface name, client source address, domain or proxy chain cannot prove egress. The coordinator only calls `GET /version` and `GET /connections` on a loopback controller. Use a private local token file or a UCI option. Missing attribution or unavailable tools yield degraded observations. No socket destruction, conntrack deletion or API DELETE follows.
- For the optional readiness probe, use a numeric loopback HTTP or SOCKS proxy and a controlled target outside the direct whitelist. Transparent mode is rejected at runtime because interception cannot be proven. Do not embed credentials in `proxy_url`; for authenticated local proxies (such as OpenClash), provide either a private `0600`/`0640` `proxy_auth_file` containing `username:password` or paired `proxy_username_uci_option` / `proxy_password_uci_option` (e.g., `openclash.@authentication[0].username` and `openclash.@authentication[0].password`). An IPv4 literal must match any supplied `target_ip`. A hostname requires HTTPS and an explicit IPv4 pin. The client uses that IP for the tunnel and the original hostname for TLS and Host. The launch and current on-disk policies are checked before a probe. Restart after changing the configuration.
- A 2xx response through the local proxy confirms an HTTP response. A redirect is not success. `local_proxy_tcp_ms` measures the local listener connection. `proxy_tcp_ms` is omitted because the client cannot see the upstream handshake. Verify the actual new egress independently, particularly with multiplexed connections. Neither a 2xx response nor the offline policy check proves the kernel enforced the intended route.

## Activation and rollback

1. Keep the existing route manager. Verify `clatch status --config /etc/clatch/config.json --strict`, then run the observer and compare both switch directions with kernel route lookups.
2. Before enabling a reconnect helper, disable every legacy connection cleanup path. Inspect the entire failover script. Turning off a controller flush alone may leave broad socket and conntrack deletion enabled.
3. To use quarantine and controlled probes, validate the active configuration with `clatch config check --config /etc/clatch/config.json`, restart the handoff daemon and inspect `clatch handoff status --json`. Test active mode in an isolated lab first.
4. To stop optional TCP retirement, follow the [reconnect rollback](openwrt-reconnect.md#explicit-activation-and-rollback). To stop active handoff, stop the daemon and revert the persisted mode and confirmation. A foreground `--mode observe` override does not disable guard preparation by netifd. Verify and recover any affected uplinks under the active guard before leaving active mode. Check the live guard again. Do not remove filtering tables to restore connectivity.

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
  "action": "failover_preview",
  "candidate_count": 3,
  "conntrack_matches": 3,
  "closed_count": 0,
  "remaining_count": 3,
  "socket_closed_count": 0,
  "conntrack_closed_count": 0,
  "mihomo_closed_count": 0,
  "skip_reason": "mihomo_attribution_unavailable",
  "route_seen_ms": 265,
  "local_proxy_tcp_ms": 302,
  "proxy_ready_ms": 384,
  "confidence": "degraded",
  "confidence_reason": "mihomo_attribution_unavailable",
  "kernel_guard_drops_delta": 3,
  "external_leak_verification": "unverified"
}
```

Timing starts at the first observed notification in a debounce window. It excludes any earlier hardware or upstream outage. Missing timings are omitted. `kernel_guard_drops_delta` describes local counters. External leak verification remains unverified without independent capture.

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
   - Compare the same external route manager with and without the optional reconnect helper. Use a continuously retrying client through the proxy targeting a direct-forbidden endpoint. Record the actual egress for every successful response.
   - Report sample count, success rate, timeout count, P50/P95 recovery latency (target: physical disconnect to first successful proxied response P95 < 2s, measured without dropping failed samples), and residual connections.
   - Verify rapid flapping, duplicate notifications, controller timeouts, and protected corporate/management sessions suffer zero duplicate cleanups and zero collateral drops.
