# External Mihomo TCP reconnection on dual-WAN OpenWrt

Use `clatch reconnect` when another service, such as GL.iNet kmwan, selects the
active uplink. The command does not change routes, packet filters, conntrack,
proxy configuration or controller state. It cannot enforce an egress allowlist.
It is independent of the Clatch guard. Keep any existing guard in place.

## Scope

- Linux with procfs, pidfd_open and pidfd_getfd permission for the proxy process.
- Two independently addressed WANs. Unmarked IPv4 TCP and UDP must take the
  same route to each proxy server. Prefer direct IP routing, without a TUN,
  endpoint-specific routing overrides, ECMP or source-address translation
  before the local socket. The first endpoint is the route-change sentinel.
- One external Mihomo process running the exact executable specified below.
  Use the canonical path shown by `/proc/PID/exe`. Both executable and config
  must be owned by root and not writable by group or others.
- Set explicit public IPv4 addresses with ports. Pick dedicated upstream
  endpoints. This also scopes in client traffic passed through by Mihomo
  directly to **the same IP and port**, including downstream proxies. Avoid
  shared CDN IPs that also host unrelated services. No domain, wildcard,
  provider or subscription expansion occurs. Review changed IPs and restart
  the watcher after replacing the file.
- Only established or `SYN_SENT` IPv4 TCP sockets owned by that process are
  eligible. UDP, QUIC, IPv6, marked and device-bound sockets are skipped.
  A pending handshake requires a matching socket inode, local address and
  port in `/proc/net/tcp`. If the kernel omits that evidence, it is skipped.
  TCP streams need application retries. The helper cannot migrate sessions.

## Configuration and verification

Create a private `/etc/clatch/reconnect.json` (mode 0600) with real device
names, executable and proxy endpoints. The example uses documentation IPs.

```json
{
  "primary": "eth2",
  "backup": "eth0",
  "executable": "/etc/openclash/core/clash_meta",
  "endpoints": ["203.0.113.10:443", "198.51.100.10:443"],
  "failback_ms": 3000
}
```

Use a binary that includes this command. It can be installed alongside
the regular Clatch binary as `/usr/sbin/clatch-reconnect`.

```sh
clatch-reconnect reconnect --help
clatch-reconnect reconnect --config /etc/clatch/reconnect.json --once --json
clatch-reconnect reconnect --config /etc/clatch/reconnect.json --json
```

The first inspection reports the number of currently matching established and
`SYN_SENT` sockets on the active uplink. The second runs continuously in observation
mode. Cross-check both directions against actual endpoint route lookups
and a controlled, proxied HTTPS request. Verify that no other cleanup service
is running. Stop the foreground observer before enabling the supplied service.

The command watches Linux `NETLINK_ROUTE` link, address, route and rule events
with a 40 ms fallback poll, and samples the selected endpoint source
address without sending datagrams, confirming device, address and ifindex. A
stabilization window (`debounce_ms`, 0–5000, default 50 ms) confirms a change
using a deadline timer. When the old uplink is already down or stripped
of its IP, the confirmation window shortens to at most 15 ms. A reversal cancels
a pending drain. `failback_ms` (0–60000, default 0) is a minimum stable time from
the first observation of the restored primary while the backup uplink remains
alive, subject to the same debounce. New connections follow the router
immediately.

## Explicit activation and rollback

The [procd script](../deploy/openwrt/clatch-reconnect.init) includes
`--apply`. Only install it when ready for active TCP retirement. Run one
instance. Initial startup only records a baseline.

```sh
chmod 755 /etc/init.d/clatch-reconnect
/etc/init.d/clatch-reconnect start
/etc/init.d/clatch-reconnect running
/etc/init.d/clatch-reconnect enable
logread -e clatch-reconnect
```

When applying a change the helper duplicates the socket with pidfd_getfd,
checks its actual local IP, peer, mark, device binding and the new route
before shutdown. No process signal or broad reset is used. The event field
`shutdown` counts successful system calls. A subsequent `verify` event
reports matching established and `SYN_SENT` sockets if the new route held.
Missing verification is inconclusive. `elapsed_ms` starts at route
observation, so it excludes link detection, and does not measure application
recovery. A `problem` or nonzero `skipped` merits investigation.

To revert the integration, stop and disable only this service. Router
failover, OpenClash and guard state remain independent.

```sh
/etc/init.d/clatch-reconnect stop
/etc/init.d/clatch-reconnect disable
```
