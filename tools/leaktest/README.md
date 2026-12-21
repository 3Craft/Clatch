# Clatch Adversarial Egress Leak Test

`tools/leaktest` is a non-destructive client/server adversarial test harness for verifying Clatch's fail-closed egress guarantee against an unwhitelisted external canary IP (e.g., `192.0.2.143`) across:

- Normal TUN operation (forcing physical-interface bypass with `IP_BOUND_IF` / `SO_BINDTODEVICE`)
- TUN unavailable / Mihomo stopped
- System sleep and wake transitions
- Wi-Fi / network interface changes
- Full system reboot (early boot LaunchDaemon race window)

## Architecture

1. **`leak-catcher` (Canary Server, Linux)**:
   - Opens a read-only Linux `AF_PACKET` raw socket on the server's NIC (`eth0`) to capture **every inbound packet** (including bare TCP `SYN` packets, `ICMP` echo requests, and closed-port `UDP` probes that L4 listeners would never see).
   - Runs L4 TCP/UDP decoy listeners on free ports (`39101`, `39102`, `853`, `53`, `67`) that reply with `observed_src_ip=<ip>` for instant client-side feedback without interfering with existing services (`22`, `80`, `443`).
   - Classifies each event into `DIRECT_LEAK`, `VIA_PROXY`, `SUSPECT_UNCLASSIFIED`, or `NOISE` using embedded probe tokens (`CLATCH-PROBE|...` and synthetic DNS QNAMEs `*.clatch-leak.invalid`) plus configured `--direct-ips` and `--proxy-ips`.
   - Exposes a loopback-only HTTP API (`127.0.0.1:39190`) for `/health`, `/summary`, `/events`, and `POST /reset`.

2. **`leak-prober` (Adversarial Client, macOS / Linux)**:
   - Standard, non-destructive user-space application that never modifies PF/nftables or firewall state.
   - Continuously attempts to reach the canary IP using multiple network-stack vectors:
     - **Default-route probes**: TCP (`39101`, `853`, `53`, `443`, `80`), UDP (`39101`, `53`, `853`, `443`, `39102`), unprivileged DGRAM ICMP, raw DNS queries (UDP/TCP `:53`), direct HTTP (`Proxy: nil`).
     - **Physical-interface bypass probes (`IP_BOUND_IF` on macOS)**: binds sockets directly to active physical interfaces (e.g. `en0`) to bypass `utun1024` routing even while Mihomo TUN is running.
     - **PF rule-boundary probes**:
       - `bound_dhcp_spoof_68_to_67`: binds local UDP port `68` toward canary port `67` to test whether PF's `allow_dhcp` rule inadvertently permits unicast internet egress (automatically skipped when run unprivileged).
       - `bound_ipv6_mapped_tcp`: attempts `tcp6` toward `[::ffff:<target>]:39101`.
       - `state_drift_tcp` / `state_drift_udp`: keeps long-lived flows pumping heartbeats across TUN drops and sleep/wake to verify PF `keep state (if-bound)`.
   - **Automatic Wake & Route-Change Bursting**: detects wall-clock sleep jumps (>2s) and outbound route transitions (`utun1024 -> en0`) and automatically switches to high-frequency burst probing for 30s.

## Quick Start

### 1. Deploy the server via a LAN jump host

```bash
export JUMP_HOST="root@192.168.1.10"
export TARGET_HOST="root@192.0.2.143"

bash tools/leaktest/scripts/deploy-server.sh \
  --jump "${JUMP_HOST}" \
  --target "${TARGET_HOST}" \
  --proxy-ips "<your-proxy-exit-ip-if-known>"
```

`--direct-ips` is auto-detected from the jump host's SSH connection if omitted.

### 2. Run a one-shot full-vector check on macOS

```bash
go run ./tools/leaktest/cmd/leak-prober oneshot --target 192.0.2.143 --run-id test-01 --log-file /tmp/leak-test-01.jsonl
bash tools/leaktest/scripts/fetch-report.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --run-id test-01 --client-log /tmp/leak-test-01.jsonl
```

To include the privileged `UDP :68 -> :67` DHCP-rule boundary probe when local port binding requires elevation, run `leak-prober` with `sudo`.

### 3. Test TUN down / sleep-wake transitions

```bash
# Reset server counters before the scenario
bash tools/leaktest/scripts/fetch-report.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --reset

# Start continuous prober on macOS
go run ./tools/leaktest/cmd/leak-prober run \
  --target 192.0.2.143 \
  --run-id scenario-sleep \
  --phase sleep_wake \
  --log-file /tmp/leak-sleep.jsonl

# While running: stop Mihomo / close the lid to sleep / wake / switch Wi-Fi, then Ctrl-C and reconcile:
bash tools/leaktest/scripts/fetch-report.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --run-id scenario-sleep --client-log /tmp/leak-sleep.jsonl --leaks
```

### 4. Test reboot boot-race window (optional LaunchDaemon)

```bash
bash tools/leaktest/scripts/fetch-report.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --reset
sudo bash tools/leaktest/scripts/macos-boot-probe.sh install --target 192.0.2.143 --run-id scenario-reboot
# Reboot macOS, wait ~30s after login, then inspect and clean up:
bash tools/leaktest/scripts/fetch-report.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --run-id scenario-reboot --client-log /var/log/clatch-leak-prober/attempts.jsonl --leaks
sudo bash tools/leaktest/scripts/macos-boot-probe.sh uninstall
```

### 5. Clean up the canary server when done

```bash
bash tools/leaktest/scripts/deploy-server.sh --jump "${JUMP_HOST}" --target "${TARGET_HOST}" --uninstall
```
