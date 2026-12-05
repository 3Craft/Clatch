# Clatch Entropy Audit Dimensions

Use this checklist during Phase 0 (`audit`) and when scanning for the next
high-value batch. Entropy in Clatch spans architecture, contracts, cross-platform
hygiene, error handling, testability, deployment assets, and documentation.

## 1. CLI Contract, Metadata & Single Source of Truth (`cmd/clatch`)

- **Command catalog drift**: Compare actual dispatch (`main.go`,
  `platform_linux.go`, `platform_darwin.go`, `platform_other.go`), flag parsing
  (`options.go` and subcommand files), `help.go` (`clatch help --json`),
  `completion.go`, and `schema.go`. Flag any place where adding/changing a
  command or flag requires editing 3+ independent tables manually.
- **Dual-mode output consistency**: Verify every command honors `--json`,
  `--format json`, and `CLATCH_FORMAT=json`, and emits valid single-object JSON
  on stdout for both success and error paths.
- **Exit code & error envelope compliance**: Confirm exit codes (`0`, `1`, `2`)
  and `error_detail` fields (`code`, `message`, `hint`, `retryable`,
  `next_steps`) are produced through a single canonical helper rather than ad
  hoc `fmt.Fprintf` / `os.Exit` calls.
- **CLI layer thickness**: Watch for business logic, filesystem/policy
  manipulation, or duplicated platform branching accumulating in `cmd/clatch`
  instead of living in `internal/`.

## 2. Policy & Multi-Topology Config Domain (`internal/policy`)

- **Topology config normalization**: Check how Linux systemd gateway
  (`config.go`), OpenWrt routed-WAN (`routed_config.go`), macOS pf
  (`macos_config.go`), policy source (`source.go`), and `health.json` share
  validation, default resolution, CIDR normalization, and error reporting.
- **LPM & whitelist unification**: Check `prefix.go`, `explain.go`,
  `direct_whitelist.go`, and `mihomo_nodes.go` for duplicated CIDR parsing,
  deduplication, capacity checks, or inconsistent allow/deny explanations.
- **Schema parity**: Verify Draft 2020-12 JSON schemas exported by
  `clatch schema` match actual Go structs and JSON tags (and test this
  automatically).

## 3. Package Boundaries, Dependency Direction & Build-Tag Hygiene

- **Acyclic layered dependencies**: Check both `GOOS=linux` and `GOOS=darwin`
  import graphs:
  - Low-level primitives (`internal/system`, `internal/device`) should not
    depend on orchestration packages (`internal/gateway`, `internal/deploy`).
  - Domain packages (`internal/policy`, `internal/firewall`) should minimize
    runtime OS/exec coupling.
- **Build-tag minimization**: Inspect `*_linux.go`, `*_darwin.go`, and
  `*_other.go` files. Flag pure logic (parsing, rendering, planning, state
  transitions, formatting) trapped behind OS build tags where moving it into
  tag-free files would enable cross-platform unit tests.
- **Platform dispatch symmetry**: Check `cmd/clatch/platform_*.go` and
  `internal/deploy/upgrade*.go` for duplicated stub lists or inconsistent
  `UNSUPPORTED_PLATFORM` handling.

## 4. Data Plane & Firewall Boundaries (`bpf/`, `internal/guard`, `internal/firewall`, `internal/macos`)

- **Render vs. apply separation**: Ensure firewall rendering (`nftables` in
  `internal/firewall/guard.go`, `routed.go`, `pf` in `internal/firewall/pf.go`)
  stays deterministic and pure, cleanly separated from kernel/command
  application (`runtime_linux.go`, `internal/macos/pfctl_darwin.go`).
- **eBPF ABI alignment**: Verify `bpf/guard.h`, `bpf/guard.bpf.c`, and
  `internal/guard` (`maps_linux.go`, `kernel_linux.go`, `generation_linux.go`,
  `policy.go`) agree on map names, key/value structs, byte order, and capacity
  limits.
- **Embedded vs. external BPF loading**: Check `object_embedded.go`,
  `object_external.go`, and `embedded_other.go` for clean build-tag isolation.

## 5. Backend Integration & Lifecycle State Machines (`internal/gateway`, `internal/deploy`, `internal/capture`, `internal/native`, `internal/proxy`)

- **Backend orthogonality**: Compare handling across `xray-core`, `v2ray-core`,
  `mihomo`, and native `v2rayA`. Look for copy-pasted preflight, TUN/TPROXY
  setup, or whitelist refresh code that should share a clean internal contract
  (only if it passes the Deletion Test).
- **Transaction & lifecycle clarity**: Inspect `install` (plan / apply /
  confirm / rollback), `upgrade`, `uninstall`, `policy` (stage / commit /
  rollback), and `whitelist` (dry-run / `--apply`) for consistent backup,
  locking, atomic write, and rollback invariants.
- **Legacy remnants**: Check for leftover naming, deprecated paths, unused
  helpers, or half-migrated topology code.

## 6. System Primitives, Diagnostics & Error Handling (`internal/system`, `internal/device`, `internal/health`, `internal/diagnostic`)

- **Canonical OS & file helpers**: Verify atomic file writes, command execution
  wrappers, timeout/context propagation, and permission handling go through
  `internal/system` rather than scattered `os.WriteFile` / `exec.Command` calls.
- **Probe & diagnostic consistency**: Check `internal/health` and
  `internal/diagnostic` for duplicated DNS/HTTP/conntrack probe logic,
  hardcoded defaults vs. `health.json`, and deterministic testability.
- **Error wrapping & classification**: Ensure wrapped errors preserve machine
  error codes and actionable hints cleanly without brittle string matching.

## 7. Testing, Regression Guardrails & Build/CI Toolchain

- **Contract tests**: Check whether invariants are actually tested — e.g.:
  - `clatch help --json` covers every registered command and valid flags,
  - `clatch schema` matches structs and validates `deploy/*/example.json`,
  - `clatch completion` stays aligned with the command catalog,
  - error responses always produce valid JSON in JSON mode.
- **Cross-platform test balance**: Identify high-risk packages with zero or
  thin tests, especially logic newly added for macOS pf or OpenWrt routed-WAN.
- **Build & CI parity**: Compare `Makefile`, `.github/workflows/ci.yml`, and
  `.github/workflows/release.yml` for duplicated build flags, arch matrices, or
  missing checks.

## 8. Deploy Scripts, Example Configs & Documentation Sync

- **OpenWrt shell scripts**: Check `deploy/openwrt/clatch_static.sh` and
  `deploy/openwrt/generate-dhcp.sh` against embedded scripts/references in
  `internal/deploy/netifd.go` for drift and POSIX `sh` safety.
- **Example configs**: Verify all `deploy/debian/*.example.json` and
  `deploy/openwrt/*.example.json` files pass `clatch config check` / schema
  validation and reflect current field names.
- **Docs accuracy**: Check `README.md`, `docs/agent-guide.md`, and
  `docs/verification.md` against actual CLI commands, flags, defaults, and
  supported platforms.

---

## Useful Read-Only Recon Commands

```sh
# Package dependency graphs (both darwin and linux)
GOOS=darwin go list -f '{{.ImportPath}} -> {{.Imports}}' ./... | sed 's|clatch-gateway/||g'
GOOS=linux  go list -f '{{.ImportPath}} -> {{.Imports}}' ./... | sed 's|clatch-gateway/||g'

# Largest files (hotspot detection)
find cmd internal bpf -type f \( -name '*.go' -o -name '*.c' -o -name '*.h' \) -exec wc -l {} + | sort -n | tail -n 30

# Build-tag distribution across packages
find cmd internal -name '*.go' | sed -E 's/.*_(linux|darwin|other)(_test)?\.go$/\1/; t; s/.*/common/' | sort | uniq -c

# Test file coverage by package
for d in cmd/clatch internal/*; do
  printf "%-22s code=%-3d test=%-3d\n" "$d" \
    "$(find "$d" -maxdepth 1 -name '*.go' ! -name '*_test.go' | wc -l)" \
    "$(find "$d" -maxdepth 1 -name '*_test.go' | wc -l)"
done
```
