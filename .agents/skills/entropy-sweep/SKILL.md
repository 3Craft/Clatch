---
name: entropy-sweep
description: >-
  Systematic codebase entropy reduction, standardization, decoupling, contract
  unification, dead-code removal, and regression-proofing workflow tailored to
  Clatch (Go + eBPF + nftables/pf + OpenWrt/Linux/macOS CLI). Use when asked to
  reduce architectural or implementation entropy, eliminate parallel
  implementations, unify CLI/config/error contracts, clean up legacy patches,
  audit codebase health, or run multi-round continuous refactoring (including
  with /goal).
---

# Clatch Entropy Sweep

Systematically reduce architectural, behavioral, contractual, and operational
entropy across Clatch so the repository converges toward a clean, cohesive,
machine-enforced engineering system well suited for parallel agent development.

Scope is intentionally broader than pure architectural refactoring: it covers
module boundaries, CLI and JSON contract alignment, configuration and policy
unification, error handling, build-tag hygiene, testability, dead-code removal,
deploy scripts/examples, documentation sync, and CI guardrails.

## Core Philosophy

Assume today is Day 1 of Clatch, except we already know every real requirement,
platform target (Linux systemd gateways, OpenWrt routed-WAN, macOS pf),
backend (`xray-core`, `v2ray-core`, `mihomo`, native `v2rayA`), and production
constraint. Design toward that ideal state through safe, incremental,
verifiable changes.

### Seven Engineering Properties

1. **Single Source of Truth (SSOT)**: Every business rule, CLI command
   metadata entry, JSON schema, config definition, policy rule, and error code
   has one authoritative source.
2. **Canonical Implementation**: One standard implementation per semantic
   responsibility. Eliminate parallel implementations, duplicate logic, legacy
   naming, temporary patches, and unjustified compatibility shims. Retain only
   compatibility with verified callers or explicit external contracts.
3. **Deep Modules**: Follow John Ousterhout's *A Philosophy of Software
   Design* — encapsulate complexity behind small, stable interfaces. Eliminate
   shallow pass-through layers and leaky abstractions.
4. **High Cohesion, Low Coupling**: Every package and subsystem has a clear
   owner, responsibility, and acyclic dependency direction. Eliminate implicit
   coupling, cross-layer reach-ins, and shared mutable state.
5. **Locality of Change**: Changing one domain concept (such as adding a flag,
   policy field, or topology capability) should touch one logical place rather
   than fanning out across unrelated files.
6. **Deletion over Accumulation**: Prefer removing unnecessary complexity. When
   introducing a canonical implementation, migrate all callers and delete the
   superseded implementation in the same round. Never leave old and new paths
   coexisting long-term.
7. **Enforceable Architecture**: Convert established invariants into automated
   checks (Go type boundaries, unit/contract tests, `go vet`, schema/example
   validation, CI gates) so eliminated entropy cannot creep back in.

### Deletion Test

Apply this test to every abstraction layer, helper, adapter, or indirection:

> If this layer is deleted, does complexity disappear, or does it leak and
> duplicate across callers?

Keep only abstractions that genuinely absorb complexity.

### Prohibited Anti-Patterns

- Over-abstraction or speculative generalization for hypothetical future needs.
- Cosmetic directory shuffling or file moves that do not improve boundaries.
- Sacrificing clarity or readability just to reduce line count.
- Merging semantically distinct concepts solely for superficial uniformity.
- Introducing a new abstraction/interface/directory without migrating existing
  callers and deleting the old path in the same round.

## Operating Modes

Choose the mode that matches the user's request before editing any file:

| Mode | When to Use | Code Changes | Iteration Behavior |
| :--- | :--- | :--- | :--- |
| `audit` | User asks to inspect, assess, map entropy, or draft a governance backlog. | None (read-only) | Produce the entropy map, findings, and prioritized task backlog, then stop. |
| `targeted` | User targets a specific package, symptom, or single backlog item (default for normal requests). | Scoped to target | Execute one complete closed loop, verify, and report. |
| `goal` | User invokes `/goal` or explicitly asks for continuous autonomous convergence across the repo. | Isolated Git worktree, one commit per validated batch | Continue rounds without asking between rounds until high-value items converge, budget is reached, or no further safe improvements remain. |

If the user's request does not specify a mode, default to `audit` for broad
open-ended prompts ("scan the repo", "see what needs cleanup") and `targeted`
when a specific area or task is named.

## Clatch Hard Safety Boundaries

These invariants override all refactoring convenience:

1. **Fail-Closed Security Semantics**: Never weaken default-deny egress
   behavior, the independence between `nftables` and pinned TCX eBPF egress
   enforcement, the two-phase intersection policy transaction (`policy stage` /
   `policy commit`), the install rollback timer, or safe v2rayA SQLite access.
2. **eBPF & Kernel ABI Integrity**: Never silently drift struct layouts, map
   names, LPM key formats, or constants shared between `bpf/guard.h`,
   `bpf/guard.bpf.c`, and `internal/guard`. Do not edit `bpf/` or embedded ABI
   definitions unless you can verify compilation with the BPF toolchain or
   `make bpf-container`.
3. **CLI & Machine Contract Compatibility**: Preserve dual-mode output
   (human-readable text + `--json` / `--format json` / `CLATCH_FORMAT=json`),
   structured error envelopes (`error`, `passed: false`, `error_detail`), exit
   codes (`0`, `1`, `2`), self-describing `help --json` / `schema` / `version
   --json`, and existing config file compatibility (`/etc/clatch/config.json`,
   profile/policy/health/openwrt schemas).
4. **Cross-Platform Build-Tag Honesty**: Running `go test ./...` on macOS does
   not compile or test `*_linux.go` files. Every batch must pass cross-platform
   `go vet` and builds via [scripts/verify.sh](./scripts/verify.sh).
5. **Offline vs. Live-Kernel Verification Boundary**: Any change touching real
   kernel/runtime paths (TCX attach/pin, `nftables`, `pfctl`, `netifd`,
   `conntrack`, `systemd`, `v2rayA` SQLite) cannot be fully proven by unit
   tests alone. Explicitly list live-host verification items referencing
   `docs/verification.md`.
6. **Product or Breaking Decisions**: In `goal` mode, when encountering a
   change that requires a product decision, breaking external contract change,
   or risky kernel migration, record it under Pending Decisions and move on to
   independent safe tasks.

## Execution Loop

### Phase 0: Baseline & System Map

Before making changes (or as the full output of `audit` mode):

1. Inspect the repository layout, active branch/uncommitted state, build tags,
   CI workflow (`.github/workflows/ci.yml`), and package dependency graphs for
   both `GOOS=darwin` and `GOOS=linux`.
2. Scan across all Clatch entropy dimensions defined in
   [references/audit-dimensions.md](./references/audit-dimensions.md).
3. Build or update the working artifacts using
   [references/artifacts-template.md](./references/artifacts-template.md):
   architecture/dependency map, state ownership map, duplicate/deviation
   inventory, prioritized backlog (by priority, dependency round, file
   boundaries, and completion criteria — never time estimates), and ADR log.

For `goal` mode, execute inside an isolated Git worktree so main working trees
remain clean and every validated batch lands as an atomic commit.

### Phase 1: Per-Round Closed Loop

Repeat for each selected governance item:

1. **Locate & Map Callers**: Inspect all callers and references across
   `linux`, `darwin`, and `other` build tags, plus `deploy/` scripts, example
   JSON files, and `docs/`.
2. **Design & Compare Options**: Formulate 2–3 concrete remediation options.
   Apply the Deletion Test and pick the option with the lowest total system
   complexity.
3. **Establish Behavioral Baseline**: Add or tighten unit/contract tests
   covering current expected behavior before refactoring. When pure logic is
   trapped inside `*_linux.go` or `*_darwin.go`, consider extracting pure logic
   into tag-free files so it becomes testable on every host.
4. **Execute Complete Migration**: Implement the canonical path, migrate all
   callers, and **delete** the superseded code/shims/dead paths in the same
   round.
5. **Independent Review**: Re-read the full diff critically for:
   - subtle fail-closed or error-handling regressions,
   - hidden cross-platform breakage,
   - new shallow wrappers that fail the Deletion Test,
   - drift between code, `help --json`, `completion`, `schema`, examples, and
     docs.
6. **Run Verification Gate**: Execute:
   ```sh
   .agents/skills/entropy-sweep/scripts/verify.sh
   ```
   Fix all failures before proceeding. Do not skip tests or weaken assertions.
7. **Add Anti-Regression Guardrails**: Lock the cleaned invariant in place via
   contract tests, strict types, `go vet`, or CI checks so the entropy cannot
   return.
8. **Record & Commit**:
   - Update progress, backlog status, ADR (if a notable design decision was
     made), and any live-kernel verification notes.
   - In `goal` mode (or when committing per batch), create a focused commit
     with a clear engineering message.

## Acceptance Criteria

An entropy sweep converges when:

- Core domain concepts (policy, topology config, CLI command definitions,
  firewall rendering, guard/transaction state, error envelopes) each have a
  single authoritative implementation.
- Core packages have clear ownership, minimal public APIs, and acyclic
  dependencies.
- No unexplained parallel implementations, dead code, or orphaned legacy shims
  remain.
- Pure domain logic is decoupled from OS syscalls, external commands, and
  kernel runtime state where practical.
- New features or topology changes can be implemented within clear module
  boundaries with high locality of change.
- Key architectural and CLI/config invariants are backed by automated checks.
- All existing functionality, config/data compatibility, fail-closed guarantees,
  and external CLI contracts are preserved.
