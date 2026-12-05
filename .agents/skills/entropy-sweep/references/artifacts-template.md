# Entropy Sweep Working Artifacts Templates

Use these templates to track system maps, governance backlogs, architecture
decisions, and round progress during `audit` or `goal` runs.

**Storage rule**: Keep working artifacts in an untracked scratch location or
dedicated governance directory inside the isolated worktree unless the user
explicitly asks to commit them into `docs/`. Do not leave temporary tracking
files in `main` unintentionally.

---

## 1. Architecture & Entropy Map

```markdown
# Clatch Architecture & Entropy Map

- Baseline Commit: `<sha>`
- Branch / Worktree: `<branch>`
- Scope: `<full repo | subsystem>`

## Package Dependency Summary

- `GOOS=linux`: `<summary of layers, fan-in/fan-out hotspots, any cycles>`
- `GOOS=darwin`: `<summary of darwin-specific graph and divergences>`

## State & Authority Ownership

| Concept | Current Sources | Intended Single Source of Truth | Drift Risk |
| :--- | :--- | :--- | :--- |
| CLI command catalog | `help.go`, `completion.go`, `platform_*.go` | `<canonical source>` | High |
| ... | ... | ... | ... |

## Parallel Implementations & Norm Deviations

| ID | Dimension | Locations | Symptom / Entropy | Deletion Test Note |
| :--- | :--- | :--- | :--- | :--- |
| E-01 | CLI Contract | `cmd/clatch/...` | ... | ... |
```

---

## 2. Governance Backlog (Agent-Parallel Friendly)

Do **not** include time estimates (no hours, days, or sprints). Organize by
priority, dependency round, file boundaries, and machine-verifiable completion
criteria.

```markdown
# Clatch Entropy Backlog

## Round 1 (No Dependencies — Parallelizable)

### [Blocker / 重要 / 次要] <Task Title>
- **Owner / Worker**: Worker A (or single agent)
- **Dimension**: `<1..8 from audit-dimensions.md>`
- **File Boundaries**: `<exact files or packages touched; disjoint from sibling tasks>`
- **Goal**: `<what canonical state is achieved and what old path is deleted>`
- **Completion Criteria**:
  - `<specific caller migration + deletion check>`
  - `<new anti-regression test or check>`
  - `verify.sh` passes cleanly
- **Live-Kernel Verification Needed**: `<None | exact scenario from docs/verification.md>`

## Round 2 (Depends on Round 1)
...

## Merge Order
1. `<largest or foundational boundary change first>`
2. `<dependent or narrower changes next>`
```

---

## 3. Pending Decisions (Blockers Requiring Human Input)

```markdown
# Pending Decisions

| ID | Topic | Affected Area | Options Considered | Why Blocked |
| :--- | :--- | :--- | :--- | :--- |
| D-01 | ... | ... | A / B | Requires product / breaking CLI decision |
```

---

## 4. Round Log & ADR Entry

```markdown
## Round <N>: <Title>

- **Commit**: `<sha>` (if committed)
- **Files Changed**: `<list>`
- **Deleted / Superseded**: `<explicit list of removed code/shims>`
- **Options Considered & Decision**:
  - Option A: ...
  - Option B (chosen): ... (passed Deletion Test because ...)
- **Verification**:
  - `verify.sh`: `<pass/fail + key lines>`
  - New regression guardrail: `<test name / check added>`
  - Live-kernel verification deferred: `<None | items>`
```
