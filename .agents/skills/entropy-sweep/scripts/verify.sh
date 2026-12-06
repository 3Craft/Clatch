#!/usr/bin/env bash
set -euo pipefail

# Cross-platform verification gate for Clatch entropy-sweep batches.
# Mirrors .github/workflows/ci.yml checks while working cleanly on both macOS and Linux.

QUICK=0
for arg in "$@"; do
  case "$arg" in
    --quick)
      QUICK=1
      ;;
    -h|--help)
      echo "Usage: $0 [--quick]"
      echo "  --quick   Run host vet/test, Linux amd64 vet, shell check, and CLI JSON smoke checks only."
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$REPO_ROOT"

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

step() {
  printf '\n==> %s\n' "$1"
}

validate_json() {
  local label="$1"
  local file="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$file" >/dev/null
  elif command -v jq >/dev/null 2>&1; then
    jq empty "$file" >/dev/null
  else
    echo "    (warn: neither python3 nor jq found; skipped JSON parse check for $label)"
    return 0
  fi
  echo "    ok: $label valid JSON"
}

HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"
echo "Clatch entropy-sweep verification gate (host=${HOST_OS}/${HOST_ARCH}, quick=${QUICK})"

step "1. Host go vet & unit tests (${HOST_OS}/${HOST_ARCH})"
go vet ./...
go test -race ./...

step "2. Linux cross-arch go vet"
GOOS=linux GOARCH=amd64 go vet ./...
if [ "$QUICK" -eq 0 ]; then
  GOOS=linux GOARCH=arm64 go vet ./...
  GOOS=linux GOARCH=arm GOARM=7 go vet ./...
  GOOS=linux GOARCH=riscv64 go vet ./...
fi

if [ "$QUICK" -eq 0 ]; then
  step "3. Cross-platform vet & build (Darwin, FreeBSD, Windows)"
  GOOS=darwin GOARCH=arm64 go vet ./...
  GOOS=darwin GOARCH=amd64 go vet ./...
  GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/clatch
  GOOS=darwin GOARCH=amd64 go build -o /dev/null ./cmd/clatch
  GOOS=freebsd GOARCH=amd64 go vet ./...
  GOOS=freebsd GOARCH=amd64 go build -o /dev/null ./cmd/clatch
  GOOS=windows GOARCH=amd64 go vet ./...
  GOOS=windows GOARCH=amd64 go build -o /dev/null ./cmd/clatch

  step "4. Linux cross-build check"
  BPF_OBJ="internal/guard/gateway_bpfel.o"
  BUILD_TAGS=()
  if [ -f "$BPF_OBJ" ]; then
    echo "    found $BPF_OBJ -> testing with -tags embedded_bpf"
    BUILD_TAGS=(-tags embedded_bpf)
  else
    echo "    $BPF_OBJ not present -> testing without embedded_bpf tag"
  fi
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build "${BUILD_TAGS[@]}" -o /dev/null ./cmd/clatch
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build "${BUILD_TAGS[@]}" -o /dev/null ./cmd/clatch
  CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build "${BUILD_TAGS[@]}" -o /dev/null ./cmd/clatch
  CGO_ENABLED=0 GOOS=linux GOARCH=riscv64 go build "${BUILD_TAGS[@]}" -o /dev/null ./cmd/clatch
fi

step "5. CLI machine-contract smoke checks"
BIN="$TMPDIR_WORK/clatch"
CGO_ENABLED=0 go build -o "$BIN" ./cmd/clatch

"$BIN" version --json > "$TMPDIR_WORK/version.json"
validate_json "clatch version --json" "$TMPDIR_WORK/version.json"

"$BIN" help --json > "$TMPDIR_WORK/help.json"
validate_json "clatch help --json" "$TMPDIR_WORK/help.json"

"$BIN" schema --list --json > "$TMPDIR_WORK/schema-list.json"
validate_json "clatch schema --list --json" "$TMPDIR_WORK/schema-list.json"

step "6. OpenWrt POSIX shell syntax check"
sh -n deploy/openwrt/clatch_static.sh
sh -n deploy/openwrt/generate-dhcp.sh
echo "    ok: OpenWrt shell scripts syntax valid"

printf '\nAll verification gates passed.\n'
printf 'Note: Offline checks do not exercise live kernel/runtime paths (TCX, nftables, pfctl, netifd, conntrack, v2rayA SQLite).\n'
printf '      Record any live-host checks needed per docs/verification.md.\n'
