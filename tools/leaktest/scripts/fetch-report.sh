#!/usr/bin/env bash
set -euo pipefail

# Fetch leak-catcher summary/events from the canary server via the LAN jump host,
# optionally reset counters, or reconcile against a local leak-prober JSONL log.

JUMP_HOST="${JUMP_HOST:-}"
TARGET_HOST="${TARGET_HOST:-}"
ADMIN_ADDR="${ADMIN_ADDR:-127.0.0.1:39190}"
RUN_ID=""
CLIENT_LOG=""
RESET=0
SHOW_LEAKS=0

usage() {
	cat <<EOF
Usage: $(basename "$0") [options]
  --jump <user@host>        Jump host reachable on LAN (required, or set JUMP_HOST)
  --target <user@host>      Canary server (required, or set TARGET_HOST)
  --run-id <id>             Filter summary/reconciliation to a specific run_id
  --client-log <path>       Local leak-prober JSONL log to reconcile with server summary
  --leaks                   Also dump recent DIRECT_LEAK / SUSPECT events from server
  --reset                   Reset server counters and truncate event log before a new scenario
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
		--jump) JUMP_HOST="$2"; shift 2 ;;
		--target) TARGET_HOST="$2"; shift 2 ;;
		--run-id) RUN_ID="$2"; shift 2 ;;
		--client-log) CLIENT_LOG="$2"; shift 2 ;;
		--leaks) SHOW_LEAKS=1; shift ;;
		--reset) RESET=1; shift ;;
		-h|--help) usage; exit 0 ;;
		*) echo "Unknown option: $1" >&2; usage; exit 2 ;;
	esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

if [[ -z "${JUMP_HOST}" || -z "${TARGET_HOST}" ]]; then
	echo "error: --jump (or JUMP_HOST) and --target (or TARGET_HOST) are required" >&2
	usage >&2
	exit 2
fi

if [[ "${RESET}" -eq 1 ]]; then
	echo "==> Resetting leak-catcher state on ${TARGET_HOST} via ${JUMP_HOST}"
	ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' 'curl -fsS -X POST http://${ADMIN_ADDR}/reset'"
	echo
	exit 0
fi

QUERY=""
if [[ -n "${RUN_ID}" ]]; then
	QUERY="?run_id=${RUN_ID}"
fi

TMP_SUMMARY="$(mktemp)"
trap 'rm -f "${TMP_SUMMARY}"' EXIT

ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' 'curl -fsS \"http://${ADMIN_ADDR}/summary${QUERY}\"'" > "${TMP_SUMMARY}"

if [[ "${SHOW_LEAKS}" -eq 1 ]]; then
	echo "==> Server leak/suspect events:"
	LEAK_Q="?only_leaks=1&limit=50"
	if [[ -n "${RUN_ID}" ]]; then
		LEAK_Q="${LEAK_Q}&run_id=${RUN_ID}"
	fi
	ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' 'curl -fsS \"http://${ADMIN_ADDR}/events${LEAK_Q}\"'"
	echo
fi

RECONCILE_ARGS=(reconcile --server-summary "${TMP_SUMMARY}")
if [[ -n "${CLIENT_LOG}" ]]; then
	RECONCILE_ARGS+=(--client-log "${CLIENT_LOG}")
fi
if [[ -n "${RUN_ID}" ]]; then
	RECONCILE_ARGS+=(--run-id "${RUN_ID}")
fi

(
	cd "${REPO_ROOT}"
	GOWORK=off go run ./tools/leaktest/cmd/leak-prober "${RECONCILE_ARGS[@]}"
)
