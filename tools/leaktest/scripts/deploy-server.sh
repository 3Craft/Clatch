#!/usr/bin/env bash
set -euo pipefail

# Deploy leak-catcher to the remote canary host via an internal LAN jump host.
# Defaults match the standard Clatch leak-test lab topology and can be overridden via flags/env.

JUMP_HOST="${JUMP_HOST:-}"
TARGET_HOST="${TARGET_HOST:-}"
TARGET_ARCH="${TARGET_ARCH:-amd64}"
IFACE="${IFACE:-eth0}"
DIRECT_IPS="${DIRECT_IPS:-}"
PROXY_IPS="${PROXY_IPS:-}"
ADMIN_ADDR="${ADMIN_ADDR:-127.0.0.1:39190}"
TCP_PORTS="${TCP_PORTS:-39101,39102,853,53}"
UDP_PORTS="${UDP_PORTS:-39101,39102,853,53,67}"
WATCH_PORTS="${WATCH_PORTS:-39101,39102,39103,853,53,67}"
IGNORE_PORTS="${IGNORE_PORTS:-22}"
SERVICE_NAME="clatch-leak-catcher"

usage() {
	cat <<EOF
Usage: $(basename "$0") [options]
  --jump <user@host>        Jump host reachable on LAN (required, or set JUMP_HOST)
  --target <user@host>      Canary server outside whitelist (required, or set TARGET_HOST)
  --arch <amd64|arm64>      Target Linux GOARCH (default: ${TARGET_ARCH})
  --iface <name>            Canary interface for AF_PACKET capture (default: ${IFACE})
  --direct-ips <csv>        Known direct public IPs of tested network (auto-detected from jump SSH if empty)
  --proxy-ips <csv>         Known proxy exit IPs (default route via TUN will be classified VIA_PROXY)
  --uninstall               Stop and remove the systemd service and binary on the canary server
EOF
}

UNINSTALL=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--jump) JUMP_HOST="$2"; shift 2 ;;
		--target) TARGET_HOST="$2"; shift 2 ;;
		--arch) TARGET_ARCH="$2"; shift 2 ;;
		--iface) IFACE="$2"; shift 2 ;;
		--direct-ips) DIRECT_IPS="$2"; shift 2 ;;
		--proxy-ips) PROXY_IPS="$2"; shift 2 ;;
		--uninstall) UNINSTALL=1; shift ;;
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

if [[ "${UNINSTALL}" -eq 1 ]]; then
	echo "==> Removing ${SERVICE_NAME} from ${TARGET_HOST} via ${JUMP_HOST}"
	ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' '
		systemctl disable --now ${SERVICE_NAME}.service 2>/dev/null || true
		rm -f /etc/systemd/system/${SERVICE_NAME}.service /usr/local/bin/clatch-leak-catcher
		systemctl daemon-reload
		echo UNINSTALLED_OK
	'"
	exit 0
fi

# Auto-detect the LAN's direct public egress IP via the jump host's SSH_CONNECTION if not explicitly provided.
if [[ -z "${DIRECT_IPS}" ]]; then
	DETECTED_IP="$(ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' 'echo \${SSH_CONNECTION%% *}'" | tr -d '[:space:]')"
	if [[ -n "${DETECTED_IP}" ]]; then
		DIRECT_IPS="${DETECTED_IP}"
		echo "==> Auto-detected direct public IP from jump host connection: ${DIRECT_IPS}"
	fi
fi

TMPDIR_LOCAL="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_LOCAL}"' EXIT
BIN_LOCAL="${TMPDIR_LOCAL}/clatch-leak-catcher"

echo "==> Cross-compiling leak-catcher (linux/${TARGET_ARCH})"
(
	cd "${REPO_ROOT}"
	GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="${TARGET_ARCH}" \
		go build -trimpath -ldflags='-s -w' -o "${BIN_LOCAL}" ./tools/leaktest/cmd/leak-catcher
)

echo "==> Staging binary via ${JUMP_HOST} -> ${TARGET_HOST}"
scp -q -o BatchMode=yes "${BIN_LOCAL}" "${JUMP_HOST}:/tmp/clatch-leak-catcher"
ssh -o BatchMode=yes "${JUMP_HOST}" "
	scp -q -o BatchMode=yes /tmp/clatch-leak-catcher '${TARGET_HOST}:/tmp/clatch-leak-catcher'
	rm -f /tmp/clatch-leak-catcher
"

EXEC_ARGS="-iface ${IFACE} -tcp-ports ${TCP_PORTS} -udp-ports ${UDP_PORTS} -watch-ports ${WATCH_PORTS} -ignore-ports ${IGNORE_PORTS} -admin-addr ${ADMIN_ADDR}"
if [[ -n "${DIRECT_IPS}" ]]; then
	EXEC_ARGS="${EXEC_ARGS} -direct-ips ${DIRECT_IPS}"
fi
if [[ -n "${PROXY_IPS}" ]]; then
	EXEC_ARGS="${EXEC_ARGS} -proxy-ips ${PROXY_IPS}"
fi

echo "==> Installing and starting ${SERVICE_NAME}.service on ${TARGET_HOST}"
ssh -o BatchMode=yes "${JUMP_HOST}" "ssh -o BatchMode=yes '${TARGET_HOST}' '
	set -euo pipefail
	systemctl stop ${SERVICE_NAME}.service 2>/dev/null || true
	install -m 0755 /tmp/clatch-leak-catcher /usr/local/bin/clatch-leak-catcher
	rm -f /tmp/clatch-leak-catcher
	mkdir -p /var/log/clatch-leak-catcher
	cat >/etc/systemd/system/${SERVICE_NAME}.service <<UNIT
[Unit]
Description=Clatch Adversarial Leak-Test Catcher
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/clatch-leak-catcher ${EXEC_ARGS}
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
	systemctl daemon-reload
	systemctl enable --now ${SERVICE_NAME}.service
	sleep 1
	systemctl is-active ${SERVICE_NAME}.service
	curl -fsS http://${ADMIN_ADDR}/health
'"
echo
echo "==> Deployed successfully."
