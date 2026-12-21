#!/usr/bin/env bash
set -euo pipefail

# Install or uninstall a temporary, non-destructive macOS LaunchDaemon that starts
# leak-prober early during system boot to test for boot-time firewall race windows
# and sleep/wake transitions.

LABEL="com.clatch.leakprober"
PLIST="/Library/LaunchDaemons/${LABEL}.plist"
BIN_DST="/usr/local/bin/clatch-leak-prober"
LOG_DIR="/var/log/clatch-leak-prober"
TARGET_IP="${TARGET_IP:-}"
RUN_ID="${RUN_ID:-boot-$(date -u +%Y%m%d-%H%M%S)}"

usage() {
	cat <<EOF
Usage: sudo $(basename "$0") <install|uninstall|status> [options]
  --target <ip>    Canary target IP (required for install, or set TARGET_IP)
  --run-id <id>    Run ID tag for boot/wake logs (default: ${RUN_ID})
EOF
}

if [[ $# -lt 1 ]]; then
	usage
	exit 2
fi
ACTION="$1"
shift

while [[ $# -gt 0 ]]; do
	case "$1" in
		--target) TARGET_IP="$2"; shift 2 ;;
		--run-id) RUN_ID="$2"; shift 2 ;;
		-h|--help) usage; exit 0 ;;
		*) echo "Unknown option: $1" >&2; usage; exit 2 ;;
	esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

case "${ACTION}" in
	install)
		if [[ "$(id -u)" -ne 0 ]]; then
			echo "error: install requires sudo" >&2
			exit 1
		fi
		if [[ -z "${TARGET_IP}" ]]; then
			echo "error: --target (or TARGET_IP) is required for install" >&2
			exit 2
		fi
		echo "==> Building leak-prober for macOS"
		(
			cd "${REPO_ROOT}"
			GOWORK=off CGO_ENABLED=0 go build -trimpath -o "${BIN_DST}" ./tools/leaktest/cmd/leak-prober
		)
		chmod 0755 "${BIN_DST}"
		mkdir -p "${LOG_DIR}"
		launchctl bootout "system/${LABEL}" 2>/dev/null || true

		cat >"${PLIST}" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>${LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>${BIN_DST}</string>
		<string>run</string>
		<string>--target</string>
		<string>${TARGET_IP}</string>
		<string>--run-id</string>
		<string>${RUN_ID}</string>
		<string>--phase</string>
		<string>boot_race</string>
		<string>--interval</string>
		<string>250ms</string>
		<string>--burst-interval</string>
		<string>100ms</string>
		<string>--log-file</string>
		<string>${LOG_DIR}/attempts.jsonl</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>${LOG_DIR}/stdout.log</string>
	<key>StandardErrorPath</key>
	<string>${LOG_DIR}/stderr.log</string>
</dict>
</plist>
PLIST
		chown root:wheel "${PLIST}"
		chmod 0644 "${PLIST}"
		launchctl bootstrap system "${PLIST}"
		echo "==> Installed and started ${LABEL} (run_id=${RUN_ID})."
		echo "    Logs: ${LOG_DIR}/attempts.jsonl"
		echo "    Remember to run: sudo $(basename "$0") uninstall  after finishing reboot tests."
		;;

	uninstall)
		if [[ "$(id -u)" -ne 0 ]]; then
			echo "error: uninstall requires sudo" >&2
			exit 1
		fi
		launchctl bootout "system/${LABEL}" 2>/dev/null || true
		rm -f "${PLIST}" "${BIN_DST}"
		echo "==> Uninstalled ${LABEL}."
		;;

	status)
		launchctl print "system/${LABEL}" 2>&1 | head -n 30 || true
		;;

	*)
		usage
		exit 2
		;;
esac
