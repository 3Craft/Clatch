#!/bin/sh
set -eu

upstream="${1:-/lib/netifd/proto/dhcp.sh}"
# Buffer the transformed upstream script and validate count == 1 before emitting
# any bytes so shell redirection never produces a truncated clatch_dhcp.sh.
body="$(awk '
/^[[:space:]]*add_protocol dhcp[[:space:]]*$/ { count++; next }
{ lines[++n] = $0 }
END {
	if (count != 1) exit 1
	for (i = 1; i <= n; i++) print lines[i]
}
' "$upstream")"

printf '%s\n' "$body"

cat <<'PROTO'

proto_clatch_dhcp_init_config() {
	proto_dhcp_init_config
}

proto_clatch_dhcp_setup() {
	/usr/sbin/clatch guard prepare /etc/clatch/config.json "$1" "$2" || {
		proto_notify_error "$1" CLATCH_GUARD_FAILED
		return 1
	}
	proto_dhcp_setup "$@"
}

proto_clatch_dhcp_renew() {
	/usr/sbin/clatch guard prepare /etc/clatch/config.json "$1" "$2" || {
		proto_notify_error "$1" CLATCH_GUARD_FAILED
		return 1
	}
	proto_dhcp_renew "$@"
}

proto_clatch_dhcp_teardown() {
	local rc=0
	proto_dhcp_teardown "$@" || rc=$?
	/usr/sbin/clatch guard gc --config /etc/clatch/config.json --apply >/dev/null || :
	return "$rc"
}

add_protocol clatch_dhcp
PROTO
