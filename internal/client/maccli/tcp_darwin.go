package maccli

import (
	"encoding/binary"
	"net/netip"

	"clatch-gateway/internal/policy"
	"golang.org/x/sys/unix"
)

// Decode the same packed pcblist_n records as Apple's netstat (network_cmds,
// netstat.tproj/inet.c). Layouts: XNU bsd/{netinet/in_pcb.h,netinet/tcp_var.h,
// sys/socketvar.h}. Both Darwin targets use pack(4) and 8-byte record strides.
// Refuse partial groups or incompatible layouts instead of guessing ownership.
func oldVergePeers(data []byte, pid int, old netip.Addr) map[netip.Addr]bool {
	const (
		genSize     = 24 // xinpgen, bookending the dump
		socket      = 1
		recvBuf     = 2
		sendBuf     = 4
		stats       = 8
		inPCB       = 16
		tcpPCB      = 32
		group       = socket | recvBuf | sendBuf | stats | inPCB | tcpPCB
		established = 4
	)
	u32 := binary.NativeEndian.Uint32
	// A header/trailer alone may reflect a restricted process view.
	if len(data) <= 2*genSize || u32(data) != genSize || pid <= 1 || !old.Is4() {
		return nil
	}
	gen := binary.NativeEndian.Uint64(data[8:])
	peers := make(map[netip.Addr]bool)
	var so, ip, tcp []byte
	var seen uint32
	for data = data[genSize:]; len(data) >= genSize; {
		size := int(u32(data))
		if size == genSize && len(data) == genSize && seen == 0 {
			return peers
		}
		step := (size + 7) &^ 7
		kind := u32(data[4:])
		if size <= genSize || step > len(data) || seen&kind != 0 {
			return nil
		}
		part := data[:size]
		switch kind {
		case socket:
			so = part
		case inPCB:
			ip = part
		case tcpPCB:
			tcp = part
		case recvBuf, sendBuf, stats:
		default:
			return nil
		}
		seen |= kind
		data = data[step:]
		if seen != group {
			continue
		}
		seen = 0
		if len(so) < 72 || len(ip) < 80 || len(tcp) < 40 {
			return nil
		}
		// so_last_pid, xso_protocol, inp_vflag, inp_gencnt, t_state.
		if int(u32(so[68:])) != pid || u32(so[36:]) != unix.IPPROTO_TCP || ip[44]&1 == 0 ||
			binary.NativeEndian.Uint64(ip[28:]) > gen || u32(tcp[36:]) != established {
			continue
		}
		// IPv4 occupies the low 32 bits of each in_addr_4in6 union.
		remote := netip.AddrFrom4([4]byte(ip[60:64]))
		local := netip.AddrFrom4([4]byte(ip[76:80]))
		if !policy.PublicNodeIP(remote) {
			continue
		}
		// A mix of old and new sockets to one IP is ambiguous, regardless of order.
		if _, found := peers[remote]; !found || local != old {
			peers[remote] = local == old
		}
	}
	return nil
}
