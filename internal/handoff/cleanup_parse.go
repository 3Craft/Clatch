package handoff

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"clatch-gateway/internal/policy"
)

// SocketEntry represents a parsed IPv4 TCP/UDP socket line from `ss -4Hntp` / `ss -4Hnup`.
type SocketEntry struct {
	Proto     string
	State     string
	LocalIP   netip.Addr
	LocalPort uint16
	PeerIP    netip.Addr
	PeerPort  uint16
	Processes []string
}

var ssProcessExpr = regexp.MustCompile(`"([^"]+)"`)

// ParseSSSockets parses non-header numeric `ss -4 -H -n -t/-u -p` output.
func ParseSSSockets(output, proto string) []SocketEntry {
	var out []SocketEntry
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		state := fields[0]
		if state != "ESTAB" && state != "SYN-SENT" {
			continue
		}
		localAP, ok := parseSSAddrPort(fields[3])
		if !ok || !localAP.Addr().Is4() {
			continue
		}
		peerAP, ok := parseSSAddrPort(fields[4])
		if !ok || !peerAP.Addr().Is4() {
			continue
		}
		var procs []string
		if len(fields) > 5 {
			rest := strings.Join(fields[5:], " ")
			for _, m := range ssProcessExpr.FindAllStringSubmatch(rest, -1) {
				if len(m) >= 2 && m[1] != "" && !slices.Contains(procs, m[1]) {
					procs = append(procs, m[1])
				}
			}
		}
		out = append(out, SocketEntry{
			Proto:     proto,
			State:     state,
			LocalIP:   localAP.Addr().Unmap(),
			LocalPort: localAP.Port(),
			PeerIP:    peerAP.Addr().Unmap(),
			PeerPort:  peerAP.Port(),
			Processes: procs,
		})
	}
	return out
}

func parseSSAddrPort(raw string) (netip.AddrPort, bool) {
	// Strip optional %ifname scope suffix (e.g. 192.168.11.2%eth2:45678).
	idx := strings.LastIndexByte(raw, ':')
	if idx <= 0 || idx >= len(raw)-1 {
		return netip.AddrPort{}, false
	}
	host := raw[:idx]
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	portVal, err := strconv.ParseUint(raw[idx+1:], 10, 16)
	if err != nil || portVal == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(portVal)), true
}

// FilterSockets selects only sockets strictly bound to OldSourceIP, owned by an approved proxy
// process, outside ProtectedPrefixes, and (when OnlyDestinations is set) targeting OnlyDestinations.
func FilterSockets(entries []SocketEntry, req CleanupRequest) []SocketEntry {
	if !req.OldSourceIP.IsValid() {
		return nil
	}
	oldIP := req.OldSourceIP.Unmap()
	out := make([]SocketEntry, 0, len(entries))
	for _, s := range entries {
		if s.LocalIP != oldIP {
			continue
		}
		if !matchesAnyProcess(s.Processes, req.ProxyProcesses) {
			continue
		}
		peerPrefix := netip.PrefixFrom(s.PeerIP, 32)
		if len(req.ProtectedPrefixes) > 0 && policy.Match(req.ProtectedPrefixes, peerPrefix) {
			continue
		}
		if len(req.OnlyDestinations) > 0 && !policy.Match(req.OnlyDestinations, peerPrefix) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func matchesAnyProcess(found, allowed []string) bool {
	if len(allowed) == 0 {
		return false
	}
	for _, f := range found {
		for _, a := range allowed {
			if strings.EqualFold(f, a) {
				return true
			}
		}
	}
	return false
}

// ConntrackEntry captures the original and reply tuples from `conntrack -L`.
type ConntrackEntry struct {
	Proto     string
	OrigSrc   netip.Addr
	OrigDst   netip.Addr
	OrigSPort uint16
	OrigDPort uint16
	ReplySrc  netip.Addr
	ReplyDst  netip.Addr
}

// ParseConntrackEntries parses IPv4 TCP/UDP lines from `conntrack -L -f ipv4`.
func ParseConntrackEntries(output string) []ConntrackEntry {
	var out []ConntrackEntry
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := fields[0]
		if proto != "tcp" && proto != "udp" {
			continue
		}
		var (
			e         ConntrackEntry
			seenOrig  bool
			seenReply bool
		)
		e.Proto = proto
		for _, f := range fields {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				addr, err := netip.ParseAddr(v)
				if err != nil || !addr.Is4() {
					continue
				}
				if !seenOrig {
					e.OrigSrc = addr.Unmap()
				} else if !seenReply {
					e.ReplySrc = addr.Unmap()
				}
			case "dst":
				addr, err := netip.ParseAddr(v)
				if err != nil || !addr.Is4() {
					continue
				}
				if !seenOrig {
					e.OrigDst = addr.Unmap()
					seenOrig = true
				} else if !seenReply {
					e.ReplyDst = addr.Unmap()
					seenReply = true
				}
			case "sport":
				if !seenReply && e.OrigSPort == 0 {
					if p, err := strconv.ParseUint(v, 10, 16); err == nil {
						e.OrigSPort = uint16(p)
					}
				}
			case "dport":
				if !seenReply && e.OrigDPort == 0 {
					if p, err := strconv.ParseUint(v, 10, 16); err == nil {
						e.OrigDPort = uint16(p)
					}
				}
			}
		}
		if e.OrigSrc.IsValid() && e.OrigDst.IsValid() && e.OrigSPort > 0 && e.OrigDPort > 0 {
			out = append(out, e)
		}
	}
	return out
}

// FilterConntrack rejects forwarded LAN flows. NAT reply destinations are
// shared with unrelated connections and are never ownership evidence.
func FilterConntrack(entries []ConntrackEntry, req CleanupRequest) []ConntrackEntry {
	if !req.OldSourceIP.IsValid() {
		return nil
	}
	oldIP := req.OldSourceIP.Unmap()
	out := make([]ConntrackEntry, 0, len(entries))
	for _, e := range entries {
		if e.OrigSrc != oldIP {
			continue
		}
		dstPrefix := netip.PrefixFrom(e.OrigDst, 32)
		if len(req.ProtectedPrefixes) > 0 && policy.Match(req.ProtectedPrefixes, dstPrefix) {
			continue
		}
		if len(req.OnlyDestinations) > 0 && !policy.Match(req.OnlyDestinations, dstPrefix) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// SocketConntrackMatches counts corroborating original tuples only. A match
// is part of the socket preview, not an additional connection to close.
func SocketConntrackMatches(entries []ConntrackEntry, sockets []SocketEntry) int {
	type tuple struct {
		proto        string
		src, dst     netip.Addr
		sport, dport uint16
	}
	set := make(map[tuple]bool, len(sockets))
	for _, s := range sockets {
		set[tuple{s.Proto, s.LocalIP, s.PeerIP, s.LocalPort, s.PeerPort}] = true
	}
	var count int
	for _, e := range entries {
		key := tuple{e.Proto, e.OrigSrc, e.OrigDst, e.OrigSPort, e.OrigDPort}
		if set[key] {
			count++
			delete(set, key)
		}
	}
	return count
}

func endpointHosts(h *policy.UplinkHandoffConfig) ([]netip.Prefix, error) {
	if h == nil || len(h.ProxyEndpoints) == 0 {
		return nil, nil
	}
	// Preserve adjacent /32 hosts. A collapsed CIDR would only query its first IP.
	return policy.ParseHosts(h.ProxyEndpoints)
}

// IPRouteRecord models one entry from `ip -4 -j route show default` or `ip -4 -j route get`.
type IPRouteRecord struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
	PrefSrc string `json:"prefsrc"`
	Metric  int    `json:"metric"`
}

// ParseDefaultRouteDevice extracts the highest-priority (lowest metric) default route device and gateway.
func ParseDefaultRouteDevice(raw []byte) (dev string, gw netip.Addr, prefSrc netip.Addr, ok bool) {
	var records []IPRouteRecord
	if err := json.Unmarshal(raw, &records); err != nil || len(records) == 0 {
		return "", netip.Addr{}, netip.Addr{}, false
	}
	bestIdx := -1
	for i, r := range records {
		if r.Dev == "" {
			continue
		}
		if bestIdx == -1 || r.Metric < records[bestIdx].Metric {
			bestIdx = i
		}
	}
	if bestIdx == -1 {
		return "", netip.Addr{}, netip.Addr{}, false
	}
	best := records[bestIdx]
	gw, _ = netip.ParseAddr(best.Gateway)
	prefSrc, _ = netip.ParseAddr(best.PrefSrc)
	return best.Dev, gw.Unmap(), prefSrc.Unmap(), true
}

// ParseRouteGetDevice extracts the egress device selected by `ip -4 -j route get <dst>`.
func ParseRouteGetDevice(raw []byte) (dev string, ok bool) {
	var records []IPRouteRecord
	if err := json.Unmarshal(raw, &records); err != nil || len(records) == 0 {
		return "", false
	}
	for _, r := range records {
		if r.Dev != "" {
			return r.Dev, true
		}
	}
	return "", false
}

// BuildSSKillBatches models legacy commands for offline comparison only.
// A historical tuple does not authorize closing a possibly reused socket.
func BuildSSKillBatches(sockets []SocketEntry, batchSize int) [][]string {
	if batchSize <= 0 {
		batchSize = 24
	}
	var tcpSockets, udpSockets []SocketEntry
	for _, s := range sockets {
		if s.Proto == "udp" {
			udpSockets = append(udpSockets, s)
		} else {
			tcpSockets = append(tcpSockets, s)
		}
	}
	var batches [][]string
	appendProto := func(flag string, list []SocketEntry) {
		for i := 0; i < len(list); i += batchSize {
			end := i + batchSize
			if end > len(list) {
				end = len(list)
			}
			chunk := list[i:end]
			args := make([]string, 0, 2+len(chunk)*8)
			args = append(args, "-K", flag)
			for idx, s := range chunk {
				if idx > 0 {
					args = append(args, "or")
				}
				args = append(args,
					"(",
					"src", s.LocalIP.String()+":"+strconv.Itoa(int(s.LocalPort)),
					"and",
					"dst", s.PeerIP.String()+":"+strconv.Itoa(int(s.PeerPort)),
					")",
				)
			}
			batches = append(batches, args)
		}
	}
	appendProto("-t", tcpSockets)
	appendProto("-u", udpSockets)
	return batches
}

// BuildConntrackDeleteArgs models exact original tuples for offline comparison.
// The coordinator never issues these commands.
func BuildConntrackDeleteArgs(entries []ConntrackEntry, oldIP netip.Addr) [][]string {
	if !oldIP.IsValid() || len(entries) == 0 {
		return nil
	}
	oldIP = oldIP.Unmap()
	type ctKey struct {
		proto        string
		dst          netip.Addr
		sport, dport uint16
	}
	seen := make(map[ctKey]bool, len(entries))
	var out [][]string
	for _, e := range entries {
		if e.OrigSrc != oldIP || e.OrigSPort == 0 || e.OrigDPort == 0 {
			continue
		}
		k := ctKey{proto: e.Proto, dst: e.OrigDst, sport: e.OrigSPort, dport: e.OrigDPort}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, []string{"-D", "-p", e.Proto, "-s", oldIP.String(), "-d", e.OrigDst.String(),
			"--sport", strconv.Itoa(int(e.OrigSPort)), "--dport", strconv.Itoa(int(e.OrigDPort))})
	}
	return out
}
