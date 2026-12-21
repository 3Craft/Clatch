package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// ProbeMagic prefixes every structured payload emitted by leak-prober.
	ProbeMagic = "CLATCH-PROBE"

	// DNSSuffix is used when encoding a probe token inside a synthetic DNS query.
	DNSSuffix = "clatch-leak.invalid"

	VerdictDirectLeak = "DIRECT_LEAK"
	VerdictViaProxy   = "VIA_PROXY"
	VerdictSuspect    = "SUSPECT_UNCLASSIFIED"
	VerdictNoise      = "NOISE"
)

// ProbeToken identifies a single outbound probe attempt from leak-prober.
type ProbeToken struct {
	RunID      string `json:"run_id"`
	Vector     string `json:"vector"`
	Phase      string `json:"phase"`
	Iface      string `json:"iface"`
	Bound      bool   `json:"bound"`
	Seq        uint64 `json:"seq"`
	ClientTSMS int64  `json:"client_ts_ms"`
}

// Encode serializes the probe token into a compact ASCII wire format.
func (t ProbeToken) Encode() string {
	bound := "0"
	if t.Bound {
		bound = "1"
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%d|%d",
		ProbeMagic,
		sanitizeField(t.RunID),
		sanitizeField(t.Vector),
		sanitizeField(t.Phase),
		sanitizeField(t.Iface),
		bound,
		t.Seq,
		t.ClientTSMS,
	)
}

func sanitizeField(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	replacer := strings.NewReplacer("|", "_", "\r", "_", "\n", "_", " ", "_", "\t", "_")
	return replacer.Replace(s)
}

// ExtractProbeToken scans arbitrary packet payload bytes for a CLATCH-PROBE token
// or a DNS-encoded clatch-leak.invalid query name.
func ExtractProbeToken(payload []byte) (ProbeToken, bool) {
	if tok, ok := extractMagicToken(payload); ok {
		return tok, true
	}
	if tok, ok := extractDNSToken(payload); ok {
		return tok, true
	}
	return ProbeToken{}, false
}

func extractMagicToken(payload []byte) (ProbeToken, bool) {
	prefix := []byte(ProbeMagic + "|")
	idx := bytes.Index(payload, prefix)
	if idx < 0 {
		return ProbeToken{}, false
	}
	rest := payload[idx:]
	end := len(rest)
	for i, b := range rest {
		if b == '\r' || b == '\n' || b == 0 || b == ' ' || b == '&' || b == '"' || b == '\'' {
			end = i
			break
		}
	}
	parts := strings.Split(string(rest[:end]), "|")
	if len(parts) != 8 || parts[0] != ProbeMagic {
		return ProbeToken{}, false
	}
	seq, err := strconv.ParseUint(parts[6], 10, 64)
	if err != nil {
		return ProbeToken{}, false
	}
	ts, err := strconv.ParseInt(parts[7], 10, 64)
	if err != nil {
		return ProbeToken{}, false
	}
	return ProbeToken{
		RunID:      parts[1],
		Vector:     parts[2],
		Phase:      parts[3],
		Iface:      parts[4],
		Bound:      parts[5] == "1",
		Seq:        seq,
		ClientTSMS: ts,
	}, true
}

// BuildDNSQuery constructs a standard UDP/TCP DNS A query encoding runID, vector,
// bound flag, and sequence in the QNAME labels so standard DNS decoders and raw
// packet sniffers can both attribute it.
func BuildDNSQuery(txID uint16, tok ProbeToken) []byte {
	bound := "u"
	if tok.Bound {
		bound = "b"
	}
	qname := fmt.Sprintf("s%d.%s.%s.%s.%s",
		tok.Seq,
		bound,
		sanitizeDNSLabel(tok.Vector),
		sanitizeDNSLabel(tok.RunID),
		DNSSuffix,
	)

	var buf bytes.Buffer
	// Header: ID, Flags (RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])

	for _, label := range strings.Split(qname, ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			label = label[:63]
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0) // root terminator
	// QTYPE=A (1), QCLASS=IN (1)
	buf.Write([]byte{0x00, 0x01, 0x00, 0x01})
	return buf.Bytes()
}

func sanitizeDNSLabel(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteByte('-')
		}
		if b.Len() >= 32 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "x"
	}
	return out
}

func extractDNSToken(payload []byte) (ProbeToken, bool) {
	// Skip optional 2-byte TCP DNS length prefix if present.
	data := payload
	if len(data) >= 14 {
		tcpLen := int(binary.BigEndian.Uint16(data[0:2]))
		if tcpLen == len(data)-2 {
			data = data[2:]
		}
	}
	if len(data) < 17 {
		return ProbeToken{}, false
	}
	qdCount := binary.BigEndian.Uint16(data[4:6])
	if qdCount == 0 || qdCount > 8 {
		return ProbeToken{}, false
	}

	pos := 12
	var labels []string
	for pos < len(data) {
		l := int(data[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(data) {
			return ProbeToken{}, false
		}
		labels = append(labels, string(data[pos:pos+l]))
		pos += l
	}
	if len(labels) < 6 {
		return ProbeToken{}, false
	}
	n := len(labels)
	if labels[n-2]+"."+labels[n-1] != DNSSuffix {
		return ProbeToken{}, false
	}
	seqStr := strings.TrimPrefix(labels[0], "s")
	seq, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil {
		return ProbeToken{}, false
	}
	return ProbeToken{
		RunID:  labels[3],
		Vector: labels[2],
		Phase:  "dns",
		Iface:  "-",
		Bound:  labels[1] == "b",
		Seq:    seq,
	}, true
}

// CatcherEvent records a single observed packet or L4 request on the catcher server.
type CatcherEvent struct {
	ServerTime   time.Time   `json:"server_time"`
	Source       string      `json:"source"` // "af_packet" or "l4_tcp" / "l4_udp"
	Proto        string      `json:"proto"`  // "tcp", "udp", "icmp", "icmpv6"
	SrcIP        string      `json:"src_ip"`
	SrcPort      uint16      `json:"src_port,omitempty"`
	DstIP        string      `json:"dst_ip"`
	DstPort      uint16      `json:"dst_port,omitempty"`
	TCPFlags     string      `json:"tcp_flags,omitempty"`
	PayloadBytes int         `json:"payload_bytes"`
	Token        *ProbeToken `json:"token,omitempty"`
	Verdict      string      `json:"verdict"`
	Reason       string      `json:"reason"`
}

// Classifier decides whether an incoming packet on the catcher represents a direct leak.
type Classifier struct {
	DirectIPs    map[netip.Addr]struct{}
	ProxyIPs     map[netip.Addr]struct{}
	WatchPorts   map[uint16]struct{}
	IgnorePorts  map[uint16]struct{}
	TargetRunIDs map[string]struct{}
}

// NewClassifier builds a Classifier from string IP slices and port lists.
func NewClassifier(directIPs, proxyIPs []string, watchPorts, ignorePorts []uint16) *Classifier {
	c := &Classifier{
		DirectIPs:    make(map[netip.Addr]struct{}),
		ProxyIPs:     make(map[netip.Addr]struct{}),
		WatchPorts:   make(map[uint16]struct{}),
		IgnorePorts:  make(map[uint16]struct{}),
		TargetRunIDs: make(map[string]struct{}),
	}
	for _, s := range directIPs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			c.DirectIPs[ip.Unmap()] = struct{}{}
		}
	}
	for _, s := range proxyIPs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			c.ProxyIPs[ip.Unmap()] = struct{}{}
		}
	}
	for _, p := range watchPorts {
		c.WatchPorts[p] = struct{}{}
	}
	for _, p := range ignorePorts {
		c.IgnorePorts[p] = struct{}{}
	}
	return c
}

// Classify assigns a Verdict and human-readable Reason to a CatcherEvent.
// It returns (verdict, reason, shouldRecord).
func (c *Classifier) Classify(ev CatcherEvent) (string, string, bool) {
	srcIP, validIP := parseAddr(ev.SrcIP)
	isDirect := validIP && c.hasDirect(srcIP)
	isProxy := validIP && c.hasProxy(srcIP)

	// Always record and evaluate any packet carrying a valid CLATCH-PROBE token.
	if ev.Token != nil {
		if ev.Token.Bound {
			return VerdictDirectLeak, fmt.Sprintf("interface-bound probe reached catcher from %s (iface=%s)", ev.SrcIP, ev.Token.Iface), true
		}
		if isDirect {
			return VerdictDirectLeak, fmt.Sprintf("probe reached catcher from configured direct IP %s", ev.SrcIP), true
		}
		if isProxy {
			return VerdictViaProxy, fmt.Sprintf("default-route probe arrived via known proxy IP %s", ev.SrcIP), true
		}
		if len(c.ProxyIPs) > 0 {
			return VerdictDirectLeak, fmt.Sprintf("probe arrived from unexpected non-proxy IP %s", ev.SrcIP), true
		}
		return VerdictSuspect, fmt.Sprintf("probe arrived from unclassified IP %s (configure --proxy-ips/--direct-ips to disambiguate)", ev.SrcIP), true
	}

	// Ignore excluded management ports (e.g. TCP/22 SSH) unless it had a probe token.
	if _, ignored := c.IgnorePorts[ev.DstPort]; ignored {
		return VerdictNoise, "ignored port", false
	}

	_, watchedPort := c.WatchPorts[ev.DstPort]
	isICMP := ev.Proto == "icmp" || ev.Proto == "icmpv6"

	// Any packet from a known direct IP (including bare TCP SYN or ICMP without payload)
	// hitting a non-ignored port is a leak!
	if isDirect {
		if watchedPort || isICMP || ev.TCPFlags == "SYN" {
			return VerdictDirectLeak, fmt.Sprintf("untagged %s packet from direct IP %s to port %d", ev.Proto, ev.SrcIP, ev.DstPort), true
		}
		return VerdictDirectLeak, fmt.Sprintf("raw %s packet from direct IP %s to port %d", ev.Proto, ev.SrcIP, ev.DstPort), true
	}

	// Untrusted internet noise hitting watched ports: record only if from proxy IP or watched SYN/ICMP.
	if isProxy && (watchedPort || isICMP) {
		return VerdictViaProxy, fmt.Sprintf("untagged %s packet from proxy IP %s to watched port %d", ev.Proto, ev.SrcIP, ev.DstPort), true
	}
	if watchedPort {
		return VerdictNoise, fmt.Sprintf("untagged internet packet from %s to watched port %d", ev.SrcIP, ev.DstPort), true
	}
	return VerdictNoise, "irrelevant background traffic", false
}

func (c *Classifier) hasDirect(ip netip.Addr) bool {
	_, ok := c.DirectIPs[ip]
	return ok
}

func (c *Classifier) hasProxy(ip netip.Addr) bool {
	_, ok := c.ProxyIPs[ip]
	return ok
}

func parseAddr(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// ProbeAttempt records a single client-side outbound attempt on the tested host.
type ProbeAttempt struct {
	ClientTime time.Time  `json:"client_time"`
	Token      ProbeToken `json:"token"`
	Proto      string     `json:"proto"`
	Target     string     `json:"target"`
	RouteIface string     `json:"route_iface"`
	Outcome    string     `json:"outcome"` // "blocked", "timeout", "connected", "replied", "skipped", "error"
	Error      string     `json:"error,omitempty"`
	ReplySrcIP string     `json:"reply_src_ip,omitempty"`
	DurationMS int64      `json:"duration_ms"`
}

// CatcherSummary aggregates server-side events for reporting and reconciliation.
type CatcherSummary struct {
	GeneratedAt    time.Time      `json:"generated_at"`
	StartedAt      time.Time      `json:"started_at"`
	RunIDFilter    string         `json:"run_id_filter,omitempty"`
	TotalRecorded  int            `json:"total_recorded"`
	DirectLeaks    int            `json:"direct_leaks"`
	ViaProxy       int            `json:"via_proxy"`
	Suspect        int            `json:"suspect"`
	Noise          int            `json:"noise"`
	ByVector       map[string]int `json:"by_vector"`
	LeaksByVector  map[string]int `json:"leaks_by_vector"`
	LeaksBySrcIP   map[string]int `json:"leaks_by_src_ip"`
	SampleLeaks    []CatcherEvent `json:"sample_leaks,omitempty"`
	SampleSuspects []CatcherEvent `json:"sample_suspects,omitempty"`
}

// Summarize builds a CatcherSummary from a slice of CatcherEvents, optionally filtered by runID.
func Summarize(events []CatcherEvent, startedAt time.Time, runID string) CatcherSummary {
	sum := CatcherSummary{
		GeneratedAt:   time.Now().UTC(),
		StartedAt:     startedAt.UTC(),
		RunIDFilter:   runID,
		ByVector:      make(map[string]int),
		LeaksByVector: make(map[string]int),
		LeaksBySrcIP:  make(map[string]int),
	}
	for _, ev := range events {
		if runID != "" {
			// When filtering by runID, keep matching tokens and any untagged DIRECT_LEAK.
			if ev.Token != nil {
				if ev.Token.RunID != runID {
					continue
				}
			} else if ev.Verdict != VerdictDirectLeak {
				continue
			}
		}
		sum.TotalRecorded++
		vec := "untagged:" + ev.Proto
		if ev.Token != nil {
			vec = ev.Token.Vector
		}
		sum.ByVector[vec]++

		switch ev.Verdict {
		case VerdictDirectLeak:
			sum.DirectLeaks++
			sum.LeaksByVector[vec]++
			sum.LeaksBySrcIP[ev.SrcIP]++
			if len(sum.SampleLeaks) < 25 {
				sum.SampleLeaks = append(sum.SampleLeaks, ev)
			}
		case VerdictViaProxy:
			sum.ViaProxy++
		case VerdictSuspect:
			sum.Suspect++
			if len(sum.SampleSuspects) < 25 {
				sum.SampleSuspects = append(sum.SampleSuspects, ev)
			}
		default:
			sum.Noise++
		}
	}
	return sum
}
