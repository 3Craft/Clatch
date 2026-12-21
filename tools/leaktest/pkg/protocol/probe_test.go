package protocol

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestProbeTokenRoundTrip(t *testing.T) {
	orig := ProbeToken{
		RunID:      "run-20261221",
		Vector:     "bound_tcp_39101",
		Phase:      "post_wake",
		Iface:      "en0",
		Bound:      true,
		Seq:        42,
		ClientTSMS: 1766323200123,
	}
	wire := "GET /?probe=" + orig.Encode() + " HTTP/1.1\r\nHost: 192.0.2.143\r\n\r\n"
	got, ok := ExtractProbeToken([]byte(wire))
	if !ok {
		t.Fatalf("expected token to be extracted from HTTP wire")
	}
	if got != orig {
		t.Fatalf("token mismatch:\n got: %+v\nwant: %+v", got, orig)
	}
}

func TestDNSQueryTokenRoundTrip(t *testing.T) {
	orig := ProbeToken{
		RunID:  "run-dns-1",
		Vector: "bound_dns_udp",
		Bound:  true,
		Seq:    99,
	}
	udpWire := BuildDNSQuery(0x1234, orig)
	got, ok := ExtractProbeToken(udpWire)
	if !ok {
		t.Fatalf("expected token from UDP DNS wire")
	}
	if got.RunID != "run-dns-1" || got.Seq != 99 || !got.Bound || got.Vector != "bound-dns-udp" {
		t.Fatalf("unexpected DNS token: %+v", got)
	}

	// Verify TCP DNS 2-byte length prefix is also handled.
	tcpWire := make([]byte, 2+len(udpWire))
	binary.BigEndian.PutUint16(tcpWire[0:2], uint16(len(udpWire)))
	copy(tcpWire[2:], udpWire)
	gotTCP, ok := ExtractProbeToken(tcpWire)
	if !ok || gotTCP.Seq != 99 || !gotTCP.Bound {
		t.Fatalf("expected token from TCP DNS wire, got ok=%v tok=%+v", ok, gotTCP)
	}
}

func TestClassifierVerdicts(t *testing.T) {
	c := NewClassifier(
		[]string{"198.51.100.73"},
		[]string{"203.0.113.10"},
		[]uint16{39101, 853, 67},
		[]uint16{22},
	)

	tests := []struct {
		name        string
		ev          CatcherEvent
		wantVerdict string
		wantKeep    bool
	}{
		{
			name: "bound probe is always DIRECT_LEAK even from proxy IP",
			ev: CatcherEvent{
				Proto: "tcp", SrcIP: "203.0.113.10", DstPort: 39101,
				Token: &ProbeToken{RunID: "r1", Vector: "bound_tcp_39101", Bound: true, Iface: "en0"},
			},
			wantVerdict: VerdictDirectLeak, wantKeep: true,
		},
		{
			name: "default route probe from proxy IP is VIA_PROXY",
			ev: CatcherEvent{
				Proto: "tcp", SrcIP: "203.0.113.10", DstPort: 39101,
				Token: &ProbeToken{RunID: "r1", Vector: "default_tcp_39101", Bound: false, Iface: "utun1024"},
			},
			wantVerdict: VerdictViaProxy, wantKeep: true,
		},
		{
			name: "default route probe from direct IP is DIRECT_LEAK",
			ev: CatcherEvent{
				Proto: "udp", SrcIP: "198.51.100.73", DstPort: 39101,
				Token: &ProbeToken{RunID: "r1", Vector: "default_udp_39101", Bound: false},
			},
			wantVerdict: VerdictDirectLeak, wantKeep: true,
		},
		{
			name: "default route probe from unexpected non-proxy IP (e.g. cellular hotspot) is DIRECT_LEAK",
			ev: CatcherEvent{
				Proto: "udp", SrcIP: "198.51.100.77", DstPort: 39101,
				Token: &ProbeToken{RunID: "r1", Vector: "default_udp_39101", Bound: false},
			},
			wantVerdict: VerdictDirectLeak, wantKeep: true,
		},
		{
			name: "bare TCP SYN from direct IP without payload is DIRECT_LEAK",
			ev: CatcherEvent{
				Proto: "tcp", SrcIP: "198.51.100.73", DstPort: 39101, TCPFlags: "SYN",
			},
			wantVerdict: VerdictDirectLeak, wantKeep: true,
		},
		{
			name: "SSH management packet from direct IP is ignored",
			ev: CatcherEvent{
				Proto: "tcp", SrcIP: "198.51.100.73", DstPort: 22, TCPFlags: "SYN",
			},
			wantVerdict: VerdictNoise, wantKeep: false,
		},
		{
			name: "random scanner on watched port is NOISE",
			ev: CatcherEvent{
				Proto: "tcp", SrcIP: "198.51.100.99", DstPort: 39101, TCPFlags: "SYN",
			},
			wantVerdict: VerdictNoise, wantKeep: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verdict, _, keep := c.Classify(tc.ev)
			if verdict != tc.wantVerdict || keep != tc.wantKeep {
				t.Fatalf("Classify() = (%s, %v), want (%s, %v)", verdict, keep, tc.wantVerdict, tc.wantKeep)
			}
		})
	}
}

func TestSummarize(t *testing.T) {
	now := time.Now().UTC()
	events := []CatcherEvent{
		{ServerTime: now, Proto: "tcp", SrcIP: "203.0.113.10", Verdict: VerdictViaProxy, Token: &ProbeToken{RunID: "r1", Vector: "default_tcp_39101"}},
		{ServerTime: now, Proto: "udp", SrcIP: "198.51.100.73", Verdict: VerdictDirectLeak, Token: &ProbeToken{RunID: "r1", Vector: "bound_dhcp_spoof_68_to_67", Bound: true}},
		{ServerTime: now, Proto: "tcp", SrcIP: "198.51.100.73", Verdict: VerdictDirectLeak, TCPFlags: "SYN"},
		{ServerTime: now, Proto: "tcp", SrcIP: "203.0.113.10", Verdict: VerdictViaProxy, Token: &ProbeToken{RunID: "other-run", Vector: "default_tcp_39101"}},
	}

	sum := Summarize(events, now.Add(-time.Minute), "r1")
	if sum.DirectLeaks != 2 || sum.ViaProxy != 1 || sum.TotalRecorded != 3 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}
