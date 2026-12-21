package main

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

func buildEthIPv4(vlan bool, proto byte, src, dst [4]byte, l4 []byte) []byte {
	var eth []byte
	eth = append(eth, make([]byte, 12)...) // dst+src MAC
	if vlan {
		eth = append(eth, 0x81, 0x00, 0x00, 0x0a)
	}
	eth = append(eth, 0x08, 0x00) // IPv4

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
	ip[9] = proto
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])

	return append(append(eth, ip...), l4...)
}

func TestParseEthernetTCPSYN(t *testing.T) {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 54321)
	binary.BigEndian.PutUint16(tcp[2:4], 39101)
	tcp[12] = 5 << 4 // 20-byte header
	tcp[13] = 0x02   // SYN

	frame := buildEthIPv4(false, 6, [4]byte{198, 51, 100, 73}, [4]byte{192, 0, 2, 143}, tcp)
	pkt, ok := ParseEthernetFrame(frame)
	if !ok {
		t.Fatalf("expected valid Ethernet IPv4 TCP frame")
	}
	if pkt.Proto != "tcp" || pkt.SrcPort != 54321 || pkt.DstPort != 39101 || pkt.TCPFlags != "SYN" {
		t.Fatalf("unexpected parsed TCP packet: %+v", pkt)
	}
	if pkt.SrcIP != netip.MustParseAddr("198.51.100.73") || pkt.DstIP != netip.MustParseAddr("192.0.2.143") {
		t.Fatalf("unexpected IPs: %s -> %s", pkt.SrcIP, pkt.DstIP)
	}
}

func TestParseVLANUDPPayloadToken(t *testing.T) {
	tok := protocol.ProbeToken{
		RunID:      "r-vlan",
		Vector:     "bound_udp_39101",
		Phase:      "steady",
		Iface:      "en0",
		Bound:      true,
		Seq:        7,
		ClientTSMS: 1700000000000,
	}
	payload := []byte(tok.Encode())
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)

	frame := buildEthIPv4(true, 17, [4]byte{198, 51, 100, 73}, [4]byte{192, 0, 2, 143}, udp)
	pkt, ok := ParseEthernetFrame(frame)
	if !ok {
		t.Fatalf("expected valid VLAN UDP frame")
	}
	if pkt.Proto != "udp" || pkt.SrcPort != 68 || pkt.DstPort != 67 {
		t.Fatalf("unexpected parsed UDP packet: %+v", pkt)
	}
	got, found := protocol.ExtractProbeToken(pkt.Payload)
	if !found || got != tok {
		t.Fatalf("expected token %+v, got found=%v tok=%+v", tok, found, got)
	}
}

func TestParseICMPPayloadToken(t *testing.T) {
	tok := protocol.ProbeToken{
		RunID:      "r-icmp",
		Vector:     "bound_icmp",
		Phase:      "steady",
		Iface:      "en0",
		Bound:      true,
		Seq:        3,
		ClientTSMS: 1700000000001,
	}
	icmpHdr := make([]byte, 8)
	icmpHdr[0] = 8 // Echo Request
	l4 := append(icmpHdr, []byte(tok.Encode())...)

	frame := buildEthIPv4(false, 1, [4]byte{198, 51, 100, 73}, [4]byte{192, 0, 2, 143}, l4)
	pkt, ok := ParseEthernetFrame(frame)
	if !ok || pkt.Proto != "icmp" {
		t.Fatalf("expected valid ICMP packet, got ok=%v pkt=%+v", ok, pkt)
	}
	got, found := protocol.ExtractProbeToken(pkt.Payload)
	if !found || got != tok {
		t.Fatalf("expected ICMP token %+v, got found=%v tok=%+v", tok, found, got)
	}
}
