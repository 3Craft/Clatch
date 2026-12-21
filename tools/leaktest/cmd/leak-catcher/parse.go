package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// ParsedPacket represents a decoded L3/L4 packet from an Ethernet or raw IP frame.
type ParsedPacket struct {
	Proto    string
	SrcIP    netip.Addr
	DstIP    netip.Addr
	SrcPort  uint16
	DstPort  uint16
	TCPFlags string
	Payload  []byte
}

// ParseEthernetFrame decodes an Ethernet II frame (with optional single 802.1Q VLAN tag)
// into a ParsedPacket. Returns ok=false for non-IP or truncated frames.
func ParseEthernetFrame(frame []byte) (ParsedPacket, bool) {
	if len(frame) < 14 {
		return ParsedPacket{}, false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	offset := 14
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(frame) < 18 {
			return ParsedPacket{}, false
		}
		etherType = binary.BigEndian.Uint16(frame[16:18])
		offset = 18
	}
	switch etherType {
	case 0x0800:
		return ParseIPv4Packet(frame[offset:])
	case 0x86dd:
		return ParseIPv6Packet(frame[offset:])
	default:
		return ParsedPacket{}, false
	}
}

// ParseIPv4Packet decodes an IPv4 packet and its L4 header (TCP, UDP, ICMP).
func ParseIPv4Packet(pkt []byte) (ParsedPacket, bool) {
	if len(pkt) < 20 {
		return ParsedPacket{}, false
	}
	if pkt[0]>>4 != 4 {
		return ParsedPacket{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return ParsedPacket{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen >= ihl && totalLen < len(pkt) {
		pkt = pkt[:totalLen]
	}

	var src, dst [4]byte
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	out := ParsedPacket{
		SrcIP: netip.AddrFrom4(src),
		DstIP: netip.AddrFrom4(dst),
	}
	return parseL4(out, pkt[9], pkt[ihl:], false)
}

// ParseIPv6Packet decodes an IPv6 packet (basic fixed header) and its L4 payload.
func ParseIPv6Packet(pkt []byte) (ParsedPacket, bool) {
	if len(pkt) < 40 {
		return ParsedPacket{}, false
	}
	if pkt[0]>>4 != 6 {
		return ParsedPacket{}, false
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if 40+payloadLen <= len(pkt) {
		pkt = pkt[:40+payloadLen]
	}
	var src, dst [16]byte
	copy(src[:], pkt[8:24])
	copy(dst[:], pkt[24:40])
	out := ParsedPacket{
		SrcIP: netip.AddrFrom16(src).Unmap(),
		DstIP: netip.AddrFrom16(dst).Unmap(),
	}
	return parseL4(out, pkt[6], pkt[40:], true)
}

func parseL4(out ParsedPacket, protoNum byte, l4 []byte, isV6 bool) (ParsedPacket, bool) {
	switch protoNum {
	case 6: // TCP
		if len(l4) < 20 {
			return ParsedPacket{}, false
		}
		out.Proto = "tcp"
		out.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		out.DstPort = binary.BigEndian.Uint16(l4[2:4])
		dataOffset := int(l4[12]>>4) * 4
		if dataOffset < 20 || dataOffset > len(l4) {
			dataOffset = len(l4)
		}
		out.TCPFlags = formatTCPFlags(l4[13])
		out.Payload = l4[dataOffset:]
		return out, true

	case 17: // UDP
		if len(l4) < 8 {
			return ParsedPacket{}, false
		}
		out.Proto = "udp"
		out.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		out.DstPort = binary.BigEndian.Uint16(l4[2:4])
		out.Payload = l4[8:]
		return out, true

	case 1: // ICMPv4
		if len(l4) < 8 {
			return ParsedPacket{}, false
		}
		out.Proto = "icmp"
		out.Payload = l4[8:]
		return out, true

	case 58: // ICMPv6
		if !isV6 || len(l4) < 8 {
			return ParsedPacket{}, false
		}
		out.Proto = "icmpv6"
		out.Payload = l4[8:]
		return out, true

	default:
		out.Proto = fmt.Sprintf("ipproto_%d", protoNum)
		out.Payload = l4
		return out, true
	}
}

func formatTCPFlags(flags byte) string {
	var parts []string
	if flags&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if flags&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if flags&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if flags&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if flags&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if flags&0x20 != 0 {
		parts = append(parts, "URG")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, ",")
}
