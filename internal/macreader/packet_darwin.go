package macreader

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"time"

	"clatch-gateway/internal/client"
	"golang.org/x/sys/unix"
)

// Darwin's if_pflog.h has a 61-byte signature plus three alignment bytes.
// action, subrule and direction belong to the matched rule. rule_pid is
// the installer and must never be used for application attribution.
const (
	pfHeader = 64
	pfDrop   = 1
	pfOut    = 2
)

type logRules struct {
	parent uint32
	name   string
	labels map[uint32]string
}

func (r logRules) packet(frame []byte) (client.Block, bool) {
	var b client.Block
	if len(frame) < pfHeader || frame[0] != 61 || frame[2] != pfDrop || frame[60] != pfOut ||
		binary.BigEndian.Uint32(frame[36:40]) != r.parent || unix.ByteSliceToString(frame[20:36]) != r.name {
		return b, false
	}
	b.RuleNumber = binary.BigEndian.Uint32(frame[40:44])
	b.Rule = r.labels[b.RuleNumber]
	b.Interface = unix.ByteSliceToString(frame[4:20])
	if b.Rule == "" || b.Interface == "" {
		return b, false
	}
	ip := frame[pfHeader:]
	var src, dst netip.Addr
	var proto byte
	var off int
	var fragment bool
	switch frame[1] {
	case unix.AF_INET:
		if len(ip) < 20 || ip[0]>>4 != 4 {
			return b, false
		}
		off = int(ip[0]&15) * 4
		size := int(binary.BigEndian.Uint16(ip[2:4]))
		if off < 20 || off > len(ip) || size < off {
			return b, false
		}
		ip = ip[:min(size, len(ip))]
		proto = ip[9]
		src = netip.AddrFrom4([4]byte(ip[12:16]))
		dst = netip.AddrFrom4([4]byte(ip[16:20]))
		fragment = binary.BigEndian.Uint16(ip[6:8])&0x1fff != 0
	case unix.AF_INET6:
		if len(ip) < 40 || ip[0]>>4 != 6 {
			return b, false
		}
		ip = ip[:min(40+int(binary.BigEndian.Uint16(ip[4:6])), len(ip))]
		src = netip.AddrFrom16([16]byte(ip[8:24]))
		dst = netip.AddrFrom16([16]byte(ip[24:40]))
		proto, off = ip[6], 40
		// Walk extension headers before reading ports. A later fragment
		// begins inside the payload even if Next Header identifies TCP.
		for !fragment && off+2 <= len(ip) {
			var length int
			switch proto {
			case 0, 43, 60:
				length = (int(ip[off+1]) + 1) * 8
			case 51:
				length = (int(ip[off+1]) + 2) * 4
			case 44:
				if off+8 > len(ip) {
					return b, false
				}
				fragment = binary.BigEndian.Uint16(ip[off+2:off+4])&0xfff8 != 0
				length = 8
			}
			if length == 0 {
				break
			}
			proto, off = ip[off], off+length
		}
	default:
		return b, false
	}
	var sport, dport uint16
	switch proto {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		b.Protocol = "TCP"
		if proto == unix.IPPROTO_UDP {
			b.Protocol = "UDP"
		}
		if !fragment && off+4 <= len(ip) {
			sport = binary.BigEndian.Uint16(ip[off:])
			dport = binary.BigEndian.Uint16(ip[off+2:])
		}
	case unix.IPPROTO_ICMP:
		b.Protocol = "ICMP"
	case unix.IPPROTO_ICMPV6:
		b.Protocol = "ICMPv6"
	default:
		b.Protocol = "IP " + strconv.Itoa(int(proto))
	}
	b.Source = netip.AddrPortFrom(src, sport)
	b.Target = netip.AddrPortFrom(dst, dport)
	return b, true
}

// Each read contains one or more Darwin bpf_hdr records aligned to 4 bytes.
// The captured length may be much smaller than the original packet.
func (r logRules) decode(buf []byte, batch *client.BlockBatch) error {
	order := binary.NativeEndian
	for len(buf) > 0 {
		if len(buf) < unix.SizeofBpfHdr {
			return client.ErrLogCapture
		}
		hdr := int(order.Uint16(buf[16:18]))
		size := int(order.Uint32(buf[8:12]))
		wire := order.Uint32(buf[12:16])
		if hdr < unix.SizeofBpfHdr || hdr+size > len(buf) || int(wire) < size {
			return client.ErrLogCapture
		}
		if b, ok := r.packet(buf[hdr : hdr+size]); ok {
			b.At = time.Unix(int64(order.Uint32(buf)), 1000*int64(order.Uint32(buf[4:8])))
			b.Bytes = wire - pfHeader
			if len(batch.Entries) < client.MaxBlockBatch {
				batch.Entries = append(batch.Entries, b)
			} else {
				batch.Dropped++
			}
		}
		next := (hdr + size + 3) &^ 3
		buf = buf[min(next, len(buf)):]
	}
	return nil
}
