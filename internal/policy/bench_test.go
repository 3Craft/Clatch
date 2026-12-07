package policy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func makeBenchPrefixes(n int) ([]string, []netip.Prefix) {
	cidrs := make([]string, 0, n)
	prefixes := make([]netip.Prefix, 0, n)
	// Generate non-overlapping /24 prefixes spaced by 2 (so collapse doesn't merge them).
	for i := 0; len(prefixes) < n; i++ {
		idx := i * 2
		a := 11 + (idx>>16)&0x7f
		b := (idx >> 8) & 0xff
		c := idx & 0xff
		if a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 198 && (b == 18 || b == 19)) {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), 0}), 24)
		prefixes = append(prefixes, p)
		cidrs = append(cidrs, p.String())
	}
	return cidrs, prefixes
}

func makeBenchGeoIP(countries, perCountry int) []byte {
	var out []byte
	appendVarint := func(dst []byte, v uint64) []byte {
		var buf [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(buf[:], v)
		return append(dst, buf[:n]...)
	}
	appendBytes := func(dst []byte, field uint64, b []byte) []byte {
		dst = appendVarint(dst, (field<<3)|2)
		dst = appendVarint(dst, uint64(len(b)))
		return append(dst, b...)
	}
	for c := 0; c < countries; c++ {
		var code string
		if c == countries-2 {
			code = "CN"
		} else {
			code = fmt.Sprintf("C%03d", c)
		}
		var group []byte
		group = appendBytes(group, 1, []byte(code))
		count := perCountry
		if code == "CN" {
			count = 6000
		}
		for i := 0; i < count; i++ {
			idx := (c*1000 + i) * 2
			a := byte(11 + (idx>>16)%100)
			if a == 127 {
				a = 128
			}
			b := byte((idx >> 8) & 0xff)
			d := byte(idx & 0xff)
			var cidr []byte
			cidr = appendBytes(cidr, 1, []byte{a, b, d, 0})
			cidr = appendVarint(cidr, (2<<3)|0)
			cidr = appendVarint(cidr, 24)
			group = appendBytes(group, 2, cidr)
		}
		out = appendBytes(out, 1, group)
	}
	return out
}

func BenchmarkParse_18k(b *testing.B) {
	cidrs, _ := makeBenchPrefixes(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Parse(cidrs); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCoveringPrefix_18k(b *testing.B) {
	_, prefixes := makeBenchPrefixes(18000)
	queries := make([]netip.Prefix, 256)
	for i := range queries {
		if i%2 == 0 {
			p := prefixes[(i*70)%len(prefixes)]
			a := p.Addr().As4()
			a[3] = 42
			queries[i] = netip.PrefixFrom(netip.AddrFrom4(a), 32)
		} else {
			queries[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i), 1}), 32)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		hits := 0
		for _, q := range queries {
			if _, ok := CoveringPrefix(prefixes, q); ok {
				hits++
			}
		}
		if hits == 0 {
			b.Fatal("expected hits")
		}
	}
}

func BenchmarkDigest_18k(b *testing.B) {
	_, prefixes := makeBenchPrefixes(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if d := Digest(prefixes); len(d) != 64 {
			b.Fatal(d)
		}
	}
}

func BenchmarkElements_18k(b *testing.B) {
	_, prefixes := makeBenchPrefixes(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if s := Elements(prefixes, 32); len(s) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkExplainMacOS_18k(b *testing.B) {
	_, prefixes := makeBenchPrefixes(18000)
	rules := make(RuleSet, len(prefixes)+2)
	for _, p := range prefixes {
		rules[p] = FlagDirect
	}
	rules[netip.MustParsePrefix("192.168.1.0/24")] = FlagDirect | FlagLAN
	hit := prefixes[len(prefixes)/2].Addr()
	miss := netip.MustParseAddr("1.1.1.1")
	opts := ExplainOptions{Enforcement: EnforcementMacOSPF, BlockLANDNS: true}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		v1 := ExplainFor(hit, rules, opts)
		v2 := ExplainFor(miss, rules, opts)
		if !v1.AllowedDirect || v2.AllowedDirect {
			b.Fatalf("unexpected verdicts: %+v %+v", v1, v2)
		}
	}
}

func BenchmarkDecodeGeoIPv4_200Countries(b *testing.B) {
	raw := makeBenchGeoIP(200, 400)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		prefixes, err := DecodeGeoIPv4(raw, []string{"CN"})
		if err != nil || len(prefixes) == 0 {
			b.Fatalf("err=%v len=%d", err, len(prefixes))
		}
	}
}

func BenchmarkDiffPrefixes_18k(b *testing.B) {
	_, before := makeBenchPrefixes(18000)
	after := make([]netip.Prefix, 0, len(before)+10)
	after = append(after, before[:9000]...)
	after = append(after, before[9005:]...)
	after = append(after, netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("203.0.113.2/32"))
	after, _ = NormalizePrefixes(after)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		added, removed := diffPrefixes(before, after)
		if len(added) != 2 || len(removed) != 5 {
			b.Fatalf("added=%d removed=%d", len(added), len(removed))
		}
	}
}

func BenchmarkExtractMihomoNodes_LargeRules(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("dns:\n  fake-ip-range: 198.18.0.1/16\nproxies:\n")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&sb, "  - name: node-%d\n    type: ss\n    server: 198.51.100.%d\n    port: 443\n", i, (i%250)+1)
	}
	sb.WriteString("rules:\n")
	for i := 0; i < 15000; i++ {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,example-%d.com,PROXY\n", i)
	}
	path := filepath.Join(b.TempDir(), "mihomo.yaml")
	if err := os.WriteFile(path, []byte(sb.String()), 0600); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := ExtractMihomoNodes(path)
		if err != nil || len(res.ProxyIPv4s) == 0 {
			b.Fatalf("err=%v ips=%d", err, len(res.ProxyIPv4s))
		}
	}
}

func BenchmarkResolveDomainsIPv4_LocalUDP(b *testing.B) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil || len(msg.Questions) == 0 {
				continue
			}
			q := msg.Questions[0]
			go func(id uint16, q dnsmessage.Question, peer net.Addr) {
				time.Sleep(5 * time.Millisecond)
				var last byte = 10
				if len(q.Name.Data) > 4 {
					last = byte(10 + (int(q.Name.Data[4])-'0')*3 + int(q.Name.Data[5]))
				}
				resp := dnsmessage.Message{
					Header:    dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeSuccess},
					Questions: []dnsmessage.Question{q},
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, last}},
					}},
				}
				raw, err := resp.Pack()
				if err == nil {
					_, _ = pc.WriteTo(raw, peer)
				}
			}(msg.Header.ID, q, addr)
		}
	}()
	domains := make([]string, 24)
	for i := range domains {
		domains[i] = fmt.Sprintf("node%02d.example.test", i)
	}
	b.ResetTimer()
	for b.Loop() {
		resolved, failed := ResolveDomainsIPv4(context.Background(), domains, pc.LocalAddr().String())
		if len(failed) != 0 || len(resolved) == 0 {
			b.Fatalf("resolved=%d failed=%v", len(resolved), failed)
		}
	}
}
