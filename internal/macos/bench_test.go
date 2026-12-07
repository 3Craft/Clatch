package macos

import (
	"net/netip"
	"strings"
	"testing"
)

func makeMacOSBenchTable(n int) (string, []netip.Prefix) {
	prefixes := make([]netip.Prefix, 0, n)
	var sb strings.Builder
	for i := 0; len(prefixes) < n; i++ {
		idx := i * 2
		a := 11 + (idx>>16)&0x7f
		b := (idx >> 8) & 0xff
		c := idx & 0xff
		if a == 127 || a == 10 || (a == 192 && b == 168) || (a == 198 && (b == 18 || b == 19)) {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), 0}), 24)
		prefixes = append(prefixes, p)
		sb.WriteString("   ")
		sb.WriteString(p.String())
		sb.WriteByte('\n')
	}
	return sb.String(), prefixes
}

func BenchmarkParsePFTableEntries_18k(b *testing.B) {
	tableText, _ := makeMacOSBenchTable(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		got, err := parsePFTableEntries(tableText)
		if err != nil || len(got) != 18000 {
			b.Fatalf("err=%v len=%d", err, len(got))
		}
	}
}

func BenchmarkPrefixSlicesEqual_18k(b *testing.B) {
	_, prefixes := makeMacOSBenchTable(18000)
	other := append([]netip.Prefix(nil), prefixes...)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !prefixSlicesEqual(prefixes, other) {
			b.Fatal("expected equal")
		}
	}
}
