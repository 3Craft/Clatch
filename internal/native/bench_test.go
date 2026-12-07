package native

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func makeNativeBenchCIDRs(n int) ([]string, []netip.Prefix) {
	strs := make([]string, 0, n)
	prefixes := make([]netip.Prefix, 0, n)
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
		strs = append(strs, p.String())
	}
	return strs, prefixes
}

func BenchmarkEditWhitelist_Remove_5k(b *testing.B) {
	strs, _ := makeNativeBenchCIDRs(5000)
	raw, err := json.Marshal(map[string]any{
		"countryCodes": []string{"CN", "PRIVATE"},
		"customIps":    strs,
	})
	if err != nil {
		b.Fatal(err)
	}
	remove := strs[1000:1500]
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _, removed, err := EditWhitelist(raw, "remove", remove, false)
		if err != nil || len(removed) != len(remove) {
			b.Fatalf("err=%v removed=%d", err, len(removed))
		}
	}
}

func BenchmarkSameWhitelist_Identical_5k(b *testing.B) {
	strs, _ := makeNativeBenchCIDRs(5000)
	raw, err := json.Marshal(map[string]any{
		"countryCodes": []string{"CN", "PRIVATE"},
		"customIps":    strs,
	})
	if err != nil {
		b.Fatal(err)
	}
	rawCopy := append(json.RawMessage(nil), raw...)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !SameWhitelist(raw, rawCopy) {
			b.Fatal("expected same")
		}
	}
}

func BenchmarkVerifyCapturedNFTJSON_10k(b *testing.B) {
	_, prefixes := makeNativeBenchCIDRs(10000)
	var sb strings.Builder
	sb.WriteString(`{"nftables":[{"set":{"name":"whitelist4","elem":[`)
	for i, p := range prefixes {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"prefix":{"addr":%q,"len":%d}}`, p.Addr().String(), p.Bits())
	}
	sb.WriteString(`]}},{"set":{"name":"whitelist6","elem":[]}}]}`)
	data := []byte(sb.String())
	approved := policy.Approved{Prefixes: prefixes}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := verifyCapturedNFTJSON(data, approved, "whitelist4", "whitelist6"); err != nil {
			b.Fatal(err)
		}
	}
}
