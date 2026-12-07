package firewall

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func makeFirewallBenchPrefixes(n int) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, n)
	for i := 0; len(prefixes) < n; i++ {
		idx := i * 2
		a := 11 + (idx>>16)&0x7f
		b := (idx >> 8) & 0xff
		c := idx & 0xff
		if a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 198 && (b == 18 || b == 19)) {
			continue
		}
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), 0}), 24))
	}
	return prefixes
}

func makeBenchMacOSConfig(b *testing.B, n int) policy.MacOSConfig {
	b.Helper()
	prefixes := makeFirewallBenchPrefixes(n)
	dir := b.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	var sb strings.Builder
	sb.WriteString(`{"schema":1,"networks":[`)
	for i, p := range prefixes {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%q", p.String())
	}
	sb.WriteString(`]}`)
	if err := os.WriteFile(polPath, []byte(sb.String()), 0600); err != nil {
		b.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "macos.json")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`{"schema":1,"platform":"macos","policy":%q}`, polPath)), 0600); err != nil {
		b.Fatal(err)
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		b.Fatal(err)
	}
	return cfg
}

func BenchmarkRenderPFTable_18k(b *testing.B) {
	prefixes := makeFirewallBenchPrefixes(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if s := RenderPFTable(prefixes); len(s) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkRenderMacOSPF_TableFile_18k(b *testing.B) {
	cfg := makeBenchMacOSConfig(b, 18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s, err := RenderMacOSPF(cfg, []string{"utun4"}, "/etc/clatch/pf-direct4.table")
		if err != nil || len(s) == 0 {
			b.Fatalf("err=%v len=%d", err, len(s))
		}
	}
}

func BenchmarkRenderGuard_18k(b *testing.B) {
	prefixes := makeFirewallBenchPrefixes(18000)
	cfg := policy.Config{
		Interface:      "ens18",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/clatch",
		ApprovedPolicy: "/etc/clatch/approved-policy.json",
		LAN:            []string{"192.168.1.0/24"},
		Local:          []string{"192.168.1.10/32"},
		Proxy: &policy.Proxy{
			Kind: "xray-core", Mode: "tproxy", Service: "xray.service",
			Binary: "/usr/local/bin/xray", Config: "/usr/local/etc/xray/config.json",
			PolicySource: "/etc/clatch/source-policy.json", DNSAddress: "127.0.0.1", DNSPort: 53,
		},
	}
	if err := cfg.Validate(); err != nil {
		b.Fatal(err)
	}
	approved := policy.Approved{Prefixes: prefixes}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s, err := RenderGuard(cfg, approved, 0)
		if err != nil || len(s) == 0 {
			b.Fatalf("err=%v len=%d", err, len(s))
		}
	}
}

func BenchmarkFingerprintTableJSON_18k(b *testing.B) {
	prefixes := makeFirewallBenchPrefixes(18000)
	var sb strings.Builder
	sb.WriteString(`{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"clatch_guard","handle":1}},{"set":{"family":"inet","name":"direct4","table":"clatch_guard","type":"ipv4_addr","handle":2,"elem":[`)
	for i, p := range prefixes {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"prefix":{"addr":%q,"len":%d}}`, p.Addr().String(), p.Bits())
	}
	sb.WriteString(`]}}]}`)
	data := []byte(sb.String())
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		fp, err := FingerprintTableJSON(data)
		if err != nil || len(fp) != 64 {
			b.Fatalf("fp=%q err=%v", fp, err)
		}
	}
}
