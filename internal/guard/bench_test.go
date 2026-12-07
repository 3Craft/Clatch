package guard

import (
	"net/netip"
	"testing"

	"clatch-gateway/internal/policy"
)

func makeGuardBenchRuleSet(n int) policy.RuleSet {
	rules := make(policy.RuleSet, n)
	for i := 0; len(rules) < n; i++ {
		idx := i * 2
		a := 11 + (idx>>16)&0x7f
		b := (idx >> 8) & 0xff
		c := idx & 0xff
		if a == 127 || a == 10 {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), 0}), 24)
		rules[p] = Direct
	}
	return rules
}

func BenchmarkFromRuleSet_18k(b *testing.B) {
	rules := makeGuardBenchRuleSet(18000)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		p := FromRuleSet(rules)
		if len(p) != len(rules) {
			b.Fatal(len(p))
		}
	}
}

func BenchmarkPolicyValidate_18k(b *testing.B) {
	p := FromRuleSet(makeGuardBenchRuleSet(18000))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := p.validate(); err != nil {
			b.Fatal(err)
		}
	}
}
