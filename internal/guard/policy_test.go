package guard

import (
	"net/netip"
	"strings"
	"testing"
	"unsafe"

	"clatch-gateway/internal/policy"
)

func TestPolicyKeyABI(t *testing.T) {
	var k Key
	if size := unsafe.Sizeof(k); size != 24 {
		t.Fatalf("key has %d bytes instead of 24", size)
	}
	if unsafe.Offsetof(k.PrefixLen) != 0 || unsafe.Offsetof(k.Family) != 4 || unsafe.Offsetof(k.Address) != 8 {
		t.Fatalf("unexpected Key field offsets: prefixlen=%d family=%d address=%d",
			unsafe.Offsetof(k.PrefixLen), unsafe.Offsetof(k.Family), unsafe.Offsetof(k.Address))
	}
	if Direct != 1 || LAN != 2 || Local != 4 || DiagnosticClient != 8 || DiagnosticDestination != 16 {
		t.Fatalf("policy flag bitmask drifted from bpf/guard.h")
	}

	parsed, err := ParsePolicy(strings.NewReader("4 192.168.1.0/24 3\n4 192.168.1.96/32 11\n4 198.18.0.42/32 16\n6 fc00::/7 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	key := Key{PrefixLen: 56, Family: 4, Address: [16]byte{192, 168, 1}}
	if parsed[key] != Direct|LAN {
		t.Fatalf("missing ABI key %+v", key)
	}

	// Verify platform-agnostic RuleSet round-trip preserves exact entries.
	rs, err := parsed.ToRuleSet()
	if err != nil {
		t.Fatalf("ToRuleSet failed: %v", err)
	}
	reencoded := FromRuleSet(rs)
	if len(reencoded) != len(parsed) || reencoded[key] != Direct|LAN {
		t.Fatalf("FromRuleSet round-trip mismatch: got %d entries, want %d", len(reencoded), len(parsed))
	}
	wantPrefix := netip.MustParsePrefix("192.168.1.0/24")
	if rs[wantPrefix] != policy.FlagDirect|policy.FlagLAN {
		t.Fatalf("unexpected RuleSet entry for %s: %d", wantPrefix, rs[wantPrefix])
	}
}

func TestPolicyRejectsUnsafeEntries(t *testing.T) {
	for _, input := range []string{
		"",
		"4 0.0.0.0/0 1\n",
		"4 192.168.1.1/24 1\n",
		"4 192.168.1.0/24 4\n",
		"4 192.168.1.96/32 11\n",
		"4 192.168.1.0/24 3\n4 192.168.1.0/24 1\n",
		"6 192.168.1.0/24 3\n",
	} {
		if _, err := ParsePolicy(strings.NewReader(input)); err == nil {
			t.Errorf("unsafe policy accepted: %q", input)
		}
	}
}

func TestSettingsAndCountersABI(t *testing.T) {
	var s Settings
	if size := unsafe.Sizeof(s); size != SettingsSize {
		t.Fatalf("Settings size = %d, want %d (bpf/guard.h struct guard_settings)", size, SettingsSize)
	}
	if unsafe.Offsetof(s.DiagnosticUID) != 0 || unsafe.Offsetof(s.PublicIPv6) != 4 || unsafe.Offsetof(s.TrustedTUNIfindex) != 8 {
		t.Fatalf("unexpected Settings offsets: uid=%d ipv6=%d tun=%d",
			unsafe.Offsetof(s.DiagnosticUID), unsafe.Offsetof(s.PublicIPv6), unsafe.Offsetof(s.TrustedTUNIfindex))
	}
	if len(counterNames) != 10 {
		t.Fatalf("counterNames length = %d, want 10 (bpf/guard.h enum verdict_counter)", len(counterNames))
	}
	if len(mapNames) != 3 {
		t.Fatalf("mapNames length = %d, want 3", len(mapNames))
	}
}
