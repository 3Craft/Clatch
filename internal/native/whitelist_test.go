package native

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestEditAndCompareWhitelistCrossPlatform(t *testing.T) {
	orig := json.RawMessage(`{"countryCodes":["CN","PRIVATE"],"customIps":["198.51.100.1/32"],"other":{"id":9007199254740993}}`)
	reordered := json.RawMessage(`{"other":{"id":9007199254740993},"customIps":["198.51.100.1/32"],"countryCodes":["CN","PRIVATE"]}`)
	if !SameWhitelist(orig, reordered) {
		t.Fatal("SameWhitelist should treat key-reordered whitelists with 53-bit+ ints as equal")
	}

	next, added, removed, err := EditWhitelist(orig, "add", []string{"203.0.113.7"}, false)
	if err != nil || !slices.Equal(added, []string{"203.0.113.7/32"}) || len(removed) != 0 {
		t.Fatalf("add failed: added=%v removed=%v err=%v", added, removed, err)
	}
	ips, err := CustomIPs(next)
	if err != nil || !slices.Equal(ips, []string{"198.51.100.1/32", "203.0.113.7/32"}) {
		t.Fatalf("unexpected custom IPs: %v (err=%v)", ips, err)
	}

	// Reject unrestricted CIDR and missing CN/PRIVATE groups.
	if _, _, _, err := EditWhitelist(orig, "add", []string{"0.0.0.0/0"}, false); err == nil {
		t.Fatal("expected /0 rejection")
	}
	badGroups := json.RawMessage(`{"countryCodes":["CN"],"customIps":[]}`)
	if _, _, _, err := EditWhitelist(badGroups, "show", nil, false); err == nil {
		t.Fatal("expected missing PRIVATE group rejection")
	}
}
