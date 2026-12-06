package native

import (
	"net/netip"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestVerifyCapturedNFTJSON(t *testing.T) {
	approved := policy.Approved{
		Prefixes: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.51.100.10/32"),
			netip.MustParsePrefix("fc00::/7"),
		},
	}
	// nftables merges adjacent prefixes into ranges or keeps prefix/single addr objects.
	raw := []byte(`{
	  "nftables": [
	    {"set": {"name": "direct4", "elem": [
	      {"range": ["192.0.2.0", "192.0.2.255"]},
	      "198.51.100.10"
	    ]}},
	    {"set": {"name": "direct6", "elem": [
	      {"prefix": {"addr": "fc00::", "len": 7}}
	    ]}}
	  ]
	}`)
	if err := verifyCapturedNFTJSON(raw, approved, "direct4", "direct6"); err != nil {
		t.Fatalf("expected matching nft JSON to pass, got: %v", err)
	}

	drifted := []byte(`{
	  "nftables": [
	    {"set": {"name": "direct4", "elem": ["198.51.100.10"]}},
	    {"set": {"name": "direct6", "elem": [{"prefix": {"addr": "fc00::", "len": 7}}]}}
	  ]
	}`)
	if err := verifyCapturedNFTJSON(drifted, approved, "direct4", "direct6"); err == nil {
		t.Fatal("expected drifted direct4 set to fail verification")
	}
}
