package policy

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

func encodeGeoIPTestFixture(groups map[string][]netip.Prefix) []byte {
	var out []byte
	codes := make([]string, 0, len(groups))
	for c := range groups {
		codes = append(codes, c)
	}
	slices.Sort(codes)
	for _, code := range codes {
		var group []byte
		group = appendProtoBytes(group, 1, []byte(code))
		for _, p := range groups[code] {
			var cidr []byte
			cidr = appendProtoBytes(cidr, 1, p.Addr().AsSlice())
			cidr = appendProtoVarint(cidr, 2, uint64(p.Bits()))
			group = appendProtoBytes(group, 2, cidr)
		}
		out = appendProtoBytes(out, 1, group)
	}
	return out
}

func appendProtoVarint(dst []byte, fieldNum, val uint64) []byte {
	dst = binary.AppendUvarint(dst, fieldNum<<3|0)
	return binary.AppendUvarint(dst, val)
}

func appendProtoBytes(dst []byte, fieldNum uint64, payload []byte) []byte {
	dst = binary.AppendUvarint(dst, fieldNum<<3|2)
	dst = binary.AppendUvarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

func TestDecodeGeoIPGroupsAndIPv4(t *testing.T) {
	raw := encodeGeoIPTestFixture(map[string][]netip.Prefix{
		"CN": {
			netip.MustParsePrefix("1.0.1.0/24"),
			netip.MustParsePrefix("1.0.2.0/24"),
			netip.MustParsePrefix("2400:3200::/32"),
		},
		"PRIVATE": {
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("198.18.0.0/15"), // Fake-IP pool must be excluded
		},
	})

	// IPv4-only extraction excludes IPv6 and Fake-IP.
	v4, err := DecodeGeoIPv4(raw, []string{"CN", "PRIVATE"})
	if err != nil {
		t.Fatalf("DecodeGeoIPv4 failed: %v", err)
	}
	want := []string{"1.0.1.0/24", "1.0.2.0/24", "10.0.0.0/8"}
	if !slices.Equal(Strings(v4), want) {
		t.Fatalf("DecodeGeoIPv4 = %v, want %v", Strings(v4), want)
	}

	// Native-style group decoding retains IPv6 while excluding Fake-IP and checking canonical CIDRs.
	groups, err := DecodeGeoIPGroups(raw, []string{"CN", "PRIVATE"}, GeoIPDecodeOptions{
		StrictCanonical: true,
		ExcludeFakeIP:   true,
	})
	if err != nil {
		t.Fatalf("DecodeGeoIPGroups failed: %v", err)
	}
	if len(groups["CN"]) != 3 || len(groups["PRIVATE"]) != 1 {
		t.Fatalf("unexpected group sizes: CN=%d PRIVATE=%d", len(groups["CN"]), len(groups["PRIVATE"]))
	}

	// StrictCanonical rejects non-masked CIDRs.
	nonCanon := encodeGeoIPTestFixture(map[string][]netip.Prefix{
		"CN": {netip.MustParsePrefix("1.0.1.5/24")},
	})
	if _, err := DecodeGeoIPGroups(nonCanon, []string{"CN"}, GeoIPDecodeOptions{StrictCanonical: true}); err == nil {
		t.Fatal("expected StrictCanonical to reject noncanonical prefix 1.0.1.5/24")
	}

	// Invalid /0 prefix on FakeIP base must still be rejected even when ExcludeFakeIP is enabled.
	var badCIDR []byte
	badCIDR = appendProtoBytes(badCIDR, 1, []byte{198, 18, 0, 0})
	badCIDR = appendProtoVarint(badCIDR, 2, 0)
	var badGroup []byte
	badGroup = appendProtoBytes(badGroup, 1, []byte("PRIVATE"))
	badGroup = appendProtoBytes(badGroup, 2, badCIDR)
	badPayload := appendProtoBytes(nil, 1, badGroup)
	if _, err := DecodeGeoIPGroups(badPayload, []string{"PRIVATE"}, GeoIPDecodeOptions{ExcludeFakeIP: true}); err == nil {
		t.Fatal("expected /0 prefix on 198.18.0.0 to be rejected before ExcludeFakeIP filtering")
	}
}
