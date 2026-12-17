package policy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"clatch-gateway/internal/geoip"
)

// FakeIPPool is the standard Mihomo / Clash Verge Fake-IP IPv4 pool (RFC 2544 benchmark range).
var FakeIPPool = geoip.FakeIPPool

// GeoIPDecodeOptions controls filtering and validation when decoding geoip.dat.
type GeoIPDecodeOptions struct {
	IPv4Only        bool
	StrictCanonical bool
	ExcludeFakeIP   bool
	RequireAllCodes bool
}

func nextProtoField(raw []byte) (num uint64, wire uint64, val uint64, body []byte, rest []byte, err error) {
	key, n := binary.Uvarint(raw)
	if n <= 0 || key>>3 == 0 {
		return 0, 0, 0, nil, nil, fmt.Errorf("invalid GeoIP protobuf field")
	}
	raw = raw[n:]
	num, wire = key>>3, key&7
	switch wire {
	case 0:
		v, n := binary.Uvarint(raw)
		if n <= 0 {
			return 0, 0, 0, nil, nil, fmt.Errorf("invalid GeoIP protobuf varint")
		}
		return num, wire, v, nil, raw[n:], nil
	case 1:
		if len(raw) < 8 {
			return 0, 0, 0, nil, nil, fmt.Errorf("truncated GeoIP protobuf field")
		}
		return num, wire, 0, raw[:8], raw[8:], nil
	case 2:
		size, n := binary.Uvarint(raw)
		if n <= 0 {
			return 0, 0, 0, nil, nil, fmt.Errorf("invalid GeoIP protobuf length")
		}
		raw = raw[n:]
		if size > uint64(len(raw)) {
			return 0, 0, 0, nil, nil, fmt.Errorf("truncated GeoIP protobuf field")
		}
		return num, wire, 0, raw[:size], raw[size:], nil
	case 5:
		if len(raw) < 4 {
			return 0, 0, 0, nil, nil, fmt.Errorf("truncated GeoIP protobuf field")
		}
		return num, wire, 0, raw[:4], raw[4:], nil
	default:
		return 0, 0, 0, nil, nil, fmt.Errorf("unsupported GeoIP protobuf field type")
	}
}

func matchWantCode(raw []byte, wantList []string) (string, bool) {
	// Trim ASCII whitespace without allocating.
	for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n') {
		raw = raw[1:]
	}
	for len(raw) > 0 && (raw[len(raw)-1] == ' ' || raw[len(raw)-1] == '\t' || raw[len(raw)-1] == '\r' || raw[len(raw)-1] == '\n') {
		raw = raw[:len(raw)-1]
	}
	for _, w := range wantList {
		if len(raw) != len(w) {
			continue
		}
		equal := true
		for i := range raw {
			b := raw[i]
			if b >= 'a' && b <= 'z' {
				b -= 'a' - 'A'
			}
			if b != w[i] {
				equal = false
				break
			}
		}
		if equal {
			return w, true
		}
	}
	return "", false
}

// DecodeGeoIPGroups decodes requested country/group codes from raw V2Ray/Mihomo
// protobuf geoip.dat bytes using a single-pass wire parser that skips unwanted groups.
func DecodeGeoIPGroups(data []byte, codes []string, opts GeoIPDecodeOptions) (map[string][]netip.Prefix, error) {
	want := make(map[string]bool, len(codes))
	wantList := make([]string, 0, len(codes))
	for _, c := range codes {
		upper := strings.ToUpper(strings.TrimSpace(c))
		if upper != "" && !want[upper] {
			want[upper] = true
			wantList = append(wantList, upper)
		}
	}
	groups := make(map[string][]netip.Prefix, len(want))

	for len(data) != 0 {
		num, _, _, groupBytes, rest, err := nextProtoField(data)
		if err != nil {
			return nil, err
		}
		data = rest
		if num != 1 {
			continue
		}

		// Fast-path: field 1 (country_code) is normally first; scan only until found.
		code := ""
		matched := false
		codeSeen := false
		scan := groupBytes
		for len(scan) != 0 {
			fnum, _, _, fbody, frest, err := nextProtoField(scan)
			if err != nil {
				return nil, err
			}
			scan = frest
			if fnum == 1 {
				code, matched = matchWantCode(fbody, wantList)
				codeSeen = true
				if !matched {
					break
				}
				break
			}
		}
		if !codeSeen || !matched {
			continue
		}
		if _, duplicate := groups[code]; duplicate {
			return nil, fmt.Errorf("duplicate GeoIP group %s", code)
		}

		list := make([]netip.Prefix, 0, len(groupBytes)/10)
		cur := groupBytes
		for len(cur) != 0 {
			fnum, _, fval, fbody, frest, err := nextProtoField(cur)
			if err != nil {
				return nil, err
			}
			cur = frest
			switch fnum {
			case 2:
				prefix, err := decodeGeoIPCIDR(fbody, opts)
				if err != nil {
					return nil, err
				}
				if !prefix.IsValid() {
					continue
				}
				list = append(list, prefix)
			case 3:
				if fval != 0 {
					return nil, fmt.Errorf("inverse GeoIP group %s cannot be imported", code)
				}
			}
		}
		groups[code] = list
	}

	if opts.RequireAllCodes {
		var missing []string
		for code := range want {
			if _, ok := groups[code]; !ok {
				missing = append(missing, code)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			return nil, fmt.Errorf("GeoIP group(s) not found in database: %s", strings.Join(missing, ", "))
		}
	}
	return groups, nil
}

// ExtractGeoIPv4 decodes a V2Ray/Mihomo protobuf geoip.dat file and returns canonical IPv4 CIDR
// prefixes for the requested country/group codes (for example ["CN"]).
func ExtractGeoIPv4(path string, codes []string) ([]netip.Prefix, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeGeoIPv4(data, codes)
}

// DecodeGeoIPv4 parses raw geoip.dat protobuf bytes and extracts IPv4 prefixes for codes.
func DecodeGeoIPv4(data []byte, codes []string) ([]netip.Prefix, error) {
	if len(codes) == 0 {
		codes = []string{"CN"}
	}
	groups, err := DecodeGeoIPGroups(data, codes, GeoIPDecodeOptions{
		IPv4Only:        true,
		StrictCanonical: false,
		ExcludeFakeIP:   true,
		RequireAllCodes: true,
	})
	if err != nil {
		return nil, err
	}
	total := 0
	for _, list := range groups {
		total += len(list)
	}
	if total == 0 {
		return nil, fmt.Errorf("GeoIP extraction produced no IPv4 prefixes")
	}
	var prefixes []netip.Prefix
	if len(groups) == 1 {
		for _, list := range groups {
			prefixes = list
		}
	} else {
		prefixes = make([]netip.Prefix, 0, total)
		for _, list := range groups {
			prefixes = append(prefixes, list...)
		}
	}
	return finalizePrefixes(prefixes)
}

func decodeGeoIPCIDR(data []byte, opts GeoIPDecodeOptions) (netip.Prefix, error) {
	var addr netip.Addr
	var bits uint64
	for len(data) != 0 {
		fnum, _, fval, fbody, frest, err := nextProtoField(data)
		if err != nil {
			return netip.Prefix{}, err
		}
		data = frest
		switch fnum {
		case 1:
			switch len(fbody) {
			case 4:
				addr = netip.AddrFrom4([4]byte(fbody))
			case 16:
				addr = netip.AddrFrom16([16]byte(fbody))
			default:
				return netip.Prefix{}, fmt.Errorf("invalid GeoIP address length")
			}
		case 2:
			bits = fval
		}
	}
	if !addr.IsValid() || bits == 0 || bits > uint64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("invalid GeoIP prefix length")
	}
	if opts.IPv4Only && !addr.Is4() {
		return netip.Prefix{}, nil
	}
	prefix := netip.PrefixFrom(addr, int(bits))
	masked := prefix.Masked()
	if opts.StrictCanonical && prefix != masked {
		return netip.Prefix{}, fmt.Errorf("noncanonical GeoIP prefix")
	}
	if opts.ExcludeFakeIP && FakeIPPool.Overlaps(masked) {
		return netip.Prefix{}, nil
	}
	return masked, nil
}
