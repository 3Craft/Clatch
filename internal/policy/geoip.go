package policy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// FakeIPPool is the standard Mihomo / Clash Verge Fake-IP IPv4 pool (RFC 2544 benchmark range).
var FakeIPPool = netip.MustParsePrefix("198.18.0.0/15")

// GeoIPDecodeOptions controls filtering and validation when decoding geoip.dat.
type GeoIPDecodeOptions struct {
	IPv4Only        bool
	StrictCanonical bool
	ExcludeFakeIP   bool
	RequireAllCodes bool
}

type geoProtoField struct {
	number uint64
	value  uint64
	bytes  []byte
}

func walkGeoProtoFields(raw []byte, visit func(geoProtoField) error) error {
	for len(raw) != 0 {
		key, n := binary.Uvarint(raw)
		if n <= 0 || key>>3 == 0 {
			return fmt.Errorf("invalid GeoIP protobuf field")
		}
		raw = raw[n:]
		field := geoProtoField{number: key >> 3}
		switch key & 7 {
		case 0:
			value, n := binary.Uvarint(raw)
			if n <= 0 {
				return fmt.Errorf("invalid GeoIP protobuf varint")
			}
			field.value, raw = value, raw[n:]
		case 1, 2, 5:
			size := uint64(8)
			if key&7 == 2 {
				value, n := binary.Uvarint(raw)
				if n <= 0 {
					return fmt.Errorf("invalid GeoIP protobuf length")
				}
				size, raw = value, raw[n:]
			} else if key&7 == 5 {
				size = 4
			}
			if size > uint64(len(raw)) {
				return fmt.Errorf("truncated GeoIP protobuf field")
			}
			field.bytes, raw = raw[:size], raw[size:]
		default:
			return fmt.Errorf("unsupported GeoIP protobuf field type")
		}
		if err := visit(field); err != nil {
			return err
		}
	}
	return nil
}

// DecodeGeoIPGroups decodes requested country/group codes from raw V2Ray/Mihomo
// protobuf geoip.dat bytes using a single canonical wire parser.
func DecodeGeoIPGroups(data []byte, codes []string, opts GeoIPDecodeOptions) (map[string][]netip.Prefix, error) {
	want := make(map[string]bool, len(codes))
	for _, c := range codes {
		upper := strings.ToUpper(strings.TrimSpace(c))
		if upper != "" {
			want[upper] = true
		}
	}
	groups := make(map[string][]netip.Prefix, len(want))

	err := walkGeoProtoFields(data, func(group geoProtoField) error {
		if group.number != 1 {
			return nil
		}
		code := ""
		if err := walkGeoProtoFields(group.bytes, func(field geoProtoField) error {
			if field.number == 1 {
				code = strings.ToUpper(strings.TrimSpace(string(field.bytes)))
			}
			return nil
		}); err != nil {
			return err
		}
		if !want[code] {
			return nil
		}
		if _, duplicate := groups[code]; duplicate {
			return fmt.Errorf("duplicate GeoIP group %s", code)
		}
		groups[code] = nil
		return walkGeoProtoFields(group.bytes, func(field geoProtoField) error {
			switch field.number {
			case 2:
				prefix, err := decodeGeoIPCIDR(field.bytes, opts)
				if err != nil {
					return err
				}
				if !prefix.IsValid() {
					return nil
				}
				if opts.IPv4Only && !prefix.Addr().Is4() {
					return nil
				}
				if opts.ExcludeFakeIP && FakeIPPool.Overlaps(prefix) {
					return nil
				}
				groups[code] = append(groups[code], prefix)
			case 3:
				if field.value != 0 {
					return fmt.Errorf("inverse GeoIP group %s cannot be imported", code)
				}
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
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
// prefixes for the requested country/group codes (for example ["CN"]). Fake-IP (198.18.0.0/15)
// and IPv6 entries are excluded.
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
	var prefixes []netip.Prefix
	for _, list := range groups {
		prefixes = append(prefixes, list...)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("GeoIP extraction produced no IPv4 prefixes")
	}
	return NormalizePrefixes(prefixes)
}

func decodeGeoIPCIDR(data []byte, opts GeoIPDecodeOptions) (netip.Prefix, error) {
	var addr netip.Addr
	var bits uint64
	err := walkGeoProtoFields(data, func(field geoProtoField) error {
		switch field.number {
		case 1:
			value, ok := netip.AddrFromSlice(field.bytes)
			if !ok {
				return fmt.Errorf("invalid GeoIP address length")
			}
			addr = value
		case 2:
			bits = field.value
		}
		return nil
	})
	if err != nil {
		return netip.Prefix{}, err
	}
	if !addr.IsValid() || bits == 0 || bits > uint64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("invalid GeoIP prefix length")
	}
	prefix := netip.PrefixFrom(addr, int(bits))
	if opts.StrictCanonical {
		if prefix != prefix.Masked() {
			return netip.Prefix{}, fmt.Errorf("noncanonical GeoIP prefix")
		}
		if opts.ExcludeFakeIP && FakeIPPool.Overlaps(prefix) {
			return netip.Prefix{}, nil
		}
		return prefix, nil
	}
	masked := prefix.Masked()
	if opts.ExcludeFakeIP && FakeIPPool.Overlaps(masked) {
		return netip.Prefix{}, nil
	}
	return masked, nil
}
