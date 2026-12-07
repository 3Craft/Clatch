package native

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"

	"clatch-gateway/internal/policy"
)

type interval struct {
	first netip.Addr
	last  netip.Addr
}

func prefixInterval(prefix netip.Prefix) interval {
	first := prefix.Masked().Addr()
	bits := prefix.Bits()
	if first.Is4() {
		a4 := first.As4()
		if bits < 32 {
			v := binary.BigEndian.Uint32(a4[:]) | (uint32(1)<<(32-bits) - 1)
			binary.BigEndian.PutUint32(a4[:], v)
		}
		return interval{first, netip.AddrFrom4(a4)}
	}
	a16 := first.As16()
	if bits < 128 {
		hi := binary.BigEndian.Uint64(a16[:8])
		lo := binary.BigEndian.Uint64(a16[8:])
		if bits < 64 {
			hi |= (uint64(1) << (64 - bits)) - 1
			lo = ^uint64(0)
		} else {
			lo |= (uint64(1) << (128 - bits)) - 1
		}
		binary.BigEndian.PutUint64(a16[:8], hi)
		binary.BigEndian.PutUint64(a16[8:], lo)
	}
	return interval{first, netip.AddrFrom16(a16)}
}

func coalesce(input []interval) []interval {
	slices.SortFunc(input, func(a, b interval) int { return a.first.Compare(b.first) })
	out := input[:0]
	for _, current := range input {
		if len(out) != 0 {
			last := &out[len(out)-1]
			if current.first.Compare(last.last) <= 0 || current.first == last.last.Next() {
				if current.last.Compare(last.last) > 0 {
					last.last = current.last
				}
				continue
			}
		}
		out = append(out, current)
	}
	return out
}

func decodeInterval(raw json.RawMessage, bits int) (interval, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var endpoint string
		if err := json.Unmarshal(trimmed, &endpoint); err != nil {
			return interval{}, fmt.Errorf("invalid address in native nft set")
		}
		addr, err := netip.ParseAddr(endpoint)
		if err != nil || addr.BitLen() != bits {
			return interval{}, fmt.Errorf("invalid address in native nft set")
		}
		return interval{addr, addr}, nil
	}
	var entry struct {
		Range  []netip.Addr `json:"range"`
		Prefix *struct {
			Address netip.Addr `json:"addr"`
			Length  int        `json:"len"`
		} `json:"prefix"`
	}
	if err := json.Unmarshal(trimmed, &entry); err != nil {
		return interval{}, err
	}
	if entry.Prefix != nil && entry.Range == nil {
		prefix := netip.PrefixFrom(entry.Prefix.Address, entry.Prefix.Length)
		if prefix.IsValid() && prefix.Addr().BitLen() == bits {
			return prefixInterval(prefix), nil
		}
	}
	if entry.Prefix == nil && len(entry.Range) == 2 && entry.Range[0].BitLen() == bits &&
		entry.Range[1].BitLen() == bits && entry.Range[0].Compare(entry.Range[1]) <= 0 {
		return interval{entry.Range[0], entry.Range[1]}, nil
	}
	return interval{}, fmt.Errorf("invalid interval in native nft set")
}

// fastParseNFTElements parses a JSON array of nftables set elements without per-element
// reflection unmarshaling, falling back to decodeInterval if an element has non-standard formatting.
func fastParseNFTElements(raw []byte, bits int, dst []interval) ([]interval, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return dst, nil
	}
	if b[0] != '[' || b[len(b)-1] != ']' {
		return nil, fmt.Errorf("invalid elem array in native nft set")
	}
	b = b[1 : len(b)-1]
	skipWS := func(s []byte) []byte {
		for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n' || s[0] == '\r') {
			s = s[1:]
		}
		return s
	}
	for {
		b = skipWS(b)
		if len(b) == 0 {
			return dst, nil
		}
		if bytes.HasPrefix(b, []byte(`{"prefix":{"addr":"`)) {
			rest := b[len(`{"prefix":{"addr":"`):]
			endQ := bytes.IndexByte(rest, '"')
			if endQ > 0 && bytes.HasPrefix(rest[endQ:], []byte(`","len":`)) {
				addr, err := netip.ParseAddr(string(rest[:endQ]))
				if err == nil && addr.BitLen() == bits {
					numStart := rest[endQ+len(`","len":`):]
					n, i := 0, 0
					for i < len(numStart) && numStart[i] >= '0' && numStart[i] <= '9' {
						n = n*10 + int(numStart[i]-'0')
						i++
					}
					if i > 0 && bytes.HasPrefix(numStart[i:], []byte("}}")) {
						prefix := netip.PrefixFrom(addr, n)
						if prefix.IsValid() {
							dst = append(dst, prefixInterval(prefix))
							b = skipWS(numStart[i+2:])
							if len(b) > 0 && b[0] == ',' {
								b = b[1:]
							}
							continue
						}
					}
				}
			}
		}
		// Fallback: decode remaining array via encoding/json.
		var elems []json.RawMessage
		if err := json.Unmarshal(raw, &elems); err != nil {
			return nil, err
		}
		dst = make([]interval, 0, len(elems))
		for _, elem := range elems {
			iv, err := decodeInterval(elem, bits)
			if err != nil {
				return nil, err
			}
			dst = append(dst, iv)
		}
		return dst, nil
	}
}

func verifyCapturedNFTJSON(data []byte, approved policy.Approved, ipv4Set, ipv6Set string) error {
	var result struct {
		Objects []struct {
			Set *struct {
				Name     string          `json:"name"`
				Elements json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	for _, bits := range []int{32, 128} {
		name := ipv4Set
		if bits == 128 {
			name = ipv6Set
		}
		want := make([]interval, 0, len(approved.Prefixes))
		found := false
		for _, p := range approved.Prefixes {
			if p.Addr().BitLen() == bits {
				want = append(want, prefixInterval(p))
			}
		}
		got := make([]interval, 0, len(want))
		for _, obj := range result.Objects {
			if obj.Set == nil || obj.Set.Name != name {
				continue
			}
			found = true
			var err error
			got, err = fastParseNFTElements(obj.Set.Elements, bits, got)
			if err != nil {
				return err
			}
		}
		if !found || !slices.Equal(coalesce(want), coalesce(got)) {
			return fmt.Errorf("loaded native nft set %s differs from the approved policy", name)
		}
	}
	return nil
}
