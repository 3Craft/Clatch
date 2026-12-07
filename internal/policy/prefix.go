package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Parse canonicalizes CIDRs in the same address order used by legacy snapshots.
func Parse(values []string) ([]netip.Prefix, error) {
	if len(values) > MaxSourcePrefixes {
		return nil, fmt.Errorf("too many CIDRs: %d", len(values))
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted CIDR %q", value)
		}
		prefixes = append(prefixes, prefix)
	}
	return finalizePrefixes(prefixes)
}

// ParseHosts validates and canonicalizes host CIDRs (/32 or /128) in sorted,
// deduplicated order without collapsing adjacent hosts into wider prefixes.
func ParseHosts(values []string) ([]netip.Prefix, error) {
	if len(values) > MaxSourcePrefixes {
		return nil, fmt.Errorf("too many CIDRs: %d", len(values))
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted CIDR %q", value)
		}
		if prefix.Bits() != prefix.Addr().BitLen() {
			return nil, fmt.Errorf("local address %s must be a host", prefix)
		}
		prefixes = append(prefixes, prefix)
	}
	slices.SortFunc(prefixes, comparePrefix)
	return slices.Compact(prefixes), nil
}

// NormalizePrefixes validates, sorts, and collapses parsed prefixes into canonical form,
// rejecting /0 whole-family allowances and sets exceeding MaxSourcePrefixes after collapse.
func NormalizePrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	cloned := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted CIDR %q", prefix.String())
		}
		cloned = append(cloned, prefix)
	}
	return finalizePrefixes(cloned)
}

func finalizePrefixes(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	result := collapse(prefixes)
	if len(result) > MaxSourcePrefixes {
		return nil, fmt.Errorf("too many CIDRs: %d", len(result))
	}
	if len(result) > 0 && (result[0].Bits() == 0 || result[len(result)-1].Bits() == 0) {
		return nil, fmt.Errorf("CIDR set would allow a whole address family")
	}
	return result, nil
}

func comparePrefix(a, b netip.Prefix) int {
	if order := a.Addr().Compare(b.Addr()); order != 0 {
		return order
	}
	return a.Bits() - b.Bits()
}

func collapse(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, comparePrefix)
	return collapseSorted(prefixes)
}

func collapseSorted(prefixes []netip.Prefix) []netip.Prefix {
	stack := prefixes[:0]
	for _, prefix := range prefixes {
		covered := false
		for len(stack) > 0 {
			last := stack[len(stack)-1]
			if last.Contains(prefix.Addr()) && last.Bits() <= prefix.Bits() {
				covered = true
				break
			}
			if last.Bits() != prefix.Bits() || last.Bits() == 0 || last.Addr().BitLen() != prefix.Addr().BitLen() {
				break
			}
			parent := netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked()
			if !parent.Contains(last.Addr()) {
				break
			}
			stack = stack[:len(stack)-1]
			prefix = parent
		}
		if !covered {
			stack = append(stack, prefix)
		}
	}
	return stack
}

func Strings(prefixes []netip.Prefix) []string {
	values := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		values[i] = prefixString(prefix)
	}
	return values
}

func appendPrefixString(dst []byte, prefix netip.Prefix) []byte {
	// Python ipaddress represents IPv4-mapped IPv6 as hexadecimal hextets.
	if prefix.Addr().Is4In6() {
		addr := prefix.Addr().As16()
		dst = append(dst, "::ffff:"...)
		dst = strconv.AppendUint(dst, uint64(binary.BigEndian.Uint16(addr[12:14])), 16)
		dst = append(dst, ':')
		dst = strconv.AppendUint(dst, uint64(binary.BigEndian.Uint16(addr[14:])), 16)
		dst = append(dst, '/')
		return strconv.AppendInt(dst, int64(prefix.Bits()), 10)
	}
	return prefix.AppendTo(dst)
}

func prefixString(prefix netip.Prefix) string {
	if prefix.Addr().Is4In6() {
		var buf [48]byte
		return string(appendPrefixString(buf[:0], prefix))
	}
	return prefix.String()
}

// Digest computes the SHA-256 hex digest of the JSON-encoded canonical prefix array
// without allocating intermediate string slices or JSON buffers.
func Digest(prefixes []netip.Prefix) string {
	h := sha256.New()
	var buf [4096]byte
	n := 0
	flush := func() {
		if n > 0 {
			_, _ = h.Write(buf[:n])
			n = 0
		}
	}
	buf[0] = '['
	n = 1
	var tmp [64]byte
	for i, prefix := range prefixes {
		item := appendPrefixString(tmp[:0], prefix)
		need := len(item) + 3 // optional ',' + '"' + item + '"'
		if n+need >= len(buf) {
			flush()
		}
		if i > 0 {
			buf[n] = ','
			n++
		}
		buf[n] = '"'
		n++
		n += copy(buf[n:], item)
		buf[n] = '"'
		n++
	}
	if n >= len(buf) {
		flush()
	}
	buf[n] = ']'
	n++
	flush()
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
}

// CoveringPrefix returns the prefix in a canonical (sorted, non-overlapping) slice
// that covers target in O(log N) time.
func CoveringPrefix(prefixes []netip.Prefix, target netip.Prefix) (netip.Prefix, bool) {
	if len(prefixes) == 0 {
		return netip.Prefix{}, false
	}
	addr := target.Addr()
	// Find first index i where prefixes[i].Addr() > addr.
	lo, hi := 0, len(prefixes)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if prefixes[mid].Addr().Compare(addr) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo > 0 {
		p := prefixes[lo-1]
		if p.Bits() <= target.Bits() && p.Contains(addr) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func Match(prefixes []netip.Prefix, target netip.Prefix) bool {
	_, ok := CoveringPrefix(prefixes, target)
	return ok
}

// HasIPv4 reports whether prefixes contains at least one IPv4 prefix.
func HasIPv4(prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			return true
		}
	}
	return false
}

func Intersect(a, b []netip.Prefix) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, min(len(a), len(b)))
	for len(a) > 0 && len(b) > 0 {
		first, second := a[0], b[0]
		switch {
		case first.Bits() <= second.Bits() && first.Contains(second.Addr()):
			prefixes = append(prefixes, second)
			b = b[1:]
		case second.Bits() <= first.Bits() && second.Contains(first.Addr()):
			prefixes = append(prefixes, first)
			a = a[1:]
		case first.Addr().Compare(second.Addr()) < 0:
			a = a[1:]
		default:
			b = b[1:]
		}
	}
	return collapseSorted(prefixes)
}

func Elements(prefixes []netip.Prefix, bits int) string {
	var b strings.Builder
	if bits == 32 {
		b.Grow(len(prefixes) * 18)
	} else {
		b.Grow(len(prefixes) * 24)
	}
	var tmp [64]byte
	first := true
	for _, prefix := range prefixes {
		if prefix.Addr().BitLen() != bits {
			continue
		}
		if !first {
			b.WriteString(", ")
		}
		first = false
		b.Write(appendPrefixString(tmp[:0], prefix))
	}
	return b.String()
}
