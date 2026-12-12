package client

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInput     = errors.New("expected a canonical IPv4 address or prefix")
	ErrMinutes   = errors.New("expected a positive number of minutes")
	ErrNotFound  = errors.New("no exact matching entry")
	ErrLastEntry = errors.New("cannot remove the last entry")
)

func ValidLanguage(language string) bool {
	return language == "system" || language == "zh" || language == "en"
}

func ValidMinutes(minutes int) bool {
	return minutes > 0 && int64(minutes) <= int64((1<<63-1)/time.Minute)
}

func Minutes(input string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(input))
	if err != nil || !ValidMinutes(n) {
		return 0, ErrMinutes
	}
	return n, nil
}

// CanonicalIPv4 is also the input boundary for the privileged macOS CLI.
func CanonicalIPv4(text string) (string, error) {
	text = strings.TrimSpace(text)
	if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() {
		return netip.PrefixFrom(ip, 32).String(), nil
	}
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
		return "", ErrInput
	}
	return p.String(), nil
}

// editDraft preserves the user's notation and order for unrelated entries.
// Only exact matches are removed, even when another network covers the address.
func editDraft(draft, cidr string, remove bool) (next, covered string, err error) {
	target, err := netip.ParsePrefix(cidr)
	if err != nil {
		return draft, "", ErrInput
	}
	kept := make([]string, 0)
	found := false
	for line := range strings.SplitSeq(draft, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		entry, err := CanonicalIPv4(line)
		if err == nil {
			if remove && entry == cidr {
				found = true
				continue
			}
			p, _ := netip.ParsePrefix(entry)
			if !remove && p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
				return draft, entry, nil
			}
		}
		kept = append(kept, line)
	}
	if remove && !found {
		return draft, "", ErrNotFound
	}
	if !remove {
		kept = append(kept, cidr)
	}
	return strings.Join(kept, "\n"), "", nil
}
