package guard

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"clatch-gateway/internal/policy"
)

const (
	Direct                uint32 = policy.FlagDirect
	LAN                   uint32 = policy.FlagLAN
	Local                 uint32 = policy.FlagLocal
	DiagnosticClient      uint32 = policy.FlagDiagnosticClient
	DiagnosticDestination uint32 = policy.FlagDiagnosticDestination
)

const maxEntries = policy.MaxPolicyEntries

// EmbeddedBPF reports whether the release BPF object is embedded in this binary.
func EmbeddedBPF() bool {
	return len(embeddedObject) > 0
}

// Key matches struct prefix_key in bpf/guard.h. Family is part of the trie prefix.
type Key struct {
	PrefixLen uint32
	Family    uint32
	Address   [16]byte
}

// KeyFromPrefix encodes a canonical netip.Prefix into an eBPF LPM trie Key without heap allocations.
func KeyFromPrefix(prefix netip.Prefix) Key {
	addr := prefix.Addr()
	if addr.Is4() {
		a4 := addr.As4()
		key := Key{PrefixLen: uint32(32 + prefix.Bits()), Family: 4}
		copy(key.Address[:4], a4[:])
		return key
	}
	return Key{PrefixLen: uint32(32 + prefix.Bits()), Family: 6, Address: addr.As16()}
}

func (k Key) Prefix() (netip.Prefix, error) {
	var addr netip.Addr
	switch k.Family {
	case 4:
		addr = netip.AddrFrom4([4]byte(k.Address[:4]))
		if [12]byte(k.Address[4:]) != [12]byte{} {
			return netip.Prefix{}, fmt.Errorf("IPv4 key has nonzero padding")
		}
	case 6:
		addr = netip.AddrFrom16(k.Address)
	default:
		return netip.Prefix{}, fmt.Errorf("unknown address family %d", k.Family)
	}
	bits := int64(k.PrefixLen) - 32
	if bits <= 0 || bits > int64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("invalid key prefix length %d", k.PrefixLen)
	}
	prefix := netip.PrefixFrom(addr, int(bits))
	if prefix != prefix.Masked() {
		return netip.Prefix{}, fmt.Errorf("key address is not a network prefix: %s", prefix)
	}
	return prefix, nil
}

type Policy map[Key]uint32

// FromRuleSet converts a platform-agnostic policy.RuleSet into an eBPF Policy map.
func FromRuleSet(rules policy.RuleSet) Policy {
	entries := make(Policy, len(rules))
	for prefix, flags := range rules {
		entries[KeyFromPrefix(prefix)] = flags
	}
	return entries
}

// ToRuleSet decodes an eBPF Policy map back into a platform-agnostic policy.RuleSet.
func (p Policy) ToRuleSet() (policy.RuleSet, error) {
	rules := make(policy.RuleSet, len(p))
	for key, flags := range p {
		prefix, err := key.Prefix()
		if err != nil {
			return nil, err
		}
		rules[prefix] = flags
	}
	return rules, nil
}

func ParsePolicy(input io.Reader) (Policy, error) {
	entries := make(Policy)
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 256), 256)
	for line := 1; scanner.Scan(); line++ {
		row := strings.Fields(scanner.Text())
		if len(row) != 3 {
			return nil, fmt.Errorf("policy line %d: expected FAMILY CIDR FLAGS", line)
		}
		prefix, err := netip.ParsePrefix(row[1])
		family := uint32(6)
		if prefix.Addr().Is4() {
			family = 4
		}
		flags, flagsErr := strconv.ParseUint(row[2], 10, 5)
		if err != nil || flagsErr != nil || strconv.FormatUint(uint64(family), 10) != row[0] {
			return nil, fmt.Errorf("policy line %d: invalid family, prefix or flags", line)
		}
		key := KeyFromPrefix(prefix)
		if _, duplicate := entries[key]; duplicate {
			return nil, fmt.Errorf("policy line %d: duplicate prefix %s", line, prefix)
		}
		if len(entries) == maxEntries {
			return nil, fmt.Errorf("policy exceeds %d entries", maxEntries)
		}
		entries[key] = uint32(flags)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, entries.validate()
}

func (k Key) validateFast() (int, error) {
	bits := int(k.PrefixLen) - 32
	switch k.Family {
	case 4:
		if bits <= 0 || bits > 32 {
			return 0, fmt.Errorf("invalid key prefix length %d", k.PrefixLen)
		}
		if [12]byte(k.Address[4:]) != [12]byte{} {
			return 0, fmt.Errorf("IPv4 key has nonzero padding")
		}
		if bits < 32 {
			v := uint32(k.Address[0])<<24 | uint32(k.Address[1])<<16 | uint32(k.Address[2])<<8 | uint32(k.Address[3])
			if v&(uint32(1)<<(32-bits)-1) != 0 {
				_, err := k.Prefix()
				return 0, err
			}
		}
		return bits, nil
	case 6:
		if bits <= 0 || bits > 128 {
			return 0, fmt.Errorf("invalid key prefix length %d", k.PrefixLen)
		}
		if _, err := k.Prefix(); err != nil {
			return 0, err
		}
		return bits, nil
	default:
		return 0, fmt.Errorf("unknown address family %d", k.Family)
	}
}

func (p Policy) validate() error {
	if len(p) < 1 || len(p) > maxEntries {
		return fmt.Errorf("policy must have between 1 and %d entries", maxEntries)
	}
	var clients, destinations int
	for key, flags := range p {
		bits, err := key.validateFast()
		if err != nil {
			return err
		}
		if flags&^(Direct|LAN|Local|DiagnosticClient|DiagnosticDestination) != 0 ||
			flags&(Direct|DiagnosticDestination) == 0 ||
			flags&LAN != 0 && flags&Direct == 0 ||
			flags&Local != 0 && flags&(Direct|LAN) != Direct|LAN {
			prefix, _ := key.Prefix()
			return fmt.Errorf("invalid policy flags %d for %s", flags, prefix)
		}
		switch flags & (DiagnosticClient | DiagnosticDestination) {
		case 0:
		case DiagnosticClient:
			if key.Family != 4 || bits != 32 || flags != Direct|LAN|DiagnosticClient {
				prefix, _ := key.Prefix()
				return fmt.Errorf("invalid diagnostic client %s", prefix)
			}
			clients++
		case DiagnosticDestination:
			if key.Family != 4 || bits != 32 || flags&(LAN|Local) != 0 {
				prefix, _ := key.Prefix()
				return fmt.Errorf("invalid diagnostic destination %s", prefix)
			}
			destinations++
		default:
			prefix, _ := key.Prefix()
			return fmt.Errorf("conflicting diagnostic roles for %s", prefix)
		}
	}
	if clients != destinations || clients > 1 {
		return fmt.Errorf("policy must specify at most one complete diagnostic pair")
	}
	return nil
}
