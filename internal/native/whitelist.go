package native

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type whitelist struct {
	Countries []string `json:"countryCodes"`
	Custom    []string `json:"customIps"`
}

func decodeWhitelist(raw json.RawMessage) (whitelist, error) {
	var data whitelist
	if err := json.Unmarshal(raw, &data); err != nil || data.Countries == nil || data.Custom == nil {
		return whitelist{}, fmt.Errorf("invalid native whitelist")
	}
	countries := make([]string, 0, len(data.Countries))
	for _, country := range data.Countries {
		countries = append(countries, strings.ToUpper(country))
	}
	slices.Sort(countries)
	if !slices.Equal(slices.Compact(countries), []string{"CN", "PRIVATE"}) {
		return whitelist{}, fmt.Errorf("native whitelist requires the CN and PRIVATE GeoIP groups")
	}
	return data, nil
}

// SameWhitelist compares two validated native whitelist JSON blobs preserving
// v2rayA-owned fields and arbitrary-precision numbers.
func SameWhitelist(a, b json.RawMessage) bool {
	ta, tb := bytes.TrimSpace(a), bytes.TrimSpace(b)
	if len(ta) > 0 && bytes.Equal(ta, tb) {
		return json.Valid(ta)
	}
	canonical := func(value json.RawMessage) ([]byte, error) {
		var decoded map[string]any
		decoder := json.NewDecoder(bytes.NewReader(value))
		decoder.UseNumber()
		if err := decoder.Decode(&decoded); err != nil {
			return nil, err
		}
		return json.Marshal(decoded)
	}
	first, err := canonical(a)
	if err != nil {
		return false
	}
	second, err := canonical(b)
	return err == nil && bytes.Equal(first, second)
}

// EditWhitelist preserves v2rayA-owned fields and the identity of individual
// CIDRs. Two adjacent entries can be removed independently.
func EditWhitelist(raw json.RawMessage, action string, values []string, replace bool) (json.RawMessage, []string, []string, error) {
	data, err := decodeWhitelist(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	before, err := exactNetworks(data.Custom)
	if err != nil {
		return nil, nil, nil, err
	}
	input, err := exactNetworks(values)
	if err != nil {
		return nil, nil, nil, err
	}
	var after []netip.Prefix
	switch action {
	case "show", "refresh":
		return raw, []string{}, []string{}, nil
	case "add", "import":
		if len(input) == 0 {
			return nil, nil, nil, fmt.Errorf("no custom IPs supplied")
		}
		if replace {
			after = input
		} else {
			after = make([]netip.Prefix, len(before), len(before)+len(input))
			copy(after, before)
			after = append(after, input...)
			sortNetworks(after)
			after = slices.Compact(after)
		}
	case "remove":
		if len(input) == 0 {
			return nil, nil, nil, fmt.Errorf("no custom IPs supplied")
		}
		for _, item := range input {
			if _, ok := slices.BinarySearchFunc(before, item, compareNet); !ok {
				return nil, nil, nil, fmt.Errorf("no exact custom entry %s", item)
			}
		}
		after = make([]netip.Prefix, 0, len(before)-len(input))
		j := 0
		for _, p := range before {
			for j < len(input) && compareNet(input[j], p) < 0 {
				j++
			}
			if j < len(input) && input[j] == p {
				j++
				continue
			}
			after = append(after, p)
		}
	case "restore":
		after = input
	default:
		return nil, nil, nil, fmt.Errorf("unknown native whitelist action")
	}
	added, removed := diffSorted(before, after)
	if len(added) == 0 && len(removed) == 0 {
		return raw, added, removed, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, nil, nil, err
	}
	encodedValues := make([]string, len(after))
	for i, item := range after {
		encodedValues[i] = item.String()
	}
	fields["customIps"], err = json.Marshal(encodedValues)
	if err != nil {
		return nil, nil, nil, err
	}
	result, err := json.Marshal(fields)
	return result, added, removed, err
}

func CustomIPs(raw json.RawMessage) ([]string, error) {
	data, err := decodeWhitelist(raw)
	return data.Custom, err
}

func exactNetworks(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		var p netip.Prefix
		var err error
		if strings.IndexByte(value, '/') >= 0 {
			p, err = netip.ParsePrefix(value)
		} else {
			var a netip.Addr
			a, err = netip.ParseAddr(value)
			if err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("invalid IP or CIDR %q", value)
		}
		if !p.IsValid() || p.Masked() != p || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted CIDR %q", value)
		}
		out = append(out, p)
	}
	sortNetworks(out)
	return slices.Compact(out), nil
}

func compareNet(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func sortNetworks(values []netip.Prefix) {
	slices.SortFunc(values, compareNet)
}

func diffSorted(before, after []netip.Prefix) (added, removed []string) {
	added, removed = []string{}, []string{}
	i, j := 0, 0
	for i < len(before) && j < len(after) {
		switch cmp := compareNet(before[i], after[j]); {
		case cmp == 0:
			i++
			j++
		case cmp < 0:
			removed = append(removed, before[i].String())
			i++
		default:
			added = append(added, after[j].String())
			j++
		}
	}
	for ; i < len(before); i++ {
		removed = append(removed, before[i].String())
	}
	for ; j < len(after); j++ {
		added = append(added, after[j].String())
	}
	return added, removed
}
