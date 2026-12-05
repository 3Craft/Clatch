package macos

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const tunRuleLabel = `label "allow_tun"`

// LabelCounter aggregates PF rule label evaluations, packets, and bytes.
type LabelCounter struct {
	Evaluations uint64 `json:"evaluations"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
}

// ParseLabelStats parses the textual output of `pfctl -sl`.
func ParseLabelStats(output string) map[string]LabelCounter {
	stats := make(map[string]LabelCounter)
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		label := fields[0]
		evals, err1 := strconv.ParseUint(fields[1], 10, 64)
		pkts, err2 := strconv.ParseUint(fields[2], 10, 64)
		bytesCount, err3 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		cur := stats[label]
		cur.Evaluations += evals
		cur.Packets += pkts
		cur.Bytes += bytesCount
		stats[label] = cur
	}
	return stats
}

func extractAnchorTUNs(rules []string) []string {
	var tuns []string
	seen := map[string]bool{}
	for _, rule := range rules {
		if !strings.Contains(rule, tunRuleLabel) {
			continue
		}
		fields := strings.Fields(rule)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "on" && strings.HasPrefix(fields[i+1], "utun") {
				dev := strings.TrimSuffix(fields[i+1], ",")
				if !seen[dev] {
					seen[dev] = true
					tuns = append(tuns, dev)
				}
			}
		}
	}
	slices.Sort(tuns)
	return nonNilStrings(tuns)
}

func hasUnboundTUNStateRule(rules []string) bool {
	return slices.ContainsFunc(rules, func(rule string) bool {
		return strings.Contains(rule, tunRuleLabel) && !strings.Contains(rule, "keep state (if-bound)")
	})
}

func prefixSlicesEqual(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Masked() != b[i].Masked() {
			return false
		}
	}
	return true
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
