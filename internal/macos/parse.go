package macos

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"clatch-gateway/internal/policy"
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

func parsePFEnabled(output string) (bool, error) {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Status:") {
			return strings.Contains(trimmed, "Enabled"), nil
		}
	}
	return false, fmt.Errorf("unable to parse PF status from pfctl -s info")
}

func parseEnablePFToken(output string) string {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Token") {
			if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
				if tok := strings.TrimSpace(rhs); tok != "" {
					return tok
				}
			}
		}
	}
	return ""
}

func parsePFTableEntries(output string) ([]netip.Prefix, error) {
	var raw []string
	for line := range strings.SplitSeq(output, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			raw = append(raw, trimmed)
		}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return policy.ParseIPv4Entries(raw)
}

func parseMainAnchorAttached(output, anchor string) bool {
	needle := fmt.Sprintf("anchor %q", anchor)
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}

func parseAnchorRules(output string) []string {
	var rules []string
	for line := range strings.SplitSeq(output, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			rules = append(rules, trimmed)
		}
	}
	return rules
}

func parseRouteDefault(output string) (ifaceName, gateway string) {
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "interface":
				ifaceName = v
			case "gateway":
				gateway = v
			}
		}
	}
	return ifaceName, gateway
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
