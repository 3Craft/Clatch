package deploy

import (
	"strings"
)

// stripClatchPreUpLines removes Clatch pre-up lines from Debian ifupdown interfaces text.
func stripClatchPreUpLines(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	kept := make([]string, 0, len(lines))
	changed := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "pre-up ") && strings.Contains(trimmed, "clatch guard ensure") {
			changed = true
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n"), changed
}
