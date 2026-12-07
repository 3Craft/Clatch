package guard

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestEBPFCSourceMatchesGoABI parses bpf/guard.h and bpf/guard.bpf.c directly
// so ABI drift between C and Go fails `go test` on every platform.
func TestEBPFCSourceMatchesGoABI(t *testing.T) {
	headerBytes, err := os.ReadFile(filepath.Join("..", "..", "bpf", "guard.h"))
	if err != nil {
		t.Fatalf("read bpf/guard.h: %v", err)
	}
	header := string(headerBytes)

	defines := parseCDefines(header)
	wantDefines := map[string]uint32{
		"DIRECT":      Direct,
		"LAN":         LAN,
		"LOCAL":       Local,
		"DIAG_CLIENT": DiagnosticClient,
		"DIAG_DEST":   DiagnosticDestination,
		"POLICY_MAX":  uint32(maxEntries),
	}
	for name, want := range wantDefines {
		got, ok := defines[name]
		if !ok {
			t.Fatalf("bpf/guard.h missing #define %s", name)
		}
		if got != want {
			t.Fatalf("bpf/guard.h #define %s = %d, Go constant = %d", name, got, want)
		}
	}

	gotCounters := parseVerdictCounters(t, header)
	wantCounters := counterNames[:]
	if !slices.Equal(gotCounters, wantCounters) {
		t.Fatalf("bpf/guard.h enum verdict_counter mismatch:\n  C:  %v\n  Go: %v", gotCounters, wantCounters)
	}

	if !strings.Contains(header, "struct prefix_key { __u32 prefixlen; __u32 family; __u8 address[16]; };") {
		t.Fatalf("bpf/guard.h struct prefix_key layout changed; update Go Key and PrefixKeySize")
	}
	if !strings.Contains(header, "struct guard_settings { __u32 diagnostic_uid; __u32 public_ipv6; __u32 trusted_tun_ifindex; };") {
		t.Fatalf("bpf/guard.h struct guard_settings layout changed; update Go Settings and SettingsSize")
	}

	srcBytes, err := os.ReadFile(filepath.Join("..", "..", "bpf", "guard.bpf.c"))
	if err != nil {
		t.Fatalf("read bpf/guard.bpf.c: %v", err)
	}
	src := string(srcBytes)

	mapRe := regexp.MustCompile(`\}\s+([a-zA-Z0-9_]+)\s+SEC\("\.maps"\)`)
	var cMaps []string
	for _, m := range mapRe.FindAllStringSubmatch(src, -1) {
		cMaps = append(cMaps, m[1])
	}
	if !slices.Equal(cMaps, mapNames[:]) {
		t.Fatalf("bpf/guard.bpf.c SEC(.maps) mismatch:\n  C:  %v\n  Go: %v", cMaps, mapNames[:])
	}

	progRe := regexp.MustCompile(`SEC\("tcx/egress"\)\s+int\s+([a-zA-Z0-9_]+)\s*\(`)
	var cProgs []string
	for _, m := range progRe.FindAllStringSubmatch(src, -1) {
		cProgs = append(cProgs, m[1])
	}
	wantProgs := []string{ProgramGateway, ProgramWAN}
	if !slices.Equal(cProgs, wantProgs) {
		t.Fatalf("bpf/guard.bpf.c SEC(tcx/egress) programs mismatch:\n  C:  %v\n  Go: %v", cProgs, wantProgs)
	}
}

func parseCDefines(header string) map[string]uint32 {
	out := make(map[string]uint32)
	re := regexp.MustCompile(`(?m)^#define\s+([A-Z0-9_]+)\s+([0-9]+)\s*$`)
	for _, m := range re.FindAllStringSubmatch(header, -1) {
		if v, err := strconv.ParseUint(m[2], 10, 32); err == nil {
			out[m[1]] = uint32(v)
		}
	}
	return out
}

func parseVerdictCounters(t *testing.T, header string) []string {
	t.Helper()
	re := regexp.MustCompile(`(?s)enum\s+verdict_counter\s*\{([^}]+)\}`)
	m := re.FindStringSubmatch(header)
	if len(m) < 2 {
		t.Fatal("bpf/guard.h missing enum verdict_counter")
	}
	var out []string
	for _, tok := range strings.Split(m[1], ",") {
		name := strings.TrimSpace(tok)
		if name == "" || name == "COUNTERS" {
			continue
		}
		out = append(out, strings.ToLower(name))
	}
	return out
}
