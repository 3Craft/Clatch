package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestConnectionExplanation(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mac.json")
	wcfg := filepath.Join(dir, "windows.json")
	src := filepath.Join(dir, "policy.json")
	for path, raw := range map[string]string{
		cfg:                        `{"schema":1,"platform":"macos","policy":` + strconv.Quote(src) + `,"dns_upstreams":[{"address":"203.0.113.9","protocol":"tcp","port":853}]}`,
		src:                        `{"schema":1,"networks":["192.168.1.1/32","192.0.2.2/32","1.1.1.0/24"],"metadata":{"macos_followed_nodes":{"sync.example.org":["1.1.1.2","8.8.8.8","8.8.8.9"]}}}`,
		policy.GeoIPStatePath(src): `{"schema":1,"codes":["CN"],"networks":["1.1.1.0/24"]}`,
		wcfg:                       `{"direct_cidrs":["192.0.2.2/32"],"geoip_cn":["198.51.100.0/24"]}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		windows                 bool
		query, decision, prefix string
	}{
		{false, "192.168.1.1 --proto UDP --port 53 --source-port 51234 --interface en0", "deny_lan_dns", "192.168.0.0/16"},
		{false, "--proto tcp 192.168.1.1 --port=443", "allow_lan", "192.168.0.0/16"},
		{false, "192.168.1.1", "allow_lan", "192.168.0.0/16"},
		{false, "1.1.1.2 --proto tcp --port 443", "allow_direct", "1.1.1.0/24"},
		{false, "8.8.8.8 --proto udp --port 53", "allow_direct", "8.8.8.8/31"},
		{false, "192.0.2.2", "allow_direct", "192.0.2.2/32"},
		{false, "203.0.113.9", "conditional", ""},
		{false, "203.0.113.9 --proto tcp --port 853", "allow_dns_upstream", ""},
		{false, "203.0.113.9 --proto udp --port 853", "deny_egress", ""},
		{false, "2001:db8::1 --proto tcp --port 853", "deny_ipv6", ""},
		{true, "::1 --proto tcp --port 443", "allow_loopback", "::1/128"},
		{true, "2001:db8::1 --proto tcp --port 443", "deny_ipv6", ""},
		{true, "198.51.100.8 --proto udp --port 53", "allow_direct", "198.51.100.0/24"},
		{true, "198.51.101.8 --proto udp --port 53", "deny_egress", ""},
	} {
		args := []string{"explain", "--config", cfg}
		evidence := "configuration"
		if tt.windows {
			args = []string{"windows", "explain", "--config", wcfg}
			evidence = "windows_plan"
		}
		args = append(args, strings.Fields(tt.query)...)
		var out, stderr bytes.Buffer
		code := execute(append(args, "--json"), &out, &stderr)
		var rep explainReport
		if code != 0 || json.Unmarshal(out.Bytes(), &rep) != nil || rep.Verdict.Decision != tt.decision || rep.Verdict.MatchedPrefix != tt.prefix || rep.Evidence != evidence || rep.Live || rep.LiveCheck != nil || len(rep.NextSteps) != 0 {
			t.Errorf("%q: exit %d, %s %s", args, code, out.String(), stderr.String())
		}
		wantOrigins := map[string]policy.GrantOrigins{
			"1.1.1.2": {GeoIP: true, Node: true}, "8.8.8.8": {Node: true}, "192.0.2.2": {Static: true}, "198.51.100.8": {GeoIP: true}, "::1": {Loopback: true},
		}
		if rep.Origins != wantOrigins[rep.Verdict.Address] || strings.Contains(out.String(), "sync.example.org") {
			t.Errorf("unexpected origin projection %s", out.String())
		}
		if rep.Verdict.LANDNSRestricted != (tt.query == "192.168.1.1") {
			t.Fatal(rep)
		}
		if tt.decision == "deny_lan_dns" && rep.Flow != (policy.Flow{Protocol: "udp", Port: 53, SourcePort: 51234, Interface: "en0"}) {
			t.Fatal(rep)
		}
		out.Reset()
		if code := execute(args, &out, &stderr); code != 0 || !strings.Contains(out.String(), tt.decision) || !strings.Contains(out.String(), evidence) || strings.Contains(out.String(), "whitelist add") {
			t.Fatalf("%v: %d %s %s", args, code, out.String(), stderr.String())
		}
	}
}

func TestFlowCLIRejectsPartialOrAmbiguousArguments(t *testing.T) {
	for _, args := range []string{"explain 192.0.2.1 --proto tcp", "explain 192.0.2.1 --port 53", "explain 192.0.2.1 --source-port 53", "explain 192.0.2.1 --proto udp --port 65536", "explain 192.0.2.1 --port=", "explain 192.0.2.1 --interface=--live", "explain fe80::1%en0", "explain host.example", "windows explain ::1", "windows explain 192.0.2.1 --config unused --live", "windows explain 192.0.2.1 --config unused --interface eth0"} {
		var out, stderr bytes.Buffer
		if code := execute(append(strings.Fields(args), "--json"), &out, &stderr); code != 2 || !json.Valid(out.Bytes()) {
			t.Errorf("%s: %d %s %s", args, code, out.String(), stderr.String())
		}
	}
}
