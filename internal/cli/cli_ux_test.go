package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func TestVersionTextAndJSON(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}, {"-V"}} {
		var stdout, stderr bytes.Buffer
		if code := execute(args, &stdout, &stderr); code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "Clatch ") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
	var shortOut, shortErr bytes.Buffer
	if code := execute([]string{"version", "--short"}, &shortOut, &shortErr); code != 0 || shortErr.Len() != 0 ||
		strings.Contains(strings.TrimSpace(shortOut.String()), "\n") || strings.TrimSpace(shortOut.String()) == "" {
		t.Fatalf("version --short failed: code=%d stdout=%q stderr=%q", code, shortOut.String(), shortErr.String())
	}
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"version", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("version --json failed: code=%d stderr=%q", code, stderr.String())
	}
	var info versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil || info.Version == "" || info.CLISchemaVersion != 1 {
		t.Fatalf("invalid version JSON: %s (err=%v)", stdout.String(), err)
	}
}

func TestHelpJSONCatalogAndAllCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"help", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("help --json: code=%d stderr=%q", code, stderr.String())
	}
	var manifest helpManifest
	if err := json.Unmarshal(stdout.Bytes(), &manifest); err != nil {
		t.Fatalf("decode help manifest: %v\n%s", err, stdout.String())
	}
	if manifest.Tool != "clatch" || manifest.CLISchemaVersion != 1 || len(manifest.Commands) < 15 {
		t.Fatalf("unexpected manifest: tool=%q schema=%d commands=%d", manifest.Tool, manifest.CLISchemaVersion, len(manifest.Commands))
	}

	// Verify single command JSON help and human help include flags (e.g. whitelist --apply, --from-proxy).
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"whitelist", "--help"}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "--apply") || !strings.Contains(stdout.String(), "--from-proxy") {
		t.Fatalf("whitelist --help missing flags: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"help", "whitelist", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("help whitelist --json failed: code=%d stderr=%q", code, stderr.String())
	}
	var single struct {
		Command commandSpec `json:"command"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &single); err != nil || single.Command.Name != "whitelist" || len(single.Command.Flags) < 5 {
		t.Fatalf("invalid single help JSON: %s (err=%v)", stdout.String(), err)
	}
}

func TestSchemaListAndDefinitions(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"schema", "--list", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("schema --list --json failed: code=%d stderr=%q", code, stderr.String())
	}
	var list struct {
		Schemas []schemaEntry `json:"schemas"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &list); err != nil || len(list.Schemas) != len(schemaCatalog) {
		t.Fatalf("unexpected schema list (got %d, want %d): %s (err=%v)", len(list.Schemas), len(schemaCatalog), stdout.String(), err)
	}
	wantNames := []string{"install-profile", "config", "policy-source", "health", "openwrt", "macos"}
	var gotNames []string
	for _, s := range list.Schemas {
		gotNames = append(gotNames, s.Name)
		stdout.Reset()
		stderr.Reset()
		if code := execute([]string{"schema", s.Name}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
			t.Fatalf("schema %s failed: code=%d stderr=%q", s.Name, code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc["$schema"] == nil {
			t.Fatalf("schema %s invalid JSON: %v", s.Name, err)
		}
	}
	for _, want := range wantNames {
		if !slices.Contains(gotNames, want) {
			t.Fatalf("schema --list missing %q; got %v", want, gotNames)
		}
	}
}

func TestCLATCHFormatEnvAndJSONErrorEnvelope(t *testing.T) {
	t.Setenv("CLATCH_FORMAT", "json")
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("CLATCH_FORMAT=json version failed: %d", code)
	}
	var info versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		t.Fatalf("expected JSON from CLATCH_FORMAT=json, got: %q", stdout.String())
	}

	// Explicit --format text must override CLATCH_FORMAT=json.
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"version", "--format", "text"}, &stdout, &stderr); code != 0 || !strings.HasPrefix(stdout.String(), "Clatch ") {
		t.Fatalf("--format text override failed: code=%d stdout=%q", code, stdout.String())
	}

	// Usage error in JSON mode emits a valid JSON error envelope on stdout and exit code 2.
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"no-such-cmd", "--json"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}
	var env jsonErrorEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil || env.OK || env.Detail.Code != "INVALID_ARGUMENTS" {
		t.Fatalf("expected structured JSON error envelope, got: %q (err=%v)", stdout.String(), err)
	}
}

func TestInitGeneratesValidConfigs(t *testing.T) {
	dir := t.TempDir()

	// 1. init profile for every backend
	for _, tc := range []struct {
		backend string
		mode    string
	}{
		{"xray-core", "tproxy"},
		{"v2ray-core", "tproxy"},
		{"mihomo", "tproxy"},
		{"mihomo", "tun"},
		{"sing-box", "tproxy"},
		{"sing-box", "tun"},
		{"generic", "tproxy"},
		{"generic", "tun"},
	} {
		outPath := filepath.Join(dir, tc.backend+"-"+tc.mode+".json")
		var stdout, stderr bytes.Buffer
		args := []string{
			"init", "profile",
			"--backend", tc.backend, "--mode", tc.mode,
			"--interface", "ens18", "--address", "192.0.2.10/24", "--gateway", "192.0.2.1", "--lan", "192.0.2.0/24",
			"--output", outPath, "--json",
		}
		if code := execute(args, &stdout, &stderr); code != 0 {
			t.Fatalf("init profile %s/%s failed: code=%d stderr=%q", tc.backend, tc.mode, code, stderr.String())
		}
		checks := deploy.CheckInstallProfileSchema(outPath)
		if len(checks) == 0 || checks[0].ID != "profile.schema" || checks[0].Status != "pass" {
			t.Fatalf("generated profile %s/%s failed schema check: %+v", tc.backend, tc.mode, checks)
		}
	}

	// Refuses overwrite without --force, allows with --force.
	policyPath := filepath.Join(dir, "policy.json")
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"init", "policy", "--networks", "192.0.2.0/24,198.51.100.10/32", "--output", policyPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init policy failed: code=%d stderr=%q", code, stderr.String())
	}
	if _, err := policy.ReadSource(policyPath); err != nil {
		t.Fatalf("generated policy failed ReadSource: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "policy", "--output", policyPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected overwrite refusal without --force, got code=%d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "policy", "--output", policyPath, "--force"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected overwrite success with --force, got code=%d stderr=%q", code, stderr.String())
	}

	// init health & ReadDefaults validation
	healthPath := filepath.Join(dir, "health.json")
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "health", "--expected-exit", "203.0.113.10", "--conntrack", "--output", healthPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init health failed: code=%d stderr=%q", code, stderr.String())
	}
	if _, err := health.ReadDefaults(filepath.Join(dir, "config.json")); err != nil {
		t.Fatalf("generated health.json failed ReadDefaults: %v", err)
	}

	// init routed / openwrt alias & ReadRoutedConfig validation
	owrtPath := filepath.Join(dir, "openwrt.json")
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "openwrt", "--policy", policyPath, "--output", owrtPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init openwrt failed: code=%d stderr=%q", code, stderr.String())
	}
	if _, err := policy.ReadRoutedConfig(owrtPath); err != nil {
		t.Fatalf("generated openwrt.json failed ReadRoutedConfig: %v", err)
	}
	routedPath := filepath.Join(dir, "routed.json")
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "routed", "--policy", policyPath, "--output", routedPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init routed failed: code=%d stderr=%q", code, stderr.String())
	}
	if _, err := policy.ReadRoutedConfig(routedPath); err != nil {
		t.Fatalf("generated routed.json failed ReadRoutedConfig: %v", err)
	}

	// init macos & ReadMacOSConfig validation
	macosPath := filepath.Join(dir, "macos.json")
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "macos", "--policy", policyPath, "--output", macosPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init macos failed: code=%d stderr=%q", code, stderr.String())
	}
	if _, err := policy.ReadMacOSConfig(macosPath); err != nil {
		t.Fatalf("generated macos.json failed ReadMacOSConfig: %v", err)
	}
}

func TestExampleDeployFilesAreValid(t *testing.T) {
	root := filepath.Join("..", "..", "deploy")
	allExamples, err := filepath.Glob(filepath.Join(root, "*", "*.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(allExamples) < 9 {
		t.Fatalf("expected at least 9 deploy example JSON files, found %d: %v", len(allExamples), allExamples)
	}

	owrtPolicyPath, err := filepath.Abs(filepath.Join(root, "openwrt", "policy.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	macosPolicyPath, err := filepath.Abs(filepath.Join(root, "macos", "policy.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()

	assertSchemaKeysAllowed := func(t *testing.T, schemaName, filePath string) {
		t.Helper()
		raw, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s invalid JSON: %v", filePath, err)
		}
		var schema schemaNode
		if err := json.Unmarshal([]byte(schemaCatalog[schemaName].Schema), &schema); err != nil {
			t.Fatalf("schema %s invalid JSON: %v", schemaName, err)
		}
		for k := range doc {
			if _, ok := schema.Properties[k]; !ok {
				t.Fatalf("%s contains key %q not declared in schema %q", filePath, k, schemaName)
			}
		}
		for _, req := range schema.Required {
			if _, ok := doc[req]; !ok {
				t.Fatalf("%s missing required key %q from schema %q", filePath, req, schemaName)
			}
		}
	}

	for _, examplePath := range allExamples {
		rel, _ := filepath.Rel(root, examplePath)
		base := filepath.Base(examplePath)
		dir := filepath.Base(filepath.Dir(examplePath))
		t.Run(rel, func(t *testing.T) {
			switch {
			case base == "policy.example.json":
				assertSchemaKeysAllowed(t, "policy-source", examplePath)
				if _, err := policy.ReadSource(examplePath); err != nil {
					t.Fatalf("%s invalid: %v", rel, err)
				}
			case base == "health.example.json":
				assertSchemaKeysAllowed(t, "health", examplePath)
				rawHealth, err := os.ReadFile(examplePath)
				if err != nil {
					t.Fatal(err)
				}
				subDir := filepath.Join(tmp, "health")
				if err := os.MkdirAll(subDir, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(subDir, "health.json"), rawHealth, 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := health.ReadDefaults(filepath.Join(subDir, "config.json")); err != nil {
					t.Fatalf("%s invalid: %v", rel, err)
				}
			case dir == "openwrt" && (base == "openwrt.example.json" || base == "openwrt-handoff.example.json"):
				assertSchemaKeysAllowed(t, "openwrt", examplePath)
				rawOwrt, err := os.ReadFile(examplePath)
				if err != nil {
					t.Fatal(err)
				}
				var owrtDoc map[string]any
				if err := json.Unmarshal(rawOwrt, &owrtDoc); err != nil {
					t.Fatal(err)
				}
				owrtDoc["policy"] = owrtPolicyPath
				owrtTestPath := filepath.Join(tmp, base)
				writeJSONFile(t, owrtTestPath, owrtDoc)
				if _, err := policy.ReadRoutedConfig(owrtTestPath); err != nil {
					t.Fatalf("%s invalid: %v", rel, err)
				}
			case dir == "macos" && base == "macos.example.json":
				assertSchemaKeysAllowed(t, "macos", examplePath)
				rawMacOS, err := os.ReadFile(examplePath)
				if err != nil {
					t.Fatal(err)
				}
				var macosDoc map[string]any
				if err := json.Unmarshal(rawMacOS, &macosDoc); err != nil {
					t.Fatal(err)
				}
				macosDoc["policy"] = macosPolicyPath
				macosTestPath := filepath.Join(tmp, "macos.json")
				writeJSONFile(t, macosTestPath, macosDoc)
				if _, err := policy.ReadMacOSConfig(macosTestPath); err != nil {
					t.Fatalf("%s invalid: %v", rel, err)
				}
			case dir == "debian":
				assertSchemaKeysAllowed(t, "install-profile", examplePath)
				checks := deploy.CheckInstallProfileSchema(examplePath)
				if len(checks) == 0 || checks[0].ID != "profile.schema" || checks[0].Status != "pass" {
					t.Fatalf("%s failed profile schema check: %+v", rel, checks)
				}
			case dir == "windows" && base == "windows.example.json":
				assertSchemaKeysAllowed(t, "windows", examplePath)
				if _, err := runWindowsGuard([]string{"plan", "--config", examplePath}); err != nil {
					t.Fatalf("%s invalid: %v", rel, err)
				}
			default:
				t.Fatalf("unclassified example file %s; add validation branch", rel)
			}
		})
	}
}

func writeJSONFile(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFromProxyNodeExtractionCLI(t *testing.T) {
	dir := t.TempDir()
	sbPath := filepath.Join(dir, "singbox.json")
	if err := os.WriteFile(sbPath, []byte(`{
		"inbounds": [{"type": "tproxy", "listen_port": 12345}],
		"outbounds": [
			{"type": "direct"},
			{"type": "vless", "server": "203.0.113.44", "server_port": 443}
		],
		"route": {"default_mark": 128}
	}`), 0600); err != nil {
		t.Fatal(err)
	}

	polPath := filepath.Join(dir, "policy.json")
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"init", "policy", "--networks", "192.0.2.0/24", "--from-proxy", sbPath, "--output", polPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init policy --from-proxy failed: code=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	src, err := policy.ReadSource(polPath)
	if err != nil {
		t.Fatalf("ReadSource failed: %v", err)
	}
	found := false
	for _, net := range src.Networks {
		if net == "203.0.113.44/32" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 203.0.113.44/32 extracted from sing-box config, got %v", src.Networks)
	}

	// Whitelist import --from-proxy dry-run against a standalone config.json
	xrayPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(xrayPath, []byte(`{
		"inbounds": [{"protocol": "dokodemo-door", "port": 12345, "settings": {"followRedirect": true, "network": "tcp,udp"}, "streamSettings": {"sockopt": {"tproxy": "tproxy"}}}],
		"outbounds": [
			{"protocol": "vless", "settings": {"vnext": [{"address": "198.51.100.99"}]}, "streamSettings": {"sockopt": {"mark": 128}}},
			{"protocol": "freedom", "streamSettings": {"sockopt": {"mark": 128}}}
		]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	writeJSONFile(t, cfgPath, policy.Config{
		Interface: "ens18", DiagnosticUID: 999, Pins: "/sys/fs/bpf/clatch",
		ApprovedPolicy: filepath.Join(dir, "approved.json"),
		LAN:            []string{"192.0.2.0/24"}, Local: []string{"192.0.2.10/32"},
		Proxy: &policy.Proxy{
			Kind: "xray-core", Mode: "tproxy", Service: "xray.service",
			Binary: "/usr/local/bin/xray", Config: xrayPath,
			PolicySource: polPath, DNSAddress: "127.0.0.1", DNSPort: 53,
		},
	})
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"whitelist", "import", "--config", cfgPath, "--from-proxy", xrayPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("whitelist import --from-proxy failed: code=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "198.51.100.99/32") || !strings.Contains(stdout.String(), `"proxy_extract"`) {
		t.Fatalf("expected extracted xray node in whitelist JSON output, got: %s", stdout.String())
	}
}

func TestInitManagedGeoIP(t *testing.T) {
	dir := t.TempDir()
	output, file := filepath.Join(dir, "policy.json"), filepath.Join(dir, "geoip.dat")
	// A single IPv4 prefix in a non-CN group exercises the default size guard.
	data := []byte{10, 14, 10, 2, 'J', 'P', 18, 8, 10, 4, 110, 1, 2, 0, 16, 24}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	init := func(code, hash string) error {
		_, err := runInitPolicy([]string{"--output", output, "--networks", "8.8.8.8/32,1.1.1.1/32", "--geoip", file, "--geoip-code", code, "--geoip-sha256", hash})
		return err
	}
	if init("JP", strings.Repeat("a", 64)) == nil || init("CN", digest) == nil {
		t.Fatal("accepted invalid input")
	}
	for _, path := range []string{output, policy.GeoIPStatePath(output)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("partial init", path, err)
		}
	}
	if err := init("JP", digest); err != nil {
		t.Fatal(err)
	}
	if init("JP", digest) == nil {
		t.Fatal("overwrote an existing policy")
	}
	report, err := policy.ManagePolicyFileWhitelist(policy.DirectWhitelistRequest{Action: "show"}, output, nil)
	if err != nil || report.Sources == nil || report.Sources.GeoIPSHA256 != digest || !slices.Equal(report.Sources.CustomNetworks, []string{"1.1.1.1/32", "8.8.8.8/32"}) {
		t.Fatal(report, err)
	}
}
