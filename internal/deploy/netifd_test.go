package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestNetifdInstallAndGenerateDHCP(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "config.json")
	protoDir := filepath.Join(dir, "proto")

	if err := os.MkdirAll(protoDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, []byte(`{"schema":1,"networks":["198.18.0.1/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.56.0/24"],"uplinks":[{"network":"wan","device":"eth1"}],"policy":` + strconv.Quote(policyPath) + `}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	dhcpMock := "#!/bin/sh\nproto_dhcp_setup() { :; }\nadd_protocol dhcp\n"
	if err := os.WriteFile(filepath.Join(protoDir, "dhcp.sh"), []byte(dhcpMock), 0755); err != nil {
		t.Fatal(err)
	}

	// Dry run leaves files unwritten.
	dry, err := InstallNetifd(NetifdInstallOptions{ConfigPath: cfgPath, ProtoDir: protoDir, DryRun: true})
	if err != nil || dry.Applied || len(dry.Files) != 2 {
		t.Fatalf("dry run failed: %+v, err=%v", dry, err)
	}
	if _, err := os.Stat(filepath.Join(protoDir, "clatch_static.sh")); !os.IsNotExist(err) {
		t.Fatalf("dry run should not write clatch_static.sh")
	}

	// Real install writes both clatch_static.sh and clatch_dhcp.sh.
	res, err := InstallNetifd(NetifdInstallOptions{ConfigPath: cfgPath, ProtoDir: protoDir, DryRun: false})
	if err != nil || !res.Applied || len(res.Files) != 2 {
		t.Fatalf("install failed: %+v, err=%v", res, err)
	}
	dhcpOut, err := os.ReadFile(filepath.Join(protoDir, "clatch_dhcp.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dhcpOut), "add_protocol dhcp\n") || !strings.Contains(string(dhcpOut), "add_protocol clatch_dhcp") {
		t.Fatalf("unexpected generated clatch_dhcp.sh:\n%s", string(dhcpOut))
	}
	if !strings.Contains(string(dhcpOut), cfgPath) {
		t.Fatalf("generated clatch_dhcp.sh should reference configured path %s:\n%s", cfgPath, string(dhcpOut))
	}
	staticOut, err := os.ReadFile(filepath.Join(protoDir, "clatch_static.sh"))
	if err != nil || !strings.Contains(string(staticOut), cfgPath) {
		t.Fatalf("generated clatch_static.sh should reference configured path %s: %q (err=%v)", cfgPath, string(staticOut), err)
	}

	// Missing dhcp.sh must surface a warning and avoid recommending clatch_dhcp.
	noDHCPDir := filepath.Join(dir, "proto-nodhcp")
	noDHCPRes, err := InstallNetifd(NetifdInstallOptions{ConfigPath: cfgPath, ProtoDir: noDHCPDir, DryRun: true})
	if err != nil || len(noDHCPRes.Warnings) == 0 {
		t.Fatalf("expected warning when dhcp.sh is absent: res=%+v err=%v", noDHCPRes, err)
	}
	for _, step := range noDHCPRes.NextSteps {
		if strings.Contains(step, "proto='clatch_dhcp'") {
			t.Fatalf("should not recommend clatch_dhcp when dhcp.sh is absent: %v", noDHCPRes.NextSteps)
		}
	}
}

func TestNetifdEmbeddedScriptsMatchDeployOpenWrt(t *testing.T) {
	openwrtDir := filepath.Join("..", "..", "deploy", "openwrt")
	diskStatic, err := os.ReadFile(filepath.Join(openwrtDir, "clatch_static.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if string(diskStatic) != staticProtoScript {
		t.Fatalf("internal/deploy/netifd.go staticProtoScript drifted from deploy/openwrt/clatch_static.sh")
	}

	diskGenDHCP, err := os.ReadFile(filepath.Join(openwrtDir, "generate-dhcp.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(diskGenDHCP), strings.TrimSpace(dhcpProtoSuffix)) {
		t.Fatalf("internal/deploy/netifd.go dhcpProtoSuffix drifted from deploy/openwrt/generate-dhcp.sh")
	}

	// End-to-end parity: running generate-dhcp.sh on a mock dhcp.sh must match Go output byte-for-byte.
	dir := t.TempDir()
	mockDHCP := filepath.Join(dir, "dhcp.sh")
	if err := os.WriteFile(mockDHCP, []byte("#!/bin/sh\nproto_dhcp_setup() { :; }\nadd_protocol dhcp\n"), 0755); err != nil {
		t.Fatal(err)
	}
	shOut, err := exec.Command("sh", filepath.Join(openwrtDir, "generate-dhcp.sh"), mockDHCP).Output()
	if err != nil {
		t.Fatalf("generate-dhcp.sh execution failed: %v", err)
	}
	goOut, err := generateNetifdDHCPProtoForConfig(mockDHCP, policy.DefaultConfigPath)
	if err != nil {
		t.Fatalf("generateNetifdDHCPProtoForConfig failed: %v", err)
	}
	if string(shOut) != string(goOut) {
		t.Fatalf("generate-dhcp.sh output differs from Go generator:\n--- sh ---\n%s\n--- go ---\n%s", string(shOut), string(goOut))
	}

	// Invalid upstream dhcp.sh (missing add_protocol dhcp) must emit zero bytes on stdout.
	badDHCP := filepath.Join(dir, "bad-dhcp.sh")
	if err := os.WriteFile(badDHCP, []byte("#!/bin/sh\necho bad\n"), 0755); err != nil {
		t.Fatal(err)
	}
	badCmd := exec.Command("sh", filepath.Join(openwrtDir, "generate-dhcp.sh"), badDHCP)
	badOut, badErr := badCmd.Output()
	if badErr == nil || len(badOut) != 0 {
		t.Fatalf("expected non-zero exit with empty stdout for bad dhcp.sh, got err=%v out=%q", badErr, string(badOut))
	}

	// Custom ConfigPath with spaces must produce syntactically valid POSIX shell scripts.
	spacedPath := filepath.Join(dir, "my config", "openwrt config.json")
	spacedStatic := filepath.Join(dir, "spaced_static.sh")
	if err := os.WriteFile(spacedStatic, []byte(renderStaticProtoScript(spacedPath)), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", spacedStatic).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed on spaced static script: %v\n%s", err, string(out))
	}
	spacedDHCPBytes, err := generateNetifdDHCPProtoForConfig(mockDHCP, spacedPath)
	if err != nil {
		t.Fatal(err)
	}
	spacedDHCP := filepath.Join(dir, "spaced_dhcp.sh")
	if err := os.WriteFile(spacedDHCP, spacedDHCPBytes, 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", spacedDHCP).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed on spaced dhcp script: %v\n%s", err, string(out))
	}
}

func TestTeardownGCIsBestEffort(t *testing.T) {
	for _, tc := range []struct {
		body, name string
		want       int
	}{{dhcpProtoSuffix, "dhcp", 7}, {staticProtoScript, "static", 0}} {
		fn := "proto_clatch_" + tc.name + "_teardown"
		start := strings.Index(tc.body, fn+"()")
		body := strings.ReplaceAll(tc.body[start:], "/usr/sbin/clatch", "clatch")
		script := "add_protocol() { :; }\nproto_dhcp_teardown() { return 7; }\nclatch() { echo \"$*\" >&2; return 1; }\n" + body + "\n" + fn + " test eth0"
		cmd := exec.Command("sh", "-ec", script)
		output, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != tc.want || strings.TrimSpace(string(output)) != "guard gc --config /etc/clatch/config.json --apply" {
			t.Fatalf("%s teardown: %v %s", fn, cmd.ProcessState, output)
		}
	}
}
