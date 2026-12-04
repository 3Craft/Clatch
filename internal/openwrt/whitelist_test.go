package openwrt

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func setupOpenWrtFixture(t *testing.T, networksJSON string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "openwrt.json")
	policyContent := `{"schema":1,"networks":` + networksJSON + `,"metadata":{"purpose":"test-policy"}}`
	if err := os.WriteFile(policyPath, []byte(policyContent), 0600); err != nil {
		t.Fatal(err)
	}
	cfgContent := `{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.100.0/24"],"uplinks":[{"network":"wan","device":"eth0"}],"policy":"` + policyPath + `"}`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, policyPath
}

func TestOpenWrtWhitelistShowAddRemoveAndRollback(t *testing.T) {
	cfgPath, policyPath := setupOpenWrtFixture(t, `["10.0.0.0/8","198.51.100.10/32"]`)

	// 1. Show lists total networks and /32 host entries.
	shown, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "show",
	}, nil)
	if err != nil {
		t.Fatalf("show failed: %v", err)
	}
	if shown.TotalNetworks != 2 || !slices.Equal(shown.HostEntries, []string{"198.51.100.10/32"}) {
		t.Fatalf("unexpected show result: %+v", shown)
	}

	// 2. Dry-run add previews bare IPv4 and notes covered entry without mutating disk.
	preview, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"203.0.113.5", "10.1.2.3"},
		Apply:      false,
	}, nil)
	if err != nil {
		t.Fatalf("add preview failed: %v", err)
	}
	if preview.Applied || !slices.Equal(preview.Added, []string{"203.0.113.5/32"}) || len(preview.AlreadyCovered) != 1 {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	srcAfterPreview, err := policy.ReadSource(policyPath)
	if err != nil || len(srcAfterPreview.Networks) != 2 {
		t.Fatalf("dry-run should not modify policy.json: %v %+v", err, srcAfterPreview)
	}

	// 3. Apply add writes policy.json, preserves metadata, and invokes live reload hook.
	reloaded := false
	applied, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"203.0.113.5"},
		Apply:      true,
	}, func(path string) (ReloadResult, error) {
		reloaded = true
		return ReloadResult{Config: path, Policy: policyPath, DirectNetworks: 3, NFTApplied: true}, nil
	})
	if err != nil || !applied.Applied || !reloaded || applied.Reload == nil || !applied.Reload.NFTApplied {
		t.Fatalf("add apply failed: res=%+v err=%v", applied, err)
	}
	srcAfterAdd, err := policy.ReadSource(policyPath)
	if err != nil || srcAfterAdd.Metadata["purpose"] != "test-policy" || !slices.Contains(srcAfterAdd.Networks, "203.0.113.5/32") {
		t.Fatalf("unexpected policy after add: %+v err=%v", srcAfterAdd, err)
	}

	// 4. Repeat add is unchanged and does not invoke reload.
	reloaded = false
	repeat, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"203.0.113.5/32"},
		Apply:      true,
	}, func(string) (ReloadResult, error) {
		reloaded = true
		return ReloadResult{}, nil
	})
	if err != nil || !repeat.Unchanged || reloaded {
		t.Fatalf("expected unchanged repeat add: %+v reloaded=%v err=%v", repeat, reloaded, err)
	}

	// 5. Failed reload automatically restores previous policy.json.
	_, err = manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"203.0.113.99"},
		Apply:      true,
	}, func(string) (ReloadResult, error) {
		return ReloadResult{}, errors.New("simulated bpf error")
	})
	if err == nil || !strings.Contains(err.Error(), "policy.json restored") {
		t.Fatalf("expected rollback error, got: %v", err)
	}
	srcAfterFail, err := policy.ReadSource(policyPath)
	if err != nil || slices.Contains(srcAfterFail.Networks, "203.0.113.99/32") {
		t.Fatalf("policy.json was not restored after failed reload: %+v err=%v", srcAfterFail, err)
	}

	// 6. Remove rejects covered non-exact IP and removes exact entry cleanly.
	if _, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "remove",
		Inputs:     []string{"10.1.2.3"},
	}, nil); err == nil || !strings.Contains(err.Error(), "covered by 10.0.0.0/8") {
		t.Fatalf("expected covered error for non-exact remove, got: %v", err)
	}

	removed, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "remove",
		Inputs:     []string{"203.0.113.5"},
		Apply:      true,
	}, func(path string) (ReloadResult, error) {
		return ReloadResult{Config: path, Policy: policyPath, DirectNetworks: 2, NFTApplied: true}, nil
	})
	if err != nil || !removed.Applied || !slices.Equal(removed.Removed, []string{"203.0.113.5/32"}) {
		t.Fatalf("remove apply failed: %+v err=%v", removed, err)
	}

	// 7. Reject IPv6 entries on IPv4-only OpenWrt policy.
	if _, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"2001:db8::1"},
	}, nil); err == nil || !strings.Contains(err.Error(), "IPv4-only") {
		t.Fatalf("expected IPv4-only error, got: %v", err)
	}

	// 8. Import with replace overwrites network list cleanly.
	imported, err := manageWhitelistWithHook(WhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "import",
		Inputs:     []string{"192.168.0.0/16", "198.51.100.42"},
		Replace:    true,
		Apply:      true,
	}, func(path string) (ReloadResult, error) {
		return ReloadResult{Config: path, Policy: policyPath, DirectNetworks: 2, NFTApplied: true}, nil
	})
	if err != nil || !imported.Applied || imported.TotalNetworks != 2 || !slices.Equal(imported.HostEntries, []string{"198.51.100.42/32"}) {
		t.Fatalf("import replace failed: %+v err=%v", imported, err)
	}
}
