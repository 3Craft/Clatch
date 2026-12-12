package policy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func setupRoutedFixture(t *testing.T, networksJSON string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "config.json")
	policyContent := `{"schema":1,"networks":` + networksJSON + `,"metadata":{"purpose":"test-policy"}}`
	if err := os.WriteFile(policyPath, []byte(policyContent), 0600); err != nil {
		t.Fatal(err)
	}
	cfgContent := `{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.100.0/24"],"uplinks":[{"network":"wan","device":"eth0"}],"policy":` + strconv.Quote(policyPath) + `}`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, policyPath
}

func TestWhitelistSources(t *testing.T) {
	_, path := setupRoutedFixture(t, `["192.0.2.0/24", "198.51.100.8/32"]`)
	digest := strings.Repeat("a", 64)
	snapshot := `{"schema":1,"codes":["cn"],"sha256":"` + digest + `","source":"/tmp/clatch-geoip-loyalsoldier-42","networks":["192.0.2.0/25", "198.51.100.8/32"]}`
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(GeoIPStatePath(path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(snapshot)
	result, err := ManagePolicyFileWhitelist(DirectWhitelistRequest{Action: "show"}, path, nil)
	if err != nil || result.Sources == nil || !slices.Equal(result.Sources.CustomNetworks, []string{"192.0.2.0/24"}) {
		t.Fatalf("lost broader custom prefix: %+v, %v", result.Sources, err)
	}
	if result.Sources.GeoIPSHA256 != "" || result.Sources.GeoIPPreset != "loyalsoldier" {
		t.Fatalf("incomplete snapshot should retain only the source hint: %+v", result.Sources)
	}
	result, err = ManagePolicyFileWhitelist(DirectWhitelistRequest{Action: "remove", Inputs: []string{"192.0.2.0/24"}}, path, nil)
	if err != nil || result.Sources == nil || result.Sources.CustomNetworks == nil || len(result.Sources.CustomNetworks) != 0 || result.TotalNetworks != 1 {
		t.Fatalf("GeoIP-only policy: %+v, %v", result.Sources, err)
	}
	src, err := ReadSource(path)
	if err != nil {
		t.Fatal(err)
	}
	full := strings.Replace(snapshot, "/25", "/24", 1)
	write(strings.Replace(full, "/tmp/clatch-geoip-loyalsoldier-42", "preset:v2fly (https://github.com/v2fly/geoip/releases/latest/download/geoip.dat)", 1))
	if got := whitelistSources(path, src.Metadata, src.Prefixes); got == nil || got.GeoIPSHA256 != digest || got.GeoIPPreset != "v2fly" {
		t.Fatalf("lost complete snapshot metadata: %+v", got)
	}
	write(strings.Replace(full, "/tmp/clatch-geoip-loyalsoldier-42", "/private/geoip.dat", 1))
	if got := whitelistSources(path, src.Metadata, src.Prefixes); got == nil || got.GeoIPPreset != "" {
		t.Fatalf("unexpected private source hint: %+v", got)
	}
	src.Metadata["geoip"] = map[string]any{"sha256": "different"}
	if whitelistSources(path, src.Metadata, src.Prefixes) != nil {
		t.Fatal("used mismatched snapshot")
	}
	for _, data := range []string{"bad json", strings.Replace(snapshot, "cn", "", 1), strings.Replace(snapshot, "/25", "/0", 1)} {
		write(data)
		if whitelistSources(path, nil, src.Prefixes) != nil {
			t.Fatal("used invalid snapshot")
		}
	}
}

func TestDirectWhitelistShowAddRemoveAndRollback(t *testing.T) {
	cfgPath, policyPath := setupRoutedFixture(t, `["10.0.0.0/8","198.51.100.10/32"]`)

	// 1. Show lists total networks and /32 host entries.
	shown, err := ManageDirectWhitelist(DirectWhitelistRequest{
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
	preview, err := ManageDirectWhitelist(DirectWhitelistRequest{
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
	srcAfterPreview, err := ReadSource(policyPath)
	if err != nil || len(srcAfterPreview.Networks) != 2 {
		t.Fatalf("dry-run should not modify policy.json: %v %+v", err, srcAfterPreview)
	}

	// 3. Apply add writes policy.json, preserves metadata, and invokes live reload hook.
	reloaded := false
	applied, err := ManageDirectWhitelist(DirectWhitelistRequest{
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
	srcAfterAdd, err := ReadSource(policyPath)
	if err != nil || srcAfterAdd.Metadata["purpose"] != "test-policy" || !slices.Contains(srcAfterAdd.Networks, "203.0.113.5/32") {
		t.Fatalf("unexpected policy after add: %+v err=%v", srcAfterAdd, err)
	}

	// 4. Repeat add is unchanged and does not invoke reload.
	reloaded = false
	repeat, err := ManageDirectWhitelist(DirectWhitelistRequest{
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
	_, err = ManageDirectWhitelist(DirectWhitelistRequest{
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
	srcAfterFail, err := ReadSource(policyPath)
	if err != nil || slices.Contains(srcAfterFail.Networks, "203.0.113.99/32") {
		t.Fatalf("policy.json was not restored after failed reload: %+v err=%v", srcAfterFail, err)
	}

	// 6. Remove rejects covered non-exact IP and removes exact entry cleanly.
	if _, err := ManageDirectWhitelist(DirectWhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "remove",
		Inputs:     []string{"10.1.2.3"},
	}, nil); err == nil || !strings.Contains(err.Error(), "covered by 10.0.0.0/8") {
		t.Fatalf("expected covered error for non-exact remove, got: %v", err)
	}

	removed, err := ManageDirectWhitelist(DirectWhitelistRequest{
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

	// 7. Reject IPv6 entries on IPv4-only direct policy.
	if _, err := ManageDirectWhitelist(DirectWhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"2001:db8::1"},
	}, nil); err == nil || !strings.Contains(err.Error(), "IPv4-only") {
		t.Fatalf("expected IPv4-only error, got: %v", err)
	}

	// 8. Import with replace overwrites network list cleanly.
	imported, err := ManageDirectWhitelist(DirectWhitelistRequest{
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

func TestDirectWhitelistConcurrentApplySerializesWrites(t *testing.T) {
	cfgPath, policyPath := setupRoutedFixture(t, `["10.0.0.0/8"]`)
	ips := []string{"198.51.100.1", "198.51.100.11", "198.51.100.21", "198.51.100.31"}
	errCh := make(chan error, len(ips))
	for _, ip := range ips {
		go func(target string) {
			_, err := ManageDirectWhitelist(DirectWhitelistRequest{
				ConfigPath: cfgPath,
				Action:     "add",
				Inputs:     []string{target},
				Apply:      true,
			}, nil)
			errCh <- err
		}(ip)
	}
	for range ips {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent ManageDirectWhitelist apply failed: %v", err)
		}
	}
	src, err := ReadSource(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		want := ip + "/32"
		if !slices.Contains(src.Networks, want) {
			t.Fatalf("lost concurrent update for %s; networks=%v", want, src.Networks)
		}
	}
}
