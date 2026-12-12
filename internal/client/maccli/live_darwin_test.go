package maccli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/macreader"
)

// TestIsolatedMacLifecycle exercises the production AppleScript and system
// CLI. Run only as root inside a disposable VM with the lab policy installed.
// It must never authorize a change on a developer's workstation.
func TestIsolatedMacLifecycle(t *testing.T) {
	if os.Getenv("CLATCH_TEST_MACOS_LIVE") != "isolated-vm" {
		t.Skip("requires a disposable macOS VM")
	}
	vm, err := exec.Command("/usr/sbin/sysctl", "-n", "kern.hv_vmm_present").Output()
	if err != nil || strings.TrimSpace(string(vm)) != "1" || os.Geteuid() != 0 {
		t.Fatal("requires root in a disposable VM")
	}
	data, err := os.ReadFile("/etc/clatch/config.json")
	var cfg struct{ Anchor, Policy string }
	if err != nil || json.Unmarshal(data, &cfg) != nil || (cfg.Anchor != "work.ontology.clatch.menu.lab" && cfg.Anchor != "com.clatch.menu.lab") || cfg.Policy != "/etc/clatch/policy.json" {
		t.Fatal("requires the isolated Clatch menu test anchor and policy")
	}
	// This isolated root test has no desktop UID. Exercise the same
	// read handlers directly. Socket authentication is tested separately.
	h, ctx := New(), t.Context()
	h.query = func(ctx context.Context, verb string) (reply, error) { return project(ctx, verb, macreader.Read) }
	check := func() {
		t.Helper()
		st, err := h.Status(ctx)
		if err != nil || st.CanResume || st.Verify == nil || !st.Verify.PFEnabled || st.Verify.ExpectedNetworks != 2 || len(st.Issues) > 0 {
			t.Fatalf("expected installed lab policy, got %+v: %v", st, err)
		}
		t.Logf("PF enabled, state %s, two approved networks", st.State)
	}
	check()
	before, err := h.List(ctx)
	if err != nil || !slices.Equal(before.Networks, []string{"192.0.2.12/32", "198.51.100.0/24"}) {
		t.Fatalf("unexpected initial whitelist: %+v, %v", before, err)
	}
	const extra = "203.0.113.21/32"
	added, err := h.Add(ctx, extra)
	if err != nil || !added.Applied || !slices.Contains(added.Networks, extra) {
		t.Fatalf("add: %+v, %v", added, err)
	}
	removed := false
	t.Cleanup(func() {
		if !removed {
			if _, err := h.Remove(context.Background(), extra); err != nil {
				t.Errorf("restore whitelist: %v", err)
			}
		}
	})
	read, err := h.List(ctx)
	if err != nil || !slices.Equal(read.Networks, added.Networks) {
		t.Fatalf("read after change: %+v, %v", read, err)
	}
	after, err := h.Remove(ctx, extra)
	if err != nil || !after.Applied || !slices.Equal(after.Networks, before.Networks) {
		t.Fatalf("remove: %+v, %v", after, err)
	}
	removed = true
	check()
	paused, err := h.Pause(ctx, time.Minute)
	if err != nil || !paused.CanResume {
		t.Fatalf("pause: %+v, %v", paused, err)
	}
	resumed := false
	t.Cleanup(func() {
		if !resumed {
			if _, err := h.Resume(context.Background()); err != nil {
				t.Errorf("restore protection: %v", err)
			}
		}
	})
	lease, err := (&Host{query: h.query}).Status(ctx)
	if err != nil || !lease.CanResume || lease.ExpiresAt != paused.ExpiresAt {
		t.Fatalf("lease after reopening: %+v, %v", lease, err)
	}
	active, err := h.Resume(ctx)
	if err != nil || active.CanResume {
		t.Fatalf("resume: %+v, %v", active, err)
	}
	resumed = true
	check()
}
