//go:build linux && embedded_bpf

package guard

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Opt in only on a TCX test host with bpffs mounted. No address, route,
// firewall rule or existing interface is modified.
func TestLiveWANPinGC(t *testing.T) {
	if os.Getenv("CLATCH_TEST_WAN_GC") != "1" {
		t.Skip("requires root, TCX, ip tuntap and bpffs")
	}
	root, err := os.MkdirTemp("/sys/fs/bpf", "clatch-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Remove(root); err != nil {
			t.Error(err)
		}
	}()
	name := fmt.Sprintf("cgc%d", os.Getpid())
	settings := Settings{DiagnosticUID: 65533}
	entries := Policy{KeyFromPrefix(netip.MustParsePrefix("192.0.2.1/32")): Direct}
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprintf("partial=%t", partial), func(t *testing.T) {
			tuntap := func(action string) error {
				out, err := exec.Command("ip", "tuntap", action, "dev", name, "mode", "tun").CombinedOutput()
				if err != nil {
					return fmt.Errorf("%s tuntap: %w %s", action, err, out)
				}
				return nil
			}
			if err := tuntap("add"); err != nil {
				t.Fatal(err)
			}
			live := true
			defer func() {
				if live {
					if err := tuntap("del"); err != nil {
						t.Error(err)
					}
				}
			}()
			index, err := interfaceIndex(name)
			if err != nil {
				t.Fatal(err)
			}
			tail := fmt.Sprintf("%s-%d", name, index)
			dir := filepath.Join(root, "clatch-wan-"+tail)
			stage := filepath.Join(root, "clatch-gc-"+tail)
			info, err := AttachWAN(name, EmbeddedObjectPath, dir, entries, settings)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				for _, p := range []string{dir, stage} {
					if err := removePins(p, true); err != nil {
						t.Error(err)
					}
				}
			}()
			id, err := InspectWANPins(dir, settings)
			if err != nil || id.LinkInfo != info {
				t.Fatalf("live %+v: %v", id, err)
			}
			if err := UnpinDetachedWAN(dir, id, settings); err == nil {
				t.Fatal("accepted live guard")
			}
			if got, err := VerifyWAN(name, dir); err != nil || got != info {
				t.Fatalf("live guard changed: %+v %v", got, err)
			}
			if err := tuntap("del"); err != nil {
				t.Fatal(err)
			}
			live = false
			id.Ifindex = 0
			got, err := InspectWANPins(dir, settings)
			if err != nil || got != id {
				t.Fatalf("detached %+v: %v", got, err)
			}
			if partial {
				if err := os.Rename(dir, stage); err != nil {
					t.Fatal(err)
				}
				for _, n := range wanPinOrder[:len(wanPinOrder)-1] {
					if err := os.Remove(filepath.Join(stage, n)); err != nil {
						t.Fatal(err)
					}
				}
				dir = stage
			}
			if err := UnpinDetachedWAN(dir, id, settings); err != nil {
				t.Fatal(err)
			}
			if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
				t.Fatalf("leftover pins %v: %v", left, err)
			}
			t.Logf("kept live link %d, collected after ifindex %d disappeared", info.LinkID, index)
		})
	}
}
