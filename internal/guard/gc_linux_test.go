package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGCRejectsNonBPFAndActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clatch-wan-eth2-3")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectWANPins(path, Settings{}); err == nil {
		t.Fatal("accepted ordinary filesystem")
	}
	if err := UnpinDetachedWAN(path, WANIdentity{LinkInfo: LinkInfo{Ifindex: 3, LinkID: 4}}, Settings{}); err == nil {
		t.Fatal("accepted live link")
	}
	if err := UnpinDetachedWAN(path, WANIdentity{LinkInfo: LinkInfo{LinkID: 4}}, Settings{}); err == nil {
		t.Fatal("accepted forged identity")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestUnlinkStopsBeforeLinkAndRetries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "clatch-gc-usb-7")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range wanPinOrder {
		path := filepath.Join(dir, name)
		if name == MapSettings {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := unlinkWANPins(dir); err == nil {
		t.Fatal("expected interrupted collection")
	}
	if _, err := os.Stat(filepath.Join(dir, "link")); err != nil {
		t.Fatal("lost link", err)
	}
	if err := os.Remove(filepath.Join(dir, MapSettings)); err != nil {
		t.Fatal(err)
	}
	if err := unlinkWANPins(dir); err != nil {
		t.Fatal(err)
	}
}
