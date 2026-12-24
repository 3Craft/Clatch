package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/policy"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func testIdentity(n, ifindex int) guard.WANIdentity {
	id := guard.WANIdentity{LinkInfo: guard.LinkInfo{Ifindex: uint32(ifindex), LinkID: link.ID(n), ProgramID: ebpf.ProgramID(n)}}
	for i := range id.Maps {
		id.Maps[i] = ebpf.MapID(4*n + i)
	}
	return id
}

func TestRoutedGCReenumeration(t *testing.T) {
	root := t.TempDir()
	uplinks := []policy.Uplink{{Device: "eth0"}, {Device: "usb-wan"}}
	current := map[string]int{"eth0": 2}
	ids := map[string]guard.WANIdentity{}
	add := func(dev string, n int) string {
		path := filepath.Join(root, fmt.Sprintf("clatch-wan-%s-%d", dev, n))
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		ids[path] = testIdentity(n, n)
		return path
	}
	fixed := add("eth0", 2)
	prev := add("usb-wan", 3)
	inspect := func(path string, _ guard.Settings) (guard.WANIdentity, error) { return ids[path], nil }
	remove := func(path string, id guard.WANIdentity, _ guard.Settings) error {
		if path != prev || id.Ifindex != 0 || id != ids[path] {
			t.Fatal("unsafe removal", path, id)
		}
		delete(ids, path)
		return os.Remove(path)
	}
	for i := 4; i < 104; i++ {
		ids[prev] = testIdentity(i-1, 0)
		current["usb-wan"] = i
		next := add("usb-wan", i)
		dry := scanWANPins(root, uplinks, current, false, inspect, remove)
		if dry.Active != 2 || dry.Detached != 1 || dry.Eligible != 1 || dry.Removed != 0 || dry.Warning() == "" || len(ids) != 3 {
			t.Fatal(dry)
		}
		applied := scanWANPins(root, uplinks, current, true, inspect, remove)
		if applied.Removed != 1 || applied.Warning() != "" || len(ids) != 2 || ids[fixed] != testIdentity(2, 2) || ids[next] != testIdentity(i, i) {
			t.Fatal(applied)
		}
		if again := scanWANPins(root, uplinks, current, true, inspect, remove); again.Removed != 0 || again.Active != 2 {
			t.Fatal(again)
		}
		prev = next
	}
}

func TestRoutedGCKeepsAmbiguousPins(t *testing.T) {
	root := t.TempDir()
	ids := map[string]guard.WANIdentity{}
	for i := 1; i <= 9; i++ {
		ids[fmt.Sprintf("clatch-wan-eth2-%d", i)] = testIdentity(i, 0)
	}
	for _, name := range []string{"clatch-wan-eth2-00", "clatch-wan-eth2-1x", "clatch-wan-eth3-11", "other", "clatch-wan-eth2-0"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	live := testIdentity(1, 99)
	ids["clatch-wan-eth2-1"] = live // attached, even with a mismatched path
	for k, id := range ids {
		if err := os.Mkdir(filepath.Join(root, k), 0700); err != nil {
			t.Fatal(err)
		}
		switch id.LinkID {
		case 2:
			id.ProgramID = live.ProgramID
		case 3:
			id.Maps[3] = live.Maps[3]
		case 4:
			id.LinkID = live.LinkID
		}
		ids[k] = id
	}
	calls := map[string]int{}
	inspect := func(path string, _ guard.Settings) (guard.WANIdentity, error) {
		id, ok := ids[filepath.Base(path)]
		if !ok {
			t.Fatalf("examined unrelated path %s", path)
		}
		calls[path]++
		switch id.LinkID {
		case 6:
			return id, errors.New("foreign object")
		case 7:
			if calls[path] > 1 {
				id.Ifindex = 88
			}
		case 8:
			if calls[path] > 1 {
				id.Maps[3]++
			}
		}
		return id, nil
	}
	remove := func(path string, id guard.WANIdentity, _ guard.Settings) error {
		if id.LinkID != 9 {
			t.Fatalf("removed unsafe pin %s", path)
		}
		return errors.New("injected unlink failure")
	}
	r := scanWANPins(root, []policy.Uplink{{Device: "eth2"}}, map[string]int{"eth2": 5}, true, inspect, remove)
	if r.Active != 1 || r.Skipped != 5 || r.Failed != 3 || r.Removed != 0 || r.Warning() == "" {
		t.Fatal(r)
	}
}
