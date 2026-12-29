package policy

import (
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestRoutedRevocationIgnoresMacMetadata(t *testing.T) {
	cfg, path := setupRoutedFixture(t, `["8.8.8.0/24","9.9.9.0/24"]`)
	data := `{"schema":1,"networks":["8.8.8.0/25","8.8.8.128/25","9.9.9.0/24"],"metadata":{"macos_followed_nodes":{"one.example.org":["8.8.8.8"]}}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := ManageDirectWhitelist(DirectWhitelistRequest{ConfigPath: cfg, Action: "remove", Inputs: []string{"8.8.8.0/24"}}, nil)
	if err != nil || res.Applied || res.Impact == nil || res.Impact.Revoked != 256 || res.Impact.Retained != 0 {
		t.Fatalf("routed preview: %+v, %v", res.Impact, err)
	}
}

func TestRevocationDistinctOwnersAndAddresses(t *testing.T) {
	nodes := NodeBindings{"b.example.org": {"8.8.8.8"}, "a.example.org": {"8.8.8.8", "8.8.8.8"}}
	got, err := PreviewRevocation([]string{"8.8.8.9", "8.8.8.8", "8.8.8.8/32", "9.9.9.9"}, DirectSources{
		Static: []string{"8.8.8.8/32", "8.8.8.8/32", "2001:db8::/32"},
		GeoIP:  []string{"9.9.9.0/24"},
		Nodes:  nodes,
	})
	if err != nil || got.Revoked != 1 || got.Retained != 2 || len(got.Entries) != 3 {
		t.Fatalf("unexpected impact: %+v, %v", got, err)
	}
	want := []RetainedSource{{"node", "8.8.8.8/32", "a.example.org"}, {"node", "8.8.8.8/32", "b.example.org"}, {"static", "8.8.8.8/32", ""}}
	if !slices.Equal(got.Entries[0].CoveredBy, want) || got.Entries[1].Revoked != 1 || got.Entries[2].CoveredBy[0].Source != "geoip" {
		t.Fatal(got.Entries)
	}
	if len(nodes["a.example.org"]) != 2 {
		t.Fatal("preview changed the input")
	}
	if empty, err := PreviewRevocation(nil, DirectSources{}); err != nil || empty == nil || len(empty.Entries) != 0 || empty.Revoked != 0 {
		t.Fatal("empty node", empty, err)
	}
}

func TestRevocationPartialCoverageAndWideRanges(t *testing.T) {
	got, err := PreviewRevocation([]string{"0.0.0.0/1", "10.0.0.0/8", "128.0.0.0/2"}, DirectSources{
		Static:          []string{"10.0.0.0/8", "10.0.1.1/32", "128.0.0.0/3"},
		GeoIP:           []string{"10.0.0.0/9", "160.0.0.0/3"},
		WindowsLoopback: true,
	})
	if err != nil || len(got.Entries) != 2 || got.Entries[1].Revoked != 0 ||
		got.Revoked != (1<<31)-(2<<24) || got.Retained != (1<<30)+(2<<24) {
		t.Fatalf("unexpected wide prefix impact: %+v, %v", got, err)
	}
	for _, bad := range []DirectSources{
		{Static: []string{"192.0.2.5/24"}}, {GeoIP: []string{"0.0.0.0/0"}},
		{Nodes: NodeBindings{"\n": {"1.1.1.1"}}}, {Nodes: NodeBindings{"n.example.org": {"bad"}}},
	} {
		if _, err := PreviewRevocation([]string{"1.1.1.1"}, bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestRevocationAgreesWithAddressMembership(t *testing.T) {
	// Exhaust every subset of overlapping inputs on a small address space.
	sets := []string{"192.0.2.0/28", "192.0.2.0/30", "192.0.2.0/32", "192.0.2.4/30", "192.0.2.8/31", "192.0.2.15/32"}
	subset := func(bits int) (entries []string, mask uint16) {
		for i, raw := range sets {
			if bits&(1<<i) != 0 {
				entries = append(entries, raw)
				p := netip.MustParsePrefix(raw)
				for n := range 16 {
					if p.Contains(netip.AddrFrom4([4]byte{192, 0, 2, byte(n)})) {
						mask |= 1 << n
					}
				}
			}
		}
		return
	}
	for a := range 1 << len(sets) {
		targets, removed := subset(a)
		for b := range 1 << len(sets) {
			survivors, remaining := subset(b)
			got, err := PreviewRevocation(targets, DirectSources{Static: survivors})
			var revoked, retained uint64
			for n := range 16 {
				if removed&(1<<n) == 0 {
					continue
				}
				if remaining&(1<<n) == 0 {
					revoked++
				} else {
					retained++
				}
			}
			if err != nil || got.Revoked != revoked || got.Retained != retained {
				t.Fatalf("remove %v, retain %v: %+v, %v", targets, survivors, got, err)
			}
		}
	}
}
