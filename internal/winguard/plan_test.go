package winguard

import (
	"fmt"
	"slices"
	"testing"
)

func TestComplement(t *testing.T) {
	r, ranges, err := plan(Config{DirectCIDRs: []string{"255.255.255.255/32", "192.0.2.0/24", "192.0.2.1/32", "0.0.0.0/32", "192.0.2.0/24", "0.0.0.2/32"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []interval{{1, 1}, {3, 0x7effffff}, {0x80000000, 0xc00001ff}, {0xc0000300, 0xfffffffe}}
	if !slices.Equal(ranges, want) || r.IPv4Blocks != len(want) || r.Active {
		t.Fatalf("report=%+v ranges=%#v", r, ranges)
	}
	_, ranges, err = plan(Config{})
	if err != nil || !slices.Equal(ranges, []interval{{0, 0x7effffff}, {0x80000000, 0xffffffff}}) {
		t.Fatalf("%#v %v", ranges, err)
	}
}

func TestRejectInvalidPolicy(t *testing.T) {
	for _, input := range [][]string{{"0.0.0.0/0"}, {"0.0.0.0/1", "128.0.0.0/1"}, {"192.0.2.1/24"}, {"::/64"}, {"::ffff:192.0.2.0/120"}, {"invalid"}, make([]string, 4097)} {
		if _, err := Plan(Config{DirectCIDRs: input}); err == nil {
			t.Errorf("accepted %d invalid entries", len(input))
		}
	}
}

func TestManagedGeoIPPlanBounds(t *testing.T) {
	cn := make([]string, 8200)
	for i := range cn {
		cn[i] = fmt.Sprintf("110.%d.%d.0/24", i/128, i%128*2)
	}
	r, err := Plan(Config{DirectCIDRs: []string{cn[0], "192.0.2.1/32"}, GeoIPCN: cn})
	if err != nil || r.IPv4Blocks != len(cn)+3 || len(r.DirectCIDRs) != len(cn)+2 {
		t.Fatal(len(r.DirectCIDRs), r.IPv4Blocks, err)
	}
	for _, bad := range []Config{
		{DirectCIDRs: cn},
		{GeoIPCN: slices.Concat(cn, cn)},
		{GeoIPCN: []string{"::1/128"}},
		{GeoIPCN: []string{"0.0.0.0/1"}},
		{GeoIPCN: []string{"192.0.2.9/24"}},
	} {
		if _, err := Plan(bad); err == nil {
			t.Fatal("accepted invalid Windows policy")
		}
	}
}
