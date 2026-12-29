package client_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"clatch-gateway/internal/client"
)

func TestMacRevocationPreviewUsesDisplayedSnapshot(t *testing.T) {
	raw := []byte(`{"action":"show","applied":false,"networks":["1.1.1.0/24","9.9.9.0/24"],"sources":{"geoip_codes":["CN"],"custom_networks":["1.1.1.0/24"]},"followed_nodes":{"node.example.org":["1.1.1.1","8.8.8.8","8.8.8.9","9.9.9.9"],"other.example.org":["8.8.8.9"]}}`)
	list, err := client.DecodeWhitelist(raw, "show")
	if err != nil || len(list.GeoIPNodeMatches) != 4 || !list.GeoIPNodeMatches["9.9.9.9"] || list.GeoIPNodeMatches["1.1.1.1"] {
		t.Fatal(list, err)
	}
	projected, err := json.Marshal(list)
	if err != nil || bytes.Contains(projected, []byte("9.9.9.0/24")) {
		t.Fatal("Sentinel exposed a managed prefix", string(projected), err)
	}
	h := &testHost{status: client.Status{State: "healthy"}, list: list}
	q := make(queue, 2)
	c := client.NewMac(struct {
		*testHost
		client.RecoveryHost // no lookup, DNS resolution or mutation during preview
	}{h, nil}, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	c.Request(client.List, "")
	q.next(t)
	c.Request(client.UnfollowNode, "node.example.org")
	p := prompt(t, c, client.UnfollowNode)
	if p.Impact == nil || p.Impact.Revoked != 1 || p.Impact.Retained != 3 || len(p.Impact.Entries) != 4 {
		t.Fatal(p.Impact)
	}
	for j, src := range []string{"static", "", "node", "geoip"} {
		e := p.Impact.Entries[j]
		if src == "" && len(e.CoveredBy) != 0 || src != "" && (len(e.CoveredBy) != 1 || e.CoveredBy[0].Source != src) {
			t.Fatal(e)
		}
	}
	c.Cancel()
	c.Request(client.Delete, "1.1.1.0/24")
	c.Confirm(p) // stale authorization cannot remove a different entry
	m := prompt(t, c, client.Delete).Impact
	if m == nil || m.Revoked != 255 || m.Retained != 1 || m.Entries[0].CoveredBy[0].Domain != "node.example.org" {
		t.Fatal(m)
	}
	c.Cancel()
	if len(c.State().FollowedNodes) != 2 || !slices.Equal(h.calls, []client.Action{client.Refresh, client.List}) {
		t.Fatal("preview changed the snapshot or called a host", h.calls)
	}
	h.list.GeoIPNodeMatches = nil // legacy Sentinel
	c.Request(client.List, "")
	q.next(t)
	c.Request(client.UnfollowNode, "node.example.org")
	if prompt(t, c, client.UnfollowNode).Impact != nil {
		t.Fatal("claimed revocations with unknown managed matches")
	}
}

func TestWindowsRevocationPreviewUsesDraft(t *testing.T) {
	h := &testHost{cn: []string{"198.51.100.0/25", "198.51.100.0/26"}}
	c := client.NewWindows(h, nil)
	defer c.Close()
	const draft = "198.51.100.0/24\n198.51.100.200\n198.51.100.200/32\n127.0.0.1"
	c.Edit(draft)
	c.Request(client.Delete, "198.51.100.0/24")
	p := prompt(t, c, client.Delete)
	if p.Impact == nil || p.Impact.Revoked != 127 || p.Impact.Retained != 129 {
		t.Fatal(p.Impact)
	}
	c.Confirm(p)
	c.Request(client.Delete, "198.51.100.200")
	p = prompt(t, c, client.Delete)
	if p.Impact == nil || p.Impact.Revoked != 1 || p.Impact.Retained != 0 {
		t.Fatal("duplicate rows are removed together", p.Impact)
	}
	c.Cancel()
	c.Request(client.Delete, "127.0.0.1")
	p = prompt(t, c, client.Delete)
	if p.Impact == nil || p.Impact.Revoked != 0 || p.Impact.Entries[0].CoveredBy[0].Source != "loopback" {
		t.Fatal("missing implicit loopback", p.Impact)
	}
	c.Cancel()
	c.Edit(c.State().Draft + "\n198.51.100.0/27")
	c.Request(client.RemoveGeoIP, "")
	p = prompt(t, c, client.RemoveGeoIP)
	if p.Impact == nil || p.Impact.Revoked != 96 || p.Impact.Retained != 32 {
		t.Fatal("CN coverage ignored unsaved rows", p.Impact)
	}
	c.Cancel()
	c.Edit("not a valid draft")
	c.Request(client.RemoveGeoIP, "")
	if prompt(t, c, client.RemoveGeoIP).Impact != nil || len(h.calls) != 0 || c.State().Saved != "" {
		t.Fatal("invalid draft claimed a preview or triggered a host write")
	}
}
