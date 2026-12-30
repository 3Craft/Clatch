package client

import (
	"context"
	"testing"
)

type stubDiscoverer struct {
	Mac
	report LocalProxyReport
}

func (stubDiscoverer) Preferences() Preferences                              { return Preferences{Language: "en", Minutes: 15} }
func (s stubDiscoverer) DiscoverLocalNodes(context.Context) LocalProxyReport { return s.report }

func TestControllerDiscoverLocalNodes(t *testing.T) {
	queue := make(chan func(), 2)
	h := stubDiscoverer{
		report: LocalProxyReport{Sources: []LocalProxySource{{
			Source: "Clash Verge",
			Config: "clash-verge.yaml",
			Nodes: []LocalProxyNode{
				{Host: "1.1.1.1", Names: []string{"Edge-IP"}, IsIP: true},
				{Host: "jp.example.org", Names: []string{"Tokyo-01", "Tokyo-02"}},
			},
		}}},
	}
	c := NewMac(h, func(fn func()) { queue <- fn })
	defer c.Close()
	if !c.State().CanDiscoverNodes {
		t.Fatal("expected CanDiscoverNodes")
	}
	c.DiscoverLocalNodes()
	if !c.State().DiscoveringNodes {
		t.Fatal("expected DiscoveringNodes")
	}
	fn := <-queue
	fn()
	st := c.State()
	if st.DiscoveringNodes || st.LocalProxy == nil || len(st.LocalProxy.Sources) != 1 || st.LocalProxy.Sources[0].Source != "Clash Verge" || len(st.LocalProxy.Sources[0].Nodes) != 2 {
		t.Fatalf("unexpected state: %+v", st.LocalProxy)
	}
}
