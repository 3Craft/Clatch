package ui

import (
	"context"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo/ui"
)

type impactHost struct{ recoveryMac }

func (impactHost) List(context.Context) (client.Whitelist, error) {
	return client.Whitelist{
		Networks:      []string{"9.9.9.0/24", "198.51.100.0/24"},
		FollowedNodes: map[string][]string{"node.example.org": {"8.8.8.8", "9.9.9.9"}},
	}, nil
}

func TestRevocationConfirmation(t *testing.T) {
	q := make(chan func(), 1)
	h := impactHost{recoveryMac{testMac: testMac{&fixture{lang: "zh"}}}}
	c := client.NewMac(h, func(fn func()) { q <- fn })
	defer c.Close()
	m := New(c)
	c.Observe(m.Update)
	for _, action := range []client.Action{client.Refresh, client.List} {
		c.Request(action, "")
		select {
		case fn := <-q:
			fn()
		case <-time.After(3 * time.Second):
			t.Fatal("missing snapshot")
		}
	}
	m.page.Set(Addresses)
	tt := ui.NewTester(m.Panel, 760, 580)
	click(t, tt, "停止同步…")
	tt.Advance(time.Second)
	for _, want := range []string{"未核验系统规则", "1 个仍在名单内", "8.8.8.8  将移出名单", "9.9.9.9  仍在名单内（静态网段 9.9.9.0/24）"} {
		if !tt.HasText(want) || !tt.Focused("取消") {
			t.Fatalf("missing %q or unsafe focus: %v", want, tt.Texts())
		}
	}
	tt.Key(0, ui.KeyEnter)
	tt.Advance(time.Second)
	if c.State().Prompt != nil || len(c.State().FollowedNodes["node.example.org"]) != 2 {
		t.Fatal("confirmation cancel changed the list")
	}
	click(t, tt, "9.9.9.0/24")
	click(t, tt, "移除所选条目…")
	tt.Advance(time.Second)
	if !tt.HasText("255 个 IPv4 地址将移出直连名单，1 个仍在名单内") || !tt.HasText("9.9.9.9  仍在名单内（node.example.org）") || !tt.Focused("取消") {
		t.Fatal(tt.Texts())
	}
}

func TestDraftRevocationConfirmation(t *testing.T) {
	m, tt := setup(t, "windows-list", "en", 3)
	m.Control.Edit("192.0.2.42\n192.0.2.0/24")
	tt.Resize(760, 580)
	tt.SetDark(true)
	click(t, tt, "192.0.2.42")
	click(t, tt, "Remove selected…")
	tt.Advance(time.Second)
	for _, want := range []string{"Current draft", "1 still covered", "Static 192.0.2.0/24"} {
		if !tt.HasText(want) || !tt.Focused("Cancel") || tt.HasText("may disconnect") {
			t.Fatalf("missing %q or unsafe focus: %v", want, tt.Texts())
		}
	}
}
