package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo/ui"
)

func detachedStatus() client.Status {
	return client.Status{
		State:  "degraded",
		Issues: []string{`anchor "com.clatch.guard" is not attached in main PF ruleset`, "No ALTQ support in kernel", "pfctl: Table does not exist."},
		Verify: &client.Verification{PFEnabled: true, AnchorDetached: true, ExpectedNetworks: 2, TUNDevices: []string{"utun1024"}},
	}
}

type recoveryMac struct {
	testMac
	client.RecoveryHost // A write or inspection before confirmation fails the test.
}

func (h recoveryMac) RepairRules(context.Context) (client.Status, error) {
	return client.Status{}, client.ErrCancelled
}

func TestDetachedGuardRecovery(t *testing.T) {
	q := make(chan func(), 1)
	status := detachedStatus()
	h := recoveryMac{testMac: testMac{&fixture{lang: "zh", status: &status}}}
	c := client.NewMac(h, func(fn func()) { q <- fn })
	defer c.Close()
	next := func() {
		t.Helper()
		select {
		case fn := <-q:
			fn()
		case <-time.After(3 * time.Second):
			t.Fatal("missing callback")
		}
	}
	m := New(c)
	c.Observe(m.Update)
	tt := ui.NewTester(m.Panel, 760, 580)
	c.Request(client.Refresh, "")
	next()
	tt.Frame()
	if !tt.HasText("防护未生效") || tt.HasText("打开启用向导") || strings.Contains(strings.Join(tt.Texts(), " "), "ALTQ") || c.State().Locked() {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "恢复防护…")
	tt.Advance(time.Second)
	if !tt.HasText("恢复已有防护？") || !tt.Focused("取消") || c.State().Prompt.Action != client.RepairRules {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "取消")
	click(t, tt, "恢复防护…")
	tt.Advance(time.Second)
	click(t, tt, "恢复防护")
	next()
	tt.Advance(time.Second)
	if !tt.HasText("已取消授权。") || !tt.HasText("恢复防护…") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "查看详情")
	tt.Frame()
	if !strings.Contains(strings.Join(tt.Texts(), "\n"), strings.Join(status.Issues, "\n")) || !tt.HasText("utun1024") {
		t.Fatal(tt.Texts())
	}
	m.Navigate(Overview)
	for _, s := range []client.Status{
		{State: "degraded", CanResume: true, Verify: status.Verify},
		{State: "pending", Verify: status.Verify},
		{State: "degraded", Verify: &client.Verification{PFEnabled: true}},
		{State: "degraded", ExternalTrial: true, Verify: status.Verify},
		{State: "healthy", Verify: status.Verify},
	} {
		st := c.State()
		st.Status = s
		m.Update(st)
		tt.Frame()
		if tt.HasText("恢复防护…") {
			t.Fatal(s, tt.Texts())
		}
	}
}

func TestRecoveryView(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	m.Navigate(Recovery)
	tt.Resize(880, 970)
	tt.Frame()
	if !tt.HasText("检查") || !tt.HasText("自动检测节点") {
		t.Fatal(tt.Texts())
	}
	if tt.HasText("代理端口") || tt.HasText("保存并返回") || tt.HasText("切换网络时快速重连 Clash Verge") {
		t.Fatal("removed controls still rendered:", tt.Texts())
	}
	st := m.Control.State()
	st.Status.WatchService = "loaded"
	st.Recovery = &client.RecoveryReport{Checked: time.Now(), Host: "node.example.org", Network: true, ReaderOK: true, RulesOK: true, Nodes: []string{"node.example.org"}, Results: []client.NodeCheck{{IP: "192.0.2.8", Decision: "deny_egress"}}}
	m.Update(st)
	tt.Advance(time.Second)
	if !tt.HasText("放行 IP…") || !tt.HasText("同步域名…") || len(tt.Untracked()) > 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
	paused := *st.Recovery
	paused.Paused = true
	st.Recovery = &paused
	m.Update(st)
	tt.Frame()
	if tt.HasText("放行 IP…") || tt.HasText("同步域名…") {
		t.Fatal(tt.Texts())
	}
}

func TestFastReconnectOptIn(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	m.Navigate(Settings)
	tt.Resize(880, 1100)
	tt.Frame()
	if m.Options.Peek().Recovery.FastReconnect {
		t.Fatal("unexpected default")
	}
	click(t, tt, "切换网络时快速重连 Clash Verge")
	tt.Frame()
	if o := m.Options.Peek().Recovery; !o.FastReconnect {
		t.Fatal(o)
	}
	st := m.Control.State()
	st.Reconnect = client.ReconnectReport{When: time.Now(), From: "en0", To: "en9", Candidates: 5, Closed: 5, Elapsed: 154 * time.Millisecond}
	m.Update(st)
	tt.Advance(time.Second)
	if text := strings.Join(tt.Texts(), " "); !strings.Contains(text, "en0 → en9") || !strings.Contains(text, "154 ms") {
		t.Fatal(text)
	}
	click(t, tt, "切换网络时快速重连 Clash Verge")
	tt.Frame()
	if m.Options.Peek().Recovery.FastReconnect {
		t.Fatal("did not disable")
	}
}
