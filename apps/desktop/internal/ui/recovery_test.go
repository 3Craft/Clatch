package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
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

func (recoveryMac) ValidNodeDomain(name string) bool { return policy.ValidNodeDomain(name) }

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
	tt := ui.NewTester(m.Panel, 760, 960)
	c.Request(client.Refresh, "")
	next()
	tt.Frame()
	if !tt.HasText("防护未生效") || tt.HasText("打开启用向导") || tt.HasText("utun1024") || !strings.Contains(strings.Join(tt.Texts(), "\n"), strings.Join(status.Issues, "\n")) || c.State().Locked() {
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

func TestAllowedProxyTunnels(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	tt.Resize(760, 780)
	tt.Frame()
	if !tt.HasText("放行的代理隧道") || !tt.HasText("utun2, utun1024") {
		t.Fatal("missing verified tunnel from older Sentinel", tt.Texts())
	}
	st := *m.state.Peek()
	st.Status.State = "degraded"
	st.Status.Verify = &client.Verification{PFEnabled: true, TUNDevices: []string{"utun9"}}
	for _, tc := range []struct {
		allowed []string
		want    string
	}{
		{[]string{"utun2", "utun1024"}, "utun2, utun1024"},
		{[]string{}, "无"},
		{nil, "—"},
	} {
		v := *st.Status.Verify
		v.AllowedTUNs = tc.allowed
		st.Status.Verify = &v
		m.Update(st)
		tt.Frame()
		if !tt.HasText(tc.want) || tt.HasText("utun9") {
			t.Fatal("wrong PF tunnel list", tc.want, tt.Texts())
		}
	}
}

func TestRecoveryView(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	tt.Resize(880, 1080)
	tt.Frame()
	if !tt.HasText("查询") || !tt.HasText("本机所有网络接口") || !tt.HasText("PF · 已启用") || tt.HasText("从代理节点选择…") {
		t.Fatal(tt.Texts())
	}
	if tt.HasText("代理端口") || tt.HasText("保存并返回") || tt.HasText("切换网络时清理旧代理连接") || tt.HasText("出口 IP 评分") {
		t.Fatal("removed controls still rendered:", tt.Texts())
	}
	st := m.Control.State()
	st.Status.WatchService = "loaded"
	m.address.Set("node.example.org")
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

func TestNetworkChangesAreHandledByWatchService(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	m.Navigate(Settings)
	tt.Resize(880, 1100)
	tt.Advance(time.Second)
	if !tt.HasText("网络变化时自动核验防护") || tt.HasText("旧代理连接") || tt.HasText("快速重连") || tt.HasText("Clash Verge") || tt.HasText("出口 IP 评分") {
		t.Fatal(tt.Texts())
	}
}
