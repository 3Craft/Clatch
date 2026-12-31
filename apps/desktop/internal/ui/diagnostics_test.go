package ui

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo/ui"
)

type lookupMac struct{ recoveryMac }

func (lookupMac) DiscoverLocalNodes(context.Context) client.LocalProxyReport {
	return client.LocalProxyReport{Sources: []client.LocalProxySource{{
		Source: "Clash Verge",
		Config: "clash-verge.yaml",
		Nodes: []client.LocalProxyNode{
			{Host: "1.1.1.1", Names: []string{"Tokyo-IP"}, IsIP: true},
			{Host: "8.8.8.8", Names: []string{"US-IP"}, IsIP: true},
			{Host: "node.example.org", Names: []string{"日本 01", "日本 02"}},
		}}},
	}
}

func (lookupMac) InspectNode(_ context.Context, host string, discover bool) (client.RecoveryReport, client.Status, client.Whitelist) {
	report := client.RecoveryReport{Network: true, ReaderOK: true, RulesOK: true, Host: host}
	if discover {
		if host != "" {
			panic("discovery resolved a previous query")
		}
		report.Nodes = []string{"node.example.org", "203.0.113.8"}
		report.Followed = map[string][]string{"synced.example.org": {"198.51.100.9"}}
	} else {
		report.Results = []client.NodeCheck{{IP: "8.8.8.8", Decision: "deny_egress"}, {IP: "1.1.1.1", Decision: "allow_direct"}}
	}
	return report, client.Status{State: "healthy", WatchService: "loaded"}, client.Whitelist{
		Networks:      []string{"1.1.1.1/32"},
		FollowedNodes: map[string][]string{"synced.example.org": {"198.51.100.9"}},
	}
}

func (lookupMac) Explain(context.Context, netip.Addr) (client.Explanation, error) {
	return client.Explanation{}, client.ErrReaderQuery
}

func TestLookupAndDirectListNodeImport(t *testing.T) {
	q := make(chan func(), 2)
	c := client.NewMac(lookupMac{recoveryMac{testMac: testMac{&fixture{lang: "zh", networks: []string{"1.1.1.1/32"}}}}}, func(fn func()) { q <- fn })
	t.Cleanup(c.Close)
	m := New(c)
	m.SaveOptions = func(Options) error { t.Fatal("lookup saved preferences"); return nil }
	c.Observe(m.Update)
	tt := ui.NewTester(m.Panel, 960, 1000)
	next := func() {
		t.Helper()
		select {
		case fn := <-q:
			fn()
		case <-time.After(3 * time.Second):
			t.Fatal("missing callback")
		}
		tt.Advance(time.Second)
	}
	c.Request(client.Refresh, "")
	next()
	click(t, tt, "IP 地址或域名")
	tt.Type("JustDN.com.")
	if c.State().Inspecting || c.State().Locked() {
		t.Fatal("typing performed a lookup")
	}
	tt.Key(0, ui.KeyEnter)
	tt.Frame()
	if !c.State().Inspecting || tt.HasText("对齐的网段") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "设置")
	next()
	if tt.HasText("放行 IP…") || tt.HasText("网络自愈") || tt.HasText("诊断与修复") || tt.HasText("对齐的网段") || !tt.HasText("后台守护") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "防护")
	if r := c.State().Recovery; r == nil || r.Host != "justdn.com" || c.State().Prompt != nil || !tt.HasText("8.8.8.8") || !tt.HasText("1.1.1.1") {
		t.Fatal(r, tt.Texts())
	}
	click(t, tt, "同步域名…")
	tt.Advance(time.Second)
	if p := c.State().Prompt; p == nil || p.Action != client.FollowNode || p.Summary != "justdn.com" || !tt.Focused("取消") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	click(t, tt, "放行 IP…")
	tt.Advance(time.Second)
	if p := c.State().Prompt; p == nil || p.Action != client.Add || p.CIDR != "8.8.8.8/32" || !tt.Focused("取消") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	m.address.Set("other.example.org")
	tt.Frame()
	if tt.HasText("同步域名…") || tt.HasText("放行 IP…") {
		t.Fatal("stale actions after editing", tt.Texts())
	}
	// Node import lives in Direct list now, along with synced domains.
	click(t, tt, "直连名单")
	next()
	click(t, tt, "从本机代理导入…")
	next()
	if !tt.HasText("Clash Verge（clash-verge.yaml）") || !tt.HasText("node.example.org") || !tt.HasText("日本 01 · 日本 02") || !tt.HasText("8.8.8.8") || !tt.HasText("已放行") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "筛选节点")
	tt.Type("日本")
	tt.Frame()
	if !tt.HasText("node.example.org") || tt.HasText("8.8.8.8") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "查询")
	next()
	if m.page.Peek() != Overview || m.address.Peek() != "node.example.org" || !tt.HasText("放行 IP…") {
		t.Fatal(m.page.Peek(), m.address.Peek(), tt.Texts())
	}
	m.address.Set("192.0.2.8")
	click(t, tt, "查询")
	click(t, tt, "设置")
	next()
	if tt.HasText("读取失败") || tt.HasText("正在查询") {
		t.Fatal("lookup leaked to settings", tt.Texts())
	}
	click(t, tt, "防护")
	if !tt.HasText("读取失败") {
		t.Fatal(tt.Texts())
	}
	m.address.Set("192.0.2.9")
	tt.Frame()
	if tt.HasText("读取失败") || len(tt.Untracked()) != 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
}

func TestLookupInputStaysLocal(t *testing.T) {
	for _, platform := range []string{"macos", "windows", "linux"} {
		t.Run(platform, func(t *testing.T) {
			m, tt := setup(t, platform, "zh", 3)
			tt.Resize(760, 960)
			tt.SetDark(true)
			invalid := "justdn.com"
			if platform == "macos" {
				invalid = "https://justdn.com/path"
			}
			m.address.Set(invalid)
			click(t, tt, "查询")
			tt.Frame()
			if !tt.HasText("单个 IPv4") || tt.HasText("对齐的网段") || m.Control.State().Problem != nil || m.Control.State().Locked() {
				t.Fatal(tt.Texts())
			}
			m.address.Set("192.0.2.8")
			tt.Frame()
			if tt.HasText("不支持域名") || tt.HasText("去掉协议") {
				t.Fatal("message survived correction", tt.Texts())
			}
			m.address.Set("192.0.2.0/24")
			click(t, tt, "查询")
			click(t, tt, "设置")
			if tt.HasText("单个 IPv4") || tt.HasText("对齐的网段") || tt.HasText("诊断与修复") || len(tt.Untracked()) > 0 {
				t.Fatal(tt.Texts(), tt.Untracked())
			}
		})
	}
}

func TestCmdFFocusesProtectionQuery(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	tt.Resize(960, 1000)
	click(t, tt, "设置")
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Advance(time.Second)
	if m.page.Peek() != Overview || !tt.Focused("IP 地址或域名") || len(tt.Untracked()) > 0 {
		t.Fatal(m.page.Peek(), tt.Texts(), tt.Untracked())
	}
}

type discoverWindows struct{ testWindows }

func (discoverWindows) DiscoverLocalNodes(context.Context) client.LocalProxyReport {
	return client.LocalProxyReport{Sources: []client.LocalProxySource{{
		Source: "Clash Verge",
		Config: "clash-verge.yaml",
		Nodes: []client.LocalProxyNode{
			{Host: "1.1.1.1", Names: []string{"SG-01"}, IsIP: true},
			{Host: "us.example.org", Names: []string{"US-01"}},
		}}},
	}
}

func TestWindowsClashVergeNodeImport(t *testing.T) {
	q := make(chan func(), 2)
	c := client.NewWindows(discoverWindows{testWindows{&fixture{lang: "zh", admin: true}}}, func(fn func()) { q <- fn })
	t.Cleanup(c.Close)
	m := New(c)
	c.Observe(m.Update)
	m.Navigate(Addresses)
	tt := ui.NewTester(m.Panel, 960, 760)
	click(t, tt, "从本机代理导入…")
	select {
	case fn := <-q:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("missing discovery callback")
	}
	tt.Advance(time.Second)
	if !tt.HasText("Clash Verge（clash-verge.yaml）") || !tt.HasText("SG-01") || !tt.HasText("加入草稿") || !tt.HasText("仅支持 IPv4") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "加入草稿")
	tt.Frame()
	if !tt.HasText("已在草稿") || !c.State().Edited() || len(tt.Untracked()) > 0 {
		t.Fatal(c.State().Draft, tt.Texts(), tt.Untracked())
	}
}

type freshMac struct{ lookupMac }

func (h freshMac) DiscoverLocalNodes(ctx context.Context) client.LocalProxyReport {
	report := h.lookupMac.DiscoverLocalNodes(ctx)
	report.Sources = append(report.Sources, client.LocalProxySource{Source: "Mihomo Party", Nodes: []client.LocalProxyNode{{Host: "party.example.org"}}}, client.LocalProxySource{Source: "FlClash", Nodes: []client.LocalProxyNode{{Host: "fl.example.org"}}})
	return report
}

func (h freshMac) List(context.Context) (client.Whitelist, error) {
	if h.status.State == "unconfigured" {
		panic("no installed list on a new Mac")
	}
	return client.Whitelist{Networks: []string{"1.1.1.1/32"}}, nil
}

func TestFreshMacSetupSelection(t *testing.T) {
	q := make(chan func(), 2)
	status := &client.Status{State: "unconfigured"}
	host := freshMac{lookupMac{recoveryMac{testMac: testMac{&fixture{lang: "zh", status: status}}}}}
	c := client.NewMac(host, func(fn func()) { q <- fn })
	t.Cleanup(c.Close)
	m := New(c)
	c.Observe(m.Update)
	tt := ui.NewTester(m.Panel, 760, 580)
	next := func() {
		t.Helper()
		select {
		case fn := <-q:
			fn()
		case <-time.After(3 * time.Second):
			t.Fatal("missing callback")
		}
		tt.Advance(time.Second)
	}
	c.Request(client.Refresh, "")
	next()
	click(t, tt, "直连名单")
	tt.Advance(time.Second)
	if m.page.Peek() != Setup || !tt.HasText("下载 GeoIP CN") || m.setupCN.Peek() {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "从本机代理导入…")
	next()
	if !tt.HasText("选用") || tt.HasText("放行 IP…") || slices.Contains(tt.Texts(), "查询") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "选用")
	tt.Advance(time.Second)
	if m.proxy.Peek() != "1.1.1.1" || !tt.HasText("移除") {
		t.Fatal(m.proxy.Peek(), tt.Texts())
	}
	click(t, tt, "Mihomo Party")
	tt.Advance(time.Second)
	if !tt.HasText("party.example.org") || tt.HasText("node.example.org") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "FlClash")
	tt.Advance(time.Second)
	if !tt.HasText("fl.example.org") || tt.HasText("party.example.org") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Clash Verge")
	tt.Advance(time.Second)
	click(t, tt, "筛选节点")
	tt.Type("日本")
	click(t, tt, "选用")
	click(t, tt, "关闭")
	tt.Advance(time.Second)
	if m.proxy.Peek() != "1.1.1.1, node.example.org" || c.State().Locked() || c.State().Inspecting {
		t.Fatal(m.proxy.Peek(), tt.Texts())
	}
	click(t, tt, "导入 GeoIP CN")
	click(t, tt, "预览变更")
	next()
	p := c.State().Prompt
	if p == nil || p.Action != client.StartTrial || p.Install.Servers != "1.1.1.1,node.example.org" || !p.Install.GeoIPCN || !tt.Focused("取消") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	if c.State().Locked() || !m.setupCN.Peek() || m.proxy.Peek() == "" {
		t.Fatal("cancel discarded the draft")
	}
	status.State = "healthy"
	c.Request(client.Refresh, "")
	next()
	click(t, tt, "直连名单")
	next()
	click(t, tt, "下载…")
	tt.Advance(time.Second)
	if p := c.State().Prompt; p == nil || p.Action != client.UpdateGeoIP || p.GeoIP.StateSHA256 != "absent" || !tt.HasText("导入 GeoIP CN？") || len(tt.Untracked()) != 0 {
		t.Fatal(p, tt.Texts(), tt.Untracked())
	}
}

func TestInactiveMacCanAddServersFromDirectListBeforeTrial(t *testing.T) {
	q := make(chan func(), 2)
	status := &client.Status{State: "inactive", WatchService: "absent", Verify: &client.Verification{TUNDevices: []string{"utun1024"}, ExpectedNetworks: 1}}
	host := freshMac{lookupMac{recoveryMac{testMac: testMac{&fixture{lang: "zh", status: status}}}}}
	c := client.NewMac(host, func(fn func()) { q <- fn })
	t.Cleanup(c.Close)
	m := New(c)
	c.Observe(m.Update)
	tt := ui.NewTester(m.Panel, 760, 580)
	next := func() {
		t.Helper()
		select {
		case fn := <-q:
			fn()
		case <-time.After(3 * time.Second):
			t.Fatal("missing response")
		}
		tt.Advance(time.Second)
	}
	c.Request(client.Refresh, "")
	next()
	click(t, tt, "打开启用向导")
	click(t, tt, "预览变更")
	next()
	if p := c.State().Prompt; p == nil || p.Install != (client.InstallInput{}) {
		t.Fatal("empty input must reuse the saved policy", p)
	}
	click(t, tt, "取消")
	click(t, tt, "导入 GeoIP CN")
	click(t, tt, "预览变更")
	next()
	if p := c.State().Prompt; p == nil || p.Install != (client.InstallInput{GeoIPCN: true, AddToSaved: true}) {
		t.Fatal("GeoIP only", p)
	}
	click(t, tt, "取消")
	m.proxy.Set("8.8.8.8")
	click(t, tt, "重新配置")
	tt.Advance(time.Second)
	if m.proxy.Peek() != "" || m.setupCN.Peek() || !tt.HasText("沿用原名单") || !tt.HasText("下载 GeoIP CN") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "预览变更")
	if c.State().Locked() {
		t.Fatal("empty reset")
	}
	m.proxy.Set("1.1.1.1")
	click(t, tt, "导入 GeoIP CN")
	click(t, tt, "预览变更")
	next()
	if p := c.State().Prompt; p == nil || p.Install != (client.InstallInput{ResetPolicy: true, Servers: "1.1.1.1", GeoIPCN: true}) || !tt.HasText("替换原直连名单") || !tt.Focused("取消") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	click(t, tt, "沿用原名单")
	tt.Advance(time.Second)
	if m.proxy.Peek() != "" || m.setupCN.Peek() || m.setupReset.Peek() || c.State().Status.State != "inactive" {
		t.Fatal("reset mode persisted")
	}

	click(t, tt, "直连名单")
	next()
	if !tt.HasText("打开启用向导") || tt.HasText("新条目") || c.State().Can(client.Add) || c.State().Can(client.Delete) {
		t.Fatal("inactive list should direct edits through the trial", tt.Texts())
	}
	click(t, tt, "从本机代理导入…")
	next()
	click(t, tt, "筛选节点")
	tt.Type("日本")
	click(t, tt, "选用")
	click(t, tt, "关闭")
	tt.Advance(time.Second)
	if m.page.Peek() != Setup || m.proxy.Peek() != "node.example.org" || !tt.HasText("下载 GeoIP CN") || c.State().Inspecting {
		t.Fatal(m.page.Peek(), m.proxy.Peek(), tt.Texts())
	}
	click(t, tt, "预览变更")
	next()
	if p := c.State().Prompt; p == nil || !p.Install.AddToSaved || p.Install.Servers != "node.example.org" || p.Install.GeoIPCN || !tt.HasText("回滚后仍会保留") || !tt.Focused("取消") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	m.proxy.Set("198.18.0.1")
	click(t, tt, "预览变更")
	if c.State().Locked() {
		t.Fatal("invalid input silently fell back to the saved list")
	}
}
