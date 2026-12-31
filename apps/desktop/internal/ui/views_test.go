package ui

import (
	"context"
	"fmt"
	"image/png"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/winhost"
	"clatch-gateway/internal/desktopupdate"
	"clatch-gateway/internal/winguard"
	"github.com/egoist/mygo/ui"
)

// Unexpected operations fail the test instead of reaching the real machine.
type fixture struct {
	lang     string
	admin    bool
	networks []string
	status   *client.Status
}

func (f *fixture) Preferences() client.Preferences {
	return client.Preferences{Language: f.lang, Minutes: 15}
}
func (f *fixture) SetMinutes(int) error          { return nil }
func (f *fixture) SetLanguage(lang string) error { f.lang = lang; return nil }
func (f *fixture) Status(context.Context) (client.Status, error) {
	if f.status != nil {
		return *f.status, nil
	}
	return client.Status{State: "healthy", WatchService: "absent", Verify: &client.Verification{PFEnabled: true, TUNDevices: []string{"utun2", "utun1024"}, ExpectedNetworks: 128}}, nil
}
func (f *fixture) List(context.Context) (client.Whitelist, error) {
	return client.Whitelist{Networks: f.networks, GeoIPCodes: []string{"CN"}, GeoIPStateSHA256: strings.Repeat("a", 64)}, nil
}
func (f *fixture) LoadEntries() (client.WindowsDraft, string, error) {
	return client.WindowsDraft{Text: "192.0.2.42\n198.51.100.0/24"}, `%LOCALAPPDATA%\Clatch\windows.json`, nil
}
func (f *fixture) IsElevated() bool { return f.admin }
func (f *fixture) PreviewEntries(draft client.WindowsDraft) (winguard.Report, error) {
	return winhost.PreviewEntries(draft)
}
func (f *fixture) VerifyEntries(ctx context.Context, draft client.WindowsDraft) (winguard.Report, error) {
	r, err := winhost.PreviewEntries(draft)
	r.Active = err == nil
	r.Action = "verify"
	return r, err
}

type testWindows struct{ *fixture }

func (testWindows) DownloadGeoIPCN(context.Context, []string) ([]string, error) {
	panic("unexpected DownloadGeoIPCN")
}
func (testWindows) ConfigPath() (string, error)           { panic("unexpected ConfigPath") }
func (testWindows) SaveEntries(client.WindowsDraft) error { panic("unexpected SaveEntries") }
func (testWindows) ApplyEntries(context.Context, client.WindowsDraft) (winguard.Report, error) {
	panic("unexpected ApplyEntries")
}
func (testWindows) RemoveGuard(context.Context) (winguard.Report, error) {
	panic("unexpected RemoveGuard")
}
func (testWindows) RestartElevated() error { panic("unexpected RestartElevated") }
func (testWindows) TimedPause(context.Context, client.WindowsDraft, time.Duration, func(time.Time), func(error)) error {
	panic("unexpected TimedPause")
}

type testMac struct{ *fixture }

func (testMac) Add(context.Context, string) (client.Whitelist, error)    { panic("unexpected Add") }
func (testMac) Remove(context.Context, string) (client.Whitelist, error) { panic("unexpected Remove") }
func (testMac) UpdateGeoIP(context.Context, client.GeoIPSelection, func()) (client.GeoIPResult, error) {
	panic("unexpected UpdateGeoIP")
}
func (testMac) Pause(context.Context, time.Duration) (client.Status, error) {
	panic("unexpected Pause")
}
func (testMac) Resume(context.Context) (client.Status, error) { panic("unexpected Resume") }
func (testMac) SetWatchService(context.Context, bool) (client.Status, error) {
	panic("unexpected SetWatchService")
}

type testLinux struct{ testMac }

func (h testLinux) AuthorizedStatus(ctx context.Context) (client.Status, error) { return h.Status(ctx) }
func (f *fixture) Check(context.Context) (client.Health, error) {
	return client.Health{DNS: "ok", Direct: "ok", Proxy: "ok"}, nil
}
func (f *fixture) Explain(_ context.Context, ip netip.Addr) (client.Explanation, error) {
	return client.Explanation{Address: ip.String(), Decision: "deny_egress", Live: true}, nil
}
func (f *fixture) ExplainDraft(ctx context.Context, _ client.WindowsDraft, ip netip.Addr) (client.Explanation, error) {
	return f.Explain(ctx, ip)
}
func (f *fixture) Setup(_ context.Context, step client.Action, _ client.InstallInput) (client.InstallResult, error) {
	if step != client.PlanInstall {
		panic("unexpected privileged install")
	}
	return client.InstallResult{Summary: "PF · 192.0.2.42/32"}, nil
}
func setup(t *testing.T, view, lang string, n int) (*Model, *ui.Tester) {
	t.Helper()
	f := &fixture{lang: lang, admin: true}
	f.networks = []string{"192.0.2.42/32", "198.51.100.0/24", "203.0.113.7/32"}
	for i := 3; i < n; i++ {
		f.networks = append(f.networks, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	queue := make(chan func(), 2)
	post := func(fn func()) { queue <- fn }
	var c *client.Controller
	if strings.HasPrefix(view, "windows") {
		c = client.NewWindows(testWindows{f}, post)
	} else if view == "linux" {
		c = client.NewLinux(testLinux{testMac{f}}, post)
	} else {
		c = client.NewMac(lookupMac{recoveryMac{testMac: testMac{f}}}, post)
	}
	t.Cleanup(c.Close)
	m := New(c)

	c.Observe(m.Update)
	op := client.Refresh
	if view == "whitelist" {
		op = client.List
	}
	c.Request(op, "")
	select {
	case fn := <-queue:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("fixture timed out")
	}
	// Keep exported previews deterministic, independent of the runner's timezone.
	state := c.State()
	state.AppUpdate.Current = "v0.14.0"
	state.Updated = time.Date(2026, 1, 1, 9, 41, 0, 0, time.Local)
	state.Health = client.Health{DNS: "ok", Direct: "ok", Proxy: "ok"}
	state.CheckedAt = state.Updated
	switch view {
	case "windows", "macos":
		m.Blocks = blockFixture(m)
	case "menu":
		m.page.Set(Settings)
	case "windows-list", "whitelist":
		m.page.Set(Addresses)
	case "linux":
		n := uint64(276)
		state.Status = client.Status{State: "healthy", Interface: "eth0", Backend: "sing-box", Denied: &n}
	case "recovery":
		m.address.Set("node.example.org")
		state.Status.WatchService = "loaded"
		state.Recovery = &client.RecoveryReport{
			Checked: state.Updated, Host: "node.example.org",
			Network: true, TrustedTUN: true, ReaderOK: true, RulesOK: true,
			Nodes:   []string{"node.example.org", "203.0.113.8"},
			Results: []client.NodeCheck{{IP: "203.0.113.8", Decision: "allow_direct"}},
		}
	case "settings", "update", "downloading":
		m.page.Set(Settings)
		state.Components = client.Components{Target: state.AppUpdate.Current, CLI: client.Component{Version: state.AppUpdate.Current}, Reader: client.Component{Version: state.AppUpdate.Current}}
		state.Status.WatchService = "loaded"
		if view != "settings" {
			state.AppUpdate.Release = desktopupdate.Release{Tag: "v0.14.1", Package: desktopupdate.Asset{
				Name: "clatch-desktop-darwin-arm64-adhoc.zip", Size: 12565747,
			}}
		}
		if view == "downloading" {
			state.Busy, state.AppUpdate.Percent = client.DownloadUpdate, 64
		}
	case "setup":
		m.page.Set(Setup)
		state.Status = client.Status{State: "unconfigured"}
		m.proxy.Set("192.0.2.42")
	case "first-run", "missing-reader", "detached":
		state.Health, state.CheckedAt = client.Health{}, time.Time{}
		switch view {
		case "first-run":
			state.Status = client.Status{State: "unconfigured"}
		case "missing-reader":
			state.Status, state.Problem = client.Status{}, client.ErrReaderUnavailable
			state.ComponentsMissing = true
		case "detached":
			state.Status = detachedStatus()
		}
	case "paused":
		state.Status = client.Status{State: "paused", CanResume: true}
		state.Health = client.Health{}
	case "blocks":
		v := blockFixture(m)
		return m, ui.NewTester(v.View, 800, 586)
	default:
		t.Fatal("unknown fixture")
	}
	m.Update(state)
	tt := ui.NewTester(m.Panel, 960, 710)
	bar := ui.TitleBar{Height: 60, Left: 72}
	if state.Windows() {
		bar.Left, bar.Right = 0, 138
	}
	if state.Linux {
		bar.Left, bar.Right = 0, 121
	}
	tt.SetTitleBar(bar)
	return m, tt
}

func TestProtectionSummaryAndConnectionHints(t *testing.T) {
	for _, view := range []string{"macos", "windows", "linux"} {
		t.Run(view, func(t *testing.T) {
			m, tt := setup(t, view, "zh", 3)
			tt.Resize(960, 960)
			tt.Frame()
			for _, removed := range []string{"www.baidu.com", "ip.fm", "直连网段", "管理直连名单", "最近拦截", "公网 IPv6 出站"} {
				if tt.HasText(removed) {
					t.Fatalf("unexpected %q on protection page: %q", removed, tt.Texts())
				}
			}
			if !tt.HasText("检查于") || !tt.HasText("直连名单") || !tt.HasText("系统规则") || view != "linux" && !tt.HasText("拦截日志…") {
				t.Fatal(tt.Texts())
			}
			if tt.HasText("放行的代理隧道") != (view == "macos") {
				t.Fatal("unexpected tunnel visibility", tt.Texts())
			}
			checked, ok := tt.Find("这个地址能直连吗？")
			if !ok {
				t.Fatal(tt.Texts())
			}
			st := *m.state.Peek()
			st.Health, st.CheckedAt = client.Health{}, time.Time{}
			m.Update(st)
			tt.Frame()
			idle, ok := tt.Find("这个地址能直连吗？")
			if !ok || idle.Y >= checked.Y || tt.HasText("检查于") || !tt.HasText("未检查") {
				t.Fatal("idle page should collapse the hint row", idle, checked, tt.Texts())
			}
			st.Health.DNS, st.CheckedAt = "failed", st.Updated
			m.Update(st)
			tt.Frame()
			if !tt.HasText("域名解析失败") || !tt.HasText("检查于") {
				t.Fatal(tt.Texts())
			}
			if view == "macos" {
				st.Health = client.Health{DNS: "partial", Direct: "failed", Proxy: "ok"}
				m.Update(st)
				tt.Frame()
				if !tt.HasText("部分可用") || !tt.HasText("直连测试域名解析失败") || !tt.HasText("失败") {
					t.Fatal(tt.Texts())
				}
				st.Status.State = "pending"
				m.Update(st)
				m.page.Set(Setup)
				tt.Frame()
				if !tt.HasText("直连测试域名解析失败") || !tt.HasText("立即回滚…") {
					t.Fatal(tt.Texts())
				}
			}
		})
	}
}

func TestWindowsScopeReflectsExcludedAdapter(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		m, tt := setup(t, "windows", lang, 3)
		l := i18n.Locale(lang == "zh")
		tt.Frame()
		if !tt.HasText(l.Text("All adapters on this PC", "本机所有网卡")) {
			t.Fatal(tt.Texts())
		}
		st := m.Control.State()
		st.WindowsInterface = &winguard.InterfaceIdentity{Index: 37, LUID: 123456789}
		m.Update(st)
		want := l.Text("All except adapter 37", "除网卡 37 外的所有网卡")
		tt.Frame()
		if !tt.HasText(want) {
			t.Fatal(tt.Texts())
		}
		st.Prompt = &client.Confirmation{Action: client.Apply}
		if body := l.Confirm(st).Body; !strings.Contains(body, want) {
			t.Fatal(body)
		}
	}
}

func click(t *testing.T, tt *ui.Tester, name string) {
	t.Helper()
	tt.Frame()
	if err := tt.Click(name); err != nil {
		bounds, _ := tt.Find(name)
		t.Fatalf("click %q at %v: %v, visible %q", name, bounds, err, tt.Texts())
	}
}

func TestRenderPreviews(t *testing.T) {
	for _, view := range []string{"windows", "windows-list", "menu", "whitelist", "blocks", "macos", "linux", "recovery", "settings", "update", "downloading", "setup", "paused", "first-run", "missing-reader", "detached"} {
		for _, lang := range []string{"en", "zh"} {
			t.Run(view+"-"+lang, func(t *testing.T) {
				_, tt := setup(t, view, lang, 3)
				if view == "settings" || view == "menu" || view == "update" || view == "downloading" {
					tt.Resize(960, 940)
				}
				tt.SetScale(2)
				tt.Advance(time.Second)
				if view == "update" && !tt.HasText("v0.14.1") || view == "downloading" && !tt.HasText("64%") {
					t.Fatalf("missing desktop update state: %q", tt.Texts())
				}
				if len(tt.Texts()) < 5 || len(tt.Untracked()) != 0 {
					t.Fatalf("invalid view %q, stale reads: %v", tt.Texts(), tt.Untracked())
				}
				if dir := os.Getenv("CLATCH_PREVIEW_DIR"); dir != "" {
					if err := os.MkdirAll(dir, 0755); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(dir, view+"-"+lang+".png")
					f, err := os.Create(path)
					if err != nil {
						t.Fatal(err)
					}
					if err := png.Encode(f, tt.Image()); err != nil {
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestWindowsWhitelistChanges(t *testing.T) {
	m, tt := setup(t, "windows-list", "zh", 3)
	tt.SetDark(true)
	tt.Resize(760, 580)
	tt.SetScale(1.5)
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Advance(time.Second)
	if !tt.Focused("搜索") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "新条目")
	tt.Type("203.0.113.7")
	click(t, tt, "添加")
	if !strings.Contains(m.Control.State().Draft, "203.0.113.7/32") || !tt.HasText("应用更改…") || !tt.HasText("尚未生效") {
		t.Fatalf("bad draft: %q", tt.Texts())
	}
	click(t, tt, "203.0.113.7/32")
	click(t, tt, "移除所选条目…")
	if m.Control.State().Prompt == nil {
		t.Fatal("missing removal prompt")
	}
	tt.Key(0, ui.KeyEscape)
	if m.Control.State().Prompt != nil || !strings.Contains(m.Control.State().Draft, "203.0.113.7/32") {
		t.Fatal("escape changed draft")
	}
	click(t, tt, "移除所选条目…")
	click(t, tt, "删除条目")
	if strings.Contains(m.Control.State().Draft, "203.0.113.7/32") {
		t.Fatal("confirmed draft edit ignored")
	}
}

func TestSafeConfirmation(t *testing.T) {
	for _, step := range []struct{ view, button string }{
		{"windows", "Reapply rules…"}, {"windows", "Remove protection…"}, {"windows", "Pause protection"}, {"windows-list", "Update…"},
		{"macos", "Pause protection"}, {"menu", "Enable…"}, {"whitelist", "Update…"},
	} {
		t.Run(step.view+step.button, func(t *testing.T) {
			m, tt := setup(t, step.view, "en", 3)
			if step.view == "windows" && step.button != "Pause protection" {
				click(t, tt, "Settings")
			}
			click(t, tt, step.button)
			tt.Advance(time.Second)
			if m.Control.State().Prompt == nil || !tt.Focused("Cancel") {
				t.Fatalf("confirmation missing or wrong focus: %q", tt.Texts())
			}
			tt.Key(0, ui.KeyEnter)
			if m.Control.State().Locked() {
				t.Fatal("Enter did not cancel")
			}
		})
	}
}

func TestWhitelistGeoIPSummary(t *testing.T) {
	m, tt := setup(t, "whitelist", "zh", 3)
	tt.Resize(760, 580)
	click(t, tt, "更新…")
	tt.Advance(time.Second)
	if !tt.HasText("更新 GeoIP CN？") || !tt.HasText("管理员授权") || !tt.HasText("V2Fly") || !tt.Focused("取消") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "取消")
	s := m.Control.State()
	s.Networks = []string{"203.0.113.7/32"}
	m.Update(s)
	tt.Advance(time.Second)
	if !tt.HasText("GeoIP CN") || !tt.HasText("自定义 · 1 / 1 条") || tt.HasText("192.0.2.42/32") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "搜索")
	tt.Type("missing")
	if !tt.HasText("GeoIP CN") || !tt.HasText("自定义 · 0 / 1 条") || tt.HasText("203.0.113.7/32") {
		t.Fatal(tt.Texts())
	}
	s.GeoIPResult = &client.GeoIPResult{}
	m.Update(s)
	if !tt.HasText("GeoIP CN 已是最新。") {
		t.Fatal(tt.Texts())
	}
	s.GeoIPResult = &client.GeoIPResult{Applied: true, Added: 12, Removed: 3}
	m.Update(s)
	if !tt.HasText("新增 12 个网段，移除 3 个") {
		t.Fatal(tt.Texts())
	}
	s.GeoIPCodes = []string{"CN", "JP"}
	m.Update(s)
	if tt.HasText("更新…") || !tt.HasText("只读") {
		t.Fatal(tt.Texts())
	}
	s.GeoIPCodes = []string{"CN"}
	s.GeoIP.StateSHA256 = ""
	m.Update(s)
	if tt.HasText("更新…") || !tt.HasText("只读") {
		t.Fatal(tt.Texts())
	}
	s.GeoIPCodes = nil
	m.Update(s)
	if tt.HasText("更新…") || tt.HasText("只读") {
		t.Fatal(tt.Texts())
	}
}

func TestWhitelistFilter(t *testing.T) {
	m, tt := setup(t, "whitelist", "en", 18000)
	tt.Resize(760, 580)
	tt.SetDark(true)
	click(t, tt, "Search")
	tt.Type("203.0.113.")
	if !tt.HasText("1 / 18000") || tt.HasText("192.0.2.42/32") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "203.0.113.7/32")
	click(t, tt, "Remove selected…")
	if p := m.Control.State().Prompt; p == nil || p.CIDR != "203.0.113.7/32" {
		t.Fatalf("bad prompt %#v %q", p, tt.Texts())
	}
	click(t, tt, "Cancel")
	if m.Control.State().Prompt != nil {
		t.Fatal("cancel failed")
	}
}

func TestSwitchLanguageKeepsEditingState(t *testing.T) {
	m, tt := setup(t, "windows-list", "en", 3)
	click(t, tt, "New entry")
	tt.Type("203.0.113.9")
	click(t, tt, "Add")
	click(t, tt, "Search")
	tt.Type("203.0.")
	click(t, tt, "203.0.113.9/32")
	before := m.Control.State().Draft
	click(t, tt, "Settings")
	click(t, tt, "Language")
	click(t, tt, "简体中文")
	tt.Advance(time.Second)
	click(t, tt, "直连名单")
	if !tt.HasText("直连名单") || !m.Control.State().IsChinese() || m.Control.State().Draft != before {
		t.Fatal(tt.Texts())
	}
	if !tt.HasText("1 / 3") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "移除所选条目…")
	if p := m.Control.State().Prompt; p == nil || p.CIDR != "203.0.113.9/32" {
		t.Fatalf("lost query on language change: %#v", p)
	}
}

func TestUnsavedDraftExit(t *testing.T) {
	m, tt := setup(t, "windows", "en", 3)
	m.Control.Edit("192.0.2.12")
	click(t, tt, "Apply changes…")
	tt.Advance(time.Second)
	if !tt.Focused("Cancel") || !tt.HasText("Apply whitelist and enable protection?") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	m.Control.Request(client.ConfirmQuit, "")
	tt.Advance(time.Second)
	if !tt.Focused("Cancel") || !tt.HasText("Unsaved whitelist changes will be lost.") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	if s := m.Control.State(); s.Exit || s.Locked() || s.Draft != "192.0.2.12" {
		t.Fatal("cancel lost the draft")
	}
	m.Control.Request(client.ConfirmQuit, "")
	tt.Advance(time.Second)
	click(t, tt, "Quit Clatch")
	if !m.Control.State().Exit {
		t.Fatal("explicit quit ignored")
	}
}

func TestMacWatchAndRetry(t *testing.T) {
	m, tt := setup(t, "menu", "zh", 3)
	if tt.HasText("刷新") || tt.HasText("重试") || !tt.HasText("后台守护") || !tt.HasText("未注册") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "启用…")
	tt.Advance(time.Second)
	if !tt.Focused("取消") || !tt.HasText("启用后台守护？") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "取消")
	s := m.Control.State()
	s.Status.WatchService = "loaded"
	m.Update(s)
	if !tt.HasText("已加载") || !tt.HasText("停用…") || tt.HasText("启用…") {
		t.Fatal(tt.Texts())
	}
	s.Status.WatchService = "external"
	m.Update(s)
	if !tt.HasText("由外部管理") || tt.HasText("停用…") || tt.HasText("启用…") {
		t.Fatal(tt.Texts())
	}
	s.Status = client.Status{}
	s.Problem = client.ErrReaderUnavailable
	m.Update(s)
	click(t, tt, "防护")
	if !tt.HasText("重试") || tt.HasText("防护已生效") || tt.HasText("启用…") {
		t.Fatal(tt.Texts())
	}
	for _, view := range []string{"whitelist", "windows-list"} {
		_, other := setup(t, view, "zh", 3)
		if !other.HasText("刷新") || other.HasText("后台守护") {
			t.Fatalf("%s: %q", view, other.Texts())
		}
	}
}

func TestWindowsPanelAndEditorShareConfirmations(t *testing.T) {
	for _, admin := range []bool{true, false} {
		t.Run(fmt.Sprintf("admin-%t", admin), func(t *testing.T) {
			c := client.NewWindows(testWindows{&fixture{lang: "en", admin: admin}}, func(func()) { panic("unexpected operation") })
			t.Cleanup(c.Close)
			m := New(c)

			logs := 0
			m.OpenLog = func() { logs++ }
			c.Observe(m.Update)
			panel := ui.NewTester(m.Panel, 960, 710)
			click(t, panel, "Block log…")
			if logs != 1 || !panel.HasText("Windows (WFP)") || panel.HasText("Watch service") {
				t.Fatal(logs, panel.Texts())
			}
			click(t, panel, "Direct list")
			panel.Key(ui.Cmd, ui.KeyF)
			panel.Advance(time.Second)
			if !panel.Focused("Search") || !panel.HasText("GeoIP CN") || !panel.HasText("Update…") || panel.HasText("immediately after authorization") {
				t.Fatal(panel.Texts())
			}
			click(t, panel, "192.0.2.42")
			click(t, panel, "Remove selected…")
			m.Navigate(Overview)
			if m.page.Peek() != Addresses || c.State().Prompt == nil || !panel.HasText("Remove this entry?") {
				t.Fatal(panel.Texts())
			}
			click(t, panel, "Delete entry")
			if !panel.HasText("Apply changes…") || panel.HasText("192.0.2.42") {
				t.Fatal(panel.Texts())
			}
			for _, page := range []Page{Addresses, Overview, Settings} {
				m.Navigate(page)
				click(t, panel, "Apply changes…")
				panel.Advance(time.Second)
				if c.State().Prompt == nil || !panel.Focused("Cancel") || !panel.HasText("127.0.0.0/8") || !panel.HasText("198.51.100.0/24") {
					t.Fatal(panel.Texts())
				}
				if !admin && (!panel.HasText("Reopen as administrator?") || !c.State().Prompt.Save) {
					t.Fatal(panel.Texts())
				}
				panel.Key(0, ui.KeyEnter)
				if c.State().Locked() {
					t.Fatal(c.State())
				}
			}
		})
	}
}

func TestWindowsBulkListAndApply(t *testing.T) {
	m, tt := setup(t, "windows-list", "en", 3)
	tt.Key(ui.Cmd, ui.KeyE)
	click(t, tt, "Direct addresses")
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("192.0.2.21")
	if m.Control.State().Draft != "192.0.2.21" {
		t.Fatal(m.Control.State().Draft)
	}
	click(t, tt, "Back to list")
	if !tt.HasText("1 / 1") {
		t.Fatal(tt.Texts())
	}
	tt.Key(ui.Cmd, ui.KeyF)
	tt.Advance(time.Second)
	if !tt.Focused("Search") {
		t.Fatal("missing search focus after bulk edit", tt.Texts())
	}
	click(t, tt, "192.0.2.21")
	click(t, tt, "Remove selected…")
	click(t, tt, "Delete entry")
	if m.Control.State().Draft != "" || !tt.HasText("empty list") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Apply changes…")
	if !tt.HasText("Loopback only") || !tt.HasText("127.0.0.0/8") || m.Control.State().Prompt == nil {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Cancel")
	m.Control.Edit("192.0.2.21\n192.0.2.21\nbad draft")
	if !tt.HasText("3 / 3") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Apply changes…")
	if m.Control.State().Prompt != nil || !tt.HasText("bad draft") || m.Control.State().Plan != nil {
		t.Fatal(tt.Texts())
	}
}

func TestWindowsStatusAndRetry(t *testing.T) {
	m, panel := setup(t, "windows", "zh", 3)
	if !panel.HasText("防护已生效") || !panel.HasText("Windows (WFP)") || panel.HasText("刷新") || panel.HasText("重试") {
		t.Fatal(panel.Texts())
	}
	st := m.Control.State()
	st.Busy = client.Refresh
	m.Update(st)
	if !panel.HasText("正在核验") || panel.HasText("防护已生效") || panel.HasText("重试") {
		t.Fatal(panel.Texts())
	}
	st.Status = client.Status{}
	st.Busy, st.Problem = client.Idle, client.ErrVerifyPermission
	m.Update(st)
	if !panel.HasText("授权核验") || panel.HasText("刷新") || panel.HasText("预览") {
		t.Fatal(panel.Texts())
	}
	m.Control.Edit("198.51.100.1")
	if panel.HasText("防护已生效") || !panel.HasText("更改尚未应用") || !panel.HasText("应用更改…") || panel.HasText("重试") {
		t.Fatal(panel.Texts())
	}
}

func TestWhitelistSharedLayout(t *testing.T) {
	for _, view := range []string{"windows-list", "whitelist"} {
		m, tt := setup(t, view, "zh", 3)
		for _, label := range []string{"直连名单", "GeoIP CN", "更新…", "搜索", "刷新", "移除所选条目…", "添加"} {
			if !tt.HasText(label) {
				t.Fatalf("%s missing %s: %q", view, label, tt.Texts())
			}
		}
		if tt.HasText("批量编辑") != m.Control.State().Windows() {
			t.Fatal(tt.Texts())
		}
		for _, label := range []string{"列表", "预览规则", "配置文件", "重新应用规则", "启用保护…", "应用更改…"} {
			if tt.HasText(label) {
				t.Fatalf("%s includes %s: %q", view, label, tt.Texts())
			}
		}
		click(t, tt, "刷新")
		if m.Control.State().Busy != client.List {
			t.Fatal("expected a whitelist read")
		}
	}
}

type cnWindows struct{ testWindows }

func (cnWindows) DownloadGeoIPCN(context.Context, []string) ([]string, error) {
	cn := make([]string, 8100)
	for i := range cn {
		cn[i] = fmt.Sprintf("110.%d.%d.0/24", i/128, i%128*2)
	}
	return cn, nil
}

func TestWindowsGeoIPButtons(t *testing.T) {
	queue := make(chan func(), 1)
	c := client.NewWindows(cnWindows{testWindows{&fixture{lang: "zh", admin: true}}}, func(fn func()) { queue <- fn })
	t.Cleanup(c.Close)
	m := New(c)
	c.Observe(m.Update)
	m.page.Set(Addresses)
	tt := ui.NewTester(m.Panel, 760, 580)
	if !tt.HasText("GeoIP CN") || !tt.HasText("未导入") || tt.HasText("移除…") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "更新…")
	tt.Advance(time.Second)
	if !tt.Focused("取消") || !tt.HasText("V2Fly") || !tt.HasText("SHA-256") || !tt.HasText("应用更改") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "确认更新")
	select {
	case fn := <-queue:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("download timed out")
	}
	tt.Advance(time.Second)
	if !tt.HasText("8100 个网段") || !tt.HasText("自定义 · 2 / 2 条") || tt.HasText("110.0.0.0/24") || !tt.HasText("尚未生效") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "应用更改…")
	tt.Advance(time.Second)
	if !tt.Focused("取消") || !tt.HasText("GeoIP CN 的 8100 个网段") || !tt.HasText("110.0.0.0/24") || len(tt.Texts()) > 100 {
		t.Fatalf("large plan is not reviewable (%d visible rows)", len(tt.Texts()))
	}
	click(t, tt, "取消")
	click(t, tt, "移除…")
	if m.Control.State().Prompt == nil || !tt.HasText("移除 GeoIP CN？") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "移除分组")
	if c.State().Edited() || !tt.HasText("未导入") || !tt.HasText("198.51.100.0/24") {
		t.Fatal(tt.Texts())
	}
}

func TestPauseDurationDialog(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	click(t, tt, "暂停防护")
	tt.Advance(time.Second)
	if !tt.HasText("暂停防护？") || !tt.HasText("15 分钟") || !tt.HasText("1 小时") || !tt.Focused("取消") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "30 分钟")
	tt.Frame()
	if p := m.Control.State().Prompt; p == nil || p.Minutes != 30 || !tt.HasText("允许直接连接 30 分钟？") {
		t.Fatal(p, tt.Texts())
	}
	click(t, tt, "取消")
	if m.Control.State().Prompt != nil {
		t.Fatal("pause cancel failed")
	}
}

func TestExpiredTrialOffersRollbackAfterVerification(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	st := *m.state.Peek()
	st.Installer = true
	st.Status.State = "pending"
	deadline := time.Now().Add(-time.Minute).Truncate(time.Second)
	st.Status.ExpiresAt = deadline.UTC().Format(time.RFC3339)
	st.Updated = deadline.Add(-time.Second)
	if st.TrialOverdue() {
		t.Fatal("expired without a fresh status")
	}
	st.Updated = deadline.Add(5 * time.Second)
	m.Update(st)
	tt.Frame()
	if !tt.HasText("试用已到期") || !tt.HasText("立即回滚…") || st.Can(client.KeepTrial) || !st.Can(client.RollbackTrial) {
		t.Fatal(tt.Texts())
	}
	m.page.Set(Setup)
	tt.Frame()
	if !tt.HasText("自动回滚尚未完成") || tt.HasText("保留防护…") {
		t.Fatal(tt.Texts())
	}
	st.Status.ExternalTrial = true
	if st.TrialOverdue() {
		t.Fatal("offered rollback for external trial")
	}
}
