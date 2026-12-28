package ui

import (
	"errors"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo/ui"
)

func TestCaptionControlsAndNavigationAtMinimumSize(t *testing.T) {
	for _, view := range []string{"macos", "windows", "linux"} {
		for _, lang := range []string{"en", "zh"} {
			t.Run(view+"-"+lang, func(t *testing.T) {
				m, tt := setup(t, view, lang, 3)
				tt.Resize(760, 580)
				tt.SetScale(1.5)
				tt.SetDark(true)
				for _, bar := range []ui.TitleBar{{Height: 60, Left: 78, Bottom: 37}, {Height: 60, Right: 138, Bottom: 60}, {Height: 62, Left: 115, Bottom: 62}, {}} {
					tt.SetTitleBar(bar)
					tt.Frame()
					brand, ok := tt.Find("Clatch")
					if !ok || brand.X < bar.Left || !tt.DragRegionAt(brand.Center()) {
						t.Fatal("missing drag region", brand, bar)
					}
					label := "Settings"
					if lang == "zh" {
						label = "设置"
					}
					gear, ok := tt.Find(label)
					if !ok || gear.X+gear.W > 760-bar.Right || tt.DragRegionAt(gear.Center()) {
						t.Fatal("settings overlaps controls or drag region", gear, bar)
					}
				}
				for _, choice := range []struct {
					key  ui.Key
					page Page
				}{{ui.Key2, Addresses}, {ui.KeyComma, Settings}, {ui.Key1, Overview}} {
					tt.Key(ui.Cmd, choice.key)
					tt.Frame()
					if m.page.Peek() != choice.page {
						t.Fatal(m.page.Peek())
					}
				}
				if len(tt.Untracked()) > 0 {
					t.Fatal(tt.Untracked())
				}
			})
		}
	}
}

func TestLinuxNavigationDoesNotTriggerAuthorization(t *testing.T) {
	m, tt := setup(t, "linux", "zh", 3)
	if tt.HasText("拦截日志…") || !tt.HasText("网关接口") || m.Control.State().Locked() {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "直连名单")
	if m.Control.State().Locked() || !tt.HasText("点击刷新") || tt.HasText("批量编辑") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "防护")
	click(t, tt, "核验规则")
	if m.Control.State().Busy != client.AuthorizeStatus {
		t.Fatal(m.Control.State())
	}
}

func TestAppearanceChangesOnlyFromUserAction(t *testing.T) {
	m, tt := setup(t, "macos", "en", 3)
	calls := 0
	m.SaveOptions = func(next Options) error {
		calls++
		if next.Notify {
			return errors.New("cannot save")
		}
		return nil
	}
	click(t, tt, "Settings")
	if calls != 0 {
		t.Fatal("changed preferences on render")
	}
	if tt.HasText("Open setup") || tt.HasText("Exit IP score") || tt.HasText("Pause protection") {
		t.Fatal("removed controls still rendered in Settings:", tt.Texts())
	}
	click(t, tt, "Dark")
	if calls != 1 || m.Options.Peek().Theme != "dark" {
		t.Fatal(calls, m.Options.Peek())
	}
	click(t, tt, "Notify me when protection needs attention")
	tt.Frame()
	if calls != 2 || m.Options.Peek().Notify || !tt.HasText("cannot save") {
		t.Fatal(calls, m.Options.Peek(), tt.Texts())
	}
	click(t, tt, "Start Clatch at login")
	if calls != 3 || !m.Options.Peek().Login || tt.HasText("cannot save") {
		t.Fatal(calls, m.Options.Peek())
	}
}

func TestIconSwitchesAreIndependent(t *testing.T) {
	for _, tc := range []struct{ view, lang, dock, tray string }{
		{"macos", "zh", "隐藏 Dock 图标", "在菜单栏显示图标"},
		{"windows", "zh", "隐藏任务栏图标", "在系统托盘显示图标"},
		{"linux", "zh", "隐藏 Dock 图标（仅限 X11）", "在顶栏显示图标"},
		{"macos", "en", "Hide Dock icon", "Show icon in menu bar"},
		{"windows", "en", "Hide taskbar icon", "Show icon in system tray"},
		{"linux", "en", "Hide Dock icon (X11 only)", "Show icon in top bar"},
	} {
		t.Run(tc.view+"-"+tc.lang, func(t *testing.T) {
			m, tt := setup(t, tc.view, tc.lang, 3)
			tt.Resize(760, 580)
			tt.Key(ui.Cmd, ui.KeyComma)
			want := Options{Theme: "system", ShowTrayIcon: true}
			check := func() {
				t.Helper()
				tt.Frame()
				if got := m.Options.Peek(); got != want {
					t.Fatalf("got %+v, want %+v", got, want)
				}
				if (tt.HasText("关闭主窗口") || tt.HasText("Closing the main window")) == want.ShowTrayIcon {
					t.Fatal(tt.Texts())
				}
			}
			check()
			click(t, tt, tc.dock)
			want.HideDockIcon = true
			check()
			click(t, tt, tc.tray)
			want.ShowTrayIcon = false
			check()
			m.SaveOptions = func(Options) error { return errors.New("tray unavailable") }
			click(t, tt, tc.tray)
			check()
			if !tt.HasText("tray unavailable") {
				t.Fatal(tt.Texts())
			}
			m.SaveOptions = nil
			click(t, tt, tc.dock)
			want.HideDockIcon = false
			check()
			click(t, tt, tc.tray)
			want.ShowTrayIcon = true
			check()
		})
	}
}

func TestLookupPrefillNeverEditsPolicy(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	m.address.Set("203.0.113.8")
	st := m.Control.State()
	st.Explanation = &client.Explanation{Address: "203.0.113.8", Decision: "deny_egress", Live: true}
	m.Update(st)
	tt.Resize(960, 900)
	click(t, tt, "前往直连名单")
	if m.page.Peek() != Addresses || m.entry.Peek() != "203.0.113.8" || m.Control.State().Busy != client.List {
		t.Fatal(m.Control.State())
	}
}

func TestMacStartupGuidance(t *testing.T) {
	m, tt := setup(t, "missing-reader", "zh", 3)
	tt.Resize(760, 580)
	tt.Frame()
	if !tt.HasText("安装 CLI 和 Clatch Sentinel…") || !tt.HasText("Clatch Sentinel（哨兵）") || tt.HasText("install-reader.sh") || tt.HasText("出口 IP 评分") || tt.HasText("打开启用向导") {
		t.Fatal(tt.Texts())
	}
	m.Navigate(Setup)
	tt.Frame()
	if tt.HasText("预览变更") || !tt.HasText("安装 CLI 和 Clatch Sentinel…") {
		t.Fatal(tt.Texts())
	}
	m.Navigate(Overview)
	st := m.Control.State()
	st.Status = client.Status{State: "inactive", Issues: []string{"pfctl: Table does not exist."}}
	m.Update(st)
	tt.Frame()
	if !tt.HasText("已有配置") || tt.HasText("pfctl") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "打开启用向导")
	if tt.HasText("代理服务器 IPv4") || !tt.HasText("预览变更") || tt.HasText("pfctl") {
		t.Fatal(tt.Texts())
	}
	st.Status = client.Status{State: "pending", Verify: &client.Verification{PFEnabled: true, TUNDevices: []string{}},
		Warnings: []string{"No active proxy utun detected"}, ExpiresAt: "2099-01-02T03:04:05Z"}
	m.Update(st)
	tt.Frame()
	if !tt.HasText("未检测到 TUN 代理") || !tt.HasText("预计结束时间") || tt.HasText("No active proxy") {
		t.Fatal(tt.Texts())
	}
	m.Navigate(Overview)
	tt.Resize(960, 1000)
	tt.Frame()
	if !tt.HasText("No active proxy") || len(tt.Untracked()) != 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
}

func TestSetupPreviewAndSafeCancellation(t *testing.T) {
	queue := make(chan func(), 1)
	c := client.NewMac(testMac{&fixture{lang: "zh", status: &client.Status{State: "unconfigured"}}}, func(fn func()) { queue <- fn })
	defer c.Close()
	m := New(c)
	c.Observe(m.Update)
	tt := ui.NewTester(m.Panel, 760, 580)
	c.Request(client.Refresh, "")
	select {
	case fn := <-queue:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("missing initial status")
	}
	click(t, tt, "打开启用向导")
	for _, ip := range []string{"", "127.0.0.1", "198.18.0.1", "192.0.2.2:8888", "::1", "192.0.2.2/24"} {
		m.proxy.Set(ip)
		click(t, tt, "预览变更")
		if c.State().Locked() || c.State().Problem != nil {
			t.Fatalf("preview requested for %q", ip)
		}
	}
	m.proxy.Set("")
	click(t, tt, "代理服务器 IPv4")
	tt.Type("192.0.2.42")
	click(t, tt, "预览变更")
	select {
	case fn := <-queue:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("missing preview")
	}
	tt.Advance(time.Second)
	if !tt.HasText("开始试用 10 分钟？") || !tt.HasText("192.0.2.42/32") || !tt.Focused("取消") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	if c.State().Locked() || m.proxy.Peek() != "192.0.2.42" {
		t.Fatal("cancel changed input or applied trial")
	}
}

func TestComponentUpdateDoesNotMaskGuardState(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	tt.Resize(760, 900)
	st := m.Control.State()
	st.Components = client.Components{
		Target: "v0.11.0",
		CLI:    client.Component{Version: "v0.10.0", Update: true},
		Reader: client.Component{Version: "legacy", Update: true},
	}
	m.Update(st)
	tt.Frame()
	if !tt.HasText("防护已生效") || !tt.HasText("升级组件…") || !tt.HasText("v0.10.0 → v0.11.0") || !tt.HasText("旧版 → v0.11.0") {
		t.Fatal(tt.Texts())
	}
	st.Status = detachedStatus()
	m.Update(st)
	tt.Frame()
	if !tt.HasText("恢复防护…") || !tt.HasText("恢复并核验防护") || st.Can(client.UpdateComponents) {
		t.Fatal(tt.Texts())
	}
	st.Components.CLI = client.Component{Version: "v0.11.0"}
	st.Components.Reader = st.Components.CLI
	st.LastAction = client.UpdateComponents
	st.Status = client.Status{State: "healthy", Verify: &client.Verification{PFEnabled: true, TUNDevices: []string{}}}
	m.Update(st)
	tt.Frame()
	if tt.HasText("升级组件…") || !tt.HasText("组件已升级并通过核验") || !tt.HasText("未检测到 TUN 代理") {
		t.Fatal(tt.Texts())
	}
	m.Navigate(Settings)
	tt.Frame()
	if !tt.HasText("本机组件") || !tt.HasText("Clatch Sentinel（哨兵）  v0.11.0") || tt.HasText("重新核验") || len(tt.Untracked()) != 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
}
