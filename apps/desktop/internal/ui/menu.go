package ui

import (
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func detail(label string, value func() string) {
	ui.Row().Style(s.Gap(12)).Children(func() {
		ui.Text(label).Style(caption)
		ui.Spacer()
		ui.Text(value).Style(s.FontWeight(s.Semibold), s.MaxLines(2))
	})
}

func (m *Model) Panel() {
	ui.Shortcut(0, ui.KeyEscape, m.Hide)
	mac := m.state.Peek().Mac
	if !mac {
		ui.Shortcut(ui.Cmd, ui.KeyF, m.OpenList)
	}
	m.localize(func(l i18n.Locale) {
		t := l.Text
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(18), s.Gap(12)).Children(func() {
			m.header(l, t("Protection", "网络保护"))
			ui.Column().Style(s.Background(tint), s.Radius(12), s.Padding(14), s.Gap(10)).Children(func() {
				m.status(l)
				if mac {
					m.macDetails(l)
				} else {
					m.windowsDetails(l)
				}
			})
			if mac {
				m.feedback(l, false)
				ui.Spacer()
				m.watchService(l)
			} else {
				// Reserve the space between card and controls for diagnostics.
				// A sibling spacer can otherwise collapse a scrolling error.
				ui.Column().Style(grow).Children(func() { m.feedback(l, false) })
				m.windowsControls(l)
			}
			m.pause(l)
			ui.Divider()
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Button(l.Manage() + "…").Disabled(m.locked).OnClick(m.OpenList)
				ui.Button(l.BlockLog() + "…").Disabled(m.locked).OnClick(m.OpenLog)
				ui.Spacer()
				ui.Button(t("Quit", "退出客户端")).Disabled(m.locked).OnClick(m.Quit)
			})
		})
		m.confirm(l, false)
	})
}

func (m *Model) macDetails(l i18n.Locale) {
	t := l.Text
	detail(t("Packet filter", "包过滤器"), func() string {
		v := m.state.Get().Status.Verify
		if v == nil {
			return "—"
		}
		if v.PFEnabled {
			return t("Enabled", "已启用")
		}
		return t("Disabled", "已关闭")
	})
	detail(t("Proxy interface", "代理接口"), func() string {
		v := m.state.Get().Status.Verify
		if v == nil {
			return "—"
		}
		if len(v.TUNDevices) > 0 {
			return strings.Join(v.TUNDevices, ", ")
		}
		return t("Not detected", "未检测到")
	})
	detail(t("Direct networks", "直连网段"), func() string {
		if v := m.state.Get().Status.Verify; v != nil {
			return strconv.Itoa(v.ExpectedNetworks)
		}
		return "—"
	})
}

func (m *Model) watchService(l i18n.Locale) {
	t := l.Text
	state := func() string { return m.state.Get().Status.WatchService }
	ui.Row().Style(s.Gap(6)).Children(func() {
		ui.Text(t("Watch service", "后台守护")).Style(caption)
		ui.Text(func() string {
			switch state() {
			case "loaded":
				return t("Loaded", "已加载")
			case "absent":
				return t("Off", "未注册")
			case "unloaded":
				return t("Stopped", "未加载")
			case "external":
				return t("Managed externally", "由外部管理")
			case "unknown":
				return t("Unknown", "状态未知")
			}
			if st := m.state.Get().Status.State; st != "" && st != "unconfigured" {
				return t("Update the reader", "请更新只读服务")
			}
			return "—"
		}).Style(s.FontWeight(s.Semibold))
		ui.Spacer()
		ui.Show(func() bool { return state() == "absent" || state() == "unloaded" }, func() {
			ui.Button(t("Enable…", "启用…")).Disabled(m.blocked(client.EnableWatch)).OnClick(m.action(client.EnableWatch))
		})
		ui.Show(func() bool { return state() == "loaded" || state() == "unloaded" }, func() {
			ui.Button(t("Disable…", "停用…")).Disabled(m.blocked(client.DisableWatch)).OnClick(m.action(client.DisableWatch))
		})
	})
}
