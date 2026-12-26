package ui

import (
	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Login is owned by the OS. Only UI preferences use appearance.json.
type Options struct {
	Recovery          client.RecoveryOptions
	ScoreSettings     client.ScoreSettings
	RememberScoreKeys bool `json:",omitempty"`
	Theme             string
	HideDockIcon      bool
	ShowTrayIcon      bool
	Notify            bool
	Login             bool `json:"-"`
}

func DefaultOptions() Options {
	return Options{Theme: "system", ShowTrayIcon: true}
}

func (m *Model) save(o Options) bool {
	if m.Options.Peek() == o {
		return true
	}
	if m.SaveOptions != nil {
		if err := m.SaveOptions(o); err != nil {
			m.OptionsError.Set(err.Error())
			return false
		}
	}
	m.OptionsError.Set("")
	m.Options.Set(o)
	return true
}

func (m *Model) optionSwitch(label string, field func(*Options) *bool) {
	o := m.Options.Peek()
	val := ui.NewSignal(*field(&o))
	ui.Watch(val.Get, func(v, _ bool) {
		o := m.Options.Peek()
		*field(&o) = v
		if !m.save(o) {
			val.Set(!v)
		}
	})
	ui.Row().Children(func() {
		ui.Text(label)
		ui.Spacer()
		ui.Switch(val, "").Label(label).Disabled(m.locked)
	})
}

func (m *Model) fastReconnectOption(l i18n.Locale) {
	t := l.Text
	label := t("Reconnect Clash Verge on network switches", "切换网络时快速重连 Clash Verge")
	val := ui.NewSignal(m.Options.Peek().Recovery.FastReconnect)
	ui.Watch(val.Get, func(v, _ bool) {
		o := m.Options.Peek()
		o.Recovery.FastReconnect = v
		if !m.save(o) {
			val.Set(!v)
			return
		}
		m.Control.ConfigureRecovery(o.Recovery)
	})
	ui.Row().Style(s.Gap(12)).Children(func() {
		ui.Text(label).Style(grow)
		ui.Switch(val, "").Label(label).Disabled(m.locked)
	})
	ui.Text(t("While Clatch runs, close idle proxy TCP sessions on the old IPv4 path. Working sessions may also be interrupted and reconnected by apps.", "Clatch 运行期间，切换网络时关闭旧 IPv4 出口上暂无流量的代理 TCP 会话。仍可用的会话也可能中断，由应用重新建立。")).Style(caption)
	ui.Show(func() bool { return m.Options.Get().Recovery.FastReconnect }, func() {
		ui.Text(func() string { return l.Reconnect(m.state.Get()) }).Style(caption)
	})
}

func (m *Model) settings(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Padding(26, 36), s.Gap(15), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(14)).Children(func() {
			pageHeading(t("Settings", "设置"), l.AppVersion(*st))
			m.checkUpdateButton(l)
			ui.Button(t("Open setup", "打开启用向导")).Disabled(m.locked).OnClick(func() { m.Navigate(Setup) })
		})
		m.updateStatus(l)
		ui.Divider()
		ui.Row().Style(s.Gap(6)).Children(func() {
			ui.Text(t("Appearance", "外观"))
			ui.Spacer()
			for _, item := range []struct{ name, theme string }{{t("System", "跟随系统"), "system"}, {t("Light", "浅色"), "light"}, {t("Dark", "深色"), "dark"}} {
				selected := func() bool { return m.Options.Get().Theme == item.theme }
				ui.Button(item.name).AccessSelected(selected).Disabled(m.locked).Style(plain, s.Background(func() s.Color {
					if selected() {
						return tint
					}
					return s.Transparent
				})).OnClick(func() {
					o := m.Options.Peek()
					o.Theme = item.theme
					m.save(o)
				})
			}
		})
		ui.Row().Children(func() { ui.Text(t("Language", "语言")); ui.Spacer(); m.language(l) })
		dock := t("Hide Dock icon", "隐藏 Dock 图标")
		tray := t("Show icon in menu bar", "在菜单栏显示图标")
		if st.Windows() {
			dock = t("Hide taskbar icon", "隐藏任务栏图标")
			tray = t("Show icon in system tray", "在系统托盘显示图标")
		} else if st.Linux {
			dock = t("Hide Dock icon (X11 only)", "隐藏 Dock 图标（仅限 X11）")
			tray = t("Show icon in top bar", "在顶栏显示图标")
		}
		m.optionSwitch(dock, func(o *Options) *bool { return &o.HideDockIcon })
		m.optionSwitch(tray, func(o *Options) *bool { return &o.ShowTrayIcon })
		ui.Show(func() bool { return !m.Options.Get().ShowTrayIcon }, func() {
			ui.Text(t("Closing the main window quits Clatch. Launch Clatch again to restore a minimized window.",
				"关闭主窗口将退出桌面端。最小化后可重新打开 Clatch 恢复窗口。")).Style(caption)
		})
		if !st.Admin {
			m.optionSwitch(t("Start Clatch at login", "登录时启动 Clatch"), func(o *Options) *bool { return &o.Login })
		} else {
			ui.Text(t("Manage login in a standard window.", "请在普通权限窗口中设置登录启动。")).Style(caption)
		}
		m.optionSwitch(t("Notify me when protection needs attention", "防护出现异常时通知我"), func(o *Options) *bool { return &o.Notify })
		ui.Show(func() bool { return m.OptionsError.Get() != "" }, func() {
			ui.Text(m.OptionsError.Get).Selectable().Style(caption, s.TextColor(s.Palette.Danger))
		})
		ui.Divider()
		ui.Text(t("Protection", "防护")).Style(heading)
		m.pause(l)
		if st.Mac {
			m.watchService(l)
			m.fastReconnectOption(l)
			m.recoveryLink(l)
			m.componentVersions(l, true)
		}
		if st.Windows() {
			m.windowsControls(l)
		}
		if st.Linux {
			ui.Text(t("Gateway reads and changes require system authorization.", "读取和修改网关配置均需系统授权。")).Style(caption)
		}
		m.feedback(l, false)
		if !st.Linux {
			ui.Divider()
			ui.Row().Children(func() {
				ui.Text(t("Exit IP score", "出口 IP 评分")).Style(heading)
				ui.Spacer()
				ui.Button(t("Configure scoring…", "配置评分…")).Disabled(m.updatingDesktop).OnClick(func() { m.Navigate(ScoreSettings) })
			})
		}
		ui.Divider()
		ui.Row().Children(func() {
			ui.Text(t("Quitting the desktop app leaves installed rules in place.", "退出桌面端后，已安装的规则仍然保留。")).Style(caption, grow)
			ui.Button(l.Quit()).Disabled(m.locked).OnClick(m.Quit)
		})
	})
}
