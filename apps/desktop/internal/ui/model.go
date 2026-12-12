// Package ui builds native views. Only this package owns MyGo's reactive
// bindings. The controller and platform hosts do not depend on a renderer.
package ui

import (
	"fmt"
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/assets"
	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

var (
	logo, _ = ui.DecodeBitmap(assets.Mark)
	accent  = s.LightDark(s.Hex("#00676c"), s.Hex("#76dfd8"))
	tint    = s.LightDark(s.Hex("#e4f5f2"), s.Hex("#133938"))
	faint   = s.LightDark(s.Hex("#f1f5f6"), s.Hex("#252b32"))
	caption = s.Of(s.FontSize(13), s.TextColor(s.Palette.TextMuted))
	heading = s.Of(s.FontSize(16), s.FontWeight(s.Semibold))
	grow    = s.Of(s.Grow(1), s.MinWidth(0), s.MinHeight(0))
)

// Model is shared by the desktop windows. The shell owns visibility.
type Model struct {
	Control              *client.Controller
	state                *ui.Signal[*client.State]
	OpenList, Quit, Hide func()
	OpenLog              func()
	query                ui.Element
}

func New(c *client.Controller) *Model {
	state := c.State()
	return &Model{Control: c, state: ui.NewSignal(&state)}
}

func (m *Model) Update(state client.State) { m.state.Set(&state) }
func (m *Model) FocusQuery()               { m.query.Focus() }

func theme(base *ui.Theme) *ui.Theme {
	t := *base
	t.Accent = s.Hex("#006e72")
	t.AccentHover = s.Hex("#005e65")
	t.AccentPressed = s.Hex("#00484d")
	t.Radius = 8
	return &t
}

func (m *Model) localize(build func(i18n.Locale)) {
	ui.Current().SetThemes(theme(ui.LightTheme()), theme(ui.DarkTheme()))
	ui.DynamicOn(func() bool { return m.state.Get().IsChinese() }, func(zh bool) { build(i18n.Locale(zh)) })
}

func (m *Model) blocked(a client.Action) func() bool {
	return func() bool { return !m.state.Get().Can(a) }
}
func (m *Model) locked() bool                  { return m.state.Get().Locked() }
func (m *Model) readOnly() bool                { return !m.state.Get().CanEdit() }
func (m *Model) action(a client.Action) func() { return func() { m.Control.Request(a, "") } }

func (m *Model) language(l i18n.Locale) {
	names := []string{l.Text("System", "跟随系统"), "English", "简体中文"}
	choices := []string{"system", "en", "zh"}
	label := func() string {
		switch m.state.Get().Language {
		case "zh":
			return names[2]
		case "en":
			return names[1]
		}
		return names[0]
	}
	current := ui.NewSignal(names[0])
	ui.Watch(label, func(v, _ string) { current.Set(v) })
	ui.Watch(current.Get, func(v, _ string) {
		for i, name := range names {
			if name == v {
				m.Control.SetLanguage(choices[i])
				return
			}
		}
	})
	ui.Select(current, names).Label(l.Text("Language", "语言")).Disabled(m.locked).Style(s.Width(124))
}

func (m *Model) header(l i18n.Locale, title string) {
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.Image(logo).Style(s.Width(34), s.Height(34))
		ui.Column().Style(grow, s.Gap(1)).Children(func() {
			ui.Text("CLATCH").Style(s.TextColor(accent), s.FontSize(11), s.FontWeight(s.Bold))
			ui.Text(title).Style(s.FontSize(20), s.FontWeight(s.Bold))
		})
		m.language(l)
	})
}

func (m *Model) status(l i18n.Locale) {
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.Box().Style(s.Width(10), s.Height(10), s.Radius(5), s.Background(func() s.Color {
			switch m.state.Get().Status.State {
			case "healthy":
				return accent
			case "paused", "degraded":
				return s.LightDark(s.Hex("#b66b18"), s.Hex("#ffbc62"))
			default:
				return s.Palette.TextMuted
			}
		}))
		ui.Text(func() string { return l.Status(*m.state.Get()) }).Style(s.FontSize(20), s.FontWeight(s.Semibold), s.Grow(1))
		ui.Text(func() string {
			st := m.state.Get()
			if st.Updated.IsZero() {
				return ""
			}
			return st.Updated.Format("15:04:05")
		}).Style(caption)
		if !m.state.Peek().Mac {
			ui.Button(l.Text("Refresh", "刷新")).Disabled(m.blocked(client.Refresh)).OnClick(m.action(client.Refresh))
			return
		}
		ui.Show(func() bool {
			st := m.state.Get()
			return st.Busy == client.Idle && (st.Status.State == "" || st.Status.WatchService == "unknown")
		}, func() {
			ui.Button(l.Text("Retry", "重试")).Disabled(m.blocked(client.Refresh)).OnClick(m.action(client.Refresh))
		})
	})
}

func (m *Model) pause(l i18n.Locale) {
	minutes := ui.NewSignal(m.state.Peek().MinutesText)
	ui.Watch(minutes.Get, func(value, _ string) { m.Control.SetMinutes(value) })
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Text(l.Text("Pause for", "暂停时长")).Style(caption)
		ui.TextInput(minutes).Label(l.Text("Minutes", "分钟数")).Disabled(func() bool { return m.locked() || m.state.Get().Status.CanResume }).Style(s.Width(64), s.MinWidth(0))
		ui.Text(l.Text("min", "分钟")).Style(caption)
		ui.Spacer()
		ui.Show(func() bool { return m.state.Get().Status.CanResume }, func() {
			ui.PrimaryButton(l.PauseLabel(true)).Disabled(m.blocked(client.Resume)).OnClick(m.action(client.Resume))
		}, func() {
			ui.Button(l.PauseLabel(false)).Disabled(func() bool {
				_, err := client.Minutes(minutes.Get())
				return err != nil || !m.state.Get().Can(client.Pause)
			}).OnClick(m.action(client.Pause))
		})
	})
	ui.Show(func() bool {
		_, err := client.Minutes(minutes.Get())
		return err != nil && !m.state.Get().Status.CanResume
	}, func() {
		ui.Text(l.Feedback(client.State{Problem: client.ErrMinutes})).Style(s.TextColor(s.Palette.Danger), s.FontSize(13))
	})
}

func (m *Model) feedback(l i18n.Locale, list bool) {
	text := ui.NewMemo(func() string {
		state := *m.state.Get()
		if list && state.Busy == client.Idle && state.Problem == nil && state.Changed == "" && state.Covered == "" && state.GeoIPResult == nil {
			return ""
		}
		return l.Feedback(state)
	})
	ui.Show(func() bool { return text.Get() != "" }, func() {
		ui.ScrollView().Style(s.MaxHeight(66)).Children(func() {
			ui.Text(text.Get).Selectable().Style(s.FontSize(13), s.TextColor(func() s.Color {
				if m.state.Get().Problem != nil {
					return s.Palette.Danger
				}
				return s.Palette.Text
			}))
		})
	})
}

// Each confirmation is attached to exactly one window. Escape, outside clicks
// and window closure discard it. Enter initially targets the cancel button.
func (m *Model) confirm(l i18n.Locale, list bool) {
	prompt := ui.NewSignal[*client.Confirmation](nil)
	ui.Watch(func() *client.Confirmation {
		st := m.state.Get()
		p := st.Prompt
		if p != nil && st.Mac && list != (p.Action == client.Add || p.Action == client.Delete || p.Action == client.UpdateGeoIP) {
			return nil
		}
		return p
	}, func(p, _ *client.Confirmation) { prompt.Set(p) })
	ui.Watch(prompt.Get, func(p, prev *client.Confirmation) {
		if p == nil && prev != nil && m.Control.State().Prompt == prev {
			m.Control.Cancel()
		}
	})
	ui.DialogFor(prompt, func(p *client.Confirmation, panel ui.Element) {
		spec := l.Confirm(*m.state.Peek())
		panel.Label(spec.Title).Style(s.Width(430), s.MaxWidth(s.Percent(92)), s.Gap(14), s.Padding(20))
		ui.Text(spec.Title).Style(heading)
		ui.Text(spec.Body).Style(s.FontSize(14))
		if spec.Details != "" {
			ui.ScrollView().Style(s.MaxHeight(132), s.Background(faint), s.Padding(10), s.Radius(8)).Children(func() {
				ui.Text(spec.Details).Selectable()
			})
		}
		ui.Row().Style(s.Gap(10), s.Justify(s.End)).Children(func() {
			ui.Button(l.Text("Cancel", "取消")).OnClick(m.Control.Cancel).Focus()
			ui.Button(spec.Action).Style(s.TextColor(s.Palette.Danger)).OnClick(func() { m.Control.Confirm(p) })
		})
	})
}

func networks(l i18n.Locale, st *client.State) string {
	if st.Plan == nil {
		if st.Status.State == "inactive" {
			return l.Text("No Clatch filters installed.", "未安装 Clatch 防护规则。")
		}
		return l.Text("Preview the list, then verify it against the installed rules.", "先预览白名单，再刷新状态核对已安装的规则。")
	}
	p := st.Plan
	lines := []string{fmt.Sprintf(l.Text("Blocked IPv4 ranges · %d", "阻断的 IPv4 地址范围 · %d"), p.IPv4Blocks),
		l.Text("IPv6 · loopback only (::1)", "IPv6 · 仅本机回环 (::1)"), "", l.Text("Allowed IPv4", "允许直连的 IPv4 地址")}
	if len(p.DirectCIDRs) == 1 && p.DirectCIDRs[0] == "127.0.0.0/8" {
		lines = append([]string{l.Text("Loopback only. The remote proxy cannot connect.", "仅放行回环，远端代理会断开。"), ""}, lines...)
	}
	return strings.Join(append(lines, p.DirectCIDRs...), "\n")
}

func countLabel(l i18n.Locale, shown, all int) string {
	return strconv.Itoa(shown) + " / " + strconv.Itoa(all) + l.Text(" entries", " 条")
}
