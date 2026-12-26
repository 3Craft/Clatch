// Package ui builds native views. Only this package owns MyGo's reactive
// bindings. The controller and platform hosts do not depend on a renderer.
package ui

import (
	"errors"
	"slices"
	"strconv"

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
	Control                       *client.Controller
	state                         *ui.Signal[*client.State]
	Quit, Guide                   func()
	ReleaseNotes                  func()
	JustUpdated                   bool
	OpenLog                       func()
	query                         ui.Element
	Blocks                        *BlockView
	page                          *ui.Signal[Page]
	address, entry, search, proxy *ui.Signal[string]
	selected                      *ui.Signal[whitelistRow]
	bulk                          *ui.Signal[bool]
	Options                       *ui.Signal[Options]
	OptionsError                  *ui.Signal[string]
	SaveOptions                   func(Options) error

	ScoreKeychain                     func(*client.ScoreKeys, func(client.ScoreKeys, bool))
	scoreKeys                         client.ScoreKeys
	loadingKeys, savingKeys, keyError *ui.Signal[bool]
	autoScore                         bool
	Reveal                            func()
}

func New(c *client.Controller) *Model {
	state := c.State()
	m := &Model{
		Control: c, state: ui.NewSignal(&state), page: ui.NewSignal(Overview),
		proxy: ui.NewSignal(""), address: ui.NewSignal(""), entry: ui.NewSignal(""), search: ui.NewSignal(""),
		selected: ui.NewSignal(whitelistRow{}), bulk: ui.NewSignal(false),
		loadingKeys: ui.NewSignal(false), savingKeys: ui.NewSignal(false), keyError: ui.NewSignal(false),
		Options: ui.NewSignal(DefaultOptions()), OptionsError: ui.NewSignal(""),
	}
	m.Blocks = NewBlockView(m)
	return m
}

func (m *Model) Update(state client.State) {
	if state.Changed != "" && state.LastAction == client.Add && m.state.Peek().Busy == client.Add {
		m.entry.Set("")
		m.search.Set("")
	}
	if state.LastAction == client.StartTrial && m.state.Peek().Busy == client.StartTrial {
		m.proxy.Set("")
	}
	m.state.Set(&state)
}

func (m *Model) FocusQuery() { m.query.Focus() }

func theme(base *ui.Theme) *ui.Theme {
	t := *base
	if t.Dark {
		t.Background, t.Surface, t.Border = s.Hex("#16252e"), s.Hex("#1d303b"), s.Hex("#334955")
		t.Text, t.TextMuted = s.Hex("#f3f8fa"), s.Hex("#abc0c9")
	} else {
		t.Background, t.Surface, t.Border = s.Hex("#ffffff"), s.Hex("#ffffff"), s.Hex("#d4e1e4")
		t.Text, t.TextMuted = s.Hex("#142e36"), s.Hex("#536b73")
	}
	t.Accent = s.Hex("#007b79")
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

func (m *Model) pauseDisabled() bool {
	st := m.state.Get()
	_, err := client.Minutes(st.MinutesText)
	return err != nil || !st.Can(client.Pause)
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
		// The overview already has a dedicated action for this state.
		if m.page.Get() == Overview && (errors.Is(state.Problem, client.ErrVerifyPermission) || errors.Is(state.Problem, client.ErrReaderUnavailable)) && state.Status.State == "" {
			return ""
		}
		// Listing local Windows addresses needs no elevation.
		if state.Windows() && (list && errors.Is(state.Problem, client.ErrVerifyPermission) ||
			!list && (state.Busy == client.Refresh || state.Busy == client.List)) {
			return ""
		}
		if list && state.Busy == client.Idle && state.Problem == nil && state.Changed == "" && state.Covered == "" && state.GeoIPResult == nil {
			return ""
		}
		// Keep the complete PF report in Diagnostics. A missing anchor can
		// also produce table and TUN failures from the same inspection.
		if state.Mac && showPFReport(state.Status) {
			state.Status.Issues, state.Status.Warnings = nil, nil
			if protectedWithoutTUN(state.Status) {
				state.Status.Warnings = []string{l.Text("No TUN proxy detected. Only permitted direct traffic can get through. Connect your proxy and verify the rules again.", "未检测到 TUN 代理，目前仅允许策略放行的直连流量。请连接代理后重新核验规则。")}
			}
		}
		return l.Feedback(state)
	})
	ui.Show(func() bool { return text.Get() != "" }, func() {
		scroll := ui.ScrollView().Style(s.MaxHeight(66))

		scroll.Children(func() {
			ui.Text(text.Get).Selectable().Style(s.FontSize(13), s.TextColor(func() s.Color {
				if err := m.state.Get().Problem; err != nil && !errors.Is(err, client.ErrCancelled) {
					return s.Palette.Danger
				}
				return s.Palette.Text
			}))
		})
	})
}

// Each confirmation is attached to exactly one window. Escape, outside clicks
// and window closure discard it. Enter initially targets the cancel button.
func (m *Model) confirm(l i18n.Locale) {
	prompt := ui.NewSignal[*client.Confirmation](nil)
	ui.Watch(func() *client.Confirmation {
		return m.state.Get().Prompt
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
		if plan := m.state.Peek().Plan; spec.Details != "" && plan != nil && len(plan.DirectCIDRs) > 100 && (p.Action == client.Apply || p.Action == client.Elevate) {
			// Virtualize large CN plans so the full effective list remains reviewable.
			items := ui.NewMemoFunc(func() []string { return plan.DirectCIDRs }, slices.Equal)
			ui.List(items, func(cidr string) string { return cidr }, func(cidr string, _ ui.ListRow) {
				ui.Text(cidr).Style(s.Padding(3, 10), s.FontSize(14))
			}).Label(l.Text("Allowed IPv4 networks", "放行的 IPv4 网段")).Style(s.Height(132), s.Background(faint), s.Radius(8))
		} else if spec.Details != "" {
			ui.ScrollView().Style(s.MaxHeight(132), s.Background(faint), s.Padding(10), s.Radius(8)).Children(func() {
				ui.Text(spec.Details).Selectable()
			})
		}
		ui.Row().Style(s.Gap(10), s.Justify(s.End)).Children(func() {
			ui.Button(l.Text("Cancel", "取消")).OnClick(m.Control.Cancel).Focus()
			if p.Action == client.DownloadUpdate {
				ui.PrimaryButton(spec.Action).OnClick(func() { m.Control.Confirm(p) })
				return
			}
			ui.Button(spec.Action).Style(s.TextColor(s.Palette.Danger)).OnClick(func() { m.Control.Confirm(p) })
		})
	})
}

func countLabel(l i18n.Locale, shown, all int) string {
	return strconv.Itoa(shown) + " / " + strconv.Itoa(all) + l.Text(" entries", " 条")
}
