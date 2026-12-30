package ui

import (
	"time"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type Page uint8

const (
	Overview Page = iota
	Addresses
	Settings
	Setup
	BarHeight = 60
)

// A page change never discards the Windows draft or editor selection.
// Gateway policy reads can prompt, so they are only requested by Refresh.
func (m *Model) Navigate(page Page) {
	st := m.Control.State()
	if st.Prompt != nil || st.UpdatingDesktop() {
		return
	}
	m.nodeImportOpen.Set(false)
	// An empty Mac has no installed policy for Sentinel to read or edit.
	if page == Addresses && st.Mac && (st.Status.State == "unconfigured" || st.NeedsComponents()) {
		page = Setup
	}
	m.page.Set(page)
	if page == Addresses && st.Mac && st.Can(client.List) {
		m.Control.Request(client.List, "")
	}
}

func (m *Model) Panel() {
	ctx := ui.Current()
	for key, page := range map[ui.Key]Page{ui.Key1: Overview, ui.Key2: Addresses, ui.KeyComma: Settings} {
		ui.Shortcut(ui.Cmd, key, func() { m.Navigate(page) })
	}
	ui.Shortcut(ui.Cmd, ui.KeyF, func() {
		if m.locked() {
			return
		}
		if m.page.Peek() != Overview && m.page.Peek() != Addresses {
			m.Navigate(Overview)
		}
		ctx.After(0, m.FocusQuery)
	})
	ui.Shortcut(ui.Cmd, ui.KeyE, func() {
		if m.page.Peek() == Addresses && m.state.Peek().Windows() && !m.locked() && (m.bulk.Peek() || !m.readOnly()) {
			m.bulk.Set(!m.bulk.Peek())
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyR, func() { m.verify() })
	ui.Shortcut(0, ui.KeyEscape, func() {
		if m.Control.State().Prompt != nil {
			m.Control.Cancel()
			return
		}
		if m.nodeImportOpen.Peek() {
			m.nodeImportOpen.Set(false)
			return
		}
		if m.page.Peek() != Overview {
			m.Navigate(Overview)
		}
	})
	m.localize(func(l i18n.Locale) {
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
			m.titleBar(l)
			ui.Divider()
			ui.DynamicOn(m.page.Get, func(page Page) {
				if page == Addresses {
					m.whitelistPage(l)
					return
				}
				ui.ScrollView().Style(grow, s.Width(s.Fill)).Children(func() {
					switch page {
					case Overview:
						m.overview(l)
					case Settings:
						m.settings(l)
					case Setup:
						m.setup(l)
					}
				})
			})
		})
		if m.state.Peek().CanDiscoverNodes {
			m.nodeImportDialog(l)
		}
		m.confirm(l)
	})
}

func (m *Model) verify() {
	op := client.Refresh
	if m.Control.State().Linux {
		op = client.AuthorizeStatus
	}
	m.Control.Request(op, "")
}

func titleInsets(bar ui.TitleBar) (height, left, right float32) {
	return max(BarHeight, bar.Height, bar.Bottom), bar.Left + 18, bar.Right + 18
}

func (m *Model) titleBar(l i18n.Locale) {
	t := l.Text
	bar := ui.Current().TitleBar()
	size := ui.Current().Size()
	// The system owns hit testing and placement of caption buttons. Full
	// screen, DPI changes and left-aligned GTK controls change these insets.
	// Equal-weight side containers keep the primary tabs centered in the window.
	ui.Row().DragWindow().Style(s.Dynamic(func() s.Attr {
		h, _, _ := titleInsets(bar.Get())
		return s.Of(s.Height(h), s.Width(s.Fill), s.Align(s.Center))
	})).Children(func() {
		ui.Row().Style(s.Grow(1), s.Width(0), s.MinWidth(0), s.Align(s.Center)).Children(func() {
			ui.Row().Style(s.Dynamic(func() s.Attr {
				_, left, _ := titleInsets(bar.Get())
				return s.Of(s.Padding(0, 0, 0, left), s.Align(s.Center))
			})).Children(func() {
				ui.Image(logo).Style(s.Width(30), s.Height(30))
				ui.Text("Clatch").Style(s.FontSize(21), s.FontWeight(s.Bold), s.Padding(0, 6))
			})
		})
		for _, tab := range []struct {
			page       Page
			name, icon string
		}{
			{Overview, t("Protection", "防护"), "shield"},
			{Addresses, t("Direct list", "直连名单"), "list"},
		} {
			active := func() bool {
				page := m.page.Get()
				return page == tab.page || page == Setup && tab.page == Overview
			}
			ui.Button("").Label(tab.name).Disabled(m.updatingDesktop).AccessSelected(active).OnClick(func() { m.Navigate(tab.page) }).Style(
				plain, s.Radius(0), s.Height(s.Fill), s.Gap(8), s.Dynamic(func() s.Attr {
					if size.Get().Width < 850 {
						return s.Padding(3, 10, 0)
					}
					return s.Padding(3, 16, 0)
				}),
				s.BorderWidth(0, 0, 3, 0), s.BorderColor(func() s.Color {
					if active() {
						return accent
					}
					return s.Transparent
				}),
				s.TextColor(func() s.Color {
					if active() {
						return accent
					}
					return s.Palette.TextMuted
				}),
			).Children(func() {
				glyph(tab.icon, 18)
				ui.Text(tab.name).Style(s.FontWeight(s.Semibold), s.FontSize(14))
			})
		}
		ui.Row().Style(s.Grow(1), s.Width(0), s.MinWidth(0), s.Justify(s.End), s.Align(s.Center)).Children(func() {
			ui.Row().Style(s.Dynamic(func() s.Attr {
				_, _, right := titleInsets(bar.Get())
				return s.Of(s.Padding(0, right, 0, 0), s.Align(s.Center), s.Gap(6))
			})).Children(func() {
				if m.state.Peek().Admin {
					ui.Text(t("Admin", "管理员")).Style(caption)
				}
				title := t("Settings", "设置")
				ui.Button("").Label(title).Disabled(m.updatingDesktop).Tooltip(title).Style(plain, s.Padding(9), s.TextColor(accent),
					s.Background(func() s.Color {
						if m.page.Get() == Settings {
							return tint
						}
						return s.Transparent
					})).
					OnClick(func() { m.Navigate(Settings) }).Children(func() { glyph("settings", 20) })
			})
		})
	})
}

func pageHeading(title, subtitle string) {
	ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(5)).Children(func() {
		ui.Text(title).Style(s.FontSize(25), s.FontWeight(s.Bold))
		ui.Text(subtitle).Style(s.TextColor(s.Palette.TextMuted), s.FontSize(14))
	})
}

func (m *Model) remaining(l i18n.Locale) {
	ctx := ui.Current()
	tick := ui.NewSignal(time.Now())
	var cancel func()
	var update func()
	update = func() { tick.Set(time.Now()); cancel = ctx.After(time.Second, update) }
	update()
	ui.OnCleanup(func() { cancel() })
	ui.Text(func() string {
		end, err := time.Parse(time.RFC3339, m.state.Get().Status.ExpiresAt)
		if err != nil {
			return l.Text("Resume manually.", "请手动恢复。")
		}
		remaining := end.Sub(tick.Get()).Round(time.Second)
		if remaining <= 0 {
			return l.Text("Time is up. Verify recovery.", "暂停已到期，请核验恢复结果。")
		}
		return l.Text("Scheduled to resume in ", "预计恢复倒计时  ") + remaining.String()
	}).Style(s.TextColor(s.Palette.Warning), s.FontWeight(s.Semibold))
}
