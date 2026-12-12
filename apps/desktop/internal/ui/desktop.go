package ui

import (
	"strings"
	"unicode/utf8"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Desktop keeps a single instance of the editor across resizes. Only the
// layout direction changes when the two columns no longer fit side by side.
func (m *Model) Desktop() {
	draft := ui.NewSignal(m.state.Peek().Draft)
	ui.Watch(func() string { return m.state.Get().Draft }, func(v, _ string) { draft.Set(v) })
	ui.Watch(draft.Get, func(v, _ string) { m.Control.Edit(v) })
	query := ui.NewSignal("")
	ui.Shortcut(0, ui.KeyEscape, m.Hide)
	ui.Shortcut(ui.Cmd, ui.KeyF, m.FocusQuery)
	m.localize(func(l i18n.Locale) {
		t := l.Text
		size := ui.Current().Size()
		narrow := func() bool { return size.Get().Width < 750 }
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(20), s.Gap(12)).Children(func() {
			m.header(l, l.Title())
			ui.Column().Style(s.Background(tint), s.Radius(14), s.Padding(12, 16), s.Gap(9)).Children(func() {
				m.status(l)
				m.pause(l)
			})
			ui.Column().Style(grow, s.Gap(16), s.Direction(func() s.Axis {
				if narrow() {
					return s.Vertical
				}
				return s.Horizontal
			})).Children(func() {
				m.editor(l, draft, query)
				ui.Column().Style(grow, s.Padding(14), s.Gap(10), s.Background(faint), s.Radius(12)).Children(func() {
					ui.Text(func() string {
						p := m.state.Get().Plan
						if p != nil && p.Action == "plan" {
							return t("Preview only", "仅预览")
						}
						if p != nil && p.Active {
							return t("Verified rules", "已核验的规则")
						}
						return t("Rule details", "规则详情")
					}).Style(heading)
					ui.ScrollView().Style(grow).Children(func() {
						ui.Text(func() string { return networks(l, m.state.Get()) }).Selectable().Style(s.FontSize(14))
					})
				})
			})
			m.feedback(l, false)
			ui.Text(t("For local HTTP/SOCKS proxies. Allow the remote proxy IP before enabling protection.", "适用于本机 HTTP/SOCKS 代理。启用前请放行远端代理服务器的 IP。")).Style(caption)
			ui.Text(func() string { return t("Configuration · ", "配置文件 · ") + m.state.Get().Source }).Selectable().Style(caption, s.MaxLines(2))
			ui.Divider()
			ui.Row().Style(s.Gap(8)).Children(func() {
				if !m.state.Peek().Admin {
					ui.Button(t("Administrator…", "管理员模式…")).Disabled(m.blocked(client.Elevate)).OnClick(m.action(client.Elevate))
				} else {
					ui.Text(t("Administrator", "管理员模式")).Style(caption)
				}
				ui.Spacer()
				ui.Button(t("Remove protection…", "解除保护…")).Disabled(m.blocked(client.Disable)).OnClick(m.action(client.Disable))
				ui.PrimaryButton(func() string {
					if m.state.Get().Status.State == "healthy" {
						return t("Reapply rules…", "重新应用规则…")
					}
					return t("Enable protection…", "启用保护…")
				}).Disabled(m.blocked(client.Apply)).OnClick(m.action(client.Apply))
			})
		})
		m.confirm(l, false)
	})
}

func (m *Model) editor(l i18n.Locale, draft, query *ui.Signal[string]) {
	t := l.Text
	ui.Column().Style(grow, s.Grow(1.35), s.Gap(8)).Children(func() {
		ui.Row().Style(s.Gap(8)).Children(func() {
			ui.Text(l.Whitelist()).Style(heading)
			ui.Show(func() bool { return m.state.Get().Edited() }, func() {
				ui.Text(t("Draft", "草稿")).Style(s.TextColor(accent), s.FontSize(12))
			})
			ui.Spacer()
			ui.Button(t("Preview rules", "预览规则")).Disabled(m.blocked(client.Preview)).OnClick(m.action(client.Preview))
		})
		area := ui.TextArea(draft).ReadOnly(m.readOnly).Placeholder(t("One IPv4 address or CIDR per line", "每行一个 IPv4 地址或 CIDR 网段"))
		area.Label(t("Direct addresses", "直连地址")).Style(grow, s.Height(0), s.FontSize(15))
		var offset int
		missing := ui.NewSignal(false)
		ui.Watch(query.Get, func(_, _ string) { offset = 0; missing.Set(false) })
		ui.Watch(draft.Get, func(_, _ string) { offset = 0; missing.Set(false) })
		find := func() {
			text, q := draft.Peek(), strings.TrimSpace(query.Peek())
			if q == "" {
				return
			}
			if offset > len(text) {
				offset = 0
			}
			i := strings.Index(text[offset:], q)
			if i < 0 {
				i = strings.Index(text, q)
			} else {
				i += offset
			}
			missing.Set(i < 0)
			if i < 0 {
				return
			}
			offset = i + len(q)
			area.Focus()
			area.SetTextSelection(utf8.RuneCountInString(text[:i]), utf8.RuneCountInString(text[:offset]))
		}
		ui.Row().Style(s.Gap(6)).Children(func() {
			empty := func() bool { return m.readOnly() || strings.TrimSpace(query.Get()) == "" }
			ui.TextInput(query).Placeholder(t("IPv4 or CIDR", "IPv4 或 CIDR")).OnSubmit(find).Label(t("Search or edit", "查找或编辑")).Ref(&m.query).Disabled(m.readOnly).Style(grow)
			ui.Button(t("Find", "查找")).Disabled(empty).OnClick(find)
			ui.Button(t("Add", "添加")).Disabled(empty).OnClick(func() { m.Control.Request(client.Add, query.Peek()) })
			ui.Button(t("Delete…", "删除…")).Disabled(empty).OnClick(func() { m.Control.Request(client.Delete, query.Peek()) })
		})
		ui.Show(missing, func() { ui.Text(t("No matching entry.", "没有匹配条目。")).Style(caption) })
	})
}
