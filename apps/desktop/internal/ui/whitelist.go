package ui

import (
	"slices"
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// Explicit Windows rows can repeat and can be invalid during bulk edits.
// Keep their identity and spelling separate from the effective rule plan.
type whitelistRow struct {
	line int
	text string
}

func whitelistRows(st *client.State) []whitelistRow {
	items := st.Networks
	if !st.Mac {
		items = strings.Split(st.Draft, "\n")
	}
	rows := make([]whitelistRow, 0, len(items))
	for i, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			rows = append(rows, whitelistRow{i, item})
		}
	}
	return rows
}

func (m *Model) Whitelist() {
	search, entry := ui.NewSignal(""), ui.NewSignal("")
	selected := ui.NewSignal(whitelistRow{})
	mac := m.state.Peek().Mac
	bulk := ui.NewSignal(false)
	if !mac {
		ui.Shortcut(ui.Cmd, ui.KeyE, func() {
			if !m.locked() && (bulk.Peek() || !m.readOnly()) {
				bulk.Set(!bulk.Peek())
			}
		})
	}
	ui.Shortcut(ui.Cmd, ui.KeyF, m.FocusQuery)
	m.localize(func(l i18n.Locale) {
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(20), s.Gap(12)).Children(func() {
			m.header(l, l.Whitelist())
			m.geoIP(l)
			ui.Show(bulk, func() {
				m.bulkEditor(l, search, func() { bulk.Set(false) })
			}, func() {
				m.entryList(l, search, entry, selected)
			})
			if !mac {
				ui.Show(func() bool { return m.state.Get().Edited() }, func() {
					ui.Row().Style(s.Gap(8)).Children(func() {
						ui.Text(l.Text("Changes have not been applied.", "白名单更改尚未生效。")).Style(caption, grow)
						m.applyButton(l, true)
					})
				})
			}
			m.feedback(l, true)
		})
		m.confirm(l, true)
	})
}

func (m *Model) geoIP(l i18n.Locale) {
	t := l.Text
	ui.Show(func() bool { return len(m.state.Get().GeoIPCodes) > 0 }, func() {
		ui.Row().Style(s.Background(tint), s.Padding(10, 12), s.Radius(8), s.Gap(10)).Children(func() {
			ui.Text(func() string { return "GeoIP " + strings.Join(m.state.Get().GeoIPCodes, ", ") }).Style(s.FontWeight(s.Semibold), s.TextColor(accent), s.Grow(1), s.MaxLines(2))
			if !m.state.Peek().Mac {
				ui.Text(func() string {
					n := len(m.state.Get().WindowsCN)
					if n == 0 {
						return t("Not imported", "未导入")
					}
					return strconv.Itoa(n) + t(" networks", " 个网段")
				}).Style(caption)
				ui.Show(func() bool { return len(m.state.Get().WindowsCN) > 0 }, func() {
					ui.Button(t("Remove…", "移除…")).Disabled(m.blocked(client.RemoveGeoIP)).OnClick(m.action(client.RemoveGeoIP))
				})
			}
			ui.Show(func() bool { return m.state.Get().HasGeoIPUpdate() }, func() {
				ui.Button(t("Update…", "更新…")).Disabled(m.blocked(client.UpdateGeoIP)).OnClick(m.action(client.UpdateGeoIP))
			}, func() {
				ui.Text(t("Read only", "只读")).Style(caption)
			})
		})
	})
}

func (m *Model) entryList(l i18n.Locale, search, entry *ui.Signal[string], selected *ui.Signal[whitelistRow]) {
	t := l.Text
	mac := m.state.Peek().Mac
	rows := ui.NewMemoFunc(func() []whitelistRow { return whitelistRows(m.state.Get()) }, slices.Equal)
	filtered := ui.NewMemoFunc(func() []whitelistRow {
		items, q := rows.Get(), strings.TrimSpace(search.Get())
		if q == "" {
			return items
		}
		var matches []whitelistRow
		for _, item := range items {
			if strings.Contains(item.text, q) {
				matches = append(matches, item)
			}
		}
		return matches
	}, slices.Equal)
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.TextInput(search).Placeholder(t("Search addresses or networks", "搜索地址或网段")).Label(t("Search", "搜索")).Ref(&m.query).Style(grow)
		ui.Button(t("Refresh", "刷新")).Disabled(m.blocked(client.List)).OnClick(m.action(client.List))
	})
	ui.Column().Style(grow, s.Background(faint), s.Radius(10), s.Padding(8)).Children(func() {
		ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
			ui.List(filtered, func(item whitelistRow) whitelistRow { return item }, func(item whitelistRow, _ ui.ListRow) {
				ui.Text(item.text).Style(s.Padding(6, 10), s.FontSize(14), s.MaxLines(1))
			}).Select(selected).RowLabel(func(item whitelistRow) string { return item.text }).Label(l.Whitelist()).Style(grow)
		}, func() {
			ui.Text(func() string {
				if len(rows.Get()) > 0 {
					return t("No matching entry.", "没有匹配条目。")
				}
				if mac || len(m.state.Get().WindowsCN) > 0 {
					return t("No custom entries.", "暂无自定义条目。")
				}
				return t("Add the remote proxy IP below. An empty list allows only loopback.", "请在下方添加远端代理 IP。空白名单仅允许回环流量。")
			}).Style(caption, s.Padding(6, 10))
		})
	})
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Text(func() string {
			count := countLabel(l, len(filtered.Get()), len(rows.Get()))
			if len(m.state.Get().GeoIPCodes) > 0 {
				return t("Custom · ", "自定义 · ") + count
			}
			return count
		}).Style(caption)
		ui.Spacer()
		ui.Button(t("Remove selected…", "移除所选条目…")).Disabled(func() bool {
			st := m.state.Get()
			_, err := client.CanonicalIPv4(selected.Get().text)
			return !st.Can(client.Delete) || mac && st.LastNetwork() || err != nil || !slices.Contains(filtered.Get(), selected.Get())
		}).OnClick(func() { m.Control.Request(client.Delete, selected.Peek().text) })
	})
	ui.Divider()
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.TextInput(entry).Placeholder(t("IPv4 address or CIDR", "IPv4 地址或 CIDR 网段")).Label(t("New entry", "新条目")).Disabled(m.blocked(client.Add)).Style(grow)
		add := t("Add…", "添加…")
		if !mac {
			add = t("Add", "添加")
		}
		ui.PrimaryButton(add).Disabled(func() bool {
			_, err := client.CanonicalIPv4(entry.Get())
			return err != nil || !m.state.Get().Can(client.Add)
		}).OnClick(func() {
			m.Control.Request(client.Add, entry.Peek())
			if st := m.Control.State(); !mac && st.Problem == nil && st.Covered == "" {
				entry.Set("")
				search.Set("")
			}
		})
	})
	ui.Show(func() bool {
		_, err := client.CanonicalIPv4(entry.Get())
		return mac || !m.state.Get().Edited() || entry.Get() != "" && err != nil
	}, func() {
		ui.Text(func() string {
			if m.state.Get().Status.CanResume {
				return t("Resume protection before editing.", "请恢复防护后再编辑。")
			}
			if _, err := client.CanonicalIPv4(entry.Get()); entry.Get() != "" && err != nil {
				return l.Feedback(client.State{Problem: client.ErrInput})
			}
			if !mac {
				return t("Review and apply changes to update protection.", "修改后需确认并应用，白名单才会生效。")
			}
			return t("Changes take effect immediately after authorization.", "管理员授权后，白名单变更立即生效。")
		}).Style(caption)
	})
}
