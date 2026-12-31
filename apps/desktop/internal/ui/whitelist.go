package ui

import (
	"maps"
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
	if st.Windows() {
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

func (m *Model) whitelistPage(l i18n.Locale) {
	t := l.Text
	ui.Column().Style(grow, s.Padding(18, 36), s.Gap(9)).Children(func() {
		ui.Row().Style(s.Gap(12)).Children(func() {
			info := t("Only allow addresses you trust. All apps can reach them directly.", "名单内的地址可被所有应用直连。只添加你信任的地址。")
			if m.state.Peek().Linux {
				info = t("Devices using the gateway can reach these addresses directly.", "使用此网关的设备可以直接访问名单内的地址。")
			}
			pageHeading(l.Whitelist(), info)
			if m.state.Peek().CanDiscoverNodes {
				ui.Button(t("Import from local proxy…", "从本机代理导入…")).Disabled(func() bool {
					return m.locked() || m.state.Get().DiscoveringNodes
				}).OnClick(m.openNodeImport)
			}
			if m.state.Peek().Windows() {
				ui.Show(func() bool { return !m.bulk.Get() }, func() {
					ui.Button(t("Bulk edit", "批量编辑")).Disabled(m.readOnly).OnClick(func() { m.bulk.Set(true) })
				})
			}
		})
		m.geoIP(l)
		ui.Show(m.bulk, func() { m.bulkEditor(l, m.search, func() { m.bulk.Set(false) }) }, func() {
			m.entryList(l, m.search, m.entry, m.selected)
		})
		if m.state.Peek().Mac {
			m.followedDomains(l)
		}
		if m.state.Peek().Windows() {
			ui.Show(func() bool { return m.state.Get().Edited() }, func() {
				ui.Row().Style(s.Gap(8)).Children(func() {
					ui.Text(t("Changes have not been applied.", "白名单更改尚未生效。")).Style(caption, grow)
					m.applyButton(l)
				})
			})
		}
		m.feedback(l)
	})
}

func (m *Model) followedDomains(l i18n.Locale) {
	t := l.Text
	key := func() string {
		st := m.state.Get()
		if len(st.FollowedNodes) == 0 {
			return ""
		}
		var b strings.Builder
		if st.Status.WatchService != "loaded" {
			b.WriteString("stopped:")
		}
		for _, host := range slices.Sorted(maps.Keys(st.FollowedNodes)) {
			b.WriteString(host)
			b.WriteByte('=')
			b.WriteString(strings.Join(st.FollowedNodes[host], ","))
			b.WriteByte(';')
		}
		return b.String()
	}
	ui.Show(func() bool { return len(m.state.Get().FollowedNodes) > 0 }, func() {
		ui.Divider()
		ui.Column().Style(s.Gap(8)).Children(func() {
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Text(t("Synced proxy domains", "自动同步的节点域名")).Style(heading)
				ui.Spacer()
				ui.Text(t("Updated by the background guard via DNS", "由后台守护按 DNS 解析更新")).Style(caption)
			})
			// Keep the direct list usable when several domains are synced.
			ui.ScrollView().Style(s.MaxHeight(84), s.Width(s.Fill)).Children(func() {
				ui.DynamicOn(key, func(string) {
					st := m.state.Peek()
					stopped := st.Status.WatchService != "loaded"
					for _, host := range slices.Sorted(maps.Keys(st.FollowedNodes)) {
						h := host
						ips := strings.Join(st.FollowedNodes[h], ", ")
						if ips == "" {
							ips = t("No address", "暂无地址")
						}
						if stopped {
							ips += t(" (sync stopped)", "（后台守护未运行）")
						}
						ui.Row().Style(s.Gap(10)).Children(func() {
							ui.Text(h+"  →  "+ips).Selectable().Style(caption, grow)
							ui.Button(t("Stop sync…", "停止同步…")).Disabled(m.blocked(client.UnfollowNode)).OnClick(func() {
								m.Control.Request(client.UnfollowNode, h)
							})
						})
					}
				})
			})
		})
	})
}

func (m *Model) geoIP(l i18n.Locale) {
	t := l.Text
	ui.Show(func() bool { return len(m.state.Get().GeoIPCodes) > 0 || m.state.Get().CanImportCN() }, func() {
		ui.Row().Style(s.Background(tint), s.Padding(10, 12), s.Radius(8), s.Gap(10)).Children(func() {
			ui.Text(func() string {
				if m.state.Get().CanImportCN() {
					return "GeoIP CN"
				}
				return "GeoIP " + strings.Join(m.state.Get().GeoIPCodes, ", ")
			}).Style(s.FontWeight(s.Semibold), s.TextColor(accent), s.Grow(1), s.MaxLines(2))
			if m.state.Peek().Windows() {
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
				ui.Show(func() bool { return m.state.Get().CanImportCN() }, func() {
					ui.Text(t("Not imported", "未导入")).Style(caption)
					ui.Button(t("Download…", "下载…")).Disabled(m.blocked(client.UpdateGeoIP)).OnClick(m.action(client.UpdateGeoIP))
				}, func() {
					ui.Button(t("Update…", "更新…")).Disabled(m.blocked(client.UpdateGeoIP)).OnClick(m.action(client.UpdateGeoIP))
				})
			}, func() {
				ui.Text(t("Read only", "只读")).Style(caption)
			})
		})
	})
}

func (m *Model) entryList(l i18n.Locale, search, entry *ui.Signal[string], selected *ui.Signal[whitelistRow]) {
	t := l.Text
	immediate := !m.state.Peek().Windows()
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
				if immediate && m.state.Get().Networks == nil {
					return t("Refresh to read the installed list.", "点击刷新以读取当前名单。")
				}
				if immediate || len(m.state.Get().WindowsCN) > 0 {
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
			return !st.Can(client.Delete) || immediate && st.LastNetwork() || err != nil || !slices.Contains(filtered.Get(), selected.Get())
		}).OnClick(func() { m.Control.Request(client.Delete, selected.Peek().text) })
	})
	ui.Divider()
	ui.Show(func() bool {
		st := m.state.Get()
		return st.Mac && st.Status.State == "inactive"
	}, func() {
		ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
			ui.Text(t("Add servers in Setup to try them with automatic rollback.", "请在启用向导中补充节点，试用到期会自动回滚防护。")).Style(caption, grow)
			ui.PrimaryButton(t("Open setup", "打开启用向导")).Disabled(m.locked).OnClick(func() { m.Navigate(Setup) })
		})
	}, func() {
		m.entryEditor(l, search, entry)
	})
}

func (m *Model) entryEditor(l i18n.Locale, search, entry *ui.Signal[string]) {
	t := l.Text
	immediate := !m.state.Peek().Windows()
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.TextInput(entry).Placeholder(t("IPv4 address or CIDR", "IPv4 地址或 CIDR 网段")).Label(t("New entry", "新条目")).Disabled(m.blocked(client.Add)).Style(grow)
		add := t("Add…", "添加…")
		if !immediate {
			add = t("Add", "添加")
		}
		ui.PrimaryButton(add).Disabled(func() bool {
			_, err := client.CanonicalIPv4(entry.Get())
			return err != nil || !m.state.Get().Can(client.Add)
		}).OnClick(func() {
			m.Control.Request(client.Add, entry.Peek())
			if st := m.Control.State(); !immediate && st.Problem == nil && st.Covered == "" {
				entry.Set("")
				search.Set("")
			}
		})
	})
	ui.Show(func() bool {
		_, err := client.CanonicalIPv4(entry.Get())
		return immediate || !m.state.Get().Edited() || entry.Get() != "" && err != nil
	}, func() {
		ui.Text(func() string {
			if m.state.Get().Status.CanResume {
				return t("Resume protection before editing.", "请恢复防护后再编辑。")
			}
			if _, err := client.CanonicalIPv4(entry.Get()); entry.Get() != "" && err != nil {
				return l.Feedback(client.State{Problem: client.ErrInput})
			}
			if !immediate {
				return t("Review and apply changes to update protection.", "修改后需确认并应用，白名单才会生效。")
			}
			return t("Changes take effect immediately after authorization.", "管理员授权后，白名单变更立即生效。")
		}).Style(caption)
	})
}
