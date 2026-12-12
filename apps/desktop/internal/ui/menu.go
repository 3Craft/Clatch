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

func detail(label string, value func() string) {
	ui.Row().Style(s.Gap(12)).Children(func() {
		ui.Text(label).Style(caption)
		ui.Spacer()
		ui.Text(value).Style(s.FontWeight(s.Semibold), s.MaxLines(2))
	})
}

func (m *Model) Panel() {
	ui.Shortcut(0, ui.KeyEscape, m.Hide)
	m.localize(func(l i18n.Locale) {
		t := l.Text
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(18), s.Gap(12)).Children(func() {
			m.header(l, t("Protection", "网络保护"))
			ui.Column().Style(s.Background(tint), s.Radius(12), s.Padding(14), s.Gap(10)).Children(func() {
				m.status(l)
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
			})
			m.feedback(l, false)
			ui.Spacer()
			m.watchService(l)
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

func (m *Model) Whitelist() {
	search, entry, selected := ui.NewSignal(""), ui.NewSignal(""), ui.NewSignal("")
	filtered := ui.NewMemoFunc(func() []string {
		items, q := m.state.Get().Networks, strings.TrimSpace(search.Get())
		if q == "" {
			return items
		}
		var matches []string
		for _, item := range items {
			if strings.Contains(item, q) {
				matches = append(matches, item)
			}
		}
		return matches
	}, slices.Equal)
	m.localize(func(l i18n.Locale) {
		t := l.Text
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(20), s.Gap(12)).Children(func() {
			m.header(l, l.Whitelist())
			ui.Show(func() bool { return len(m.state.Get().GeoIPCodes) > 0 }, func() {
				ui.Row().Style(s.Background(tint), s.Padding(10, 12), s.Radius(8), s.Gap(10)).Children(func() {
					ui.Text(func() string { return "GeoIP " + strings.Join(m.state.Get().GeoIPCodes, ", ") }).Style(s.FontWeight(s.Semibold), s.TextColor(accent), s.Grow(1), s.MaxLines(2))
					ui.Show(func() bool { return m.state.Get().HasGeoIPUpdate() }, func() {
						ui.Button(t("Update…", "更新…")).Disabled(m.blocked(client.UpdateGeoIP)).OnClick(m.action(client.UpdateGeoIP))
					}, func() {
						ui.Text(t("Read only", "只读")).Style(caption)
					})
				})
			})
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.TextInput(search).Placeholder(t("Search addresses or networks", "搜索地址或网段")).Label(t("Search", "搜索")).Style(grow)
				ui.Button(t("Refresh", "刷新")).Disabled(m.blocked(client.List)).OnClick(m.action(client.List))
			})
			ui.Column().Style(grow, s.Background(faint), s.Radius(10), s.Padding(8)).Children(func() {
				ui.List(filtered, func(item string) string { return item }, func(item string, _ ui.ListRow) {
					ui.Text(item).Style(s.Padding(6, 10), s.FontSize(14))
				}).Select(selected).RowLabel(func(item string) string { return item }).Label(l.Whitelist()).Style(grow)
			})
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.Text(func() string {
					st := m.state.Get()
					count := countLabel(l, len(filtered.Get()), len(st.Networks))
					if len(st.GeoIPCodes) > 0 {
						return t("Custom · ", "自定义 · ") + count
					}
					return count
				}).Style(caption)
				ui.Spacer()
				ui.Button(t("Remove selected…", "移除所选条目…")).Disabled(func() bool {
					st := m.state.Get()
					_, err := client.CanonicalIPv4(selected.Get())
					return !st.Can(client.Delete) || st.LastNetwork() || err != nil || !slices.Contains(filtered.Get(), selected.Get())
				}).OnClick(func() { m.Control.Request(client.Delete, selected.Peek()) })
			})
			ui.Divider()
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.TextInput(entry).Placeholder(t("IPv4 address or CIDR", "IPv4 地址或 CIDR 网段")).Label(t("New entry", "新条目")).Disabled(m.locked).Style(grow)
				ui.PrimaryButton(t("Add…", "添加…")).Disabled(func() bool {
					_, err := client.CanonicalIPv4(entry.Get())
					return err != nil || !m.state.Get().Can(client.Add)
				}).OnClick(func() { m.Control.Request(client.Add, entry.Peek()) })
			})
			ui.Text(func() string {
				if m.state.Get().Status.CanResume {
					return t("Resume protection before editing.", "请恢复防护后再编辑。")
				}
				if _, err := client.CanonicalIPv4(entry.Get()); entry.Get() != "" && err != nil {
					return l.Feedback(client.State{Problem: client.ErrInput})
				}
				return t("Changes take effect immediately after authorization.", "管理员授权后，白名单变更立即生效。")
			}).Style(caption)
			m.feedback(l, true)
		})
		m.confirm(l, true)
	})
}
