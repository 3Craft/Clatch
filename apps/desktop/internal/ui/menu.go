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
			m.pause(l)
			ui.Divider()
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Button(l.Manage() + "…").Disabled(m.locked).OnClick(m.OpenList)
				ui.Spacer()
				ui.Button(l.Quit()).Disabled(m.locked).OnClick(m.Quit)
			})
		})
		m.confirm(l, false)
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
				ui.Text(func() string { return countLabel(l, len(filtered.Get()), len(m.state.Get().Networks)) }).Style(caption)
				ui.Spacer()
				ui.Button(t("Remove selected…", "移除所选条目…")).Disabled(func() bool {
					st := m.state.Get()
					_, err := client.CanonicalIPv4(selected.Get())
					return !st.Can(client.Delete) || len(st.Networks) <= 1 || err != nil || !slices.Contains(filtered.Get(), selected.Get())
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
