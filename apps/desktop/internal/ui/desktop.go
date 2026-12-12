package ui

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// The Windows guard covers all adapters. Only verified reports can supply
// installed rule counts. A draft or offline plan says nothing about WFP.
func (m *Model) windowsDetails(l i18n.Locale) {
	t := l.Text
	detail(t("Packet filter", "包过滤器"), func() string { return "Windows (WFP)" })
	detail(t("Protection scope", "防护范围"), func() string { return t("All adapters", "所有网卡") })
	detail(t("Direct networks", "直连网段"), func() string {
		st := m.state.Get()
		if st.Status.State == "healthy" && st.Status.Verify != nil {
			return strconv.Itoa(st.Status.Verify.ExpectedNetworks)
		}
		return "—"
	})
}

func (m *Model) windowsControls(l i18n.Locale) {
	t := l.Text
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Text(func() string {
			if m.state.Get().Edited() {
				return t("Review the whitelist before applying your changes.", "白名单有改动，请核对后再应用。")
			}
			return t("Local HTTP/SOCKS proxy. Allow the remote server IP first.", "本机 HTTP/SOCKS 代理需放行远端 IP。")
		}).Style(caption, grow)
		if m.state.Peek().Admin {
			ui.Text(t("Administrator", "管理员模式")).Style(caption)
		} else {
			ui.Button(t("Administrator…", "管理员模式…")).Disabled(m.blocked(client.Elevate)).OnClick(m.action(client.Elevate))
		}
	})
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Button(t("Remove protection…", "解除保护…")).Disabled(m.blocked(client.Disable)).OnClick(m.action(client.Disable))
		ui.Spacer()
		m.applyButton(l, false)
	})
}

func (m *Model) applyButton(l i18n.Locale, list bool) {
	ui.PrimaryButton(func() string {
		st := m.state.Get()
		if st.Edited() {
			return l.Text("Apply changes…", "应用更改…")
		}
		if st.Status.State == "healthy" {
			return l.Text("Reapply rules…", "重新应用规则…")
		}
		return l.Text("Enable protection…", "启用保护…")
	}).Disabled(m.blocked(client.Apply)).OnClick(func() {
		// An unelevated Apply turns into Elevate. Keep either confirmation
		// in the window that initiated the request.
		m.listApply = list
		m.Control.Request(client.Apply, "")
	})
}

func (m *Model) bulkEditor(l i18n.Locale, query *ui.Signal[string], done func()) {
	draft := ui.NewSignal(m.state.Peek().Draft)
	ui.Watch(func() string { return m.state.Get().Draft }, func(v, _ string) { draft.Set(v) })
	ui.Watch(draft.Get, func(v, _ string) { m.Control.Edit(v) })
	t := l.Text
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Text(t("One IPv4 address or CIDR per line", "每行一个 IPv4 地址或 CIDR 网段")).Style(caption)
		ui.Spacer()
		ui.Button(t("Back to list", "返回列表")).Disabled(m.locked).OnClick(done)
	})
	area := ui.TextArea(draft).ReadOnly(m.readOnly)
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
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.TextInput(query).Placeholder(t("IPv4 or CIDR", "IPv4 或 CIDR")).OnSubmit(find).Label(t("Search", "搜索")).Ref(&m.query).Style(grow)
		ui.Button(t("Find next", "查找下一个")).Disabled(func() bool { return strings.TrimSpace(query.Get()) == "" }).OnClick(find)
	})
	ui.Show(missing, func() { ui.Text(t("No matching entry.", "没有匹配条目。")).Style(caption) })
	ui.Text(func() string { return t("Configuration · ", "配置文件 · ") + m.state.Get().Source }).Selectable().Style(caption, s.MaxLines(2))
}
