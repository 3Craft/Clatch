package ui

import (
	"net/netip"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) inspectIP(ip netip.Addr) {
	if !ip.Is4() || m.Control.State().Locked() {
		return
	}
	m.address.Set(ip.String())
	m.Navigate(Overview)
	if m.Reveal != nil {
		m.Reveal()
	}
	if !m.Control.State().Linux {
		m.Control.Request(client.ExplainAddress, ip.String())
	}
}

func connectionHint(l i18n.Locale, st *client.State) string {
	t := l.Text
	switch {
	case st.Status.CanResume:
		return t("Resume protection to check the connection and look up addresses.", "恢复防护后可检查连接和查询地址。")
	case st.Busy == client.CheckConnection:
		return t("Testing proxy access, direct access and DNS…", "正在检查代理访问、直连访问和域名解析…")
	case st.Health.DNS == "failed":
		return t("DNS failed. Check your network and DNS settings first.", "域名解析失败，请先检查网络和 DNS 设置。")
	case st.Health.Proxy == "failed" && st.Mac:
		return t("Proxy test failed. Look up your proxy server address below and check the allowed proxy tunnel.", "代理访问失败。请在下方查询代理服务器地址，并核对放行的代理隧道。")
	case st.Windows() && st.Health.Proxy != "ok":
		return t("Tests use www.baidu.com and ip.fm. Proxy tests require a local system proxy.", "默认检查 www.baidu.com 和 ip.fm。代理检查需要系统配置本机代理。")
	case st.Health.Direct == "failed":
		return t("Direct traffic may be blocked by design. Look up the destination below.", "直连失败可能符合防护规则，可在下方查询目标地址。")
	case !st.CheckedAt.IsZero() && (st.Health.Proxy == "" || st.Health.DNS == "" || st.Health.Direct == ""):
		return t("Untested means there was too little evidence to tell.", "“未检查”表示缺少足够信息，无法判断是否连通。")
	}
	return t("Checks DNS and HTTPS using www.baidu.com and ip.fm by default.", "默认通过 www.baidu.com 和 ip.fm 检查 DNS 和 HTTPS 连接。")
}

func (m *Model) lookupBusy() bool {
	st := m.state.Get()
	return st.Inspecting || !st.Can(client.ExplainAddress)
}

func (m *Model) lookupSection(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Background(faint), s.Radius(12), s.Padding(16), s.Gap(10)).Children(func() {
		ui.Text(t("Can this address connect directly?", "这个地址能直连吗？")).Style(heading)
		m.lookup(l, st)
	})
}

func (m *Model) lookup(l i18n.Locale, st *client.State) {
	t := l.Text
	placeholder := t("One IPv4 address, e.g. 192.0.2.8", "单个 IPv4 地址，例如 192.0.2.8")
	label := t("Destination IPv4", "目标 IPv4")
	if st.Mac {
		placeholder = t("IPv4 address or domain", "IPv4 地址或域名")
		label = t("IPv4 address or domain", "IPv4 地址或域名")
	}
	invalid := ui.NewSignal(false)
	ui.Watch(m.address.Get, func(_, _ string) {
		invalid.Set(false)
	})
	disabled := func() bool {
		return m.lookupBusy() || strings.TrimSpace(m.address.Get()) == ""
	}
	submit := func() {
		value := m.address.Peek()
		if m.lookupBusy() || strings.TrimSpace(value) == "" {
			return
		}
		host := m.Control.LookupHost(value)
		invalid.Set(host == "")
		if host == "" {
			return
		}
		if _, err := netip.ParseAddr(host); err == nil {
			m.Control.Request(client.ExplainAddress, host)
		} else {
			m.Control.DiagnoseNode(host, false)
		}
	}
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.TextInput(m.address).Placeholder(placeholder).OnSubmit(submit).Ref(&m.query).Label(label).Style(grow)
		ui.PrimaryButton(t("Look up", "查询")).Disabled(disabled).OnClick(submit)
	})
	ui.Show(func() bool { return invalid.Get() && !m.state.Get().Inspecting }, func() {
		ui.Text(l.LookupInput(st.Mac)).Style(caption, s.TextColor(s.Palette.Danger))
	}, func() {
		ui.Text(func() string {
			switch {
			case m.state.Get().Inspecting && m.state.Get().LookupAddress == m.Control.LookupHost(m.address.Get()) && m.state.Get().LookupAddress != "":
				return t("Checking addresses and system rules…", "正在检查地址和系统规则…")
			case st.Mac:
				if ip, err := netip.ParseAddr(strings.TrimSpace(m.address.Get())); err == nil && ip.Is4() {
					return t("Checks the current rules without connecting to this address.", "仅查询当前直连规则，不会连接这个地址。")
				}
				return t("Domains use system DNS. The result describes direct access rules only.", "域名通过系统 DNS 解析。结果只表示规则是否允许直连，无法判断网站能否打开。")
			case st.Windows():
				return t("Uses the current draft, including unapplied changes.", "查询依据当前草稿，包含尚未应用的修改。")
			default:
				return t("Looking up the gateway rules requires authorization.", "查询网关当前的直连规则需要系统授权。")
			}
		}).Style(caption)
	})
	m.feedback(l, client.ExplainAddress, client.FollowNode, client.UnfollowNode, client.Add)
	ui.DynamicOn(func() *client.Explanation {
		v := m.state.Get().Explanation
		if v != nil && v.Address == strings.TrimSpace(m.address.Get()) {
			return v
		}
		return nil
	}, func(v *client.Explanation) {
		if v != nil {
			m.verdict(l, *v)
		}
	})
	if st.Mac {
		ui.DynamicOn(func() *client.RecoveryReport {
			state := m.state.Get()
			r := state.Recovery
			if state.Inspecting || r == nil || r.Host == "" || r.Host != m.Control.LookupHost(m.address.Get()) {
				return nil
			}
			return r
		}, func(r *client.RecoveryReport) {
			if r != nil {
				m.recoveryResult(l, r)
			}
		})
	}
}

func (m *Model) verdict(l i18n.Locale, v client.Explanation) {
	t := l.Text
	result := map[string]string{
		"allow_local":      t("Local address", "本机地址"),
		"allow_lan":        t("LAN access allowed", "允许局域网访问"),
		"allow_direct":     t("Direct access allowed", "允许直连"),
		"allow_diagnostic": t("Diagnostic exception", "诊断例外"),
		"deny_egress":      t("Direct access blocked", "阻止直连"),
	}[v.Decision]
	if result == "" {
		result = v.Decision
	}
	source := t("Installed rules", "系统规则")
	if !v.Live {
		source = t("Draft only", "仅依据草稿")
	}
	if v.Prefix != "" {
		source += "  ·  " + v.Prefix
	}
	background, foreground, icon := tint, accent, "check"
	if v.Decision == "deny_egress" {
		background, foreground, icon = s.Palette.Background, s.Palette.Text, "block"
	}
	ui.Row().Style(s.Padding(10, 14), s.Radius(9), s.Background(background), s.Gap(10)).Children(func() {
		ui.Box().Style(s.TextColor(foreground)).Children(func() { glyph(icon, 18) })
		ui.Text(result).Style(s.TextColor(foreground), s.FontWeight(s.Semibold))
		ui.Text(source).Style(caption)
		ui.Spacer()
		if v.Mismatch {
			ui.Text(t("Configuration differs. Verify rules.", "配置与实际规则不符，请核验。")).Style(s.TextColor(s.Palette.Danger))
		} else if v.Decision == "deny_egress" {
			if m.state.Peek().Mac && m.state.Get().Can(client.Add) {
				ui.Button(t("Allow IP…", "放行 IP…")).Disabled(m.blocked(client.Add)).OnClick(func() {
					m.Control.Request(client.Add, v.Address)
				})
			}
			ui.Button(t("Review in list", "前往直连名单")).Disabled(m.locked).OnClick(func() {
				m.bulk.Set(false)
				m.entry.Set(v.Address)
				m.Navigate(Addresses)
			})
		}
	})
}
