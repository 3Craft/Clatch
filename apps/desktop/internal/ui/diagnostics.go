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
	m.Navigate(Diagnostics)
	if m.Reveal != nil {
		m.Reveal()
	}
	if !m.Control.State().Linux {
		m.Control.Request(client.ExplainAddress, ip.String())
	}
}

func (m *Model) diagnostics(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Padding(26, 36), s.Gap(15), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(12)).Children(func() {
			pageHeading(t("Diagnostics", "诊断"), t("Check connectivity separately from the installed rules.", "连接检查与防护规则核验相互独立。"))
			ui.Text(func() string {
				when := m.state.Get().CheckedAt
				if when.IsZero() {
					return ""
				}
				return t("Checked  ", "检查于  ") + when.Local().Format("15:04:05")
			}).Style(caption)
			m.checkButton(l)
		})
		m.probes(l)
		note := t("Tests use DNS and HTTPS to www.baidu.com and ip.fm by default. Missing evidence stays untested.", "默认通过 DNS 和 HTTPS 检查 www.baidu.com 和 ip.fm。缺少依据的项目保留为未检查。")
		if st.Windows() {
			note += t(" Proxy testing requires a local system proxy.", "代理检查需要系统配置本机代理。")
		}
		ui.Text(note).Style(caption)
		if !st.Linux {
			m.scoreCard(l, true)
		}
		if st.Mac {
			m.recoveryLink(l)
		}
		ui.Divider()
		ui.Text(t("Can this IP connect directly?", "这个 IP 能直连吗？")).Style(heading)
		submit := func() { m.Control.Request(client.ExplainAddress, m.address.Peek()) }
		ui.Row().Style(s.Gap(12)).Children(func() {
			ui.TextInput(m.address).Placeholder(t("Enter a single IPv4 address", "输入一个 IPv4 地址")).OnSubmit(submit).Ref(&m.query).Label(t("Destination IPv4", "目标 IPv4")).Style(grow)
			ui.Button(t("Look up", "查询")).Disabled(func() bool {
				return !m.state.Get().Can(client.ExplainAddress) || strings.TrimSpace(m.address.Get()) == ""
			}).OnClick(submit)
		})
		ui.DynamicOn(func() *client.Explanation {
			v := m.state.Get().Explanation
			if v != nil && v.Address == strings.TrimSpace(m.address.Get()) {
				return v
			}
			return nil
		}, func(v *client.Explanation) {
			if v == nil {
				if st.Windows() {
					ui.Text(t("Results describe the current draft, including unapplied changes.", "查询依据当前草稿，包含尚未应用的修改。")).Style(caption)
				}
				return
			}
			m.verdict(l, *v)
		})
		m.feedback(l, false)
		ui.Divider()
		ui.Row().Style(s.Gap(12)).Children(func() {
			ui.Text(t("System rules", "系统规则")).Style(heading)
			ui.Text(func() string { return l.Status(*m.state.Get()) }).Style(caption)
			ui.Spacer()
			if st.Windows() && !st.Admin {
				ui.Button(t("Administrator…", "管理员模式…")).OnClick(m.action(client.Elevate)).Disabled(m.locked)
			}
			ui.Button(t("Verify rules", "核验规则")).Disabled(m.blocked(client.Refresh)).OnClick(m.verify)
			if !st.Linux {
				ui.Button(l.BlockLog() + "…").OnClick(m.OpenLog).Disabled(m.locked)
			}
		})
		switch {
		case st.Mac:
			m.macDetails(l)
		case st.Linux:
			m.gatewayDetails(l)
		default:
			m.windowsDetails(l)
		}
		ui.Text(t("Public IPv6 is blocked while protection is active.", "防护生效期间，公网 IPv6 出站会被阻断。")).Style(caption)
	})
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
	ui.Row().Style(s.Padding(10, 14), s.Radius(9), s.Background(tint), s.Gap(12)).Children(func() {
		ui.Text(result).Style(s.TextColor(accent), s.FontWeight(s.Semibold))
		ui.Text(source).Style(caption)
		ui.Spacer()
		if v.Mismatch {
			ui.Text(t("Configuration differs. Verify rules.", "配置与实际规则不符，请核验。")).Style(s.TextColor(s.Palette.Danger))
		} else if v.Decision == "deny_egress" {
			ui.Button(t("Review in list", "前往直连名单")).Disabled(m.locked).OnClick(func() {
				m.bulk.Set(false)
				m.entry.Set(v.Address)
				m.Navigate(Addresses)
			})
		}
	})
}
