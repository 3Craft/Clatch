package ui

import (
	"net/netip"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func connectionHint(l i18n.Locale, st *client.State) string {
	t := l.Text
	switch {
	case st.Status.CanResume:
		return t("Resume protection to check the connection and look up addresses.", "恢复防护后可检查连接和查询地址。")
	case st.Busy == client.CheckConnection:
		return t("Testing proxy access, direct access and DNS…", "正在检查代理访问、直连访问和域名解析…")
	case st.Health.DNS == "partial":
		return t("The proxy test domain resolves. Check DNS filtering for the direct test domain, then retry.", "代理测试域名能解析，直连测试域名解析失败。请检查 DNS 过滤设置后重试。")
	case st.Health.DNS == "failed":
		return t("DNS failed. Check your network and DNS settings first.", "域名解析失败，请先检查网络和 DNS 设置。")
	case st.Health.Proxy == "failed" && st.Mac:
		return t("Proxy test failed. Look up your proxy server address below.", "代理访问失败。请在下方查询代理服务器地址。")
	case st.Windows() && !st.CheckedAt.IsZero() && st.Health.Proxy != "ok":
		return t("Proxy tests require a local system proxy.", "代理检查需要系统配置本机代理。")
	case st.Health.Direct == "failed":
		return t("Direct traffic may be blocked by design. Look up the destination below.", "直连失败可能符合防护规则，可在下方查询目标地址。")
	case !st.CheckedAt.IsZero() && (st.Health.Proxy == "" || st.Health.DNS == "" || st.Health.Direct == ""):
		return t("Untested means there was too little evidence to tell.", "“未检查”表示缺少足够信息，无法判断是否连通。")
	}
	return ""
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
	placeholder := t("One IPv4 or IPv6 address", "IPv4 或 IPv6 地址")
	label := t("Destination IP", "目标 IP")
	if st.Mac {
		placeholder = t("IP address or domain", "IP 地址或域名")
		label = t("IP address or domain", "IP 地址或域名")
	}
	invalid := ui.NewSignal(false)
	invalidFlow := ui.NewSignal(false)
	ui.Watch(func() [4]string {
		return [4]string{m.flow.transport.Get(), m.flow.port.Get(), m.flow.source.Get(), m.flow.device.Get()}
	}, func(_, _ [4]string) { invalidFlow.Set(false) })
	ui.Watch(m.address.Get, func(_, _ string) {
		invalid.Set(false)
		invalidFlow.Set(false)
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
		if ip, err := netip.ParseAddr(host); err == nil {
			flow, err := m.flow.value()
			invalidFlow.Set(err != nil)
			if err == nil {
				m.Control.ExplainFlow(ip, flow)
			}
		} else if m.flow.transport.Peek() != "IP" {
			invalidFlow.Set(true)
		} else {
			m.Control.DiagnoseNode(host, false)
		}
	}
	ui.Row().Style(s.Gap(10)).Children(func() {
		ui.TextInput(m.address).Placeholder(placeholder).OnSubmit(submit).Ref(&m.query).Label(label).Style(grow)
		ui.Select(m.flow.transport, []string{"IP", "TCP", "UDP"}).Label(t("Protocol", "协议")).Style(s.Width(84))
		ui.PrimaryButton(t("Look up", "查询")).Disabled(disabled).OnClick(submit)
	})
	m.connectionFields(l, st)
	ui.Show(invalidFlow.Get, func() {
		ui.Text(t("For TCP or UDP, enter a numeric IP, port 1 to 65535 and an optional valid interface.", "TCP 或 UDP 需要 IP 地址和 1 至 65535 的端口，接口名可选。")).Style(caption, s.TextColor(s.Palette.Danger))
	})
	ui.Show(func() bool { return invalid.Get() && !m.state.Get().Inspecting }, func() {
		ui.Text(l.LookupInput(st.Mac)).Style(caption, s.TextColor(s.Palette.Danger))
	}, func() {
		ui.Text(func() string {
			switch {
			case m.state.Get().Inspecting && m.state.Get().LookupAddress == m.Control.LookupHost(m.address.Get()) && m.state.Get().LookupAddress != "":
				return t("Checking addresses and system rules…", "正在检查地址和系统规则…")
			case st.Mac:
				if _, err := netip.ParseAddr(strings.TrimSpace(m.address.Get())); err == nil {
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
	ui.DynamicOn(m.displayedExplanation, func(v *client.Explanation) {
		if v != nil {
			m.verdict(l, *v)
		}
	})
	if st.Mac {
		ui.DynamicOn(func() *client.RecoveryReport {
			state := m.state.Get()
			r := state.Recovery
			if m.flow.transport.Get() != "IP" || state.Inspecting || r == nil || r.Host == "" || r.Host != m.Control.LookupHost(m.address.Get()) {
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
	labels := map[string]string{
		"deny_lan_dns":       t("LAN DNS blocked", "局域网 DNS 已阻断"),
		"deny_ipv6":          t("IPv6 blocked", "IPv6 已阻断"),
		"allow_dns_upstream": t("DNS upstream exception", "指定 DNS 上游例外"),
		"allow_loopback":     t("Loopback allowed", "允许回环流量"),
		"allow_tun":          t("Trusted tunnel", "可信隧道"),
		"allow_dhcp":         t("DHCP allowed", "允许 DHCP"),
		"allow_awdl":         t("AWDL allowed", "允许 AWDL"),
		"conditional":        t("More details needed", "需要更多连接信息"),
		"out_of_scope":       t("Outside guarded uplinks", "不在受保护的出口范围内"),
		"allow_local":        t("Local address", "本机地址"),
		"allow_lan":          t("LAN access allowed", "允许局域网访问"),
		"allow_direct":       t("Direct access allowed", "允许直连"),
		"allow_diagnostic":   t("Diagnostic exception", "诊断例外"),
		"deny_egress":        t("Direct access blocked", "阻止直连"),
	}
	result := labels[v.Decision]
	if result == "" {
		result = v.Decision
	}
	source := t("TCX policy", "TCX 策略")
	if m.state.Peek().Mac {
		source = t("PF table + configuration", "PF 直连表与配置")
		if v.Flow.TunnelInterface() {
			source = t("PF tunnel + configuration", "PF 隧道与配置")
		}
	}
	if !v.Live {
		source = t("Draft, protected adapters", "草稿，受保护网卡")
	}
	if v.Prefix != "" {
		source += "   " + v.Prefix
	}
	background, foreground, icon := tint, accent, "check"
	if strings.HasPrefix(v.Decision, "deny_") || v.Decision == "conditional" || v.Decision == "out_of_scope" {
		background, foreground, icon = s.Palette.Background, s.Palette.Text, "block"
	}
	ui.Row().Style(s.Padding(10, 14), s.Radius(9), s.Background(background), s.Gap(10)).Children(func() {
		ui.Box().Style(s.TextColor(foreground)).Children(func() { glyph(icon, 18) })
		ui.Text(result).Style(s.TextColor(foreground), s.FontWeight(s.Semibold))
		ui.Text(source).Style(caption)
		ui.Spacer()
	})
	var origins []string
	if v.Origins.Static {
		origins = append(origins, t("Static list", "静态名单"))
	}
	if v.Origins.GeoIP {
		origins = append(origins, "GeoIP")
	}
	if v.Origins.Node {
		origins = append(origins, t("Synced node", "节点域名同步"))
	}
	if v.Origins.Loopback {
		origins = append(origins, t("Loopback", "回环地址"))
	}
	if len(origins) > 0 {
		ui.Text(t("Configured grants  ", "配置中的授权来源  ") + strings.Join(origins, t(", ", "、"))).Style(caption)
	}
	if v.Mismatch {
		ui.Text(t("Configuration differs. Verify rules.", "配置与实际规则不符，请核验。")+"  "+labels[v.ConfigDecision]+"  "+v.ConfigPrefix).Style(caption, s.TextColor(s.Palette.Danger))
		return
	}
	if v.LANDNSRestricted || v.Decision == "deny_lan_dns" {
		ui.Text(t("LAN DNS protection takes priority on TCP and UDP ports 53 and 853, including over direct exceptions.", "TCP 和 UDP 的 53、853 端口优先执行局域网 DNS 限制，加入直连名单也不会放行。")).Style(caption)
	}
	if v.Decision == "conditional" {
		hint := t("A port-specific exception may apply. Check the transport and both ports.", "存在特定端口的例外，请核对协议、目标和源端口。")
		if ip, err := netip.ParseAddr(v.Address); err == nil && ip.IsLoopback() {
			hint = t("Loopback is allowed on lo0. Enter a protocol, port and interface to check the connection.", "回环接口 lo0 允许本机通信。请补充协议、端口和接口进行核对。")
		}
		ui.Text(hint).Style(caption)
	}
	if !v.Live && v.Flow.Protocol != "" {
		ui.Text(t("The draft applies to all ports on protected adapters.", "当前草稿在受保护网卡上对所有端口生效。")).Style(caption)
	}
	if v.Decision == "deny_egress" && v.Flow.Protocol == "" {
		if ip, err := netip.ParseAddr(v.Address); err != nil || !ip.Is4() {
			return
		}
		ui.Row().Style(s.Gap(8)).Children(func() {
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
		})
	}
}
