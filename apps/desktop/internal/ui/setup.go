package ui

import (
	"net/netip"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) setup(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Padding(26, 36), s.Gap(18), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			pageHeading(t("Set up protection", "启用防护"), t("Stay at the local console. Network access can be interrupted.", "请在本机操作，启用时可能中断网络连接。"))
			ui.Button(t("Setup guide", "安装指南")).Style(plain).OnClick(m.Guide)
			ui.Button(t("Verify rules", "核验规则")).OnClick(m.verify).Disabled(m.blocked(client.Refresh))
		})
		ui.Divider()
		ui.DynamicOn(func() string { return m.state.Get().Status.State }, func(state string) {
			switch state {
			case "pending":
				m.trial(l)
			case "degraded", "healthy", "paused":
				ui.Text(func() string { return l.Status(*m.state.Get()) }).Style(heading)
				ui.Text(t("Review existing protection before making changes.", "已检测到现有防护，请先查看当前规则。")).Style(caption)
				ui.Row().Style(s.Gap(10)).Children(func() {
					ui.PrimaryButton(t("Back to overview", "返回概览")).OnClick(func() { m.Navigate(Overview) })
					ui.Button(t("Diagnostics", "诊断")).OnClick(func() { m.Navigate(Diagnostics) })
				})
			default:
				ui.Text(t("1   Prepare the connection", "1   准备网络连接")).Style(heading)
				switch {
				case st.Linux:
					ui.Text(t("Ask the gateway administrator to prepare /root/gateway-profile.json. The installer uses /root/clatch-install for recovery. The preview requests system permission.", "请网关管理员准备 /root/gateway-profile.json。安装器使用 /root/clatch-install 保存恢复资料，预览时需要系统授权。")).Selectable()
				case st.Windows():
					ui.Text(t("Use a local HTTP or SOCKS proxy. Add its remote server IPv4 address to the draft first. Include any DNS and LAN addresses you need.", "请使用本机 HTTP 或 SOCKS 代理。先把代理服务器的远端 IPv4 加入草稿，并补齐所需的 DNS 和局域网地址。"))
				default:
					ui.Text(t("Install the matching Clatch command line tool and read-only service. Connect your TUN proxy. For a new policy, enter its remote IPv4. Leave blank to use an existing configuration.", "请先安装配套的 Clatch 命令行工具和只读服务，连接 TUN 代理。新建策略时填写代理服务器的远端 IPv4，已有配置可留空。"))
				}
				if !st.Linux && !(st.Mac && state == "inactive") {
					ui.Row().Style(s.Gap(8)).Children(func() {
						ui.TextInput(m.proxy).Placeholder(t("Remote IPv4 address", "远端 IPv4 地址")).Label(t("Proxy server IPv4", "代理服务器 IPv4")).Style(grow).Disabled(m.locked)
						if st.Windows() {
							ui.Button(t("Add to draft", "加入草稿")).Disabled(func() bool {
								ip, err := netip.ParseAddr(strings.TrimSpace(m.proxy.Get()))
								return !m.state.Get().Can(client.Add) || err != nil || !ip.Is4()
							}).OnClick(func() {
								m.Control.Request(client.Add, m.proxy.Peek())
								if m.Control.State().Problem == nil {
									m.proxy.Set("")
								}
							})
						}
					})
				}
				ui.Text(t("2   Review before enabling", "2   核对生效范围")).Style(heading)
				if st.Windows() {
					ui.Text(func() string {
						return l.WindowsScope(*m.state.Get()) + t(". Rules apply immediately with no automatic rollback. Review the full list in the confirmation dialog.", "。确认后立即生效，不会自动回滚。请在确认框中核对完整名单。")
					}).Style(caption)
					ui.Row().Style(s.Gap(10)).Children(func() {
						ui.Button(t("Review draft", "查看草稿")).OnClick(func() { m.Navigate(Addresses) })
						ui.Show(func() bool { return strings.TrimSpace(m.proxy.Get()) == "" }, func() { m.applyButton(l) }, func() {
							ui.Text(t("Add or clear the address first.", "请先加入草稿或清空输入。")).Style(caption)
						})
					})
				} else {
					ui.Text(t("Preview the changes, then start a 10-minute trial. Check connectivity and confirm before the deadline to keep protection.", "先预览变更，确认后试用 10 分钟。检查连接和常用应用，在到期前确认保留。")).Style(caption)
					ui.Row().Children(func() {
						ui.PrimaryButton(t("Preview changes", "预览变更")).Disabled(m.blocked(client.PlanInstall)).OnClick(func() {
							value := m.proxy.Peek()
							if st.Linux || state == "inactive" {
								value = ""
							}
							m.Control.Request(client.PlanInstall, value)
						})
					})
				}
			}
		})
		m.feedback(l, false)
	})
}

func (m *Model) trial(l i18n.Locale) {
	t := l.Text
	ui.Text(t("Trial in progress", "正在试用防护")).Style(heading)
	ui.Show(func() bool { return m.state.Get().Status.ExternalTrial }, func() {
		ui.Text(t("Managed outside this app. Use the original installer to confirm or roll back.", "本次试用由外部安装工具管理，请使用原工具确认或回滚。"))
	}, func() {
		ui.Text(t("Run the connection check and test your apps. Unconfirmed trials are scheduled to roll back.", "请先检查连接，再实际测试常用应用。未确认的试用到期后将尝试自动回滚。"))
		m.probes(l)
		ui.Row().Style(s.Gap(10)).Children(func() {
			m.checkButton(l)
			ui.Button(t("Keep protection…", "保留防护…")).Disabled(m.blocked(client.KeepTrial)).OnClick(m.action(client.KeepTrial))
			ui.Spacer()
			ui.Button(t("Roll back…", "立即回滚…")).Disabled(m.blocked(client.RollbackTrial)).OnClick(m.action(client.RollbackTrial))
		})
		ui.Show(func() bool { return m.state.Get().Status.Verify == nil }, func() {
			ui.Text(t("Rules are unverified. Verify them again or roll back.", "规则尚未通过核验，请重新核验或立即回滚。")).Style(s.TextColor(s.Palette.Danger))
		})
	})
}
