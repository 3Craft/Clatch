package ui

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) recoveryLink(l i18n.Locale) {
	ui.Row().Style(s.Gap(12)).Children(func() {
		ui.Text(l.Text("Network recovery", "网络自愈")).Style(heading)
		ui.Text(func() string { return l.Recovery(m.state.Get().Recovery) }).Style(caption, grow)
		ui.Button(l.Text("Diagnose & repair…", "诊断与修复…")).Disabled(m.updatingDesktop).OnClick(func() { m.Navigate(Recovery) })
	})
}

func (m *Model) recoveryPage(l i18n.Locale) {
	t := l.Text
	o := m.Options.Peek().Recovery
	node := ui.NewSignal(o.Node)
	problem := ui.NewSignal("")
	saveNode := func() bool {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(node.Peek())), ".")
		_, ipErr := netip.ParseAddr(host)
		if len(host) > 253 || strings.ContainsAny(host, "/@?#\\ \r\n\t") || (host != "" && ipErr != nil && (!strings.Contains(host, ".") || strings.Contains(host, ":"))) {
			problem.Set(t("Enter a public IPv4 or a full domain name without a port.", "请输入公网 IPv4 或完整节点域名（不含端口）。"))
			return false
		}
		opts := m.Options.Peek()
		changed := opts.Recovery.Node != host
		opts.Recovery.Node = host
		if !m.save(opts) {
			return false
		}
		if changed {
			m.Control.ConfigureRecovery(opts.Recovery)
		}
		problem.Set("")
		return true
	}
	diagnose := func() {
		if saveNode() {
			m.Control.DiagnoseNode(false)
		}
	}
	busy := func() bool { return m.locked() || m.state.Get().Inspecting }
	ui.Column().Style(s.Padding(26, 36), s.Gap(14), s.Width(s.Fill)).Children(func() {
		ui.Row().Children(func() {
			pageHeading(t("Network recovery", "网络自愈"), t("Check whether your proxy server entry address is allowed by PF. The exit IP may differ.", "检查代理服务器的入口地址是否已获 PF 放行，入口地址可能与出口 IP 不同。"))
			ui.Button(t("Back to diagnostics", "返回诊断")).OnClick(func() { m.Navigate(Diagnostics) })
		})
		m.watchService(l)
		ui.Text(t("Watch reconciles PF, tracks trusted TUN interfaces, and syncs approved node domains.", "后台守护负责核验并修复 PF、重新识别可信 TUN，并同步已授权的节点域名。")).Style(caption)
		ui.Divider()
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(t("Proxy node check", "代理节点检查")).Style(heading, grow)
			ui.Button(t("Auto-detect nodes", "自动检测节点")).Disabled(busy).OnClick(func() {
				problem.Set("")
				m.Control.DiagnoseNode(true)
			})
		})
		ui.Text(t("Auto-detection reads only local Clash / Mihomo configs from running processes or common folders. No subscription links or credentials are saved.", "自动检测仅从运行中的 Clash / Mihomo 进程或常见目录读取本地节点，不保存订阅链接或凭据。")).Style(caption)
		ui.DynamicOn(func() *client.RecoveryReport { return m.state.Get().Recovery }, func(r *client.RecoveryReport) {
			if r == nil {
				return
			}
			if r.ConfigFailed {
				ui.Text(t("No local Clash / Mihomo nodes were found. Enter a server IPv4 or domain below.", "未在运行中的 Clash / Mihomo 进程或常见配置中找到节点，请直接在下方填写。")).Style(caption)
			}
			if len(r.Nodes) > 0 {
				selected := ui.NewSignal(r.Nodes[0])
				ui.Row().Style(s.Gap(10)).Children(func() {
					ui.Select(selected, r.Nodes).Label(t("Local nodes", "本地节点")).Style(grow)
					ui.Button(t("Use node", "选用节点")).OnClick(func() { node.Set(selected.Peek()) })
				})
			}
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.TextInput(node).Placeholder(t("Server IPv4 or domain, without port", "服务器 IPv4 或域名，不含端口")).OnSubmit(diagnose).Label(t("Server", "节点地址")).Style(grow)
			ui.PrimaryButton(func() string {
				if m.state.Get().Inspecting {
					return t("Checking…", "检查中…")
				}
				return t("Check", "检查")
			}).Disabled(busy).OnClick(diagnose)
		})
		ui.Show(func() bool { return problem.Get() != "" || m.OptionsError.Get() != "" }, func() {
			ui.Text(func() string { return problem.Get() + m.OptionsError.Get() }).Style(caption, s.TextColor(s.Palette.Danger))
		})
		ui.DynamicOn(func() *client.RecoveryReport { return m.state.Get().Recovery }, func(r *client.RecoveryReport) {
			if r != nil {
				m.recoveryResult(l, r)
			}
		})
		m.feedback(l, false)
	})
}

func (m *Model) recoveryResult(l i18n.Locale, r *client.RecoveryReport) {
	t := l.Text
	ui.Column().Style(s.Background(faint), s.Padding(14), s.Gap(9), s.Radius(10)).Children(func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(l.Recovery(r)).Style(heading, grow)
			ui.Text(r.Checked.Local().Format("15:04:05")).Style(caption)
			if r.ReaderOK && !r.RulesOK && !r.Paused {
				ui.Button(t("Reload PF…", "重新加载 PF…")).Disabled(m.blocked(client.RepairRules)).OnClick(m.action(client.RepairRules))
			}
		})
		if r.Paused {
			return
		}
		label := func(ok bool) string {
			if ok {
				return " ✓"
			}
			return " —"
		}
		ui.Text(t("Default route", "默认路由") + label(r.Network) + "     " + t("Trusted TUN", "可信 TUN") + label(r.TrustedTUN) + "     PF" + label(r.RulesOK)).Style(caption)
		if r.Host != "" {
			ui.Text(t("Checked node   ", "已检测节点   ") + r.Host).Selectable().Style(caption)
		}
		for _, v := range r.Results {
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Text(v.IP).Selectable()
				ui.Spacer()
				switch v.Decision {
				case "deny_egress":
					ui.Text(t("Blocked", "被拦截")).Style(s.TextColor(s.Palette.Danger))
					if r.ReaderOK && r.RulesOK {
						ui.Button(t("Allow IP…", "放行 IP…")).Disabled(m.blocked(client.Add)).OnClick(func() { m.Control.Request(client.Add, v.IP) })
					}
				case "allow_direct":
					ui.Text(t("Allowed", "已放行")).Style(s.TextColor(accent))
				default:
					ui.Text(t("Unknown", "未知")).Style(caption)
				}
			})
		}
		if _, ok := r.Followed[r.Host]; !ok && r.Host != "" && len(r.Results) > 0 && r.ReaderOK && r.RulesOK {
			if _, err := netip.ParseAddr(r.Host); err != nil {
				ui.Row().Children(func() {
					ui.Text(t("Track future IPv4 changes with watch", "由后台守护同步后续 IPv4 变化")).Style(caption, grow)
					ui.Button(t("Follow domain…", "同步域名…")).Disabled(func() bool { return m.blocked(client.FollowNode)() || m.state.Get().Status.WatchService != "loaded" }).OnClick(func() { m.Control.Request(client.FollowNode, r.Host) })
				})
			}
		}
		for _, host := range slices.Sorted(maps.Keys(r.Followed)) {
			ui.Row().Style(s.Gap(10)).Children(func() {
				value := strings.Join(r.Followed[host], ", ")
				if value == "" {
					value = t("No address", "暂无地址")
				}
				ui.Text(host+"  →  "+value).Selectable().Style(caption, grow)
				ui.Button(t("Stop sync…", "停止同步…")).Disabled(m.blocked(client.UnfollowNode)).OnClick(func() { m.Control.Request(client.UnfollowNode, host) })
			})
		}
		ui.Text(t("A matching rule cannot prove the upstream server is reachable.", "规则放行不代表远端服务器一定可达。")).Style(caption)
	})
}
