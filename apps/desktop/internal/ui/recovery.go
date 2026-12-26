package ui

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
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
		ui.Button(l.Text("Diagnose & repair…", "诊断与修复…")).OnClick(func() { m.Navigate(Recovery) })
	})
}

func (m *Model) recoveryPage(l i18n.Locale) {
	t := l.Text
	o := m.Options.Peek().Recovery.Defaults()
	monitor := ui.NewSignal(o.Monitor)
	reconnect := ui.NewSignal(o.FastReconnect)
	observe := ui.NewSignal(o.ObserveNodes)
	node, path := ui.NewSignal(o.Node), ui.NewSignal(o.ConfigPath)
	problem := ui.NewSignal("")
	history := ui.NewSignal(false)
	numbers := []struct {
		label string
		value *int
		field *ui.Signal[string]
	}{
		{t("Proxy port", "代理端口"), &o.Port, nil},
		{t("Interval (s)", "间隔（秒）"), &o.Interval, nil},
		{t("Settle (s)", "等待（秒）"), &o.Settle, nil},
		{t("Failures", "失败次数"), &o.Failures, nil},
	}
	save := func() bool {
		for _, n := range numbers {
			*n.value, _ = strconv.Atoi(strings.TrimSpace(n.field.Peek()))
		}
		o.Monitor = monitor.Peek()
		o.FastReconnect = reconnect.Peek()
		o.ObserveNodes = observe.Peek()
		o.Node = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(node.Peek())), ".")
		o.ConfigPath = strings.TrimSpace(path.Peek())
		_, ipErr := netip.ParseAddr(o.Node)
		if !o.Valid() || len(o.Node) > 253 || strings.ContainsAny(o.Node, "/@?#\\ \r\n\t") || (o.Node != "" && ipErr != nil && (!strings.Contains(o.Node, ".") || strings.Contains(o.Node, ":"))) || strings.Contains(o.ConfigPath, "://") {
			problem.Set(t("Check the node, path, port, interval (10–600), delay (1–30) and failures (1–10).", "请检查节点、本地路径、端口、间隔（10–600）、等待（1–30）与失败次数（1–10）。"))
			return false
		}
		opts := m.Options.Peek()
		changed := opts.Recovery != o
		opts.Recovery = o
		if !m.save(opts) {
			return false
		}
		if changed {
			m.Control.ConfigureRecovery(o)
		}
		problem.Set("")
		return true
	}
	busy := func() bool { return m.locked() || m.state.Get().Inspecting }
	ui.Column().Style(s.Padding(22, 34), s.Gap(12), s.Width(s.Fill)).Children(func() {
		ui.Row().Children(func() {
			pageHeading(t("Network recovery", "网络自愈"), t("Check the proxy server address. The exit IP may differ.", "检查代理服务器的入口地址，可能与出口 IP 不同。"))
			ui.Button(t("Back to diagnostics", "返回诊断")).OnClick(func() { m.Navigate(Diagnostics) })
		})
		m.watchService(l)
		ui.Text(t("Watch reconciles PF and trusted TUN interfaces. Domain sync needs the updated CLI, reader and running watch service.", "后台守护负责核验并修复 PF、重新识别可信 TUN。域名同步需要新版 CLI、只读服务及已运行的后台守护。")).Style(caption)
		ui.Row().Style(s.Gap(12)).Children(func() {
			label := t("Reconnect Clash Verge on network switches", "切换网络时快速重连 Clash Verge")
			ui.Text(label).Style(grow)
			ui.Switch(reconnect, "").Label(label)
		})
		ui.Text(t("While Clatch runs, close idle proxy TCP sessions on the old IPv4 path. This may interrupt working sessions. Apps must retry.", "Clatch 运行期间，关闭旧 IPv4 出口上暂无流量的代理 TCP 连接。仍可用的会话也可能中断，需由应用重试。")).Style(caption)
		ui.Show(func() bool { return m.Options.Get().Recovery.FastReconnect }, func() {
			ui.Text(func() string { return l.Reconnect(m.state.Get()) }).Style(caption)
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.TextInput(path).Placeholder(t("Optional local YAML path · blank for common locations", "可选填本机 YAML 路径，留空查找常见配置")).Label(t("Config path", "配置路径")).Style(grow)
			ui.Button(t("Read nodes", "读取节点")).Disabled(busy).OnClick(func() {
				if save() {
					m.Control.DiagnoseNode(true)
				}
			})
		})
		ui.Text(t("Only local Clash / Mihomo files are read. No subscription links or credentials are saved.", "仅读取本地 Clash / Mihomo 文件，不保存订阅链接或凭据。手动指定节点优先。")).Style(caption)
		ui.Row().Children(func() {
			label := t("When no server is entered, match local TCP connections to configured node IPs on each check", "节点留空时，每次诊断从本地配置和 TCP 连接中识别候选 IP")
			ui.Text(label).Style(grow)
			ui.Switch(observe, "").Label(label)
		})
		ui.DynamicOn(func() *client.RecoveryReport { return m.state.Get().Recovery }, func(r *client.RecoveryReport) {
			if r == nil {
				return
			}
			if r.ConfigFailed {
				ui.Text(t("No usable nodes. Check the path or enter one manually.", "未读取到可用节点，请检查路径或手动填写。")).Style(caption)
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
			ui.TextInput(node).Placeholder(t("Server IPv4 or domain, without port", "服务器 IPv4 或域名，不含端口")).Label(t("Server", "节点地址")).Style(grow)
			ui.PrimaryButton(func() string {
				if m.state.Get().Inspecting {
					return t("Checking…", "诊断中…")
				}
				return t("Save & diagnose", "保存并诊断")
			}).Disabled(busy).OnClick(func() {
				if save() {
					m.Control.DiagnoseNode(false)
				}
			})
		})
		ui.Show(func() bool { return problem.Get() != "" || m.OptionsError.Get() != "" }, func() {
			ui.Text(func() string { return problem.Get() + m.OptionsError.Get() }).Style(caption, s.TextColor(s.Palette.Danger))
		})
		ui.DynamicOn(func() *client.RecoveryReport { return m.state.Get().Recovery }, func(r *client.RecoveryReport) {
			if r != nil {
				m.recoveryResult(l, r, history)
			}
		})
		m.feedback(l, false)
		ui.Divider()
		ui.Row().Children(func() {
			label := t("Monitor network changes and wake while the app is running", "运行期间监测网络切换和休眠唤醒")
			ui.Text(label).Style(grow)
			ui.Switch(monitor, "").Label(label)
		})
		ui.Row().Style(s.Gap(12)).Children(func() {
			for i := range numbers {
				n := &numbers[i]
				n.field = ui.NewSignal(strconv.Itoa(*n.value))
				ui.Column().Style(grow, s.Gap(5)).Children(func() {
					ui.Text(n.label).Style(caption)
					ui.TextInput(n.field).Label(n.label).Style(s.Width(s.Fill))
				})
			}
		})
		ui.Row().Style(s.Gap(8)).Children(func() {
			ui.Text(t("Checks local routes, loopback port, node DNS and PF. Turn on alerts in Settings. Stop each domain separately.", "检查本机路由、回环端口、节点 DNS 和 PF。通知可在设置中开启。关闭监测不会取消已授权的域名。")).Style(caption, grow)
			ui.Button(t("Save & return", "保存并返回")).Disabled(busy).OnClick(func() {
				if save() {
					m.Navigate(Diagnostics)
				}
			})
		})
	})
}

func (m *Model) recoveryResult(l i18n.Locale, r *client.RecoveryReport, history *ui.Signal[bool]) {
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
		ui.Text(t("Default route", "默认路由") + label(r.Network) + "     " + t("Proxy port", "代理端口") + label(r.LocalProxy) + "     " + t("Trusted TUN", "可信 TUN") + label(r.TrustedTUN) + "     PF" + label(r.RulesOK)).Style(caption)
		if r.Observed {
			ui.Text(t("Observed candidates only. Confirm the actual server before allowing it.", "以下仅为匹配到的候选节点，放行前请核对实际服务器。")).Style(caption)
		}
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
		if len(r.History) > 0 {
			ui.Button(t("Recent recoveries and updates", "最近恢复与更新记录")).OnClick(func() { history.Set(!history.Peek()) })
			ui.Show(history.Get, func() {
				for _, event := range r.History {
					label := event.When.Local().Format("01/02 15:04:05")
					if event.RulesRestored {
						label += t("   PF verified again", "   PF 重新通过核验")
					}
					if event.AddressesUpdated {
						label += t("   Node addresses updated", "   节点地址已更新")
					}
					ui.Text(label).Style(caption)
				}
			})
		}
		ui.Text(t("A local port or rule match cannot prove the upstream is reachable.", "端口可用或规则放行不代表远端可达。")).Style(caption)
	})
}
