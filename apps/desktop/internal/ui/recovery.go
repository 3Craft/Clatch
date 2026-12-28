package ui

import (
	"net/netip"
	"slices"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) openNodeImport() {
	if m.locked() || m.state.Peek().Inspecting {
		return
	}
	m.nodeFilter.Set("")
	m.nodeImportOpen.Set(true)
	m.Control.DiagnoseNode("", true)
}

type nodeImportItem struct {
	node   string
	status uint8 // 0=domain, 1=synced, 2=allowed-ip, 3=blocked-ip
}

func (m *Model) nodeImportDialog(l i18n.Locale) {
	t := l.Text
	ui.Dialog(m.nodeImportOpen, func(panel ui.Element) {
		panel.Label(t("Read from local proxy config", "从本机配置读取节点")).Style(s.Width(500), s.MaxWidth(s.Percent(92)), s.Gap(12), s.Padding(20))
		ui.Text(t("Read from local proxy config", "从本机配置读取节点")).Style(heading)
		ui.Text(t("Reads server addresses from running Clash or Mihomo processes and common config folders. No subscription links or credentials are saved. Add servers manually for other proxies.", "仅从运行中的 Clash / Mihomo 进程或常见配置目录读取服务器地址，不保存订阅链接或凭据。使用其他代理时请手动添加。")).Style(caption)
		filtered := ui.NewMemoFunc(func() []nodeImportItem {
			st := m.state.Get()
			r := st.Recovery
			if r == nil || len(r.Nodes) == 0 {
				return nil
			}
			q := strings.ToLower(strings.TrimSpace(m.nodeFilter.Get()))
			var matches []nodeImportItem
			for _, node := range r.Nodes {
				if q != "" && !strings.Contains(strings.ToLower(node), q) {
					continue
				}
				var status uint8
				if _, followed := st.FollowedNodes[node]; followed {
					status = 1
				} else if ip, err := netip.ParseAddr(node); err == nil && ip.Is4() {
					if slices.Contains(st.Networks, ip.String()+"/32") {
						status = 2
					} else {
						status = 3
					}
				}
				matches = append(matches, nodeImportItem{node: node, status: status})
			}
			return matches
		}, slices.Equal)
		ui.Show(func() bool { return m.state.Get().Inspecting && m.state.Get().LookupAddress == "" }, func() {
			ui.Text(t("Reading local proxy configs…", "正在读取本机代理配置…")).Style(caption, s.Padding(12, 0))
		}, func() {
			ui.Show(func() bool {
				r := m.state.Get().Recovery
				return r == nil || len(r.Nodes) == 0
			}, func() {
				ui.Text(t("No local Clash or Mihomo nodes found. Add addresses manually in the direct list.", "未找到本机 Clash 或 Mihomo 节点，请在直连名单中手动添加。")).Style(caption, s.Padding(8, 0))
			}, func() {
				ui.TextInput(m.nodeFilter).Placeholder(t("Filter nodes", "筛选节点地址或域名")).Label(t("Filter nodes", "筛选节点")).Style(s.Width(s.Fill))
				ui.Column().Style(s.Height(220), s.Background(faint), s.Radius(10), s.Padding(6)).Children(func() {
					ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
						ui.List(filtered, func(item nodeImportItem) nodeImportItem { return item }, func(item nodeImportItem, _ ui.ListRow) {
							m.nodeImportRow(l, item)
						}).RowLabel(func(item nodeImportItem) string { return item.node }).Label(t("Local nodes", "本机节点")).Style(grow)
					}, func() {
						ui.Text(t("No matching node.", "没有匹配的节点。")).Style(caption, s.Padding(8, 10))
					})
				})
				ui.Text(t("Domains are only resolved on demand when you choose Look up.", "域名仅在你点击“查询”时按需解析，不会批量发起 DNS 请求。")).Style(caption)
			})
		})
		ui.Row().Style(s.Justify(s.End), s.Gap(10)).Children(func() {
			ui.Button(t("Close", "关闭")).OnClick(func() { m.nodeImportOpen.Set(false) }).Focus()
		})
	})
}

func (m *Model) nodeImportRow(l i18n.Locale, item nodeImportItem) {
	t := l.Text
	node := item.node
	ui.Row().Style(s.Padding(5, 10), s.Gap(10), s.Width(s.Fill)).Children(func() {
		ui.Text(node).Style(s.FontSize(14), grow, s.MaxLines(1))
		switch item.status {
		case 1:
			ui.Text(t("Synced", "已同步")).Style(caption, s.TextColor(accent))
			ui.Button(t("Stop sync…", "停止同步…")).Disabled(m.blocked(client.UnfollowNode)).OnClick(func() {
				m.nodeImportOpen.Set(false)
				m.Control.Request(client.UnfollowNode, node)
			})
		case 2:
			ui.Text(t("Allowed", "已放行")).Style(caption, s.TextColor(accent))
		case 3:
			ui.Button(t("Allow IP…", "放行 IP…")).Disabled(m.blocked(client.Add)).OnClick(func() {
				m.nodeImportOpen.Set(false)
				m.Control.Request(client.Add, node)
			})
		default:
			ui.Button(t("Look up", "查询")).Disabled(m.lookupBusy).OnClick(func() {
				m.nodeImportOpen.Set(false)
				m.address.Set(node)
				m.Navigate(Overview)
				m.Control.DiagnoseNode(node, false)
			})
		}
	})
}

func (m *Model) recoveryResult(l i18n.Locale, r *client.RecoveryReport) {
	t := l.Text
	ui.Column().Style(s.Background(s.Palette.Background), s.Padding(14), s.Gap(9), s.Radius(10)).Children(func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(l.Recovery(r)).Style(heading, grow)
			ui.Text(r.Checked.Local().Format("15:04:05")).Style(caption)
			if r.ReaderOK && !r.RulesOK && !r.Paused && !m.state.Peek().DetachedGuard() {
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
		ui.Text(t("Default route", "默认路由") + label(r.Network) + "     " + t("Trusted TUN", "可信隧道") + label(r.TrustedTUN) + "     PF" + label(r.RulesOK)).Style(caption)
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
		if ips, ok := r.Followed[r.Host]; ok {
			ui.Row().Style(s.Gap(10)).Children(func() {
				value := strings.Join(ips, ", ")
				if value == "" {
					value = t("No address", "暂无地址")
				}
				if r.WatchStopped {
					value += t(" (sync stopped)", "（后台守护未运行）")
				}
				ui.Text(r.Host+"  →  "+value).Selectable().Style(caption, grow)
				ui.Button(t("Stop sync…", "停止同步…")).Disabled(m.blocked(client.UnfollowNode)).OnClick(func() { m.Control.Request(client.UnfollowNode, r.Host) })
			})
		} else if len(r.Results) > 0 && r.ReaderOK && r.RulesOK {
			if _, err := netip.ParseAddr(r.Host); err != nil {
				ui.Show(func() bool { return m.state.Get().Status.WatchService == "loaded" }, func() {
					ui.Row().Style(s.Gap(10)).Children(func() {
						ui.Text(t("Only sync a proxy domain you control. New addresses will be allowed automatically.", "仅同步你控制的代理节点域名。后台守护会自动放行后续解析出的地址。")).Style(caption, grow)
						ui.Button(t("Follow domain…", "同步域名…")).Disabled(m.blocked(client.FollowNode)).OnClick(func() { m.Control.Request(client.FollowNode, r.Host) })
					})
				}, func() {
					ui.Row().Style(s.Gap(10)).Children(func() {
						ui.Text(t("To sync a proxy domain, enable the watch service in Settings.", "如需持续同步代理节点域名，请在设置中启用后台守护。")).Style(caption, grow)
						ui.Button(t("Open Settings", "前往设置")).Style(plain).OnClick(func() { m.Navigate(Settings) })
					})
				})
			}
		}
	})
}
