package ui

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) openNodeImport() {
	if m.locked() || m.state.Peek().DiscoveringNodes {
		return
	}
	// An inactive Mac has no live PF table to query. Select servers for
	// the guarded trial from either entry point.
	if st := m.state.Peek(); st.Mac && st.Status.State == "inactive" {
		m.Navigate(Setup)
	}
	m.nodeFilter.Set("")
	m.nodeSource.Set("")
	m.nodeImportOpen.Set(true)
	m.Control.DiscoverLocalNodes()
}

type nodeImportItem struct {
	host   string
	label  string
	status uint8 // 0=mac-domain, 1=synced, 2=allowed-or-in-draft-ip, 3=allowable-ip, 4=win-domain
}

func formatNodeNames(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	case 2:
		return names[0] + " · " + names[1]
	default:
		return fmt.Sprintf("%s · %s  +%d", names[0], names[1], len(names)-2)
	}
}

func matchesNodeFilter(node client.LocalProxyNode, q string) bool {
	if q == "" {
		return true
	}
	if strings.Contains(strings.ToLower(node.Host), q) {
		return true
	}
	for _, name := range node.Names {
		if strings.Contains(strings.ToLower(name), q) {
			return true
		}
	}
	return false
}

func draftContainsIP(st *client.State, ip string) bool {
	cidr := ip + "/32"
	for _, row := range whitelistRows(st) {
		if row.text == ip || row.text == cidr {
			return true
		}
	}
	return false
}

func (m *Model) selectedSource() *client.LocalProxySource {
	report := m.state.Get().LocalProxy
	if report == nil || len(report.Sources) == 0 {
		return nil
	}
	name := m.nodeSource.Get()
	for i := range report.Sources {
		if report.Sources[i].Source == name {
			return &report.Sources[i]
		}
	}
	return &report.Sources[0]
}

func (m *Model) nodeImportDialog(l i18n.Locale) {
	t := l.Text
	win := m.state.Peek().Windows()
	ui.Dialog(m.nodeImportOpen, func(panel ui.Element) {
		panel.Label(t("Read from local proxy config", "从本机配置读取节点")).Style(s.Width(540), s.MaxWidth(s.Percent(92)), s.Gap(12), s.Padding(20))
		ui.Text(t("Read from local proxy config", "从本机配置读取节点")).Style(heading)
		ui.DynamicOn(func() *client.LocalProxyReport {
			if m.state.Get().DiscoveringNodes {
				return nil
			}
			return m.state.Get().LocalProxy
		}, func(report *client.LocalProxyReport) {
			if report == nil || len(report.Sources) < 2 {
				return
			}
			ui.Row().Style(s.Gap(8)).Children(func() {
				for _, group := range report.Sources {
					name := group.Source
					ui.Button(name).Disabled(func() bool {
						active := m.selectedSource()
						return active != nil && active.Source == name
					}).OnClick(func() {
						m.nodeFilter.Set("")
						m.nodeSource.Set(name)
					})
				}
			})
		})
		ui.Text(func() string {
			if m.state.Get().DiscoveringNodes {
				return t("Reading local proxy configurations…", "正在读取本机代理配置…")
			}
			r := m.selectedSource()
			if r == nil {
				return t("Clatch supports Clash Verge, Mihomo Party (Clash Party) and FlClash.", "支持 Clash Verge、Mihomo Party（Clash Party）和 FlClash。")
			}
			source := r.Source
			if r.Config != "" && !strings.HasSuffix(r.Config, ".body") {
				source += t(" (", "（") + r.Config + t(")", "）")
			}
			if l {
				return fmt.Sprintf("已从 %s 读取 %d 个服务器地址，不保存订阅链接或凭据。", source, len(r.Nodes))
			}
			if len(r.Nodes) == 1 {
				return fmt.Sprintf("Read 1 server address from %s. No subscription links or credentials are saved.", source)
			}
			return fmt.Sprintf("Read %d server addresses from %s. No subscription links or credentials are saved.", len(r.Nodes), source)
		}).Style(caption)
		filtered := ui.NewMemoFunc(func() []nodeImportItem {
			st := m.state.Get()
			r := m.selectedSource()
			if r == nil || len(r.Nodes) == 0 {
				return nil
			}
			q := strings.ToLower(strings.TrimSpace(m.nodeFilter.Get()))
			var matches []nodeImportItem
			for _, node := range r.Nodes {
				if !matchesNodeFilter(node, q) {
					continue
				}
				var status uint8
				if st.Windows() {
					if !node.IsIP {
						status = 4
					} else if draftContainsIP(st, node.Host) {
						status = 2
					} else {
						status = 3
					}
				} else if _, followed := st.FollowedNodes[node.Host]; followed {
					status = 1
				} else if node.IsIP {
					if slices.Contains(st.Networks, node.Host+"/32") {
						status = 2
					} else {
						status = 3
					}
				}
				matches = append(matches, nodeImportItem{
					host:   node.Host,
					label:  formatNodeNames(node.Names),
					status: status,
				})
			}
			return matches
		}, slices.Equal)
		ui.Show(func() bool { return m.state.Get().DiscoveringNodes }, func() {
			ui.Text(t("Scanning for servers…", "正在查找节点…")).Style(caption, s.Padding(12, 0))
		}, func() {
			ui.Show(func() bool {
				r := m.selectedSource()
				return r == nil || len(r.Nodes) == 0
			}, func() {
				if m.selectingTrialServers() {
					ui.Text(t("No servers found. Activate a proxy profile and refresh, or close this window and enter a server IPv4 or domain.", "没有找到节点。请在代理客户端中启用配置后重新读取，或关闭此窗口手填服务器 IPv4 或域名。")).Style(caption)
					return
				}
				ui.Text(t("No servers found. Activate a profile and refresh, or add addresses manually in the direct list.", "没有找到节点。请在代理客户端中启用配置后重新读取，或在直连名单中手动添加。")).Style(caption, s.Padding(8, 0))
			}, func() {
				ui.TextInput(m.nodeFilter).Placeholder(t("Filter by node name, domain or IP", "按节点名、域名或 IP 筛选")).Label(t("Filter nodes", "筛选节点")).Style(s.Width(s.Fill))
				ui.Column().Style(s.Height(202), s.Background(faint), s.Radius(10), s.Padding(6)).Children(func() {
					ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
						ui.List(filtered, func(item nodeImportItem) nodeImportItem { return item }, func(item nodeImportItem, _ ui.ListRow) {
							m.nodeImportRow(l, item, win)
						}).RowLabel(func(item nodeImportItem) string { return item.host }).Label(t("Local nodes", "本机节点")).Style(grow)
					}, func() {
						ui.Text(t("No matching node.", "没有匹配的节点。")).Style(caption, s.Padding(8, 10))
					})
				})
				if m.selectingTrialServers() {
					ui.Text(t("Choose servers for the trial. DNS runs only when you preview.", "选择要试用的节点，预览时才会解析域名。")).Style(caption)
				} else if win {
					ui.Text(t("Added IPv4 addresses go to your draft. Choose Apply changes… to update protection.", "加入的 IPv4 地址会先写入草稿，点击“应用更改…”确认后生效。")).Style(caption)
				} else {
					ui.Text(t("Domains are only resolved on demand when you choose Look up.", "域名仅在你点击“查询”时按需解析，不会批量发起 DNS 请求。")).Style(caption)
				}
			})
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Button(t("Refresh", "重新读取")).Disabled(func() bool {
				return m.locked() || m.state.Get().DiscoveringNodes
			}).OnClick(m.Control.DiscoverLocalNodes)
			ui.Spacer()
			if m.selectingTrialServers() {
				ui.Text(func() string {
					return fmt.Sprintf(t("%d selected", "已选 %d 个"), len(client.SetupServers(m.proxy.Get())))
				}).Style(caption)
			}
			ui.Button(t("Close", "关闭")).OnClick(func() { m.nodeImportOpen.Set(false) }).Focus()
		})
	})
}

func (m *Model) selectingTrialServers() bool {
	st := m.state.Peek()
	return m.page.Peek() == Setup && st.Mac && (st.Status.State == "unconfigured" || st.Status.State == "inactive")
}

func (m *Model) withNode(host string) string {
	if raw := strings.TrimSpace(m.proxy.Get()); raw != "" {
		return raw + ", " + host
	}
	return host
}

func (m *Model) nodeImportRow(l i18n.Locale, item nodeImportItem, win bool) {
	t := l.Text
	host := item.host
	ui.Row().Style(s.Padding(6, 10), s.Gap(10), s.Width(s.Fill), s.Align(s.Center)).Children(func() {
		ui.Column().Style(grow, s.Gap(2)).Children(func() {
			ui.Text(host).Style(s.FontSize(14), s.FontWeight(s.Semibold), s.MaxLines(1))
			if item.label != "" {
				ui.Text(item.label).Style(caption, s.MaxLines(1))
			}
		})
		if m.selectingTrialServers() {
			ui.Show(func() bool { return slices.Contains(client.SetupServers(m.proxy.Get()), host) }, func() {
				ui.Button(t("Remove", "移除")).Disabled(m.locked).OnClick(func() {
					nodes := client.SetupServers(m.proxy.Peek())
					m.proxy.Set(strings.Join(slices.DeleteFunc(nodes, func(s string) bool { return s == host }), ", "))
				})
			}, func() {
				ui.Button(t("Select", "选用")).Disabled(func() bool { return m.locked() || len(client.SetupServers(m.withNode(host))) == 0 }).OnClick(func() {
					m.proxy.Set(m.withNode(host))
				})
			})
			return
		}
		switch item.status {
		case 1:
			ui.Text(t("Synced", "已同步")).Style(caption, s.TextColor(accent))
			ui.Button(t("Stop sync…", "停止同步…")).Disabled(m.blocked(client.UnfollowNode)).OnClick(func() {
				m.nodeImportOpen.Set(false)
				m.Control.Request(client.UnfollowNode, host)
			})
		case 2:
			if win {
				ui.Text(t("In draft", "已在草稿")).Style(caption, s.TextColor(accent))
			} else {
				ui.Text(t("Allowed", "已放行")).Style(caption, s.TextColor(accent))
			}
		case 3:
			if win {
				ui.Button(t("Add to draft", "加入草稿")).Disabled(m.blocked(client.Add)).OnClick(func() {
					m.Control.Request(client.Add, host)
				})
			} else {
				ui.Button(t("Allow IP…", "放行 IP…")).Disabled(m.blocked(client.Add)).OnClick(func() {
					m.nodeImportOpen.Set(false)
					m.Control.Request(client.Add, host)
				})
			}
		case 4:
			ui.Text(t("IPv4 only", "仅支持 IPv4")).Style(caption)
		default:
			ui.Button(t("Look up", "查询")).Disabled(m.lookupBusy).OnClick(func() {
				m.nodeImportOpen.Set(false)
				m.flow.reset()
				m.address.Set(host)
				m.Navigate(Overview)
				m.Control.DiagnoseNode(host, false)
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
