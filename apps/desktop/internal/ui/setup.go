package ui

import (
	"net/netip"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) installComponentsButton(l i18n.Locale) {
	ui.Show(func() bool { return !m.state.Get().Components.HasUpdate() }, func() {
		ui.PrimaryButton(l.Text("Install CLI and Clatch Sentinel…", "安装 CLI 和 Clatch Sentinel…")).Disabled(m.blocked(client.InstallComponents)).OnClick(m.action(client.InstallComponents))
	}, func() {
		ui.PrimaryButton(l.Text("Update components…", "升级组件…")).Disabled(m.blocked(client.UpdateComponents)).OnClick(m.action(client.UpdateComponents))
	})
}

func (m *Model) componentVersions(l i18n.Locale, settings bool) {
	t := l.Text
	ui.Show(func() bool {
		c := m.state.Get().Components
		return c.Failed || c.HasUpdate() || settings && c.Target != ""
	}, func() {
		ui.Column().Style(s.Background(faint), s.Radius(10), s.Padding(14, 16), s.Gap(8)).Children(func() {
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Text(func() string {
					c := m.state.Get().Components
					if c.Failed {
						return t("Could not verify local components", "无法核验本机组件")
					}
					if c.HasUpdate() {
						return t("Component update available", "有可用的组件更新")
					}
					return t("Local components", "本机组件")
				}).Style(heading)
				ui.Spacer()
				ui.Show(func() bool {
					st := m.state.Get()
					return st.Components.HasUpdate() && !st.NeedsComponents() || settings && st.NeedsComponents() && !st.Components.Failed
				}, func() { m.installComponentsButton(l) })
				if settings {
					ui.Show(func() bool {
						st := m.state.Get()
						return st.Components.Failed || st.NeedsComponents()
					}, func() {
						ui.Button(t("Recheck", "重新核验")).Disabled(m.locked).OnClick(m.verify)
					})
				}
			})
			ui.Text(func() string {
				st := m.state.Get()
				c := st.Components
				if c.Failed {
					return t("Check the signatures and permissions of the CLI and Clatch Sentinel, then recheck.", "请检查 CLI 和 Clatch Sentinel 的签名与文件权限，再重新核验。")
				}
				display := func(part client.Component) string {
					v := part.Version
					switch v {
					case "":
						v = t("Not installed", "未安装")
					case "legacy":
						v = t("Legacy", "旧版")
					}
					if part.Update || part.Version == "" && c.HasUpdate() {
						v += " → " + c.Target
					}
					return v
				}
				return "CLI  " + display(c.CLI) + "     ·     " + l.Sentinel() + "  " + display(c.Reader)
			}).Selectable()
			ui.Show(func() bool { return m.state.Get().Components.HasUpdate() }, func() {
				ui.Text(func() string {
					st := m.state.Get()
					if !st.Locked() && !st.Can(client.UpdateComponents) {
						return t("Finish the trial or restore and verify protection before updating.", "请先结束试用或恢复并核验防护，再升级组件。")
					}
					return t("Use the versions bundled with this app. One administrator approval keeps your settings and rules intact.", "使用此 App 随附的版本。只需一次管理员授权，现有配置和防护规则保持不变。")
				}).Style(caption)
			})
		})
	})
}

func (m *Model) macFirstRun(l i18n.Locale, step string) {
	t := l.Text
	if step == "components" {
		ui.Text(t("Command-line tool (CLI)", "命令行工具（CLI）")).Style(heading)
		ui.Text(t("Clatch uses /usr/local/bin/clatch to apply changes you approve. The same or a newer version is kept.", "Clatch 通过 /usr/local/bin/clatch 执行你授权的更改。已安装的相同或更高版本会保留。")).Selectable()
		ui.Divider()
		ui.Text(l.Sentinel()).Style(heading)
		ui.Text(t("Clatch Sentinel runs on demand. Apps under your login get read-only access to protection status, the direct list and block logs without further prompts.", "哨兵按需启动，仅提供只读查询。当前账户下的应用可读取防护状态、直连名单和拦截记录，无需再次授权。"))
		ui.Text(t("Installation leaves your settings and network rules unchanged. Enabling protection is a separate step.", "安装不会改动现有配置和网络规则。启用防护时会另行征求确认。")).Style(caption)
		ui.Show(func() bool {
			state := m.state.Get().Status.State
			return m.page.Get() == Setup || state == "healthy" || state == "degraded"
		}, func() { m.installComponentsButton(l) })
		return
	}
	ui.Text(t("Before enabling protection", "启用前须知")).Style(heading)
	if step == "inactive" {
		ui.Text(t("Setup keeps your direct list. Add the current server for each proxy group you use.", "向导会保留已保存的直连名单。请核对常用代理分组，补充各组当前使用的节点。"))
	} else {
		ui.Text(t("Choose the servers your proxy connects to. You can import them from your local proxy without looking up your exit IP.", "选择代理实际连接的服务器。可直接从本机代理读取，无需查询出口 IP。"))
	}
	ui.Divider()
	ui.Text(t("Try the rules for 10 minutes", "试用防护 10 分钟")).Style(heading)
	ui.Text(t("Previewing makes no changes. Start the trial at this Mac, check your apps, then keep the rules or roll back. Unconfirmed trials are scheduled to roll back.", "预览不会修改系统。请在这台 Mac 上开始试用，检查常用应用后选择保留或回滚。若未确认，到期后将尝试自动回滚。"))
}

func (m *Model) repairButton(l i18n.Locale) {
	ui.PrimaryButton(l.Text("Restore protection…", "恢复防护…")).Disabled(m.blocked(client.RepairRules)).OnClick(m.action(client.RepairRules))
}

func (m *Model) setup(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Padding(20, 36), s.Gap(12), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			pageHeading(t("Set up protection", "启用防护"), t("Stay at the local console. Network access can be interrupted.", "请在本机操作，启用时可能中断网络连接。"))
			ui.Button(t("Setup guide", "安装指南")).Style(plain).OnClick(m.Guide)
			ui.Button(t("Verify rules", "核验规则")).OnClick(m.verify).Disabled(m.blocked(client.Refresh))
		})
		ui.Divider()
		ui.DynamicOn(func() string {
			if m.state.Get().NeedsComponents() {
				return "components"
			}
			if m.state.Get().TrialOverdue() {
				return "overdue"
			}
			if s := m.state.Get(); s.Mac && s.Status.State == "inactive" && m.setupReset.Get() {
				return "reconfigure"
			}
			return m.state.Get().Status.State
		}, func(state string) {
			if state == "components" {
				m.macFirstRun(l, state)
				return
			}
			if st.Mac && state == "" {
				ui.Text(t("Verify the current rules before setup.", "请先核验当前规则，再启用防护。")).Style(heading)
				ui.Button(t("Back to overview", "返回概览")).OnClick(func() { m.Navigate(Overview) })
				return
			}
			switch state {
			case "overdue":
				ui.Text(t("The trial expired, but automatic rollback has not finished. Verify the rules or roll back before trying again.", "试用已到期，自动回滚尚未完成。请核验规则，或立即回滚后重新试用。")).Style(heading)
				ui.PrimaryButton(t("Roll back…", "立即回滚…")).Disabled(m.blocked(client.RollbackTrial)).OnClick(m.action(client.RollbackTrial))
			case "pending":
				m.trial(l)
			case "degraded", "healthy", "paused":
				ui.Text(func() string { return l.Status(*m.state.Get()) }).Style(heading)
				ui.Show(func() bool { return m.state.Get().DetachedGuard() }, func() {
					ui.Text(t("Your saved rules are not active. Connect your TUN proxy before restoring them.", "已有配置未生效，请先连接 TUN 代理再恢复防护。")).Style(caption)
					m.repairButton(l)
				}, func() {
					ui.Text(t("Review existing protection before making changes.", "已检测到现有防护，请先查看当前规则。")).Style(caption)
					ui.Row().Style(s.Gap(10)).Children(func() {
						ui.PrimaryButton(t("Back to protection", "返回防护")).OnClick(func() { m.Navigate(Overview) })
					})
				})
			default:
				reset := state == "reconfigure"
				fresh := state == "unconfigured" || reset
				ui.Row().Style(s.Align(s.Center)).Children(func() {
					ui.Text(t("1   Prepare the connection", "1   准备网络连接")).Style(heading)
					if st.Mac && (state == "inactive" || reset) {
						ui.Spacer()
						label := t("Start over", "重新配置")
						if reset {
							label = t("Use saved list", "沿用原名单")
						}
						ui.Button(label).Disabled(func() bool {
							current := m.state.Get()
							return m.locked() || !reset && (current.Status.Verify == nil || current.Status.WatchService != "absent" || current.Status.CanResume || current.Status.ExternalTrial)
						}).OnClick(func() {
							m.proxy.Set("")
							m.setupCN.Set(false)
							m.setupReset.Set(!reset)
						})
					}
				})
				switch {
				case st.Linux:
					ui.Text(t("Ask the gateway administrator to prepare /root/gateway-profile.json. The installer uses /root/clatch-install for recovery. The preview requests system permission.", "请网关管理员准备 /root/gateway-profile.json。安装器使用 /root/clatch-install 保存恢复资料，预览时需要系统授权。")).Selectable()
				case st.Windows():
					ui.Text(t("Use a local HTTP or SOCKS proxy. Add its remote server IPv4 address to the draft first. Include any DNS and LAN addresses you need.", "请使用本机 HTTP 或 SOCKS 代理。先把代理服务器的远端 IPv4 加入草稿，并补齐所需的 DNS 和局域网地址。"))
				case reset:
					ui.Text(t("Choose a new direct list. Your current list stays in place until you authorize a trial. Rollback restores it.", "重新选择代理节点和 GeoIP CN。授权试用前不会改动原名单，回滚会恢复原名单。"))
				case state == "inactive":
					ui.Text(t("Keep your TUN proxy connected. Add missing servers for the groups you use, or leave this blank to try the saved list.", "保持 TUN 代理连接。可补选常用分组的节点，留空则只试用已保存的直连名单。"))
				default:
					ui.Text(t("Connect your TUN proxy. Choose trusted nodes or enter server addresses separated by commas. No exit IP needed.", "连接 TUN 代理，选择信任的节点或手填服务器地址，多个地址用英文逗号分隔。无需填写出口 IP。"))
				}
				if !st.Linux {
					ui.Row().Style(s.Gap(8)).Children(func() {
						if st.CanDiscoverNodes {
							ui.Button(t("Import from local proxy…", "从本机代理导入…")).Disabled(func() bool { return m.locked() || m.state.Get().DiscoveringNodes }).OnClick(m.openNodeImport)
						}
						placeholder := t("Remote IPv4 address", "远端 IPv4 地址")
						if st.Mac {
							placeholder = t("Server IPv4 or domain", "服务器 IPv4 或域名")
						}
						label := t("Proxy server IPv4", "代理服务器 IPv4")
						if st.Mac && state == "inactive" {
							label = t("Additional servers", "补充节点")
							placeholder = t("Optional IPv4 or domain", "可选，填写服务器 IPv4 或域名")
						}
						ui.TextInput(m.proxy).Placeholder(placeholder).Label(label).Style(grow).Disabled(m.locked)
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
					if st.Mac {
						ui.Show(func() bool {
							raw := strings.TrimSpace(m.proxy.Get())
							return raw != "" && len(client.SetupServers(raw)) == 0
						}, func() {
							ui.Text(t("Enter up to 128 servers (16 domains). Omit ports, loopback and Fake-IP.", "最多填写 128 个服务器（含最多 16 个域名），请去掉端口、回环地址和 Fake-IP。")).Style(s.TextColor(s.Palette.Danger))
						})
						ui.Text(t("Preview resolves selected domains via system DNS or local Clash Verge for Fake-IP. All apps can reach approved IPs.", "预览时用系统 DNS 解析所选域名，遇到 Fake-IP 时向本机 Clash Verge 查询。所有应用均可直连确认的 IP。")).Style(caption)
					}
					if st.Mac {
						ui.Row().Style(s.Background(tint), s.Padding(10, 12), s.Radius(8), s.Gap(10), s.Align(s.Center)).Children(func() {
							ui.Column().Style(grow, s.Gap(3)).Children(func() {
								ui.Text(t("Download GeoIP CN", "下载 GeoIP CN")).Style(heading)
								ui.Text(t("Allow direct access to mainland China IPv4 ranges. Preview downloads and verifies V2Fly data.", "允许所有应用直连中国大陆 IPv4 网段。预览时从 V2Fly 下载并校验数据。")).Style(caption)
							})
							ui.Switch(m.setupCN, "").Label(t("Include GeoIP CN", "导入 GeoIP CN")).Disabled(m.locked)
						})
					} else if st.Windows() {
						m.geoIP(l)
					}
				}
				if st.Mac {
					ui.Show(func() bool { return m.state.Get().Components.CLI.Update && m.state.Get().Components.HasUpdate() }, func() {
						ui.Row().Style(s.Background(faint), s.Padding(10, 12), s.Gap(10), s.Align(s.Center), s.Radius(8)).Children(func() {
							ui.Text(t("Update components for the new setup options. Your selections will be kept.", "请先升级组件以使用新的向导功能。升级会保留当前选择。")).Style(caption, grow)
							m.installComponentsButton(l)
						})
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
					ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
						ui.PrimaryButton(t("Preview changes", "预览变更")).Disabled(func() bool {
							raw := strings.TrimSpace(m.proxy.Get())
							return !m.state.Get().Can(client.PlanInstall) || st.Mac && (raw != "" || fresh) && len(client.SetupServers(raw)) == 0
						}).OnClick(func() {
							value := m.proxy.Peek()
							if st.Linux {
								value = ""
							}
							m.Control.PreviewSetup(value, st.Mac && m.setupCN.Peek(), reset)
						})
						if st.Mac && fresh {
							ui.Show(func() bool { return strings.TrimSpace(m.proxy.Get()) == "" }, func() {
								ui.Text(t("Choose at least one server to continue.", "请先选择或填写至少一个节点。")).Style(caption)
							})
						}
					})
				}
			}
		})
		m.feedback(l)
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
		ui.Show(func() bool {
			st := m.state.Get()
			return st.Mac && st.Health.Direct == "failed" && st.Health.DNS == "ok"
		}, func() {
			ui.Text(t("Direct access may be blocked by your list. To add GeoIP CN, roll back and preview again in Setup.", "直连可能被名单限制。如需添加 GeoIP CN，请回滚后在向导中选择下载并重新预览。")).Style(caption)
		})
		ui.Show(func() bool {
			st := m.state.Get()
			return st.Busy != client.CheckConnection && (st.Health.DNS == "partial" || st.Health.DNS == "failed")
		}, func() {
			ui.Text(func() string { return connectionHint(l, m.state.Get()) }).Style(caption)
		})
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
