package ui

import (
	"errors"
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) overview(l i18n.Locale) {
	size := ui.Current().Size()
	ui.Column().Style(s.Width(s.Fill)).Children(func() {
		ui.DynamicOn(func() string {
			st := m.state.Get()
			if st.Status.CanResume {
				return "paused"
			}
			if st.Edited() {
				return "draft"
			}
			if st.Busy == client.Refresh || st.Busy == client.AuthorizeStatus || (st.Windows() && st.Busy == client.List) {
				return "checking"
			}
			if (errors.Is(st.Problem, client.ErrVerifyPermission) || st.Windows() && !st.Admin && st.Problem == nil || st.Linux && st.Problem == nil) && st.Status.State == "" {
				return "permission"
			}
			if st.NeedsComponents() && (st.Status.State == "" || st.Status.State == "unconfigured" || st.Status.State == "inactive") {
				return "components"
			}
			if st.DetachedGuard() {
				return "detached"
			}
			return st.Status.State
		}, func(mode string) { m.hero(l, mode) })
		ui.Column().Style(s.Dynamic(func() s.Attr {
			if size.Get().Height < 680 {
				return s.Of(s.Padding(14, 30), s.Gap(12))
			}
			return s.Of(s.Padding(22, 36, 26), s.Gap(18))
		})).Children(func() {
			m.feedback(l)
			if m.state.Peek().Mac {
				m.componentVersions(l, false)
			}
			ui.DynamicOn(func() string {
				st := m.state.Get()
				if st.Mac && !st.Status.CanResume && !st.Status.ExternalTrial {
					if st.NeedsComponents() {
						return "components"
					}
					switch st.Status.State {
					case "unconfigured", "inactive":
						return st.Status.State
					}
				}
				return ""
			}, func(step string) {
				if step != "" {
					m.macFirstRun(l, step)
					return
				}
				m.connectivitySection(l)
				if m.state.Peek().Diagnostics {
					m.lookupSection(l)
				}
				m.protectionSummary(l)
			})
		})
	})
}

func (m *Model) hero(l i18n.Locale, mode string) {
	t := l.Text
	st := m.state.Peek()
	graphic := unknownShield
	end := s.LightDark(s.Hex("#e9f0fb"), s.Hex("#223752"))
	subtitle := t("Verify the installed rules before relying on protection.", "请先核验系统规则，确认防护是否生效。")
	switch mode {
	case "healthy":
		graphic = verifiedShield
		end = s.LightDark(s.Hex("#d8f7f1"), s.Hex("#164343"))
		subtitle = t("Unlisted public destinations stay blocked if your proxy goes offline.", "即使代理断开，也会拦截名单外的公网直连。")
		if st.Linux {
			subtitle = t("Devices using this gateway can only connect directly to approved destinations.", "经此网关上网的设备只能直连获准的公网地址。")
		}
	case "paused":
		graphic = waitingShield
		end = s.LightDark(s.Hex("#ffedcf"), s.Hex("#493727"))
		subtitle = t("Apps may connect directly to destinations outside the list.", "应用可能直接连接名单外的地址。")
	case "draft":
		subtitle = t("Your draft has not changed the installed rules.", "草稿尚未应用，当前系统规则保持不变。")
	case "components":
		subtitle = t("Install the bundled tools to check protection on this Mac. macOS will ask for administrator permission once.", "安装随 App 提供的组件后，Clatch 会自动核验防护状态。只需一次 macOS 管理员授权。")
	case "detached":
		graphic = warningShield
		end = s.LightDark(s.Hex("#ffedcf"), s.Hex("#493727"))
		subtitle = t("macOS isn’t using your saved Clatch rules. Apps may connect directly.", "macOS 未加载已保存的 Clatch 规则，应用可能绕过代理直连。")
	case "unconfigured", "inactive":
		if st.Mac {
			subtitle = t("Connect your TUN proxy and have its server IPv4 address ready.", "请先连接 TUN 代理，准备好代理服务器的远端 IPv4 地址。")
			if mode == "inactive" {
				subtitle = t("Saved settings found. Preview them before starting a trial.", "检测到已有配置。可直接预览并试用，无需重新填写代理地址。")
			}
			break
		}
		if st.Linux {
			subtitle = t("Review the gateway profile before enabling protection.", "先预览网关配置，确认设备和代理服务。")
			break
		}
		subtitle = t("Keep your existing proxy. Check which addresses it needs first.", "沿用现有代理，先确认它需要直连的地址。")
	case "pending":
		subtitle = t("Confirm only after testing the new rules and your connection.", "请先核验新规则、检查常用应用，再确认保留防护。")
	case "degraded":
		subtitle = t("Some rules could not be verified. Review the system rules below.", "部分规则未通过核验，请查看下方系统规则。")
	case "permission":
		subtitle = t("System permission is required to read the installed rules.", "读取已安装的规则需要系统授权。")
		if st.Windows() && !st.Admin {
			subtitle = t("Verify as administrator or edit the direct list now.", "以管理员身份核验防护。当前仍可编辑直连名单。")
		}
	case "checking":
		subtitle = t("Reading the protection rules on this device…", "正在读取此设备的防护规则…")
	}
	size := ui.Current().Size()
	heroHeight := func() float32 {
		if size.Get().Height < 680 {
			return 188
		}
		return 216
	}
	ui.Row().Style(s.Height(heroHeight), s.Padding(0, 0, 0, 36), ui.GradientFill(ui.LinearGradient{From: s.Palette.Background, To: end, Angle: 99})).Children(func() {
		ui.Column().Style(s.Grow(1), s.Gap(10), s.MinWidth(370)).Children(func() {
			ui.Text(func() string {
				if st.Mac && mode == "unconfigured" {
					return t("Set up this Mac", "为这台 Mac 设置防护")
				}
				if mode == "draft" {
					return t("Changes pending", "更改尚未应用")
				}
				if mode == "components" {
					return t("Set up Clatch", "安装 Clatch 组件")
				}
				if mode == "permission" {
					return t("Protection unverified", "无法确认防护状态")
				}
				return l.Status(*m.state.Get())
			}).Style(s.FontSize(func() float32 {
				if size.Get().Width < 850 {
					return 26
				}
				return 31
			}), s.FontWeight(s.Bold))
			ui.Text(subtitle).Style(s.FontSize(15), s.TextColor(s.Palette.TextMuted))
			if mode == "paused" {
				m.remaining(l)
			}
			ui.Row().Style(s.Gap(10), s.Padding(8, 0, 0)).Children(func() {
				switch mode {
				case "paused":
					ui.PrimaryButton(l.PauseLabel(true)).Style(s.Height(39)).Disabled(m.blocked(client.Resume)).OnClick(m.action(client.Resume))
				case "healthy":
					m.checkButton(l)
					ui.Button(l.PauseLabel(false)).Style(s.Height(39)).Disabled(m.pauseDisabled).OnClick(m.requestPause)
				case "permission":
					if st.Windows() && !st.Admin {
						ui.PrimaryButton(t("Reopen as administrator…", "进入管理员模式…")).OnClick(m.action(client.Elevate)).Disabled(m.locked)
					} else {
						ui.PrimaryButton(t("Authorize verification", "授权核验")).OnClick(m.verify).Disabled(m.locked)
					}
					ui.Button(t("Setup", "启用向导")).OnClick(func() { m.Navigate(Setup) })
				case "checking":
					return
				case "draft":
					m.applyButton(l)
				case "components":
					m.installComponentsButton(l)
					ui.Button(t("Recheck", "重新核验")).OnClick(m.verify).Disabled(m.locked)
					ui.Button(t("Setup guide", "安装指南")).Style(plain).OnClick(m.Guide)
				case "detached":
					m.repairButton(l)
					ui.Button(t("Recheck", "重新核验")).OnClick(m.verify).Disabled(m.locked)
				case "inactive", "unconfigured", "pending":
					ui.PrimaryButton(t("Open setup", "打开启用向导")).OnClick(func() { m.Navigate(Setup) })
					ui.Button(t("Retry", "重试")).OnClick(m.verify).Disabled(m.locked)
				default:
					ui.PrimaryButton(t("Retry", "重试")).OnClick(m.verify).Disabled(m.locked)
				}
			})
		})
		ui.Image(graphic).Style(s.Width(s.Percent(44)), s.Height(func() float32 { return heroHeight() - 6 }))
	})
}

func (m *Model) connectivitySection(l i18n.Locale) {
	t := l.Text
	ui.Column().Style(s.Gap(8)).Children(func() {
		m.probes(l)
		ui.Row().Style(s.Gap(12)).Children(func() {
			ui.Text(func() string { return connectionHint(l, m.state.Get()) }).Style(caption, grow)
			ui.Text(func() string {
				st := m.state.Get()
				if st.CheckedAt.IsZero() || st.Busy == client.CheckConnection {
					return ""
				}
				return t("Checked  ", "检查于  ") + st.CheckedAt.Local().Format("15:04:05")
			}).Style(caption)
		})
		m.feedback(l, client.CheckConnection)
	})
}

func (m *Model) gatewayDetails(l i18n.Locale) {
	t := l.Text
	detail(t("Gateway interface", "网关接口"), func() string { return orDash(m.state.Get().Status.Interface) })
	detail(t("Proxy backend", "代理后端"), func() string { return orDash(m.state.Get().Status.Backend) })
	detail(t("Blocked packets", "累计拦截数据包"), func() string {
		if n := m.state.Get().Status.Denied; n != nil {
			return strconv.FormatUint(*n, 10)
		}
		return "—"
	})
}

func orDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "—"
	}
	return v
}

func (m *Model) checkButton(l i18n.Locale) {
	ui.PrimaryButton(l.Text("Check connection", "检查连接")).Style(s.Height(39)).Disabled(m.blocked(client.CheckConnection)).OnClick(m.action(client.CheckConnection))
}

func (m *Model) probes(l i18n.Locale) {
	t := l.Text
	ui.Row().Style(s.Radius(13), s.BorderWidth(1), s.BorderColor(s.Palette.Border), s.Padding(9, 5)).Children(func() {
		for i, probe := range []struct {
			label, icon string
			read        func(client.Health) string
			bg, fg      s.Color
		}{
			{t("Proxy", "代理访问"), "globe", func(h client.Health) string { return h.Proxy }, tint, accent},
			{t("Direct", "直连访问"), "direct", func(h client.Health) string { return h.Direct }, s.LightDark(s.Hex("#eaf2ff"), s.Hex("#203a57")), s.LightDark(s.Hex("#356ccc"), s.Hex("#9cc4ff"))},
			{t("DNS", "域名解析"), "dns", func(h client.Health) string { return h.DNS }, s.LightDark(s.Hex("#f0edff"), s.Hex("#322f54")), s.LightDark(s.Hex("#6758c4"), s.Hex("#bfb5ff"))},
		} {
			if i > 0 {
				ui.Box().Style(s.Height(34), s.Width(1), s.Background(s.Palette.Border))
			}
			result := func() string { return probe.read(m.state.Get().Health) }
			color := func() s.Color {
				if m.state.Get().Busy == client.CheckConnection {
					return s.Palette.TextMuted
				}
				switch result() {
				case "ok":
					return accent
				case "failed":
					return s.Palette.Danger
				}
				return s.Palette.TextMuted
			}
			ui.Row().Style(s.Grow(1), s.Width(0), s.MinWidth(0), s.Gap(7), s.Padding(12, 9)).Children(func() {
				ui.Box().Style(s.Width(38), s.Height(38), s.Radius(11), s.Background(probe.bg), s.TextColor(probe.fg), s.Align(s.Center), s.Justify(s.Center)).Children(func() { glyph(probe.icon, 21) })
				ui.Text(probe.label).Style(s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				ui.Spacer()
				ui.Text(func() string {
					if m.state.Get().Busy == client.CheckConnection {
						return t("Testing", "检查中")
					}
					switch result() {
					case "ok":
						return t("Passed", "正常")
					case "failed":
						return t("Failed", "失败")
					}
					return t("Not tested", "未检查")
				}).Style(s.FontSize(13), s.TextColor(color))
			})
		}
	})
}

func (m *Model) protectionSummary(l i18n.Locale) {
	t := l.Text
	st := m.state.Peek()
	ui.Column().Style(s.Gap(10)).Children(func() {
		ui.Row().Style(s.Gap(12)).Children(func() {
			ui.Text(t("System rules", "系统规则")).Style(heading)
			ui.Text(func() string {
				st := m.state.Get()
				if st.Updated.IsZero() {
					return l.Status(*st)
				}
				return t("Verified  ", "核验于  ") + st.Updated.Local().Format("15:04:05")
			}).Style(caption)
			ui.Spacer()
			if st.Windows() && !st.Admin {
				ui.Button(t("Administrator…", "管理员模式…")).OnClick(m.action(client.Elevate)).Disabled(m.locked)
			}
			if st.Linux {
				ui.Button(t("Verify rules", "核验规则")).Disabled(m.blocked(client.Refresh)).OnClick(m.verify)
			} else {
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
		ui.Divider()
		ui.Row().Style(s.Gap(12), s.MinHeight(32)).Children(func() {
			ui.Box().Style(s.TextColor(accent)).Children(func() { glyph("list", 18) })
			ui.Text(t("Direct networks", "直连网段")).Style(s.FontWeight(s.Semibold))
			ui.Spacer()
			ui.Text(func() string {
				if v := m.state.Get().Status.Verify; v != nil {
					return strconv.Itoa(v.ExpectedNetworks) + t(" networks", " 个网段")
				}
				return "—"
			}).Style(caption, s.MaxLines(1), s.MinWidth(0))
			ui.Button(t("Manage direct list", "管理直连名单")).Style(plain).OnClick(func() { m.Navigate(Addresses) })
		})
		if !st.Linux {
			ui.Divider()
			ui.Row().Style(s.Gap(12), s.MinHeight(32)).Children(func() {
				ui.Box().Style(s.TextColor(accent)).Children(func() { glyph("block", 18) })
				ui.Text(t("Latest block", "最近拦截")).Style(s.FontWeight(s.Semibold))
				ui.Spacer()
				ui.Text(func() string {
					log := m.Blocks.state.Get()
					if len(log.Rows) > 0 {
						b := log.Rows[0].Block
						return b.At.Local().Format("15:04:05") + "   ·   " + b.Protocol + "   " + endpoint(b.Target)
					}
					if log.Live {
						return t("Waiting for traffic", "正在监听")
					}
					return t("Only recorded while the log is open", "仅在日志窗口打开时记录")
				}).Style(caption, s.MaxLines(1), s.MinWidth(0))
			})
		}
		ui.Text(t("Public IPv6 is blocked while protection is active.", "防护生效期间，公网 IPv6 出站会被阻断。")).Style(caption)
	})
}
