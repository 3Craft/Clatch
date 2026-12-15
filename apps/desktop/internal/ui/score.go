package ui

import (
	"fmt"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) scoreSettings(l i18n.Locale) {
	ui.Show(m.loadingKeys.Get, func() {
		ui.Text(l.Text("Reading Keychain…", "正在读取钥匙串…")).Style(caption, s.Padding(24, 36))
	}, func() { m.scoreForm(l) })
}

func (m *Model) scoreForm(l i18n.Locale) {
	t := l.Text
	cfg := m.Options.Peek().ScoreSettings
	if cfg.Proxy == "" {
		cfg.Proxy = "127.0.0.1:7890"
	}
	expected, region := ui.NewSignal(cfg.ExpectedIP), ui.NewSignal(cfg.Country)
	direct, proxy := ui.NewSignal(cfg.DirectIP), ui.NewSignal(cfg.Proxy)
	abuse, key := ui.NewSignal(m.scoreKeys.Abuse), ui.NewSignal(m.scoreKeys.ProxyCheck)
	auto := ui.NewSignal(m.autoScore)
	mac := m.state.Peek().Mac
	remember := ui.NewSignal(mac && m.Options.Peek().RememberScoreKeys)
	busy := func() bool { return m.locked() || m.savingKeys.Get() }
	problem := ui.NewSignal("")
	field := func(label string, value *ui.Signal[string], hint string, secret bool) {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(label).Style(s.Width(190))
			ui.TextInput(value).Password(secret).Placeholder(hint).Label(t("Enter ", "输入") + label).Disabled(m.savingKeys.Get).Style(grow)
		})
	}
	ui.Column().Style(s.Padding(24, 36), s.Gap(12), s.Width(s.Fill)).Children(func() {
		pageHeading(t("Exit IP score", "出口 IP 评分"), t("Compare the observed IPv4 with your intended exit. These settings do not change firewall rules.", "将实测 IPv4 与预期出口对比。评分设置不会修改防火墙规则。"))
		field(t("Expected exit IPv4", "预期出口 IPv4"), expected, t("Public IP seen by websites", "网站看到的公网地址"), false)
		field(t("Country or region", "预期国家或地区"), region, t("Two-letter code, e.g. US", "两位代码，例如 US、JP"), false)
		field(t("Known direct IPv4", "已知直连 IPv4"), direct, t("Optional · your ISP address", "可选，填写宽带公网地址"), false)
		field(t("Local HTTP proxy", "本机 HTTP 代理"), proxy, "127.0.0.1:7890 / TUN", false)
		ui.Text(t("Use a loopback IP and port. Enter TUN to follow system routes, which may connect directly.", "填写本机回环地址和端口。填 TUN 会遵循系统路由，可能发生直连。")).Style(caption)
		ui.Divider()
		field("AbuseIPDB Key", abuse, t("Optional · enables full scoring", "可选，填写后可获得完整评分"), true)
		field("proxycheck.io Key", key, t("Optional", "可选"), true)
		if mac {
			ui.Row().Children(func() {
				label := t("Remember API keys in macOS Keychain", "在 macOS 钥匙串中保存 API 密钥")
				ui.Text(label).Style(grow)
				ui.Switch(remember, "").Label(label).Disabled(busy)
			})
			ui.Text(t("Off by default. Turning this off and saving, or clearing settings, removes the saved keys.", "默认仅本次运行有效。关闭开关并保存，或清除设置，都会删除已保存的密钥。")).Style(caption)
		} else {
			ui.Text(t("Keys stay in memory until quit.", "密钥仅本次运行有效。")).Style(caption)
		}
		ui.Text(t("ip.fm sees the exit IP. Clatch queries proxycheck.io, AbuseIPDB (with key) and, if location is missing, ipwho.is.", "ip.fm 获取出口 IP，proxycheck.io 和已配置密钥的 AbuseIPDB 查询该 IP，缺少归属地时另查 ipwho.is。")).Style(caption)
		ui.Show(m.keyError.Get, func() {
			ui.Text(t("Keychain access failed. Check access or turn off saving and try again.", "钥匙串访问失败，请检查授权，或关闭保存开关后重试。")).Style(caption, s.TextColor(s.Palette.Danger))
		})
		ui.Show(m.savingKeys.Get, func() {
			ui.Text(t("Updating Keychain…", "正在更新钥匙串…")).Style(caption)
		})
		ui.Row().Children(func() {
			label := t("Repeat every 10 min after a manual check this session", "本次运行中，手动检测后每 10 分钟复查")
			ui.Text(label).Style(grow)
			ui.Switch(auto, "").Label(label).Disabled(busy)
		})
		ui.Show(func() bool { return problem.Get() != "" || m.OptionsError.Get() != "" }, func() {
			ui.Text(func() string {
				if problem.Get() != "" {
					return problem.Get()
				}
				return m.OptionsError.Get()
			}).Style(caption, s.TextColor(s.Palette.Danger))
		})
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Button(t("Clear settings", "清除设置")).Disabled(busy).OnClick(func() {
				m.saveScore(client.ScoreSettings{}, client.ScoreKeys{}, false, false)
			})
			ui.Spacer()
			ui.Button(t("Cancel", "取消")).Disabled(m.savingKeys.Get).OnClick(func() { m.Navigate(Diagnostics) })
			ui.PrimaryButton(t("Save settings", "保存设置")).Disabled(busy).OnClick(func() {
				cfg := client.ScoreSettings{ExpectedIP: strings.TrimSpace(expected.Peek()), Country: strings.ToUpper(strings.TrimSpace(region.Peek())), DirectIP: strings.TrimSpace(direct.Peek()), Proxy: strings.ToUpper(strings.TrimSpace(proxy.Peek()))}
				if !cfg.Valid() {
					problem.Set(t("Check the public IPv4s (must differ), region code and local proxy or TUN.", "请检查公网 IPv4（两个地址须不同）、两位地区代码及本机代理或 TUN。"))
					return
				}
				keys := client.ScoreKeys{Abuse: strings.TrimSpace(abuse.Peek()), ProxyCheck: strings.TrimSpace(key.Peek())}
				if remember.Peek() && keys == (client.ScoreKeys{}) {
					problem.Set(t("Enter a key or turn off Keychain storage.", "请填写至少一项密钥，或关闭钥匙串保存开关。"))
					return
				}
				problem.Set("")
				m.saveScore(cfg, keys, auto.Peek(), remember.Peek())
			})
		})
	})
}

func scoreColor(r client.ScoreResult) s.Color {
	switch {
	case r.Grade == client.ScoreDanger:
		return s.Palette.Danger
	case r.Grade == client.ScoreWarning || r.Unexpected || r.WrongCountry:
		return s.LightDark(s.Hex("#976000"), s.Hex("#ffce64"))
	case r.Grade == client.ScoreSafe:
		return s.LightDark(s.Hex("#08774c"), s.Hex("#61dfa6"))
	default:
		return s.Palette.TextMuted
	}
}

func (m *Model) scoreCard(l i18n.Locale, detail bool) {
	t := l.Text
	ui.Column().Style(s.Padding(14, 16), s.Gap(10), s.Background(faint), s.Radius(12)).Children(func() {
		ui.Row().Style(s.Gap(12)).Children(func() {
			ui.Text(t("Exit IP score", "出口 IP 评分")).Style(heading)
			ui.DynamicOn(func() client.ScoreResult { return m.state.Get().Score }, func(r client.ScoreResult) {
				ui.Text(l.ScoreSummary(r)).Style(heading, s.TextColor(scoreColor(r)))
				if !detail && r.IP != "" {
					ui.Text(strings.TrimSpace(r.IP + "  " + r.Country)).Style(caption)
				}
				if !r.Checked.IsZero() {
					ui.Text(r.Checked.Local().Format("01/02 15:04")).Style(caption)
				}
			})
			ui.Spacer()
			if !detail {
				ui.Button(t("Details", "评分详情")).OnClick(func() { m.Navigate(Diagnostics) })
				return
			}
			ui.Button(t("Configure…", "评分设置…")).OnClick(func() { m.Navigate(ScoreSettings) })
			ui.PrimaryButton(func() string {
				if m.state.Get().Scoring {
					return t("Checking…", "检测中…")
				}
				return t("Check IP", "检测 IP")
			}).Disabled(func() bool {
				st := m.state.Get()
				return m.loadingKeys.Get() || m.savingKeys.Get() || st.Scoring || !st.Can(client.CheckConnection) || !m.Options.Get().ScoreSettings.Valid()
			}).OnClick(m.Control.CheckScore)
		})
		if detail {
			ui.Show(m.keyError.Get, func() {
				ui.Text(t("Keychain unavailable. Review API keys in Configure.", "钥匙串不可用，请在评分设置中检查密钥。")).Style(caption, s.TextColor(s.Palette.Danger))
			})
			ui.DynamicOn(func() client.ScoreResult { return m.state.Get().Score }, func(r client.ScoreResult) {
				m.scoreDetails(l, r)
			})
		}
	})
}

func (m *Model) scoreDetails(l i18n.Locale, r client.ScoreResult) {
	t := l.Text
	cfg := m.Options.Peek().ScoreSettings
	if r.Checked.IsZero() && !cfg.Valid() {
		ui.Text(t("Set your expected IPv4, region and proxy first. Checks are off by default.", "请先设置预期出口 IPv4、归属地和代理。默认不发起检测。")).Style(caption)
		return
	}
	if r.Checked.IsZero() {
		ui.Text(t("Expected  ", "预期出口  ") + cfg.ExpectedIP + " · " + cfg.Country + "   /   " + cfg.Proxy).Style(caption)
		ui.Show(func() bool { return !m.loadingKeys.Get() && m.scoreKeys.Abuse == "" }, func() {
			ui.Text(t("Basic scoring uses four checks. Add an AbuseIPDB key for all five.", "无需密钥即可使用四项基础评分。填写 AbuseIPDB 密钥可启用五项完整评分。")).Style(caption)
		})
		ui.Text(t("Checking shares this probe’s IP with external services. See Configure for details.", "检测会向第三方服务提供本次出口 IP，详见评分设置。")).Style(caption)
		return
	}
	if r.IP == "" {
		ui.Text(t("No public IPv4 received from ip.fm. Check the selected route.", "未从 ip.fm 取得公网 IPv4，请检查所选代理或路由。")).Style(caption)
		return
	}
	if r.Direct {
		ui.Text(r.IP + t(" matches your known direct IP. Reputation queries skipped.", " 命中已知直连 IP，已跳过信誉查询。")).Style(s.TextColor(s.Palette.Danger))
		return
	}
	if r.Coverage != 0 {
		ui.Text(l.ScoreCoverage(r)).Style(caption)
	}
	if r.Changed {
		ui.Text(t("Exit IP changed since the last check.", "出口 IP 与上次检测不同。")).Style(caption)
	}
	row := func(name, value string, points, max int, warn bool) {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(name).Style(s.Width(152), s.FontSize(14))
			color := s.Palette.Text
			if warn {
				color = scoreColor(client.ScoreResult{Grade: client.ScoreWarning})
			}
			if value == "" {
				value = t("Unavailable", "暂无数据")
			}
			ui.Text(value).Selectable().Style(grow, s.FontSize(14), s.TextColor(color))
			label := "—"
			if r.Coverage != 0 && points >= 0 {
				label = fmt.Sprintf("%d / %d", points, max)
			}
			ui.Text(label).Style(s.FontSize(14), s.FontWeight(s.Semibold))
		})
	}
	compare := func(actual, expected string) string {
		if actual == "" {
			return ""
		}
		if actual != expected {
			return actual + t("   Expected ", "   预期 ") + expected
		}
		return actual + t("   Matches", "   符合预期")
	}
	row(t("Exit IPv4", "出口 IPv4"), compare(r.IP, cfg.ExpectedIP), r.IPPoints, 30, r.Unexpected)
	region := compare(r.Country, cfg.Country)
	if r.Conflict {
		region = t("Sources disagree", "不同来源的归属地不一致")
	}
	row(t("Country / region", "IP 归属地"), region, r.CountryPoints, 15, r.WrongCountry || r.Conflict)
	abuse, risk := "", ""
	abusePoints := -1
	if r.Abuse != nil {
		abusePoints = r.AbusePoints
		abuse = fmt.Sprintf(t("90-day confidence %d%%", "近 90 天滥用置信度 %d%%"), *r.Abuse)
	} else if m.scoreKeys.Abuse == "" {
		abuse = t("No key · excluded", "未填密钥，未计入")
	} else {
		abuse = t("Lookup failed · excluded", "查询失败，未计入")
	}
	if r.Risk != nil {
		risk = fmt.Sprintf(t("Risk %d / 100", "风险值 %d / 100"), *r.Risk)
	}
	row("AbuseIPDB", abuse, abusePoints, 30, false)
	row("proxycheck.io", risk, r.RiskPoints, 15, false)
	network := r.Network
	if r.ASN != "" {
		network += " · " + r.ASN
	}
	if r.NetworkPoints < 0 {
		network = t("Unclassified", "未识别")
	}
	row(t("Network type", "网络类型"), network, r.NetworkPoints, 10, false)
	if r.Coverage != 0 && (r.Unexpected || r.WrongCountry) {
		ui.Text(t("An unexpected exit or region always triggers at least a warning.", "出口地址或归属地与预期不符，至少显示警告。")).Style(caption)
	}
	if r.Coverage == 0 {
		ui.Text(t("Missing basic checks or conflicting locations. No score available.", "基础检测项缺失或归属地冲突，暂不评分。")).Style(caption)
	} else if r.Coverage < 100 {
		ui.Text(fmt.Sprintf(t("Estimate from %d of %d available points. AbuseIPDB is excluded.", "已检测项目得分 %d/%d，按比例折算为百分制，未计入 AbuseIPDB。"), r.Earned(), r.Coverage)).Style(caption)
	}
	note := cfg.Proxy + t(" · Only this probe’s exit is measured.", " · 仅代表本次检测请求的出口。")
	if r.Checked.After(r.Fetched) {
		note += t(" Reputation cached at ", " 信誉缓存于 ") + r.Fetched.Local().Format("15:04")
	}
	ui.Text(note).Style(caption)
	if r.Coverage != 0 {
		ui.Text(t("80–100 Safe     50–79 Warning     0–49 Danger", "80–100 安全     50–79 警告     0–49 危险")).Style(caption)
	}
}
