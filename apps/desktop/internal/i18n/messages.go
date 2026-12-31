// Package i18n contains the desktop's English and Simplified Chinese copy.
// CLI diagnostics remain verbatim so they can be copied into a support report.
package i18n

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"clatch-gateway/internal/client"
)

type Locale bool

func (l Locale) Text(en, zh string) string {
	if l {
		return zh
	}
	return en
}

func (l Locale) Whitelist() string { return l.Text("Direct list", "直连名单") }
func (l Locale) BlockLog() string  { return l.Text("Block log", "拦截日志") }
func (l Locale) Sentinel() string  { return l.Text("Clatch Sentinel", "Clatch Sentinel（哨兵）") }
func (l Locale) Quit() string      { return l.Text("Quit Clatch", "退出客户端") }
func (l Locale) Open() string      { return l.Text("Open Clatch", "打开 Clatch") }
func (l Locale) PauseLabel(resume bool) string {
	if resume {
		return l.Text("Resume now", "立即恢复")
	}
	return l.Text("Pause protection", "暂停防护")
}

func (l Locale) Status(s client.State) string {
	t := l.Text
	if s.Retrying {
		return t("Retrying recovery", "正在重试恢复")
	}
	if s.Busy == client.Resume {
		return t("Resuming…", "正在恢复…")
	}
	if s.Busy == client.Refresh || s.Busy == client.AuthorizeStatus || s.Windows() && s.Busy == client.List {
		return t("Checking…", "正在核验…")
	}
	switch s.Status.State {
	case "healthy":
		return t("Protected", "防护已生效")
	case "inactive":
		return t("Off", "未启用")
	case "paused":
		return t("Paused", "已暂停")
	case "degraded":
		if s.DetachedGuard() {
			return t("Protection is off", "防护未生效")
		}
		return t("Needs attention", "需要处理")
	case "pending":
		if s.TrialOverdue() {
			return t("Trial expired", "试用已到期")
		}
		return t("Pending", "待确认")
	case "unconfigured":
		return t("Not configured", "未配置")
	}
	return t("Unverified", "待核验")
}

func (l Locale) LookupInput(mac bool) string {
	if mac {
		return l.Text("Enter one IPv4 or IPv6 address or a domain without a scheme, port, path or subnet mask.", "请输入单个 IPv4、IPv6 地址或完整域名，去掉协议、端口、路径或网段掩码。")
	}
	return l.Text("Enter a single IPv4 or IPv6 address. Domains and networks aren’t supported.", "请填写单个 IPv4 或 IPv6 地址。不支持域名或网段。")
}

func (l Locale) Feedback(s client.State) string {
	t := l.Text
	switch s.Busy {
	case client.DownloadUpdate, client.InstallUpdate:
		return ""
	case client.UpdateComponents:
		return t("Authorizing and verifying the component update…", "正在请求授权、升级并核验组件…")
	case client.InstallComponents:
		return t("Authorizing, installing and checking the components…", "正在请求授权、安装并核验组件…")
	case client.RepairRules:
		return t("Reloading and verifying saved rules…", "正在重新加载并核验已有规则…")
	case client.PlanInstall:
		return t("Preparing a preview…", "正在预览变更…")
	case client.StartTrial:
		return t("Starting trial…", "正在启用试用防护…")
	case client.KeepTrial:
		return t("Confirming protection…", "正在确认防护…")
	case client.RollbackTrial:
		return t("Rolling back…", "正在回滚…")
	case client.CheckConnection:
		return t("Checking connectivity…", "正在检查连接…")
	case client.ExplainAddress:
		return t("Looking up the address…", "正在查询地址…")
	case client.UpdateGeoIP:
		return t("Downloading and verifying GeoIP CN…", "正在下载并校验 GeoIP CN…")
	case client.ApplyGeoIP:
		return t("Authorizing and applying GeoIP CN…", "正在请求授权并应用 GeoIP CN…")
	}
	if s.Busy != client.Idle {
		return t("Working…", "正在处理…")
	}
	if err := s.Problem; err != nil {
		switch {
		case s.GeoIPResult != nil && s.GeoIPResult.Applied:
			return t("GeoIP CN applied. Could not refresh the whitelist or protection status.", "GeoIP CN 已应用，未能重新读取白名单或防护状态。")
		case errors.Is(err, client.ErrFlClashFakeIP):
			return t("FlClash Fake-IP detected. In Tools → DNS, set DNS mode to redir-host and preview again, or enter the real server IPv4.", "检测到 FlClash Fake-IP。请在 FlClash 的工具 → DNS 中临时将 DNS 模式设为 redir-host，再预览。也可手填服务器真实 IPv4。")
		case errors.Is(err, client.ErrSetupTUN):
			return t("Cannot verify the tunnel. Check the active TUN and preview again.", "无法确认隧道，请检查当前 TUN 后重新预览。")
		case errors.Is(err, client.ErrSetupChanged):
			return t("The saved list or tunnel changed. Verify the rules and preview again.", "直连名单或隧道已变化。请核验规则后重新预览。")
		case errors.Is(err, client.ErrSetupCLI):
			return t("Update components in Setup, then preview your selection again.", "当前 CLI 不支持这项操作。请在向导中升级组件，再重新预览。")
		case errors.Is(err, client.ErrTrialRestore):
			return t("The list or backup changed. Check the direct list before retrying. The backup was retained.", "名单或备份已变化，未覆盖当前名单。备份已保留，请先检查直连名单。")
		case errors.Is(err, client.ErrTrialStatus):
			if s.Status.State == "pending" {
				return t("A trial is running. Verify the rules and check connectivity, or roll back now.", "检测到试用正在进行。请核验规则并检查连接，或立即回滚。")
			}
			if s.Status.State == "inactive" || s.Status.State == "unconfigured" {
				return t("Protection is off. Check the saved list and TUN, then preview again.", "防护仍未启用。请检查已保存的直连名单和 TUN 后重新预览。")
			}
			return t("Could not confirm the result. Verify the rules before retrying.", "无法确认操作结果，请先核验规则再重试。")
		case errors.Is(err, client.ErrSetupDNS):
			host := strings.TrimPrefix(err.Error(), client.ErrSetupDNS.Error()+": ")
			return fmt.Sprintf(t("No usable public IPv4 for %s. Check DNS or enter the server IPv4. Fake-IP is excluded.", "%s 未解析到可用的公网 IPv4，请检查 DNS 或手填服务器 IPv4。已排除 Fake-IP。"), host)
		case errors.Is(err, client.ErrSetupGeoIP):
			return t("GeoIP CN download or verification failed. Check GitHub access, or turn off GeoIP CN and retry.", "GeoIP CN 下载或校验失败。请检查 GitHub 连接，或关闭 GeoIP CN 后重新预览。")
		case errors.Is(err, client.ErrGeoIPChanged):
			if s.Mac && s.Status.State == "inactive" {
				return t("A GeoIP selection already exists. Turn off the download to keep it, or choose Start over.", "已有 GeoIP 配置。关闭下载开关可沿用原配置，也可点“重新配置”重新选择。")
			}
			return t("GeoIP settings changed. Refresh the whitelist before updating.", "GeoIP 设置已变更，请先刷新白名单。")
		case errors.Is(err, client.ErrInput) && s.FeedbackAction == client.ExplainAddress:
			return l.LookupInput(s.Mac)
		case errors.Is(err, client.ErrInput):
			return t("Enter one IPv4 address or an aligned CIDR such as 192.0.2.0/24.", "请输入一个 IPv4 地址或对齐的网段，例如 192.0.2.0/24。")
		case errors.Is(err, client.ErrMinutes):
			return t("Enter a positive whole number of minutes.", "请输入有效的正整数分钟数。")
		case errors.Is(err, client.ErrNotFound):
			return t("No exact entry matches.", "没有完全匹配的条目。")
		case errors.Is(err, client.ErrLastEntry):
			return t("Keep at least one direct network.", "至少需保留一条直连网段。")
		case errors.Is(err, client.ErrVerifyPermission) && s.Linux:
			return t("Authorize a read to verify the gateway rules.", "需要授权读取网关规则，才能核验防护。")
		case errors.Is(err, client.ErrVerifyPermission):
			return t("Reopen as administrator to verify protection. You can still edit the whitelist.", "请进入管理员模式核验防护。当前仍可编辑白名单。")
		case errors.Is(err, client.ErrAppliedUnverified):
			return t("List applied. Verify the current rules before making further changes.", "名单已写入，尚未核验。请重新核验防护后再修改。")
		case errors.Is(err, client.ErrComponentBundle):
			return t("Open the complete Clatch.app from a trusted build and try again.", "请从可信来源获取完整的 Clatch.app，重新打开后再试。")
		case errors.Is(err, client.ErrComponentConflict):
			return t("Installation conflict. Check the existing CLI, its directory permissions and the account that owns Clatch Sentinel.", "检测到安装冲突。请检查已有 CLI、目录权限和 Clatch Sentinel 所属账户，再重试。")
		case errors.Is(err, client.ErrComponentChanged):
			return t("The installed components changed. Recheck before continuing.", "本机组件已发生变化，请重新核验后再操作。")
		case errors.Is(err, client.ErrComponentUpgrade):
			return t("CLI update failed. Check protection and the installed versions before retrying.", "CLI 升级失败。请重新核验防护状态和组件版本后重试。")
		case errors.Is(err, client.ErrComponentInstall):
			return t("Could not verify installation. Recheck the status or see the setup guide.", "未能确认组件安装成功。请重新核验，或查看安装指南。")
		case errors.Is(err, client.ErrReaderUnavailable):
			return t("Clatch Sentinel is unavailable. Open Protection to install the components or recheck.", "无法连接 Clatch Sentinel。请到防护页安装组件或重新核验。")
		case errors.Is(err, client.ErrReaderQuery):
			return t("Could not read Clatch data. Check the configuration and try again.", "读取失败，请检查 Clatch 配置后重试。")
		case errors.Is(err, client.ErrTouchID):
			return t("Touch ID cancelled or unavailable. Try again to recheck authorization options.", "Touch ID 授权已取消或不可用。再次操作时将重新检测授权方式。")
		case errors.Is(err, client.ErrCancelled):
			return t("Authorization cancelled.", "已取消授权。")
		case errors.Is(err, client.ErrSaved):
			return t("Draft saved. Protection unverified. ", "草稿已保存，防护待核验。") + err.Error()
		default:
			return err.Error()
		}
	}
	if s.LastAction == client.InstallComponents && s.Status.State == "unconfigured" {
		return t("The CLI and Clatch Sentinel are ready. Protection is still off.", "CLI 和 Clatch Sentinel 已就绪，尚未启用防护。")
	}
	if result := s.GeoIPResult; result != nil {
		if !result.Applied {
			return t("GeoIP CN is up to date.", "GeoIP CN 已是最新。")
		}
		return fmt.Sprintf(t("GeoIP CN updated. Added %d networks, removed %d.", "GeoIP CN 已更新，新增 %d 个网段，移除 %d 个。"), result.Added, result.Removed)
	}
	if s.Covered != "" {
		return t("Already allowed by ", "已放行于 ") + s.Covered
	}
	if s.Changed != "" {
		if s.LastAction == client.Delete {
			return t("Removed ", "已移除 ") + s.Changed
		}
		return t("Added ", "已添加 ") + s.Changed
	}
	var lines []string
	if s.LastAction == client.UpdateComponents {
		lines = append(lines, t("Components updated and verified.", "组件已升级并通过核验。"))
	}
	if until := s.Status.ExpiresAt; until != "" {
		if end, err := time.Parse(time.RFC3339, until); err == nil {
			until = end.Local().Format("2006-01-02 15:04:05")
		}
		lines = append(lines, t("Scheduled end · ", "预计结束时间 · ")+until)
	}
	lines = append(lines, s.Status.Issues...)
	lines = append(lines, s.Status.Warnings...)
	if len(lines) > 0 {
		return strings.Join(lines, "\n")
	}
	if !s.Windows() {
		if s.Status.State == "" {
			return t("Check protection again.", "请重新核验防护状态。")
		}
		if s.Status.Verify == nil {
			return s.Status.Summary
		}
	}
	return ""
}

func (l Locale) WindowsScope(s client.State) string {
	if nic := s.WindowsInterface; nic != nil {
		return fmt.Sprintf(l.Text("All except adapter %d", "除网卡 %d 外的所有网卡"), nic.Index)
	}
	return l.Text("All adapters on this PC", "本机所有网卡")
}

type Prompt struct{ Title, Body, Details, Action string }

func (l Locale) Confirm(s client.State) Prompt {
	t := l.Text
	p := s.Prompt
	switch p.Action {
	case client.DownloadUpdate:
		return l.confirmUpdate(s)
	case client.FollowNode:
		return Prompt{t("Follow this node domain?", "持续同步此节点域名？"), t("The system resolver will be trusted for future IPv4 changes. All apps can reach those addresses on all ports, even after quitting. Only approve a domain you control and a trusted resolver.", "将信任系统 DNS 后续解析出的公网 IPv4。所有应用均可直连这些地址的任意端口，退出桌面端后仍生效。请仅授权可控域名，并确保 DNS 可信。"), p.Summary, t("Authorize sync", "授权同步")}
	case client.UnfollowNode:
		return l.removal(s, Prompt{t("Stop following this domain?", "停止同步此域名？"), t("Clatch will no longer update the IPv4 addresses for this domain.", "将撤销此域名的动态授权，停止同步后续的 IPv4 变化。"), p.Summary, t("Stop sync", "停止同步")})
	case client.RepairRules:
		if s.DetachedGuard() {
			return Prompt{t("Restore protection?", "恢复已有防护？"),
				t("Clatch will reload the main PF ruleset using your saved policy, then verify it. This may interrupt connections or replace other live PF rules. Connect your TUN proxy first.",
					"Clatch 将按已有配置重载系统 PF 主规则集并重新核验。此操作可能中断网络或替换其他正在生效的 PF 规则。请先连接 TUN 代理。"),
				"", t("Restore protection", "恢复防护")}
		}
		return Prompt{t("Reload saved PF rules?", "重新加载已保存的 PF 规则？"), t("Recheck trusted TUN interfaces and reapply the saved policy. Existing connections may be interrupted.", "重新识别可信 TUN 并应用已保存的规则，可能短暂影响现有连接。"), "", t("Reload rules", "重新加载")}
	case client.StartTrial:
		scope := t("This changes system filtering and may interrupt network access.", "将更改系统过滤规则，可能导致网络中断。")
		if s.Linux {
			scope = t("This changes networking and filtering for the gateway and its clients.", "将修改网关的网络配置和过滤规则，影响经此网关上网的所有设备。")
		}
		if p.Install.ResetPolicy {
			scope += t(" The → entries replace your direct list, followed domains and GeoIP selection for all apps. Rollback restores the previous list.", "试用时，→ 标出的内容将替换原直连名单、跟随域名及 GeoIP 选择，对所有应用生效。回滚会恢复原名单。")
		} else if p.Install.AddToSaved {
			scope += t(" The listed + addresses will be saved for all apps before the trial and kept after rollback.", "开始试用前，会将 + 标出的地址保存到直连名单，所有应用均可直连。回滚后仍会保留这些地址。")
		} else if p.Install.Servers != "" {
			scope += t(" Clatch will create a new local policy and configuration.", "同时会创建本机策略和配置文件。")
		}
		return Prompt{t("Start a 10-minute trial?", "开始试用 10 分钟？"), scope + t(" Test from the local console. Unconfirmed changes are scheduled to roll back.", "请在本机测试。若未确认，系统将在到期时尝试回滚。"), p.Summary, t("Start trial", "开始试用")}
	case client.KeepTrial:
		body := t("Keep these rules and cancel automatic rollback only if you have tested your apps.", "仅在亲自测试常用应用可用后保留规则，并取消自动回滚。")
		if s.Health.Proxy != "ok" || s.Health.DNS != "ok" || s.Health.Direct != "ok" {
			body = t("Some tests failed or lack evidence. Direct access may be blocked by policy. ", "有检查失败或缺少结果，直连也可能已按策略被阻止。") + body
		}
		return Prompt{t("Keep protection?", "保留防护？"), body, "", t("Tested, keep rules", "已实测，保留防护")}
	case client.RollbackTrial:
		return Prompt{t("End the trial?", "结束试用？"), t("Revert the installation now. Connections may drop and direct network access may return.", "将立即回滚本次安装。连接可能中断，设备也可能恢复直连。"), "", t("Roll back", "确认回滚")}
	case client.UpdateGeoIP:
		if s.CanImportCN() {
			return Prompt{t("Import GeoIP CN?", "导入 GeoIP CN？"), t("Download and verify V2Fly data. After authorization all apps can connect directly to mainland China IPv4 networks. Custom entries are kept.", "从 V2Fly 下载数据并校验 SHA-256。授权后所有应用均可直连中国大陆 IPv4 网段，原有自定义条目会保留。"), "", t("Download", "下载")}
		}
		if s.Windows() {
			return Prompt{t("Update GeoIP CN?", "更新 GeoIP CN？"),
				t("Download the CN IPv4 networks from V2Fly and verify SHA-256. Custom entries stay intact. Choose “Apply changes…” to allow direct connections to these networks.",
					"将从 V2Fly 下载 CN 的 IPv4 网段并校验 SHA-256，保留自定义条目。点“应用更改…”并确认后，才会放行这些网段的直连流量。"),
				"", t("Update", "确认更新")}
		}
		source := "V2Fly"
		if p.GeoIP.Preset == "loyalsoldier" {
			source = "Loyalsoldier"
		}
		return Prompt{t("Update GeoIP CN?", "更新 GeoIP CN？"),
			fmt.Sprintf(t("Clatch will download GeoIP data from %s and verify its SHA-256 checksum. Applying the update may require administrator authorization. Custom entries will be preserved.",
				"将从 %s 下载 GeoIP 数据并校验 SHA-256。应用更新时可能需要管理员授权，已有自定义条目会保留。"), source),
			"", t("Update", "确认更新")}
	case client.RemoveGeoIP:
		return l.removal(s, Prompt{t("Remove GeoIP CN?", "移除 GeoIP CN？"),
			t("Remove the CN group from the draft. Custom entries stay intact. Apply the changes to update protection.",
				"将从草稿中移除 CN 分组，保留自定义条目。应用更改后生效。"), "", t("Remove group", "移除分组")})
	case client.EnableWatch:
		return Prompt{t("Enable background guard?", "启用后台守护？"),
			t("After authorization, macOS will start Clatch now and at boot. It checks protection every 3 seconds and when networks change, and repairs drift even after you quit the desktop app. Pauses are respected.",
				"授权后立即注册并启动守护进程，开机自动运行。每 3 秒巡检一次，网络变化时也会核验防护并尝试修复异常。退出客户端后仍有效，暂停防护期间不会自动修复。"),
			"", t("Enable", "确认启用")}
	case client.DisableWatch:
		return Prompt{t("Disable background guard?", "停用后台守护？"),
			t("Stop automatic checks and repairs and remove the startup job. Existing PF rules, pause timers and Clatch Sentinel stay in place.",
				"停止自动检查和修复，并取消开机启动。现有 PF 规则、暂停计时和 Clatch Sentinel 都会保留。"),
			"", t("Disable", "确认停用")}
	case client.ConfirmQuit:
		msg := t("Unsaved whitelist changes will be lost.", "尚未保存的白名单改动将丢失。")
		if s.Status.CanResume {
			msg = t("Quitting ends this pause immediately and restores the installed rules.", "退出将提前结束暂停，恢复已安装的防护规则。")
		}
		return Prompt{t("Quit Clatch?", "退出客户端？"), msg, "", l.Quit()}
	case client.Apply:
		body := l.WindowsScope(s) + t(". Only the following IPv4 networks and IPv6 loopback (::1) will be allowed on protected adapters. TUN, Fake-IP, direct DNS and LAN traffic may stop working. To recover, choose Remove protection.", "。受保护的网卡仅放行以下 IPv4 网段和 IPv6 回环地址 (::1)。TUN、Fake-IP、直连 DNS 和局域网可能中断。需要恢复时请点“解除保护”。")
		body += t(" Apply only from a local console. No automatic rollback.", "请在本机操作，应用后不会自动回滚。")
		if len(s.Plan.DirectCIDRs) == 1 && s.Plan.DirectCIDRs[0] == "127.0.0.0/8" {
			body = t("Loopback only. Your remote proxy will be disconnected. ", "仅放行回环地址，远端代理将断开。") + body
		}
		if n := len(s.WindowsCN); n > 0 {
			body = fmt.Sprintf(t("Includes %d GeoIP CN networks. ", "包含 GeoIP CN 的 %d 个网段。"), n) + body
		}
		title, action := t("Enable protection?", "启用网络保护？"), t("Enable", "确认启用")
		if s.Edited() {
			title, action = t("Apply whitelist and enable protection?", "应用白名单并启用保护？"), t("Apply", "确认应用")
		} else if s.Status.State == "healthy" {
			title, action = t("Reapply protection rules?", "重新应用防护规则？"), t("Reapply", "重新应用")
		}
		return Prompt{title, body, strings.Join(s.Plan.DirectCIDRs, "\n"), action}
	case client.Disable:
		return Prompt{t("Remove protection?", "解除网络保护？"), t("Clatch will remove its protection rules. Apps may then connect directly, subject to other firewall rules.", "Clatch 将移除保护规则。应用随后可以直连网络，系统的其他防火墙规则仍然有效。"), "", t("Remove protection", "解除保护")}
	case client.Elevate:
		body := t("Review the settings and confirm the operation again in the new window.", "请在管理员窗口中核对设置并再次确认操作。")
		var details string
		if p.Save {
			body += t(" The edited list will be saved before requesting access.", "请求权限前会保存当前白名单。")
			if n := len(s.WindowsCN); n > 0 {
				body += fmt.Sprintf(t(" Includes %d GeoIP CN networks.", "包含 GeoIP CN 的 %d 个网段。"), n)
			}
			if s.Plan != nil {
				details = strings.Join(s.Plan.DirectCIDRs, "\n")
			}
		} else if s.Edited() {
			body += t(" Unsaved edits will be lost.", "尚未保存的改动将丢失。")
		}
		return Prompt{t("Reopen as administrator?", "以管理员身份重新打开？"), body, details, t("Reopen", "重新打开")}
	case client.Pause:
		body := fmt.Sprintf(t("Allow direct connections for %d minutes?", "允许直接连接 %d 分钟？"), p.Minutes)
		if s.Linux {
			body += t(" This affects every device using this gateway.", "会影响经此网关上网的所有设备。")
		}
		if s.Windows() {
			body += t(" Other Windows firewall rules still apply. Quitting ends this pause.", "其他 Windows 防火墙规则仍然生效。退出客户端会提前结束暂停。")
		} else {
			body += t(" The pause continues if you quit Clatch.", "退出客户端后，暂停仍会继续。")
		}
		return Prompt{t("Pause protection?", "暂停防护？"), body, "", t("Pause", "确认暂停")}
	case client.Add:
		scope := t("All apps can connect directly on any port immediately.", "所有应用都能直连这些地址的任意端口，立即生效。")
		if s.Linux {
			scope = t("Applies immediately to every device using this gateway, on all ports.", "立即放行使用此网关的所有设备到这些地址的全部端口。")
		}
		return Prompt{t("Allow this network?", "允许直连此网段？"), scope, l.networkRange(p.CIDR), t("Allow now", "立即放行")}
	case client.Delete:
		when := t("Remove all exact matches from the draft. Apply the changes to update protection.", "将从草稿中移除所有完全匹配的条目。应用更改后生效。")
		if !s.Windows() {
			when = t("This updates the direct list immediately.", "将立即更新直连名单。")
		}
		return l.removal(s, Prompt{t("Remove this entry?", "删除此条目？"), when, l.networkRange(p.CIDR), t("Delete entry", "删除条目")})
	}
	return Prompt{}
}

func (l Locale) networkRange(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() || p.Bits() == 32 {
		return cidr
	}
	start := p.Masked().Addr().As4()
	count := uint64(1) << (32 - p.Bits())
	var end [4]byte
	binary.BigEndian.PutUint32(end[:], binary.BigEndian.Uint32(start[:])+uint32(count-1))
	return fmt.Sprintf(l.Text("%s · %d addresses\n%s – %s", "%s · %d 个地址\n%s – %s"), cidr, count, p.Masked().Addr(), netip.AddrFrom4(end))
}
