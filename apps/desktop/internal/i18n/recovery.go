package i18n

import (
	"fmt"

	"clatch-gateway/internal/client"
)

func (l Locale) Reconnect(s *client.State) string {
	t := l.Text
	if s.Status.State != "healthy" || s.Status.CanResume || s.Status.ExternalTrial {
		return t("Waiting for verified protection", "等待防护核验通过")
	}
	r := s.Reconnect
	mode := t("Watching for network switches", "正在监听切网事件")
	if r.Polling {
		mode = t("Notifications unavailable, polling routes", "系统通知不可用，正在轮询路由")
	}
	if r.When.IsZero() {
		return mode
	}
	message := fmt.Sprintf(t("Closed %d of %d", "已关闭 %d/%d 条"), r.Closed, r.Candidates)
	switch r.Skipped {
	case "ambiguous":
		message = t("Source address unchanged", "源地址未变，已跳过")
	case "controller":
		message = t("Could not verify Clash Verge sessions", "无法核对 Clash Verge 连接")
	case "tcp":
		message = t("TCP table unavailable, skipped cleanup", "无法读取完整 TCP 表，已跳过清理")
	case "changed":
		message = t("Route changed again", "路由再次变化，已跳过")
	case "guard":
		message = t("Could not verify protection", "防护未通过核验，已跳过")
	case "partial":
		message += t(" · incomplete verification", " · 未全部确认")
	default:
		if r.Candidates == 0 {
			message = t("No matching sessions", "无符合条件的连接")
		}
	}
	return fmt.Sprintf("%s · %s %s → %s · %s · %d ms", mode, r.When.Local().Format("15:04:05"), r.From, r.To, message, r.Elapsed.Milliseconds())
}

func (l Locale) Recovery(r *client.RecoveryReport) string {
	t := l.Text
	if r == nil {
		return t("Not checked", "尚未诊断")
	}
	switch r.Issue() {
	case "paused":
		return t("Checks suspended during pause or trial", "暂停或试用期间暂不修复")
	case "offline":
		return t("No IPv4 default route detected", "未检测到 IPv4 默认路由")
	case "proxy":
		return t("Local proxy port unavailable", "本机代理端口不可用")
	case "reader":
		return t("Cannot verify rules. Check the read-only service.", "无法核验规则，请检查只读服务")
	case "rules":
		return t("Protection needs verification", "防护规则异常或未生效")
	case "invalid":
		return t("Enter a public IPv4 or a full domain name", "请填写公网 IPv4 或完整节点域名")
	case "dns":
		return t("No usable public IPv4 for a node", "节点 DNS 未返回可用的公网 IPv4")
	case "denied":
		return t("A node address is blocked by PF", "节点地址未获 PF 放行")
	case "connecting":
		return t("PF allows the node. TCP connection still pending.", "PF 已放行，节点 TCP 连接尚未建立，请检查上游网络")
	case "watch":
		return t("Domain sync needs the watch service", "域名同步需要启用后台守护")
	case "select":
		return t("Choose a node to check its direct access", "请选择节点以检查直连权限")
	case "allowed":
		return t("Node addresses allowed by PF", "节点地址已获 PF 放行")
	default:
		return t("Node status unknown", "节点状态未知")
	}
}
