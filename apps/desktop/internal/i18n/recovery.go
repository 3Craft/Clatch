package i18n

import "clatch-gateway/internal/client"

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
