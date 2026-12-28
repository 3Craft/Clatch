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
	case "reader":
		return t("Cannot verify rules. Check Clatch Sentinel.", "无法核验规则，请检查 Clatch Sentinel")
	case "rules":
		return t("Protection needs verification", "防护规则异常或未生效")
	case "invalid":
		return t("Enter a public IPv4 or a full domain name", "请填写公网 IPv4 或完整节点域名")
	case "dns":
		return t("No usable public IPv4 from DNS. Check the domain and system DNS.", "未解析到可用的公网 IPv4，请检查域名和系统 DNS。")
	case "denied":
		return t("Direct access blocked for one or more addresses", "有地址被阻止直连")
	case "watch":
		return t("Domain sync needs the watch service", "域名同步需要启用后台守护")
	case "select":
		return t("Synced proxy domains", "已同步的代理节点域名")
	case "allowed":
		return t("Direct access allowed for all addresses", "所有地址均允许直连")
	default:
		return t("Direct access unknown", "无法判断是否允许直连")
	}
}
