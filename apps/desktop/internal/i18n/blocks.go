package i18n

import (
	"errors"

	"clatch-gateway/internal/client"
)

func (l Locale) BlockError(err error, mac bool) string {
	t := l.Text
	if !mac {
		switch {
		case errors.Is(err, client.ErrVerifyPermission):
			return t("Open Clatch as administrator to read WFP events.", "请在防护面板进入管理员模式，再打开拦截日志。")
		case errors.Is(err, client.ErrLogDisabled):
			return t("Windows network event collection is off. Clatch leaves this setting unchanged.", "Windows 未开启网络事件收集。Clatch 不会更改此系统设置。")
		case errors.Is(err, client.ErrLogChanged):
			return t("WFP rules changed. Check protection and retry.", "WFP 规则已变更，请核验防护后重试。")
		case errors.Is(err, client.ErrLogInactive):
			return t("No Clatch rules installed. Enable protection and retry.", "未安装 Clatch 规则，请启用防护后重试。")
		default:
			return t("Cannot read WFP events. Check protection and retry.", "无法读取 WFP 事件，请核验防护后重试。")
		}
	}
	switch {
	case errors.Is(err, client.ErrLogInterface):
		return t("The PF log interface pflog0 is unavailable.", "PF 日志接口 pflog0 未启用。")
	case errors.Is(err, client.ErrLogDisabled):
		return t("Logging is disabled. Enable log_denied in the Mac configuration and reapply the rules.", "未开启拦截记录。请将 Mac 配置中的 log_denied 设为 true 并重新应用规则。")
	case errors.Is(err, client.ErrLogInactive):
		return t("No active logging rules. Check Clatch protection and try again.", "未找到生效中的日志规则。请检查 Clatch 防护状态后重试。")
	case errors.Is(err, client.ErrLogReader):
		return t("Open Settings in the latest app, recheck local components and update Clatch Sentinel.", "请在新版 App 的设置中重新核验本机组件，升级 Clatch Sentinel 后重试。")
	case errors.Is(err, client.ErrReaderUnavailable), errors.Is(err, client.ErrCancelled), errors.Is(err, client.ErrTouchID):
		return l.Feedback(client.State{Problem: err})
	default:
		return t("Could not read the block log. Check Clatch Sentinel and pflog0, then retry.", "读取拦截日志失败。请检查 Clatch Sentinel 和 pflog0 后重试。")
	}
}
