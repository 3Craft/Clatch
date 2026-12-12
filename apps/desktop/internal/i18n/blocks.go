package i18n

import (
	"errors"

	"clatch-gateway/internal/client"
)

func (l Locale) BlockError(err error) string {
	t := l.Text
	switch {
	case errors.Is(err, client.ErrLogInterface):
		return t("The PF log interface pflog0 is unavailable.", "PF 日志接口 pflog0 未启用。")
	case errors.Is(err, client.ErrLogDisabled):
		return t("Logging is disabled. Enable log_denied in the Mac configuration and reapply the rules.", "未开启拦截记录。请将 Mac 配置中的 log_denied 设为 true 并重新应用规则。")
	case errors.Is(err, client.ErrLogInactive):
		return t("No active logging rules. Check Clatch protection and try again.", "未找到生效中的日志规则。请检查 Clatch 防护状态后重试。")
	case errors.Is(err, client.ErrLogReader):
		return t("Update the read-only service with install-reader.sh in the new app, then retry.", "请用新版应用内的 install-reader.sh 更新只读服务后重试。")
	case errors.Is(err, client.ErrReaderUnavailable), errors.Is(err, client.ErrCancelled), errors.Is(err, client.ErrTouchID):
		return l.Feedback(client.State{Problem: err})
	default:
		return t("Could not read the block log. Check the reader and pflog0, then retry.", "读取拦截日志失败。请检查只读服务和 pflog0 后重试。")
	}
}
