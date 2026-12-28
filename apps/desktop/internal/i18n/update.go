package i18n

import (
	"errors"
	"fmt"
	"strings"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/desktopupdate"
)

func (l Locale) AppVersion(s client.State) string {
	if desktopupdate.Stable(s.AppUpdate.Current) {
		return l.Text("Clatch Desktop ", "Clatch 桌面端 ") + s.AppUpdate.Current
	}
	return l.Text("Clatch Desktop · Development build", "Clatch 桌面端 · 开发版")
}

func (l Locale) UpdateStatus(s client.State) string {
	t := l.Text
	u := s.AppUpdate
	switch {
	case u.Checking:
		return t("Checking GitHub for a stable release…", "正在从 GitHub 检查正式版…")
	case s.Busy == client.DownloadUpdate:
		return fmt.Sprintf(t("Downloading %s · %d%%", "正在下载 %s · %d%%"), u.Release.Tag, u.Percent)
	case s.Busy == client.InstallUpdate && s.Linux:
		return t("Approve the desktop update in the system dialog…", "请在系统对话框中授权更新桌面端…")
	case s.Busy == client.InstallUpdate:
		return t("Installing the verified update…", "正在安装已校验的更新…")
	case u.Installed:
		return t("Restarting Clatch…", "正在重启 Clatch…")
	case errors.Is(u.Problem, desktopupdate.ErrNetwork):
		return t("Couldn’t reach GitHub. Check your connection and proxy, then try again.", "无法连接 GitHub，请检查网络和代理后重试。")
	case errors.Is(u.Problem, desktopupdate.ErrRateLimit):
		return t("GitHub limited this request. Try again later.", "GitHub 限制了此次请求，请稍后重试。")
	case errors.Is(u.Problem, desktopupdate.ErrRelease):
		return t("No complete stable package for this device. Check again later.", "暂未找到适合此设备的完整正式版，请稍后再检查。")
	case errors.Is(u.Problem, desktopupdate.ErrIntegrity):
		return t("Verification failed. Check for updates again to get a fresh package.", "更新包未通过校验，请重新检查更新并下载。")
	case errors.Is(u.Problem, desktopupdate.ErrRecord):
		return t("Check the gateway installation record before updating.", "无法核验网关安装记录，请检查安装状态后重试。")
	case errors.Is(u.Problem, desktopupdate.ErrHelperNetwork):
		return t("The system helper needs access to api.github.com to confirm the release. Retry or use the desktop installer.", "系统辅助程序需访问 api.github.com 核验发行版。请稍后重试，或使用桌面端安装包。")
	case errors.Is(u.Problem, desktopupdate.ErrTrial):
		return t("Finish the gateway trial before updating.", "请先结束网关试用，再更新桌面端。")
	case errors.Is(u.Problem, client.ErrVerifyPermission):
		return t("Authorize the desktop update using your system’s polkit agent.", "请通过系统的 polkit 授权对话框批准更新。")
	case errors.Is(u.Problem, desktopupdate.ErrLocation):
		if s.Linux {
			return t("Run the installed app and check its helper. See the release for manual installation.", "请运行已安装的桌面端并检查辅助程序，手动安装步骤见发行说明。")
		}
		return t("Open the app from a writable folder and try again, or install the release manually.", "请从可写目录打开应用后重试，或从发行页手动安装。")
	case u.Problem != nil:
		return t("Couldn’t install the update. Check disk space and permissions, then retry.", "安装更新失败。请检查磁盘空间和目录权限后重试。")
	case u.Release.Tag == "":
		return t("Updated to ", "已更新至 ") + u.Current
	case !desktopupdate.Stable(u.Current):
		return t("Latest release ", "最新正式版 ") + u.Release.Tag + t(". Development builds can only check for updates.", "。开发版仅支持检查更新。")
	case u.Release.Tag == u.Current:
		return t("Clatch is up to date.", "Clatch 已是最新版本。")
	case !u.Available():
		return t("You’re ahead of the latest release ", "当前版本高于最新正式版 ") + u.Release.Tag + t(".", "。")
	}
	return fmt.Sprintf(t("Clatch %s available · %.1f MB", "发现新版本 %s · %.1f MB"), u.Release.Tag, float64(u.Release.Package.Size)/1e6)
}

func (l Locale) UpdateBlocker(s client.State) string {
	t := l.Text
	switch {
	case s.Admin:
		return t("Update from a standard window.", "请在普通权限窗口中更新。")
	case s.Edited():
		return t("Save your direct list changes before restarting.", "请先保存直连名单草稿，再重启更新。")
	case s.Status.CanResume || s.Status.State == "paused" || s.Retrying:
		return t("Resume protection before updating.", "请先恢复防护，再更新应用。")
	case s.Status.State == "pending" || s.Status.ExternalTrial:
		return t("Finish the protection trial before updating.", "请先结束防护试用，再更新应用。")
	}
	return ""
}

func (l Locale) confirmUpdate(s client.State) Prompt {
	t := l.Text
	r := s.AppUpdate.Release
	body := t("Clatch will verify the download and restart. Installed rules and preferences stay in place.",
		"Clatch 将校验下载包并重启桌面端。现有防护规则和偏好设置会保留。")
	switch {
	case s.Mac:
		body += t(" Update the CLI and Clatch Sentinel separately in Overview.", "CLI 和 Clatch Sentinel 需在「防护概览」单独升级。")
		if strings.HasSuffix(r.Package.Name, "-adhoc.zip") {
			body += t(" This build uses an ad hoc signature and is not notarized by Apple.", "此版本采用临时签名，未经 Apple 公证。")
		}
	case s.Linux:
		body += t(" The system will ask to update the desktop and its helpers. The installed gateway CLI stays unchanged.", "系统将请求授权更新桌面端及其辅助程序，已安装的网关 CLI 保持不变。")
	}
	return Prompt{
		Title: fmt.Sprintf(t("Update Clatch to %s?", "更新 Clatch 至 %s？"), r.Tag),
		Body:  body, Details: r.Package.Name, Action: t("Download and restart", "下载并重启"),
	}
}
