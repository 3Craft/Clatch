package ui

import (
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func detail(label string, value func() string) {
	ui.Row().Style(s.Gap(12)).Children(func() {
		ui.Text(label).Style(caption)
		ui.Spacer()
		ui.Text(value).Style(s.FontWeight(s.Semibold), s.MaxLines(2))
	})
}

func protectedWithoutTUN(st client.Status) bool {
	v := st.Verify
	return (st.State == "healthy" || st.State == "pending") && v != nil && v.PFEnabled &&
		v.TUNDevices != nil && len(v.TUNDevices) == 0
}

func showPFReport(st client.Status) bool {
	return !st.CanResume && (st.State == "inactive" || st.State == "degraded" || protectedWithoutTUN(st))
}

func (m *Model) macDetails(l i18n.Locale) {
	t := l.Text
	ui.Show(func() bool { return m.state.Get().DetachedGuard() }, func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(t("The Clatch rules are missing from the main PF ruleset.", "系统 PF 主规则集未挂载 Clatch 规则。")).Style(grow)
			m.repairButton(l)
		})
	})
	detail(t("Packet filter", "包过滤器"), func() string {
		v := m.state.Get().Status.Verify
		if v == nil {
			return "—"
		}
		if v.PFEnabled {
			return t("Enabled", "已启用")
		}
		return t("Disabled", "已关闭")
	})
	detail(t("Proxy interface", "代理接口"), func() string {
		v := m.state.Get().Status.Verify
		if v == nil {
			return "—"
		}
		if len(v.TUNDevices) > 0 {
			return strings.Join(v.TUNDevices, ", ")
		}
		return t("Not detected", "未检测到")
	})
	detail(t("Direct networks", "直连网段"), func() string {
		if v := m.state.Get().Status.Verify; v != nil {
			return strconv.Itoa(v.ExpectedNetworks)
		}
		return "—"
	})
	report := ui.NewMemo(func() string {
		st := m.state.Get().Status
		if !showPFReport(st) {
			return ""
		}
		lines := append([]string{}, st.Issues...)
		return strings.Join(append(lines, st.Warnings...), "\n")
	})
	ui.Show(func() bool { return report.Get() != "" }, func() {
		ui.Text(t("PF verification details", "PF 核验详情")).Style(heading)
		ui.Text(report.Get).Selectable().Style(caption)
	})
}

func (m *Model) watchService(l i18n.Locale) {
	t := l.Text
	state := func() string { return m.state.Get().Status.WatchService }
	ui.Row().Style(s.Gap(6)).Children(func() {
		ui.Text(t("Watch service", "后台守护")).Style(caption)
		ui.Text(func() string {
			switch state() {
			case "loaded":
				return t("Loaded", "已加载")
			case "absent":
				return t("Off", "未注册")
			case "unloaded":
				return t("Stopped", "未加载")
			case "external":
				return t("Managed externally", "由外部管理")
			case "unknown":
				return t("Unknown", "状态未知")
			}
			if st := m.state.Get().Status.State; st != "" && st != "unconfigured" {
				return t("Update Clatch Sentinel", "请更新 Clatch Sentinel")
			}
			return "—"
		}).Style(s.FontWeight(s.Semibold))
		ui.Spacer()
		ui.Show(func() bool { return state() == "absent" || state() == "unloaded" }, func() {
			ui.Button(t("Enable…", "启用…")).Disabled(m.blocked(client.EnableWatch)).OnClick(m.action(client.EnableWatch))
		})
		ui.Show(func() bool { return state() == "loaded" || state() == "unloaded" }, func() {
			ui.Button(t("Disable…", "停用…")).Disabled(m.blocked(client.DisableWatch)).OnClick(m.action(client.DisableWatch))
		})
	})
}
