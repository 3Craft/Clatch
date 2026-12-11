//go:build windows && (amd64 || arm64)

package main

import (
	"fmt"
	"strings"

	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
)

var chinese bool

func tr(en, zh string) string {
	if chinese {
		return zh
	}
	return en
}

type desktop struct {
	hwnd                       uintptr
	theme                      *desktopTheme
	icons                      [2]uintptr
	items                      []desktopControl
	minSize                    uiPoint
	ready, busy, admin, edited bool
	results                    chan uiResult
}

type uiResult struct {
	action int
	report winguard.Report
	err    error
}

func dialogMessage(hwnd uintptr, title, body string, flags uint32) int32 {
	titlePtr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return 0
	}
	bodyPtr, err := windows.UTF16PtrFromString(body)
	if err != nil {
		return 0
	}
	result, _ := windows.MessageBox(windows.HWND(hwnd), bodyPtr, titlePtr, flags)
	return result
}

func (d *desktop) confirm(title, body string) bool {
	// MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2. Enter defaults to No.
	return dialogMessage(d.hwnd, title, body, 0x124) == 6
}

func crlf(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
}

func (d *desktop) showSource(source string) {
	if saved, err := configPath(); err == nil && strings.EqualFold(source, saved) {
		source = `%LOCALAPPDATA%\Clatch\windows.json`
	}
	setItem(d.hwnd, idSource, tr("Configuration · ", "配置文件 · ")+source)
}

func (d *desktop) initialize() {
	d.admin = isElevated()
	if d.admin {
		setItem(d.hwnd, idAdmin, tr("Administrator", "管理员模式"))
	}
	text, source, err := loadEntries()
	d.showSource(source)
	setItem(d.hwnd, idEntries, crlf(text))
	d.ready = true
	d.setBusy(false)
	d.setUnverified()
	if err != nil {
		setItem(d.hwnd, idResult, tr("Reading configuration failed. ", "读取配置失败。")+err.Error())
		return
	}
	d.start(idRefresh, text)
}

func (d *desktop) setBusy(value bool) {
	d.busy = value
	for _, id := range []int{idEntries, idRefresh, idPreview, idApply, idRemove, idAdmin} {
		enabled := uintptr(1)
		if value || (id == idAdmin && d.admin) {
			enabled = 0
		}
		uiEnable.Call(controlHandle(d.hwnd, id), enabled)
	}
}

func (d *desktop) setUnverified() {
	setItem(d.hwnd, idStatus, tr("Status unconfirmed", "状态待核验"))
	setItem(d.hwnd, idResult, tr("Preview the edited list, or refresh to check it against installed rules.", "点“预览规则”查看这些地址的放行范围，或刷新状态核对已安装的规则。"))
}

func (d *desktop) elevate(text string, keepEdits bool) {
	prompt := tr("Reopen Clatch as administrator? Review the settings in the new window and choose the action again.", "以管理员身份重新打开 Clatch？请在新窗口中核对设置，再次选择要执行的操作。")
	if keepEdits {
		prompt += tr("\n\nThe addresses above will be saved for the new window.", "\n\n上方地址将保存至配置文件，供新窗口使用。")
	} else if d.edited {
		prompt += tr("\n\nThe new window will open without your unsaved edits.", "\n\n新窗口会读取已保存的地址，放弃本次编辑。")
	}
	if !d.confirm(tr("Administrator access", "管理员权限"), prompt) {
		return
	}
	if keepEdits {
		if err := saveEntries(text); err != nil {
			setItem(d.hwnd, idResult, err.Error())
			return
		}
	}
	if err := restartElevated(); err != nil {
		setItem(d.hwnd, idResult, tr("Administrator window did not open. ", "管理员窗口未打开。")+err.Error())
		return
	}
	uiEnd.Call(d.hwnd, 0)
}

func (d *desktop) click(id int) {
	switch id {
	case idRefresh, idPreview:
		d.start(id, editText(d.hwnd))
	case idAdmin:
		d.elevate(editText(d.hwnd), d.edited)
	case idApply:
		text := editText(d.hwnd)
		r, err := previewEntries(text)
		if err != nil {
			setItem(d.hwnd, idResult, err.Error())
			return
		}
		if !d.admin {
			d.elevate(text, true)
			return
		}
		message := tr("Allow direct IPv4 access only to the addresses below on every interface? Other direct IPv4 traffic and non-loopback IPv6 will be blocked.", "仅允许所有网卡直连以下 IPv4 地址？其他 IPv4 直连流量和非回环 IPv6 流量都将被阻断。")
		message += "\n\n" + summarizeAddresses(r.DirectCIDRs)
		if len(r.DirectCIDRs) == 1 && r.DirectCIDRs[0] == "127.0.0.0/8" {
			message += tr("\n\nThere is no remote proxy address on this list. Even your proxy will be blocked from connecting to its server.", "\n\n列表中只有本机回环地址。启用后，代理也连不上远端节点。")
		}
		message += tr("\n\nTUN / Fake-IP, DNS or LAN access may stop working. Use Remove from the local console to restore access.", "\n\nTUN / Fake-IP、DNS 或内网访问可能中断。请在本机操作，以便随时点击“解除保护”恢复。")
		if d.confirm(tr("Enable host protection?", "启用网络保护？"), message) {
			d.start(id, text)
		}
	case idRemove:
		if !d.admin {
			d.elevate("", false)
			return
		}
		if d.confirm(tr("Remove host protection?", "解除网络保护？"), tr("Remove Clatch's rules from every interface? Applications can then make direct connections subject to other firewall rules.", "移除所有网卡上的 Clatch 防护规则？应用将可按系统的其他防火墙规则直接联网。")) {
			d.start(id, "")
		}
	}
}

func summarizeAddresses(cidrs []string) string {
	const limit = 8
	if len(cidrs) <= limit {
		return strings.Join(cidrs, ", ")
	}
	return fmt.Sprintf(tr("%s … (%d total)", "%s …（共 %d 项）"), strings.Join(cidrs[:limit], ", "), len(cidrs))
}

func (d *desktop) start(action int, text string) {
	d.setBusy(true)
	setItem(d.hwnd, idResult, tr("Working…", "正在处理…"))
	hwnd := d.hwnd
	go func() {
		result := uiResult{action: action}
		switch action {
		case idRefresh:
			result.report, result.err = verifyEntries(text)
		case idPreview:
			result.report, result.err = previewEntries(text)
		case idApply:
			result.report, result.err = applyEntries(text)
		case idRemove:
			result.report, result.err = removeGuard()
		}
		d.results <- result
		uiPost.Call(hwnd, wmWorkDone, 0, 0)
	}()
}

func (d *desktop) finish(result uiResult) {
	d.setBusy(false)
	if result.err != nil {
		prefix := tr("Operation failed. ", "操作失败。")
		if result.action == idRefresh {
			prefix = tr("Installed rules could not be verified against these addresses. Check your settings and administrator access.\r\n", "已安装的规则尚未通过核验。请核对地址并检查管理员权限。\r\n")
		}
		if result.action != idPreview {
			setItem(d.hwnd, idStatus, tr("Status unconfirmed", "状态待核验"))
		}
		setItem(d.hwnd, idResult, prefix+result.err.Error())
		return
	}
	r := result.report
	switch result.action {
	case idPreview:
		preview := fmt.Sprintf(tr("Preview only · %d IPv4 ranges would be blocked\r\nAllow IPv4   %s\r\nAllow IPv6   ::1  (loopback only)", "仅预览 · 将阻断 %d 个 IPv4 地址范围\r\nIPv4 放行　%s\r\nIPv6 放行　::1（仅本机回环）"), r.IPv4Blocks, strings.Join(r.DirectCIDRs, ", "))
		setItem(d.hwnd, idResult, preview)
	case idRemove:
		setItem(d.hwnd, idStatus, tr("Off", "未启用"))
		setItem(d.hwnd, idResult, tr("Clatch's host protection rules have been removed.", "已移除 Clatch 的网络保护规则。"))
	case idApply, idRefresh:
		if result.action == idApply {
			d.edited = false
			if path, err := configPath(); err == nil {
				d.showSource(path)
			}
		}
		if r.Active {
			setItem(d.hwnd, idStatus, tr("Active · rules verified", "已启用 · 规则已核验"))
			setItem(d.hwnd, idResult, tr("Allowed IPv4 destinations: ", "允许直连的 IPv4 地址：")+strings.Join(r.DirectCIDRs, ", "))
		} else {
			setItem(d.hwnd, idStatus, tr("Off", "未启用"))
			setItem(d.hwnd, idResult, tr("No Clatch host guard rules are installed.", "尚未安装 Clatch 网络保护规则。"))
		}
	}
}
