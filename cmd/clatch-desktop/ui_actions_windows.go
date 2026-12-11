//go:build windows && (amd64 || arm64)

package main

import (
	"context"
	"fmt"
	"strings"

	"clatch-gateway/internal/winguard"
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
	tray                       desktopTray
	taskbarCreated             uintptr
	hiddenToTray, trayMenuOpen bool
	items                      []desktopControl
	minSize                    uiPoint
	ready, busy, admin, edited bool
	results                    chan uiResult
	pauseCancel                context.CancelFunc
	pauseEvents                chan pauseEvent
	findPosition               int
	source                     string
}

type uiResult struct {
	action int
	report winguard.Report
	err    error
}

func crlf(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
}

func (d *desktop) showSource(source string) {
	d.source = source
	if saved, err := configPath(); err == nil && strings.EqualFold(source, saved) {
		source = `%LOCALAPPDATA%\Clatch\windows.json`
	}
	setItem(d.hwnd, idSource, tr("Configuration · ", "配置文件 · ")+source)
}

func (d *desktop) initialize() {
	d.admin = isElevated()
	d.pauseEvents = make(chan pauseEvent, 3)
	setItem(d.hwnd, idMinutes, readPreference("PauseMinutes", "15"))
	cue(d.hwnd)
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
	for _, id := range []int{idEntries, idRefresh, idPreview, idApply, idRemove, idAdmin, idMinutes, idPause, idLanguage, idQuery, idFind, idAddEntry, idDeleteEntry} {
		enabled := uintptr(1)
		if value || (d.pauseCancel != nil && id != idPause) || (id == idAdmin && d.admin) {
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
	if !showPrompt(d.hwnd, adminPrompt(keepEdits, d.edited)) {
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
	if d.pauseCancel != nil && id != idPause {
		return
	}
	switch id {
	case idPause:
		d.togglePause()
	case idFind, idAddEntry, idDeleteEntry:
		d.editEntry(id)
	case idLanguage:
		d.chooseLanguage()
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
		if showPrompt(d.hwnd, enablePrompt(r.DirectCIDRs)) {
			d.start(id, text)
		}
	case idRemove:
		if !d.admin {
			d.elevate("", false)
			return
		}
		if showPrompt(d.hwnd, removePrompt()) {
			d.start(id, "")
		}
	}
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
