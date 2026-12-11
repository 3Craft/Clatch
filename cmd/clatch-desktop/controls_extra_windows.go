//go:build windows && (amd64 || arm64)

package main

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const preferenceKey = `Software\Clatch\Desktop`

var systemChinese bool

func readPreference(name, fallback string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, preferenceKey, registry.QUERY_VALUE)
	if err != nil {
		return fallback
	}
	defer k.Close()
	value, _, err := k.GetStringValue(name)
	if err != nil {
		return fallback
	}
	return value
}

func savePreference(name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, preferenceKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

func useLanguage(choice string) { chinese = choice == "zh" || (choice != "en" && systemChinese) }

func cue(hwnd uintptr) {
	p, _ := windows.UTF16PtrFromString(tr("IPv4 address or CIDR", "IPv4 地址或 CIDR 网段"))
	uiSend.Call(controlHandle(hwnd, idQuery), 0x1501, 0, uintptr(unsafe.Pointer(p))) // EM_SETCUEBANNER
}

func (d *desktop) chooseLanguage() {
	menu, _, _ := uiUser.NewProc("CreatePopupMenu").Call()
	if menu == 0 {
		return
	}
	defer uiUser.NewProc("DestroyMenu").Call(menu)
	choices := []string{"system", "zh", "en"}
	selected := readPreference("Language", "system")
	for i, label := range []string{tr("System default", "跟随系统"), "简体中文", "English"} {
		p, _ := windows.UTF16PtrFromString(label)
		flags := uintptr(0)
		if choices[i] == selected {
			flags = 8
		}
		uiUser.NewProc("AppendMenuW").Call(menu, flags, uintptr(i+1), uintptr(unsafe.Pointer(p)))
	}
	var r uiRect32
	uiWindowRect.Call(controlHandle(d.hwnd, idLanguage), uintptr(unsafe.Pointer(&r)))
	i, _, _ := uiUser.NewProc("TrackPopupMenuEx").Call(menu, 0x182, uintptr(r.left), uintptr(r.bottom), d.hwnd, 0)
	if i < 1 || i > uintptr(len(choices)) {
		return
	}
	choice := choices[i-1]
	if err := savePreference("Language", choice); err != nil {
		setItem(d.hwnd, idResult, err.Error())
		return
	}
	useLanguage(choice)
	for _, c := range controls() {
		if c.text != "" {
			setItem(d.hwnd, c.id, c.text)
		}
	}
	title, _ := windows.UTF16PtrFromString(tr("Clatch · Windows host guard", "Clatch · Windows 网络保护"))
	uiUser.NewProc("SetWindowTextW").Call(d.hwnd, uintptr(unsafe.Pointer(title)))
	if d.admin {
		setItem(d.hwnd, idAdmin, tr("Administrator", "管理员模式"))
	}
	cue(d.hwnd)
	d.showSource(d.source)
	if d.edited {
		d.setUnverified()
	} else {
		d.start(idRefresh, editText(d.hwnd))
	}
}

func (d *desktop) editEntry(action int) {
	query := strings.TrimSpace(itemText(d.hwnd, idQuery))
	if query == "" {
		setItem(d.hwnd, idResult, tr("Enter an address or search text.", "请输入地址或搜索文字。"))
		return
	}
	text := editText(d.hwnd)
	if action == idFind {
		start := d.findPosition
		if start > len(text) {
			start = 0
		}
		i := strings.Index(text[start:], query)
		if i >= 0 {
			i += start
		} else {
			i = strings.Index(text, query)
		}
		if i < 0 {
			setItem(d.hwnd, idResult, tr("No match.", "没有匹配条目。"))
			return
		}
		h := controlHandle(d.hwnd, idEntries)
		pos := len(utf16.Encode([]rune(text[:i])))
		uiUser.NewProc("SetFocus").Call(h)
		uiSend.Call(h, 0xb1, uintptr(pos), uintptr(pos+len(utf16.Encode([]rune(query)))))
		uiSend.Call(h, 0xb7, 0, 0) // EM_SCROLLCARET
		d.findPosition = i + len(query)
		return
	}
	candidate := parseEntries(query)
	if _, err := winguard.Plan(candidate); err != nil || len(candidate.DirectCIDRs) != 1 {
		setItem(d.hwnd, idResult, tr("Enter one canonical IPv4 address or network.", "请输入一个有效的 IPv4 地址或规范网段。"))
		return
	}
	prefix, err := netip.ParsePrefix(candidate.DirectCIDRs[0])
	if err != nil {
		setItem(d.hwnd, idResult, err.Error())
		return
	}
	rows := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(rows)+1)
	found := false
	for _, row := range rows {
		entry := parseEntries(row)
		if len(entry.DirectCIDRs) == 1 {
			p, err := netip.ParsePrefix(entry.DirectCIDRs[0])
			if err == nil && p == prefix {
				found = true
				if action == idDeleteEntry {
					continue
				}
			}
			if action == idAddEntry && err == nil && p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr()) {
				setItem(d.hwnd, idResult, tr("Already allowed by ", "已放行于 ")+p.String())
				return
			}
		}
		if row != "" {
			kept = append(kept, row)
		}
	}
	if action == idDeleteEntry {
		if !found {
			setItem(d.hwnd, idResult, tr("No exact entry matches.", "未找到完全匹配的条目。"))
			return
		}
		if !showPrompt(d.hwnd, promptSpec{Title: tr("Delete entry?", "删除条目？"), Body: prefix.String(), Note: tr("Applying this change may disconnect a proxy using this entry.", "应用后，依赖该条目的代理可能会断开。"), Action: tr("Delete entry", "删除条目")}) {
			return
		}
	} else {
		kept = append(kept, prefix.String())
	}
	next := strings.Join(kept, "\r\n")
	if _, err := previewEntries(next); err != nil {
		setItem(d.hwnd, idResult, err.Error())
		return
	}
	setItem(d.hwnd, idEntries, next)
	d.edited = true
	d.setUnverified()
	setItem(d.hwnd, idResult, tr("Draft updated. Choose Enable protection to apply it.", "草稿已更新。点击“启用保护”确认并应用。"))
}

const wmPauseEvent = 0x8003

type pauseEvent struct {
	until    time.Time
	err      error
	retrying bool
}

func pauseDuration(input string) (time.Duration, error) {
	minutes, err := strconv.ParseInt(strings.TrimSpace(input), 10, 64)
	if err != nil || minutes < 1 || minutes > int64((1<<63-1)/time.Minute) {
		return 0, fmt.Errorf("%s", tr("Enter a positive number of minutes.", "请输入有效的正整数分钟数。"))
	}
	return time.Duration(minutes) * time.Minute, nil
}

func (d *desktop) togglePause() {
	if d.pauseCancel != nil {
		d.pauseCancel()
		d.setBusy(true)
		return
	}
	duration, err := pauseDuration(itemText(d.hwnd, idMinutes))
	if err != nil {
		setItem(d.hwnd, idResult, err.Error())
		return
	}
	mins := int(duration / time.Minute)
	if err := savePreference("PauseMinutes", strconv.Itoa(mins)); err != nil {
		setItem(d.hwnd, idResult, err.Error())
		return
	}
	if d.edited {
		setItem(d.hwnd, idResult, tr("Apply the edited policy before pausing.", "请先应用白名单改动，再暂停。"))
		return
	}
	if !d.admin {
		d.elevate("", false)
		return
	}
	if !showPrompt(d.hwnd, promptSpec{Title: tr("Pause protection?", "暂停防护？"), Body: fmt.Sprintf(tr("Allow direct connections for %d minutes?", "允许直连 %d 分钟？"), mins), Note: tr("Existing Windows firewall rules still apply. Exiting the client ends the pause.", "其他 Windows 防火墙规则仍然有效。退出客户端会提前结束暂停。"), Action: tr("Pause", "暂停")}) {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.pauseCancel = cancel
	cfg := parseEntries(editText(d.hwnd))
	d.setBusy(true)
	hwnd, events := d.hwnd, d.pauseEvents
	go func() {
		send := func(e pauseEvent) { events <- e; uiPost.Call(hwnd, wmPauseEvent, 0, 0) }
		err := winguard.TimedPause(ctx, cfg, duration, func(end time.Time) { send(pauseEvent{until: end}) }, func(err error) { send(pauseEvent{err: err, retrying: true}) })
		send(pauseEvent{err: err})
	}()
}

func (d *desktop) onPauseEvent(e pauseEvent) {
	if e.retrying {
		d.setBusy(false)
		setItem(d.hwnd, idResult, e.err.Error())
		return
	}
	if !e.until.IsZero() {
		setItem(d.hwnd, idStatus, tr("Paused", "已暂停"))
		setItem(d.hwnd, idPause, tr("Resume now", "立即恢复"))
		setItem(d.hwnd, idResult, tr("Scheduled to resume at ", "预计恢复时间：")+e.until.Format("2006-01-02 15:04:05"))
		d.setBusy(false)
		return
	}
	d.pauseCancel()
	d.pauseCancel = nil
	d.setBusy(false)
	setItem(d.hwnd, idPause, tr("Pause protection", "暂停防护"))
	if e.err != nil {
		d.setUnverified()
		setItem(d.hwnd, idResult, e.err.Error())
		return
	}
	d.start(idRefresh, editText(d.hwnd))
}
