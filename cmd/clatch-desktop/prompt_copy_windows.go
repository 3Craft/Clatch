//go:build windows && (amd64 || arm64)

package main

import "strings"

type promptSpec struct {
	Title, Body, Details, Note, Action string
}

func enablePrompt(cidrs []string) promptSpec {
	note := tr("TUN, Fake-IP, direct DNS and LAN access may stop working. Choose Remove protection on this PC to restore access.", "TUN、Fake-IP、直连 DNS 和局域网访问可能中断。需要恢复时，请在本机点“解除保护”。")
	if len(cidrs) == 1 && cidrs[0] == "127.0.0.0/8" {
		note = tr("Only loopback is listed. Your proxy will lose its connection to the remote server.", "列表里只有本机回环地址，代理也会与远端节点断开。") + "\n" + note
	}
	return promptSpec{
		Title:   tr("Enable network protection?", "启用网络保护？"),
		Body:    tr("All network interfaces will allow direct connections only to the IPv4 addresses below and to IPv6 loopback (::1).", "启用后，所有网卡只放行下列 IPv4 直连地址及 IPv6 本机回环地址（::1）。"),
		Details: strings.Join(cidrs, "\r\n"),
		Note:    note,
		Action:  tr("Enable protection", "启用保护"),
	}
}

func removePrompt() promptSpec {
	return promptSpec{
		Title:  tr("Remove network protection?", "解除网络保护？"),
		Body:   tr("Clatch will remove its rules from every network interface. Apps can then connect directly, subject to your other firewall rules.", "Clatch 将从所有网卡移除保护规则。应用随后可以直连网络，系统的其他防火墙规则仍然有效。"),
		Action: tr("Remove protection", "解除保护"),
	}
}

func adminPrompt(keepEdits, edited bool) promptSpec {
	p := promptSpec{
		Title:  tr("Reopen as administrator?", "以管理员身份重新打开？"),
		Body:   tr("Windows will ask for administrator access. In the new Clatch window, review your settings and choose the operation again.", "Windows 将请求管理员权限。请在新打开的 Clatch 窗口中核对设置，再选择要执行的操作。"),
		Action: tr("Reopen as administrator", "以管理员身份打开"),
	}
	if keepEdits {
		p.Note = tr("The edited addresses will be saved for the new window.", "当前编辑的地址会保存到配置文件，供新窗口使用。")
	} else if edited {
		p.Note = tr("The new window will load your saved addresses. Unsaved edits will be discarded.", "新窗口将读取已保存的地址，本次尚未保存的编辑会丢失。")
	}
	return p
}
