package ui

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type BlockView struct {
	model    *Model
	Log      *client.BlockLog
	state    *ui.Signal[*client.BlockState]
	search   *ui.Signal[string]
	selected *ui.Signal[uint64]
	prompt   *ui.Signal[bool]
}

func NewBlockView(m *Model) *BlockView {
	v := &BlockView{model: m, state: ui.NewSignal(&client.BlockState{}), search: ui.NewSignal(""), selected: ui.NewSignal(uint64(0)), prompt: ui.NewSignal(false)}
	v.Log = m.Control.NewBlockLog(func(st client.BlockState) { v.state.Set(&st) })
	return v
}

func (v *BlockView) Close() {
	v.Log.Close()
	v.search.Set("")
	v.selected.Set(0)
	v.prompt.Set(false)
}

func endpoint(a netip.AddrPort) string {
	if !a.IsValid() {
		return "—"
	}
	if a.Port() == 0 {
		return a.Addr().String()
	}
	return a.String()
}

func application(l i18n.Locale, b client.Block) string {
	if b.Process != "" {
		return b.Process
	}
	if b.PID > 0 {
		return "PID " + strconv.Itoa(b.PID)
	}
	return l.Text("Unknown", "未知应用")
}

func reason(l i18n.Locale, key string) string {
	switch key {
	case "deny_lan_dns":
		return l.Text("LAN DNS blocked", "局域网 DNS 受限")
	case "deny_ipv6":
		return l.Text("IPv6 blocked", "IPv6 出站受限")
	case "deny_destination":
		return l.Text("Outside direct whitelist", "目标不在直连白名单")
	default:
		return key
	}
}

func blockDescription(l i18n.Locale, b client.Block) string {
	app := application(l, b)
	if b.Process != "" && b.PID > 0 {
		app += " · PID " + strconv.Itoa(b.PID)
	}
	if b.FilterID != 0 {
		return fmt.Sprintf("%s  %s  %s  %s → %s  %s  %s  WFP #%d", b.At.Local().Format("2006-01-02 15:04:05.000"), app, b.Protocol,
			endpoint(b.Source), endpoint(b.Target), reason(l, b.Rule), b.Rule, b.FilterID)
	}
	return fmt.Sprintf("%s  %s  %s  %s → %s  %s  %s  %s #%d  %d B",
		b.At.Local().Format("2006-01-02 15:04:05.000"), app, b.Protocol, endpoint(b.Source),
		endpoint(b.Target), b.Interface, reason(l, b.Rule), b.Rule, b.RuleNumber, b.Bytes)
}

func (v *BlockView) View() {
	var input ui.Element
	ui.Shortcut(ui.Cmd, ui.KeyF, func() { input.Focus() })
	v.model.localize(func(l i18n.Locale) {
		t := l.Text
		mac := v.model.state.Peek().Mac
		last := t("Interface", "接口")
		if !mac {
			last = t("Filter ID", "筛选器 ID")
		}
		filtered := ui.NewMemoFunc(func() []client.BlockRow {
			rows, q := v.state.Get().Rows, strings.ToLower(strings.TrimSpace(v.search.Get()))
			if q == "" {
				return rows
			}
			var matches []client.BlockRow
			for _, row := range rows {
				if strings.Contains(strings.ToLower(blockDescription(l, row.Block)), q) {
					matches = append(matches, row)
				}
			}
			return matches
		}, slices.Equal)
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Padding(20), s.Gap(12)).Children(func() {
			v.model.header(l, l.BlockLog())
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.TextInput(v.search).Placeholder(t("Search app, IP, port or rule", "搜索应用、IP、端口或规则")).Label(t("Search block log", "搜索拦截日志")).Ref(&input).Style(grow)
				ui.Button(func() string {
					st := v.state.Get()
					switch {
					case st.Connecting:
						return t("Connecting…", "连接中…")
					case st.Live:
						return t("Stop logging", "停止记录")
					case st.Problem != nil:
						return t("Retry", "重试")
					default:
						return t("Start logging", "开始记录")
					}
				}).Disabled(func() bool { return v.state.Get().Connecting }).OnClick(func() {
					if v.state.Peek().Live {
						v.Log.Stop()
					} else {
						v.Log.Start()
					}
				})
				ui.Button(t("Clear", "清空")).Disabled(func() bool { return len(v.state.Get().Rows) == 0 && v.state.Get().Dropped == 0 }).OnClick(func() {
					v.selected.Set(0)
					v.Log.Clear()
				})
			})
			v.notice(l)
			ui.Column().Style(grow, s.Background(faint), s.Radius(10), s.Padding(6), s.Gap(4)).Children(func() {
				logColumns([5]string{t("Time", "时间"), t("Application", "应用"), t("Protocol", "协议"), t("Destination", "目标 IP 与端口"), last}, true)
				ui.Divider()
				ui.Show(func() bool { return len(filtered.Get()) == 0 }, func() {
					ui.Spacer()
					ui.Row().Children(func() {
						ui.Spacer()
						ui.Text(func() string {
							st := v.state.Get()
							switch {
							case len(st.Rows) > 0:
								return t("No matches. Try another app or address.", "没有匹配记录，试试其他应用或地址。")
							case st.Live:
								return t("Waiting for Clatch to block an outbound packet.", "正在监听，尚未发现新的出站拦截。")
							case st.Connecting:
								if !mac {
									return t("Subscribing to WFP events…", "正在订阅 WFP 事件…")
								}
								return t("Connecting to Clatch Sentinel…", "正在连接 Clatch Sentinel…")
							default:
								return t("No records in this window.", "当前窗口没有记录。")
							}
						}).Style(caption)
						ui.Spacer()
					})
					ui.Spacer()
				}, func() {
					ui.List(filtered, func(row client.BlockRow) uint64 { return row.ID }, func(row client.BlockRow, _ ui.ListRow) {
						b := row.Block
						value := b.Interface
						if !mac {
							value = strconv.FormatUint(b.FilterID, 10)
						}
						logColumns([5]string{b.At.Local().Format("15:04:05"), application(l, b), b.Protocol, endpoint(b.Target), value}, false)
					}).Select(v.selected).RowLabel(func(row client.BlockRow) string { return blockDescription(l, row.Block) }).Label(l.BlockLog()).Style(grow)
				})
			})
			ui.Show(func() bool { return len(filtered.Get()) > 0 }, func() {
				v.details(l, func() client.Block {
					rows, id := filtered.Get(), v.selected.Get()
					for _, row := range rows {
						if row.ID == id {
							return row.Block
						}
					}
					if len(rows) > 0 {
						return rows[0].Block
					}
					return client.Block{}
				})
			})
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Text(func() string {
					return countLabel(l, len(filtered.Get()), len(v.state.Get().Rows))
				}).Style(caption)
				ui.Spacer()
				ui.Text(fmt.Sprintf(t("Last %d packets in memory. Closing clears the log.", "仅在内存中保留最近 %d 条，关闭窗口后清空。"), client.BlockLimit)).Style(caption)
			})
		})
		if mac {
			v.confirmInterface(l)
		}
	})
}

func logColumns(values [5]string, headers bool) {
	ui.Row().Style(s.Padding(7, 10), s.Gap(10), s.Width(s.Fill)).Children(func() {
		for i, width := range []int{72, 145, 78, 0, 68} {
			text := ui.Text(values[i]).Style(s.FontSize(14), s.MaxLines(1))
			if headers {
				text.Style(caption)
			} else if i == 1 {
				text.Style(s.FontWeight(s.Semibold))
			}
			if width == 0 {
				text.Style(grow)
			} else {
				text.Style(s.Width(width))
			}
		}
	})
}

func (v *BlockView) details(l i18n.Locale, current func() client.Block) {
	t := l.Text
	ui.Column().Style(s.Background(tint), s.Radius(10), s.Padding(12, 14), s.Gap(6)).Children(func() {
		ui.Row().Style(s.Gap(10)).Children(func() {
			ui.Text(func() string { return reason(l, current().Rule) }).Style(heading, s.TextColor(accent))
			ui.Spacer()
			ui.Show(func() bool { return current().Target.Addr().Unmap().Is4() && v.model.state.Get().Diagnostics }, func() {
				ui.Button(t("Look up IP", "查询地址")).Disabled(v.model.locked).OnClick(func() {
					v.model.inspectIP(current().Target.Addr().Unmap())
				})
			})
			ui.Text(func() string { return current().At.Local().Format("2006-01-02 15:04:05.000") }).Style(caption)
		})
		ui.Text(func() string {
			b := current()
			return b.Protocol + "    " + endpoint(b.Source) + "  →  " + endpoint(b.Target)
		}).Selectable().Style(s.FontSize(14))
		ui.Text(func() string {
			b := current()
			if b.FilterID != 0 {
				return fmt.Sprintf("%s    WFP #%d    %s", application(l, b), b.FilterID, b.Rule)
			}
			app := t("No unique socket match", "未匹配到唯一进程")
			if b.PID > 0 && b.Process == "" {
				app = application(l, b)
			} else if b.PID > 0 {
				app = fmt.Sprintf(t("%s · PID %d (socket match)", "%s · PID %d（连接匹配）"), b.Process, b.PID)
			}
			return fmt.Sprintf("%s    %s    %d B    %s #%d", app, b.Interface, b.Bytes, b.Rule, b.RuleNumber)
		}).Selectable().Style(caption)
	})
}

func (v *BlockView) notice(l i18n.Locale) {
	t := l.Text
	ui.Row().Style(s.Gap(8)).Children(func() {
		ui.Box().Style(s.Width(9), s.Height(9), s.Radius(5), s.Background(func() s.Color {
			st := v.state.Get()
			if st.Problem != nil {
				return s.Palette.Danger
			}
			if st.Live {
				return accent
			}
			return s.Palette.TextMuted
		}))
		ui.Text(func() string {
			st := v.state.Get()
			switch {
			case st.Authorizing:
				return t("Waiting for administrator authorization…", "等待管理员授权…")
			case st.Connecting:
				return t("Opening the block log…", "正在打开拦截日志…")
			case st.Problem != nil:
				return l.BlockError(st.Problem, v.model.state.Get().Mac)
			case st.Live:
				if !v.model.state.Get().Mac {
					return t("Live · WFP drops from Clatch filters", "实时记录中 · 仅显示 Clatch 规则拦截的 WFP 事件")
				}
				return t("Live · Outbound packets blocked by Clatch", "实时记录中 · 仅显示 Clatch 拦截的出站数据包")
			default:
				return t("Logging stopped. Protection is unchanged.", "已停止记录，防护状态不变。")
			}
		}).Style(grow, s.FontSize(13))
		ui.Show(func() bool {
			return v.model.state.Get().Mac && errors.Is(v.state.Get().Problem, client.ErrLogInterface)
		}, func() {
			ui.Button(t("Enable interface…", "启用日志接口…")).Disabled(v.model.locked).OnClick(func() { v.prompt.Set(true) })
		})
		ui.Show(func() bool { return v.state.Get().Dropped > 0 }, func() {
			ui.Text(func() string { return fmt.Sprintf(t("%d missed", "漏记 %d 条"), v.state.Get().Dropped) }).Style(caption)
		})
	})
}

func (v *BlockView) confirmInterface(l i18n.Locale) {
	t := l.Text
	ui.Dialog(v.prompt, func(panel ui.Element) {
		title := t("Enable pflog0?", "启用 pflog0 日志接口？")
		panel.Label(title).Style(s.Width(420), s.Padding(20), s.Gap(14))
		ui.Text(title).Style(heading)
		ui.Text(t("With administrator approval, create or bring up the system PF log interface. It stays up after closing this window. Firewall rules stay unchanged.", "管理员授权后会创建或启用系统 PF 日志接口。关闭窗口后接口仍保持启用，防火墙规则不变。"))
		ui.Row().Style(s.Justify(s.End), s.Gap(10)).Children(func() {
			ui.Button(t("Cancel", "取消")).OnClick(func() { v.prompt.Set(false) }).Focus()
			ui.Button(t("Enable", "确认启用")).OnClick(func() { v.prompt.Set(false); v.Log.EnableInterface() })
		})
	})
}
