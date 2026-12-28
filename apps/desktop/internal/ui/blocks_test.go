package ui

import (
	"net/netip"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"github.com/egoist/mygo/ui"
)

func blockFixture(m *Model) *BlockView {
	v := NewBlockView(m)
	at := time.Date(2026, 1, 1, 9, 41, 32, 105000000, time.Local)
	st := &client.BlockState{Live: true}
	for i, sample := range []struct {
		app                            string
		pid                            int
		protocol, source, target, rule string
		number                         uint32
	}{
		{"Safari", 3172, "TCP", "192.168.1.8:53174", "203.0.113.42:443", "deny_destination", 20},
		{"mDNSResponder", 428, "UDP", "192.168.1.8:54288", "192.168.1.1:53", "deny_lan_dns", 5},
		{"curl", 7251, "TCP", "[2001:db8::12]:53220", "[2001:db8:10::15]:443", "deny_ipv6", 19},
		{"", 0, "UDP", "192.168.1.8:53389", "198.51.100.7:443", "deny_destination", 20},
		{"Mail", 3042, "TCP", "192.168.1.8:51243", "192.0.2.36:993", "deny_destination", 20},
		{"Calendar", 2839, "TCP", "192.168.1.8:49245", "203.0.113.60:443", "deny_destination", 20},
		{"curl", 7214, "TCP", "192.168.1.8:49334", "192.168.1.1:853", "deny_lan_dns", 4},
	} {
		st.Rows = append(st.Rows, client.BlockRow{ID: uint64(7 - i), Block: client.Block{
			At: at.Add(-time.Duration(i*7) * time.Second), Protocol: sample.protocol, Source: netip.MustParseAddrPort(sample.source), Target: netip.MustParseAddrPort(sample.target),
			Process: sample.app, PID: sample.pid, Interface: "en0", Bytes: 64, Rule: sample.rule, RuleNumber: sample.number,
		}})
	}
	v.state.Set(st)
	v.selected.Set(st.Rows[0].ID)
	return v
}

func TestBlockLogFilterAndDetail(t *testing.T) {
	m, menu := setup(t, "macos", "zh", 3)
	if !menu.HasText("拦截日志…") {
		t.Fatal(menu.Texts())
	}
	v := blockFixture(m)
	tt := ui.NewTester(v.View, 800, 586)
	tt.Advance(time.Second)
	if !tt.HasText("PID 3172") || !tt.HasText("未知应用") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "mDNSResponder")
	if !tt.HasText("deny_lan_dns #5") || !tt.HasText("192.168.1.8:54288") {
		t.Fatal(tt.Texts())
	}
	tt.Resize(620, 492)
	tt.SetDark(true)
	click(t, tt, "搜索拦截日志")
	tt.Type("CURL")
	tt.Advance(time.Second)
	if !tt.HasText("2 / 7") || tt.HasText("Safari") || !tt.HasText("deny_ipv6") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "语言")
	click(t, tt, "English")
	tt.Advance(time.Second)
	if !tt.HasText("2 / 7") || !tt.HasText("Block log") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Search block log")
	tt.Type("missing")
	if !tt.HasText("No matches") || tt.HasText("PID 7251") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Clear")
	if !tt.HasText("0 / 0") || tt.HasText("PID 3172") {
		t.Fatal(tt.Texts())
	}
	v.Close()
	if v.search.Peek() != "" || v.selected.Peek() != 0 {
		t.Fatal("reopened with stale search or selection")
	}
}

func TestBlockLogInterfaceConfirmation(t *testing.T) {
	m, _ := setup(t, "macos", "zh", 3)
	v := NewBlockView(m)
	v.state.Set(&client.BlockState{Problem: client.ErrLogInterface})
	tt := ui.NewTester(v.View, 620, 492)
	click(t, tt, "启用日志接口…")
	tt.Advance(time.Second)
	if !tt.Focused("取消") || !tt.HasText("防火墙规则不变") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	if v.prompt.Peek() {
		t.Fatal("Enter did not cancel")
	}
	v.state.Set(&client.BlockState{Problem: client.ErrLogReader})
	if !tt.HasText("升级 Clatch Sentinel") || tt.HasText("启用日志接口…") {
		t.Fatal(tt.Texts())
	}
	v.state.Set(&client.BlockState{Problem: client.ErrLogDisabled})
	if !tt.HasText("log_denied") {
		t.Fatal(tt.Texts())
	}
}

func TestWindowsBlockLog(t *testing.T) {
	m, _ := setup(t, "windows", "zh", 3)
	v := NewBlockView(m)
	tt := ui.NewTester(v.View, 620, 492)
	for err, want := range map[error]string{
		client.ErrLogInactive:      "未安装 Clatch 规则",
		client.ErrLogDisabled:      "Windows 未开启",
		client.ErrVerifyPermission: "管理员模式",
		client.ErrLogChanged:       "WFP 规则已变更",
		client.ErrLogCapture:       "无法读取 WFP",
	} {
		v.state.Set(&client.BlockState{Problem: err})
		if !tt.HasText(want) || tt.HasText("pflog0") || tt.HasText("Clatch Sentinel") {
			t.Fatal(tt.Texts())
		}
	}
	b := client.Block{At: time.Now(), FilterID: 1 << 36, Target: netip.MustParseAddrPort("203.0.113.12:443"), Rule: "deny_destination", Process: "browser.exe", Protocol: "TCP"}
	v.state.Set(&client.BlockState{Live: true, Rows: []client.BlockRow{{ID: 1, Block: b}}})
	if !tt.HasText("WFP #68719476736") || !tt.HasText("筛选器 ID") || tt.HasText("0 B") || tt.HasText("invalid") ||
		tt.HasText("连接匹配") || !tt.HasText("browser.exe") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "搜索拦截日志")
	tt.Type("68719476736")
	if !tt.HasText("1 / 1") {
		t.Fatal(tt.Texts())
	}
}
