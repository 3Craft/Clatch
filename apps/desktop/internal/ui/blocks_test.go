package ui

import (
	"context"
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
	v.selected.Set(blockKey{id: st.Rows[0].ID})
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
	if v.search.Peek() != "" || v.selected.Peek() != (blockKey{}) {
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

func TestBlockGroupIdentityAndLatest(t *testing.T) {
	base := client.Block{
		At: time.Unix(10, 0), Source: netip.MustParseAddrPort("192.0.2.10:51111"),
		Target: netip.MustParseAddrPort("203.0.113.5:443"), Protocol: "TCP",
		Interface: "en0", Rule: "deny_destination", RuleNumber: 5, Process: "Browser", PID: 7,
	}
	// A late notification need not have the latest timestamp.
	latest := base
	latest.Source = netip.MustParseAddrPort("192.0.2.10:52222")
	latest.At = base.At.Add(time.Minute)
	latest.Bytes = 1500
	older := base
	older.Process = "Calendar"
	older.At = base.At.Add(30 * time.Second)
	rows := []client.BlockRow{{ID: 3, Block: older}, {ID: 2, Block: base}, {ID: 1, Block: latest}}
	got := blockItems(false, rows, "", true, blockKey{})
	if len(got) != 2 || got[0].count != 2 || got[0].Block != latest || got[1].Block != older {
		t.Fatalf("wrong groups or order: %+v", got)
	}
	raw := blockItems(false, rows, "", false, got[0].key())
	if len(raw) != 2 || raw[0].BlockRow != rows[1] || raw[1].BlockRow != rows[2] || raw[0].key() == raw[1].key() {
		t.Fatalf("raw events changed: %+v", raw)
	}
	got = blockItems(false, rows, " 51111 ", true, blockKey{})
	if len(got) != 2 || got[1].count != 1 || got[1].Block != base {
		t.Fatalf("only matching source ports should count: %+v", got)
	}
	for field, change := range map[string]func(*client.Block){
		"process":   func(b *client.Block) { b.Process = "" },
		"pid":       func(b *client.Block) { b.PID++ },
		"protocol":  func(b *client.Block) { b.Protocol = "UDP" },
		"source":    func(b *client.Block) { b.Source = netip.MustParseAddrPort("192.0.2.9:51111") },
		"target":    func(b *client.Block) { b.Target = netip.MustParseAddrPort("203.0.113.7:443") },
		"port":      func(b *client.Block) { b.Target = netip.MustParseAddrPort("203.0.113.5:80") },
		"interface": func(b *client.Block) { b.Interface = "en1" },
		"rule":      func(b *client.Block) { b.Rule = "deny_lan_dns" },
		"number":    func(b *client.Block) { b.RuleNumber++ },
		"filter":    func(b *client.Block) { b.FilterID = 1 << 38 },
	} {
		different := base
		change(&different)
		if groupKey(different) == groupKey(base) {
			t.Errorf("group lost %s", field)
		}
	}
}

func TestBlockLogGroupDrillDown(t *testing.T) {
	m, _ := setup(t, "macos", "zh", 3)
	v := blockFixture(m)
	st := *v.state.Peek()
	retry := st.Rows[0]
	retry.ID = 8
	retry.Source = netip.MustParseAddrPort("192.168.1.8:53200")
	retry.At = retry.At.Add(time.Minute)
	st.Rows = append([]client.BlockRow{retry}, st.Rows...)
	st.Dropped = 17
	v.state.Set(&st)
	tt := ui.NewTester(v.View, 620, 492)
	click(t, tt, "聚合视图")
	if !tt.HasText("7 组，8 / 8 条") || !tt.HasText("漏记 17 条") || !tt.HasText("明细（2）") ||
		!tt.HasText("192.168.1.8:53200") || !tt.HasText("查询规则") {
		t.Fatal(tt.Texts())
	}
	// A retry in the selected group updates its representative without
	// changing the selection. A different group can remain newer.
	next := st
	retry.ID = 9
	retry.Source = netip.MustParseAddrPort("192.168.1.8:53300")
	retry.At = retry.At.Add(time.Minute)
	other := st.Rows[2]
	other.ID = 10
	other.At = retry.At.Add(time.Minute)
	next.Rows = append([]client.BlockRow{other, retry}, st.Rows...)
	v.state.Set(&next)
	if !tt.HasText("明细（3）") || !tt.HasText("192.168.1.8:53300") || !tt.HasText("7 组，10 / 10 条") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "明细（3）")
	if !tt.HasText("组内明细，3 / 10 条") || tt.HasText("mDNSResponder") || !tt.HasText("192.168.1.8:53300") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "全部记录")
	if !tt.HasText("10 / 10 条") || !tt.HasText("mDNSResponder") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "聚合视图")
	click(t, tt, "搜索拦截日志")
	tt.Type("53174")
	if !tt.HasText("1 组，1 / 10 条") || !tt.HasText("192.168.1.8:53174") || tt.HasText("192.168.1.8:53300") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "语言")
	click(t, tt, "English")
	if !tt.HasText("1 group, 1 / 10 entries") || !tt.HasText("17 missed") || !tt.HasText("Latest") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Clear")
	if !tt.HasText("0 groups, 0 / 0 entries") || tt.HasText("17 missed") || tt.HasText("Safari") {
		t.Fatal(tt.Texts())
	}
	v.Close()
	if v.grouped.Peek() || v.only.Peek() != (blockKey{}) || v.selected.Peek() != (blockKey{}) || v.search.Peek() != "" {
		t.Fatal("closed log retained a view or selection")
	}
}

func TestWindowsBlockGroupingWithoutSocketIdentity(t *testing.T) {
	m, _ := setup(t, "windows", "en", 3)
	v := NewBlockView(m)
	b := client.Block{FilterID: 1 << 36, At: time.Unix(1, 0), Protocol: "TCP", Target: netip.MustParseAddrPort("[2001:db8::1]:0"), Rule: "deny_ipv6"}
	other := b
	other.FilterID++
	v.state.Set(&client.BlockState{Rows: []client.BlockRow{{ID: 3, Block: b}, {ID: 2, Block: other}, {ID: 1, Block: b}}})
	tt := ui.NewTester(v.View, 620, 492)
	tt.SetDark(true)
	click(t, tt, "Grouped")
	if !tt.HasText("2 groups, 3 / 3 entries") || !tt.HasText("Events (2)") || !tt.HasText("Unknown") ||
		!tt.HasText("WFP #68719476736") || !tt.HasText("Explain") || tt.HasText("0 B") || tt.HasText("invalid") {
		t.Fatal(tt.Texts())
	}
	// Losing the last visible member of a selected group must never make a
	// lookup silently switch to an unrelated destination or filter.
	v.state.Set(&client.BlockState{Rows: []client.BlockRow{{ID: 2, Block: other}}})
	if tt.HasText("Explain") || tt.HasText("Events (1)") || !tt.HasText("1 group, 1 / 1 entries") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "Unknown")
	if !tt.HasText("Explain") || !tt.HasText("WFP #68719476737") || len(tt.Untracked()) > 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
	click(t, tt, "Events (1)")
	v.Close()
	if v.only.Peek() != (blockKey{}) || len(v.state.Peek().Rows) != 0 {
		t.Fatal("closing retained the scoped event")
	}
}

type blockFlowMac struct{ testMac }

func (blockFlowMac) ExplainFlow(_ context.Context, ip netip.Addr, flow client.Flow) (client.Explanation, error) {
	// Today's policy may differ from the decision at capture time.
	return client.Explanation{Address: ip.String(), Flow: flow, Decision: "allow_lan", Live: true}, nil
}

func TestBlockLogExplainsSelectedEvent(t *testing.T) {
	for _, windows := range []bool{false, true} {
		q := make(chan func(), 2)
		dispatch := func(f func()) { q <- f }
		host := &fixture{lang: "zh", admin: true}
		var c *client.Controller
		if windows {
			c = client.NewWindows(testWindows{host}, dispatch)
		} else {
			c = client.NewMac(blockFlowMac{testMac{host}}, dispatch)
		}
		t.Cleanup(c.Close)
		m := New(c)
		c.Observe(m.Update)
		panel := ui.NewTester(m.Panel, 960, 1000)
		v := m.Blocks
		// Windows can report a destination without transport ports.
		b := client.Block{
			At: time.Date(2026, 1, 1, 1, 2, 3, 0, time.Local), Protocol: "UDP", Process: "resolver",
			Source: netip.MustParseAddrPort("192.168.1.8:54321"), Target: netip.MustParseAddrPort("192.168.1.1:53"),
			Rule: "deny_lan_dns", Interface: "en0",
		}
		want := client.Flow{Protocol: "udp", Port: 53, SourcePort: 54321, Interface: "en0"}
		if windows {
			b.Source = netip.AddrPort{}
			b.Target = netip.MustParseAddrPort("[2001:db8::1]:0")
			b.Rule, b.FilterID, b.Interface = "deny_ipv6", 1<<40, ""
			want = client.Flow{}
		}
		previous := b
		previous.At = previous.At.Add(-time.Minute)
		if !windows {
			previous.Source = netip.MustParseAddrPort("192.168.1.8:50678")
		}
		v.state.Set(&client.BlockState{Rows: []client.BlockRow{{ID: 2, Block: b}, {ID: 1, Block: previous}}})
		tt := ui.NewTester(v.View, 800, 586)
		click(t, tt, "resolver")
		if !windows {
			click(t, tt, "聚合视图")
		}
		click(t, tt, "查询规则")
		finishLookup := func() {
			t.Helper()
			select {
			case finish := <-q:
				finish()
			case <-time.After(3 * time.Second):
				t.Fatal("log lookup timed out")
			}
		}
		finishLookup()
		got := c.State().Explanation
		if got == nil || got.Address != b.Target.Addr().String() || got.Flow != want || got.Live == windows ||
			!panel.HasText("当时拦截") || !panel.HasText("01:02:03") || !panel.HasText(b.Rule) {
			t.Fatal(got, c.State().Problem, panel.Texts())
		}
		if !windows {
			if !panel.HasText("允许局域网访问") || !panel.HasText("目标端口") || !panel.HasText("源端口") || !panel.HasText("来源 192.168.1.8") {
				t.Fatal("current explanation missing beside historical event", panel.Texts())
			}
			m.flow.port.Set("443")
			panel.Frame()
			if panel.HasText("当时拦截") || panel.HasText("允许局域网访问") {
				t.Fatal("editing the port left a stale verdict")
			}
			m.flow.port.Set("53")
			click(t, tt, "清空")
		} else {
			if !panel.HasText("WFP #1099511627776") {
				t.Fatal(panel.Texts())
			}
			v.Close()
		}
		if panel.HasText("当时拦截") || m.address.Peek() != "" || m.flow.observed.Peek() != (observation{}) || m.flow.source.Peek() != "" ||
			c.State().Explanation != nil || c.State().LookupAddress != "" {
			t.Fatal("history survived clear or close", panel.Texts())
		}
		// Completion can race with hiding the window. A queued reply must
		// not make the old address or its decision visible again.
		v.state.Set(&client.BlockState{Rows: []client.BlockRow{{ID: 3, Block: b}}})
		click(t, tt, "resolver")
		click(t, tt, "查询规则")
		v.Close()
		finishLookup()
		if c.State().Locked() || c.State().Explanation != nil || c.State().LookupAddress != "" || panel.HasText("当时拦截") {
			t.Fatal("late lookup survived close", c.State(), panel.Texts())
		}
		if !windows {
			m.inspectBlock(b)
			finishLookup()
			m.flow.port.Set("443")
			click(t, panel, "查询")
			v.Close()
			finishLookup()
			if got := c.State().Explanation; got == nil || got.Flow.Port != 443 || m.flow.port.Peek() != "443" ||
				m.address.Peek() != b.Target.Addr().String() || m.flow.observed.Peek() != (observation{}) {
				t.Fatal("closing the log discarded an independent lookup", got, panel.Texts())
			}
		}
	}
}
