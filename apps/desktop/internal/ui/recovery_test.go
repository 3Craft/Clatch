package ui

import (
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

func TestRecoveryView(t *testing.T) {
	m, tt := setup(t, "macos", "zh", 3)
	m.Navigate(Recovery)
	tt.Resize(880, 970)
	tt.Frame()
	if !tt.HasText("保存并诊断") || !tt.HasText("读取节点") {
		t.Fatal(tt.Texts())
	}
	st := m.Control.State()
	st.Status.WatchService = "loaded"
	st.Recovery = &client.RecoveryReport{Checked: time.Now(), Host: "node.example.org", Network: true, LocalProxy: true, ReaderOK: true, RulesOK: true, Nodes: []string{"node.example.org"}, Results: []client.NodeCheck{{IP: "192.0.2.8", Decision: "deny_egress"}}}
	m.Update(st)
	tt.Advance(time.Second)
	if !tt.HasText("放行 IP…") || !tt.HasText("同步域名…") || len(tt.Untracked()) > 0 {
		t.Fatal(tt.Texts(), tt.Untracked())
	}
	paused := *st.Recovery
	paused.Paused = true
	st.Recovery = &paused
	m.Update(st)
	tt.Frame()
	if tt.HasText("放行 IP…") || tt.HasText("同步域名…") {
		t.Fatal(tt.Texts())
	}
}
