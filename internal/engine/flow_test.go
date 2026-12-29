package engine

import (
	"testing"

	"clatch-gateway/internal/policy"
)

type tunnelTestDriver struct{ *stubDriver }

func (*tunnelTestDriver) ExplainTunnels(policy.MacOSConfig) ([]string, []string, error) {
	return []string{"utun2"}, []string{"utun3"}, nil
}

func TestExplainFlowComparesDetectedAndLoadedTunnels(t *testing.T) {
	path := watchConfig(t)
	reg := NewRegistry()
	reg.Register(&tunnelTestDriver{&stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"}})
	e := New(reg)
	for _, tt := range []struct{ iface, want, live, evidence string }{
		{"utun2", "allow_tun", "deny_egress", "pf_tunnels_and_config"},
		{"utun3", "deny_egress", "allow_tun", "pf_tunnels_and_config"},
		{"utun4", "deny_egress", "deny_egress", "pf_tunnels_and_config"},
		{"en0", "deny_egress", "deny_egress", "pf_direct_table_and_config"},
	} {
		f := policy.Flow{Protocol: "tcp", Port: 443, Interface: tt.iface}
		rep, err := e.ExplainFlow(t.Context(), path, true, "203.0.113.42", f, true)
		if err != nil || rep.Verdict.Decision != tt.want || rep.Flow != f || rep.LiveCheck == nil || rep.LiveCheck.Decision != tt.live || rep.LiveMatch == nil || *rep.LiveMatch != (tt.want == tt.live) || rep.Evidence != tt.evidence || len(rep.NextSteps) != 0 {
			t.Errorf("%+v: %+v, %v", tt, rep, err)
		}
	}
}
