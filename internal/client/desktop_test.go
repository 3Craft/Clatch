package client_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

type desktopHost struct {
	*testHost
	probes       client.Health
	result       client.Explanation
	checkedDraft client.WindowsDraft
}

func (h *desktopHost) AuthorizedStatus(context.Context) (client.Status, error) {
	h.record(client.AuthorizeStatus, "")
	return h.status, nil
}
func (h *desktopHost) Check(context.Context) (client.Health, error) {
	h.record(client.CheckConnection, "")
	return h.probes, h.err
}
func (h *desktopHost) Explain(_ context.Context, ip netip.Addr) (client.Explanation, error) {
	h.record(client.ExplainAddress, ip.String())
	return h.result, h.err
}
func (h *desktopHost) ExplainDraft(ctx context.Context, d client.WindowsDraft, ip netip.Addr) (client.Explanation, error) {
	h.checkedDraft = d
	return h.Explain(ctx, ip)
}
func (h *desktopHost) Setup(_ context.Context, step client.Action, input client.InstallInput) (client.InstallResult, error) {
	h.record(step, input.Servers+input.Deadline)
	if step == client.PlanInstall {
		return client.InstallResult{Summary: "PF · 600 s"}, h.err
	}
	return client.InstallResult{Status: &h.status}, h.err
}

func TestGatewayReadsAndDiagnostics(t *testing.T) {
	h := &desktopHost{testHost: &testHost{err: client.ErrVerifyPermission, status: client.Status{State: "healthy", Backend: "sing-box", Interface: "eth0"}}}
	q := make(queue, 1)
	c := client.NewLinux(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	if s := c.State(); !s.Linux || s.Windows() || s.Mac || s.Can(client.EnableWatch) || s.Can(client.Elevate) || s.Can(client.Apply) || !errors.Is(s.Problem, client.ErrVerifyPermission) || !slices.Equal(h.calls, []client.Action{client.Refresh}) {
		t.Fatal(s, h.calls)
	}
	c.Request(client.AuthorizeStatus, "")
	q.next(t)
	if s := c.State(); s.Status.Interface != "eth0" || s.Status.State != "healthy" || !s.Can(client.Pause) {
		t.Fatal(s)
	}
	h.err = nil
	h.probes = client.Health{DNS: "ok", Direct: "failed"}
	c.Request(client.CheckConnection, "")
	c.Request(client.Pause, "")
	q.next(t)
	if s := c.State(); s.Health != h.probes || s.CheckedAt.IsZero() || s.Status.State != "healthy" || s.Prompt != nil {
		t.Fatal(s)
	}
	for _, bad := range []string{"localhost", "fe80::1%en0", "::ffff:192.0.2.4", "192.0.2.4/32"} {
		c.Request(client.ExplainAddress, bad)
		if !errors.Is(c.State().Problem, client.ErrInput) {
			t.Fatal(c.State())
		}
	}
	h.result = client.Explanation{Address: "192.0.2.2", Decision: "deny_egress", Live: true, Mismatch: true}
	c.Request(client.ExplainAddress, "192.0.2.4")
	q.next(t)
	if s := c.State(); s.Explanation != nil || !errors.Is(s.Problem, client.ErrReaderQuery) {
		t.Fatal(s)
	}
	c.Request(client.ExplainAddress, "192.0.2.2")
	q.next(t)
	if s := c.State(); s.Status.State != "degraded" || s.Explanation == nil || !s.Explanation.Mismatch {
		t.Fatal(s)
	}
	c.Request(client.AuthorizeStatus, "")
	q.next(t)
	if s := c.State(); s.Explanation != nil || !s.CheckedAt.IsZero() {
		t.Fatal("stale evidence", s)
	}
}

func TestWindowsDiagnosisNeverClaimsDraftIsLive(t *testing.T) {
	h := &desktopHost{testHost: &testHost{admin: true}, result: client.Explanation{Address: "192.0.2.23", Decision: "allow_direct", Live: true}}
	q := make(queue, 1)
	c := client.NewWindows(h, q.post)
	defer c.Close()
	c.Edit("192.0.2.23")
	c.Request(client.ExplainAddress, "192.0.2.23")
	c.Edit("192.0.2.24")
	q.next(t)
	if s := c.State(); !s.Edited() || s.Draft != h.checkedDraft.Text || s.Draft != "192.0.2.23" || s.Explanation == nil || s.Explanation.Live || s.Installer {
		t.Fatal(s)
	}
	c.Edit("192.0.2.24")
	if c.State().Explanation != nil {
		t.Fatal("old verdict survived a new draft")
	}
}

func TestTrialRequiresReviewedPlanAndFreshEvidence(t *testing.T) {
	q := make(queue, 1)
	h := &desktopHost{testHost: &testHost{status: client.Status{State: "unconfigured"}}}
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.StartTrial, "192.0.2.2")
	c.Request(client.PlanInstall, "192.0.2.2/24")
	if !errors.Is(c.State().Problem, client.ErrInput) || len(h.calls) > 0 {
		t.Fatal(c.State())
	}
	c.Request(client.PlanInstall, "192.0.2.2")
	q.next(t)
	stale := prompt(t, c, client.StartTrial)
	if stale.Summary == "" || !slices.Equal(h.calls, []client.Action{client.PlanInstall}) {
		t.Fatal(h.calls, stale)
	}
	c.Cancel()
	c.Request(client.PlanInstall, "192.0.2.3")
	q.next(t)
	c.Confirm(stale)
	h.status = client.Status{State: "pending", ExpiresAt: time.Now().Add(time.Minute).UTC().Format(time.RFC3339), Verify: &client.Verification{PFEnabled: true}}
	c.Confirm(prompt(t, c, client.StartTrial))
	q.next(t)
	if s := c.State(); h.value != "192.0.2.3" || s.Can(client.KeepTrial) || !s.Can(client.RollbackTrial) || s.Can(client.PlanInstall) || s.Can(client.Pause) {
		t.Fatal(s, h.calls)
	}
	h.err = client.ErrCancelled
	c.Request(client.CheckConnection, "")
	q.next(t)
	if c.State().Can(client.KeepTrial) {
		t.Fatal("cancelled probe counted as evidence")
	}
	h.err = nil
	h.probes = client.Health{DNS: "ok", Direct: "failed", Proxy: "ok"}
	c.Request(client.CheckConnection, "")
	q.next(t)
	s := c.State()
	if !s.Can(client.KeepTrial) {
		t.Fatal(s)
	}
	for _, mutate := range []func(*client.State){
		func(s *client.State) { s.Status.Verify = nil },
		func(s *client.State) { s.Status.ExpiresAt = time.Now().Add(-time.Minute).Format(time.RFC3339) },
		func(s *client.State) { s.CheckedAt = s.Updated.Add(-time.Second) },
		func(s *client.State) { s.Status.ExternalTrial = true },
	} {
		invalid := s
		mutate(&invalid)
		if invalid.Can(client.KeepTrial) || invalid.Can(client.RollbackTrial) == invalid.Status.ExternalTrial {
			t.Fatal(invalid)
		}
	}
	c.Request(client.KeepTrial, "")
	if got := prompt(t, c, client.KeepTrial); got == nil {
		t.Fatal("confirmation absent")
	}
	h.status = client.Status{State: "healthy"}
	c.Confirm(c.State().Prompt)
	q.next(t)
	if after := c.State(); h.value != s.Status.ExpiresAt || after.Status.State != "healthy" || after.Can(client.RollbackTrial) || after.Health != (client.Health{}) {
		t.Fatal(after, h.value)
	}
}

func TestTrialRollbackAndBadReceipt(t *testing.T) {
	q := make(queue, 1)
	h := &desktopHost{testHost: &testHost{status: client.Status{State: "pending", ExpiresAt: "2020-01-02T03:04:05Z"}}}
	c := client.NewLinux(h, q.post)
	defer c.Close()
	c.Request(client.AuthorizeStatus, "")
	q.next(t)
	c.Request(client.RollbackTrial, "")
	c.Confirm(prompt(t, c, client.RollbackTrial))
	q.next(t)
	if s := c.State(); !errors.Is(s.Problem, client.ErrReaderQuery) || !s.Can(client.RollbackTrial) {
		t.Fatal(s)
	}
	h.status = client.Status{State: "unconfigured"}
	c.Request(client.RollbackTrial, "")
	c.Confirm(prompt(t, c, client.RollbackTrial))
	q.next(t)
	if s := c.State(); s.Problem != nil || s.Status.State != "unconfigured" || s.Can(client.RollbackTrial) || h.value != "2020-01-02T03:04:05Z" {
		t.Fatal(s)
	}
}
