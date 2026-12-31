package client_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/winhost"
	"clatch-gateway/internal/winguard"
)

// Run callbacks on the test's event loop, never on the calling worker. Each
// receive synchronizes the host recorder and the simulated desktop.
type queue chan func()

func (q queue) post(fn func()) { q <- fn }

func (q queue) next(t *testing.T) {
	t.Helper()
	select {
	case fn := <-q:
		fn()
	case <-time.After(5 * time.Second):
		t.Fatal("no completion dispatched")
	}
}

type testHost struct {
	prefs                      client.Preferences
	prefErr                    error
	admin                      bool
	text                       string
	loadErr, saveErr           error
	saved                      string
	cn, downloaded, receivedCN []string

	calls  []client.Action
	value  string
	status client.Status
	list   client.Whitelist
	update func(func()) (client.GeoIPResult, error)
	report winguard.Report
	err    error

	duration time.Duration
	session  context.Context
	retries  chan error
}

func (h *testHost) Preferences() client.Preferences { return h.prefs }
func (h *testHost) SetLanguage(v string) error {
	if h.prefErr == nil {
		h.prefs.Language = v
	}
	return h.prefErr
}
func (h *testHost) SetMinutes(v int) error {
	if h.prefErr == nil {
		h.prefs.Minutes = v
	}
	return h.prefErr
}
func (h *testHost) record(action client.Action, value string) {
	h.calls = append(h.calls, action)
	h.value = value
}
func (h *testHost) Status(context.Context) (client.Status, error) {
	h.record(client.Refresh, "")
	return h.status, h.err
}
func (h *testHost) SetWatchService(_ context.Context, enable bool) (client.Status, error) {
	if enable {
		h.record(client.EnableWatch, "")
	} else {
		h.record(client.DisableWatch, "")
	}
	return h.status, h.err
}
func (h *testHost) Pause(_ context.Context, d time.Duration) (client.Status, error) {
	h.record(client.Pause, "")
	h.duration = d
	return h.status, h.err
}
func (h *testHost) Resume(context.Context) (client.Status, error) {
	h.record(client.Resume, "")
	return h.status, h.err
}
func (h *testHost) List(context.Context) (client.Whitelist, error) {
	h.record(client.List, "")
	return h.list, h.err
}
func (h *testHost) Add(_ context.Context, s string) (client.Whitelist, error) {
	h.record(client.Add, s)
	return h.list, h.err
}
func (h *testHost) Remove(_ context.Context, s string) (client.Whitelist, error) {
	h.record(client.Delete, s)
	return h.list, h.err
}
func (h *testHost) UpdateGeoIP(_ context.Context, selection client.GeoIPSelection, onApply func()) (client.GeoIPResult, error) {
	h.record(client.UpdateGeoIP, selection.Preset)
	return h.update(onApply)
}
func (h *testHost) IsElevated() bool { return h.admin }
func (h *testHost) LoadEntries() (client.WindowsDraft, string, error) {
	return client.WindowsDraft{Text: h.text, GeoIPCN: h.cn}, "portable", h.loadErr
}
func (h *testHost) DownloadGeoIPCN(_ context.Context, old []string) ([]string, error) {
	h.record(client.UpdateGeoIP, "")
	h.receivedCN = old
	return h.downloaded, h.err
}
func (h *testHost) ConfigPath() (string, error) { return "local", nil }
func (h *testHost) PreviewEntries(s client.WindowsDraft) (winguard.Report, error) {
	return winhost.PreviewEntries(s)
}
func (h *testHost) SaveEntries(s client.WindowsDraft) error {
	h.saved, h.receivedCN = s.Text, s.GeoIPCN
	return h.saveErr
}
func (h *testHost) RestartElevated() error { h.record(client.Elevate, ""); return h.err }
func (h *testHost) VerifyEntries(_ context.Context, s client.WindowsDraft) (winguard.Report, error) {
	h.receivedCN = s.GeoIPCN
	h.record(client.Refresh, s.Text)
	return h.report, h.err
}
func (h *testHost) ApplyEntries(_ context.Context, s client.WindowsDraft) (winguard.Report, error) {
	h.receivedCN = s.GeoIPCN
	h.record(client.Apply, s.Text)
	return h.report, h.err
}
func (h *testHost) RemoveGuard(context.Context) (winguard.Report, error) {
	h.record(client.Disable, "")
	return h.report, h.err
}
func (h *testHost) TimedPause(ctx context.Context, s client.WindowsDraft, d time.Duration, started func(time.Time), retry func(error)) error {
	h.receivedCN = s.GeoIPCN
	h.record(client.Pause, s.Text)
	if h.err != nil {
		return h.err
	}
	h.duration, h.session = d, ctx
	started(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	for err := range h.retries {
		if err == nil {
			break
		}
		retry(err)
	}
	return nil
}

func prompt(t *testing.T, c *client.Controller, want client.Action) *client.Confirmation {
	t.Helper()
	p := c.State().Prompt
	if p == nil || p.Action != want || !c.State().Locked() {
		t.Fatalf("expected confirmation %d, got %+v (problem %v)", want, p, c.State().Problem)
	}
	return p
}

func TestWindowsVerificationAndRecovery(t *testing.T) {
	h := &testHost{admin: true, text: "192.0.2.1\r\n198.51.100.0/24", report: winguard.Report{Active: true}}
	q := make(queue, 4)
	c := client.NewWindows(h, q.post)
	var updates []client.Action
	c.Observe(func(s client.State) { updates = append(updates, s.Busy) })
	c.Request(client.Refresh, "")
	c.Request(client.Refresh, "")
	c.Edit("ignored")
	if !slices.Equal(updates, []client.Action{client.Idle, client.Refresh}) || c.State().Status.State != "" {
		t.Fatalf("early callback: %+v", c.State())
	}
	q.next(t)
	s := c.State()
	if !slices.Equal(h.calls, []client.Action{client.Refresh}) || h.value != "192.0.2.1\n198.51.100.0/24" || s.Status.State != "healthy" || s.Updated.IsZero() || !s.Can(client.Pause) || s.Edited() {
		t.Fatalf("verify: %+v", s)
	}
	h.err = errors.New("cannot inspect")
	c.Request(client.Refresh, "")
	q.next(t)
	if s := c.State(); s.Status.State != "" || !s.Updated.IsZero() || s.Plan != nil || s.Can(client.Pause) || !errors.Is(s.Problem, h.err) {
		t.Fatalf("inspection error: %+v", s)
	}
	h.report, h.err = winguard.Report{}, nil
	c.Request(client.Refresh, "")
	q.next(t)
	if s := c.State(); s.Status.State != "inactive" || s.Problem != nil || s.Can(client.Pause) {
		t.Fatalf("not installed: %+v", s)
	}

	h.loadErr = errors.New("invalid saved config")
	h.text = "not a CIDR"
	c = client.NewWindows(h, q.post)
	if !errors.Is(c.State().Problem, h.loadErr) {
		t.Fatal("lost config error")
	}
	c.Request(client.Apply, "")
	if c.State().Prompt != nil || c.State().Problem == nil {
		t.Fatal("invalid draft reached confirmation")
	}
	c.Request(client.Disable, "")
	c.Confirm(prompt(t, c, client.Disable))
	q.next(t)
	if s := c.State(); s.Status.State != "inactive" || s.Problem != nil || h.calls[len(h.calls)-1] != client.Disable {
		t.Fatalf("recovery required a valid draft: %+v", s)
	}
}

func TestWindowsDraftAndConfirmationIdentity(t *testing.T) {
	h := &testHost{admin: true, text: "192.0.2.1"}
	q := make(queue, 4)
	c := client.NewWindows(h, q.post)
	c.Request(client.Add, "192.0.2.1")
	if c.State().Covered != "192.0.2.1/32" || c.State().Edited() {
		t.Fatal("duplicate changed the draft")
	}
	c.Request(client.Add, "198.51.100.10")
	const draft = "192.0.2.1\n198.51.100.10/32"
	if s := c.State(); s.Draft != draft || !s.Edited() || s.Plan != nil || s.Can(client.Pause) {
		t.Fatalf("edited: %+v", s)
	}
	c.Request(client.Delete, "192.0.2.1")
	c.Confirm(prompt(t, c, client.Delete))
	if s := c.State(); s.Draft != "198.51.100.10/32" || len(h.calls) != 0 {
		t.Fatalf("delete escaped draft: %+v", s)
	}
	c.Request(client.Apply, "")
	prompt(t, c, client.Apply)
	if s := c.State(); s.Plan == nil || s.Plan.Active || s.Status.State != "" {
		t.Fatalf("confirmation: %+v", s)
	}
	c.Cancel()
	c.Edit(draft)
	if c.State().Plan != nil {
		t.Fatal("stale plan after edit")
	}
	c.Request(client.Apply, "")
	old := prompt(t, c, client.Apply)
	c.Cancel()
	c.Request(client.Apply, "")
	current := prompt(t, c, client.Apply)
	c.Confirm(old)
	c.Confirm(nil)
	c.Edit("192.0.2.5")
	if c.State().Prompt != current || c.State().Draft != draft || len(h.calls) != 0 {
		t.Fatal("accepted an expired confirmation or edit")
	}

	h.err = fmt.Errorf("%w: WFP transaction failed", client.ErrSaved)
	c.Confirm(current)
	c.Confirm(current)
	c.Request(client.Apply, "")
	q.next(t)
	if s := c.State(); s.Edited() || s.Saved != draft || s.Source != "local" || s.Status.State != "" || !errors.Is(s.Problem, client.ErrSaved) || !slices.Equal(h.calls, []client.Action{client.Apply}) || h.value != draft {
		t.Fatalf("saved but not applied: %+v", s)
	}
	h.err, h.report = nil, winguard.Report{Active: true}
	c.Request(client.Apply, "")
	c.Confirm(prompt(t, c, client.Apply))
	q.next(t)
	if s := c.State(); s.Status.State != "healthy" || s.Plan == nil || !s.Plan.Active || s.Problem != nil {
		t.Fatalf("apply retry: %+v", s)
	}
}

func TestWindowsRejectsUnrestrictedCombinationBeforeConfirmation(t *testing.T) {
	h := &testHost{admin: true, text: "0.0.0.0/1"}
	c := client.NewWindows(h, make(queue, 1).post)
	c.Request(client.Idle, "")
	c.Request(client.Add, "128.0.0.0/1")
	if s := c.State(); s.Problem == nil || s.Edited() || s.Prompt != nil || len(h.calls) != 0 {
		t.Fatalf("accepted the entire IPv4 address space: %+v", s)
	}
}

func TestWindowsElevationRequiresNewConfirmation(t *testing.T) {
	h := &testHost{saveErr: errors.New("disk full")}
	q := make(queue, 4)
	c := client.NewWindows(h, q.post)
	c.Edit("192.0.2.7")
	c.Request(client.Apply, "")
	p := prompt(t, c, client.Elevate)
	if !p.Save {
		t.Fatal("edited draft was not included in elevation prompt")
	}
	c.Confirm(p)
	q.next(t)
	if s := c.State(); !s.Edited() || !errors.Is(s.Problem, h.saveErr) || len(h.calls) != 0 || s.Exit {
		t.Fatalf("elevation after save failure: %+v", s)
	}
	h.saveErr, h.err = nil, client.ErrCancelled
	c.Request(client.Apply, "")
	c.Confirm(prompt(t, c, client.Elevate))
	q.next(t)
	if s := c.State(); s.Edited() || h.saved != "192.0.2.7" || !errors.Is(s.Problem, client.ErrCancelled) || s.Exit {
		t.Fatalf("UAC cancellation: %+v", s)
	}
	h.err = nil
	c.Request(client.Disable, "")
	p = prompt(t, c, client.Elevate)
	if p.Save {
		t.Fatal("recovery must not save settings")
	}
	c.Confirm(p)
	q.next(t)
	c.Request(client.Refresh, "")
	if !c.State().Exit || !slices.Equal(h.calls, []client.Action{client.Elevate, client.Elevate}) {
		t.Fatalf("mutating operation replayed during elevation: %+v", h.calls)
	}
}

func TestWindowsPauseLifecycle(t *testing.T) {
	for _, end := range []string{"resume", "expiry", "quit", "failure"} {
		t.Run(end, func(t *testing.T) {
			q := make(queue, 8)
			h := &testHost{admin: true, text: "192.0.2.7", report: winguard.Report{Active: true}, retries: make(chan error, 2)}
			defer close(h.retries)
			c := client.NewWindows(h, q.post)
			updates := 0
			c.Observe(func(client.State) { updates++ })
			c.Request(client.Refresh, "")
			q.next(t)
			c.SetMinutes("23")
			c.Request(client.Pause, "")
			p := prompt(t, c, client.Pause)
			c.SetMinutes("55")
			if p.Minutes != 23 || c.State().MinutesText != "23" {
				t.Fatal("prompt changed after being shown")
			}
			if end == "failure" {
				h.err = errors.New("WFP transaction failed")
			}
			c.Confirm(p)
			if s := c.State(); s.Busy != client.Pause || s.Status.CanResume {
				t.Fatalf("declared paused before start: %+v", s)
			}
			q.next(t)
			if end == "failure" {
				if s := c.State(); s.Status.State != "" || s.Can(client.Resume) || !errors.Is(s.Problem, h.err) || s.Locked() {
					t.Fatalf("pause failure: %+v", s)
				}
				return
			}
			if s := c.State(); s.Status.State != "paused" || s.Status.ExpiresAt != "2026-12-12T12:00:00Z" || !s.Can(client.Resume) || s.CanEdit() || h.duration != 23*time.Minute || h.session.Err() != nil || h.value != h.text {
				t.Fatalf("live session: %+v", s)
			}
			for _, a := range []client.Action{client.Refresh, client.Disable, client.Apply, client.Delete, client.Pause} {
				if c.State().Can(a) {
					t.Fatalf("action %d enabled while paused", a)
				}
			}
			switch end {
			case "expiry":
				c.Request(client.ConfirmQuit, "")
				prompt(t, c, client.ConfirmQuit)
			case "quit":
				c.Request(client.ConfirmQuit, "")
				c.Cancel()
				if c.State().Exit || h.session.Err() != nil {
					t.Fatal("cancelled quit ended the pause")
				}
				c.Request(client.ConfirmQuit, "")
				c.Confirm(prompt(t, c, client.ConfirmQuit))
				if !c.State().Exit {
					t.Fatal("confirmed quit did not request exit")
				}
				before := updates
				c.Close()
				if !errors.Is(h.session.Err(), context.Canceled) {
					t.Fatal("quit did not close dynamic session")
				}
				h.retries <- nil
				q.next(t)
				if updates != before || !slices.Equal(h.calls, []client.Action{client.Refresh, client.Pause}) {
					t.Fatal("closed window received a late result")
				}
				return
			case "resume":
				c.Request(client.Resume, "")
				c.Request(client.Resume, "")
				if !errors.Is(h.session.Err(), context.Canceled) || c.State().Busy != client.Resume {
					t.Fatal("resume did not wait for actual close")
				}
				failure := errors.New("engine close pending")
				h.retries <- failure
				q.next(t)
				if s := c.State(); !s.Retrying || !errors.Is(s.Problem, failure) || !s.Status.CanResume || s.Can(client.Resume) || s.Can(client.Refresh) {
					t.Fatalf("retry was reported as success: %+v", s)
				}
			}
			h.retries <- nil
			q.next(t)
			if s := c.State(); s.Status.State != "" || s.Retrying || s.Busy != client.Refresh {
				t.Fatalf("restored before verification: %+v", s)
			}
			q.next(t)
			if s := c.State(); s.Status.State != "healthy" || s.Problem != nil || s.Can(client.Resume) || !s.Can(client.Pause) || !slices.Equal(h.calls, []client.Action{client.Refresh, client.Pause, client.Refresh}) {
				t.Fatalf("re-verify after close: %+v", s)
			}
		})
	}
}

func TestMacLeaseAndCancellation(t *testing.T) {
	h := &testHost{status: client.Status{State: "healthy"}, list: client.Whitelist{Networks: []string{"192.0.2.8/32"}}}
	q := make(queue, 4)
	c := client.NewMac(h, q.post)
	if len(h.calls) != 0 || c.State().Can(client.Pause) || c.State().Can(client.Apply) {
		t.Fatal("Mac should wait for manual refresh")
	}
	c.Request(client.Refresh, "")
	q.next(t)
	c.Request(client.List, "")
	q.next(t)
	c.SetMinutes("-1")
	c.Request(client.Pause, "")
	if s := c.State(); s.Prompt != nil || !errors.Is(s.Problem, client.ErrMinutes) {
		t.Fatalf("bad minutes reached pause: %+v", s)
	}
	c.SetMinutes(" 30 ")
	c.Request(client.Pause, "")
	h.status = client.Status{State: "paused", CanResume: true, ExpiresAt: "2026-12-11T02:00:00Z", Warnings: []string{"timer missing"}}
	c.Confirm(prompt(t, c, client.Pause))
	q.next(t)
	if s := c.State(); h.duration != 30*time.Minute || !s.Can(client.Resume) || !slices.Equal(s.Status.Warnings, h.status.Warnings) || s.Can(client.Add) || s.Can(client.Delete) || !s.Can(client.List) {
		t.Fatalf("lease: %+v", s)
	}
	h.status = client.Status{State: "degraded", CanResume: true, ExpiresAt: "2026-12-11T02:00:00Z"}
	c.Request(client.Refresh, "")
	q.next(t)
	if s := c.State(); !s.Can(client.Resume) || s.Can(client.Add) || s.Can(client.Pause) {
		t.Fatalf("expired lease: %+v", s)
	}
	h.err = fmt.Errorf("authorization: %w", client.ErrCancelled)
	c.Request(client.Resume, "")
	q.next(t)
	if s := c.State(); !errors.Is(s.Problem, client.ErrCancelled) || !s.Can(client.Resume) || s.Updated.IsZero() {
		t.Fatalf("cancel lost resume: %+v", s)
	}
	h.status, h.err = client.Status{State: "healthy"}, nil
	c.Request(client.Resume, "")
	q.next(t)
	if s := c.State(); s.Status.State != "healthy" || s.Problem != nil || !s.Can(client.Pause) || !s.Can(client.Add) {
		t.Fatalf("resume: %+v", s)
	}
	c.Close()
	if !slices.Equal(h.calls, []client.Action{client.Refresh, client.List, client.Pause, client.Refresh, client.Resume, client.Resume}) {
		t.Fatalf("unexpected actions: %v", h.calls)
	}
}

func TestMacImmediateWhitelist(t *testing.T) {
	h := &testHost{status: client.Status{State: "healthy"}, list: client.Whitelist{Networks: []string{"198.51.100.0/24"}}}
	q := make(queue, 4)
	c := client.NewMac(h, q.post)
	if c.State().Can(client.Delete) || c.State().Can(client.Add) {
		t.Fatal("allowed editing before a successful list")
	}
	c.Request(client.Refresh, "")
	q.next(t)
	c.Request(client.List, "")
	q.next(t)
	for input, err := range map[string]error{"198.51.100.0/24": client.ErrLastEntry, "198.51.100.1": client.ErrNotFound, ";": client.ErrInput} {
		c.Request(client.Delete, input)
		if s := c.State(); !errors.Is(s.Problem, err) || s.Prompt != nil {
			t.Fatalf("delete %q: %+v", input, s)
		}
	}
	h.list.AlreadyCovered = []string{"198.51.100.1/32 (covered by 198.51.100.0/24)"}
	c.Request(client.Add, "198.51.100.1")
	c.Confirm(prompt(t, c, client.Add))
	q.next(t)
	if s := c.State(); s.Covered != h.list.AlreadyCovered[0] || s.Status.State != "healthy" || h.value != "198.51.100.1/32" || s.Changed != "" {
		t.Fatalf("covered entry: %+v", s)
	}
	h.list = client.Whitelist{Applied: true, Networks: []string{"192.0.2.7/32", "198.51.100.0/24"}}
	c.Request(client.Add, " 192.0.2.7 ")
	c.Confirm(prompt(t, c, client.Add))
	q.next(t)
	if s := c.State(); s.Covered != "" || s.Changed != "192.0.2.7/32" || s.LastAction != client.Add || s.Status.State != "" || !s.Updated.IsZero() || !slices.Equal(s.Networks, h.list.Networks) {
		t.Fatalf("immediate add: %+v", s)
	}
	h.list = client.Whitelist{Applied: true, Networks: []string{"198.51.100.0/24"}}
	c.Request(client.Delete, "192.0.2.7")
	c.Confirm(prompt(t, c, client.Delete))
	q.next(t)
	if s := c.State(); s.Changed != "192.0.2.7/32" || h.value != s.Changed || s.LastAction != client.Delete || len(s.Networks) != 1 {
		t.Fatalf("immediate delete: %+v", s)
	}
	h.err = context.DeadlineExceeded
	c.Request(client.Add, "192.0.2.7")
	c.Confirm(prompt(t, c, client.Add))
	q.next(t)
	if s := c.State(); !errors.Is(s.Problem, h.err) || s.Changed != "" || s.Networks != nil || s.Can(client.Add) || !s.Can(client.List) {
		t.Fatalf("unknown write outcome: %+v", s)
	}
}

func TestMacGeoIPIsNotEditable(t *testing.T) {
	h := &testHost{list: client.Whitelist{GeoIPCodes: []string{"CN"}, Networks: []string{"192.0.2.9/32"}}}
	q := make(queue, 2)
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.List, "")
	q.next(t)
	c.Request(client.Delete, "198.51.100.0/24")
	if !errors.Is(c.State().Problem, client.ErrNotFound) || c.State().Prompt != nil {
		t.Fatal("accepted non-custom entry")
	}
	c.Request(client.Delete, "192.0.2.9")
	h.list.Networks, h.list.Applied = []string{}, true
	c.Confirm(prompt(t, c, client.Delete))
	q.next(t)
	if s := c.State(); !s.Can(client.Add) || len(s.Networks) != 0 || len(s.GeoIPCodes) != 1 {
		t.Fatalf("GeoIP only: %+v", s)
	}
	h.err = client.ErrReaderUnavailable
	c.Request(client.List, "")
	q.next(t)
	if s := c.State(); s.Can(client.Add) || s.GeoIPCodes != nil {
		t.Fatal("stale list after reader failure")
	}
}

func TestMacGeoIPUpdate(t *testing.T) {
	selection := client.GeoIPSelection{Preset: "v2fly", StateSHA256: strings.Repeat("a", 64)}
	for _, s := range []client.State{
		{GeoIPCodes: []string{"CN"}, Status: client.Status{CanResume: true}},
		{Mac: true, GeoIPCodes: []string{"CN"}, GeoIP: selection},
		{Mac: true, Networks: []string{}, GeoIP: selection},
		{Mac: true, Networks: []string{}, GeoIPCodes: []string{"CN"}},
		{Mac: true, Networks: []string{}, GeoIPCodes: []string{"CN", "JP"}, GeoIP: selection},
		{Mac: true, Networks: []string{}, GeoIPCodes: []string{"US"}, GeoIP: selection},
		{Mac: true, Networks: []string{}, GeoIPCodes: []string{"CN"}, GeoIP: selection, Status: client.Status{CanResume: true}},
	} {
		if s.Can(client.UpdateGeoIP) {
			t.Fatalf("unexpected update allowed: %+v", s)
		}
	}
	h := &testHost{list: client.Whitelist{GeoIPCodes: []string{"CN"}, Networks: []string{}, GeoIPStateSHA256: selection.StateSHA256}, status: client.Status{State: "healthy"}}
	q := make(queue, 4)
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	c.Request(client.List, "")
	q.next(t)
	c.Request(client.UpdateGeoIP, "")
	stale := prompt(t, c, client.UpdateGeoIP)
	if stale.GeoIP != selection {
		t.Fatal("confirmation did not capture the GeoIP snapshot")
	}
	c.Cancel()
	c.Request(client.UpdateGeoIP, "")
	c.Confirm(stale)
	if len(h.calls) != 2 || c.State().Can(client.ApplyGeoIP) {
		t.Fatal("unconfirmed update reached the host")
	}
	h.update = func(func()) (client.GeoIPResult, error) {
		return client.GeoIPResult{}, context.DeadlineExceeded
	}
	c.Confirm(prompt(t, c, client.UpdateGeoIP))
	q.next(t)
	if s := c.State(); !errors.Is(s.Problem, context.DeadlineExceeded) || !s.Can(client.UpdateGeoIP) || s.Status.State != "healthy" {
		t.Fatalf("download failure lost last good state: %+v", s)
	}
	run := func(apply bool, err error) client.State {
		t.Helper()
		h.calls = nil
		h.update = func(onApply func()) (client.GeoIPResult, error) {
			if apply {
				onApply()
				return client.GeoIPResult{Applied: err == nil, Added: 5, Removed: 3}, err
			}
			return client.GeoIPResult{}, err
		}
		c.Request(client.UpdateGeoIP, "")
		c.Confirm(prompt(t, c, client.UpdateGeoIP))
		c.Request(client.UpdateGeoIP, "")
		if s := c.State(); s.Busy != client.UpdateGeoIP || s.Can(client.List) || s.Can(client.Pause) {
			t.Fatalf("not locked during download: %+v", s)
		}
		if apply {
			q.next(t)
			if s := c.State(); s.Busy != client.ApplyGeoIP || s.Can(client.UpdateGeoIP) {
				t.Fatalf("not locked during apply: %+v", s)
			}
		}
		q.next(t)
		return c.State()
	}
	if s := run(true, client.ErrCancelled); s.GeoIPResult != nil || !errors.Is(s.Problem, client.ErrCancelled) || !s.Can(client.UpdateGeoIP) || s.Status.State != "healthy" || len(h.calls) != 1 {
		t.Fatalf("authorization cancellation: %+v", s)
	}
	if s := run(false, nil); s.Problem != nil || s.GeoIPResult == nil || s.GeoIPResult.Applied || !slices.Equal(h.calls, []client.Action{client.UpdateGeoIP, client.List}) {
		t.Fatalf("unchanged: %+v", s)
	}
	h.list.Networks = []string{"192.0.2.12/32"}
	h.status.Verify = &client.Verification{ExpectedNetworks: 3000}
	if s := run(true, nil); s.Problem != nil || s.GeoIPResult == nil || !s.GeoIPResult.Applied || s.GeoIPResult.Added != 5 ||
		!slices.Equal(s.Networks, h.list.Networks) || s.Status.Verify != h.status.Verify || !slices.Equal(h.calls, []client.Action{client.UpdateGeoIP, client.List, client.Refresh}) {
		t.Fatalf("applied without readback: %+v", s)
	}
	if s := run(true, context.DeadlineExceeded); s.GeoIPResult != nil || s.Networks != nil || s.Can(client.UpdateGeoIP) || !s.Updated.IsZero() {
		t.Fatalf("unknown apply outcome: %+v", s)
	}
}

func TestDesktopPreferences(t *testing.T) {
	h := &testHost{prefs: client.Preferences{Language: "bad", Minutes: -1, Chinese: true}}
	c := client.NewMac(h, make(queue, 1).post)
	if s := c.State(); !s.IsChinese() || s.Language != "system" || s.Minutes != 15 || s.MinutesText != "15" {
		t.Fatalf("invalid preference fallback: %+v", s)
	}
	c.SetLanguage("invalid")
	c.SetMinutes("invalid")
	if h.prefs.Language != "bad" || h.prefs.Minutes != -1 || c.State().MinutesText != "invalid" {
		t.Fatal("persisted invalid editor contents")
	}
	c.SetLanguage("en")
	c.SetMinutes("25")
	if s := c.State(); s.IsChinese() || s.Language != "en" || s.Minutes != 25 || h.prefs.Minutes != 25 || h.prefs.Language != "en" {
		t.Fatalf("valid preferences: %+v", s)
	}
	h.prefErr = errors.New("preferences read-only")
	c.SetLanguage("zh")
	c.SetMinutes("35")
	if s := c.State(); s.IsChinese() || s.Minutes != 25 || !errors.Is(s.Problem, h.prefErr) {
		t.Fatalf("failed preference write: %+v", s)
	}
	h.prefErr = nil
	c.SetLanguage("zh")
	if s := c.State(); s.Problem != nil || !s.IsChinese() {
		t.Fatalf("failed to recover after preference retry: %+v", s)
	}
}

func TestMacReaderUnavailable(t *testing.T) {
	for _, initial := range []client.Status{{State: "healthy"}, {State: "paused", CanResume: true}} {
		h := &testHost{status: initial}
		q := make(queue, 2)
		c := client.NewMac(h, q.post)
		c.Request(client.Refresh, "")
		q.next(t)
		h.err = client.ErrReaderUnavailable
		c.Request(client.Refresh, "")
		q.next(t)
		s := c.State()
		if !errors.Is(s.Problem, h.err) || !s.Updated.IsZero() || s.Status.State != "" || s.Can(client.Pause) || s.Can(client.Resume) != initial.CanResume {
			t.Fatalf("failed refresh after %s: %+v", initial.State, s)
		}
		c.Close()
	}
}

func TestMacWatchServiceConfirmation(t *testing.T) {
	h := &testHost{status: client.Status{State: "healthy", WatchService: "absent"}}
	q := make(queue, 2)
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	c.Request(client.EnableWatch, "")
	stale := prompt(t, c, client.EnableWatch)
	c.Cancel()
	c.Request(client.EnableWatch, "")
	active := prompt(t, c, client.EnableWatch)
	c.Confirm(stale)
	if !slices.Equal(h.calls, []client.Action{client.Refresh}) {
		t.Fatal("unconfirmed action reached the host")
	}
	h.err = client.ErrCancelled
	c.Confirm(active)
	q.next(t)
	if s := c.State(); !s.Can(client.EnableWatch) || s.Status.State != "healthy" || !errors.Is(s.Problem, client.ErrCancelled) {
		t.Fatalf("cancellation discarded the last check: %+v", s)
	}
	h.err = nil
	h.status.WatchService = "loaded"
	c.Request(client.EnableWatch, "")
	c.Confirm(prompt(t, c, client.EnableWatch))
	q.next(t)
	if s := c.State(); s.Can(client.EnableWatch) || !s.Can(client.DisableWatch) || s.Problem != nil {
		t.Fatalf("did not update registration: %+v", s)
	}
	h.status = client.Status{State: "paused", CanResume: true}
	c.Request(client.Pause, "")
	c.Confirm(prompt(t, c, client.Pause))
	q.next(t)
	if s := c.State(); !s.Can(client.DisableWatch) || !s.Can(client.Resume) {
		t.Fatalf("lost service during pause: %+v", s)
	}
	h.status.WatchService = "absent"
	c.Request(client.DisableWatch, "")
	c.Confirm(prompt(t, c, client.DisableWatch))
	q.next(t)
	if s := c.State(); s.Can(client.DisableWatch) || s.Can(client.EnableWatch) || !s.Can(client.Resume) || s.Status.WatchService != "absent" {
		t.Fatalf("disable changed pause: %+v", s)
	}
	h.status = client.Status{State: "healthy", WatchService: "absent"}
	c.Request(client.Refresh, "")
	q.next(t)
	h.err = context.DeadlineExceeded
	c.Request(client.EnableWatch, "")
	c.Confirm(prompt(t, c, client.EnableWatch))
	q.next(t)
	if s := c.State(); !s.Updated.IsZero() || s.Can(client.EnableWatch) || !s.Can(client.Refresh) || !errors.Is(s.Problem, h.err) {
		t.Fatalf("uncertain service change left stale evidence: %+v", s)
	}
}

func TestWatchServiceActionGates(t *testing.T) {
	for _, tc := range []struct {
		state, service  string
		enable, disable bool
	}{
		{"healthy", "", false, false}, {"healthy", "unknown", false, false}, {"healthy", "external", false, false},
		{"healthy", "absent", true, false}, {"healthy", "loaded", false, true}, {"healthy", "unloaded", true, true},
		{"pending", "absent", false, false}, {"paused", "absent", false, false}, {"inactive", "absent", false, false},
		{"degraded", "loaded", false, true},
	} {
		s := client.State{Mac: true, Status: client.Status{State: tc.state, WatchService: tc.service}}
		if s.Can(client.EnableWatch) != tc.enable || s.Can(client.DisableWatch) != tc.disable {
			t.Errorf("unexpected gates: %+v", tc)
		}
		s.Mac = false
		if s.Can(client.EnableWatch) || s.Can(client.DisableWatch) {
			t.Fatal("macOS action on Windows")
		}
	}
}

func TestWindowsWhitelistReload(t *testing.T) {
	q := make(queue, 4)
	h := &testHost{text: "192.0.2.1", report: winguard.Report{Active: true}}
	c := client.NewWindows(h, q.post)
	defer c.Close()
	h.text = "192.0.2.2\r\n198.51.100.0/24"
	c.Request(client.List, "")
	q.next(t)
	const want = "192.0.2.2\n198.51.100.0/24"
	if s := c.State(); s.Draft != want || s.Saved != want || s.Status.State != "healthy" || h.value != want {
		t.Fatalf("did not verify the newly loaded list: %+v", s)
	}
	h.text, h.err = "192.0.2.3", client.ErrVerifyPermission
	c.Request(client.List, "")
	q.next(t)
	if s := c.State(); s.Draft != h.text || s.Edited() || !errors.Is(s.Problem, client.ErrVerifyPermission) || s.Status.State != "" {
		t.Fatalf("verification error hid list or kept stale health: %+v", s)
	}
	h.loadErr = errors.New("cannot load")
	h.text = ""
	c.Request(client.List, "")
	q.next(t)
	if s := c.State(); s.Draft != "192.0.2.3" || !errors.Is(s.Problem, h.loadErr) || len(h.calls) != 2 {
		t.Fatalf("read failure replaced whitelist or verified stale data: %+v", s)
	}
	c.Edit("192.0.2.5")
	c.Request(client.List, "")
	if s := c.State(); s.Can(client.List) || s.Locked() || s.Draft != "192.0.2.5" || !s.Edited() {
		t.Fatalf("reload could overwrite edits: %+v", s)
	}
}

func TestWindowsGeoIPDraft(t *testing.T) {
	h := &testHost{admin: true, text: "192.0.2.1/32", cn: []string{"192.0.2.0/24"}, report: winguard.Report{Active: true}}
	q := make(queue, 4)
	c := client.NewWindows(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	if !slices.Equal(h.receivedCN, h.cn) || !c.State().Can(client.UpdateGeoIP) {
		t.Fatal(c.State())
	}
	c.Request(client.UpdateGeoIP, "")
	stale := prompt(t, c, client.UpdateGeoIP)
	c.Cancel()
	c.Confirm(stale)
	if len(h.calls) != 1 || c.State().Edited() {
		t.Fatal("cancelled update had a side effect")
	}
	update := func() client.State {
		t.Helper()
		c.Request(client.UpdateGeoIP, "")
		c.Confirm(prompt(t, c, client.UpdateGeoIP))
		if !c.State().Locked() || c.State().Can(client.Apply) {
			t.Fatal("unlocked during download")
		}
		c.Edit("ignored")
		q.next(t)
		return c.State()
	}
	h.err = errors.New("checksum mismatch")
	if s := update(); !errors.Is(s.Problem, h.err) || s.Edited() || s.Status.State != "healthy" || !slices.Equal(s.WindowsCN, h.cn) {
		t.Fatal(s)
	}
	h.err = nil
	h.downloaded = slices.Clone(h.cn)
	if s := update(); s.Edited() || s.Status.State != "healthy" || s.GeoIPResult == nil {
		t.Fatal(s)
	}
	h.downloaded = []string{"0.0.0.0/0"}
	if s := update(); s.Problem == nil || s.Edited() || !slices.Equal(s.WindowsCN, h.cn) {
		t.Fatal(s)
	}
	c.Request(client.Add, "203.0.113.7")
	want := c.State().Draft
	h.downloaded = []string{"198.51.100.0/24"}
	if s := update(); s.Draft != want || !s.Edited() || s.Can(client.List) || s.Can(client.Pause) ||
		!slices.Equal(s.WindowsCN, h.downloaded) || !slices.Equal(h.receivedCN, h.cn) || slices.Contains(h.calls, client.Apply) || h.saved != "" {
		t.Fatal(s)
	}
	c.Request(client.Apply, "")
	p := prompt(t, c, client.Apply)
	if got := c.State().Plan.DirectCIDRs; !slices.Equal(got, []string{"127.0.0.0/8", "192.0.2.1/32", "198.51.100.0/24", "203.0.113.7/32"}) {
		t.Fatal(got)
	}
	c.Confirm(p)
	q.next(t)
	if s := c.State(); s.Edited() || s.Status.State != "healthy" || h.value != want || !slices.Equal(h.receivedCN, h.downloaded) {
		t.Fatal(s)
	}
	c.Request(client.RemoveGeoIP, "")
	c.Confirm(prompt(t, c, client.RemoveGeoIP))
	if s := c.State(); s.Draft != want || !s.Edited() || len(s.WindowsCN) != 0 || s.Can(client.RemoveGeoIP) {
		t.Fatal(s)
	}
	c.Request(client.Apply, "")
	if slices.Contains(c.State().Plan.DirectCIDRs, h.downloaded[0]) {
		t.Fatal("removed group in plan")
	}
	c.Cancel()
}

func TestWindowsGeoIPElevation(t *testing.T) {
	h := &testHost{text: "192.0.2.3", downloaded: []string{"203.0.113.0/24"}}
	q := make(queue, 1)
	c := client.NewWindows(h, q.post)
	defer c.Close()
	c.Request(client.UpdateGeoIP, "")
	c.Confirm(prompt(t, c, client.UpdateGeoIP))
	q.next(t)
	if s := c.State(); !s.Edited() || !s.Can(client.ConfirmQuit) || h.saved != "" {
		t.Fatal(s)
	}
	c.Request(client.Apply, "")
	c.Confirm(prompt(t, c, client.Elevate))
	q.next(t)
	if !slices.Equal(h.calls, []client.Action{client.UpdateGeoIP, client.Elevate}) || h.saved != h.text || !slices.Equal(h.receivedCN, h.downloaded) || !c.State().Exit {
		t.Fatal(h.calls, c.State())
	}
}

type componentHost struct {
	*testHost
	missing bool
	result  error
}

func (h *componentHost) CheckComponents(context.Context) client.Components {
	c := client.Components{Target: "v1.0.0", Reader: client.Component{Version: "v1.0.0"}}
	if !h.missing {
		c.CLI.Version = c.Target
	}
	return c
}
func (h *componentHost) InstallComponents(context.Context, client.Components) error {
	h.record(client.InstallComponents, "")
	return h.result
}

func TestMacInstallComponents(t *testing.T) {
	for _, missingCLI := range []bool{false, true} {
		q := make(queue, 2)
		h := &componentHost{testHost: &testHost{err: client.ErrReaderUnavailable}, missing: missingCLI}
		if missingCLI {
			h.err, h.status.State = nil, "unconfigured"
		}
		c := client.NewMac(h, q.post)
		c.Request(client.InstallComponents, "")
		c.Request(client.Refresh, "")
		q.next(t)
		if !slices.Equal(h.calls, []client.Action{client.Refresh}) || !c.State().Can(client.InstallComponents) {
			t.Fatal(h.calls, c.State())
		}
		for _, err := range []error{client.ErrCancelled, client.ErrComponentConflict, nil} {
			h.calls, h.result = nil, err
			if err == nil {
				h.missing, h.err, h.status.State = false, nil, "unconfigured"
			}
			c.Request(client.InstallComponents, "")
			c.Request(client.InstallComponents, "")
			if s := c.State(); s.Busy != client.InstallComponents || s.Prompt != nil || s.Can(client.Refresh) {
				t.Fatal(s)
			}
			q.next(t)
			want := []client.Action{client.InstallComponents}
			if err == nil {
				want = append(want, client.Refresh)
			}
			s := c.State()
			if !slices.Equal(want, h.calls) || !errors.Is(s.Problem, err) || s.Can(client.InstallComponents) != (err != nil) {
				t.Fatal(h.calls, s)
			}
		}
		if s := c.State(); s.Status.State != "unconfigured" || s.LastAction != client.InstallComponents || s.Updated.IsZero() {
			t.Fatal(s)
		}
		c.Close()
	}
	for _, s := range []client.State{
		{ComponentsMissing: true, Linux: true}, {ComponentsMissing: true},
		{Mac: true, ComponentsMissing: true, Status: client.Status{CanResume: true}},
		{Mac: true, ComponentsMissing: true, Status: client.Status{State: "pending"}},
		{Mac: true, ComponentsMissing: true, Status: client.Status{ExternalTrial: true}},
	} {
		if s.Can(client.InstallComponents) {
			t.Fatal(s)
		}
	}
}

type updatingMac struct {
	*testHost
	components client.Components
	cancel     bool
}

func (h *updatingMac) CheckComponents(context.Context) client.Components { return h.components }
func (h *updatingMac) InstallComponents(_ context.Context, plan client.Components) error {
	h.record(client.UpdateComponents, "")
	if plan != h.components {
		return client.ErrComponentChanged
	}
	if h.cancel {
		return client.ErrCancelled
	}
	h.components.CLI = client.Component{Version: plan.Target}
	h.components.Reader = client.Component{Version: plan.Target}
	return nil
}

func TestMacUpdateComponents(t *testing.T) {
	q := make(queue, 2)
	h := &updatingMac{testHost: &testHost{status: client.Status{State: "healthy"}}, cancel: true,
		components: client.Components{Target: "v1.1.0", CLI: client.Component{Version: "v1.0.0", Update: true},
			Reader: client.Component{Version: "legacy", Update: true}}}
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	s := c.State()
	if !s.Can(client.UpdateComponents) || s.Can(client.InstallComponents) || !slices.Equal(h.calls, []client.Action{client.Refresh}) {
		t.Fatal(s, h.calls)
	}
	s.Status = client.Status{State: "inactive", WatchService: "absent", Verify: &client.Verification{ExpectedNetworks: 1}}
	if !s.Can(client.UpdateComponents) {
		t.Fatal("inactive Mac must be able to update before trial")
	}
	s.Status.WatchService = "loaded"
	if s.Can(client.UpdateComponents) {
		t.Fatal("watch still owns the guard")
	}
	for _, state := range []client.Status{{State: "pending"}, {State: "paused", CanResume: true}, {State: "healthy", ExternalTrial: true}, {State: "degraded"}, {State: "inactive"}} {
		s.Status = state
		if s.Can(client.UpdateComponents) {
			t.Fatal(state)
		}
	}
	c.Request(client.UpdateComponents, "")
	c.Request(client.UpdateComponents, "")
	q.next(t)
	if s := c.State(); !s.Can(client.UpdateComponents) || !errors.Is(s.Problem, client.ErrCancelled) || s.Status.State != "healthy" || !slices.Equal(h.calls, []client.Action{client.Refresh, client.UpdateComponents}) {
		t.Fatal(s, h.calls)
	}
	h.cancel = false
	c.Request(client.UpdateComponents, "")
	q.next(t)
	if s := c.State(); s.Problem != nil || s.Can(client.UpdateComponents) || s.LastAction != client.UpdateComponents || s.Components.CLI.Version != "v1.1.0" ||
		!slices.Equal(h.calls, []client.Action{client.Refresh, client.UpdateComponents, client.UpdateComponents, client.Refresh}) {
		t.Fatal(s, h.calls)
	}
}
