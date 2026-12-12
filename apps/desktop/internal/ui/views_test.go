package ui

import (
	"context"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/winhost"
	"clatch-gateway/internal/winguard"
	"github.com/egoist/mygo/ui"
)

// Unexpected operations fail the test instead of reaching the real machine.
type fixture struct {
	lang     string
	admin    bool
	networks []string
}

func (f *fixture) Preferences() client.Preferences {
	return client.Preferences{Language: f.lang, Minutes: 15}
}
func (f *fixture) SetMinutes(int) error          { return nil }
func (f *fixture) SetLanguage(lang string) error { f.lang = lang; return nil }
func (f *fixture) Status(context.Context) (client.Status, error) {
	return client.Status{State: "healthy", Verify: &client.Verification{PFEnabled: true, TUNDevices: []string{"utun2"}, ExpectedNetworks: 128}}, nil
}
func (f *fixture) List(context.Context) (client.Whitelist, error) {
	return client.Whitelist{Networks: f.networks}, nil
}
func (f *fixture) LoadEntries() (string, string, error) {
	return "192.0.2.42\n198.51.100.0/24", `%LOCALAPPDATA%\Clatch\windows.json`, nil
}
func (f *fixture) IsElevated() bool { return f.admin }
func (f *fixture) PreviewEntries(draft string) (winguard.Report, error) {
	return winhost.PreviewEntries(draft)
}
func (f *fixture) VerifyEntries(ctx context.Context, draft string) (winguard.Report, error) {
	r, err := winhost.PreviewEntries(draft)
	r.Active = err == nil
	r.Action = "verify"
	return r, err
}

type testWindows struct{ *fixture }

func (testWindows) ConfigPath() (string, error) { panic("unexpected ConfigPath") }
func (testWindows) SaveEntries(string) error    { panic("unexpected SaveEntries") }
func (testWindows) ApplyEntries(context.Context, string) (winguard.Report, error) {
	panic("unexpected ApplyEntries")
}
func (testWindows) RemoveGuard(context.Context) (winguard.Report, error) {
	panic("unexpected RemoveGuard")
}
func (testWindows) RestartElevated() error { panic("unexpected RestartElevated") }
func (testWindows) TimedPause(context.Context, string, time.Duration, func(time.Time), func(error)) error {
	panic("unexpected TimedPause")
}

type testMac struct{ *fixture }

func (testMac) Add(context.Context, string) (client.Whitelist, error)    { panic("unexpected Add") }
func (testMac) Remove(context.Context, string) (client.Whitelist, error) { panic("unexpected Remove") }
func (testMac) Pause(context.Context, time.Duration) (client.Status, error) {
	panic("unexpected Pause")
}
func (testMac) Resume(context.Context) (client.Status, error) { panic("unexpected Resume") }

func setup(t *testing.T, view, lang string, n int) (*Model, *ui.Tester) {
	t.Helper()
	f := &fixture{lang: lang, admin: true}
	f.networks = []string{"192.0.2.42/32", "198.51.100.0/24", "203.0.113.7/32"}
	for i := 3; i < n; i++ {
		f.networks = append(f.networks, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	queue := make(chan func(), 2)
	post := func(fn func()) { queue <- fn }
	var c *client.Controller
	if view == "windows" {
		c = client.NewWindows(testWindows{f}, post)
	} else {
		c = client.NewMac(testMac{f}, post)
	}
	t.Cleanup(c.Close)
	m := New(c)
	m.Hide = c.Cancel
	c.Observe(m.Update)
	op := client.Refresh
	if view == "whitelist" {
		op = client.List
	}
	c.Request(op, "")
	select {
	case fn := <-queue:
		fn()
	case <-time.After(3 * time.Second):
		t.Fatal("fixture timed out")
	}
	// Keep exported previews deterministic, independent of the runner's timezone.
	state := c.State()
	state.Updated = time.Date(2026, 1, 1, 9, 41, 0, 0, time.UTC)
	m.Update(state)
	switch view {
	case "windows":
		return m, ui.NewTester(m.Desktop, 890, 680)
	case "menu":
		return m, ui.NewTester(m.Panel, 378, 408)
	case "whitelist":
		return m, ui.NewTester(m.Whitelist, 568, 554)
	}
	t.Fatal("unknown fixture")
	return nil, nil
}

func click(t *testing.T, tt *ui.Tester, name string) {
	t.Helper()
	if err := tt.Click(name); err != nil {
		t.Fatalf("click %q: %v, visible %q", name, err, tt.Texts())
	}
}

func TestRenderPreviews(t *testing.T) {
	for _, view := range []string{"windows", "menu", "whitelist"} {
		for _, lang := range []string{"en", "zh"} {
			t.Run(view+"-"+lang, func(t *testing.T) {
				_, tt := setup(t, view, lang, 3)
				tt.SetScale(2)
				tt.Advance(time.Second)
				if len(tt.Texts()) < 5 || len(tt.Untracked()) != 0 {
					t.Fatalf("invalid view %q, stale reads: %v", tt.Texts(), tt.Untracked())
				}
				if dir := os.Getenv("CLATCH_PREVIEW_DIR"); dir != "" {
					if err := os.MkdirAll(dir, 0755); err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(dir, view+"-"+lang+".png")
					f, err := os.Create(path)
					if err != nil {
						t.Fatal(err)
					}
					if err := png.Encode(f, tt.Image()); err != nil {
						t.Fatal(err)
					}
					if err := f.Close(); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestDraftPreview(t *testing.T) {
	m, tt := setup(t, "windows", "zh", 3)
	tt.SetDark(true)
	tt.Resize(555, 655)
	tt.SetScale(1.5)
	click(t, tt, "预览规则")
	if !tt.HasText("仅预览") || !tt.HasText("127.0.0.0/8") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "查找或编辑")
	tt.Type("203.0.113.7")
	click(t, tt, "添加")
	if !strings.Contains(m.Control.State().Draft, "203.0.113.7/32") || tt.HasText("仅预览") || !tt.HasText("草稿") {
		t.Fatalf("bad draft: %q", tt.Texts())
	}
	click(t, tt, "删除…")
	if m.Control.State().Prompt == nil {
		t.Fatal("missing removal prompt")
	}
	tt.Key(0, ui.KeyEscape)
	if m.Control.State().Prompt != nil || !strings.Contains(m.Control.State().Draft, "203.0.113.7/32") {
		t.Fatal("escape changed draft")
	}
	click(t, tt, "删除…")
	click(t, tt, "删除条目")
	if strings.Contains(m.Control.State().Draft, "203.0.113.7/32") {
		t.Fatal("confirmed draft edit ignored")
	}
}

func TestSafeConfirmation(t *testing.T) {
	for _, step := range []struct{ view, button string }{
		{"windows", "Reapply rules…"}, {"windows", "Remove protection…"}, {"windows", "Pause protection"},
		{"menu", "Pause protection"},
	} {
		t.Run(step.view+step.button, func(t *testing.T) {
			m, tt := setup(t, step.view, "en", 3)
			click(t, tt, step.button)
			tt.Advance(time.Second)
			if m.Control.State().Prompt == nil || !tt.Focused("Cancel") {
				t.Fatalf("confirmation missing or wrong focus: %q", tt.Texts())
			}
			tt.Key(0, ui.KeyEnter)
			if m.Control.State().Locked() {
				t.Fatal("Enter did not cancel")
			}
		})
	}
}

func TestWhitelistFilter(t *testing.T) {
	m, tt := setup(t, "whitelist", "en", 18000)
	tt.Resize(472, 466)
	tt.SetDark(true)
	click(t, tt, "Search")
	tt.Type("203.0.113.")
	if !tt.HasText("1 / 18000") || tt.HasText("192.0.2.42/32") {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "203.0.113.7/32")
	click(t, tt, "Remove selected…")
	if p := m.Control.State().Prompt; p == nil || p.CIDR != "203.0.113.7/32" {
		t.Fatalf("bad prompt %#v %q", p, tt.Texts())
	}
	click(t, tt, "Cancel")
	if m.Control.State().Prompt != nil {
		t.Fatal("cancel failed")
	}
}

func TestSwitchLanguageKeepsEditingState(t *testing.T) {
	m, tt := setup(t, "windows", "en", 3)
	click(t, tt, "Search or edit")
	tt.Type("203.0.113.9")
	click(t, tt, "Add")
	before := m.Control.State().Draft
	click(t, tt, "Language")
	click(t, tt, "简体中文")
	tt.Advance(time.Second)
	if !tt.HasText("直连白名单") || !m.Control.State().IsChinese() || m.Control.State().Draft != before {
		t.Fatal(tt.Texts())
	}
	click(t, tt, "删除…")
	if p := m.Control.State().Prompt; p == nil || p.CIDR != "203.0.113.9/32" {
		t.Fatalf("lost query on language change: %#v", p)
	}
}

func TestUnsavedDraftExit(t *testing.T) {
	m, tt := setup(t, "windows", "en", 3)
	m.Control.Edit("192.0.2.12")
	click(t, tt, "Enable protection…")
	tt.Advance(time.Second)
	if !tt.Focused("Cancel") || !tt.HasText("Enable protection?") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	m.Control.Request(client.ConfirmQuit, "")
	tt.Advance(time.Second)
	if !tt.Focused("Cancel") || !tt.HasText("Unsaved whitelist changes will be lost.") {
		t.Fatal(tt.Texts())
	}
	tt.Key(0, ui.KeyEnter)
	if s := m.Control.State(); s.Exit || s.Locked() || s.Draft != "192.0.2.12" {
		t.Fatal("cancel lost the draft")
	}
	m.Control.Request(client.ConfirmQuit, "")
	tt.Advance(time.Second)
	click(t, tt, "Quit Clatch")
	if !m.Control.State().Exit {
		t.Fatal("explicit quit ignored")
	}
}
