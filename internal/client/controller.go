package client

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/winguard"
)

type Action uint8

const (
	Idle Action = iota
	Refresh
	Apply
	Disable
	Elevate
	Pause
	Resume
	List
	Add
	Delete
	ConfirmQuit
	EnableWatch
	DisableWatch
	UpdateGeoIP
	ApplyGeoIP // authorization phase of UpdateGeoIP, never requested directly
	RemoveGeoIP
)

type Confirmation struct {
	Action  Action
	CIDR    string
	GeoIP   GeoIPSelection
	Minutes int
	Save    bool
}

type State struct {
	Preferences
	Mac, Admin       bool
	Status           Status
	Updated          time.Time
	Busy             Action
	Prompt           *Confirmation
	Problem          error
	Covered, Changed string
	LastAction       Action
	MinutesText      string

	// Windows keeps a draft independent of the last saved and verified versions.
	Draft, Saved, Source string
	WindowsCN, savedCN   []string
	WindowsInterface     *winguard.InterfaceIdentity
	Plan                 *winguard.Report
	Retrying, Exit       bool

	// Only custom entries can be edited. An empty slice is a loaded
	// GeoIP-only list, while nil indicates no successful read.
	Networks    []string
	GeoIPCodes  []string
	GeoIP       GeoIPSelection
	GeoIPResult *GeoIPResult
}

func (s State) LastNetwork() bool { return len(s.Networks) <= 1 && len(s.GeoIPCodes) == 0 }
func (s State) HasGeoIPUpdate() bool {
	return len(s.GeoIPCodes) == 1 && s.GeoIPCodes[0] == "CN" && (!s.Mac || s.GeoIP.StateSHA256 != "")
}

func (s State) IsChinese() bool { return s.Language == "zh" || s.Language == "system" && s.Chinese }
func (s State) Edited() bool    { return s.Draft != s.Saved || !slices.Equal(s.WindowsCN, s.savedCN) }
func (s State) Locked() bool    { return s.Busy != Idle || s.Prompt != nil || s.Exit }
func (s State) CanEdit() bool   { return !s.Locked() && (s.Mac || !s.Status.CanResume) }

func (s State) Can(a Action) bool {
	if s.Locked() {
		return false
	}
	if a == ConfirmQuit {
		return !s.Mac && (s.Status.CanResume || s.Edited())
	}
	if !s.Mac && s.Status.CanResume {
		return a == Resume && !s.Retrying
	}
	switch a {
	case Refresh:
		return true
	case List:
		// Reloading the Windows file must never replace an unsaved edit.
		return s.Mac || !s.Edited()
	case UpdateGeoIP:
		return (!s.Mac || s.Networks != nil) && s.HasGeoIPUpdate() && !s.Status.CanResume
	case RemoveGeoIP:
		return !s.Mac && len(s.WindowsCN) > 0
	case EnableWatch:
		return s.Mac && s.Status.State == "healthy" && !s.Status.CanResume &&
			(s.Status.WatchService == "absent" || s.Status.WatchService == "unloaded")
	case DisableWatch:
		return s.Mac && (s.Status.WatchService == "loaded" || s.Status.WatchService == "unloaded")
	case Add, Delete:
		return !s.Mac || s.Networks != nil && !s.Status.CanResume
	case Apply, Disable:
		return !s.Mac
	case Elevate:
		return !s.Mac && !s.Admin
	case Pause:
		if s.Status.CanResume || s.Edited() {
			return false
		}
		return s.Status.State == "healthy" || s.Mac && s.Status.State == "degraded"
	case Resume:
		return s.Status.CanResume
	}
	return false
}

// Controller is confined to the desktop event loop. dispatch marshals worker
// completions back to that loop. A request captures an immutable snapshot;
// windows may be hidden and reopened without affecting the operation.
type Controller struct {
	state       State
	settings    Settings
	mac         Mac
	win         Windows
	dispatch    func(func())
	changed     func(State)
	cancelPause context.CancelFunc
	generation  uint64
	closed      bool
}

func NewMac(h Mac, dispatch func(func())) *Controller {
	c := newController(h, dispatch)
	c.mac = h
	c.state.Mac = true
	return c
}

func NewWindows(h Windows, dispatch func(func())) *Controller {
	c := newController(h, dispatch)
	c.win = h
	c.state.Admin = h.IsElevated()
	draft, path, err := h.LoadEntries()
	c.state.loadWindows(draft, path)
	c.state.Problem = err
	return c
}

func (s *State) loadWindows(draft WindowsDraft, path string) {
	s.Source = path
	s.Draft = strings.ReplaceAll(draft.Text, "\r\n", "\n")
	s.Saved = s.Draft
	s.WindowsCN, s.savedCN = draft.GeoIPCN, draft.GeoIPCN
	s.WindowsInterface = draft.ExcludedInterface
	// CN is available on first launch. An empty snapshot allows nothing extra.
	s.GeoIPCodes = []string{"CN"}
	s.GeoIP = GeoIPSelection{Preset: "v2fly"}
}

func (s State) windowsDraft() WindowsDraft {
	return WindowsDraft{Text: s.Draft, GeoIPCN: s.WindowsCN, ExcludedInterface: s.WindowsInterface}
}

func newController(settings Settings, dispatch func(func())) *Controller {
	pref := settings.Preferences()
	if !ValidLanguage(pref.Language) {
		pref.Language = "system"
	}
	if !ValidMinutes(pref.Minutes) {
		pref.Minutes = 15
	}
	return &Controller{settings: settings, dispatch: dispatch, state: State{Preferences: pref, MinutesText: strconv.Itoa(pref.Minutes)}}
}

// Observe registers the owner of the shared UI signal. Snapshots and their
// slices are read-only. No observer runs on a background goroutine.
func (c *Controller) Observe(changed func(State)) { c.changed = changed; c.publish() }
func (c *Controller) State() State                { return c.state }
func (c *Controller) publish() {
	if !c.closed && c.changed != nil {
		c.changed(c.state)
	}
}
func (c *Controller) Close() {
	c.closed = true
	if c.cancelPause != nil {
		c.cancelPause()
	}
}

// A successful preference retry may clear its own error, never a failed
// guard operation or a configuration read error.
type preferenceError struct{ error }

func (e preferenceError) Unwrap() error { return e.error }

func (s *State) preferenceResult(err error) bool {
	if err != nil {
		s.Problem = preferenceError{err}
		return false
	}
	if _, ok := s.Problem.(preferenceError); ok {
		s.Problem = nil
	}
	return true
}

func (c *Controller) SetLanguage(lang string) {
	if c.closed || c.state.Locked() || !ValidLanguage(lang) || lang == c.state.Language {
		return
	}
	if c.state.preferenceResult(c.settings.SetLanguage(lang)) {
		c.state.Language = lang
	}
	c.publish()
}

func (c *Controller) SetMinutes(text string) {
	if c.closed || !c.state.CanEdit() || text == c.state.MinutesText {
		return
	}
	c.state.MinutesText = text
	if minutes, err := Minutes(text); err == nil && minutes != c.state.Minutes {
		if c.state.preferenceResult(c.settings.SetMinutes(minutes)) {
			c.state.Minutes = minutes
		}
	}
	c.publish()
}

func (c *Controller) Edit(text string) {
	s := &c.state
	if c.closed || s.Mac || !s.CanEdit() || text == s.Draft {
		return
	}
	s.Draft = text
	s.draftChanged()
	c.publish()
}

func (s *State) draftChanged() {
	s.Plan = nil
	s.clearFeedback()
	s.invalidate()
}

func (s *State) setWhitelist(w Whitelist) {
	s.Networks, s.GeoIPCodes = w.Networks, w.GeoIPCodes
	s.GeoIP = GeoIPSelection{Preset: w.UpdatePreset(), StateSHA256: w.GeoIPStateSHA256}
}

func (s *State) clearFeedback() {
	s.Problem, s.GeoIPResult = nil, nil
	s.Covered, s.Changed, s.LastAction = "", "", Idle
}
func (s *State) invalidate()             { s.Status = Status{}; s.Updated = time.Time{} }
func (s *State) setStatus(status Status) { s.Status = status; s.Updated = time.Now() }

// Request never performs a privileged mutation on the initial click. The UI
// renders Prompt and passes the exact pointer back after explicit confirmation.
func (c *Controller) Request(a Action, value string) {
	s := &c.state
	if c.closed || !s.Can(a) {
		return
	}
	if a != ConfirmQuit {
		s.clearFeedback()
	}
	p := &Confirmation{Action: a}
	switch a {
	case UpdateGeoIP:
		p.GeoIP = s.GeoIP
	case Apply:
		report, err := c.win.PreviewEntries(s.windowsDraft())
		if err != nil {
			s.Plan = nil
			s.Problem = err
			c.publish()
			return
		}
		s.Plan = &report
	case Add, Delete:
		cidr, err := CanonicalIPv4(value)
		if err != nil {
			s.Problem = err
			c.publish()
			return
		}
		p.CIDR = cidr
		if s.Mac && a == Delete {
			if !slices.Contains(s.Networks, cidr) {
				s.Problem = ErrNotFound
				c.publish()
				return
			}
			if s.LastNetwork() {
				s.Problem = ErrLastEntry
				c.publish()
				return
			}
		}
		if !s.Mac {
			next, cover, err := editDraft(s.Draft, cidr, a == Delete)
			if err == nil && cover == "" {
				_, err = c.win.PreviewEntries(WindowsDraft{Text: next, GeoIPCN: s.WindowsCN, ExcludedInterface: s.WindowsInterface})
			}
			if err != nil || cover != "" {
				s.Problem = err
				s.Covered = cover
				c.publish()
				return
			}
			if a == Add {
				c.Edit(next)
				return
			}
		}
	case Pause:
		minutes, err := Minutes(s.MinutesText)
		if err != nil {
			s.Problem = err
			c.publish()
			return
		}
		p.Minutes = minutes
	case Resume, Refresh, List:
		c.execute(*p)
		return
	}
	if !s.Mac && !s.Admin && (a == Apply || a == Disable || a == Pause || a == Elevate) {
		p.Action = Elevate
		p.Save = a == Apply || a == Elevate && s.Edited()
	}
	s.Prompt = p
	c.publish()
}

func (c *Controller) Cancel() {
	if c.state.Prompt != nil {
		c.state.Prompt = nil
		c.publish()
	}
}

func (c *Controller) Confirm(p *Confirmation) {
	if c.closed || p == nil || c.state.Prompt != p {
		return
	}
	c.state.Prompt = nil
	if !c.state.Can(p.Action) {
		c.publish()
		return
	}
	if p.Action == ConfirmQuit {
		c.state.Exit = true
		c.publish()
		return
	}
	if !c.state.Mac && p.Action == Delete {
		next, _, err := editDraft(c.state.Draft, p.CIDR, true)
		if err != nil {
			c.state.Problem = err
			c.publish()
			return
		}
		c.Edit(next)
		return
	}
	if p.Action == RemoveGeoIP {
		c.state.WindowsCN = nil
		c.state.draftChanged()
		c.publish()
		return
	}
	c.execute(*p)
}

type response struct {
	status       Status
	list         Whitelist
	geoIP        *GeoIPResult
	applyStarted bool
	report       winguard.Report
	saved        bool
	path         string
	reloaded     *WindowsDraft
	windowsCN    []string
	err          error
}

func (c *Controller) execute(p Confirmation) {
	s := &c.state
	s.Busy = p.Action
	c.publish()
	if c.win != nil && p.Action == Resume {
		c.cancelPause()
		return
	}
	c.generation++
	id, draft := c.generation, s.windowsDraft()
	if c.win != nil && p.Action == Pause {
		c.startSession(id, draft, p.Minutes)
		return
	}
	go func() {
		var r response
		if c.mac != nil {
			r = c.macRequest(id, p)
		} else {
			r = c.winRequest(p, draft)
		}
		c.post(id, func() {
			c.state.Busy = Idle
			if c.mac != nil {
				c.finishMac(p, r)
			} else {
				c.finishWindows(p, r)
			}
			c.publish()
		})
	}()
}

func (c *Controller) post(id uint64, fn func()) {
	c.dispatch(func() {
		if !c.closed && id == c.generation {
			fn()
		}
	})
}

func (c *Controller) macRequest(id uint64, p Confirmation) (r response) {
	ctx := context.Background()
	switch p.Action {
	case Refresh:
		r.status, r.err = c.mac.Status(ctx)
	case EnableWatch, DisableWatch:
		r.status, r.err = c.mac.SetWatchService(ctx, p.Action == EnableWatch)
	case Pause:
		r.status, r.err = c.mac.Pause(ctx, time.Duration(p.Minutes)*time.Minute)
	case Resume:
		r.status, r.err = c.mac.Resume(ctx)
	case List:
		r.list, r.err = c.mac.List(ctx)
	case Add:
		r.list, r.err = c.mac.Add(ctx, p.CIDR)
	case Delete:
		r.list, r.err = c.mac.Remove(ctx, p.CIDR)
	case UpdateGeoIP:
		result, err := c.mac.UpdateGeoIP(ctx, p.GeoIP, func() {
			r.applyStarted = true
			c.post(id, func() {
				c.state.Busy = ApplyGeoIP
				c.publish()
			})
		})
		if err != nil {
			r.err = err
			return r
		}
		r.geoIP = &result
		r.list, r.err = c.mac.List(ctx)
		if result.Applied {
			var statusErr error
			r.status, statusErr = c.mac.Status(ctx)
			r.err = errors.Join(r.err, statusErr)
		}
	}
	return r
}

func (c *Controller) finishMac(p Confirmation, r response) {
	s := &c.state
	s.Problem = r.err
	if p.Action == UpdateGeoIP {
		s.GeoIPResult = r.geoIP
		if r.geoIP != nil {
			s.setWhitelist(r.list)
			if r.status.State != "" {
				s.setStatus(r.status)
			} else if r.geoIP.Applied {
				s.invalidate()
			}
		} else if r.applyStarted && !errors.Is(r.err, ErrCancelled) && !errors.Is(r.err, ErrTouchID) {
			// A timeout or an invalid receipt can leave the outcome unknown.
			s.invalidate()
			s.setWhitelist(Whitelist{})
		} else if errors.Is(r.err, ErrGeoIPChanged) {
			s.setWhitelist(Whitelist{})
		}
		return
	}
	if r.err != nil {
		unauthorized := errors.Is(r.err, ErrCancelled) || errors.Is(r.err, ErrTouchID)
		watchChange := p.Action == EnableWatch || p.Action == DisableWatch
		if watchChange && unauthorized {
			return
		}
		if p.Action != List && !(s.Status.CanResume && unauthorized) {
			// A failed check provides no evidence of health or of recovery.
			canResume := (p.Action == Refresh || watchChange) && s.Status.CanResume
			s.invalidate()
			s.Status.CanResume = canResume
		}
		if p.Action == List || p.Action == Add || p.Action == Delete {
			s.setWhitelist(Whitelist{})
		}
		return
	}
	switch p.Action {
	case Pause:
		// A pause receipt contains only the lease. It leaves launchd alone.
		r.status.WatchService = s.Status.WatchService
		s.setStatus(r.status)
	case List, Add, Delete:
		s.setWhitelist(r.list)
		if r.list.Applied {
			s.invalidate()
			s.LastAction = p.Action
			s.Changed = p.CIDR
		}
		if len(r.list.AlreadyCovered) > 0 {
			s.Covered = r.list.AlreadyCovered[0]
		}
	default:
		s.setStatus(r.status)
	}
}

func (c *Controller) winRequest(p Confirmation, draft WindowsDraft) (r response) {
	ctx := context.Background()
	switch p.Action {
	case UpdateGeoIP:
		r.windowsCN, r.err = c.win.DownloadGeoIPCN(ctx, draft.GeoIPCN)
		if r.err == nil {
			draft.GeoIPCN = r.windowsCN
			_, r.err = c.win.PreviewEntries(draft)
		}
	case Elevate:
		if p.Save {
			if r.err = c.win.SaveEntries(draft); r.err != nil {
				return r
			}
			r.saved = true
		}
		r.err = c.win.RestartElevated()
	case List:
		loaded, path, err := c.win.LoadEntries()
		if err != nil {
			r.err = err
			return r
		}
		draft = loaded
		draft.Text = strings.ReplaceAll(draft.Text, "\r\n", "\n")
		r.path, r.reloaded = path, &draft
		fallthrough
	case Refresh:
		r.report, r.err = c.win.VerifyEntries(ctx, draft)
	case Apply:
		r.report, r.err = c.win.ApplyEntries(ctx, draft)
		r.saved = r.err == nil || errors.Is(r.err, ErrSaved)
	case Disable:
		r.report, r.err = c.win.RemoveGuard(ctx)
	}
	if r.saved {
		r.path, _ = c.win.ConfigPath()
	}
	return r
}

func (c *Controller) finishWindows(p Confirmation, r response) {
	s := &c.state
	s.Problem = r.err
	if p.Action == UpdateGeoIP {
		// A failed download or unchanged set does not affect verified rules.
		if r.err == nil {
			if slices.Equal(r.windowsCN, s.WindowsCN) {
				s.GeoIPResult = &GeoIPResult{}
			} else {
				s.WindowsCN = r.windowsCN
				s.draftChanged()
			}
		}
		return
	}
	// Reading the file and verifying WFP have separate permissions. A
	// verification error must not hide a successfully reloaded whitelist.
	if r.reloaded != nil {
		s.loadWindows(*r.reloaded, r.path)
	}
	if r.saved {
		s.Saved = s.Draft
		s.savedCN = s.WindowsCN
		s.Source = r.path
	}
	if p.Action == Elevate {
		s.Exit = r.err == nil
		return
	}
	s.Plan = nil
	if r.err != nil {
		s.invalidate()
		return
	}
	if p.Action == Disable || !r.report.Active {
		s.setStatus(Status{State: "inactive"})
	} else {
		s.setStatus(Status{State: "healthy", Verify: &Verification{ExpectedNetworks: len(r.report.DirectCIDRs)}})
		s.Plan = &r.report
	}
}

// One dynamic WFP session belongs to the process. The callback for a failing
// close reports a retry, not completion. Only the final return permits a read.
func (c *Controller) startSession(id uint64, draft WindowsDraft, minutes int) {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelPause = cancel
	go func() {
		defer cancel()
		err := c.win.TimedPause(ctx, draft, time.Duration(minutes)*time.Minute, func(end time.Time) {
			c.post(id, func() {
				c.state.Busy = Idle
				c.state.Plan = nil
				c.state.setStatus(Status{State: "paused", CanResume: true, ExpiresAt: end.Format(time.RFC3339)})
				c.publish()
			})
		}, func(err error) {
			c.post(id, func() {
				c.state.Busy = Idle
				c.state.Retrying = true
				c.state.Problem = err
				c.publish()
			})
		})
		c.post(id, func() {
			c.cancelPause = nil
			s := &c.state
			s.Busy = Idle
			// The timer can expire while a quit dialog is open. Its
			// confirmation no longer describes the current session.
			s.Prompt = nil
			s.Retrying = false
			s.invalidate()
			if err != nil {
				s.Problem = err
				c.publish()
				return
			}
			c.Request(Refresh, "")
		})
	}()
}
