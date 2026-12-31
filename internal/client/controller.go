package client

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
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
	AuthorizeStatus
	CheckConnection
	ExplainAddress
	PlanInstall
	StartTrial
	KeepTrial
	RollbackTrial
	FollowNode
	UnfollowNode
	RepairRules
	InstallComponents
	UpdateComponents
	DownloadUpdate
	InstallUpdate
)

type Confirmation struct {
	Action     Action
	Impact     *policy.RevocationImpact
	CIDR       string
	Install    InstallInput
	Address    netip.Addr
	Flow       policy.Flow
	Summary    string
	GeoIP      GeoIPSelection
	Minutes    int
	Save       bool
	components Components
}

type State struct {
	Preferences
	Mac, Linux, Admin      bool
	Diagnostics, Installer bool
	CanDiscoverNodes       bool
	ComponentsMissing      bool
	Components             Components
	AppUpdate              AppUpdate
	Health                 Health
	Recovery               *RecoveryReport
	LocalProxy             *LocalProxyReport
	Inspecting             bool
	DiscoveringNodes       bool
	CheckedAt              time.Time
	Explanation            *Explanation
	Status                 Status
	Updated                time.Time
	Busy                   Action
	Prompt                 *Confirmation
	Problem                error
	// FeedbackAction identifies the request even on validation or async failure.
	// LastAction is reserved for completed changes.
	FeedbackAction   Action
	LookupAddress    string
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
	Networks         []string
	FollowedNodes    map[string][]string
	geoIPNodeMatches map[string]bool
	GeoIPCodes       []string
	GeoIP            GeoIPSelection
	GeoIPResult      *GeoIPResult
}

func (s State) Windows() bool { return !s.Mac && !s.Linux }

// Expiry does not prove rollback. Show a recovery action only after a fresh
// status still reports this trial pending at or beyond its deadline.
func (s State) TrialOverdue() bool {
	if !s.Mac || s.Status.State != "pending" || s.Status.ExternalTrial {
		return false
	}
	end, err := time.Parse(time.RFC3339, s.Status.ExpiresAt)
	return err == nil && !s.Updated.Before(end)
}

func (s State) NeedsComponents() bool {
	return s.Mac && s.ComponentsMissing && !s.Status.CanResume && !s.Status.ExternalTrial && s.Status.State != "pending"
}
func (s State) DetachedGuard() bool {
	return s.Mac && s.Status.State == "degraded" && !s.Status.CanResume && !s.Status.ExternalTrial &&
		s.Status.Verify != nil && s.Status.Verify.PFEnabled && s.Status.Verify.AnchorDetached
}
func (s State) LastNetwork() bool { return len(s.Networks) <= 1 && len(s.GeoIPCodes) == 0 }
func (s State) CanImportCN() bool {
	return s.Mac && s.Networks != nil && len(s.GeoIPCodes) == 0 && s.GeoIP.StateSHA256 == "" &&
		(s.Status.State == "healthy" || s.Status.State == "degraded" && !s.DetachedGuard()) && !s.Status.ExternalTrial
}
func (s State) HasGeoIPUpdate() bool {
	if s.CanImportCN() {
		return true
	}
	return len(s.GeoIPCodes) == 1 && s.GeoIPCodes[0] == "CN" && (s.Windows() || s.GeoIP.StateSHA256 != "")
}

func (s State) IsChinese() bool { return s.Language == "zh" || s.Language == "system" && s.Chinese }
func (s State) Edited() bool    { return s.Draft != s.Saved || !slices.Equal(s.WindowsCN, s.savedCN) }
func (s State) Locked() bool    { return s.Busy != Idle || s.Prompt != nil || s.Exit }
func (s State) CanEdit() bool   { return !s.Locked() && (!s.Windows() || !s.Status.CanResume) }

func (s State) Can(a Action) bool {
	if s.Locked() {
		return false
	}
	if a == ConfirmQuit {
		return s.Windows() && (s.Status.CanResume || s.Edited())
	}
	if s.Windows() && s.Status.CanResume {
		return a == Resume && !s.Retrying
	}
	// These operations reload PF immediately. On an inactive Mac this
	// could attach the anchor without arming the trial rollback timer.
	if s.Mac && s.Status.State == "inactive" && (a == Add || a == Delete || a == UpdateGeoIP) {
		return false
	}
	switch a {
	case DownloadUpdate:
		return s.AppUpdate.Available() && !s.Admin && !s.Edited() && !s.Retrying &&
			!s.Status.CanResume && !s.Status.ExternalTrial && s.Status.State != "paused" && s.Status.State != "pending"
	case InstallComponents:
		return s.NeedsComponents() && !s.Inspecting && !s.Components.Failed && !s.Components.HasUpdate()
	case UpdateComponents:
		return s.Mac && s.Components.HasUpdate() && !s.Inspecting && !s.Status.CanResume && !s.Status.ExternalTrial &&
			s.Status.State != "pending" && (!s.Components.CLI.Update || s.Status.State == "healthy" || s.Status.State == "unconfigured" ||
			s.Status.State == "inactive" && s.Status.Verify != nil && s.Status.WatchService == "absent" || s.Status.State == "" && s.ComponentsMissing)
	case FollowNode, UnfollowNode, RepairRules:
		return s.Mac && !s.Inspecting && !s.Status.CanResume && !s.Status.ExternalTrial && (s.Status.State == "healthy" || s.Status.State == "degraded")
	case Refresh:
		return true
	case AuthorizeStatus:
		return s.Linux
	case PlanInstall:
		return s.Installer && !s.NeedsComponents() && !s.Status.CanResume && (s.Status.State == "" || s.Status.State == "unconfigured" || s.Status.State == "inactive")
	case KeepTrial:
		end, err := time.Parse(time.RFC3339, s.Status.ExpiresAt)
		return s.Installer && !s.Status.ExternalTrial && s.Status.State == "pending" && err == nil && end.After(time.Now()) && s.Status.Verify != nil && (!s.Mac || s.Status.Verify.PFEnabled) && !s.CheckedAt.IsZero() && !s.CheckedAt.Before(s.Updated)
	case RollbackTrial:
		return s.Installer && !s.Status.ExternalTrial && s.Status.State == "pending"
	case CheckConnection, ExplainAddress:
		return s.Diagnostics && !s.Status.CanResume
	case List:
		// Reloading the Windows file must never replace an unsaved edit.
		return !s.Windows() || !s.Edited()
	case UpdateGeoIP:
		return (s.Windows() || s.Networks != nil) && s.HasGeoIPUpdate() && !s.Status.CanResume && s.Status.State != "pending"
	case RemoveGeoIP:
		return s.Windows() && len(s.WindowsCN) > 0
	case EnableWatch:
		return s.Mac && s.Status.State == "healthy" && !s.Status.CanResume &&
			(s.Status.WatchService == "absent" || s.Status.WatchService == "unloaded")
	case DisableWatch:
		return s.Mac && s.Status.State != "pending" && (s.Status.WatchService == "loaded" || s.Status.WatchService == "unloaded")
	case Add, Delete:
		return s.Windows() || s.Networks != nil && !s.Status.CanResume && s.Status.State != "pending"
	case Apply, Disable:
		return s.Windows()
	case Elevate:
		return s.Windows() && !s.Admin
	case Pause:
		if s.Status.CanResume || s.Edited() {
			return false
		}
		return s.Status.State == "healthy" || !s.Windows() && s.Status.State == "degraded"
	case Resume:
		return s.Status.CanResume
	}
	return false
}

// Controller is confined to the desktop event loop. dispatch marshals worker
// completions back to that loop. A request captures an immutable snapshot;
// windows may be hidden and reopened without affecting the operation.
type Controller struct {
	state          State
	settings       Settings
	unix           Unix
	cancelCheck    context.CancelFunc
	lookupFlow     policy.Flow
	updater        DesktopUpdater
	cancelUpdate   context.CancelFunc
	recovery       recoverySession
	localDiscovery localDiscoverySession
	win            Windows
	dispatch       func(func())
	changed        func(State)
	cancelPause    context.CancelFunc
	generation     uint64
	closed         bool
}

func NewMac(h Mac, dispatch func(func())) *Controller {
	c := newController(h, dispatch)
	c.unix = h
	_, c.state.Diagnostics = h.(Diagnoser)
	_, c.state.Installer = h.(Installer)
	_, c.state.CanDiscoverNodes = h.(LocalProxyDiscoverer)
	c.state.Mac = true
	return c
}

func NewLinux(h Linux, dispatch func(func())) *Controller {
	c := newController(h, dispatch)
	c.unix = h
	_, c.state.Diagnostics = h.(Diagnoser)
	_, c.state.Installer = h.(Installer)
	_, c.state.CanDiscoverNodes = h.(LocalProxyDiscoverer)
	c.state.Linux = true
	return c
}

func NewWindows(h Windows, dispatch func(func())) *Controller {
	c := newController(h, dispatch)
	c.win = h
	_, c.state.Diagnostics = h.(DraftDiagnoser)
	_, c.state.CanDiscoverNodes = h.(LocalProxyDiscoverer)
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
	c.CancelUpdate()
	c.stopRecovery()
	c.stopLocalDiscovery()
	if c.cancelCheck != nil {
		c.cancelCheck()
	}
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
		s.FeedbackAction = Idle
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

func (c *Controller) SetPromptMinutes(text string) {
	if c.closed || c.state.Prompt == nil || c.state.Prompt.Action != Pause || text == c.state.MinutesText {
		return
	}
	c.state.MinutesText = text
	if minutes, err := Minutes(text); err == nil {
		if minutes != c.state.Minutes && c.state.preferenceResult(c.settings.SetMinutes(minutes)) {
			c.state.Minutes = minutes
		}
		c.state.Prompt.Minutes = minutes
	} else {
		c.state.Prompt.Minutes = 0
	}
	c.publish()
}

func (c *Controller) Edit(text string) {
	s := &c.state
	if c.closed || !s.Windows() || !s.CanEdit() || text == s.Draft {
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
	s.Explanation = nil
	s.Networks, s.GeoIPCodes = w.Networks, w.GeoIPCodes
	s.FollowedNodes = maps.Clone(w.FollowedNodes)
	s.geoIPNodeMatches = maps.Clone(w.GeoIPNodeMatches)
	s.GeoIP = GeoIPSelection{Preset: w.UpdatePreset(), StateSHA256: w.GeoIPStateSHA256}
}

func (s *State) clearFeedback() {
	s.Problem, s.GeoIPResult = nil, nil
	s.Covered, s.Changed, s.LastAction = "", "", Idle
	s.FeedbackAction, s.LookupAddress = Idle, ""
}
func (s *State) resetDiagnostics() {
	s.Explanation = nil
	s.Recovery = nil
	s.Health, s.CheckedAt = Health{}, time.Time{}
}

func (s *State) invalidate() {
	s.resetDiagnostics()
	s.Status = Status{}
	s.Updated = time.Time{}
}
func (s *State) setStatus(status Status) {
	s.resetDiagnostics()
	s.Status = status
	s.Updated = time.Now()
}

// Protection changes use a confirmation tied to the exact request. Installing
// the bundled tools uses the system administrator prompt as its confirmation.
func (c *Controller) Request(a Action, value string) {
	if a == PlanInstall {
		c.PreviewSetup(value, false, false)
		return
	}
	c.request(a, value, policy.Flow{})
}

func (c *Controller) ExplainFlow(ip netip.Addr, flow policy.Flow) {
	c.request(ExplainAddress, ip.String(), flow)
}

func (c *Controller) request(a Action, value string, flow policy.Flow) {
	s := &c.state
	if c.closed || !s.Can(a) {
		return
	}
	if a != ConfirmQuit && a != DownloadUpdate {
		s.clearFeedback()
		s.FeedbackAction = a
	}
	p := &Confirmation{Action: a}
	switch a {
	case DownloadUpdate:
		p.Summary = s.AppUpdate.Release.Tag
	case InstallComponents, UpdateComponents:
		p.components = s.Components
		if p.Action == Pause && p.Minutes <= 0 {
			c.state.Problem = ErrMinutes
			c.publish()
			return
		}
		c.execute(*p)
		return
	case FollowNode, UnfollowNode, RepairRules:
		if _, ok := c.unix.(RecoveryHost); !ok {
			return
		}
		if a != RepairRules {
			if value == "" {
				return
			}
			report := s.Recovery
			_, followed := s.FollowedNodes[value]
			if !followed && report != nil && report.ReaderOK {
				_, followed = report.Followed[value]
			}
			if a == FollowNode && (report == nil || !report.ReaderOK || report.InvalidNode || report.ResolutionFailed || followed || value != report.Host || len(report.Results) == 0 || !report.RulesOK || s.Status.WatchService != "loaded") {
				return
			}
			if a == UnfollowNode && !followed {
				return
			}
			p.Summary = value
			if a == UnfollowNode {
				p.Impact = s.unfollowImpact(value)
			}
		}
	case RemoveGeoIP:
		p.Impact = draftImpact(s.WindowsCN, s.Draft, nil)
	case UpdateGeoIP:
		p.GeoIP = s.GeoIP
		if s.CanImportCN() {
			p.GeoIP = GeoIPSelection{Preset: "v2fly", StateSHA256: policy.AbsentGeoIPState}
		}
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
		if !s.Windows() && a == Delete {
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
			// Static ranges in a Unix policy are disjoint. Only a
			// separately owned dynamic address can still overlap this row.
			p.Impact, _ = policy.PreviewRevocation([]string{cidr}, policy.DirectSources{Nodes: s.FollowedNodes})
		}
		if s.Windows() {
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
			p.Impact = draftImpact([]string{cidr}, next, s.WindowsCN)
		}
	case Pause:
		minutes, err := Minutes(s.MinutesText)
		if err != nil {
			s.Problem = err
			c.publish()
			return
		}
		p.Minutes = minutes
	case ExplainAddress:
		s.Recovery = nil
		s.LookupAddress = strings.TrimSpace(value)
		ip, err := netip.ParseAddr(s.LookupAddress)
		s.Explanation = nil
		if err != nil || ip.Zone() != "" || ip.Is4In6() || !flow.Valid() || s.Windows() && flow.Interface != "" {
			s.Problem = ErrInput
			c.publish()
			return
		}
		p.Address, p.Flow = ip, flow
		c.lookupFlow = flow
		c.execute(*p)
		return
	case CheckConnection, AuthorizeStatus, Resume, Refresh, List:
		if p.Action == Pause && p.Minutes <= 0 {
			c.state.Problem = ErrMinutes
			c.publish()
			return
		}
		c.execute(*p)
		return
	}
	if s.Windows() && !s.Admin && (a == Apply || a == Disable || a == Pause || a == Elevate) {
		p.Action = Elevate
		p.Save = a == Apply || a == Elevate && s.Edited()
	}
	s.Prompt = p
	c.publish()
}

func (c *Controller) Cancel() {
	if p := c.state.Prompt; p != nil {
		if p.Action == StartTrial {
			if h, ok := c.unix.(interface{ DiscardPreview() }); ok {
				h.DiscardPreview()
			}
		}
		c.state.Prompt = nil
		c.publish()
	}
}

func (c *Controller) Confirm(p *Confirmation) {
	if c.closed || p == nil || c.state.Prompt != p {
		return
	}
	c.state.Prompt = nil
	if !(p.Action == StartTrial && c.state.Can(PlanInstall) && p.Summary != "") && !c.state.Can(p.Action) {
		c.publish()
		return
	}
	if p.Action == ConfirmQuit {
		c.state.Exit = true
		c.publish()
		return
	}
	if p.Action == DownloadUpdate {
		c.downloadUpdate(p.Summary)
		return
	}
	if c.state.Windows() && p.Action == Delete {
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
	if p.Action == Pause && p.Minutes <= 0 {
		c.state.Problem = ErrMinutes
		c.publish()
		return
	}
	c.execute(*p)
}

type response struct {
	status       Status
	components   *Components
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
	s.FeedbackAction = p.Action
	// Recheck only the target of an explicit repair. A later edit to the
	// direct list must not send a DNS query for a previous lookup.
	target, recheck := s.recoveryTarget(p)
	if recheck {
		s.LookupAddress = target
	}
	c.stopRecovery()
	switch p.Action {
	case Apply, Disable, Elevate, Pause, Resume, Add, Delete, ApplyGeoIP, StartTrial, KeepTrial, RollbackTrial, FollowNode, UnfollowNode, RepairRules:
		s.Recovery = nil
	}
	c.publish()
	if c.win != nil && p.Action == Resume {
		c.cancelPause()
		return
	}
	c.generation++
	id, draft := c.generation, s.windowsDraft()
	switch p.Action {
	case PlanInstall, StartTrial, KeepTrial, RollbackTrial:
		c.install(id, p)
		return
	case CheckConnection, ExplainAddress:
		c.diagnose(id, p, draft)
		return
	}
	if p.Action != List && p.Action != Refresh && p.Action != AuthorizeStatus && p.Action != UpdateGeoIP {
		s.resetDiagnostics()
	}
	if c.win != nil && p.Action == Pause {
		c.startSession(id, draft, p.Minutes)
		return
	}
	go func() {
		var r response
		if c.unix != nil {
			r = c.unixRequest(id, p)
		} else {
			r = c.winRequest(p, draft)
		}
		c.post(id, func() {
			c.state.Busy = Idle
			if c.unix != nil {
				c.finishUnix(p, r)
				if r.err == nil && recheck {
					c.DiagnoseNode(target, false)
				}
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

func (c *Controller) unixRequest(id uint64, p Confirmation) (r response) {
	ctx := context.Background()
	switch p.Action {
	case InstallComponents, UpdateComponents:
		installer := c.unix.(ComponentInstaller)
		if r.err = installer.InstallComponents(ctx, p.components); r.err != nil {
			return r
		}
		fallthrough
	case Refresh:
		r.status, r.err = c.unix.Status(ctx)
		if installer, ok := c.unix.(ComponentInstaller); ok {
			check := installer.CheckComponents(ctx)
			r.components = &check
		}
	case FollowNode, UnfollowNode:
		r.list, r.err = c.unix.(RecoveryHost).SetFollow(ctx, p.Summary, p.Action == FollowNode)
	case RepairRules:
		r.status, r.err = c.unix.(RecoveryHost).RepairRules(ctx)
	case AuthorizeStatus:
		r.status, r.err = c.unix.(Linux).AuthorizedStatus(ctx)
	case EnableWatch, DisableWatch:
		r.status, r.err = c.unix.(Mac).SetWatchService(ctx, p.Action == EnableWatch)
	case Pause:
		r.status, r.err = c.unix.Pause(ctx, time.Duration(p.Minutes)*time.Minute)
	case Resume:
		r.status, r.err = c.unix.Resume(ctx)
	case List:
		r.list, r.err = c.unix.List(ctx)
	case Add:
		r.list, r.err = c.unix.Add(ctx, p.CIDR)
	case Delete:
		r.list, r.err = c.unix.Remove(ctx, p.CIDR)
	case UpdateGeoIP:
		result, err := c.unix.UpdateGeoIP(ctx, p.GeoIP, func() {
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
		// Linux returns the post-operation reads with the authorized request.
		// Never open a second authorization dialog as an automatic side effect.
		if _, ok := c.unix.(Linux); ok {
			if result.List != nil {
				r.list = *result.List
			}
			if result.Verified != nil {
				r.status = *result.Verified
			}
			return r
		}
		r.list, r.err = c.unix.List(ctx)
		if result.Applied {
			var statusErr error
			r.status, statusErr = c.unix.Status(ctx)
			r.err = errors.Join(r.err, statusErr)
		}
	}
	return r
}

func (c *Controller) finishUnix(p Confirmation, r response) {
	s := &c.state
	s.Problem = r.err
	installing := p.Action == InstallComponents || p.Action == UpdateComponents
	if installing && r.components == nil {
		// Keep the install action available after cancellation or failure.
		return
	}
	if s.Mac && r.components != nil {
		s.Components = *r.components
		s.ComponentsMissing = errors.Is(r.err, ErrReaderUnavailable) || !s.Components.Failed && (s.Components.CLI.Version == "" || s.Components.Reader.Version == "")
		if installing && r.err == nil {
			if s.ComponentsMissing || s.Components.HasUpdate() || s.Components.Failed {
				s.Problem = ErrComponentInstall
			} else {
				s.LastAction = p.Action
			}
		}
	}
	if p.Action == UpdateGeoIP {
		s.GeoIPResult = r.geoIP
		if r.geoIP != nil {
			if !s.Linux || r.list.Networks != nil || r.geoIP.Applied {
				s.setWhitelist(r.list)
			}
			if r.geoIP.Applied {
				s.resetDiagnostics()
			}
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
		if (watchChange || p.Action == RepairRules) && unauthorized {
			return
		}
		if p.Action != List && !(s.Status.CanResume && unauthorized) {
			// A failed check provides no evidence of health or of recovery.
			canResume := (p.Action == Refresh || p.Action == AuthorizeStatus || watchChange) && s.Status.CanResume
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
	case List, Add, Delete, FollowNode, UnfollowNode:
		s.Recovery = nil
		s.setWhitelist(r.list)
		if r.list.Applied {
			s.invalidate()
			if r.list.Verified != nil {
				s.setStatus(*r.list.Verified)
			}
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
