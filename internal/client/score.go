package client

import (
	"context"
	"time"

	"clatch-gateway/internal/client/ipscore"
)

// Expose the score data to the desktop without granting views access to the HTTP probe.
type ScoreSettings = ipscore.Settings
type ScoreKeys = ipscore.Keys
type ScoreResult = ipscore.Result

const (
	ScoreSafe    = ipscore.Safe
	ScoreWarning = ipscore.Warning
	ScoreDanger  = ipscore.Danger
)

// Keep credentials out of published state and persisted preferences.
type scoreSession struct {
	settings ipscore.Settings
	keys     ipscore.Keys
	auto     bool
	cancel   context.CancelFunc
	timer    *time.Timer
	revision uint64
}

func (c *Controller) ConfigureScore(settings ipscore.Settings, keys ipscore.Keys, auto bool) {
	if c.closed || c.state.Linux {
		return
	}
	c.stopScore()
	c.scoreSession.settings = settings
	c.scoreSession.keys = keys
	c.scoreSession.auto = auto
	c.publish()
}

func (c *Controller) stopScore() {
	session := &c.scoreSession
	session.revision++
	if session.cancel != nil {
		session.cancel()
		session.cancel = nil
	}
	if session.timer != nil {
		session.timer.Stop()
		session.timer = nil
	}
	c.state.Score = ipscore.Result{}
	c.state.Scoring = false
}

// This optional probe must never delay pausing or resuming the guard.
func (c *Controller) CheckScore() {
	c.checkScore(ipscore.Check)
}

func (c *Controller) checkScore(probe func(context.Context, ScoreSettings, ScoreKeys, ScoreResult) ScoreResult) {
	session := &c.scoreSession
	if c.closed || c.state.Linux || c.state.Scoring || !c.state.Can(CheckConnection) || !session.settings.Valid() {
		return
	}
	if session.timer != nil {
		session.timer.Stop()
		session.timer = nil
	}
	session.revision++
	revision, settings, keys, last := session.revision, session.settings, session.keys, c.state.Score
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	session.cancel = cancel
	c.state.Scoring = true
	c.publish()
	go func() {
		defer cancel()
		result := probe(ctx, settings, keys, last)
		c.dispatch(func() {
			if c.closed || session.revision != revision {
				return
			}
			session.cancel = nil
			c.state.Score = result
			c.state.Scoring = false
			if session.auto {
				c.scheduleScore(revision)
			}
			c.publish()
		})
	}()
}

func (c *Controller) scheduleScore(revision uint64) {
	c.scoreSession.timer = time.AfterFunc(ipscore.TTL, func() {
		c.dispatch(func() {
			if c.closed || revision != c.scoreSession.revision {
				return
			}
			if c.state.Status.State != "healthy" || !c.state.Can(CheckConnection) {
				c.scheduleScore(revision)
				return
			}
			c.CheckScore()
		})
	})
}
