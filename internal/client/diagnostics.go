package client

import (
	"context"
	"time"
)

// Like writes, explicit probes and lookups run one at a time. Windows uses
// the exact draft the user saw, never a new read of a potentially changed file.
func (c *Controller) diagnose(id uint64, p Confirmation, draft WindowsDraft) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	c.cancelCheck = cancel
	go func() {
		defer cancel()
		var health Health
		var verdict Explanation
		var err error
		if c.win != nil {
			h := c.win.(DraftDiagnoser)
			if p.Action == CheckConnection {
				health, err = h.Check(ctx)
			} else {
				verdict, err = h.ExplainDraft(ctx, draft, p.Address)
				verdict.Live = false
			}
		} else {
			h := c.unix.(Diagnoser)
			if p.Action == CheckConnection {
				health, err = h.Check(ctx)
			} else {
				verdict, err = h.Explain(ctx, p.Address)
			}
		}
		c.post(id, func() {
			c.cancelCheck = nil
			s := &c.state
			s.Busy, s.Problem = Idle, err
			if p.Action == CheckConnection {
				s.Health, s.CheckedAt = health, time.Time{}
				if health != (Health{}) {
					s.CheckedAt = time.Now()
				}
			} else if err == nil {
				if verdict.Address != p.Address.String() || verdict.Decision == "" {
					s.Problem = ErrReaderQuery
				} else {
					s.Explanation = &verdict
					if verdict.Mismatch {
						if s.Status.State != "pending" {
							s.Status.State = "degraded"
						}
						s.Status.Verify = nil
					}
				}
			}
			c.publish()
		})
	}()
}
