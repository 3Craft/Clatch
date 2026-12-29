package client

import (
	"context"
	"time"

	"clatch-gateway/internal/policy"
)

type Flow = policy.Flow

func ParseFlow(proto, port, source, device string) (Flow, error) {
	return policy.ParseFlow(proto, port, source, device)
}

// ForgetLookup drops a lookup originating in a cleared log window. A delayed
// reply cannot restore it or cancel an unrelated health check or mutation.
func (c *Controller) ForgetLookup(address string, flow policy.Flow) {
	s := &c.state
	if c.closed || address == "" || s.LookupAddress != address || s.FeedbackAction != ExplainAddress || c.lookupFlow != flow {
		return
	}
	if s.Busy == ExplainAddress && c.cancelCheck != nil {
		c.cancelCheck()
		c.cancelCheck = nil
		c.generation++
		s.Busy = Idle
	}
	s.Explanation = nil
	s.clearFeedback()
	c.publish()
}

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
				// WFP's direct plan is independent of the TCP/UDP ports.
				verdict.Flow = p.Flow
			}
		} else {
			h := c.unix.(Diagnoser)
			if p.Action == CheckConnection {
				health, err = h.Check(ctx)
			} else {
				if p.Flow == (policy.Flow{}) && p.Address.Is4() {
					verdict, err = h.Explain(ctx, p.Address)
				} else if detailed, ok := c.unix.(FlowDiagnoser); ok {
					verdict, err = detailed.ExplainFlow(ctx, p.Address, p.Flow)
				} else {
					err = ErrReaderQuery
				}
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
				if verdict.Address != p.Address.String() || verdict.Decision == "" || verdict.Flow != p.Flow {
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
