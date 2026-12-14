package client

import (
	"context"
	"errors"
	"time"
)

// Only the response to a read-only plan can create a StartTrial prompt.
// The original address travels with that prompt, not a mutable text field.
func (c *Controller) install(id uint64, p Confirmation) {
	h := c.unix.(Installer)
	var argument string
	if p.Address.IsValid() {
		argument = p.Address.String()
	} else if p.Action == KeepTrial || p.Action == RollbackTrial {
		argument = c.state.Status.ExpiresAt
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		result, err := h.Setup(ctx, p.Action, argument)
		c.post(id, func() {
			s := &c.state
			s.Busy = Idle
			defer c.publish()
			if p.Action == PlanInstall {
				if err != nil {
					s.Problem = err
					return
				}
				if result.Summary == "" {
					s.Problem = ErrReaderQuery
					return
				}
				p.Action, p.Summary = StartTrial, result.Summary
				s.Prompt = &p
				return
			}
			if errors.Is(err, ErrCancelled) || errors.Is(err, ErrTouchID) {
				s.Problem = err
				return
			}
			s.invalidate()
			s.setWhitelist(Whitelist{})
			if result.Status != nil && result.Status.State != "" {
				s.setStatus(*result.Status)
			}
			if err != nil {
				s.Problem = err
				return
			}
			switch {
			case p.Action == StartTrial && s.Status.State == "pending":
			case p.Action == KeepTrial && s.Status.State == "healthy":
			case p.Action == RollbackTrial && (s.Status.State == "inactive" || s.Status.State == "unconfigured" || s.Status.State == "healthy"):
			default:
				s.Problem = ErrReaderQuery
				return
			}
			s.LastAction = p.Action
		})
	}()
}
