package client

import (
	"context"
	"testing"
	"time"
)

func TestScoreDiscardsSupersededResult(t *testing.T) {
	cfg := ScoreSettings{ExpectedIP: "1.1.1.1", Country: "US"}
	q := make(chan func(), 2)
	c := &Controller{
		state:    State{Mac: true, Diagnostics: true, Status: Status{State: "healthy"}},
		dispatch: func(fn func()) { q <- fn },
	}
	defer c.Close()
	c.ConfigureScore(cfg, ScoreKeys{}, true)
	if c.State().Scoring {
		t.Fatal("saving initiated a probe")
	}
	probe := func(_ context.Context, settings ScoreSettings, _ ScoreKeys, _ ScoreResult) ScoreResult {
		return ScoreResult{IP: settings.ExpectedIP, Checked: time.Now()}
	}
	for i := 0; i < 2; i++ {
		c.checkScore(probe)
		c.checkScore(func(context.Context, ScoreSettings, ScoreKeys, ScoreResult) ScoreResult {
			t.Error("duplicate request")
			return ScoreResult{}
		})
		if !c.State().Scoring || !c.State().Can(Pause) {
			t.Fatal("probe locked protection")
		}
		select {
		case done := <-q:
			if i == 0 {
				c.ConfigureScore(cfg, ScoreKeys{}, false)
			}
			done()
		case <-time.After(3 * time.Second):
			t.Fatal("missing score result")
		}
		st := c.State()
		if st.Scoring || st.Score.Checked.IsZero() != (i == 0) || (i == 1 && st.Score.IP != cfg.ExpectedIP) {
			t.Fatalf("unexpected result %+v", st.Score)
		}
	}
}
