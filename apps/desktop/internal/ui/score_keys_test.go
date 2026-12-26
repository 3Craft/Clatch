package ui

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

func TestScoreKeysOptInAndRemoval(t *testing.T) {
	m, _ := setup(t, "macos", "zh", 3)
	cfg := client.ScoreSettings{ExpectedIP: "1.1.1.1", Country: "US"}
	keys := client.ScoreKeys{Abuse: "mock-abuse", ProxyCheck: "mock-proxy"}
	calls := 0
	var stored client.ScoreKeys
	vault := func(request *client.ScoreKeys, done func(client.ScoreKeys, bool)) {
		calls++
		if request != nil {
			stored = *request
		}
		done(stored, true)
	}
	m.ScoreKeychain = vault
	m.LoadScoreKeys()
	m.saveScore(cfg, keys, false, false)
	if calls != 0 || m.scoreKeys != keys {
		t.Fatal("session-only mode used Keychain")
	}
	m.saveScore(cfg, keys, false, true)
	if calls != 1 || stored != keys {
		t.Fatal("opt-in save failed")
	}
	raw, err := json.Marshal(m.Options.Peek())
	if err != nil || strings.Contains(string(raw), "mock-") {
		t.Fatal("key leaked to preferences")
	}
	restored, _ := setup(t, "macos", "zh", 3)
	restored.ScoreKeychain = vault
	var o Options
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	restored.Options.Set(o)
	restored.LoadScoreKeys()
	if restored.scoreKeys != keys || calls != 2 || restored.state.Peek().Scoring {
		t.Fatal("load failure or unexpected probe")
	}
	restored.saveScore(cfg, keys, false, false)
	if stored != (client.ScoreKeys{}) || calls != 3 || restored.Options.Peek().RememberScoreKeys {
		t.Fatal("disable did not delete")
	}
	restored.saveScore(cfg, keys, false, true)
	restored.saveScore(client.ScoreSettings{}, client.ScoreKeys{}, false, false)
	if stored != (client.ScoreKeys{}) || restored.scoreKeys != stored || restored.Options.Peek().ScoreSettings.Valid() {
		t.Fatal("clear failed")
	}
}

func TestScoreKeysFailures(t *testing.T) {
	m, _ := setup(t, "macos", "en", 3)
	cfg := client.ScoreSettings{ExpectedIP: "1.1.1.1", Country: "US"}
	var finish func(client.ScoreKeys, bool)
	m.ScoreKeychain = func(_ *client.ScoreKeys, done func(client.ScoreKeys, bool)) { finish = done }
	m.SaveOptions = func(Options) error { return errors.New("fixture") }
	m.saveScore(cfg, client.ScoreKeys{Abuse: "dummy"}, false, true)
	if finish != nil {
		t.Fatal("keychain write before successful preferences write")
	}
	m.SaveOptions = nil
	m.saveScore(cfg, client.ScoreKeys{Abuse: "dummy"}, false, true)
	if finish == nil || !m.SavingScoreKeys() {
		t.Fatal("write missing")
	}
	finish(client.ScoreKeys{}, false)
	if m.SavingScoreKeys() || !m.keyError.Peek() || m.Options.Peek().RememberScoreKeys || m.scoreKeys.Abuse != "" {
		t.Fatal("failed write committed")
	}
	o := m.Options.Peek()
	o.ScoreSettings = cfg
	o.RememberScoreKeys = true
	m.Options.Set(o)
	m.LoadScoreKeys()
	if !m.loadingKeys.Peek() {
		t.Fatal("expected pending load")
	}
	finish(client.ScoreKeys{}, false)
	if m.loadingKeys.Peek() || !m.keyError.Peek() || !m.Options.Peek().RememberScoreKeys {
		t.Fatal("denied read discarded preference")
	}
}

func TestScoreBasicAndFullView(t *testing.T) {
	for _, v := range []struct{ platform, lang, basic, full, estimate string }{
		{"macos", "zh", "基础评分 · 数据覆盖率 70%", "完整评分 · 数据覆盖率 100%", "97/100   安全（参考）"},
		{"windows", "en", "Basic score · Coverage 70%", "Full score · Coverage 100%", "97/100   Safe (estimate)"},
	} {
		m, tt := setup(t, v.platform, v.lang, 3)
		m.Navigate(ScoreSettings)
		tt.Frame()
		if tt.HasText("本机 HTTP 代理") || tt.HasText("Local HTTP proxy") || tt.HasText("127.0.0.1:7890") {
			t.Fatal(tt.Texts())
		}
		if tt.HasText("在 macOS 钥匙串中保存 API 密钥") != (v.platform == "macos") || tt.HasText("Remember API keys in macOS Keychain") {
			t.Fatal(tt.Texts())
		}
		m.Navigate(Diagnostics)
		opt := m.Options.Peek()
		opt.ScoreSettings = client.ScoreSettings{ExpectedIP: "192.0.2.42", Country: "US"}
		m.Options.Set(opt)
		st := m.Control.State()
		zero := 0
		now := time.Now()
		st.Score = client.ScoreResult{IP: "192.0.2.42", Country: "US", Network: "Business", Checked: now, Fetched: now, Grade: client.ScoreSafe, Coverage: 70, Risk: &zero, IPPoints: 30, CountryPoints: 15, RiskPoints: 15, NetworkPoints: 8}
		m.Update(st)
		tt.Frame()
		if !tt.HasText(v.basic) || !tt.HasText(v.estimate) || !tt.HasText("8 / 10") || tt.HasExactText("0 / 30") {
			t.Fatal(tt.Texts())
		}
		st.Score.Coverage = 100
		st.Score.Abuse = &zero
		st.Score.AbusePoints = 30
		m.Update(st)
		tt.Frame()
		if !tt.HasText(v.full) || strings.Count(strings.Join(tt.Texts(), "|"), "30 / 30") != 2 || tt.HasText(v.basic) || len(tt.Untracked()) != 0 {
			t.Fatal(tt.Texts(), tt.Untracked())
		}
	}
}
