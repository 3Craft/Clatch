package ui

import "clatch-gateway/internal/client"

// ScoreKeychain is supplied only by the Mac shell. It calls back on the UI
// thread. Only the opt-in flag belongs to the normal preferences file.
func (m *Model) LoadScoreKeys() {
	if !m.state.Peek().Mac || m.ScoreKeychain == nil || !m.Options.Peek().RememberScoreKeys || m.loadingKeys.Peek() || m.savingKeys.Peek() {
		return
	}
	m.loadingKeys.Set(true)
	m.ScoreKeychain(nil, func(keys client.ScoreKeys, ok bool) {
		if ok {
			m.scoreKeys = keys
			m.Control.ConfigureScore(m.Options.Peek().ScoreSettings, keys, m.autoScore)
		}
		m.keyError.Set(!ok)
		m.loadingKeys.Set(false)
	})
}

func (m *Model) SavingScoreKeys() bool { return m.savingKeys.Peek() }

func (m *Model) saveScore(cfg client.ScoreSettings, keys client.ScoreKeys, auto, remember bool) {
	if m.savingKeys.Peek() || m.loadingKeys.Peek() {
		return
	}
	prev := m.Options.Peek()
	o := prev
	o.ScoreSettings = cfg
	o.RememberScoreKeys = m.state.Peek().Mac && remember && keys != (client.ScoreKeys{})
	write := o.RememberScoreKeys != prev.RememberScoreKeys || (o.RememberScoreKeys && (keys != m.scoreKeys || m.keyError.Peek()))
	if write && m.ScoreKeychain == nil {
		m.keyError.Set(true)
		return
	}
	// A failed preferences write must never leave a new key in the Keychain.
	if !m.save(o) {
		return
	}
	finish := func(_ client.ScoreKeys, ok bool) {
		m.savingKeys.Set(false)
		m.keyError.Set(!ok)
		if !ok {
			// Preserve any unrelated preferences edited while the system prompt was open.
			old := m.Options.Peek()
			old.ScoreSettings, old.RememberScoreKeys = prev.ScoreSettings, prev.RememberScoreKeys
			m.save(old)
			return
		}
		m.scoreKeys, m.autoScore = keys, auto
		m.Control.ConfigureScore(cfg, keys, auto)
		if m.page.Peek() == ScoreSettings {
			m.Navigate(Diagnostics)
		}
	}
	if !write {
		finish(client.ScoreKeys{}, true)
		return
	}
	stored := keys
	if !o.RememberScoreKeys {
		stored = client.ScoreKeys{}
	}
	m.savingKeys.Set(true)
	m.ScoreKeychain(&stored, finish)
}
