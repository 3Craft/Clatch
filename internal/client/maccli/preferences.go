package maccli

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/identity"
)

const (
	domain       = identity.Menu
	defaultsTool = "/usr/bin/defaults"
	prefTimeout  = 3 * time.Second
)

func (h *Host) Preferences() client.Preferences {
	ctx, cancel := context.WithTimeout(context.Background(), prefTimeout)
	defer cancel()
	read := func(scope, key string) (string, bool) {
		out, err := h.run(ctx, "", defaultsTool, "read", scope, key)
		if err != nil {
			return "", false
		}
		return strings.TrimSpace(string(out)), true
	}
	// Migrate per key. An existing value, even an invalid one, belongs to
	// the new installation. Keep the Swift domain intact for downgrades.
	preference := func(key string) (string, bool) {
		if value, ok := read(domain, key); ok {
			return value, false
		}
		return read(identity.LegacyMenu, key)
	}
	// Keep the read value if storage is temporarily unavailable. The next
	// launch will retry only the missing key, within the same startup budget.
	raw, migrate := preference("menuLanguage")
	language := raw
	if language == "zh-Hans" {
		language = "zh"
	}
	if !client.ValidLanguage(language) {
		language = "system"
	} else if migrate {
		_ = h.writePreference(ctx, "menuLanguage", raw)
	}
	raw, migrate = preference("pauseMinutes")
	minutes, err := client.Minutes(raw)
	if err != nil {
		minutes = 15
	} else if migrate {
		_ = h.writePreference(ctx, "pauseMinutes", raw)
	}
	system, _ := read("-globalDomain", "AppleLanguages")
	return client.Preferences{
		Language: language, Minutes: minutes,
		Chinese: prefersChinese(system),
	}
}

// defaults prints the ordered language array in OpenStep property-list syntax.
// Pick the first language supported by the original bundle.
func prefersChinese(raw string) bool {
	for _, part := range strings.Split(strings.Trim(raw, "() \t\r\n"), ",") {
		code, _, _ := strings.Cut(strings.Trim(part, "\" \t\r\n"), "-")
		switch code {
		case "zh":
			return true
		case "en":
			return false
		}
	}
	return false
}

func (h *Host) writePreference(ctx context.Context, key, value string) error {
	ctx, cancel := context.WithTimeout(ctx, prefTimeout)
	defer cancel()
	_, err := h.run(ctx, "", defaultsTool, "write", domain, key, "-string", value)
	return err
}

func (h *Host) SetLanguage(language string) error {
	if !client.ValidLanguage(language) {
		return errors.New("unsupported menu language")
	}
	if language == "zh" {
		language = "zh-Hans"
	}
	return h.writePreference(context.Background(), "menuLanguage", language)
}

func (h *Host) SetMinutes(minutes int) error {
	if !client.ValidMinutes(minutes) {
		return client.ErrMinutes
	}
	return h.writePreference(context.Background(), "pauseMinutes", strconv.Itoa(minutes))
}
