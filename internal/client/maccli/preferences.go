package maccli

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/client"
)

// Keep the menu app's UserDefaults domain, keys and string values, even when
// the desktop preview has a separate bundle identifier.
const (
	domain       = "org.3craft.clatch.menu"
	defaultsTool = "/usr/bin/defaults"
	prefTimeout  = 3 * time.Second
)

func (h *Host) Preferences() client.Preferences {
	ctx, cancel := context.WithTimeout(context.Background(), prefTimeout)
	defer cancel()
	read := func(scope, key string) string {
		out, err := h.run(ctx, "", defaultsTool, "read", scope, key)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	language := read(domain, "menuLanguage")
	if language == "zh-Hans" {
		language = "zh"
	}
	if !client.ValidLanguage(language) {
		language = "system"
	}
	minutes, err := client.Minutes(read(domain, "pauseMinutes"))
	if err != nil {
		minutes = 15
	}
	return client.Preferences{
		Language: language, Minutes: minutes,
		Chinese: prefersChinese(read("-globalDomain", "AppleLanguages")),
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

func (h *Host) write(key, value string) error {
	ctx, cancel := context.WithTimeout(context.Background(), prefTimeout)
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
	return h.write("menuLanguage", language)
}

func (h *Host) SetMinutes(minutes int) error {
	if !client.ValidMinutes(minutes) {
		return client.ErrMinutes
	}
	return h.write("pauseMinutes", strconv.Itoa(minutes))
}
