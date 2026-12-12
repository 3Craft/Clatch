package maccli

import (
	"context"
	"errors"
	"slices"
	"testing"

	"clatch-gateway/internal/client"
)

func TestPreferences(t *testing.T) {
	for _, tc := range []struct {
		language, minutes, system string
		want                      client.Preferences
	}{
		{"zh-Hans", "30", `("en-US","zh-Hans-SG")`, client.Preferences{Language: "zh", Minutes: 30}},
		{"en", "4", `("zh-Hans-CN","en-US")`, client.Preferences{Language: "en", Minutes: 4, Chinese: true}},
		{"invalid", "0", `("fr", "zh-Hans-CN", "en-US")`, client.Preferences{Language: "system", Minutes: 15, Chinese: true}},
		{"", "", "", client.Preferences{Language: "system", Minutes: 15}},
	} {
		h := &Host{run: func(ctx context.Context, input, command string, args ...string) ([]byte, error) {
			if command != "/usr/bin/defaults" || input != "" || len(args) != 3 || args[0] != "read" {
				t.Fatalf("unexpected defaults read %q %q", command, args)
			}
			var value string
			switch {
			case args[1] == "-globalDomain" && args[2] == "AppleLanguages":
				value = tc.system
			case args[1] == "org.3craft.clatch.menu" && args[2] == "menuLanguage":
				value = tc.language
			case args[1] == "org.3craft.clatch.menu" && args[2] == "pauseMinutes":
				value = tc.minutes
			default:
				t.Fatalf("unexpected defaults key %q", args)
			}
			if value == "" {
				return nil, errors.New("missing")
			}
			return []byte(value + "\n"), nil
		}}
		if got := h.Preferences(); got != tc.want {
			t.Errorf("got %+v, want %+v", got, tc.want)
		}
	}
}

func TestPreserveSwiftPreferenceKeys(t *testing.T) {
	var writes []string
	h := &Host{run: func(ctx context.Context, input, command string, args ...string) ([]byte, error) {
		if command != "/usr/bin/defaults" || input != "" || len(args) != 5 || args[0] != "write" || args[1] != "org.3craft.clatch.menu" || args[3] != "-string" {
			t.Fatalf("unexpected write %q %q", command, args)
		}
		writes = append(writes, args[2]+"="+args[4])
		return nil, nil
	}}
	if err := h.SetLanguage("zh"); err != nil {
		t.Fatal(err)
	}
	if err := h.SetMinutes(20); err != nil {
		t.Fatal(err)
	}
	if h.SetLanguage("other") == nil || h.SetMinutes(-5) == nil {
		t.Fatal("invalid preference accepted")
	}
	if !slices.Equal(writes, []string{"menuLanguage=zh-Hans", "pauseMinutes=20"}) {
		t.Fatalf("writes: %q", writes)
	}
}
