package maccli

import (
	"context"
	"errors"
	"slices"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/identity"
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
			case args[1] == identity.Menu && args[2] == "menuLanguage":
				value = tc.language
			case args[1] == identity.Menu && args[2] == "pauseMinutes":
				value = tc.minutes
			case args[1] == identity.LegacyMenu && (args[2] == "menuLanguage" || args[2] == "pauseMinutes"):
				return nil, errors.New("missing")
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
		if command != "/usr/bin/defaults" || input != "" || len(args) != 5 || args[0] != "write" || args[1] != identity.Menu || args[3] != "-string" {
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

func TestPreferenceDomainMigration(t *testing.T) {
	for _, tc := range []struct {
		name         string
		current, old map[string]string
		want         client.Preferences
		writes       []string
	}{
		{"legacy", map[string]string{}, map[string]string{"menuLanguage": "zh-Hans", "pauseMinutes": "25"},
			client.Preferences{Language: "zh", Minutes: 25}, []string{"menuLanguage=zh-Hans", "pauseMinutes=25"}},
		{"partial", map[string]string{"menuLanguage": "en"}, map[string]string{"menuLanguage": "zh-Hans", "pauseMinutes": "35"},
			client.Preferences{Language: "en", Minutes: 35}, []string{"pauseMinutes=35"}},
		{"invalid legacy", map[string]string{}, map[string]string{"menuLanguage": "bad", "pauseMinutes": "0"},
			client.Preferences{Language: "system", Minutes: 15}, nil},
		{"existing", map[string]string{"menuLanguage": "", "pauseMinutes": "40"}, map[string]string{"menuLanguage": "zh-Hans", "pauseMinutes": "10"},
			client.Preferences{Language: "system", Minutes: 40}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes []string
			h := &Host{run: func(_ context.Context, _ string, cmd string, args ...string) ([]byte, error) {
				if cmd != defaultsTool || len(args) < 3 {
					t.Fatalf("unexpected command %s %q", cmd, args)
				}
				scope, key := args[1], args[2]
				if args[0] == "write" {
					if scope != identity.Menu || len(args) != 5 || args[3] != "-string" {
						t.Fatalf("invalid write %q", args)
					}
					tc.current[key] = args[4]
					writes = append(writes, key+"="+args[4])
					return nil, nil
				}
				if scope == "-globalDomain" {
					return []byte(`("en-US")`), nil
				}
				src := tc.current
				if scope == identity.LegacyMenu {
					if _, ok := tc.current[key]; ok {
						t.Fatal("legacy lookup of existing key")
					}
					src = tc.old
				}
				if v, ok := src[key]; ok {
					return []byte(v), nil
				}
				return nil, errors.New("missing")
			}}
			for range 2 {
				if got := h.Preferences(); got != tc.want {
					t.Fatalf("got %+v want %+v", got, tc.want)
				}
			}
			if !slices.Equal(writes, tc.writes) {
				t.Fatalf("writes %q want %q", writes, tc.writes)
			}
		})
	}
}

func TestPreferenceMigrationRetriesFailedWrite(t *testing.T) {
	attempts := 0
	h := &Host{run: func(_ context.Context, _ string, _ string, args ...string) ([]byte, error) {
		switch {
		case slices.Equal(args, []string{"write", identity.Menu, "menuLanguage", "-string", "en"}):
			attempts++
			return nil, errors.New("read only")
		case slices.Equal(args, []string{"read", identity.LegacyMenu, "menuLanguage"}):
			return []byte("en"), nil
		case args[0] == "read":
			return nil, errors.New("missing")
		default:
			t.Fatalf("unexpected write: %q", args)
			return nil, nil
		}
	}}
	for range 2 {
		if got := h.Preferences().Language; got != "en" {
			t.Fatalf("lost legacy value: %q", got)
		}
	}
	if attempts != 2 {
		t.Fatalf("expected retry, got %d attempts", attempts)
	}
}
