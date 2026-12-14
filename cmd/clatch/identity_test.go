package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/identity"
)

// The packagers run outside Go. Check their static identifiers on every OS
// so the signed helper, installer and Go socket client cannot drift apart.
func TestDesktopPackagingIdentities(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "apps", "desktop", "packaging", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for path, expected := range map[string][]string{
		"macos/Info.plist": {
			`<key>CFBundleIdentifier</key><string>` + identity.Menu + `</string>`,
			`<key>CFBundleName</key><string>Clatch</string>`,
			`<key>CFBundleDisplayName</key><string>Clatch</string>`,
			`<key>CFBundleExecutable</key><string>Clatch</string>`,
		},
		"macos/package.sh": {
			`sign "$binary" ` + identity.CLI,
			`sign "$helper" ` + identity.Reader,
		},
		"macos/install-reader.sh": {
			"label=" + identity.Reader,
			"legacy=" + identity.LegacyReader,
		},
	} {
		lines := make(map[string]bool)
		for _, line := range strings.Split(string(read(path)), "\n") {
			lines[strings.TrimSpace(line)] = true
		}
		for _, want := range expected {
			if !lines[want] {
				t.Errorf("%s: missing %q", path, want)
			}
		}
	}
	var windows struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(read("windows/mygo.json"), &windows); err != nil {
		t.Fatal(err)
	}
	if windows.Identifier != identity.Desktop {
		t.Errorf("Windows identifier = %q, want %q", windows.Identifier, identity.Desktop)
	}
}
