package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual bundle swap in a temporary home. Intercept authorization,
// process detection and app launch so tests cannot change the host installation.
const upgradeFixture = `
stat() {
    if [[ $2 == %u ]]; then echo 0; else command stat "$@"; fi
}
pgrep() {
    local process=clatch
    if [[ $fault == running ]]; then process=Clatch; fi
    if [[ $fault == legacy-running ]]; then process=ClatchMenu; fi
    [[ $process =~ ^${4}$ ]]
}
codesign() { [[ $fault != signature ]]; }
sudo() {
    [[ $# == 6 && $1 == "$cli" && $2 == upgrade && $3 == --from && $4 == "$stage/clatch" &&
       $5 == --config && $6 == "$config" ]] || exit 90
    echo cli >> "$HOME/events"
    [[ $fault != cli ]]
}
mv() {
    if [[ $fault == *publish && $1 == "$stage/Clatch.app" ]]; then return 1; fi
    command mv "$@"
}
open() {
    [[ $1 == "$HOME/Applications/Clatch.app" && -f $1/new ]] || exit 91
    echo open >> "$HOME/events"
}
`

func TestLocalMacUpgrade(t *testing.T) {
	src, err := os.ReadFile("../../apps/desktop/packaging/macos/upgrade-local.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer("/usr/local", "./local", "/etc/clatch/config.json", "./config.json").Replace(string(src))
	const cli = `#!/bin/bash
[[ $1 == version ]] || exit 2
echo '{"cli_schema_version":1}'
`
	for _, tc := range []struct {
		action, fault, events string
		ok                    bool
	}{
		{"plan", "running", "", true},
		{"plan", "legacy-running", "", true},
		{"apply", "running", "", false},
		{"apply", "legacy-running", "", false},
		{"apply", "writable", "", false},
		{"apply", "other-app", "", false},
		{"apply", "signature", "", false},
		{"apply", "cli", "cli", false},
		{"apply", "reader", "cli reader", false},
		{"apply", "publish", "cli reader", false},
		{"apply", "legacy-publish", "cli reader", false},
		{"apply", "legacy-success", "cli reader open", true},
		{"apply", "both", "cli reader open", true},
		{"apply", "first-menu", "cli reader open", true},
		{"apply", "success", "cli reader open", true},
	} {
		t.Run(tc.action+"_"+tc.fault, func(t *testing.T) {
			home := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				path := filepath.Join(home, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("local/bin/clatch", cli)
			if tc.fault == "writable" {
				if err := os.Chmod(home+"/local/bin", 0720); err != nil {
					t.Fatal(err)
				}
			}
			write("config.json", "{}")
			write("events", "")
			write("build dir/clatch", cli)
			write("build dir/Clatch.app/new", "")
			write("build dir/Clatch.app/Contents/Resources/install-reader.sh", `echo reader >> "$HOME/events"
[[ $fault != reader ]]`)
			legacy := strings.HasPrefix(tc.fault, "legacy-")
			if legacy || tc.fault == "both" {
				write("Applications/ClatchMenu.app/Contents/Info.plist", `{"CFBundleIdentifier":"org.3craft.clatch.menu"}`)
			}
			if !legacy && tc.fault != "first-menu" {
				id := "work.ontology.clatch.menu"
				if tc.fault == "other-app" {
					id = "example.unrelated"
				}
				write("Applications/Clatch.app/Contents/Info.plist", `{"CFBundleIdentifier":"`+id+`"}`)
			}
			cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c", upgradeFixture+script, "upgrade", tc.action, home+"/build dir/clatch")
			cmd.Dir = home
			cmd.Env = []string{"HOME=" + home, "fault=" + tc.fault}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("upgrade: %v: %s", err, out)
			}
			events, err := os.ReadFile(home + "/events")
			if err != nil || strings.Join(strings.Fields(string(events)), " ") != tc.events {
				t.Fatalf("events: %q, %v: %s", events, err, out)
			}
			app := home + "/Applications/Clatch.app/"
			_, oldErr := os.Stat(app + "Contents/Info.plist")
			_, newErr := os.Stat(app + "new")
			_, legacyErr := os.Stat(home + "/Applications/ClatchMenu.app/Contents/Info.plist")
			replaced := tc.action == "apply" && tc.ok
			if (newErr == nil) != replaced || (oldErr == nil) != (!legacy && !replaced) ||
				(legacyErr == nil) != (legacy && !replaced || tc.fault == "both") {
				t.Fatalf("unexpected app contents: old=%v new=%v legacy=%v", oldErr, newErr, legacyErr)
			}
		})
	}
}
