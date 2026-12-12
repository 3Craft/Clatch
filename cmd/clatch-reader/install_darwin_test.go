package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/identity"
)

// Execute the installer's authorization payload in an isolated file tree.
// Keep actual Unix sockets and plist linting. No service is loaded and no
// command in the test may request privileges.
const readerFixture = `
stat() {
    if [ "$2" = %u ]; then
        case "$3" in
            *.sock) if [ "$fault" = owner ]; then echo 502; else echo 501; fi ;;
            *) echo 0 ;;
        esac
    else
        command stat "$@"
    fi
}
codesign() {
    if [ "$1" = --verify ]; then
        [ "$(cat "$3")" != tampered ]
    elif [ "$2" = "$dir/$legacy" ]; then
        echo Identifier=clatch-reader-555549441c4f8d457eb53107af64934a952fb40a
    else
        echo "Identifier=$label"
    fi
}
launchctl() (
    if [ "$1" = print ]; then
        [ -f "$run/${2#system/}.loaded" ] || exit 113
        exit 0
    fi
    [ "$2" = system ] && [ -f "$3" ] || exit 1
    name=${3##*/}
    name=${name%.plist}
    echo "$1 $name" >> "$run/events"
    case "$1" in
        bootstrap)
            ln "$run/$name.inactive" "$run/$name.sock" || exit 1
            : > "$run/$name.loaded"
            if [ "$name" = "$label" ] && [ "$fault" = start ]; then exit 1; fi ;;
        bootout)
            # macOS may retain the socket after a successful bootout.
            rm "$run/$name.loaded"
            if [ "$name" = "$label" ] && [ "$fault" = stop ]; then exit 1; fi
            if [ "$name" = "$legacy" ] && [ "$fault" = retire ]; then exit 1; fi ;;
        *) exit 1 ;;
    esac
)
sudo() {
    if [ "$*" = "-n -u #501 -- $bin --check-stale $existing" ]; then
        echo stale >> "$run/events"
        case "$fault" in
            busy) return 1 ;;
            swapped) mv -f "$run/$label.inactive" "$run/$legacy.sock" ;;
        esac
        return 0
    fi
    [ "$*" = "-n -u #501 -- $bin --check" ] || exit 1
    echo check >> "$run/events"
    [ "$fault" != check ]
}
`

func TestReaderInstaller(t *testing.T) {
	src, err := os.ReadFile("../../apps/desktop/packaging/macos/install-reader.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, root, found := strings.Cut(string(src), "program <<'ROOT' || :\n")
	root, _, end := strings.Cut(root, "\nROOT\n")
	if !found || !end {
		t.Fatal("missing reader authorization payload")
	}
	root = readerFixture + strings.NewReplacer("/Library", "$base/Library", "/private/var/run", "$base/run",
		"install -o root -g wheel", "install").Replace(root)
	setup, _, found := strings.Cut(root, "\nstage=")
	if !found {
		t.Fatal("missing template renderer")
	}
	setup += `
if [ -n "$existing" ]; then
    render "$existing" > "$jobs/$existing.plist"
    if [ "$fault" = plist ]; then echo "<!-- external -->" >> "$jobs/$existing.plist"; fi
    echo "$previous" > "$dir/$existing"
    chmod 0755 "$dir/$existing"
    launchctl bootstrap system "$jobs/$existing.plist"
    case "$fault" in stale|busy|swapped) rm "$run/$existing.loaded" ;; esac
fi
: > "$run/events"
`
	const old, current = identity.LegacyReader, identity.Reader
	const start, stop = "bootstrap " + current + "\n", "bootout " + current + "\n"
	const retire = "bootout " + old + "\n"
	for _, tc := range []struct {
		name, existing, fault, events, want string
	}{
		{"fresh", "", "", start + "check\n", current},
		{"migrate", old, "", start + "check\n" + retire, current},
		{"previously unloaded", current, "stale", "stale\n" + start + "check\n", current},
		{"legacy unloaded", old, "stale", start + "check\nstale\n", current},
		{"external listener", old, "busy", start + "check\nstale\n" + stop, old},
		{"socket replaced", old, "swapped", start + "check\nstale\n" + stop, old},
		{"probe failed", old, "check", start + "check\n" + stop, old},
		{"partial bootstrap", old, "start", start + stop, old},
		{"partial bootout", current, "stop", stop + start, current},
		{"retire failed", old, "retire", start + "check\n" + retire + "bootstrap " + old + "\n" + stop, old},
		{"replace failed", current, "check", stop + start + "check\n" + stop + start, current},
		{"other account", old, "uid", "", old},
		{"other socket owner", old, "owner", "", old},
		{"modified plist", old, "plist", "", old},
		{"modified helper", current, "tampered", "", current},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := os.MkdirTemp("/tmp", "reader-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(base) })
			dir, jobs, run := base+"/Library/PrivilegedHelperTools", base+"/Library/LaunchDaemons", base+"/run"
			for _, path := range []string{dir, jobs, run} {
				if err := os.MkdirAll(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{old, current} {
				path := filepath.Join(run, name+".inactive")
				s, err := net.Listen("unix", path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
			}
			const next = "new version"
			helper := base + "/new helper"
			if err := os.WriteFile(helper, []byte(next), 0600); err != nil {
				t.Fatal(err)
			}
			previous, account := "previous", "501"
			if tc.fault == "uid" {
				account = "502"
			}
			if tc.fault == "tampered" {
				previous = "tampered"
			}
			execute := func(script, uid string, wantSuccess bool, action ...string) {
				t.Helper()
				cmd := exec.Command("/bin/sh", "-c", script, "reader", helper, fmt.Sprintf("%x", sha256.Sum256([]byte(next))), uid)
				cmd.Args = append(cmd.Args, action...)
				cmd.Env = []string{"base=" + base, "existing=" + tc.existing, "previous=" + previous, "fault=" + tc.fault}
				if out, err := cmd.CombinedOutput(); (err == nil) != wantSuccess {
					t.Fatalf("installer: %s (%v)", out, err)
				}
			}
			execute(setup, account, true)
			success := tc.fault == "" || tc.fault == "stale"
			execute(root, "501", success)
			if events, err := os.ReadFile(run + "/events"); err != nil || string(events) != tc.events {
				t.Fatalf("events %q, want %q (%v)", events, tc.events, err)
			}
			for _, name := range []string{old, current} {
				wantLoaded := name == tc.want && tc.fault != "busy" && tc.fault != "swapped"
				if _, err := os.Lstat(run + "/" + name + ".loaded"); (err == nil) != wantLoaded {
					t.Errorf("loaded state of %s, want %v (%v)", name, wantLoaded, err)
				}
				for _, path := range []string{dir + "/" + name, jobs + "/" + name + ".plist", run + "/" + name + ".sock"} {
					if _, err := os.Lstat(path); (name == tc.want && err != nil) || (name != tc.want && !os.IsNotExist(err)) {
						t.Errorf("unexpected state of %s, want only %s installed (%v)", path, tc.want, err)
					}
				}
			}
			want := next
			if !success {
				want = previous + "\n"
			}
			if got, err := os.ReadFile(dir + "/" + tc.want); err != nil || string(got) != want {
				t.Fatalf("helper %q, want %q (%v)", got, want, err)
			}
			if success {
				execute(root, "502", false, "uninstall")
				execute(root, "501", true, "uninstall")
				execute(root, "501", true, "uninstall")
				for _, path := range []string{dir + "/" + current, jobs + "/" + current + ".plist", run + "/" + current + ".sock", run + "/" + current + ".loaded"} {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Errorf("unexpected file after removal: %s", path)
					}
				}
			}
			if _, err := os.Lstat(dir + "/." + current + ".install"); !os.IsNotExist(err) {
				t.Fatal("installer left a stale lock")
			}
		})
	}
}
