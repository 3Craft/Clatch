package updater

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"clatch-gateway/internal/desktopupdate"
)

// Replace a disposable, running copy of the test program, never the user's
// desktop. The child holds an image mapping until the parent closes stdin.
func TestReplaceRunningEXE(t *testing.T) {
	if os.Getenv("CLATCH_UPDATE_TEST_CHILD") == "1" {
		fmt.Println("ready")
		io.Copy(io.Discard, os.Stdin)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "Clatch test.exe")
	if err := os.WriteFile(exe, old, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestReplaceRunningEXE$")
	cmd.Env = append(os.Environ(), "CLATCH_UPDATE_TEST_CHILD=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal(line, err)
	}
	if err := replaceEXE(exe, []byte("new"), move); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "new" {
		t.Fatal("missing replacement", err)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, ".clatch-previous-*", filepath.Base(exe)))
	if len(backups) != 1 {
		t.Fatal("backup", backups)
	}
	if b, err := os.ReadFile(backups[0]); err != nil || !bytes.Equal(b, old) {
		t.Fatal("lost old image", err)
	}
}

func TestFailedEXEReplacementRestoresOriginal(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "App.exe")
	if err := os.WriteFile(exe, []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	rename := func(from, to string) error {
		if filepath.Base(from) == "update.tmp" {
			return os.ErrPermission
		}
		return move(from, to)
	}
	if err := replaceEXE(exe, []byte("invalid"), rename); !errors.Is(err, desktopupdate.ErrInstall) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "original" {
		t.Fatal("could not restore old exe", err)
	}
}
