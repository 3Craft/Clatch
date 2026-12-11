package system

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWriteAtomicAndWriteJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	type sample struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	if err := WriteJSONAtomic(path, sample{Name: "alpha", Count: 3}, 0600); err != nil {
		t.Fatalf("WriteJSONAtomic failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	// Windows enforces ACLs rather than exposing Unix permission bits.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("expected trailing newline in JSON output: %q", string(raw))
	}
	var got sample
	if err := json.Unmarshal(raw, &got); err != nil || got.Name != "alpha" || got.Count != 3 {
		t.Fatalf("unexpected decoded JSON: %+v (err=%v)", got, err)
	}

	// Overwrite atomically with WriteAtomic.
	if err := WriteAtomic(path, []byte("updated\n"), 0644); err != nil {
		t.Fatalf("WriteAtomic overwrite failed: %v", err)
	}
	raw, err = os.ReadFile(path)
	if err != nil || string(raw) != "updated\n" {
		t.Fatalf("unexpected overwritten contents: %q (err=%v)", string(raw), err)
	}

	// WriteAtomicExclusive creates parent dirs and refuses overwrite unless force=true.
	nested := filepath.Join(dir, "sub", "file.conf")
	if err := WriteAtomicExclusive(nested, []byte("v1"), 0600, false); err != nil {
		t.Fatalf("WriteAtomicExclusive initial write failed: %v", err)
	}
	if err := WriteAtomicExclusive(nested, []byte("v2"), 0600, false); err == nil {
		t.Fatal("WriteAtomicExclusive should refuse overwriting existing file without force")
	}
	if err := WriteAtomicExclusive(nested, []byte("v2"), 0600, true); err != nil {
		t.Fatalf("WriteAtomicExclusive force overwrite failed: %v", err)
	}
	if got, err := os.ReadFile(nested); err != nil || string(got) != "v2" {
		t.Fatalf("unexpected force-overwritten contents: %q (err=%v)", string(got), err)
	}
}

func TestCommandAndCommandContextTimeout(t *testing.T) {
	out, err := Command("hello-clatch\n", "sh", "-c", "cat")
	if err != nil {
		t.Fatalf("Command with stdin failed: %v", err)
	}
	if strings.TrimSpace(string(out)) != "hello-clatch" {
		t.Fatalf("unexpected output: %q", string(out))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = CommandContext(ctx, "", "sh", "-c", "sleep 2")
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
	}
}
