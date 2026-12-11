//go:build unix

package deploy

import (
	"path/filepath"
	"testing"
)

func TestUpgradePrivilegesAndFreeSpace(t *testing.T) {
	writableDir := t.TempDir()
	if err := checkUpgradePrivileges(filepath.Join(writableDir, "clatch")); err != nil {
		t.Fatalf("expected writable target dir to pass privilege check, got: %v", err)
	}
	if err := checkTargetFreeSpace(writableDir, 1024); err != nil {
		t.Fatalf("expected 1 KiB free space check to pass, got: %v", err)
	}
	if err := checkTargetFreeSpace(writableDir, ^uint64(0)); err == nil {
		t.Fatalf("expected impossibly large free space requirement to fail")
	}
}
