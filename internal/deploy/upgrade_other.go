//go:build !linux

package deploy

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func checkUpgradePrivileges(_ string) error {
	return nil
}

func withUpgradeLock(action func() error) error {
	return action()
}

func defaultUpgradeBackupDir(_ string) string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	return filepath.Join(os.TempDir(), fmt.Sprintf("clatch-upgrade-%s", stamp))
}

func checkTargetFreeSpace(_ string, _ uint64) error {
	return nil
}

func preUpgradeGuardCheck(_ UpgradeOptions) (string, bool, error) {
	return "", false, nil
}

func postUpgradeVerify(targetPath, _ string, _, _ bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, targetPath, "version", "--json").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
