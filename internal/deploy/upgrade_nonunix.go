//go:build !unix

package deploy

import "clatch-gateway/internal/system"

func checkUpgradePrivileges(_ string) error {
	return nil
}

func checkTargetFreeSpace(_ string, _ uint64) error {
	return nil
}

func postUpgradeVerify(targetPath, _ string, _, _ bool) error {
	_, err := system.Command("", targetPath, "version", "--json")
	return err
}
