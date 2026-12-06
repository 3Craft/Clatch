//go:build !unix

package deploy

func checkUpgradePrivileges(_ string) error {
	return nil
}

func checkTargetFreeSpace(_ string, _ uint64) error {
	return nil
}
