//go:build !linux && !darwin

package deploy

func withUpgradeLock(action func() error) error {
	return action()
}

func defaultUpgradeBackupDir(_ string) string {
	return defaultTempUpgradeBackupDir()
}

func detectInstalledSystemBinary() (string, bool) {
	return "", false
}

func preUpgradeGuardCheck(_ UpgradeOptions) (string, bool, error) {
	return "", false, nil
}
