package policy

import (
	"path/filepath"
	"testing"
)

func TestOfflineConfigFilePathsOnWindows(t *testing.T) {
	for _, name := range []string{"/etc/clatch/config.json", filepath.Join(t.TempDir(), "policy.json")} {
		if !CanonicalFilePath(name) {
			t.Errorf("rejected absolute file path %q", name)
		}
	}
	for _, name := range []string{"/", "C:\\", "C:relative.json", "/etc/../clatch.json", "/etc/..\\clatch.json", `C:\data\..\policy.json`} {
		if CanonicalFilePath(name) {
			t.Errorf("accepted non-canonical file path %q", name)
		}
	}
}
