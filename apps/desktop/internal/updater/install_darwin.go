package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/desktopupdate"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/system"
	"golang.org/x/sys/unix"
)

func install(exe string, r desktopupdate.Release, data []byte) error {
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if os.Geteuid() == 0 || !filepath.IsAbs(app) || filepath.Ext(app) != ".app" ||
		exe != filepath.Join(app, "Contents/MacOS/Clatch") || strings.Contains(app, "/AppTranslocation/") {
		return desktopupdate.ErrLocation
	}
	if info, err := os.Lstat(app); err != nil || !info.IsDir() {
		return desktopupdate.ErrLocation
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	team, err := verifyApp(ctx, app, desktopupdate.Version)
	if err != nil {
		return desktopupdate.ErrLocation
	}
	if err := checkArchive(data); err != nil {
		return err
	}
	return replaceApp(ctx, app, team, r, data)
}

func replaceApp(ctx context.Context, app, team string, r desktopupdate.Release, data []byte) error {
	// Keep both bundles on the same filesystem. After the atomic exchange
	// the private directory holds the complete previous app for rollback.
	stage, err := os.MkdirTemp(filepath.Dir(app), ".clatch-previous-"+desktopupdate.Version+"-")
	if err != nil {
		return desktopupdate.ErrLocation
	}
	swapped := false
	defer func() {
		if !swapped {
			os.RemoveAll(stage)
		}
	}()
	archive := filepath.Join(stage, "package.zip")
	if err := system.WriteAtomic(archive, data, 0600); err != nil {
		return desktopupdate.ErrInstall
	}
	// ditto preserves the resource forks and stapled ticket of a notarized app.
	if _, err := macTool(ctx, "/usr/bin/ditto", "-x", "-k", archive, stage); err != nil {
		return desktopupdate.ErrInstall
	}
	os.Remove(archive)
	next := filepath.Join(stage, "Clatch.app")
	nextTeam, err := verifyApp(ctx, next, r.Tag)
	adhoc := strings.HasSuffix(r.Package.Name, "-adhoc.zip")
	if err != nil || (nextTeam == "") != adhoc || team != "" && team != nextTeam {
		return desktopupdate.ErrIntegrity
	}
	if ctx.Err() != nil || unix.RenamexNp(next, app, unix.RENAME_SWAP) != nil {
		return desktopupdate.ErrLocation
	}
	swapped = true
	return nil
}

func checkArchive(data []byte) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) == 0 || len(z.File) > 256 {
		return desktopupdate.ErrIntegrity
	}
	remaining := uint64(256 << 20)
	names := make(map[string]bool)
	for _, f := range z.File {
		name := strings.TrimSuffix(f.Name, "/")
		if !filepath.IsLocal(name) || name != filepath.Clean(name) || strings.ContainsAny(name, "\\\x00") ||
			(name != "Clatch.app" && !strings.HasPrefix(name, "Clatch.app/") && name != "__MACOSX" && !strings.HasPrefix(name, "__MACOSX/")) ||
			(!f.Mode().IsRegular() && !f.Mode().IsDir()) || names[name] || f.UncompressedSize64 > remaining {
			return desktopupdate.ErrIntegrity
		}
		names[name] = true
		remaining -= f.UncompressedSize64
	}
	if !names["Clatch.app/Contents/MacOS/Clatch"] {
		return desktopupdate.ErrIntegrity
	}
	return nil
}

func macTool(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	return cmd.CombinedOutput()
}

// An ad hoc installation can move to a Developer ID release. Once installed,
// a Developer ID build must keep its Apple trust chain and team.
func verifyApp(ctx context.Context, app, version string) (string, error) {
	plist := filepath.Join(app, "Contents/Info.plist")
	value, err := macTool(ctx, "/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", plist)
	if err != nil || "v"+strings.TrimSpace(string(value)) != version {
		return "", desktopupdate.ErrIntegrity
	}
	file, err := os.Open(filepath.Join(app, "Contents/MacOS/Clatch"))
	if err != nil {
		return "", desktopupdate.ErrIntegrity
	}
	defer file.Close()
	if err := desktopupdate.CheckBinary(file, "clatch-gateway/apps/desktop"); err != nil {
		return "", err
	}
	out, err := macTool(ctx, "/usr/bin/codesign", "-dv", "--verbose=4", app)
	if err != nil {
		return "", desktopupdate.ErrIntegrity
	}
	var team string
	adhoc := false
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "TeamIdentifier=") {
			team = strings.TrimPrefix(line, "TeamIdentifier=")
		}
		if line == "Signature=adhoc" {
			adhoc = true
		}
	}
	if adhoc {
		team = ""
	} else if team == "" || team == "not set" {
		return "", desktopupdate.ErrIntegrity
	}
	for target, id := range map[string]string{
		app: identity.Menu,
		filepath.Join(app, "Contents/Helpers/clatch"):        identity.CLI,
		filepath.Join(app, "Contents/Helpers/clatch-reader"): identity.Reader,
	} {
		req := `identifier "` + id + `"`
		if team != "" {
			req += ` and anchor apple generic and certificate leaf[subject.OU] = "` + team + `"`
		}
		if _, err := macTool(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", "-R="+req, target); err != nil {
			return "", desktopupdate.ErrIntegrity
		}
	}
	return team, nil
}
