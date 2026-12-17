package maccli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/client"
)

// Set by the Mac packager after signing the reader and CLI. A bare go build
// has no pins and must never present an administrator prompt for installation.
var componentDigests string

var _ client.ComponentInstaller = (*Host)(nil)

func componentExpectation(part client.Component) string {
	if part.Version == "" {
		return "absent"
	}
	if part.Update {
		return part.SHA256
	}
	return "keep"
}

func (h *Host) InstallComponents(ctx context.Context, plan client.Components) error {
	if plan.Failed || plan.Target != componentVersion || h.CheckComponents(ctx) != plan {
		return client.ErrComponentChanged
	}
	exe, err := os.Executable()
	if err != nil {
		return client.ErrComponentBundle
	}
	return h.installComponents(ctx, exe, componentDigests, plan)
}

func (h *Host) installComponents(ctx context.Context, exe, digests string, plan client.Components) error {
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	pins := strings.Split(digests, ",")
	if !filepath.IsAbs(app) || filepath.Ext(app) != ".app" || exe != filepath.Join(app, "Contents/MacOS/Clatch") || len(pins) != 3 {
		return client.ErrComponentBundle
	}
	// Pass the checked bytes on stdin. Do not reopen a user-writable script
	// by path, inherit shell startup hooks, or resolve tools through PATH.
	script, err := os.ReadFile(filepath.Join(app, "Contents/Resources/install-reader.sh"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(script)) != pins[0] {
		return client.ErrComponentBundle
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out, err := h.run(ctx, string(script), "/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"/bin/bash", "-s", "--", "--components", app, pins[1], pins[2], componentExpectation(plan.CLI), componentExpectation(plan.Reader))
	if err != nil {
		if strings.Contains(err.Error(), "Component changed:") {
			return client.ErrComponentChanged
		}
		if strings.Contains(err.Error(), "CLI upgrade failed") {
			return client.ErrComponentUpgrade
		}
		for _, reason := range []string{"Unsafe path:", "Unsafe permissions:", "Incompatible CLI:", "Different reader installation:", "Incomplete installation:", "Unexpected symlink:"} {
			if strings.Contains(err.Error(), reason) {
				return fmt.Errorf("%w: %w", client.ErrComponentConflict, err)
			}
		}
		return fmt.Errorf("%w: %w", client.ErrComponentInstall, err)
	}
	if bytes.Equal(bytes.TrimSpace(out), []byte("clatch.cancelled")) {
		return client.ErrCancelled
	}
	return nil
}
