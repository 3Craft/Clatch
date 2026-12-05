//go:build darwin

package macos

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"

	"clatch-gateway/internal/system"
)

const (
	tcpdumpPath  = "/usr/sbin/tcpdump"
	ifconfigPath = "/sbin/ifconfig"
)

var pflogNameRe = regexp.MustCompile(`^pflog[0-9]{1,2}$`)

// EnsurePFLogInterface creates (if missing) and brings up the specified pflogN interface.
func EnsurePFLogInterface(iface string) error {
	if iface == "" {
		iface = "pflog0"
	}
	if !pflogNameRe.MatchString(iface) {
		return fmt.Errorf("invalid pflog interface name %q (expected pflogN)", iface)
	}
	existing, err := net.InterfaceByName(iface)
	if err != nil {
		if _, cErr := system.CommandStdout("", ifconfigPath, iface, "create"); cErr != nil {
			return fmt.Errorf("create %s: %w", iface, cErr)
		}
		existing, _ = net.InterfaceByName(iface)
	}
	if existing == nil || existing.Flags&net.FlagUp == 0 {
		if _, uErr := system.CommandStdout("", ifconfigPath, iface, "up"); uErr != nil {
			return fmt.Errorf("bring up %s: %w", iface, uErr)
		}
	}
	return nil
}

// StreamPFLog streams denied packet records from pflog0 using macOS tcpdump,
// creating and bringing up the pflog interface automatically if needed.
func StreamPFLog(ctx context.Context, iface string, limit int, stdout, stderr io.Writer) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to capture %s (re-run with sudo): %w", iface, os.ErrPermission)
	}
	if iface == "" {
		iface = "pflog0"
	}
	if err := EnsurePFLogInterface(iface); err != nil {
		return err
	}
	if _, err := exec.LookPath(tcpdumpPath); err != nil {
		return fmt.Errorf("tcpdump not found at %s", tcpdumpPath)
	}
	args := []string{"-n", "-l", "-e", "-ttt", "-i", iface}
	if limit > 0 {
		args = append(args, "-c", strconv.Itoa(limit))
	}
	cmd := exec.CommandContext(ctx, tcpdumpPath, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("tcpdump %s: %w", iface, err)
	}
	return nil
}
