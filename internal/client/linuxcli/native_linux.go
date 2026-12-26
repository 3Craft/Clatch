package linuxcli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

const (
	pkexecPath = "/usr/bin/pkexec"
	helperPath = "/usr/local/libexec/clatch-desktop-helper"
	// The helper reserves these codes for non-sensitive, actionable errors.
	changedExit = 10
	missingExit = 11
	appliedExit = 12
)

func New() *Host {
	h := &Host{authorize: requestAuthorization, config: policy.DefaultConfigPath}
	if dir, err := os.UserConfigDir(); err == nil && filepath.IsAbs(dir) {
		h.prefs = filepath.Join(dir, "clatch", "desktop.json")
	}
	return h
}

// Check from / down, before following any directory. Neither the executable
// nor its parents may be writable by a non-root user (including via ACLs).
func trusted(path string, executable bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return os.ErrPermission
	}
	if parent := filepath.Dir(path); parent != path {
		if err := trusted(parent, false); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&022 != 0 || (!info.Mode().IsRegular() && !info.IsDir()) ||
		(executable && (!info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0)) {
		return os.ErrPermission
	}
	return nil
}

func requestAuthorization(ctx context.Context, args ...string) (receipt, error) {
	var r receipt
	if err := trusted(pkexecPath, true); err != nil {
		return r, err
	}
	if err := trusted(helperPath, true); err != nil {
		return r, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pkexecPath, append([]string{"--disable-internal-agent", helperPath}, args...)...)
	cmd.WaitDelay = 2 * time.Second
	data, err := cmd.Output()
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitCode() {
			case 126:
				return r, client.ErrCancelled
			case 127:
				return r, client.ErrVerifyPermission
			case changedExit:
				return r, client.ErrGeoIPChanged
			case missingExit:
				return r, client.ErrNotFound
			case appliedExit:
				return r, client.ErrAppliedUnverified
			}
		}
		return r, client.ErrReaderQuery
	}
	if json.Unmarshal(data, &r) != nil {
		return receipt{}, client.ErrReaderQuery
	}
	return r, nil
}

// RunHelper is the complete root entry point. Fixed CLI, environment and
// config prevent policy changes outside the installed systemd gateway.
// stdout contains a typed projection, never raw diagnostics or file contents.
func RunHelper(args []string, stdout io.Writer) int {
	if os.Geteuid() != 0 || len(args) == 0 {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 160*time.Second)
	defer cancel()
	if args[0] == "desktop-update" {
		return runDesktopUpdate(ctx, args, os.Stdin)
	}
	r, err := serve(ctx, args)
	switch {
	case errors.Is(err, client.ErrGeoIPChanged):
		return changedExit
	case errors.Is(err, client.ErrNotFound):
		return missingExit
	case errors.Is(err, client.ErrAppliedUnverified):
		return appliedExit
	case err != nil || json.NewEncoder(stdout).Encode(r) != nil:
		return 1
	default:
		return 0
	}
}

func missing(path string) bool {
	return errors.Is(trusted(path, false), os.ErrNotExist)
}

func trustedOptional(path string) error {
	if err := trusted(path, false); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func freshProfile() (deploy.InstallProfile, error) {
	// The CLI owns its final binary and backup. Existing artifacts,
	// including dangling symlinks, are never replaced by the GUI.
	for _, path := range []string{cliPath, backupPath, policy.DefaultConfigPath, policy.LegacyRoutedConfigPath, recordPath} {
		if !missing(path) {
			return deploy.InstallProfile{}, os.ErrExist
		}
	}
	if err := trusted(profilePath, false); err != nil {
		return deploy.InstallProfile{}, err
	}
	profile, err := deploy.ReadInstallProfile(profilePath)
	if err != nil {
		return profile, err
	}
	p := profile.Proxy
	if trusted(p.PolicySource, false) != nil || (p.Binary != "" && trusted(p.Binary, true) != nil) ||
		(p.Config != "" && trusted(p.Config, false) != nil) {
		return profile, os.ErrPermission
	}
	return profile, nil
}

func serve(ctx context.Context, args []string) (receipt, error) {
	if len(args) == 0 {
		return receipt{}, client.ErrInput
	}
	// DNS checks can also run while committing policy or install changes.
	// A bad probe file must not prevent a read-only guard inspection.
	if !slices.Contains([]string{"status", "show", "explain"}, args[0]) {
		if err := trustedOptional(policy.DefaultConfigDir + "/health.json"); err != nil {
			return receipt{}, err
		}
	}
	if slices.Equal(args, []string{"plan"}) || (len(args) == 2 && args[0] == "start-trial" && geoip.ValidSHA256(args[1])) {
		p, err := freshProfile()
		if err != nil {
			return receipt{}, err
		}
		// install plan refuses a pre-existing /usr/local/sbin/clatch.
		run, err := gatewayCLI(ctx, installerPath)
		if err != nil {
			return receipt{}, err
		}
		var digest string
		if len(args) == 2 {
			digest = args[1]
		}
		d, err := health.ReadDefaults(policy.DefaultConfigPath)
		if err != nil {
			return receipt{}, err
		}
		r, err := run.initialize(p, digest, trustedOptional)
		r.MissingExits = len(d.ExpectedExits) == 0
		return r, err
	}
	if slices.Equal(args, []string{"status"}) && missing(policy.DefaultConfigPath) &&
		missing(policy.LegacyRoutedConfigPath) && missing(recordPath) {
		return receipt{Status: &client.Status{State: "unconfigured"}}, nil
	}
	// ReadConfig only accepts a single-arm configuration. Supplying the path
	// explicitly also prevents the CLI from falling back to a routed gateway.
	if err := trusted(policy.DefaultConfigPath, false); err != nil {
		return receipt{}, err
	}
	config, err := policy.ReadConfig(policy.DefaultConfigPath)
	if err != nil {
		return receipt{}, err
	}
	if slices.Contains([]string{"show", "add", "remove", "geoip"}, args[0]) {
		if err := trusted(config.Proxy.PolicySource, false); err != nil {
			return receipt{}, err
		}
	}
	var record struct {
		Backup string `json:"backup"`
		State  string `json:"state"`
	}
	if !missing(recordPath) {
		if trusted(recordPath, false) != nil || policy.ReadJSONFile(recordPath, &record, true) != nil ||
			(record.State != "applied" && record.State != "confirmed" && record.State != "armed") {
			return receipt{}, client.ErrReaderQuery
		}
	}
	pending := record.State == "applied" || record.State == "armed"
	if pending && slices.Contains([]string{"pause", "add", "remove", "geoip"}, args[0]) {
		return receipt{}, client.ErrReaderQuery
	}
	run, err := gatewayCLI(ctx, cliPath)
	if err != nil {
		return receipt{}, err
	}
	if len(args) == 2 && (args[0] == "keep-trial" || args[0] == "rollback-trial") {
		if record.State != "applied" || record.Backup != backupPath || trusted(backupPath+"/install.json", false) != nil {
			return receipt{}, client.ErrReaderQuery
		}
		r, err := run.finishTrial(args[0] == "keep-trial", args[1])
		if err == nil && args[0] == "rollback-trial" && (!missing(recordPath) || !missing(policy.DefaultConfigPath) || !missing(cliPath)) {
			return receipt{}, client.ErrReaderQuery
		}
		return r, err
	}
	r, err := run.request(args)
	// If systemd cannot report the timer, CLI status can omit deployment.
	// Never present an unconfirmed gateway as permanently installed.
	if pending && r.Status != nil && r.Status.State == "healthy" {
		return receipt{}, client.ErrReaderQuery
	}
	return r, err
}

func gatewayCLI(ctx context.Context, binary string) (command, error) {
	if err := trusted(binary, true); err != nil {
		return nil, err
	}
	cli := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		cmd.WaitDelay = 2 * time.Second
		return cmd.Output()
	}
	data, err := cli("version", "--json")
	var version struct {
		Schema int `json:"cli_schema_version"`
	}
	if err != nil || json.Unmarshal(data, &version) != nil || version.Schema != 1 {
		return nil, client.ErrReaderQuery
	}
	return func(opts ...string) ([]byte, error) {
		if opts[0] == "install" {
			return cli(append(opts, "--json")...)
		}
		data, err := cli(append(opts, "--config", policy.DefaultConfigPath, "--json")...)
		// Only health can return useful individual checks with a failed
		// exit code. DecodeHealth rejects an invocation error envelope.
		var exit *exec.ExitError
		if opts[0] == "health" && errors.As(err, &exit) && exit.ExitCode() == 1 {
			return data, nil
		}
		return data, err
	}, nil
}
