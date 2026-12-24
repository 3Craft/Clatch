package cli

import (
	"fmt"
	"strings"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
)

func runGuardGC(args []string) (inspection, error) {
	var opts formatOptions
	fs := newFlagSet("guard gc")
	opts.bind(fs)
	config := fs.String("config", "", "routed configuration")
	apply := fs.Bool("apply", false, "unpin verified detached WAN objects")
	dry := fs.Bool("dry-run", false, "preview only")
	flags, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true})
	if err := fs.Parse(flags); err != nil {
		return inspection{}, usageError(err.Error())
	}
	if (*dry && *apply) || len(pos) > 1 || (len(pos) == 1 && *config != "") || fs.NArg() != 0 {
		return inspection{}, usageError(commandIndex["guard gc"].Usage)
	}
	jsonMode, err := opts.resolve()
	if err != nil {
		return inspection{}, err
	}
	path := *config
	if len(pos) == 1 {
		path = pos[0]
	}
	if path == "" {
		path = policy.DefaultConfigPath
	}
	report, err := gateway.CollectRoutedPins(path, *apply)
	if err != nil && report.Failed == 0 {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	if report.DryRun {
		b.WriteString("Dry run. ")
	}
	fmt.Fprintln(&b, report.Summary())
	for _, p := range report.Pins {
		fmt.Fprintf(&b, "%s %s (link=%d program=%d) %s\n", p.Action, p.Path, p.LinkID, p.ProgramID, p.Reason)
	}
	return inspection{jsonMode: jsonMode, value: report, text: b.String()}, err
}

func doctorRoutedPins(path string) []deploy.ProfileCheck {
	r, err := gateway.CollectRoutedPins(path, false)
	check := deploy.ProfileCheck{ID: "routed.wan_pins", Status: "pass", Message: r.Summary()}
	if err != nil || r.Warning() != "" {
		check.Status = "warn"
		check.Hint = fmt.Sprintf("clatch guard gc --config %q --dry-run", path)
		if err != nil {
			check.Message = err.Error()
		}
	}
	return []deploy.ProfileCheck{check}
}
