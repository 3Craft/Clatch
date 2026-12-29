package cli

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"strings"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

type explainReport = engine.ExplainReport

type explainOptions struct {
	ip             netip.Addr
	flow           policy.Flow
	config         string
	jsonMode, live bool
}

func readExplainOptions(args []string, name string) (explainOptions, error) {
	windows := name == "windows explain"
	var fmtOpts formatOptions
	var cfgFlag, owrtFlag string
	var live bool
	fs := newFlagSet(name)
	var proto, port, sourcePort, device string
	fs.StringVar(&proto, "proto", "", "TCP or UDP")
	fs.StringVar(&port, "port", "", "destination port")
	fs.StringVar(&sourcePort, "source-port", "", "source port")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	if !windows {
		fs.StringVar(&device, "interface", "", "egress interface")
		fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for --config")
		fs.BoolVar(&live, "live", false, "cross-check live policy")
	}
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--openwrt": true, "--proto": true, "--port": true, "--source-port": true, "--interface": true})
	if err := fs.Parse(fArgs); err != nil {
		return explainOptions{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return explainOptions{}, err
	}
	if cfgFlag != "" && owrtFlag != "" {
		return explainOptions{}, usageError("pass either --config or --openwrt, not both")
	}
	empty := false
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = true
		}
	})
	if empty || len(pos) != 1 || windows && cfgFlag == "" {
		return explainOptions{}, usageError(commandIndex[name].Usage)
	}
	ip, parseErr := netip.ParseAddr(strings.TrimSpace(pos[0]))
	if parseErr != nil || ip.Zone() != "" || ip.Is4In6() && windows {
		return explainOptions{}, usageError("expected an IP address without a zone")
	}
	cfgPath := cfgFlag
	if cfgPath == "" {
		cfgPath = owrtFlag
	}
	flow, err := policy.ParseFlow(proto, port, sourcePort, device)
	if err != nil {
		return explainOptions{}, usageError(err.Error())
	}

	return explainOptions{ip: ip, flow: flow, config: cfgPath, jsonMode: jsonMode, live: live}, nil
}

func (c Command) runExplain(args []string) (inspection, error) {
	opts, err := readExplainOptions(args, "explain")
	if err != nil {
		return inspection{}, err
	}
	rep, err := c.Engine.ExplainFlow(context.Background(), opts.config, opts.config != "", opts.ip.String(), opts.flow, opts.live)
	if err != nil {
		return inspection{jsonMode: opts.jsonMode}, err
	}
	return explainInspection(rep, opts.jsonMode), nil
}

func runWindowsExplain(args []string) (inspection, error) {
	opts, err := readExplainOptions(args, "windows explain")
	if err != nil {
		return inspection{}, err
	}
	cfg, err := winguard.ReadConfig(opts.config)
	if err != nil {
		return inspection{jsonMode: opts.jsonMode}, err
	}
	plan, err := winguard.Plan(cfg)
	if err != nil {
		return inspection{jsonMode: opts.jsonMode}, err
	}
	v, err := policy.ExplainWindows(opts.ip, plan.DirectCIDRs)
	if err != nil {
		return inspection{jsonMode: opts.jsonMode}, err
	}
	sources := policy.DirectSources{Static: cfg.DirectCIDRs, GeoIP: cfg.GeoIPCN, WindowsLoopback: true}
	rep := explainReport{Config: opts.config, Flow: opts.flow, Mode: "windows", GuardMode: "wfp", Evidence: "windows_plan", Verdict: v, Origins: sources.Origins(opts.ip)}
	return explainInspection(rep, opts.jsonMode), nil
}

func explainInspection(rep explainReport, jsonMode bool) inspection {
	flow := rep.Flow
	var b strings.Builder
	fmt.Fprintf(&b, "Address:     %s\nDecision:    %s\nMode:        %s (%s)\n", rep.Verdict.Address, rep.Verdict.Decision, rep.Mode, rep.GuardMode)
	if flow.Protocol != "" {
		fmt.Fprintf(&b, "Transport:   %s/%d", flow.Protocol, flow.Port)
		if flow.SourcePort != 0 {
			fmt.Fprintf(&b, " from port %d", flow.SourcePort)
		}
		b.WriteByte('\n')
	}
	if flow.Interface != "" {
		fmt.Fprintf(&b, "Interface:   %s\n", flow.Interface)
	}
	fmt.Fprintf(&b, "Evidence:    %s (outbound policy, no connectivity probe)\n", rep.Evidence)
	if rep.Mode == "windows" {
		b.WriteString("Scope:       Protected adapters only, no live WFP check. Ports do not affect the plan.\n")
	}
	if rep.Verdict.MatchedPrefix != "" {
		fmt.Fprintf(&b, "Match:       %s", rep.Verdict.MatchedPrefix)
		if len(rep.Verdict.Flags) > 0 {
			fmt.Fprintf(&b, " [%s]", strings.Join(rep.Verdict.Flags, ", "))
		}
		b.WriteByte('\n')
	}
	var origins []string
	if rep.Origins.Static {
		origins = append(origins, "static")
	}
	if rep.Origins.GeoIP {
		origins = append(origins, "GeoIP")
	}
	if rep.Origins.Node {
		origins = append(origins, "synced node")
	}
	if rep.Origins.Loopback {
		origins = append(origins, "loopback")
	}
	if len(origins) > 0 {
		fmt.Fprintf(&b, "Config grants: %s\n", strings.Join(origins, ", "))
	}
	fmt.Fprintf(&b, "Explanation: %s\n", rep.Verdict.Explanation)
	if rep.Live && rep.LiveMatch != nil {
		fmt.Fprintf(&b, "Live check:  %s, matches_config=%t\n", rep.LiveCheck.Decision, *rep.LiveMatch)
		if !*rep.LiveMatch {
			fmt.Fprintf(&b, "Live reason: %s\n", rep.LiveCheck.Explanation)
		}
	}
	writeNextSteps(&b, rep.NextSteps)

	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}
}
