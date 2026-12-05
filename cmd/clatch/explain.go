package main

import (
	"fmt"
	"net/netip"
	"strings"

	"clatch-gateway/internal/policy"
)

type explainReport struct {
	Target      string          `json:"target"`
	Mode        string          `json:"mode"`
	Config      string          `json:"config"`
	PolicySHA   string          `json:"network_sha256,omitempty"`
	Verdict     policy.Verdict  `json:"verdict"`
	LiveChecked bool            `json:"live_checked,omitempty"`
	LiveVerdict *policy.Verdict `json:"live_verdict,omitempty"`
	LiveMatches *bool           `json:"live_matches,omitempty"`
	LiveError   string          `json:"live_error,omitempty"`
	NextSteps   []string        `json:"next_steps,omitempty"`
}

func runExplain(args []string) (any, error) {
	var options inspectionOptions
	var openwrtPath string
	var live bool
	flags := options.flags("explain")
	flags.StringVar(&openwrtPath, "openwrt", "", "OpenWrt gateway configuration file")
	flags.BoolVar(&live, "live", false, "also inspect the live kernel TCX LPM trie (Linux only)")

	var target string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) && target == "" {
				target = args[i+1]
				if i+2 < len(args) {
					return nil, usageError("unexpected arguments")
				}
			}
			break
		}
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			if (arg == "--config" || arg == "-config" || arg == "--openwrt" || arg == "-openwrt" ||
				arg == "--format" || arg == "-format") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if target != "" {
			return nil, usageError("supply a single IP address to explain")
		}
		target = arg
	}
	if err := flags.Parse(flagArgs); err != nil {
		return nil, usageError("%v", err)
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	if target == "" {
		return nil, usageError("missing IP address")
	}
	addr, err := netip.ParseAddr(target)
	if err != nil {
		return nil, usageError("invalid IP address %q", target)
	}
	targetCfg, err := resolveGatewayTarget(options.config, options.explicit, openwrtPath)
	if err != nil {
		return nil, err
	}

	var report explainReport
	if targetCfg.Mode == modeMacOS {
		cfg, err := policy.ReadMacOSConfig(targetCfg.Path)
		if err != nil {
			return nil, err
		}
		entries := cfg.PolicyEntries()
		verdict := policy.ExplainFor(addr, entries, policy.ExplainOptions{
			Enforcement: policy.EnforcementMacOSPF,
			BlockLANDNS: cfg.BlockLANDNSEnabled(),
		})
		report = explainReport{
			Target:  addr.String(),
			Mode:    "macos",
			Config:  targetCfg.Path,
			Verdict: verdict,
		}
		if live {
			liveVerdict, liveErr := explainMacOSLivePF(addr, cfg)
			if liveErr != nil {
				if liveErr == errUnsupportedPlatform || strings.Contains(liveErr.Error(), errUnsupportedPlatform.Error()) {
					return nil, liveErr
				}
				report.LiveChecked = true
				report.LiveError = liveErr.Error()
			} else {
				report.LiveChecked = true
				report.LiveVerdict = &liveVerdict
				matches := liveVerdict.Decision == verdict.Decision &&
					liveVerdict.MatchedPrefix == verdict.MatchedPrefix &&
					liveVerdict.FlagMask == verdict.FlagMask
				report.LiveMatches = &matches
			}
		}
		if !verdict.AllowedDirect && addr.Is4() {
			report.NextSteps = []string{
				fmt.Sprintf("sudo clatch whitelist add %s/32 --config %s --apply", addr, targetCfg.Path),
			}
		}
	} else if targetCfg.Mode == modeRouted {
		cfg, err := policy.ReadRoutedConfig(targetCfg.Path)
		if err != nil {
			return nil, err
		}
		entries := cfg.PolicyEntries()
		verdict := policy.Explain(addr, entries)
		report = explainReport{
			Target:  addr.String(),
			Mode:    "routed",
			Config:  targetCfg.Path,
			Verdict: verdict,
		}
		if live {
			liveVerdict, liveErr := explainRoutedLiveKernel(addr, cfg)
			if liveErr != nil {
				if liveErr == errUnsupportedPlatform || strings.Contains(liveErr.Error(), errUnsupportedPlatform.Error()) {
					return nil, liveErr
				}
				report.LiveChecked = true
				report.LiveError = liveErr.Error()
			} else {
				report.LiveChecked = true
				report.LiveVerdict = &liveVerdict
				matches := liveVerdict.Decision == verdict.Decision &&
					liveVerdict.MatchedPrefix == verdict.MatchedPrefix &&
					liveVerdict.FlagMask == verdict.FlagMask
				report.LiveMatches = &matches
			}
		}
		if !verdict.AllowedDirect && addr.Is4() {
			report.NextSteps = []string{
				fmt.Sprintf("clatch whitelist add %s/32 --apply", addr),
			}
		}
	} else {
		cfg, err := policy.ReadConfig(targetCfg.Path)
		if err != nil {
			return nil, err
		}
		approved, err := cfg.ReadApproved()
		if err != nil {
			return nil, err
		}
		entries := cfg.Entries(approved)
		verdict := policy.Explain(addr, entries)
		report = explainReport{
			Target:    addr.String(),
			Mode:      "linux",
			Config:    targetCfg.Path,
			PolicySHA: approved.NetworkSHA256,
			Verdict:   verdict,
		}
		if live {
			liveVerdict, liveErr := explainLiveKernel(addr, cfg.Pins)
			if liveErr != nil {
				if liveErr == errUnsupportedPlatform || strings.Contains(liveErr.Error(), errUnsupportedPlatform.Error()) {
					return nil, liveErr
				}
				report.LiveChecked = true
				report.LiveError = liveErr.Error()
			} else {
				report.LiveChecked = true
				report.LiveVerdict = &liveVerdict
				matches := liveVerdict.Decision == verdict.Decision &&
					liveVerdict.MatchedPrefix == verdict.MatchedPrefix &&
					liveVerdict.FlagMask == verdict.FlagMask
				report.LiveMatches = &matches
			}
		}
		if !verdict.AllowedDirect && addr.Is4() {
			if cfg.IsNative() {
				report.NextSteps = []string{
					fmt.Sprintf("clatch whitelist add %s/32", addr),
				}
			} else if cfg.Proxy != nil {
				report.NextSteps = []string{
					fmt.Sprintf("Add %s/32 to %s and apply with `clatch policy stage`", addr, cfg.Proxy.PolicySource),
				}
			}
		}
	}

	res := inspection{value: report}
	if !options.json {
		res.text = report.text()
	}
	if report.LiveError != "" {
		if report.Mode == "macos" {
			return res, fmt.Errorf("live PF table check failed: %s", report.LiveError)
		}
		return res, fmt.Errorf("live kernel TCX check failed: %s", report.LiveError)
	}
	return res, nil
}

func (r explainReport) text() string {
	var out strings.Builder
	fmt.Fprintf(&out, "Target         %s\n", r.Target)
	fmt.Fprintf(&out, "Decision       %s\n", r.Verdict.Decision)
	fmt.Fprintf(&out, "Direct egress  %t\n", r.Verdict.AllowedDirect)
	if r.Verdict.MatchedPrefix != "" {
		fmt.Fprintf(&out, "Matched CIDR   %s (%s)\n", r.Verdict.MatchedPrefix, strings.Join(r.Verdict.Flags, ", "))
	} else {
		fmt.Fprintf(&out, "Matched CIDR   (none)\n")
	}
	fmt.Fprintf(&out, "Explanation    %s\n", r.Verdict.Explanation)
	fmt.Fprintf(&out, "Configuration  %s (%s)\n", r.Config, r.Mode)
	if r.PolicySHA != "" {
		short := r.PolicySHA
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(&out, "Policy SHA     %s\n", short)
	}
	if r.LiveChecked {
		if r.LiveError != "" {
			fmt.Fprintf(&out, "Live kernel    error: %s\n", r.LiveError)
		} else if r.LiveMatches != nil && *r.LiveMatches {
			fmt.Fprintf(&out, "Live kernel    matches approved policy\n")
		} else if r.LiveVerdict != nil {
			fmt.Fprintf(&out, "Live kernel    DRIFT detected (live decision: %s, prefix: %s)\n", r.LiveVerdict.Decision, r.LiveVerdict.MatchedPrefix)
		}
	}
	for i, step := range r.NextSteps {
		if i == 0 {
			fmt.Fprintf(&out, "To allow       %s\n", step)
		} else {
			fmt.Fprintf(&out, "               %s\n", step)
		}
	}
	return out.String()
}
