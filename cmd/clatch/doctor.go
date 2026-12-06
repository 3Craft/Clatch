package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/policy"
)

func convertProfileChecks(raw []deploy.ProfileCheck) []doctorCheck {
	out := make([]doctorCheck, 0, len(raw))
	for _, c := range raw {
		out = append(out, doctorCheck{ID: c.ID, Status: c.Status, Message: c.Message, Hint: c.Hint})
	}
	return out
}

type doctorCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // pass, warn, fail
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type doctorSummary struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}

type doctorReport struct {
	Passed    bool          `json:"passed"`
	Summary   doctorSummary `json:"summary"`
	Checks    []doctorCheck `json:"checks"`
	NextSteps []string      `json:"next_steps,omitempty"`
}

func (r *doctorReport) add(c doctorCheck) {
	r.Checks = append(r.Checks, c)
	switch c.Status {
	case "pass":
		r.Summary.Pass++
	case "warn":
		r.Summary.Warn++
	case "fail":
		r.Summary.Fail++
	}
}

func runDoctor(args []string) (any, error) {
	var options inspectionOptions
	var profilePath, openwrtPath string
	flags := options.flags("doctor")
	flags.StringVar(&profilePath, "profile", "", "install profile JSON to validate")
	flags.StringVar(&openwrtPath, "openwrt", "", "OpenWrt configuration JSON to validate")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	report := runDoctorChecks(options.config, options.explicit, profilePath, openwrtPath)
	var err error
	if !report.Passed {
		err = fmt.Errorf("doctor found %d failing check(s)", report.Summary.Fail)
	}
	res := inspection{value: report}
	if !options.json {
		res.text = report.text()
	}
	return res, err
}

func runDoctorChecks(configPath string, configExplicit bool, profilePath, openwrtPath string) doctorReport {
	var report doctorReport
	runHostDoctorChecks(&report, profilePath)

	// Gateway / host configuration validation (auto-detects single-arm, routed-WAN, or macOS PF schema)
	validatedPrimary := false
	primaryRouted := false
	primaryMacOS := false
	if _, err := os.Stat(configPath); err == nil {
		validatedPrimary = true
		switch detectConfigFileMode(configPath) {
		case modeMacOS:
			primaryMacOS = true
			if _, checkErr := policy.ReadMacOSConfig(configPath); checkErr != nil {
				report.add(doctorCheck{
					ID:      "config.macos",
					Status:  "fail",
					Message: fmt.Sprintf("macOS host config %s failed validation: %v", configPath, checkErr),
					Hint:    fmt.Sprintf("Run `clatch config check --config %s` for details.", configPath),
				})
			} else {
				report.add(doctorCheck{ID: "config.macos", Status: "pass", Message: fmt.Sprintf("macOS PF host config %s is valid", configPath)})
			}
		case modeRouted:
			primaryRouted = true
			if _, checkErr := policy.ReadRoutedConfig(configPath); checkErr != nil {
				report.add(doctorCheck{
					ID:      "config.gateway",
					Status:  "fail",
					Message: fmt.Sprintf("Gateway config %s failed validation: %v", configPath, checkErr),
					Hint:    fmt.Sprintf("Run `clatch config check --config %s` for details.", configPath),
				})
			} else {
				report.add(doctorCheck{ID: "config.gateway", Status: "pass", Message: fmt.Sprintf("Gateway config %s is valid", configPath)})
			}
		default:
			if _, checkErr := checkConfig(configPath); checkErr != nil {
				report.add(doctorCheck{
					ID:      "config.gateway",
					Status:  "fail",
					Message: fmt.Sprintf("Config %s failed validation: %v", configPath, checkErr),
					Hint:    fmt.Sprintf("Run `clatch config check --config %s` for details.", configPath),
				})
			} else {
				report.add(doctorCheck{ID: "config.gateway", Status: "pass", Message: fmt.Sprintf("Gateway config %s and approved policy are valid", configPath)})
			}
		}
	} else if configExplicit {
		report.add(doctorCheck{
			ID:      "config.gateway",
			Status:  "fail",
			Message: fmt.Sprintf("Explicit config not found at %s", configPath),
			Hint:    "Check the --config path or run `clatch init profile` to create an install profile.",
		})
	}

	// Optional explicit --openwrt or legacy /etc/clatch/openwrt.json validation
	checkLegacy := openwrtPath
	if checkLegacy == "" && !validatedPrimary {
		if _, err := os.Stat(policy.LegacyRoutedConfigPath); err == nil {
			checkLegacy = policy.LegacyRoutedConfigPath
		}
	}
	if checkLegacy != "" && checkLegacy != configPath {
		if _, err := policy.ReadRoutedConfig(checkLegacy); err != nil {
			report.add(doctorCheck{
				ID:      "config.gateway",
				Status:  "fail",
				Message: fmt.Sprintf("Gateway config %s failed validation: %v", checkLegacy, err),
				Hint:    fmt.Sprintf("Run `clatch config check --config %s` for details.", checkLegacy),
			})
		} else {
			report.add(doctorCheck{ID: "config.gateway", Status: "pass", Message: fmt.Sprintf("Gateway config %s is valid", checkLegacy)})
		}
	}

	// Profile validation (platform-specific: full host check on Linux, schema-only offline on macOS)
	if profilePath != "" {
		for _, pc := range checkDoctorProfile(profilePath) {
			report.add(pc)
		}
	}

	report.Passed = report.Summary.Fail == 0

	if profilePath != "" && report.Passed {
		report.NextSteps = append(report.NextSteps,
			fmt.Sprintf("clatch install plan %s", profilePath),
			fmt.Sprintf("clatch install apply %s /root/clatch-install", profilePath),
		)
	} else if primaryMacOS {
		report.NextSteps = append(report.NextSteps,
			fmt.Sprintf("clatch pf render %s", configPath),
			fmt.Sprintf("clatch install plan --config %s", configPath),
			fmt.Sprintf("sudo clatch install apply --config %s --trial 600", configPath),
		)
	} else if primaryRouted || checkLegacy != "" {
		report.NextSteps = append(report.NextSteps,
			"clatch status",
			"clatch health",
			"clatch whitelist show",
		)
	} else if validatedPrimary {
		report.NextSteps = append(report.NextSteps,
			fmt.Sprintf("clatch status --config %s", configPath),
			fmt.Sprintf("clatch health --config %s", configPath),
		)
	} else {
		if runtime.GOOS == "darwin" {
			report.NextSteps = append(report.NextSteps,
				"sudo clatch init macos --output /etc/clatch/config.json",
				"clatch schema --list",
			)
		} else {
			report.NextSteps = append(report.NextSteps,
				"clatch init profile --backend xray-core --output /root/gateway-profile.json",
				"clatch schema --list",
			)
		}
	}
	return report
}

func (r doctorReport) text() string {
	var out strings.Builder
	banner := "PASSED"
	if !r.Passed {
		banner = "FAILED"
	}
	fmt.Fprintf(&out, "Clatch doctor: %s (pass=%d warn=%d fail=%d)\n\n", banner, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail)
	for _, c := range r.Checks {
		tag := strings.ToUpper(c.Status)
		fmt.Fprintf(&out, "[%-4s] %-22s %s\n", tag, c.ID, c.Message)
		if c.Hint != "" {
			fmt.Fprintf(&out, "       hint: %s\n", c.Hint)
		}
	}
	if len(r.NextSteps) > 0 {
		out.WriteString("\nNext steps:\n")
		for _, step := range r.NextSteps {
			fmt.Fprintf(&out, "  %s\n", step)
		}
	}
	return out.String()
}
