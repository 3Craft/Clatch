package main

import (
	"fmt"
	"strings"
	"time"

	"clatch-gateway/internal/health"
)

func failedHealth(options inspectionOptions, request health.Request, err error) (inspection, error) {
	report := health.Report{
		Time:          time.Now().UTC(),
		ConfigPath:    request.ConfigPath,
		Error:         err.Error(),
		Resolver:      request.Resolver,
		ExpectedExits: request.Exits,
	}
	res := inspection{value: report}
	if !options.json {
		res.text = formatHealthReport(report)
	}
	return res, err
}

func formatHealthReport(r health.Report) string {
	var out strings.Builder
	banner := "PASSED"
	if !r.Passed {
		banner = "FAILED"
	}
	fmt.Fprintf(&out, "Clatch health: %s\n", banner)
	if r.ConfigPath != "" {
		fmt.Fprintf(&out, "Configuration  %s\n", r.ConfigPath)
	}
	if r.Resolver.IsValid() {
		fmt.Fprintf(&out, "Resolver       %s\n", r.Resolver)
	} else {
		fmt.Fprintln(&out, "Resolver       (system / not configured)")
	}
	if len(r.ExpectedExits) > 0 {
		exits := make([]string, len(r.ExpectedExits))
		for i, ip := range r.ExpectedExits {
			exits[i] = ip.String()
		}
		fmt.Fprintf(&out, "Expected exits %s\n", strings.Join(exits, ", "))
	} else {
		fmt.Fprintln(&out, "Expected exits (not configured)")
	}
	if r.ConntrackError != "" {
		fmt.Fprintf(&out, "Conntrack err  %s\n", r.ConntrackError)
	}
	if len(r.DNS) > 0 {
		out.WriteString("\nDNS probes:\n")
		for _, c := range r.DNS {
			kind := c.TypeName
			if kind == "" {
				kind = fmt.Sprintf("TYPE%d", c.Kind)
			}
			detail := fmt.Sprintf("answers=%d", c.Answers)
			if c.ExpectedEmpty {
				detail += " (expect empty)"
			}
			if c.Error != "" {
				detail = c.Error
			}
			fmt.Fprintf(&out, "  [%-7s] %-18s %-4s %-3s %s\n", strings.ToUpper(c.State), c.Domain, kind, c.Transport, detail)
		}
	}
	if len(r.HTTP) > 0 {
		out.WriteString("\nHTTPS probes:\n")
		for _, c := range r.HTTP {
			target := c.Domain
			if target == "" {
				target = "-"
			}
			var parts []string
			if c.Status != 0 {
				parts = append(parts, fmt.Sprintf("http=%d", c.Status))
			}
			if c.Peer.IsValid() {
				parts = append(parts, "peer="+c.Peer.String())
			}
			if c.Exit.IsValid() {
				parts = append(parts, "exit="+c.Exit.String())
			}
			if len(c.Marks) > 0 {
				parts = append(parts, fmt.Sprintf("marks=%v", c.Marks))
			}
			if c.Error != "" {
				parts = append(parts, c.Error)
			}
			fmt.Fprintf(&out, "  [%-7s] %-8s %-18s %s\n", strings.ToUpper(c.State), c.Role, target, strings.Join(parts, " "))
		}
	}
	if r.Error != "" {
		fmt.Fprintf(&out, "\nError          %s\n", r.Error)
	}
	return out.String()
}
