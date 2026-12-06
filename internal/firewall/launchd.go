package firewall

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
)

// RenderMacOSLaunchDaemon renders a macOS LaunchDaemon plist that keeps `clatch watch`
// running at boot so PF anchor enforcement and dynamic Mihomo utun tracking self-heal.
func RenderMacOSLaunchDaemon(label, binaryPath, configPath string, interval time.Duration, syncMihomo bool, dnsServer string) string {
	if label == "" {
		label = policy.DefaultMacOSAnchor
	}
	if binaryPath == "" {
		binaryPath = "/usr/local/bin/clatch"
	}
	if configPath == "" {
		configPath = policy.DefaultConfigPath
	}
	if interval <= 0 {
		interval = 3 * time.Second
	}

	args := []string{
		binaryPath,
		"watch",
		"--config", configPath,
		"--interval", interval.String(),
	}
	if syncMihomo {
		args = append(args, "--sync-mihomo")
		if dnsServer != "" {
			args = append(args, "--dns", dnsServer)
		}
	}

	var out strings.Builder
	out.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	out.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	out.WriteString(`<plist version="1.0">` + "\n")
	out.WriteString("<dict>\n")
	fmt.Fprintf(&out, "  <key>Label</key>\n  <string>%s</string>\n", xmlEscape(label))
	out.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, arg := range args {
		fmt.Fprintf(&out, "    <string>%s</string>\n", xmlEscape(arg))
	}
	out.WriteString("  </array>\n")
	out.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	out.WriteString("  <key>KeepAlive</key>\n  <true/>\n")
	out.WriteString("  <key>StandardOutPath</key>\n  <string>/var/log/clatch-guard.log</string>\n")
	out.WriteString("  <key>StandardErrorPath</key>\n  <string>/var/log/clatch-guard.err.log</string>\n")
	out.WriteString("</dict>\n")
	out.WriteString("</plist>\n")
	return out.String()
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
