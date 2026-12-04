//go:build linux

package main

import (
	"fmt"
	"strings"

	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/openwrt"
)

func runGuard(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	switch args[0] {
	case "ensure":
		if len(args) == 3 {
			return gateway.Ensure(args[1], args[2])
		}
		return nil, errUsage
	case "prepare":
		pos, asJSON, err := splitSimpleFlags("guard prepare", args[1:])
		if err != nil {
			return nil, err
		}
		if len(pos) != 3 {
			return nil, errUsage
		}
		info, err := openwrt.Prepare(pos[0], pos[1], pos[2])
		if err != nil {
			return nil, err
		}
		return formatOpenWrtLink("prepared", pos[1], pos[2], info, asJSON), nil
	case "verify":
		// Support single-uplink form: `clatch guard verify CONFIG LOGICAL DEVICE [--json]`
		if pos, asJSON, err := splitSimpleFlags("guard verify", args[1:]); err == nil && len(pos) == 3 {
			info, vErr := openwrt.Verify(pos[0], pos[1], pos[2])
			if vErr != nil {
				return nil, vErr
			}
			return formatOpenWrtLink("verified", pos[1], pos[2], info, asJSON), nil
		}
		options, err := readOptions("guard verify", args[1:], true)
		if err != nil {
			return nil, err
		}
		target, err := resolveGatewayTarget(options.config, options.explicit, "")
		if err != nil {
			return nil, err
		}
		if target.Mode == modeOpenWrt {
			report, statusErr := openwrt.Status(target.Path)
			if statusErr == nil && report.State != "healthy" {
				statusErr = fmt.Errorf("guard verification failed (%s)", strings.Join(report.Issues, "; "))
			}
			res := inspection{value: report}
			if !options.json {
				res.text = formatOpenWrtStatus(report)
			}
			return res, statusErr
		}
		result, err := gateway.Verify(target.Path)
		return checkReport(options, result, formatGuardVerify(target.Path, result, err), err)
	}
	return nil, errUsage
}

func formatOpenWrtLink(action, logical, device string, info guard.LinkInfo, asJSON bool) inspection {
	res := inspection{value: info}
	if !asJSON {
		res.text = fmt.Sprintf("Uplink %s (%s) %s\nTCX            link=%d prog=%d ifindex=%d\n",
			logical, device, action, info.LinkID, info.ProgramID, info.Ifindex)
	}
	return res
}

func formatGuardVerify(path string, result map[string]any, err error) string {
	var out strings.Builder
	if err == nil {
		fmt.Fprintf(&out, "Guard verification passed\n")
	} else {
		fmt.Fprintf(&out, "Guard verification failed\n")
	}
	fmt.Fprintf(&out, "Configuration  %s\n", path)
	if sha, ok := result["network_sha256"].(string); ok && sha != "" {
		short := sha
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(&out, "Policy SHA     %s\n", short)
	}
	if linkID, ok := result["link_id"]; ok {
		fmt.Fprintf(&out, "TCX            link=%v prog=%v map=%v ifindex=%v\n",
			linkID, result["program_id"], result["map_id"], result["ifindex"])
	}
	if tun, ok := result["trusted_tun_ifindex"].(uint32); ok && tun > 0 {
		fmt.Fprintf(&out, "Trusted TUN    ifindex=%d\n", tun)
	}
	if stats, ok := result["stats"].(map[string]uint64); ok && len(stats) > 0 {
		allow, deny := summarizeCounters(stats)
		fmt.Fprintf(&out, "Counters       allow=%d deny=%d\n", allow, deny)
	}
	if err != nil {
		fmt.Fprintf(&out, "Error          %v\n", err)
	}
	return out.String()
}

func summarizeCounters(stats map[string]uint64) (allow, deny uint64) {
	for k, v := range stats {
		if strings.HasPrefix(k, "allow_") {
			allow += v
		} else if strings.HasPrefix(k, "deny_") {
			deny += v
		}
	}
	return allow, deny
}
