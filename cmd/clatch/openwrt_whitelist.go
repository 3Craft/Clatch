package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"clatch-gateway/internal/openwrt"
)

func runOpenWrtWhitelist(args []string) (any, error) {
	req, file, showAll, asJSON, err := parseOpenWrtWhitelistArgs(args)
	if err != nil {
		return nil, err
	}
	if req.Apply && runtime.GOOS != "linux" {
		return nil, unsupportedPlatformError("whitelist --apply")
	}
	if req.Action == "import" {
		req.Inputs, err = readOpenWrtImportEntries(file)
		if err != nil {
			return nil, err
		}
	}
	result, err := openwrt.ManageWhitelist(req)
	if err != nil {
		return nil, err
	}
	res := inspection{value: result}
	if !asJSON {
		res.text = formatOpenWrtWhitelistResult(result, showAll)
	}
	return res, nil
}

func parseOpenWrtWhitelistArgs(args []string) (openwrt.WhitelistRequest, string, bool, bool, error) {
	req := openwrt.WhitelistRequest{}
	explicitConfig := false
	var file string
	var showAll bool
	var formatStr string
	jsonSet := false
	jsonVal := false
	formatSet := false

	var positionals []string
	afterDoubleDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDoubleDash {
			positionals = append(positionals, arg)
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		name, val, hasEq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		nextValue := func() (string, error) {
			if hasEq {
				return val, nil
			}
			i++
			if i >= len(args) {
				return "", usageError("flag -%s requires a value", name)
			}
			return args[i], nil
		}

		switch name {
		case "config":
			v, err := nextValue()
			if err != nil {
				return req, "", false, false, err
			}
			req.ConfigPath = v
			explicitConfig = true
		case "file":
			if file != "" {
				return req, "", false, false, usageError("duplicate --file flag")
			}
			v, err := nextValue()
			if err != nil {
				return req, "", false, false, err
			}
			file = v
		case "apply":
			if hasEq {
				b, err := parseOpenWrtBoolFlag(name, val)
				if err != nil {
					return req, "", false, false, err
				}
				req.Apply = b
			} else {
				req.Apply = true
			}
		case "replace":
			if hasEq {
				b, err := parseOpenWrtBoolFlag(name, val)
				if err != nil {
					return req, "", false, false, err
				}
				req.Replace = b
			} else {
				req.Replace = true
			}
		case "all":
			if hasEq {
				b, err := parseOpenWrtBoolFlag(name, val)
				if err != nil {
					return req, "", false, false, err
				}
				showAll = b
			} else {
				showAll = true
			}
		case "json":
			jsonSet = true
			if hasEq {
				b, err := parseOpenWrtBoolFlag(name, val)
				if err != nil {
					return req, "", false, false, err
				}
				jsonVal = b
			} else {
				jsonVal = true
			}
		case "format":
			formatSet = true
			v, err := nextValue()
			if err != nil {
				return req, "", false, false, err
			}
			formatStr = v
		default:
			return req, "", false, false, usageError("unknown flag %q", arg)
		}
	}

	asJSON := defaultJSONOutput()
	if formatSet {
		switch strings.ToLower(strings.TrimSpace(formatStr)) {
		case "json":
			if jsonSet && !jsonVal {
				return req, "", false, false, usageError("conflicting --json=false and --format=json")
			}
			asJSON = true
		case "text":
			if jsonSet && jsonVal {
				return req, "", false, false, usageError("conflicting --json and --format=text")
			}
			asJSON = false
		default:
			return req, "", false, false, usageError("invalid --format %q (expected text or json)", formatStr)
		}
	} else if jsonSet {
		asJSON = jsonVal
	}

	if len(positionals) == 0 {
		return req, "", false, false, usageError("missing whitelist action (show, add, remove, import)")
	}
	req.Action, req.Inputs = positionals[0], positionals[1:]
	if req.Replace && req.Action != "import" {
		return req, "", false, false, usageError("--replace is only valid with `whitelist import`")
	}
	if file != "" && req.Action != "import" {
		return req, "", false, false, usageError("--file is only valid with `whitelist import`")
	}
	if showAll && req.Action != "show" {
		return req, "", false, false, usageError("--all is only valid with `whitelist show`")
	}

	switch req.Action {
	case "show":
		if len(req.Inputs) != 0 {
			return req, "", false, false, usageError("`whitelist show` does not accept positional arguments")
		}
	case "add", "remove":
		if len(req.Inputs) == 0 {
			return req, "", false, false, usageError("`whitelist %s` requires at least one IP or CIDR", req.Action)
		}
	case "import":
		if file == "" || len(req.Inputs) != 0 {
			return req, "", false, false, usageError("`whitelist import` requires --file PATH|- and no positional arguments")
		}
	default:
		return req, "", false, false, usageError("unknown whitelist action %q", req.Action)
	}
	if !explicitConfig {
		if target, tErr := resolveGatewayTarget("", false, ""); tErr == nil {
			req.ConfigPath = target.Path
		} else {
			req.ConfigPath = openwrt.DefaultConfigPath
		}
	}
	return req, file, showAll, asJSON, nil
}

func parseOpenWrtBoolFlag(name, val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, usageError("invalid boolean value %q for --%s", val, name)
	}
}

func readOpenWrtImportEntries(path string) ([]string, error) {
	var input io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		input = file
	}
	const maxImport = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(input, maxImport+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImport {
		return nil, fmt.Errorf("whitelist import exceeds 1 MiB")
	}
	var values []string
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		if err := json.Unmarshal(data, &values); err != nil {
			return nil, err
		}
		return values, nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if value := strings.TrimSpace(line); value != "" {
			values = append(values, value)
		}
	}
	return values, scanner.Err()
}

func formatOpenWrtWhitelistResult(r openwrt.WhitelistResult, showAll bool) string {
	var out strings.Builder
	switch {
	case r.Action == "show":
		fmt.Fprintln(&out, "Direct whitelist")
	case r.Applied:
		fmt.Fprintf(&out, "Whitelist %s applied\n", r.Action)
	case r.Unchanged:
		fmt.Fprintf(&out, "Whitelist %s unchanged (already up to date)\n", r.Action)
	default:
		fmt.Fprintf(&out, "Whitelist %s preview (dry run)\n", r.Action)
	}
	fmt.Fprintf(&out, "Configuration  %s\n", r.Config)
	fmt.Fprintf(&out, "Policy         %s (%d direct networks, %d /32 hosts)\n",
		r.Policy, r.TotalNetworks, len(r.HostEntries))

	if r.Action == "show" {
		if showAll || r.TotalNetworks <= 64 {
			out.WriteString("\nDirect networks:\n")
			for _, cidr := range r.Networks {
				fmt.Fprintf(&out, "  %s\n", cidr)
			}
		} else {
			out.WriteString("\nHost entries (/32):\n")
			if len(r.HostEntries) == 0 {
				out.WriteString("  (none)\n")
			} else {
				for _, host := range r.HostEntries {
					fmt.Fprintf(&out, "  %s\n", host)
				}
			}
			fmt.Fprintf(&out, "\nHint           Showing %d /32 host entries; pass --all to list all %d direct CIDRs.\n",
				len(r.HostEntries), r.TotalNetworks)
		}
		return out.String()
	}

	if len(r.Added) > 0 {
		fmt.Fprintf(&out, "Add            %s\n", strings.Join(r.Added, ", "))
	}
	if len(r.Removed) > 0 {
		fmt.Fprintf(&out, "Remove         %s\n", strings.Join(r.Removed, ", "))
	}
	if len(r.AlreadyCovered) > 0 {
		fmt.Fprintf(&out, "Covered        %s\n", strings.Join(r.AlreadyCovered, ", "))
	}
	if r.Reload != nil {
		for _, u := range r.Reload.Uplinks {
			if u.Status == "reloaded" {
				fmt.Fprintf(&out, "Uplink         %s (%s) reloaded (link=%d prog=%d)\n", u.Network, u.Device, u.LinkID, u.ProgramID)
			} else {
				fmt.Fprintf(&out, "Uplink         %s (%s) %s\n", u.Network, u.Device, u.Status)
			}
		}
		fmt.Fprintf(&out, "nftables       reloaded=%t\n", r.Reload.NFTApplied)
	}
	if !r.Applied && !r.Unchanged {
		fmt.Fprintln(&out, "Next step      Re-run with --apply to write policy.json and hot-reload active uplinks.")
	}
	return out.String()
}
