package main

import (
	"fmt"
	"io"
	"net"
	"sort"
	"strings"

	"clatch-gateway/internal/policy"
)

const (
	compDirectiveDefault    = 0
	compDirectiveNoSpace    = 2
	compDirectiveNoFileComp = 4
)

type completionItem struct {
	Value       string
	Description string
}

func runCompletion(args []string) (any, error) {
	var options inspectionOptions
	flags := options.flags("completion")
	flagArgs, positional := splitMixedFlags(args, map[string]bool{"format": true})
	if err := flags.Parse(flagArgs); err != nil {
		return nil, usageError("%v", err)
	}
	if err := options.resolveFormat(flags); err != nil {
		return nil, err
	}
	if len(positional) != 1 {
		return nil, usageError("`completion` requires a shell name: bash, zsh, or fish")
	}
	shellName := strings.ToLower(strings.TrimSpace(positional[0]))
	var script string
	switch shellName {
	case "bash":
		script = bashCompletionScript
	case "zsh":
		script = zshCompletionScript
	case "fish":
		script = fishCompletionScript
	default:
		return nil, usageError("unsupported shell %q (expected bash, zsh, or fish)", positional[0])
	}
	res := inspection{
		value: map[string]string{"shell": shellName, "script": script},
	}
	if !options.json {
		res.text = script
	}
	return res, nil
}

func runDynamicComplete(args []string, stdout io.Writer) int {
	items, directive := computeCompletions(args)
	for _, item := range items {
		if item.Description != "" {
			fmt.Fprintf(stdout, "%s\t%s\n", item.Value, sanitizeCompDesc(item.Description))
		} else {
			fmt.Fprintln(stdout, item.Value)
		}
	}
	fmt.Fprintf(stdout, ":%d\n", directive)
	return 0
}

func sanitizeCompDesc(desc string) string {
	desc = strings.ReplaceAll(desc, "\t", " ")
	desc = strings.ReplaceAll(desc, "\n", " ")
	return strings.TrimSpace(desc)
}

func computeCompletions(args []string) ([]completionItem, int) {
	if len(args) == 0 {
		args = []string{""}
	}
	toComplete := args[len(args)-1]
	prev := args[:len(args)-1]

	// Locate the active command, subcommand, used flags, and any flag awaiting a value.
	var cmdName, subName string
	var positionals []string
	usedFlags := map[string]bool{}
	explicitConfig := ""
	var pendingFlag *flagSpec

	for i := 0; i < len(prev); i++ {
		tok := prev[i]
		if tok == "--" {
			pendingFlag = nil
			continue
		}

		// Handle bash splitting "--flag=val" into ["--flag", "=", "val"].
		if tok == "=" && i > 0 && strings.HasPrefix(prev[i-1], "-") {
			continue
		}

		if pendingFlag != nil {
			if pendingFlag.Name == "--config" {
				explicitConfig = tok
			}
			pendingFlag = nil
			continue
		}

		if strings.HasPrefix(tok, "-") && tok != "-" {
			name, val, hasEq := strings.Cut(tok, "=")
			spec := lookupFlagSpec(cmdName, subName, name)
			usedFlags[name] = true
			if name == "--config" && hasEq {
				explicitConfig = val
			}
			if !hasEq && spec != nil && spec.Type != "bool" {
				pendingFlag = spec
			}
			continue
		}

		if cmdName == "" {
			cmdName = tok
			continue
		}
		if subName == "" && commandHasSubcommand(cmdName, tok) {
			subName = tok
			continue
		}
		positionals = append(positionals, tok)
	}

	// Case 1: Bash split "--flag" "=" "<val>" where toComplete is "<val>" or "=".
	if toComplete == "=" && len(prev) > 0 && strings.HasPrefix(prev[len(prev)-1], "-") {
		if spec := lookupFlagSpec(cmdName, subName, prev[len(prev)-1]); spec != nil && spec.Type != "bool" {
			return completeFlagValue(*spec, "", "=")
		}
	}
	if len(prev) >= 2 && prev[len(prev)-1] == "=" && strings.HasPrefix(prev[len(prev)-2], "-") {
		if spec := lookupFlagSpec(cmdName, subName, prev[len(prev)-2]); spec != nil && spec.Type != "bool" {
			return completeFlagValue(*spec, toComplete, "")
		}
	}

	// Case 2: Previous token was a value-taking flag ("--format <Tab>").
	if pendingFlag != nil {
		return completeFlagValue(*pendingFlag, toComplete, "")
	}

	// Case 3: Current token is "--flag=prefix" (zsh/fish).
	if strings.HasPrefix(toComplete, "-") && strings.Contains(toComplete, "=") {
		flagName, valPrefix, _ := strings.Cut(toComplete, "=")
		if spec := lookupFlagSpec(cmdName, subName, flagName); spec != nil && spec.Type != "bool" {
			return completeFlagValue(*spec, valPrefix, flagName+"=")
		}
	}

	// Case 4: Flag name completion ("clatch status --<Tab>").
	if strings.HasPrefix(toComplete, "-") {
		return completeFlagNames(cmdName, subName, usedFlags, toComplete), compDirectiveNoFileComp
	}

	// Case 5: Top-level command completion.
	if cmdName == "" {
		return completeTopCommands(toComplete), compDirectiveNoFileComp
	}

	// Case 6: Subcommand / argument completion for a known command.
	return completeCommandArgs(cmdName, subName, positionals, explicitConfig, toComplete)
}

func completeTopCommands(prefix string) []completionItem {
	seen := map[string]bool{}
	items := make([]completionItem, 0, len(commandCatalog)+1)
	for _, spec := range commandCatalog {
		if strings.Contains(spec.Name, " ") || seen[spec.Name] {
			continue
		}
		seen[spec.Name] = true
		if strings.HasPrefix(spec.Name, prefix) {
			items = append(items, completionItem{Value: spec.Name, Description: spec.Summary})
		}
	}
	if !seen["help"] && strings.HasPrefix("help", prefix) {
		items = append(items, completionItem{Value: "help", Description: "Show help for clatch or a specific command"})
	}
	return items
}

func completeFlagNames(cmdName, subName string, used map[string]bool, prefix string) []completionItem {
	var candidates []flagSpec
	if cmdName == "" {
		candidates = []flagSpec{
			{Name: "--help", Type: "bool", Description: "Show usage help"},
			{Name: "--version", Type: "bool", Description: "Show Clatch build version"},
			{Name: "-v", Type: "bool", Description: "Show Clatch build version"},
			{Name: "-V", Type: "bool", Description: "Show Clatch build version"},
			{Name: "--json", Type: "bool", Description: "Write structured JSON output"},
			{Name: "--format", Type: "string", Values: []string{"text", "json"}, Description: "Output format: text or json"},
		}
	} else {
		spec, ok := activeCommandSpec(cmdName, subName)
		if ok {
			candidates = append(candidates, spec.Flags...)
		}
		candidates = append(candidates, flagSpec{Name: "--help", Type: "bool", Description: "Show command help"})
	}

	seen := map[string]bool{}
	items := make([]completionItem, 0, len(candidates))
	for _, f := range candidates {
		if seen[f.Name] || (used[f.Name] && !f.Repeatable) {
			continue
		}
		seen[f.Name] = true
		if strings.HasPrefix(f.Name, prefix) {
			items = append(items, completionItem{Value: f.Name, Description: f.Description})
		}
	}
	return items
}

func completeFlagValue(spec flagSpec, valPrefix, outputPrefix string) ([]completionItem, int) {
	if len(spec.Values) > 0 {
		items := make([]completionItem, 0, len(spec.Values))
		for _, v := range spec.Values {
			if strings.HasPrefix(v, valPrefix) {
				items = append(items, completionItem{Value: outputPrefix + v})
			}
		}
		return items, compDirectiveNoFileComp
	}
	switch spec.Name {
	case "--interface", "--lan-device":
		return completeLocalInterfaces(valPrefix, outputPrefix, false), compDirectiveNoFileComp
	case "--uplink":
		return completeLocalInterfaces(valPrefix, outputPrefix+"wan:", true), compDirectiveNoFileComp
	}
	if spec.Type == "path" {
		if outputPrefix != "" {
			return nil, compDirectiveNoSpace
		}
		return nil, compDirectiveDefault
	}
	return nil, compDirectiveNoFileComp
}

func completeLocalInterfaces(valPrefix, outputPrefix string, skipBridges bool) []completionItem {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name == "lo" || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if skipBridges && strings.HasPrefix(iface.Name, "br-") {
			continue
		}
		names = append(names, iface.Name)
	}
	sort.Strings(names)
	items := make([]completionItem, 0, len(names))
	for _, name := range names {
		candidate := outputPrefix + name
		fullVal := name
		if strings.HasPrefix(outputPrefix, "wan:") || strings.Contains(outputPrefix, "=wan:") {
			fullVal = "wan:" + name
		}
		if strings.HasPrefix(fullVal, valPrefix) || strings.HasPrefix(name, valPrefix) {
			items = append(items, completionItem{Value: candidate})
		}
	}
	return items
}

func completeCommandArgs(cmdName, subName string, positionals []string, explicitConfig, prefix string) ([]completionItem, int) {
	if subName == "" {
		switch cmdName {
		case "help":
			return completeTopCommands(prefix), compDirectiveNoFileComp
		case "schema":
			return completeSchemaNames(prefix), compDirectiveNoFileComp
		case "whitelist":
			return completeWhitelistActions(explicitConfig, prefix), compDirectiveNoFileComp
		case "reload":
			return nil, compDirectiveDefault
		case "explain":
			return nil, compDirectiveNoFileComp
		}
		if spec, ok := commandIndex[cmdName]; ok && len(spec.Subcommands) > 0 {
			items := make([]completionItem, 0, len(spec.Subcommands))
			for _, sub := range spec.Subcommands {
				if strings.HasPrefix(sub.Name, prefix) {
					items = append(items, completionItem{Value: sub.Name, Description: sub.Summary})
				}
			}
			return items, compDirectiveNoFileComp
		}
		return nil, compDirectiveNoFileComp
	}

	// Subcommand is already chosen: complete dynamic arguments or file paths.
	switch cmdName {
	case "whitelist":
		if subName == "remove" {
			return completeRoutedWhitelistEntries(explicitConfig, positionals, prefix), compDirectiveNoFileComp
		}
		if subName == "restore" || subName == "recover" {
			return nil, compDirectiveDefault
		}
		return nil, compDirectiveNoFileComp
	case "config", "nft", "pf", "install", "policy", "guard", "tproxy", "managed-tun", "native":
		return nil, compDirectiveDefault
	default:
		return nil, compDirectiveNoFileComp
	}
}

func completeSchemaNames(prefix string) []completionItem {
	names := make([]string, 0, len(schemaCatalog)+1)
	for name := range schemaCatalog {
		names = append(names, name)
	}
	names = append(names, "routed")
	sort.Strings(names)
	items := make([]completionItem, 0, len(names))
	for _, name := range names {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		desc := "Alias for routed-WAN gateway config schema"
		if entry, ok := schemaCatalog[name]; ok {
			desc = entry.Description
		}
		items = append(items, completionItem{Value: name, Description: desc})
	}
	return items
}

func completeWhitelistActions(explicitConfig, prefix string) []completionItem {
	spec, ok := commandIndex["whitelist"]
	if !ok {
		return nil
	}
	directOnly := false
	if target, err := resolveGatewayTarget(explicitConfig, explicitConfig != "", ""); err == nil {
		if (target.Mode == modeRouted || target.Mode == modeMacOS) && pathExists(target.Path) {
			directOnly = true
		}
	}
	items := make([]completionItem, 0, len(spec.Subcommands))
	for _, sub := range spec.Subcommands {
		if directOnly && (sub.Name == "refresh" || sub.Name == "restore" || sub.Name == "recover") {
			continue
		}
		if strings.HasPrefix(sub.Name, prefix) {
			items = append(items, completionItem{Value: sub.Name, Description: sub.Summary})
		}
	}
	return items
}

func completeRoutedWhitelistEntries(explicitConfig string, alreadyTyped []string, prefix string) []completionItem {
	target, err := resolveGatewayTarget(explicitConfig, explicitConfig != "", "")
	if err != nil {
		return nil
	}
	var directPrefixes []string
	switch target.Mode {
	case modeRouted:
		cfg, err := policy.ReadRoutedConfig(target.Path)
		if err != nil {
			return nil
		}
		for _, p := range cfg.DirectPrefixes() {
			if p.Addr().Is4() && p.Bits() == 32 {
				directPrefixes = append(directPrefixes, p.String())
			}
		}
	case modeMacOS:
		cfg, err := policy.ReadMacOSConfig(target.Path)
		if err != nil {
			return nil
		}
		for _, p := range cfg.DirectPrefixes() {
			if p.Addr().Is4() && p.Bits() == 32 {
				directPrefixes = append(directPrefixes, p.String())
			}
		}
	default:
		return nil
	}
	used := make(map[string]bool, len(alreadyTyped))
	for _, tok := range alreadyTyped {
		used[tok] = true
		if !strings.Contains(tok, "/") {
			used[tok+"/32"] = true
		}
	}
	items := make([]completionItem, 0, len(directPrefixes))
	for _, s := range directPrefixes {
		addr, _, _ := strings.Cut(s, "/")
		if used[s] || used[addr] {
			continue
		}
		if strings.HasPrefix(s, prefix) || strings.HasPrefix(addr, prefix) {
			items = append(items, completionItem{Value: s, Description: "Current /32 direct whitelist entry"})
		}
	}
	return items
}

func activeCommandSpec(cmdName, subName string) (commandSpec, bool) {
	if subName != "" {
		if spec, ok := commandIndex[cmdName+" "+subName]; ok {
			return spec, true
		}
	}
	spec, ok := commandIndex[cmdName]
	return spec, ok
}

func commandHasSubcommand(cmdName, tok string) bool {
	if spec, ok := commandIndex[cmdName]; ok {
		for _, sub := range spec.Subcommands {
			if sub.Name == tok {
				return true
			}
		}
	}
	return false
}

func lookupFlagSpec(cmdName, subName, name string) *flagSpec {
	if spec, ok := activeCommandSpec(cmdName, subName); ok {
		for i := range spec.Flags {
			if spec.Flags[i].Name == name {
				return &spec.Flags[i]
			}
		}
	}
	if spec, ok := commandIndex[cmdName]; ok {
		for i := range spec.Flags {
			if spec.Flags[i].Name == name {
				return &spec.Flags[i]
			}
		}
	}
	switch name {
	case "--format":
		return &flagSpec{Name: "--format", Type: "string", Values: []string{"text", "json"}}
	case "--config":
		return &flagSpec{Name: "--config", Type: "path"}
	case "--json", "--help", "-h":
		return &flagSpec{Name: name, Type: "bool"}
	}
	return nil
}

const bashCompletionScript = `# bash completion for clatch -*- shell-script -*-

__clatch_complete() {
    local out directive line candidate
    local -a args completions

    COMPREPLY=()
    args=("${COMP_WORDS[@]:1:$COMP_CWORD}")
    out="$("${COMP_WORDS[0]}" __complete "${args[@]}" 2>/dev/null)" || return 0

    directive=0
    while IFS= read -r line; do
        if [[ "$line" == :* ]]; then
            directive="${line#:}"
            continue
        fi
        candidate="${line%%$'\t'*}"
        [[ -n "$candidate" ]] && completions+=("$candidate")
    done <<< "$out"

    if (( directive & 2 )); then
        compopt -o nospace 2>/dev/null
    fi
    if (( (directive & 4) == 0 )); then
        if ! compopt -o default 2>/dev/null && (( ${#completions[@]} == 0 )); then
            COMPREPLY=($(compgen -f -- "${COMP_WORDS[COMP_CWORD]}"))
            return 0
        fi
    fi

    if (( ${#completions[@]} > 0 )); then
        COMPREPLY=("${completions[@]}")
    fi
}

complete -F __clatch_complete clatch
`

const zshCompletionScript = `#compdef clatch
# zsh completion for clatch

_clatch() {
    local -a args completions
    local out line directive candidate desc
    local IFS=$'\n'

    args=("${(@)words[2,$CURRENT]}")
    if (( ${#args[@]} == 0 )); then
        args=("")
    fi

    out="$("${words[1]}" __complete "${args[@]}" 2>/dev/null)" || return 0
    directive=0

    for line in ${(f)out}; do
        if [[ "$line" == :* ]]; then
            directive="${line#:}"
            continue
        fi
        if [[ "$line" == *$'\t'* ]]; then
            candidate="${line%%$'\t'*}"
            desc="${line#*$'\t'}"
            completions+=("${candidate//:/\\:}:${desc}")
        elif [[ -n "$line" ]]; then
            completions+=("${line//:/\\:}")
        fi
    done

    if (( ${#completions[@]} > 0 )); then
        _describe -t commands 'clatch' completions
    fi

    if (( (directive & 4) == 0 )); then
        _files
    fi
}

if [ "$funcstack[1]" = "_clatch" ]; then
    _clatch "$@"
else
    compdef _clatch clatch
fi
`

const fishCompletionScript = `# fish completion for clatch

function __clatch_perform_completion
    set -l args (commandline -opc)
    set -l current (commandline -ct)
    set -e args[1]
    set -g __clatch_comp_results (clatch __complete $args "$current" 2>/dev/null)
    set -l last $__clatch_comp_results[-1]
    if string match -qr '^:[0-9]+$' -- "$last"
        set -g __clatch_comp_directive (string sub -s 2 -- "$last")
        set -e __clatch_comp_results[-1]
    else
        set -g __clatch_comp_directive 0
    end
end

function __clatch_requires_file_comp
    __clatch_perform_completion
    test (math "$__clatch_comp_directive % 8") -lt 4
end

complete -c clatch -e
complete -c clatch -n '__clatch_requires_file_comp' -a '(printf "%s\n" $__clatch_comp_results)'
complete -c clatch -n 'not __clatch_requires_file_comp' -f -a '(printf "%s\n" $__clatch_comp_results)'
`
