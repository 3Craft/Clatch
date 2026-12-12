package cli

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

type schemaEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Schema      string `json:"-"`
}

var schemaAliases = map[string]string{"routed": "openwrt"}

var schemaCatalog = buildSchemaCatalog()

func buildSchemaCatalog() map[string]schemaEntry {
	specs := []struct {
		name, title, desc string
		typ               reflect.Type
		required          []string
	}{
		{"windows", "Clatch Windows Host Guard", "Direct IPv4 exceptions for a local application proxy on Windows", reflect.TypeOf(winguard.Config{}), []string{"direct_cidrs"}},
		{"install-profile", "Clatch Linux Gateway Install Profile", "Linux systemd gateway install profile (clatch install plan/apply)", reflect.TypeOf(deploy.InstallProfile{}), []string{"schema", "interface", "address", "gateway", "lan"}},
		{"config", "Clatch Linux Gateway Runtime Config", "Linux single-arm runtime configuration (/etc/clatch/config.json)", reflect.TypeOf(policy.Config{}), []string{"interface", "diagnostic_uid", "pins", "policy", "lan", "local"}},
		{"policy-source", "Clatch Direct Policy Source", "Approved direct IPv4/IPv6 CIDR policy source (policy.json)", reflect.TypeOf(policy.Source{}), []string{"schema", "networks"}},
		{"health", "Clatch Health Check Defaults", "Health probe defaults (health.json alongside config.json)", reflect.TypeOf(health.Defaults{}), nil},
		{"openwrt", "Clatch OpenWrt / Routed-WAN Config", "OpenWrt or multi-WAN routed gateway config (/etc/clatch/config.json)", reflect.TypeOf(policy.RoutedConfig{}), []string{"schema", "lan_devices", "lan", "uplinks", "policy"}},
		{"macos", "Clatch macOS PF Host Guard Config", "macOS host fail-closed PF guard config (/etc/clatch/config.json)", reflect.TypeOf(policy.MacOSConfig{}), []string{"schema", "platform", "policy"}},
	}
	out := make(map[string]schemaEntry, len(specs))
	for _, s := range specs {
		doc := reflectSchema(s.typ)
		if s.name == "macos" {
			anchor := doc["properties"].(map[string]any)["anchor"].(map[string]any)
			anchor["description"] = "Schema 1 keeps " + identity.LegacyGuard + " for an omitted or empty anchor. New configurations use " + identity.Guard + "."
		}
		doc["$schema"] = "https://json-schema.org/draft/2020-12/schema"
		doc["title"] = s.title
		doc["description"] = s.desc
		if len(s.required) > 0 {
			doc["required"] = s.required
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		out[s.name] = schemaEntry{Name: s.name, Description: s.desc, Schema: string(raw) + "\n"}
	}
	return out
}

func isScalarType(t reflect.Type) bool {
	return t == reflect.TypeOf(netip.Addr{}) || t == reflect.TypeOf(netip.Prefix{}) || t == reflect.TypeOf(netip.AddrPort{})
}

func reflectSchema(t reflect.Type) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if isScalarType(t) {
		return map[string]any{"type": "string"}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string"}
		}
		return map[string]any{"type": "array", "items": reflectSchema(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object"}
	case reflect.Struct:
		props := make(map[string]any)
		for i := range t.NumField() {
			f := t.Field(i)
			tag := f.Tag.Get("json")
			if tag == "" || tag == "-" {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if name == "" || name == "-" {
				continue
			}
			props[name] = reflectSchema(f.Type)
		}
		return map[string]any{"type": "object", "additionalProperties": false, "properties": props}
	default:
		return map[string]any{}
	}
}

func runSchema(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var listOnly bool
	fs := newFlagSet("schema")
	fmtOpts.bind(fs)
	fs.BoolVar(&listOnly, "list", false, "list available schemas")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if listOnly || len(pos) == 0 {
		if len(pos) > 0 {
			return inspection{}, usageError("schema --list takes no positional arguments")
		}
		names := make([]string, 0, len(schemaCatalog))
		for k := range schemaCatalog {
			names = append(names, k)
		}
		slices.Sort(names)
		entries := make([]schemaEntry, 0, len(names))
		var b strings.Builder
		b.WriteString("Available Clatch JSON schemas:\n")
		for _, k := range names {
			e := schemaCatalog[k]
			entries = append(entries, e)
			fmt.Fprintf(&b, "  %-16s %s\n", e.Name, e.Description)
		}
		return inspection{jsonMode: jsonMode, value: map[string]any{"schemas": entries}, text: b.String()}, nil
	}
	if len(pos) != 1 {
		return inspection{}, usageError("usage: clatch schema [--list] [NAME]")
	}
	name := pos[0]
	if target, ok := schemaAliases[name]; ok {
		name = target
	}
	entry, ok := schemaCatalog[name]
	if !ok {
		return inspection{}, usageError(fmt.Sprintf("unknown schema %q (run `clatch schema --list`)", pos[0]))
	}
	var doc any
	_ = json.Unmarshal([]byte(entry.Schema), &doc)
	return inspection{jsonMode: jsonMode, value: doc, text: entry.Schema}, nil
}
