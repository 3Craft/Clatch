package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func structJSONFields(t reflect.Type) []string {
	var fields []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			fields = append(fields, name)
		}
	}
	slices.Sort(fields)
	return fields
}

func schemaPropertyKeys(t *testing.T, schemaName string) []string {
	t.Helper()
	entry, ok := schemaCatalog[schemaName]
	if !ok {
		t.Fatalf("schema %q missing from schemaCatalog", schemaName)
	}
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal([]byte(entry.Schema), &doc); err != nil {
		t.Fatalf("schema %q invalid JSON: %v", schemaName, err)
	}
	keys := make([]string, 0, len(doc.Properties))
	for k := range doc.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func TestSchemaPropertiesMatchGoStructs(t *testing.T) {
	pairs := []struct {
		schemaName string
		typ        reflect.Type
	}{
		{"install-profile", reflect.TypeOf(deploy.InstallProfile{})},
		{"config", reflect.TypeOf(policy.Config{})},
		{"policy-source", reflect.TypeOf(policy.Source{})},
		{"health", reflect.TypeOf(health.Defaults{})},
		{"openwrt", reflect.TypeOf(policy.RoutedConfig{})},
		{"macos", reflect.TypeOf(policy.MacOSConfig{})},
	}
	if len(pairs) != len(schemaCatalog) {
		t.Fatalf("test pairs (%d) out of sync with schemaCatalog (%d)", len(pairs), len(schemaCatalog))
	}
	for _, tc := range pairs {
		t.Run(tc.schemaName, func(t *testing.T) {
			got := schemaPropertyKeys(t, tc.schemaName)
			want := structJSONFields(tc.typ)
			if !slices.Equal(got, want) {
				t.Fatalf("schema %q properties drift from Go struct %s:\n  schema: %v\n  struct: %v",
					tc.schemaName, tc.typ.Name(), got, want)
			}
		})
	}
}
