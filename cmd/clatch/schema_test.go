package main

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

type schemaNode struct {
	Type       string                `json:"type"`
	Required   []string              `json:"required"`
	Properties map[string]schemaNode `json:"properties"`
	Items      *schemaNode           `json:"items"`
}

func structFieldMap(t reflect.Type) map[string]reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	fields := make(map[string]reflect.Type)
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			fields[name] = f.Type
		}
	}
	return fields
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isScalarStruct(t reflect.Type) bool {
	return t == reflect.TypeOf(netip.Addr{}) || t == reflect.TypeOf(netip.Prefix{}) || t == reflect.TypeOf(netip.AddrPort{})
}

func verifySchemaNodeRecursive(t *testing.T, path string, node schemaNode, goType reflect.Type) {
	t.Helper()
	for goType.Kind() == reflect.Pointer {
		goType = goType.Elem()
	}
	if goType.Kind() == reflect.Slice || goType.Kind() == reflect.Array {
		if node.Items != nil && len(node.Items.Properties) > 0 {
			verifySchemaNodeRecursive(t, path+"[]", *node.Items, goType.Elem())
		}
		return
	}
	if goType.Kind() != reflect.Struct || isScalarStruct(goType) {
		return
	}
	structFields := structFieldMap(goType)
	gotKeys := sortedKeys(node.Properties)
	wantKeys := sortedKeys(structFields)
	if !slices.Equal(gotKeys, wantKeys) {
		t.Fatalf("schema %s properties drift from Go struct %s:\n  schema: %v\n  struct: %v",
			path, goType.Name(), gotKeys, wantKeys)
	}
	for _, req := range node.Required {
		if _, ok := node.Properties[req]; !ok {
			t.Fatalf("schema %s lists required key %q not present in properties", path, req)
		}
	}
	for key, childNode := range node.Properties {
		childType := structFields[key]
		if len(childNode.Properties) > 0 || (childNode.Items != nil && len(childNode.Items.Properties) > 0) {
			verifySchemaNodeRecursive(t, path+"."+key, childNode, childType)
		}
	}
}

func TestSchemaPropertiesMatchGoStructsRecursively(t *testing.T) {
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
		{"windows", reflect.TypeOf(winguard.Config{})},
	}
	if len(pairs) != len(schemaCatalog) {
		t.Fatalf("test pairs (%d) out of sync with schemaCatalog (%d)", len(pairs), len(schemaCatalog))
	}
	for _, tc := range pairs {
		t.Run(tc.schemaName, func(t *testing.T) {
			entry, ok := schemaCatalog[tc.schemaName]
			if !ok {
				t.Fatalf("schema %q missing from schemaCatalog", tc.schemaName)
			}
			var root schemaNode
			if err := json.Unmarshal([]byte(entry.Schema), &root); err != nil {
				t.Fatalf("schema %q invalid JSON: %v", tc.schemaName, err)
			}
			verifySchemaNodeRecursive(t, tc.schemaName, root, tc.typ)
		})
	}
}
