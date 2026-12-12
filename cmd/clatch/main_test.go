package main

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestArguments(t *testing.T) {
	for _, tc := range []struct {
		argv, want []string
	}{
		{[]string{"clatch", "version", "--json"}, []string{"version", "--json"}},
		{[]string{filepath.Join("bin", "guardctl"), "stats", "pins"}, []string{"bpf", "stats", "pins"}},
		{[]string{"guardctl"}, []string{"bpf"}},
		{[]string{"other-guardctl", "--help"}, []string{"--help"}},
	} {
		if got := arguments(tc.argv); !slices.Equal(got, tc.want) {
			t.Errorf("arguments(%v) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}
