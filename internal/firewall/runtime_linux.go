//go:build linux

package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"clatch-gateway/internal/system"
)

// TableExists checks whether the given nftables family/table exists in the kernel.
func TableExists(family, name string) (bool, error) {
	raw, err := system.Command("", "nft", "-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var present struct {
		Objects []struct {
			Table struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &present); err != nil {
		return false, err
	}
	for _, object := range present.Objects {
		if object.Table.Family == family && object.Table.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// CheckRules validates nftables ruleset syntax without applying changes.
func CheckRules(rules string) error {
	_, err := system.Command(rules, "nft", "--check", "-f", "-")
	return err
}

// ApplyRules atomically loads an nftables ruleset from stdin.
// nft -f - executes as a single atomic netlink transaction, avoiding a redundant --check fork.
func ApplyRules(rules string) error {
	_, err := system.Command(rules, "nft", "-f", "-")
	return err
}

// DeleteTable deletes an inet nftables table if present.
func DeleteTable(name string) error {
	_, err := system.Command("", "nft", "delete", "table", "inet", name)
	return err
}

func RequireUnusedGuardTable() error {
	exists, err := TableExists("inet", TableName)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("an existing nftables guard table (%s) requires review or uninstall", TableName)
	}
	return nil
}

func Apply(rules, rulesPath, fingerprintPath string) error {
	return ApplyTable(TableName, rules, rulesPath, fingerprintPath)
}

func ApplyTable(table, rules, rulesPath, fingerprintPath string) error {
	if err := ApplyRules(rules); err != nil {
		return err
	}
	fingerprint, err := currentFingerprint(table)
	if err != nil {
		return err
	}
	if rulesPath != "" {
		if err := system.WriteAtomic(rulesPath, []byte(rules), 0600); err != nil {
			return err
		}
	}
	return system.WriteAtomic(fingerprintPath, []byte(digestRules(rules)+" "+fingerprint+"\n"), 0600)
}

func Verify(rules, fingerprintPath string) error {
	return VerifyTable(TableName, rules, fingerprintPath)
}

func VerifyTable(table, rules, fingerprintPath string) error {
	want, err := os.ReadFile(fingerprintPath)
	if err != nil {
		return err
	}
	got, err := currentFingerprint(table)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(want)) != digestRules(rules)+" "+got {
		return fmt.Errorf("active nft guard differs from the last verified rule set")
	}
	return nil
}

func digestRules(rules string) string {
	digest := sha256.Sum256([]byte(rules))
	return hex.EncodeToString(digest[:])
}

func currentFingerprint(table string) (string, error) {
	data, err := system.Command("", "nft", "-s", "-j", "list", "table", "inet", table)
	if err != nil {
		return "", err
	}
	return FingerprintTableJSON(data)
}
