package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// FingerprintTableJSON computes a deterministic SHA-256 fingerprint of `nft -s -j list table` output
// ignoring volatile metainfo and per-object handle IDs, without decoding large element arrays.
func FingerprintTableJSON(data []byte) (string, error) {
	var result struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return "", err
	}
	objects := make([]map[string]map[string]json.RawMessage, 0, len(result.Objects))
	for _, obj := range result.Objects {
		if _, isMeta := obj["metainfo"]; isMeta {
			continue
		}
		cleaned := make(map[string]map[string]json.RawMessage, len(obj))
		for kind, rawBody := range obj {
			var attrs map[string]json.RawMessage
			if err := json.Unmarshal(rawBody, &attrs); err != nil {
				return "", err
			}
			delete(attrs, "handle")
			cleaned[kind] = attrs
		}
		objects = append(objects, cleaned)
	}
	if len(objects) < 2 {
		return "", fmt.Errorf("nft did not return the guard table and contents")
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(objects); err != nil {
		return "", err
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:]), nil
}
