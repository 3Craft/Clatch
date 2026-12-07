package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

type Source struct {
	Schema   int            `json:"schema"`
	Networks []string       `json:"networks"`
	Metadata map[string]any `json:"metadata,omitempty"`

	Prefixes []netip.Prefix `json:"-"`
}

func (source *Source) normalize() error {
	prefixes, err := Parse(source.Networks)
	if err != nil {
		return err
	}
	if source.Schema != 1 || !HasIPv4(prefixes) {
		return fmt.Errorf("standalone source requires a schema-1 IPv4 policy")
	}
	source.Prefixes = prefixes
	source.Networks = Strings(prefixes)
	if source.Metadata == nil {
		source.Metadata = map[string]any{}
	}
	return nil
}

func (c Config) CheckSource(approved Approved) error {
	if c.Proxy == nil {
		return fmt.Errorf("standalone policy source is unavailable")
	}
	if len(approved.Transition) != 0 && !bytes.Equal(bytes.TrimSpace(approved.Transition), []byte("null")) {
		return fmt.Errorf("unfinished approval transition needs recovery")
	}
	var expected Source
	if err := DecodeStrictJSON(approved.SourcePolicy, &expected, false); err != nil {
		return fmt.Errorf("invalid approved standalone source: %w", err)
	}
	if err := expected.normalize(); err != nil {
		return err
	}
	current, err := ReadSource(c.Proxy.PolicySource)
	if err != nil {
		return err
	}
	if current.Schema != expected.Schema || !slices.Equal(current.Prefixes, expected.Prefixes) ||
		!slices.Equal(current.Prefixes, approved.Prefixes) || !reflect.DeepEqual(current.Metadata, expected.Metadata) {
		return fmt.Errorf("standalone source differs from the approved snapshot")
	}
	return nil
}

func ReadSource(path string) (Source, error) {
	var current Source
	if err := readJSON(path, &current, true); err != nil {
		return Source{}, err
	}
	if err := current.normalize(); err != nil {
		return Source{}, err
	}
	return current, nil
}

func decodeSourceBytes(data []byte) (Source, error) {
	var current Source
	if err := DecodeStrictJSON(data, &current, true); err != nil {
		return Source{}, err
	}
	if err := current.normalize(); err != nil {
		return Source{}, err
	}
	return current, nil
}

func sha256ASCIIEscaped(encoded []byte) string {
	hasNonASCII := false
	for _, b := range encoded {
		if b >= 127 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		sum := sha256.Sum256(encoded)
		return hex.EncodeToString(sum[:])
	}
	var ascii strings.Builder
	ascii.Grow(len(encoded) + 32)
	for _, r := range string(encoded) {
		if r >= 127 {
			for _, code := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&ascii, "\\u%04x", code)
			}
		} else {
			ascii.WriteRune(r)
		}
	}
	sum := sha256.Sum256([]byte(ascii.String()))
	return hex.EncodeToString(sum[:])
}

func (c Config) ApprovalFor(source Source) (Approved, error) {
	if c.Proxy == nil {
		return Approved{}, fmt.Errorf("a standalone backend is required")
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(map[string]any{
		"metadata": source.Metadata, "networks": source.Networks, "schema": source.Schema,
	}); err != nil {
		return Approved{}, err
	}
	encoded := bytes.TrimSpace(buffer.Bytes())
	prefixes := source.Prefixes
	if len(prefixes) == 0 {
		var err error
		prefixes, err = Parse(source.Networks)
		if err != nil {
			return Approved{}, err
		}
	}
	return c.ValidateApproved(Approved{
		Schema: 2, Created: time.Now().Format(time.RFC3339Nano), Networks: source.Networks,
		NetworkSHA256: Digest(prefixes), ProxyKind: c.Proxy.Kind, ProxyMode: c.Proxy.Mode,
		SourcePolicy: encoded, SourceSHA256: sha256ASCIIEscaped(encoded),
	})
}
