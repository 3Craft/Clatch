package shell

import (
	"clatch-gateway/internal/client"
	"testing"
)

// Resolve the framework entry points only. No Keychain operations are invoked.
func TestScoreKeychainBindings(t *testing.T) {
	if _, err := loadSecurity(); err != nil {
		t.Fatal(err)
	}
}

// Stub every native call, including the CoreFoundation object handles.
func TestScoreKeychainRecord(t *testing.T) {
	var data []byte
	var updates, adds int
	api := securityAPI{
		dictionary: func(uintptr, int, uintptr, uintptr) uintptr { return 1 },
		set:        func(uintptr, uintptr, uintptr) {}, release: func(uintptr) {},
		newString: func(uintptr, string, uint32) uintptr { return 2 },
		newData:   func(_ uintptr, b []byte, _ int) uintptr { data = append([]byte(nil), b...); return 3 },
		length:    func(uintptr) int { return len(data) },
		bytes:     func(uintptr) *byte { return &data[0] },
		find:      func(_ uintptr, out *uintptr) int32 { *out = 3; return 0 },
		update: func(uintptr, uintptr) int32 {
			updates++
			if updates == 1 {
				return itemNotFound
			}
			return 0
		},
		add:     func(uintptr, uintptr) int32 { adds++; return 0 },
		remove:  func(uintptr) int32 { data = nil; return itemNotFound },
		account: 1, service: 2,
	}
	keys := client.ScoreKeys{Abuse: "dummy", ProxyCheck: "mock"}
	for i := 0; i < 2; i++ {
		if _, err := api.access(&keys); err != nil {
			t.Fatal(err)
		}
		if restored, err := api.access(nil); err != nil || restored != keys {
			t.Fatal("invalid round trip")
		}
		keys.ProxyCheck = ""
	}
	if updates != 2 || adds != 1 {
		t.Fatal("expected one add followed by update")
	}
	api.update = func(uintptr, uintptr) int32 { return -128 }
	if _, err := api.access(&keys); err != errKeychain || adds != 1 {
		t.Fatal("cancelled request retried")
	}
	data = []byte("bad-data")
	if _, err := api.access(nil); err != errKeychain {
		t.Fatal("malformed record accepted")
	}
	if _, err := api.access(&client.ScoreKeys{}); err != nil || data != nil {
		t.Fatal("removal was not idempotent")
	}
}
