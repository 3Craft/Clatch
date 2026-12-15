package shell

import (
	"encoding/json"
	"errors"
	"sync"
	"unsafe"

	"clatch-gateway/internal/client"
	"github.com/ebitengine/purego"
)

// Use the app's own Security.framework identity, including in CGO_ENABLED=0
// releases. No helper process, command arguments or log output carry keys.
const (
	keyService         = "work.ontology.clatch.menu.ip-score"
	keyAccount         = "reputation-api-keys"
	itemNotFound int32 = -25300
)

var errKeychain = errors.New("score keychain unavailable")

type securityAPI struct {
	dictionary func(uintptr, int, uintptr, uintptr) uintptr
	set        func(uintptr, uintptr, uintptr)
	release    func(uintptr)
	newString  func(uintptr, string, uint32) uintptr
	newData    func(uintptr, []byte, int) uintptr
	length     func(uintptr) int
	bytes      func(uintptr) *byte
	find       func(uintptr, *uintptr) int32
	update     func(uintptr, uintptr) int32
	add        func(uintptr, uintptr) int32
	remove     func(uintptr) int32

	class, generic, service, account uintptr
	returnData, valueData, yes       uintptr
	keyCallbacks, valueCallbacks     uintptr
}

var loadSecurity = sync.OnceValues(func() (*securityAPI, error) {
	const frameworks = "/System/Library/Frameworks/"
	cf, err := purego.Dlopen(frameworks+"CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, errKeychain
	}
	sec, err := purego.Dlopen(frameworks+"Security.framework/Security", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, errKeychain
	}
	var api securityAPI
	var symbol func(uintptr, string) *uintptr
	for _, entry := range []struct {
		lib  uintptr
		name string
		fn   any
	}{
		{purego.RTLD_DEFAULT, "dlsym", &symbol},
		{cf, "CFDictionaryCreateMutable", &api.dictionary},
		{cf, "CFDictionarySetValue", &api.set},
		{cf, "CFRelease", &api.release},
		{cf, "CFStringCreateWithCString", &api.newString},
		{cf, "CFDataCreate", &api.newData},
		{cf, "CFDataGetLength", &api.length},
		{cf, "CFDataGetBytePtr", &api.bytes},
		{sec, "SecItemCopyMatching", &api.find},
		{sec, "SecItemUpdate", &api.update},
		{sec, "SecItemAdd", &api.add},
		{sec, "SecItemDelete", &api.remove},
	} {
		ptr, err := purego.Dlsym(entry.lib, entry.name)
		if err != nil {
			return nil, errKeychain
		}
		purego.RegisterFunc(entry.fn, ptr)
	}
	// These symbols are exported object references, unlike the two callback structs.
	for _, entry := range []struct {
		lib  uintptr
		name string
		out  *uintptr
	}{
		{cf, "kCFBooleanTrue", &api.yes},
		{sec, "kSecClass", &api.class},
		{sec, "kSecClassGenericPassword", &api.generic},
		{sec, "kSecAttrService", &api.service},
		{sec, "kSecAttrAccount", &api.account},
		{sec, "kSecReturnData", &api.returnData},
		{sec, "kSecValueData", &api.valueData},
	} {
		ref := symbol(entry.lib, entry.name)
		if ref == nil || *ref == 0 {
			return nil, errKeychain
		}
		*entry.out = *ref
	}
	api.keyCallbacks, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks")
	if err != nil {
		return nil, errKeychain
	}
	api.valueCallbacks, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks")
	if err != nil {
		return nil, errKeychain
	}
	return &api, nil
})

func (a *securityAPI) query() uintptr {
	query := a.dictionary(0, 0, a.keyCallbacks, a.valueCallbacks)
	if query == 0 {
		return 0
	}
	a.set(query, a.class, a.generic)
	const utf8 = 0x08000100
	for key, value := range map[uintptr]string{a.service: keyService, a.account: keyAccount} {
		str := a.newString(0, value, utf8)
		if str == 0 {
			a.release(query)
			return 0
		}
		a.set(query, key, str)
		a.release(str)
	}
	return query
}

// A nil request loads the record, empty keys remove it. Keep both providers
// in one generic-password item so an update cannot save just one of them.
func (a *securityAPI) access(keys *client.ScoreKeys) (client.ScoreKeys, error) {
	var empty client.ScoreKeys
	query := a.query()
	if query == 0 {
		return empty, errKeychain
	}
	defer a.release(query)
	if keys == nil {
		a.set(query, a.returnData, a.yes)
		var data uintptr
		if a.find(query, &data) != 0 || data == 0 {
			return empty, errKeychain
		}
		defer a.release(data)
		n := a.length(data)
		if n <= 0 || n > 16384 {
			return empty, errKeychain
		}
		ptr := a.bytes(data)
		var found client.ScoreKeys
		if ptr == nil || json.Unmarshal(unsafe.Slice(ptr, n), &found) != nil || found == empty {
			return empty, errKeychain
		}
		return found, nil
	}
	if *keys == empty {
		if status := a.remove(query); status != 0 && status != itemNotFound {
			return empty, errKeychain
		}
		return empty, nil
	}
	raw, err := json.Marshal(keys)
	if err != nil || len(raw) > 16384 {
		return empty, errKeychain
	}
	defer clear(raw)
	data := a.newData(0, raw, len(raw))
	if data == 0 {
		return empty, errKeychain
	}
	defer a.release(data)
	attrs := a.dictionary(0, 0, a.keyCallbacks, a.valueCallbacks)
	if attrs == 0 {
		return empty, errKeychain
	}
	defer a.release(attrs)
	a.set(attrs, a.valueData, data)
	status := a.update(query, attrs)
	if status == itemNotFound {
		a.set(query, a.valueData, data)
		status = a.add(query, 0)
	}
	if status != 0 {
		return empty, errKeychain
	}
	return *keys, nil
}

func (a *application) bindScoreKeychain() {
	a.model.ScoreKeychain = func(keys *client.ScoreKeys, done func(client.ScoreKeys, bool)) {
		go func() {
			api, err := loadSecurity()
			var result client.ScoreKeys
			if err == nil {
				result, err = api.access(keys)
			}
			Dispatch(func() {
				if !a.quitting {
					done(result, err == nil)
				}
			})
		}()
	}
	a.model.LoadScoreKeys()
}
