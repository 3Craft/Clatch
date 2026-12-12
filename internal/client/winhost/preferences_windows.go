//go:build windows && (amd64 || arm64)

package winhost

import (
	"errors"
	"strconv"

	"clatch-gateway/internal/client"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const preferenceKey = `Software\Clatch\Desktop`

var userUILanguage = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage")

func (*Host) Preferences() client.Preferences {
	lang, _, _ := userUILanguage.Call()
	// The low ten bits of LANGID identify the primary language (Chinese = 4).
	chinese := lang&0x3ff == 4
	k, err := registry.OpenKey(registry.CURRENT_USER, preferenceKey, registry.QUERY_VALUE)
	if err != nil {
		return preferences("", "", chinese)
	}
	defer k.Close()
	language, _, _ := k.GetStringValue("Language")
	minutes, _, _ := k.GetStringValue("PauseMinutes")
	return preferences(language, minutes, chinese)
}

func (*Host) SetLanguage(language string) error {
	if !client.ValidLanguage(language) {
		return errors.New("invalid desktop language")
	}
	return savePreference("Language", language)
}

func (*Host) SetMinutes(minutes int) error {
	if !client.ValidMinutes(minutes) {
		return client.ErrMinutes
	}
	return savePreference("PauseMinutes", strconv.Itoa(minutes))
}

func savePreference(name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, preferenceKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}
