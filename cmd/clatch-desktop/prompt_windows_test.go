//go:build windows && (amd64 || arm64)

package main

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Drive the modal loop through its hidden owner's WM_ENTERIDLE. Posting a key
// to the focused control exercises Windows' dialog manager and its default
// button resolution, without sending keystrokes to the user's desktop.
func TestPromptDecisions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		key       uintptr
		click     bool
		closeOnly bool
		zh        bool
	}{
		{name: "initial enter cancels", key: 0x0d},
		{name: "escape cancels", key: 0x1b, zh: true},
		{name: "window close cancels"},
		{name: "explicit action accepts", click: true, zh: true},
		{name: "notice enter dismisses", key: 0x0d, closeOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			previous := chinese
			chinese = tc.zh
			defer func() { chinese = previous }()

			p := promptSpec{Title: tr("Test confirmation", "测试确认"), Body: tr("Continue?", "继续？"), Action: tr("Continue", "继续")}
			if tc.closeOnly {
				p.Action = ""
			}
			var handled bool
			ownerProc := windows.NewCallback(func(owner, msg, wParam, modal uintptr) uintptr {
				if msg == 0x113 { // WM_TIMER: bound a failed interaction
					if popup, _, _ := uiUser.NewProc("GetLastActivePopup").Call(owner); popup != 0 && popup != owner {
						uiEnd.Call(popup, 0)
					}
					t.Error("dialog failed to dismiss")
					return 1
				}
				if msg != 0x121 || wParam != 0 || modal == 0 || handled { // WM_ENTERIDLE / MSGF_DIALOGBOX
					return 0
				}
				handled = true
				focus, _, _ := uiUser.NewProc("GetFocus").Call()
				if cancel := controlHandle(modal, idPromptCancel); cancel == 0 || cancel != focus {
					t.Error("initial focus is not on the dismiss button")
				}
				action := controlHandle(modal, idPromptAction)
				if (action == 0) != tc.closeOnly {
					t.Error("unexpected action button presence")
				}
				switch {
				case tc.click:
					uiPost.Call(action, 0xf5, 0, 0) // BM_CLICK
				case tc.key != 0:
					uiPost.Call(focus, 0x100, tc.key, 1) // WM_KEYDOWN
				default:
					uiPost.Call(modal, wmClose, 0, 0)
				}
				return 0
			})
			template := dialogTemplate(nil)
			instance, _, _ := uiKernel.NewProc("GetModuleHandleW").Call(0)
			owner, _, err := uiUser.NewProc("CreateDialogIndirectParamW").Call(instance, uintptr(unsafe.Pointer(&template[0])), 0, ownerProc, 0)
			runtime.KeepAlive(template)
			if owner == 0 {
				t.Fatal(err)
			}
			defer uiUser.NewProc("DestroyWindow").Call(owner)
			uiUser.NewProc("SetTimer").Call(owner, 1, 3000, 0)
			if got := showPrompt(owner, p); got != tc.click || !handled {
				t.Errorf("confirm=%t, want %t; interaction observed=%t", got, tc.click, handled)
			}
		})
	}
}
