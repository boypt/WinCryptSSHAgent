package utils

import (
	"syscall"
	"unsafe"

	"github.com/hattya/go.notify"
	"golang.org/x/sys/windows"
)

var (
	moduser32              = syscall.NewLazyDLL("user32.dll")
	modkernel32            = syscall.NewLazyDLL("kernel32.dll")
	procMessageBox         = moduser32.NewProc("MessageBoxW")
	procMessageBoxIndirect = moduser32.NewProc("MessageBoxIndirectW")
	procGetModuleHandle    = modkernel32.NewProc("GetModuleHandleW")
	notifier               notify.Notifier
)

// AuthNotificationDisabled suppresses successful-signing notifications.
var AuthNotificationDisabled bool

type msgBoxParams struct {
	cbSize             uint32
	hwndOwner          windows.Handle
	hInstance          windows.Handle
	lpszText           *uint16
	lpszCaption        *uint16
	dwStyle            uint32
	lpszIcon           uintptr
	dwContextHelpId    uintptr
	lpfnMsgBoxCallback uintptr
	dwLanguageId       uint32
}

const (
	MB_OK                = 0x00000000
	MB_OKCANCEL          = 0x00000001
	MB_ABORTRETRYIGNORE  = 0x00000002
	MB_YESNOCANCEL       = 0x00000003
	MB_YESNO             = 0x00000004
	MB_RETRYCANCEL       = 0x00000005
	MB_CANCELTRYCONTINUE = 0x00000006
	MB_ICONHAND          = 0x00000010
	MB_ICONQUESTION      = 0x00000020
	MB_ICONEXCLAMATION   = 0x00000030
	MB_ICONASTERISK      = 0x00000040
	MB_USERICON          = 0x00000080
	MB_ICONWARNING       = MB_ICONEXCLAMATION
	MB_ICONERROR         = MB_ICONHAND
	MB_ICONINFORMATION   = MB_ICONASTERISK
	MB_ICONSTOP          = MB_ICONHAND

	MB_SYSTEMMODAL   = 0x00001000
	MB_TASKMODAL     = 0x00002000
	MB_TOPMOST       = 0x00040000
	MB_SETFOREGROUND = 0x00010000

	MB_DEFBUTTON1 = 0x00000000
	MB_DEFBUTTON2 = 0x00000100
	MB_DEFBUTTON3 = 0x00000200
	MB_DEFBUTTON4 = 0x00000300

	IDOK     = 1
	IDCANCEL = 2
	IDABORT  = 3
	IDRETRY  = 4
	IDIGNORE = 5
	IDYES    = 6
	IDNO     = 7
)

func MessageBox(title, text string, style uintptr) int {
	pText, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return -1
	}
	pTitle, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return -1
	}
	ret, _, _ := syscall.Syscall6(procMessageBox.Addr(),
		4,
		0,
		uintptr(unsafe.Pointer(pText)),
		uintptr(unsafe.Pointer(pTitle)),
		style,
		0,
		0)
	return int(ret)
}

// MessageBoxIndirect displays a message box with custom properties such as MB_USERICON.
func MessageBoxIndirect(title, text string, style uintptr, iconResId uintptr) int {
	pText, err := syscall.UTF16PtrFromString(text)
	if err != nil {
		return -1
	}
	pTitle, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return -1
	}
	hInst, _, _ := procGetModuleHandle.Call(0)
	params := msgBoxParams{
		cbSize:      uint32(unsafe.Sizeof(msgBoxParams{})),
		hInstance:   windows.Handle(hInst),
		lpszText:    pText,
		lpszCaption: pTitle,
		dwStyle:     uint32(style),
		lpszIcon:    iconResId,
	}
	ret, _, _ := procMessageBoxIndirect.Call(uintptr(unsafe.Pointer(&params)))
	return int(ret)
}

func Notify(title, message string) {
	NotifyEvent("info", title, message)
}

func NotifyEvent(event, title, message string) {
	if notifier == nil {
		return
	}
	notifier.Notify(event, title, message)
}

func NotifyAuth(title, message string) {
	if AuthNotificationDisabled {
		return
	}
	NotifyEvent("auth", title, message)
}

func NotifyAdd(title, message string) {
	NotifyEvent("add", title, message)
}

func NotifyRemove(title, message string) {
	NotifyEvent("remove", title, message)
}

func RegisterNotifier(n notify.Notifier) {
	notifier = n
}
