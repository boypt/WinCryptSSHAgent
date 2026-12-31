package utils

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var sendMessageTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")

// SetUserEnvironmentVariable persists a variable for the current Windows user
// and notifies the shell that the environment has changed.
func SetUserEnvironmentVariable(name, value string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	if err := key.SetStringValue(name, value); err != nil {
		key.Close()
		return err
	}
	if err := key.Close(); err != nil {
		return err
	}

	environment, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	var result uintptr
	sendMessageTimeout.Call(
		0xffff, // HWND_BROADCAST
		0x001a, // WM_SETTINGCHANGE
		0,
		uintptr(unsafe.Pointer(environment)),
		0x0002, // SMTO_ABORTIFHUNG
		5000,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(environment)
	runtime.KeepAlive(&result)
	return nil
}
