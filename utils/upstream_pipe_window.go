package utils

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	upstreamPipeWindowClass = "WinCryptSSHAgentUpstreamPipeWindow"

	wsExClientEdge = 0x00000200
	esAutoHScroll  = 0x00000080
	emSetSel       = 0x00B1
)

var (
	procPipeGetWindowTextLength = moduser32.NewProc("GetWindowTextLengthW")
	procPipeGetWindowText       = moduser32.NewProc("GetWindowTextW")
)

// PromptUpstreamPipe displays the custom-upstream setup form. The input
// accepts one or more named pipes separated by spaces or commas; saving an
// empty value clears the custom list.
func PromptUpstreamPipe(current string) (string, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	titlePtr, err := syscall.UTF16PtrFromString("Upstream Agent Setup")
	if err != nil {
		return "", false, err
	}
	classNamePtr, err := syscall.UTF16PtrFromString(upstreamPipeWindowClass)
	if err != nil {
		return "", false, err
	}

	instance, _, _ := procGetModuleHandle.Call(0)
	background, _, _ := procStatusGetSysColorBrush.Call(colorBtnFace)
	paint := func(hwnd uintptr) {
		var ps statusPaintStruct
		hdc, _, _ := procStatusBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc == 0 {
			return
		}
		defer procStatusEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

		var client statusRect
		procStatusGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&client)))
		procStatusFillRect.Call(hdc, uintptr(unsafe.Pointer(&client)), background)
		font, _, _ := procStatusGetStockObject.Call(17) // DEFAULT_GUI_FONT
		oldFont, _, _ := procStatusSelectObject.Call(hdc, font)
		procStatusSetBkMode.Call(hdc, 1)

		draw := func(text string, y int, color uintptr) {
			textPtr, err := syscall.UTF16PtrFromString(text)
			if err != nil {
				return
			}
			rect := statusRect{left: 24, top: int32(y), right: 590, bottom: int32(y + 24)}
			procStatusSetTextColor.Call(hdc, color)
			procStatusDrawText.Call(
				hdc,
				uintptr(unsafe.Pointer(textPtr)),
				uintptr(^uint32(0)),
				uintptr(unsafe.Pointer(&rect)),
				dtSingleLine|dtVCenter|dtEndEllipsis,
			)
		}
		draw("Named pipe path", 18, 0)
		draw(`Example: \\.\pipe\my-agent. Separate multiple pipes with spaces or commas.`, 45, colorNeutral)
		procStatusSelectObject.Call(hdc, oldFont)
	}

	var editWindow uintptr
	var messageLoopStarted bool
	var accepted bool
	var result string
	callback := windows.NewCallback(func(hwnd, message, wParam, lParam uintptr) uintptr {
		switch message {
		case wmClose:
			pDestroyWindow.Call(hwnd)
			return 0
		case wmDestroy:
			if messageLoopStarted {
				procStatusPostQuitMessage.Call(0)
			}
			return 0
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			paint(hwnd)
			return 0
		case wmCommand:
			switch wParam & 0xffff {
			case 1: // Save
				length, _, _ := procPipeGetWindowTextLength.Call(editWindow)
				if length > 4096 {
					length = 4096
				}
				buffer := make([]uint16, int(length)+1)
				if len(buffer) > 0 {
					procPipeGetWindowText.Call(
						editWindow,
						uintptr(unsafe.Pointer(&buffer[0])),
						uintptr(len(buffer)),
					)
				}
				result = syscall.UTF16ToString(buffer)
				accepted = true
				pDestroyWindow.Call(hwnd)
				return 0
			case 2: // Use Default
				result = ""
				accepted = true
				pDestroyWindow.Call(hwnd)
				return 0
			case 3: // Cancel
				pDestroyWindow.Call(hwnd)
				return 0
			}
		}
		value, _, _ := pDefWindowProc.Call(hwnd, message, wParam, lParam)
		return value
	})
	windowClass := &wndClassEx{
		WndProc:    callback,
		Instance:   windows.Handle(instance),
		Background: windows.Handle(background),
		ClassName:  classNamePtr,
	}
	if err := windowClass.register(); err != nil {
		return "", false, fmt.Errorf("register upstream setup window: %w", err)
	}
	defer windowClass.unregister()

	const (
		windowWidth  = 620
		windowHeight = 250
	)
	screenWidth, _, _ := procGetSystemMetrics.Call(0)
	screenHeight, _, _ := procGetSystemMetrics.Call(1)
	x := (int(screenWidth) - windowWidth) / 2
	y := (int(screenHeight) - windowHeight) / 2
	window, _, callErr := pCreateWindowEx.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsCaption|wsSysMenu|wsVisible,
		uintptr(x),
		uintptr(y),
		windowWidth,
		windowHeight,
		0,
		0,
		instance,
		0,
	)
	if window == 0 {
		if callErr == nil || callErr == syscall.Errno(0) {
			callErr = errors.New("CreateWindowExW returned a null handle")
		}
		return "", false, fmt.Errorf("create upstream setup window: %w", callErr)
	}
	defer pDestroyWindow.Call(window)

	createControl := func(className, text string, exStyle, style uintptr, x, y, width, height int, id uintptr) (uintptr, error) {
		classPtr, err := syscall.UTF16PtrFromString(className)
		if err != nil {
			return 0, err
		}
		textPtr, err := syscall.UTF16PtrFromString(text)
		if err != nil {
			return 0, err
		}
		control, _, err := pCreateWindowEx.Call(
			exStyle,
			uintptr(unsafe.Pointer(classPtr)),
			uintptr(unsafe.Pointer(textPtr)),
			style,
			uintptr(x),
			uintptr(y),
			uintptr(width),
			uintptr(height),
			window,
			id,
			instance,
			0,
		)
		if control == 0 {
			if err == nil || err == syscall.Errno(0) {
				err = errors.New("CreateWindowExW returned a null handle")
			}
			return 0, err
		}
		return control, nil
	}

	editStyle := uintptr(wsChild | wsVisible | wsTabStop | esAutoHScroll)
	editWindow, err = createControl("EDIT", current, wsExClientEdge, editStyle, 24, 80, 566, 28, 10)
	if err != nil {
		return "", false, fmt.Errorf("create upstream pipe input: %w", err)
	}
	font, _, _ := procStatusGetStockObject.Call(17) // DEFAULT_GUI_FONT
	procSendMessage.Call(editWindow, wmSetFont, font, 1)

	buttonStyle := uintptr(wsChild | wsVisible | wsTabStop)
	for _, button := range []struct {
		text     string
		x, width int
		id       uintptr
	}{
		{text: "Save", x: 330, width: 80, id: 1},
		{text: "Clear", x: 420, width: 100, id: 2},
		{text: "Cancel", x: 530, width: 60, id: 3},
	} {
		control, err := createControl("BUTTON", button.text, 0, buttonStyle, button.x, 145, button.width, 30, button.id)
		if err != nil {
			return "", false, fmt.Errorf("create upstream setup button: %w", err)
		}
		procSendMessage.Call(control, wmSetFont, font, 1)
	}

	setDialogIcon(window)
	procStatusSetWindowPos.Call(window, 0, uintptr(x), uintptr(y), windowWidth, windowHeight, swShowWindow)
	procStatusShowWindow.Call(window, swShow)
	procStatusUpdateWindow.Call(window)
	procStatusSetFocus.Call(editWindow)
	procSendMessage.Call(editWindow, emSetSel, 0, ^uintptr(0))
	forceForegroundWindow(window)

	var message struct {
		hwnd    windows.Handle
		message uint32
		wParam  uintptr
		lParam  uintptr
		time    uint32
		point   struct{ x, y int32 }
	}
	for {
		messageLoopStarted = true
		ret, _, callErr := pGetMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if ret == 0 {
			break
		}
		if ret == ^uintptr(0) {
			if callErr == nil || callErr == syscall.Errno(0) {
				callErr = errors.New("GetMessageW failed")
			}
			return "", false, fmt.Errorf("upstream setup message loop: %w", callErr)
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
	return result, accepted, nil
}
