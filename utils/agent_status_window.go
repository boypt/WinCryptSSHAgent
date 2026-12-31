package utils

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type AgentStatusRow struct {
	Name       string
	Status     string
	Detail     string
	SetupID    int
	GroupBreak bool
}

const (
	statusWindowClass = "WinCryptSSHAgentStatusWindow"

	wsOverlapped     = 0x00000000
	wsCaption        = 0x00C00000
	wsSysMenu        = 0x00080000
	wsVisible        = 0x10000000
	wsChild          = 0x40000000
	wsTabStop        = 0x00010000
	wmClose          = 0x0010
	wmDestroy        = 0x0002
	wmCommand        = 0x0111
	wmEraseBkgnd     = 0x0014
	wmPaint          = 0x000F
	wmSetFont        = 0x0030
	swShow           = 5
	swShowWindow     = 0x0040
	colorBtnFace     = 15
	color3DShadow    = 16
	colorListening   = 0x00008000 // COLORREF: dark green
	colorUnavailable = 0x000000C0 // COLORREF: dark red
	colorNeutral     = 0x00696969 // COLORREF: dim gray
	dtSingleLine     = 0x00000020
	dtVCenter        = 0x00000004
	dtEndEllipsis    = 0x00008000
)

type statusRect struct {
	left, top, right, bottom int32
}

type statusPaintStruct struct {
	hdc         windows.Handle
	erase       int32
	paint       statusRect
	restore     int32
	incremental int32
	reserved    [32]byte
}

var (
	statusGDI32                = syscall.NewLazyDLL("gdi32.dll")
	procStatusGetSysColorBrush = moduser32.NewProc("GetSysColorBrush")
	procStatusSetWindowPos     = moduser32.NewProc("SetWindowPos")
	procStatusShowWindow       = moduser32.NewProc("ShowWindow")
	procStatusUpdateWindow     = moduser32.NewProc("UpdateWindow")
	procStatusSetFocus         = moduser32.NewProc("SetFocus")
	procStatusBeginPaint       = moduser32.NewProc("BeginPaint")
	procStatusEndPaint         = moduser32.NewProc("EndPaint")
	procStatusGetClientRect    = moduser32.NewProc("GetClientRect")
	procStatusFillRect         = moduser32.NewProc("FillRect")
	procStatusDrawText         = moduser32.NewProc("DrawTextW")
	procStatusInvalidateRect   = moduser32.NewProc("InvalidateRect")
	procStatusPostQuitMessage  = moduser32.NewProc("PostQuitMessage")
	procStatusSetTextColor     = statusGDI32.NewProc("SetTextColor")
	procStatusSetBkMode        = statusGDI32.NewProc("SetBkMode")
	procStatusGetStockObject   = statusGDI32.NewProc("GetStockObject")
	procStatusSelectObject     = statusGDI32.NewProc("SelectObject")
)

// ShowAgentStatusWindow displays a native Win32 window with one row per agent
// transport. Setup actions run without closing the window and return refreshed
// rows. It uses only system APIs and blocks until the window is closed.
func ShowAgentStatusWindow(title string, rows []AgentStatusRow, onSetup func(int) []AgentStatusRow) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	classNamePtr, err := syscall.UTF16PtrFromString(statusWindowClass)
	if err != nil {
		return err
	}

	instance, _, _ := procGetModuleHandle.Call(0)
	background, _, _ := procStatusGetSysColorBrush.Call(colorBtnFace)
	separatorBrush, _, _ := procStatusGetSysColorBrush.Call(color3DShadow)
	drawText := func(hdc uintptr, text string, x, y, width, height int, color uintptr) {
		textPtr, err := syscall.UTF16PtrFromString(text)
		if err != nil {
			return
		}
		rect := statusRect{
			left:   int32(x),
			top:    int32(y),
			right:  int32(x + width),
			bottom: int32(y + height),
		}
		procStatusSetTextColor.Call(hdc, color)
		procStatusDrawText.Call(
			hdc,
			uintptr(unsafe.Pointer(textPtr)),
			uintptr(^uint32(0)),
			uintptr(unsafe.Pointer(&rect)),
			dtSingleLine|dtVCenter|dtEndEllipsis,
		)
	}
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
		procStatusSetBkMode.Call(hdc, 1) // TRANSPARENT

		drawText(hdc, "Agent", 30, 22, 300, 22, colorNeutral)
		drawText(hdc, "Status", 360, 22, 150, 22, colorNeutral)
		drawText(hdc, "Setup", 550, 22, 82, 22, colorNeutral)
		const (
			rowStart  = 62
			rowHeight = 44
		)
		rowTops := make([]int, len(rows))
		nextTop := rowStart
		for i, row := range rows {
			if row.GroupBreak {
				nextTop += 12
			}
			rowTops[i] = nextTop
			nextTop += rowHeight
		}
		for i, row := range rows {
			top := rowTops[i]
			nameY := top + 10
			if row.Detail != "" {
				nameY = top + 1
				drawText(hdc, row.Detail, 42, top+22, 300, 18, colorNeutral)
			}
			drawText(hdc, row.Name, 30, nameY, 300, 23, 0)
			color := uintptr(colorNeutral)
			switch row.Status {
			case "Listening", "Available":
				color = colorListening
			case "Unavailable":
				color = colorUnavailable
			}
			drawText(hdc, row.Status, 360, top+10, 150, 23, color)
			if i < len(rows)-1 {
				lineTop := top + 35
				if rowTops[i+1]-top > rowHeight {
					lineTop = top + rowHeight + 5
				}
				line := statusRect{
					left:   28,
					top:    int32(lineTop),
					right:  660,
					bottom: int32(lineTop + 1),
				}
				procStatusFillRect.Call(hdc, uintptr(unsafe.Pointer(&line)), separatorBrush)
			}
		}
		footerY := nextTop + 6
		drawText(hdc, "SecureCRT uses the active named-pipe endpoint.", 30, footerY, 430, 22, colorNeutral)
		procStatusSelectObject.Call(hdc, oldFont)
	}
	messageLoopStarted := false
	setupControlIDs := make(map[uintptr]int, len(rows))
	pendingSetupID := 0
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
		case wmCommand:
			controlID := wParam & 0xffff
			if controlID == 1 {
				pDestroyWindow.Call(hwnd)
				return 0
			}
			if setupID, ok := setupControlIDs[controlID]; ok {
				pendingSetupID = setupID
				return 0
			}
		case wmEraseBkgnd:
			return 1
		case wmPaint:
			paint(hwnd)
			return 0
		}
		result, _, _ := pDefWindowProc.Call(hwnd, message, wParam, lParam)
		return result
	})

	class := &wndClassEx{
		WndProc:    callback,
		Instance:   windows.Handle(instance),
		Background: windows.Handle(background),
		ClassName:  classNamePtr,
	}
	if err := class.register(); err != nil {
		return fmt.Errorf("register status window class: %w", err)
	}
	defer class.unregister()

	const (
		windowWidth  = 700
		windowHeight = 560
	)
	screenWidth, _, _ := procGetSystemMetrics.Call(0)
	screenHeight, _, _ := procGetSystemMetrics.Call(1)
	x := (int(screenWidth) - windowWidth) / 2
	y := (int(screenHeight) - windowHeight) / 2
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsVisible)
	hwnd, _, createErr := pCreateWindowEx.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		uintptr(x),
		uintptr(y),
		windowWidth,
		windowHeight,
		0,
		0,
		instance,
		0,
	)
	if hwnd == 0 {
		if createErr == nil || createErr == syscall.Errno(0) {
			createErr = errors.New("CreateWindowExW returned a null handle")
		}
		return fmt.Errorf("create status window: %w", createErr)
	}
	defer pDestroyWindow.Call(hwnd)

	font, _, _ := procStatusGetStockObject.Call(17) // DEFAULT_GUI_FONT
	createButton := func(text string, x, y, width, height int, id uintptr) error {
		buttonClass, err := syscall.UTF16PtrFromString("BUTTON")
		if err != nil {
			return err
		}
		buttonText, err := syscall.UTF16PtrFromString(text)
		if err != nil {
			return err
		}
		button, _, callErr := pCreateWindowEx.Call(
			0,
			uintptr(unsafe.Pointer(buttonClass)),
			uintptr(unsafe.Pointer(buttonText)),
			wsChild|wsVisible|wsTabStop,
			uintptr(x),
			uintptr(y),
			uintptr(width),
			uintptr(height),
			hwnd,
			id,
			instance,
			0,
		)
		if button == 0 {
			if callErr == nil || callErr == syscall.Errno(0) {
				callErr = errors.New("CreateWindowExW returned a null handle")
			}
			return callErr
		}
		procSendMessage.Call(button, wmSetFont, font, 1)
		return nil
	}
	const (
		rowStart  = 62
		rowHeight = 44
	)
	nextTop := rowStart
	for i, row := range rows {
		if row.GroupBreak {
			nextTop += 12
		}
		if row.SetupID != 0 {
			controlID := uintptr(100 + i)
			setupControlIDs[controlID] = row.SetupID
			top := nextTop
			if err := createButton("Setup", 550, top+6, 82, 28, controlID); err != nil {
				return fmt.Errorf("create %s setup button: %w", row.Name, err)
			}
		}
		nextTop += rowHeight
	}
	if err := createButton("Close", 580, 476, 80, 30, 1); err != nil {
		return fmt.Errorf("create close button: %w", err)
	}

	setDialogIcon(hwnd)
	procStatusSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), windowWidth, windowHeight, swShowWindow)
	procStatusShowWindow.Call(hwnd, swShow)
	procStatusUpdateWindow.Call(hwnd)
	procStatusSetFocus.Call(hwnd)
	forceForegroundWindow(hwnd)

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
			return fmt.Errorf("status window message loop: %w", callErr)
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
		if pendingSetupID != 0 {
			setupID := pendingSetupID
			pendingSetupID = 0
			if onSetup != nil {
				rows = onSetup(setupID)
				procStatusInvalidateRect.Call(hwnd, 0, 1)
				procStatusUpdateWindow.Call(hwnd)
				forceForegroundWindow(hwnd)
			}
		}
	}
	return nil
}

// FormatAgentStatusRows is used only if the native status window cannot be
// created, so the caller can still fall back to a plain system dialog.
func FormatAgentStatusRows(rows []AgentStatusRow) string {
	var b strings.Builder
	for i, row := range rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s: %s", row.Name, row.Status)
		if row.Detail != "" {
			fmt.Fprintf(&b, " (%s)", row.Detail)
		}
	}
	return b.String()
}
