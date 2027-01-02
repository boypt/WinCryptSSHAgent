package utils

import (
	"errors"
	"fmt"
	"hash/fnv"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type AgentStatusRow struct {
	Name       string
	Status     string
	Detail     string
	HelpText   string
	SetupID    int
	SetupLabel string // optional Setup button label; empty means "Setup"
	CheckBox   bool
	CheckLabel string
	Checked    bool
	Disabled   bool
	GroupBreak bool
}

// Row-list windows are singletons per title (Agent Status, Settings, Key
// Manager): each registers its own window class derived from the title,
// because its WndProc is a closure over per-window state and RegisterClassEx
// fails while the same class is still registered. A second open for a title
// that is already showing raises the existing window instead.
var (
	statusWindowMu   sync.Mutex
	statusWindowOpen = map[string]uintptr{} // title -> hwnd (0 while creating)
)

func claimStatusWindow(title string) (existing uintptr, claimed bool) {
	statusWindowMu.Lock()
	defer statusWindowMu.Unlock()
	if hwnd, ok := statusWindowOpen[title]; ok {
		return hwnd, false
	}
	statusWindowOpen[title] = 0
	return 0, true
}

func releaseStatusWindow(title string) {
	statusWindowMu.Lock()
	defer statusWindowMu.Unlock()
	delete(statusWindowOpen, title)
}

// RaiseRowListWindow brings the already-open row-list window titled title
// to the foreground (restoring it if minimized). It reports false when no
// such window is open.
func RaiseRowListWindow(title string) bool {
	statusWindowMu.Lock()
	hwnd, ok := statusWindowOpen[title]
	statusWindowMu.Unlock()
	if !ok || hwnd == 0 {
		return false
	}
	procStatusShowWindow.Call(hwnd, swRestore)
	forceForegroundWindow(hwnd)
	return true
}

func setStatusWindowHwnd(title string, hwnd uintptr) {
	statusWindowMu.Lock()
	defer statusWindowMu.Unlock()
	if _, ok := statusWindowOpen[title]; ok {
		statusWindowOpen[title] = hwnd
	}
}

const (
	statusWindowClass = "WinCryptSSHAgentStatusWindow"

	statusCloseButtonID = 1

	wsOverlapped     = 0x00000000
	wsCaption        = 0x00C00000
	wsSysMenu        = 0x00080000
	wsVisible        = 0x10000000
	wsChild          = 0x40000000
	wsTabStop        = 0x00010000
	bsAutoCheckBox   = 0x00000003
	bmGetCheck       = 0x00F0
	bmSetCheck       = 0x00F1
	bstChecked       = 1
	wmClose          = 0x0010
	wmKeyDown        = 0x0100
	vkEscape         = 0x1B
	wmMouseWheel     = 0x020A
	wmTimer          = 0x0113
	tpmReturnCmd     = 0x0100
	tpmBottomAlign   = 0x0020
	mfString         = 0x0000
	wmDestroy        = 0x0002
	wmCommand        = 0x0111
	wmVScroll        = 0x0115
	wsVScroll        = 0x00200000
	sbVert           = 1
	sbLineUp         = 0
	sbLineDown       = 1
	sbPageUp         = 2
	sbPageDown       = 3
	sbThumbPosition  = 4
	sbThumbTrack     = 5
	sifRange         = 0x0001
	sifPage          = 0x0002
	sifPos           = 0x0004
	sifTrackPos      = 0x0010
	wmEraseBkgnd     = 0x0014
	wmPaint          = 0x000F
	wmSetFont        = 0x0030
	swShow           = 5
	swRestore        = 9
	swHide           = 0
	swShowWindow     = 0x0040
	colorBtnFace     = 15
	color3DShadow    = 16
	colorListening   = 0x00008000 // COLORREF: dark green
	colorUnavailable = 0x000000C0 // COLORREF: dark red
	colorNeutral     = 0x00696969 // COLORREF: dim gray
	dtSingleLine     = 0x00000020
	dtVCenter        = 0x00000004
	dtEndEllipsis    = 0x00008000
	dtWordBreak      = 0x00000010
	dtNoPrefix       = 0x00000100
)

type statusRect struct {
	left, top, right, bottom int32
}

type statusToolInfo struct {
	size     uint32
	flags    uint32
	hwnd     uintptr
	id       uintptr
	rect     statusRect
	instance uintptr
	text     *uint16
	lParam   uintptr
	reserved uintptr
}

type scrollInfo struct {
	size     uint32
	mask     uint32
	min      int32
	max      int32
	page     uint32
	pos      int32
	trackPos int32
}

type logFontW struct {
	height         int32
	width          int32
	escapement     int32
	orientation    int32
	weight         int32
	italic         byte
	underline      byte
	strikeOut      byte
	charSet        byte
	outPrecision   byte
	clipPrecision  byte
	quality        byte
	pitchAndFamily byte
	faceName       [32]uint16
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
	statusGDI32                   = syscall.NewLazyDLL("gdi32.dll")
	procStatusGetSysColorBrush    = moduser32.NewProc("GetSysColorBrush")
	procStatusEnableWindow        = moduser32.NewProc("EnableWindow")
	procStatusIsChild             = moduser32.NewProc("IsChild")
	procStatusSetWindowPos        = moduser32.NewProc("SetWindowPos")
	procStatusShowWindow          = moduser32.NewProc("ShowWindow")
	procStatusUpdateWindow        = moduser32.NewProc("UpdateWindow")
	procStatusSetFocus            = moduser32.NewProc("SetFocus")
	procStatusBeginPaint          = moduser32.NewProc("BeginPaint")
	procStatusEndPaint            = moduser32.NewProc("EndPaint")
	procStatusGetClientRect       = moduser32.NewProc("GetClientRect")
	procStatusFillRect            = moduser32.NewProc("FillRect")
	procStatusDrawText            = moduser32.NewProc("DrawTextW")
	procStatusInvalidateRect      = moduser32.NewProc("InvalidateRect")
	procStatusSetTimer            = moduser32.NewProc("SetTimer")
	procStatusCreatePopupMenu     = moduser32.NewProc("CreatePopupMenu")
	procStatusAppendMenuW         = moduser32.NewProc("AppendMenuW")
	procStatusTrackPopupMenuEx    = moduser32.NewProc("TrackPopupMenuEx")
	procStatusDestroyMenu         = moduser32.NewProc("DestroyMenu")
	procStatusGetWindowRect       = moduser32.NewProc("GetWindowRect")
	procStatusGetDlgItem          = moduser32.NewProc("GetDlgItem")
	procStatusPostQuitMessage     = moduser32.NewProc("PostQuitMessage")
	procStatusCreateFontIndirectW = statusGDI32.NewProc("CreateFontIndirectW")
	procStatusDeleteObject        = statusGDI32.NewProc("DeleteObject")
	procGetDpiForWindow           = moduser32.NewProc("GetDpiForWindow")
	procMulDiv                    = modkernel32.NewProc("MulDiv")
	procSetScrollInfo             = moduser32.NewProc("SetScrollInfo")
	procGetScrollInfo             = moduser32.NewProc("GetScrollInfo")
	procStatusSetTextColor        = statusGDI32.NewProc("SetTextColor")
	procStatusSetBkMode           = statusGDI32.NewProc("SetBkMode")
	procStatusGetStockObject      = statusGDI32.NewProc("GetStockObject")
	procStatusSelectObject        = statusGDI32.NewProc("SelectObject")
	statusComctl32                = syscall.NewLazyDLL("comctl32.dll")
	procStatusInitCommonCtrls     = statusComctl32.NewProc("InitCommonControlsEx")
)

const (
	statusToolTipsClass = "tooltips_class32"
	statusToolPopup     = 0x80000000
	statusToolTopmost   = 0x00000008
	statusToolAlways    = 0x00000001
	statusToolNoPrefix  = 0x00000002
	statusToolSubclass  = 0x00000010
	statusToolAdd       = 0x0432 // TTM_ADDTOOLW
	statusToolSetDelay  = 0x0403 // TTM_SETDELAYTIME
	statusToolMaxWidth  = 0x0418 // TTM_SETMAXTIPWIDTH
	statusToolInitial   = 3      // TTDT_INITIAL
)

func createAgentStatusTooltips(hwnd, instance, font uintptr, rows []AgentStatusRow, rowTops []int) (uintptr, [][]uint16) {
	type initCommonControlsEx struct {
		size uint32
		icc  uint32
	}
	init := initCommonControlsEx{
		size: uint32(unsafe.Sizeof(initCommonControlsEx{})),
		icc:  0x000000ff, // ICC_WIN95_CLASSES includes the tooltip control.
	}
	initialized, _, _ := procStatusInitCommonCtrls.Call(uintptr(unsafe.Pointer(&init)))
	runtime.KeepAlive(&init)
	if initialized == 0 {
		return 0, nil
	}

	className, err := syscall.UTF16PtrFromString(statusToolTipsClass)
	if err != nil {
		return 0, nil
	}
	tooltip, _, _ := pCreateWindowEx.Call(
		statusToolTopmost,
		uintptr(unsafe.Pointer(className)),
		0,
		statusToolPopup|statusToolAlways|statusToolNoPrefix,
		0,
		0,
		0,
		0,
		hwnd,
		0,
		instance,
		0,
	)
	if tooltip == 0 {
		return 0, nil
	}
	if font != 0 {
		procSendMessage.Call(tooltip, wmSetFont, font, 1)
	}
	procSendMessage.Call(tooltip, statusToolMaxWidth, 0, 360)
	procSendMessage.Call(tooltip, statusToolSetDelay, statusToolInitial, 500)

	tooltipTexts := make([][]uint16, 0, len(rows))
	for i, row := range rows {
		if row.HelpText == "" || i >= len(rowTops) {
			continue
		}
		top := rowTops[i]
		text, err := syscall.UTF16FromString(row.HelpText)
		if err == nil {
			tooltipTexts = append(tooltipTexts, text)
			tool := statusToolInfo{
				size:     uint32(unsafe.Sizeof(statusToolInfo{})),
				flags:    statusToolSubclass,
				hwnd:     hwnd,
				id:       uintptr(i + 1),
				rect:     statusRect{left: 28, top: int32(top), right: 660, bottom: int32(top + 44)},
				instance: 0,
				text:     &tooltipTexts[len(tooltipTexts)-1][0],
			}
			procSendMessage.Call(tooltip, statusToolAdd, 0, uintptr(unsafe.Pointer(&tool)))
			runtime.KeepAlive(&tool)
		}
	}
	return tooltip, tooltipTexts
}

// RowWindowMenuItem is one entry of a RowWindowButton's popup submenu; the
// selected item's ID is reported through RowListWindow.OnSetup.
type RowWindowMenuItem struct {
	ID    int
	Label string
}

// RowWindowButton is an extra action button at the bottom of a row-list
// window; clicks are reported through RowListWindow.OnSetup with Button.ID.
// When Menu is non-empty, clicking shows a popup menu above the button and
// the selected item's ID is reported instead.
type RowWindowButton struct {
	ID    int
	Label string
	Width int // 0 defaults to 140
	Menu  []RowWindowMenuItem
}

// RowListWindow describes a native Win32 row-list window: painted rows with a
// per-row rightmost action (Setup button or checkbox), optional bottom-left
// buttons, and callbacks that return refreshed rows plus a footer message
// (empty message keeps the current footer text).
type RowListWindow struct {
	Title   string
	Headers []string // column headers at x=30, 360, 550; missing entries are skipped
	Footer  string
	Height  int // 0 = auto-fit rows, capped at 90% of screen height (then scrollable)
	Rows    []AgentStatusRow
	Buttons []RowWindowButton
	OnSetup func(id int) ([]AgentStatusRow, string)
	OnCheck func(id int, checked bool) ([]AgentStatusRow, string)
	// OnTimer, when set, fires every 500ms on the window loop thread; it
	// returns refreshed rows, a footer message, and whether anything changed.
	OnTimer func() ([]AgentStatusRow, string, bool)
}

// showButtonMenu pops up the submenu for a bottom button above the button
// and returns the selected item ID (0 when cancelled).
func showButtonMenu(hwnd, controlID uintptr, items []RowWindowMenuItem) int {
	var rect statusRect
	if btnHwnd, _, _ := procStatusGetDlgItem.Call(hwnd, controlID); btnHwnd != 0 {
		procStatusGetWindowRect.Call(btnHwnd, uintptr(unsafe.Pointer(&rect)))
	}
	menu, _, _ := procStatusCreatePopupMenu.Call()
	if menu == 0 {
		return 0
	}
	defer procStatusDestroyMenu.Call(menu)
	for _, item := range items {
		labelPtr, err := windows.UTF16PtrFromString(item.Label)
		if err != nil {
			continue
		}
		procStatusAppendMenuW.Call(menu, mfString, uintptr(item.ID), uintptr(unsafe.Pointer(labelPtr)))
	}
	selected, _, _ := procStatusTrackPopupMenuEx.Call(
		menu, tpmReturnCmd|tpmBottomAlign, uintptr(rect.left), uintptr(rect.top), hwnd, 0)
	return int(selected)
}

// ShowRowListWindow displays a native Win32 row-list window. It uses only
// system APIs and blocks until closed. One window per Title may be open at a
// time; a duplicate open raises the existing window and returns nil.
func ShowRowListWindow(cfg RowListWindow) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	title := cfg.Title
	if _, claimed := claimStatusWindow(title); !claimed {
		RaiseRowListWindow(title)
		return nil
	}
	defer releaseStatusWindow(title)
	rows := cfg.Rows
	footerText := cfg.Footer
	onSetup := cfg.OnSetup
	onCheck := cfg.OnCheck

	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	titleHash := fnv.New32a()
	_, _ = titleHash.Write([]byte(title))
	classNamePtr, err := syscall.UTF16PtrFromString(
		fmt.Sprintf("%s#%x", statusWindowClass, titleHash.Sum32()))
	if err != nil {
		return err
	}

	const (
		layoutShift = 8
		rowStart    = 62 - layoutShift
		rowHeight   = 44
	)
	// rowHeightOf grows rows whose Detail carries multiple lines (one pipe
	// per line for the custom-upstream row).
	rowHeightOf := func(r AgentStatusRow) int {
		if lines := strings.Count(r.Detail, "\n") + 1; lines > 1 {
			return rowHeight + (lines-1)*16
		}
		return rowHeight
	}
	computeTops := func(rs []AgentStatusRow, offset int) []int {
		tops := make([]int, len(rs))
		next := rowStart
		for i, r := range rs {
			if r.GroupBreak {
				next += 12
			}
			tops[i] = next
			next += rowHeightOf(r)
		}
		if offset > 0 && offset < len(tops) {
			base := tops[offset]
			for i := range tops {
				tops[i] += rowStart - base
			}
		}
		return tops
	}

	const windowWidth = 700
	screenWidth, _, _ := procGetSystemMetrics.Call(0)
	screenHeight, _, _ := procGetSystemMetrics.Call(1)
	windowHeight := cfg.Height
	if windowHeight == 0 {
		tops := computeTops(rows, 0)
		contentBottom := rowStart
		if len(tops) > 0 {
			contentBottom = tops[len(tops)-1] + rowHeightOf(rows[len(rows)-1])
		}
		windowHeight = contentBottom + 128 + layoutShift
		if cap := int(screenHeight) * 9 / 10; windowHeight > cap {
			windowHeight = cap
		}
		if windowHeight < 340 {
			windowHeight = 340
		}
	}
	buttonY := windowHeight - 84 - layoutShift
	// Rows must end above the footer/buttons band (footer text starts at
	// windowHeight-112-layoutShift when buttons are present or scrolled). A row
	// starting at the limit occupies up to top+40 including its separator.
	maxRowTop := func() int { return windowHeight - 156 - layoutShift }
	maxScrollOffset := func(rs []AgentStatusRow) int {
		if len(rs) == 0 {
			return 0
		}
		if computeTops(rs, 0)[len(rs)-1] <= maxRowTop() {
			return 0
		}
		for k := 1; k < len(rs); k++ {
			if computeTops(rs, k)[len(rs)-1] <= maxRowTop() {
				return k
			}
		}
		return len(rs) - 1
	}
	scrollOffset := 0
	scrollPage := (maxRowTop()-rowStart)/rowHeight + 1
	if scrollPage < 1 {
		scrollPage = 1
	}
	var uiFont uintptr     // Segoe UI font for window text, set after window creation
	var detailFont uintptr // smaller font for row Detail lines, set after window creation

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
	drawTextMulti := func(hdc uintptr, text string, x, y, width, height int, color uintptr) {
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
			dtWordBreak|dtNoPrefix,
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
		font, _, _ := procStatusGetStockObject.Call(17) // DEFAULT_GUI_FONT fallback
		if uiFont != 0 {
			font = uiFont
		}
		oldFont, _, _ := procStatusSelectObject.Call(hdc, font)
		procStatusSetBkMode.Call(hdc, 1) // TRANSPARENT

		headerX := []int{30, 350, 550}
		headerW := []int{300, 185, 82}
		for i, header := range cfg.Headers {
			if i < len(headerX) && header != "" {
				drawText(hdc, header, headerX[i], 22-layoutShift, headerW[i], 22, colorNeutral)
			}
		}
		rowTops := computeTops(rows, scrollOffset)
		nextTop := rowStart
		if len(rowTops) > 0 {
			nextTop = rowTops[len(rowTops)-1] + rowHeightOf(rows[len(rows)-1])
		}
		for i, row := range rows {
			if i < scrollOffset {
				continue
			}
			top := rowTops[i]
			if top > maxRowTop() {
				continue
			}
			nameY := top + 10
			if row.Detail != "" {
				nameY = top + 1
				if detailFont != 0 {
					procStatusSelectObject.Call(hdc, detailFont)
				}
				if lines := strings.Count(row.Detail, "\n") + 1; lines > 1 {
					drawTextMulti(hdc, row.Detail, 42, top+20, 300, lines*16, colorNeutral)
				} else {
					drawText(hdc, row.Detail, 42, top+20, 300, 18, colorNeutral)
				}
				if detailFont != 0 {
					procStatusSelectObject.Call(hdc, font)
				}
			}
			nameColor := uintptr(0)
			if row.Disabled {
				nameColor = colorNeutral
			}
			drawText(hdc, row.Name, 30, nameY, 300, 23, nameColor)
			color := uintptr(colorNeutral)
			switch {
			case row.Status == "Listening" || row.Status == "Available" || strings.HasSuffix(row.Status, "· Available") || strings.HasSuffix(row.Status, "Loaded"):
				color = colorListening
			case row.Status == "Unavailable" || strings.HasSuffix(row.Status, "· Unavailable") || strings.HasSuffix(row.Status, "Blocked"):
				color = colorUnavailable
			}
			if source, state, found := strings.Cut(row.Status, " · "); found {
				// Two-line status: source on the name line, state (colored)
				// on the Detail line, mirroring the left columns.
				drawText(hdc, source, 350, top+1, 185, 18, colorNeutral)
				drawText(hdc, state, 350, top+22, 185, 18, color)
			} else {
				drawText(hdc, row.Status, 350, top+10, 185, 23, color)
			}
			if i < len(rows)-1 {
				// Uniform separator just below the row's text block; the
				// previous +35/+49 split struck through Detail lines of
				// rows not followed by a group break.
				lineTop := top + rowHeightOf(row) - 5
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
		if len(cfg.Buttons) > 0 || scrollOffset > 0 {
			footerY = buttonY - 28
		}
		if footerText != "" {
			drawText(hdc, footerText, 30, footerY, 560, 22, colorNeutral)
		}
		procStatusSelectObject.Call(hdc, oldFont)
	}
	messageLoopStarted := false
	setupControlIDs := make(map[uintptr]int, len(rows))  // controlID -> action ID (Setup buttons / extra buttons)
	checkControlIDs := make(map[uintptr]int, len(rows))  // controlID -> action ID (checkboxes)
	checkControlRows := make(map[uintptr]int, len(rows)) // controlID -> row index
	checkBoxes := make(map[int]uintptr, len(rows))       // row index -> checkbox hwnd
	setupButtons := make(map[int]uintptr, len(rows))     // row index -> Setup button hwnd
	buttonMenus := make(map[uintptr][]RowWindowMenuItem) // controlID -> popup submenu items
	pendingSetupID := 0
	pendingCheckRow := 0
	pendingCheckID := 0
	pendingChecked := false
	hasPendingCheck := false
	pendingScroll := 0
	pendingScrollTo := 0
	hasPendingScrollTo := false
	pendingTimer := false
	callback := windows.NewCallback(func(hwnd, message, wParam, lParam uintptr) uintptr {
		switch message {
		case wmClose:
			pDestroyWindow.Call(hwnd)
			return 0
		case wmTimer:
			pendingTimer = true
			return 0
		case wmMouseWheel:
			delta := int16(wParam >> 16)
			if delta > 0 {
				pendingScroll -= 3
			} else if delta < 0 {
				pendingScroll += 3
			}
			return 0
		case wmVScroll:
			switch wParam & 0xffff {
			case sbLineUp:
				pendingScroll--
			case sbLineDown:
				pendingScroll++
			case sbPageUp:
				pendingScroll -= scrollPage
			case sbPageDown:
				pendingScroll += scrollPage
			case sbThumbPosition, sbThumbTrack:
				var si scrollInfo
				si.size = uint32(unsafe.Sizeof(si))
				si.mask = sifTrackPos
				if ret, _, _ := procGetScrollInfo.Call(hwnd, sbVert, uintptr(unsafe.Pointer(&si))); ret != 0 {
					pendingScrollTo = int(si.trackPos)
					hasPendingScrollTo = true
				}
			}
			return 0
		case wmDestroy:
			if messageLoopStarted {
				procStatusPostQuitMessage.Call(0)
			}
			return 0
		case wmCommand:
			controlID := wParam & 0xffff
			switch controlID {
			case statusCloseButtonID:
				pDestroyWindow.Call(hwnd)
				return 0
			}
			if rowIdx, ok := checkControlRows[controlID]; ok {
				check, _, _ := procSendMessage.Call(checkBoxes[rowIdx], bmGetCheck, 0, 0)
				pendingCheckRow = rowIdx
				pendingCheckID = checkControlIDs[controlID]
				pendingChecked = check == bstChecked
				hasPendingCheck = true
				return 0
			}
			if setupID, ok := setupControlIDs[controlID]; ok {
				if menu, isMenu := buttonMenus[controlID]; isMenu {
					if itemID := showButtonMenu(hwnd, controlID, menu); itemID != 0 {
						pendingSetupID = itemID
					}
					return 0
				}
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

	x := (int(screenWidth) - windowWidth) / 2
	y := (int(screenHeight) - windowHeight) / 2
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsVisible)
	if maxScrollOffset(rows) > 0 {
		style |= wsVScroll
	}
	hwnd, _, createErr := pCreateWindowEx.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		style,
		uintptr(x),
		uintptr(y),
		windowWidth,
		uintptr(windowHeight),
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
	setStatusWindowHwnd(title, hwnd)
	defer func() {
		pDestroyWindow.Call(hwnd)
		if detailFont != 0 {
			procStatusDeleteObject.Call(detailFont)
		}
		if uiFont != 0 {
			procStatusDeleteObject.Call(uiFont)
		}
	}()

	// Use Segoe UI throughout the window and a smaller monospace font for gray fingerprints.
	if dpi, _, _ := procGetDpiForWindow.Call(hwnd); dpi > 0 {
		if scaled, _, _ := procMulDiv.Call(9, dpi, 72); scaled > 0 {
			face, _ := syscall.UTF16FromString("Segoe UI")
			lf := logFontW{height: -int32(scaled)}
			copy(lf.faceName[:], face)
			uiFont, _, _ = procStatusCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
			runtime.KeepAlive(&lf)
		}
		if scaled, _, _ := procMulDiv.Call(7, dpi, 72); scaled > 0 {
			face, _ := syscall.UTF16FromString("Consolas")
			lf := logFontW{height: -int32(scaled)}
			copy(lf.faceName[:], face)
			detailFont, _, _ = procStatusCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
			runtime.KeepAlive(&lf)
		}
	}
	updateScrollInfo := func() {
		var si scrollInfo
		si.size = uint32(unsafe.Sizeof(si))
		si.mask = sifRange | sifPage | sifPos
		if len(rows) > 0 {
			si.max = int32(len(rows) - 1)
		}
		si.page = uint32(scrollPage)
		si.pos = int32(scrollOffset)
		procSetScrollInfo.Call(hwnd, sbVert, uintptr(unsafe.Pointer(&si)), 1)
		runtime.KeepAlive(&si)
	}
	afterRefresh := func() {
		if max := maxScrollOffset(rows); scrollOffset > max {
			scrollOffset = max
		}
		if scrollOffset < 0 {
			scrollOffset = 0
		}
		updateScrollInfo()
	}
	if maxScrollOffset(rows) > 0 {
		updateScrollInfo()
	}

	currentTooltip, tooltipTexts := createAgentStatusTooltips(hwnd, instance, uiFont, rows, computeTops(rows, 0))
	defer func() {
		runtime.KeepAlive(tooltipTexts)
		if currentTooltip != 0 {
			pDestroyWindow.Call(currentTooltip)
		}
	}()

	controlFont, _, _ := procStatusGetStockObject.Call(17) // DEFAULT_GUI_FONT fallback
	if uiFont != 0 {
		controlFont = uiFont
	}
	createButton := func(text string, x, y, width, height int, id uintptr, rowIdx int) error {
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
		if rowIdx >= 0 {
			setupButtons[rowIdx] = button
		}
		procSendMessage.Call(button, wmSetFont, controlFont, 1)
		return nil
	}
	createCheckBox := func(text string, x, y, width, height int, checked bool, rowIdx int) error {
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
			wsChild|wsVisible|wsTabStop|bsAutoCheckBox,
			uintptr(x),
			uintptr(y),
			uintptr(width),
			uintptr(height),
			hwnd,
			uintptr(200+rowIdx),
			instance,
			0,
		)
		if button == 0 {
			if callErr == nil || callErr == syscall.Errno(0) {
				callErr = errors.New("CreateWindowExW returned a null handle")
			}
			return callErr
		}
		controlID := uintptr(200 + rowIdx)
		checkControlIDs[controlID] = rows[rowIdx].SetupID
		checkControlRows[controlID] = rowIdx
		checkBoxes[rowIdx] = button
		procSendMessage.Call(button, wmSetFont, controlFont, 1)
		checkState := uintptr(0)
		if checked {
			checkState = bstChecked
		}
		procSendMessage.Call(button, bmSetCheck, checkState, 0)
		enabled := uintptr(1)
		if rows[rowIdx].Disabled {
			enabled = 0
		}
		procStatusEnableWindow.Call(button, enabled)
		return nil
	}
	repositionRowControls := func() {
		tops := computeTops(rows, scrollOffset)
		place := func(hwnd uintptr, idx int, active bool) {
			if !active || idx < scrollOffset || idx >= len(rows) || tops[idx] > maxRowTop() {
				procStatusShowWindow.Call(hwnd, swHide)
				return
			}
			procStatusSetWindowPos.Call(hwnd, 0, uintptr(550), uintptr(tops[idx]+6), 0, 0, uintptr(0x0041))
			procStatusShowWindow.Call(hwnd, swShow)
		}
		for idx, control := range setupButtons {
			active := idx < len(rows) && rows[idx].SetupID != 0
			place(control, idx, active)
		}
		for idx, control := range checkBoxes {
			active := idx < len(rows) && rows[idx].CheckBox
			place(control, idx, active)
		}
	}
	replaceTooltips := func() {
		if currentTooltip != 0 {
			pDestroyWindow.Call(currentTooltip)
			currentTooltip = 0
		}
		currentTooltip, tooltipTexts = createAgentStatusTooltips(hwnd, instance, uiFont, rows, computeTops(rows, scrollOffset))
	}
	ensureRowControls := func() error {
		tops := computeTops(rows, scrollOffset)
		for i, row := range rows {
			if row.CheckBox {
				if _, ok := checkBoxes[i]; !ok {
					if err := createCheckBox(row.CheckLabel, 550, tops[i]+6, 100, 28, row.Checked, i); err != nil {
						return fmt.Errorf("create %s checkbox: %w", row.Name, err)
					}
				}
				controlID := uintptr(200 + i)
				checkControlIDs[controlID] = row.SetupID
				checkControlRows[controlID] = i
				checkState := uintptr(0)
				if row.Checked {
					checkState = bstChecked
				}
				procSendMessage.Call(checkBoxes[i], bmSetCheck, checkState, 0)
				enabled := uintptr(1)
				if row.Disabled {
					enabled = 0
				}
				procStatusEnableWindow.Call(checkBoxes[i], enabled)
			} else if row.SetupID != 0 {
				controlID := uintptr(100 + i)
				setupControlIDs[controlID] = row.SetupID
				if _, ok := setupButtons[i]; !ok {
					label := row.SetupLabel
					if label == "" {
						label = "Setup"
					}
					if err := createButton(label, 550, tops[i]+6, 82, 28, controlID, i); err != nil {
						return fmt.Errorf("create %s setup button: %w", row.Name, err)
					}
				}
			}
		}
		repositionRowControls()
		return nil
	}
	if err := ensureRowControls(); err != nil {
		return err
	}
	nextButtonX := 24
	for i, button := range cfg.Buttons {
		width := button.Width
		if width <= 0 {
			width = 140
		}
		controlID := uintptr(1000 + i)
		setupControlIDs[controlID] = button.ID
		if len(button.Menu) > 0 {
			buttonMenus[controlID] = button.Menu
		}
		if err := createButton(button.Label, nextButtonX, buttonY, width, 28, controlID, -1); err != nil {
			return fmt.Errorf("create %s button: %w", button.Label, err)
		}
		nextButtonX += width + 10
	}
	closeX := 590
	if maxScrollOffset(rows) > 0 {
		// Keep Close clear of the vertical scrollbar at the right edge.
		if cxVScroll, _, _ := procGetSystemMetrics.Call(2); cxVScroll > 0 {
			closeX -= int(cxVScroll)
		}
	}
	if err := createButton("Close", closeX, buttonY, 80, 30, statusCloseButtonID, -1); err != nil {
		return fmt.Errorf("create close button: %w", err)
	}

	setDialogIcon(hwnd)
	procStatusSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), windowWidth, uintptr(windowHeight), swShowWindow)
	procStatusShowWindow.Call(hwnd, swShow)
	procStatusUpdateWindow.Call(hwnd)
	procStatusSetFocus.Call(hwnd)
	forceForegroundWindow(hwnd)
	if cfg.OnTimer != nil {
		procStatusSetTimer.Call(hwnd, 2, 500, 0)
	}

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
		if message.message == wmKeyDown && message.wParam == vkEscape {
			target := uintptr(message.hwnd)
			if target == hwnd {
				pDestroyWindow.Call(hwnd)
				continue
			}
			if target != 0 {
				if isChild, _, _ := procStatusIsChild.Call(hwnd, target); isChild != 0 {
					pDestroyWindow.Call(hwnd)
					continue
				}
			}
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&message)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
		if hasPendingScrollTo || pendingScroll != 0 {
			newOffset := scrollOffset + pendingScroll
			if hasPendingScrollTo {
				newOffset = pendingScrollTo
				hasPendingScrollTo = false
			}
			pendingScroll = 0
			if max := maxScrollOffset(rows); newOffset > max {
				newOffset = max
			}
			if newOffset < 0 {
				newOffset = 0
			}
			if newOffset != scrollOffset {
				scrollOffset = newOffset
				repositionRowControls()
				replaceTooltips()
				updateScrollInfo()
				procStatusInvalidateRect.Call(hwnd, 0, 1)
				procStatusUpdateWindow.Call(hwnd)
			}
		}
		if pendingTimer {
			pendingTimer = false
			if cfg.OnTimer != nil {
				newRows, msg, changed := cfg.OnTimer()
				if changed {
					rows = newRows
					if msg != "" {
						footerText = msg
					}
					if err := ensureRowControls(); err != nil && footerText == "" {
						footerText = err.Error()
					}
					afterRefresh()
					replaceTooltips()
					repositionRowControls()
					procStatusInvalidateRect.Call(hwnd, 0, 1)
					procStatusUpdateWindow.Call(hwnd)
				}
			}
		}
		if hasPendingCheck {
			rowIdx, id, checked := pendingCheckRow, pendingCheckID, pendingChecked
			hasPendingCheck = false
			if onCheck != nil {
				var msg string
				rows, msg = onCheck(id, checked)
				if msg != "" {
					footerText = msg
				}
			}
			if rowIdx < len(rows) {
				if checkbox, ok := checkBoxes[rowIdx]; ok {
					checkState := uintptr(0)
					if rows[rowIdx].Checked {
						checkState = bstChecked
					}
					procSendMessage.Call(checkbox, bmSetCheck, checkState, 0)
				}
			}
			if err := ensureRowControls(); err != nil && footerText == "" {
				footerText = err.Error()
			}
			afterRefresh()
			replaceTooltips()
			repositionRowControls()
			procStatusInvalidateRect.Call(hwnd, 0, 1)
			procStatusUpdateWindow.Call(hwnd)
			forceForegroundWindow(hwnd)
		} else if pendingSetupID != 0 {
			setupID := pendingSetupID
			pendingSetupID = 0
			if onSetup != nil {
				var msg string
				rows, msg = onSetup(setupID)
				if msg != "" {
					footerText = msg
				}
				if err := ensureRowControls(); err != nil && footerText == "" {
					footerText = err.Error()
				}
				afterRefresh()
				replaceTooltips()
				repositionRowControls()
				procStatusInvalidateRect.Call(hwnd, 0, 1)
				procStatusUpdateWindow.Call(hwnd)
				forceForegroundWindow(hwnd)
			}
		}
	}
	return nil
}

// ShowAgentStatusWindow displays a native Win32 window with one row per agent
// transport. Setup and checkbox actions run without closing the window and
// return refreshed rows. It uses only system APIs and blocks until closed.
func ShowAgentStatusWindow(
	title string,
	rows []AgentStatusRow,
	onSetup func(int) []AgentStatusRow,
) error {
	return ShowRowListWindow(RowListWindow{
		Title:   title,
		Headers: []string{"Agent", "Status", "Setup"},
		Height:  560,
		Rows:    rows,
		OnSetup: func(id int) ([]AgentStatusRow, string) {
			if onSetup == nil {
				return rows, ""
			}
			return onSetup(id), ""
		},
	})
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
			detail := strings.ReplaceAll(strings.ReplaceAll(row.Detail, "\r\n", ", "), "\n", ", ")
			fmt.Fprintf(&b, " (%s)", detail)
		}
	}
	return b.String()
}
