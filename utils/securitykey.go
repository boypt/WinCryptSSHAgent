package utils

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// SystemOpenSSHAgentPipe is the pipe owned by the Windows ssh-agent service.
const SystemOpenSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

func sshDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ssh")
}

func openSSHExe(name string) string {
	if windir := os.Getenv("WINDIR"); windir != "" {
		return filepath.Join(windir, "System32", "OpenSSH", name)
	}
	return name
}

// SKHandleFile is one downloaded/downloadable security-key handle file in
// the user's .ssh directory.
type SKHandleFile struct {
	Name    string
	Path    string
	ModTime time.Time
}

// ListSKHandleFiles returns the sk handle files present in ~/.ssh, sorted by
// name. A missing .ssh directory yields an empty list.
func ListSKHandleFiles() ([]SKHandleFile, error) {
	dir := sshDir()
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SKHandleFile
	for _, e := range entries {
		if e.IsDir() || !upstreamconfig.IsSKHandleFileName(e.Name()) {
			continue
		}
		var modTime time.Time
		if info, err := e.Info(); err == nil {
			modTime = info.ModTime()
		}
		out = append(out, SKHandleFile{Name: e.Name(), Path: filepath.Join(dir, e.Name()), ModTime: modTime})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SKHandleFileNames projects handle files to bare names for diffing.
func SKHandleFileNames(files []SKHandleFile) []string {
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.Name
	}
	return names
}

// LoadSKHandleFile loads one handle file into the system OpenSSH agent.
func LoadSKHandleFile(path string) error {
	cmd := exec.Command(openSSHExe("ssh-add.exe"), "-S", "internal", path)
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+SystemOpenSSHAgentPipe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// LoadAllSKHandleFiles loads every handle file found in ~/.ssh into the
// system agent; it reports how many loaded and the first error, if any.
// Files whose public half is not an sk key are skipped silently, so a stray
// "*_sk*" named regular key never triggers a passphrase prompt or error at
// auto-load time.
func LoadAllSKHandleFiles() (int, error) {
	files, err := ListSKHandleFiles()
	if err != nil || len(files) == 0 {
		return 0, err
	}
	loaded := 0
	var firstErr error
	for _, f := range files {
		line, err := ReadSKPublicKey(f.Path)
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || !strings.HasPrefix(pub.Type(), "sk-") {
			continue
		}
		if err := LoadSKHandleFile(f.Path); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", f.Name, err)
			}
			continue
		}
		loaded++
	}
	return loaded, firstErr
}

// ReadSKPublicKey returns the authorized_keys line stored next to a handle
// file (<handle>.pub), trimmed.
func ReadSKPublicKey(handlePath string) (string, error) {
	raw, err := os.ReadFile(handlePath + ".pub")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// --- Elevated download console -------------------------------------------------
//
// Downloading resident keys with ssh-keygen -K requires elevation and an
// interactive console for its PIN prompt on Windows (raw HID access is
// claimed by the platform WebAuthn stack, and the helper spawned by the
// SYSTEM ssh-agent cannot see the device). The tray opens an elevated
// PowerShell window running ssh-keygen -K in ~/.ssh and polls the directory
// for the resulting handle files.

// powershellExe locates the newest available PowerShell host: pwsh 7+
// first (PATH, then its default install location), falling back to the
// inbox Windows PowerShell 5.1.
func powershellExe() string {
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		candidate := filepath.Join(pf, "PowerShell", "7", "pwsh.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	if windir := os.Getenv("WINDIR"); windir != "" {
		return filepath.Join(windir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	return "powershell.exe"
}

// skDownloadWindowTitle is set on the elevated download console so the tray
// can find and raise it.
const skDownloadWindowTitle = "WinCryptSSHAgent - Security Key Download (ssh-keygen -K)"

var procFindWindowW = moduser32.NewProc("FindWindowW")

func findSKDownloadWindow() uintptr {
	titlePtr, err := windows.UTF16PtrFromString(skDownloadWindowTitle)
	if err != nil {
		return 0
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
	return hwnd
}

// raiseSKDownloadWindow brings the elevated download window to the foreground
// when it exists and is not already foreground. Cross-integrity foreground
// activation may be denied; the script also raises itself at startup, so
// this is only a backup.
func raiseSKDownloadWindow() bool {
	hwnd := findSKDownloadWindow()
	if hwnd == 0 {
		return false
	}
	fg, _, _ := procGetForegroundWindow.Call()
	if fg == hwnd {
		return true
	}
	forceForegroundWindow(hwnd)
	fg, _, _ = procGetForegroundWindow.Call()
	return fg == hwnd
}

// powershellEncodedCommand encodes a script for PowerShell's
// -EncodedCommand switch: Base64 over UTF-16LE bytes.
func powershellEncodedCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// LaunchSKDownloadElevated opens a visible elevated PowerShell window
// running ssh-keygen -K in ~/.ssh, which downloads resident (discoverable)
// security keys from the plugged-in authenticator to handle files. The
// script travels as -EncodedCommand so nothing is written to disk.
func LaunchSKDownloadElevated() error {
	script := `$ErrorActionPreference = 'Continue'` + "\n" +
		`$host.UI.RawUI.WindowTitle = 'WinCryptSSHAgent - Security Key Download (ssh-keygen -K)'` + "\n" +
		`Add-Type -TypeDefinition @"` + "\n" +
		`using System;` + "\n" +
		`using System.Runtime.InteropServices;` + "\n" +
		`public static class WcsaWin32 {` + "\n" +
		`  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);` + "\n" +
		`  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);` + "\n" +
		`  [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();` + "\n" +
		`}` + "\n" +
		`"@` + "\n" +
		`$hwnd = [WcsaWin32]::GetConsoleWindow()` + "\n" +
		`if ($hwnd -ne [IntPtr]::Zero) { [void][WcsaWin32]::BringWindowToTop($hwnd); [void][WcsaWin32]::SetForegroundWindow($hwnd) }` + "\n" +
		`Write-Host "Touch the security key when it blinks." -ForegroundColor Yellow` + "\n" +
		`Set-Location "$env:USERPROFILE\.ssh"` + "\n" +
		`Write-Host "Running: $env:WINDIR\System32\OpenSSH\ssh-keygen.exe -K"` + "\n" +
		`& "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" -K` + "\n" +
		`$code = $LASTEXITCODE` + "\n" +
		`Write-Host ""` + "\n" +
		`if ($code -ne 0) { Write-Host "Download failed (exit code $code). Plug in the key via USB and try again." } else { Write-Host "Security key download finished. Press Enter to close" }` + "\n" +
		`[Console]::ReadLine() | Out-Null` + "\n"
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(powershellExe())
	argsPtr, _ := windows.UTF16PtrFromString(`-NoProfile -ExecutionPolicy Bypass -EncodedCommand ` + powershellEncodedCommand(script))
	cwdPtr, _ := syscall.UTF16PtrFromString(sshDir())
	return windows.ShellExecute(0, verbPtr, exePtr, argsPtr, cwdPtr, 1) // SW_SHOWNORMAL
}

// DownloadSKKeysViaElevatedConsole snapshots ~/.ssh, launches the elevated
// download window, and polls until fresh handle files appear or the deadline
// passes. It returns the fresh files.
func DownloadSKKeysViaElevatedConsole() ([]SKHandleFile, error) {
	before, _ := ListSKHandleFiles()
	beforeSet := make(map[string]struct{}, len(before))
	for _, f := range before {
		beforeSet[f.Name] = struct{}{}
	}
	startedAt := time.Now()
	if err := LaunchSKDownloadElevated(); err != nil {
		return nil, fmt.Errorf("could not open the elevated download window: %w", err)
	}

	deadline := startedAt.Add(180 * time.Second)
	raised := false
	sawWindow := false
	for {
		if !raised {
			raised = raiseSKDownloadWindow()
		}
		files, _ := ListSKHandleFiles()
		var fresh []SKHandleFile
		for _, f := range files {
			_, existed := beforeSet[f.Name]
			if !existed || f.ModTime.After(startedAt.Add(-2*time.Second)) {
				fresh = append(fresh, f)
			}
		}
		if len(fresh) > 0 {
			return fresh, nil
		}
		// The elevated window closing ends the attempt: success would have
		// produced fresh files above, so its disappearance without them
		// means failure (wrong PIN, cancelled UAC, no device) — finish now
		// instead of waiting out the deadline with a stale in-progress
		// state blocking the next Download click.
		windowOpen := findSKDownloadWindow() != 0
		if windowOpen {
			sawWindow = true
		} else if sawWindow {
			return nil, fmt.Errorf("download window closed without new keys — wrong PIN, missed touch, or no device? (see the window message)")
		} else if time.Since(startedAt) > 30*time.Second {
			return nil, fmt.Errorf("elevated download window did not appear — UAC declined?")
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("security key download timed out — is a security key plugged in via USB? (UAC declined, wrong PIN, or no device; see the download window)")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

