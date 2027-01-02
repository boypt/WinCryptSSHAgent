package utils

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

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

// LaunchSKDownloadElevated opens a visible elevated PowerShell running
// ssh-keygen -K in ~/.ssh, which downloads resident (discoverable) security
// keys from the plugged-in authenticator to handle files. Downloading needs
// elevation and a console for the PIN prompt; the tray polls the directory
// for the resulting files.
func LaunchSKDownloadElevated() error {
	script := `$ErrorActionPreference = 'Continue'` + "\n" +
		`Set-Location "$env:USERPROFILE\.ssh"` + "\n" +
		`& "$env:WINDIR\System32\OpenSSH\ssh-keygen.exe" -K` + "\n" +
		`Write-Host ""` + "\n" +
		`Read-Host "Security key download finished. Press Enter to close"` + "\n"
	scriptPath := filepath.Join(os.TempDir(), "wincrypt-sk-download.ps1")
	if err := os.WriteFile(scriptPath, []byte(script), 0o644); err != nil {
		return err
	}
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(filepath.Join(os.Getenv("WINDIR"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
	argsPtr, _ := windows.UTF16PtrFromString(`-NoProfile -ExecutionPolicy Bypass -File "` + scriptPath + `"`)
	cwdPtr, _ := syscall.UTF16PtrFromString(sshDir())
	return windows.ShellExecute(0, verbPtr, exePtr, argsPtr, cwdPtr, 1) // SW_SHOWNORMAL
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
