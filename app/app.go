package app

import (
	"context"
	"io"
)

const (
	WSL_SOCK                      = "wincrypt-wsl.sock"
	CYGWIN_SOCK                   = "wincrypt-cygwin.sock"
	NAMED_PIPE, COMPAT_NAMED_PIPE = "\\\\.\\pipe\\wincrypt-ssh-agent", "\\\\.\\pipe\\openssh-ssh-agent"
	APP_CYGWIN                    = iota
	APP_WSL
	APP_WINSSH
	APP_HYPERV
	APP_SECURECRT
	APP_PAGEANT
	APP_XSHELL
	APP_PUBKEY
	APP_WSL2
	MENU_QUIT
	APP_IMPORT
	MENU_AGENT_STATUS
	APP_IMPORT_CAPI
	APP_CLEAR_KEYS
)

type Application interface {
	AppId() AppId
	Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error
	Menu(func(id AppId, name string, handler func()))
}

type AppId int

var appIdToName = map[AppId]string{
	APP_CYGWIN:      "Cygwin",
	APP_WSL:         "WSL",
	APP_WINSSH:      "WinSSH",
	APP_SECURECRT:   "SecureCRT",
	APP_PAGEANT:     "Pageant",
	APP_XSHELL:      "XShell",
	APP_HYPERV:      "Hyper-V",
	APP_PUBKEY:      "PubKey",
	APP_WSL2:        "WSL2",
	APP_IMPORT:      "Import",
	APP_IMPORT_CAPI: "Import CAPI",
	APP_CLEAR_KEYS:  "Clear Keys",
}

var appIdToFullName = map[AppId]string{
	APP_CYGWIN:      "Cygwin (MinGW64 & MSYS2)",
	APP_WSL:         "Windows Subsystem for Linux",
	APP_WINSSH:      "Windows OpenSSH",
	APP_SECURECRT:   "SecureCRT",
	APP_PAGEANT:     "Pageant",
	APP_XSHELL:      "XShell",
	APP_HYPERV:      "Hyper-V / WSL2",
	APP_PUBKEY:      "Public Keys",
	APP_WSL2:        "Windows Subsystem for Linux (WSL2)",
	APP_IMPORT:      "Key Import",
	APP_IMPORT_CAPI: "Windows Certificate Import",
	APP_CLEAR_KEYS:  "Clear Keys",
}

func (id AppId) String() string {
	return appIdToName[id]
}

func (id AppId) FullName() string {
	return appIdToFullName[id]
}
