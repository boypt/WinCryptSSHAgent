# WinCrypt SSH Agent

## Overview

![Overview](doc/overview.svg)

## Introduction

Windows applications use several incompatible SSH agent interfaces. Native
OpenSSH clients use a Windows named pipe, PuTTY-family applications use the
Pageant protocol, Git for Windows, MSYS2 and Cygwin use a Cygwin-compatible
socket, XShell uses its own Xagent protocol — and WSL clients arrive over
Unix sockets and Hyper-V vsock.

WinCryptSSHAgent connects all of these client interfaces to your keys in one
place, so a single agent serves every client. Keys come from the Windows
Certificate Store — user certificates and smart cards such as Yubikey PIV
work natively without installing any driver — from an in-memory keyring
(auto-loaded `~/.ssh` keys and tray imports, never written to disk), or from
an external agent such as Bitwarden. It runs as a notification-area
application.

This repository is a maintained fork based on upstream
[`buptczq/WinCryptSSHAgent`](https://github.com/buptczq/WinCryptSSHAgent)
(base commit: `1e526e8`).

### Fork enhancements

- **Self-service key import** — auto-load at startup plus tray import, no `ssh-add` needed.
- **Signing confirmation** — Manual/Auto mode per signing request, persisted across restarts.
- **Source-tagged notifications** — toasts show the requesting transport with categorized icons.
- **Windows ARM64 builds** — amd64 + arm64 binaries from `make`, versioned from Git tags.
- **Windows OpenSSH pipe compatibility** — a WinCrypt-specific primary pipe (`\\.\pipe\wincrypt-ssh-agent`, since v1.3.0) plus the legacy OpenSSH pipe when available. See the [v1.3.0 changelog](CHANGELOG.md#v130).
- **Upstream SSH agent support** — connect to external Windows named-pipe agents such as [Bitwarden Desktop](https://github.com/bitwarden/clients) or [NativeWarden](https://github.com/hronro/nativewarden); identities are merged, signing forwarded only for keys not held locally.
- **Per-user agent setup** — save the Windows OpenSSH and SecureCRT agent variables for the current Windows user from Agent Status.
- **Broader protocol support** — XShell Xagent (up to XShell 8 build 0119+, incl. agent forwarding), Hyper-V vsock, graceful shutdown.

## Compatibility

One running agent serves all of these client interfaces side by side:
Windows OpenSSH named pipe, Pageant, Cygwin/MSYS2 socket, WSL (Unix socket
and Hyper-V vsock), and XShell Xagent. That covers Git for Windows, WSL,
Windows OpenSSH, PuTTY, JetBrains, SecureCRT, XShell, Cygwin, MinGW, and
most other SSH clients on Windows. Pageant-protocol clients (PuTTY, XShell,
JetBrains) need no separate system-wide setting.

## Installing

Stable versions are on the release page — no installer; optionally add a
shortcut to the startup folder.

## Usage

1. Start WinCryptSSHAgent.
2. Right-click its tray icon and use the menu; **Exit** quits.

**Agent Status** is the hub: per-transport listener state with hover
details, **Setup** actions per row (the window stays open), the
**Auto Confirm** signing-confirmation toggle, and upstream-pipe setup.
**WinCrypt Pipe → Setup** saves both the Windows OpenSSH and SecureCRT
variables (`SSH_AUTH_SOCK`, `VANDYKE_SSH_AUTH_SOCK`) for the current user to
the active pipe endpoint. Restart already-open terminals afterwards.

### Work with Xshell

1. Install and run WinCryptSSHAgent.
2. Open the session's Properties dialog.
3. Category **SSH**: select **Use Xagent (SSH agent)** for passphrase handling.
4. Category **Authentication**: select **Public Key**.

### Documentation

| Topic | Where |
|---|---|
| Key sources: certificate store, memory, upstream, Hyper-V host; precedence, blocking, **Manage Keys…** | [doc/keys.md](doc/keys.md) |
| YubiKey PIV setup for SSH (incl. connecting WSL1/WSL2 via Setup) | [doc/yubikey_tutorial.md](doc/yubikey_tutorial.md) |
| VS Code Git over SSH via the Windows OpenSSH pipe | [doc/vscode_tutorial.md](doc/vscode_tutorial.md) |
| Hyper-V vsock detail, signing confirmation, touch notifications, debug log, environment variables, flags, files, complete uninstall | [doc/advanced.md](doc/advanced.md) |

### Contribute

**Please use issues for everything**

- For a small change, just send a PR.
- For bigger changes open an issue for discussion before sending a PR.
- You can also contribute by reporting issues, suggesting features, or
  improving documentation.
