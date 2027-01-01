# WinCrypt SSH Agent

## Overview

![Overview](doc/overview.svg)

## Introduction

Windows applications use several incompatible SSH agent interfaces. Native OpenSSH clients use a Windows named pipe, PuTTY-family applications use the Pageant protocol, Git for Windows, MSYS2 and Cygwin use a Cygwin-compatible socket, XShell uses its own Xagent protocol — and WSL clients arrive over Unix sockets and Hyper-V vsock.

WinCryptSSHAgent connects all of these client interfaces to your keys in one place, so a single agent serves every client. Keys come from the Windows Certificate Store — user certificates and smart cards such as Yubikey PIV work natively without installing any driver — or from an in-memory keyring (auto-loaded `~/.ssh` keys and tray imports, never written to disk). It runs as a notification-area application.

### Maintained fork

This repository is a maintained fork based on upstream [`buptczq/WinCryptSSHAgent`](https://github.com/buptczq/WinCryptSSHAgent) (base commit: `1e526e8`).

### Fork Enhancements

- **Self-service key import** — auto-load at startup plus tray import, no `ssh-add` needed.
- **Signing confirmation** — Manual/Auto mode per signing request, persisted across restarts.
- **Source-tagged notifications** — toasts show the requesting transport with categorized icons.
- **Windows ARM64 builds** — amd64 + arm64 binaries from `make`, versioned from Git tags.
- **Windows OpenSSH pipe compatibility** — a WinCrypt-specific primary pipe plus the legacy OpenSSH pipe when available.
- **Upstream SSH agent support** — connect to external Windows named-pipe agents; recommended options include [Bitwarden Desktop](https://github.com/bitwarden/clients) and the open-source [NativeWarden](https://github.com/hronro/nativewarden). Their identities are merged, and signing is forwarded only for keys not held locally.
- **Per-user agent setup** — save the Windows OpenSSH and SecureCRT agent variables for the current Windows user from Agent Status.
- **Broader protocol support** — XShell Xagent compatibility (up to XShell 8 build 0119+, incl. agent forwarding), Hyper-V vsock, graceful shutdown.

## Feature

* One agent for fragmented Windows clients: named pipe, Pageant, Cygwin socket, XShell Xagent, WSL and Hyper-V vsock
* Work with smart cards natively without installing any driver in Windows (PIV only)
* Support for OpenSSH certificates (so you can use your smart card with an additional OpenSSH certificate)
* In-memory keyring backend: imported keys live only in process memory, never persisted
* Good compatibility

## Compatibility

There are many different, mutually incompatible SSH agent interfaces on Windows. This project implements the popular ones side by side:

* Windows OpenSSH named pipe
* Pageant SSH agent protocol
* Cygwin / MSYS2 socket
* WSL (Unix socket and Hyper-V vsock)
* XShell Xagent protocol

With all of these served by one running agent, this project is compatible with most SSH clients in Windows. For example:

* Git for Windows
* Windows Subsystem for Linux
* Windows OpenSSH
* PuTTY
* JetBrains
* SecureCRT
* XShell
* Cygwin
* MINGW
* ...

### Windows OpenSSH named-pipe change in v1.3.0

Since v1.3.0, WinCryptSSHAgent uses `\\.\pipe\wincrypt-ssh-agent` as its primary Windows OpenSSH endpoint and keeps the legacy pipe available when possible. See the [v1.3.0 changelog](CHANGELOG.md#v130) for compatibility details.

## Installing

### Manually Install

Stable versions can be obtained from the release page. 

Additionally, you may make a shortcut of this application to the startup folder.

## Usage

### Basic Usage

1. Start WinCryptSSHAgent
2. Right-click the icon on your taskbar
3. You can get necessary information by selecting your interesting item in the menu

**Agent Status → WinCrypt Pipe → Setup** sets both Windows OpenSSH and SecureCRT environment variables to the active named-pipe endpoint with one confirmation.

Select **Agent Status** in the tray menu to see the status of the named pipes, WSL1, Cygwin, Hyper-V / WSL2, Pageant, and XShell transports. Hover over a row to see technical details. Setup actions are available from the relevant rows and leave the status window open. The pipe setup sets both client variables together, targeting the currently active named-pipe endpoint.

The upstream agent uses the OpenSSH named pipe automatically when that pipe is already occupied. Use **Setup** on its status row to select a different named pipe, such as the SSH agent pipe exposed by [Bitwarden Desktop](https://github.com/bitwarden/clients) or [NativeWarden](https://github.com/hronro/nativewarden). Clear the value or choose **Use Default** to restore automatic behavior. WSL2 uses the Hyper-V vsock service.

Note: SSH clients using the Pageant protocol, such as PuTTY, XShell, and JetBrains, do not need a separate system-wide setting.

Check [Yubikey with WSL tutorial](doc/wsl_tutorial.md) to start using Yubikey with SSH on WSL.

### Work with Xshell

1. Install and run WinCryptSSHAgent
2. Open the Properties dialog box of your session.
3. From Category, select 'SSH', Select 'Use Xagent (SSH agent)' for passphrase handling.
4. From Category, select 'Authentication' and select 'Public Key' as the authentication method.

### Hyper-V / WSL2 vsock

The agent listens on a Hyper-V vsock service (ID `0x22223333`) so that guests can reach it without any port forwarding or socket files:

- **WSL2 / Linux on Hyper-V** — from inside the guest, bridge a local Unix socket to the host over AF_VSOCK (protocol 40). Open **Agent Status** and choose **Setup** beside **Hyper-V / WSL2 Agent** to copy a ready-to-paste `socat` snippet:

  ```bash
  export SSH_AUTH_SOCK=/tmp/wincrypt-hv.sock
  ss -lnx | grep -q $SSH_AUTH_SOCK || {
    rm -f $SSH_AUTH_SOCK
    (setsid nohup socat UNIX-LISTEN:$SSH_AUTH_SOCK,fork \
      SOCKET-CONNECT:40:0:x0000x33332222x02000000x00000000 >/dev/null 2>&1) & disown
  }
  ```

  (`x0000x33332222x02000000x00000000` is the host VM's ID; socat ≥ 1.7.4 also accepts `VSOCK-CONNECT:2:0x22223333`.)

- **Windows guest VM under Hyper-V** — running the same exe inside the guest detects the host via `ConnectHyperV` (dial to `HvsockGUIDParent`) and switches to *HVAgent* mode: all signing requests are forwarded over vsock to the host's agent, which holds the actual certificates / smart-card keys. On the physical host the dial fails (not supported), so the process stays in local CAPI mode. The `-i` flag registers the guest communication service in the guest's registry (requires elevation).

Both paths use the same vsock channel; the difference is whether the guest-side endpoint is a Go program (HVAgent) or a pure byte-forwarder (socat).

### OpenSSH Certificates

OpenSSH supports authentication using SSH certificates. Certificates contain a public key, identity information and are signed with a standard SSH key.

Unlike TLS using X.509, OpenSSH uses a special certificate format, thus we can't convert your X.509 certificate into OpenSSH format.

To deal with OpenSSH Certificates, this project introduces a public key override mechanism.

If you want to work with OpenSSH certificates, you should put your OpenSSH Certificates in your `user profile` folder, rename them to `<Your Certificate Common Name>-cert.pub` or `<Your Certificate Serial Number>-cert.pub`.

### Signing Confirmation

By default the agent runs in **Auto Confirm** mode: signing requests from SSH clients are authorized immediately.

Use the **Auto Confirm** checkbox in the **Agent Status** window to change the mode: checked means automatic signing; unchecked means Manual Confirm, which reviews each request in a Yes/No dialog.

- The selected mode is persisted in the registry at `HKCU\Software\WinCryptSSHAgent` (`ConfirmRequired`), so it survives restarts.
- Start with `-confirm` or set `WCSA_CONFIRM=1` to force Manual Confirm; this overrides the registry and updates it.
- Successful-signing notifications can be suppressed with `-disable-auth-notify` or `WCSA_DISABLE_AUTH_NOTIFY=1`. This does not disable other notifications.

### Touch Notifications

Touch reminders are disabled by default. Enable them with `-touch-notify` or `WCSA_TOUCH_NOTIFY=1`. For CAPI signing operations that last longer than 1.5 seconds, the agent shows a **Touch Security Key** reminder; faster operations cancel it. Windows does not tell the agent whether a provider is specifically waiting for a physical touch, so this is a reminder for a possibly waiting security key, not a direct provider status.

### Key Auto-Load & Import

At startup the agent auto-imports `~/.ssh/id_*` (excluding `*.pub` / `*.cert`) plus extra paths from `WCSA_KEYS` (separated by `;`). **Manage Keys…** lists every key the agent can offer and can import a private key with **Add Key**. For where each key comes from (certificate store, memory, upstream agent, Hyper-V host) and how they combine, see [Key sources](doc/keys.md).

- Encrypted keys are tried with `WCSA_KEY_PASSPHRASE`, then the `WCSA_ASKPASS` helper (auto-load only), then a system password dialog; an entered passphrase is reused in memory for the remaining keys in the run.
- Failures never block: decrypt failure shows a warning dialog, cancelled prompts and unreadable files are skipped with a toast.
- `WCSA_KEYS`, `WCSA_KEY_PASSPHRASE` and `WCSA_ASKPASS` are honored only during startup auto-load and cleared from the process environment afterwards, so child processes never inherit them and manual imports always use the built-in dialog.
- Manually imported file keys and selected Windows certificates are remembered for later starts. The registry stores file paths and SHA-256 certificate fingerprints, never private-key material.
- **Manage Keys…** shows all Windows certificates (including blocked and EKU-ineligible ones), in-memory keys, and upstream keys. Unchecking a key blocks it immediately and across restarts: blocked certificates are not loaded, and blocked keys from any source are neither listed nor used for signing. With `-disable-capi-autoload`, checking a certificate instead remembers it in the restore selection. The bottom buttons add a private key (**Add Key**), remove all app-memory keys and saved selections (**Remove All**), clear blacklists (**Clear Blocked**), and copy checked public-key lines (**Copy Pubkeys**).
- `-disable-capi-autoload` or `WCSA_DISABLE_CAPI_AUTOLOAD=1` skips broad Windows Certificate Store discovery while still restoring certificates enabled in **Manage Keys…**. Automatic `~/.ssh` and `WCSA_KEYS` loading is unchanged.
- In **Manage Keys…**, **Remove All** removes keys currently held in WinCryptSSHAgent memory and forgets saved file paths and certificate fingerprints. It does not affect upstream keys, delete key files or certificates, or clear the key block list. The Windows certificate-store scan resumes on the next start unless `-disable-capi-autoload` is enabled; normal `~/.ssh` and `WCSA_KEYS` loading is unchanged.
- PuTTY `.ppk` files are not supported — convert them with PuTTYgen to OpenSSH format first.

### Debug log

1. Run `setx WCSA_DEBUG 1`
2. Reboot to take effect
3. Reproduce your problem
4. The debug log is located in `%USERPROFILE%\WCSA_DEBUG.log`

### Contribute

**Please use issues for everything**

- For a small change, just send a PR.
- For bigger changes open an issue for discussion before sending a PR.
- You can also contribute by:
  - Reporting issues
  - Suggesting new features or enhancements
  - Improve/fix documentation

## Advanced User Manual

### Environment variables

| Variable | Effect |
|---|---|
| `WCSA_DEBUG=1` | Append stdout/stderr to `%USERPROFILE%\WCSA_DEBUG.log` (the binary has no console window). |
| `WCSA_CONFIRM=1` | Force Manual Confirm; overwrites the registry value. |
| `WCSA_KEYS` | Extra private-key files to auto-load, separated by `;` on Windows; cleared from the environment after auto-load. |
| `WCSA_KEY_PASSPHRASE` | Single passphrase tried for all encrypted keys during auto-load (memory only, never logged); cleared from the environment after auto-load. |
| `WCSA_CHECKSVR=1` | Before CAPI signing, warn if the Smart Card service is stopped and offer to start it. |
| `WCSA_DISABLE_CAPI_AUTOLOAD=1` | Skip automatic Windows Certificate Store discovery; certificates enabled in **Manage Keys…** are still restored. |
| `WCSA_TOUCH_NOTIFY=1` | Enable a delayed touch reminder for CAPI signing operations that take longer than 1.5 seconds. |
| `WCSA_DISABLE_AUTH_NOTIFY=1` | Suppress successful-signing notifications; other notification types remain enabled. |
| `WCSA_ASKPASS` | Helper program run to obtain a key passphrase during startup auto-load only; the helper inherits the agent's environment, and the variable is cleared after auto-load together with `WCSA_KEYS`/`WCSA_KEY_PASSPHRASE` so later manual imports use the built-in dialog. Modeled on OpenSSH `ssh-add`'s `SSH_ASKPASS`, but intentionally scoped to startup: its main purpose is non-interactive passphrase acquisition when the agent auto-imports keys at launch. |
| `SSH_AUTH_SOCK`, `VANDYKE_SSH_AUTH_SOCK` | Windows OpenSSH and SecureCRT client endpoints. **Agent Status → WinCrypt Pipe → Setup** saves both for the current Windows user. |

### Command-line flags

Run `WinCryptSSHAgent.exe -h` for the full list.

| Flag | Effect |
|---|---|
| `-i` | Install the Hyper-V guest communication service (requires elevation). |
| `-confirm` | Force Manual Confirm (same as `WCSA_CONFIRM=1`). |
| `-disable-capi` | Serve only the in-memory keyring, skip the Windows Certificate Store. |
| `-disable-capi-autoload` | Skip automatic Windows Certificate Store discovery; restore only certificates enabled in **Manage Keys…**. Also enabled by `WCSA_DISABLE_CAPI_AUTOLOAD=1`. |
| `-touch-notify` | Show a delayed reminder during CAPI signing operations taking longer than 1.5 seconds. Off by default; also enabled by `WCSA_TOUCH_NOTIFY=1`. |
| `-disable-auth-notify` | Suppress successful-signing notifications; also enabled by `WCSA_DISABLE_AUTH_NOTIFY=1`. An explicit flag value overrides the environment default. |
| `-disable-pin-cache` | Clear the smart-card PIN cache after each operation. |
| `-smart-card-logon-only` | Ignore Windows Certificate Store certificates that do not have both Client Authentication and Smart Card Logon EKUs. This only filters certificate-store keys; SSH private keys imported from files are unaffected. Useful when the store contains many certificates that are not used for smart-card logon. |

### Registry

| Key | Purpose |
|---|---|
| `HKCU\Software\WinCryptSSHAgent` → DWORD `ConfirmRequired` | Persisted confirm mode (`0` = Auto, `1` = Manual; absent = Auto). Written on every toggle, `-confirm`, or `WCSA_CONFIRM=1`. |
| `HKCU\Software\WinCryptSSHAgent` → multi-string `SavedKeyFiles` | Paths of manually imported private-key files to restore at startup; private-key contents are not stored. |
| `HKCU\Software\WinCryptSSHAgent` → multi-string `SavedCAPIKeyFingerprints` | SHA-256 fingerprints of manually selected Windows certificates to restore at startup. |
| `HKCU\Software\WinCryptSSHAgent` → multi-string `BlockedCAPIKeyFingerprints` | SHA-256 fingerprints of certificates blocked in **Manage Keys…**; they are not loaded. |
| `HKCU\Software\WinCryptSSHAgent` → multi-string `BlockedKeyFingerprints` | SHA-256 fingerprints (of the SSH wire encoding) of public keys blocked in **Manage Keys…**, applied across all sources. |
| `HKCU\Software\WinCryptSSHAgent` → string `UpstreamPipe` | Optional upstream named pipe. An empty value restores automatic fallback to `\\.\pipe\openssh-ssh-agent` only when WinCryptSSHAgent cannot listen on it. |
| `HKCU\Environment` → `SSH_AUTH_SOCK`, `VANDYKE_SSH_AUTH_SOCK` | Current-user endpoints saved from **Agent Status → WinCrypt Pipe → Setup**. New processes inherit them after the environment-change notification; restart already-open terminals and clients. |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\<service-GUID>` | Hyper-V guest service registration written by `-i` (requires admin). |

### Files

- The binary lives wherever you put it (no installer). Socket files (`%USERPROFILE%\wincrypt-cygwin.sock`, `wincrypt-wsl.sock`) are created at startup and removed on exit; `%USERPROFILE%\WCSA_DEBUG.log` exists only with `WCSA_DEBUG=1`. Imported private-key contents and passphrases live only in process memory and are never written to disk.

### Complete uninstall

Remove the following:

- The exe and the startup-folder shortcut if you made one.
- Leftover socket files: `%USERPROFILE%\wincrypt-cygwin.sock` and `wincrypt-wsl.sock`.
- `%USERPROFILE%\WCSA_DEBUG.log` (only exists with `WCSA_DEBUG=1`).
- The settings key `HKCU\Software\WinCryptSSHAgent`.
- Optionally remove `HKCU\Environment\SSH_AUTH_SOCK` and `HKCU\Environment\VANDYKE_SSH_AUTH_SOCK` if they point to a WinCryptSSHAgent pipe and you do not use them for another agent.
- The `WinCryptSSHAgent` service subkey under the Hyper-V `GuestCommunicationServices` key (only if you ever ran `-i`; needs elevation).

Or run it all at once in PowerShell:

```powershell
# Stop a running agent (or Quit it from the tray menu first).
Stop-Process -Name WinCryptSSHAgent,WinCryptSSHAgent-arm64 -ErrorAction SilentlyContinue

# Leftover socket files, debug log and settings.
Remove-Item "$env:USERPROFILE\wincrypt-cygwin.sock", "$env:USERPROFILE\wincrypt-wsl.sock" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:USERPROFILE\WCSA_DEBUG.log" -ErrorAction SilentlyContinue
Remove-Item HKCU:\Software\WinCryptSSHAgent -Recurse -ErrorAction SilentlyContinue

# Hyper-V guest service registration (only present if you ever ran -i).
$svcRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices'
Get-ChildItem $svcRoot -ErrorAction SilentlyContinue |
  Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).ElementName -eq 'WinCryptSSHAgent' } |
  Remove-Item -Recurse
```
