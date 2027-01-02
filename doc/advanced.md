# Advanced configuration

Moved out of the README: Hyper-V vsock setup, signing confirmation and
touch notifications, and the reference tables for environment variables,
command-line flags, files, and complete uninstall.
For where keys come from, see [Key sources](keys.md).

## Hyper-V / WSL2 vsock

The agent listens on a Hyper-V vsock service (ID `0x22223333`) so that
guests can reach it without any port forwarding or socket files:

- **WSL2 / Linux on Hyper-V** — from inside the guest, bridge a local Unix
  socket to the host over AF_VSOCK (protocol 40). The agent provides the
  command: open **Agent Status**, choose **Setup** beside
  **Hyper-V / WSL2 Agent**, and press OK to copy a ready-to-paste `socat`
  snippet to your clipboard; paste it into the guest shell. (Requires
  `socat` and `ss` in the guest. The snippet uses this agent's vsock
  service `0x22223333` — avoid hand-writing it, the Setup copy is always
  in sync with the service.)

- **Windows guest VM under Hyper-V** — running the same exe inside the
  guest detects the host via `ConnectHyperV` (dial to `HvsockGUIDParent`)
  and switches to *HVAgent* mode: all signing requests are forwarded over
  vsock to the host's agent, which holds the actual certificates /
  smart-card keys. On the physical host the dial fails (not supported),
  so the process stays in local CAPI mode. The `-i` flag registers the
  guest communication service (requires elevation).

Both paths use the same vsock channel; the difference is whether the
guest-side endpoint is a Go program (HVAgent) or a pure byte-forwarder
(socat).

## Signing confirmation

By default the agent runs in **Auto Confirm** mode: signing requests from
SSH clients are authorized immediately.

Use the **Auto Confirm** checkbox in the **Agent Status** window to change
the mode: checked means automatic signing; unchecked means Manual
Confirm, which reviews each request in a Yes/No dialog.

- The selected mode is remembered across restarts.
- Start with `-confirm` or set `WCSA_CONFIRM=1` to force Manual Confirm;
  this also becomes the remembered mode.
- Successful-signing notifications can be suppressed with
  `-disable-auth-notify` or `WCSA_DISABLE_AUTH_NOTIFY=1`. This does not
  disable other notifications.

## Touch notifications

Touch notifications are disabled by default. Enable them with `-touch-notify`
or `WCSA_TOUCH_NOTIFY=1`. For CAPI signing operations that last longer
than 1.5 seconds, the agent shows a **Touch Security Key** notification;
faster operations cancel it. Windows does not tell the agent whether a
provider is specifically waiting for a physical touch, so this is a
notification for a possibly waiting security key, not a direct provider
status.

## Debug log

1. Run `setx WCSA_DEBUG 1`
2. Reboot to take effect
3. Reproduce your problem
4. The debug log is located in `%USERPROFILE%\WCSA_DEBUG.log`

## Environment variables

| Variable | Effect |
|---|---|
| `WCSA_DEBUG=1` | Append stdout/stderr to `%USERPROFILE%\WCSA_DEBUG.log` (the binary has no console window). |
| `WCSA_CONFIRM=1` | Force Manual Confirm; saved as the remembered mode. |
| `WCSA_KEYS` | Extra private-key files to auto-load, separated by `;` on Windows; cleared from the environment after auto-load. |
| `WCSA_KEY_PASSPHRASE` | Single passphrase tried for all encrypted keys during auto-load (memory only, never logged); cleared from the environment after auto-load. |
| `WCSA_CHECKSVR=1` | Before CAPI signing, warn if the Smart Card service is stopped and offer to start it. |
| `WCSA_DISABLE_CAPI_AUTOLOAD=1` | Skip automatic Windows Certificate Store discovery; certificates enabled in **Key Manager** are still restored. |
| `WCSA_TOUCH_NOTIFY=1` | Enable a delayed touch notification for CAPI signing operations that take longer than 1.5 seconds. |
| `WCSA_DISABLE_AUTH_NOTIFY=1` | Suppress successful-signing notifications; other notification types remain enabled. |
| `WCSA_ASKPASS` | Helper program run to obtain a key passphrase during startup auto-load only; the helper inherits the agent's environment, and the variable is cleared after auto-load together with `WCSA_KEYS`/`WCSA_KEY_PASSPHRASE` so later manual imports use the built-in dialog. Modeled on OpenSSH `ssh-add`'s `SSH_ASKPASS`, but intentionally scoped to startup: its main purpose is non-interactive passphrase acquisition when the agent auto-imports keys at launch. |
| `SSH_AUTH_SOCK`, `VANDYKE_SSH_AUTH_SOCK` | Windows OpenSSH and SecureCRT client endpoints. **Agent Status → WinCrypt Pipe → Setup** saves both for the current Windows user. |

## Command-line flags

Run `WinCryptSSHAgent.exe -h` for the full list.

| Flag | Effect |
|---|---|
| `-i` | Install the Hyper-V guest communication service (requires elevation). |
| `-confirm` | Force Manual Confirm (same as `WCSA_CONFIRM=1`). |
| `-disable-capi` | Serve only the in-memory keyring, skip the Windows Certificate Store. |
| `-disable-capi-autoload` | Skip automatic Windows Certificate Store discovery; restore only certificates enabled in **Key Manager**. Also enabled by `WCSA_DISABLE_CAPI_AUTOLOAD=1`. |
| `-touch-notify` | Show a delayed touch notification during CAPI signing operations taking longer than 1.5 seconds. Off by default; also enabled by `WCSA_TOUCH_NOTIFY=1`. |
| `-disable-auth-notify` | Suppress successful-signing notifications; also enabled by `WCSA_DISABLE_AUTH_NOTIFY=1`. An explicit flag value overrides the environment default. |
| `-disable-pin-cache` | Clear the smart-card PIN cache after each operation. |
| `-smart-card-logon-only` | Ignore Windows Certificate Store certificates that do not have both Client Authentication and Smart Card Logon EKUs. This only filters certificate-store keys; SSH private keys imported from files are unaffected. Useful when the store contains many certificates that are not used for smart-card logon. |

## Files

- The binary lives wherever you put it (no installer). Socket files
  (`%USERPROFILE%\wincrypt-cygwin.sock`, `wincrypt-wsl.sock`) are created
  at startup and removed on exit; `%USERPROFILE%\WCSA_DEBUG.log` exists
  only with `WCSA_DEBUG=1`. Imported private-key contents and
  passphrases live only in process memory and are never written to disk.

## Complete uninstall

Remove the following:

- The exe and the startup-folder shortcut if you made one.
- Leftover socket files: `%USERPROFILE%\wincrypt-cygwin.sock` and
  `wincrypt-wsl.sock`.
- `%USERPROFILE%\WCSA_DEBUG.log` (only exists with `WCSA_DEBUG=1`).
- The agent's saved settings (mode, remembered keys, block lists, pipe
  choice), removed by the script below.
- Optionally, the `SSH_AUTH_SOCK` / `VANDYKE_SSH_AUTH_SOCK` user variables
  if they point to a WinCryptSSHAgent pipe and you do not use them for
  another agent.
- The Hyper-V guest service registration (only if you ever ran `-i`;
  needs elevation).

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
