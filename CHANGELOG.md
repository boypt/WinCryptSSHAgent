# Changelog

## Unreleased

### Compatibility

- Tray **Show Public Keys** and **Add Windows Certificate Key…** are replaced by a single **Manage Keys…** dialog listing Windows certificates, in-memory keys, and upstream keys with source, state, and SHA-256 fingerprint. The rightmost checkbox takes effect immediately: unchecking blocks the key across restarts (certificates are not loaded; keys from any source are not listed or used for signing), and with `-disable-capi-autoload` checking a certificate saves it to the restore selection. **Copy Pubkeys** copies enabled public keys, and **Clear Blocked** removes all blacklists; the separate certificate picker is gone because the dialog lists the whole store. Hover a row for its full fingerprint and key type.
- Tray **Import Key…** is moved into **Manage Keys…** as **Add Key**. Its bottom buttons are ordered **Add Key / Remove All / Clear Blocked / Copy Pubkeys**.
- **Remove All** removes keys held in the app's memory and saved selections; it leaves upstream keys and blocked-key settings in place.

## v1.3.1

### Compatibility

- When another agent already owns `\\.\pipe\openssh-ssh-agent`, its identities are merged into the shared agent and its signatures are forwarded to it. Every entry point (WSL, Cygwin, Pageant, XShell, Hyper-V, named pipes) gets these keys. Local keys take precedence, and private keys never leave the other agent.
- Manual Confirm also gates signatures forwarded to the other agent.
- A single notification is shown when the other agent becomes unreachable; the next outage notifies again after it has been reachable once more.
- The **Agent Status** window shows listener state, per-transport Setup actions, hover details, and a **Signing Confirmation** row with an Auto Confirm checkbox; setup changes leave the window open. One pipe-setup confirmation configures both Windows OpenSSH and SecureCRT environment variables. The upstream pipe can be overridden and cleared to restore automatic OpenSSH-pipe fallback.
- Signing fallback now continues only when a backend reports that it does not hold the key. Denied confirmations and other errors are returned immediately instead of being retried against other backends.

## v1.3.0

### Compatibility

- **Semi-breaking:** use `\\.\pipe\wincrypt-ssh-agent` as the primary Windows OpenSSH agent endpoint. Continue attempting to listen on `\\.\pipe\openssh-ssh-agent` for compatibility, but leave that endpoint to another agent if it is already occupied.
- Windows SSH clients that should use WinCryptSSHAgent can set `SSH_AUTH_SOCK` to the active endpoint from the tray menu. The menu can persist this value for the current Windows user or copy a command for the current terminal.

### Notes

- The saved user environment variable applies to newly started applications. Restart already-open terminals and SSH clients to pick it up.
