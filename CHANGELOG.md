# Changelog

## v1.4.1

### Highlights

- Polished UI copy and reading experience: consistent window and menu naming, clearer Settings descriptions, prompts, and documentation wording.
- Improved key management: blocked keys that are no longer present can now be restored individually.
- Improved window experience: multiple management windows can stay open at the same time, and list windows close with the Escape key.

### Notes

- README and tutorial documentation reorganized for clarity.

## v1.4.0

### Compatibility

- Tray **Show Public Keys** and **Add Windows Certificate Key…** are replaced by a single **Manage Keys…** dialog listing Windows certificates, in-memory keys, and upstream keys with source, state, and SHA-256 fingerprint. The rightmost checkbox takes effect immediately: unchecking blocks the key across restarts (certificates are not loaded; keys from any source are not listed or used for signing), and with `-disable-capi-autoload` checking a certificate saves it to the restore selection. **Copy Pubkeys** copies enabled public keys, and **Clear Blocked** removes all blacklists; the separate certificate picker is gone because the dialog lists the whole store. Hover a row for its full fingerprint and key type.
- Tray **Import Key…** is moved into **Manage Keys…** as **Add Key**. Its bottom buttons are ordered **Add Key / Remove All / Clear Blocked / Copy Pubkeys**.
- **Remove All** removes keys held in the app's memory and saved selections; it leaves upstream keys and blocked-key settings in place.

### Features

- A tray **Settings** dialog covers the runtime switches (certificate store use/discovery, smart-card logon filter, PIN cache, signing confirmation, touch/auth notifications, Smart Card service warning, debug log), persisted across restarts with flag > environment > saved > default precedence. The signing-confirmation toggle moves here from **Agent Status**; confirmation, touch and successful-signing notifications, PIN cache, and service warning apply immediately, the rest on restart.
- **Agent Status** now shows the actual client-facing endpoint of each transport (named pipe, Unix socket, TCP, shared memory, Hyper-V).
- Imported private keys are identified by their key comment instead of the file name.

### Notes

- Key-manager rows use Segoe UI throughout, uppercase key types without the `ssh-` prefix, and fingerprints shortened in the middle (full value on hover). Tray menu labels are streamlined, with a separator before **Exit**.
- Documentation is reorganized under `doc/` (key sources, advanced configuration, tutorials); the README keeps only the overview and a compatibility table.

## v1.3.2

### Features

- `-smart-card-logon-only` offers only Windows certificates carrying both Client Authentication and Smart Card Logon EKUs; use it when the store holds many certificates not used for smart-card logon. File-imported SSH keys are unaffected.
- Individual Windows certificates can be selected in the tray and are restored at startup; loaded and saved key selections can be cleared again.
- Optional delayed security-key touch notifications (`-touch-notify` / `WCSA_TOUCH_NOTIFY=1`) for CAPI signing operations taking longer than 1.5 seconds.
- Successful-signing notifications can be suppressed with `-disable-auth-notify` / `WCSA_DISABLE_AUTH_NOTIFY=1`; other notifications remain.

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
