# Changelog

## v1.3.0 (unreleased)

### Compatibility

- **Semi-breaking:** use `\\.\pipe\wincrypt-ssh-agent` as the primary Windows OpenSSH agent endpoint. Continue attempting to listen on `\\.\pipe\openssh-ssh-agent` for compatibility, but leave that endpoint to another agent if it is already occupied.
- Windows SSH clients that should use WinCryptSSHAgent can set `SSH_AUTH_SOCK` to the active endpoint from the tray menu. The menu can persist this value for the current Windows user or copy a command for the current terminal.

### Notes

- The saved user environment variable applies to newly started applications. Restart already-open terminals and SSH clients to pick it up.
