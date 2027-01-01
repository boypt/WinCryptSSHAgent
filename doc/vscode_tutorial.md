# Using VS Code Git over SSH

VS Code on Windows uses the Windows OpenSSH client
(`C:\Windows\System32\OpenSSH\ssh.exe`) and the SSH agent named pipe — no
Cygwin socket setup is needed. This page covers VS Code's built-in Git
extension (clone / fetch / push) and its terminal.

## Prerequisites

* WinCryptSSHAgent running, with the key you want to use listed in
  **Manage Keys…** (see [Key sources](keys.md)). For a YubiKey PIV key,
  follow [YubiKey tutorial](yubikey_tutorial.md) up to the certificate store
  step; the WSL-specific steps are not needed here.
* Git for Windows (VS Code's Git extension uses its `git.exe`).
* Windows OpenSSH Client — preinstalled on Windows 10 1803+ / 11.
* A GitHub account.

## Steps

1. Tray menu → **Agent Status** → **Setup** beside **WinCrypt Pipe**,
   confirm to save `SSH_AUTH_SOCK=\\.\pipe\wincrypt-ssh-agent` for your
   Windows user (or the compatibility pipe if that is the active endpoint).
2. Point Git at the Windows OpenSSH client (once, in PowerShell or Git
   Bash):

   ```powershell
   git config --global core.sshCommand "C:/Windows/System32/OpenSSH/ssh.exe"
   ```

   VS Code's Git extension runs Git for Windows' `git.exe`, whose bundled
   SSH cannot use the named-pipe agent; this setting routes all Git SSH
   operations through Windows OpenSSH instead.
3. Restart VS Code and its terminals so they pick up the new
   `SSH_AUTH_SOCK`.
4. Verify in PowerShell: `ssh-add -L` lists your key (for a certificate
   key, the comment is the certificate common name).
5. Copy the public-key line with **Manage Keys… → Copy Pubkeys**, then
   follow GitHub's instructions to
   [add it to your account](https://docs.github.com/en/github/authenticating-to-github/connecting-to-github-with-ssh/adding-a-new-ssh-key-to-your-github-account).
6. Test: `ssh -T git@github.com` — your key may blink / ask for a PIN.
   A satisfactory result:

   ```
   Hi username! You've successfully authenticated, but GitHub does not provide shell access.
   ```

   Then clone/fetch with SSH from VS Code's Git extension or the terminal.

## Troubleshooting

* `ssh-add -L` is empty: check `$env:SSH_AUTH_SOCK` in PowerShell and
  restart VS Code after **WinCrypt Pipe → Setup**.
* Terminal `ssh` works but VS Code Git fails: check
  `git config --global core.sshCommand` prints
  `C:/Windows/System32/OpenSSH/ssh.exe`.
* Wrong key/account is offered: uncheck unwanted keys in
  **Manage Keys…**, or pin the host in `~/.ssh/config` with
  `IdentitiesOnly yes` and the matching identity file (only applies to
  file-loaded keys, not certificate-store or upstream keys).
