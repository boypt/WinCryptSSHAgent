# Key sources

WinCryptSSHAgent offers one agent interface to every SSH client, but the
keys behind it come from up to four different sources. This page describes
where each key lives, how it gets loaded, and how the sources interact.
The label in brackets is the **Source** shown in **Key Manager**.

| Source | Label | Private key lives in | Signing happens in |
|---|---|---|---|
| Windows Certificate Store | `Windows Cert` | Certificate store / smart card (never leaves it) | WinCryptSSHAgent, via Windows CryptoAPI |
| In-memory keyring | `Memory` | Process memory only | WinCryptSSHAgent |
| External agent (upstream) | `Upstream` | The other agent (e.g. Bitwarden) | The other agent |
| Hyper-V host | `Hyper-V Host` | The host's agent, in a guest VM only | The host's WinCryptSSHAgent |

## Windows certificates (`Windows Cert`)

Loaded through CryptoAPI from the current user's certificate store
(`CAPIAgent` in `sshagent/capi_agent.go`); smart cards such as YubiKey PIV
work without installing a driver.

* **Eligible keys:** RSA and ECDSA (P-256/P-384/P-521) certificates with a
  private key. Certificates whose EKU is only BitLocker/EFS or Server
  Authentication are filtered out; with `-smart-card-logon-only`, only
  certificates carrying **both** Client Authentication and Smart Card
  Logon EKUs are offered. Filtered certificates still appear in
  **Key Manager** with state `Filtered` and the reason.
* **Loading:** by default all eligible certificates are (re)loaded from
  the store. With `-disable-capi-autoload` / `WCSA_DISABLE_CAPI_AUTOLOAD=1`
  only certificates you checked in **Key Manager** are restored at
  startup (only their fingerprints are remembered, never key material).
* **OpenSSH certificates:** an X.509 certificate cannot be converted into
  OpenSSH's certificate format, so the agent uses a public-key override:
  if `<CommonName>-cert.pub` or `<SerialNumber>-cert.pub` exists in your
  user profile folder, the same certificate key is additionally offered
  in OpenSSH-certificate form.
* **PIN / touch:** handled by Windows and the card provider.
  `-disable-pin-cache` clears the smart-card PIN cache after each
  operation; `-touch-notify` shows a delayed touch notification during slow signing.

## In-memory keys (`Memory`)

Plain SSH private keys held only in process memory (`KeyRingAgent`);
nothing is written to disk by the agent.

* **Loaded at startup** from `~/.ssh/id_*` (excluding `*.pub` / `*.cert`),
  from extra paths in `WCSA_KEYS` (`;`-separated), and from file paths
  saved by earlier manual imports.
* **Added manually** with **Key Manager → Add Key**.
* **Added by clients:** `ssh-add` over any transport adds to this keyring
  (it is the `Add` target of the composed agent).
* **Encrypted keys:** the passphrase is tried in this order —
  `WCSA_KEY_PASSPHRASE`, the `WCSA_ASKPASS` helper (startup auto-load
  only), earlier successful passphrases from this run, then a dialog.
  `WCSA_KEYS`, `WCSA_KEY_PASSPHRASE` and `WCSA_ASKPASS` are cleared from
  the process environment after startup auto-load.
* PuTTY `.ppk` files are not supported; convert them with PuTTYgen first.

## External agent (`Upstream`)

Another SSH agent listening on a Windows named pipe — for example
[Bitwarden Desktop](https://github.com/bitwarden/clients) or the
open-source [NativeWarden](https://github.com/hronro/nativewarden).

* **Which pipe:** the pipe set in **Agent Status**, or — when no pipe is
  configured — automatically
  `\\.\pipe\openssh-ssh-agent` when WinCryptSSHAgent itself could not
  listen on it because another agent already owns it.
* **FIDO security keys:** `sk-*` identities forwarded from the *system*
  OpenSSH agent are shown under their own **Security Key (Yubikey USB)**
  source in Key Manager. Download them from the plugged-in key (or reload
  previously downloaded handle files) with Key Manager's
  **Add Key → From Security Key (USB)**; see the
  [YubiKey tutorial](yubikey_tutorial.md).
* **Merging:** upstream identities are merged into every transport's key
  list unless the same public key is already held locally (local wins).
* **Signing:** forwarded to the upstream agent only for keys it holds;
  the private key never leaves that agent. Manual Confirm gates the
  forwarded signature too. Each operation dials afresh (2 s timeout), so
  an upstream restart only affects in-flight requests; you are notified
  once per outage.
* **Key Manager** can block upstream keys like any other source, but
  **Remove All** does not touch them — they belong to the other agent.

## Hyper-V host (`Hyper-V Host`)

Not a key store of its own: when this exe runs inside a Hyper-V guest VM
and reaches the host over vsock, it switches to a pure forwarding client
(`HVAgent`, see `sshagent/hyperv.go`). All listed keys — labeled
`Hyper-V Host` in the guest's **Key Manager** — and all signatures come
from the host's WinCryptSSHAgent, i.e. ultimately from the three sources
above on the host. The guest UI therefore shows every host key under
this one label, without distinguishing its original source; conversely
this label never appears in the host's own **Key Manager**, where keys
carry their real source (`Windows Cert` / `Memory` / `Upstream`). WSL2/Linux guests reach the same host keys through the
`socat` vsock bridge instead (see the
[YubiKey tutorial](yubikey_tutorial.md)); there is no guest-side exe involved.

## How the sources combine

* **Listing order / de-duplication:** local keys first (memory, then
  certificates, in that composition order), then upstream keys whose
  public key is not already listed. The same public key is therefore
  offered once, from the highest-priority local source.
* **Signing order:** backends are tried in order — memory keyring,
  certificate store, upstream. Fall-through to the next backend happens
  **only** when a backend reports it does not hold the key
  (`ErrKeyNotFound`); a declined confirmation, a wrong PIN, or any other
  error aborts immediately instead of silently trying another key.
* **ssh-add / remove / lock** act on the memory keyring only. In Hyper-V
  guest mode the forwarding client does not accept added keys.

## Managing keys in the tray UI

* Import failures never block: a decrypt failure shows a warning dialog,
  while cancelled prompts and unreadable files are skipped with a toast.
  The startup-only variables (`WCSA_KEYS`, `WCSA_KEY_PASSPHRASE`,
  `WCSA_ASKPASS`) are cleared from the process environment after
  auto-load, so manual imports always use the built-in dialog.
* Manually imported file keys and selected Windows certificates are
  remembered for later starts; only file paths and SHA-256 certificate
  fingerprints are remembered, never private-key material.
* **Key Manager** lists all Windows certificates (including blocked and
  EKU-ineligible ones), in-memory keys, and upstream keys. Its bottom
  buttons are **Add Key** (import a private key), **Remove All**, and
  **Copy Pubkeys** (copy the checked public-key lines, e.g. for
  `authorized_keys`). Blocked entries still present in the registry but
  not matching any listed key are shown at the bottom; checking one
  removes that block entry.
* **Remove All** removes keys currently held in memory and forgets saved
  file paths and certificate fingerprints. It does not delete key files
  or certificates, does not affect upstream keys, and does not clear the
  block lists. The certificate-store scan resumes on the next start
  unless `-disable-capi-autoload` is enabled; `~/.ssh` and `WCSA_KEYS`
  loading is unchanged.

## Blocking keys

**Key Manager** has two independent block lists, both remembered across
restarts:

* Certificate level: a blocked certificate is not loaded, and its plain
  and OpenSSH-certificate public-key forms are blocked too.
* Public-key level: applies across **all** sources, including upstream
  and Hyper-V host keys.

Unchecking a key in **Key Manager** blocks it immediately and across
restarts; blocked keys are neither listed nor used for signing. Row
states are `Loaded`, `Blocked`, `Filtered` (ineligible certificate), and
`Not loaded` (e.g. certificate not selected while auto-load is off).
Blocked registry entries without a matching listed key appear at the
bottom of the list and can be unblocked individually by checking them.
**Remove All** is different: it forgets in-memory keys and saved
selections (file paths and certificate fingerprints) but leaves
blacklists and upstream keys untouched.
