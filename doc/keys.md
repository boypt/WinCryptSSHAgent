# Key sources

WinCryptSSHAgent offers one agent interface to every SSH client, but the
keys behind it come from up to four different sources. This page describes
where each key lives, how it gets loaded, and how the sources interact.
The label in brackets is the **Source** shown in **Manage Keys…**.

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
  **Manage Keys…** with state `Filtered` and the reason.
* **Loading:** by default all eligible certificates are (re)loaded from
  the store. With `-disable-capi-autoload` / `WCSA_DISABLE_CAPI_AUTOLOAD=1`
  only certificates you checked in **Manage Keys…** are restored at
  startup (their SHA-256 fingerprints are kept in the registry, never key
  material).
* **OpenSSH certificates:** if `<CommonName>-cert.pub` or
  `<SerialNumber>-cert.pub` exists in your user profile folder, the same
  certificate key is additionally offered in OpenSSH-certificate form.
* **PIN / touch:** handled by Windows and the card provider.
  `-disable-pin-cache` clears the smart-card PIN cache after each
  operation; `-touch-notify` shows a reminder during slow signing.

## In-memory keys (`Memory`)

Plain SSH private keys held only in process memory (`KeyRingAgent`);
nothing is written to disk by the agent.

* **Loaded at startup** from `~/.ssh/id_*` (excluding `*.pub` / `*.cert`),
  from extra paths in `WCSA_KEYS` (`;`-separated), and from file paths
  saved by earlier manual imports (registry `SavedKeyFiles`).
* **Added manually** with **Manage Keys… → Add Key**.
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

* **Which pipe:** the pipe set in **Agent Status** (registry
  `UpstreamPipe`), or — when no pipe is configured — automatically
  `\\.\pipe\openssh-ssh-agent` when WinCryptSSHAgent itself could not
  listen on it because another agent already owns it.
* **Merging:** upstream identities are merged into every transport's key
  list unless the same public key is already held locally (local wins).
* **Signing:** forwarded to the upstream agent only for keys it holds;
  the private key never leaves that agent. Manual Confirm gates the
  forwarded signature too. Each operation dials afresh (2 s timeout), so
  an upstream restart only affects in-flight requests; you are notified
  once per outage.
* **Manage Keys…** can block upstream keys like any other source, but
  **Remove All** does not touch them — they belong to the other agent.

## Hyper-V host (`Hyper-V Host`)

Not a key store of its own: when this exe runs inside a Hyper-V guest VM
and reaches the host over vsock, it switches to a pure forwarding client
(`HVAgent`, see `sshagent/hyperv.go`). All listed keys — labeled
`Hyper-V Host` in the guest's **Manage Keys…** — and all signatures come
from the host's WinCryptSSHAgent, i.e. ultimately from the three sources
above on the host. The guest UI therefore shows every host key under
this one label, without distinguishing its original source; conversely
this label never appears in the host's own **Manage Keys…**, where keys
carry their real source (`Windows Cert` / `Memory` / `Upstream`). WSL2/Linux guests reach the same host keys through the
`socat` vsock bridge instead (see the
[WSL tutorial](wsl_tutorial.md)); there is no guest-side exe involved.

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

## Blocking keys

**Manage Keys…** has two independent blacklists, both persisted in the
registry under `HKCU\Software\WinCryptSSHAgent`:

* `BlockedCAPIKeyFingerprints` — certificate level: a blocked certificate
  is not loaded, and its plain and OpenSSH-certificate public-key forms
  are blocked too.
* `BlockedKeyFingerprints` — public-key level (SHA-256 of the SSH wire
  encoding): applies across **all** sources, including upstream and
  Hyper-V host keys.

Unchecking a key in **Manage Keys…** blocks it immediately and across
restarts; blocked keys are neither listed nor used for signing. Row
states are `Loaded`, `Blocked`, `Filtered` (ineligible certificate), and
`Not loaded` (e.g. certificate not selected while auto-load is off).
**Clear Blocked** removes both blacklists and reloads what becomes
available. **Remove All** is different: it forgets in-memory keys and
saved selections (file paths and certificate fingerprints) but leaves
blacklists and upstream keys untouched.
