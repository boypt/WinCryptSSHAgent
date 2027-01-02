# YubiKey tutorial

There are two ways to use a YubiKey (or any FIDO2 security key) for SSH with
WinCryptSSHAgent, depending on what your key supports:

| Your key | Path | Where the key shows up |
|---|---|---|
| Security Key NFC/C and other FIDO-only keys | FIDO2 resident credential, forwarded from the system OpenSSH agent | Key Manager group **Security Key (Yubikey USB)** |
| YubiKey 5 series (has PIV) | PIV smart card in the Windows certificate store | Key Manager group **Windows Cert** |

The **FIDO path (below) needs no `ykman`** for day-to-day use: downloading
the key from the device into this PC, loading it, and signing are all done
by WinCryptSSHAgent together with the OpenSSH client Windows already ships.
`ykman.exe` is only an optional, one-time tool for setting the FIDO PIN or
inspecting/deleting credentials on the device.

For where the resulting keys are held and which other key sources exist,
see [Key sources](keys.md).

## FIDO security key (recommended for FIDO-only keys)

### Prerequisites

* A FIDO2 security key plugged in over **USB** for the download step
  (signing later also needs the key present; NFC/BLE do not work for the
  download, which uses the USB transport).
* Windows OpenSSH 8.9 or newer (built into current Windows 10/11).
* A FIDO PIN set on the key. Most keys have one set by their first user; if
  yours never had one, set it once with the YubiKey Manager GUI or
  `ykman.exe fido access change-pin`.
* WinCryptSSHAgent running.

### Create the credential (once, only if the key has none yet)

Check first (optional, needs the PIN):

```powershell
ykman.exe fido credentials list
```

If an entry with RP ID `ssh:` already exists, skip this step. Otherwise
create a resident (discoverable) credential in an **elevated** PowerShell
(or Windows Terminal):

```powershell
ssh-keygen -t ed25519-sk -O resident -f $env:USERPROFILE\.ssh\id_ed25519_sk
```

This must run elevated on Windows — without elevation the download/enroll
fails with a misleading `invalid format`. Answer the passphrase prompt with
Enter (empty), then touch the key when it blinks. On firmware older than
5.2.3 use `-t ecdsa-sk` instead of `ed25519-sk`. The private key never
leaves the device; the file written is only a handle reference.

### Enable system-agent forwarding

1. Right-click the tray icon → **Agent Status**.
2. On the **OpenSSH Pipe** row, tick **Use System** and accept the
   one-time UAC prompt. This sets the Windows `ssh-agent` service to its
   default (manual) start type and starts it, and WinCrypt stops listening
   on `\\.\pipe\openssh-ssh-agent` itself: the pipe is now served natively
   by the system agent — including `ssh-sk-helper` for FIDO keys — and
   WinCrypt uses it as an upstream, merges its identities, and forwards
   signing. The row then reads `OpenSSH Pipe (as upstream)` with status
   `System · Available`.

### Download the key into this PC and load it

1. Right-click the tray icon → **Key Manager**.
2. Click **Add Key → From Security Key (USB)**.
3. In the elevated window that opens, follow its prompts: enter the PIN
   when asked and touch the key when it blinks. The window is titled
   `WinCryptSSHAgent - Security Key Download (ssh-keygen -K)`; a yellow
   line tells you to touch the key, and the lines after
   `Running: …\ssh-keygen.exe -K` are that program's own output.
4. The resident credential is downloaded to
   `~\.ssh\id_ed25519_sk_rk_…`, loaded into the system agent, and a dialog
   shows the public key — click OK to copy it. The key now appears in Key
   Manager under **Security Key (Yubikey USB)**, next to your other keys.

On later starts WinCrypt automatically reloads the downloaded handle files
into the system agent once that agent is reachable. If you restart the
`ssh-agent` service by itself and the key disappears from the list, click
**Add Key → From Security Key (USB)** again: with the handle file already on
disk it just reloads it (the device is only needed for signing).

### Authorize the server and connect

1. Put the copied public-key line into `~/.ssh/authorized_keys` on the
   target machine (or use **Copy Pubkeys** in Key Manager later).
2. Connect normally, e.g. `ssh host`, through any OpenSSH client (Windows
   OpenSSH, WSL1/WSL2 via the Agent Status **Setup** snippets, Git Bash).
3. Touch the key when it blinks; credentials created with verification
   also ask for the PIN first.

### Notes and troubleshooting

* **Wrong PIN**: close the elevated window and retry from
  **Download Security Key**. The device counts retries and can lock —
  do not brute-force it.
* **No window appears**: the UAC prompt was probably declined, or no
  key is plugged in over USB. The footer in Key Manager says which.
* **`invalid format`**: the download ran non-elevated or through the
  system service's helper, which cannot see the device. The built-in
  flow always elevates and downloads in your session; if you run
  `ssh-keygen` manually, do it from an elevated shell.
* **Key listed but signing fails**: the device is not plugged in (or a
  different key is). Listing only needs the handle file; signing needs
  the physical key.
* **Deleting the handle file** does not delete the credential on the key;
  download it again any time. Deleting the credential itself is a
  device operation (`ykman.exe fido credentials delete …` or the
  YubiKey Manager GUI) — not needed for normal use.
* **New PC, same key**: plug the key in, enable **Use System**, and click
  **Download Security Key** — the resident credential is downloaded and
  loaded there too, no file copying needed.

## YubiKey 5 PIV smart card

This path needs a YubiKey 5 series key with the PIV application (a
Security Key NFC/C has none: `ykman.exe piv info` answers
`PIV is not available on this YubiKey`). The key creation works the same
regardless of client; the last steps show connecting a WSL shell.

### Prerequisites

* Fresh YubiKey 5
* Yubico software from https://www.yubico.com/products/services-software/download/smart-card-drivers-tools/
  * YubiKey Manager (graphic interface) - it also installs `ykman.exe` on your PATH
  * YubiKey Smart Card Minidriver (Windows) - no driver is needed for PIV use with WinCryptSSHAgent; install it only if your ECC certificate is not recognized by Windows (see the note at the end of the certificate-store step)
* WinCrypt SSH Agent from https://github.com/boypt/WinCryptSSHAgent/releases
* Console (ie. `cmd.exe` or Windows Terminal)

### Steps

#### Insert YubiKey into USB port of your computer

You can check with Device Manager (`devmgmt.msc`) that the system recognized your key. It will be listed under *Smart Cards* (as *YubiKey Smart Card Minidriver* if you installed Yubico's minidriver, otherwise via Windows' inbox smart-card driver).

#### Change default PIN and PUK

Execute following commands, provide new PIN and PUK when prompted:

1. `ykman.exe piv access set-retries 5 10`
1. `ykman.exe piv access change-pin --pin 123456`
1. `ykman.exe piv access change-puk --puk 12345678`
1. `ykman.exe piv access change-management-key --generate --protect --touch`

This will give you a YubiKey with PIN and PUK that is only known to you and requires touch to change keys on it. Note: `set-retries` resets the PIN and PUK to their factory defaults, so run it first, before changing them.

#### Generate Keys

1. `ykman.exe piv keys generate --algorithm ECCP384 --format PEM --pin-policy ONCE --touch-policy ALWAYS 9a "%UserProfile%\Desktop\%username%_public_key.pem"`

    Command generates private key inside of YubiKey. It is not possible to extract it so it is very secure. Also it requires a touch every time it is used for authentication.

1. `ykman.exe piv certificates generate --valid-days 1825 --subject "CN=SSH Key" 9a "%UserProfile%\Desktop\%username%_public_key.pem"`

    Command generates a self-signed certificate for the public key (the `--subject` must be an RFC 4514 name such as `CN=...`). In brief: Windows needs the certificate when speaking to your YubiKey. Pick a long validity (e.g. 5 years): after expiry, regenerate the certificate with this command. If your organization issues certificates instead, create a CSR with `ykman.exe piv certificates request`, have it signed, and import the result with `ykman.exe piv certificates import`.

#### Check Windows Certificate Store

1. Unplug your YubiKey.
1. Plug your YubiKey back.
1. Run Certificate Manager Tool (`certmgr.msc`) and in *Certificates - Current User \ Personal \ Certificates* your certificate named **SSH key** should be visible.

***NOTE:*** The [Allow ECC certificates to be used for logon and authentication](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-group-policy-and-registry-settings#allow-ecc-certificates-to-be-used-for-logon-and-authentication) Group Policy (*gpedit.msc > Computer Configuration > Administrative Templates > Windows Components > Smart Card*) only gates Windows/domain sign-in with ECC certificates — it is not needed for SSH use, only if you also sign in to Windows with this key.

***NOTE#2:*** If Windows does not recognize your ECC certificate, install the [YubiKey Smart Card Minidriver](https://www.yubico.com/support/download/smart-card-drivers-tools/).

#### Configure YubiKey for SSH in WSL and target machine

1. Ensure that `WinCryptSSHAgent.exe` is running.
1. (WSL2 only) Run your WSL console and execute the command `which socat` to check if `socat` is present.

   *Some WSL Linux distros don't include `socat` by default.*

   If `socat` is not installed, install it before continuing. (Debian/Ubuntu example: `sudo apt install -y socat`)
1. Open **Agent Status** from the tray menu and choose **Setup** beside **WSL1 Agent** (or **Hyper-V / WSL2 Agent** when using WSL2 and/or Hyper-V), then press OK to copy the command to your clipboard.

    A line like `export SSH_AUTH_SOCK=/mnt/c/Users/Jane/wincrypt-wsl.sock` will be copied into your clipboard for WSL1.

    For WSL2 / Hyper-V, **Setup** copies the ready-to-paste `socat` snippet that bridges a guest Unix socket to the host over vsock — use the copied text as-is instead of hand-writing it (`ss` must be available in the guest).
1. Run your WSL console and execute command from previous step.
1. `ssh` into your target machine, authenticate with credentials used until now.
1. Right-click the tray icon, select **Key Manager**, then click **Copy Pubkeys**.

    All checked keys in SSH format will be copied. You need to locate one named **SSH key**.

1. Copy the line with *SSH key* into `~/.ssh/authorized_keys` on the target machine.
1. Disconnect from target machine.

#### Use YubiKey for SSH

1. `ssh` into your machine.
1. Provide PIN when Windows asks.
1. Touch YubiKey when it blinks (the generated key uses `--touch-policy ALWAYS`).
1. You should be allowed into your target machine. Enjoy!
