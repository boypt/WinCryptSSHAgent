# Yubikey on WSL

This tutorial will guide you to configure YubiKey so it can be used with SSH under WSL. We will use YubiKey as a PIV Compatible Smart Card. Note that YubiKey also has other modes that can be used for secure SSH access like GPG that are not covered in this tutorial. For where the resulting key is held and which other key sources exist, see [Key sources](keys.md).

## Prerequisites

* Fresh YubiKey 5 
* Yubico software from https://www.yubico.com/products/services-software/download/smart-card-drivers-tools/
  * YubiKey Manager (graphic interface) - it also installs `ykman.exe`
  * YubiKey Smart Card Minidriver (Windows) - no driver is needed for PIV use with WinCryptSSHAgent; install it only if your ECC certificate is not recognized by Windows (see the note at the end of the certificate-store step)
* WinCrypt SSH Agent from https://github.com/boypt/WinCryptSSHAgent/releases
* Console (ie. `cmd.exe` or Windows Terminal)

## Steps

### Insert YubiKey into USB port of your computer
   
You can check with Device Manager (`devmgmt.msc`) that the system recognized your key. It will be listed under *Smart Cards* as *YubiKey Smart Card Minidriver*.

### Change default PIN and PUK

Execute following commands, provide new PIN and PUK when prompted:

1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv access set-retries 5 10`
1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv access change-pin --pin 123456`
1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv access change-puk --puk 12345678`
1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv access change-management-key --generate --protect --touch`

  This will give you a YubiKey with PIN and PUK that is only known to you and requires touch to change keys on it.

### Generate Keys

1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv keys generate --algorithm ECCP384 --format PEM --pin-policy ONCE --touch-policy ALWAYS 9a "%UserProfile%\Desktop\%username%_public_key.pem"`

    Command generates private key inside of YubiKey. It is not possible to extract it so it is very secure. Also it requires a touch every time it is used for authentication.

1. `"C:\Program Files\Yubico\YubiKey Manager\ykman.exe" piv certificates generate --valid-days 365 --subject "SSH Key" 9a "%UserProfile%\Desktop\%username%_public_key.pem"`

    Command generates a certificate from your public key. In brief: Windows needs it when speaking to your YubiKey.

### Check Windows Certificate Store 

 1. Unplug your YubiKey.
 1. Plug your YubiKey back.
 1. Run Certificate Manager Tool (`certmgr.msc`) and in *Certificates - Current User \ Personal \ Certificates* your certificate named **SSH key** should be visible.

***NOTE:*** Please make sure [Allow ECC certificates to be used for logon and authentication](https://docs.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-group-policy-and-registry-settings#allow-ecc-certificates-to-be-used-for-logon-and-authentication) in *Group Policy Editor (gpedit.msc) > Computer Configuration > Administrative Templates > Windows Components > Smart Card* is enabled.

***NOTE#2:*** If Windows does not recognize your ECC certificate, install the [YubiKey Smart Card Minidriver](https://www.yubico.com/support/download/smart-card-drivers-tools/).

### Configure YubiKey for SSH in WSL and target machine

1. Ensure that `WinCryptSSHAgent.exe` is running.
1. (WSL2 only) Run your WSL console and execute the command `which socat` to check if `socat` is present.

   *Some WSL Linux distros don't include `socat` by default.*

   If `socat` is not installed, install it before continuing. (Debian/Ubuntu example: `sudo apt install -y socat`)
1. Open **Agent Status** from the tray menu and choose **Setup** beside **WSL1 Agent** (or **Hyper-V / WSL2 Agent** when using WSL2 and/or Hyper-V), then press OK to copy the command to your clipboard.

    A line like `export SSH_AUTH_SOCK=/mnt/c/Users/Jane/wincrypt-wsl.sock` will be copied into your clipboard for WSL1.

    For WSL2 / Hyper-V, lines like this will be copied into your clipboard (this bridges a guest Unix socket to the host over vsock; `ss` must be available):
    ```
    export SSH_AUTH_SOCK=/tmp/wincrypt-hv.sock
    ss -lnx | grep -q $SSH_AUTH_SOCK
    if [ $? -ne 0 ]; then
     rm -f $SSH_AUTH_SOCK
      (setsid nohup socat UNIX-LISTEN:$SSH_AUTH_SOCK,fork SOCKET-CONNECT:40:0:x0000x33332222x02000000x00000000 >/dev/null 2>&1) & disown
    fi
    ```
1. Run your WSL console and execute command from previous step.
1. `ssh` into your target machine, authenticate with credentials used until now.
1. Right-click the tray icon, select **Manage Keys…**, then click **Copy Pubkeys**.

    All checked keys in SSH format will be copied. You need to locate one named **SSH key**.

1. Copy the line with *SSH key* into `~/.ssh/authorized_keys` on the target machine.
1. Disconnect from target machine.

### Use YubiKey for SSH

1. `ssh` into your machine.
1. Provide PIN when Windows asks.
1. Touch YubiKey when it blinks (the generated key uses `--touch-policy ALWAYS`).
1. You should be allowed into your target machine. Enjoy!




