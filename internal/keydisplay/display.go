package keydisplay

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"sort"
	"strings"
)

// SourceHelp returns the explanatory tooltip text for a key source.
func SourceHelp(source string) string {
	switch source {
	case "Windows Cert":
		return "Windows certificate store certificate."
	case "Memory":
		return "Held in memory only, loaded from key files or added by an SSH client via ssh-add."
	case "Upstream":
		return "Forwarded from another SSH agent."
	case "Security Key (Yubikey USB)":
		return "FIDO security key forwarded from the system OpenSSH agent (ssh-sk-helper); signing prompts on the plugged-in key."
	case "Hyper-V Host":
		return "Provided by the Hyper-V host agent."
	case "Registry":
		return "Blocked entry stored in the registry for a key that is not currently listed."
	default:
		return source
	}
}

// FingerprintFromDigest formats a SHA-256 digest as an SSH SHA256 fingerprint.
func FingerprintFromDigest(digest [sha256.Size]byte) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

// MissingBlockedFingerprints returns blocked fingerprints that are not matched
// by any listed row, split by certificate and public-key level and sorted for
// stable display at the bottom of the key list.
func MissingBlockedFingerprints(
	blockedCert, blockedPubkey map[[sha256.Size]byte]struct{},
	seenCert, seenPubkey map[[sha256.Size]byte]struct{},
) (missingCert, missingPubkey [][sha256.Size]byte) {
	missingCert = missingFingerprints(blockedCert, seenCert)
	missingPubkey = missingFingerprints(blockedPubkey, seenPubkey)
	return missingCert, missingPubkey
}

func missingFingerprints(blocked, seen map[[sha256.Size]byte]struct{}) [][sha256.Size]byte {
	var missing [][sha256.Size]byte
	for fp := range blocked {
		if _, ok := seen[fp]; !ok {
			missing = append(missing, fp)
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		return bytes.Compare(missing[i][:], missing[j][:]) < 0
	})
	return missing
}

// TypeDisplay formats an SSH public-key type for compact UI display.
// Security-key types collapse to the short forms OpenSSH itself uses
// (ED25519-SK, ECDSA-SK); certificate forms gain a -CERT suffix.
func TypeDisplay(keyType string) string {
	switch keyType {
	case "sk-ssh-ed25519@openssh.com":
		return "ED25519-SK"
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		return "ECDSA-SK"
	case "sk-ssh-ed25519-cert-v01@openssh.com":
		return "ED25519-SK-CERT"
	case "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
		return "ECDSA-SK-CERT"
	}
	return strings.ToUpper(strings.TrimPrefix(keyType, "ssh-"))
}

// CleanPubkeyLines trims whitespace from each line and drops empty ones.
func CleanPubkeyLines(lines []string) []string {
	cleaned := make([]string, 0, len(lines))
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			cleaned = append(cleaned, line)
		}
	}
	return cleaned
}

// PubkeysText joins public-key lines for the clipboard, one per line.
func PubkeysText(lines []string) string {
	return strings.Join(CleanPubkeyLines(lines), "\n")
}

// AuthorizedKeysSnippet returns a shell snippet that appends the given
// public keys to ~/.ssh/authorized_keys on a remote host, creating the
// directory and file with safe permissions. It returns "" when there are
// no keys to copy.
func AuthorizedKeysSnippet(lines []string) string {
	cleaned := CleanPubkeyLines(lines)
	if len(cleaned) == 0 {
		return ""
	}
	return "mkdir -pm700 $HOME/.ssh;_F=$HOME/.ssh/authorized_keys;echo>>$_F;cat >> $_F << 'EOF'\n" +
		strings.Join(cleaned, "\n") + "\n" +
		"EOF\n" +
		"chmod 600 $_F;unset _F;\n"
}

// FingerprintDisplay shortens a standard SHA-256 fingerprint while keeping its ends visible.
func FingerprintDisplay(fingerprint string) string {
	if len(fingerprint) < 34 {
		return fingerprint
	}
	return fingerprint[:21] + " ... " + fingerprint[len(fingerprint)-13:]
}

// State returns the concise state label shown beside a managed key.
func State(blocked, loaded bool, reason string) string {
	switch {
	case blocked:
		return "Blocked"
	case loaded:
		return "Loaded"
	case reason != "" && reason != "Not selected (auto-load off)":
		return "Filtered"
	default:
		return "Not loaded"
	}
}
