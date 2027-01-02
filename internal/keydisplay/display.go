package keydisplay

import "strings"

// SourceHelp returns the explanatory tooltip text for a key source.
func SourceHelp(source string) string {
	switch source {
	case "Windows Cert":
		return "Windows certificate store certificate."
	case "Memory":
		return "Held in memory only, loaded from key files or added by an SSH client via ssh-add."
	case "Upstream":
		return "Forwarded from another SSH agent."
	case "Hyper-V Host":
		return "Provided by the Hyper-V host agent."
	default:
		return source
	}
}

// TypeDisplay formats an SSH public-key type for compact UI display.
func TypeDisplay(keyType string) string {
	return strings.ToUpper(strings.TrimPrefix(keyType, "ssh-"))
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
