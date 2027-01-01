package keydisplay

import "testing"

func TestSourceHelp(t *testing.T) {
	tests := []struct {
		source string
		want   string
	}{
		{"Windows Cert", "Windows certificate store certificate."},
		{"Memory", "Held in memory only, loaded from key files or added by an SSH client via ssh-add."},
		{"Upstream", "Forwarded from another SSH agent."},
		{"Hyper-V Host", "Provided by the Hyper-V host agent."},
		{"Custom", "Custom"},
	}
	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			if got := SourceHelp(tt.source); got != tt.want {
				t.Errorf("SourceHelp(%q) = %q, want %q", tt.source, got, tt.want)
			}
		})
	}
}

func TestTypeDisplay(t *testing.T) {
	tests := []struct {
		keyType string
		want    string
	}{
		{"ssh-ed25519", "ED25519"},
		{"ssh-rsa", "RSA"},
		{"ecdsa-sha2-nistp256", "ECDSA-SHA2-NISTP256"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.keyType, func(t *testing.T) {
			if got := TypeDisplay(tt.keyType); got != tt.want {
				t.Errorf("TypeDisplay(%q) = %q, want %q", tt.keyType, got, tt.want)
			}
		})
	}
}

func TestFingerprintDisplay(t *testing.T) {
	tests := []struct {
		fingerprint string
		want        string
	}{
		{"SHA256:0123456789abcdefghijklmnopqr", "SHA256:012345 ... mnopqr"},
		{"SHA256:0123456789abcdef", "SHA256:0123456789abcdef"},
		{"SHA256:short", "SHA256:short"},
		{"MD5:0123456789abcdefghijklmnopqr", "MD5:0123456789abcdefghijklmnopqr"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.fingerprint, func(t *testing.T) {
			if got := FingerprintDisplay(tt.fingerprint); got != tt.want {
				t.Errorf("FingerprintDisplay(%q) = %q, want %q", tt.fingerprint, got, tt.want)
			}
		})
	}
}

func TestState(t *testing.T) {
	tests := []struct {
		name    string
		blocked bool
		loaded  bool
		reason  string
		want    string
	}{
		{"blocked takes precedence", true, true, "provider error", "Blocked"},
		{"loaded takes precedence", false, true, "provider error", "Loaded"},
		{"filtered reason", false, false, "EKU not valid", "Filtered"},
		{"not selected reason", false, false, "Not selected (auto-load off)", "Not loaded"},
		{"no reason", false, false, "", "Not loaded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := State(tt.blocked, tt.loaded, tt.reason); got != tt.want {
				t.Errorf("State(%t, %t, %q) = %q, want %q", tt.blocked, tt.loaded, tt.reason, got, tt.want)
			}
		})
	}
}
