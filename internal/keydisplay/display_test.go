package keydisplay

import (
	"crypto/sha256"
	"reflect"
	"testing"
)

func TestTypeDisplay(t *testing.T) {
	tests := []struct {
		keyType string
		want    string
	}{
		{"ssh-ed25519", "ED25519"},
		{"ssh-rsa", "RSA"},
		{"ecdsa-sha2-nistp256", "ECDSA-SHA2-NISTP256"},
		{"sk-ssh-ed25519@openssh.com", "ED25519-SK"},
		{"sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA-SK"},
		{"sk-ssh-ed25519-cert-v01@openssh.com", "ED25519-SK-CERT"},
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
		{"SHA256:0123456789abcdefghijklmnopqrstuvwxyzABCDEFG", "SHA256:0123456789abcd ... uvwxyzABCDEFG"},
		{"SHA256:short", "SHA256:short"},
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

func TestFingerprintFromDigest(t *testing.T) {
	digest := sha256.Sum256(nil)
	if got, want := FingerprintFromDigest(digest), "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"; got != want {
		t.Errorf("FingerprintFromDigest(empty SHA-256) = %q, want %q", got, want)
	}
}

func TestMissingBlockedFingerprints(t *testing.T) {
	fp := func(b byte) [sha256.Size]byte {
		var out [sha256.Size]byte
		out[0] = b
		return out
	}
	set := func(values ...byte) map[[sha256.Size]byte]struct{} {
		out := make(map[[sha256.Size]byte]struct{}, len(values))
		for _, v := range values {
			out[fp(v)] = struct{}{}
		}
		return out
	}

	tests := []struct {
		name            string
		blockedCert     map[[sha256.Size]byte]struct{}
		blockedPubkey   map[[sha256.Size]byte]struct{}
		seenCert        map[[sha256.Size]byte]struct{}
		seenPubkey      map[[sha256.Size]byte]struct{}
		wantMissingCert [][sha256.Size]byte
		wantMissingPub  [][sha256.Size]byte
	}{
		{
			name: "no blocked entries",
		},
		{
			name:            "present entries are excluded",
			blockedCert:     set(1, 2),
			blockedPubkey:   set(1, 2),
			seenCert:        set(2),
			seenPubkey:      set(1),
			wantMissingCert: [][sha256.Size]byte{fp(1)},
			wantMissingPub:  [][sha256.Size]byte{fp(2)},
		},
		{
			name:            "missing entries are sorted and levels stay independent",
			blockedCert:     set(9, 3, 5),
			blockedPubkey:   set(7, 3),
			seenCert:        set(4),
			seenPubkey:      set(9),
			wantMissingCert: [][sha256.Size]byte{fp(3), fp(5), fp(9)},
			wantMissingPub:  [][sha256.Size]byte{fp(3), fp(7)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCert, gotPub := MissingBlockedFingerprints(tt.blockedCert, tt.blockedPubkey, tt.seenCert, tt.seenPubkey)
			if !reflect.DeepEqual(gotCert, tt.wantMissingCert) {
				t.Errorf("missing certificates = %x, want %x", gotCert, tt.wantMissingCert)
			}
			if !reflect.DeepEqual(gotPub, tt.wantMissingPub) {
				t.Errorf("missing public keys = %x, want %x", gotPub, tt.wantMissingPub)
			}
		})
	}
}
