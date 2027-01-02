package upstreamconfig

import (
	"reflect"
	"testing"
)

func TestIsSKHandleFileName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"id_ed25519_sk", true},
		{"id_ecdsa_sk", true},
		{"id_ed25519_sk_rk_f9506f863a0a13efeea6bf7b8b3b8cd821291a212e499f6493b303bf9ddbbe0a", true},
		{"my_key_sk_backup", true},
		{`C:\Users\Ben\.ssh\id_ed25519_sk`, true},
		{"/home/ben/.ssh/id_ed25519_sk", true},
		{"id_ed25519_sk.pub", false},
		{"id_ed25519_sk_rk_abc.pub", false},
		{"id_ed25519", false},
		{"id_ed25519.pub", false},
		{"known_hosts", false},
		{"config", false},
		{"sk", false},
	}
	for _, tc := range tests {
		if got := IsSKHandleFileName(tc.name); got != tc.want {
			t.Errorf("IsSKHandleFileName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNewSKHandleFiles(t *testing.T) {
	tests := []struct {
		name   string
		before []string
		after  []string
		want   []string
	}{
		{
			name:   "new download appears",
			before: []string{"id_ed25519", "config"},
			after:  []string{"id_ed25519", "id_ed25519_sk_rk_abc", "id_ed25519_sk_rk_abc.pub", "config"},
			want:   []string{"id_ed25519_sk_rk_abc"},
		},
		{
			name:   "nothing new",
			before: []string{"id_ed25519_sk"},
			after:  []string{"id_ed25519_sk", "id_ed25519_sk.pub"},
			want:   nil,
		},
		{
			name:   "duplicates and non-sk entries ignored",
			before: nil,
			after:  []string{"a_sk", "a_sk", "readme", "b_sk"},
			want:   []string{"a_sk", "b_sk"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NewSKHandleFiles(tc.before, tc.after); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("NewSKHandleFiles(%q, %q) = %q, want %q", tc.before, tc.after, got, tc.want)
			}
		})
	}
}
