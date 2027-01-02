package upstreamconfig

import (
	"strings"
)

// IsSKHandleFileName reports whether name looks like an OpenSSH security-key
// handle file (the file ssh-keygen writes for an sk key: it carries the
// public key and credential handle, never key material). Downloaded resident
// keys get a "_rk_<hash>" suffix, hence the contains check; ".pub" files are
// public keys, not handles.
func IsSKHandleFileName(name string) bool {
	base := name
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	if strings.HasSuffix(strings.ToLower(base), ".pub") {
		return false
	}
	return strings.Contains(base, "_sk")
}

// NewSKHandleFiles returns handle-file names present in after but not in
// before, preserving after's order and skipping duplicates.
func NewSKHandleFiles(before, after []string) []string {
	seen := make(map[string]struct{}, len(before))
	for _, name := range before {
		seen[name] = struct{}{}
	}
	var out []string
	for _, name := range after {
		if !IsSKHandleFileName(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}
