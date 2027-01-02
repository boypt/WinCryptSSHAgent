// Package upstreamconfig holds the pure (platform-independent) parsing and
// formatting rules for upstream named-pipe configuration: user-entered pipe
// lists and the multi-line detail text shown for them. It is unit-tested on
// Linux; the Windows-only dialing lives in sshagent.
package upstreamconfig

import (
	"fmt"
	"strings"
	"unicode"
)

// MaxDetailLines caps how many pipe paths the status window lists inline;
// the rest collapse into a "+N more" line (full list stays in the tooltip).
const MaxDetailLines = 4

// ValidatePipePath normalizes slashes and checks that path is a plain
// \\.\pipe\<name> path. An empty path is valid only as input before parsing.
func ValidatePipePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	path = strings.ReplaceAll(path, "/", `\`)
	if strings.ContainsRune(path, '\x00') ||
		!strings.HasPrefix(strings.ToLower(path), `\\.\pipe\`) ||
		strings.TrimSpace(path[len(`\\.\pipe\`):]) == "" ||
		strings.ContainsAny(path[len(`\\.\pipe\`):], `\/`) {
		return path, fmt.Errorf("enter a named pipe path such as \\\\.\\pipe\\agent")
	}
	return path, nil
}

// PipeKey is the case-insensitive identity of a pipe path, used for
// de-duplication and owned-pipe comparisons.
func PipeKey(path string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(path), `\`))
}

// ParsePipeList splits user input on whitespace and commas, validates and
// normalizes each entry, and de-duplicates case-insensitively while keeping
// first-seen order. Empty input yields an empty list.
func ParsePipeList(input string) ([]string, error) {
	fields := strings.FieldsFunc(input, func(r rune) bool {
		return unicode.IsSpace(r) || r == ','
	})
	var out []string
	seen := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		normalized, err := ValidatePipePath(f)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", f, err)
		}
		key := PipeKey(normalized)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

// FormatPipeList renders pipes as a single comma-separated input string.
func FormatPipeList(pipes []string) string {
	return strings.Join(pipes, ", ")
}

// DetailText renders pipes one per line for the status window's small-print
// detail column, collapsing the overflow beyond MaxDetailLines.
func DetailText(pipes []string) string {
	if len(pipes) == 0 {
		return ""
	}
	if len(pipes) <= MaxDetailLines {
		return strings.Join(pipes, "\r\n")
	}
	lines := append([]string{}, pipes[:MaxDetailLines]...)
	lines = append(lines, fmt.Sprintf("+%d more", len(pipes)-MaxDetailLines))
	return strings.Join(lines, "\r\n")
}
