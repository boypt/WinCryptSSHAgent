package upstreamconfig

import (
	"reflect"
	"testing"
)

func TestParsePipeList(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr bool
	}{
		{name: "empty", input: "", want: nil},
		{name: "only separators", input: " , \t,, ", want: nil},
		{name: "single", input: `\\.\pipe\my-agent`, want: []string{`\\.\pipe\my-agent`}},
		{name: "space separated", input: `\\.\pipe\a \\.\pipe\b`, want: []string{`\\.\pipe\a`, `\\.\pipe\b`}},
		{name: "comma separated", input: `\\.\pipe\a,\\.\pipe\b`, want: []string{`\\.\pipe\a`, `\\.\pipe\b`}},
		{name: "mixed separators and padding", input: "  " + `\\.\pipe\a` + " ,\t" + `\\.\pipe\b` + ",, ", want: []string{`\\.\pipe\a`, `\\.\pipe\b`}},
		{name: "forward slashes normalized", input: `//./pipe/agent`, want: []string{`\\.\pipe\agent`}},
		{name: "duplicates removed keeping first order", input: `\\.\pipe\b \\.\pipe\a \\.\PIPE\B`, want: []string{`\\.\pipe\b`, `\\.\pipe\a`}},
		{name: "missing prefix", input: `pipe\agent`, wantErr: true},
		{name: "empty pipe name", input: `\\.\pipe\`, wantErr: true},
		{name: "nested pipe name", input: `\\.\pipe\sub\agent`, wantErr: true},
		{name: "second entry invalid", input: `\\.\pipe\a not-a-pipe`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePipeList(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParsePipeList(%q) = %v, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePipeList(%q) error: %v", tc.input, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParsePipeList(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestDetailText(t *testing.T) {
	tests := []struct {
		name  string
		pipes []string
		want  string
	}{
		{name: "empty", pipes: nil, want: ""},
		{name: "one", pipes: []string{`\\.\pipe\a`}, want: `\\.\pipe\a`},
		{name: "at cap", pipes: []string{`a`, `b`, `c`, `d`}, want: "a\r\nb\r\nc\r\nd"},
		{name: "over cap collapses", pipes: []string{`a`, `b`, `c`, `d`, `e`, `f`}, want: "a\r\nb\r\nc\r\nd\r\n+2 more"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetailText(tc.pipes); got != tc.want {
				t.Errorf("DetailText(%q) = %q, want %q", tc.pipes, got, tc.want)
			}
		})
	}
}

func TestPipeKey(t *testing.T) {
	if PipeKey(`\\.\PIPE\Agent\`) != PipeKey(`\\.\pipe\agent`) {
		t.Error("PipeKey should be case-insensitive and ignore trailing backslash")
	}
}
