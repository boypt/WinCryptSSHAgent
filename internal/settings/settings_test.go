package settings

import "testing"

func TestResolvePrecedence(t *testing.T) {
	cases := []struct {
		name string
		src  Sources
		want Settings
	}{
		{"defaults all off", Sources{}, Settings{}},
		{"registry only", Sources{Registry: map[string]bool{KeyTouchNotify: true}},
			Settings{TouchNotify: true}},
		{"env overrides registry true with false", Sources{
			Registry: map[string]bool{KeyTouchNotify: true},
			Env:      map[string]bool{KeyTouchNotify: false},
		}, Settings{}},
		{"flag overrides env", Sources{
			Env:   map[string]bool{KeyDisableAuthNotification: true},
			Flags: map[string]bool{KeyDisableAuthNotification: false},
		}, Settings{}},
		{"flag true wins over env and registry false", Sources{
			Registry: map[string]bool{KeyConfirmRequired: false},
			Env:      map[string]bool{KeyConfirmRequired: false},
			Flags:    map[string]bool{KeyConfirmRequired: true},
		}, Settings{ConfirmRequired: true}},
		{"explicit flag false overrides registry true", Sources{
			Registry: map[string]bool{KeyDisableCapiAutoload: true},
			Flags:    map[string]bool{KeyDisableCapiAutoload: false},
		}, Settings{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Resolve(tc.src); got != tc.want {
				t.Fatalf("Resolve() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCheckedInversion(t *testing.T) {
	for _, d := range Definitions {
		var s Settings
		if s.Checked(d) != d.Invert {
			t.Errorf("%s: default Checked=%v, want %v", d.Key, s.Checked(d), d.Invert)
		}
		s.SetChecked(d, !d.Invert)
		if !s.Get(d.Key) {
			t.Errorf("%s: SetChecked(true-ish) did not set underlying value", d.Key)
		}
		s.SetChecked(d, d.Invert)
		if s.Get(d.Key) {
			t.Errorf("%s: SetChecked(false-ish) did not clear underlying value", d.Key)
		}
	}
}

func TestRestartRequired(t *testing.T) {
	base := Defaults()
	if base.RestartRequired(base) {
		t.Fatal("identical settings must not require restart")
	}
	imm := base
	imm.Set(KeyConfirmRequired, true)
	imm.Set(KeyTouchNotify, true)
	if base.RestartRequired(imm) {
		t.Fatal("immediate-only changes must not require restart")
	}
	for _, d := range Definitions {
		if !d.Restart {
			continue
		}
		alt := base
		alt.Set(d.Key, true)
		if !base.RestartRequired(alt) {
			t.Errorf("%s is restart-only but RestartRequired=false", d.Key)
		}
	}
}

func TestCAPIOnlySettingsDisabledWhenCapiIsOff(t *testing.T) {
	capiOn := Defaults()
	capiOff := Settings{DisableCapi: true}

	for _, d := range Definitions {
		if capiOn.Disabled(d) {
			t.Errorf("%s is disabled while CAPI is enabled", d.Key)
		}
		if got := capiOff.Disabled(d); got != d.RequiresCapi {
			t.Errorf("%s Disabled()=%v with CAPI off, want %v", d.Key, got, d.RequiresCapi)
		}
	}
}

func TestDisplayLabelIndentsCAPISettings(t *testing.T) {
	tests := []struct {
		name string
		def  Definition
		want string
	}{
		{"top-level", Definition{Label: "Top"}, "Top"},
		{"CAPI-dependent", Definition{Label: "Child", RequiresCapi: true}, "  Child"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := DisplayLabel(tt.def); got != tt.want {
				t.Errorf("DisplayLabel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDefinitionsCoverAllKeysOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range Definitions {
		if seen[d.Key] {
			t.Fatalf("duplicate definition for %s", d.Key)
		}
		seen[d.Key] = true
		if got, ok := DefinitionByKey(d.Key); !ok || got.Key != d.Key {
			t.Fatalf("DefinitionByKey(%s) not found", d.Key)
		}
	}
	if _, ok := DefinitionByKey("DoesNotExist"); ok {
		t.Fatal("DefinitionByKey returned a definition for an unknown key")
	}
}
