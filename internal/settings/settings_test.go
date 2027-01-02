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
	wantCAPIOnly := map[string]bool{
		KeyDisableCapiAutoload:   true,
		KeySmartCardLogonOnly:    true,
		KeyDisablePinCache:       true,
		KeyTouchNotify:           true,
		KeyCheckSmartCardService: true,
	}
	capiOn := Defaults()
	capiOff := Settings{DisableCapi: true}

	for _, d := range Definitions {
		if d.RequiresCapi != wantCAPIOnly[d.Key] {
			t.Errorf("%s RequiresCapi=%v, want %v", d.Key, d.RequiresCapi, wantCAPIOnly[d.Key])
		}
		if capiOn.Disabled(d) {
			t.Errorf("%s is disabled while CAPI is enabled", d.Key)
		}
		if got := capiOff.Disabled(d); got != wantCAPIOnly[d.Key] {
			t.Errorf("%s Disabled()=%v, want %v with CAPI off", d.Key, got, wantCAPIOnly[d.Key])
		}
	}
}

func TestCAPISettingsAreGroupedBeforeGeneralSettings(t *testing.T) {
	if Definitions[0].Key != KeyDisableCapi {
		t.Fatalf("first setting is %q, want %q", Definitions[0].Key, KeyDisableCapi)
	}

	generalSettingsStarted := false
	for _, d := range Definitions[1:] {
		if !d.RequiresCapi {
			generalSettingsStarted = true
			continue
		}
		if generalSettingsStarted {
			t.Errorf("CAPI-only setting %q appears after general settings", d.Key)
		}
	}
}

func TestDisplayLabelIndentsCAPISettings(t *testing.T) {
	for _, d := range Definitions {
		want := d.Label
		if d.RequiresCapi {
			want = "  " + want
		}
		if got := DisplayLabel(d); got != want {
			t.Errorf("%s: DisplayLabel() = %q, want %q", d.Key, got, want)
		}
	}
}

func TestDebugLogDetailShowsLogPath(t *testing.T) {
	d, ok := DefinitionByKey(KeyDebugLog)
	if !ok {
		t.Fatal("DebugLog definition not found")
	}
	if want := `%USERPROFILE%\WCSA_DEBUG.log`; d.Detail != want {
		t.Fatalf("DebugLog detail = %q, want %q", d.Detail, want)
	}
}

func TestDefinitionsCoverAllKeysOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range Definitions {
		if seen[d.Key] {
			t.Fatalf("duplicate definition for %s", d.Key)
		}
		seen[d.Key] = true
		if _, ok := DefinitionByKey(d.Key); !ok {
			t.Fatalf("DefinitionByKey(%s) not found", d.Key)
		}
	}
	for _, k := range []string{
		KeyDisableCapi, KeyDisableCapiAutoload, KeySmartCardLogonOnly,
		KeyDisablePinCache, KeyConfirmRequired, KeyTouchNotify,
		KeyDisableAuthNotification, KeyCheckSmartCardService, KeyDebugLog,
	} {
		if !seen[k] {
			t.Errorf("missing definition for %s", k)
		}
	}
}

func TestSourceLabel(t *testing.T) {
	tests := []struct {
		name string
		src  Sources
		want string
	}{
		{"default", Sources{}, "Default"},
		{"saved", Sources{Registry: map[string]bool{KeyConfirmRequired: true}}, "Saved"},
		{"environment", Sources{
			Env:      map[string]bool{KeyConfirmRequired: false},
			Registry: map[string]bool{KeyConfirmRequired: true},
		}, "Environment"},
		{"command line", Sources{
			Flags:    map[string]bool{KeyConfirmRequired: false},
			Env:      map[string]bool{KeyConfirmRequired: true},
			Registry: map[string]bool{KeyConfirmRequired: true},
		}, "Command line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SourceLabel(tt.src, KeyConfirmRequired); got != tt.want {
				t.Fatalf("SourceLabel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStartupParameterHelpListsInputs(t *testing.T) {
	confirmDef, ok := DefinitionByKey(KeyConfirmRequired)
	if !ok {
		t.Fatal("ConfirmRequired definition not found")
	}
	tests := []struct {
		name string
		def  Definition
		want string
	}{
		{
			name: "inverted setting",
			def:  Definitions[0],
			want: "Startup parameters: -disable-capi",
		},
		{
			name: "flag and environment",
			def:  confirmDef,
			want: "Startup parameters: -confirm · WCSA_CONFIRM",
		},
		{
			name: "no startup parameter",
			def:  Definition{Label: "Saved-only setting"},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StartupParameterHelp(tt.def); got != tt.want {
				t.Fatalf("StartupParameterHelp() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTooltipTextSeparatesStartupParameters(t *testing.T) {
	d := Definition{
		Flag:    "confirm",
		Env:     "WCSA_CONFIRM",
		Help:    "Controls signing confirmation.",
		OnHelp:  "Ask before every signature.",
		Restart: true,
	}
	want := "Controls signing confirmation. On: Ask before every signature. Restart required.\r\n" +
		"Startup parameters: -confirm · WCSA_CONFIRM"
	if got := TooltipText(d); got != want {
		t.Fatalf("TooltipText() = %q, want %q", got, want)
	}
}
