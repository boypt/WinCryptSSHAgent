// Package settings holds the platform-independent settings model: the
// boolean switches that can be set by command-line flag, environment
// variable, or the HKCU registry, and their resolution precedence
// (flag > environment > registry > default).
package settings

import "strings"

// Setting keys. The registry value name equals the key.
const (
	KeyDisableCapi             = "DisableCapi"
	KeyDisableCapiAutoload     = "DisableCapiAutoload"
	KeySmartCardLogonOnly      = "SmartCardLogonOnly"
	KeyDisablePinCache         = "DisablePinCache"
	KeyConfirmRequired         = "ConfirmRequired"
	KeyTouchNotify             = "TouchNotify"
	KeyDisableAuthNotification = "DisableAuthNotification"
	KeyCheckSmartCardService   = "CheckSmartCardService"
	KeyDebugLog                = "DebugLog"
)

// Settings is the resolved set of boolean switches. All default to false.
type Settings struct {
	DisableCapi             bool
	DisableCapiAutoload     bool
	SmartCardLogonOnly      bool
	DisablePinCache         bool
	ConfirmRequired         bool
	TouchNotify             bool
	DisableAuthNotification bool
	CheckSmartCardService   bool
	DebugLog                bool
}

// Definition describes one switch for display and resolution.
type Definition struct {
	Key          string
	Flag         string // command-line flag name, "" if none
	Env          string // environment variable name, "" if none
	Label        string // checkbox row label (phrased so checked = enabled)
	Detail       string // optional small text beneath the setting label
	Help         string
	OnHelp       string
	Invert       bool // checkbox is checked when the underlying setting is false
	Restart      bool // change takes effect only after restart
	RequiresCapi bool
}

// DisplayLabel indents CAPI-dependent settings beneath the Windows Cert Store
// setting in the Settings list.
func DisplayLabel(d Definition) string {
	if d.RequiresCapi {
		return "  " + d.Label
	}
	return d.Label
}

// Definitions lists every switch in dialog order.
var Definitions = []Definition{
	{Key: KeyDisableCapi, Flag: "disable-capi", Label: "Use Windows Cert Store",
		Help:   "Selects the source of Windows SSH keys.",
		OnHelp: "Use certificates from the Windows Cert Store; off serves in-memory keys only.",
		Invert: true, Restart: true},
	{Key: KeyDisableCapiAutoload, Flag: "disable-capi-autoload", Env: "WCSA_DISABLE_CAPI_AUTOLOAD",
		Label:   "Load only selected certs",
		Help:    "Controls automatic discovery from the Windows Cert Store.",
		OnHelp:  "Restore only Key Manager selections; skip scanning the full store.",
		Restart: true, RequiresCapi: true},
	{Key: KeySmartCardLogonOnly, Flag: "smart-card-logon-only", Label: "Load only Smart Card Logon certs",
		Help:    "Filters certificate eligibility by EKU.",
		OnHelp:  "Load and offer only Windows certificates with both Client Authentication and Smart Card Logon EKUs.",
		Restart: true, RequiresCapi: true},
	{Key: KeyDisablePinCache, Flag: "disable-pin-cache", Label: "Clear Smart Card PIN cache",
		Help:         "Controls whether Smart Card PINs are cached.",
		OnHelp:       "Clear the cache after each signing operation; the next signature may prompt again.",
		RequiresCapi: true},
	{Key: KeyTouchNotify, Flag: "touch-notify", Env: "WCSA_TOUCH_NOTIFY", Label: "Delayed Touch Notification",
		Help:   "Controls delayed touch notifications during CAPI signing.",
		OnHelp: "Show a touch notification if CAPI signing takes over 1.5 seconds.", RequiresCapi: true},
	{Key: KeyCheckSmartCardService, Env: "WCSA_CHECKSVR", Label: "Warn if Smart Card Service is stopped",
		Help:   "Checks Smart Card Service status before CAPI signing.",
		OnHelp: "Warn and offer to start it if stopped.", RequiresCapi: true},
	{Key: KeyConfirmRequired, Flag: "confirm", Env: "WCSA_CONFIRM", Label: "Confirm Signing",
		Help:   "Controls confirmation for signing requests.",
		OnHelp: "Ask before every signature; off signs automatically."},
	{Key: KeyDisableAuthNotification, Flag: "disable-auth-notify", Env: "WCSA_DISABLE_AUTH_NOTIFY",
		Label:  "Signing Notification",
		Help:   "Controls successful-signing notifications.",
		OnHelp: "Notify after each successful signature.", Invert: true},
	{Key: KeyDebugLog, Env: "WCSA_DEBUG", Label: "Debug log",
		Detail: "%USERPROFILE%\\WCSA_DEBUG.log",
		Help:   "Controls diagnostic logging.",
		OnHelp: "Write to %USERPROFILE%\\WCSA_DEBUG.log.", Restart: true},
}

// Sources carries explicitly-set values per origin, keyed by setting key.
// A key present in a map counts as explicitly set, even when false.
type Sources struct {
	Flags    map[string]bool
	Env      map[string]bool
	Registry map[string]bool
}

// Defaults returns the all-off default settings.
func Defaults() Settings { return Settings{} }

// Resolve applies flag > env > registry > default precedence.
func Resolve(s Sources) Settings {
	var out Settings
	for _, k := range []string{
		KeyDisableCapi, KeyDisableCapiAutoload, KeySmartCardLogonOnly,
		KeyDisablePinCache, KeyConfirmRequired, KeyTouchNotify,
		KeyDisableAuthNotification, KeyCheckSmartCardService, KeyDebugLog,
	} {
		v := false
		if b, ok := s.Registry[k]; ok {
			v = b
		}
		if b, ok := s.Env[k]; ok {
			v = b
		}
		if b, ok := s.Flags[k]; ok {
			v = b
		}
		out.Set(k, v)
	}
	return out
}

// Get returns the value of the named setting.
func (s Settings) Get(key string) bool {
	switch key {
	case KeyDisableCapi:
		return s.DisableCapi
	case KeyDisableCapiAutoload:
		return s.DisableCapiAutoload
	case KeySmartCardLogonOnly:
		return s.SmartCardLogonOnly
	case KeyDisablePinCache:
		return s.DisablePinCache
	case KeyConfirmRequired:
		return s.ConfirmRequired
	case KeyTouchNotify:
		return s.TouchNotify
	case KeyDisableAuthNotification:
		return s.DisableAuthNotification
	case KeyCheckSmartCardService:
		return s.CheckSmartCardService
	case KeyDebugLog:
		return s.DebugLog
	}
	return false
}

// Set updates the named setting.
func (s *Settings) Set(key string, v bool) {
	switch key {
	case KeyDisableCapi:
		s.DisableCapi = v
	case KeyDisableCapiAutoload:
		s.DisableCapiAutoload = v
	case KeySmartCardLogonOnly:
		s.SmartCardLogonOnly = v
	case KeyDisablePinCache:
		s.DisablePinCache = v
	case KeyConfirmRequired:
		s.ConfirmRequired = v
	case KeyTouchNotify:
		s.TouchNotify = v
	case KeyDisableAuthNotification:
		s.DisableAuthNotification = v
	case KeyCheckSmartCardService:
		s.CheckSmartCardService = v
	case KeyDebugLog:
		s.DebugLog = v
	}
}

// Checked reports the checkbox state for a definition (honoring Invert).
func (s Settings) Checked(d Definition) bool {
	v := s.Get(d.Key)
	if d.Invert {
		return !v
	}
	return v
}

// SetChecked applies a checkbox state for a definition (honoring Invert).
func (s *Settings) SetChecked(d Definition, checked bool) {
	v := checked
	if d.Invert {
		v = !checked
	}
	s.Set(d.Key, v)
}

// Disabled reports whether a CAPI-only setting is unavailable in the current mode.
func (s Settings) Disabled(d Definition) bool {
	return d.RequiresCapi && s.DisableCapi
}

// RestartRequired reports whether any restart-only setting differs.
func (a Settings) RestartRequired(b Settings) bool {
	for _, d := range Definitions {
		if d.Restart && a.Get(d.Key) != b.Get(d.Key) {
			return true
		}
	}
	return false
}

// DefinitionByKey returns the definition for a key.
func DefinitionByKey(key string) (Definition, bool) {
	for _, d := range Definitions {
		if d.Key == key {
			return d, true
		}
	}
	return Definition{}, false
}

// SourceLabel reports the human-readable origin category for a setting.
func SourceLabel(s Sources, key string) string {
	if _, ok := s.Flags[key]; ok {
		return "Command line"
	}
	if _, ok := s.Env[key]; ok {
		return "Environment"
	}
	if _, ok := s.Registry[key]; ok {
		return "Saved"
	}
	return "Default"
}

// StartupParameterHelp lists the technical startup inputs for a setting.
func StartupParameterHelp(d Definition) string {
	parts := make([]string, 0, 2)
	if d.Flag != "" {
		parts = append(parts, "-"+d.Flag)
	}
	if d.Env != "" {
		parts = append(parts, d.Env)
	}
	if len(parts) == 0 {
		return ""
	}
	return "Startup parameters: " + strings.Join(parts, " · ")
}

// TooltipText separates the setting description and On behavior from the
// technical startup parameters.
func TooltipText(d Definition) string {
	text := d.Help
	if d.OnHelp != "" {
		if text != "" {
			text += " "
		}
		text += "On: " + d.OnHelp
	}
	if d.Restart {
		if text != "" {
			text += " "
		}
		text += "Restart required."
	}
	if startup := StartupParameterHelp(d); startup != "" {
		if text != "" {
			text += "\r\n"
		}
		text += startup
	}
	return text
}
