// Package settings holds the platform-independent settings model: the
// boolean switches that can be set by command-line flag, environment
// variable, or the HKCU registry, and their resolution precedence
// (flag > environment > registry > default).
package settings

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
	Key     string
	Flag    string // command-line flag name, "" if none
	Env     string // environment variable name, "" if none
	Label   string // checkbox row label (phrased so checked = enabled)
	Help    string
	Invert  bool // checkbox is checked when the underlying setting is false
	Restart bool // change takes effect only after restart
}

// Definitions lists every switch in dialog order.
var Definitions = []Definition{
	{Key: KeyDisableCapi, Flag: "disable-capi", Label: "Use certificate store",
		Help: "Off: serve in-memory keys only.", Invert: true, Restart: true},
	{Key: KeyDisableCapiAutoload, Flag: "disable-capi-autoload", Env: "WCSA_DISABLE_CAPI_AUTOLOAD",
		Label: "Skip auto-discovery",
		Help:  "Restore only Manage Keys selections; don't scan the full store.", Restart: true},
	{Key: KeySmartCardLogonOnly, Flag: "smart-card-logon-only", Label: "Smart-card logon only",
		Help: "Only certs with Client Auth + Smart Card Logon EKU.", Restart: true},
	{Key: KeyDisablePinCache, Flag: "disable-pin-cache", Label: "Clear smart-card PIN cache",
		Help: "Clear after each operation; PIN needed again next time."},
	{Key: KeyConfirmRequired, Flag: "confirm", Env: "WCSA_CONFIRM", Label: "Confirm before signing",
		Help: "Ask before every signature; off = sign automatically."},
	{Key: KeyTouchNotify, Flag: "touch-notify", Env: "WCSA_TOUCH_NOTIFY", Label: "Slow-signing touch reminder",
		Help: "Remind to touch key if CAPI signing takes >1.5s."},
	{Key: KeyDisableAuthNotification, Flag: "disable-auth-notify", Env: "WCSA_DISABLE_AUTH_NOTIFY",
		Label: "Signing success notifications",
		Help:  "Notify after successful signing.", Invert: true},
	{Key: KeyCheckSmartCardService, Env: "WCSA_CHECKSVR", Label: "Smart Card service warning",
		Help: "Warn before signing if the service is stopped."},
	{Key: KeyDebugLog, Env: "WCSA_DEBUG", Label: "Debug log",
		Help: "Log to %USERPROFILE%\\WCSA_DEBUG.log.", Restart: true},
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
