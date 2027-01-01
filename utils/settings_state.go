package utils

// Runtime-applied setting mirrors, resolved at startup (flag > env >
// registry > default) and updated immediately when saved from Settings.
var (
	// CheckSmartCardService warns before CAPI signing when the Smart Card
	// service is stopped (WCSA_CHECKSVR / registry CheckSmartCardService).
	CheckSmartCardService bool

	// DebugLogEnabled mirrors the resolved debug-log setting so helpers can
	// consult it without re-reading the environment.
	DebugLogEnabled bool
)
