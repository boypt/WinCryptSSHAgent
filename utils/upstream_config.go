package utils

import (
	"encoding/json"

	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"golang.org/x/sys/windows/registry"
)

const (
	upstreamPipeValueName   = "UpstreamPipe"
	upstreamConfigValueName = "UpstreamConfig"
)

// CompatPipePath is the legacy OpenSSH pipe; the old single-upstream setting
// pointing here meant the automatic fallback, not a user-chosen pipe, so it
// is not migrated into the custom list.
const compatPipePath = `\\.\pipe\openssh-ssh-agent`

// UpstreamConfig is the persisted upstream selection: whether the system
// OpenSSH agent (ssh-agent service) is used as an upstream, and the user's
// custom pipe list (any other agent's named pipe, entered by hand).
type UpstreamConfig struct {
	SystemEnabled bool     `json:"systemEnabled"`
	CustomPipes   []string `json:"customPipes"`
}

// LoadUpstreamConfig reads the persisted config. A legacy single UpstreamPipe
// value (other than the compat pipe) migrates into a one-entry custom list.
func LoadUpstreamConfig() UpstreamConfig {
	key, err := registry.OpenKey(registry.CURRENT_USER, confirmRegPath, registry.QUERY_VALUE)
	if err != nil {
		return UpstreamConfig{CustomPipes: []string{}}
	}
	defer key.Close()

	if raw, _, err := key.GetStringValue(upstreamConfigValueName); err == nil && raw != "" {
		var cfg UpstreamConfig
		if json.Unmarshal([]byte(raw), &cfg) == nil {
			if cfg.CustomPipes == nil {
				cfg.CustomPipes = []string{}
			}
			return cfg
		}
	}

	cfg := UpstreamConfig{CustomPipes: []string{}}
	if legacy, _, err := key.GetStringValue(upstreamPipeValueName); err == nil && legacy != "" {
		if normalized, verr := upstreamconfig.ValidatePipePath(legacy); verr == nil &&
			upstreamconfig.PipeKey(normalized) != upstreamconfig.PipeKey(compatPipePath) {
			cfg.CustomPipes = []string{normalized}
		}
	}
	return cfg
}

// SaveUpstreamConfig persists the config and drops the legacy single value.
func SaveUpstreamConfig(cfg UpstreamConfig) error {
	if cfg.CustomPipes == nil {
		cfg.CustomPipes = []string{}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, confirmRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetStringValue(upstreamConfigValueName, string(raw)); err != nil {
		return err
	}
	_ = key.DeleteValue(upstreamPipeValueName)
	return nil
}
