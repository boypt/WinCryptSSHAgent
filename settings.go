package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/buptczq/WinCryptSSHAgent/capi"
	"github.com/buptczq/WinCryptSSHAgent/internal/settings"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/sys/windows/registry"
)

const settingsRegPath = `Software\WinCryptSSHAgent`

const (
	settingsActionSave     = 2001
	settingsActionDefaults = 2002
)

// currentSettings is the applied (resolved at startup, then saved) state.
var currentSettings settings.Settings

// settingSources remembers which origins explicitly set each switch, for
// the Source column.
var settingSources settings.Sources

func flagSources() map[string]bool {
	byFlag := map[string]string{}
	for _, d := range settings.Definitions {
		if d.Flag != "" {
			byFlag[d.Flag] = d.Key
		}
	}
	out := map[string]bool{}
	flag.Visit(func(f *flag.Flag) {
		key, ok := byFlag[f.Name]
		if !ok {
			return
		}
		if g, ok := f.Value.(flag.Getter); ok {
			if b, ok := g.Get().(bool); ok {
				out[key] = b
				return
			}
		}
		out[key] = f.Value.String() == "true"
	})
	return out
}

func envSources() map[string]bool {
	out := map[string]bool{}
	for _, d := range settings.Definitions {
		if d.Env == "" {
			continue
		}
		if _, ok := os.LookupEnv(d.Env); ok {
			out[d.Key] = envBool(d.Env)
		}
	}
	return out
}

func loadSettingsFromRegistry() map[string]bool {
	out := map[string]bool{}
	key, err := registry.OpenKey(registry.CURRENT_USER, settingsRegPath, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer key.Close()
	for _, d := range settings.Definitions {
		if v, _, err := key.GetIntegerValue(d.Key); err == nil {
			out[d.Key] = v != 0
		}
	}
	return out
}

func saveSettingsToRegistry(s settings.Settings) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, settingsRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	for _, d := range settings.Definitions {
		v := uint32(0)
		if s.Get(d.Key) {
			v = 1
		}
		if err := key.SetDWordValue(d.Key, v); err != nil {
			return err
		}
	}
	return nil
}

// resolveSettings applies flag > environment > registry > default.
func resolveSettings() settings.Settings {
	settingSources = settings.Sources{
		Flags:    flagSources(),
		Env:      envSources(),
		Registry: loadSettingsFromRegistry(),
	}
	return settings.Resolve(settingSources)
}

func applySettingsImmediate(s settings.Settings, capiAgent *sshagent.CAPIAgent) {
	utils.ConfirmRequired = s.ConfirmRequired
	utils.AuthNotificationDisabled = s.DisableAuthNotification
	utils.CheckSmartCardService = s.CheckSmartCardService
	capi.SetDisablePINCache(s.DisablePinCache)
	if capiAgent != nil {
		capiAgent.SetTouchNotification(s.TouchNotify)
	}
}

type settingsWindowResult struct{ err error }

type appSettings struct {
	capiAgent  *sshagent.CAPIAgent
	results    chan settingsWindowResult
	windowOpen bool
	draft      settings.Settings
}

func newAppSettings(capiAgent *sshagent.CAPIAgent) *appSettings {
	return &appSettings{capiAgent: capiAgent, results: make(chan settingsWindowResult, 1)}
}

func (w *appSettings) rows() []utils.AgentStatusRow {
	rows := make([]utils.AgentStatusRow, 0, len(settings.Definitions))
	for i, d := range settings.Definitions {
		rows = append(rows, utils.AgentStatusRow{
			Name:       settings.DisplayLabel(d),
			Detail:     d.Detail,
			Status:     settings.SourceLabel(settingSources, d.Key),
			HelpText:   settings.TooltipText(d),
			SetupID:    i + 1,
			CheckBox:   true,
			CheckLabel: "On",
			Checked:    w.draft.Checked(d),
			Disabled:   w.draft.Disabled(d),
			GroupBreak: i > 0 && settings.Definitions[i-1].RequiresCapi && !d.RequiresCapi,
		})
	}
	return rows
}

func (w *appSettings) onCheck(id int, checked bool) ([]utils.AgentStatusRow, string) {
	if id < 1 || id > len(settings.Definitions) {
		return w.rows(), ""
	}
	w.draft.SetChecked(settings.Definitions[id-1], checked)
	return w.rows(), "Unsaved changes — click Save to persist."
}

func (w *appSettings) onAction(id int) ([]utils.AgentStatusRow, string) {
	switch id {
	case settingsActionDefaults:
		w.draft = settings.Defaults()
		return w.rows(), "Defaults shown — click Save to persist."
	case settingsActionSave:
		if err := saveSettingsToRegistry(w.draft); err != nil {
			return w.rows(), fmt.Sprintf("Save failed: %v", err)
		}
		restart := currentSettings.RestartRequired(w.draft)
		applySettingsImmediate(w.draft, w.capiAgent)
		currentSettings = w.draft
		settingSources.Registry = loadSettingsFromRegistry()
		if restart {
			return w.rows(), "Saved. Restart required for some changes."
		}
		return w.rows(), "Saved."
	}
	return w.rows(), ""
}

// Keep the tray event loop responsive while the settings window owns its
// locked OS thread, mirroring Agent Status.
func (w *appSettings) show() {
	if w.windowOpen {
		utils.RaiseRowListWindow("Settings")
		return
	}
	w.windowOpen = true
	w.draft = currentSettings
	go func() {
		err := utils.ShowRowListWindow(utils.RowListWindow{
			Title:   "Settings",
			Headers: []string{"Setting", "Source", "Enabled"},
			Footer:  "Command-line and environment settings override saved values.",
			Rows:    w.rows(),
			Buttons: []utils.RowWindowButton{
				{ID: settingsActionSave, Label: "Save"},
				{ID: settingsActionDefaults, Label: "Restore Defaults", Width: 160},
			},
			OnSetup: w.onAction,
			OnCheck: w.onCheck,
		})
		w.results <- settingsWindowResult{err: err}
	}()
}

func (w *appSettings) handleWindowResult(result settingsWindowResult) {
	w.windowOpen = false
	if result.err != nil {
		log.Printf("settings window: %v", result.err)
		utils.MessageBoxForeground(
			"Settings Error:",
			result.err.Error(),
			utils.MB_OK|utils.MB_ICONERROR,
		)
	}
}
