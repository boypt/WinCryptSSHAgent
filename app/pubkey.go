package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"sync/atomic"

	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh/agent"
)

const (
	keysAddButtonID          = 9000
	keysCopyButtonID         = 9001
	keysClearBlockedButtonID = 9002
	keysRemoveAllButtonID    = 9003
)

type PubKeyView struct {
	ag         agent.Agent
	windowOpen atomic.Bool
}

func (s *PubKeyView) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	s.ag = ctx.Value("agent").(agent.Agent)
	return nil
}

func (*PubKeyView) AppId() AppId {
	return APP_PUBKEY
}

func (s *PubKeyView) Menu(register func(id AppId, name string, handler func())) {
	register(s.AppId(), "Manage Keys…", s.onManageKeys)
}

// onManageKeys opens the key-management dialog on its own goroutine/thread so
// the tray event loop stays responsive; the dialog applies changes live.
func (s *PubKeyView) onManageKeys() {
	if !s.windowOpen.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.windowOpen.Store(false)
		s.showKeysWindow()
	}()
}

func managedKeySourceHelp(source string) string {
	switch source {
	case "Windows Cert":
		return "Windows certificate store certificate."
	case "Memory":
		return "Held in memory only, loaded from key files or added by an SSH client via ssh-add."
	case "Upstream":
		return "Forwarded from another SSH agent."
	case "Hyper-V Host":
		return "Provided by the Hyper-V host agent."
	default:
		return source
	}
}

func managedKeyTypeDisplay(keyType string) string {
	return strings.ToUpper(strings.TrimPrefix(keyType, "ssh-"))
}

func managedKeyFingerprintDisplay(fingerprint string) string {
	const prefix = "SHA256:"
	if !strings.HasPrefix(fingerprint, prefix) {
		return fingerprint
	}
	encoded := strings.TrimPrefix(fingerprint, prefix)
	const hiddenLen = 16
	if len(encoded) <= hiddenLen {
		return fingerprint
	}
	visibleLen := len(encoded) - hiddenLen
	headLen := (visibleLen + 1) / 2
	tailLen := visibleLen - headLen
	return prefix + encoded[:headLen] + " ... " + encoded[len(encoded)-tailLen:]
}

func managedKeyState(k sshagent.ManagedKey) string {
	switch {
	case k.Blocked:
		return "Blocked"
	case k.Loaded:
		return "Loaded"
	case k.Reason != "" && k.Reason != "Not selected (auto-load off)":
		return "Filtered"
	default:
		return "Not loaded"
	}
}

func (s *PubKeyView) showKeysWindow() {
	manager, ok := s.ag.(interface {
		ManagedKeys() ([]sshagent.ManagedKey, error)
	})
	if !ok {
		utils.MessageBoxForeground("Manage Keys", "This agent does not support key management.", utils.MB_ICONWARNING)
		return
	}

	current, err := manager.ManagedKeys()
	if err != nil {
		utils.MessageBoxForeground("Manage Keys", err.Error(), utils.MB_ICONWARNING)
		return
	}

	toRows := func(keys []sshagent.ManagedKey) []utils.AgentStatusRow {
		rows := make([]utils.AgentStatusRow, 0, len(keys))
		prevSource := ""
		for i, k := range keys {
			// Uniform hover format for every source: description, type,
			// optional notes, fingerprint last. No public key line.
			helpLines := []string{managedKeySourceHelp(k.Source)}
			if k.Type != "" {
				helpLines = append(helpLines, managedKeyTypeDisplay(k.Type))
			}
			if k.Reason != "" {
				helpLines = append(helpLines, k.Reason)
			}
			if k.HasSSHCert {
				helpLines = append(helpLines, "Also offered as an SSH certificate.")
			}
			helpLines = append(helpLines, k.Fingerprint)
			help := strings.Join(helpLines, "\n")
			name := k.Comment
			if k.Type != "" {
				if name != "" {
					name += " "
				}
				name += "(" + managedKeyTypeDisplay(k.Type) + ")"
			}
			rows = append(rows, utils.AgentStatusRow{
				Name:       name,
				Detail:     managedKeyFingerprintDisplay(k.Fingerprint),
				Status:     k.Source + " · " + managedKeyState(k),
				HelpText:   help,
				SetupID:    i + 1,
				CheckBox:   true,
				Checked:    k.Enabled,
				GroupBreak: prevSource != "" && k.Source != prevSource,
			})
			prevSource = k.Source
		}
		return rows
	}

	refresh := func() ([]utils.AgentStatusRow, string) {
		keys, err := manager.ManagedKeys()
		if err != nil {
			return toRows(current), err.Error()
		}
		current = keys
		return toRows(current), ""
	}

	onCheck := func(id int, enabled bool) ([]utils.AgentStatusRow, string) {
		if id < 1 || id > len(current) {
			return toRows(current), "This key list is stale; reopen Manage Keys."
		}
		row := current[id-1]
		blocked := !enabled
		var err error
		if row.CertFingerprint != [sha256.Size]byte{} {
			if setter, ok := s.ag.(interface {
				SetCertificateBlocked([sha256.Size]byte, bool) error
			}); ok {
				err = setter.SetCertificateBlocked(row.CertFingerprint, blocked)
			} else {
				err = sshagent.SetBlockedPubkey(row.PubkeyFingerprint, blocked)
			}
		} else {
			err = sshagent.SetBlockedPubkey(row.PubkeyFingerprint, blocked)
		}
		rows, msg := refresh()
		if err != nil {
			return rows, err.Error()
		}
		if enabled && id <= len(current) && !current[id-1].Enabled && current[id-1].Reason != "" {
			return rows, current[id-1].Reason
		}
		return rows, msg
	}

	onSetup := func(id int) ([]utils.AgentStatusRow, string) {
		switch id {
		case keysAddButtonID:
			generation := sshagent.SavedKeyGeneration()
			path, ok := utils.OpenFileDialog("Import Private Key")
			if !ok || path == "" {
				return toRows(current), ""
			}
			if err := sshagent.ImportKeyFile(s.ag, path, "Import", generation); err != nil {
				utils.MessageBoxForeground("Import Key", err.Error(), utils.MB_ICONWARNING)
				rows, _ := refresh()
				return rows, ""
			}
			rows, msg := refresh()
			if msg == "" {
				msg = "Key added."
			}
			return rows, msg
		case keysCopyButtonID:
			var lines []string
			for _, k := range current {
				if k.Enabled {
					lines = append(lines, k.PubKeyLine)
				}
			}
			if len(lines) == 0 {
				for _, k := range current {
					if k.Loaded {
						lines = append(lines, k.PubKeyLine)
					}
				}
			}
			if len(lines) == 0 {
				return toRows(current), "No public keys to copy."
			}
			if err := utils.SetClipBoard(strings.Join(lines, "\n")); err != nil {
				return toRows(current), "Clipboard error: " + err.Error()
			}
			return toRows(current), fmt.Sprintf("Copied %d public key(s).", len(lines))
		case keysClearBlockedButtonID:
			if utils.MessageBoxForeground(
				"Clear Blocked Keys",
				"Remove all blocked keys from every source?\nBlocked keys will become available again.",
				utils.MB_YESNO|utils.MB_ICONWARNING,
			) != utils.IDYES {
				return toRows(current), ""
			}
			clearer, ok := s.ag.(interface{ ClearBlockedKeys() error })
			if !ok {
				return toRows(current), "This agent does not support clearing blocked keys."
			}
			if err := clearer.ClearBlockedKeys(); err != nil {
				rows, _ := refresh()
				return rows, err.Error()
			}
			rows, msg := refresh()
			if msg == "" {
				msg = "All blocked keys cleared."
			}
			return rows, msg
		case keysRemoveAllButtonID:
			if utils.MessageBoxForeground(
				"Remove All Keys",
				"Remove all keys currently held in WinCryptSSHAgent memory and forget saved file/certificate selections?\nThis does not affect upstream keys or blocked-key settings.",
				utils.MB_YESNO|utils.MB_ICONWARNING,
			) != utils.IDYES {
				return toRows(current), ""
			}
			clearer, ok := s.ag.(interface{ ClearSavedKeys() error })
			if !ok {
				return toRows(current), "This agent does not support clearing saved key selections."
			}
			if err := clearer.ClearSavedKeys(); err != nil {
				rows, _ := refresh()
				return rows, err.Error()
			}
			rows, msg := refresh()
			if msg == "" {
				msg = "All app-memory keys and saved selections removed. Upstream and blocked keys were kept."
			}
			return rows, msg
		}
		return toRows(current), ""
	}

	buttons := []utils.RowWindowButton{
		{ID: keysAddButtonID, Label: "Add Key", Width: 90},
		{ID: keysRemoveAllButtonID, Label: "Remove All", Width: 110},
		{ID: keysClearBlockedButtonID, Label: "Clear Blocked", Width: 120},
		{ID: keysCopyButtonID, Label: "Copy Pubkeys", Width: 130},
	}

	err = utils.ShowRowListWindow(utils.RowListWindow{
		Title:   "Manage Keys",
		Headers: []string{"Public Key", "Source / State", "Enabled"},
		Footer:  "Checked keys are offered to SSH servers. Uncheck a key to block it.",
		Rows:    toRows(current),
		Buttons: buttons,
		OnSetup: onSetup,
		OnCheck: onCheck,
	})
	if err != nil {
		var b strings.Builder
		for _, k := range current {
			b.WriteString(k.PubKeyLine)
			b.WriteString("\n")
		}
		text := b.String()
		if text == "" {
			text = "No Keys"
		}
		utils.MessageBoxForeground("Manage Keys", text, utils.MB_OK|utils.MB_ICONINFORMATION)
	}
}
