package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"sync/atomic"

	"github.com/buptczq/WinCryptSSHAgent/internal/keydisplay"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh/agent"
)

const (
	keysAddButtonID         = 9000
	keysCopyButtonID        = 9001
	keysRemoveAllButtonID   = 9003
	keysDownloadSKButtonID  = 9004
	keysCopySnippetButtonID = 9005
)

type PubKeyView struct {
	ag         agent.Agent
	windowOpen atomic.Bool

	// OnSecurityKeyDownload starts the FIDO download flow (wired by main:
	// it needs the system-agent toggle and upstream state). It returns the
	// footer message to show. Nil disables the button.
	OnSecurityKeyDownload func() string
	// SecurityKeyPoll advances an in-progress download; it returns a footer
	// message and whether the key list changed.
	SecurityKeyPoll func() (msg string, changed bool)
}

func (s *PubKeyView) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	s.ag = ctx.Value("agent").(agent.Agent)
	return nil
}

func (*PubKeyView) AppId() AppId {
	return APP_PUBKEY
}

func (s *PubKeyView) Menu(register func(id AppId, name string, handler func())) {
	register(s.AppId(), "Key Manager", s.onManageKeys)
}

// onManageKeys opens the key-management dialog on its own goroutine/thread so
// the tray event loop stays responsive; the dialog applies changes live.
func (s *PubKeyView) onManageKeys() {
	if !s.windowOpen.CompareAndSwap(false, true) {
		utils.RaiseRowListWindow("Key Manager")
		return
	}
	go func() {
		defer s.windowOpen.Store(false)
		s.showKeysWindow()
	}()
}

func (s *PubKeyView) showKeysWindow() {
	manager, ok := s.ag.(interface {
		ManagedKeys() ([]sshagent.ManagedKey, error)
	})
	if !ok {
		utils.MessageBoxForeground("Key Manager", "This agent does not support key management.", utils.MB_ICONWARNING)
		return
	}

	current, err := manager.ManagedKeys()
	if err != nil {
		utils.MessageBoxForeground("Key Manager", err.Error(), utils.MB_ICONWARNING)
		return
	}

	toRows := func(keys []sshagent.ManagedKey) []utils.AgentStatusRow {
		rows := make([]utils.AgentStatusRow, 0, len(keys))
		prevSource := ""
		for i, k := range keys {
			// Uniform hover format for every source: description, type,
			// optional notes, fingerprint last. No public key line.
			helpLines := []string{keydisplay.SourceHelp(k.Source)}
			if k.Type != "" {
				helpLines = append(helpLines, keydisplay.TypeDisplay(k.Type))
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
				name += "(" + keydisplay.TypeDisplay(k.Type) + ")"
			}
			rows = append(rows, utils.AgentStatusRow{
				Name:       name,
				Detail:     keydisplay.FingerprintDisplay(k.Fingerprint),
				Status:     k.Source + " · " + keydisplay.State(k.Blocked, k.Loaded, k.Reason),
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
			return toRows(current), "This key list is stale; reopen Key Manager."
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
		if enabled {
			found := false
			for _, k := range current {
				if k.ID != row.ID {
					continue
				}
				found = true
				if !k.Enabled && k.Reason != "" {
					return rows, k.Reason
				}
				break
			}
			if !found {
				return rows, "Blocked entry removed."
			}
		}
		return rows, msg
	}

	onSetup := func(id int) ([]utils.AgentStatusRow, string) {
		switch id {
		case keysDownloadSKButtonID:
			if s.OnSecurityKeyDownload == nil {
				return toRows(current), ""
			}
			msg := s.OnSecurityKeyDownload()
			rows, refreshMsg := refresh()
			if msg == "" {
				msg = refreshMsg
			}
			return rows, msg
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
		case keysCopyButtonID, keysCopySnippetButtonID:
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
			lines = keydisplay.CleanPubkeyLines(lines)
			if len(lines) == 0 {
				return toRows(current), "No public keys to copy."
			}
			if id == keysCopySnippetButtonID {
				if err := utils.SetClipBoard(keydisplay.AuthorizedKeysSnippet(lines)); err != nil {
					return toRows(current), "Clipboard error: " + err.Error()
				}
				return toRows(current), fmt.Sprintf("Copied authorized_keys install snippet for %d public key(s).", len(lines))
			}
			if err := utils.SetClipBoard(keydisplay.PubkeysText(lines)); err != nil {
				return toRows(current), "Clipboard error: " + err.Error()
			}
			return toRows(current), fmt.Sprintf("Copied %d public key(s).", len(lines))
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
		{ID: keysAddButtonID, Label: "Add Key", Width: 90, Menu: []utils.RowWindowMenuItem{
			{ID: keysAddButtonID, Label: "From File..."},
			{ID: keysDownloadSKButtonID, Label: "From Security Key (USB)"},
		}},
		{ID: keysRemoveAllButtonID, Label: "Remove All", Width: 110},
		{ID: keysCopyButtonID, Label: "Copy Pubkeys", Width: 130, Menu: []utils.RowWindowMenuItem{
			{ID: keysCopyButtonID, Label: "Plain keys"},
			{ID: keysCopySnippetButtonID, Label: "Snippet"},
		}},
	}

	err = utils.ShowRowListWindow(utils.RowListWindow{
		Title:   "Key Manager",
		Headers: []string{"Public Key", "Source / State", "Enabled"},
		Footer:  "Checked keys are offered to SSH servers. Uncheck to block; check a blocked entry to unblock.",
		Rows:    toRows(current),
		Buttons: buttons,
		OnSetup: onSetup,
		OnCheck: onCheck,
		OnTimer: func() ([]utils.AgentStatusRow, string, bool) {
			if s.SecurityKeyPoll == nil {
				return nil, "", false
			}
			msg, changed := s.SecurityKeyPoll()
			if !changed {
				return nil, "", false
			}
			rows, refreshMsg := refresh()
			if msg == "" {
				msg = refreshMsg
			}
			return rows, msg, true
		},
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
		utils.MessageBoxForeground("Key Manager", text, utils.MB_OK|utils.MB_ICONINFORMATION)
	}
}
