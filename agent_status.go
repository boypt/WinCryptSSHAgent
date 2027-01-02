package main

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/buptczq/WinCryptSSHAgent/app"
	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
)

// Status rows reuse app.AppId for actions backed by registered app setup handlers.
// These IDs are for status-only actions with no corresponding app setup handler.
const (
	statusSetupCustomUpstream = 1001
	statusSetupOpenSSHPipe    = 1002
	statusCopyOpenSSHConfig   = 1003
	statusDownloadSKKeys      = 1004
)

type statusWindowResult struct {
	rows []utils.AgentStatusRow
	err  error
}

type agentStatus struct {
	menu       *Menu
	results    chan statusWindowResult
	windowOpen bool

	// skFlow tracks an in-progress elevated security-key download; it is
	// only touched on the window loop thread (setup/timer callbacks).
	skFlow *skFlowState
}

type skFlowState struct {
	deadline  time.Time
	startedAt time.Time
	before    []string
	attempted map[string]bool
}

func newAgentStatus(menu *Menu) *agentStatus {
	return &agentStatus{
		menu:    menu,
		results: make(chan statusWindowResult, 1),
	}
}

func (s *agentStatus) saveUpstreamConfig() error {
	return utils.SaveUpstreamConfig(utils.UpstreamConfig{
		SystemEnabled: upstreamAgent.SystemEnabled(),
		CustomPipes:   upstreamAgent.CustomPipes(),
	})
}

func (s *agentStatus) rows() []utils.AgentStatusRow {
	upstreamAgent.Probe()

	openSSHHelp := `Compatibility endpoint: \\.\pipe\openssh-ssh-agent. WinCrypt listens here while the system-agent source below is off.`
	openSSHName := "OpenSSH Pipe"
	if upstreamAgent.SystemEnabled() {
		openSSHHelp = `The system OpenSSH agent (ssh-agent service, including ssh-sk-helper for FIDO security keys) serves this pipe. WinCrypt does not listen here; it uses it as an upstream and merges its identities.`
		openSSHName += " (as upstream)"
	}

	customHelp := `Custom upstream agents by named pipe (any other SSH agent). Separate multiple pipes with spaces or commas in Setup. Identities are merged with local keys; local keys take priority, and signing is forwarded only for keys not held locally.`
	if pipes := upstreamAgent.CustomPipes(); len(pipes) > 0 {
		customHelp += "\n\nConfigured:\n" + upstreamconfig.FormatPipeList(pipes)
	}

	rows := []utils.AgentStatusRow{
		{
			Name:     "WinCrypt Pipe",
			Status:   namedPipeApp.EndpointStatus(app.NAMED_PIPE),
			Detail:   app.NAMED_PIPE,
			SetupID:  s.appSetupID(app.APP_WINSSH),
			HelpText: `Primary Windows named-pipe endpoint: \\.\pipe\wincrypt-ssh-agent. Windows SSH clients use SSH_AUTH_SOCK to select it.`,
		},
		{
			Name:       openSSHName,
			Status:     namedPipeApp.EndpointStatus(app.COMPAT_NAMED_PIPE),
			Detail:     app.COMPAT_NAMED_PIPE,
			SetupID:    statusSetupOpenSSHPipe,
			CheckBox:   true,
			CheckLabel: "Use System",
			Checked:    upstreamAgent.SystemEnabled(),
			HelpText:   openSSHHelp,
		},
		{
			Name:     "WSL1 Agent",
			Status:   wslApp.Status(),
			Detail:   wslApp.Endpoint(),
			SetupID:  s.appSetupID(app.APP_WSL),
			HelpText: `WSL1 connects through the per-user Unix-domain socket wincrypt-wsl.sock. Setup copies the SSH_AUTH_SOCK export command; a localhost TCP bridge is used if Unix sockets are unavailable.`,
		},
		{
			Name:     "Cygwin Agent",
			Status:   cygwinApp.Status(),
			Detail:   cygwinApp.Endpoint(),
			SetupID:  s.appSetupID(app.APP_CYGWIN),
			HelpText: `Cygwin and MSYS2 use the per-user wincrypt-cygwin.sock socket file, which points to a localhost TCP listener and includes the Cygwin socket handshake.`,
		},
		{
			Name:     "Hyper-V / WSL2 Agent",
			Status:   vsockApp.Status(),
			Detail:   vsockApp.Endpoint(),
			SetupID:  s.appSetupID(app.APP_WSL2),
			HelpText: `Guests connect to the host over Hyper-V AF_VSOCK service 0x22223333. WSL2/Linux Setup provides a socat command that bridges a guest Unix socket to the service.`,
		},
		{
			Name:     "Pageant Agent",
			Status:   pageantApp.Status(),
			Detail:   pageantApp.Endpoint(),
			HelpText: `Implements the Pageant agent protocol through a hidden Pageant window, WM_COPYDATA messages, and shared memory.`,
		},
		{
			Name:     "XShell Agent",
			Status:   xshellApp.Status(),
			Detail:   xshellApp.Endpoint(),
			HelpText: `Implements XShell's Xagent protocol. A hidden window advertises a per-launch cookie and localhost TCP port for XShell clients.`,
		},
		{
			Name:       "Custom Upstream",
			Status:     upstreamAgent.CustomStatus(),
			Detail:     upstreamconfig.DetailText(upstreamAgent.CustomPipes()),
			SetupID:    statusSetupCustomUpstream,
			HelpText:   customHelp,
			GroupBreak: true,
		},
	}

	// The Security Key row exists only while the system OpenSSH agent is
	// used: downloading/loading sk keys is meaningless without it.
	if upstreamAgent.SystemEnabled() {
		rows = append(rows, s.securityKeyRow())
	}
	return rows
}

func (s *agentStatus) securityKeyRow() utils.AgentStatusRow {
	skKeys := upstreamAgent.SKKeys()
	files, _ := utils.ListSKHandleFiles()

	status := "No key downloaded"
	switch {
	case s.skFlow != nil:
		status = "Downloading…"
	case len(skKeys) > 0:
		status = "Loaded"
	case len(files) > 0:
		status = "Not loaded"
	}

	// The keys themselves are listed in Key Manager; this row is only the
	// download affordance and its state.
	return utils.AgentStatusRow{
		Name:       "Security Key (Yubikey USB)",
		Status:     status,
		SetupID:    statusDownloadSKKeys,
		SetupLabel: "Download",
		HelpText:   "FIDO security key (sk) support via the system OpenSSH agent. Download fetches resident keys from the plugged-in key into ~/.ssh (elevated window: PIN + touch) and loads them into the system agent, so every OpenSSH client can sign with them through WinCrypt. Downloaded handle files are reloaded automatically on later starts; the keys themselves are listed in Key Manager.",
	}
}

func (s *agentStatus) appSetupID(id app.AppId) int {
	if s.menu.SetupHandler(id) == nil {
		return 0
	}
	return int(id)
}

func (s *agentStatus) setup(id int) ([]utils.AgentStatusRow, string) {
	switch id {
	case statusSetupCustomUpstream:
		s.setupCustomUpstream()
	case statusCopyOpenSSHConfig:
		s.setupOpenSSHPipe()
	case statusDownloadSKKeys:
		return s.startSKDownload()
	default:
		if handler := s.menu.SetupHandler(app.AppId(id)); handler != nil {
			handler()
		}
	}
	return s.rows(), ""
}

// enableSystemAgent drops our compatibility listener, resets the ssh-agent
// service to its Windows-default (manual) start type via one elevation, and
// turns the system upstream on.
func (s *agentStatus) enableSystemAgent() error {
	namedPipeApp.StopCompatListener()
	upstreamAgent.SetOwnedPipes(namedPipeApp.OwnedPipes())
	if err := utils.EnsureOpenSSHServiceElevated(); err != nil {
		return err
	}
	upstreamAgent.SetSystemEnabled(true)
	if err := s.saveUpstreamConfig(); err != nil {
		upstreamAgent.SetSystemEnabled(false)
		return err
	}
	go func() {
		_, _ = utils.LoadAllSKHandleFiles()
	}()
	return nil
}

// onCheck handles the OpenSSH Pipe row's "System" checkbox: enabling points
// the upstream at the native ssh-agent service (reset to the Windows default
// manual start, elevated once) and drops our compatibility listener so the
// service can bind the pipe; disabling only turns the source off and leaves
// the service configuration untouched.
func (s *agentStatus) onCheck(id int, checked bool) ([]utils.AgentStatusRow, string) {
	if id != statusSetupOpenSSHPipe {
		return s.rows(), ""
	}
	if checked {
		if err := s.enableSystemAgent(); err != nil {
			return s.rows(), "Could not start the system OpenSSH agent: " + err.Error()
		}
		upstreamAgent.Probe()
		return s.rows(), "System OpenSSH agent enabled (default manual start). Its identities, including FIDO security keys via ssh-sk-helper, are used as the system upstream."
	}
	upstreamAgent.SetSystemEnabled(false)
	if err := s.saveUpstreamConfig(); err != nil {
		upstreamAgent.SetSystemEnabled(true)
		return s.rows(), "Save failed: " + err.Error()
	}
	// Restore the original state: stop the native service (elevated when it
	// is running) and take the compatibility pipe back.
	if err := utils.StopOpenSSHServiceElevated(); err != nil {
		return s.rows(), "System OpenSSH agent source disabled, but the ssh-agent service could not be stopped: " + err.Error()
	}
	if namedPipeApp.ListenCompat() {
		upstreamAgent.SetOwnedPipes(namedPipeApp.OwnedPipes())
		return s.rows(), "System OpenSSH agent source disabled. WinCryptSSHAgent is listening on the compatibility pipe again; the ssh-agent service is left at its default start type."
	}
	return s.rows(), "System OpenSSH agent source disabled. Could not re-take the compatibility pipe (the native service may still own it); restart WinCryptSSHAgent to retry."
}

func (s *agentStatus) setupCustomUpstream() {
	current := upstreamAgent.CustomPipes()
	input, accepted, err := utils.PromptUpstreamPipe(upstreamconfig.FormatPipeList(current))
	if err != nil {
		utils.MessageBoxForeground("Upstream Setup Error:", err.Error(), utils.MB_ICONERROR)
		return
	}
	if !accepted {
		return
	}
	pipes, err := upstreamconfig.ParsePipeList(input)
	if err != nil {
		utils.MessageBoxForeground("Invalid Pipe:", err.Error(), utils.MB_ICONWARNING)
		return
	}
	for _, p := range pipes {
		if upstreamAgent.OwnsPipe(p) {
			utils.MessageBoxForeground("Invalid Pipe:", fmt.Sprintf("the pipe %s is already owned by WinCryptSSHAgent", p), utils.MB_ICONWARNING)
			return
		}
	}
	if err := upstreamAgent.SetCustomPipes(pipes); err != nil {
		utils.MessageBoxForeground("Invalid Pipe:", err.Error(), utils.MB_ICONWARNING)
		return
	}
	if err := s.saveUpstreamConfig(); err != nil {
		_ = upstreamAgent.SetCustomPipes(current)
		utils.MessageBoxForeground("Upstream Setup Error:", err.Error(), utils.MB_ICONERROR)
	}
}

// startSKDownload begins the security-key download flow: load any handle
// files already on disk but not yet in the system agent, otherwise open the
// elevated download window and let onTimer watch for the result.
func (s *agentStatus) startSKDownload() ([]utils.AgentStatusRow, string) {
	if s.skFlow != nil {
		return s.rows(), "Security key download already in progress — finish it in the elevated window."
	}
	if !upstreamAgent.SystemEnabled() {
		if err := s.enableSystemAgent(); err != nil {
			return s.rows(), "Could not enable the system OpenSSH agent: " + err.Error()
		}
	}
	upstreamAgent.Probe()
	if !upstreamAgent.SystemAvailable() {
		return s.rows(), "System OpenSSH agent is not available yet — tick Use System first."
	}

	files, _ := utils.ListSKHandleFiles()
	loaded := make(map[string]struct{})
	for _, k := range upstreamAgent.SKKeys() {
		if pub, err := ssh.ParsePublicKey(k.Blob); err == nil {
			loaded[ssh.FingerprintSHA256(pub)] = struct{}{}
		}
	}
	var unloaded, loadedFiles []utils.SKHandleFile
	for _, f := range files {
		line, err := utils.ReadSKPublicKey(f.Path)
		if err != nil {
			continue
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			continue
		}
		if _, ok := loaded[ssh.FingerprintSHA256(pub)]; ok {
			loadedFiles = append(loadedFiles, f)
		} else {
			unloaded = append(unloaded, f)
		}
	}
	if len(unloaded) > 0 {
		for _, f := range unloaded {
			if err := utils.LoadSKHandleFile(f.Path); err != nil {
				return s.rows(), "Could not load downloaded key file: " + err.Error()
			}
		}
		return s.finishSKDownload(unloaded)
	}
	if len(loadedFiles) > 0 {
		// Already downloaded and loaded: finish immediately instead of
		// re-downloading the same-named file.
		return s.finishSKDownload(loadedFiles)
	}

	if err := utils.LaunchSKDownloadElevated(); err != nil {
		return s.rows(), "Could not open the elevated download window: " + err.Error()
	}
	s.skFlow = &skFlowState{
		deadline:  time.Now().Add(120 * time.Second),
		startedAt: time.Now(),
		before:    utils.SKHandleFileNames(files),
		attempted: make(map[string]bool),
	}
	return s.rows(), "Waiting for security key download… enter the PIN and touch the key in the elevated window."
}

// finishSKDownload verifies the loaded keys reached the system agent and
// offers their public keys for authorized_keys.
func (s *agentStatus) finishSKDownload(files []utils.SKHandleFile) ([]utils.AgentStatusRow, string) {
	upstreamAgent.Probe()
	if len(upstreamAgent.SKKeys()) == 0 {
		return s.rows(), "Key file downloaded but the system agent did not load it — try Download Keys again."
	}
	var lines []string
	for _, f := range files {
		if line, err := utils.ReadSKPublicKey(f.Path); err == nil && line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > 0 {
		publine := strings.Join(lines, "\n")
		if utils.MessageBoxForeground(
			"Security Key Downloaded",
			"Loaded into the system agent:\n\n"+publine+"\n\nClick OK to copy the public key for authorized_keys.",
			utils.MB_OK|utils.MB_ICONINFORMATION,
		) == utils.IDOK {
			_ = utils.SetClipBoard(publine)
		}
	}
	return s.rows(), "Security key loaded. Signings will prompt for touch on the key itself."
}

// onTimer drives the download state machine from the window loop: poll for
// the downloaded handle file, load it, and finish.
func (s *agentStatus) onTimer() ([]utils.AgentStatusRow, string, bool) {
	if s.skFlow == nil {
		return nil, "", false
	}
	files, err := utils.ListSKHandleFiles()
	if err == nil {
		beforeSet := make(map[string]struct{}, len(s.skFlow.before))
		for _, n := range s.skFlow.before {
			beforeSet[n] = struct{}{}
		}
		var fresh []utils.SKHandleFile
		for _, f := range files {
			if s.skFlow.attempted[f.Name] {
				continue
			}
			// Fresh = newly appeared, or rewritten by this download run
			// (ssh-keygen -K overwrites the same deterministic filename).
			_, existed := beforeSet[f.Name]
			if !existed || f.ModTime.After(s.skFlow.startedAt.Add(-2*time.Second)) {
				s.skFlow.attempted[f.Name] = true
				fresh = append(fresh, f)
			}
		}
		if len(fresh) > 0 {
			for _, f := range fresh {
				if err := utils.LoadSKHandleFile(f.Path); err != nil {
					s.skFlow = nil
					return s.rows(), "Downloaded key could not be loaded: " + err.Error(), true
				}
			}
			s.skFlow = nil
			rows, msg := s.finishSKDownload(fresh)
			return rows, msg, true
		}
	}
	if time.Now().After(s.skFlow.deadline) {
		s.skFlow = nil
		return s.rows(), "Security key download timed out — check the elevated window (UAC declined, wrong PIN, or key not plugged in?) and try again.", true
	}
	return nil, "", false
}

func (s *agentStatus) setupOpenSSHPipe() {
	const sshConfig = `Host example.com
    IdentityAgent "//./pipe/wincrypt-ssh-agent"
    IdentitiesOnly yes`
	message := `Windows OpenSSH can use the openssh-ssh-agent pipe by default, so no special configuration is normally needed.

To explicitly use WinCryptSSHAgent's primary pipe, add this to ~/.ssh/config. Use forward slashes in the pipe path:

` + sshConfig + `

Click OK to copy only the configuration block to the clipboard.`
	if utils.MessageBoxForeground(
		"OpenSSH Pipe Setup",
		message,
		utils.MB_OK|utils.MB_ICONINFORMATION,
	) != utils.IDOK {
		return
	}
	if err := utils.SetClipBoard(sshConfig); err != nil {
		utils.MessageBoxForeground(
			"Clipboard Error",
			"Could not copy the SSH configuration:\n"+err.Error(),
			utils.MB_OK|utils.MB_ICONWARNING,
		)
	}
}

// Keep the tray event loop responsive while the status window owns its locked
// OS thread, so menu actions such as Quit are still handled.
func (s *agentStatus) show() {
	if s.windowOpen {
		utils.RaiseRowListWindow("Agent Status")
		return
	}
	s.windowOpen = true
	go func() {
		rows := s.rows()
		err := utils.ShowRowListWindow(utils.RowListWindow{
			Title:   "Agent Status",
			Headers: []string{"Agent", "Status", "Setup"},
			Rows:    rows,
			Buttons: []utils.RowWindowButton{
				{ID: statusCopyOpenSSHConfig, Label: "Copy OpenSSH Config", Width: 170},
			},
			OnSetup: s.setup,
			OnCheck: s.onCheck,
			OnTimer: s.onTimer,
		})
		s.results <- statusWindowResult{rows: rows, err: err}
	}()
}

func (s *agentStatus) handleWindowResult(result statusWindowResult) {
	s.windowOpen = false
	if result.err != nil {
		log.Printf("agent status window: %v", result.err)
		utils.MessageBoxForeground(
			"Agent Status",
			utils.FormatAgentStatusRows(result.rows),
			utils.MB_OK|utils.MB_ICONINFORMATION,
		)
	}
}
