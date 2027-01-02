package main

import (
	"fmt"
	"log"

	"github.com/buptczq/WinCryptSSHAgent/app"
	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"github.com/buptczq/WinCryptSSHAgent/utils"
)

// Status rows reuse app.AppId for actions backed by registered app setup handlers.
// These IDs are for status-only actions with no corresponding app setup handler.
const (
	statusSetupCustomUpstream = 1001
	statusSetupOpenSSHPipe    = 1002
	statusCopyOpenSSHConfig   = 1003
)

type statusWindowResult struct {
	rows []utils.AgentStatusRow
	err  error
}

type agentStatus struct {
	menu       *Menu
	results    chan statusWindowResult
	windowOpen bool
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

	return []utils.AgentStatusRow{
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
}

func (s *agentStatus) appSetupID(id app.AppId) int {
	if s.menu.SetupHandler(id) == nil {
		return 0
	}
	return int(id)
}

func (s *agentStatus) setup(id int) []utils.AgentStatusRow {
	switch id {
	case statusSetupCustomUpstream:
		s.setupCustomUpstream()
	case statusCopyOpenSSHConfig:
		s.setupOpenSSHPipe()
	default:
		if handler := s.menu.SetupHandler(app.AppId(id)); handler != nil {
			handler()
		}
	}
	return s.rows()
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
		namedPipeApp.StopCompatListener()
		upstreamAgent.SetOwnedPipes(namedPipeApp.OwnedPipes())
		if err := utils.EnsureOpenSSHServiceElevated(); err != nil {
			return s.rows(), "Could not start the system OpenSSH agent: " + err.Error()
		}
		upstreamAgent.SetSystemEnabled(true)
		if err := s.saveUpstreamConfig(); err != nil {
			upstreamAgent.SetSystemEnabled(false)
			return s.rows(), "Save failed: " + err.Error()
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
			OnSetup: func(id int) ([]utils.AgentStatusRow, string) {
				return s.setup(id), ""
			},
			OnCheck: s.onCheck,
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
