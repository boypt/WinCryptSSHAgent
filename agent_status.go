package main

import (
	"log"

	"github.com/buptczq/WinCryptSSHAgent/app"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
)

// Status rows reuse app.AppId for actions backed by registered app setup handlers.
// These IDs are for status-only actions with no corresponding app setup handler.
const (
	statusSetupUpstreamPipe = 1001
	statusSetupOpenSSHPipe  = 1002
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

func (s *agentStatus) rows() []utils.AgentStatusRow {
	upstreamAgent.Probe()
	confirmMode := "Auto"
	if utils.ConfirmRequired {
		confirmMode = "Manual"
	}

	return []utils.AgentStatusRow{
		{
			Name:     "WinCrypt Pipe",
			Status:   namedPipeApp.EndpointStatus(app.NAMED_PIPE),
			SetupID:  s.appSetupID(app.APP_WINSSH),
			HelpText: `Primary Windows named-pipe endpoint: \\.\pipe\wincrypt-ssh-agent. Windows SSH clients use SSH_AUTH_SOCK to select it.`,
		},
		{
			Name:     "OpenSSH Pipe",
			Status:   namedPipeApp.EndpointStatus(app.COMPAT_NAMED_PIPE),
			SetupID:  statusSetupOpenSSHPipe,
			HelpText: `Compatibility endpoint: \\.\pipe\openssh-ssh-agent. WinCrypt listens here only when it is free; when no custom upstream is configured, an agent already owning this pipe is used automatically.`,
		},
		{
			Name:     "WSL1 Agent",
			Status:   wslApp.Status(),
			SetupID:  s.appSetupID(app.APP_WSL),
			HelpText: `WSL1 connects through the per-user Unix-domain socket wincrypt-wsl.sock. Setup copies the SSH_AUTH_SOCK export command; a localhost TCP bridge is used if Unix sockets are unavailable.`,
		},
		{
			Name:     "Cygwin Agent",
			Status:   cygwinApp.Status(),
			SetupID:  s.appSetupID(app.APP_CYGWIN),
			HelpText: `Cygwin and MSYS2 use the per-user wincrypt-cygwin.sock socket file, which points to a localhost TCP listener and includes the Cygwin socket handshake.`,
		},
		{
			Name:     "Hyper-V / WSL2 Agent",
			Status:   vsockApp.Status(),
			SetupID:  s.appSetupID(app.APP_WSL2),
			HelpText: `Guests connect to the host over Hyper-V AF_VSOCK service 0x22223333. WSL2/Linux Setup provides a socat command that bridges a guest Unix socket to the service.`,
		},
		{
			Name:     "Pageant Agent",
			Status:   pageantApp.Status(),
			HelpText: `Implements the Pageant agent protocol through a hidden Pageant window, WM_COPYDATA messages, and shared memory.`,
		},
		{
			Name:     "XShell Agent",
			Status:   xshellApp.Status(),
			HelpText: `Implements XShell's Xagent protocol. A hidden window advertises a per-launch cookie and localhost TCP port for XShell clients.`,
		},
		{
			Name:       "Upstream Agent",
			Status:     upstreamAgent.Status(),
			Detail:     upstreamAgent.Target(),
			SetupID:    statusSetupUpstreamPipe,
			HelpText:   `Optional external SSH agent. Identities are merged with local keys; local keys take priority, and signing is forwarded only for keys not held locally. The configured named pipe is shown beside this row.`,
			GroupBreak: true,
		},
		{
			Name:       "Signing Confirmation",
			Status:     confirmMode,
			HelpText:   `Auto Confirm signs without asking. When disabled, each signing request requires approval in a Yes/No dialog. This setting is saved for the current Windows user.`,
			CheckBox:   true,
			CheckLabel: "Auto",
			Checked:    !utils.ConfirmRequired,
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
	case statusSetupUpstreamPipe:
		s.setupUpstreamPipe()
	case statusSetupOpenSSHPipe:
		s.setupOpenSSHPipe()
	default:
		if handler := s.menu.SetupHandler(app.AppId(id)); handler != nil {
			handler()
		}
	}
	return s.rows()
}

func (s *agentStatus) setupUpstreamPipe() {
	current := upstreamAgent.ConfiguredPipe()
	path, accepted, err := utils.PromptUpstreamPipe(current)
	if err != nil {
		utils.MessageBoxForeground("Upstream Setup Error:", err.Error(), utils.MB_ICONERROR)
		return
	}
	if !accepted {
		return
	}
	path, err = sshagent.NormalizeUpstreamPipePath(path)
	if err != nil {
		utils.MessageBoxForeground("Invalid Pipe:", err.Error(), utils.MB_ICONWARNING)
		return
	}
	if err := upstreamAgent.ConfigurePipe(path); err != nil {
		_ = upstreamAgent.ConfigurePipe(current)
		utils.MessageBoxForeground("Invalid Pipe:", err.Error(), utils.MB_ICONWARNING)
		return
	}
	if err := utils.SaveUpstreamPipeToRegistry(path); err != nil {
		_ = upstreamAgent.ConfigurePipe(current)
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

func (s *agentStatus) changeConfirm(manual bool) []utils.AgentStatusRow {
	utils.ConfirmRequired = manual
	utils.SaveConfirmToRegistry(manual)
	return s.rows()
}

// Keep the tray event loop responsive while the status window owns its locked
// OS thread, so menu actions such as Quit are still handled.
func (s *agentStatus) show() {
	if s.windowOpen {
		return
	}
	s.windowOpen = true
	go func() {
		rows := s.rows()
		err := utils.ShowAgentStatusWindow(
			"Agent Status",
			rows,
			s.setup,
			s.changeConfirm,
		)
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
