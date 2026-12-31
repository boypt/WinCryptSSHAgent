package main

//go:generate goversioninfo -platform-specific -icon=assets/icon.ico

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/buptczq/WinCryptSSHAgent/capi"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/app"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	notify "github.com/hattya/go.notify"
	notification "github.com/hattya/go.notify/windows"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const agentTitle = "WinCrypt SSH Agent"

// variables for buildtime inject
var (
	agentVersion   = "v1.3.2"
	agentBuildTime = ""
	agentBuildHash = ""
)

// upstreamAgent forwards to the configured pipe, or automatically falls back
// to the legacy OpenSSH pipe when this process cannot own that pipe itself.
var (
	upstreamAgent = sshagent.NewUpstreamAgent(app.COMPAT_NAMED_PIPE)
	namedPipeApp  = &app.NamedPipe{Upstream: upstreamAgent}
	wslApp        = new(app.WSL)
	vsockApp      = new(app.VSock)
	cygwinApp     = new(app.Cygwin)
	pageantApp    = new(app.Pageant)
	xshellApp     = new(app.XShell)
)

var applications = []app.Application{
	new(app.PubKeyView),
	wslApp,
	vsockApp,
	cygwinApp,
	namedPipeApp,
	pageantApp,
	xshellApp,
}

var installHVService = flag.Bool("i", false, "Install Hyper-V Guest Communication Services")
var disableCapi = flag.Bool("disable-capi", false, "Disable Windows Crypto API")
var disableCapiAutoload = flag.Bool("disable-capi-autoload", envBool("WCSA_DISABLE_CAPI_AUTOLOAD"), "Skip automatic Windows certificate-store discovery; restore selected certificates")
var disablePINCache = flag.Bool("disable-pin-cache", false, "Clear the Smart Card PIN Cache after each operation")
var confirmRequired = flag.Bool("confirm", false, "Require user confirmation before signing (or set WCSA_CONFIRM=1)")
var smartCardLogonOnly = flag.Bool("smart-card-logon-only", false, "Only advertise Windows certificates with Client Authentication and Smart Card Logon EKUs")
var touchNotify = flag.Bool("touch-notify", envBool("WCSA_TOUCH_NOTIFY"), "Show a delayed security-key touch reminder during slow CAPI signing")
var disableAuthNotification = flag.Bool("disable-auth-notify", envBool("WCSA_DISABLE_AUTH_NOTIFY"), "Suppress successful-signing notifications")

func envBool(name string) bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	if value == "" {
		return false
	}
	if parsed, err := strconv.ParseBool(value); err == nil {
		return parsed
	}
	switch value {
	case "yes", "on":
		return true
	default:
		return false
	}
}

const (
	setupUpstreamPipe = 1001
	setupOpenSSHPipe  = 1002
)

func installService() {
	if !utils.IsAdmin() {
		err := utils.RunMeElevated()
		if err != nil {
			utils.MessageBox("Install Service Error:", err.Error(), utils.MB_ICONERROR)
		}
		return
	}

	err := winio.RunWithPrivilege(winio.SeRestorePrivilege, func() error {
		gcs, err := registry.OpenKey(registry.LOCAL_MACHINE, utils.HyperVServiceRegPath, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		defer gcs.Close()
		agentSrv, _, err := registry.CreateKey(gcs, utils.HyperVServiceGUID.String(), registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		err = agentSrv.SetStringValue("ElementName", "WinCryptSSHAgent")
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		utils.MessageBox("Install Service Error:", err.Error(), utils.MB_ICONERROR)
	} else {
		utils.MessageBox("Install Service Success:", "Please reboot your computer to take effect!", utils.MB_ICONINFORMATION)
	}
	return

}

func initDebugLog() {
	if os.Getenv("WCSA_DEBUG") == "1" {
		home, err := os.UserHomeDir()
		if err != nil {
			return
		}
		f, err := os.OpenFile(filepath.Join(home, "WCSA_DEBUG.log"), os.O_WRONLY|os.O_CREATE|os.O_SYNC|os.O_APPEND, 0664)
		if err != nil {
			return
		}
		err = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
		if err != nil {
			return
		}
		err = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
		if err != nil {
			return
		}
		os.Stdout = f
		os.Stderr = f
		log.SetOutput(f)
	}
}

func main() {
	flag.Parse()
	utils.AuthNotificationDisabled = *disableAuthNotification
	utils.SetProcessSystemDpiAware()
	initDebugLog()
	if *installHVService {
		installService()
		return
	}

	// 单实例保护
	// 注意：-i 安装模式已在上面提前返回，不受单例限制，
	// 否则托盘常驻时提权子进程会被误判为第二实例而拦截。
	mutex, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("WinCryptSSHAgent_SingleInstance"))
	if err != nil {
		utils.MessageBox("Warning:", "WinCryptSSHAgent is already running!: "+err.Error(), utils.MB_ICONWARNING)
		return
	}
	defer windows.CloseHandle(mutex)

	// 检查是否已有实例运行
	result, err := windows.WaitForSingleObject(mutex, 0)
	if err != nil || result != windows.WAIT_OBJECT_0 {
		utils.MessageBox("Warning:", "WinCryptSSHAgent is already running!", utils.MB_ICONWARNING)
		return
	}
	if err := upstreamAgent.ConfigurePipe(utils.LoadUpstreamPipeFromRegistry()); err != nil {
		log.Printf("configured upstream pipe: %v", err)
	}

	// Confirm mode resolution: explicit flag/env wins; otherwise fall back to the
	// persisted registry state; otherwise default to Auto Confirm.
	manualConfirm := *confirmRequired || os.Getenv("WCSA_CONFIRM") == "1"
	if manualConfirm {
		utils.ConfirmRequired = true
		utils.SaveConfirmToRegistry(true)
	} else if regVal, ok := utils.LoadConfirmFromRegistry(); ok {
		utils.ConfirmRequired = regVal
	} else {
		utils.ConfirmRequired = false
	}
	// hyper-v
	hvClient := false
	hvCtx, hvCancel := context.WithTimeout(context.Background(), 5*time.Second)
	hvConn, err := utils.ConnectHyperV(hvCtx)
	hvCancel()
	if err == nil {
		hvConn.Close()
		hvClient = true
	}

	// systray
	notifier, err := initSystray(hvClient)
	if err != nil {
		utils.MessageBox("Error:", err.Error(), utils.MB_ICONERROR)
		return
	}
	sysTray := notifier.Sys().(*notification.NotifyIcon)
	menu := NewMenu(sysTray)

	// context
	ctx, cancel := context.WithCancel(context.Background())

	capi.SetDisablePINCache(*disablePINCache)

	// agent
	var ag agent.Agent
	var keyring *sshagent.KeyRingAgent
	var capiAgent *sshagent.CAPIAgent
	if hvClient {
		ag = sshagent.NewHVAgent()
	} else if *disableCapi {
		keyring = sshagent.NewKeyRingAgent()
		ag = sshagent.NewWrappedAgent(keyring, nil, upstreamAgent)
	} else {
		capiAgent = &sshagent.CAPIAgent{
			SmartCardLogonOnly: *smartCardLogonOnly,
			DisableAutoLoad:    *disableCapiAutoload,
			TouchNotification:  *touchNotify,
		}
		defer capiAgent.Close()
		keyring = sshagent.NewKeyRingAgent()
		ag = sshagent.NewWrappedAgent(keyring, []agent.Agent{agent.Agent(capiAgent)}, upstreamAgent)
	}
	startupKeyGeneration := sshagent.SavedKeyGeneration()
	if capiAgent != nil {
		capiAgent.PrepareSavedCertificateRestore()
	}
	ctx = context.WithValue(ctx, "agent", ag)
	ctx = context.WithValue(ctx, "hv", hvClient)
	server := &sshagent.Server{
		Agent: ag,
	}

	// application
	wg := new(sync.WaitGroup)
	if capiAgent != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			capiAgent.RestoreSavedCertificates(startupKeyGeneration)
		}()
	}
	for _, v := range applications {
		wg.Add(1)
		go func(application app.Application) {
			handler := server.SSHAgentHandlerWithSource(application.AppId().FullName())
			err := application.Run(ctx, handler)
			if err != nil {
				utils.MessageBox(application.AppId().String()+" Error:", err.Error(), utils.MB_ICONWARNING)
			}
			wg.Done()
		}(v)
	}

	// interrupt signal
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)

	// CreateMenu replaces the notifier's item list, which the library turns
	// into a fresh native popup on every right-click.
	runSetup := func(id app.AppId) {
		if handler := menu.SetupHandler(id); handler != nil {
			handler()
		}
	}
	setupUpstream := func() {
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
	statusRows := func() []utils.AgentStatusRow {
		upstreamAgent.Probe()
		confirmMode := "Auto"
		if utils.ConfirmRequired {
			confirmMode = "Manual"
		}
		setupID := func(id app.AppId) int {
			if menu.SetupHandler(id) == nil {
				return 0
			}
			return int(id)
		}
		return []utils.AgentStatusRow{
			{
				Name:     "WinCrypt Pipe",
				Status:   namedPipeApp.EndpointStatus(app.NAMED_PIPE),
				SetupID:  setupID(app.APP_WINSSH),
				HelpText: `Primary Windows named-pipe endpoint: \\.\pipe\wincrypt-ssh-agent. Windows SSH clients use SSH_AUTH_SOCK to select it.`,
			},
			{
				Name:     "OpenSSH Pipe",
				Status:   namedPipeApp.EndpointStatus(app.COMPAT_NAMED_PIPE),
				SetupID:  setupOpenSSHPipe,
				HelpText: `Compatibility endpoint: \\.\pipe\openssh-ssh-agent. WinCrypt listens here only when it is free; when no custom upstream is configured, an agent already owning this pipe is used automatically.`,
			},
			{
				Name:     "WSL1 Agent",
				Status:   wslApp.Status(),
				SetupID:  setupID(app.APP_WSL),
				HelpText: `WSL1 connects through the per-user Unix-domain socket wincrypt-wsl.sock. Setup copies the SSH_AUTH_SOCK export command; a localhost TCP bridge is used if Unix sockets are unavailable.`,
			},
			{
				Name:     "Cygwin Agent",
				Status:   cygwinApp.Status(),
				SetupID:  setupID(app.APP_CYGWIN),
				HelpText: `Cygwin and MSYS2 use the per-user wincrypt-cygwin.sock socket file, which points to a localhost TCP listener and includes the Cygwin socket handshake.`,
			},
			{
				Name:     "Hyper-V / WSL2 Agent",
				Status:   vsockApp.Status(),
				SetupID:  setupID(app.APP_WSL2),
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
				SetupID:    setupUpstreamPipe,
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
	onAgentSetup := func(id int) []utils.AgentStatusRow {
		switch id {
		case setupUpstreamPipe:
			setupUpstream()
		case setupOpenSSHPipe:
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
			) == utils.IDOK {
				if err := utils.SetClipBoard(sshConfig); err != nil {
					utils.MessageBoxForeground(
						"Clipboard Error",
						"Could not copy the SSH configuration:\n"+err.Error(),
						utils.MB_OK|utils.MB_ICONWARNING,
					)
				}
			}
		default:
			runSetup(app.AppId(id))
		}
		return statusRows()
	}
	onConfirmChange := func(manual bool) []utils.AgentStatusRow {
		utils.ConfirmRequired = manual
		utils.SaveConfirmToRegistry(manual)
		return statusRows()
	}
	type statusWindowResult struct {
		rows []utils.AgentStatusRow
		err  error
	}
	statusWindowResults := make(chan statusWindowResult, 1)
	statusWindowOpen := false
	// Keep the tray event loop responsive while the status window owns its
	// locked OS thread, so menu actions such as Quit are still handled.
	showAgentStatus := func() {
		if statusWindowOpen {
			return
		}
		statusWindowOpen = true
		go func() {
			rows := statusRows()
			err := utils.ShowAgentStatusWindow(
				"Agent Status",
				rows,
				onAgentSetup,
				onConfirmChange,
			)
			statusWindowResults <- statusWindowResult{rows: rows, err: err}
		}()
	}
	handleStatusWindowResult := func(result statusWindowResult) {
		statusWindowOpen = false
		if result.err != nil {
			log.Printf("agent status window: %v", result.err)
			utils.MessageBoxForeground(
				"Agent Status",
				utils.FormatAgentStatusRows(result.rows),
				utils.MB_OK|utils.MB_ICONINFORMATION,
			)
		}
	}

	buildMenu := func() {
		menu.menu = sysTray.CreateMenu()
		menu.ResetSetups()
		for _, v := range applications {
			v.Menu(menu.Register)
		}
		menu.menu.Sep()
		menu.menu.Item("Agent Status", app.MENU_AGENT_STATUS)
		menu.menu.Sep()
		menu.menu.Item("Quit", app.MENU_QUIT)
	}

	// show systray
	buildMenu()
	err = sysTray.Add()
	if err != nil {
		log.Printf("systray: Add failed: %v", err)
		utils.MessageBox("Error:", err.Error(), utils.MB_ICONERROR)
		goto cleanup
	}

	// AutoLoad after the tray icon exists: key import toasts require the
	// icon to be added first, otherwise Notify triggers an early NIM_ADD
	// and the Add above fails with "Unspecified error". Runs in background
	// so passphrase helpers never block the tray menu.
	if keyring != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sshagent.AutoLoadKeysForGeneration(keyring, startupKeyGeneration)
		}()
	}
	// event
	for {
		select {
		case clicked := <-sysTray.Menu:
			if clicked.ID == app.MENU_QUIT {
				goto cleanup
			} else if clicked.ID == app.MENU_AGENT_STATUS {
				showAgentStatus()
			} else {
				menu.Handle(app.AppId(clicked.ID))
			}
		case result := <-statusWindowResults:
			handleStatusWindowResult(result)
		case <-sysTray.Balloon:
			continue
		case <-quit:
			goto cleanup
		}
	}
cleanup:
	sysTray.Close()
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		done <- struct{}{}
	}()
	select {
	case <-time.After(time.Second * 5):
	case <-done:
	}
}

func initSystray(hv bool) (notify.Notifier, error) {
	// 2 is the app icon resource.
	icon, err := notification.LoadIcon(2)
	if err != nil {
		icon, err = notification.LoadIcon(1)
		if err != nil {
			return nil, err
		}
	}
	title := fmt.Sprintf("%s %s _ %s", agentTitle, agentVersion, agentBuildTime)
	if hv {
		title += " (Hyper-V)"
	}
	n, err := notification.NewNotifier(title, icon)
	if err != nil {
		return nil, err
	}
	// "auth" event: Authenticated (keeps original icon.ico)
	err = n.Register("auth", icon, map[string]interface{}{
		"windows:fallback-icon": notification.IconInfo,
		"windows:sound":         false,
	})
	if err != nil {
		_ = n.Register("auth", notification.IconInfo, map[string]interface{}{
			"windows:sound": false,
		})
	}

	// "info" / "add" event: Key added (IconInfo / NIIF_INFO)
	_ = n.Register("info", notification.IconInfo, map[string]interface{}{
		"windows:sound": false,
	})
	_ = n.Register("add", notification.IconInfo, map[string]interface{}{
		"windows:sound": false,
	})

	// "warn" / "remove" event: Key removed (IconWarn / NIIF_WARNING)
	_ = n.Register("warn", notification.IconWarn, map[string]interface{}{
		"windows:sound": false,
	})
	_ = n.Register("remove", notification.IconWarn, map[string]interface{}{
		"windows:sound": false,
	})

	utils.RegisterNotifier(n)
	return n, nil
}
