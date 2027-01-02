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

// upstreamAgent merges the system OpenSSH agent (when enabled) and the
// user's custom upstream pipes, forwarding signing for keys held there.
var (
	upstreamAgent = sshagent.NewMultiUpstreamAgent(app.COMPAT_NAMED_PIPE)
	namedPipeApp  = &app.NamedPipe{Upstream: upstreamAgent}
	pubkeyApp     = &app.PubKeyView{
		OnSecurityKeyDownload: startSKDownloadFlow,
		SecurityKeyPoll:       pollSKDownloadFlow,
	}
	wslApp        = new(app.WSL)
	vsockApp      = new(app.VSock)
	cygwinApp     = new(app.Cygwin)
	pageantApp    = new(app.Pageant)
	xshellApp     = new(app.XShell)
)

var applications = []app.Application{
	pubkeyApp,
	wslApp,
	vsockApp,
	cygwinApp,
	namedPipeApp,
	pageantApp,
	xshellApp,
}

var (
	installHVService        = flag.Bool("i", false, "Install Hyper-V Guest Communication Services")
	enableOpenSSHService    = flag.Bool("openssh-service", false, "Set the Windows OpenSSH ssh-agent service to its default (manual) start type and start it (elevated helper)")
	disableOpenSSHService   = flag.Bool("openssh-service-stop", false, "Stop the Windows OpenSSH ssh-agent service (elevated helper)")
	disableCapi             = flag.Bool("disable-capi", false, "Disable Windows Crypto API")
	disableCapiAutoload     = flag.Bool("disable-capi-autoload", false, "Skip automatic Windows certificate-store discovery; restore selected certificates")
	disablePINCache         = flag.Bool("disable-pin-cache", false, "Clear the Smart Card PIN Cache after each operation")
	confirmRequired         = flag.Bool("confirm", false, "Require user confirmation before signing (or set WCSA_CONFIRM=1)")
	smartCardLogonOnly      = flag.Bool("smart-card-logon-only", false, "Only advertise Windows certificates with Client Authentication and Smart Card Logon EKUs")
	touchNotify             = flag.Bool("touch-notify", false, "Show a delayed security-key touch notification during slow CAPI signing")
	disableAuthNotification = flag.Bool("disable-auth-notify", false, "Suppress successful-signing notifications")
)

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

// ensureOpenSSHServiceMode is the elevated helper behind the Agent Status
// "Use system OpenSSH agent" toggle: it resets the ssh-agent service to the
// Windows default (manual) start type and starts it, so later starts never
// need elevation again. Like -i, it runs before the single-instance check.
func ensureOpenSSHServiceMode() {
	if !utils.IsAdmin() {
		if err := utils.RunMeElevatedWithArgs("-openssh-service"); err != nil {
			utils.MessageBox("OpenSSH Agent Service Error:", err.Error(), utils.MB_ICONERROR)
		}
		return
	}
	if err := utils.EnsureOpenSSHServiceDefaultAndStart(); err != nil {
		log.Printf("openssh-service: %v", err)
		utils.MessageBox("OpenSSH Agent Service Error:", err.Error(), utils.MB_ICONERROR)
	}
}

// stopOpenSSHServiceMode is the elevated counterpart used when the system
// source is toggled off, freeing the compatibility pipe for our listener.
func stopOpenSSHServiceMode() {
	if !utils.IsAdmin() {
		if err := utils.RunMeElevatedWithArgs("-openssh-service-stop"); err != nil {
			utils.MessageBox("OpenSSH Agent Service Error:", err.Error(), utils.MB_ICONERROR)
		}
		return
	}
	if err := utils.StopOpenSSHService(); err != nil {
		log.Printf("openssh-service-stop: %v", err)
		utils.MessageBox("OpenSSH Agent Service Error:", err.Error(), utils.MB_ICONERROR)
	}
}

func initDebugLog(enabled bool) {
	utils.DebugLogEnabled = enabled
	if enabled {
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
	currentSettings = resolveSettings()
	utils.AuthNotificationDisabled = currentSettings.DisableAuthNotification
	utils.CheckSmartCardService = currentSettings.CheckSmartCardService
	utils.SetProcessSystemDpiAware()
	initDebugLog(currentSettings.DebugLog)
	if *installHVService {
		installService()
		return
	}
	if *enableOpenSSHService {
		ensureOpenSSHServiceMode()
		return
	}
	if *disableOpenSSHService {
		stopOpenSSHServiceMode()
		return
	}

	// Single-instance protection. The -i install mode returned above and
	// bypasses this check; otherwise, the elevated child process would be
	// mistaken for a second instance while the tray process is running.
	mutex, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("WinCryptSSHAgent_SingleInstance"))
	if err != nil {
		utils.MessageBox("Warning:", "WinCryptSSHAgent is already running!: "+err.Error(), utils.MB_ICONWARNING)
		return
	}
	defer windows.CloseHandle(mutex)

	// Check whether another instance is already running.
	result, err := windows.WaitForSingleObject(mutex, 0)
	if err != nil || result != windows.WAIT_OBJECT_0 {
		utils.MessageBox("Warning:", "WinCryptSSHAgent is already running!", utils.MB_ICONWARNING)
		return
	}
	upstreamCfg := utils.LoadUpstreamConfig()
	upstreamAgent.SetSystemEnabled(upstreamCfg.SystemEnabled)
	if err := upstreamAgent.SetCustomPipes(upstreamCfg.CustomPipes); err != nil {
		log.Printf("configured custom upstream pipes: %v", err)
	}
	if err := utils.SaveUpstreamConfig(upstreamCfg); err != nil {
		log.Printf("persist upstream config (migration): %v", err)
	}
	namedPipeApp.DisableCompat = upstreamCfg.SystemEnabled
	if upstreamCfg.SystemEnabled {
		// Reload previously downloaded security-key handle files into the
		// system agent (its identities do not survive a service restart).
		// The service is manual-start, so wait briefly for it to come up,
		// then load once. Failures are log-only: an unloadable sk handle
		// file must never pop a notification or dialog at startup.
		go func() {
			deadline := time.Now().Add(30 * time.Second)
			for {
				upstreamAgent.Probe()
				if upstreamAgent.SystemAvailable() {
					loaded, err := utils.LoadAllSKHandleFiles()
					if loaded > 0 {
						log.Printf("security keys: loaded %d handle file(s) into the system agent", loaded)
					}
					if err != nil {
						log.Printf("security keys: auto-load skipped an unloadable handle file: %v", err)
					}
					return
				}
				if time.Now().After(deadline) {
					log.Printf("security keys: system agent unavailable after 30s, skipping auto-load")
					return
				}
				time.Sleep(3 * time.Second)
			}
		}()
	}

	// Confirm mode comes from the unified settings resolution (explicit
	// flag/env > registry > default). Legacy: an explicit -confirm /
	// WCSA_CONFIRM=1 still persists Manual Confirm to the registry.
	utils.ConfirmRequired = currentSettings.ConfirmRequired
	if currentSettings.ConfirmRequired {
		if _, ok := settingSources.Flags["ConfirmRequired"]; ok {
			utils.SaveConfirmToRegistry(true)
		} else if _, ok := settingSources.Env["ConfirmRequired"]; ok {
			utils.SaveConfirmToRegistry(true)
		}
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

	capi.SetDisablePINCache(currentSettings.DisablePinCache)

	// agent
	var ag agent.Agent
	var keyring *sshagent.KeyRingAgent
	var capiAgent *sshagent.CAPIAgent
	if hvClient {
		ag = sshagent.NewHVAgent()
	} else if currentSettings.DisableCapi {
		keyring = sshagent.NewKeyRingAgent()
		ag = sshagent.NewWrappedAgent(keyring, nil, upstreamAgent)
	} else {
		capiAgent = &sshagent.CAPIAgent{
			SmartCardLogonOnly: currentSettings.SmartCardLogonOnly,
			DisableAutoLoad:    currentSettings.DisableCapiAutoload,
			TouchNotification:  currentSettings.TouchNotify,
		}
		defer capiAgent.Close()
		keyring = sshagent.NewKeyRingAgent()
		ag = sshagent.NewWrappedAgent(keyring, []agent.Agent{agent.Agent(capiAgent)}, upstreamAgent)
	}
	ag = sshagent.NewBlacklistAgent(ag)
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
	status := newAgentStatus(menu)
	appSettingsCtl := newAppSettings(capiAgent)

	buildMenu := func() {
		menu.menu = sysTray.CreateMenu()
		menu.ResetSetups()
		for _, v := range applications {
			v.Menu(menu.Register)
		}
		menu.menu.Item("Agent Status", app.MENU_AGENT_STATUS)
		menu.menu.Item("Settings", app.MENU_SETTINGS)
		menu.menu.Sep()
		menu.menu.Item("Exit", app.MENU_QUIT)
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
				status.show()
			} else if clicked.ID == app.MENU_SETTINGS {
				appSettingsCtl.show()
			} else {
				menu.Handle(app.AppId(clicked.ID))
			}
		case result := <-status.results:
			status.handleWindowResult(result)
		case result := <-appSettingsCtl.results:
			appSettingsCtl.handleWindowResult(result)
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
