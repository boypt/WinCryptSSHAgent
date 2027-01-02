package main

import (
	"strings"

	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
)

// saveUpstreamConfig persists the current upstream selection (system-agent
// toggle plus custom pipe list) to the registry.
func saveUpstreamConfig() error {
	return utils.SaveUpstreamConfig(utils.UpstreamConfig{
		SystemEnabled: upstreamAgent.SystemEnabled(),
		CustomPipes:   upstreamAgent.CustomPipes(),
	})
}

// enableSystemAgent drops our compatibility listener, resets the ssh-agent
// service to its Windows-default (manual) start type via one elevation, and
// turns the system upstream on.
func enableSystemAgent() error {
	namedPipeApp.StopCompatListener()
	upstreamAgent.SetOwnedPipes(namedPipeApp.OwnedPipes())
	if err := utils.EnsureOpenSSHServiceElevated(); err != nil {
		return err
	}
	upstreamAgent.SetSystemEnabled(true)
	if err := saveUpstreamConfig(); err != nil {
		upstreamAgent.SetSystemEnabled(false)
		return err
	}
	go func() {
		_, _ = utils.LoadAllSKHandleFiles()
	}()
	return nil
}

// --- Security key download flow (driven from Key Manager) ----------------------
//
// One download at a time; touched only on the Key Manager window loop thread
// (start/poll), with the elevated-window download itself in a goroutine.

type skFlowState struct {
	done chan skDownloadOutcome
	// loadedFiles are handle files already loaded in the system agent at
	// download start; used as fallback when the plugged-in device yields
	// nothing new.
	loadedFiles []utils.SKHandleFile
}

type skDownloadOutcome struct {
	files []utils.SKHandleFile
	err   error
}

var activeSKFlow *skFlowState

// startSKDownloadFlow begins the security-key download flow: load any handle
// files already on disk but not yet in the system agent; otherwise sync
// from the currently plugged-in device (which may hold a different key than
// the already-loaded one) via the elevated download window, with the
// already-loaded keys as fallback when it yields nothing. It returns the
// footer message to show.
func startSKDownloadFlow() string {
	if activeSKFlow != nil {
		return "Security key download already in progress — finish it in the elevated window."
	}
	if !upstreamAgent.SystemEnabled() {
		if err := enableSystemAgent(); err != nil {
			return "Could not enable the system OpenSSH agent: " + err.Error()
		}
	}
	upstreamAgent.Probe()
	if !upstreamAgent.SystemAvailable() {
		return "System OpenSSH agent is not available yet — tick Use System in Agent Status first."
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
				return "Could not load downloaded key file: " + err.Error()
			}
		}
		return showSKDownloadResult(unloaded)
	}

	done := make(chan skDownloadOutcome, 1)
	activeSKFlow = &skFlowState{done: done, loadedFiles: loadedFiles}
	go func() {
		downloaded, err := utils.DownloadSKKeysViaElevatedConsole()
		if err == nil {
			for _, f := range downloaded {
				if lerr := utils.LoadSKHandleFile(f.Path); lerr != nil {
					err = lerr
					break
				}
			}
		}
		done <- skDownloadOutcome{files: downloaded, err: err}
	}()
	return "Waiting for security key… plug in the YubiKey via USB if needed."
}

// pollSKDownloadFlow collects the download goroutine's outcome; it returns a
// footer message and whether the key list changed.
func pollSKDownloadFlow() (string, bool) {
	if activeSKFlow == nil {
		return "", false
	}
	select {
	case out := <-activeSKFlow.done:
		loadedFiles := activeSKFlow.loadedFiles
		activeSKFlow = nil
		if out.err != nil {
			if len(loadedFiles) > 0 {
				msg := showSKDownloadResult(loadedFiles)
				return msg + " (nothing new downloaded from the plugged-in key)", true
			}
			return "Security key download failed: " + out.err.Error(), true
		}
		return showSKDownloadResult(out.files), true
	default:
		return "", false
	}
}

// showSKDownloadResult verifies the loaded keys reached the system agent and
// offers their public keys for authorized_keys.
func showSKDownloadResult(files []utils.SKHandleFile) string {
	upstreamAgent.Probe()
	if len(upstreamAgent.SKKeys()) == 0 {
		return "Key file downloaded but the system agent did not load it — try Download again."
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
	return "Security key loaded. Signings will prompt for touch on the key itself."
}
