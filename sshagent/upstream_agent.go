package sshagent

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const upstreamDialTimeout = 2 * time.Second

// UpstreamAgent exposes another SSH agent listening on a named pipe as an
// optional backend. A configured pipe takes precedence; otherwise, the legacy
// OpenSSH pipe is used automatically when this process cannot own it. Each
// operation dials afresh, so an upstream that stops or restarts only affects
// the requests in flight.
type UpstreamAgent struct {
	defaultPath    string
	configuredPath string
	path           string
	enabled        bool
	autoEnabled    bool
	runtimeReady   bool
	ownedPipes     map[string]struct{}
	configError    string
	generation     uint64

	mu    sync.Mutex
	state upstreamState
}

type upstreamState uint8

const (
	upstreamNotChecked upstreamState = iota
	upstreamAvailable
	upstreamUnavailable
)

func NewUpstreamAgent(path string) *UpstreamAgent {
	return &UpstreamAgent{
		defaultPath: path,
		path:        path,
		ownedPipes:  make(map[string]struct{}),
	}
}

// ConfigureRuntime tells the agent whether automatic fallback is needed and
// which named pipes are owned by this process. A configured upstream overrides
// automatic fallback, but must never point back to one of our own listeners.
func (u *UpstreamAgent) ConfigureRuntime(autoEnabled bool, ownedPipes []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.autoEnabled = autoEnabled
	u.runtimeReady = true
	u.ownedPipes = make(map[string]struct{}, len(ownedPipes))
	for _, path := range ownedPipes {
		u.ownedPipes[normalizePipePath(path)] = struct{}{}
	}
	u.refreshLocked()
}

// ConfigurePipe sets an explicit upstream named pipe. An empty value restores
// the automatic legacy-pipe fallback behavior.
func (u *UpstreamAgent) ConfigurePipe(path string) error {
	path, _ = NormalizeUpstreamPipePath(path)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.configuredPath = path
	u.refreshLocked()
	if u.configError != "" {
		return fmt.Errorf("%s", u.configError)
	}
	return nil
}

func NormalizeUpstreamPipePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	path = strings.ReplaceAll(path, "/", `\`)
	if path == "" {
		return "", nil
	}
	if strings.ContainsRune(path, '\x00') ||
		!strings.HasPrefix(strings.ToLower(path), `\\.\pipe\`) ||
		strings.TrimSpace(path[len(`\\.\pipe\`):]) == "" ||
		strings.ContainsAny(path[len(`\\.\pipe\`):], `\/`) {
		return path, fmt.Errorf("enter a named pipe path such as \\\\.\\pipe\\agent")
	}
	return path, nil
}

func normalizePipePath(path string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(path), `\`))
}

func (u *UpstreamAgent) refreshLocked() {
	u.path = u.defaultPath
	u.configError = ""
	if u.configuredPath != "" {
		u.path = u.configuredPath
		if _, err := NormalizeUpstreamPipePath(u.configuredPath); err != nil {
			u.configError = err.Error()
		} else if _, owned := u.ownedPipes[normalizePipePath(u.configuredPath)]; owned {
			u.configError = "the configured pipe is already owned by WinCryptSSHAgent"
		}
		u.enabled = u.runtimeReady && u.configError == ""
	} else {
		u.enabled = u.runtimeReady && u.autoEnabled
	}
	u.generation++
	u.state = upstreamNotChecked
}

func (u *UpstreamAgent) ConfiguredPipe() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.configuredPath
}

// Target describes the pipe that is configured or would be used by automatic
// fallback. It is intended for display, not for dialing.
func (u *UpstreamAgent) Target() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.configuredPath != "" {
		return u.configuredPath
	}
	return u.defaultPath + " (automatic)"
}

func (u *UpstreamAgent) setReachableFor(generation uint64, path string, reachable bool, notifyUser bool) {
	u.mu.Lock()
	if generation != u.generation {
		u.mu.Unlock()
		return
	}
	previous := u.state
	if reachable {
		u.state = upstreamAvailable
	} else {
		u.state = upstreamUnavailable
	}
	u.mu.Unlock()

	if notifyUser && !reachable && previous == upstreamAvailable {
		utils.Notify(
			"External Agent Unavailable",
			fmt.Sprintf("The SSH agent on %s is no longer reachable. Its keys are unavailable until it returns.", path),
		)
	}
}

// Status returns the last observed upstream state without performing I/O.
func (u *UpstreamAgent) Status() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.configError != "" {
		return "Invalid pipe"
	}
	if !u.runtimeReady && u.configuredPath != "" {
		return "Checking"
	}
	if !u.enabled {
		return "Not configured"
	}
	switch u.state {
	case upstreamAvailable:
		return "Available"
	case upstreamUnavailable:
		return "Unavailable"
	default:
		return "Checking"
	}
}

func (u *UpstreamAgent) Available() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.enabled && u.state == upstreamAvailable
}

func connect(path string) (net.Conn, error) {
	timeout := upstreamDialTimeout
	return winio.DialPipe(path, &timeout)
}

func (u *UpstreamAgent) snapshot() (path string, generation uint64, enabled bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.path, u.generation, u.enabled
}

// Probe refreshes the status without emitting a balloon notification. It is
// used by the tray status dialog, which already reports the result directly.
func (u *UpstreamAgent) Probe() {
	_, _ = u.list(false)
}

// List returns the upstream identities, or nothing when the upstream is
// disabled or unreachable.
func (u *UpstreamAgent) List() ([]*agent.Key, error) {
	return u.list(true)
}

func (u *UpstreamAgent) list(notifyUser bool) ([]*agent.Key, error) {
	path, generation, enabled := u.snapshot()
	if !enabled {
		return nil, nil
	}
	conn, err := connect(path)
	if err != nil {
		u.setReachableFor(generation, path, false, notifyUser)
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(upstreamDialTimeout)); err != nil {
		u.setReachableFor(generation, path, false, notifyUser)
		return nil, err
	}
	keys, err := agent.NewClient(conn).List()
	_ = conn.SetDeadline(time.Time{})
	u.setReachableFor(generation, path, err == nil, notifyUser)
	return keys, err
}

// SignWithSource forwards the request only when the upstream holds the key.
// Every failure to find the key is reported as ErrKeyNotFound; a key that is
// present but refused (confirmation denied, upstream error) returns its error.
func (u *UpstreamAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	path, generation, enabled := u.snapshot()
	if !enabled {
		return nil, ErrKeyNotFound
	}
	conn, err := connect(path)
	if err != nil {
		u.setReachableFor(generation, path, false, true)
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	defer conn.Close()

	client := agent.NewClient(conn)
	if err := conn.SetDeadline(time.Now().Add(upstreamDialTimeout)); err != nil {
		u.setReachableFor(generation, path, false, true)
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	keys, err := client.List()
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		u.setReachableFor(generation, path, false, true)
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	u.setReachableFor(generation, path, true, true)

	comment, found := upstreamKeyComment(keys, key)
	if !found {
		return nil, ErrKeyNotFound
	}

	// 签名确认 / signing confirmation gate, applied before forwarding
	if utils.ConfirmRequired {
		fp := ssh.FingerprintSHA256(key)
		if !utils.ConfirmSign(comment, fp, source) {
			return nil, fmt.Errorf("signing denied by user")
		}
	}

	sig, err := client.SignWithFlags(key, data, flags)
	if err == nil {
		u.signed(comment, source)
	}
	return sig, err
}

func upstreamKeyComment(keys []*agent.Key, key ssh.PublicKey) (string, bool) {
	wanted := key.Marshal()
	for _, k := range keys {
		if bytes.Equal(k.Blob, wanted) {
			return k.Comment, true
		}
	}
	return "", false
}

func (u *UpstreamAgent) signed(comment, source string) {
	if utils.ConfirmRequired {
		return
	}
	title := "Authenticated (External Agent)"
	msg := fmt.Sprintf("Key: <%s>", comment)
	if source != "" {
		msg = fmt.Sprintf("Key: <%s>\nSource: %s", comment, source)
	}
	utils.NotifyAuth(title, msg)
}
