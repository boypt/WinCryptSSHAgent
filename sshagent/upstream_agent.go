package sshagent

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const upstreamDialTimeout = 2 * time.Second

// UpstreamAgent exposes another SSH agent listening on a named pipe as an
// optional backend. It is enabled only when this process could not listen on
// the pipe itself, so the other agent owns it. Each operation dials afresh, so
// an upstream that stops or restarts only affects the requests in flight.
type UpstreamAgent struct {
	path    string
	enabled atomic.Bool

	mu   sync.Mutex
	down bool
}

func NewUpstreamAgent(path string) *UpstreamAgent {
	return &UpstreamAgent{path: path}
}

func (u *UpstreamAgent) Enable() {
	u.enabled.Store(true)
}

// setReachable records the upstream's reachability. The user is notified only
// on the transition from reachable to unreachable; the next outage notifies
// again once the upstream has been reachable once more.
func (u *UpstreamAgent) setReachable(reachable bool) {
	u.mu.Lock()
	wasDown := u.down
	u.down = !reachable
	u.mu.Unlock()

	if !reachable && !wasDown {
		utils.Notify(
			"External Agent Unavailable",
			fmt.Sprintf("The SSH agent on %s is no longer reachable. Its keys are unavailable until it returns.", u.path),
		)
	}
}

func (u *UpstreamAgent) connect() (net.Conn, error) {
	timeout := upstreamDialTimeout
	return winio.DialPipe(u.path, &timeout)
}

// List returns the upstream identities, or nothing when the upstream is
// disabled or unreachable.
func (u *UpstreamAgent) List() ([]*agent.Key, error) {
	if !u.enabled.Load() {
		return nil, nil
	}
	conn, err := u.connect()
	if err != nil {
		u.setReachable(false)
		return nil, err
	}
	defer conn.Close()
	keys, err := agent.NewClient(conn).List()
	u.setReachable(err == nil)
	return keys, err
}

// SignWithSource forwards the request only when the upstream holds the key.
// Every failure to find the key is reported as ErrKeyNotFound; a key that is
// present but refused (confirmation denied, upstream error) returns its error.
func (u *UpstreamAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	if !u.enabled.Load() {
		return nil, ErrKeyNotFound
	}
	conn, err := u.connect()
	if err != nil {
		u.setReachable(false)
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	defer conn.Close()

	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		u.setReachable(false)
		return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	u.setReachable(true)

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
