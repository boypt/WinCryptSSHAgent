package sshagent

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const upstreamDialTimeout = 2 * time.Second

// NormalizeUpstreamPipePath validates a single named-pipe path.
func NormalizeUpstreamPipePath(path string) (string, error) {
	return upstreamconfig.ValidatePipePath(path)
}

// singleUpstream is one external agent on one named pipe. Every operation
// dials afresh, so an upstream that stops or restarts only affects the
// requests in flight. Sources carry no priority: the multi agent iterates
// them in list order purely so same-key holders resolve deterministically.
type singleUpstream struct {
	pipe string

	mu    sync.Mutex
	state upstreamState
}

type upstreamState uint8

const (
	upstreamNotChecked upstreamState = iota
	upstreamAvailable
	upstreamUnavailable
)

func connectUpstream(path string) (net.Conn, error) {
	timeout := upstreamDialTimeout
	return winio.DialPipe(path, &timeout)
}

func (s *singleUpstream) setReachable(reachable bool, notifyUser bool) {
	s.mu.Lock()
	previous := s.state
	if reachable {
		s.state = upstreamAvailable
	} else {
		s.state = upstreamUnavailable
	}
	s.mu.Unlock()

	if notifyUser && !reachable && previous == upstreamAvailable {
		utils.Notify(
			"External Agent Unavailable",
			fmt.Sprintf("The SSH agent on %s is no longer reachable. Its keys are unavailable until it returns.", s.pipe),
		)
	}
}

func (s *singleUpstream) available() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == upstreamAvailable
}

func (s *singleUpstream) list(notifyUser bool) ([]*agent.Key, error) {
	conn, err := connectUpstream(s.pipe)
	if err != nil {
		s.setReachable(false, notifyUser)
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(upstreamDialTimeout)); err != nil {
		s.setReachable(false, notifyUser)
		return nil, err
	}
	keys, err := agent.NewClient(conn).List()
	_ = conn.SetDeadline(time.Time{})
	s.setReachable(err == nil, notifyUser)
	return keys, err
}

// sign forwards a signing request to this upstream when it holds the key.
// confirm runs (once, in the multi agent) after the key is found and before
// forwarding; a confirm error aborts like existing backends do.
func (s *singleUpstream) sign(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, confirm func(comment string) error) (*ssh.Signature, string, error) {
	conn, err := connectUpstream(s.pipe)
	if err != nil {
		s.setReachable(false, true)
		return nil, "", fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	defer conn.Close()

	client := agent.NewClient(conn)
	if err := conn.SetDeadline(time.Now().Add(upstreamDialTimeout)); err != nil {
		s.setReachable(false, true)
		return nil, "", fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	keys, err := client.List()
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		s.setReachable(false, true)
		return nil, "", fmt.Errorf("%w: %v", ErrKeyNotFound, err)
	}
	s.setReachable(true, true)

	comment, found := upstreamKeyComment(keys, key)
	if !found {
		return nil, "", ErrKeyNotFound
	}
	if confirm != nil {
		if err := confirm(comment); err != nil {
			return nil, comment, err
		}
	}
	sig, err := client.SignWithFlags(key, data, flags)
	return sig, comment, err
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

// MultiUpstreamAgent merges several external agents: the system OpenSSH
// agent (its well-known pipe, present only when enabled) plus the user's
// custom pipe list. All sources are equal; iteration order is list order.
type MultiUpstreamAgent struct {
	mu            sync.RWMutex
	systemPipe    string
	systemEnabled bool
	system        *singleUpstream
	customPipes   []string
	customs       []*singleUpstream
	ownedPipes    map[string]struct{}
}

func NewMultiUpstreamAgent(systemPipe string) *MultiUpstreamAgent {
	return &MultiUpstreamAgent{
		systemPipe: systemPipe,
		system:     &singleUpstream{pipe: systemPipe},
		ownedPipes: make(map[string]struct{}),
	}
}

// SetOwnedPipes records which pipes this process itself listens on; upstream
// sources pointing at them are skipped and rejected at configuration time.
func (u *MultiUpstreamAgent) SetOwnedPipes(owned []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ownedPipes = make(map[string]struct{}, len(owned))
	for _, path := range owned {
		u.ownedPipes[upstreamconfig.PipeKey(path)] = struct{}{}
	}
}

// OwnsPipe reports whether this process currently listens on path.
func (u *MultiUpstreamAgent) OwnsPipe(path string) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	_, owned := u.ownedPipes[upstreamconfig.PipeKey(path)]
	return owned
}

func (u *MultiUpstreamAgent) SystemEnabled() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.systemEnabled
}

func (u *MultiUpstreamAgent) SetSystemEnabled(enabled bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.systemEnabled = enabled
}

// SystemAvailable reports whether the system upstream is enabled and was
// reachable at latest probe.
func (u *MultiUpstreamAgent) SystemAvailable() bool {
	u.mu.RLock()
	enabled := u.systemEnabled
	u.mu.RUnlock()
	return enabled && u.system.available()
}

// CustomPipes returns a copy of the custom pipe list, in configured order.
func (u *MultiUpstreamAgent) CustomPipes() []string {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return append([]string{}, u.customPipes...)
}

// SetCustomPipes replaces the custom list. Entries that are malformed or
// point at a pipe owned by this process are rejected.
func (u *MultiUpstreamAgent) SetCustomPipes(pipes []string) error {
	normalized := make([]string, 0, len(pipes))
	for _, p := range pipes {
		p, err := upstreamconfig.ValidatePipePath(p)
		if err != nil {
			return err
		}
		normalized = append(normalized, p)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	for _, p := range normalized {
		if _, owned := u.ownedPipes[upstreamconfig.PipeKey(p)]; owned {
			return fmt.Errorf("the pipe %s is already owned by WinCryptSSHAgent", p)
		}
	}
	u.customPipes = normalized
	u.customs = u.customs[:0]
	for _, p := range normalized {
		u.customs = append(u.customs, &singleUpstream{pipe: p})
	}
	return nil
}

// sourcesLocked returns enabled sources in iteration order, skipping any
// that point at a pipe this process owns (can only happen transiently while
// the compat listener is being dropped at runtime).
func (u *MultiUpstreamAgent) sourcesLocked() []*singleUpstream {
	var out []*singleUpstream
	appendIf := func(s *singleUpstream) {
		if _, owned := u.ownedPipes[upstreamconfig.PipeKey(s.pipe)]; !owned {
			out = append(out, s)
		}
	}
	if u.systemEnabled {
		appendIf(u.system)
	}
	for _, c := range u.customs {
		appendIf(c)
	}
	return out
}

func (u *MultiUpstreamAgent) sources() []*singleUpstream {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.sourcesLocked()
}

// Probe refreshes every enabled source's reachability in parallel without
// notifications. Used by the tray status dialog, which reports transforms
// directly.
func (u *MultiUpstreamAgent) Probe() {
	srcs := u.sources()
	var wg sync.WaitGroup
	for _, s := range srcs {
		wg.Add(1)
		go func(s *singleUpstream) {
			defer wg.Done()
			_, _ = s.list(false)
		}(s)
	}
	wg.Wait()
}

// List merges identities from all enabled sources in list order, dropping
// duplicates already offered by an earlier source.
func (u *MultiUpstreamAgent) List() ([]*agent.Key, error) {
	srcs := u.sources()
	if len(srcs) == 0 {
		return nil, nil
	}
	perSource := make([][]*agent.Key, len(srcs))
	var wg sync.WaitGroup
	for i, s := range srcs {
		wg.Add(1)
		go func(i int, s *singleUpstream) {
			defer wg.Done()
			if keys, err := s.list(true); err == nil {
				perSource[i] = keys
			}
		}(i, s)
	}
	wg.Wait()

	var merged []*agent.Key
	for _, keys := range perSource {
		for _, k := range keys {
			dup := false
			for _, m := range merged {
				if bytes.Equal(m.Blob, k.Blob) {
					dup = true
					break
				}
			}
			if !dup {
				merged = append(merged, k)
			}
		}
	}
	return merged, nil
}

// SKKeys returns the security-key (sk-*) identities currently offered by
// the enabled upstreams, in list order.
func (u *MultiUpstreamAgent) SKKeys() []agent.Key {
	keys, err := u.List()
	if err != nil {
		return nil
	}
	var out []agent.Key
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err == nil && strings.HasPrefix(pub.Type(), "sk-") {
			out = append(out, *k)
		}
	}
	return out
}

// CustomStatus summarizes the custom list for the status window.
func (u *MultiUpstreamAgent) CustomStatus() string {
	u.mu.RLock()
	customs := append([]*singleUpstream{}, u.customs...)
	count := len(u.customPipes)
	u.mu.RUnlock()

	if count == 0 {
		return "Not configured"
	}
	anyAvailable, anyUnchecked := false, false
	for _, c := range customs {
		c.mu.Lock()
		switch c.state {
		case upstreamAvailable:
			anyAvailable = true
		case upstreamNotChecked:
			anyUnchecked = true
		}
		c.mu.Unlock()
	}
	switch {
	case anyAvailable:
		return "Available"
	case anyUnchecked:
		return "Checking"
	default:
		return "Unavailable"
	}
}

// SignWithSource tries each enabled source in list order. Only a source that
// does not hold the key (ErrKeyNotFound) falls through to the next; a denied
// confirmation or a forwarding error aborts immediately, matching the local
// backends. The confirmation prompt fires at most once: the first source
// holding the key signs, or fails, right there.
func (u *MultiUpstreamAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	confirm := func(comment string) error {
		if !utils.ConfirmRequired {
			return nil
		}
		if !utils.ConfirmSign(comment, ssh.FingerprintSHA256(key), source) {
			return fmt.Errorf("signing denied by user")
		}
		return nil
	}

	var lastErr error
	for _, s := range u.sources() {
		sig, comment, err := s.sign(key, data, flags, confirm)
		if err == nil {
			u.signed(comment, source)
			return sig, nil
		}
		if errors.Is(err, ErrKeyNotFound) {
			lastErr = err
			continue
		}
		return nil, err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrKeyNotFound
}

func (u *MultiUpstreamAgent) signed(comment string, source string) {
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
