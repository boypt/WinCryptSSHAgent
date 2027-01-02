package sshagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrKeyNotFound reports that a backend does not hold the requested key. Only
// this error lets WrappedAgent fall through to the next backend; any other
// signing error (denied confirmation, PIN failure, ...) is returned as-is.
var ErrKeyNotFound = errors.New("not found")

type WrappedAgent struct {
	agents   []agent.Agent
	upstream *MultiUpstreamAgent
}

func NewWrappedAgent(defaultAgent agent.Agent, others []agent.Agent, upstream *MultiUpstreamAgent) *WrappedAgent {
	agents := []agent.Agent{defaultAgent}
	agents = append(agents, others...)

	return &WrappedAgent{
		agents:   agents,
		upstream: upstream,
	}
}

func (a *WrappedAgent) List() ([]*agent.Key, error) {
	allKeys := make([]*agent.Key, 0)

	for _, agent := range a.agents {
		keys, err := agent.List()
		if err != nil {
			return nil, err
		}

		allKeys = append(allKeys, keys...)
	}

	if a.upstream != nil {
		if keys, err := a.upstream.List(); err == nil {
			for _, key := range keys {
				if !containsKeyBlob(allKeys, key.Blob) {
					allKeys = append(allKeys, key)
				}
			}
		}
	}

	return allKeys, nil
}

func containsKeyBlob(keys []*agent.Key, blob []byte) bool {
	for _, key := range keys {
		if bytes.Equal(key.Blob, blob) {
			return true
		}
	}
	return false
}

func (a *WrappedAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *WrappedAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.SignWithSource(key, data, flags, "")
}

func (a *WrappedAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	for _, agent_ := range a.agents {
		var sign *ssh.Signature
		var err error
		if srcAgent, ok := agent_.(SourceSigner); ok {
			sign, err = srcAgent.SignWithSource(key, data, flags, source)
		} else if extendAgent, ok := agent_.(agent.ExtendedAgent); ok {
			sign, err = extendAgent.SignWithFlags(key, data, flags)
		} else {
			sign, err = agent_.Sign(key, data)
		}

		if err == nil {
			return sign, nil
		}
		if !errors.Is(err, ErrKeyNotFound) {
			return nil, err
		}
	}

	if a.upstream != nil {
		return a.upstream.SignWithSource(key, data, flags, source)
	}
	return nil, ErrKeyNotFound
}

func (a *WrappedAgent) Add(key agent.AddedKey) error {
	return a.agents[0].Add(key)
}

func (a *WrappedAgent) AddWithSource(key agent.AddedKey, source string) error {
	if notifier, ok := a.agents[0].(SourceNotifier); ok {
		return notifier.AddWithSource(key, source)
	}
	return a.agents[0].Add(key)
}

func (a *WrappedAgent) SetCertificateBlocked(fp [sha256.Size]byte, blocked bool) error {
	for _, backend := range a.agents {
		if capiAgent, ok := backend.(*CAPIAgent); ok {
			return capiAgent.SetCertificateBlocked(fp, blocked)
		}
	}
	return SetBlockedCertificate(fp, blocked)
}

func (a *WrappedAgent) ReloadAfterBlockedCleared() {
	for _, backend := range a.agents {
		if capiAgent, ok := backend.(*CAPIAgent); ok {
			capiAgent.ReloadAfterBlockedCleared()
			return
		}
	}
}

// ClearSavedKeys clears local in-memory keys and the references restored at
// startup. It intentionally leaves an external upstream agent untouched.
func (a *WrappedAgent) ClearSavedKeys() error {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	savedKeyGeneration++

	var firstErr error
	for _, backend := range a.agents {
		var err error
		switch keyAgent := backend.(type) {
		case *KeyRingAgent:
			err = keyAgent.RemoveAll()
		case *CAPIAgent:
			err = keyAgent.clearLoadedKeys()
		}
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}
	clearSessionPassphrases()
	if err := clearSavedKeySelectionsLocked(); firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (a *WrappedAgent) Remove(key ssh.PublicKey) error {
	return a.agents[0].Remove(key)
}

func (a *WrappedAgent) RemoveAll() error {
	return a.agents[0].RemoveAll()
}

func (a *WrappedAgent) Lock(passphrase []byte) error {
	return a.agents[0].Lock(passphrase)
}

func (a *WrappedAgent) Unlock(passphrase []byte) error {
	return a.agents[0].Unlock(passphrase)
}

func (a *WrappedAgent) Signers() ([]ssh.Signer, error) {
	return a.agents[0].Signers()
}

// ManagedKey is one row of the key-management dialog. Enabled is the
// checkbox state (the user's effective preference), Loaded whether the key is
// currently offered, and Blocked whether any blacklist level blocks it.
type ManagedKey struct {
	ID                string // "cert:<hex cert fingerprint>" or "pub:<hex pubkey fingerprint>"
	CertFingerprint   [sha256.Size]byte
	PubkeyFingerprint [sha256.Size]byte
	Comment           string
	Source            string // "Windows Cert", "Memory", "Upstream", "Security Key (Yubikey USB)", "Hyper-V Host", or "Registry"
	Type              string
	Fingerprint       string // SSH SHA256 fingerprint
	PubKeyLine        string // authorized_keys line
	Enabled           bool
	Loaded            bool
	Blocked           bool
	Reason            string // why the key is not loaded, when applicable
	HasSSHCert        bool
}

func managedKeyFromAgentKey(k *agent.Key, source string, blocked map[[sha256.Size]byte]struct{}) (ManagedKey, bool) {
	pub, err := ssh.ParsePublicKey(k.Blob)
	if err != nil {
		return ManagedKey{}, false
	}
	fp := PubkeyFingerprint(k.Blob)
	_, isBlocked := blocked[fp]
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if k.Comment != "" {
		line += " " + k.Comment
	}
	return ManagedKey{
		ID:                "pub:" + hex.EncodeToString(fp[:]),
		PubkeyFingerprint: fp,
		Comment:           k.Comment,
		Source:            source,
		Type:              pub.Type(),
		Fingerprint:       ssh.FingerprintSHA256(pub),
		PubKeyLine:        line,
		Enabled:           !isBlocked,
		Loaded:            !isBlocked,
		Blocked:           isBlocked,
	}, true
}

// ManagedKeys enumerates keys from every backend for the management dialog:
// all cert-store certificates (including blocked/ineligible), keyring keys,
// and upstream keys not already represented locally.
func (a *WrappedAgent) ManagedKeys() ([]ManagedKey, error) {
	blockedPub := blockedPubkeySet()
	var capiBackend *CAPIAgent
	var keyringBackend *KeyRingAgent
	for _, backend := range a.agents {
		switch b := backend.(type) {
		case *CAPIAgent:
			capiBackend = b
		case *KeyRingAgent:
			keyringBackend = b
		}
	}

	rows := make([]ManagedKey, 0)
	seenPub := make(map[string]struct{})

	if capiBackend != nil {
		catalog, err := capiBackend.CatalogCertificates()
		if err != nil {
			return nil, err
		}
		autoload := capiBackend.autoLoadEnabled()
		for _, entry := range catalog {
			pubFP := PubkeyFingerprint(entry.Pubkey.Marshal())
			_, pubBlocked := blockedPub[pubFP]
			blocked := entry.Blocked || pubBlocked
			enabled := entry.Eligible && !blocked && (autoload || entry.SavedSelected)
			line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(entry.Pubkey)))
			if entry.Comment != "" {
				line += " " + entry.Comment
			}
			reason := entry.IneligibleReason
			if reason == "" && !autoload && !entry.SavedSelected && !blocked {
				reason = "Not selected (auto-load off)"
			}
			rows = append(rows, ManagedKey{
				ID:                "cert:" + hex.EncodeToString(entry.Fingerprint[:]),
				CertFingerprint:   entry.Fingerprint,
				PubkeyFingerprint: pubFP,
				Comment:           entry.Comment,
				Source:            "Windows Cert",
				Type:              entry.Pubkey.Type(),
				Fingerprint:       ssh.FingerprintSHA256(entry.Pubkey),
				PubKeyLine:        line,
				Enabled:           enabled,
				Loaded:            entry.Loaded && !pubBlocked,
				Blocked:           blocked,
				Reason:            reason,
				HasSSHCert:        entry.HasSSHCert,
			})
			seenPub[string(entry.Pubkey.Marshal())] = struct{}{}
		}
	}

	if keyringBackend != nil {
		keys, err := keyringBackend.List()
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if _, dup := seenPub[string(k.Blob)]; dup {
				continue
			}
			if row, ok := managedKeyFromAgentKey(k, "Memory", blockedPub); ok {
				rows = append(rows, row)
				seenPub[string(k.Blob)] = struct{}{}
			}
		}
	}

	if a.upstream != nil {
		if keys, err := a.upstream.List(); err == nil {
			// Security-key identities form their own group after the plain
			// upstream keys so Key Manager shows them under their own
			// source label instead of interleaved with other upstreams.
			var skRows []ManagedKey
			for _, k := range keys {
				if _, dup := seenPub[string(k.Blob)]; dup {
					continue
				}
				source := "Upstream"
				if pub, err := ssh.ParsePublicKey(k.Blob); err == nil && strings.HasPrefix(pub.Type(), "sk-") {
					source = "Security Key (Yubikey USB)"
				}
				if row, ok := managedKeyFromAgentKey(k, source, blockedPub); ok {
					if source == "Upstream" {
						rows = append(rows, row)
					} else {
						skRows = append(skRows, row)
					}
					seenPub[string(k.Blob)] = struct{}{}
				}
			}
			rows = append(rows, skRows...)
		}
	}

	return appendMissingBlockedRows(rows), nil
}

func (a *WrappedAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
