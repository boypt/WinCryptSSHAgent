package sshagent

import (
	"crypto"
	"fmt"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// BlacklistAgent wraps the composed agent and hides pubkey-blacklisted keys
// from every source (keyring, certificate store, upstream, Hyper-V host):
// they are not listed, cannot sign, and cannot be added. An empty blacklist
// is a pure pass-through.
type BlacklistAgent struct {
	inner agent.Agent
}

func NewBlacklistAgent(inner agent.Agent) *BlacklistAgent {
	return &BlacklistAgent{inner: inner}
}

func (a *BlacklistAgent) isBlocked(blob []byte) bool {
	return pubkeyBlocked(PubkeyFingerprint(blob))
}

func (a *BlacklistAgent) List() ([]*agent.Key, error) {
	keys, err := a.inner.List()
	if err != nil {
		return nil, err
	}
	filtered := keys[:0]
	for _, k := range keys {
		if !a.isBlocked(k.Blob) {
			filtered = append(filtered, k)
		}
	}
	return filtered, nil
}

func (a *BlacklistAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *BlacklistAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.SignWithSource(key, data, flags, "")
}

func (a *BlacklistAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	if a.isBlocked(key.Marshal()) {
		return nil, ErrKeyNotFound
	}
	if srcAgent, ok := a.inner.(SourceSigner); ok {
		return srcAgent.SignWithSource(key, data, flags, source)
	}
	if extAgent, ok := a.inner.(agent.ExtendedAgent); ok {
		return extAgent.SignWithFlags(key, data, flags)
	}
	return a.inner.Sign(key, data)
}

func addedKeyPublicKey(key agent.AddedKey) ssh.PublicKey {
	if key.Certificate != nil {
		return key.Certificate
	}
	if signer, ok := key.PrivateKey.(ssh.Signer); ok {
		return signer.PublicKey()
	}
	if signer, ok := key.PrivateKey.(crypto.Signer); ok {
		if pub, err := ssh.NewPublicKey(signer.Public()); err == nil {
			return pub
		}
	}
	return nil
}

func (a *BlacklistAgent) Add(key agent.AddedKey) error {
	if pub := addedKeyPublicKey(key); pub != nil && a.isBlocked(pub.Marshal()) {
		return fmt.Errorf("key is blocked")
	}
	return a.inner.Add(key)
}

func (a *BlacklistAgent) AddWithSource(key agent.AddedKey, source string) error {
	if pub := addedKeyPublicKey(key); pub != nil && a.isBlocked(pub.Marshal()) {
		return fmt.Errorf("key is blocked")
	}
	if notifier, ok := a.inner.(SourceNotifier); ok {
		return notifier.AddWithSource(key, source)
	}
	return a.inner.Add(key)
}

func (a *BlacklistAgent) Remove(key ssh.PublicKey) error {
	return a.inner.Remove(key)
}

func (a *BlacklistAgent) RemoveAll() error {
	return a.inner.RemoveAll()
}

func (a *BlacklistAgent) Lock(passphrase []byte) error {
	return a.inner.Lock(passphrase)
}

func (a *BlacklistAgent) Unlock(passphrase []byte) error {
	return a.inner.Unlock(passphrase)
}

func (a *BlacklistAgent) Signers() ([]ssh.Signer, error) {
	signers, err := a.inner.Signers()
	if err != nil {
		return nil, err
	}
	filtered := signers[:0]
	for _, s := range signers {
		if !a.isBlocked(s.PublicKey().Marshal()) {
			filtered = append(filtered, s)
		}
	}
	return filtered, nil
}

func (a *BlacklistAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	if ext, ok := a.inner.(agent.ExtendedAgent); ok {
		return ext.Extension(extensionType, contents)
	}
	return nil, agent.ErrExtensionUnsupported
}

// ClearBlockedKeys removes all blacklist entries and, when the inner agent
// has a certificate backend in auto-load mode, forces a store reload so
// formerly blocked certificates become loaded again.
func (a *BlacklistAgent) ClearBlockedKeys() error {
	if err := ClearBlockedKeys(); err != nil {
		return err
	}
	if reloader, ok := a.inner.(interface{ ReloadAfterBlockedCleared() }); ok {
		reloader.ReloadAfterBlockedCleared()
	}
	return nil
}

// SetCertificateBlocked delegates to the inner agent when it has a
// certificate-store backend.
func (a *BlacklistAgent) SetCertificateBlocked(fp [32]byte, blocked bool) error {
	if setter, ok := a.inner.(interface {
		SetCertificateBlocked([32]byte, bool) error
	}); ok {
		return setter.SetCertificateBlocked(fp, blocked)
	}
	return fmt.Errorf("Windows certificate-store keys are disabled")
}

// ClearSavedKeys delegates to the inner agent when supported.
func (a *BlacklistAgent) ClearSavedKeys() error {
	if clearer, ok := a.inner.(interface{ ClearSavedKeys() error }); ok {
		return clearer.ClearSavedKeys()
	}
	return fmt.Errorf("this agent does not support clearing saved key selections")
}

// ManagedKeys returns the key-management rows for the inner agent, applying
// the pubkey blacklist. Backends without a catalog (Hyper-V guest) fall back
// to their plain List().
func (a *BlacklistAgent) ManagedKeys() ([]ManagedKey, error) {
	if managed, ok := a.inner.(interface {
		ManagedKeys() ([]ManagedKey, error)
	}); ok {
		rows, err := managed.ManagedKeys()
		if err != nil {
			return nil, err
		}
		blocked := blockedPubkeySet()
		filtered := rows[:0]
		for _, row := range rows {
			if _, isBlocked := blocked[row.PubkeyFingerprint]; isBlocked {
				row.Blocked = true
				row.Enabled = false
				row.Loaded = false
			}
			filtered = append(filtered, row)
		}
		return filtered, nil
	}
	keys, err := a.inner.List()
	if err != nil {
		return nil, err
	}
	blocked := blockedPubkeySet()
	rows := make([]ManagedKey, 0, len(keys))
	for _, k := range keys {
		if row, ok := managedKeyFromAgentKey(k, "Hyper-V Host", blocked); ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}
