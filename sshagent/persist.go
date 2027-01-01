package sshagent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"

	"github.com/buptczq/WinCryptSSHAgent/capi"
	"golang.org/x/sys/windows/registry"
)

const (
	savedKeyFilesValue   = "SavedKeyFiles"
	savedCAPIKeysValue   = "SavedCAPIKeyFingerprints"
	blockedCAPIKeysValue = "BlockedCAPIKeyFingerprints"
	blockedKeysValue     = "BlockedKeyFingerprints"
)

var (
	savedSourcesMu      sync.Mutex
	savedKeyOperationMu sync.Mutex
	savedKeyGeneration  uint64
)

// SavedKeyGeneration returns the current generation used to cancel key loads
// and imports that began before a clear operation.
func SavedKeyGeneration() uint64 {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	return savedKeyGeneration
}

func readSavedSources(valueName string) []string {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\WinCryptSSHAgent`,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return nil
	}
	defer key.Close()
	values, _, err := key.GetStringsValue(valueName)
	if err != nil {
		return nil
	}
	return values
}

func addSavedSource(valueName, value string) (bool, error) {
	savedSourcesMu.Lock()
	defer savedSourcesMu.Unlock()

	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\WinCryptSSHAgent`,
		registry.SET_VALUE|registry.QUERY_VALUE,
	)
	if err != nil {
		return false, err
	}
	defer key.Close()

	values, _, err := key.GetStringsValue(valueName)
	if err != nil && err != registry.ErrNotExist {
		return false, err
	}
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			return false, nil
		}
	}
	values = append(values, value)
	if err := key.SetStringsValue(valueName, values); err != nil {
		return false, err
	}
	return true, nil
}

func removeSavedSource(valueName, value string) error {
	savedSourcesMu.Lock()
	defer savedSourcesMu.Unlock()

	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\WinCryptSSHAgent`,
		registry.SET_VALUE|registry.QUERY_VALUE,
	)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()

	values, _, err := key.GetStringsValue(valueName)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	filtered := values[:0]
	removed := false
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			removed = true
			continue
		}
		filtered = append(filtered, existing)
	}
	if !removed {
		return nil
	}
	if len(filtered) == 0 {
		if err := key.DeleteValue(valueName); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	return key.SetStringsValue(valueName, filtered)
}

func PersistKeyFile(path string) (bool, error) {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	return addSavedSource(savedKeyFilesValue, filepath.Clean(absolutePath))
}

func certificateFingerprintBytes(cert *capi.Certificate) [sha256.Size]byte {
	return sha256.Sum256(cert.Raw)
}

func certificateFingerprint(cert *capi.Certificate) string {
	fingerprint := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(fingerprint[:]))
}

func saveCAPICertificate(cert *capi.Certificate) (bool, error) {
	return addSavedSource(savedCAPIKeysValue, certificateFingerprint(cert))
}

func decodeCertificateFingerprints(values []string) [][sha256.Size]byte {
	fingerprints := make([][sha256.Size]byte, 0, len(values))
	for _, value := range values {
		decoded, err := hex.DecodeString(strings.TrimSpace(value))
		if err != nil || len(decoded) != sha256.Size {
			continue
		}
		var fingerprint [sha256.Size]byte
		copy(fingerprint[:], decoded)
		fingerprints = append(fingerprints, fingerprint)
	}
	return fingerprints
}

func clearSavedKeySelectionsLocked() error {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\WinCryptSSHAgent`,
		registry.SET_VALUE,
	)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()

	var firstErr error
	for _, name := range []string{savedKeyFilesValue, savedCAPIKeysValue} {
		if err := key.DeleteValue(name); err != nil && err != registry.ErrNotExist && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RestoreSavedCertificates restores only certificates enabled in Manage Keys
// (the saved selection).
func (s *CAPIAgent) RestoreSavedCertificates(generation uint64) {
	s.restoreMu.Lock()
	if s.restoreStarted {
		s.restoreMu.Unlock()
		return
	}
	s.restoreStarted = true
	ready := s.restoreReady
	s.restoreMu.Unlock()
	if ready != nil {
		defer close(ready)
	}

	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	if generation != savedKeyGeneration {
		return
	}
	s.restoreSelectedCertificatesLocked()
}

// restoreSelectedCertificatesLocked loads certificates from the restore
// allowlist. Callers must hold savedKeyOperationMu.
func (s *CAPIAgent) restoreSelectedCertificatesLocked() {
	fingerprints := decodeCertificateFingerprints(readSavedSources(savedCAPIKeysValue))
	if len(fingerprints) == 0 {
		return
	}
	certs, err := capi.LoadUserCertsBySHA256(fingerprints)
	if err != nil {
		log.Printf("capi: restore selected certificates failed: %v", err)
		return
	}
	for _, cert := range certs {
		if err := s.addCertificate(cert, false); err != nil {
			log.Printf("capi: restore selected certificate failed: %v", err)
		}
	}
}

// RestoreSelectedCertificates loads the restore allowlist into the agent.
// Used after the blacklist is cleared so formerly blocked saved certificates
// become loaded again without a restart.
func (s *CAPIAgent) RestoreSelectedCertificates() {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	s.restoreSelectedCertificatesLocked()
}

// PubkeyFingerprint identifies an SSH public key by the SHA-256 of its wire
// encoding. It is the identity used by the pubkey-level blacklist.
func PubkeyFingerprint(blob []byte) [sha256.Size]byte {
	return sha256.Sum256(blob)
}

var (
	blockedMu          sync.Mutex
	blockedCertCache   map[[sha256.Size]byte]struct{}
	blockedPubkeyCache map[[sha256.Size]byte]struct{}
)

func blockedSet(cache *map[[sha256.Size]byte]struct{}, valueName string) map[[sha256.Size]byte]struct{} {
	blockedMu.Lock()
	defer blockedMu.Unlock()
	if *cache == nil {
		*cache = make(map[[sha256.Size]byte]struct{})
		for _, fp := range decodeCertificateFingerprints(readSavedSources(valueName)) {
			(*cache)[fp] = struct{}{}
		}
	}
	out := make(map[[sha256.Size]byte]struct{}, len(*cache))
	for fp := range *cache {
		out[fp] = struct{}{}
	}
	return out
}

func blockedContains(cache *map[[sha256.Size]byte]struct{}, valueName string, fp [sha256.Size]byte) bool {
	_, ok := blockedSet(cache, valueName)[fp]
	return ok
}

func setBlocked(cache *map[[sha256.Size]byte]struct{}, valueName string, fp [sha256.Size]byte, blocked bool) error {
	encoded := strings.ToUpper(hex.EncodeToString(fp[:]))
	var err error
	if blocked {
		_, err = addSavedSource(valueName, encoded)
	} else {
		err = removeSavedSource(valueName, encoded)
	}
	blockedMu.Lock()
	*cache = nil
	blockedMu.Unlock()
	return err
}

// SetBlockedCertificate adds or removes a certificate fingerprint (SHA-256 of
// the DER encoding) from the certificate blacklist.
func SetBlockedCertificate(fp [sha256.Size]byte, blocked bool) error {
	return setBlocked(&blockedCertCache, blockedCAPIKeysValue, fp, blocked)
}

// SetBlockedPubkey adds or removes a public-key fingerprint from the
// pubkey-level blacklist, which applies to keys from every source.
func SetBlockedPubkey(fp [sha256.Size]byte, blocked bool) error {
	return setBlocked(&blockedPubkeyCache, blockedKeysValue, fp, blocked)
}

func certificateBlocked(fp [sha256.Size]byte) bool {
	return blockedContains(&blockedCertCache, blockedCAPIKeysValue, fp)
}

func pubkeyBlocked(fp [sha256.Size]byte) bool {
	return blockedContains(&blockedPubkeyCache, blockedKeysValue, fp)
}

func blockedCertificateSet() map[[sha256.Size]byte]struct{} {
	return blockedSet(&blockedCertCache, blockedCAPIKeysValue)
}

func blockedPubkeySet() map[[sha256.Size]byte]struct{} {
	return blockedSet(&blockedPubkeyCache, blockedKeysValue)
}

// ClearBlockedKeys removes every entry from both blacklists and invalidates
// the cached sets.
func ClearBlockedKeys() error {
	savedSourcesMu.Lock()
	defer savedSourcesMu.Unlock()

	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\WinCryptSSHAgent`, registry.SET_VALUE)
	if err == registry.ErrNotExist {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()

	var firstErr error
	for _, name := range []string{blockedCAPIKeysValue, blockedKeysValue} {
		if err := key.DeleteValue(name); err != nil && err != registry.ErrNotExist && firstErr == nil {
			firstErr = err
		}
	}
	blockedMu.Lock()
	blockedCertCache = nil
	blockedPubkeyCache = nil
	blockedMu.Unlock()
	return firstErr
}

func savedKeyGenerationChanged(generation uint64) bool {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	return savedKeyGeneration != generation
}

func validateSavedKeyGeneration(generation uint64) error {
	if savedKeyGenerationChanged(generation) {
		return fmt.Errorf("key operation cancelled because saved keys were cleared")
	}
	return nil
}
