package sshagent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/buptczq/WinCryptSSHAgent/capi"
	"github.com/buptczq/WinCryptSSHAgent/utils"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type sshKey struct {
	cert    *capi.Certificate
	signer  ssh.Signer
	comment string
}

type CAPIAgent struct {
	mu                 sync.Mutex
	restoreMu          sync.Mutex
	restoreReady       chan struct{}
	restoreStarted     bool
	keys               []*sshKey
	SmartCardLogonOnly bool
	DisableAutoLoad    bool
	TouchNotification  bool
	autoLoadSuppressed bool
	clearGeneration    uint64
}

func (s *CAPIAgent) PrepareSavedCertificateRestore() {
	s.restoreMu.Lock()
	if s.restoreReady == nil {
		s.restoreReady = make(chan struct{})
	}
	s.restoreMu.Unlock()
}

func (s *CAPIAgent) waitForSavedCertificateRestore() {
	s.restoreMu.Lock()
	ready := s.restoreReady
	s.restoreMu.Unlock()
	if ready != nil {
		<-ready
	}
}

func (s *CAPIAgent) close() (err error) {
	for _, key := range s.keys {
		if freeErr := key.cert.Free(); err == nil && freeErr != nil {
			err = freeErr
		}
	}
	s.keys = nil
	return
}

func (s *CAPIAgent) Close() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.close()
}

func certDisplayName(cert *capi.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	if len(cert.EmailAddresses) > 0 {
		return cert.EmailAddresses[0]
	}
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0]
	}
	if cert.Subject.String() != "" {
		return cert.Subject.String()
	}
	if cert.SerialNumber != nil {
		return fmt.Sprintf("Serial-%s", cert.SerialNumber.String())
	}
	return "Unknown Certificate"
}

func (s *CAPIAgent) loadCerts() (err error) {
	certs, err := capi.LoadUserCerts()
	if err != nil {
		return
	}
	s.keys = make([]*sshKey, 0, len(certs))

	for _, cert := range certs {
		if certificateBlocked(certificateFingerprintBytes(cert)) {
			cert.Free()
			continue
		}
		if s.SmartCardLogonOnly && !FilterCertificateSmartCardLogon(cert) {
			cert.Free()
			continue
		} else if !FilterCertificateEKU(cert) {
			cert.Free()
			continue
		}
		pub, err := ssh.NewPublicKey(cert.PublicKey)
		if err != nil {
			cert.Free()
			continue
		}
		key := &sshKey{
			cert:    cert,
			comment: certDisplayName(cert),
		}
		switch pub.Type() {
		case ssh.KeyAlgoRSA:
			key.signer = &rsaSigner{
				pub:  pub,
				cert: cert,
			}
		case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
			key.signer = &ecdsaSigner{
				pub:  pub,
				cert: cert,
			}
		default:
			cert.Free()
			continue
		}
		s.keys = append(s.keys, key)
		if keyWithCert, err := loadSSHCertificate(key); err == nil {
			s.keys = append(s.keys, keyWithCert)
		}
	}
	return
}

func (s *CAPIAgent) autoLoadEnabled() bool {
	return !s.DisableAutoLoad && !s.autoLoadSuppressed
}

func (s *CAPIAgent) List() (keys []*agent.Key, err error) {
	s.waitForSavedCertificateRestore()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.autoLoadEnabled() && s.keys != nil {
		s.close()
	}
	if s.autoLoadEnabled() {
		err = s.loadCerts()
		if err != nil {
			return
		}
	}
	var ids []*agent.Key
	for _, k := range s.keys {
		pub := k.signer.PublicKey()
		ids = append(ids, &agent.Key{
			Format:  pub.Type(),
			Blob:    pub.Marshal(),
			Comment: k.comment})
	}
	return ids, nil
}

func (s *CAPIAgent) addCertificate(cert *capi.Certificate, persist bool) error {
	if cert == nil {
		return nil
	}
	keep := false
	defer func() {
		if !keep {
			_ = cert.Free()
		}
	}()
	if certificateBlocked(certificateFingerprintBytes(cert)) {
		return fmt.Errorf("certificate is blocked")
	}
	if s.SmartCardLogonOnly && !FilterCertificateSmartCardLogon(cert) {
		return fmt.Errorf("certificate is not valid for Smart Card Logon")
	}
	if !FilterCertificateEKU(cert) {
		return fmt.Errorf("certificate is not valid for SSH authentication")
	}
	pub, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		return err
	}
	var signer ssh.Signer
	switch pub.Type() {
	case ssh.KeyAlgoRSA:
		signer = &rsaSigner{pub: pub, cert: cert}
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		signer = &ecdsaSigner{pub: pub, cert: cert}
	default:
		return fmt.Errorf("unsupported Windows certificate key type: %s", pub.Type())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.keys {
		if !bytes.Equal(existing.signer.PublicKey().Marshal(), pub.Marshal()) {
			continue
		}
		if persist {
			_, err := saveCAPICertificate(cert)
			return err
		}
		return nil
	}
	if persist {
		if _, err := saveCAPICertificate(cert); err != nil {
			return fmt.Errorf("save selected certificate: %w", err)
		}
	}

	key := &sshKey{cert: cert, signer: signer, comment: certDisplayName(cert)}
	s.keys = append(s.keys, key)
	if keyWithCert, err := loadSSHCertificate(key); err == nil {
		s.keys = append(s.keys, keyWithCert)
	}
	keep = true
	return nil
}

// CertCatalogEntry describes one certificate in the user store for key
// management display. Pubkey is independent of the freed cert context.
type CertCatalogEntry struct {
	Fingerprint      [sha256.Size]byte
	Comment          string
	Pubkey           ssh.PublicKey
	Eligible         bool
	IneligibleReason string
	Blocked          bool // certificate-level blacklist
	SavedSelected    bool // in the restore allowlist
	Loaded           bool // currently held by the agent
	HasSSHCert       bool // a matching ~/.ssh/*-cert.pub variant exists
}

// signerForCert builds the signer for a supported public key type.
func signerForCert(pub ssh.PublicKey, cert *capi.Certificate) (ssh.Signer, error) {
	switch pub.Type() {
	case ssh.KeyAlgoRSA:
		return &rsaSigner{pub: pub, cert: cert}, nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return &ecdsaSigner{pub: pub, cert: cert}, nil
	default:
		return nil, fmt.Errorf("unsupported Windows certificate key type: %s", pub.Type())
	}
}

// sshCertVariantPubkey returns the public key of the OpenSSH certificate
// variant for cert, if one is loaded from ~/.ssh.
func sshCertVariantPubkey(cert *capi.Certificate) (ssh.PublicKey, bool) {
	pub, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		return nil, false
	}
	signer, err := signerForCert(pub, cert)
	if err != nil {
		return nil, false
	}
	key := &sshKey{cert: cert, signer: signer, comment: certDisplayName(cert)}
	variant, err := loadSSHCertificate(key)
	if err != nil {
		return nil, false
	}
	defer variant.cert.Free()
	return variant.signer.PublicKey(), true
}

// CatalogCertificates enumerates every user-store certificate with a private
// key, including blocked and ineligible ones, without retaining cert contexts.
func (s *CAPIAgent) CatalogCertificates() ([]CertCatalogEntry, error) {
	s.waitForSavedCertificateRestore()
	certs, err := capi.LoadUserCerts()
	if err != nil {
		return nil, err
	}
	saved := make(map[[sha256.Size]byte]struct{})
	for _, fp := range decodeCertificateFingerprints(readSavedSources(savedCAPIKeysValue)) {
		saved[fp] = struct{}{}
	}
	blocked := blockedCertificateSet()

	s.mu.Lock()
	loaded := make(map[string]struct{})
	for _, k := range s.keys {
		loaded[string(k.signer.PublicKey().Marshal())] = struct{}{}
	}
	s.mu.Unlock()

	entries := make([]CertCatalogEntry, 0, len(certs))
	for _, cert := range certs {
		pub, pubErr := ssh.NewPublicKey(cert.PublicKey)
		if pubErr != nil {
			_ = cert.Free()
			continue
		}
		fp := certificateFingerprintBytes(cert)
		entry := CertCatalogEntry{
			Fingerprint:   fp,
			Comment:       certDisplayName(cert),
			Pubkey:        pub,
			Blocked:       func() bool { _, ok := blocked[fp]; return ok }(),
			SavedSelected: func() bool { _, ok := saved[fp]; return ok }(),
			Loaded:        func() bool { _, ok := loaded[string(pub.Marshal())]; return ok }(),
		}
		switch {
		case s.SmartCardLogonOnly && !FilterCertificateSmartCardLogon(cert):
			entry.IneligibleReason = "Needs Client Authentication + Smart Card Logon EKU"
		case !FilterCertificateEKU(cert):
			entry.IneligibleReason = "EKU not valid for SSH authentication"
		default:
			if _, err := signerForCert(pub, cert); err != nil {
				entry.IneligibleReason = err.Error()
			}
		}
		entry.Eligible = entry.IneligibleReason == ""
		if entry.Eligible {
			_, entry.HasSSHCert = sshCertVariantPubkey(cert)
		}
		entries = append(entries, entry)
		_ = cert.Free()
	}
	return entries, nil
}

func (s *CAPIAgent) removeLoadedByCertFingerprint(fp [sha256.Size]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearGeneration++
	kept := s.keys[:0]
	var firstErr error
	for _, k := range s.keys {
		if certificateFingerprintBytes(k.cert) == fp {
			if err := k.cert.Free(); firstErr == nil {
				firstErr = err
			}
			continue
		}
		kept = append(kept, k)
	}
	s.keys = kept
	return firstErr
}

func loadCertificateByFingerprint(fp [sha256.Size]byte) (*capi.Certificate, error) {
	certs, err := capi.LoadUserCertsBySHA256([][sha256.Size]byte{fp})
	if err != nil || len(certs) == 0 {
		return nil, err
	}
	for _, extra := range certs[1:] {
		_ = extra.Free()
	}
	return certs[0], nil
}

// SetCertificateBlocked toggles a certificate in the certificate blacklist
// (and, for the pubkey-level blacklist, its plain and SSH-cert-variant public
// keys). Blocking unloads the certificate immediately. Unblocking reloads it
// under auto-load, or restores the saved selection under disabled auto-load.
func (s *CAPIAgent) SetCertificateBlocked(fp [sha256.Size]byte, blocked bool) error {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()

	if err := SetBlockedCertificate(fp, blocked); err != nil {
		return err
	}
	// Mirror the toggle at pubkey level so every source is filtered alike.
	if cert, err := loadCertificateByFingerprint(fp); err == nil && cert != nil {
		defer cert.Free()
		if pub, err := ssh.NewPublicKey(cert.PublicKey); err == nil {
			if err := SetBlockedPubkey(PubkeyFingerprint(pub.Marshal()), blocked); err != nil {
				return err
			}
			if variantPub, ok := sshCertVariantPubkey(cert); ok && !bytes.Equal(variantPub.Marshal(), pub.Marshal()) {
				if err := SetBlockedPubkey(PubkeyFingerprint(variantPub.Marshal()), blocked); err != nil {
					return err
				}
			}
		}
	}

	if blocked {
		return s.removeLoadedByCertFingerprint(fp)
	}
	if !s.autoLoadEnabled() {
		cert, err := loadCertificateByFingerprint(fp)
		if err != nil || cert == nil {
			return err
		}
		return s.addCertificate(cert, true)
	}
	// Auto-load: reload the store now with the updated blacklist applied, so
	// the certificate is loaded again immediately rather than on next use.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys != nil {
		if err := s.close(); err != nil {
			return err
		}
	}
	return s.loadCerts()
}

// ReloadAfterBlockedCleared makes certificates available again right after
// the blacklist was cleared: under auto-load it reloads the store, otherwise
// it restores the saved selection. Without this, formerly blocked saved
// certificates would stay unloaded until the next process start.
func (s *CAPIAgent) ReloadAfterBlockedCleared() {
	if !s.autoLoadEnabled() {
		s.RestoreSelectedCertificates()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys != nil {
		_ = s.close()
	}
	if err := s.loadCerts(); err != nil {
		log.Printf("capi: reload after clearing blocked keys failed: %v", err)
	}
}

func (s *CAPIAgent) clearLoadedKeys() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoLoadSuppressed = true
	s.clearGeneration++
	return s.close()
}

// ClearLoadedKeys clears the in-memory certificate keys and prevents automatic
// reloads until the next process start.
func (s *CAPIAgent) ClearLoadedKeys() error {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	savedKeyGeneration++
	return s.clearLoadedKeys()
}

func (s *CAPIAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s *CAPIAgent) signed(comment, source string) {
	// Manual Confirm 已弹窗告知用户，跳过通知 / the confirm dialog already
	// informed the user, so skip the "Authenticated" toast.
	if utils.ConfirmRequired {
		return
	}
	title := "Authenticated"
	msg := fmt.Sprintf("Key: <%s>", comment)
	if source != "" {
		msg = fmt.Sprintf("Key: <%s>\nSource: %s", comment, source)
	}
	utils.NotifyAuth(title, msg)
}

// SetTouchNotification updates the touch-notification toggle at runtime;
// SignWithSource reads TouchNotification under s.mu.
func (s *CAPIAgent) SetTouchNotification(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TouchNotification = enabled
}

func (s *CAPIAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return s.SignWithSource(key, data, flags, "")
}

func (s *CAPIAgent) SignWithSource(key ssh.PublicKey, data []byte, flags agent.SignatureFlags, source string) (*ssh.Signature, error) {
	s.waitForSavedCertificateRestore()
	s.mu.Lock()
	defer s.mu.Unlock()

	if utils.CheckSmartCardService {
		if ok, err := utils.CheckSCardSvrStatus(); err == nil && !ok {
			if utils.MessageBox("Warning:", "Smart Card Service is stopped! Do you want to restart it?", utils.MB_OKCANCEL) == utils.IDOK {
				utils.StartSCardSvr()
			}
		}
	}

	if s.keys == nil && s.autoLoadEnabled() {
		if err := s.loadCerts(); err != nil {
			return nil, err
		}
	}

	wanted := key.Marshal()
	var matched *sshKey
	for _, k := range s.keys {
		if bytes.Equal(k.signer.PublicKey().Marshal(), wanted) {
			matched = k
			break
		}
	}
	if matched == nil {
		return nil, ErrKeyNotFound
	}

	// 签名确认 / signing confirmation gate
	if utils.ConfirmRequired {
		clearGeneration := s.clearGeneration
		comment := matched.comment
		fingerprint := ssh.FingerprintSHA256(matched.signer.PublicKey())
		s.mu.Unlock()
		ok := utils.ConfirmSign(comment, fingerprint, source)
		s.mu.Lock()
		if !ok {
			return nil, fmt.Errorf("signing denied by user")
		}
		if clearGeneration != s.clearGeneration {
			return nil, fmt.Errorf("key was cleared while signing confirmation was open")
		}
		matched = nil
		for _, loadedKey := range s.keys {
			if bytes.Equal(loadedKey.signer.PublicKey().Marshal(), wanted) {
				matched = loadedKey
				break
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("key was removed while signing confirmation was open")
		}
	}

	if flags == 0 {
		sign, err := signWithTouchNotification(s.TouchNotification, matched.comment, func() (*ssh.Signature, error) {
			return matched.signer.Sign(rand.Reader, data)
		})
		if err == nil {
			s.signed(matched.comment, source)
		}
		return sign, err
	}

	algorithmSigner, ok := matched.signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("agent: signature does not support non-default signature algorithm: %T", matched.signer)
	}
	var algorithm string
	switch flags {
	case agent.SignatureFlagRsaSha256:
		algorithm = ssh.SigAlgoRSASHA2256
	case agent.SignatureFlagRsaSha512:
		algorithm = ssh.SigAlgoRSASHA2512
	default:
		return nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
	}
	sign, err := signWithTouchNotification(s.TouchNotification, matched.comment, func() (*ssh.Signature, error) {
		return algorithmSigner.SignWithAlgorithm(rand.Reader, data, algorithm)
	})
	if err == nil {
		s.signed(matched.comment, source)
	}
	return sign, err
}

func signWithTouchNotification(enabled bool, comment string, sign func() (*ssh.Signature, error)) (*ssh.Signature, error) {
	stop := func() {}
	if enabled {
		stop = notifyTouchPrompt(comment)
	}
	defer stop()
	return sign()
}

// notifyTouchPrompt shows a delayed touch notification for slow CAPI signatures. Windows
// does not report whether a provider is specifically waiting for physical touch.
func notifyTouchPrompt(comment string) func() {
	done := make(chan struct{})
	var cancelOnce sync.Once
	var mu sync.Mutex
	cancelled := false
	go func() {
		timer := time.NewTimer(1500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			mu.Lock()
			defer mu.Unlock()
			if !cancelled {
				utils.Notify(
					"Touch Security Key",
					fmt.Sprintf("If your security key is waiting, touch it to sign with <%s>.", comment),
				)
			}
		case <-done:
		}
	}()
	return func() {
		cancelOnce.Do(func() {
			mu.Lock()
			cancelled = true
			mu.Unlock()
			close(done)
		})
	}
}

func (*CAPIAgent) Add(key agent.AddedKey) error {
	return fmt.Errorf("implement me")
}

func (*CAPIAgent) Remove(key ssh.PublicKey) error {
	return fmt.Errorf("implement me")
}

func (*CAPIAgent) RemoveAll() error {
	return fmt.Errorf("implement me")
}

func (*CAPIAgent) Lock(passphrase []byte) error {
	return fmt.Errorf("implement me")
}

func (*CAPIAgent) Unlock(passphrase []byte) error {
	return fmt.Errorf("implement me")
}

func (*CAPIAgent) Signers() ([]ssh.Signer, error) {
	return nil, fmt.Errorf("implement me")
}

func (s *CAPIAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
