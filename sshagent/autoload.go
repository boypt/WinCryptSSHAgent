package sshagent

import (
	"bytes"
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/buptczq/WinCryptSSHAgent/internal/upstreamconfig"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Key auto-load / manual import shared helper.
//
// WCSA_KEYS: extra private-key file paths separated by os.PathListSeparator
// (';' on Windows, ':' elsewhere); entries containing spaces are fine, only
// the separator splits. WCSA_KEY_PASSPHRASE: passphrase tried first for every
// encrypted key; kept only in memory and never logged.
// importMu serializes startup auto-import vs tray manual import.
var importMu sync.Mutex
var sessionPassphrasesMu sync.Mutex

// ErrDecryptFailed marks a key that had a passphrase but still failed to
// decrypt. Callers use errors.Is to tell it apart from cancellations and
// read/parse errors.
var ErrDecryptFailed = errors.New("decrypt failed")

var sessionPassphrases []string // process-lifetime cache of successfully entered passphrases (memory only, never persisted or logged)

func ParseKeyFile(path string) (agent.AddedKey, error) {
	return parseKeyFile(path, SavedKeyGeneration())
}

func parseKeyFile(path string, generation uint64) (agent.AddedKey, error) {
	if err := validateSavedKeyGeneration(generation); err != nil {
		return agent.AddedKey{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return agent.AddedKey{}, err
	}
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if !errors.As(err, &missing) {
			return agent.AddedKey{}, err
		}
		base := filepath.Base(path)
		sessionPassphrasesMu.Lock()
		candidates := append([]string(nil), sessionPassphrases...)
		sessionPassphrasesMu.Unlock()
		if pp := os.Getenv("WCSA_KEY_PASSPHRASE"); pp != "" {
			candidates = append([]string{pp}, candidates...)
		}
		for _, pp := range candidates {
			if k, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(pp)); err == nil {
				return agent.AddedKey{PrivateKey: k, Comment: keyComment(path, raw, k)}, nil
			}
		}
		keyName := strings.TrimSuffix(base, filepath.Ext(base))
		if keyName == "" {
			keyName = base
		}
		promptMsg := fmt.Sprintf("Enter passphrase for %s:", keyName)
		switch pp, outcome := utils.RunAskPass(promptMsg); outcome {
		case utils.AskPassSucceeded:
			if k, err := ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(pp)); err == nil {
				cachePassphraseIfCurrent(generation, pp)
				return agent.AddedKey{PrivateKey: k, Comment: keyComment(path, raw, k)}, nil
			}
			// Wrong password: fall through to CredUI for another chance.
		case utils.AskPassCancelled:
			return agent.AddedKey{}, fmt.Errorf("askpass cancelled for <%s>", base)
		case utils.AskPassUnavailable:
			// Helper never ran; fall through to CredUI unchanged.
		}
		pp, ok := utils.PromptPassphrase("Import Key", promptMsg, keyName)
		if !ok {
			return agent.AddedKey{}, err
		}
		if k, perr := ssh.ParseRawPrivateKeyWithPassphrase(raw, []byte(pp)); perr == nil {
			cachePassphraseIfCurrent(generation, pp)
			return agent.AddedKey{PrivateKey: k, Comment: keyComment(path, raw, k)}, nil
		} else {
			return agent.AddedKey{}, fmt.Errorf("%w for <%s>: %v", ErrDecryptFailed, base, perr)
		}
	}
	return agent.AddedKey{PrivateKey: key, Comment: keyComment(path, raw, key)}, nil
}

// keyComment picks the display identity for an imported private key: the
// comment embedded in an unencrypted OpenSSH-formatted key, else the comment
// of a sibling <path>.pub whose public key matches this private key, else
// the file name. Traditional PEM/PKCS#8 keys carry no comment, and the
// embedded comment of an encrypted OpenSSH key is unreadable without
// reimplementing its decryption, so those fall through to .pub/filename.
// x/crypto/ssh discards the embedded comment when parsing, hence the
// minimal re-parse of the plaintext container here.
func keyComment(path string, raw []byte, priv interface{}) string {
	if c := openSSHEmbeddedComment(raw); c != "" {
		return c
	}
	if c := siblingPubComment(path, priv); c != "" {
		return c
	}
	return filepath.Base(path)
}

func openSSHEmbeddedComment(raw []byte) string {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return ""
	}
	const magic = "openssh-key-v1\x00"
	if len(block.Bytes) < len(magic) || string(block.Bytes[:len(magic)]) != magic {
		return ""
	}
	var w struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}
	if err := ssh.Unmarshal(block.Bytes[len(magic):], &w); err != nil || w.CipherName != "none" || w.NumKeys != 1 {
		return ""
	}
	var pk1 struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Rest    []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(w.PrivKeyBlock, &pk1); err != nil || pk1.Check1 != pk1.Check2 {
		return ""
	}
	var comment string
	switch pk1.Keytype {
	case ssh.KeyAlgoRSA:
		var k struct {
			N, E, D, Iqmp, P, Q *big.Int
			Comment             string
			Pad                 []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(pk1.Rest, &k); err == nil {
			comment = k.Comment
		}
	case ssh.KeyAlgoED25519:
		var k struct {
			Pub, Priv []byte
			Comment   string
			Pad       []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(pk1.Rest, &k); err == nil {
			comment = k.Comment
		}
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		var k struct {
			Curve   string
			Pub     []byte
			D       *big.Int
			Comment string
			Pad     []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(pk1.Rest, &k); err == nil {
			comment = k.Comment
		}
	}
	return strings.TrimSpace(comment)
}

func siblingPubComment(path string, priv interface{}) string {
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return ""
	}
	want, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(path + ".pub")
	if err != nil {
		return ""
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return ""
	}
	if cert, ok := pub.(*ssh.Certificate); ok {
		if cert.Key != nil && bytes.Equal(cert.Key.Marshal(), want.Marshal()) {
			if c := strings.TrimSpace(cert.KeyId); c != "" {
				return c
			}
		}
		return ""
	}
	if c := strings.TrimSpace(comment); c != "" && bytes.Equal(pub.Marshal(), want.Marshal()) {
		return c
	}
	return ""
}

// DefaultKeyFiles returns ~/.ssh/id_* (excluding *.pub, *.cert — the latter
// also covers *cert.pub — and sk handle files, served via the system agent
// upstream) plus WCSA_KEYS entries, de-duplicated.
func DefaultKeyFiles() []string {
	seen := make(map[string]bool)
	var files []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		files = append(files, p)
	}
	if home, err := os.UserHomeDir(); err == nil {
		matches, _ := filepath.Glob(filepath.Join(home, ".ssh", "id_*"))
		for _, m := range matches {
			base := filepath.Base(m)
			if strings.HasSuffix(base, ".pub") || strings.HasSuffix(base, ".cert") {
				continue
			}
			// sk handle files are served via the system OpenSSH agent
			// upstream, not the memory keyring; scanning them here would
			// only fail parsing and raise a skip notification.
			if upstreamconfig.IsSKHandleFileName(base) {
				continue
			}
			if st, err := os.Stat(m); err != nil || st.IsDir() {
				continue
			}
			add(m)
		}
	}
	for _, p := range strings.Split(os.Getenv("WCSA_KEYS"), string(os.PathListSeparator)) {
		if p = strings.TrimSpace(p); p != "" {
			add(p)
		}
	}
	return files
}

// AddKeyFile parses path with ParseKeyFile and adds it to ag, tagging Source.
// Decrypt failures show a warning dialog; other failures (cancelled, read or
// parse errors) are skipped with a toast, never blocking.
func AddKeyFile(ag agent.Agent, path, source string) error {
	return addKeyFileForGeneration(ag, path, source, SavedKeyGeneration())
}

func addKeyFileForGeneration(ag agent.Agent, path, source string, generation uint64) error {
	importMu.Lock()
	defer importMu.Unlock()
	key, err := parseKeyFile(path, generation)
	if err != nil {
		log.Printf("autoload: skip <%s> source=%s: %v", filepath.Base(path), source, err)
		if upstreamconfig.IsSKHandleFileName(filepath.Base(path)) {
			// sk handle files (e.g. remembered saved-path restores) are
			// served by the system agent upstream; skip silently.
			return err
		}
		if errors.Is(err, ErrDecryptFailed) {
			utils.MessageBoxForeground("Import Key", fmt.Sprintf("Could not unlock key:\n%v", err), utils.MB_ICONWARNING)
		} else {
			utils.Notify("Import Key", fmt.Sprintf("Skipped <%s>: %v", filepath.Base(path), err))
		}
		return err
	}
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	if generation != savedKeyGeneration {
		return fmt.Errorf("key import cancelled because saved keys were cleared")
	}
	err = addKeyWithSource(ag, key, source)
	if err != nil {
		log.Printf("autoload: add <%s> source=%s failed: %v", key.Comment, source, err)
		return err
	}
	log.Printf("autoload: added <%s> source=%s", key.Comment, source)
	return nil
}

func addKeyWithSource(ag agent.Agent, key agent.AddedKey, source string) error {
	if notifier, ok := ag.(SourceNotifier); ok {
		return notifier.AddWithSource(key, source)
	}
	return ag.Add(key)
}

// ImportKeyFile adds a manually selected key and remembers its path. Saving
// the reference first ensures a registry error never leaves a half-successful
// import in the running agent.
func ImportKeyFile(ag agent.Agent, path, source string, generation uint64) error {
	importMu.Lock()
	defer importMu.Unlock()

	key, err := parseKeyFile(path, generation)
	if err != nil {
		return err
	}
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	if generation != savedKeyGeneration {
		return fmt.Errorf("key import cancelled because saved keys were cleared")
	}
	added, err := PersistKeyFile(path)
	if err != nil {
		return fmt.Errorf("save selected key path: %w", err)
	}
	if err := addKeyWithSource(ag, key, source); err != nil {
		if added {
			absolutePath, _ := filepath.Abs(path)
			if cleanupErr := removeSavedSource(savedKeyFilesValue, filepath.Clean(absolutePath)); cleanupErr != nil {
				log.Printf("key import: rollback saved path <%s> failed: %v", filepath.Base(path), cleanupErr)
			}
		}
		return err
	}
	log.Printf("key import: added <%s> source=%s", key.Comment, source)
	return nil
}

// AutoLoadKeys imports DefaultKeyFiles into keyring once at startup.
// Encrypted keys fall back to an interactive passphrase prompt; cancelled
// keys are skipped with a toast, decrypt failures show a warning dialog,
// and neither blocks other files.
func AutoLoadKeys(keyring *KeyRingAgent) {
	AutoLoadKeysForGeneration(keyring, SavedKeyGeneration())
}

// AutoLoadKeysForGeneration restores manually selected file paths, then scans
// the normal default sources. A generation prevents an in-flight load from
// undoing a later clear action.
func AutoLoadKeysForGeneration(keyring *KeyRingAgent, generation uint64) {
	files := make(map[string]string)
	savedPaths := readSavedSources(savedKeyFilesValue)
	savedSet := make(map[string]struct{}, len(savedPaths))
	for _, path := range savedPaths {
		key := strings.ToLower(filepath.Clean(path))
		files[key] = path
		savedSet[key] = struct{}{}
	}
	for _, path := range DefaultKeyFiles() {
		key := strings.ToLower(filepath.Clean(path))
		if _, exists := files[key]; !exists {
			files[key] = path
		}
	}
	log.Printf("autoload: start, %d file(s)", len(files))
	for _, path := range sortedSavedAndDefaultPaths(files) {
		source := "AutoLoad"
		if _, saved := savedSet[strings.ToLower(filepath.Clean(path))]; saved {
			source = "Saved Import"
		}
		if err := addKeyFileForGeneration(keyring, path, source, generation); err != nil &&
			savedKeyGenerationChanged(generation) {
			break
		}
	}
	// WCSA_KEYS / WCSA_KEY_PASSPHRASE / WCSA_ASKPASS are honored only during
	// startup auto-load. Clear them afterwards so they never linger in the
	// process environment (which child processes inherit) and so manual tray
	// imports always use the built-in dialog. Only the names are logged,
	// never any values.
	for _, name := range []string{"WCSA_KEYS", "WCSA_KEY_PASSPHRASE", "WCSA_ASKPASS"} {
		if err := os.Unsetenv(name); err != nil {
			log.Printf("autoload: unset %s failed: %v", name, err)
		} else {
			log.Printf("autoload: cleared %s", name)
		}
	}
	log.Printf("autoload: done")
}

func sortedSavedAndDefaultPaths(paths map[string]string) []string {
	result := make([]string, 0, len(paths))
	for _, path := range paths {
		result = append(result, path)
	}
	sort.Strings(result)
	return result
}

func cachePassphraseIfCurrent(generation uint64, passphrase string) {
	savedKeyOperationMu.Lock()
	defer savedKeyOperationMu.Unlock()
	if generation != savedKeyGeneration {
		return
	}
	sessionPassphrasesMu.Lock()
	sessionPassphrases = append(sessionPassphrases, passphrase)
	sessionPassphrasesMu.Unlock()
}

func clearSessionPassphrases() {
	sessionPassphrasesMu.Lock()
	sessionPassphrases = nil
	sessionPassphrasesMu.Unlock()
}
