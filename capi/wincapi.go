package capi

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"github.com/fullsailor/pkcs7"
	"syscall"
	"unsafe"
)

const (
	ALG_RSA_SHA1RSA     = "1.2.840.113549.1.1.5"
	ALG_RSA_SHA256RSA   = "1.2.840.113549.1.1.11"
	ALG_RSA_SHA384RSA   = "1.2.840.113549.1.1.12"
	ALG_RSA_SHA512RSA   = "1.2.840.113549.1.1.13"
	ALG_ECDSA_SHA1      = "1.2.840.10045.4.1"
	ALG_ECDSA_SPECIFIED = "1.2.840.10045.4.3"
	ALG_ECDSA_SHA256    = "1.2.840.10045.4.3.2"
	ALG_ECDSA_SHA384    = "1.2.840.10045.4.3.3"
	ALG_ECDSA_SHA512    = "1.2.840.10045.4.3.4"

	NCRYPT_PIN_PROPERTY = "SmartCardPin"
)

const (
	AT_KEYEXCHANGE       = uint32(1)
	AT_SIGNATURE         = uint32(2)
	CERT_NCRYPT_KEY_SPEC = uint32(0xFFFFFFFF)

	X509_ASN_ENCODING                  = 0x1
	PKCS_7_ASN_ENCODING                = 0x10000
	CRYPT_ACQUIRE_CACHE_FLAG           = uint32(0x00000001)
	CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG = uint32(0x00040000)
)

var (
	modcrypt32                            = syscall.NewLazyDLL("crypt32.dll")
	modncrypt                             = syscall.NewLazyDLL("ncrypt.dll")
	procCryptSignMessage                  = modcrypt32.NewProc("CryptSignMessage")
	procCertDuplicateCertificateContext   = modcrypt32.NewProc("CertDuplicateCertificateContext")
	procCertFreeCertificateContext        = modcrypt32.NewProc("CertFreeCertificateContext")
	procCertGetCertificateContextProperty = modcrypt32.NewProc("CertGetCertificateContextProperty")
	procCryptAcquireCertificatePrivateKey = modcrypt32.NewProc("CryptAcquireCertificatePrivateKey")
	procNCryptSetProperty                 = modncrypt.NewProc("NCryptSetProperty")
	procCryptUIDlgSelectCertificate       = syscall.NewLazyDLL("cryptui.dll").NewProc("CryptUIDlgSelectCertificateFromStore")
)

var disablePINCache = true

type cryptoapiBlob struct {
	DataSize uint32
	Data     uintptr
}

type cryptAlgorithmIdentifier struct {
	ObjId      uintptr
	Parameters cryptoapiBlob
}

type cryptSignMessagePara struct {
	CbSize                  uint32
	MsgEncodingType         uint32
	SigningCert             uintptr
	HashAlgorithm           cryptAlgorithmIdentifier
	HashAuxInfo             uintptr
	MsgCertSize             uint32
	MsgCert                 uintptr
	MsgCrlSize              uint32
	MsgCrl                  uintptr
	AuthAttrSize            uint32
	AuthAttr                uintptr
	UnauthAttrSize          uint32
	UnauthAttr              uintptr
	Flags                   uint32
	InnerContentType        uint32
	HashEncryptionAlgorithm cryptAlgorithmIdentifier
	HashEncryptionAuxInfo   uintptr
}

func cryptSignMessage(para *cryptSignMessagePara, data []byte) (sign []byte, err error) {
	dataPtr := uintptr(unsafe.Pointer(&data[0]))
	dataSize := uint32(len(data))
	dataSizePtr := uintptr(unsafe.Pointer(&dataSize))
	result := make([]byte, 0x2000)
	size := uint32(0x2000)
	sizePtr := uintptr(unsafe.Pointer(&size))
	resultPtr := uintptr(unsafe.Pointer(&result[0]))
	r0, _, e1 := syscall.Syscall9(
		procCryptSignMessage.Addr(),
		7,
		uintptr(unsafe.Pointer(para)),
		1,
		1,
		uintptr(unsafe.Pointer(&dataPtr)),
		dataSizePtr,
		resultPtr,
		sizePtr,
		0,
		0,
	)
	if e1 != syscall.Errno(0) {
		return nil, e1
	}
	if r0 == 0 {
		return nil, fmt.Errorf("failed to sign")
	}
	return result[:size], nil
}

func certDuplicateCertificateContext(context uintptr) (uintptr, error) {
	r0, _, e1 := syscall.Syscall(procCertDuplicateCertificateContext.Addr(), 1, context, 0, 0)
	if e1 != syscall.Errno(0) {
		return 0, e1
	}
	return r0, nil
}

func certGetCertificateContextProperty(context uintptr, dwPropId uint32) int {
	pvData := uint32(0)
	pvDataPtr := uintptr(unsafe.Pointer(&pvData))
	pcbData := uint32(4)
	pcbDataPtr := uintptr(unsafe.Pointer(&pcbData))
	r0, _, _ := syscall.Syscall6(procCertGetCertificateContextProperty.Addr(), 4, context, uintptr(dwPropId), pvDataPtr, pcbDataPtr, 0, 0)
	return int(r0)
}

// nCryptSetPropertyString sets a string value for a named property for a CNG key storage object.
func nCryptSetPropertyString(hObject uintptr, pszProperty string, pbInput string, dwFlags uint32) (err error) {

	pszPropertyPtr, _ := syscall.UTF16PtrFromString(pszProperty)

	dataPtr := uintptr(0)
	dataSize := uint32(0)
	if pbInput != "" {
		stringPtr, _ := syscall.UTF16PtrFromString(pbInput)
		dataPtr = uintptr(unsafe.Pointer(stringPtr))
		dataSize = uint32(len(pbInput))
	}
	dataSizePtr := uintptr(unsafe.Pointer(&dataSize))

	r0, _, e1 := syscall.Syscall6(procNCryptSetProperty.Addr(), 5,
		hObject,
		uintptr(unsafe.Pointer(pszPropertyPtr)),
		dataPtr,
		dataSizePtr,
		uintptr(dwFlags),
		0,
	)

	if r0 != 0 {
		return e1
	}

	if e1 != syscall.Errno(0) {
		return e1
	}
	return nil
}

// cryptAcquireCertificatePrivateKey obtains the private key for a certificateContext, returning a CNG NCRYPT_KEY_HANDLE
// or a HCRYPTPROV depending on the flags given.
func cryptAcquireCertificatePrivateKey(certContext uintptr, flags uint32) (provContext uintptr, err error) {
	pvParameters := uint32(0)
	phCryptProvOrNCryptKey := uintptr(0)
	pdwKeySpec := 0 // Can be 0, AT_KEYEXCHANGE, AT_SIGNATURE, or CERT_NCRYPT_KEY_SPEC
	pfCallerFreeProvOrNCryptKey := false

	r0, _, e1 := syscall.Syscall6(procCryptAcquireCertificatePrivateKey.Addr(), 6,
		certContext,
		uintptr(flags),
		uintptr(unsafe.Pointer(&pvParameters)),
		uintptr(unsafe.Pointer(&phCryptProvOrNCryptKey)),
		uintptr(unsafe.Pointer(&pdwKeySpec)),
		uintptr(unsafe.Pointer(&pfCallerFreeProvOrNCryptKey)),
	)

	if r0 == 0 {
		return 0, fmt.Errorf("r0 was 0")
	}

	if e1 != syscall.Errno(0) {
		return 0, e1
	}

	return phCryptProvOrNCryptKey, nil
}

type Certificate struct {
	certContext uintptr
	*x509.Certificate
}

func (s *Certificate) Free() error {
	result, _, callErr := procCertFreeCertificateContext.Call(s.certContext)
	if result == 0 {
		if callErr != syscall.Errno(0) {
			return callErr
		}
		return fmt.Errorf("CertFreeCertificateContext failed")
	}
	return nil
}

func (s *Certificate) Copy() (*Certificate, error) {
	certContext, err := certDuplicateCertificateContext(s.certContext)
	if err != nil {
		return nil, err
	}
	return &Certificate{
		certContext: certContext,
		Certificate: s.Certificate,
	}, nil
}

func certificateFromContext(context *syscall.CertContext) (*Certificate, error) {
	if context == nil || context.EncodedCert == nil || context.Length == 0 {
		return nil, fmt.Errorf("certificate context has no encoded certificate")
	}
	encoded := append([]byte(nil), unsafe.Slice(context.EncodedCert, int(context.Length))...)
	parsed, err := x509.ParseCertificate(encoded)
	if err != nil {
		return nil, err
	}
	duplicate, err := certDuplicateCertificateContext(uintptr(unsafe.Pointer(context)))
	if err != nil {
		return nil, err
	}
	return &Certificate{
		certContext: duplicate,
		Certificate: parsed,
	}, nil
}

// SelectUserCertificate opens the current user's Personal certificate picker.
// The returned certificate context is owned by the caller and has a private key.
func SelectUserCertificate() (*Certificate, error) {
	const (
		certStoreProvSystemA       = 9
		certSystemStoreCurrentUser = 0x00010000
		certStoreReadonlyFlag      = 0x00008000
	)
	storeName, err := syscall.BytePtrFromString("My")
	if err != nil {
		return nil, err
	}
	store, err := syscall.CertOpenStore(
		certStoreProvSystemA,
		0,
		0,
		certSystemStoreCurrentUser|certStoreReadonlyFlag,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil {
		return nil, err
	}
	defer syscall.CertCloseStore(store, 0)

	title, err := syscall.UTF16PtrFromString("Add Windows Certificate Key")
	if err != nil {
		return nil, err
	}
	description, err := syscall.UTF16PtrFromString(
		"Select a certificate with a private key from Current User\\Personal.",
	)
	if err != nil {
		return nil, err
	}
	selected, _, callErr := procCryptUIDlgSelectCertificate.Call(
		uintptr(store),
		0,
		uintptr(unsafe.Pointer(title)),
		uintptr(unsafe.Pointer(description)),
		0,
		0,
		0,
	)
	if selected == 0 {
		if callErr != syscall.Errno(0) {
			return nil, callErr
		}
		return nil, nil
	}
	defer procCertFreeCertificateContext.Call(selected)

	const certSHA256HashPropID = 107
	var hashSize uint32
	result, _, hashErr := procCertGetCertificateContextProperty.Call(
		selected,
		certSHA256HashPropID,
		0,
		uintptr(unsafe.Pointer(&hashSize)),
	)
	if result == 0 {
		if hashErr != syscall.Errno(0) {
			return nil, hashErr
		}
		return nil, fmt.Errorf("could not read selected certificate fingerprint")
	}
	if hashSize != sha256.Size {
		return nil, fmt.Errorf("unexpected selected certificate fingerprint length: %d", hashSize)
	}
	hash := make([]byte, hashSize)
	result, _, hashErr = procCertGetCertificateContextProperty.Call(
		selected,
		certSHA256HashPropID,
		uintptr(unsafe.Pointer(&hash[0])),
		uintptr(unsafe.Pointer(&hashSize)),
	)
	if result == 0 {
		if hashErr != syscall.Errno(0) {
			return nil, hashErr
		}
		return nil, fmt.Errorf("could not read selected certificate fingerprint")
	}
	var fingerprint [sha256.Size]byte
	copy(fingerprint[:], hash)
	certs, err := LoadUserCertsBySHA256([][sha256.Size]byte{fingerprint})
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("selected certificate has no associated private key")
	}
	for _, duplicate := range certs[1:] {
		_ = duplicate.Free()
	}
	return certs[0], nil
}

func LoadUserCerts() ([]*Certificate, error) {
	const (
		CERT_STORE_PROV_SYSTEM_A       = 9
		CERT_SYSTEM_STORE_CURRENT_USER = 0x00010000
		CERT_STORE_READONLY_FLAG       = 0x00008000
		CRYPT_E_NOT_FOUND              = 0x80092004
		CERT_KEY_SPEC_PROP_ID          = 6
	)
	ptr, _ := syscall.BytePtrFromString("My")
	store, err := syscall.CertOpenStore(
		CERT_STORE_PROV_SYSTEM_A,
		0,
		0,
		CERT_SYSTEM_STORE_CURRENT_USER|CERT_STORE_READONLY_FLAG,
		uintptr(unsafe.Pointer(ptr)),
	)
	if err != nil {
		return nil, err
	}
	defer syscall.CertCloseStore(store, 0)

	certs := make([]*Certificate, 0)
	var cert *syscall.CertContext
	for {
		cert, err = syscall.CertEnumCertificatesInStore(store, cert)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok {
				if errno == CRYPT_E_NOT_FOUND {
					break
				}
			}
			return nil, err
		}
		if cert == nil {
			break
		}
		// Check private key
		propID := certGetCertificateContextProperty(uintptr(unsafe.Pointer(cert)), CERT_KEY_SPEC_PROP_ID)
		if propID == 0 {
			continue
		}
		// Copy the buf, since ParseCertificate does not create its own copy.
		buf := (*[1 << 20]byte)(unsafe.Pointer(cert.EncodedCert))[:]
		buf2 := make([]byte, cert.Length)
		copy(buf2, buf)
		if c, err := x509.ParseCertificate(buf2); err == nil {
			cc, err := certDuplicateCertificateContext(uintptr(unsafe.Pointer(cert)))
			if err != nil {
				continue
			}
			certs = append(certs, &Certificate{
				cc,
				c,
			})
		}
	}
	return certs, nil
}

// LoadUserCertsBySHA256 returns only certificates matching one of the supplied
// fingerprints. It enumerates the store once but parses and duplicates only
// matching certificates, avoiding the full private-key scan in LoadUserCerts.
func LoadUserCertsBySHA256(fingerprints [][sha256.Size]byte) ([]*Certificate, error) {
	if len(fingerprints) == 0 {
		return nil, nil
	}
	wanted := make(map[[sha256.Size]byte]struct{}, len(fingerprints))
	for _, fingerprint := range fingerprints {
		wanted[fingerprint] = struct{}{}
	}
	const (
		certStoreProvSystemA       = 9
		certSystemStoreCurrentUser = 0x00010000
		certStoreReadonlyFlag      = 0x00008000
		cryptENotFound             = 0x80092004
		certKeySpecPropID          = 6
	)
	storeName, err := syscall.BytePtrFromString("My")
	if err != nil {
		return nil, err
	}
	store, err := syscall.CertOpenStore(
		certStoreProvSystemA,
		0,
		0,
		certSystemStoreCurrentUser|certStoreReadonlyFlag,
		uintptr(unsafe.Pointer(storeName)),
	)
	if err != nil {
		return nil, err
	}
	defer syscall.CertCloseStore(store, 0)

	var matches []*Certificate
	var context *syscall.CertContext
	for {
		context, err = syscall.CertEnumCertificatesInStore(store, context)
		if err != nil {
			if errno, ok := err.(syscall.Errno); ok && errno == cryptENotFound {
				break
			}
			for _, cert := range matches {
				_ = cert.Free()
			}
			return nil, err
		}
		if context == nil {
			break
		}
		encoded := unsafe.Slice(context.EncodedCert, int(context.Length))
		fingerprint := sha256.Sum256(encoded)
		if _, ok := wanted[fingerprint]; !ok {
			continue
		}
		if certGetCertificateContextProperty(uintptr(unsafe.Pointer(context)), certKeySpecPropID) == 0 {
			continue
		}
		cert, err := certificateFromContext(context)
		if err != nil {
			for _, match := range matches {
				_ = match.Free()
			}
			return nil, err
		}
		matches = append(matches, cert)
		delete(wanted, fingerprint)
		if len(wanted) == 0 {
			_ = syscall.CertFreeCertificateContext(context)
			break
		}
	}
	return matches, nil
}

func Sign(alg string, cert *Certificate, data []byte) (*pkcs7.PKCS7, error) {
	var nCryptHandle uintptr

	if disablePINCache {
		var err error
		// Acquire a handle for the private key attached to this certificate
		acquireFlags := uint32(CRYPT_ACQUIRE_CACHE_FLAG | CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG)
		nCryptHandle, err = cryptAcquireCertificatePrivateKey(cert.certContext, acquireFlags)
		if err != nil {
			return nil, err
		}
	}

	algptr, err := syscall.BytePtrFromString(alg)
	if err != nil {
		return nil, err
	}
	sign, err := cryptSignMessage(&cryptSignMessagePara{
		CbSize:                  uint32(unsafe.Sizeof(cryptSignMessagePara{})),
		MsgEncodingType:         X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		SigningCert:             cert.certContext,
		HashAlgorithm:           cryptAlgorithmIdentifier{ObjId: uintptr(unsafe.Pointer(algptr))},
		HashEncryptionAlgorithm: cryptAlgorithmIdentifier{ObjId: uintptr(unsafe.Pointer(algptr))},
	}, data)
	if err != nil {
		return nil, err
	}

	if disablePINCache && nCryptHandle != 0 {
		// Set the PIN to NULL so we are prompted again
		err = nCryptSetPropertyString(nCryptHandle, NCRYPT_PIN_PROPERTY, "", 0)
		if err != nil {
			return nil, fmt.Errorf("Could not set NCRYPT_PIN_PROPERTY: %v\n", err)
		}
	}

	return pkcs7.Parse(sign)
}

func SetDisablePINCache(b bool) {
	disablePINCache = b
}
