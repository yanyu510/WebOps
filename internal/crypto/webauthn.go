package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
)

const (
	COSEAlgES256        = -7   // ECDSA w/ SHA-256 (P-256)
	COSEAlgRS256        = -257 // RSASSA-PKCS1-v1_5 w/ SHA-256
	COSEAlgEdDSA        = -8   // Ed25519
	maxClientDataBytes  = 16384
	maxAuthDataBytes    = 16384
	maxAttestationBytes = 65536
)

// WebAuthnClientData represents the parsed clientDataJSON payload.
type WebAuthnClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// ParsedAttestation holds verified registration data extracted from a WebAuthn create response.
type ParsedAttestation struct {
	CredentialID   string // base64url (no padding)
	PublicKeyDER   string // standard base64 of PKIX DER
	Alg            int
	AAGUID         string
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
}

// ParsedAssertion holds verified authenticatorData fields from a WebAuthn get response.
type ParsedAssertion struct {
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
}

// ResolveWebAuthnRP derives the WebAuthn RP ID and expected Origin from the HTTP request.
// Per WebAuthn spec, raw IP addresses cannot be used as RP IDs; localhost and domain names are valid.
func ResolveWebAuthnRP(originHeader, hostHeader, scheme, configuredRPID string) (rpID, expectedOrigin string, err error) {
	origin := strings.TrimSpace(originHeader)
	if origin != "" {
		u, parseErr := url.Parse(origin)
		if parseErr != nil || u.Scheme == "" || u.Host == "" {
			return "", "", fmt.Errorf("invalid Origin header")
		}
		expectedOrigin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		hostname := strings.ToLower(u.Hostname())
		rpID = strings.ToLower(strings.TrimSpace(configuredRPID))
		if rpID == "" {
			rpID = hostname
		} else if hostname != rpID && !strings.HasSuffix(hostname, "."+rpID) {
			return "", "", fmt.Errorf("origin host %q does not match configured RP ID %q", hostname, rpID)
		}
	} else {
		h := strings.TrimSpace(hostHeader)
		if h == "" {
			return "", "", fmt.Errorf("missing request host")
		}
		hostname := h
		if hostOnly, _, splitErr := net.SplitHostPort(h); splitErr == nil {
			hostname = hostOnly
		}
		hostname = strings.ToLower(strings.Trim(hostname, "[]"))
		if scheme == "" {
			scheme = "https"
		}
		expectedOrigin = strings.ToLower(scheme) + "://" + strings.ToLower(h)
		rpID = strings.ToLower(strings.TrimSpace(configuredRPID))
		if rpID == "" {
			rpID = hostname
		}
	}

	if rpID == "" || net.ParseIP(rpID) != nil {
		return "", "", fmt.Errorf("passkey requires localhost or a domain name (raw IP address %q is not supported by WebAuthn)", rpID)
	}
	return rpID, expectedOrigin, nil
}

// DecodeBase64URL decodes a base64url string (with or without padding).
func DecodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

// EncodeBase64URL encodes bytes as unpadded base64url.
func EncodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func validateClientData(clientDataRaw []byte, expectedType, expectedChallenge, expectedOrigin string) error {
	var cd WebAuthnClientData
	if err := json.Unmarshal(clientDataRaw, &cd); err != nil {
		return fmt.Errorf("invalid clientDataJSON: %w", err)
	}
	if cd.Type != expectedType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}
	gotChallenge := strings.TrimRight(strings.TrimSpace(cd.Challenge), "=")
	wantChallenge := strings.TrimRight(strings.TrimSpace(expectedChallenge), "=")
	if len(gotChallenge) == 0 || subtle.ConstantTimeCompare([]byte(gotChallenge), []byte(wantChallenge)) != 1 {
		return fmt.Errorf("challenge mismatch")
	}
	if !strings.EqualFold(strings.TrimRight(cd.Origin, "/"), strings.TrimRight(expectedOrigin, "/")) {
		return fmt.Errorf("origin mismatch: got %q, want %q", cd.Origin, expectedOrigin)
	}
	return nil
}

// VerifyWebAuthnRegistration verifies a navigator.credentials.create response and extracts
// the credential ID, PKIX DER public key, COSE algorithm, AAGUID, and initial signCount.
func VerifyWebAuthnRegistration(clientDataB64, attestationB64, expectedChallenge, expectedRPID, expectedOrigin string) (*ParsedAttestation, error) {
	clientDataRaw, err := DecodeBase64URL(clientDataB64)
	if err != nil || len(clientDataRaw) > maxClientDataBytes {
		return nil, fmt.Errorf("decode clientDataJSON: invalid or oversized")
	}
	if err := validateClientData(clientDataRaw, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}

	attRaw, err := DecodeBase64URL(attestationB64)
	if err != nil || len(attRaw) > maxAttestationBytes {
		return nil, fmt.Errorf("decode attestationObject: invalid or oversized")
	}
	decoded, _, err := decodeCBOR(attRaw)
	if err != nil {
		return nil, fmt.Errorf("decode attestation CBOR: %w", err)
	}
	attMap, ok := decoded.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("attestationObject is not a CBOR map")
	}
	authData, ok := attMap["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return nil, fmt.Errorf("invalid authData in attestationObject")
	}

	// Verify rpIdHash (bytes 0..32)
	wantRPIDHash := sha256.Sum256([]byte(strings.ToLower(expectedRPID)))
	if subtle.ConstantTimeCompare(authData[:32], wantRPIDHash[:]) != 1 {
		return nil, fmt.Errorf("rpIdHash mismatch")
	}

	flags := authData[32]
	const (
		flagUP = 0x01 // User Present
		flagBE = 0x08 // Backup Eligible
		flagBS = 0x10 // Backup State
		flagAT = 0x40 // Attested Credential Data included
	)
	if (flags & flagUP) == 0 {
		return nil, fmt.Errorf("user presence flag not set")
	}
	if (flags & flagAT) == 0 {
		return nil, fmt.Errorf("attested credential data flag not set")
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	aaguid := formatAAGUID(authData[37:53])
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || credIDLen > 1024 || 55+credIDLen >= len(authData) {
		return nil, fmt.Errorf("invalid credential ID length %d", credIDLen)
	}
	credIDBytes := authData[55 : 55+credIDLen]
	coseKeyBytes := authData[55+credIDLen:]

	pubKey, alg, err := parseCOSEPublicKey(coseKeyBytes)
	if err != nil {
		return nil, err
	}
	derBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}

	return &ParsedAttestation{
		CredentialID:   EncodeBase64URL(credIDBytes),
		PublicKeyDER:   base64.StdEncoding.EncodeToString(derBytes),
		Alg:            alg,
		AAGUID:         aaguid,
		SignCount:      signCount,
		BackupEligible: (flags & flagBE) != 0,
		BackupState:    (flags & flagBS) != 0,
	}, nil
}

// VerifyWebAuthnAssertion verifies a navigator.credentials.get response against a stored credential's
// PKIX public key, algorithm, expected challenge, RP ID, origin, and anti-cloning signCount.
func VerifyWebAuthnAssertion(
	clientDataB64, authDataB64, signatureB64 string,
	storedPubKeyDER string, storedAlg int, storedSignCount uint32,
	expectedChallenge, expectedRPID, expectedOrigin string,
) (*ParsedAssertion, error) {
	clientDataRaw, err := DecodeBase64URL(clientDataB64)
	if err != nil || len(clientDataRaw) > maxClientDataBytes {
		return nil, fmt.Errorf("decode clientDataJSON: invalid or oversized")
	}
	if err := validateClientData(clientDataRaw, "webauthn.get", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}

	authData, err := DecodeBase64URL(authDataB64)
	if err != nil || len(authData) < 37 || len(authData) > maxAuthDataBytes {
		return nil, fmt.Errorf("invalid authenticatorData")
	}

	wantRPIDHash := sha256.Sum256([]byte(strings.ToLower(expectedRPID)))
	if subtle.ConstantTimeCompare(authData[:32], wantRPIDHash[:]) != 1 {
		return nil, fmt.Errorf("rpIdHash mismatch")
	}

	flags := authData[32]
	if (flags & 0x01) == 0 {
		return nil, fmt.Errorf("user presence flag not set")
	}
	newSignCount := binary.BigEndian.Uint32(authData[33:37])
	// WebAuthn §7.2 step 21: if either counter is non-zero, newSignCount must strictly increase
	if (storedSignCount > 0 || newSignCount > 0) && newSignCount <= storedSignCount {
		return nil, fmt.Errorf("authenticator signCount did not increase (possible cloned key)")
	}

	sigBytes, err := DecodeBase64URL(signatureB64)
	if err != nil || len(sigBytes) == 0 {
		return nil, fmt.Errorf("invalid signature encoding")
	}
	derBytes, err := base64.StdEncoding.DecodeString(storedPubKeyDER)
	if err != nil {
		return nil, fmt.Errorf("invalid stored public key")
	}
	pubAny, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, fmt.Errorf("parse stored public key: %w", err)
	}

	clientDataHash := sha256.Sum256(clientDataRaw)
	signedPayload := make([]byte, 0, len(authData)+len(clientDataHash))
	signedPayload = append(signedPayload, authData...)
	signedPayload = append(signedPayload, clientDataHash[:]...)

	switch storedAlg {
	case COSEAlgES256:
		ecPub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("stored key type mismatch for ES256")
		}
		digest := sha256.Sum256(signedPayload)
		if !ecdsa.VerifyASN1(ecPub, digest[:], sigBytes) {
			return nil, fmt.Errorf("ES256 signature verification failed")
		}
	case COSEAlgRS256:
		rsaPub, ok := pubAny.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("stored key type mismatch for RS256")
		}
		digest := sha256.Sum256(signedPayload)
		if err := rsa.VerifyPKCS1v15(rsaPub, stdcrypto.SHA256, digest[:], sigBytes); err != nil {
			return nil, fmt.Errorf("RS256 signature verification failed")
		}
	case COSEAlgEdDSA:
		edPub, ok := pubAny.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("stored key type mismatch for EdDSA")
		}
		if !ed25519.Verify(edPub, signedPayload, sigBytes) {
			return nil, fmt.Errorf("EdDSA signature verification failed")
		}
	default:
		return nil, fmt.Errorf("unsupported COSE algorithm %d", storedAlg)
	}

	return &ParsedAssertion{
		SignCount:      newSignCount,
		BackupEligible: (flags & 0x08) != 0,
		BackupState:    (flags & 0x10) != 0,
	}, nil
}

func parseCOSEPublicKey(coseBytes []byte) (any, int, error) {
	val, _, err := decodeCBOR(coseBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("decode COSE key: %w", err)
	}
	m, ok := val.(map[any]any)
	if !ok {
		return nil, 0, fmt.Errorf("COSE key is not a map")
	}
	kty, ok1 := asInt64(m[int64(1)])
	alg, ok2 := asInt64(m[int64(3)])
	if !ok1 || !ok2 {
		return nil, 0, fmt.Errorf("COSE key missing kty or alg")
	}

	switch alg {
	case COSEAlgES256:
		if kty != 2 {
			return nil, 0, fmt.Errorf("ES256 requires EC2 kty=2")
		}
		crv, ok := asInt64(m[int64(-1)])
		if !ok || crv != 1 {
			return nil, 0, fmt.Errorf("ES256 requires P-256 curve (crv=1)")
		}
		xb, okX := m[int64(-2)].([]byte)
		yb, okY := m[int64(-3)].([]byte)
		if !okX || !okY || len(xb) != 32 || len(yb) != 32 {
			return nil, 0, fmt.Errorf("invalid P-256 coordinates")
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		curve := elliptic.P256()
		if !curve.IsOnCurve(x, y) {
			return nil, 0, fmt.Errorf("EC2 public key point is not on P-256 curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, COSEAlgES256, nil

	case COSEAlgRS256:
		if kty != 3 {
			return nil, 0, fmt.Errorf("RS256 requires RSA kty=3")
		}
		nb, okN := m[int64(-1)].([]byte)
		eb, okE := m[int64(-2)].([]byte)
		if !okN || !okE || len(nb) < 256 || len(nb) > 1024 || len(eb) == 0 || len(eb) > 8 {
			return nil, 0, fmt.Errorf("invalid RSA public key parameters")
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e < 3 || e%2 == 0 {
			return nil, 0, fmt.Errorf("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, COSEAlgRS256, nil

	case COSEAlgEdDSA:
		if kty != 1 {
			return nil, 0, fmt.Errorf("EdDSA requires OKP kty=1")
		}
		crv, ok := asInt64(m[int64(-1)])
		if !ok || crv != 6 {
			return nil, 0, fmt.Errorf("EdDSA requires Ed25519 curve (crv=6)")
		}
		xb, okX := m[int64(-2)].([]byte)
		if !okX || len(xb) != ed25519.PublicKeySize {
			return nil, 0, fmt.Errorf("invalid Ed25519 public key length")
		}
		return ed25519.PublicKey(xb), COSEAlgEdDSA, nil

	default:
		return nil, 0, fmt.Errorf("unsupported COSE algorithm %d", alg)
	}
}

func asInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case uint64:
		return int64(t), true
	default:
		return 0, false
	}
}

func formatAAGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
