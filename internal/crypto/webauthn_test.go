package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// Minimal test CBOR encoder helpers to construct authentic WebAuthn attestationObjects
func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	case n <= 0xffff:
		var b [3]byte
		b[0] = m | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	default:
		var b [5]byte
		b[0] = m | 26
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b[:]
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte {
	out := cborHead(2, uint64(len(b)))
	return append(out, b...)
}

func cborText(s string) []byte {
	out := cborHead(3, uint64(len(s)))
	return append(out, []byte(s)...)
}

func buildTestAttestationObject(rpID string, flags byte, signCount uint32, credID, coseKey []byte) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)
	// 16-byte AAGUID
	authData = append(authData, make([]byte, 16)...)
	var cidLen [2]byte
	binary.BigEndian.PutUint16(cidLen[:], uint16(len(credID)))
	authData = append(authData, cidLen[:]...)
	authData = append(authData, credID...)
	authData = append(authData, coseKey...)

	// CBOR map {"fmt": "none", "attStmt": {}, "authData": authData}
	var att []byte
	att = append(att, cborHead(5, 3)...)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(authData)...)
	return att
}

func buildTestAuthData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData = append(authData, sc[:]...)
	return authData
}

func TestResolveWebAuthnRP(t *testing.T) {
	rpID, origin, err := ResolveWebAuthnRP("https://localhost:8080", "localhost:8080", "https", "")
	if err != nil || rpID != "localhost" || origin != "https://localhost:8080" {
		t.Fatalf("unexpected localhost RP: rpID=%q origin=%q err=%v", rpID, origin, err)
	}
	rpID, origin, err = ResolveWebAuthnRP("https://ops.internal.lan:8443", "ops.internal.lan:8443", "https", "")
	if err != nil || rpID != "ops.internal.lan" || origin != "https://ops.internal.lan:8443" {
		t.Fatalf("unexpected domain RP: rpID=%q origin=%q err=%v", rpID, origin, err)
	}
	if _, _, err := ResolveWebAuthnRP("https://192.168.1.10:8080", "192.168.1.10:8080", "https", ""); err == nil {
		t.Fatal("expected raw IP address to be rejected as WebAuthn RP ID")
	}
}

func TestWebAuthnES256RS256AndEdDSARoundTrip(t *testing.T) {
	const (
		rpID      = "webops.local"
		origin    = "https://webops.local:8080"
		challenge = "dGVzdC1jaGFsbGVuZ2UtMTIzNDU2Nzg5MA"
	)

	// ---- 1. ES256 (P-256) ----
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa gen: %v", err)
	}
	xb := ecPriv.PublicKey.X.FillBytes(make([]byte, 32))
	yb := ecPriv.PublicKey.Y.FillBytes(make([]byte, 32))
	var coseEC []byte
	coseEC = append(coseEC, cborHead(5, 5)...)
	coseEC = append(coseEC, cborInt(1)...)
	coseEC = append(coseEC, cborInt(2)...)            // kty: EC2
	coseEC = append(coseEC, cborInt(3)...)
	coseEC = append(coseEC, cborInt(COSEAlgES256)...) // alg: ES256
	coseEC = append(coseEC, cborInt(-1)...)
	coseEC = append(coseEC, cborInt(1)...)            // crv: P-256
	coseEC = append(coseEC, cborInt(-2)...)
	coseEC = append(coseEC, cborBytes(xb)...)
	coseEC = append(coseEC, cborInt(-3)...)
	coseEC = append(coseEC, cborBytes(yb)...)

	credID := []byte("cred-es256-0001")
	attObj := buildTestAttestationObject(rpID, 0x41|0x18, 0, credID, coseEC)
	regClientJSON, _ := json.Marshal(WebAuthnClientData{
		Type:      "webauthn.create",
		Challenge: challenge,
		Origin:    origin,
	})
	parsed, err := VerifyWebAuthnRegistration(
		EncodeBase64URL(regClientJSON),
		EncodeBase64URL(attObj),
		challenge, rpID, origin,
	)
	if err != nil {
		t.Fatalf("ES256 VerifyWebAuthnRegistration: %v", err)
	}
	if parsed.Alg != COSEAlgES256 || parsed.CredentialID != EncodeBase64URL(credID) || !parsed.BackupEligible || !parsed.BackupState {
		t.Fatalf("unexpected ES256 parsed attestation: %+v", parsed)
	}

	// Sign assertion with ES256 (signCount stays 0, synced passkey valid)
	authClientJSON, _ := json.Marshal(WebAuthnClientData{
		Type:      "webauthn.get",
		Challenge: challenge,
		Origin:    origin,
	})
	authData := buildTestAuthData(rpID, 0x05, 0)
	cdHash := sha256.Sum256(authClientJSON)
	signed := append(append([]byte{}, authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}

	if _, err := VerifyWebAuthnAssertion(
		EncodeBase64URL(authClientJSON), EncodeBase64URL(authData), EncodeBase64URL(sig),
		parsed.PublicKeyDER, parsed.Alg, parsed.SignCount,
		challenge, rpID, origin,
	); err != nil {
		t.Fatalf("ES256 VerifyWebAuthnAssertion failed: %v", err)
	}

	// Tampered origin must fail
	if _, err := VerifyWebAuthnAssertion(
		EncodeBase64URL(authClientJSON), EncodeBase64URL(authData), EncodeBase64URL(sig),
		parsed.PublicKeyDER, parsed.Alg, parsed.SignCount,
		challenge, rpID, "https://evil.example",
	); err == nil {
		t.Fatal("expected origin mismatch to fail")
	}

	// Anti-cloning check: if storedSignCount is 5 and incoming is 5, must reject
	authData5 := buildTestAuthData(rpID, 0x05, 5)
	signed5 := append(append([]byte{}, authData5...), cdHash[:]...)
	digest5 := sha256.Sum256(signed5)
	sig5, _ := ecdsa.SignASN1(rand.Reader, ecPriv, digest5[:])
	if _, err := VerifyWebAuthnAssertion(
		EncodeBase64URL(authClientJSON), EncodeBase64URL(authData5), EncodeBase64URL(sig5),
		parsed.PublicKeyDER, parsed.Alg, 5,
		challenge, rpID, origin,
	); err == nil {
		t.Fatal("expected non-increasing non-zero signCount to fail")
	}

	// ---- 2. EdDSA (Ed25519) ----
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 gen: %v", err)
	}
	var coseEd []byte
	coseEd = append(coseEd, cborHead(5, 4)...)
	coseEd = append(coseEd, cborInt(1)...)
	coseEd = append(coseEd, cborInt(1)...)
	coseEd = append(coseEd, cborInt(3)...)
	coseEd = append(coseEd, cborInt(COSEAlgEdDSA)...)
	coseEd = append(coseEd, cborInt(-1)...)
	coseEd = append(coseEd, cborInt(6)...)
	coseEd = append(coseEd, cborInt(-2)...)
	coseEd = append(coseEd, cborBytes(edPub)...)

	attEd := buildTestAttestationObject(rpID, 0x41, 1, []byte("cred-ed25519"), coseEd)
	parsedEd, err := VerifyWebAuthnRegistration(EncodeBase64URL(regClientJSON), EncodeBase64URL(attEd), challenge, rpID, origin)
	if err != nil {
		t.Fatalf("EdDSA registration failed: %v", err)
	}
	authData2 := buildTestAuthData(rpID, 0x05, 2)
	signed2 := append(append([]byte{}, authData2...), cdHash[:]...)
	sigEd := ed25519.Sign(edPriv, signed2)
	if res, err := VerifyWebAuthnAssertion(
		EncodeBase64URL(authClientJSON), EncodeBase64URL(authData2), EncodeBase64URL(sigEd),
		parsedEd.PublicKeyDER, parsedEd.Alg, parsedEd.SignCount,
		challenge, rpID, origin,
	); err != nil || res.SignCount != 2 {
		t.Fatalf("EdDSA assertion failed: res=%+v err=%v", res, err)
	}

	// ---- 3. RS256 (RSA-2048) ----
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa gen: %v", err)
	}
	eBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(eBytes, uint32(rsaPriv.PublicKey.E))
	for len(eBytes) > 1 && eBytes[0] == 0 {
		eBytes = eBytes[1:]
	}
	var coseRSA []byte
	coseRSA = append(coseRSA, cborHead(5, 4)...)
	coseRSA = append(coseRSA, cborInt(1)...)
	coseRSA = append(coseRSA, cborInt(3)...)
	coseRSA = append(coseRSA, cborInt(3)...)
	coseRSA = append(coseRSA, cborInt(COSEAlgRS256)...)
	coseRSA = append(coseRSA, cborInt(-1)...)
	coseRSA = append(coseRSA, cborBytes(rsaPriv.PublicKey.N.Bytes())...)
	coseRSA = append(coseRSA, cborInt(-2)...)
	coseRSA = append(coseRSA, cborBytes(eBytes)...)

	attRSA := buildTestAttestationObject(rpID, 0x41, 0, []byte("cred-rsa"), coseRSA)
	parsedRSA, err := VerifyWebAuthnRegistration(EncodeBase64URL(regClientJSON), EncodeBase64URL(attRSA), challenge, rpID, origin)
	if err != nil {
		t.Fatalf("RS256 registration failed: %v", err)
	}
	rsaDigest := sha256.Sum256(signed)
	sigRSA, err := rsa.SignPKCS1v15(rand.Reader, rsaPriv, stdcrypto.SHA256, rsaDigest[:])
	if err != nil {
		t.Fatalf("rsa sign: %v", err)
	}
	if _, err := VerifyWebAuthnAssertion(
		EncodeBase64URL(authClientJSON), EncodeBase64URL(authData), EncodeBase64URL(sigRSA),
		parsedRSA.PublicKeyDER, parsedRSA.Alg, parsedRSA.SignCount,
		challenge, rpID, origin,
	); err != nil {
		t.Fatalf("RS256 assertion failed: %v", err)
	}
}
