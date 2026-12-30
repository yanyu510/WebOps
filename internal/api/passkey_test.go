package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"webops/internal/crypto"
)

func testCBORHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	default:
		var b [3]byte
		b[0] = m | 25
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	}
}

func testCBORInt(v int64) []byte {
	if v >= 0 {
		return testCBORHead(0, uint64(v))
	}
	return testCBORHead(1, uint64(-1-v))
}

func testCBORBytes(b []byte) []byte {
	return append(testCBORHead(2, uint64(len(b))), b...)
}

func testCBORText(s string) []byte {
	return append(testCBORHead(3, uint64(len(s))), []byte(s)...)
}

func doJSONWithOrigin(t *testing.T, router http.Handler, method, path, token, origin string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Host = "localhost:8080"
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

func TestPasskeyRegistrationLoginRenameAndDelete(t *testing.T) {
	_, router := setupTestServer(t)
	const origin = "https://localhost:8080"
	const rpID = "localhost"

	// Setup admin user
	rr := doJSONWithOrigin(t, router, http.MethodPost, "/api/setup/init", "", origin, map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
		User  struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	token := initResp.Token

	// Raw IP origin must be rejected cleanly
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkeys/register/begin", token, "https://192.168.1.50:8080", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for raw IP passkey registration, got %d", rr.Code)
	}

	// Enabling passkeyOnly with 0 passkeys must fail (400)
	rr = doJSONWithOrigin(t, router, http.MethodPut, "/api/auth/passkeys/policy", token, origin, map[string]any{
		"passkeyOnly": true,
		"password":    "Str0ngPass!99",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling passkeyOnly with 0 passkeys, got %d %s", rr.Code, rr.Body.String())
	}

	// 1. Register Begin
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkeys/register/begin", token, origin, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("register begin failed: %d %s", rr.Code, rr.Body.String())
	}
	var regBegin struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &regBegin)
	if regBegin.ChallengeID == "" || regBegin.PublicKey.RP.ID != rpID {
		t.Fatalf("unexpected register begin payload: %s", rr.Body.String())
	}

	// Build authentic ES256 attestation
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa: %v", err)
	}
	xb := ecPriv.PublicKey.X.FillBytes(make([]byte, 32))
	yb := ecPriv.PublicKey.Y.FillBytes(make([]byte, 32))
	var coseEC []byte
	coseEC = append(coseEC, testCBORHead(5, 5)...)
	coseEC = append(coseEC, testCBORInt(1)...)
	coseEC = append(coseEC, testCBORInt(2)...)
	coseEC = append(coseEC, testCBORInt(3)...)
	coseEC = append(coseEC, testCBORInt(crypto.COSEAlgES256)...)
	coseEC = append(coseEC, testCBORInt(-1)...)
	coseEC = append(coseEC, testCBORInt(1)...)
	coseEC = append(coseEC, testCBORInt(-2)...)
	coseEC = append(coseEC, testCBORBytes(xb)...)
	coseEC = append(coseEC, testCBORInt(-3)...)
	coseEC = append(coseEC, testCBORBytes(yb)...)

	credID := []byte("macbook-touch-id-cred-1")
	credIDB64 := crypto.EncodeBase64URL(credID)

	rpHash := sha256.Sum256([]byte(rpID))
	var regAuthData []byte
	regAuthData = append(regAuthData, rpHash[:]...)
	regAuthData = append(regAuthData, 0x41|0x18) // UP + AT + BE + BS
	regAuthData = append(regAuthData, 0, 0, 0, 0)
	regAuthData = append(regAuthData, make([]byte, 16)...)
	var cidLen [2]byte
	binary.BigEndian.PutUint16(cidLen[:], uint16(len(credID)))
	regAuthData = append(regAuthData, cidLen[:]...)
	regAuthData = append(regAuthData, credID...)
	regAuthData = append(regAuthData, coseEC...)

	var attObj []byte
	attObj = append(attObj, testCBORHead(5, 3)...)
	attObj = append(attObj, testCBORText("fmt")...)
	attObj = append(attObj, testCBORText("none")...)
	attObj = append(attObj, testCBORText("attStmt")...)
	attObj = append(attObj, testCBORHead(5, 0)...)
	attObj = append(attObj, testCBORText("authData")...)
	attObj = append(attObj, testCBORBytes(regAuthData)...)

	regClientJSON, _ := json.Marshal(crypto.WebAuthnClientData{
		Type:      "webauthn.create",
		Challenge: regBegin.PublicKey.Challenge,
		Origin:    origin,
	})

	// 2. Register Finish
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkeys/register/finish", token, origin, map[string]any{
		"challengeId": regBegin.ChallengeID,
		"name":        "MacBook Touch ID",
		"id":          credIDB64,
		"rawId":       credIDB64,
		"response": map[string]any{
			"clientDataJSON":    crypto.EncodeBase64URL(regClientJSON),
			"attestationObject": crypto.EncodeBase64URL(attObj),
			"transports":        []string{"internal", "hybrid"},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("register finish failed: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "publicKeyDER") {
		t.Fatal("publicKeyDER should not be serialized in API response")
	}
	var createdPK struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createdPK)

	// 3. List passkeys
	rr = doJSONWithOrigin(t, router, http.MethodGet, "/api/auth/passkeys", token, origin, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "MacBook Touch ID") {
		t.Fatalf("list passkeys failed: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Username-less Passkey Login Begin
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkey/login/begin", "", origin, map[string]any{})
	if rr.Code != http.StatusOK {
		t.Fatalf("login begin failed: %d %s", rr.Code, rr.Body.String())
	}
	var loginBegin struct {
		ChallengeID string `json:"challengeId"`
		PublicKey   struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &loginBegin)

	// Sign assertion
	authClientJSON, _ := json.Marshal(crypto.WebAuthnClientData{
		Type:      "webauthn.get",
		Challenge: loginBegin.PublicKey.Challenge,
		Origin:    origin,
	})
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x05) // UP + UV
	authData = append(authData, 0, 0, 0, 1)
	cdHash := sha256.Sum256(authClientJSON)
	signed := append(append([]byte{}, authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}

	// 5. Passkey Login Finish -> receives valid JWT
	loginFinishPayload := map[string]any{
		"challengeId": loginBegin.ChallengeID,
		"id":          credIDB64,
		"rawId":       credIDB64,
		"response": map[string]any{
			"clientDataJSON":    crypto.EncodeBase64URL(authClientJSON),
			"authenticatorData": crypto.EncodeBase64URL(authData),
			"signature":         crypto.EncodeBase64URL(sig),
			"userHandle":        crypto.EncodeBase64URL([]byte(initResp.User.ID)),
		},
	}
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkey/login/finish", "", origin, loginFinishPayload)
	if rr.Code != http.StatusOK {
		t.Fatalf("passkey login finish failed: %d %s", rr.Code, rr.Body.String())
	}
	var loginDone struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &loginDone)
	if loginDone.Token == "" {
		t.Fatalf("expected JWT from passkey login, got %s", rr.Body.String())
	}

	// Replaying the same loginFinishPayload must fail (challenge already consumed)
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkey/login/finish", "", origin, loginFinishPayload)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when replaying consumed login challenge, got %d", rr.Code)
	}

	// Verify issued JWT works on /api/auth/me
	rr = doJSONWithOrigin(t, router, http.MethodGet, "/api/auth/me", loginDone.Token, origin, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("passkey-issued JWT failed /api/auth/me: %d %s", rr.Code, rr.Body.String())
	}

	// 6. Step-up verification: changing passkeyOnly without password must fail (400)
	rr = doJSONWithOrigin(t, router, http.MethodPut, "/api/auth/passkeys/policy", loginDone.Token, origin, map[string]any{
		"passkeyOnly": true,
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing passkeyOnly without password, got %d %s", rr.Code, rr.Body.String())
	}

	// Passkey login begin with username must NOT leak allowCredentials (anti-enumeration)
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/passkey/login/begin", "", origin, map[string]any{
		"username": "admin",
	})
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "allowCredentials") {
		t.Fatalf("passkey login begin must not leak allowCredentials: %d %s", rr.Code, rr.Body.String())
	}

	// Enable passkeyOnly policy -> old token revoked, password login blocked (403), deleting last passkey blocked (400)
	rr = doJSONWithOrigin(t, router, http.MethodPut, "/api/auth/passkeys/policy", loginDone.Token, origin, map[string]any{
		"passkeyOnly": true,
		"password":    "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"passkeyOnly":true`) {
		t.Fatalf("enable passkeyOnly failed: %d %s", rr.Code, rr.Body.String())
	}
	var policyResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &policyResp)
	pkOnlyToken := policyResp.Token

	// Wrong password under passkeyOnly must return 401 (NOT 403 passkeyOnly) to prevent username enumeration
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/login", "", origin, map[string]any{
		"username": "admin",
		"password": "WrongPassword!123",
	})
	if rr.Code != http.StatusUnauthorized || strings.Contains(rr.Body.String(), `"passkeyOnly":true`) {
		t.Fatalf("expected 401 without passkeyOnly leak for wrong password, got %d %s", rr.Code, rr.Body.String())
	}

	// Valid password login must now be rejected with 403 passkeyOnly
	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/login", "", origin, map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), `"passkeyOnly":true`) {
		t.Fatalf("expected 403 passkeyOnly for password login, got %d %s", rr.Code, rr.Body.String())
	}

	// Deleting the last passkey while passkeyOnly=true must fail (400)
	rr = doJSONWithOrigin(t, router, http.MethodDelete, "/api/auth/passkeys/"+createdPK.ID, pkOnlyToken, origin, map[string]any{
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting last passkey under passkeyOnly, got %d %s", rr.Code, rr.Body.String())
	}

	// 7. Rename passkey, disable passkeyOnly, verify password login works again, then delete passkey
	rr = doJSONWithOrigin(t, router, http.MethodPatch, "/api/auth/passkeys/"+createdPK.ID, pkOnlyToken, origin, map[string]any{
		"name": "Office MacBook Pro",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("rename passkey failed: %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSONWithOrigin(t, router, http.MethodPut, "/api/auth/passkeys/policy", pkOnlyToken, origin, map[string]any{
		"passkeyOnly": false,
		"password":    "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("disable passkeyOnly failed: %d %s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &policyResp)

	rr = doJSONWithOrigin(t, router, http.MethodPost, "/api/auth/login", "", origin, map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected password login to work after disabling passkeyOnly, got %d %s", rr.Code, rr.Body.String())
	}

	// Deleting passkey without password must fail (400)
	rr = doJSONWithOrigin(t, router, http.MethodDelete, "/api/auth/passkeys/"+createdPK.ID, policyResp.Token, origin, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting passkey without password, got %d %s", rr.Code, rr.Body.String())
	}

	rr = doJSONWithOrigin(t, router, http.MethodDelete, "/api/auth/passkeys/"+createdPK.ID, policyResp.Token, origin, map[string]any{
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("delete passkey failed: %d %s", rr.Code, rr.Body.String())
	}
}
