package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"webops/internal/crypto"
)

func TestStrongPasswordSessionRevocationTicketsAnd2FA(t *testing.T) {
	_, router := setupTestServer(t)

	// 1. Setup rejects weak passwords
	for _, weak := range []string{"short1!", "abcdefghij", "AdminPass99!", "Password123"} {
		rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
			"username": "admin",
			"password": weak,
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for weak setup password %q, got %d: %s", weak, rr.Code, rr.Body.String())
		}
	}

	// Valid strong password succeeds
	rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
		User  struct {
			ID          string `json:"id"`
			TOTPEnabled bool   `json:"totpEnabled"`
		} `json:"user"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	if initResp.Token == "" || initResp.User.TOTPEnabled {
		t.Fatalf("unexpected setup response: %s", rr.Body.String())
	}
	token1 := initResp.Token

	// 2. Query ?token=<jwt> must be rejected; only short-lived ?ticket= is accepted
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me?token="+token1, nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for ?token= query param, got %d", w.Code)
	}

	// Ticket issuance rejects non-WS / non-download paths
	rr = doJSON(t, router, http.MethodPost, "/api/auth/ticket", token1, map[string]any{
		"path": "/api/hosts",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-eligible ticket path, got %d", rr.Code)
	}

	// Issue single-use ticket for download path
	rr = doJSON(t, router, http.MethodPost, "/api/auth/ticket", token1, map[string]any{
		"path": "/api/files/nonexistent-host/download?path=/etc/hosts",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("issue ticket failed: %d %s", rr.Code, rr.Body.String())
	}
	var ticketResp struct {
		Ticket string `json:"ticket"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &ticketResp)
	if ticketResp.Ticket == "" {
		t.Fatal("expected non-empty ticket")
	}

	// Wrong path with valid ticket must fail (and consume ticket)
	req = httptest.NewRequest(http.MethodGet, "/api/files/other-host/download?ticket="+ticketResp.Ticket, nil)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using ticket on mismatched path, got %d", w.Code)
	}

	// Issue another ticket, verify single-use passes auth (returns 404 host not found, NOT 401), then second use returns 401
	rr = doJSON(t, router, http.MethodPost, "/api/auth/ticket", token1, map[string]any{
		"path": "/api/files/nonexistent-host/download",
	})
	_ = json.Unmarshal(rr.Body.Bytes(), &ticketResp)

	req = httptest.NewRequest(http.MethodGet, "/api/files/nonexistent-host/download?path=/etc/hosts&ticket="+ticketResp.Ticket, nil)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code == http.StatusUnauthorized {
		t.Fatalf("expected valid ticket to pass auth, got 401: %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/files/nonexistent-host/download?path=/etc/hosts&ticket="+ticketResp.Ticket, nil)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on second use of one-time ticket, got %d", w.Code)
	}

	// 3. Password change bumps token_version -> old JWT immediately revoked, returned fresh token works
	rr = doJSON(t, router, http.MethodPost, "/api/auth/password", token1, map[string]any{
		"oldPassword": "Str0ngPass!99",
		"newPassword": "weak",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for weak new password, got %d", rr.Code)
	}

	rr = doJSON(t, router, http.MethodPost, "/api/auth/password", token1, map[string]any{
		"oldPassword": "Str0ngPass!99",
		"newPassword": "NewStr0ng!2026",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", rr.Code, rr.Body.String())
	}
	var pwResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &pwResp)
	token2 := pwResp.Token

	// Old token1 must immediately fail with 401
	if rr := doJSON(t, router, http.MethodGet, "/api/auth/me", token1, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected old JWT to be revoked after password change, got %d", rr.Code)
	}
	// Fresh token2 works
	if rr := doJSON(t, router, http.MethodGet, "/api/auth/me", token2, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected fresh JWT to work, got %d", rr.Code)
	}

	// 4. Logout-all revokes current session immediately
	if rr := doJSON(t, router, http.MethodPost, "/api/auth/logout-all", token2, nil); rr.Code != http.StatusOK {
		t.Fatalf("logout-all failed: %d", rr.Code)
	}
	if rr := doJSON(t, router, http.MethodGet, "/api/auth/me", token2, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected token2 revoked after logout-all, got %d", rr.Code)
	}

	// Re-login to get token3
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
		"username": "admin",
		"password": "NewStr0ng!2026",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("re-login failed: %d %s", rr.Code, rr.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &loginResp)
	token3 := loginResp.Token

	// 5. Full 2FA Setup -> Enable -> Login 2-step -> Replay check -> Recovery code -> Disable
	rr = doJSON(t, router, http.MethodPost, "/api/auth/2fa/setup", token3, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa setup failed: %d %s", rr.Code, rr.Body.String())
	}
	var setup2FA struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauthUri"`
		QRSVG      string `json:"qrSvg"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &setup2FA)
	if setup2FA.Secret == "" || !strings.HasPrefix(setup2FA.OTPAuthURI, "otpauth://totp/") || !strings.HasPrefix(setup2FA.QRSVG, "<svg ") {
		t.Fatalf("unexpected 2fa setup payload: %s", rr.Body.String())
	}

	// Compute live TOTP code and enable 2FA
	liveCode, err := crypto.GenerateTOTPCode(setup2FA.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	rr = doJSON(t, router, http.MethodPost, "/api/auth/2fa/enable", token3, map[string]any{
		"password": "NewStr0ng!2026",
		"code":     liveCode,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa enable failed: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), setup2FA.Secret) {
		t.Fatal("TOTP secret must never be leaked in enable response")
	}
	var enable2FA struct {
		Token         string   `json:"token"`
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &enable2FA)
	if enable2FA.Token == "" || len(enable2FA.RecoveryCodes) != 8 {
		t.Fatalf("expected fresh token and 8 recovery codes, got %+v", enable2FA)
	}
	// Pre-2FA token3 must be invalidated
	if rr := doJSON(t, router, http.MethodGet, "/api/auth/me", token3, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected token3 revoked after enabling 2FA, got %d", rr.Code)
	}

	// Login now returns mfaRequired=true and NO token
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
		"username": "admin",
		"password": "NewStr0ng!2026",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa login step1 failed: %d %s", rr.Code, rr.Body.String())
	}
	var mfaStep1 struct {
		MFARequired bool   `json:"mfaRequired"`
		MFAToken    string `json:"mfaToken"`
		Token       string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &mfaStep1)
	if !mfaStep1.MFARequired || mfaStep1.MFAToken == "" || mfaStep1.Token != "" {
		t.Fatalf("expected mfaRequired without JWT, got %s", rr.Body.String())
	}

	// Replaying the same TOTP code used during enable (same 30s step) must fail
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login/2fa", "", map[string]any{
		"mfaToken": mfaStep1.MFAToken,
		"code":     liveCode,
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed same-step TOTP code to be rejected, got %d", rr.Code)
	}

	// Using a recovery code succeeds and decrements recoveryCodesRemaining to 7
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login/2fa", "", map[string]any{
		"mfaToken": mfaStep1.MFAToken,
		"code":     enable2FA.RecoveryCodes[0],
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa login with recovery code failed: %d %s", rr.Code, rr.Body.String())
	}
	var mfaStep2 struct {
		Token                  string `json:"token"`
		UsedRecoveryCode       bool   `json:"usedRecoveryCode"`
		RecoveryCodesRemaining int    `json:"recoveryCodesRemaining"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &mfaStep2)
	if mfaStep2.Token == "" || !mfaStep2.UsedRecoveryCode || mfaStep2.RecoveryCodesRemaining != 7 {
		t.Fatalf("unexpected 2fa recovery response: %+v", mfaStep2)
	}

	// Disable 2FA using another recovery code
	rr = doJSON(t, router, http.MethodPost, "/api/auth/2fa/disable", mfaStep2.Token, map[string]any{
		"password": "NewStr0ng!2026",
		"code":     enable2FA.RecoveryCodes[1],
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa disable failed: %d %s", rr.Code, rr.Body.String())
	}
	var disableResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &disableResp)

	// Confirm /auth/me shows totpEnabled=false
	rr = doJSON(t, router, http.MethodGet, "/api/auth/me", disableResp.Token, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"totpEnabled":false`) {
		t.Fatalf("expected totpEnabled=false after disable: %d %s", rr.Code, rr.Body.String())
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, ck := range cookies {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func TestHttpOnlyCookieCSRFSingleLogoutAndRefreshReuseDetection(t *testing.T) {
	srv, router := setupTestServer(t)

	// Setup admin -> must emit HttpOnly SameSite=Strict access & refresh cookies
	rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	resCookies := rr.Result().Cookies()
	accessCk := findCookie(resCookies, accessCookieName)
	refreshCk1 := findCookie(resCookies, refreshCookieName)
	if accessCk == nil || !accessCk.HttpOnly || accessCk.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict access cookie, got %+v", accessCk)
	}
	if refreshCk1 == nil || !refreshCk1.HttpOnly || refreshCk1.SameSite != http.SameSiteStrictMode || refreshCk1.Path != "/api/auth" {
		t.Fatalf("expected HttpOnly SameSite=Strict Path=/api/auth refresh cookie, got %+v", refreshCk1)
	}
	if refreshCk1.MaxAge != 1800 {
		t.Fatalf("expected default 30-minute (1800s) idle refresh cookie MaxAge, got %d", refreshCk1.MaxAge)
	}

	// 1. Cookie-authenticated GET /api/auth/me succeeds without Authorization header and exposes idleTimeoutSec
	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(accessCk)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"idleTimeoutSec":1800`) {
		t.Fatalf("cookie GET /api/auth/me failed or missing idleTimeoutSec=1800: %d %s", w.Code, w.Body.String())
	}

	// 2. Cookie-authenticated mutating POST WITHOUT X-Requested-With must be blocked (403 CSRF)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/ticket", strings.NewReader(`{"path":"/api/ws/monitor"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(accessCk)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection without X-Requested-With, got %d %s", w.Code, w.Body.String())
	}

	// With X-Requested-With: WebOps it succeeds
	req = httptest.NewRequest(http.MethodPost, "/api/auth/ticket", strings.NewReader(`{"path":"/api/ws/monitor"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(accessCk)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with X-Requested-With header, got %d %s", w.Code, w.Body.String())
	}

	// 3. JWT signed with missing iss/aud must be rejected even with valid secret
	badTok := jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		UserID:       "fake",
		Username:     "admin",
		Role:         "admin",
		TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	badRaw, _ := badTok.SignedString(srv.cfg.JWTSecret)
	if rr := doJSON(t, router, http.MethodGet, "/api/auth/me", badRaw, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for JWT missing iss/aud/jti, got %d", rr.Code)
	}

	// 4. Refresh token rotation -> issues new accessCk2 & refreshCk2
	req = httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(refreshCk1)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh rotation failed: %d %s", w.Code, w.Body.String())
	}
	rotCookies := w.Result().Cookies()
	accessCk2 := findCookie(rotCookies, accessCookieName)
	refreshCk2 := findCookie(rotCookies, refreshCookieName)
	if accessCk2 == nil || refreshCk2 == nil || refreshCk2.Value == refreshCk1.Value {
		t.Fatalf("expected rotated access and refresh cookies")
	}

	// 5. Replaying OLD refreshCk1 triggers Reuse Detection -> revokes entire family & bumps token_version!
	req = httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(refreshCk1)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on refresh token replay, got %d", w.Code)
	}

	// Even the newer refreshCk2 AND accessCk2 must now be revoked!
	req = httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(refreshCk2)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on refreshCk2 after family revocation, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(accessCk2)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on accessCk2 after token_version bump from refresh reuse, got %d", w.Code)
	}

	// 6. Fresh login -> single-device POST /api/auth/logout blacklists JTI & revokes refresh family
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("re-login failed: %d %s", rr.Code, rr.Body.String())
	}
	loginCks := rr.Result().Cookies()
	accessCk3 := findCookie(loginCks, accessCookieName)
	refreshCk3 := findCookie(loginCks, refreshCookieName)

	req = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(accessCk3)
	req.AddCookie(refreshCk3)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("logout failed: %d %s", w.Code, w.Body.String())
	}

	// Reusing logged-out accessCk3 (JTI blacklisted) and refreshCk3 must both fail with 401
	req = httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(accessCk3)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for JTI-revoked access cookie after logout, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/auth/refresh", nil)
	req.Header.Set("X-Requested-With", "WebOps")
	req.AddCookie(refreshCk3)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked refresh cookie after logout, got %d", w.Code)
	}
}
