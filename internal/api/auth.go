package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
)

func (s *Server) issueSessionPair(c *gin.Context, user *model.User) (accessToken string, err error) {
	accessToken, err = s.signToken(user)
	if err != nil {
		return "", err
	}
	refreshRaw, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	ver := user.TokenVersion
	if ver < 1 {
		ver = 1
	}
	now := time.Now().UTC()
	ua := c.Request.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	rs := &db.RefreshSession{
		ID:           uuid.NewString(),
		UserID:       user.ID,
		FamilyID:     uuid.NewString(),
		TokenHash:    hashRefreshToken(refreshRaw),
		TokenVersion: ver,
		UserAgent:    ua,
		ClientIP:     c.ClientIP(),
		CreatedAt:    now,
		ExpiresAt:    now.Add(s.refreshTokenTTL()),
	}
	if err := s.store.CreateRefreshSession(rs); err != nil {
		return "", err
	}
	s.setSessionCookies(c, accessToken, refreshRaw)
	return accessToken, nil
}

func validatePasswordOrError(c *gin.Context, password, username string) string {
	switch crypto.ValidatePasswordStrength(password, username) {
	case crypto.PasswordTooShort:
		return tr(c, "auth.password_too_short")
	case crypto.PasswordTooLong:
		return tr(c, "auth.password_too_long")
	case crypto.PasswordTooWeak:
		return tr(c, "auth.password_too_weak")
	case crypto.PasswordContainsUser:
		return tr(c, "auth.password_contains_user")
	case crypto.PasswordCommonWeak:
		return tr(c, "auth.password_common_weak")
	default:
		return ""
	}
}

func (s *Server) allowAuthAttempt(ip, username string) bool {
	if s.loginLimiter == nil {
		return true
	}
	if !s.loginLimiter.Allow("ip:" + ip) {
		return false
	}
	if u := strings.ToLower(strings.TrimSpace(username)); u != "" {
		if !s.loginLimiter.Allow("user:" + u) {
			return false
		}
	}
	return true
}

func (s *Server) recordAuthFailure(ip, username string) {
	if s.loginLimiter == nil {
		return
	}
	s.loginLimiter.RecordFailure("ip:" + ip)
	if u := strings.ToLower(strings.TrimSpace(username)); u != "" {
		s.loginLimiter.RecordFailure("user:" + u)
	}
}

func (s *Server) resetAuthLimit(ip, username string) {
	if s.loginLimiter == nil {
		return
	}
	s.loginLimiter.Reset("ip:" + ip)
	if u := strings.ToLower(strings.TrimSpace(username)); u != "" {
		s.loginLimiter.Reset("user:" + u)
	}
}

func (s *Server) handleSetupStatus(c *gin.Context) {
	n, err := s.store.CountUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"initialized": n > 0,
		"version":     "0.1.0",
	})
}

var (
	dummyBcryptOnce sync.Once
	dummyBcryptHash string
)

func getDummyBcryptHash() string {
	dummyBcryptOnce.Do(func() {
		if h, err := crypto.HashPassword("W3bOps!DummyTimingGuard#2026"); err == nil {
			dummyBcryptHash = h
		}
	})
	return dummyBcryptHash
}

func (s *Server) handleSetupInit(c *gin.Context) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	n, err := s.store.CountUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if n > 0 {
		c.JSON(http.StatusConflict, gin.H{"error": tr(c, "auth.already_initialized")})
		return
	}

	var req struct {
		Username           string `json:"username" binding:"required"`
		Password           string `json:"password" binding:"required"`
		GenerateDefaultKey bool   `json:"generateDefaultKey"`
		EnrollLocalHost    bool   `json:"enrollLocalHost"`
		DefaultClusterName string `json:"defaultClusterName"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.setup_credentials_len")})
		return
	}
	if pwErr := validatePasswordOrError(c, req.Password, req.Username); pwErr != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": pwErr})
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	user := &model.User{
		ID:           uuid.NewString(),
		Username:     req.Username,
		PasswordHash: hash,
		Role:         "admin",
		TokenVersion: 1,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateUser(user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.tokenVers != nil {
		s.tokenVers.Set(user.ID, user.TokenVersion)
	}

	clusterName := strings.TrimSpace(req.DefaultClusterName)
	if clusterName == "" {
		clusterName = tr(c, "setup.default_cluster_name")
	}
	defaultClusterID := uuid.NewString()
	_ = s.store.CreateCluster(&model.Cluster{
		ID:          defaultClusterID,
		Name:        clusterName,
		Description: tr(c, "setup.default_cluster_desc"),
		Tags:        []string{"default"},
		CreatedAt:   time.Now().UTC(),
	})

	var createdKey *model.SSHKey
	if req.GenerateDefaultKey || req.EnrollLocalHost {
		if kp, err := crypto.GenerateSSHKeyPair("ed25519", "webops-default"); err == nil {
			if encPriv, err := s.vault.Encrypt(kp.PrivateKey); err == nil {
				k := &model.SSHKey{
					ID:            uuid.NewString(),
					Name:          "webops-default-ed25519",
					KeyType:       kp.KeyType,
					PublicKey:     kp.PublicKey,
					PrivateKeyEnc: encPriv,
					Fingerprint:   kp.Fingerprint,
					CreatedAt:     time.Now().UTC(),
				}
				if s.store.CreateSSHKey(k) == nil {
					createdKey = k
				}
			}
		}
	}

	var localEnroll *enrollLocalResult
	var localEnrollWarning string
	if req.EnrollLocalHost {
		res, err := s.enrollLocalHost(c.Request.Context(), reqLang(c), enrollLocalOpts{
			ClusterID: defaultClusterID,
			SSHKey:    createdKey,
		})
		if err != nil {
			localEnrollWarning = err.Error()
		} else {
			localEnroll = res
			localEnrollWarning = res.Warning
		}
	}

	token, err := s.issueSessionPair(c, user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        user.ID,
		Username:      user.Username,
		Action:        "system.setup",
		TargetType:    "system",
		TargetSummary: tr(c, "setup.audit_summary"),
		ClientIP:      c.ClientIP(),
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	resp := gin.H{
		"token":             token,
		"user":              user,
		"defaultKey":        createdKey,
		"localHostEnrolled": localEnroll != nil,
		"localHostWarning":  localEnrollWarning,
	}
	if localEnroll != nil {
		resp["localHost"] = localEnroll.Host
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) handleLogin(c *gin.Context) {
	clientIP := c.ClientIP()
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	username := strings.TrimSpace(req.Username)
	if !s.allowAuthAttempt(clientIP, username) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}

	user, err := s.store.GetUserByUsername(username)
	if err != nil {
		// Equalize response timing with a dummy bcrypt check so missing usernames cannot be enumerated
		_ = crypto.CheckPassword(getDummyBcryptHash(), req.Password)
		s.recordAuthFailure(clientIP, username)
		_ = s.store.InsertAuditLog(&model.AuditLog{
			Username:      username,
			Action:        "auth.login",
			TargetType:    "user",
			TargetSummary: username,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_credentials")})
		return
	}
	if !crypto.CheckPassword(user.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, username)
		_ = s.store.InsertAuditLog(&model.AuditLog{
			UserID:        user.ID,
			Username:      user.Username,
			Action:        "auth.login",
			TargetType:    "user",
			TargetSummary: user.Username,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_credentials")})
		return
	}
	// Only reveal passkey-only policy AFTER verifying password so unauthenticated callers cannot enumerate passkeyOnly users
	if user.PasskeyOnly {
		s.recordAuthFailure(clientIP, username)
		_ = s.store.InsertAuditLog(&model.AuditLog{
			UserID:        user.ID,
			Username:      user.Username,
			Action:        "auth.login",
			TargetType:    "user",
			TargetSummary: user.Username,
			DetailJSON:    `{"reason":"passkey_only"}`,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusForbidden, gin.H{
			"error":       tr(c, "auth.passkey_only_required"),
			"passkeyOnly": true,
		})
		return
	}

	// If 2FA is enabled, return a short-lived challenge token instead of a full JWT
	if user.TOTPEnabled {
		mfaToken, err := s.mfaState.CreateChallenge(user.ID, user.Username, 5*time.Minute)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"mfaRequired": true,
			"mfaToken":    mfaToken,
			"username":    user.Username,
		})
		return
	}

	s.resetAuthLimit(clientIP, username)

	token, err := s.issueSessionPair(c, user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        user.ID,
		Username:      user.Username,
		Action:        "auth.login",
		TargetType:    "user",
		TargetSummary: user.Username,
		ClientIP:      clientIP,
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token": token,
		"user":  user,
	})
}

func (s *Server) handleLogin2FA(c *gin.Context) {
	clientIP := c.ClientIP()
	var req struct {
		MFAToken string `json:"mfaToken" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	userID, username, ok := s.mfaState.PeekChallenge(strings.TrimSpace(req.MFAToken))
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.mfa_invalid_challenge")})
		return
	}
	if !s.allowAuthAttempt(clientIP, username) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}

	user, err := s.store.GetUserByID(userID)
	if err != nil || !user.TOTPEnabled {
		s.mfaState.ConsumeChallenge(req.MFAToken)
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.mfa_invalid_challenge")})
		return
	}

	verified, usedRecovery, err := s.verifyUser2FACode(user, req.Code, true)
	if err != nil || !verified {
		s.mfaState.RecordChallengeFailure(req.MFAToken)
		s.recordAuthFailure(clientIP, user.Username)
		_ = s.store.InsertAuditLog(&model.AuditLog{
			UserID:        user.ID,
			Username:      user.Username,
			Action:        "auth.login_2fa",
			TargetType:    "user",
			TargetSummary: user.Username,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}

	s.mfaState.ConsumeChallenge(req.MFAToken)
	s.resetAuthLimit(clientIP, user.Username)

	// Reload user so RecoveryCodesRemaining is accurate
	if refreshed, err := s.store.GetUserByID(user.ID); err == nil {
		user = refreshed
	}

	token, err := s.issueSessionPair(c, user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	detail, _ := json.Marshal(gin.H{"usedRecoveryCode": usedRecovery})
	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        user.ID,
		Username:      user.Username,
		Action:        "auth.login_2fa",
		TargetType:    "user",
		TargetSummary: user.Username,
		DetailJSON:    string(detail),
		ClientIP:      clientIP,
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token":                  token,
		"user":                   user,
		"usedRecoveryCode":       usedRecovery,
		"recoveryCodesRemaining": user.RecoveryCodesRemaining,
	})
}

// verifyUser2FACode verifies either a 6-digit TOTP code (with replay protection)
// or optionally a single-use recovery code.
func (s *Server) verifyUser2FACode(user *model.User, rawCode string, allowRecovery bool) (verified bool, usedRecovery bool, err error) {
	secret, err := s.vault.Decrypt(user.TOTPSecretEnc)
	if err != nil {
		return false, false, err
	}
	if step, ok := crypto.VerifyTOTPCode(secret, rawCode, time.Now()); ok {
		// Prevent replay within the same or older 30-second window
		if step <= user.TOTPLastStep {
			return false, false, nil
		}
		if err := s.store.UpdateUserTOTPLastStep(user.ID, step); err != nil {
			return false, false, err
		}
		return true, false, nil
	}
	if allowRecovery {
		var hashes []string
		_ = json.Unmarshal([]byte(user.TOTPRecoveryHashesJSON), &hashes)
		if rem, ok := crypto.ConsumeRecoveryCode(rawCode, hashes); ok {
			b, _ := json.Marshal(rem)
			if err := s.store.UpdateUserRecoveryHashes(user.ID, string(b)); err != nil {
				return false, false, err
			}
			return true, true, nil
		}
	}
	return false, false, nil
}

func (s *Server) handleMe(c *gin.Context) {
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	c.JSON(http.StatusOK, struct {
		*model.User
		IdleTimeoutSec    int `json:"idleTimeoutSec"`
		AccessTokenTTLSec int `json:"accessTokenTtlSec"`
	}{
		User:              u,
		IdleTimeoutSec:    int(s.refreshTokenTTL().Seconds()),
		AccessTokenTTLSec: int(s.accessTokenTTL().Seconds()),
	})
}

func (s *Server) handleIssueTicket(c *gin.Context) {
	var req struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	parsed, err := url.Parse(strings.TrimSpace(req.Path))
	if err != nil || !isTicketEligiblePath(parsed.Path) {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.ticket_invalid_path")})
		return
	}
	ticket, err := s.tickets.Issue(
		c.GetString("userId"),
		c.GetString("username"),
		c.GetString("role"),
		c.GetInt("tokenVersion"),
		parsed.Path,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ticket":    ticket,
		"expiresIn": 30,
	})
}

func (s *Server) handleRefreshSession(c *gin.Context) {
	if !s.verifyCookieCSRF(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": tr(c, "auth.csrf_blocked")})
		return
	}
	rawRefresh, err := c.Cookie(refreshCookieName)
	rawRefresh = strings.TrimSpace(rawRefresh)
	if err != nil || rawRefresh == "" {
		s.clearSessionCookies(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
		return
	}

	rs, err := s.store.GetRefreshSessionByHash(hashRefreshToken(rawRefresh))
	if err != nil {
		s.clearSessionCookies(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
		return
	}

	// Reuse detection: presenting an already-rotated/revoked refresh token indicates potential theft.
	// Immediately revoke the entire token family and bump the user's token_version.
	if rs.Revoked || rs.ReplacedByHash != "" {
		s.handleRefreshReuseDetected(c, rs)
		return
	}

	now := time.Now().UTC()
	if now.After(rs.ExpiresAt) {
		_ = s.store.RevokeRefreshFamily(rs.FamilyID)
		s.clearSessionCookies(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
		return
	}

	user, err := s.store.GetUserByID(rs.UserID)
	if err != nil || user.TokenVersion != rs.TokenVersion {
		_ = s.store.RevokeRefreshFamily(rs.FamilyID)
		s.clearSessionCookies(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
		return
	}

	newRefreshRaw, err := randomURLToken(32)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	newHash := hashRefreshToken(newRefreshRaw)
	ua := c.Request.UserAgent()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	nextRS := &db.RefreshSession{
		ID:           uuid.NewString(),
		UserID:       user.ID,
		FamilyID:     rs.FamilyID,
		TokenHash:    newHash,
		TokenVersion: user.TokenVersion,
		UserAgent:    ua,
		ClientIP:     c.ClientIP(),
		CreatedAt:    now,
		ExpiresAt:    now.Add(s.refreshTokenTTL()),
	}
	if err := s.store.RotateRefreshSession(rs.ID, newHash, nextRS); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.handleRefreshReuseDetected(c, rs)
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	accessToken, err := s.signToken(user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.setSessionCookies(c, accessToken, newRefreshRaw)
	c.JSON(http.StatusOK, gin.H{
		"ok":    true,
		"token": accessToken,
		"user":  user,
	})
}

func (s *Server) handleRefreshReuseDetected(c *gin.Context, rs *db.RefreshSession) {
	_ = s.store.RevokeRefreshFamily(rs.FamilyID)
	if newVer, err := s.store.BumpUserTokenVersion(rs.UserID); err == nil && s.tokenVers != nil {
		s.tokenVers.Set(rs.UserID, newVer)
	}
	username := rs.UserID
	if u, err := s.store.GetUserByID(rs.UserID); err == nil {
		username = u.Username
	}
	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        rs.UserID,
		Username:      username,
		Action:        "security.refresh_reuse",
		TargetType:    "session",
		TargetSummary: rs.FamilyID,
		DetailJSON:    `{"action":"revoked_family_and_bumped_token_version"}`,
		ClientIP:      c.ClientIP(),
		Status:        "failed",
		CreatedAt:     time.Now().UTC(),
	})
	s.clearSessionCookies(c)
	c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
}

func (s *Server) handleLogout(c *gin.Context) {
	rawBearer := ""
	if ah := c.GetHeader("Authorization"); strings.HasPrefix(strings.ToLower(ah), "bearer ") {
		rawBearer = strings.TrimSpace(ah[7:])
	}
	// If invoked with cookies (no Bearer header), verify CSRF so third-party sites cannot force logout
	if rawBearer == "" && !s.verifyCookieCSRF(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": tr(c, "auth.csrf_blocked")})
		return
	}

	accessRaw := rawBearer
	if accessRaw == "" {
		if cookie, err := c.Cookie(accessCookieName); err == nil {
			accessRaw = strings.TrimSpace(cookie)
		}
	}
	if accessRaw != "" {
		if claims, _, ok := s.parseAndValidateAccessToken(accessRaw); ok && claims.ID != "" {
			exp := time.Now().UTC().Add(s.accessTokenTTL())
			if claims.ExpiresAt != nil {
				exp = claims.ExpiresAt.Time
			}
			if s.jtiRevoked != nil {
				s.jtiRevoked.Revoke(claims.ID, exp)
			}
			_ = s.store.RevokeJTI(claims.ID, exp)
			_ = s.store.InsertAuditLog(&model.AuditLog{
				UserID:        claims.UserID,
				Username:      claims.Username,
				Action:        "auth.logout",
				TargetType:    "user",
				TargetSummary: claims.Username,
				ClientIP:      c.ClientIP(),
				Status:        "success",
				CreatedAt:     time.Now().UTC(),
			})
		}
	}

	if rawRefresh, err := c.Cookie(refreshCookieName); err == nil && strings.TrimSpace(rawRefresh) != "" {
		if rs, err := s.store.GetRefreshSessionByHash(hashRefreshToken(strings.TrimSpace(rawRefresh))); err == nil {
			_ = s.store.RevokeRefreshFamily(rs.FamilyID)
		}
	}

	s.clearSessionCookies(c)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleLogoutAll(c *gin.Context) {
	uid := c.GetString("userId")
	newVer, err := s.store.BumpUserTokenVersion(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(uid)
	if s.tokenVers != nil {
		s.tokenVers.Set(uid, newVer)
	}
	s.clearSessionCookies(c)
	s.recordAudit(c, "auth.logout_all", "user", c.GetString("username"), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChangePassword(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		OldPassword string `json:"oldPassword" binding:"required"`
		NewPassword string `json:"newPassword" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil || !crypto.CheckPassword(u.PasswordHash, req.OldPassword) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)
	if pwErr := validatePasswordOrError(c, req.NewPassword, u.Username); pwErr != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": pwErr})
		return
	}
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	newVer, err := s.store.UpdateUserPassword(u.ID, hash)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(u.ID)
	u.TokenVersion = newVer
	if s.tokenVers != nil {
		s.tokenVers.Set(u.ID, newVer)
	}
	freshToken, err := s.issueSessionPair(c, u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.change_password", "user", u.Username, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "token": freshToken})
}

func (s *Server) handle2FASetup(c *gin.Context) {
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	if u.TOTPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_already_enabled")})
		return
	}
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	uri := crypto.BuildOTPAuthURI("WebOps", u.Username, secret)
	qrSvg, err := crypto.RenderQRSVG(uri)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.mfaState.SaveSetupSecret(u.ID, secret, 10*time.Minute)
	c.JSON(http.StatusOK, gin.H{
		"secret":     secret,
		"otpauthUri": uri,
		"qrSvg":      qrSvg,
	})
}

func (s *Server) handle2FAEnable(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		Password string `json:"password" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	if u.TOTPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_already_enabled")})
		return
	}
	if !crypto.CheckPassword(u.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	secret, ok := s.mfaState.GetSetupSecret(u.ID)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_setup_expired")})
		return
	}
	step, valid := crypto.VerifyTOTPCode(secret, req.Code, time.Now())
	if !valid {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)
	secretEnc, err := s.vault.Encrypt(secret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	plainCodes, hashes, err := crypto.GenerateRecoveryCodes(crypto.RecoveryCodeCount)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	hashesJSON, _ := json.Marshal(hashes)
	newVer, err := s.store.EnableUserTOTP(u.ID, secretEnc, string(hashesJSON), step)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(u.ID)
	s.mfaState.ClearSetupSecret(u.ID)
	if s.tokenVers != nil {
		s.tokenVers.Set(u.ID, newVer)
	}
	refreshed, _ := s.store.GetUserByID(u.ID)
	if refreshed != nil {
		u = refreshed
	} else {
		u.TokenVersion = newVer
		u.TOTPEnabled = true
		u.RecoveryCodesRemaining = len(plainCodes)
	}
	freshToken, err := s.issueSessionPair(c, u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.2fa_enable", "user", u.Username, nil, "success")
	c.JSON(http.StatusOK, gin.H{
		"ok":            true,
		"token":         freshToken,
		"user":          u,
		"recoveryCodes": plainCodes,
	})
}

func (s *Server) handle2FADisable(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		Password string `json:"password" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	if !u.TOTPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_not_enabled")})
		return
	}
	if !crypto.CheckPassword(u.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	verified, _, err := s.verifyUser2FACode(u, req.Code, true)
	if err != nil || !verified {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)
	newVer, err := s.store.DisableUserTOTP(u.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(u.ID)
	if s.tokenVers != nil {
		s.tokenVers.Set(u.ID, newVer)
	}
	refreshed, _ := s.store.GetUserByID(u.ID)
	if refreshed != nil {
		u = refreshed
	} else {
		u.TokenVersion = newVer
		u.TOTPEnabled = false
		u.RecoveryCodesRemaining = 0
	}
	freshToken, err := s.issueSessionPair(c, u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.2fa_disable", "user", u.Username, nil, "success")
	c.JSON(http.StatusOK, gin.H{
		"ok":    true,
		"token": freshToken,
		"user":  u,
	})
}

func (s *Server) handle2FARegenerateRecovery(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		Password string `json:"password" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	if !u.TOTPEnabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_not_enabled")})
		return
	}
	if !crypto.CheckPassword(u.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	// Require live TOTP code (not a recovery code) to regenerate recovery codes
	verified, _, err := s.verifyUser2FACode(u, req.Code, false)
	if err != nil || !verified {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)
	plainCodes, hashes, err := crypto.GenerateRecoveryCodes(crypto.RecoveryCodeCount)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	hashesJSON, _ := json.Marshal(hashes)
	if err := s.store.UpdateUserRecoveryHashes(u.ID, string(hashesJSON)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.2fa_regen_recovery", "user", u.Username, nil, "success")
	c.JSON(http.StatusOK, gin.H{
		"ok":                     true,
		"recoveryCodes":          plainCodes,
		"recoveryCodesRemaining": len(plainCodes),
	})
}

func (s *Server) handleAdminResetUser2FA(c *gin.Context) {
	targetID := c.Param("id")
	target, err := s.store.GetUserByID(targetID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	newVer, err := s.store.DisableUserTOTP(target.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(target.ID)
	if s.tokenVers != nil {
		s.tokenVers.Set(target.ID, newVer)
	}
	s.recordAudit(c, "user.reset_2fa", "user", target.Username, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListUsers(c *gin.Context) {
	users, err := s.store.ListUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, users)
}

func (s *Server) handleCreateUser(c *gin.Context) {
	if c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": tr(c, "auth.admin_only_user")})
		return
	}
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
		Role     string `json:"role"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.setup_credentials_len")})
		return
	}
	if req.Role == "" {
		req.Role = "operator"
	}
	switch req.Role {
	case "admin", "operator", "viewer":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.invalid_role")})
		return
	}
	if pwErr := validatePasswordOrError(c, req.Password, req.Username); pwErr != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": pwErr})
		return
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := &model.User{
		ID:           uuid.NewString(),
		Username:     req.Username,
		PasswordHash: hash,
		Role:         req.Role,
		TokenVersion: 1,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateUser(u); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "user.create", "user", u.Username, gin.H{"role": u.Role}, "success")
	c.JSON(http.StatusCreated, u)
}
