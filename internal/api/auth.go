package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/model"
)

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

func (s *Server) handleSetupInit(c *gin.Context) {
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

	token, err := s.signToken(user)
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
	if err == nil && user.PasskeyOnly {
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
	if err != nil || !crypto.CheckPassword(user.PasswordHash, req.Password) {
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

	token, err := s.signToken(user)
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

	token, err := s.signToken(user)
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
	c.JSON(http.StatusOK, u)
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

func (s *Server) handleLogoutAll(c *gin.Context) {
	uid := c.GetString("userId")
	newVer, err := s.store.BumpUserTokenVersion(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.tokenVers != nil {
		s.tokenVers.Set(uid, newVer)
	}
	s.recordAudit(c, "auth.logout_all", "user", c.GetString("username"), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChangePassword(c *gin.Context) {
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
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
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
	u.TokenVersion = newVer
	if s.tokenVers != nil {
		s.tokenVers.Set(u.ID, newVer)
	}
	freshToken, err := s.signToken(u)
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
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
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
	freshToken, err := s.signToken(u)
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
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	verified, _, err := s.verifyUser2FACode(u, req.Code, true)
	if err != nil || !verified {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
	newVer, err := s.store.DisableUserTOTP(u.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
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
	freshToken, err := s.signToken(u)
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
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	// Require live TOTP code (not a recovery code) to regenerate recovery codes
	verified, _, err := s.verifyUser2FACode(u, req.Code, false)
	if err != nil || !verified {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.mfa_invalid_code")})
		return
	}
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
