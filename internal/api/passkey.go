package api

import (
	"crypto/rand"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/model"
)

func (s *Server) resolveRequestRP(c *gin.Context) (rpID, origin string, err error) {
	scheme := "http"
	if c.Request.TLS != nil || (s.isTrustedProxyPeer(c.Request) && strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")) {
		scheme = "https"
	}
	host := c.Request.Host
	if s.cfg != nil && len(s.cfg.TrustedProxies) > 0 && s.isTrustedProxyPeer(c.Request) {
		if xfh := strings.TrimSpace(c.GetHeader("X-Forwarded-Host")); xfh != "" {
			if first := strings.TrimSpace(strings.Split(xfh, ",")[0]); first != "" {
				host = first
			}
		}
	}
	return crypto.ResolveWebAuthnRP(c.GetHeader("Origin"), host, scheme, s.cfg.WebAuthnRPID)
}

func randomChallengeB64() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return crypto.EncodeBase64URL(buf), nil
}

func (s *Server) handleListPasskeys(c *gin.Context) {
	list, err := s.store.ListPasskeysByUser(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handlePasskeyRegisterBegin(c *gin.Context) {
	rpID, origin, err := s.resolveRequestRP(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_rp_invalid")})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}

	challengeB64, err := randomChallengeB64()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	challengeID, err := s.webauthn.Create("register", u.ID, challengeB64, rpID, origin, 5*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	existing, _ := s.store.ListPasskeysByUser(u.ID)
	exclude := make([]gin.H, 0, len(existing))
	for _, p := range existing {
		item := gin.H{
			"type": "public-key",
			"id":   p.CredentialID,
		}
		if len(p.Transports) > 0 {
			item["transports"] = p.Transports
		}
		exclude = append(exclude, item)
	}

	c.JSON(http.StatusOK, gin.H{
		"challengeId": challengeID,
		"publicKey": gin.H{
			"challenge": challengeB64,
			"rp": gin.H{
				"name": "WebOps",
				"id":   rpID,
			},
			"user": gin.H{
				"id":          crypto.EncodeBase64URL([]byte(u.ID)),
				"name":        u.Username,
				"displayName": u.Username,
			},
			"pubKeyCredParams": []gin.H{
				{"type": "public-key", "alg": crypto.COSEAlgES256},
				{"type": "public-key", "alg": crypto.COSEAlgRS256},
				{"type": "public-key", "alg": crypto.COSEAlgEdDSA},
			},
			"timeout":     60000,
			"attestation": "none",
			"authenticatorSelection": gin.H{
				"residentKey":        "preferred",
				"requireResidentKey": false,
				"userVerification":   "preferred",
			},
			"excludeCredentials": exclude,
		},
	})
}

func (s *Server) handlePasskeyRegisterFinish(c *gin.Context) {
	var req struct {
		ChallengeID string `json:"challengeId" binding:"required"`
		Name        string `json:"name"`
		ID          string `json:"id"`
		RawID       string `json:"rawId"`
		Response    struct {
			ClientDataJSON    string   `json:"clientDataJSON" binding:"required"`
			AttestationObject string   `json:"attestationObject" binding:"required"`
			Transports        []string `json:"transports"`
		} `json:"response" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	uid := c.GetString("userId")
	ch, ok := s.webauthn.Consume(strings.TrimSpace(req.ChallengeID), "register")
	if !ok || ch.UserID != uid {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_challenge_exp")})
		return
	}

	att, err := crypto.VerifyWebAuthnRegistration(
		req.Response.ClientDataJSON,
		req.Response.AttestationObject,
		ch.Challenge,
		ch.RPID,
		ch.Origin,
	)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_verify_failed")})
		return
	}

	if _, err := s.store.GetPasskeyByCredentialID(att.CredentialID); err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": tr(c, "auth.passkey_duplicate")})
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 80 {
		name = name[:80]
	}

	// Filter transports to known WebAuthn tokens
	var cleanTransports []string
	for _, trVal := range req.Response.Transports {
		switch trVal {
		case "internal", "hybrid", "usb", "nfc", "ble", "smart-card":
			cleanTransports = append(cleanTransports, trVal)
		}
	}

	pk := &model.Passkey{
		ID:             uuid.NewString(),
		UserID:         uid,
		Name:           name,
		CredentialID:   att.CredentialID,
		PublicKeyDER:   att.PublicKeyDER,
		Alg:            att.Alg,
		AAGUID:         att.AAGUID,
		SignCount:      att.SignCount,
		Transports:     cleanTransports,
		BackupEligible: att.BackupEligible,
		BackupState:    att.BackupState,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.store.CreatePasskey(pk); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.recordAudit(c, "auth.passkey_register", "user", c.GetString("username"), gin.H{"name": pk.Name, "alg": pk.Alg}, "success")
	c.JSON(http.StatusCreated, pk)
}

func (s *Server) handleRenamePasskey(c *gin.Context) {
	var req struct {
		Name string `json:"name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid passkey name"})
		return
	}
	if err := s.store.RenamePasskey(c.Param("id"), c.GetString("userId"), name); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "auth.passkey_not_found")})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleUpdatePasskeyPolicy(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		PasskeyOnly bool   `json:"passkeyOnly"`
		Password    string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	uid := c.GetString("userId")
	curUser, err := s.store.GetUserByID(uid)
	if err != nil || !crypto.CheckPassword(curUser.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)

	if req.PasskeyOnly {
		cnt, err := s.store.CountPasskeysByUser(uid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if cnt < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_only_need_one")})
			return
		}
	}

	newVer, err := s.store.SetUserPasskeyOnly(uid, req.PasskeyOnly)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.store.RevokeAllUserRefreshSessions(uid)
	if s.tokenVers != nil {
		s.tokenVers.Set(uid, newVer)
	}
	u, err := s.store.GetUserByID(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	freshToken, err := s.issueSessionPair(c, u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.passkey_policy", "user", u.Username, gin.H{"passkeyOnly": req.PasskeyOnly}, "success")
	c.JSON(http.StatusOK, gin.H{
		"ok":    true,
		"token": freshToken,
		"user":  u,
	})
}

func (s *Server) handleDeletePasskey(c *gin.Context) {
	clientIP := c.ClientIP()
	actorName := c.GetString("username")
	if !s.allowAuthAttempt(clientIP, actorName) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}
	var req struct {
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id := c.Param("id")
	uid := c.GetString("userId")
	u, err := s.store.GetUserByID(uid)
	if err != nil || !crypto.CheckPassword(u.PasswordHash, req.Password) {
		s.recordAuthFailure(clientIP, actorName)
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.old_password_wrong")})
		return
	}
	s.resetAuthLimit(clientIP, actorName)
	if u.PasskeyOnly {
		if cnt, err := s.store.CountPasskeysByUser(uid); err == nil && cnt <= 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_delete_last")})
			return
		}
	}
	if err := s.store.DeletePasskey(id, uid); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "auth.passkey_not_found")})
		return
	}
	s.recordAudit(c, "auth.passkey_delete", "user", c.GetString("username"), gin.H{"passkeyId": id}, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handlePasskeyLoginBegin(c *gin.Context) {
	clientIP := c.ClientIP()
	var req struct {
		Username string `json:"username"`
	}
	_ = c.ShouldBindJSON(&req)
	username := strings.TrimSpace(req.Username)

	if !s.allowAuthAttempt(clientIP, username) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}

	rpID, origin, err := s.resolveRequestRP(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "auth.passkey_rp_invalid")})
		return
	}

	challengeB64, err := randomChallengeB64()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Always use discoverable-credential flow without returning allowCredentials so unauthenticated
	// callers cannot enumerate which usernames exist or have Passkeys enrolled.
	challengeID, err := s.webauthn.Create("login", "", challengeB64, rpID, origin, 5*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	pubKeyOpts := gin.H{
		"challenge":        challengeB64,
		"rpId":             rpID,
		"timeout":          60000,
		"userVerification": "preferred",
	}

	c.JSON(http.StatusOK, gin.H{
		"challengeId": challengeID,
		"publicKey":   pubKeyOpts,
	})
}

func (s *Server) handlePasskeyLoginFinish(c *gin.Context) {
	clientIP := c.ClientIP()
	if !s.allowAuthAttempt(clientIP, "") {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}

	var req struct {
		ChallengeID string `json:"challengeId" binding:"required"`
		ID          string `json:"id"`
		RawID       string `json:"rawId" binding:"required"`
		Response    struct {
			ClientDataJSON    string `json:"clientDataJSON" binding:"required"`
			AuthenticatorData string `json:"authenticatorData" binding:"required"`
			Signature         string `json:"signature" binding:"required"`
			UserHandle        string `json:"userHandle"`
		} `json:"response" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ch, ok := s.webauthn.Consume(strings.TrimSpace(req.ChallengeID), "login")
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.passkey_challenge_exp")})
		return
	}

	credID := strings.TrimRight(strings.TrimSpace(req.RawID), "=")
	pk, err := s.store.GetPasskeyByCredentialID(credID)
	if err != nil {
		s.recordAuthFailure(clientIP, "")
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.passkey_not_found")})
		return
	}

	if ch.UserID != "" && pk.UserID != ch.UserID {
		s.recordAuthFailure(clientIP, "")
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.passkey_verify_failed")})
		return
	}

	user, err := s.store.GetUserByID(pk.UserID)
	if err != nil {
		s.recordAuthFailure(clientIP, "")
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.user_not_found")})
		return
	}
	if !s.allowAuthAttempt(clientIP, user.Username) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": tr(c, "auth.rate_limited")})
		return
	}

	if strings.TrimSpace(req.Response.UserHandle) != "" {
		uhBytes, decErr := crypto.DecodeBase64URL(req.Response.UserHandle)
		if decErr != nil || string(uhBytes) != user.ID {
			s.recordAuthFailure(clientIP, user.Username)
			c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.passkey_verify_failed")})
			return
		}
	}

	verified, err := crypto.VerifyWebAuthnAssertion(
		req.Response.ClientDataJSON,
		req.Response.AuthenticatorData,
		req.Response.Signature,
		pk.PublicKeyDER,
		pk.Alg,
		pk.SignCount,
		ch.Challenge,
		ch.RPID,
		ch.Origin,
	)
	if err != nil {
		s.recordAuthFailure(clientIP, user.Username)
		_ = s.store.InsertAuditLog(&model.AuditLog{
			UserID:        user.ID,
			Username:      user.Username,
			Action:        "auth.login_passkey",
			TargetType:    "user",
			TargetSummary: pk.Name,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.passkey_verify_failed")})
		return
	}

	_ = s.store.UpdatePasskeyUsage(pk.ID, verified.SignCount, verified.BackupState, time.Now().UTC())
	s.resetAuthLimit(clientIP, user.Username)

	token, err := s.issueSessionPair(c, user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        user.ID,
		Username:      user.Username,
		Action:        "auth.login_passkey",
		TargetType:    "user",
		TargetSummary: pk.Name,
		ClientIP:      clientIP,
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token": token,
		"user":  user,
	})
}
