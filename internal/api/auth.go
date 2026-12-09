package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/model"
)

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
		c.JSON(http.StatusConflict, gin.H{"error": "WebOps is already initialized"})
		return
	}

	var req struct {
		Username          string `json:"username" binding:"required"`
		Password          string `json:"password" binding:"required"`
		GenerateDefaultKey bool  `json:"generateDefaultKey"`
		DefaultClusterName string `json:"defaultClusterName"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 2 || len(req.Password) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username must be >= 2 chars and password >= 6 chars"})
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
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateUser(user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	clusterName := strings.TrimSpace(req.DefaultClusterName)
	if clusterName == "" {
		clusterName = "默认集群"
	}
	_ = s.store.CreateCluster(&model.Cluster{
		ID:          uuid.NewString(),
		Name:        clusterName,
		Description: "默认服务器分组",
		Tags:        []string{"default"},
		CreatedAt:   time.Now().UTC(),
	})

	var createdKey *model.SSHKey
	if req.GenerateDefaultKey {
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
		TargetSummary: "初始化 WebOps 控制节点",
		ClientIP:      c.ClientIP(),
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token":      token,
		"user":       user,
		"defaultKey": createdKey,
	})
}

func (s *Server) handleLogin(c *gin.Context) {
	clientIP := c.ClientIP()
	if s.loginLimiter != nil && !s.loginLimiter.Allow(clientIP) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "登录失败次数过多，请 5 分钟后再试"})
		return
	}
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user, err := s.store.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil || !crypto.CheckPassword(user.PasswordHash, req.Password) {
		if s.loginLimiter != nil {
			s.loginLimiter.RecordFailure(clientIP)
		}
		_ = s.store.InsertAuditLog(&model.AuditLog{
			Username:      req.Username,
			Action:        "auth.login",
			TargetType:    "user",
			TargetSummary: req.Username,
			ClientIP:      clientIP,
			Status:        "failed",
			CreatedAt:     time.Now().UTC(),
		})
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}
	if s.loginLimiter != nil {
		s.loginLimiter.Reset(clientIP)
	}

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
		ClientIP:      c.ClientIP(),
		Status:        "success",
		CreatedAt:     time.Now().UTC(),
	})

	c.JSON(http.StatusOK, gin.H{
		"token": token,
		"user":  user,
	})
}

func (s *Server) handleMe(c *gin.Context) {
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user not found"})
		return
	}
	c.JSON(http.StatusOK, u)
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
	if len(req.NewPassword) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新密码长度不能少于 6 位"})
		return
	}
	u, err := s.store.GetUserByID(c.GetString("userId"))
	if err != nil || !crypto.CheckPassword(u.PasswordHash, req.OldPassword) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "原密码不正确"})
		return
	}
	hash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.store.UpdateUserPassword(u.ID, hash); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "auth.change_password", "user", u.Username, nil, "success")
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
		c.JSON(http.StatusForbidden, gin.H{"error": "仅管理员可创建用户"})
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
	if req.Role == "" {
		req.Role = "operator"
	}
	switch req.Role {
	case "admin", "operator", "viewer":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid role: must be admin, operator, or viewer"})
		return
	}
	if len(req.Password) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "密码长度不能少于 6 位"})
		return
	}
	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := &model.User{
		ID:           uuid.NewString(),
		Username:     strings.TrimSpace(req.Username),
		PasswordHash: hash,
		Role:         req.Role,
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateUser(u); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "user.create", "user", u.Username, gin.H{"role": u.Role}, "success")
	c.JSON(http.StatusCreated, u)
}
