package api

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"webops/internal/ai"
	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/embed"
	"webops/internal/firewall"
	"webops/internal/i18n"
	"webops/internal/middleware"
	"webops/internal/model"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	window   time.Duration
	maxFails int
}

func newLoginRateLimiter(window time.Duration, maxFails int) *loginRateLimiter {
	return &loginRateLimiter{
		attempts: make(map[string][]time.Time),
		window:   window,
		maxFails: maxFails,
	}
}

func (l *loginRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	list := l.attempts[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, ip)
		return true
	}
	l.attempts[ip] = kept
	return len(kept) < l.maxFails
}

func (l *loginRateLimiter) RecordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	// Periodically prune map if large
	if len(l.attempts) > 1000 {
		for k, v := range l.attempts {
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(l.attempts, k)
			}
		}
	}
	l.attempts[ip] = append(l.attempts[ip], now)
}

func (l *loginRateLimiter) Reset(ip string) {
	l.mu.Lock()
	delete(l.attempts, ip)
	l.mu.Unlock()
}

type Server struct {
	cfg          *config.Config
	store        *db.Store
	vault        *crypto.Vault
	sshMgr       *sshmgr.Manager
	fwMgr        *firewall.Manager
	mwMgr        *middleware.Manager
	monitor      *monitor.Scheduler
	aiEngine     *ai.Engine
	taskHub      *sshmgr.TaskHub
	transferHub  *sshmgr.TransferHub
	loginLimiter *loginRateLimiter
	tokenVers    *tokenVersionCache
	jtiRevoked   *jtiBlacklist
	tickets      *oneTimeTicketStore
	mfaState     *mfaStateStore
	webauthn     *webauthnStateStore
	upgrader     websocket.Upgrader
}

func NewServer(
	cfg *config.Config,
	store *db.Store,
	vault *crypto.Vault,
	sshMgr *sshmgr.Manager,
	mon *monitor.Scheduler,
) *Server {
	initialRevoked, _ := store.LoadActiveRevokedJTIs()
	s := &Server{
		cfg:          cfg,
		store:        store,
		vault:        vault,
		sshMgr:       sshMgr,
		fwMgr:        firewall.NewManager(store, sshMgr),
		mwMgr:        middleware.NewManager(store, vault, sshMgr),
		monitor:      mon,
		aiEngine:     ai.NewEngine(store, cfg.DataDir),
		taskHub:      sshmgr.NewTaskHub(),
		transferHub:  sshmgr.NewTransferHub(),
		loginLimiter: newLoginRateLimiter(5*time.Minute, 10),
		tokenVers:    newTokenVersionCache(5 * time.Second),
		jtiRevoked:   newJTIBlacklist(initialRevoked),
		tickets:      newOneTimeTicketStore(30 * time.Second),
		mfaState:     newMFAStateStore(),
		webauthn:     newWebAuthnStateStore(),
	}
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
		CheckOrigin:     s.isAllowedOrigin,
	}
	return s
}

func (s *Server) isAllowedOrigin(r *http.Request) bool {
	if s.cfg.DevMode {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	normalized := strings.TrimRight(origin, "/")
	for _, allowed := range s.cfg.AllowedOrigins {
		if strings.EqualFold(normalized, allowed) {
			return true
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (s *Server) StartBackgroundAI() {
	s.aiEngine.StartManagedOllamaIfPresent()
}

func (s *Server) Close() {
	s.aiEngine.Close()
}

func (s *Server) Router() *gin.Engine {
	if !s.cfg.DevMode {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	if len(s.cfg.TrustedProxies) > 0 {
		_ = r.SetTrustedProxies(s.cfg.TrustedProxies)
	} else {
		// Do not trust spoofable X-Forwarded-For headers unless explicitly configured
		_ = r.SetTrustedProxies(nil)
	}
	r.Use(gin.Recovery())
	r.Use(s.securityHeadersMiddleware())
	r.Use(s.corsMiddleware())
	r.Use(localeMiddleware())
	r.Use(apiBodyLimitMiddleware(4 << 20)) // 4 MiB default cap on non-upload API payloads
	// Allow large file uploads (streamed to disk)
	r.MaxMultipartMemory = 32 << 20 // 32MB in memory, rest spills to temp files

	api := r.Group("/api")
	{
		api.GET("/health", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"status": "ok", "time": time.Now().UTC()})
		})
		api.GET("/setup/status", s.handleSetupStatus)
		api.POST("/setup/init", s.handleSetupInit)
		api.POST("/auth/login", s.handleLogin)
		api.POST("/auth/login/2fa", s.handleLogin2FA)
		api.POST("/auth/refresh", s.handleRefreshSession)
		api.POST("/auth/logout", s.handleLogout)
		api.POST("/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
		api.POST("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)

		authed := api.Group("")
		authed.Use(s.authMiddleware())
		{
			op := authed.Group("")
			op.Use(requireRole("admin", "operator"))

			adminOnly := authed.Group("")
			adminOnly.Use(requireRole("admin"))

			// Auth & Users
			authed.GET("/auth/me", s.handleMe)
			authed.POST("/auth/password", s.handleChangePassword)
			authed.POST("/auth/logout-all", s.handleLogoutAll)
			authed.POST("/auth/ticket", s.handleIssueTicket)
			authed.POST("/auth/2fa/setup", s.handle2FASetup)
			authed.POST("/auth/2fa/enable", s.handle2FAEnable)
			authed.POST("/auth/2fa/disable", s.handle2FADisable)
			authed.POST("/auth/2fa/regenerate-recovery", s.handle2FARegenerateRecovery)
			authed.GET("/auth/passkeys", s.handleListPasskeys)
			authed.PUT("/auth/passkeys/policy", s.handleUpdatePasskeyPolicy)
			authed.POST("/auth/passkeys/register/begin", s.handlePasskeyRegisterBegin)
			authed.POST("/auth/passkeys/register/finish", s.handlePasskeyRegisterFinish)
			authed.PATCH("/auth/passkeys/:id", s.handleRenamePasskey)
			authed.DELETE("/auth/passkeys/:id", s.handleDeletePasskey)
			authed.GET("/users", s.handleListUsers)
			adminOnly.POST("/users", s.handleCreateUser)
			adminOnly.POST("/users/:id/reset-2fa", s.handleAdminResetUser2FA)

			// Clusters (read for all authed; write for operator/admin)
			authed.GET("/clusters", s.handleListClusters)
			op.POST("/clusters", s.handleCreateCluster)
			op.PUT("/clusters/:id", s.handleUpdateCluster)
			op.DELETE("/clusters/:id", s.handleDeleteCluster)

			// Hosts (read for all authed; write/service-control for operator/admin; hostkey reset for admin)
			authed.GET("/hosts", s.handleListHosts)
			authed.GET("/hosts/:id", s.handleGetHost)
			authed.GET("/hosts/:id/services", s.handleListServices)
			op.POST("/hosts", s.handleCreateHost)
			op.POST("/hosts/batch-import", s.handleBatchImportHosts)
			op.POST("/hosts/test-connection", s.handleTestAdHocHost)
			op.PUT("/hosts/:id", s.handleUpdateHost)
			op.DELETE("/hosts/:id", s.handleDeleteHost)
			op.POST("/hosts/:id/test", s.handleTestHost)
			op.POST("/hosts/:id/services/:name/:action", s.handleControlService)
			adminOnly.POST("/hosts/enroll-local", s.handleEnrollLocalHost)
			adminOnly.POST("/hosts/:id/trust-hostkey", s.handleTrustHostKey)

			// SSH Keys & Cluster Mesh (list for authed; mutations/distribution/mesh for admin)
			authed.GET("/ssh-keys", s.handleListSSHKeys)
			adminOnly.POST("/ssh-keys", s.handleImportSSHKey)
			adminOnly.POST("/ssh-keys/generate", s.handleGenerateSSHKey)
			adminOnly.DELETE("/ssh-keys/:id", s.handleDeleteSSHKey)
			adminOnly.POST("/ssh-keys/:id/distribute", s.handleDistributeSSHKey)
			adminOnly.POST("/ssh-keys/cluster-mesh", s.handleClusterMesh)

			// Terminal WS & Command History
			authed.GET("/terminal/history", s.handleListTerminalHistory)
			op.GET("/ws/terminal/:hostId", s.handleTerminalWS)
			op.POST("/terminal/history", s.handleAddTerminalHistory)
			op.DELETE("/terminal/history/:id", s.handleDeleteTerminalHistory)
			op.DELETE("/terminal/history", s.handleClearTerminalHistory)

			// AI Assistant (status for authed; chat/compact for operator/admin; config/bootstrap/pull for admin)
			authed.GET("/ai/status", s.handleAIStatus)
			op.POST("/ai/chat", s.handleAIChat)
			op.POST("/ai/compact", s.handleAICompact)
			adminOnly.PUT("/ai/config", s.handleUpdateAIConfig)
			adminOnly.POST("/ai/pull", s.handleAIPullModel)
			adminOnly.POST("/ai/bootstrap", s.handleAIBootstrap)

			// Single-host SFTP Files (read/download for authed; mutations for operator/admin)
			authed.GET("/files/:hostId/list", s.handleListFiles)
			authed.GET("/files/:hostId/read", s.handleReadFile)
			authed.GET("/files/:hostId/download", s.handleDownloadFile)
			authed.POST("/files/:hostId/download-archive", s.handleDownloadArchive)
			op.PUT("/files/:hostId/write", s.handleWriteFile)
			op.POST("/files/:hostId/upload", s.handleUploadSingleFile)
			op.POST("/files/:hostId/mkdir", s.handleMkdir)
			op.POST("/files/:hostId/rename", s.handleRenameFile)
			op.DELETE("/files/:hostId/remove", s.handleRemoveFile)
			op.POST("/files/:hostId/chmod", s.handleChmodFile)

			// Multi-host Sync File Upload / Download / Transfers
			authed.GET("/transfers", s.handleListTransfers)
			authed.GET("/transfers/:id", s.handleGetTransfer)
			authed.GET("/transfers/:id/upload-state", s.handleGetTransferUploadState)
			authed.GET("/ws/transfers/:id", s.handleTransferWS)
			authed.POST("/transfers/download", s.handleMultiHostDownload)
			op.POST("/transfers/init", s.handleInitResumableTransfer)
			op.PUT("/transfers/:id/chunk", s.handleUploadTransferChunk)
			op.POST("/transfers/:id/start", s.handleStartTransfer)
			op.POST("/transfers/:id/pause", s.handlePauseTransfer)
			op.POST("/transfers/:id/resume", s.handleResumeTransfer)
			op.POST("/transfers/:id/stop", s.handleStopTransfer)
			op.POST("/transfers/upload", s.handleMultiHostUpload)
			op.DELETE("/transfers/:id", s.handleDeleteTransfer)
			op.POST("/transfers/:id/retry", s.handleRetryTransfer)

			// Monitoring
			authed.GET("/monitor/overview", s.handleMonitorOverview)
			authed.GET("/monitor/hosts/:id/history", s.handleHostMetricHistory)
			authed.GET("/ws/monitor", s.handleMonitorWS)
			op.POST("/monitor/refresh", s.handleMonitorRefresh)

			// Playbooks & Batch Tasks
			authed.GET("/playbooks", s.handleListPlaybooks)
			authed.GET("/tasks", s.handleListTasks)
			authed.GET("/tasks/:id", s.handleGetTask)
			authed.GET("/ws/tasks/:id", s.handleTaskWS)
			op.POST("/playbooks", s.handleCreatePlaybook)
			op.PUT("/playbooks/:id", s.handleUpdatePlaybook)
			op.DELETE("/playbooks/:id", s.handleDeletePlaybook)
			op.POST("/tasks/exec", s.handleExecTask)
			op.DELETE("/tasks", s.handleClearTasks)
			op.DELETE("/tasks/:id", s.handleDeleteTask)

			// Audit Logs
			authed.GET("/audit-logs", s.handleListAuditLogs)

			// Network & Firewall Management
			authed.GET("/network/:hostId/overview", s.handleNetworkOverview)
			authed.GET("/network/:hostId/firewall", s.handleGetFirewall)
			authed.GET("/network/:hostId/firewall/versions", s.handleListFirewallVersions)
			authed.GET("/network/:hostId/firewall/diff", s.handleDiffFirewallVersions)
			authed.POST("/network/:hostId/firewall/simulate", s.handleSimulatePacket)
			op.POST("/network/:hostId/firewall/apply", s.handleApplyFirewall)
			op.POST("/network/:hostId/firewall/confirm", s.handleConfirmFirewall)
			op.POST("/network/:hostId/firewall/rollback", s.handleRollbackFirewall)
			op.POST("/network/:hostId/firewall/versions", s.handleCreateFirewallVersion)
			op.POST("/network/:hostId/firewall/versions/:versionId/switch", s.handleSwitchFirewallVersion)
			op.DELETE("/network/:hostId/firewall/versions/:versionId", s.handleDeleteFirewallVersion)
			op.POST("/network/connectivity-matrix", s.handleConnectivityMatrix)

			// Middleware & Database Studio (SSH-CLI Orchestration)
			authed.GET("/mw/discover", s.handleMWDiscover)
			authed.GET("/mw/discovery-config", s.handleMWGetDiscoveryConfig)
			op.PUT("/mw/discovery-config", s.handleMWUpdateDiscoveryConfig)
			op.POST("/mw/discovery-config/reset", s.handleMWResetDiscoveryConfig)
			authed.GET("/mw/connections", s.handleMWListConnections)
			op.POST("/mw/connections", s.handleMWCreateConnection)
			op.PUT("/mw/connections/:id", s.handleMWUpdateConnection)
			op.PATCH("/mw/connections/:id/cli-path", s.handleMWPatchCLIPath)
			op.DELETE("/mw/connections/:id", s.handleMWDeleteConnection)
			op.POST("/mw/connections/test", s.handleMWTestAdHoc)
			authed.POST("/mw/connections/:id/test", s.handleMWTestSaved)

			authed.GET("/mw/connections/:id/history", s.handleMWListHistory)
			op.DELETE("/mw/connections/:id/history", s.handleMWClearHistory)
			authed.GET("/mw/connections/:id/saved-queries", s.handleMWListSavedQueries)
			op.POST("/mw/connections/:id/saved-queries", s.handleMWSaveQuery)
			op.DELETE("/mw/saved-queries/:queryId", s.handleMWDeleteSavedQuery)

			// SQL Studio
			authed.GET("/mw/sql/:id/databases", s.handleSQLDatabases)
			authed.GET("/mw/sql/:id/tables", s.handleSQLTables)
			authed.GET("/mw/sql/:id/table-detail", s.handleSQLTableDetail)
			authed.POST("/mw/sql/:id/query", s.handleSQLQuery)
			authed.POST("/mw/sql/:id/export", s.handleSQLExport)
			op.POST("/mw/sql/:id/import", s.handleSQLImport)

			// Redis Studio
			authed.GET("/mw/redis/:id/scan", s.handleRedisScan)
			authed.GET("/mw/redis/:id/key", s.handleRedisGetKey)
			op.POST("/mw/redis/:id/key", s.handleRedisMutateKey)
			op.DELETE("/mw/redis/:id/keys", s.handleRedisDeleteKeys)
			authed.POST("/mw/redis/:id/command", s.handleRedisCommand)
			authed.GET("/mw/redis/:id/info", s.handleRedisInfo)
			authed.GET("/mw/redis/:id/export", s.handleRedisExport)
			op.POST("/mw/redis/:id/import", s.handleRedisImport)

			// Kafka Studio
			authed.GET("/mw/kafka/:id/cluster", s.handleKafkaCluster)
			authed.GET("/mw/kafka/:id/topics", s.handleKafkaListTopics)
			authed.GET("/mw/kafka/:id/topics/:topic", s.handleKafkaTopicDetail)
			op.POST("/mw/kafka/:id/topics", s.handleKafkaCreateTopic)
			op.PUT("/mw/kafka/:id/topics/:topic", s.handleKafkaAlterTopic)
			op.DELETE("/mw/kafka/:id/topics/:topic", s.handleKafkaDeleteTopic)
			authed.GET("/mw/kafka/:id/groups", s.handleKafkaListGroups)
			authed.GET("/mw/kafka/:id/groups/:group", s.handleKafkaDescribeGroup)
			op.POST("/mw/kafka/:id/groups/:group/reset-offsets", s.handleKafkaResetOffsets)
			authed.POST("/mw/kafka/:id/messages/query", s.handleKafkaQueryMessages)
			op.POST("/mw/kafka/:id/messages/produce", s.handleKafkaProduceMessages)
			op.POST("/mw/kafka/:id/benchmark", s.handleKafkaBenchmark)
			authed.GET("/ws/mw/kafka/:id/tail", s.handleKafkaLiveTailWS)
		}
	}

	// Serve embedded frontend SPA for non-API routes
	if !s.cfg.DevMode {
		distFS, err := embed.DistFS()
		if err == nil {
			fileServer := http.FileServer(http.FS(distFS))
			r.NoRoute(func(c *gin.Context) {
				reqPath := c.Request.URL.Path
				if strings.HasPrefix(reqPath, "/api/") {
					c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "api.not_found")})
					return
				}
				clean := strings.TrimPrefix(reqPath, "/")
				if clean != "" {
					if f, err := distFS.Open(clean); err == nil {
						_ = f.Close()
						fileServer.ServeHTTP(c.Writer, c.Request)
						return
					}
				}
				indexBytes, err := fs.ReadFile(distFS, "index.html")
				if err != nil {
					c.String(http.StatusOK, "WebOps backend running. Build frontend with `make build` to enable embedded Web UI.")
					return
				}
				c.Data(http.StatusOK, "text/html; charset=utf-8", indexBytes)
			})
		}
	}

	return r
}

func (s *Server) securityHeadersMiddleware() gin.HandlerFunc {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	enableHSTS := s.cfg != nil && s.cfg.TLSEnabled && s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != ""
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		c.Header("Content-Security-Policy", csp)
		if enableHSTS {
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Header("Cache-Control", "no-store")
			c.Header("Pragma", "no-cache")
		}
		c.Next()
	}
}

func apiBodyLimitMiddleware(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		if c.Request.Body != nil && strings.HasPrefix(p, "/api/") {
			// Exempt streaming file upload, chunk transfer, file write, and data import endpoints
			isUpload := strings.HasSuffix(p, "/upload") ||
				strings.HasSuffix(p, "/chunk") ||
				strings.HasSuffix(p, "/import") ||
				strings.HasSuffix(p, "/write")
			if !isUpload {
				c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
			}
		}
		c.Next()
	}
}

func (s *Server) corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin != "" && s.isAllowedOrigin(c.Request) {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Vary", "Origin")
		} else if s.cfg.DevMode {
			c.Header("Access-Control-Allow-Origin", "*")
		}
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept-Language, X-Requested-With")
		c.Header("Access-Control-Expose-Headers", "Content-Disposition, Content-Length")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

func localeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := strings.TrimSpace(c.Query("lang"))
		if raw == "" {
			raw = c.GetHeader("Accept-Language")
		}
		c.Set("lang", i18n.Normalize(raw))
		c.Next()
	}
}

func reqLang(c *gin.Context) string {
	if v := c.GetString("lang"); v != "" {
		return v
	}
	raw := strings.TrimSpace(c.Query("lang"))
	if raw == "" {
		raw = c.GetHeader("Accept-Language")
	}
	return i18n.Normalize(raw)
}

func tr(c *gin.Context, key string, args ...any) string {
	return i18n.T(reqLang(c), key, args...)
}

func requireRole(allowed ...string) gin.HandlerFunc {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, r := range allowed {
		allowedSet[r] = struct{}{}
	}
	return func(c *gin.Context) {
		role := c.GetString("role")
		if _, ok := allowedSet[role]; !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": tr(c, "auth.forbidden")})
			return
		}
		c.Next()
	}
}

const (
	accessCookieName  = "webops_access"
	refreshCookieName = "webops_refresh"
	jwtIssuer         = "webops"
	jwtAudience       = "webops-api"
	maxBearerTokenLen = 4096
)

type authClaims struct {
	UserID       string `json:"uid"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	TokenVersion int    `json:"ver"`
	jwt.RegisteredClaims
}

func (s *Server) accessTokenTTL() time.Duration {
	if s.cfg != nil && s.cfg.JWTTTL > 0 {
		return s.cfg.JWTTTL
	}
	return 15 * time.Minute
}

func (s *Server) refreshTokenTTL() time.Duration {
	if s.cfg != nil && s.cfg.RefreshTTL > 0 {
		return s.cfg.RefreshTTL
	}
	return 7 * 24 * time.Hour
}

func (s *Server) isSecureCookie(c *gin.Context) bool {
	if s.cfg != nil && s.cfg.TLSEnabled {
		return true
	}
	if c.Request.TLS != nil {
		return true
	}
	return strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func (s *Server) setSessionCookies(c *gin.Context, accessToken, refreshToken string) {
	secure := s.isSecureCookie(c)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     accessCookieName,
		Value:    accessToken,
		Path:     "/",
		MaxAge:   int(s.accessTokenTTL().Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	if refreshToken != "" {
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     refreshCookieName,
			Value:    refreshToken,
			Path:     "/api/auth",
			MaxAge:   int(s.refreshTokenTTL().Seconds()),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
	}
}

func (s *Server) clearSessionCookies(c *gin.Context) {
	secure := s.isSecureCookie(c)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     accessCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     "/api/auth",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) verifyCookieCSRF(c *gin.Context) bool {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	// Require custom header that cross-site HTML forms cannot attach without CORS preflight
	if strings.TrimSpace(c.GetHeader("X-Requested-With")) == "" {
		return false
	}
	// If Origin is present, it must match allowed same-origin/configured origins
	if origin := strings.TrimSpace(c.GetHeader("Origin")); origin != "" {
		if !s.isAllowedOrigin(c.Request) {
			return false
		}
	} else if ref := strings.TrimSpace(c.GetHeader("Referer")); ref != "" {
		if u, err := url.Parse(ref); err != nil || !strings.EqualFold(u.Host, c.Request.Host) {
			return false
		}
	}
	return true
}

func (s *Server) signToken(u *model.User) (string, error) {
	ttl := s.accessTokenTTL()
	ver := u.TokenVersion
	if ver < 1 {
		ver = 1
	}
	now := time.Now().UTC()
	claims := authClaims{
		UserID:       u.ID,
		Username:     u.Username,
		Role:         u.Role,
		TokenVersion: ver,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   u.ID,
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.cfg.JWTSecret)
}

func (s *Server) parseAndValidateAccessToken(rawToken string) (*authClaims, int, bool) {
	if rawToken == "" || len(rawToken) > maxBearerTokenLen {
		return nil, 0, false
	}
	claims := &authClaims{}
	tok, err := jwt.ParseWithClaims(
		rawToken,
		claims,
		func(token *jwt.Token) (any, error) {
			return s.cfg.JWTSecret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithAudience(jwtAudience),
		jwt.WithLeeway(15*time.Second),
	)
	if err != nil || !tok.Valid || claims.ID == "" || claims.UserID == "" {
		return nil, 0, false
	}
	if s.jtiRevoked != nil && s.jtiRevoked.IsRevoked(claims.ID) {
		return nil, 0, false
	}
	curVer, err := s.currentTokenVersion(claims.UserID)
	if err != nil || claims.TokenVersion != curVer {
		return nil, 0, false
	}
	return claims, curVer, true
}

func (s *Server) currentTokenVersion(userID string) (int, error) {
	if s.tokenVers != nil {
		if v, ok := s.tokenVers.Get(userID); ok {
			return v, nil
		}
	}
	v, err := s.store.GetUserTokenVersion(userID)
	if err != nil {
		return 0, err
	}
	if s.tokenVers != nil {
		s.tokenVers.Set(userID, v)
	}
	return v, nil
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawToken := ""
		viaCookie := false

		// 1. Authorization: Bearer <jwt> (API / CLI callers)
		authHeader := c.GetHeader("Authorization")
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			rawToken = strings.TrimSpace(authHeader[7:])
		}
		// 2. HttpOnly SameSite=Strict Access Cookie (Browser UI)
		if rawToken == "" {
			if cookie, err := c.Cookie(accessCookieName); err == nil && strings.TrimSpace(cookie) != "" {
				rawToken = strings.TrimSpace(cookie)
				viaCookie = true
			}
		}

		if rawToken != "" {
			if viaCookie && !s.verifyCookieCSRF(c) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": tr(c, "auth.csrf_blocked")})
				return
			}
			claims, curVer, ok := s.parseAndValidateAccessToken(rawToken)
			if !ok {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
				return
			}

			c.Set("userId", claims.UserID)
			c.Set("username", claims.Username)
			c.Set("role", claims.Role)
			c.Set("tokenVersion", curVer)
			c.Set("jti", claims.ID)
			if claims.ExpiresAt != nil {
				c.Set("tokenExp", claims.ExpiresAt.Time)
			}
			c.Next()
			return
		}

		// 3. Short-lived single-use ?ticket= strictly for WS and GET download endpoints
		if ticket := strings.TrimSpace(c.Query("ticket")); ticket != "" && c.Request.Method == http.MethodGet && isTicketEligiblePath(c.Request.URL.Path) {
			entry, ok := s.tickets.Consume(ticket, c.Request.URL.Path)
			if !ok {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
				return
			}
			curVer, err := s.currentTokenVersion(entry.UserID)
			if err != nil || entry.TokenVersion != curVer {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.invalid_token")})
				return
			}
			c.Set("userId", entry.UserID)
			c.Set("username", entry.Username)
			c.Set("role", entry.Role)
			c.Set("tokenVersion", curVer)
			c.Next()
			return
		}

		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": tr(c, "auth.missing_token")})
	}
}

func (s *Server) recordAudit(c *gin.Context, action, targetType, targetSummary string, detail any, status string) {
	detailStr := ""
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil {
			detailStr = string(b)
		}
	}
	_ = s.store.InsertAuditLog(&model.AuditLog{
		UserID:        c.GetString("userId"),
		Username:      c.GetString("username"),
		Action:        action,
		TargetType:    targetType,
		TargetSummary: targetSummary,
		DetailJSON:    detailStr,
		ClientIP:      c.ClientIP(),
		Status:        status,
		CreatedAt:     time.Now().UTC(),
	})
}
