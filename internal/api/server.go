package api

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"

	"webops/internal/ai"
	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/embed"
	"webops/internal/model"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

type Server struct {
	cfg         *config.Config
	store       *db.Store
	vault       *crypto.Vault
	sshMgr      *sshmgr.Manager
	monitor     *monitor.Scheduler
	aiEngine    *ai.Engine
	taskHub     *sshmgr.TaskHub
	transferHub *sshmgr.TransferHub
	upgrader    websocket.Upgrader
}

func NewServer(
	cfg *config.Config,
	store *db.Store,
	vault *crypto.Vault,
	sshMgr *sshmgr.Manager,
	mon *monitor.Scheduler,
) *Server {
	return &Server{
		cfg:         cfg,
		store:       store,
		vault:       vault,
		sshMgr:      sshMgr,
		monitor:     mon,
		aiEngine:    ai.NewEngine(store, cfg.DataDir),
		taskHub:     sshmgr.NewTaskHub(),
		transferHub: sshmgr.NewTransferHub(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  8192,
			WriteBufferSize: 8192,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
	}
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
	r.Use(gin.Recovery())
	r.Use(corsMiddleware())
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

		authed := api.Group("")
		authed.Use(s.authMiddleware())
		{
			// Auth & Users
			authed.GET("/auth/me", s.handleMe)
			authed.POST("/auth/password", s.handleChangePassword)
			authed.GET("/users", s.handleListUsers)
			authed.POST("/users", s.handleCreateUser)

			// Clusters
			authed.GET("/clusters", s.handleListClusters)
			authed.POST("/clusters", s.handleCreateCluster)
			authed.PUT("/clusters/:id", s.handleUpdateCluster)
			authed.DELETE("/clusters/:id", s.handleDeleteCluster)

			// Hosts
			authed.GET("/hosts", s.handleListHosts)
			authed.POST("/hosts", s.handleCreateHost)
			authed.POST("/hosts/batch-import", s.handleBatchImportHosts)
			authed.POST("/hosts/test-connection", s.handleTestAdHocHost)
			authed.GET("/hosts/:id", s.handleGetHost)
			authed.PUT("/hosts/:id", s.handleUpdateHost)
			authed.DELETE("/hosts/:id", s.handleDeleteHost)
			authed.POST("/hosts/:id/test", s.handleTestHost)
			authed.POST("/hosts/:id/trust-hostkey", s.handleTrustHostKey)
			authed.GET("/hosts/:id/services", s.handleListServices)
			authed.POST("/hosts/:id/services/:name/:action", s.handleControlService)

			// SSH Keys & Cluster Mesh
			authed.GET("/ssh-keys", s.handleListSSHKeys)
			authed.POST("/ssh-keys", s.handleImportSSHKey)
			authed.POST("/ssh-keys/generate", s.handleGenerateSSHKey)
			authed.DELETE("/ssh-keys/:id", s.handleDeleteSSHKey)
			authed.POST("/ssh-keys/:id/distribute", s.handleDistributeSSHKey)
			authed.POST("/ssh-keys/cluster-mesh", s.handleClusterMesh)

			// Terminal WS & Command History
			authed.GET("/ws/terminal/:hostId", s.handleTerminalWS)
			authed.GET("/terminal/history", s.handleListTerminalHistory)
			authed.POST("/terminal/history", s.handleAddTerminalHistory)
			authed.DELETE("/terminal/history/:id", s.handleDeleteTerminalHistory)
			authed.DELETE("/terminal/history", s.handleClearTerminalHistory)

			// AI Assistant (Ollama + OpenAI-compatible)
			authed.GET("/ai/status", s.handleAIStatus)
			authed.PUT("/ai/config", s.handleUpdateAIConfig)
			authed.POST("/ai/chat", s.handleAIChat)
			authed.POST("/ai/compact", s.handleAICompact)
			authed.POST("/ai/pull", s.handleAIPullModel)
			authed.POST("/ai/bootstrap", s.handleAIBootstrap)

			// Single-host SFTP Files
			authed.GET("/files/:hostId/list", s.handleListFiles)
			authed.GET("/files/:hostId/read", s.handleReadFile)
			authed.PUT("/files/:hostId/write", s.handleWriteFile)
			authed.GET("/files/:hostId/download", s.handleDownloadFile)
			authed.POST("/files/:hostId/download-archive", s.handleDownloadArchive)
			authed.POST("/files/:hostId/upload", s.handleUploadSingleFile)
			authed.POST("/files/:hostId/mkdir", s.handleMkdir)
			authed.POST("/files/:hostId/rename", s.handleRenameFile)
			authed.DELETE("/files/:hostId/remove", s.handleRemoveFile)
			authed.POST("/files/:hostId/chmod", s.handleChmodFile)

			// Multi-host Sync File Upload / Download / Transfers (Chunked Resumable + Relay + Control)
			authed.POST("/transfers/init", s.handleInitResumableTransfer)
			authed.PUT("/transfers/:id/chunk", s.handleUploadTransferChunk)
			authed.GET("/transfers/:id/upload-state", s.handleGetTransferUploadState)
			authed.POST("/transfers/:id/start", s.handleStartTransfer)
			authed.POST("/transfers/:id/pause", s.handlePauseTransfer)
			authed.POST("/transfers/:id/resume", s.handleResumeTransfer)
			authed.POST("/transfers/:id/stop", s.handleStopTransfer)
			authed.POST("/transfers/upload", s.handleMultiHostUpload)
			authed.POST("/transfers/download", s.handleMultiHostDownload)
			authed.GET("/transfers", s.handleListTransfers)
			authed.GET("/transfers/:id", s.handleGetTransfer)
			authed.DELETE("/transfers/:id", s.handleDeleteTransfer)
			authed.POST("/transfers/:id/retry", s.handleRetryTransfer)
			authed.GET("/ws/transfers/:id", s.handleTransferWS)

			// Monitoring
			authed.GET("/monitor/overview", s.handleMonitorOverview)
			authed.POST("/monitor/refresh", s.handleMonitorRefresh)
			authed.GET("/monitor/hosts/:id/history", s.handleHostMetricHistory)
			authed.GET("/ws/monitor", s.handleMonitorWS)

			// Playbooks & Batch Tasks
			authed.GET("/playbooks", s.handleListPlaybooks)
			authed.POST("/playbooks", s.handleCreatePlaybook)
			authed.PUT("/playbooks/:id", s.handleUpdatePlaybook)
			authed.DELETE("/playbooks/:id", s.handleDeletePlaybook)

			authed.POST("/tasks/exec", s.handleExecTask)
			authed.GET("/tasks", s.handleListTasks)
			authed.DELETE("/tasks", s.handleClearTasks)
			authed.GET("/tasks/:id", s.handleGetTask)
			authed.DELETE("/tasks/:id", s.handleDeleteTask)
			authed.GET("/ws/tasks/:id", s.handleTaskWS)

			// Audit Logs
			authed.GET("/audit-logs", s.handleListAuditLogs)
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
					c.JSON(http.StatusNotFound, gin.H{"error": "API endpoint not found"})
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

func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept-Language")
		c.Header("Access-Control-Expose-Headers", "Content-Disposition, Content-Length")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

type authClaims struct {
	UserID   string `json:"uid"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func (s *Server) signToken(u *model.User) (string, error) {
	claims := authClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(72 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(s.cfg.JWTSecret)
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawToken := ""
		authHeader := c.GetHeader("Authorization")
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			rawToken = strings.TrimSpace(authHeader[7:])
		}
		if rawToken == "" {
			rawToken = c.Query("token")
		}
		if rawToken == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization token"})
			return
		}

		claims := &authClaims{}
		tok, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
			return s.cfg.JWTSecret, nil
		})
		if err != nil || !tok.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		c.Set("userId", claims.UserID)
		c.Set("username", claims.Username)
		c.Set("role", claims.Role)
		c.Next()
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
