package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"html"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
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
	"webops/internal/docker"
	"webops/internal/embed"
	"webops/internal/firewall"
	"webops/internal/i18n"
	"webops/internal/middleware"
	"webops/internal/model"
	"webops/internal/monitor"
	"webops/internal/netdebug"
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
	netDebug     *netdebug.Manager
	dockerMgr    *docker.Manager
	monitor      *monitor.Scheduler
	perfDiag     *monitor.PerfDiagnostics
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

	setupMu          sync.Mutex
	dockerLogMu      sync.Mutex
	dockerLogPerUser map[string]int
	dockerLogTotal   int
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
		netDebug:     netdebug.NewManager(store, sshMgr, cfg.DataDir),
		dockerMgr:    docker.NewManager(sshMgr, vault),
		monitor:      mon,
		perfDiag:     monitor.NewPerfDiagnostics(sshMgr),
		aiEngine:     ai.NewEngine(store, cfg.DataDir),
		taskHub:      sshmgr.NewTaskHub(),
		transferHub:  sshmgr.NewTransferHub(),
		loginLimiter: newLoginRateLimiter(5*time.Minute, 10),
		tokenVers:    newTokenVersionCache(5 * time.Second),
		jtiRevoked:   newJTIBlacklist(initialRevoked),
		tickets:      newOneTimeTicketStore(30 * time.Second),
		mfaState:         newMFAStateStore(),
		webauthn:         newWebAuthnStateStore(),
		dockerLogPerUser: make(map[string]int),
	}
	s.fwMgr.SetHelperRunner(s.netDebug)
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
		CheckOrigin:     s.isAllowedOrigin,
	}
	return s
}

var safeBasePathRe = regexp.MustCompile(`^/[a-zA-Z0-9._/-]{1,128}$`)

// SanitizeBasePath validates and normalizes a reverse-proxy URL prefix (e.g. "/webops/" -> "/webops").
// Rejects empty/root, path traversal (".."), double slashes, query/fragment, quotes, or control chars.
func SanitizeBasePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return ""
	}
	// If proxy sends comma-separated forwarded prefixes, use the first hop
	if idx := strings.IndexByte(p, ','); idx >= 0 {
		p = strings.TrimSpace(p[:idx])
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return ""
	}
	if !safeBasePathRe.MatchString(p) {
		return ""
	}
	return p
}

// isTrustedProxyPeer returns true only if the direct TCP peer of r is an explicitly configured
// TrustedProxy (IP/CIDR), or — when TrustedProxies is empty — strictly loopback (local same-host
// reverse proxy such as Nginx on 127.0.0.1 / ::1). External untrusted clients can never spoof
// X-Forwarded-* or X-WebOps-Base-Path headers.
func (s *Server) isTrustedProxyPeer(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	peerIP := net.ParseIP(host)
	if peerIP == nil {
		return false
	}
	if s.cfg != nil && len(s.cfg.TrustedProxies) > 0 {
		for _, entry := range s.cfg.TrustedProxies {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if strings.Contains(entry, "/") {
				if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(peerIP) {
					return true
				}
			} else if ip := net.ParseIP(entry); ip != nil && ip.Equal(peerIP) {
				return true
			}
		}
		return false
	}
	return peerIP.IsLoopback()
}

func (s *Server) effectiveHTMLBasePath(c *gin.Context) string {
	if s.cfg != nil {
		if bp := SanitizeBasePath(s.cfg.BasePath); bp != "" {
			return bp
		}
	}
	if s.isTrustedProxyPeer(c.Request) {
		if xfp := SanitizeBasePath(c.GetHeader("X-Forwarded-Prefix")); xfp != "" {
			return xfp
		}
	}
	return ""
}

func (s *Server) effectiveBasePath(c *gin.Context) string {
	if bp := s.effectiveHTMLBasePath(c); bp != "" {
		return bp
	}
	if s.isTrustedProxyPeer(c.Request) {
		if wbp := SanitizeBasePath(c.GetHeader("X-WebOps-Base-Path")); wbp != "" {
			return wbp
		}
	}
	return ""
}

func (s *Server) matchesRequestHost(r *http.Request, candidateHost string) bool {
	if strings.EqualFold(candidateHost, r.Host) {
		return true
	}
	if s.cfg != nil && len(s.cfg.TrustedProxies) > 0 && s.isTrustedProxyPeer(r) {
		if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
			first := strings.TrimSpace(strings.Split(xfh, ",")[0])
			if first != "" && strings.EqualFold(candidateHost, first) {
				return true
			}
		}
	}
	return false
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
	return s.matchesRequestHost(r, u.Host)
}

// Handler returns the root http.Handler wrapping Router() with optional `--base-path` prefix support.
// When BasePath is configured (e.g. "/webops"), BOTH prefixed (`/webops/...`) and proxy-stripped (`/...`)
// requests are handled cleanly, and bare `/webops` redirects to `/webops/` so relative assets resolve properly.
func (s *Server) Handler() http.Handler {
	engine := s.Router()
	bp := ""
	if s.cfg != nil {
		bp = SanitizeBasePath(s.cfg.BasePath)
	}
	if bp == "" {
		return engine
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == bp {
			target := bp + "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, target, http.StatusPermanentRedirect)
			return
		}
		if strings.HasPrefix(p, bp+"/") {
			r2 := r.Clone(r.Context())
			u2 := *r.URL
			u2.Path = strings.TrimPrefix(p, bp)
			if u2.Path == "" {
				u2.Path = "/"
			}
			if u2.RawPath != "" && strings.HasPrefix(u2.RawPath, bp+"/") {
				u2.RawPath = strings.TrimPrefix(u2.RawPath, bp)
			}
			r2.URL = &u2
			engine.ServeHTTP(w, r2)
			return
		}
		engine.ServeHTTP(w, r)
	})
}

func (s *Server) StartBackgroundAI() {
	s.aiEngine.StartManagedOllamaIfPresent()
}

func (s *Server) Close() {
	if s.netDebug != nil {
		s.netDebug.Close()
	}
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
			adminOnly.GET("/users", s.handleListUsers)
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

			// Terminal WS & Command History (operator/admin only; remote history may include sensitive commands)
			op.GET("/terminal/history", s.handleListTerminalHistory)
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

			// Single-host SFTP Files (operator/admin only to prevent viewer reading host secrets)
			op.GET("/files/:hostId/list", s.handleListFiles)
			op.GET("/files/:hostId/read", s.handleReadFile)
			op.GET("/files/:hostId/download", s.handleDownloadFile)
			op.POST("/files/:hostId/download-archive", s.handleDownloadArchive)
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
			op.POST("/transfers/download", s.handleMultiHostDownload)
			op.POST("/transfers/init", s.handleInitResumableTransfer)
			op.PUT("/transfers/:id/chunk", s.handleUploadTransferChunk)
			op.POST("/transfers/:id/start", s.handleStartTransfer)
			op.POST("/transfers/:id/pause", s.handlePauseTransfer)
			op.POST("/transfers/:id/resume", s.handleResumeTransfer)
			op.POST("/transfers/:id/stop", s.handleStopTransfer)
			op.POST("/transfers/upload", s.handleMultiHostUpload)
			op.DELETE("/transfers/:id", s.handleDeleteTransfer)
			op.POST("/transfers/:id/retry", s.handleRetryTransfer)

			// Monitoring & Online High-CPU / Memory Leak Diagnostics
			authed.GET("/monitor/overview", s.handleMonitorOverview)
			authed.GET("/monitor/hosts/:id/history", s.handleHostMetricHistory)
			authed.GET("/monitor/hosts/:id/perf-overview", s.handleHostPerfOverview)
			authed.GET("/monitor/hosts/:id/processes/:pid/detail", s.handleProcessPerfDetail)
			authed.GET("/ws/monitor", s.handleMonitorWS)
			op.POST("/monitor/refresh", s.handleMonitorRefresh)
			op.POST("/monitor/hosts/:id/processes/:pid/profile", s.handleProcessProfile)
			op.POST("/monitor/hosts/:id/processes/:pid/action", s.handleProcessAction)
			op.POST("/monitor/hosts/:id/perf-ai-diagnose", s.handlePerfAIDiagnose)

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

			// Audit Logs (admin only)
			adminOnly.GET("/audit-logs", s.handleListAuditLogs)

			// Docker Container & Network Management (Docker Studio)
			authed.GET("/docker/:hostId/overview", s.handleDockerOverview)
			authed.GET("/docker/:hostId/stats", s.handleDockerStats)
			authed.GET("/docker/:hostId/containers/:id/inspect", s.handleDockerInspectContainer)
			authed.GET("/ws/docker/:hostId/containers/:id/logs", s.handleDockerContainerLogsWS)
			authed.GET("/docker/:hostId/networks", s.handleDockerListNetworks)
			op.GET("/docker/:hostId/containers/:id/files/list", s.handleDockerListFiles)
			op.GET("/docker/:hostId/containers/:id/files/read", s.handleDockerReadFile)
			op.GET("/docker/:hostId/containers/:id/files/download", s.handleDockerDownloadFile)
			op.POST("/docker/:hostId/containers/action", s.handleDockerContainerAction)
			op.PUT("/docker/:hostId/containers/:id/files/write", s.handleDockerWriteFile)
			op.POST("/docker/:hostId/containers/:id/files/upload", s.handleDockerUploadFile)
			op.POST("/docker/:hostId/containers/:id/files/mkdir", s.handleDockerMkdir)
			op.DELETE("/docker/:hostId/containers/:id/files/remove", s.handleDockerRemoveFile)
			op.POST("/docker/:hostId/networks", s.handleDockerCreateNetwork)
			op.DELETE("/docker/:hostId/networks/:name", s.handleDockerRemoveNetwork)
			op.POST("/docker/:hostId/networks/prune", s.handleDockerPruneNetworks)
			op.POST("/docker/:hostId/networks/:name/connect", s.handleDockerConnectNetwork)
			op.POST("/docker/:hostId/networks/:name/disconnect", s.handleDockerDisconnectNetwork)

			// Network & Firewall Management
			authed.GET("/network/:hostId/overview", s.handleNetworkOverview)
			authed.GET("/network/:hostId/firewall", s.handleGetFirewall)
			authed.GET("/network/:hostId/firewall/versions", s.handleListFirewallVersions)
			authed.GET("/network/:hostId/firewall/versions/:versionId", s.handleGetFirewallVersion)
			authed.GET("/network/:hostId/firewall/diff", s.handleDiffFirewallVersions)
			authed.POST("/network/:hostId/firewall/simulate", s.handleSimulatePacket)
			authed.GET("/network/:hostId/conntrack", s.handleListConntrack)
			op.POST("/network/:hostId/conntrack/delete", s.handleDeleteConntrack)
			op.POST("/network/:hostId/conntrack/update", s.handleUpdateConntrack)
			op.POST("/network/:hostId/firewall/apply", s.handleApplyFirewall)
			op.POST("/network/:hostId/firewall/confirm", s.handleConfirmFirewall)
			op.POST("/network/:hostId/firewall/rollback", s.handleRollbackFirewall)
			op.POST("/network/:hostId/firewall/versions", s.handleCreateFirewallVersion)
			op.POST("/network/:hostId/firewall/versions/:versionId/switch", s.handleSwitchFirewallVersion)
			op.DELETE("/network/:hostId/firewall/versions/:versionId", s.handleDeleteFirewallVersion)
			op.POST("/network/connectivity-matrix", s.handleConnectivityMatrix)

			// Network Debugging & Packet Analysis (NetDebug Studio)
			authed.GET("/netdebug/:hostId/tools", s.handleNetDebugHostTools)
			authed.POST("/netdebug/batch-targets", s.handleNetDebugBatchTargets)
			adminOnly.POST("/netdebug/:hostId/tools/install", s.handleNetDebugInstallTools)
			authed.GET("/netdebug/captures", s.handleNetDebugListCaptures)
			authed.GET("/netdebug/captures/:id/packets", s.handleNetDebugCapturePackets)
			authed.GET("/netdebug/captures/:id/packets/:num", s.handleNetDebugPacketDetail)
			authed.GET("/netdebug/captures/:id/streams/:streamId", s.handleNetDebugFollowStream)
			authed.GET("/netdebug/captures/:id/stats", s.handleNetDebugCaptureStats)
			authed.GET("/netdebug/captures/:id/path-graph", s.handleNetDebugCapturePathGraph)
			authed.GET("/netdebug/captures/:id/download", s.handleNetDebugDownloadCapture)
			authed.GET("/ws/netdebug/capture/:id", s.handleNetDebugCaptureWS)
			op.POST("/netdebug/captures", s.handleNetDebugStartCapture)
			op.POST("/netdebug/captures/batch-start", s.handleNetDebugBatchStartCapture)
			op.POST("/netdebug/captures/batch-stop", s.handleNetDebugBatchStopCapture)
			op.POST("/netdebug/captures/:id/stop", s.handleNetDebugStopCapture)
			op.POST("/netdebug/captures/upload", s.handleNetDebugUploadCapture)
			op.DELETE("/netdebug/captures/:id", s.handleNetDebugDeleteCapture)

			authed.GET("/netdebug/:hostId/sockets", s.handleNetDebugSockets)
			op.POST("/netdebug/port-scan", s.handleNetDebugPortScan)
			authed.GET("/netdebug/echo", s.handleNetDebugListEcho)
			op.POST("/netdebug/echo", s.handleNetDebugStartEcho)
			op.POST("/netdebug/echo/:id/stop", s.handleNetDebugStopEcho)

			op.POST("/netdebug/probe/http", s.handleNetDebugProbeHTTP)
			op.POST("/netdebug/probe/tls", s.handleNetDebugInspectTLS)
			op.POST("/netdebug/probe/dns", s.handleNetDebugProbeDNS)
			op.POST("/netdebug/probe/sip", s.handleNetDebugProbeSIP)
			op.POST("/netdebug/probe/raw", s.handleNetDebugProbeRaw)
			authed.GET("/netdebug/proto-servers", s.handleNetDebugListProtoServers)
			authed.GET("/netdebug/proto-servers/:id", s.handleNetDebugGetProtoServer)
			op.POST("/netdebug/proto-servers", s.handleNetDebugStartProtoServer)
			op.POST("/netdebug/proto-servers/:id/stop", s.handleNetDebugStopProtoServer)
			op.POST("/netdebug/proto-servers/:id/clear", s.handleNetDebugClearProtoServer)
			op.POST("/netdebug/diag/path", s.handleNetDebugPathDiag)
			authed.GET("/netdebug/:hostId/kernel", s.handleNetDebugKernelNetstack)
			op.POST("/netdebug/diag/bandwidth", s.handleNetDebugBandwidth)
			op.POST("/netdebug/ai-diagnose", s.handleNetDebugAIDiagnose)

			authed.GET("/netdebug/saved-probes", s.handleNetDebugListSavedProbes)
			op.POST("/netdebug/saved-probes", s.handleNetDebugCreateSavedProbe)
			op.DELETE("/netdebug/saved-probes/:id", s.handleNetDebugDeleteSavedProbe)

			// Middleware & Database Studio (SSH-CLI Orchestration)
			authed.GET("/mw/discover", s.handleMWDiscover)
			op.POST("/mw/cli-options", s.handleMWProbeCLIOptions)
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
			op.POST("/mw/sql/:id/update-row", s.handleSQLUpdateRow)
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

	// Serve embedded frontend SPA for non-API routes (reverse-proxy & relative-path friendly)
	if !s.cfg.DevMode {
		distFS, err := embed.DistFS()
		if err == nil {
			fileServer := http.FileServer(http.FS(distFS))
			serveStatic := func(c *gin.Context, relPath string) bool {
				if relPath == "" {
					return false
				}
				if f, err := distFS.Open(relPath); err == nil {
					info, statErr := f.Stat()
					_ = f.Close()
					if statErr == nil && !info.IsDir() {
						if strings.HasPrefix(relPath, "assets/") {
							c.Header("Cache-Control", "public, max-age=31536000, immutable")
						}
						reqCopy := c.Request.Clone(c.Request.Context())
						uCopy := *c.Request.URL
						uCopy.Path = "/" + relPath
						uCopy.RawPath = ""
						reqCopy.URL = &uCopy
						fileServer.ServeHTTP(c.Writer, reqCopy)
						return true
					}
				}
				// Pre-gzipped embedded asset support (e.g. assets/index-*.js.gz, assets/index-*.css.gz)
				gzBytes, gzErr := fs.ReadFile(distFS, relPath+".gz")
				if gzErr != nil || len(gzBytes) == 0 {
					return false
				}
				ext := strings.ToLower(filepath.Ext(relPath))
				ct := mime.TypeByExtension(ext)
				if ct == "" {
					switch ext {
					case ".js", ".mjs":
						ct = "application/javascript; charset=utf-8"
					case ".css":
						ct = "text/css; charset=utf-8"
					case ".svg":
						ct = "image/svg+xml"
					default:
						ct = "application/octet-stream"
					}
				}
				if strings.HasPrefix(relPath, "assets/") {
					c.Header("Cache-Control", "public, max-age=31536000, immutable")
				}
				c.Writer.Header().Add("Vary", "Accept-Encoding")
				if strings.Contains(strings.ToLower(c.GetHeader("Accept-Encoding")), "gzip") {
					c.Header("Content-Encoding", "gzip")
					c.Data(http.StatusOK, ct, gzBytes)
					return true
				}
				gr, rerr := gzip.NewReader(bytes.NewReader(gzBytes))
				if rerr != nil {
					return false
				}
				plain, rerr := io.ReadAll(gr)
				_ = gr.Close()
				if rerr != nil {
					return false
				}
				c.Data(http.StatusOK, ct, plain)
				return true
			}
			r.NoRoute(func(c *gin.Context) {
				reqPath := c.Request.URL.Path
				if strings.HasPrefix(reqPath, "/api/") {
					c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "api.not_found")})
					return
				}
				clean := strings.TrimPrefix(reqPath, "/")
				if serveStatic(c, clean) {
					return
				}
				// Relative-path resilience: if a user opens a nested route with a trailing slash (e.g. /webops/hosts/)
				// without X-Forwarded-Prefix, relative ./assets/*, ./theme-init.js, or ./favicon.svg still resolve cleanly.
				if idx := strings.Index(clean, "assets/"); idx > 0 {
					if serveStatic(c, clean[idx:]) {
						return
					}
				}
				if strings.HasSuffix(clean, "/theme-init.js") && serveStatic(c, "theme-init.js") {
					return
				}
				if strings.HasSuffix(clean, "/favicon.svg") && serveStatic(c, "favicon.svg") {
					return
				}

				indexBytes, err := fs.ReadFile(distFS, "index.html")
				if err != nil {
					c.String(http.StatusOK, "WebOps backend running. Build frontend with `make build` to enable embedded Web UI.")
					return
				}
				if bp := s.effectiveHTMLBasePath(c); bp != "" {
					esc := html.EscapeString(bp)
					inject := []byte(`<head>` + "\n    " + `<base href="` + esc + `/" />` + "\n    " + `<meta name="webops-base-path" content="` + esc + `" />`)
					indexBytes = bytes.Replace(indexBytes, []byte("<head>"), inject, 1)
				}
				c.Writer.Header().Add("Vary", "X-Forwarded-Prefix")
				c.Header("Cache-Control", "no-store")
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
		c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept-Language, X-Requested-With, X-WebOps-Base-Path")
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
	return 30 * time.Minute
}

func (s *Server) isSecureCookie(c *gin.Context) bool {
	if s.cfg != nil && s.cfg.TLSEnabled {
		return true
	}
	if c.Request.TLS != nil {
		return true
	}
	if s.isTrustedProxyPeer(c.Request) {
		return strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	}
	return false
}

func (s *Server) cookiePaths(c *gin.Context) (accessPath, refreshPath string) {
	bp := s.effectiveBasePath(c)
	if bp == "" {
		return "/", "/api/auth"
	}
	return bp + "/", bp + "/api/auth"
}

func (s *Server) setSessionCookies(c *gin.Context, accessToken, refreshToken string) {
	secure := s.isSecureCookie(c)
	accessPath, refreshPath := s.cookiePaths(c)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     accessCookieName,
		Value:    accessToken,
		Path:     accessPath,
		MaxAge:   int(s.accessTokenTTL().Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	if refreshToken != "" {
		http.SetCookie(c.Writer, &http.Cookie{
			Name:     refreshCookieName,
			Value:    refreshToken,
			Path:     refreshPath,
			MaxAge:   int(s.refreshTokenTTL().Seconds()),
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
	}
}

func (s *Server) clearSessionCookies(c *gin.Context) {
	secure := s.isSecureCookie(c)
	accessPath, refreshPath := s.cookiePaths(c)
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     accessCookieName,
		Value:    "",
		Path:     accessPath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     refreshPath,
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
		if u, err := url.Parse(ref); err != nil || !s.matchesRequestHost(c.Request, u.Host) {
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
