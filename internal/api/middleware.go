package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"webops/internal/middleware"
	"webops/internal/model"
)

type mwConnRequest struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name"`
	Category      string   `json:"category"` // database, redis, kafka
	Engine        string   `json:"engine"`   // mysql, starrocks, postgres, sqlite, clickhouse, redis, kafka
	HostID        string   `json:"hostId"`
	ExecMode      string   `json:"execMode"` // host, docker, podman, local
	ContainerName string   `json:"containerName"`
	CLIPath       string   `json:"cliPath"`
	CLICandidates []string `json:"cliCandidates"`
	TargetHost    string   `json:"targetHost"`
	TargetPort    int      `json:"targetPort"`
	DatabaseName  string   `json:"databaseName"`
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	ClearPassword bool     `json:"clearPassword"`
	OptionsJSON   string   `json:"optionsJson"`
	ExtraSecret   string   `json:"extraSecret"`
	ClearExtra    bool     `json:"clearExtra"`
	ReadOnly      bool     `json:"readOnly"`
	Tags          []string `json:"tags"`
}

func inferMWCategory(engine, category string) string {
	if category != "" {
		return category
	}
	switch engine {
	case "redis":
		return "redis"
	case "kafka":
		return "kafka"
	default:
		return "database"
	}
}

func dedupeStrings(items []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(items))
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func (s *Server) buildMWConnection(req mwConnRequest, existing *model.MiddlewareConnection, isAdmin bool) (*model.MiddlewareConnection, error) {
	engine := strings.ToLower(strings.TrimSpace(req.Engine))
	execMode := strings.TrimSpace(req.ExecMode)
	if execMode == "" {
		execMode = "host"
	}
	if execMode == "local" && !isAdmin {
		return nil, fmt.Errorf("FORBIDDEN: control-plane local execution requires admin role")
	}
	if err := middleware.ValidateCLIPathForEngine(engine, req.CLIPath); err != nil {
		return nil, err
	}
	for _, cand := range req.CLICandidates {
		if err := middleware.ValidateCLIPathForEngine(engine, cand); err != nil {
			return nil, err
		}
	}
	if execMode == "docker" || execMode == "podman" {
		if err := middleware.ValidateContainerName(req.ContainerName); err != nil {
			return nil, err
		}
	}
	if err := middleware.ValidateHostSpec(req.TargetHost); err != nil {
		return nil, err
	}
	if err := middleware.ValidateSingleLineField("username", req.Username, 128); err != nil {
		return nil, err
	}
	if err := middleware.ValidateSingleLineField("databaseName", req.DatabaseName, 300); err != nil {
		return nil, err
	}
	opts := middleware.ParseConnOptions(req.OptionsJSON)
	if err := middleware.ValidateSingleLineField("charset", opts.Charset, 64); err != nil {
		return nil, err
	}
	if err := middleware.ValidateRunAsUser(execMode, opts.RunAsUser); err != nil {
		return nil, err
	}
	if _, err := middleware.ParseAndValidateCLIArgs(engine, opts.CLIArgs); err != nil {
		return nil, err
	}
	if opts.SQLiteDriver != "" && opts.SQLiteDriver != "auto" && opts.SQLiteDriver != "go" && opts.SQLiteDriver != "cli" {
		return nil, fmt.Errorf("invalid sqliteDriver: %q", opts.SQLiteDriver)
	}
	if opts.KafkaKcatPath != "" {
		if err := middleware.ValidateCLIPathForEngine("kcat", opts.KafkaKcatPath); err != nil {
			return nil, err
		}
	}

	cands := req.CLICandidates
	if strings.TrimSpace(req.CLIPath) != "" {
		cands = append([]string{strings.TrimSpace(req.CLIPath)}, cands...)
	}
	cands = dedupeStrings(cands)

	conn := &model.MiddlewareConnection{
		Name:          strings.TrimSpace(req.Name),
		Category:      inferMWCategory(engine, req.Category),
		Engine:        engine,
		HostID:        strings.TrimSpace(req.HostID),
		ExecMode:      execMode,
		ContainerName: strings.TrimSpace(req.ContainerName),
		CLIPath:       strings.TrimSpace(req.CLIPath),
		CLICandidates: cands,
		TargetHost:    strings.TrimSpace(req.TargetHost),
		TargetPort:    req.TargetPort,
		DatabaseName:  strings.TrimSpace(req.DatabaseName),
		Username:      strings.TrimSpace(req.Username),
		OptionsJSON:   strings.TrimSpace(req.OptionsJSON),
		ReadOnly:      req.ReadOnly,
		Tags:          req.Tags,
	}
	if conn.OptionsJSON == "" {
		conn.OptionsJSON = "{}"
	}
	if existing != nil {
		conn.ID = existing.ID
		conn.LastStatus = existing.LastStatus
		conn.LastVersion = existing.LastVersion
		conn.LastError = existing.LastError
		conn.CreatedAt = existing.CreatedAt

		// Prevent credential exfiltration: never reuse stored encrypted secrets when target endpoint or CLI args changed
		existingOpts := middleware.ParseConnOptions(existing.OptionsJSON)
		endpointChanged := existing.Engine != conn.Engine ||
			existing.ExecMode != conn.ExecMode ||
			existing.HostID != conn.HostID ||
			existing.ContainerName != conn.ContainerName ||
			existing.TargetHost != conn.TargetHost ||
			existing.TargetPort != conn.TargetPort ||
			strings.TrimSpace(existingOpts.CLIArgs) != strings.TrimSpace(opts.CLIArgs)

		if endpointChanged {
			if existing.PasswordEnc != "" && req.Password == "" && !req.ClearPassword {
				return nil, fmt.Errorf("target endpoint changed: please re-enter password for security")
			}
			if existing.ExtraSecretEnc != "" && req.ExtraSecret == "" && !req.ClearExtra {
				return nil, fmt.Errorf("target endpoint changed: please re-enter extra credentials for security")
			}
		} else {
			conn.PasswordEnc = existing.PasswordEnc
			conn.ExtraSecretEnc = existing.ExtraSecretEnc
		}
	}
	if req.ClearPassword {
		conn.PasswordEnc = ""
	} else if req.Password != "" {
		enc, err := s.vault.Encrypt(req.Password)
		if err != nil {
			return nil, err
		}
		conn.PasswordEnc = enc
	}
	if req.ClearExtra {
		conn.ExtraSecretEnc = ""
	} else if req.ExtraSecret != "" {
		enc, err := s.vault.Encrypt(req.ExtraSecret)
		if err != nil {
			return nil, err
		}
		conn.ExtraSecretEnc = enc
	}
	conn.HasPassword = conn.PasswordEnc != ""
	conn.HasExtraSecret = conn.ExtraSecretEnc != ""
	return conn, nil
}

// ---- Discovery & Connection CRUD ----

func (s *Server) handleMWGetDiscoveryConfig(c *gin.Context) {
	c.JSON(http.StatusOK, s.mwMgr.GetDiscoveryConfig())
}

func (s *Server) handleMWUpdateDiscoveryConfig(c *gin.Context) {
	var cfg model.MWDiscoveryConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, err := s.mwMgr.SaveDiscoveryConfig(cfg)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.discovery.config", "middleware", "discovery_rules", nil, "success")
	c.JSON(http.StatusOK, saved)
}

func (s *Server) handleMWResetDiscoveryConfig(c *gin.Context) {
	def := middleware.DefaultDiscoveryConfig()
	saved, err := s.mwMgr.SaveDiscoveryConfig(def)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.discovery.reset", "middleware", "discovery_rules", nil, "success")
	c.JSON(http.StatusOK, saved)
}

func (s *Server) handleMWDiscover(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("hostId"))
	if (hostID == "" || hostID == "local") && c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": "control-plane local discovery requires admin role"})
		return
	}
	cacheKey := "mw_discovery:" + hostID
	if hostID == "" {
		cacheKey = "mw_discovery:local"
	}

	if c.Query("cached") == "1" || c.Query("cached") == "true" {
		raw := s.store.GetSetting(cacheKey, "")
		if raw != "" {
			var cached model.MWDiscoveryResult
			if err := json.Unmarshal([]byte(raw), &cached); err == nil {
				cached.Cached = true
				c.JSON(http.StatusOK, &cached)
				return
			}
		}
		c.JSON(http.StatusOK, &model.MWDiscoveryResult{
			HostID:         hostID,
			ListeningPorts: []int{},
			Items:          []model.MWDiscoveredCLI{},
			Cached:         false,
		})
		return
	}

	res, err := s.mwMgr.DiscoverHostCLIs(c.Request.Context(), hostID)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	res.DiscoveredAt = time.Now().UTC().Format(time.RFC3339)
	res.Cached = false
	if b, err := json.Marshal(res); err == nil {
		_ = s.store.SetSetting(cacheKey, string(b))
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleMWProbeCLIOptions(c *gin.Context) {
	var req struct {
		HostID        string `json:"hostId"`
		ExecMode      string `json:"execMode"`
		ContainerName string `json:"containerName"`
		Engine        string `json:"engine" binding:"required"`
		CLIPath       string `json:"cliPath"`
		UseSudo       bool   `json:"useSudo"`
		RunAsUser     string `json:"runAsUser"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	execMode := strings.TrimSpace(req.ExecMode)
	if execMode == "" {
		execMode = "host"
	}
	if execMode == "local" && c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": "control-plane local execution requires admin role"})
		return
	}
	optsBytes, _ := json.Marshal(middleware.ConnOptions{
		UseSudo:   req.UseSudo,
		RunAsUser: strings.TrimSpace(req.RunAsUser),
	})
	conn := &model.MiddlewareConnection{
		Engine:        strings.ToLower(strings.TrimSpace(req.Engine)),
		HostID:        strings.TrimSpace(req.HostID),
		ExecMode:      execMode,
		ContainerName: strings.TrimSpace(req.ContainerName),
		CLIPath:       strings.TrimSpace(req.CLIPath),
		OptionsJSON:   string(optsBytes),
	}
	res, err := s.mwMgr.ProbeCLIOptions(c.Request.Context(), conn)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleMWListConnections(c *gin.Context) {
	list, err := s.store.ListMiddlewareConnections(strings.TrimSpace(c.Query("category")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleMWCreateConnection(c *gin.Context) {
	var req mwConnRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Engine) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and engine are required"})
		return
	}
	conn, err := s.buildMWConnection(req, nil, c.GetString("role") == "admin")
	if err != nil {
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			c.JSON(http.StatusForbidden, gin.H{"error": strings.TrimSpace(strings.TrimPrefix(err.Error(), "FORBIDDEN:"))})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	conn.ID = uuid.NewString()
	if err := s.store.CreateMiddlewareConnection(conn); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved, _ := s.store.GetMiddlewareConnection(conn.ID)
	if saved != nil {
		conn = saved
	}
	s.recordAudit(c, "middleware.connection.create", "middleware", fmt.Sprintf("%s (%s)", conn.Name, conn.Engine), nil, "success")
	c.JSON(http.StatusCreated, conn)
}

func (s *Server) handleMWUpdateConnection(c *gin.Context) {
	existing, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req mwConnRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if existing.ExecMode == "local" && c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": "modifying control-plane local connections requires admin role"})
		return
	}
	conn, err := s.buildMWConnection(req, existing, c.GetString("role") == "admin")
	if err != nil {
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			c.JSON(http.StatusForbidden, gin.H{"error": strings.TrimSpace(strings.TrimPrefix(err.Error(), "FORBIDDEN:"))})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.store.UpdateMiddlewareConnection(conn); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved, _ := s.store.GetMiddlewareConnection(conn.ID)
	if saved != nil {
		conn = saved
	}
	s.recordAudit(c, "middleware.connection.update", "middleware", fmt.Sprintf("%s (%s)", conn.Name, conn.Engine), nil, "success")
	c.JSON(http.StatusOK, conn)
}

func (s *Server) handleMWPatchCLIPath(c *gin.Context) {
	existing, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	if existing.ExecMode == "local" && c.GetString("role") != "admin" {
		c.JSON(http.StatusForbidden, gin.H{"error": "modifying control-plane local connections requires admin role"})
		return
	}
	var req struct {
		CLIPath       string   `json:"cliPath"`
		CLICandidates []string `json:"cliCandidates"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := middleware.ValidateCLIPathForEngine(existing.Engine, req.CLIPath); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	for _, cand := range req.CLICandidates {
		if err := middleware.ValidateCLIPathForEngine(existing.Engine, cand); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	existing.CLIPath = strings.TrimSpace(req.CLIPath)
	cands := req.CLICandidates
	if len(cands) == 0 {
		cands = existing.CLICandidates
	}
	if existing.CLIPath != "" {
		cands = append([]string{existing.CLIPath}, cands...)
	}
	existing.CLICandidates = dedupeStrings(cands)
	if err := s.store.UpdateMiddlewareConnection(existing); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.connection.cli_path", "middleware", fmt.Sprintf("%s (%s)", existing.Name, existing.CLIPath), nil, "success")
	c.JSON(http.StatusOK, existing)
}

func (s *Server) handleMWDeleteConnection(c *gin.Context) {
	existing, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	if err := s.store.DeleteMiddlewareConnection(existing.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.connection.delete", "middleware", fmt.Sprintf("%s (%s)", existing.Name, existing.Engine), nil, "success")
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) handleMWTestAdHoc(c *gin.Context) {
	var req mwConnRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var existing *model.MiddlewareConnection
	if req.ID != "" {
		existing, _ = s.store.GetMiddlewareConnection(req.ID)
	}
	conn, err := s.buildMWConnection(req, existing, c.GetString("role") == "admin")
	if err != nil {
		if strings.HasPrefix(err.Error(), "FORBIDDEN:") {
			c.JSON(http.StatusForbidden, gin.H{"error": strings.TrimSpace(strings.TrimPrefix(err.Error(), "FORBIDDEN:"))})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	res := s.mwMgr.TestConnection(c.Request.Context(), conn)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleMWTestSaved(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	res := s.mwMgr.TestConnection(c.Request.Context(), conn)
	status := "error"
	if res.Success {
		status = "ok"
	}
	_ = s.store.UpdateMiddlewareConnectionStatus(conn.ID, status, res.Version, res.Error)
	c.JSON(http.StatusOK, res)
}

// ---- Query History & Saved Queries ----

func (s *Server) handleMWListHistory(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "60"))
	list, err := s.store.ListMWQueryHistory(c.Param("id"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleMWClearHistory(c *gin.Context) {
	if err := s.store.ClearMWQueryHistory(c.Param("id")); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"cleared": true})
}

func (s *Server) handleMWListSavedQueries(c *gin.Context) {
	list, err := s.store.ListMWSavedQueries(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleMWSaveQuery(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		ID           string `json:"id"`
		Name         string `json:"name" binding:"required"`
		DatabaseName string `json:"databaseName"`
		QueryText    string `json:"queryText" binding:"required"`
		Description  string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = uuid.NewString()
	}
	q := &model.MWSavedQuery{
		ID:           id,
		ConnectionID: conn.ID,
		Name:         strings.TrimSpace(req.Name),
		Category:     conn.Category,
		DatabaseName: strings.TrimSpace(req.DatabaseName),
		QueryText:    req.QueryText,
		Description:  strings.TrimSpace(req.Description),
		CreatedBy:    c.GetString("username"),
	}
	if err := s.store.SaveMWQuery(q); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, q)
}

func (s *Server) handleMWDeleteSavedQuery(c *gin.Context) {
	if err := s.store.DeleteMWSavedQuery(c.Param("queryId")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "saved query not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- SQL Workbench Endpoints ----

func (s *Server) handleSQLDatabases(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	dbs, err := s.mwMgr.ListSQLDatabases(c.Request.Context(), conn)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"databases": dbs})
}

func (s *Server) handleSQLTables(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	tables, err := s.mwMgr.ListSQLTables(c.Request.Context(), conn, c.Query("database"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"tables": tables})
}

func (s *Server) handleSQLTableDetail(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	detail, err := s.mwMgr.GetSQLTableDetail(c.Request.Context(), conn, c.Query("database"), c.Query("table"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (s *Server) handleSQLQuery(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		Database         string `json:"database"`
		SQL              string `json:"sql" binding:"required"`
		Page             int    `json:"page"`
		PageSize         int    `json:"pageSize"`
		ConfirmDangerous bool   `json:"confirmDangerous"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	isViewer := c.GetString("role") == "viewer"
	res, err := s.mwMgr.ExecuteSQL(c.Request.Context(), conn, req.Database, req.SQL, req.Page, req.PageSize, isViewer, req.ConfirmDangerous, c.GetString("username"))
	if err != nil {
		if strings.HasPrefix(err.Error(), "DANGEROUS_CONFIRM_REQUIRED:") {
			c.JSON(http.StatusPreconditionRequired, gin.H{
				"error":        strings.TrimSpace(strings.TrimPrefix(err.Error(), "DANGEROUS_CONFIRM_REQUIRED:")),
				"confirmError": true,
			})
			return
		}
		if strings.HasPrefix(err.Error(), "read-only mode:") {
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !middleware.IsReadOnlySQL(req.SQL) {
		s.recordAudit(c, "middleware.sql.exec", "middleware", fmt.Sprintf("%s/%s", conn.Name, req.Database), gin.H{"rows": res.RowCount, "ms": res.DurationMs}, "success")
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleSQLUpdateRow(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.SQLUpdateRowRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	isViewer := c.GetString("role") == "viewer"
	res, err := s.mwMgr.UpdateSQLRow(c.Request.Context(), conn, req, isViewer, c.GetString("username"))
	if err != nil {
		if strings.HasPrefix(err.Error(), "read-only mode:") {
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.sql.update_row", "middleware", fmt.Sprintf("%s/%s.%s", conn.Name, req.Database, req.Table), gin.H{"ms": res.DurationMs}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleSQLExport(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		Database    string `json:"database"`
		Table       string `json:"table"`
		WhereClause string `json:"whereClause"`
		CustomSQL   string `json:"customSql"`
		Format      string `json:"format"` // csv, json, jsonl, sql
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "csv"
	}
	ext := format
	contentType := "application/octet-stream"
	switch format {
	case "csv":
		contentType = "text/csv; charset=utf-8"
	case "json":
		contentType = "application/json; charset=utf-8"
	case "jsonl":
		contentType = "application/x-ndjson; charset=utf-8"
	case "sql":
		contentType = "application/sql; charset=utf-8"
	}
	nameBase := req.Table
	if nameBase == "" {
		nameBase = conn.Name + "_query"
	}
	fname := fmt.Sprintf("%s_%s.%s", sanitizeFilename(nameBase), time.Now().Format("20060102_150405"), ext)
	c.Header("Content-Type", contentType)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	s.recordAudit(c, "middleware.sql.export", "middleware", fmt.Sprintf("%s/%s (%s)", conn.Name, nameBase, format), nil, "success")
	if err := s.mwMgr.StreamExportSQL(c.Request.Context(), conn, req.Database, req.Table, req.WhereClause, req.CustomSQL, format, c.Writer); err != nil {
		// If headers not yet flushed with body
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}

func (s *Server) handleSQLImport(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	database := c.PostForm("database")
	table := c.PostForm("table")
	format := c.PostForm("format")
	conflictMode := c.PostForm("conflictMode")

	fh, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "file upload is required"})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	if format == "" {
		lower := strings.ToLower(fh.Filename)
		switch {
		case strings.HasSuffix(lower, ".sql"):
			format = "sql"
		case strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".ndjson"):
			format = "jsonl"
		case strings.HasSuffix(lower, ".json"):
			format = "json"
		default:
			format = "csv"
		}
	}

	res, err := s.mwMgr.ImportSQLData(c.Request.Context(), conn, database, table, format, conflictMode, f)
	if err != nil {
		s.recordAudit(c, "middleware.sql.import", "middleware", fmt.Sprintf("%s/%s.%s", conn.Name, database, table), gin.H{"error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "result": res})
		return
	}
	s.recordAudit(c, "middleware.sql.import", "middleware", fmt.Sprintf("%s/%s.%s", conn.Name, database, table), gin.H{"inserted": res.InsertedRows, "failed": res.FailedRows}, "success")
	c.JSON(http.StatusOK, res)
}

// ---- Redis Workbench Endpoints ----

func (s *Server) handleRedisScan(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	dbIdx, _ := strconv.Atoi(c.DefaultQuery("db", "0"))
	count, _ := strconv.Atoi(c.DefaultQuery("count", "100"))
	res, err := s.mwMgr.RedisScanKeys(c.Request.Context(), conn, dbIdx, c.DefaultQuery("cursor", "0"), c.DefaultQuery("pattern", "*"), count, c.Query("type"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleRedisGetKey(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	dbIdx, _ := strconv.Atoi(c.DefaultQuery("db", "0"))
	res, err := s.mwMgr.RedisGetKey(c.Request.Context(), conn, dbIdx, c.Query("key"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleRedisMutateKey(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.RedisMutateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.mwMgr.RedisMutateKey(c.Request.Context(), conn, req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.redis.write", "middleware", fmt.Sprintf("%s db%d %s (%s)", conn.Name, req.DB, req.Key, req.Type), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleRedisDeleteKeys(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		DB   int      `json:"db"`
		Keys []string `json:"keys" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	n, err := s.mwMgr.RedisDeleteKeys(c.Request.Context(), conn, req.DB, req.Keys)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.redis.delete", "middleware", fmt.Sprintf("%s db%d (%d keys)", conn.Name, req.DB, n), nil, "success")
	c.JSON(http.StatusOK, gin.H{"deleted": n})
}

func (s *Server) handleRedisCommand(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		DB               int    `json:"db"`
		Command          string `json:"command" binding:"required"`
		ConfirmDangerous bool   `json:"confirmDangerous"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	isViewer := c.GetString("role") == "viewer"
	out, dur, err := s.mwMgr.RedisExecCommand(c.Request.Context(), conn, req.DB, req.Command, isViewer, req.ConfirmDangerous, c.GetString("username"))
	if err != nil {
		if strings.HasPrefix(err.Error(), "DANGEROUS_CONFIRM_REQUIRED:") {
			c.JSON(http.StatusPreconditionRequired, gin.H{
				"error":        strings.TrimSpace(strings.TrimPrefix(err.Error(), "DANGEROUS_CONFIRM_REQUIRED:")),
				"confirmError": true,
			})
			return
		}
		if strings.HasPrefix(err.Error(), "read-only mode:") {
			c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"output": out, "durationMs": dur})
}

func (s *Server) handleRedisInfo(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	dbIdx, _ := strconv.Atoi(c.DefaultQuery("db", "0"))
	res, err := s.mwMgr.RedisGetInfo(c.Request.Context(), conn, dbIdx)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleRedisExport(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	dbIdx, _ := strconv.Atoi(c.DefaultQuery("db", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	items, err := s.mwMgr.RedisExportJSON(c.Request.Context(), conn, dbIdx, c.DefaultQuery("pattern", "*"), limit)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	fname := fmt.Sprintf("%s_db%d_%s.json", sanitizeFilename(conn.Name), dbIdx, time.Now().Format("20060102_150405"))
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	c.IndentedJSON(http.StatusOK, items)
}

func (s *Server) handleRedisImport(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		DB      int              `json:"db"`
		Entries []map[string]any `json:"entries" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.Entries) > 2000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "import limited to at most 2000 keys per request"})
		return
	}
	n, err := s.mwMgr.RedisImportJSON(c.Request.Context(), conn, req.DB, req.Entries)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.redis.import", "middleware", fmt.Sprintf("%s db%d (%d keys)", conn.Name, req.DB, n), nil, "success")
	c.JSON(http.StatusOK, gin.H{"imported": n})
}

// ---- Kafka Workbench Endpoints ----

func (s *Server) handleKafkaCluster(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	info, err := s.mwMgr.KafkaClusterOverview(c.Request.Context(), conn)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, info)
}

func (s *Server) handleKafkaListTopics(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	inc := c.Query("includeInternal") == "true" || c.Query("includeInternal") == "1"
	topics, err := s.mwMgr.KafkaListTopics(c.Request.Context(), conn, inc)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"topics": topics})
}

func (s *Server) handleKafkaTopicDetail(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	detail, err := s.mwMgr.KafkaGetTopicDetail(c.Request.Context(), conn, c.Param("topic"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (s *Server) handleKafkaCreateTopic(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		Name              string            `json:"name" binding:"required"`
		Partitions        int               `json:"partitions"`
		ReplicationFactor int               `json:"replicationFactor"`
		Configs           map[string]string `json:"configs"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.mwMgr.KafkaCreateTopic(c.Request.Context(), conn, req.Name, req.Partitions, req.ReplicationFactor, req.Configs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.kafka.topic.create", "middleware", fmt.Sprintf("%s/%s", conn.Name, req.Name), nil, "success")
	c.JSON(http.StatusCreated, gin.H{"created": true})
}

func (s *Server) handleKafkaAlterTopic(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req struct {
		Partitions    int               `json:"partitions"`
		AddConfigs    map[string]string `json:"addConfigs"`
		DeleteConfigs []string          `json:"deleteConfigs"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	topic := c.Param("topic")
	if err := s.mwMgr.KafkaAlterTopic(c.Request.Context(), conn, topic, req.Partitions, req.AddConfigs, req.DeleteConfigs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.kafka.topic.alter", "middleware", fmt.Sprintf("%s/%s", conn.Name, topic), nil, "success")
	c.JSON(http.StatusOK, gin.H{"updated": true})
}

func (s *Server) handleKafkaDeleteTopic(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	topic := c.Param("topic")
	if err := s.mwMgr.KafkaDeleteTopic(c.Request.Context(), conn, topic); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.kafka.topic.delete", "middleware", fmt.Sprintf("%s/%s", conn.Name, topic), nil, "success")
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (s *Server) handleKafkaListGroups(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	groups, err := s.mwMgr.KafkaListGroups(c.Request.Context(), conn)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"groups": groups})
}

func (s *Server) handleKafkaDescribeGroup(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	rows, err := s.mwMgr.KafkaDescribeGroup(c.Request.Context(), conn, c.Param("group"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"offsets": rows})
}

func (s *Server) handleKafkaResetOffsets(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.KafkaResetOffsetRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Group = c.Param("group")
	res, err := s.mwMgr.KafkaResetGroupOffsets(c.Request.Context(), conn, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Execute {
		s.recordAudit(c, "middleware.kafka.offset.reset", "middleware", fmt.Sprintf("%s group=%s topic=%s strategy=%s", conn.Name, req.Group, req.Topic, req.Strategy), nil, "success")
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleKafkaQueryMessages(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.KafkaQueryMessagesRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	msgs, err := s.mwMgr.KafkaQueryMessages(c.Request.Context(), conn, req)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"messages": msgs})
}

func (s *Server) handleKafkaProduceMessages(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.KafkaProduceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	sent, dur, err := s.mwMgr.KafkaProduceMessages(c.Request.Context(), conn, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.kafka.produce", "middleware", fmt.Sprintf("%s/%s (%d msgs)", conn.Name, req.Topic, sent), nil, "success")
	c.JSON(http.StatusOK, gin.H{"sent": sent, "durationMs": dur})
}

func (s *Server) handleKafkaBenchmark(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	var req middleware.KafkaBenchRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	res, err := s.mwMgr.KafkaRunBenchmark(c.Request.Context(), conn, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "middleware.kafka.benchmark", "middleware", fmt.Sprintf("%s/%s (%s)", conn.Name, req.Topic, req.Mode), nil, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleKafkaLiveTailWS(c *gin.Context) {
	conn, err := s.store.GetMiddlewareConnection(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "connection not found"})
		return
	}
	topic := strings.TrimSpace(c.Query("topic"))
	if topic == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "topic is required"})
		return
	}
	partition, err := strconv.Atoi(c.DefaultQuery("partition", "-1"))
	if err != nil {
		partition = -1
	}
	fromBeginning := c.Query("fromBeginning") == "true" || c.Query("fromBeginning") == "1"

	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	stream, err := s.mwMgr.KafkaStartLiveTail(c.Request.Context(), conn, topic, partition, fromBeginning)
	if err != nil {
		b, _ := json.Marshal(gin.H{"type": "error", "error": err.Error()})
		_ = ws.WriteMessage(websocket.TextMessage, b)
		return
	}
	defer stream.Close()

	// Watch client close / stop messages
	go func() {
		for {
			if _, _, rerr := ws.ReadMessage(); rerr != nil {
				stream.Close()
				return
			}
		}
	}()

	sc := bufio.NewScanner(stream.Stdout)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if msg, ok := middleware.ParseKafkaMessageLine(topic, line); ok {
			b, _ := json.Marshal(gin.H{"type": "message", "data": msg})
			_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if werr := ws.WriteMessage(websocket.TextMessage, b); werr != nil {
				return
			}
		}
	}
	if err := sc.Err(); err != nil {
		b, _ := json.Marshal(gin.H{"type": "error", "error": err.Error()})
		_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = ws.WriteMessage(websocket.TextMessage, b)
	}
	if errTxt := strings.TrimSpace(stream.Stderr.String()); errTxt != "" {
		b, _ := json.Marshal(gin.H{"type": "status", "message": errTxt})
		_ = ws.WriteMessage(websocket.TextMessage, b)
	}
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "export"
	}
	return b.String()
}
