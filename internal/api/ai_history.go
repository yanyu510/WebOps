package api

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"webops/internal/ai"
	"webops/internal/i18n"
	"webops/internal/model"
)

// ---- Terminal Command History ----

func (s *Server) handleListTerminalHistory(c *gin.Context) {
	keyword := strings.TrimSpace(c.Query("q"))
	hostID := strings.TrimSpace(c.Query("hostId"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "300"))
	if limit <= 0 || limit > 500 {
		limit = 300
	}

	localList, err := s.store.ListTerminalHistory(keyword, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	merged := make([]*model.TerminalHistoryItem, 0, len(localList)+64)
	seen := make(map[string]struct{}, len(localList)+64)
	for _, item := range localList {
		cmd := strings.TrimSpace(item.Command)
		if cmd == "" {
			continue
		}
		if _, dup := seen[cmd]; dup {
			continue
		}
		seen[cmd] = struct{}{}
		merged = append(merged, item)
	}

	// Also merge remote host shell `history` (~/.bash_history, ~/.zsh_history, etc.) deduplicated
	if hostID != "" {
		if host, err := s.store.GetHost(hostID); err == nil {
			if remoteCmds, rerr := s.sshMgr.FetchShellHistory(c.Request.Context(), host, limit); rerr == nil {
				kwLower := strings.ToLower(keyword)
				var syntheticID int64 = -1
				for _, rcmd := range remoteCmds {
					if kwLower != "" && !strings.Contains(strings.ToLower(rcmd), kwLower) &&
						!strings.Contains(strings.ToLower(host.Name), kwLower) {
						continue
					}
					if _, dup := seen[rcmd]; dup {
						continue
					}
					seen[rcmd] = struct{}{}
					merged = append(merged, &model.TerminalHistoryItem{
						ID:       syntheticID,
						HostID:   host.ID,
						HostName: host.Name,
						Command:  rcmd,
						Source:   "remote",
					})
					syntheticID--
					if len(merged) >= limit {
						break
					}
				}
			}
		}
	}

	c.JSON(http.StatusOK, merged)
}

func (s *Server) handleAddTerminalHistory(c *gin.Context) {
	var req struct {
		HostID   string `json:"hostId"`
		HostName string `json:"hostName"`
		Command  string `json:"command" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cmd := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(req.Command, "\r", ""), "\n", ""))
	if cmd == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "terminal.empty_command")})
		return
	}
	item, created, err := s.store.AddTerminalHistory(req.HostID, req.HostName, cmd)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !created {
		c.JSON(http.StatusOK, gin.H{
			"id":        item.ID,
			"hostId":    item.HostID,
			"hostName":  item.HostName,
			"command":   item.Command,
			"source":    item.Source,
			"createdAt": item.CreatedAt,
			"duplicate": true,
		})
		return
	}
	c.JSON(http.StatusCreated, item)
}

func (s *Server) handleDeleteTerminalHistory(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "terminal.invalid_id")})
		return
	}
	if err := s.store.DeleteTerminalHistory(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleClearTerminalHistory(c *gin.Context) {
	if err := s.store.ClearTerminalHistory(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---- AI Assistant ----

func requestLang(c *gin.Context, explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return i18n.Normalize(explicit)
	}
	return reqLang(c)
}

func (s *Server) handleAIStatus(c *gin.Context) {
	st := s.aiEngine.Status(c.Request.Context(), requestLang(c, ""))
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleUpdateAIConfig(c *gin.Context) {
	var cfg ai.Config
	if err := c.ShouldBindJSON(&cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if raw := strings.TrimSpace(cfg.BaseURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "ai.invalid_base_url")})
			return
		}
		cfg.BaseURL = raw
	}
	if err := s.aiEngine.SaveConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "ai.config.update", "ai", cfg.Provider+"/"+cfg.Model, gin.H{"provider": cfg.Provider, "model": cfg.Model, "baseUrl": cfg.BaseURL}, "ok")
	st := s.aiEngine.Status(c.Request.Context(), requestLang(c, ""))
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleAIChat(c *gin.Context) {
	var req ai.ChatRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Lang = requestLang(c, req.Lang)
	resp, err := s.aiEngine.Chat(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) handleAICompact(c *gin.Context) {
	var req ai.CompactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.Lang = requestLang(c, req.Lang)
	resp, err := s.aiEngine.Compact(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}

func (s *Server) handleAIPullModel(c *gin.Context) {
	var req struct {
		Model string `json:"model" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.aiEngine.StartBootstrap(strings.TrimSpace(req.Model)); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	st := s.aiEngine.Status(c.Request.Context(), requestLang(c, ""))
	c.JSON(http.StatusAccepted, gin.H{"aiStatus": st})
}

func (s *Server) handleAIBootstrap(c *gin.Context) {
	var req struct {
		Model string `json:"model"`
	}
	_ = c.ShouldBindJSON(&req)
	if err := s.aiEngine.StartBootstrap(strings.TrimSpace(req.Model)); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	st := s.aiEngine.Status(c.Request.Context(), requestLang(c, ""))
	c.JSON(http.StatusAccepted, gin.H{"aiStatus": st})
}
