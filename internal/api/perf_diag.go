package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"webops/internal/ai"
	"webops/internal/i18n"
	"webops/internal/monitor"
)

// ---- Online High-CPU, Flame Graph & High-Memory / Leak Diagnostics ----

func (s *Server) handleHostPerfOverview(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	sampleSec, _ := strconv.Atoi(c.DefaultQuery("sampleSec", "1"))
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 5 {
		sampleSec = 5
	}
	res, err := s.perfDiag.InspectHostPerf(c.Request.Context(), host, sampleSec, reqLang(c), parseUseSudoQuery(c, false))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleProcessPerfDetail(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(c.Param("pid")))
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pid"})
		return
	}
	sampleSec, _ := strconv.Atoi(c.DefaultQuery("sampleSec", "1"))
	if sampleSec < 1 {
		sampleSec = 1
	}
	if sampleSec > 3 {
		sampleSec = 3
	}
	res, err := s.perfDiag.InspectProcessDetail(c.Request.Context(), host, pid, sampleSec, reqLang(c), parseUseSudoQuery(c, false))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleProcessProfile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(c.Param("pid")))
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pid"})
		return
	}
	var req monitor.ProcessProfileRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, false)
	res, err := s.perfDiag.SampleProcessProfile(c.Request.Context(), host, pid, req, reqLang(c), useSudo)
	if err != nil {
		s.recordAudit(c, "perf.profile", "host", fmt.Sprintf("%s pid=%d (%s)", host.Name, pid, req.Kind), gin.H{"error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "perf.profile", "host", fmt.Sprintf("%s pid=%d (%s)", host.Name, pid, req.Kind), gin.H{
		"engine":       res.Engine,
		"durationMs":   res.DurationMs,
		"totalSamples": res.TotalSamples,
	}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleProcessAction(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(c.Param("pid")))
	if err != nil || pid <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pid"})
		return
	}
	var req monitor.ProcessActionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, false)
	res, err := s.perfDiag.ControlProcess(c.Request.Context(), host, pid, req, reqLang(c), useSudo)
	auditAction := "perf." + strings.ToLower(strings.TrimSpace(req.Action))
	if err != nil {
		s.recordAudit(c, auditAction, "host", fmt.Sprintf("%s pid=%d", host.Name, pid), gin.H{"action": req.Action, "signal": req.Signal, "nice": req.Nice, "error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, auditAction, "host", fmt.Sprintf("%s pid=%d", host.Name, pid), gin.H{
		"action": res.Action,
		"nice":   req.Nice,
		"signal": req.Signal,
	}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handlePerfAIDiagnose(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Mode     string           `json:"mode"` // cpu | memory | flamegraph
		Summary  string           `json:"summary"`
		Question string           `json:"question"`
		Messages []ai.ChatMessage `json:"messages"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	lang := reqLang(c)
	summary := strings.TrimSpace(req.Summary)
	if len(summary) > 16000 {
		summary = summary[:16000] + "\n...(truncated)"
	}

	var msgs []ai.ChatMessage
	for _, m := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		content := strings.TrimSpace(m.Content)
		if (role != "user" && role != "assistant") || content == "" {
			continue
		}
		msgs = append(msgs, ai.ChatMessage{Role: role, Content: content})
	}
	if len(msgs) > 20 {
		msgs = msgs[len(msgs)-20:]
	}
	if q := strings.TrimSpace(req.Question); q != "" {
		msgs = append(msgs, ai.ChatMessage{Role: "user", Content: q})
	}
	if len(msgs) == 0 {
		mode := strings.TrimSpace(req.Mode)
		if mode == "" {
			mode = "cpu/memory"
		}
		msgs = append(msgs, ai.ChatMessage{
			Role: "user",
			Content: i18n.L(lang,
				fmt.Sprintf("请根据以下主机 %s 的 %s 性能剖析与进程诊断数据，定位高 CPU 或内存泄漏的根本原因，给出具体代码/配置层面的排查与修复步骤。", host.Name, mode),
				fmt.Sprintf("Analyze the attached %s profiling & process telemetry from host %s, pinpoint likely CPU hotspots or memory leaks, and provide actionable remediation steps.", mode, host.Name)),
		})
	}

	resp, err := s.aiEngine.Chat(c.Request.Context(), ai.ChatRequest{
		HostName:        host.Name,
		TerminalContext: summary,
		Lang:            lang,
		Messages:        msgs,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, resp)
}
