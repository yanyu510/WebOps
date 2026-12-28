package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"webops/internal/firewall"
	"webops/internal/model"
)

// ---- Network & Firewall Management ----

func parseUseSudoQuery(c *gin.Context, defaultVal bool) bool {
	raw := strings.ToLower(strings.TrimSpace(c.Query("useSudo")))
	switch raw {
	case "false", "0", "no", "off":
		return false
	case "true", "1", "yes", "on":
		return true
	default:
		return defaultVal
	}
}

func resolveUseSudoFlag(bodyVal *bool, c *gin.Context, defaultVal bool) bool {
	if bodyVal != nil {
		return *bodyVal
	}
	return parseUseSudoQuery(c, defaultVal)
}

func (s *Server) handleNetworkOverview(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	ov, err := s.fwMgr.InspectNetworkOverview(c.Request.Context(), host, reqLang(c), parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, ov)
}

func (s *Server) handleGetFirewall(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	st, err := s.fwMgr.InspectFirewall(c.Request.Context(), host, reqLang(c), parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleApplyFirewall(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req firewall.ApplyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.UseSudo == nil && strings.TrimSpace(c.Query("useSudo")) != "" {
		v := parseUseSudoQuery(c, true)
		req.UseSudo = &v
	}
	res, err := s.fwMgr.ApplyOperation(c.Request.Context(), host, req, c.GetString("username"), reqLang(c))
	if err != nil {
		s.recordAudit(c, "firewall.apply", "host", fmt.Sprintf("%s (%s:%s)", host.Name, req.Plane, req.Action), gin.H{"error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "firewall.apply", "host", fmt.Sprintf("%s (%s:%s)", host.Name, req.Plane, req.Action), gin.H{
		"plane":          req.Plane,
		"action":         req.Action,
		"confirmTimeout": req.ConfirmTimeoutSec,
		"useSudo":        req.UseSudo == nil || *req.UseSudo,
	}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleConfirmFirewall(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Token   string `json:"token"`
		UseSudo *bool  `json:"useSudo"`
	}
	_ = c.ShouldBindJSON(&req)
	st, err := s.fwMgr.ConfirmPending(c.Request.Context(), host, strings.TrimSpace(req.Token), reqLang(c), req.UseSudo)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "firewall.confirm", "host", host.Name, gin.H{"token": req.Token}, "success")
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleRollbackFirewall(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Token   string `json:"token"`
		UseSudo *bool  `json:"useSudo"`
	}
	_ = c.ShouldBindJSON(&req)
	st, err := s.fwMgr.RollbackPending(c.Request.Context(), host, strings.TrimSpace(req.Token), reqLang(c), req.UseSudo)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "firewall.rollback", "host", host.Name, gin.H{"token": req.Token}, "success")
	c.JSON(http.StatusOK, st)
}

func (s *Server) handleListFirewallVersions(c *gin.Context) {
	hostID := c.Param("hostId")
	if _, err := s.store.GetHost(hostID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	includeDetail := strings.ToLower(strings.TrimSpace(c.Query("includeDetail")))
	var (
		list []*model.FirewallSnapshot
		err  error
	)
	if includeDetail == "1" || includeDetail == "true" {
		list, err = s.store.ListFirewallSnapshots(hostID, limit)
	} else {
		list, err = s.store.ListFirewallSnapshotSummaries(hostID, limit)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleGetFirewallVersion(c *gin.Context) {
	hostID := c.Param("hostId")
	if _, err := s.store.GetHost(hostID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	versionID := c.Param("versionId")
	snap, err := s.store.GetFirewallSnapshot(versionID)
	if err != nil || snap.HostID != hostID {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "firewall.snapshot_not_found")})
		return
	}
	c.JSON(http.StatusOK, snap)
}

func (s *Server) handleCreateFirewallVersion(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Label   string `json:"label"`
		Note    string `json:"note"`
		UseSudo *bool  `json:"useSudo"`
	}
	_ = c.ShouldBindJSON(&req)
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	snap, err := s.fwMgr.CaptureSnapshot(c.Request.Context(), host, req.Label, req.Note, "manual", c.GetString("username"), reqLang(c), useSudo)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "firewall.snapshot", "host", fmt.Sprintf("%s v%d (%s)", host.Name, snap.Version, snap.Label), nil, "success")
	c.JSON(http.StatusCreated, snap)
}

func (s *Server) handleSwitchFirewallVersion(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	versionID := c.Param("versionId")
	var req struct {
		ConfirmTimeoutSec int   `json:"confirmTimeoutSec"`
		UseSudo           *bool `json:"useSudo"`
	}
	_ = c.ShouldBindJSON(&req)
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	res, err := s.fwMgr.SwitchVersion(c.Request.Context(), host, versionID, req.ConfirmTimeoutSec, c.GetString("username"), reqLang(c), useSudo)
	if err != nil {
		s.recordAudit(c, "firewall.switch_version", "host", host.Name, gin.H{"versionId": versionID, "error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "firewall.switch_version", "host", host.Name, gin.H{"versionId": versionID, "confirmTimeout": req.ConfirmTimeoutSec}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleDeleteFirewallVersion(c *gin.Context) {
	hostID := c.Param("hostId")
	versionID := c.Param("versionId")
	if err := s.store.DeleteFirewallSnapshot(hostID, versionID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "firewall.snapshot_not_found")})
		return
	}
	s.recordAudit(c, "firewall.delete_version", "host", hostID, gin.H{"versionId": versionID}, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDiffFirewallVersions(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	fromID := strings.TrimSpace(c.Query("from"))
	toID := strings.TrimSpace(c.DefaultQuery("to", "live"))
	diff, err := s.fwMgr.DiffSnapshots(c.Request.Context(), host, fromID, toID, reqLang(c), parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, diff)
}

func (s *Server) handleSimulatePacket(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		model.PacketSimRequest
		UseSudo *bool `json:"useSudo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	fw, err := s.fwMgr.InspectFirewall(c.Request.Context(), host, reqLang(c), useSudo)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	res := firewall.SimulatePacket(fw, req.PacketSimRequest, reqLang(c))
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleConnectivityMatrix(c *gin.Context) {
	var req struct {
		HostIDs []string `json:"hostIds" binding:"required"`
		Port    int      `json:"port" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.invalid_port")})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "network.matrix_min_hosts")})
		return
	}
	res, err := s.fwMgr.RunConnectivityMatrix(c.Request.Context(), hosts, req.Port)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

// ---- Docker Conntrack Link & Zombie Management ----

func (s *Server) handleListConntrack(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	dockerOnly := true
	rawDockerOnly := strings.ToLower(strings.TrimSpace(c.Query("dockerOnly")))
	if rawDockerOnly == "false" || rawDockerOnly == "0" || rawDockerOnly == "no" {
		dockerOnly = false
	}
	res, err := s.fwMgr.InspectDockerConntrack(c.Request.Context(), host, dockerOnly, reqLang(c), parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleDeleteConntrack(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req model.ConntrackDeleteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	res, err := s.fwMgr.DeleteConntrackEntries(c.Request.Context(), host, req, reqLang(c), useSudo)
	if err != nil {
		s.recordAudit(c, "conntrack.delete", "host", host.Name, gin.H{"count": len(req.Entries), "error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "result": res})
		return
	}
	s.recordAudit(c, "conntrack.delete", "host", host.Name, gin.H{
		"requested": len(req.Entries),
		"deleted":   res.Deleted,
		"failed":    res.Failed,
	}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleUpdateConntrack(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req model.ConntrackUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	res, err := s.fwMgr.UpdateConntrackEntry(c.Request.Context(), host, req, reqLang(c), useSudo)
	action := "conntrack.update"
	if strings.EqualFold(strings.TrimSpace(req.Mode), "replace") {
		action = "conntrack.replace"
	}
	if err != nil {
		s.recordAudit(c, action, "host", host.Name, gin.H{"protocol": req.Target.Protocol, "origSrc": req.Target.OrigSrc, "origDst": req.Target.OrigDst, "error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, action, "host", host.Name, gin.H{
		"mode":     req.Mode,
		"protocol": req.Target.Protocol,
		"origSrc":  req.Target.OrigSrc,
		"origDst":  req.Target.OrigDst,
		"command":  res.Command,
	}, "success")
	c.JSON(http.StatusOK, res)
}
