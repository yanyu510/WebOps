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

func (s *Server) handleNetworkOverview(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	ov, err := s.fwMgr.InspectNetworkOverview(c.Request.Context(), host, reqLang(c))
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
	st, err := s.fwMgr.InspectFirewall(c.Request.Context(), host, reqLang(c))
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
		Token string `json:"token"`
	}
	_ = c.ShouldBindJSON(&req)
	st, err := s.fwMgr.ConfirmPending(c.Request.Context(), host, strings.TrimSpace(req.Token), reqLang(c))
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
		Token string `json:"token"`
	}
	_ = c.ShouldBindJSON(&req)
	st, err := s.fwMgr.RollbackPending(c.Request.Context(), host, strings.TrimSpace(req.Token), reqLang(c))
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
	list, err := s.store.ListFirewallSnapshots(hostID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleCreateFirewallVersion(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Label string `json:"label"`
		Note  string `json:"note"`
	}
	_ = c.ShouldBindJSON(&req)
	snap, err := s.fwMgr.CaptureSnapshot(c.Request.Context(), host, req.Label, req.Note, "manual", c.GetString("username"), reqLang(c))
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
		ConfirmTimeoutSec int `json:"confirmTimeoutSec"`
	}
	_ = c.ShouldBindJSON(&req)
	res, err := s.fwMgr.SwitchVersion(c.Request.Context(), host, versionID, req.ConfirmTimeoutSec, c.GetString("username"), reqLang(c))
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
	diff, err := s.fwMgr.DiffSnapshots(c.Request.Context(), host, fromID, toID, reqLang(c))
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
	var req model.PacketSimRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	fw, err := s.fwMgr.InspectFirewall(c.Request.Context(), host, reqLang(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	res := firewall.SimulatePacket(fw, req, reqLang(c))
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
