package api

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"webops/internal/ai"
	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/netdebug"
)

// ---- Host Tools & One-Click Tool Installer ----

func (s *Server) handleNetDebugHostTools(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	report, err := s.netDebug.InspectHostTools(c.Request.Context(), host, reqLang(c), parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, report)
}

func (s *Server) handleNetDebugBatchTargets(c *gin.Context) {
	var req struct {
		HostIDs []string `json:"hostIds"`
	}
	_ = c.ShouldBindJSON(&req)

	var targetHosts []*model.Host
	if len(req.HostIDs) > 0 {
		seen := map[string]bool{}
		for _, id := range req.HostIDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			if h, err := s.store.GetHost(id); err == nil {
				targetHosts = append(targetHosts, h)
			}
		}
	} else {
		all, err := s.store.ListHosts("")
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		for _, h := range all {
			if h.Status == "online" {
				targetHosts = append(targetHosts, h)
			}
		}
		if len(targetHosts) == 0 {
			targetHosts = append(targetHosts, all...)
		}
	}

	targets := s.netDebug.InspectBatchTargets(c.Request.Context(), targetHosts, reqLang(c))
	c.JSON(http.StatusOK, gin.H{"targets": targets})
}

func (s *Server) handleNetDebugInstallTools(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Tools   []string `json:"tools" binding:"required"`
		UseSudo *bool    `json:"useSudo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	useSudo := resolveUseSudoFlag(req.UseSudo, c, true)
	output, err := s.netDebug.InstallTools(c.Request.Context(), host, req.Tools, useSudo, reqLang(c))
	if err != nil {
		s.recordAudit(c, "netdebug.install_tools", "host", host.Name, gin.H{"tools": req.Tools, "error": err.Error()}, "failed")
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "output": output})
		return
	}
	s.recordAudit(c, "netdebug.install_tools", "host", host.Name, gin.H{"tools": req.Tools}, "success")
	report, _ := s.netDebug.InspectHostTools(c.Request.Context(), host, reqLang(c), useSudo)
	c.JSON(http.StatusOK, gin.H{"ok": true, "output": output, "tools": report})
}

// ---- Packet Capture, Live WS Stream, Wireshark Upload/Download & Analysis ----

func (s *Server) handleNetDebugListCaptures(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("hostId"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	list, err := s.netDebug.ListCaptures(hostID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleNetDebugStartCapture(c *gin.Context) {
	var req netdebug.StartCaptureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	rec, err := s.netDebug.StartCapture(c.Request.Context(), host, req, c.GetString("username"), reqLang(c))
	if err != nil {
		s.recordAudit(c, "netdebug.capture.start", "host", host.Name, gin.H{"iface": req.Interface, "bpf": req.BPF, "error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.capture.start", "host", host.Name, gin.H{
		"captureId": rec.ID,
		"iface":     rec.Interface,
		"container": rec.ContainerName,
		"bpf":       rec.BPF,
		"engine":    rec.Engine,
	}, "success")
	c.JSON(http.StatusCreated, rec)
}

func (s *Server) handleNetDebugStopCapture(c *gin.Context) {
	id := c.Param("id")
	stopped := s.netDebug.StopCapture(id)
	rec, err := s.netDebug.GetCapture(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	if stopped {
		s.recordAudit(c, "netdebug.capture.stop", "capture", rec.Name, gin.H{"captureId": id}, "success")
	}
	c.JSON(http.StatusOK, gin.H{"stopped": stopped, "capture": rec})
}

func (s *Server) handleNetDebugBatchStartCapture(c *gin.Context) {
	var req netdebug.BatchStartCaptureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hostMap := make(map[string]*model.Host, len(req.Targets))
	for _, t := range req.Targets {
		if _, ok := hostMap[t.HostID]; ok {
			continue
		}
		if h, err := s.store.GetHost(t.HostID); err == nil {
			hostMap[t.HostID] = h
		}
	}
	res, err := s.netDebug.StartBatchCapture(c.Request.Context(), hostMap, req, c.GetString("username"), reqLang(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.capture.batch_start", "batch", res.BatchID, gin.H{
		"targets": len(req.Targets),
		"started": res.Started,
		"failed":  res.Failed,
		"bpf":     req.BPF,
	}, "success")
	c.JSON(http.StatusCreated, res)
}

func (s *Server) handleNetDebugBatchStopCapture(c *gin.Context) {
	var req struct {
		IDs []string `json:"ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	stoppedCount := 0
	var captures []*netdebug.CaptureRecord
	for _, id := range req.IDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if s.netDebug.StopCapture(id) {
			stoppedCount++
		}
		if rec, err := s.netDebug.GetCapture(id); err == nil {
			captures = append(captures, rec)
		}
	}
	s.recordAudit(c, "netdebug.capture.batch_stop", "batch", fmt.Sprintf("%d captures", len(req.IDs)), gin.H{"stopped": stoppedCount}, "success")
	c.JSON(http.StatusOK, gin.H{"stoppedCount": stoppedCount, "captures": captures})
}

func (s *Server) handleNetDebugDeleteCapture(c *gin.Context) {
	id := c.Param("id")
	if err := s.netDebug.DeleteCapture(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	s.recordAudit(c, "netdebug.capture.delete", "capture", id, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleNetDebugUploadCapture(c *gin.Context) {
	fileHdr, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing capture file (.pcap / .pcapng)"})
		return
	}
	f, err := fileHdr.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	rec, err := s.netDebug.ImportUploadedCapture(fileHdr.Filename, f, 50*1024*1024, c.GetString("username"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.capture.upload", "capture", rec.Name, gin.H{"packets": rec.PacketCount, "bytes": rec.ByteCount, "format": rec.FileFormat}, "success")
	c.JSON(http.StatusCreated, rec)
}

func (s *Server) handleNetDebugCapturePackets(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	filter := strings.TrimSpace(c.Query("filter"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "500"))
	packets, matched, totalAll, err := netdebug.ReadCapturePackets(rec.FilePath, filter, offset, limit)
	if err != nil {
		if os.IsNotExist(err) {
			c.JSON(http.StatusOK, gin.H{"capture": rec, "packets": []any{}, "matched": 0, "total": 0})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"capture": rec,
		"packets": packets,
		"matched": matched,
		"total":   totalAll,
		"offset":  offset,
		"limit":   limit,
	})
}

func (s *Server) handleNetDebugPacketDetail(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	num, err := strconv.Atoi(c.Param("num"))
	if err != nil || num < 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid packet number"})
		return
	}
	pkt, err := netdebug.ReadPacketDetail(rec.FilePath, num)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, pkt)
}

func (s *Server) handleNetDebugFollowStream(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	streamID, err := strconv.Atoi(c.Param("streamId"))
	if err != nil || streamID < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid stream id"})
		return
	}
	res, err := netdebug.FollowTCPStream(rec.FilePath, streamID, 512*1024)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugCaptureStats(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	filter := strings.TrimSpace(c.Query("filter"))
	stats, err := netdebug.ComputeCaptureStats(rec.FilePath, filter)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

func (s *Server) handleNetDebugCapturePathGraph(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	filter := strings.TrimSpace(c.Query("filter"))
	opts := netdebug.PathGraphOptions{
		HostID:               rec.HostID,
		HostName:             rec.HostName,
		CaptureContainerName: rec.ContainerName,
	}
	if rec.HostID != "" {
		if h, herr := s.store.GetHost(rec.HostID); herr == nil && h != nil {
			opts.LocalHostHint = strings.TrimSpace(h.Host)
			opts.HostName = h.Name
			defaultSudo := h.Username == "root" || h.AuthType == "password"
			useSudo := parseUseSudoQuery(c, defaultSudo)
			if topo := s.netDebug.LookupHostDockerTopology(c.Request.Context(), h, useSudo); topo != nil {
				opts.ContainerByIP = topo.ContainerByIP
				opts.GatewayByIP = topo.GatewayByIP
			}
		}
	}
	graph, err := netdebug.BuildCapturePathGraphWithOptions(rec.FilePath, filter, opts)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, graph)
}

func (s *Server) handleNetDebugDownloadCapture(c *gin.Context) {
	rec, err := s.netDebug.GetCapture(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "capture not found"})
		return
	}
	filter := strings.TrimSpace(c.Query("filter"))
	safeName := sanitizeDownloadName(rec.Name)
	ext := ".pcap"
	if filter == "" && rec.FileFormat == "pcapng" {
		ext = ".pcapng"
	}
	if !strings.HasSuffix(strings.ToLower(safeName), ext) {
		safeName += ext
	}
	if filter != "" && !strings.Contains(safeName, "-filtered") {
		safeName = strings.TrimSuffix(safeName, ".pcap") + "-filtered.pcap"
	}

	c.Header("Content-Type", "application/vnd.tcpdump.pcap")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, safeName, url.PathEscape(safeName)))

	if filter == "" {
		c.File(rec.FilePath)
		return
	}
	c.Status(http.StatusOK)
	_, _ = netdebug.ExportFilteredPCAP(rec.FilePath, filter, c.Writer)
}

func sanitizeDownloadName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	var sb strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "._")
	if out == "" {
		return "capture"
	}
	return out
}

func (s *Server) handleNetDebugCaptureWS(c *gin.Context) {
	capID := c.Param("id")
	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	lc, ok := s.netDebug.GetLiveCapture(capID)
	if !ok {
		rec, err := s.netDebug.GetCapture(capID)
		if err != nil {
			_ = ws.WriteJSON(netdebug.CaptureEvent{Type: "error", Message: "capture not found"})
			return
		}
		_ = ws.WriteJSON(netdebug.CaptureEvent{Type: "done", Record: rec})
		return
	}

	ch, backlog, recSnap, alreadyDone := lc.Subscribe()
	defer lc.Unsubscribe(ch)

	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	_ = ws.WriteJSON(netdebug.CaptureEvent{Type: "status", Record: &recSnap})
	if len(backlog) > 0 {
		for i := 0; i < len(backlog); i += 64 {
			end := i + 64
			if end > len(backlog) {
				end = len(backlog)
			}
			_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if err := ws.WriteJSON(netdebug.CaptureEvent{Type: "packets", Packets: backlog[i:end]}); err != nil {
				return
			}
		}
	}
	if alreadyDone {
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = ws.WriteJSON(netdebug.CaptureEvent{Type: "done", Record: &recSnap})
		return
	}

	// Read client stop/close messages in background
	clientClosed := make(chan struct{})
	go func() {
		defer close(clientClosed)
		for {
			_, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if strings.Contains(string(msg), `"stop"`) {
				lc.Stop()
			}
		}
	}()

	pingTicker := time.NewTicker(20 * time.Second)
	defer pingTicker.Stop()

	sendFinalDone := func() {
		finalRec := lc.RecordCopy()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = ws.WriteJSON(netdebug.CaptureEvent{Type: "done", Record: &finalRec, Message: finalRec.Error})
	}

	for {
		select {
		case <-clientClosed:
			return
		case <-pingTicker.C:
			if err := ws.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(5*time.Second)); err != nil {
				return
			}
		case ev, open := <-ch:
			if !open {
				// Channel closed without delivering an explicit "done" event — send authoritative final state.
				sendFinalDone()
				return
			}
			if ev.Type == "packet" && ev.Packet != nil {
				// Coalesce queued packets into a single WS frame (up to 64 packets) to prevent
				// browser/WS backpressure during high-rate 20k-packet bursts.
				batch := make([]*netdebug.DecodedPacket, 1, 64)
				batch[0] = ev.Packet
				var trailing *netdebug.CaptureEvent
				channelClosed := false
			drain:
				for len(batch) < 64 {
					select {
					case nextEv, ok2 := <-ch:
						if !ok2 {
							channelClosed = true
							break drain
						}
						if nextEv.Type == "packet" && nextEv.Packet != nil {
							batch = append(batch, nextEv.Packet)
						} else {
							evCopy := nextEv
							trailing = &evCopy
							break drain
						}
					default:
						break drain
					}
				}
				_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
				if len(batch) == 1 {
					if err := ws.WriteJSON(netdebug.CaptureEvent{Type: "packet", Packet: batch[0]}); err != nil {
						return
					}
				} else {
					if err := ws.WriteJSON(netdebug.CaptureEvent{Type: "packets", Packets: batch}); err != nil {
						return
					}
				}
				if trailing != nil {
					_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
					if err := ws.WriteJSON(*trailing); err != nil {
						return
					}
					if trailing.Type == "done" {
						return
					}
				} else if channelClosed {
					sendFinalDone()
					return
				}
				continue
			}

			_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if err := ws.WriteJSON(ev); err != nil {
				return
			}
			if ev.Type == "done" {
				return
			}
		}
	}
}

// ---- Sockets, Port Scanner & Ephemeral Echo Listener ----

func (s *Server) handleNetDebugSockets(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.InspectSockets(c.Request.Context(), host, parseUseSudoQuery(c, true))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugPortScan(c *gin.Context) {
	var req netdebug.PortScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.ScanPorts(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.port_scan", "host", host.Name, gin.H{"target": req.Target, "ports": req.Ports, "open": res.OpenCount}, "success")
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugListEcho(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("hostId"))
	c.JSON(http.StatusOK, s.netDebug.ListEchoListeners(hostID))
}

func (s *Server) handleNetDebugStartEcho(c *gin.Context) {
	var req netdebug.EchoListenerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	sess, err := s.netDebug.StartEchoListener(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.echo.start", "host", host.Name, gin.H{"proto": sess.Protocol, "port": sess.Port}, "success")
	c.JSON(http.StatusCreated, sess)
}

func (s *Server) handleNetDebugStopEcho(c *gin.Context) {
	id := c.Param("id")
	stopped := s.netDebug.StopEchoListener(id)
	sess, _ := s.netDebug.GetEchoListener(id)
	c.JSON(http.StatusOK, gin.H{"stopped": stopped, "session": sess})
}

// ---- Multi-Protocol Probes ----

func (s *Server) handleNetDebugProbeHTTP(c *gin.Context) {
	var req netdebug.HTTPProbeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.ProbeHTTP(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugInspectTLS(c *gin.Context) {
	var req netdebug.TLSInspectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.InspectTLS(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugProbeDNS(c *gin.Context) {
	var req netdebug.DNSProbeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.ProbeDNS(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugProbeRaw(c *gin.Context) {
	var req netdebug.RawSocketProbeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.ProbeRawSocket(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugProbeSIP(c *gin.Context) {
	var req netdebug.SIPProbeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.ProbeSIP(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

// ---- Unified Protocol Mock Servers (HTTP/HTTPS, TLS, DNS, SIP, TCP/UDP/WS) ----

func (s *Server) handleNetDebugListProtoServers(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("hostId"))
	protocol := strings.TrimSpace(c.Query("protocol"))
	c.JSON(http.StatusOK, s.netDebug.ListProtoServers(hostID, protocol))
}

func (s *Server) handleNetDebugStartProtoServer(c *gin.Context) {
	var req netdebug.ProtoServerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	sess, err := s.netDebug.StartProtoServer(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.proto_server.start", "host", host.Name, gin.H{
		"protocol":  sess.Protocol,
		"transport": sess.Transport,
		"port":      sess.Port,
	}, "success")
	c.JSON(http.StatusCreated, sess)
}

func (s *Server) handleNetDebugGetProtoServer(c *gin.Context) {
	sess, ok := s.netDebug.GetProtoServer(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "protocol server session not found"})
		return
	}
	c.JSON(http.StatusOK, sess)
}

func (s *Server) handleNetDebugStopProtoServer(c *gin.Context) {
	id := c.Param("id")
	stopped := s.netDebug.StopProtoServer(id)
	sess, _ := s.netDebug.GetProtoServer(id)
	c.JSON(http.StatusOK, gin.H{"stopped": stopped, "session": sess})
}

func (s *Server) handleNetDebugClearProtoServer(c *gin.Context) {
	id := c.Param("id")
	cleared := s.netDebug.ClearProtoServerMessages(id)
	sess, _ := s.netDebug.GetProtoServer(id)
	c.JSON(http.StatusOK, gin.H{"cleared": cleared, "session": sess})
}

// ---- Path, Kernel Netstack & Node-to-Node Bandwidth ----

func (s *Server) handleNetDebugPathDiag(c *gin.Context) {
	var req netdebug.PathDiagRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	host, err := s.store.GetHost(req.HostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.RunPathDiag(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugKernelNetstack(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.InspectKernelNetstack(c.Request.Context(), host, reqLang(c), parseUseSudoQuery(c, false))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleNetDebugBandwidth(c *gin.Context) {
	var req netdebug.BandwidthTestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	clientHost, err := s.store.GetHost(req.ClientHostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	serverHost, err := s.store.GetHost(req.ServerHostID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res, err := s.netDebug.RunBandwidthTest(c.Request.Context(), clientHost, serverHost, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "netdebug.bandwidth", "host", clientHost.Name+" -> "+serverHost.Name, gin.H{"mbps": res.Mbps, "engine": res.Engine}, "success")
	c.JSON(http.StatusOK, res)
}

// ---- Saved Probes CRUD ----

func (s *Server) handleNetDebugListSavedProbes(c *gin.Context) {
	list, err := s.store.ListNetDebugSavedProbes(strings.TrimSpace(c.Query("kind")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleNetDebugCreateSavedProbe(c *gin.Context) {
	var req struct {
		Name       string `json:"name" binding:"required"`
		Kind       string `json:"kind" binding:"required"`
		HostID     string `json:"hostId"`
		ConfigJSON string `json:"configJson" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p := &model.NetDebugSavedProbe{
		ID:         uuid.NewString(),
		Name:       strings.TrimSpace(req.Name),
		Kind:       strings.ToLower(strings.TrimSpace(req.Kind)),
		HostID:     strings.TrimSpace(req.HostID),
		ConfigJSON: req.ConfigJSON,
		CreatedBy:  c.GetString("username"),
	}
	if err := s.store.CreateNetDebugSavedProbe(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, p)
}

func (s *Server) handleNetDebugDeleteSavedProbe(c *gin.Context) {
	if err := s.store.DeleteNetDebugSavedProbe(c.Param("id")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "saved probe not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---- AI Network Diagnosis ----

func (s *Server) handleNetDebugAIDiagnose(c *gin.Context) {
	var req struct {
		Kind     string           `json:"kind" binding:"required"` // capture | multi-host-capture | http | tls | dns | sip | path | kernel
		HostName string           `json:"hostName"`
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
		defaultQ := i18n.L(lang,
			fmt.Sprintf("请根据以下 %s 网络调试诊断数据，分析可能存在的根因、瓶颈或异常，并给出可执行的排查与修复建议（包含具体 Linux 命令或 sysctl/防火墙建议）。", req.Kind),
			fmt.Sprintf("Analyze the following %s network diagnostic telemetry, identify likely root causes, bottlenecks, or anomalies, and provide actionable troubleshooting and remediation commands.", req.Kind),
		)
		msgs = append(msgs, ai.ChatMessage{Role: "user", Content: defaultQ})
	}

	resp, err := s.aiEngine.Chat(c.Request.Context(), ai.ChatRequest{
		HostName:        req.HostName,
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
