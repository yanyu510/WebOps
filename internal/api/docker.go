package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"webops/internal/docker"
)

func parseDockerUseSudo(c *gin.Context) bool {
	v := strings.ToLower(strings.TrimSpace(c.Query("useSudo")))
	return v == "1" || v == "true" || v == "yes"
}

func (s *Server) handleDockerOverview(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	ov, err := s.dockerMgr.InspectOverview(c.Request.Context(), host, parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, ov)
}

func (s *Server) handleDockerStats(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	stats, err := s.dockerMgr.GetStats(c.Request.Context(), host, strings.TrimSpace(c.Query("containerId")), parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": stats})
}

const (
	maxDockerLogsPerUser = 8
	maxDockerLogsGlobal  = 32
	maxDockerWriteBody   = 4 << 20   // 4 MiB JSON body cap
	maxDockerWriteText   = 2 << 20   // 2 MiB text content cap
	maxDockerUploadBytes = 512 << 20 // 512 MiB single-file upload cap
)

func (s *Server) acquireDockerLogSlot(userID string) bool {
	s.dockerLogMu.Lock()
	defer s.dockerLogMu.Unlock()
	if s.dockerLogTotal >= maxDockerLogsGlobal || s.dockerLogPerUser[userID] >= maxDockerLogsPerUser {
		return false
	}
	s.dockerLogPerUser[userID]++
	s.dockerLogTotal++
	return true
}

func (s *Server) releaseDockerLogSlot(userID string) {
	s.dockerLogMu.Lock()
	defer s.dockerLogMu.Unlock()
	if s.dockerLogPerUser[userID] > 0 {
		s.dockerLogPerUser[userID]--
		if s.dockerLogPerUser[userID] == 0 {
			delete(s.dockerLogPerUser, userID)
		}
	}
	if s.dockerLogTotal > 0 {
		s.dockerLogTotal--
	}
}

func (s *Server) handleDockerInspectContainer(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	det, err := s.dockerMgr.InspectContainer(c.Request.Context(), host, c.Param("id"), parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	// Never expose plaintext sensitive container env vars or raw inspect JSON to read-only viewers
	if c.GetString("role") == "viewer" {
		for i := range det.Env {
			if det.Env[i].Sensitive {
				det.Env[i].Value = "••••••••"
			}
		}
		det.RawJSON = ""
	}
	c.JSON(http.StatusOK, det)
}

func (s *Server) handleDockerContainerAction(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req docker.ContainerActionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	res, err := s.dockerMgr.ContainerAction(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status := "success"
	if res.Failed > 0 && res.Success == 0 {
		status = "failed"
	}
	s.recordAudit(c, "docker.container."+strings.ToLower(req.Action), "docker", fmt.Sprintf("%s (%s)", host.Name, strings.Join(req.IDs, ",")), map[string]any{
		"action":        req.Action,
		"ids":           req.IDs,
		"force":         req.Force,
		"removeVolumes": req.RemoveVolumes,
		"success":       res.Success,
		"failed":        res.Failed,
	}, status)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleDockerContainerLogsWS(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	cid := strings.TrimSpace(c.Param("id"))
	tail, _ := strconv.Atoi(c.DefaultQuery("tail", "200"))
	timestamps := c.DefaultQuery("timestamps", "1") != "0" && c.DefaultQuery("timestamps", "1") != "false"
	follow := c.DefaultQuery("follow", "1") != "0" && c.DefaultQuery("follow", "1") != "false"
	since := strings.TrimSpace(c.Query("since"))
	useSudo := parseDockerUseSudo(c)
	uid := c.GetString("userId")
	if !s.acquireDockerLogSlot(uid) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many concurrent container log streams"})
		return
	}

	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		s.releaseDockerLogSlot(uid)
		return
	}
	defer s.releaseDockerLogSlot(uid)
	defer ws.Close()

	streamCtx, cancel := context.WithCancel(c.Request.Context())
	defer cancel()

	stream, err := s.dockerMgr.StartContainerLogsStream(streamCtx, host, cid, tail, timestamps, since, follow, useSudo)
	if err != nil {
		_ = ws.WriteJSON(gin.H{"type": "error", "message": err.Error()})
		return
	}
	defer stream.Close()

	// Detect client disconnect so remote `docker logs -f` exits cleanly
	go func() {
		for {
			if _, _, rerr := ws.ReadMessage(); rerr != nil {
				cancel()
				stream.Close()
				return
			}
		}
	}()

	sc := bufio.NewScanner(stream.Output)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if werr := ws.WriteJSON(gin.H{"type": "log", "line": sc.Text()}); werr != nil {
			return
		}
	}
	_ = ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"done"}`))
}

// ---- Container File Management ----

func (s *Server) handleDockerListFiles(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	curPath, entries, err := s.dockerMgr.ListContainerDir(c.Request.Context(), host, c.Param("id"), c.DefaultQuery("path", "/"), parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": curPath, "entries": entries})
}

func (s *Server) handleDockerReadFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	filePath := strings.TrimSpace(c.Query("path"))
	if filePath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.path_required")})
		return
	}
	content, err := s.dockerMgr.ReadContainerFile(c.Request.Context(), host, c.Param("id"), filePath, 2*1024*1024, parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": filePath, "content": content})
}

func (s *Server) handleDockerWriteFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxDockerWriteBody)
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		UseSudo bool   `json:"useSudo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.Content) > maxDockerWriteText {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file content exceeds 2 MiB online edit limit"})
		return
	}
	cid := c.Param("id")
	if err := s.dockerMgr.WriteContainerFile(c.Request.Context(), host, cid, req.Path, req.Content, req.UseSudo); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.file.write", "docker", fmt.Sprintf("%s:%s:%s", host.Name, cid, req.Path), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDockerUploadFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxDockerUploadBytes)
	cid := c.Param("id")
	destDir := strings.TrimSpace(c.PostForm("path"))
	if destDir == "" {
		destDir = "/"
	}
	useSudo := parseDockerUseSudo(c) || c.PostForm("useSudo") == "true" || c.PostForm("useSudo") == "1"

	fh, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing file field"})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	if err := s.dockerMgr.UploadToContainer(c.Request.Context(), host, cid, destDir, fh.Filename, f, useSudo); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.file.upload", "docker", fmt.Sprintf("%s:%s:%s/%s", host.Name, cid, destDir, fh.Filename), map[string]any{"size": fh.Size}, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "filename": fh.Filename, "size": fh.Size})
}

func (s *Server) handleDockerDownloadFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	cid := c.Param("id")
	targetPath := strings.TrimSpace(c.Query("path"))
	if targetPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.path_required")})
		return
	}
	headersWritten := false
	err = s.dockerMgr.DownloadFromContainer(c.Request.Context(), host, cid, targetPath, parseDockerUseSudo(c), func(filename, contentType string, size int64) io.Writer {
		headersWritten = true
		c.Header("Content-Type", contentType)
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, strings.ReplaceAll(filename, `"`, "_"), url.PathEscape(filename)))
		if size >= 0 {
			c.Header("Content-Length", strconv.FormatInt(size, 10))
		}
		c.Status(http.StatusOK)
		return c.Writer
	})
	if err != nil && !headersWritten {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
	}
}

func (s *Server) handleDockerMkdir(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Path    string `json:"path"`
		UseSudo bool   `json:"useSudo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cid := c.Param("id")
	if err := s.dockerMgr.MkdirContainer(c.Request.Context(), host, cid, req.Path, req.UseSudo); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.file.mkdir", "docker", fmt.Sprintf("%s:%s:%s", host.Name, cid, req.Path), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDockerRemoveFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	cid := c.Param("id")
	targetPath := strings.TrimSpace(c.Query("path"))
	if err := s.dockerMgr.RemoveContainerPath(c.Request.Context(), host, cid, targetPath, parseDockerUseSudo(c)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.file.remove", "docker", fmt.Sprintf("%s:%s:%s", host.Name, cid, targetPath), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---- Docker Network Management ----

func (s *Server) handleDockerListNetworks(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	nets, err := s.dockerMgr.ListNetworks(c.Request.Context(), host, parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"networks": nets})
}

func (s *Server) handleDockerCreateNetwork(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req docker.CreateNetworkRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	id, err := s.dockerMgr.CreateNetwork(c.Request.Context(), host, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.network.create", "docker", fmt.Sprintf("%s:%s", host.Name, req.Name), map[string]any{
		"driver": req.Driver, "subnet": req.Subnet, "gateway": req.Gateway,
	}, "success")
	c.JSON(http.StatusOK, gin.H{"id": id, "name": req.Name})
}

func (s *Server) handleDockerRemoveNetwork(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	name := strings.TrimSpace(c.Param("name"))
	if err := s.dockerMgr.RemoveNetwork(c.Request.Context(), host, name, parseDockerUseSudo(c)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.network.remove", "docker", fmt.Sprintf("%s:%s", host.Name, name), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDockerPruneNetworks(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		UseSudo bool `json:"useSudo"`
	}
	_ = c.ShouldBindJSON(&req)
	out, err := s.dockerMgr.PruneNetworks(c.Request.Context(), host, req.UseSudo || parseDockerUseSudo(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.network.prune", "docker", host.Name, nil, "success")
	c.JSON(http.StatusOK, gin.H{"output": out})
}

func (s *Server) handleDockerConnectNetwork(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	netName := strings.TrimSpace(c.Param("name"))
	var req docker.NetworkContainerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.dockerMgr.ConnectContainerNetwork(c.Request.Context(), host, netName, req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.network.connect", "docker", fmt.Sprintf("%s:%s<-%s", host.Name, netName, req.Container), map[string]any{"ipv4": req.IPv4}, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDockerDisconnectNetwork(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	netName := strings.TrimSpace(c.Param("name"))
	var req docker.NetworkContainerReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.dockerMgr.DisconnectContainerNetwork(c.Request.Context(), host, netName, req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "docker.network.disconnect", "docker", fmt.Sprintf("%s:%s-x-%s", host.Name, netName, req.Container), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
