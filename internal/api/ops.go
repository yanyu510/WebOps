package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

// ---- Terminal WebSocket ----

func (s *Server) handleTerminalWS(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	cols, _ := strconv.Atoi(c.DefaultQuery("cols", "100"))
	rows, _ := strconv.Atoi(c.DefaultQuery("rows", "30"))
	mwConnID := strings.TrimSpace(c.Query("mwConnId"))
	dockerContainer := strings.TrimSpace(c.Query("dockerContainer"))

	var startCmd, banner string
	var cleanupCLI func()
	if mwConnID != "" {
		conn, cerr := s.store.GetMiddlewareConnection(mwConnID)
		if cerr != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "middleware connection not found"})
			return
		}
		if conn.HostID != host.ID {
			c.JSON(http.StatusBadRequest, gin.H{"error": "middleware connection does not belong to target host"})
			return
		}
		if conn.ReadOnly {
			c.JSON(http.StatusForbidden, gin.H{"error": "interactive CLI is disabled for read-only connections"})
			return
		}
		_, scmd, bnr, cln, perr := s.mwMgr.PrepareInteractiveCLI(c.Request.Context(), conn)
		if perr != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": perr.Error()})
			return
		}
		startCmd = scmd
		banner = bnr
		cleanupCLI = cln
	} else if dockerContainer != "" {
		shell := strings.TrimSpace(c.DefaultQuery("dockerShell", "auto"))
		user := strings.TrimSpace(c.Query("dockerUser"))
		workdir := strings.TrimSpace(c.Query("dockerWorkdir"))
		useSudo := parseDockerUseSudo(c)
		scmd, bnr, cln, perr := s.dockerMgr.PrepareExecTerminal(c.Request.Context(), host, dockerContainer, shell, user, workdir, useSudo)
		if perr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": perr.Error()})
			return
		}
		startCmd = scmd
		banner = bnr
		cleanupCLI = cln
	}

	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		if cleanupCLI != nil {
			cleanupCLI()
		}
		return
	}
	if cleanupCLI != nil {
		defer cleanupCLI()
	}
	defer ws.Close()

	if mwConnID != "" {
		s.recordAudit(c, "middleware.cli.open", "middleware", fmt.Sprintf("%s (%s)", host.Name, banner), nil, "success")
		_ = s.sshMgr.ServeTerminalCommand(c.Request.Context(), host, ws, cols, rows, startCmd, banner)
		return
	}
	if dockerContainer != "" {
		s.recordAudit(c, "docker.container.exec", "docker", fmt.Sprintf("%s (%s)", host.Name, dockerContainer), nil, "success")
		_ = s.sshMgr.ServeTerminalCommand(c.Request.Context(), host, ws, cols, rows, startCmd, banner)
		return
	}
	s.recordAudit(c, "terminal.open", "host", fmt.Sprintf("%s (%s:%d)", host.Name, host.Host, host.Port), nil, "success")
	_ = s.sshMgr.ServeTerminal(c.Request.Context(), host, ws, cols, rows)
}

// ---- Single-Host SFTP File Operations ----

func (s *Server) handleListFiles(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	curPath, entries, err := s.sshMgr.ListDir(c.Request.Context(), host, c.Query("path"))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"path":    curPath,
		"entries": entries,
	})
}

func (s *Server) handleReadFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	filePath := c.Query("path")
	if filePath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.path_required")})
		return
	}
	content, err := s.sshMgr.ReadTextFile(c.Request.Context(), host, filePath, 2*1024*1024)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": filePath, "content": content})
}

func (s *Server) handleWriteFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4<<20)
	var req struct {
		Path    string `json:"path" binding:"required"`
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.Content) > 2<<20 {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "file content exceeds 2 MiB online edit limit"})
		return
	}
	if err := s.sshMgr.WriteTextFile(c.Request.Context(), host, req.Path, req.Content); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "file.edit", "host", fmt.Sprintf("%s:%s", host.Name, req.Path), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func setAttachmentHeader(c *gin.Context, filename string) {
	clean := strings.TrimSpace(filename)
	if clean == "" || clean == "." || clean == "/" {
		clean = "download"
	}
	var ascii strings.Builder
	for _, r := range clean {
		if r >= 0x20 && r <= 0x7e && r != '"' && r != '\\' && r != ';' {
			ascii.WriteRune(r)
		} else {
			ascii.WriteByte('_')
		}
	}
	fallback := strings.TrimSpace(ascii.String())
	if fallback == "" {
		fallback = "download"
	}
	c.Header("Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, fallback, url.PathEscape(clean)))
}

func (s *Server) handleDownloadFile(c *gin.Context) {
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

	info, stream, cleanup, err := s.sshMgr.OpenDownload(c.Request.Context(), host, filePath)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	defer cleanup()

	baseName := path.Base(strings.TrimRight(filePath, "/"))
	if baseName == "" || baseName == "." || baseName == "/" {
		baseName = host.Name
	}

	if info.IsDir() {
		setAttachmentHeader(c, baseName+".zip")
		c.Header("Content-Type", "application/zip")
		s.recordAudit(c, "file.download", "host", fmt.Sprintf("%s:%s (dir zip)", host.Name, filePath), nil, "success")
	} else {
		setAttachmentHeader(c, baseName)
		c.Header("Content-Type", "application/octet-stream")
		if info.Size() >= 0 {
			c.Header("Content-Length", strconv.FormatInt(info.Size(), 10))
		}
		s.recordAudit(c, "file.download", "host", fmt.Sprintf("%s:%s (%dB)", host.Name, filePath, info.Size()), nil, "success")
	}

	c.Status(http.StatusOK)
	_ = stream(c.Writer)
}

func (s *Server) handleDownloadArchive(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Paths       []string `json:"paths" binding:"required"`
		ArchiveName string   `json:"archiveName"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(req.Paths) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.paths_required")})
		return
	}

	stream, cleanup, err := s.sshMgr.OpenArchiveDownload(c.Request.Context(), host, req.Paths)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	defer cleanup()

	archiveName := strings.TrimSpace(req.ArchiveName)
	if archiveName == "" {
		archiveName = fmt.Sprintf("%s-files-%s.zip", host.Name, time.Now().Format("20060102-150405"))
	} else if !strings.HasSuffix(strings.ToLower(archiveName), ".zip") {
		archiveName += ".zip"
	}

	setAttachmentHeader(c, archiveName)
	c.Header("Content-Type", "application/zip")
	s.recordAudit(c, "file.download_archive", "host", fmt.Sprintf("%s (%d items)", host.Name, len(req.Paths)), gin.H{"paths": req.Paths}, "success")
	c.Status(http.StatusOK)
	_ = stream(c.Writer)
}

func (s *Server) handleMultiHostDownload(c *gin.Context) {
	var req struct {
		HostIDs    []string `json:"hostIds" binding:"required"`
		RemotePath string   `json:"remotePath" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	req.RemotePath = strings.TrimSpace(req.RemotePath)
	if req.RemotePath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.remote_path_required")})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.no_valid_selected")})
		return
	}

	baseName := path.Base(strings.TrimRight(req.RemotePath, "/"))
	if baseName == "" || baseName == "." || baseName == "/" || baseName == "~" {
		baseName = "files"
	}
	archiveName := fmt.Sprintf("webops-%s-%dhosts-%s.zip", baseName, len(hosts), time.Now().Format("20060102-150405"))

	setAttachmentHeader(c, archiveName)
	c.Header("Content-Type", "application/zip")
	s.recordAudit(c, "transfer.download", "cluster", fmt.Sprintf("%s from %d hosts", req.RemotePath, len(hosts)), gin.H{"hostCount": len(hosts), "remotePath": req.RemotePath}, "success")
	c.Status(http.StatusOK)
	_ = s.sshMgr.DownloadMultiHostArchive(c.Request.Context(), hosts, req.RemotePath, c.Writer)
}

func (s *Server) handleUploadSingleFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	targetDir := c.PostForm("path")
	form, err := c.MultipartForm()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	files := form.File["files"]
	if len(files) == 0 {
		files = form.File["file"]
	}
	if len(files) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.no_file_provided")})
		return
	}
	relPaths := form.Value["relativePaths"]
	batch := make([]sshmgr.BatchUploadItem, 0, len(files))
	for i, fh := range files {
		fileHeader := fh
		nameOrRel := fileHeader.Filename
		if i < len(relPaths) && strings.TrimSpace(relPaths[i]) != "" {
			nameOrRel = relPaths[i]
		}
		batch = append(batch, sshmgr.BatchUploadItem{
			RelPath: sshmgr.SanitizeRelativePath(nameOrRel),
			Open: func() (io.ReadCloser, error) {
				return fileHeader.Open()
			},
		})
	}
	uploaded, uerr := s.sshMgr.UploadFilesBatch(c.Request.Context(), host, targetDir, batch)
	if uerr != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": uerr.Error()})
		return
	}
	s.recordAudit(c, "file.upload", "host", fmt.Sprintf("%s -> %s (%d files)", host.Name, targetDir, len(uploaded)), gin.H{"files": uploaded}, "success")
	c.JSON(http.StatusOK, gin.H{"uploaded": uploaded})
}

func (s *Server) handleMkdir(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.sshMgr.Mkdir(c.Request.Context(), host, req.Path); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleRenameFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		OldPath string `json:"oldPath" binding:"required"`
		NewPath string `json:"newPath" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.sshMgr.Rename(c.Request.Context(), host, req.OldPath, req.NewPath); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleRemoveFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	target := c.Query("path")
	if target == "" || target == "/" {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "file.invalid_path")})
		return
	}
	if err := s.sshMgr.Remove(c.Request.Context(), host, target); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "file.delete", "host", fmt.Sprintf("%s:%s", host.Name, target), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChmodFile(c *gin.Context) {
	host, err := s.store.GetHost(c.Param("hostId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req struct {
		Path string `json:"path" binding:"required"`
		Mode string `json:"mode" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.sshMgr.Chmod(c.Request.Context(), host, req.Path, req.Mode); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---- Multi-Host Sync File Upload (Chunked Resumable + Single-Host Relay + Job Control) ----

const defaultTransferChunkSize int64 = 4 * 1024 * 1024 // 4 MiB

func (s *Server) resolveRelaySelection(relayMode, relayHostID string, targetHosts []*model.Host) (mode, hostID, hostName string) {
	mode = strings.ToLower(strings.TrimSpace(relayMode))
	if mode == "" {
		if len(targetHosts) > 1 {
			mode = "relay"
		} else {
			mode = "direct"
		}
	}
	if mode != "relay" || len(targetHosts) <= 1 {
		return "direct", "", ""
	}
	if strings.TrimSpace(relayHostID) != "" {
		if rh, err := s.store.GetHost(strings.TrimSpace(relayHostID)); err == nil {
			return "relay", rh.ID, rh.Name
		}
	}
	return "relay", targetHosts[0].ID, targetHosts[0].Name
}

func (s *Server) handleInitResumableTransfer(c *gin.Context) {
	var req struct {
		HostIDs        []string `json:"hostIds" binding:"required"`
		TargetDir      string   `json:"targetDir"`
		ConflictPolicy string   `json:"conflictPolicy"`
		FileMode       string   `json:"fileMode"`
		PostCommand    string   `json:"postCommand"`
		PostUseSudo    bool     `json:"postUseSudo"`
		Concurrency    int      `json:"concurrency"`
		RelayMode      string   `json:"relayMode"`
		RelayHostID    string   `json:"relayHostId"`
		Files          []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"files" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.select_at_least_one")})
		return
	}
	if len(req.Files) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.min_one_file")})
		return
	}

	targetDir := strings.TrimSpace(req.TargetDir)
	if targetDir == "" {
		targetDir = "/tmp"
	}
	conflictPolicy := strings.TrimSpace(req.ConflictPolicy)
	if conflictPolicy == "" {
		conflictPolicy = "overwrite"
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}

	relayMode, relayHostID, relayHostName := s.resolveRelaySelection(req.RelayMode, req.RelayHostID, hosts)

	jobID := uuid.NewString()
	stagingDir := filepath.Join(s.cfg.UploadStagingDir, jobID)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var totalBytes int64
	items := make([]model.TransferFileItem, 0, len(req.Files))
	usedNames := make(map[string]int)
	for _, f := range req.Files {
		safeName := sshmgr.SanitizeRelativePath(f.Name)
		usedNames[safeName]++
		if usedNames[safeName] > 1 {
			dirPart := path.Dir(safeName)
			basePart := path.Base(safeName)
			ext := filepath.Ext(basePart)
			stem := strings.TrimSuffix(basePart, ext)
			dedupBase := fmt.Sprintf("%s_%d%s", stem, usedNames[safeName], ext)
			if dirPart != "" && dirPart != "." {
				safeName = path.Join(dirPart, dedupBase)
			} else {
				safeName = dedupBase
			}
		}
		if f.Size < 0 {
			f.Size = 0
		}
		totalBytes += f.Size
		items = append(items, model.TransferFileItem{
			Name:          safeName,
			Size:          f.Size,
			UploadedBytes: 0,
			ChunkSize:     defaultTransferChunkSize,
			StagedPath:    filepath.Join(stagingDir, filepath.FromSlash(safeName)),
		})
	}

	hostResults := make([]model.TransferHostResult, 0, len(hosts))
	for _, h := range hosts {
		via := "direct"
		if relayMode == "relay" {
			if h.ID == relayHostID {
				via = "relay"
			} else {
				via = "via:" + relayHostName
			}
		}
		hostResults = append(hostResults, model.TransferHostResult{
			JobID:      jobID,
			HostID:     h.ID,
			HostName:   h.Name,
			HostAddr:   fmt.Sprintf("%s:%d", h.Host, h.Port),
			Status:     "pending",
			ViaRelay:   via,
			TotalBytes: totalBytes,
			UpdatedAt:  time.Now().UTC(),
		})
	}

	job := &model.TransferJob{
		ID:             jobID,
		Files:          items,
		TargetDir:      targetDir,
		ConflictPolicy: conflictPolicy,
		FileMode:       strings.TrimSpace(req.FileMode),
		PostCommand:    strings.TrimSpace(req.PostCommand),
		PostUseSudo:    req.PostUseSudo,
		RelayMode:      relayMode,
		RelayHostID:    relayHostID,
		RelayHostName:  relayHostName,
		Concurrency:    concurrency,
		UploadedBytes:  0,
		TotalBytes:     totalBytes,
		Status:         "uploading_client",
		CreatedBy:      c.GetString("username"),
		StagingDir:     stagingDir,
		CreatedAt:      time.Now().UTC(),
		HostResults:    hostResults,
	}
	if err := s.store.CreateTransferJob(job); err != nil {
		_ = os.RemoveAll(stagingDir)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.recordAudit(c, "transfer.init", "cluster",
		fmt.Sprintf("%d files (%dB) -> %d hosts (%s, mode=%s)", len(items), totalBytes, len(hosts), targetDir, relayMode),
		gin.H{"jobId": jobID, "relayMode": relayMode, "relayHost": relayHostName}, "success")

	c.JSON(http.StatusCreated, gin.H{
		"job":       job,
		"chunkSize": defaultTransferChunkSize,
	})
}

func (s *Server) handleUploadTransferChunk(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	if job.Status == "stopped" {
		c.JSON(http.StatusConflict, gin.H{"error": tr(c, "transfer.stopped")})
		return
	}
	if job.Status == "paused" {
		c.JSON(http.StatusConflict, gin.H{"error": tr(c, "transfer.paused")})
		return
	}

	fileIndex, err := strconv.Atoi(c.DefaultQuery("fileIndex", "0"))
	if err != nil || fileIndex < 0 || fileIndex >= len(job.Files) {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.invalid_file_index")})
		return
	}
	offset, err := strconv.ParseInt(c.DefaultQuery("offset", "0"), 10, 64)
	if err != nil || offset < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.invalid_offset")})
		return
	}

	if err := os.MkdirAll(job.StagingDir, 0o700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	relName := sshmgr.SanitizeRelativePath(job.Files[fileIndex].Name)
	stagedPath := filepath.Join(job.StagingDir, filepath.FromSlash(relName))
	if err := os.MkdirAll(filepath.Dir(stagedPath), 0o700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	f, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	// Cap single chunk body at 32 MiB to avoid memory spikes.
	data, err := io.ReadAll(io.LimitReader(c.Request.Body, 32*1024*1024))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(data) > 0 {
		if _, err := f.WriteAt(data, offset); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}

	endOffset := offset + int64(len(data))
	if endOffset > job.Files[fileIndex].UploadedBytes {
		job.Files[fileIndex].UploadedBytes = endOffset
	}
	if job.Files[fileIndex].Size > 0 && job.Files[fileIndex].UploadedBytes > job.Files[fileIndex].Size {
		job.Files[fileIndex].UploadedBytes = job.Files[fileIndex].Size
	}

	var sumUploaded int64
	for _, fi := range job.Files {
		sumUploaded += fi.UploadedBytes
	}
	job.UploadedBytes = sumUploaded
	if err := s.store.UpdateTransferJobFiles(job.ID, job.Files, sumUploaded); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.transferHub.Publish(sshmgr.TransferEvent{
		Type:          "job_status",
		JobID:         job.ID,
		JobStatus:     job.Status,
		UploadedBytes: sumUploaded,
		RelayHostID:   job.RelayHostID,
		RelayHostName: job.RelayHostName,
	})

	c.JSON(http.StatusOK, gin.H{
		"fileIndex":          fileIndex,
		"uploadedBytes":      job.Files[fileIndex].UploadedBytes,
		"totalUploadedBytes": sumUploaded,
		"totalBytes":         job.TotalBytes,
	})
}

func (s *Server) syncJobStagingProgress(job *model.TransferJob) bool {
	allComplete := true
	var sum int64
	for i := range job.Files {
		relName := sshmgr.SanitizeRelativePath(job.Files[i].Name)
		p := filepath.Join(job.StagingDir, filepath.FromSlash(relName))
		job.Files[i].StagedPath = p
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			sz := st.Size()
			if job.Files[i].Size > 0 && sz > job.Files[i].Size {
				sz = job.Files[i].Size
			}
			job.Files[i].UploadedBytes = sz
			if job.Files[i].UploadedBytes < job.Files[i].Size {
				allComplete = false
			}
		} else {
			job.Files[i].UploadedBytes = 0
			allComplete = false
		}
		sum += job.Files[i].UploadedBytes
	}
	job.UploadedBytes = sum
	return allComplete
}

func (s *Server) handleGetTransferUploadState(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	complete := s.syncJobStagingProgress(job)
	_ = s.store.UpdateTransferJobFiles(job.ID, job.Files, job.UploadedBytes)
	c.JSON(http.StatusOK, gin.H{
		"job":       job,
		"complete":  complete,
		"chunkSize": defaultTransferChunkSize,
	})
}

func (s *Server) handleStartTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	if s.sshMgr.IsTransferActive(job.ID) {
		c.JSON(http.StatusOK, job)
		return
	}
	if !s.syncJobStagingProgress(job) {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.staging_incomplete")})
		return
	}
	_ = s.store.UpdateTransferJobFiles(job.ID, job.Files, job.UploadedBytes)

	hostIDs := make([]string, 0, len(job.HostResults))
	for _, hr := range job.HostResults {
		if hr.Status != "success" {
			hostIDs = append(hostIDs, hr.HostID)
		}
	}
	hosts, err := s.store.GetHostsByIDs(hostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.no_pending_hosts")})
		return
	}

	job.Status = "running"
	_ = s.store.UpdateTransferJobStatus(job.ID, "running")
	go s.sshMgr.RunMultiHostUpload(job, hosts, job.Concurrency, s.transferHub)
	c.JSON(http.StatusAccepted, job)
}

func (s *Server) handlePauseTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	wasActive := s.sshMgr.PauseTransfer(job.ID)
	if !wasActive && (job.Status == "uploading_client" || job.Status == "running") {
		_ = s.store.UpdateTransferJobStatus(job.ID, "paused")
		s.transferHub.Publish(sshmgr.TransferEvent{
			Type:          "job_status",
			JobID:         job.ID,
			JobStatus:     "paused",
			UploadedBytes: job.UploadedBytes,
			RelayHostID:   job.RelayHostID,
			RelayHostName: job.RelayHostName,
		})
	}
	updated, _ := s.store.GetTransferJob(job.ID)
	s.recordAudit(c, "transfer.pause", "cluster", job.ID, nil, "success")
	c.JSON(http.StatusOK, updated)
}

func (s *Server) handleResumeTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	if s.sshMgr.IsTransferActive(job.ID) {
		c.JSON(http.StatusOK, gin.H{"needClientUpload": false, "job": job})
		return
	}

	complete := s.syncJobStagingProgress(job)
	_ = s.store.UpdateTransferJobFiles(job.ID, job.Files, job.UploadedBytes)

	if !complete {
		job.Status = "uploading_client"
		_ = s.store.UpdateTransferJobStatus(job.ID, "uploading_client")
		s.transferHub.Publish(sshmgr.TransferEvent{
			Type:          "job_status",
			JobID:         job.ID,
			JobStatus:     "uploading_client",
			UploadedBytes: job.UploadedBytes,
			RelayHostID:   job.RelayHostID,
			RelayHostName: job.RelayHostName,
		})
		c.JSON(http.StatusOK, gin.H{
			"needClientUpload": true,
			"chunkSize":        defaultTransferChunkSize,
			"job":              job,
		})
		return
	}

	// All staged files are present on control node -> resume distribution from remote .webops.part breakpoints.
	pendingIDs := make([]string, 0, len(job.HostResults))
	for _, hr := range job.HostResults {
		if hr.Status != "success" {
			pendingIDs = append(pendingIDs, hr.HostID)
		}
	}
	if len(pendingIDs) == 0 {
		_ = s.store.FinishTransferJob(job.ID, "completed")
		updated, _ := s.store.GetTransferJob(job.ID)
		c.JSON(http.StatusOK, gin.H{"needClientUpload": false, "job": updated})
		return
	}
	hosts, err := s.store.GetHostsByIDs(pendingIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.no_resumable_hosts")})
		return
	}

	job.Status = "running"
	_ = s.store.UpdateTransferJobStatus(job.ID, "running")
	s.recordAudit(c, "transfer.resume", "cluster", fmt.Sprintf("%s (%d hosts)", job.ID, len(hosts)), nil, "success")
	go s.sshMgr.RunMultiHostUpload(job, hosts, job.Concurrency, s.transferHub)
	c.JSON(http.StatusAccepted, gin.H{"needClientUpload": false, "job": job})
}

func (s *Server) handleStopTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	wasActive := s.sshMgr.StopTransfer(job.ID)
	if !wasActive {
		for _, hr := range job.HostResults {
			if hr.Status != "success" {
				hr.Status = "stopped"
				hr.SpeedBps = 0
				hr.UpdatedAt = time.Now().UTC()
				_ = s.store.UpdateTransferHostResult(&hr)
				copyHR := hr
				s.transferHub.Publish(sshmgr.TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &copyHR})
			}
		}
		_ = s.store.FinishTransferJob(job.ID, "stopped")
		s.transferHub.Publish(sshmgr.TransferEvent{Type: "job_done", JobID: job.ID, JobStatus: "stopped"})
	}
	updated, _ := s.store.GetTransferJob(job.ID)
	s.recordAudit(c, "transfer.stop", "cluster", job.ID, nil, "success")
	c.JSON(http.StatusOK, updated)
}

func (s *Server) handleDeleteTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	_ = s.sshMgr.StopTransfer(job.ID)
	if job.StagingDir != "" {
		_ = os.RemoveAll(job.StagingDir)
	}
	if err := s.store.DeleteTransferJob(job.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMultiHostUpload(c *gin.Context) {
	form, err := c.MultipartForm()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hostIDsRaw := c.PostForm("hostIds")
	hostIDs := make([]string, 0)
	for _, id := range strings.Split(hostIDsRaw, ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			hostIDs = append(hostIDs, id)
		}
	}
	hosts, err := s.store.GetHostsByIDs(hostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.select_at_least_one")})
		return
	}

	fileHeaders := form.File["files"]
	if len(fileHeaders) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.min_one_file")})
		return
	}

	targetDir := strings.TrimSpace(c.PostForm("targetDir"))
	if targetDir == "" {
		targetDir = "/tmp"
	}
	conflictPolicy := c.DefaultPostForm("conflictPolicy", "overwrite")
	fileMode := strings.TrimSpace(c.PostForm("fileMode"))
	postCommand := strings.TrimSpace(c.PostForm("postCommand"))
	postUseSudo := c.PostForm("postUseSudo") == "true"
	concurrency, _ := strconv.Atoi(c.DefaultPostForm("concurrency", "8"))
	if concurrency <= 0 {
		concurrency = 8
	}
	relayMode, relayHostID, relayHostName := s.resolveRelaySelection(c.PostForm("relayMode"), c.PostForm("relayHostId"), hosts)

	jobID := uuid.NewString()
	stagingDir := filepath.Join(s.cfg.UploadStagingDir, jobID)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	relPaths := form.Value["relativePaths"]
	var totalBytes int64
	items := make([]model.TransferFileItem, 0, len(fileHeaders))
	for i, fh := range fileHeaders {
		src, err := fh.Open()
		if err != nil {
			_ = os.RemoveAll(stagingDir)
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		nameOrRel := fh.Filename
		if i < len(relPaths) && strings.TrimSpace(relPaths[i]) != "" {
			nameOrRel = relPaths[i]
		}
		safeName := sshmgr.SanitizeRelativePath(nameOrRel)
		stagedPath := filepath.Join(stagingDir, filepath.FromSlash(safeName))
		if err := os.MkdirAll(filepath.Dir(stagedPath), 0o700); err != nil {
			_ = src.Close()
			_ = os.RemoveAll(stagingDir)
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		dst, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = src.Close()
			_ = os.RemoveAll(stagingDir)
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		hasher := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(dst, hasher), src)
		_ = dst.Close()
		_ = src.Close()
		if copyErr != nil {
			_ = os.RemoveAll(stagingDir)
			c.JSON(http.StatusInternalServerError, gin.H{"error": copyErr.Error()})
			return
		}
		totalBytes += n
		items = append(items, model.TransferFileItem{
			Name:          safeName,
			Size:          n,
			UploadedBytes: n,
			SHA256:        hex.EncodeToString(hasher.Sum(nil)),
			StagedPath:    stagedPath,
		})
	}

	hostResults := make([]model.TransferHostResult, 0, len(hosts))
	for _, h := range hosts {
		via := "direct"
		if relayMode == "relay" {
			if h.ID == relayHostID {
				via = "relay"
			} else {
				via = "via:" + relayHostName
			}
		}
		hostResults = append(hostResults, model.TransferHostResult{
			JobID:      jobID,
			HostID:     h.ID,
			HostName:   h.Name,
			HostAddr:   fmt.Sprintf("%s:%d", h.Host, h.Port),
			Status:     "pending",
			ViaRelay:   via,
			TotalBytes: totalBytes,
			UpdatedAt:  time.Now().UTC(),
		})
	}

	job := &model.TransferJob{
		ID:             jobID,
		Files:          items,
		TargetDir:      targetDir,
		ConflictPolicy: conflictPolicy,
		FileMode:       fileMode,
		PostCommand:    postCommand,
		PostUseSudo:    postUseSudo,
		RelayMode:      relayMode,
		RelayHostID:    relayHostID,
		RelayHostName:  relayHostName,
		Concurrency:    concurrency,
		UploadedBytes:  totalBytes,
		TotalBytes:     totalBytes,
		Status:         "running",
		CreatedBy:      c.GetString("username"),
		StagingDir:     stagingDir,
		CreatedAt:      time.Now().UTC(),
		HostResults:    hostResults,
	}
	if err := s.store.CreateTransferJob(job); err != nil {
		_ = os.RemoveAll(stagingDir)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.recordAudit(c, "transfer.multi_upload", "cluster",
		fmt.Sprintf("%d files -> %d hosts (%s, mode=%s)", len(items), len(hosts), targetDir, relayMode),
		gin.H{"jobId": jobID, "relayMode": relayMode, "relayHost": relayHostName}, "success")

	go s.sshMgr.RunMultiHostUpload(job, hosts, concurrency, s.transferHub)

	c.JSON(http.StatusAccepted, job)
}

func (s *Server) handleListTransfers(c *gin.Context) {
	list, err := s.store.ListTransferJobs(30)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleGetTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	c.JSON(http.StatusOK, job)
}

func (s *Server) handleRetryTransfer(c *gin.Context) {
	job, err := s.store.GetTransferJob(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "transfer.not_found")})
		return
	}
	if job.StagingDir == "" || !s.syncJobStagingProgress(job) {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.staging_expired")})
		return
	}
	failedIDs := make([]string, 0)
	for _, hr := range job.HostResults {
		if hr.Status == "failed" || hr.Status == "stopped" || hr.Status == "paused" {
			failedIDs = append(failedIDs, hr.HostID)
		}
	}
	if len(failedIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "transfer.no_retry_hosts")})
		return
	}
	hosts, err := s.store.GetHostsByIDs(failedIDs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	go s.sshMgr.RunMultiHostUpload(job, hosts, job.Concurrency, s.transferHub)
	c.JSON(http.StatusAccepted, gin.H{"ok": true, "retryingHosts": len(hosts)})
}

func (s *Server) handleTransferWS(c *gin.Context) {
	jobID := c.Param("id")
	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	if job, err := s.store.GetTransferJob(jobID); err == nil {
		_ = ws.WriteJSON(gin.H{"type": "snapshot", "job": job})
		if job.Status == "completed" || job.Status == "partial_failed" || job.Status == "failed" || job.Status == "stopped" {
			return
		}
	}

	ch, unsub := s.transferHub.Subscribe(jobID)
	defer unsub()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-done:
			return
		case ev := <-ch:
			_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ws.WriteJSON(ev); err != nil {
				return
			}
			if ev.Type == "job_done" {
				return
			}
		}
	}
}

// ---- Monitoring ----

func (s *Server) handleMonitorOverview(c *gin.Context) {
	overview, err := s.monitor.BuildOverview()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, overview)
}

func (s *Server) handleMonitorRefresh(c *gin.Context) {
	s.monitor.TriggerNow()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleHostMetricHistory(c *gin.Context) {
	hostID := c.Param("id")
	minutes, _ := strconv.Atoi(c.DefaultQuery("minutes", "60"))
	if minutes <= 0 || minutes > 1440 {
		minutes = 60
	}
	since := time.Now().UTC().Add(-time.Duration(minutes) * time.Minute)
	history, err := s.store.GetHostMetricHistory(hostID, since, 300)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"hostId":  hostID,
		"latest":  s.monitor.GetLatest(hostID),
		"history": history,
	})
}

func (s *Server) handleMonitorWS(c *gin.Context) {
	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	if overview, err := s.monitor.BuildOverview(); err == nil {
		_ = ws.WriteJSON(overview)
	}

	ch, unsub := s.monitor.Subscribe()
	defer unsub()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-done:
			return
		case payload := <-ch:
			_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ws.WriteJSON(payload); err != nil {
				return
			}
		}
	}
}

// ---- Playbooks & Batch Tasks ----

func (s *Server) handleListPlaybooks(c *gin.Context) {
	list, err := s.store.ListPlaybooks()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	lang := reqLang(c)
	for _, pb := range list {
		if pb.IsBuiltin {
			if name, desc, ok := i18n.BuiltinPlaybookText(lang, pb.ID); ok {
				pb.Name = name
				pb.Description = desc
			}
		}
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleCreatePlaybook(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Category    string `json:"category"`
		Description string `json:"description"`
		Script      string `json:"script" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Category == "" {
		req.Category = "custom"
	}
	p := &model.Playbook{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(req.Name),
		Category:    req.Category,
		Description: req.Description,
		Script:      req.Script,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.store.CreatePlaybook(p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "playbook.create", "playbook", p.Name, nil, "success")
	c.JSON(http.StatusCreated, p)
}

func (s *Server) handleUpdatePlaybook(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Category    string `json:"category"`
		Description string `json:"description"`
		Script      string `json:"script" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p := &model.Playbook{
		ID:          c.Param("id"),
		Name:        strings.TrimSpace(req.Name),
		Category:    req.Category,
		Description: req.Description,
		Script:      req.Script,
	}
	if err := s.store.UpdatePlaybook(p); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, p)
}

func (s *Server) handleDeletePlaybook(c *gin.Context) {
	if err := s.store.DeletePlaybook(c.Param("id")); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "playbook.cannot_delete")})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleExecTask(c *gin.Context) {
	var req struct {
		Name        string   `json:"name"`
		Command     string   `json:"command" binding:"required"`
		PlaybookID  string   `json:"playbookId"`
		HostIDs     []string `json:"hostIds" binding:"required"`
		Concurrency int      `json:"concurrency"`
		TimeoutSec  int      `json:"timeoutSec"`
		UseSudo     bool     `json:"useSudo"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.select_at_least_one")})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		firstLine := strings.Split(strings.TrimSpace(req.Command), "\n")[0]
		if len(firstLine) > 48 {
			firstLine = firstLine[:48] + "..."
		}
		name = firstLine
	}
	taskID := uuid.NewString()
	initialSteps := sshmgr.SplitScriptSteps(req.Command)
	hrs := make([]model.TaskHostResult, 0, len(hosts))
	for _, h := range hosts {
		hostSteps := make([]model.TaskStepResult, len(initialSteps))
		copy(hostSteps, initialSteps)
		hrs = append(hrs, model.TaskHostResult{
			TaskID:   taskID,
			HostID:   h.ID,
			HostName: h.Name,
			HostAddr: fmt.Sprintf("%s:%d", h.Host, h.Port),
			Status:   "pending",
			Steps:    hostSteps,
		})
	}
	task := &model.TaskRun{
		ID:          taskID,
		Name:        name,
		Command:     req.Command,
		PlaybookID:  req.PlaybookID,
		CreatedBy:   c.GetString("username"),
		Status:      "running",
		TotalHosts:  len(hosts),
		StartedAt:   time.Now().UTC(),
		HostResults: hrs,
	}
	if err := s.store.CreateTaskRun(task); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "task.exec", "cluster", fmt.Sprintf("%s (%d hosts)", name, len(hosts)), gin.H{"taskId": taskID, "useSudo": req.UseSudo}, "success")

	go s.sshMgr.RunBatchTask(task, hosts, req.Concurrency, req.TimeoutSec, req.UseSudo, s.taskHub)
	c.JSON(http.StatusAccepted, task)
}

func (s *Server) handleListTasks(c *gin.Context) {
	list, err := s.store.ListTaskRuns(30)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleGetTask(c *gin.Context) {
	task, err := s.store.GetTaskRun(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "task.not_found")})
		return
	}
	c.JSON(http.StatusOK, task)
}

func (s *Server) handleDeleteTask(c *gin.Context) {
	id := c.Param("id")
	if err := s.store.DeleteTaskRun(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "task.not_found")})
		return
	}
	s.recordAudit(c, "task.delete", "task", id, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleClearTasks(c *gin.Context) {
	deleted, err := s.store.ClearTaskRuns()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "task.clear", "task", tr(c, "task.clear_summary", deleted), nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "deleted": deleted})
}

func (s *Server) handleTaskWS(c *gin.Context) {
	taskID := c.Param("id")
	ws, err := s.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	if task, err := s.store.GetTaskRun(taskID); err == nil {
		_ = ws.WriteJSON(gin.H{"type": "snapshot", "task": task})
		if task.Status != "running" {
			return
		}
	}

	ch, unsub := s.taskHub.Subscribe(taskID)
	defer unsub()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-done:
			return
		case ev := <-ch:
			_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ws.WriteJSON(ev); err != nil {
				return
			}
			if ev.Type == "task_done" {
				return
			}
		}
	}
}

// ---- Audit Logs ----

func (s *Server) handleListAuditLogs(c *gin.Context) {
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	logs, err := s.store.ListAuditLogs(limit, c.Query("action"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, logs)
}
