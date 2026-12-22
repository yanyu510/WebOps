package sshmgr

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"webops/internal/model"
)

func (m *Manager) newSFTP(ctx context.Context, host *model.Host) (*sftp.Client, error) {
	client, err := m.GetClient(ctx, host)
	if err != nil {
		return nil, err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		m.Invalidate(host.ID)
		client, err = m.GetClient(ctx, host)
		if err != nil {
			return nil, err
		}
		sc, err = sftp.NewClient(client)
		if err != nil {
			return nil, err
		}
	}
	return sc, nil
}

func (m *Manager) ListDir(ctx context.Context, host *model.Host, dirPath string) (string, []model.FileEntry, error) {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return "", nil, err
	}
	defer sc.Close()

	dirPath = resolveSFTPPath(sc, dirPath)

	infos, err := sc.ReadDir(dirPath)
	if err != nil {
		return dirPath, nil, err
	}

	entries := make([]model.FileEntry, 0, len(infos))
	for _, info := range infos {
		full := path.Join(dirPath, info.Name())
		isDir := info.IsDir()
		isLink := info.Mode()&os.ModeSymlink != 0
		if isLink {
			if st, serr := sc.Stat(full); serr == nil && st.IsDir() {
				isDir = true
			}
		}
		entries = append(entries, model.FileEntry{
			Name:    info.Name(),
			Path:    full,
			IsDir:   isDir,
			Size:    info.Size(),
			Mode:    info.Mode().String(),
			ModTime: info.ModTime(),
			IsLink:  isLink,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	return dirPath, entries, nil
}

func (m *Manager) ReadTextFile(ctx context.Context, host *model.Host, filePath string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024 // 2MB safety cap for inline editor
	}
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return "", err
	}
	defer sc.Close()

	info, err := sc.Stat(filePath)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("%s is a directory", filePath)
	}
	if info.Size() > maxBytes {
		return "", fmt.Errorf("file size (%d bytes) exceeds inline editor limit (%d bytes)", info.Size(), maxBytes)
	}
	f, err := sc.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (m *Manager) WriteTextFile(ctx context.Context, host *model.Host, filePath, content string) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()

	f, err := sc.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write([]byte(content))
	return err
}

func (m *Manager) DownloadFile(ctx context.Context, host *model.Host, filePath string, dst io.Writer) (os.FileInfo, error) {
	info, stream, cleanup, err := m.OpenDownload(ctx, host, filePath)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return info, stream(dst)
}

func resolveSFTPPath(sc *sftp.Client, raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "~" {
		if wd, err := sc.Getwd(); err == nil && wd != "" {
			return path.Clean(wd)
		}
		return "/"
	}
	if strings.HasPrefix(p, "~/") {
		if wd, err := sc.Getwd(); err == nil && wd != "" {
			return path.Clean(path.Join(wd, p[2:]))
		}
	}
	return path.Clean(p)
}

func sanitizeArchiveSegment(name string) string {
	s := strings.TrimSpace(name)
	if s == "" || s == "." || s == "/" {
		return "root"
	}
	replacer := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "\x00", "")
	s = replacer.Replace(s)
	if s == "" || s == "." || s == ".." {
		return "item"
	}
	return s
}

// OpenDownload validates & prepares downloading a single remote file or directory.
// If info.IsDir() is true, stream writes a .zip archive; otherwise it streams raw file bytes.
func (m *Manager) OpenDownload(
	ctx context.Context,
	host *model.Host,
	filePath string,
) (os.FileInfo, func(io.Writer) error, func(), error) {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return nil, nil, nil, err
	}
	resolved := resolveSFTPPath(sc, filePath)
	info, err := sc.Stat(resolved)
	if err != nil {
		_ = sc.Close()
		return nil, nil, nil, err
	}

	if info.IsDir() {
		// Verify directory is readable before committing HTTP response headers.
		if _, err := sc.ReadDir(resolved); err != nil {
			_ = sc.Close()
			return nil, nil, nil, err
		}
		baseName := sanitizeArchiveSegment(path.Base(resolved))
		stream := func(dst io.Writer) error {
			zw := zip.NewWriter(dst)
			if err := addSFTPPathToZip(ctx, sc, resolved, baseName, zw, 0); err != nil {
				_ = zw.Close()
				return err
			}
			return zw.Close()
		}
		return info, stream, func() { _ = sc.Close() }, nil
	}

	f, err := sc.Open(resolved)
	if err != nil {
		_ = sc.Close()
		return nil, nil, nil, err
	}
	stream := func(dst io.Writer) error {
		_, err := io.Copy(dst, f)
		return err
	}
	cleanup := func() {
		_ = f.Close()
		_ = sc.Close()
	}
	return info, stream, cleanup, nil
}

// OpenArchiveDownload validates multiple remote paths (files and/or directories) on one host
// and returns a streaming .zip writer function.
func (m *Manager) OpenArchiveDownload(
	ctx context.Context,
	host *model.Host,
	paths []string,
) (func(io.Writer) error, func(), error) {
	if len(paths) == 0 {
		return nil, nil, fmt.Errorf("no paths provided")
	}
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return nil, nil, err
	}

	type target struct {
		remotePath string
		zipName    string
	}
	seenPaths := make(map[string]struct{}, len(paths))
	usedNames := make(map[string]int, len(paths))
	targets := make([]target, 0, len(paths))

	for _, raw := range paths {
		resolved := resolveSFTPPath(sc, raw)
		if _, dup := seenPaths[resolved]; dup {
			continue
		}
		seenPaths[resolved] = struct{}{}

		info, err := sc.Stat(resolved)
		if err != nil {
			_ = sc.Close()
			return nil, nil, fmt.Errorf("%s: %w", resolved, err)
		}
		if info.IsDir() {
			if _, err := sc.ReadDir(resolved); err != nil {
				_ = sc.Close()
				return nil, nil, fmt.Errorf("%s: %w", resolved, err)
			}
		} else {
			f, err := sc.Open(resolved)
			if err != nil {
				_ = sc.Close()
				return nil, nil, fmt.Errorf("%s: %w", resolved, err)
			}
			_ = f.Close()
		}

		base := sanitizeArchiveSegment(path.Base(resolved))
		usedNames[base]++
		zipName := base
		if usedNames[base] > 1 {
			ext := path.Ext(base)
			stem := strings.TrimSuffix(base, ext)
			zipName = fmt.Sprintf("%s_%d%s", stem, usedNames[base], ext)
		}
		targets = append(targets, target{remotePath: resolved, zipName: zipName})
	}

	if len(targets) == 0 {
		_ = sc.Close()
		return nil, nil, fmt.Errorf("no valid paths provided")
	}

	stream := func(dst io.Writer) error {
		zw := zip.NewWriter(dst)
		for _, t := range targets {
			if err := addSFTPPathToZip(ctx, sc, t.remotePath, t.zipName, zw, 0); err != nil {
				_ = zw.Close()
				return err
			}
		}
		return zw.Close()
	}
	return stream, func() { _ = sc.Close() }, nil
}

// DownloadMultiHostArchive collects a remote file or directory from multiple hosts and
// streams a single .zip organized by <hostName>/<target>, including a _summary.txt report.
func (m *Manager) DownloadMultiHostArchive(
	ctx context.Context,
	hosts []*model.Host,
	remotePath string,
	dst io.Writer,
) error {
	if len(hosts) == 0 {
		return fmt.Errorf("no hosts selected")
	}
	zw := zip.NewWriter(dst)
	usedHostDirs := make(map[string]int, len(hosts))
	var report strings.Builder
	report.WriteString(fmt.Sprintf("WebOps Multi-Host Download Report\nRemote Path: %s\nTime: %s\n\n",
		remotePath, time.Now().UTC().Format(time.RFC3339)))

	okCount := 0
	for _, h := range hosts {
		if ctx.Err() != nil {
			_ = zw.Close()
			return ctx.Err()
		}
		hostDir := sanitizeArchiveSegment(h.Name)
		usedHostDirs[hostDir]++
		if usedHostDirs[hostDir] > 1 {
			hostDir = fmt.Sprintf("%s_%d", hostDir, usedHostDirs[hostDir])
		}

		sc, err := m.newSFTP(ctx, h)
		if err != nil {
			report.WriteString(fmt.Sprintf("[FAIL] %s (%s:%d): connect error: %v\n", h.Name, h.Host, h.Port, err))
			continue
		}
		resolved := resolveSFTPPath(sc, remotePath)
		base := sanitizeArchiveSegment(path.Base(resolved))
		zipPrefix := path.Join(hostDir, base)
		if err := addSFTPPathToZip(ctx, sc, resolved, zipPrefix, zw, 0); err != nil {
			report.WriteString(fmt.Sprintf("[FAIL] %s (%s:%d): %s: %v\n", h.Name, h.Host, h.Port, resolved, err))
		} else {
			okCount++
			report.WriteString(fmt.Sprintf("[OK]   %s (%s:%d): %s -> %s\n", h.Name, h.Host, h.Port, resolved, zipPrefix))
		}
		_ = sc.Close()
	}

	report.WriteString(fmt.Sprintf("\nSummary: %d/%d host(s) succeeded.\n", okCount, len(hosts)))
	if w, err := zw.Create("_summary.txt"); err == nil {
		_, _ = io.WriteString(w, report.String())
	}
	return zw.Close()
}

const maxZipWalkDepth = 32

func addSFTPPathToZip(
	ctx context.Context,
	sc *sftp.Client,
	remotePath string,
	zipPath string,
	zw *zip.Writer,
	depth int,
) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if depth > maxZipWalkDepth {
		return nil
	}
	info, err := sc.Stat(remotePath)
	if err != nil {
		return err
	}
	if info.IsDir() {
		entries, err := sc.ReadDir(remotePath)
		if err != nil {
			return err
		}
		dirHeader := &zip.FileHeader{
			Name:     strings.TrimSuffix(zipPath, "/") + "/",
			Method:   zip.Store,
			Modified: info.ModTime(),
		}
		dirHeader.SetMode(os.ModeDir | 0755)
		if _, err := zw.CreateHeader(dirHeader); err != nil {
			return err
		}
		for _, e := range entries {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Skip symlinks during recursive directory walk to avoid infinite loops.
			if e.Mode()&os.ModeSymlink != 0 {
				continue
			}
			childRemote := path.Join(remotePath, e.Name())
			childZip := path.Join(zipPath, e.Name())
			if err := addSFTPPathToZip(ctx, sc, childRemote, childZip, zw, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	f, err := sc.Open(remotePath)
	if err != nil {
		return err
	}
	defer f.Close()

	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = strings.TrimPrefix(zipPath, "/")
	hdr.Method = zip.Deflate
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

// SanitizeRelativePath normalizes an uploaded file or folder-relative path into a safe POSIX relative path.
// Nested directory segments (e.g. "app/config/prod.yaml") are preserved while any leading slashes,
// backslashes, null bytes, and ".." traversal segments are strictly neutralized.
func SanitizeRelativePath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	s = strings.ReplaceAll(s, "\x00", "")
	cleaned := strings.TrimPrefix(path.Clean("/"+s), "/")
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "file"
	}
	var parts []string
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "file"
	}
	return path.Join(parts...)
}

type BatchUploadItem struct {
	RelPath string
	Open    func() (io.ReadCloser, error)
}

func (m *Manager) UploadFilesBatch(ctx context.Context, host *model.Host, remoteDir string, items []BatchUploadItem) ([]string, error) {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return nil, err
	}
	defer sc.Close()

	baseDir := resolveSFTPPath(sc, remoteDir)
	if baseDir == "" {
		baseDir = "/tmp"
	}
	if err := sc.MkdirAll(baseDir); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", baseDir, err)
	}

	createdDirs := map[string]bool{baseDir: true}
	uploaded := make([]string, 0, len(items))

	for _, item := range items {
		if ctx.Err() != nil {
			return uploaded, ctx.Err()
		}
		relPath := SanitizeRelativePath(item.RelPath)
		remotePath := path.Join(baseDir, relPath)
		parentDir := path.Dir(remotePath)
		if parentDir != "" && parentDir != "." && !createdDirs[parentDir] {
			if err := sc.MkdirAll(parentDir); err != nil {
				return uploaded, fmt.Errorf("mkdir %s: %w", parentDir, err)
			}
			createdDirs[parentDir] = true
		}

		// If target is a symlink (especially a dangling symlink from e.g. Python .venv),
		// OpenFile(O_WRONLY|O_CREATE|O_TRUNC) fails with ENOENT on Linux; remove symlink first.
		if lst, lerr := sc.Lstat(remotePath); lerr == nil && (lst.Mode()&os.ModeSymlink != 0) {
			_ = sc.Remove(remotePath)
		}

		src, err := item.Open()
		if err != nil {
			return uploaded, fmt.Errorf("open upload stream %s: %w", relPath, err)
		}
		dst, err := sc.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			_ = src.Close()
			return uploaded, fmt.Errorf("open remote %s: %w", remotePath, err)
		}
		_, copyErr := io.Copy(dst, src)
		closeDstErr := dst.Close()
		_ = src.Close()
		if copyErr != nil {
			return uploaded, fmt.Errorf("write remote %s: %w", remotePath, copyErr)
		}
		if closeDstErr != nil {
			return uploaded, fmt.Errorf("close remote %s: %w", remotePath, closeDstErr)
		}
		uploaded = append(uploaded, relPath)
	}
	return uploaded, nil
}

func (m *Manager) UploadSingleFile(ctx context.Context, host *model.Host, remoteDir, filename string, src io.Reader) error {
	_, err := m.UploadFilesBatch(ctx, host, remoteDir, []BatchUploadItem{
		{
			RelPath: filename,
			Open: func() (io.ReadCloser, error) {
				return io.NopCloser(src), nil
			},
		},
	})
	return err
}

func (m *Manager) Mkdir(ctx context.Context, host *model.Host, dirPath string) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()
	return sc.MkdirAll(dirPath)
}

func (m *Manager) Rename(ctx context.Context, host *model.Host, oldPath, newPath string) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()
	return sc.Rename(oldPath, newPath)
}

func (m *Manager) Remove(ctx context.Context, host *model.Host, targetPath string) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()
	info, err := sc.Stat(targetPath)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return removeDirRecursive(sc, targetPath)
	}
	return sc.Remove(targetPath)
}

func removeDirRecursive(sc *sftp.Client, dir string) error {
	entries, err := sc.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := path.Join(dir, e.Name())
		if e.IsDir() {
			if err := removeDirRecursive(sc, p); err != nil {
				return err
			}
		} else {
			if err := sc.Remove(p); err != nil {
				return err
			}
		}
	}
	return sc.RemoveDirectory(dir)
}

func (m *Manager) Chmod(ctx context.Context, host *model.Host, targetPath, modeOctal string) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()
	val, err := strconv.ParseUint(strings.TrimSpace(modeOctal), 8, 32)
	if err != nil {
		return fmt.Errorf("invalid octal mode %q: %w", modeOctal, err)
	}
	return sc.Chmod(targetPath, os.FileMode(val))
}

// ---- Multi-Host Transfer Event Hub ----

type TransferEvent struct {
	Type          string                    `json:"type"` // host_progress, job_status, job_done
	JobID         string                    `json:"jobId"`
	JobStatus     string                    `json:"jobStatus,omitempty"`
	RelayHostID   string                    `json:"relayHostId,omitempty"`
	RelayHostName string                    `json:"relayHostName,omitempty"`
	UploadedBytes int64                     `json:"uploadedBytes,omitempty"`
	HostResult    *model.TransferHostResult `json:"hostResult,omitempty"`
}

type TransferHub struct {
	mu   sync.RWMutex
	subs map[string]map[chan TransferEvent]struct{}
}

func NewTransferHub() *TransferHub {
	return &TransferHub{
		subs: make(map[string]map[chan TransferEvent]struct{}),
	}
}

func (h *TransferHub) Subscribe(jobID string) (chan TransferEvent, func()) {
	ch := make(chan TransferEvent, 64)
	h.mu.Lock()
	if h.subs[jobID] == nil {
		h.subs[jobID] = make(map[chan TransferEvent]struct{})
	}
	h.subs[jobID][ch] = struct{}{}
	h.mu.Unlock()
	unsub := func() {
		h.mu.Lock()
		if m, ok := h.subs[jobID]; ok {
			delete(m, ch)
			if len(m) == 0 {
				delete(h.subs, jobID)
			}
		}
		h.mu.Unlock()
	}
	return ch, unsub
}

func (h *TransferHub) Publish(ev TransferEvent) {
	if h == nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.subs[ev.JobID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
