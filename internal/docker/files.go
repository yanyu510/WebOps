package docker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/pkg/sftp"

	"webops/internal/model"
)

// ListContainerDir lists files inside a container directory.
// Primary path uses `docker exec <id> sh -c` (fast, full permissions & symlink targets).
// If the container is stopped or has no shell (distroless), falls back to reading `docker cp <id>:<dir> -` tar headers.
func (m *Manager) ListContainerDir(ctx context.Context, host *model.Host, containerID, dirPath string, useSudo bool) (string, []ContainerFileEntry, error) {
	if err := ValidateContainerRef(containerID); err != nil {
		return "", nil, err
	}
	cleanDir, err := ValidateContainerPath(dirPath)
	if err != nil {
		return "", nil, err
	}

	// POSIX-compatible script working across GNU coreutils (Debian/Ubuntu/RHEL) and BusyBox (Alpine)
	inner := fmt.Sprintf(`TARGET=%s
if [ ! -e "$TARGET" ]; then echo "__WEBOPS_ENOENT__"; exit 2; fi
if [ ! -d "$TARGET" ]; then echo "__WEBOPS_ENOTDIR__"; exit 3; fi
cd "$TARGET" 2>/dev/null || exit 4
if ls -la --full-time -Q . >/dev/null 2>&1; then
  echo "__FMT_GNU__"
  ls -la --full-time . 2>/dev/null
else
  echo "__FMT_POSIX__"
  ls -la . 2>/dev/null
fi`, ShellQuote(cleanDir))

	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker exec %s sh -c %s`,
		ShellQuote(containerID), ShellQuote(inner))

	lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stdout, stderr, exitCode, execErr := m.sshMgr.ExecOutputWithSudo(lctx, host, cmd, useSudo)
	if strings.Contains(stdout, "__WEBOPS_ENOENT__") {
		return cleanDir, nil, fmt.Errorf("path not found in container: %s", cleanDir)
	}
	if strings.Contains(stdout, "__WEBOPS_ENOTDIR__") {
		return cleanDir, nil, fmt.Errorf("not a directory: %s", cleanDir)
	}
	if execErr == nil && exitCode == 0 && strings.TrimSpace(stdout) != "" {
		return cleanDir, ParseContainerLSOutput(cleanDir, stdout), nil
	}

	// Fallback for stopped or distroless containers (no shell): stream tar header listing via `docker cp`
	entries, fbErr := m.listDirViaDockerCP(ctx, host, containerID, cleanDir, useSudo)
	if fbErr != nil {
		errDetail := strings.TrimSpace(stderr)
		if errDetail == "" && execErr != nil {
			errDetail = execErr.Error()
		}
		return cleanDir, nil, fmt.Errorf("list container dir failed: %s (tar fallback: %v)", errDetail, fbErr)
	}
	return cleanDir, entries, nil
}

func ParseContainerLSOutput(dirPath, raw string) []ContainerFileEntry {
	entries := make([]ContainerFileEntry, 0)
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	isGNU := false
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "__FMT_GNU__" {
			isGNU = true
			continue
		}
		if trim == "__FMT_POSIX__" || trim == "" || strings.HasPrefix(trim, "total ") {
			continue
		}
		if len(line) < 10 {
			continue
		}
		first := line[0]
		if first != '-' && first != 'd' && first != 'l' && first != 'c' && first != 'b' && first != 'p' && first != 's' {
			continue
		}
		fields := strings.Fields(line)
		// GNU --full-time: mode links owner group size YYYY-MM-DD HH:MM:SS.nnnnnnnnn +ZZZZ name...
		// POSIX ls -la:    mode links owner group size Mon DD HH:MM/YYYY name...
		var mode, modTime, rest string
		var size int64
		if isGNU && len(fields) >= 9 {
			mode = fields[0]
			size, _ = strconv.ParseInt(fields[4], 10, 64)
			timePart := fields[6]
			if dot := strings.IndexByte(timePart, '.'); dot >= 0 {
				timePart = timePart[:dot]
			}
			modTime = fields[5] + " " + timePart
			// Locate fields[7] (+ZZZZ) then take everything after it preserving spaces in filename
			rest = extractRestAfterNthField(line, 8)
		} else if len(fields) >= 9 {
			mode = fields[0]
			size, _ = strconv.ParseInt(fields[4], 10, 64)
			modTime = fields[5] + " " + fields[6] + " " + fields[7]
			rest = extractRestAfterNthField(line, 8)
		} else {
			continue
		}

		name := strings.TrimSpace(rest)
		linkTarget := ""
		isSymlink := first == 'l'
		if isSymlink {
			if idx := strings.Index(name, " -> "); idx >= 0 {
				linkTarget = name[idx+4:]
				name = name[:idx]
			}
		}
		if name == "" || name == "." || name == ".." {
			continue
		}
		fullPath := path.Join(dirPath, name)
		entries = append(entries, ContainerFileEntry{
			Name:       name,
			Path:       fullPath,
			IsDir:      first == 'd',
			IsSymlink:  isSymlink,
			LinkTarget: linkTarget,
			Size:       size,
			Mode:       mode,
			ModTime:    modTime,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries
}

func extractRestAfterNthField(line string, n int) string {
	i := 0
	length := len(line)
	count := 0
	for i < length && count < n {
		for i < length && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= length {
			break
		}
		for i < length && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		count++
	}
	for i < length && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= length {
		return ""
	}
	return line[i:]
}

func (m *Manager) listDirViaDockerCP(ctx context.Context, host *model.Host, containerID, cleanDir string, useSudo bool) ([]ContainerFileEntry, error) {
	// Cap tar output for root/huge dirs; read only immediate children of cleanDir
	srcSpec := fmt.Sprintf("%s:%s", containerID, cleanDir)
	inner := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker cp %s -`, ShellQuote(srcSpec))
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, "", useSudo, "")
	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdoutR, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start(wrappedCmd); err != nil {
		return nil, err
	}

	tr := tar.NewReader(stdoutR)
	seen := make(map[string]bool)
	entries := make([]ContainerFileEntry, 0)
	basePrefix := ""
	if cleanDir != "/" {
		basePrefix = path.Base(cleanDir) + "/"
	}
	for count := 0; count < 4000; count++ {
		hdr, rerr := tr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		rel := strings.TrimPrefix(hdr.Name, "./")
		if basePrefix != "" {
			if !strings.HasPrefix(rel, basePrefix) {
				continue
			}
			rel = strings.TrimPrefix(rel, basePrefix)
		}
		rel = strings.TrimSuffix(rel, "/")
		if rel == "" || strings.Contains(rel, "/") || seen[rel] {
			continue
		}
		seen[rel] = true
		entries = append(entries, ContainerFileEntry{
			Name:       rel,
			Path:       path.Join(cleanDir, rel),
			IsDir:      hdr.Typeflag == tar.TypeDir,
			IsSymlink:  hdr.Typeflag == tar.TypeSymlink,
			LinkTarget: hdr.Linkname,
			Size:       hdr.Size,
			Mode:       hdr.FileInfo().Mode().String(),
			ModTime:    hdr.ModTime.UTC().Format("2006-01-02 15:04:05"),
		})
	}
	_ = sess.Close()
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries, nil
}

// ReadContainerFile reads a text file (up to maxBytes) from a container using `docker cp <id>:<path> -`.
// Works for both running and stopped containers, including distroless images without sh/cat.
func (m *Manager) ReadContainerFile(ctx context.Context, host *model.Host, containerID, filePath string, maxBytes int64, useSudo bool) (string, error) {
	if err := ValidateContainerRef(containerID); err != nil {
		return "", err
	}
	cleanPath, err := ValidateContainerPath(filePath)
	if err != nil {
		return "", err
	}
	if maxBytes <= 0 {
		maxBytes = 2 * 1024 * 1024
	}
	srcSpec := fmt.Sprintf("%s:%s", containerID, cleanPath)
	inner := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker cp -L %s -`, ShellQuote(srcSpec))
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, "", useSudo, "")
	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return "", err
	}
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdoutR, err := sess.StdoutPipe()
	if err != nil {
		return "", err
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf
	if err := sess.Start(wrappedCmd); err != nil {
		return "", err
	}

	tr := tar.NewReader(stdoutR)
	hdr, err := tr.Next()
	if err != nil {
		_ = sess.Wait()
		return "", fmt.Errorf("read file failed: %v (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	if hdr.Typeflag == tar.TypeDir {
		return "", fmt.Errorf("path is a directory, not a file")
	}
	if hdr.Size > maxBytes {
		return "", fmt.Errorf("file is too large to edit online (%d bytes > %d bytes limit)", hdr.Size, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", fmt.Errorf("file exceeds %d bytes limit", maxBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return "", fmt.Errorf("binary file cannot be edited as text; download instead")
	}
	return string(data), nil
}

// WriteContainerFile writes UTF-8 text content into a container file via tar stream into `docker cp -`.
// Base64 encoding makes it 100% immune to shell stdin buffering when sudo askpass shares stdin line 1.
func (m *Manager) WriteContainerFile(ctx context.Context, host *model.Host, containerID, filePath, content string, useSudo bool) error {
	if err := ValidateContainerRef(containerID); err != nil {
		return err
	}
	cleanPath, err := ValidateContainerPath(filePath)
	if err != nil {
		return err
	}
	if cleanPath == "/" {
		return fmt.Errorf("cannot overwrite root directory")
	}
	parentDir := path.Dir(cleanPath)
	baseName := path.Base(cleanPath)

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	raw := []byte(content)
	if err := tw.WriteHeader(&tar.Header{
		Name:    baseName,
		Mode:    0644,
		Size:    int64(len(raw)),
		ModTime: time.Now(),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}

	b64 := base64.StdEncoding.EncodeToString(tarBuf.Bytes())
	destSpec := fmt.Sprintf("%s:%s", containerID, parentDir)
	inner := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; base64 -d | docker cp - %s`, ShellQuote(destSpec))
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, b64+"\n", useSudo, "")
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithStdin(wctx, host, wrappedCmd, wrappedStdin)
	if err != nil || code != 0 {
		return fmt.Errorf("write container file failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// UploadToContainer streams a file of arbitrary size to a temporary 0700 host directory via SFTP,
// copies it into the container with `docker cp`, and immediately removes the temporary host staging directory.
func (m *Manager) UploadToContainer(ctx context.Context, host *model.Host, containerID, destDir, fileName string, r io.Reader, useSudo bool) error {
	if err := ValidateContainerRef(containerID); err != nil {
		return err
	}
	cleanDir, err := ValidateContainerPath(destDir)
	if err != nil {
		return err
	}
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(fileName), "\\", "/"))
	if base == "" || base == "." || base == "/" || base == ".." || strings.ContainsAny(base, "\x00\r\n") {
		return fmt.Errorf("invalid filename: %q", fileName)
	}

	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return err
	}
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("open sftp for docker upload: %w", err)
	}
	defer sftpClient.Close()

	stageDir := fmt.Sprintf("/tmp/.webops-dkup-%s", uuid.NewString()[:12])
	if err := sftpClient.MkdirAll(stageDir); err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	_ = sftpClient.Chmod(stageDir, 0700)
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, _, _ = m.sshMgr.ExecOutput(cctx, host, "rm -rf "+ShellQuote(stageDir))
	}()

	stageFile := path.Join(stageDir, base)
	f, err := sftpClient.Create(stageFile)
	if err != nil {
		return fmt.Errorf("create staging file: %w", err)
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return fmt.Errorf("stream upload to staging file: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}

	destSpec := fmt.Sprintf("%s:%s/", containerID, strings.TrimRight(cleanDir, "/"))
	if cleanDir == "/" {
		destSpec = fmt.Sprintf("%s:/", containerID)
	}
	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker cp %s %s`,
		ShellQuote(stageFile), ShellQuote(destSpec))
	uctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(uctx, host, cmd, useSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("docker cp upload failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// DownloadFromContainer streams a single file (raw bytes) or directory (.tar.gz) directly from `docker cp <id>:<path> -`
// without writing anything to the host filesystem.
func (m *Manager) DownloadFromContainer(ctx context.Context, host *model.Host, containerID, targetPath string, useSudo bool, onHeader func(filename string, contentType string, size int64) io.Writer) error {
	if err := ValidateContainerRef(containerID); err != nil {
		return err
	}
	cleanPath, err := ValidateContainerPath(targetPath)
	if err != nil {
		return err
	}
	srcSpec := fmt.Sprintf("%s:%s", containerID, cleanPath)
	inner := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker cp -L %s -`, ShellQuote(srcSpec))
	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, inner, "", useSudo, "")
	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return err
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdoutR, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf
	if err := sess.Start(wrappedCmd); err != nil {
		return err
	}

	// Peek first tar header to decide whether target is a single file or a directory
	tr := tar.NewReader(stdoutR)
	firstHdr, err := tr.Next()
	if err != nil {
		_ = sess.Wait()
		return fmt.Errorf("docker cp download failed: %v (%s)", err, strings.TrimSpace(errBuf.String()))
	}

	baseName := path.Base(cleanPath)
	if baseName == "/" || baseName == "." || baseName == "" {
		baseName = containerID
	}

	if firstHdr.Typeflag != tar.TypeDir {
		w := onHeader(baseName, "application/octet-stream", firstHdr.Size)
		if _, err := io.Copy(w, tr); err != nil {
			return err
		}
		return sess.Wait()
	}

	// Directory: re-pack streamed tar entries into gzip on the fly!
	w := onHeader(baseName+".tar.gz", "application/gzip", -1)
	gz := gzip.NewWriter(w)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	copyEntry := func(h *tar.Header) error {
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Size > 0 {
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
		return nil
	}
	if err := copyEntry(firstHdr); err != nil {
		return err
	}
	for {
		h, rerr := tr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
		if err := copyEntry(h); err != nil {
			return err
		}
	}
	return sess.Wait()
}

func (m *Manager) MkdirContainer(ctx context.Context, host *model.Host, containerID, dirPath string, useSudo bool) error {
	if err := ValidateContainerRef(containerID); err != nil {
		return err
	}
	cleanDir, err := ValidateContainerPath(dirPath)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker exec %s mkdir -p -- %s`,
		ShellQuote(containerID), ShellQuote(cleanDir))
	mctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(mctx, host, cmd, useSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("mkdir in container failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (m *Manager) RemoveContainerPath(ctx context.Context, host *model.Host, containerID, targetPath string, useSudo bool) error {
	if err := ValidateContainerRef(containerID); err != nil {
		return err
	}
	cleanPath, err := ValidateRemovableContainerPath(targetPath)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker exec %s rm -rf -- %s`,
		ShellQuote(containerID), ShellQuote(cleanPath))
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(rctx, host, cmd, useSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("remove container path failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}
