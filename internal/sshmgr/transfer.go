package sshmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"

	"webops/internal/model"
)

func transferPartPath(remotePath, hostID string) string {
	tag := sanitizeArchiveSegment(hostID)
	if len(tag) > 8 {
		tag = tag[:8]
	}
	dir := path.Dir(remotePath)
	base := path.Base(remotePath)
	suffix := fmt.Sprintf(".webops.%s.part", tag)
	// Guard against exceeding Linux/POSIX 255-byte NAME_MAX on long cache filenames (e.g. .mypy_cache)
	if len(base)+len(suffix) > 240 {
		sum := sha256.Sum256([]byte(base))
		partBase := fmt.Sprintf(".wop_%s%s", hex.EncodeToString(sum[:8]), suffix)
		return path.Join(dir, partBase)
	}
	return fmt.Sprintf("%s%s", remotePath, suffix)
}

type transferControl struct {
	cancel         context.CancelFunc
	pauseRequested atomic.Bool
	stopRequested  atomic.Bool
	done           chan struct{}
}

// PauseTransfer requests an active transfer job to pause cleanly while keeping remote .webops.part breakpoints.
// Returns true if the job was actively running in memory.
func (m *Manager) PauseTransfer(jobID string) bool {
	m.transferMu.Lock()
	ctrl, ok := m.activeTransfers[jobID]
	m.transferMu.Unlock()
	if !ok {
		return false
	}
	ctrl.pauseRequested.Store(true)
	ctrl.cancel()
	select {
	case <-ctrl.done:
	case <-time.After(4 * time.Second):
	}
	return true
}

// StopTransfer cancels an active transfer job and cleans up incomplete .webops.part files on targets.
func (m *Manager) StopTransfer(jobID string) bool {
	m.transferMu.Lock()
	ctrl, ok := m.activeTransfers[jobID]
	m.transferMu.Unlock()
	if !ok {
		return false
	}
	ctrl.stopRequested.Store(true)
	ctrl.cancel()
	select {
	case <-ctrl.done:
	case <-time.After(4 * time.Second):
	}
	return true
}

func (m *Manager) IsTransferActive(jobID string) bool {
	m.transferMu.Lock()
	_, ok := m.activeTransfers[jobID]
	m.transferMu.Unlock()
	return ok
}

// RunMultiHostUpload runs or resumes a transfer job across target hosts.
// - Supports byte-offset resumable SFTP via remote `.webops.part` files.
// - Supports clean Pause (keeps `.webops.part`) and Stop (cancels and cleans `.webops.part`).
// - When job.RelayMode == "relay" and len(hosts) > 1, uploads once to a single relay host
//   and fans out from the relay host to remaining targets over the cluster LAN, falling back
//   to bandwidth-safe serialized SFTP if peer-to-peer SSH is unreachable.
func (m *Manager) RunMultiHostUpload(
	job *model.TransferJob,
	hosts []*model.Host,
	concurrency int,
	hub *TransferHub,
) {
	if concurrency <= 0 {
		concurrency = job.Concurrency
	}
	if concurrency <= 0 {
		concurrency = 8
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	ctrl := &transferControl{
		cancel: cancel,
		done:   make(chan struct{}),
	}

	m.transferMu.Lock()
	if prev, exists := m.activeTransfers[job.ID]; exists {
		prev.cancel()
	}
	m.activeTransfers[job.ID] = ctrl
	m.transferMu.Unlock()

	defer func() {
		cancel()
		m.transferMu.Lock()
		if cur, ok := m.activeTransfers[job.ID]; ok && cur == ctrl {
			delete(m.activeTransfers, job.ID)
		}
		m.transferMu.Unlock()
		close(ctrl.done)
	}()

	_ = m.store.UpdateTransferJobStatus(job.ID, "running")
	hub.Publish(TransferEvent{
		Type:          "job_status",
		JobID:         job.ID,
		JobStatus:     "running",
		RelayHostID:   job.RelayHostID,
		RelayHostName: job.RelayHostName,
	})

	var parsedMode os.FileMode
	hasMode := false
	if strings.TrimSpace(job.FileMode) != "" {
		if v, err := strconv.ParseUint(strings.TrimSpace(job.FileMode), 8, 32); err == nil {
			parsedMode = os.FileMode(v)
			hasMode = true
		}
	}

	// Build a lookup of existing host results so resumed jobs preserve sentBytes and skip completed hosts.
	existingHR := make(map[string]model.TransferHostResult)
	if stored, err := m.store.GetTransferJob(job.ID); err == nil {
		for _, r := range stored.HostResults {
			existingHR[r.HostID] = r
		}
	}

	useRelay := strings.EqualFold(job.RelayMode, "relay") && len(hosts) > 1
	if useRelay {
		m.runRelayMultiHostUpload(ctx, ctrl, job, hosts, existingHR, concurrency, hasMode, parsedMode, hub)
	} else {
		m.runDirectMultiHostUpload(ctx, ctrl, job, hosts, existingHR, concurrency, hasMode, parsedMode, hub)
	}

	// Compute final job status from control signal or full DB host results.
	if ctrl.stopRequested.Load() {
		m.markUnfinishedHosts(job.ID, "stopped", hub)
		_ = m.store.FinishTransferJob(job.ID, "stopped")
		hub.Publish(TransferEvent{Type: "job_done", JobID: job.ID, JobStatus: "stopped"})
		return
	}
	if ctrl.pauseRequested.Load() {
		m.markUnfinishedHosts(job.ID, "paused", hub)
		_ = m.store.UpdateTransferJobStatus(job.ID, "paused")
		hub.Publish(TransferEvent{Type: "job_status", JobID: job.ID, JobStatus: "paused"})
		return
	}

	finalStatus := "completed"
	if stored, err := m.store.GetTransferJob(job.ID); err == nil && len(stored.HostResults) > 0 {
		failCount := 0
		for _, hr := range stored.HostResults {
			if hr.Status == "failed" {
				failCount++
			}
		}
		if failCount == len(stored.HostResults) {
			finalStatus = "failed"
		} else if failCount > 0 {
			finalStatus = "partial_failed"
		}
	}
	_ = m.store.FinishTransferJob(job.ID, finalStatus)
	hub.Publish(TransferEvent{Type: "job_done", JobID: job.ID, JobStatus: finalStatus})
}

func (m *Manager) markUnfinishedHosts(jobID, newStatus string, hub *TransferHub) {
	stored, err := m.store.GetTransferJob(jobID)
	if err != nil {
		return
	}
	for _, hr := range stored.HostResults {
		if hr.Status == "pending" || hr.Status == "uploading" || hr.Status == "post_cmd" {
			hr.Status = newStatus
			hr.SpeedBps = 0
			hr.UpdatedAt = time.Now().UTC()
			_ = m.store.UpdateTransferHostResult(&hr)
			copyHR := hr
			hub.Publish(TransferEvent{Type: "host_progress", JobID: jobID, HostResult: &copyHR})
		}
	}
}

func (m *Manager) runDirectMultiHostUpload(
	ctx context.Context,
	ctrl *transferControl,
	job *model.TransferJob,
	hosts []*model.Host,
	existingHR map[string]model.TransferHostResult,
	concurrency int,
	hasMode bool,
	parsedMode os.FileMode,
	hub *TransferHub,
) {
	if concurrency > len(hosts) && len(hosts) > 0 {
		concurrency = len(hosts)
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, host := range hosts {
		if prev, ok := existingHR[host.ID]; ok && prev.Status == "success" {
			continue
		}
		wg.Add(1)
		go func(h *model.Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			hr := initHostResult(job, h, existingHR[h.ID], "direct")
			_ = m.store.UpdateTransferHostResult(&hr)
			hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &hr})

			err := m.uploadJobToHostResumable(ctx, ctrl, h, job, job.TargetDir, &hr, hasMode, parsedMode, true, hub)
			m.finalizeHostResult(ctrl, job, &hr, err, hub)
		}(host)
	}
	wg.Wait()
}

func (m *Manager) runRelayMultiHostUpload(
	ctx context.Context,
	ctrl *transferControl,
	job *model.TransferJob,
	hosts []*model.Host,
	existingHR map[string]model.TransferHostResult,
	concurrency int,
	hasMode bool,
	parsedMode os.FileMode,
	hub *TransferHub,
) {
	// 1. Choose relay host: explicit RelayHostID if configured, else first target host.
	var relayHost *model.Host
	if job.RelayHostID != "" {
		if rh, err := m.store.GetHost(job.RelayHostID); err == nil {
			relayHost = rh
		}
	}
	if relayHost == nil {
		relayHost = hosts[0]
	}
	job.RelayHostID = relayHost.ID
	job.RelayHostName = relayHost.Name
	_ = m.store.UpdateTransferJobRelay(job.ID, relayHost.ID, relayHost.Name)
	hub.Publish(TransferEvent{
		Type:          "job_status",
		JobID:         job.ID,
		JobStatus:     "running",
		RelayHostID:   relayHost.ID,
		RelayHostName: relayHost.Name,
	})

	relayIsTarget := false
	remaining := make([]*model.Host, 0, len(hosts))
	for _, h := range hosts {
		if h.ID == relayHost.ID {
			relayIsTarget = true
		} else {
			remaining = append(remaining, h)
		}
	}

	relayTargetDir := job.TargetDir
	if !relayIsTarget {
		relayTargetDir = path.Join("/tmp/.webops-relay", job.ID)
	}

	// 2. Upload ONE copy from control node -> relay host (resumable!).
	relayAlreadyReady := false
	if relayIsTarget {
		if prev, ok := existingHR[relayHost.ID]; ok && prev.Status == "success" {
			relayAlreadyReady = true
		}
	}

	resolvedRelayDir := relayTargetDir
	if !relayAlreadyReady {
		if relayIsTarget {
			hr := initHostResult(job, relayHost, existingHR[relayHost.ID], "relay")
			_ = m.store.UpdateTransferHostResult(&hr)
			hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &hr})

			err := m.uploadJobToHostResumable(ctx, ctrl, relayHost, job, relayTargetDir, &hr, hasMode, parsedMode, true, hub)
			m.finalizeHostResult(ctrl, job, &hr, err, hub)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				// Relay host itself failed; fall back to single-stream direct SFTP for remaining hosts.
				m.runDirectMultiHostUpload(ctx, ctrl, job, remaining, existingHR, 1, hasMode, parsedMode, hub)
				return
			}
		} else {
			dummyHR := model.TransferHostResult{
				JobID:      job.ID,
				HostID:     relayHost.ID,
				HostName:   relayHost.Name,
				HostAddr:   fmt.Sprintf("%s:%d", relayHost.Host, relayHost.Port),
				Status:     "uploading",
				ViaRelay:   "relay",
				TotalBytes: job.TotalBytes,
			}
			if err := m.uploadJobToHostResumable(ctx, ctrl, relayHost, job, relayTargetDir, &dummyHR, false, 0, false, nil); err != nil {
				if ctx.Err() != nil {
					return
				}
				m.runDirectMultiHostUpload(ctx, ctrl, job, hosts, existingHR, 1, hasMode, parsedMode, hub)
				return
			}
		}
	}

	// Resolve exact absolute relay directory (e.g. expanding "~").
	if sc, err := m.newSFTP(ctx, relayHost); err == nil {
		resolvedRelayDir = resolveSFTPPath(sc, relayTargetDir)
		_ = sc.Close()
	}

	// 3. Fan out from relayHost -> remaining hosts over the cluster LAN!
	if concurrency > len(remaining) && len(remaining) > 0 {
		concurrency = len(remaining)
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var serialFallbackMu sync.Mutex
	var wg sync.WaitGroup

	for _, host := range remaining {
		if prev, ok := existingHR[host.ID]; ok && prev.Status == "success" {
			continue
		}
		wg.Add(1)
		go func(target *model.Host) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			hr := initHostResult(job, target, existingHR[target.ID], "via:"+relayHost.Name)
			_ = m.store.UpdateTransferHostResult(&hr)
			hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &hr})

			err := m.pushJobFromRelayToTarget(ctx, ctrl, relayHost, target, resolvedRelayDir, job, &hr, hasMode, parsedMode, hub)
			if err != nil && ctx.Err() == nil && !ctrl.pauseRequested.Load() && !ctrl.stopRequested.Load() {
				// Peer-to-peer SSH from relay -> target wasn't reachable; protect control-node
				// bandwidth by falling back to 1-at-a-time serialized resumable SFTP.
				serialFallbackMu.Lock()
				if ctx.Err() == nil {
					hr.ViaRelay = "fallback-serial"
					hr.Error = ""
					_ = m.store.UpdateTransferHostResult(&hr)
					hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &hr})
					err = m.uploadJobToHostResumable(ctx, ctrl, target, job, job.TargetDir, &hr, hasMode, parsedMode, true, hub)
				}
				serialFallbackMu.Unlock()
			}
			m.finalizeHostResult(ctrl, job, &hr, err, hub)
		}(host)
	}
	wg.Wait()

	// Clean up dedicated relay temp staging directory if relay was not one of the target hosts and not paused.
	if !relayIsTarget && !ctrl.pauseRequested.Load() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = m.Remove(cleanCtx, relayHost, resolvedRelayDir)
		cleanCancel()
	}
}

func initHostResult(job *model.TransferJob, h *model.Host, prev model.TransferHostResult, viaRelay string) model.TransferHostResult {
	return model.TransferHostResult{
		JobID:      job.ID,
		HostID:     h.ID,
		HostName:   h.Name,
		HostAddr:   fmt.Sprintf("%s:%d", h.Host, h.Port),
		Status:     "uploading",
		ViaRelay:   viaRelay,
		SentBytes:  prev.SentBytes,
		TotalBytes: job.TotalBytes,
		UpdatedAt:  time.Now().UTC(),
	}
}

func (m *Manager) finalizeHostResult(
	ctrl *transferControl,
	job *model.TransferJob,
	hr *model.TransferHostResult,
	err error,
	hub *TransferHub,
) {
	now := time.Now().UTC()
	hr.UpdatedAt = now
	if ctrl.stopRequested.Load() {
		hr.Status = "stopped"
		hr.SpeedBps = 0
		hr.Error = ""
		hr.FinishedAt = &now
	} else if ctrl.pauseRequested.Load() {
		hr.Status = "paused"
		hr.SpeedBps = 0
		hr.Error = ""
	} else if err != nil {
		hr.Status = "failed"
		hr.SpeedBps = 0
		hr.Error = err.Error()
		hr.FinishedAt = &now
	} else {
		hr.Status = "success"
		hr.SentBytes = job.TotalBytes
		hr.Error = ""
		hr.FinishedAt = &now
	}
	_ = m.store.UpdateTransferHostResult(hr)
	copyHR := *hr
	hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &copyHR})
}

func (m *Manager) uploadJobToHostResumable(
	ctx context.Context,
	ctrl *transferControl,
	host *model.Host,
	job *model.TransferJob,
	destDir string,
	hr *model.TransferHostResult,
	hasMode bool,
	fileMode os.FileMode,
	runPostCmd bool,
	hub *TransferHub,
) error {
	sc, err := m.newSFTP(ctx, host)
	if err != nil {
		return err
	}
	defer sc.Close()

	targetDir := resolveSFTPPath(sc, destDir)
	if err := sc.MkdirAll(targetDir); err != nil {
		return fmt.Errorf("mkdir %s: %w", targetDir, err)
	}

	start := time.Now()
	var totalSent int64
	var newlySent int64
	lastEmit := time.Now()
	buf := make([]byte, 64*1024)

	for _, fItem := range job.Files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hr.CurrentFile = fItem.Name
		relPath := SanitizeRelativePath(fItem.Name)
		remotePath := path.Join(targetDir, relPath)
		if parentDir := path.Dir(remotePath); parentDir != "" && parentDir != "." && parentDir != targetDir {
			if err := sc.MkdirAll(parentDir); err != nil {
				return fmt.Errorf("mkdir %s: %w", parentDir, err)
			}
		}
		partPath := transferPartPath(remotePath, host.ID)

		if job.ConflictPolicy == "skip" {
			if st, serr := sc.Stat(remotePath); serr == nil && !st.IsDir() {
				totalSent += fItem.Size
				hr.SentBytes = totalSent
				continue
			}
		}

		// Determine resumable offset from remote .webops.part file.
		var startOffset int64
		if st, serr := sc.Stat(partPath); serr == nil && !st.IsDir() && st.Size() > 0 && st.Size() <= fItem.Size {
			startOffset = st.Size()
		} else if st, serr := sc.Stat(remotePath); serr == nil && !st.IsDir() &&
			st.Size() == fItem.Size && !st.ModTime().Before(job.CreatedAt.Add(-2*time.Second)) {
			// File was already finalized during an earlier run of this same job.
			totalSent += fItem.Size
			hr.SentBytes = totalSent
			continue
		}

		totalSent += startOffset
		hr.SentBytes = totalSent

		if fItem.Size == 0 {
			// Ensure an empty .webops.part file exists before atomic rename (e.g. empty Python __init__.py).
			dst, err := sc.OpenFile(partPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if err != nil {
				return fmt.Errorf("create empty remote part %s: %w", partPath, err)
			}
			_ = dst.Close()
		} else if startOffset < fItem.Size {
			src, err := os.Open(fItem.StagedPath)
			if err != nil {
				return fmt.Errorf("open staged file %s: %w", fItem.Name, err)
			}
			if startOffset > 0 {
				if _, err := src.Seek(startOffset, io.SeekStart); err != nil {
					_ = src.Close()
					return fmt.Errorf("seek staged file %s: %w", fItem.Name, err)
				}
			}

			openFlags := os.O_WRONLY | os.O_CREATE
			if startOffset == 0 {
				openFlags |= os.O_TRUNC
			}
			dst, err := sc.OpenFile(partPath, openFlags)
			if err != nil {
				_ = src.Close()
				return fmt.Errorf("open remote part %s: %w", partPath, err)
			}
			if startOffset > 0 {
				if _, err := dst.Seek(startOffset, io.SeekStart); err != nil {
					_ = dst.Close()
					_ = src.Close()
					return fmt.Errorf("seek remote part %s: %w", partPath, err)
				}
			}

			for {
				if ctx.Err() != nil {
					_ = dst.Close()
					_ = src.Close()
					hr.SentBytes = totalSent
					if ctrl.stopRequested.Load() {
						_ = sc.Remove(partPath)
					}
					return ctx.Err()
				}
				n, rerr := src.Read(buf)
				if n > 0 {
					wn, werr := dst.Write(buf[:n])
					totalSent += int64(wn)
					newlySent += int64(wn)
					if werr != nil {
						_ = dst.Close()
						_ = src.Close()
						return fmt.Errorf("write %s: %w", partPath, werr)
					}
					if hub != nil && time.Since(lastEmit) >= 200*time.Millisecond {
						elapsed := time.Since(start).Seconds()
						if elapsed <= 0 {
							elapsed = 0.001
						}
						hr.SentBytes = totalSent
						hr.SpeedBps = float64(newlySent) / elapsed
						hr.UpdatedAt = time.Now().UTC()
						copyHR := *hr
						_ = m.store.UpdateTransferHostResult(&copyHR)
						hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &copyHR})
						lastEmit = time.Now()
					}
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					_ = dst.Close()
					_ = src.Close()
					return fmt.Errorf("read staged %s: %w", fItem.Name, rerr)
				}
			}
			_ = dst.Close()
			_ = src.Close()
		}

		// Atomically finalize .webops.part -> remotePath.
		if err := finalizeSFTPPart(sc, partPath, remotePath); err != nil {
			return err
		}
		if hasMode {
			_ = sc.Chmod(remotePath, fileMode)
		}
	}

	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}
	hr.SentBytes = totalSent
	hr.SpeedBps = float64(newlySent) / elapsed

	if runPostCmd && strings.TrimSpace(job.PostCommand) != "" {
		return m.runTransferPostCommand(ctx, host, targetDir, job, hr, hub)
	}
	return nil
}

func finalizeSFTPPart(sc *sftp.Client, partPath, remotePath string) error {
	if err := sc.PosixRename(partPath, remotePath); err == nil {
		return nil
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		_ = sc.Remove(remotePath)
		if err := sc.Rename(partPath, remotePath); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(15 * time.Millisecond)
	}
	return fmt.Errorf("rename %s -> %s: %w", partPath, remotePath, lastErr)
}

func (m *Manager) runTransferPostCommand(
	ctx context.Context,
	host *model.Host,
	targetDir string,
	job *model.TransferJob,
	hr *model.TransferHostResult,
	hub *TransferHub,
) error {
	hr.Status = "post_cmd"
	copyHR := *hr
	_ = m.store.UpdateTransferHostResult(&copyHR)
	hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &copyHR})

	cmd := fmt.Sprintf("cd %s && %s", shellQuote(targetDir), job.PostCommand)
	out, stderr, code, execErr := m.ExecOutputWithSudo(ctx, host, cmd, job.PostUseSudo)
	hr.PostOutput = strings.TrimSpace(out + "\n" + stderr)
	if execErr != nil || code != 0 {
		return fmt.Errorf("post-command failed (exit %d): %s", code, hr.PostOutput)
	}
	return nil
}

// pushJobFromRelayToTarget streams files directly from relayHost -> targetHost over the cluster LAN
// using byte-offset resumable `.webops.part` files and live SFTP stat progress polling.
func (m *Manager) pushJobFromRelayToTarget(
	ctx context.Context,
	ctrl *transferControl,
	relayHost *model.Host,
	targetHost *model.Host,
	relayDir string,
	job *model.TransferJob,
	hr *model.TransferHostResult,
	hasMode bool,
	fileMode os.FileMode,
	hub *TransferHub,
) error {
	targetSC, err := m.newSFTP(ctx, targetHost)
	if err != nil {
		return err
	}
	defer targetSC.Close()

	targetDir := resolveSFTPPath(targetSC, job.TargetDir)
	if err := targetSC.MkdirAll(targetDir); err != nil {
		return fmt.Errorf("mkdir %s: %w", targetDir, err)
	}

	// Decrypt target credentials so relayHost can SSH directly to targetHost (passed strictly over stdin).
	authMode, secretPayload, err := m.resolveRelayTargetSecret(targetHost)
	if err != nil {
		return err
	}

	start := time.Now()
	var completedPrefixBytes int64

	for _, fItem := range job.Files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hr.CurrentFile = fItem.Name
		relPath := SanitizeRelativePath(fItem.Name)
		relayFilePath := path.Join(relayDir, relPath)
		remotePath := path.Join(targetDir, relPath)
		remoteParentDir := path.Dir(remotePath)
		if remoteParentDir != "" && remoteParentDir != "." && remoteParentDir != targetDir {
			if err := targetSC.MkdirAll(remoteParentDir); err != nil {
				return fmt.Errorf("mkdir %s: %w", remoteParentDir, err)
			}
		}
		partPath := transferPartPath(remotePath, targetHost.ID)

		if job.ConflictPolicy == "skip" {
			if st, serr := targetSC.Stat(remotePath); serr == nil && !st.IsDir() {
				completedPrefixBytes += fItem.Size
				hr.SentBytes = completedPrefixBytes
				continue
			}
		}

		var startOffset int64
		if st, serr := targetSC.Stat(partPath); serr == nil && !st.IsDir() && st.Size() > 0 && st.Size() <= fItem.Size {
			startOffset = st.Size()
		} else if st, serr := targetSC.Stat(remotePath); serr == nil && !st.IsDir() &&
			st.Size() == fItem.Size && !st.ModTime().Before(job.CreatedAt.Add(-2*time.Second)) {
			completedPrefixBytes += fItem.Size
			hr.SentBytes = completedPrefixBytes
			continue
		}

		hr.SentBytes = completedPrefixBytes + startOffset

		if fItem.Size == 0 {
			// Ensure an empty .webops.part file exists on target before rename (e.g. empty Python __init__.py).
			dst, err := targetSC.OpenFile(partPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if err != nil {
				return fmt.Errorf("create empty remote part %s: %w", partPath, err)
			}
			_ = dst.Close()
		} else if startOffset < fItem.Size {
			// Poll target .webops.part size in background for smooth real-time progress bar.
			pollCtx, stopPoll := context.WithCancel(ctx)
			pollDone := make(chan struct{})
			go func(baseBytes, initOffset int64) {
				defer close(pollDone)
				ticker := time.NewTicker(350 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-pollCtx.Done():
						return
					case <-ticker.C:
						if st, serr := targetSC.Stat(partPath); serr == nil && !st.IsDir() {
							cur := st.Size()
							if cur > fItem.Size {
								cur = fItem.Size
							}
							elapsed := time.Since(start).Seconds()
							if elapsed <= 0 {
								elapsed = 0.001
							}
							hr.SentBytes = baseBytes + cur
							delta := cur - initOffset
							if delta < 0 {
								delta = 0
							}
							hr.SpeedBps = float64(delta) / elapsed
							hr.UpdatedAt = time.Now().UTC()
							copyHR := *hr
							_ = m.store.UpdateTransferHostResult(&copyHR)
							hub.Publish(TransferEvent{Type: "host_progress", JobID: job.ID, HostResult: &copyHR})
						}
					}
				}
			}(completedPrefixBytes, startOffset)

			script := buildRelayPushScript(authMode, targetHost, relayFilePath, remoteParentDir, partPath, startOffset)
			_, stderr, code, execErr := m.execOnHostWithStdin(ctx, relayHost, script, secretPayload)
			stopPoll()
			<-pollDone

			if ctx.Err() != nil {
				if st, serr := targetSC.Stat(partPath); serr == nil && !st.IsDir() {
					hr.SentBytes = completedPrefixBytes + st.Size()
				}
				if ctrl.stopRequested.Load() {
					_ = targetSC.Remove(partPath)
				}
				return ctx.Err()
			}
			if execErr != nil || code != 0 {
				return fmt.Errorf("relay push failed (exit %d): %s", code, strings.TrimSpace(stderr))
			}

			// Verify target part file reached expected size before finalizing.
			st, serr := targetSC.Stat(partPath)
			if serr != nil || st.Size() < fItem.Size {
				gotSize := int64(0)
				if st != nil {
					gotSize = st.Size()
				}
				return fmt.Errorf("relay push incomplete (%d/%d bytes)", gotSize, fItem.Size)
			}
		}

		if err := finalizeSFTPPart(targetSC, partPath, remotePath); err != nil {
			return err
		}
		if hasMode {
			_ = targetSC.Chmod(remotePath, fileMode)
		}
		completedPrefixBytes += fItem.Size
		hr.SentBytes = completedPrefixBytes
	}

	if strings.TrimSpace(job.PostCommand) != "" {
		return m.runTransferPostCommand(ctx, targetHost, targetDir, job, hr, hub)
	}
	return nil
}

func (m *Manager) resolveRelayTargetSecret(target *model.Host) (authMode string, stdinPayload string, err error) {
	if target.AuthType == "key" && target.SSHKeyID != "" {
		k, err := m.store.GetSSHKey(target.SSHKeyID)
		if err != nil {
			return "", "", fmt.Errorf("load target ssh key: %w", err)
		}
		rawKey, err := m.vault.Decrypt(k.PrivateKeyEnc)
		if err != nil {
			return "", "", fmt.Errorf("decrypt target ssh key: %w", err)
		}
		if !strings.HasSuffix(rawKey, "\n") {
			rawKey += "\n"
		}
		return "key", base64.StdEncoding.EncodeToString([]byte(rawKey)) + "\n", nil
	}
	if target.PasswordEnc != "" {
		pw, err := m.vault.Decrypt(target.PasswordEnc)
		if err != nil {
			return "", "", fmt.Errorf("decrypt target password: %w", err)
		}
		return "password", base64.StdEncoding.EncodeToString([]byte(pw)) + "\n", nil
	}
	return "none", "", nil
}

// buildRelayPushScript builds a POSIX shell script run on relayHost that streams remaining bytes
// of relayFilePath starting at startOffset+1 directly over SSH to targetHost's partPath.
// Credentials (base64-encoded key or password) are read solely from stdin and scrubbed on EXIT.
func buildRelayPushScript(
	authMode string,
	target *model.Host,
	relayFilePath string,
	targetDir string,
	targetPartPath string,
	startOffset int64,
) string {
	remoteCmd := fmt.Sprintf("mkdir -p %s && cat >> %s", shellQuote(targetDir), shellQuote(targetPartPath))
	sshDest := fmt.Sprintf("%s@%s", target.Username, target.Host)
	sshCommon := fmt.Sprintf(
		"ssh -p %d -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=12 -o ServerAliveInterval=15",
		target.Port,
	)
	byteStart := startOffset + 1

	switch authMode {
	case "key":
		return fmt.Sprintf(`set -e
umask 077
KEYF=$(mktemp /tmp/.webops-rkey-XXXXXX)
trap 'rm -f "$KEYF"' EXIT INT TERM
IFS= read -r B64_KEY
printf '%%s' "$B64_KEY" | base64 -d > "$KEYF" 2>/dev/null || printf '%%s' "$B64_KEY" | base64 -D > "$KEYF"
chmod 600 "$KEYF"
tail -c +%d %s | %s -i "$KEYF" -o BatchMode=yes %s %s`,
			byteStart, shellQuote(relayFilePath), sshCommon, shellQuote(sshDest), shellQuote(remoteCmd))

	case "password":
		return fmt.Sprintf(`set -e
umask 077
ASKF=$(mktemp /tmp/.webops-rask-XXXXXX)
PWF=$(mktemp /tmp/.webops-rpw-XXXXXX)
trap 'rm -f "$ASKF" "$PWF"' EXIT INT TERM
IFS= read -r B64_PW
printf '%%s' "$B64_PW" | base64 -d > "$PWF" 2>/dev/null || printf '%%s' "$B64_PW" | base64 -D > "$PWF"
chmod 600 "$PWF"
cat > "$ASKF" <<EOF
#!/bin/sh
cat "$PWF"
EOF
chmod 700 "$ASKF"
export SSH_ASKPASS="$ASKF"
export SSH_ASKPASS_REQUIRE=force
export DISPLAY=webops:0
if command -v setsid >/dev/null 2>&1; then
  tail -c +%d %s | setsid %s -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive %s %s
else
  tail -c +%d %s | %s -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive %s %s
fi`,
			byteStart, shellQuote(relayFilePath), sshCommon, shellQuote(sshDest), shellQuote(remoteCmd),
			byteStart, shellQuote(relayFilePath), sshCommon, shellQuote(sshDest), shellQuote(remoteCmd))

	default:
		return fmt.Sprintf(`set -e
tail -c +%d %s | %s -o BatchMode=yes %s %s`,
			byteStart, shellQuote(relayFilePath), sshCommon, shellQuote(sshDest), shellQuote(remoteCmd))
	}
}

func (m *Manager) execOnHostWithStdin(ctx context.Context, host *model.Host, script, stdinStr string) (string, string, int, error) {
	client, err := m.GetClient(ctx, host)
	if err != nil {
		return "", "", -1, err
	}
	sess, err := client.NewSession()
	if err != nil {
		m.Invalidate(host.ID)
		client, err = m.GetClient(ctx, host)
		if err != nil {
			return "", "", -1, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return "", "", -1, err
		}
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if stdinStr != "" {
		sess.Stdin = strings.NewReader(stdinStr)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(script)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return stdout.String(), stderr.String(), -1, ctx.Err()
	case err := <-done:
		if err != nil {
			var exitErr interface{ ExitStatus() int }
			if errors.As(err, &exitErr) {
				return stdout.String(), stderr.String(), exitErr.ExitStatus(), nil
			}
			return stdout.String(), stderr.String(), -1, err
		}
		return stdout.String(), stderr.String(), 0, nil
	}
}
