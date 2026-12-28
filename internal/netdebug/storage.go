package netdebug

import (
	"os"

	"webops/internal/model"
)

func recordToModel(r *CaptureRecord) *model.NetDebugCapture {
	return &model.NetDebugCapture{
		ID:            r.ID,
		Name:          r.Name,
		HostID:        r.HostID,
		HostName:      r.HostName,
		Source:        r.Source,
		Interface:     r.Interface,
		ContainerName: r.ContainerName,
		BPF:           r.BPF,
		Engine:        r.Engine,
		Status:        r.Status,
		PacketCount:   r.PacketCount,
		ByteCount:     r.ByteCount,
		DurationMs:    r.DurationMs,
		FilePath:      r.FilePath,
		FileFormat:    r.FileFormat,
		LinkType:      r.LinkType,
		Error:         r.Error,
		CreatedBy:     r.CreatedBy,
		CreatedAt:     r.CreatedAt,
		FinishedAt:    r.FinishedAt,
	}
}

func modelToRecord(m *model.NetDebugCapture) *CaptureRecord {
	return &CaptureRecord{
		ID:            m.ID,
		Name:          m.Name,
		HostID:        m.HostID,
		HostName:      m.HostName,
		Source:        m.Source,
		Interface:     m.Interface,
		ContainerName: m.ContainerName,
		BPF:           m.BPF,
		Engine:        m.Engine,
		Status:        m.Status,
		PacketCount:   m.PacketCount,
		ByteCount:     m.ByteCount,
		DurationMs:    m.DurationMs,
		FilePath:      m.FilePath,
		FileFormat:    m.FileFormat,
		LinkType:      m.LinkType,
		Error:         m.Error,
		CreatedBy:     m.CreatedBy,
		CreatedAt:     m.CreatedAt,
		FinishedAt:    m.FinishedAt,
	}
}

func (m *Manager) saveCaptureMeta(r *CaptureRecord) error {
	return m.store.CreateNetDebugCapture(recordToModel(r))
}

func (m *Manager) updateCaptureMeta(r *CaptureRecord) error {
	return m.store.UpdateNetDebugCapture(recordToModel(r))
}

func (m *Manager) GetCapture(id string) (*CaptureRecord, error) {
	if lc, ok := m.GetLiveCapture(id); ok {
		lc.mu.RLock()
		cp := *lc.record
		lc.mu.RUnlock()
		return &cp, nil
	}
	rec, err := m.store.GetNetDebugCapture(id)
	if err != nil {
		return nil, err
	}
	return modelToRecord(rec), nil
}

func (m *Manager) ListCaptures(hostID string, limit int) ([]*CaptureRecord, error) {
	rows, err := m.store.ListNetDebugCaptures(hostID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]*CaptureRecord, 0, len(rows))
	for _, r := range rows {
		if lc, ok := m.GetLiveCapture(r.ID); ok {
			lc.mu.RLock()
			cp := *lc.record
			lc.mu.RUnlock()
			out = append(out, &cp)
			continue
		}
		// If a previous process exited uncleanly while "running", normalize status on read
		if r.Status == "running" {
			r.Status = "stopped"
			_ = m.store.UpdateNetDebugCapture(r)
		}
		out = append(out, modelToRecord(r))
	}
	return out, nil
}

func (m *Manager) DeleteCapture(id string) error {
	m.StopCapture(id)
	rec, err := m.store.GetNetDebugCapture(id)
	if err != nil {
		return err
	}
	if err := m.store.DeleteNetDebugCapture(id); err != nil {
		return err
	}
	if rec.FilePath != "" {
		_ = os.Remove(rec.FilePath)
	}
	return nil
}
