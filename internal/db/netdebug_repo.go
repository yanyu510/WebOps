package db

import (
	"database/sql"
	"time"

	"webops/internal/model"
)

func (s *Store) CreateNetDebugCapture(c *model.NetDebugCapture) error {
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	var fin any
	if !c.FinishedAt.IsZero() {
		fin = c.FinishedAt
	}
	_, err := s.db.Exec(`
		INSERT INTO netdebug_captures (
			id, name, host_id, host_name, source, iface, container_name, bpf, engine,
			status, packet_count, byte_count, duration_ms, file_path, file_format,
			link_type, error, created_by, created_at, finished_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.HostID, c.HostName, c.Source, c.Interface, c.ContainerName, c.BPF, c.Engine,
		c.Status, c.PacketCount, c.ByteCount, c.DurationMs, c.FilePath, c.FileFormat,
		c.LinkType, c.Error, c.CreatedBy, c.CreatedAt, fin,
	)
	return err
}

func (s *Store) UpdateNetDebugCapture(c *model.NetDebugCapture) error {
	var fin any
	if !c.FinishedAt.IsZero() {
		fin = c.FinishedAt
	}
	_, err := s.db.Exec(`
		UPDATE netdebug_captures
		SET name = ?, status = ?, packet_count = ?, byte_count = ?, duration_ms = ?,
		    link_type = ?, error = ?, finished_at = ?
		WHERE id = ?`,
		c.Name, c.Status, c.PacketCount, c.ByteCount, c.DurationMs,
		c.LinkType, c.Error, fin, c.ID,
	)
	return err
}

func (s *Store) GetNetDebugCapture(id string) (*model.NetDebugCapture, error) {
	row := s.db.QueryRow(`
		SELECT id, name, host_id, host_name, source, iface, container_name, bpf, engine,
		       status, packet_count, byte_count, duration_ms, file_path, file_format,
		       link_type, error, created_by, created_at, finished_at
		FROM netdebug_captures WHERE id = ?`, id)
	return scanNetDebugCapture(row)
}

func (s *Store) ListNetDebugCaptures(hostID string, limit int) ([]*model.NetDebugCapture, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if hostID != "" {
		rows, err = s.db.Query(`
			SELECT id, name, host_id, host_name, source, iface, container_name, bpf, engine,
			       status, packet_count, byte_count, duration_ms, file_path, file_format,
			       link_type, error, created_by, created_at, finished_at
			FROM netdebug_captures
			WHERE host_id = ? OR source = 'upload'
			ORDER BY created_at DESC LIMIT ?`, hostID, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT id, name, host_id, host_name, source, iface, container_name, bpf, engine,
			       status, packet_count, byte_count, duration_ms, file_path, file_format,
			       link_type, error, created_by, created_at, finished_at
			FROM netdebug_captures
			ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []*model.NetDebugCapture{}
	for rows.Next() {
		c, err := scanNetDebugCapture(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

func (s *Store) DeleteNetDebugCapture(id string) error {
	res, err := s.db.Exec(`DELETE FROM netdebug_captures WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func scanNetDebugCapture(sc interface{ Scan(...any) error }) (*model.NetDebugCapture, error) {
	var c model.NetDebugCapture
	var fin sql.NullTime
	err := sc.Scan(
		&c.ID, &c.Name, &c.HostID, &c.HostName, &c.Source, &c.Interface, &c.ContainerName, &c.BPF, &c.Engine,
		&c.Status, &c.PacketCount, &c.ByteCount, &c.DurationMs, &c.FilePath, &c.FileFormat,
		&c.LinkType, &c.Error, &c.CreatedBy, &c.CreatedAt, &fin,
	)
	if err != nil {
		return nil, err
	}
	if fin.Valid {
		c.FinishedAt = fin.Time
	}
	return &c, nil
}

// ---- Saved Protocol Probes ----

func (s *Store) CreateNetDebugSavedProbe(p *model.NetDebugSavedProbe) error {
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.ConfigJSON == "" {
		p.ConfigJSON = "{}"
	}
	_, err := s.db.Exec(`
		INSERT INTO netdebug_saved_probes (id, name, kind, host_id, config_json, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.Kind, p.HostID, p.ConfigJSON, p.CreatedBy, p.CreatedAt, p.UpdatedAt,
	)
	return err
}

func (s *Store) ListNetDebugSavedProbes(kind string) ([]*model.NetDebugSavedProbe, error) {
	var rows *sql.Rows
	var err error
	if kind != "" {
		rows, err = s.db.Query(`
			SELECT id, name, kind, host_id, config_json, created_by, created_at, updated_at
			FROM netdebug_saved_probes WHERE kind = ? ORDER BY updated_at DESC LIMIT 200`, kind)
	} else {
		rows, err = s.db.Query(`
			SELECT id, name, kind, host_id, config_json, created_by, created_at, updated_at
			FROM netdebug_saved_probes ORDER BY updated_at DESC LIMIT 200`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []*model.NetDebugSavedProbe{}
	for rows.Next() {
		var p model.NetDebugSavedProbe
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.HostID, &p.ConfigJSON, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, &p)
	}
	return list, rows.Err()
}

func (s *Store) DeleteNetDebugSavedProbe(id string) error {
	res, err := s.db.Exec(`DELETE FROM netdebug_saved_probes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
