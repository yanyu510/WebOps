package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"webops/internal/model"
)

func (s *Store) CreateMiddlewareConnection(conn *model.MiddlewareConnection) error {
	now := time.Now().UTC()
	if conn.CreatedAt.IsZero() {
		conn.CreatedAt = now
	}
	conn.UpdatedAt = now
	if conn.ExecMode == "" {
		conn.ExecMode = "host"
	}
	if conn.LastStatus == "" {
		conn.LastStatus = "unknown"
	}
	if conn.OptionsJSON == "" {
		conn.OptionsJSON = "{}"
	}
	tagsBytes, _ := json.Marshal(nonNilSlice(conn.Tags))
	candBytes, _ := json.Marshal(nonNilSlice(conn.CLICandidates))
	ro := 0
	if conn.ReadOnly {
		ro = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO middleware_connections (
			id, name, category, engine, host_id, exec_mode, container_name, cli_path, cli_candidates_json,
			target_host, target_port, database_name, username, password_enc, options_json, extra_secret_enc,
			read_only, tags_json, last_status, last_version, last_error, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		conn.ID, conn.Name, conn.Category, conn.Engine, conn.HostID, conn.ExecMode, conn.ContainerName,
		conn.CLIPath, string(candBytes), conn.TargetHost, conn.TargetPort, conn.DatabaseName,
		conn.Username, conn.PasswordEnc, conn.OptionsJSON, conn.ExtraSecretEnc, ro, string(tagsBytes),
		conn.LastStatus, conn.LastVersion, conn.LastError, conn.CreatedAt, conn.UpdatedAt,
	)
	return err
}

func (s *Store) UpdateMiddlewareConnection(conn *model.MiddlewareConnection) error {
	conn.UpdatedAt = time.Now().UTC()
	if conn.ExecMode == "" {
		conn.ExecMode = "host"
	}
	if conn.OptionsJSON == "" {
		conn.OptionsJSON = "{}"
	}
	tagsBytes, _ := json.Marshal(nonNilSlice(conn.Tags))
	candBytes, _ := json.Marshal(nonNilSlice(conn.CLICandidates))
	ro := 0
	if conn.ReadOnly {
		ro = 1
	}
	res, err := s.db.Exec(`
		UPDATE middleware_connections
		SET name = ?, category = ?, engine = ?, host_id = ?, exec_mode = ?, container_name = ?,
		    cli_path = ?, cli_candidates_json = ?, target_host = ?, target_port = ?, database_name = ?,
		    username = ?, password_enc = ?, options_json = ?, extra_secret_enc = ?, read_only = ?,
		    tags_json = ?, updated_at = ?
		WHERE id = ?`,
		conn.Name, conn.Category, conn.Engine, conn.HostID, conn.ExecMode, conn.ContainerName,
		conn.CLIPath, string(candBytes), conn.TargetHost, conn.TargetPort, conn.DatabaseName,
		conn.Username, conn.PasswordEnc, conn.OptionsJSON, conn.ExtraSecretEnc, ro, string(tagsBytes),
		conn.UpdatedAt, conn.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateMiddlewareConnectionStatus(id, status, version, lastErr string) error {
	_, err := s.db.Exec(`
		UPDATE middleware_connections
		SET last_status = ?, last_version = ?, last_error = ?, updated_at = ?
		WHERE id = ?`,
		status, version, lastErr, time.Now().UTC(), id,
	)
	return err
}

func (s *Store) DeleteMiddlewareConnection(id string) error {
	res, err := s.db.Exec(`DELETE FROM middleware_connections WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetMiddlewareConnection(id string) (*model.MiddlewareConnection, error) {
	row := s.db.QueryRow(`
		SELECT c.id, c.name, c.category, c.engine, c.host_id, COALESCE(h.name, ''),
		       c.exec_mode, c.container_name, c.cli_path, c.cli_candidates_json,
		       c.target_host, c.target_port, c.database_name, c.username, c.password_enc,
		       c.options_json, c.extra_secret_enc, c.read_only, c.tags_json,
		       c.last_status, c.last_version, c.last_error, c.created_at, c.updated_at
		FROM middleware_connections c
		LEFT JOIN hosts h ON h.id = c.host_id
		WHERE c.id = ?`, id)
	return scanMiddlewareConnection(row)
}

func (s *Store) ListMiddlewareConnections(category string) ([]*model.MiddlewareConnection, error) {
	var rows *sql.Rows
	var err error
	if category != "" {
		rows, err = s.db.Query(`
			SELECT c.id, c.name, c.category, c.engine, c.host_id, COALESCE(h.name, ''),
			       c.exec_mode, c.container_name, c.cli_path, c.cli_candidates_json,
			       c.target_host, c.target_port, c.database_name, c.username, c.password_enc,
			       c.options_json, c.extra_secret_enc, c.read_only, c.tags_json,
			       c.last_status, c.last_version, c.last_error, c.created_at, c.updated_at
			FROM middleware_connections c
			LEFT JOIN hosts h ON h.id = c.host_id
			WHERE c.category = ?
			ORDER BY c.created_at DESC`, category)
	} else {
		rows, err = s.db.Query(`
			SELECT c.id, c.name, c.category, c.engine, c.host_id, COALESCE(h.name, ''),
			       c.exec_mode, c.container_name, c.cli_path, c.cli_candidates_json,
			       c.target_host, c.target_port, c.database_name, c.username, c.password_enc,
			       c.options_json, c.extra_secret_enc, c.read_only, c.tags_json,
			       c.last_status, c.last_version, c.last_error, c.created_at, c.updated_at
			FROM middleware_connections c
			LEFT JOIN hosts h ON h.id = c.host_id
			ORDER BY c.category ASC, c.created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.MiddlewareConnection, 0)
	for rows.Next() {
		item, err := scanMiddlewareConnection(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}

func scanMiddlewareConnection(r scannable) (*model.MiddlewareConnection, error) {
	c := &model.MiddlewareConnection{}
	var ro int
	var tagsJSON, candJSON string
	err := r.Scan(
		&c.ID, &c.Name, &c.Category, &c.Engine, &c.HostID, &c.HostName,
		&c.ExecMode, &c.ContainerName, &c.CLIPath, &candJSON,
		&c.TargetHost, &c.TargetPort, &c.DatabaseName, &c.Username, &c.PasswordEnc,
		&c.OptionsJSON, &c.ExtraSecretEnc, &ro, &tagsJSON,
		&c.LastStatus, &c.LastVersion, &c.LastError, &c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ReadOnly = ro != 0
	c.HasPassword = c.PasswordEnc != ""
	c.HasExtraSecret = c.ExtraSecretEnc != ""
	_ = json.Unmarshal([]byte(tagsJSON), &c.Tags)
	c.Tags = nonNilSlice(c.Tags)
	_ = json.Unmarshal([]byte(candJSON), &c.CLICandidates)
	c.CLICandidates = nonNilSlice(c.CLICandidates)
	return c, nil
}

// ---------- Middleware Query History ----------

func (s *Store) AddMWQueryHistory(item *model.MWQueryHistory) error {
	if item.CreatedAt.IsZero() {
		item.CreatedAt = time.Now().UTC()
	}
	res, err := s.db.Exec(`
		INSERT INTO mw_query_history (connection_id, category, database_name, query_text, duration_ms, row_count, status, error, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ConnectionID, item.Category, item.DatabaseName, item.QueryText,
		item.DurationMs, item.RowCount, item.Status, item.Error, item.CreatedBy, item.CreatedAt,
	)
	if err != nil {
		return err
	}
	item.ID, _ = res.LastInsertId()
	// Keep latest 500 items per connection
	_, _ = s.db.Exec(`
		DELETE FROM mw_query_history
		WHERE connection_id = ? AND id NOT IN (
			SELECT id FROM mw_query_history WHERE connection_id = ? ORDER BY created_at DESC LIMIT 500
		)`, item.ConnectionID, item.ConnectionID)
	return nil
}

func (s *Store) ListMWQueryHistory(connectionID string, limit int) ([]*model.MWQueryHistory, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT id, connection_id, category, database_name, query_text, duration_ms, row_count, status, error, created_by, created_at
		FROM mw_query_history
		WHERE connection_id = ?
		ORDER BY created_at DESC
		LIMIT ?`, connectionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.MWQueryHistory, 0)
	for rows.Next() {
		it := &model.MWQueryHistory{}
		if err := rows.Scan(&it.ID, &it.ConnectionID, &it.Category, &it.DatabaseName, &it.QueryText,
			&it.DurationMs, &it.RowCount, &it.Status, &it.Error, &it.CreatedBy, &it.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, it)
	}
	return list, rows.Err()
}

func (s *Store) ClearMWQueryHistory(connectionID string) error {
	_, err := s.db.Exec(`DELETE FROM mw_query_history WHERE connection_id = ?`, connectionID)
	return err
}

// ---------- Middleware Saved Queries ----------

func (s *Store) SaveMWQuery(q *model.MWSavedQuery) error {
	now := time.Now().UTC()
	if q.CreatedAt.IsZero() {
		q.CreatedAt = now
	}
	q.UpdatedAt = now
	_, err := s.db.Exec(`
		INSERT INTO mw_saved_queries (id, connection_id, name, category, database_name, query_text, description, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			database_name = excluded.database_name,
			query_text = excluded.query_text,
			description = excluded.description,
			updated_at = excluded.updated_at`,
		q.ID, q.ConnectionID, q.Name, q.Category, q.DatabaseName, q.QueryText, q.Description, q.CreatedBy, q.CreatedAt, q.UpdatedAt,
	)
	return err
}

func (s *Store) ListMWSavedQueries(connectionID string) ([]*model.MWSavedQuery, error) {
	rows, err := s.db.Query(`
		SELECT id, connection_id, name, category, database_name, query_text, description, created_by, created_at, updated_at
		FROM mw_saved_queries
		WHERE connection_id = ?
		ORDER BY updated_at DESC`, connectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.MWSavedQuery, 0)
	for rows.Next() {
		it := &model.MWSavedQuery{}
		if err := rows.Scan(&it.ID, &it.ConnectionID, &it.Name, &it.Category, &it.DatabaseName,
			&it.QueryText, &it.Description, &it.CreatedBy, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, it)
	}
	return list, rows.Err()
}

func (s *Store) DeleteMWSavedQuery(id string) error {
	res, err := s.db.Exec(`DELETE FROM mw_saved_queries WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
