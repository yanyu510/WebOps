package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"webops/internal/model"
)

var ErrNotFound = errors.New("not found")

// ---- Users ----

func countRecoveryHashes(raw string) int {
	if raw == "" || raw == "[]" {
		return 0
	}
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return 0
	}
	return len(arr)
}

func scanUserRow(scanner interface{ Scan(dest ...any) error }) (*model.User, error) {
	u := &model.User{}
	var totpInt, passkeyOnlyInt int
	err := scanner.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Role,
		&u.TokenVersion, &totpInt, &u.TOTPSecretEnc, &u.TOTPRecoveryHashesJSON, &u.TOTPLastStep,
		&passkeyOnlyInt, &u.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if u.TokenVersion < 1 {
		u.TokenVersion = 1
	}
	u.TOTPEnabled = totpInt != 0
	u.PasskeyOnly = passkeyOnlyInt != 0
	u.RecoveryCodesRemaining = countRecoveryHashes(u.TOTPRecoveryHashesJSON)
	return u, nil
}

func (s *Store) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(u *model.User) error {
	if u.TokenVersion < 1 {
		u.TokenVersion = 1
	}
	if u.TOTPRecoveryHashesJSON == "" {
		u.TOTPRecoveryHashesJSON = "[]"
	}
	totpInt, passkeyOnlyInt := 0, 0
	if u.TOTPEnabled {
		totpInt = 1
	}
	if u.PasskeyOnly {
		passkeyOnlyInt = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO users (id, username, password_hash, role, token_version, totp_enabled, totp_secret_enc, totp_recovery_hashes_json, totp_last_step, passkey_only, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordHash, u.Role,
		u.TokenVersion, totpInt, u.TOTPSecretEnc, u.TOTPRecoveryHashesJSON, u.TOTPLastStep, passkeyOnlyInt,
		u.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) GetUserByUsername(username string) (*model.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, token_version, totp_enabled, totp_secret_enc, totp_recovery_hashes_json, totp_last_step, passkey_only, created_at
		 FROM users WHERE username = ?`,
		username,
	)
	u, err := scanUserRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByID(id string) (*model.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, token_version, totp_enabled, totp_secret_enc, totp_recovery_hashes_json, totp_last_step, passkey_only, created_at
		 FROM users WHERE id = ?`,
		id,
	)
	u, err := scanUserRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (s *Store) ListUsers() ([]*model.User, error) {
	rows, err := s.db.Query(
		`SELECT id, username, password_hash, role, token_version, totp_enabled, totp_secret_enc, totp_recovery_hashes_json, totp_last_step, passkey_only, created_at
		 FROM users ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []*model.User
	for rows.Next() {
		u, err := scanUserRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, u)
	}
	return list, rows.Err()
}

func (s *Store) UpdateUserPassword(id, passwordHash string) (int, error) {
	res, err := s.db.Exec(
		`UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?`,
		passwordHash, id,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	return s.GetUserTokenVersion(id)
}

func (s *Store) GetUserTokenVersion(id string) (int, error) {
	var v int
	err := s.db.QueryRow(`SELECT token_version FROM users WHERE id = ?`, id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if v < 1 {
		v = 1
	}
	return v, nil
}

func (s *Store) BumpUserTokenVersion(id string) (int, error) {
	res, err := s.db.Exec(`UPDATE users SET token_version = token_version + 1 WHERE id = ?`, id)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	return s.GetUserTokenVersion(id)
}

func (s *Store) EnableUserTOTP(id, secretEnc, recoveryHashesJSON string, lastStep int64) (int, error) {
	res, err := s.db.Exec(
		`UPDATE users
		 SET totp_enabled = 1, totp_secret_enc = ?, totp_recovery_hashes_json = ?, totp_last_step = ?, token_version = token_version + 1
		 WHERE id = ?`,
		secretEnc, recoveryHashesJSON, lastStep, id,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	return s.GetUserTokenVersion(id)
}

func (s *Store) DisableUserTOTP(id string) (int, error) {
	res, err := s.db.Exec(
		`UPDATE users
		 SET totp_enabled = 0, totp_secret_enc = '', totp_recovery_hashes_json = '[]', totp_last_step = 0, token_version = token_version + 1
		 WHERE id = ?`,
		id,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	return s.GetUserTokenVersion(id)
}

func (s *Store) UpdateUserTOTPLastStep(id string, step int64) error {
	_, err := s.db.Exec(`UPDATE users SET totp_last_step = ? WHERE id = ?`, step, id)
	return err
}

func (s *Store) UpdateUserRecoveryHashes(id, hashesJSON string) error {
	_, err := s.db.Exec(`UPDATE users SET totp_recovery_hashes_json = ? WHERE id = ?`, hashesJSON, id)
	return err
}

func (s *Store) SetUserPasskeyOnly(id string, enabled bool) (int, error) {
	val := 0
	if enabled {
		val = 1
	}
	res, err := s.db.Exec(
		`UPDATE users SET passkey_only = ?, token_version = token_version + 1 WHERE id = ?`,
		val, id,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, ErrNotFound
	}
	return s.GetUserTokenVersion(id)
}

func (s *Store) CountPasskeysByUser(userID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM user_passkeys WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}

// ---- Passkeys (WebAuthn) ----

func scanPasskeyRow(scanner interface{ Scan(dest ...any) error }) (*model.Passkey, error) {
	p := &model.Passkey{}
	var transportsJSON string
	var beInt, bsInt int
	var lastUsed sql.NullTime
	err := scanner.Scan(
		&p.ID, &p.UserID, &p.Name, &p.CredentialID, &p.PublicKeyDER, &p.Alg,
		&p.AAGUID, &p.SignCount, &transportsJSON, &beInt, &bsInt, &p.CreatedAt, &lastUsed,
	)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(transportsJSON), &p.Transports)
	if p.Transports == nil {
		p.Transports = []string{}
	}
	p.BackupEligible = beInt != 0
	p.BackupState = bsInt != 0
	if lastUsed.Valid {
		t := lastUsed.Time
		p.LastUsedAt = &t
	}
	return p, nil
}

func (s *Store) CreatePasskey(p *model.Passkey) error {
	transportsJSON, _ := json.Marshal(nonNilSlice(p.Transports))
	beInt, bsInt := 0, 0
	if p.BackupEligible {
		beInt = 1
	}
	if p.BackupState {
		bsInt = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO user_passkeys
		 (id, user_id, name, credential_id, public_key_der, alg, aaguid, sign_count, transports_json, backup_eligible, backup_state, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.UserID, p.Name, p.CredentialID, p.PublicKeyDER, p.Alg,
		p.AAGUID, p.SignCount, string(transportsJSON), beInt, bsInt, p.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) ListPasskeysByUser(userID string) ([]*model.Passkey, error) {
	rows, err := s.db.Query(
		`SELECT id, user_id, name, credential_id, public_key_der, alg, aaguid, sign_count, transports_json, backup_eligible, backup_state, created_at, last_used_at
		 FROM user_passkeys WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []*model.Passkey{}
	for rows.Next() {
		p, err := scanPasskeyRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

func (s *Store) GetPasskeyByCredentialID(credentialID string) (*model.Passkey, error) {
	row := s.db.QueryRow(
		`SELECT id, user_id, name, credential_id, public_key_der, alg, aaguid, sign_count, transports_json, backup_eligible, backup_state, created_at, last_used_at
		 FROM user_passkeys WHERE credential_id = ?`,
		credentialID,
	)
	p, err := scanPasskeyRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

func (s *Store) UpdatePasskeyUsage(id string, signCount uint32, backupState bool, usedAt time.Time) error {
	bsInt := 0
	if backupState {
		bsInt = 1
	}
	_, err := s.db.Exec(
		`UPDATE user_passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ?`,
		signCount, bsInt, usedAt.UTC(), id,
	)
	return err
}

func (s *Store) RenamePasskey(id, userID, name string) error {
	res, err := s.db.Exec(`UPDATE user_passkeys SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeletePasskey(id, userID string) error {
	res, err := s.db.Exec(`DELETE FROM user_passkeys WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Refresh Sessions & Revoked JTIs ----

type RefreshSession struct {
	ID             string
	UserID         string
	FamilyID       string
	TokenHash      string
	TokenVersion   int
	ReplacedByHash string
	Revoked        bool
	UserAgent      string
	ClientIP       string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	LastUsedAt     *time.Time
}

func (s *Store) CreateRefreshSession(rs *RefreshSession) error {
	// Opportunistically prune expired sessions
	_, _ = s.db.Exec(`DELETE FROM refresh_sessions WHERE expires_at < ?`, time.Now().UTC().Add(-24*time.Hour))
	rev := 0
	if rs.Revoked {
		rev = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO refresh_sessions
		 (id, user_id, family_id, token_hash, token_version, replaced_by_hash, revoked, user_agent, client_ip, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rs.ID, rs.UserID, rs.FamilyID, rs.TokenHash, rs.TokenVersion,
		rs.ReplacedByHash, rev, rs.UserAgent, rs.ClientIP, rs.CreatedAt.UTC(), rs.ExpiresAt.UTC(),
	)
	return err
}

func (s *Store) GetRefreshSessionByHash(tokenHash string) (*RefreshSession, error) {
	rs := &RefreshSession{}
	var revInt int
	var lastUsed sql.NullTime
	err := s.db.QueryRow(
		`SELECT id, user_id, family_id, token_hash, token_version, replaced_by_hash, revoked, user_agent, client_ip, created_at, expires_at, last_used_at
		 FROM refresh_sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(
		&rs.ID, &rs.UserID, &rs.FamilyID, &rs.TokenHash, &rs.TokenVersion,
		&rs.ReplacedByHash, &revInt, &rs.UserAgent, &rs.ClientIP,
		&rs.CreatedAt, &rs.ExpiresAt, &lastUsed,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rs.Revoked = revInt != 0
	if lastUsed.Valid {
		t := lastUsed.Time
		rs.LastUsedAt = &t
	}
	return rs, nil
}

// RotateRefreshSession atomically marks the old token as revoked/replaced and inserts the new token.
// Returns ErrNotFound if the old token was already revoked/rotated concurrently (race-safe reuse detection!).
func (s *Store) RotateRefreshSession(oldID, newHash string, next *RefreshSession) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	res, err := tx.Exec(
		`UPDATE refresh_sessions SET revoked = 1, replaced_by_hash = ?, last_used_at = ?
		 WHERE id = ? AND revoked = 0 AND replaced_by_hash = ''`,
		newHash, now, oldID,
	)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}

	_, err = tx.Exec(
		`INSERT INTO refresh_sessions
		 (id, user_id, family_id, token_hash, token_version, replaced_by_hash, revoked, user_agent, client_ip, created_at, expires_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, '', 0, ?, ?, ?, ?, ?)`,
		next.ID, next.UserID, next.FamilyID, next.TokenHash, next.TokenVersion,
		next.UserAgent, next.ClientIP, next.CreatedAt.UTC(), next.ExpiresAt.UTC(), now,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeRefreshFamily(familyID string) error {
	_, err := s.db.Exec(`UPDATE refresh_sessions SET revoked = 1 WHERE family_id = ?`, familyID)
	return err
}

func (s *Store) RevokeAllUserRefreshSessions(userID string) error {
	_, err := s.db.Exec(`UPDATE refresh_sessions SET revoked = 1 WHERE user_id = ?`, userID)
	return err
}

func (s *Store) RevokeJTI(jti string, expiresAt time.Time) error {
	if jti == "" {
		return nil
	}
	_, _ = s.db.Exec(`DELETE FROM revoked_jtis WHERE expires_at < ?`, time.Now().UTC())
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO revoked_jtis (jti, expires_at) VALUES (?, ?)`,
		jti, expiresAt.UTC(),
	)
	return err
}

func (s *Store) IsJTIRevoked(jti string) (bool, error) {
	if jti == "" {
		return false, nil
	}
	var exp time.Time
	err := s.db.QueryRow(`SELECT expires_at FROM revoked_jtis WHERE jti = ?`, jti).Scan(&exp)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return time.Now().UTC().Before(exp), nil
}

func (s *Store) LoadActiveRevokedJTIs() (map[string]time.Time, error) {
	now := time.Now().UTC()
	_, _ = s.db.Exec(`DELETE FROM revoked_jtis WHERE expires_at < ?`, now)
	rows, err := s.db.Query(`SELECT jti, expires_at FROM revoked_jtis WHERE expires_at >= ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var jti string
		var exp time.Time
		if err := rows.Scan(&jti, &exp); err != nil {
			return nil, err
		}
		out[jti] = exp
	}
	return out, rows.Err()
}

// ---- Clusters ----

func (s *Store) CreateCluster(c *model.Cluster) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(c.Tags))
	_, err := s.db.Exec(
		`INSERT INTO clusters (id, name, description, tags_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.Description, string(tagsJSON), c.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) UpdateCluster(c *model.Cluster) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(c.Tags))
	res, err := s.db.Exec(
		`UPDATE clusters SET name = ?, description = ?, tags_json = ? WHERE id = ?`,
		c.Name, c.Description, string(tagsJSON), c.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteCluster(id string) error {
	_, _ = s.db.Exec(`UPDATE hosts SET cluster_id = '' WHERE cluster_id = ?`, id)
	res, err := s.db.Exec(`DELETE FROM clusters WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListClusters() ([]*model.Cluster, error) {
	rows, err := s.db.Query(`
		SELECT c.id, c.name, c.description, c.tags_json, c.created_at,
		       COUNT(h.id) AS host_count,
		       COALESCE(SUM(CASE WHEN h.status = 'online' THEN 1 ELSE 0 END), 0) AS online_count
		FROM clusters c
		LEFT JOIN hosts h ON h.cluster_id = c.id
		GROUP BY c.id
		ORDER BY c.created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.Cluster, 0)
	for rows.Next() {
		c := &model.Cluster{}
		var tagsJSON string
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &tagsJSON, &c.CreatedAt, &c.HostCount, &c.OnlineCount); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsJSON), &c.Tags)
		c.Tags = nonNilSlice(c.Tags)
		list = append(list, c)
	}
	return list, rows.Err()
}

// ---- SSH Keys ----

func (s *Store) CreateSSHKey(k *model.SSHKey) error {
	_, err := s.db.Exec(
		`INSERT INTO ssh_keys (id, name, key_type, public_key, private_key_enc, passphrase_enc, fingerprint, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.Name, k.KeyType, k.PublicKey, k.PrivateKeyEnc, k.PassphraseEnc, k.Fingerprint, k.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) ListSSHKeys() ([]*model.SSHKey, error) {
	rows, err := s.db.Query(
		`SELECT id, name, key_type, public_key, private_key_enc, passphrase_enc, fingerprint, created_at
		 FROM ssh_keys ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.SSHKey, 0)
	for rows.Next() {
		k := &model.SSHKey{}
		if err := rows.Scan(&k.ID, &k.Name, &k.KeyType, &k.PublicKey, &k.PrivateKeyEnc, &k.PassphraseEnc, &k.Fingerprint, &k.CreatedAt); err != nil {
			return nil, err
		}
		k.HasPassphrase = k.PassphraseEnc != ""
		list = append(list, k)
	}
	return list, rows.Err()
}

func (s *Store) GetSSHKey(id string) (*model.SSHKey, error) {
	k := &model.SSHKey{}
	err := s.db.QueryRow(
		`SELECT id, name, key_type, public_key, private_key_enc, passphrase_enc, fingerprint, created_at
		 FROM ssh_keys WHERE id = ?`, id,
	).Scan(&k.ID, &k.Name, &k.KeyType, &k.PublicKey, &k.PrivateKeyEnc, &k.PassphraseEnc, &k.Fingerprint, &k.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k.HasPassphrase = k.PassphraseEnc != ""
	return k, nil
}

func (s *Store) DeleteSSHKey(id string) error {
	_, _ = s.db.Exec(`UPDATE hosts SET ssh_key_id = '' WHERE ssh_key_id = ?`, id)
	res, err := s.db.Exec(`DELETE FROM ssh_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Hosts ----

func (s *Store) CreateHost(h *model.Host) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(h.Tags))
	_, err := s.db.Exec(`
		INSERT INTO hosts (
			id, cluster_id, name, host, port, username, auth_type, password_enc, ssh_key_id,
			host_key_fingerprint, tags_json, status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.ClusterID, h.Name, h.Host, h.Port, h.Username, h.AuthType, h.PasswordEnc, h.SSHKeyID,
		h.HostKeyFingerprint, string(tagsJSON), h.Status, h.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) UpdateHost(h *model.Host) error {
	tagsJSON, _ := json.Marshal(nonNilSlice(h.Tags))
	res, err := s.db.Exec(`
		UPDATE hosts SET
			cluster_id = ?, name = ?, host = ?, port = ?, username = ?,
			auth_type = ?, password_enc = ?, ssh_key_id = ?, tags_json = ?
		WHERE id = ?`,
		h.ClusterID, h.Name, h.Host, h.Port, h.Username,
		h.AuthType, h.PasswordEnc, h.SSHKeyID, string(tagsJSON), h.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateHostFingerprint(hostID, fp string) error {
	_, err := s.db.Exec(`UPDATE hosts SET host_key_fingerprint = ? WHERE id = ?`, fp, hostID)
	return err
}

func (s *Store) UpdateHostAuthToKey(hostID, sshKeyID string) error {
	_, err := s.db.Exec(`UPDATE hosts SET auth_type = 'key', ssh_key_id = ? WHERE id = ?`, sshKeyID, hostID)
	return err
}

func (s *Store) UpdateHostStatus(hostID, status, lastErr string, info *HostSystemInfo) error {
	now := time.Now().UTC()
	if info != nil {
		_, err := s.db.Exec(`
			UPDATE hosts SET
				status = ?, last_error = ?, last_seen_at = ?,
				os_info = CASE WHEN ? != '' THEN ? ELSE os_info END,
				kernel_info = CASE WHEN ? != '' THEN ? ELSE kernel_info END,
				cpu_model = CASE WHEN ? != '' THEN ? ELSE cpu_model END,
				cpu_cores = CASE WHEN ? > 0 THEN ? ELSE cpu_cores END,
				mem_total_bytes = CASE WHEN ? > 0 THEN ? ELSE mem_total_bytes END,
				gpu_count = ?
			WHERE id = ?`,
			status, lastErr, now,
			info.OSInfo, info.OSInfo,
			info.KernelInfo, info.KernelInfo,
			info.CPUModel, info.CPUModel,
			info.CPUCores, info.CPUCores,
			info.MemTotalBytes, info.MemTotalBytes,
			info.GPUCount,
			hostID,
		)
		return err
	}
	_, err := s.db.Exec(`UPDATE hosts SET status = ?, last_error = ? WHERE id = ?`, status, lastErr, hostID)
	return err
}

type HostSystemInfo struct {
	OSInfo        string
	KernelInfo    string
	CPUModel      string
	CPUCores      int
	MemTotalBytes uint64
	GPUCount      int
}

func (s *Store) DeleteHost(id string) error {
	res, err := s.db.Exec(`DELETE FROM hosts WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetHost(id string) (*model.Host, error) {
	row := s.db.QueryRow(`
		SELECT h.id, h.cluster_id, COALESCE(c.name, ''), h.name, h.host, h.port, h.username,
		       h.auth_type, h.password_enc, h.ssh_key_id, COALESCE(k.name, ''),
		       h.host_key_fingerprint, h.tags_json, h.os_info, h.kernel_info, h.cpu_model,
		       h.cpu_cores, h.mem_total_bytes, h.gpu_count, h.status, h.last_error,
		       h.last_seen_at, h.created_at
		FROM hosts h
		LEFT JOIN clusters c ON c.id = h.cluster_id
		LEFT JOIN ssh_keys k ON k.id = h.ssh_key_id
		WHERE h.id = ?`, id)
	return scanHost(row)
}

func (s *Store) ListHosts(clusterID string) ([]*model.Host, error) {
	query := `
		SELECT h.id, h.cluster_id, COALESCE(c.name, ''), h.name, h.host, h.port, h.username,
		       h.auth_type, h.password_enc, h.ssh_key_id, COALESCE(k.name, ''),
		       h.host_key_fingerprint, h.tags_json, h.os_info, h.kernel_info, h.cpu_model,
		       h.cpu_cores, h.mem_total_bytes, h.gpu_count, h.status, h.last_error,
		       h.last_seen_at, h.created_at
		FROM hosts h
		LEFT JOIN clusters c ON c.id = h.cluster_id
		LEFT JOIN ssh_keys k ON k.id = h.ssh_key_id`
	var args []any
	if clusterID != "" {
		query += ` WHERE h.cluster_id = ?`
		args = append(args, clusterID)
	}
	query += ` ORDER BY h.created_at ASC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.Host, 0)
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, h)
	}
	return list, rows.Err()
}

func (s *Store) GetHostsByIDs(ids []string) ([]*model.Host, error) {
	list := make([]*model.Host, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		h, err := s.GetHost(id)
		if err != nil {
			return nil, err
		}
		list = append(list, h)
	}
	return list, nil
}

type scannable interface {
	Scan(dest ...any) error
}

func scanHost(r scannable) (*model.Host, error) {
	h := &model.Host{}
	var tagsJSON string
	var lastSeen sql.NullTime
	err := r.Scan(
		&h.ID, &h.ClusterID, &h.ClusterName, &h.Name, &h.Host, &h.Port, &h.Username,
		&h.AuthType, &h.PasswordEnc, &h.SSHKeyID, &h.SSHKeyName,
		&h.HostKeyFingerprint, &tagsJSON, &h.OSInfo, &h.KernelInfo, &h.CPUModel,
		&h.CPUCores, &h.MemTotalBytes, &h.GPUCount, &h.Status, &h.LastError,
		&lastSeen, &h.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	h.HasPassword = h.PasswordEnc != ""
	_ = json.Unmarshal([]byte(tagsJSON), &h.Tags)
	h.Tags = nonNilSlice(h.Tags)
	if lastSeen.Valid {
		t := lastSeen.Time
		h.LastSeenAt = &t
	}
	return h, nil
}

// ---- Metrics ----

func (s *Store) InsertMetricSample(m *model.MetricSample) error {
	gpuJSON, _ := json.Marshal(m.GPUs)
	mountsJSON, _ := json.Marshal(m.Mounts)
	procsJSON, _ := json.Marshal(m.TopProcesses)
	_, err := s.db.Exec(`
		INSERT INTO metric_samples (
			host_id, timestamp, cpu_percent, load1, load5, load15,
			mem_used, mem_total, swap_used, swap_total,
			disk_used, disk_total, net_rx_bps, net_tx_bps, uptime_seconds,
			gpu_json, mounts_json, procs_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.HostID, m.Timestamp.UTC(), m.CPUPercent, m.Load1, m.Load5, m.Load15,
		m.MemUsedBytes, m.MemTotalBytes, m.SwapUsedBytes, m.SwapTotal,
		m.DiskUsedBytes, m.DiskTotal, m.NetRxBps, m.NetTxBps, m.UptimeSeconds,
		string(gpuJSON), string(mountsJSON), string(procsJSON),
	)
	return err
}

func (s *Store) GetHostMetricHistory(hostID string, since time.Time, limit int) ([]*model.MetricSample, error) {
	if limit <= 0 || limit > 1000 {
		limit = 180
	}
	rows, err := s.db.Query(`
		SELECT id, host_id, timestamp, cpu_percent, load1, load5, load15,
		       mem_used, mem_total, swap_used, swap_total,
		       disk_used, disk_total, net_rx_bps, net_tx_bps, uptime_seconds,
		       gpu_json, mounts_json, procs_json
		FROM metric_samples
		WHERE host_id = ? AND timestamp >= ?
		ORDER BY timestamp DESC
		LIMIT ?`, hostID, since.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]*model.MetricSample, 0)
	for rows.Next() {
		m := &model.MetricSample{}
		var gpuJSON, mountsJSON, procsJSON string
		if err := rows.Scan(
			&m.ID, &m.HostID, &m.Timestamp, &m.CPUPercent, &m.Load1, &m.Load5, &m.Load15,
			&m.MemUsedBytes, &m.MemTotalBytes, &m.SwapUsedBytes, &m.SwapTotal,
			&m.DiskUsedBytes, &m.DiskTotal, &m.NetRxBps, &m.NetTxBps, &m.UptimeSeconds,
			&gpuJSON, &mountsJSON, &procsJSON,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(gpuJSON), &m.GPUs)
		_ = json.Unmarshal([]byte(mountsJSON), &m.Mounts)
		_ = json.Unmarshal([]byte(procsJSON), &m.TopProcesses)
		list = append(list, m)
	}
	// Reverse to ascending chronological order for charting
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list, rows.Err()
}

func (s *Store) PruneOldMetrics(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM metric_samples WHERE timestamp < ?`, before.UTC())
	return err
}

// ---- Playbooks ----

func (s *Store) ListPlaybooks() ([]*model.Playbook, error) {
	rows, err := s.db.Query(`
		SELECT id, name, category, description, script, is_builtin, created_at
		FROM playbooks ORDER BY is_builtin DESC, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.Playbook, 0)
	for rows.Next() {
		p := &model.Playbook{}
		var builtin int
		if err := rows.Scan(&p.ID, &p.Name, &p.Category, &p.Description, &p.Script, &builtin, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.IsBuiltin = builtin == 1
		list = append(list, p)
	}
	return list, rows.Err()
}

func (s *Store) CreatePlaybook(p *model.Playbook) error {
	_, err := s.db.Exec(
		`INSERT INTO playbooks (id, name, category, description, script, is_builtin, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)`,
		p.ID, p.Name, p.Category, p.Description, p.Script, p.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) UpdatePlaybook(p *model.Playbook) error {
	res, err := s.db.Exec(
		`UPDATE playbooks SET name = ?, category = ?, description = ?, script = ? WHERE id = ?`,
		p.Name, p.Category, p.Description, p.Script, p.ID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeletePlaybook(id string) error {
	res, err := s.db.Exec(`DELETE FROM playbooks WHERE id = ? AND is_builtin = 0`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Tasks ----

func (s *Store) CreateTaskRun(t *model.TaskRun) error {
	_, err := s.db.Exec(`
		INSERT INTO task_runs (id, name, command, playbook_id, created_by, status, total_hosts, success_num, failed_num, started_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?)`,
		t.ID, t.Name, t.Command, t.PlaybookID, t.CreatedBy, t.Status, t.TotalHosts, t.StartedAt.UTC(),
	)
	if err != nil {
		return err
	}
	for _, hr := range t.HostResults {
		stepsJSON, _ := json.Marshal(hr.Steps)
		if len(hr.Steps) == 0 {
			stepsJSON = []byte("[]")
		}
		_, err := s.db.Exec(`
			INSERT INTO task_host_results (task_id, host_id, host_name, host_addr, status, steps_json)
			VALUES (?, ?, ?, ?, ?, ?)`,
			t.ID, hr.HostID, hr.HostName, hr.HostAddr, hr.Status, string(stepsJSON),
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateTaskHostResult(r *model.TaskHostResult) error {
	stepsJSON, _ := json.Marshal(r.Steps)
	if len(r.Steps) == 0 {
		stepsJSON = []byte("[]")
	}
	_, err := s.db.Exec(`
		UPDATE task_host_results SET
			status = ?, exit_code = ?, output = ?, error = ?, duration_ms = ?, steps_json = ?, started_at = ?, finished_at = ?
		WHERE task_id = ? AND host_id = ?`,
		r.Status, r.ExitCode, r.Output, r.Error, r.DurationMs, string(stepsJSON), r.StartedAt, r.FinishedAt, r.TaskID, r.HostID,
	)
	return err
}

func (s *Store) FinishTaskRun(taskID, status string, successNum, failedNum int) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		UPDATE task_runs SET status = ?, success_num = ?, failed_num = ?, finished_at = ? WHERE id = ?`,
		status, successNum, failedNum, now, taskID,
	)
	return err
}

func (s *Store) ListTaskRuns(limit int) ([]*model.TaskRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.Query(`
		SELECT id, name, command, playbook_id, created_by, status, total_hosts, success_num, failed_num, started_at, finished_at
		FROM task_runs ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.TaskRun, 0)
	for rows.Next() {
		t := &model.TaskRun{}
		var fin sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &t.Command, &t.PlaybookID, &t.CreatedBy, &t.Status, &t.TotalHosts, &t.SuccessNum, &t.FailedNum, &t.StartedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			ft := fin.Time
			t.FinishedAt = &ft
		}
		list = append(list, t)
	}
	return list, rows.Err()
}

func (s *Store) GetTaskRun(id string) (*model.TaskRun, error) {
	t := &model.TaskRun{}
	var fin sql.NullTime
	err := s.db.QueryRow(`
		SELECT id, name, command, playbook_id, created_by, status, total_hosts, success_num, failed_num, started_at, finished_at
		FROM task_runs WHERE id = ?`, id,
	).Scan(&t.ID, &t.Name, &t.Command, &t.PlaybookID, &t.CreatedBy, &t.Status, &t.TotalHosts, &t.SuccessNum, &t.FailedNum, &t.StartedAt, &fin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if fin.Valid {
		ft := fin.Time
		t.FinishedAt = &ft
	}
	rows, err := s.db.Query(`
		SELECT id, task_id, host_id, host_name, host_addr, status, exit_code, output, error, duration_ms, steps_json, started_at, finished_at
		FROM task_host_results WHERE task_id = ? ORDER BY id ASC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		hr := model.TaskHostResult{}
		var stepsJSON string
		var st, ft sql.NullTime
		if err := rows.Scan(&hr.ID, &hr.TaskID, &hr.HostID, &hr.HostName, &hr.HostAddr, &hr.Status, &hr.ExitCode, &hr.Output, &hr.Error, &hr.DurationMs, &stepsJSON, &st, &ft); err != nil {
			return nil, err
		}
		if stepsJSON != "" {
			_ = json.Unmarshal([]byte(stepsJSON), &hr.Steps)
		}
		if st.Valid {
			v := st.Time
			hr.StartedAt = &v
		}
		if ft.Valid {
			v := ft.Time
			hr.FinishedAt = &v
		}
		t.HostResults = append(t.HostResults, hr)
	}
	return t, rows.Err()
}

func (s *Store) DeleteTaskRun(id string) error {
	res, err := s.db.Exec(`DELETE FROM task_runs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ClearTaskRuns() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM task_runs`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ---- Transfer Jobs ----

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) CreateTransferJob(j *model.TransferJob) error {
	filesJSON, _ := json.Marshal(j.Files)
	if j.RelayMode == "" {
		j.RelayMode = "direct"
	}
	if j.Concurrency <= 0 {
		j.Concurrency = 8
	}
	_, err := s.db.Exec(`
		INSERT INTO transfer_jobs (
			id, files_json, target_dir, conflict_policy, file_mode, post_command, post_use_sudo,
			relay_mode, relay_host_id, relay_host_name, concurrency, uploaded_bytes,
			total_bytes, status, created_by, staging_dir, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, string(filesJSON), j.TargetDir, j.ConflictPolicy, j.FileMode, j.PostCommand, boolToInt(j.PostUseSudo),
		j.RelayMode, j.RelayHostID, j.RelayHostName, j.Concurrency, j.UploadedBytes,
		j.TotalBytes, j.Status, j.CreatedBy, j.StagingDir, j.CreatedAt.UTC(),
	)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, hr := range j.HostResults {
		_, err := s.db.Exec(`
			INSERT INTO transfer_host_results (
				job_id, host_id, host_name, host_addr, status, via_relay, sent_bytes, total_bytes, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			j.ID, hr.HostID, hr.HostName, hr.HostAddr, hr.Status, hr.ViaRelay, hr.TotalBytes, now,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateTransferHostResult(r *model.TransferHostResult) error {
	_, err := s.db.Exec(`
		UPDATE transfer_host_results SET
			status = ?, via_relay = ?, sent_bytes = ?, speed_bps = ?, current_file = ?,
			post_output = ?, error = ?, updated_at = ?, finished_at = ?
		WHERE job_id = ? AND host_id = ?`,
		r.Status, r.ViaRelay, r.SentBytes, r.SpeedBps, r.CurrentFile,
		r.PostOutput, r.Error, time.Now().UTC(), r.FinishedAt, r.JobID, r.HostID,
	)
	return err
}

func (s *Store) UpdateTransferJobStatus(jobID, status string) error {
	_, err := s.db.Exec(`UPDATE transfer_jobs SET status = ? WHERE id = ?`, status, jobID)
	return err
}

func (s *Store) UpdateTransferJobFiles(jobID string, files []model.TransferFileItem, uploadedBytes int64) error {
	filesJSON, _ := json.Marshal(files)
	_, err := s.db.Exec(`UPDATE transfer_jobs SET files_json = ?, uploaded_bytes = ? WHERE id = ?`,
		string(filesJSON), uploadedBytes, jobID)
	return err
}

func (s *Store) UpdateTransferJobRelay(jobID, relayHostID, relayHostName string) error {
	_, err := s.db.Exec(`UPDATE transfer_jobs SET relay_host_id = ?, relay_host_name = ? WHERE id = ?`,
		relayHostID, relayHostName, jobID)
	return err
}

func (s *Store) FinishTransferJob(jobID, status string) error {
	now := time.Now().UTC()
	_, err := s.db.Exec(`UPDATE transfer_jobs SET status = ?, finished_at = ? WHERE id = ?`, status, now, jobID)
	return err
}

func (s *Store) DeleteTransferJob(jobID string) error {
	res, err := s.db.Exec(`DELETE FROM transfer_jobs WHERE id = ?`, jobID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListTransferJobs(limit int) ([]*model.TransferJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.Query(`
		SELECT id, files_json, target_dir, conflict_policy, file_mode, post_command, post_use_sudo,
		       relay_mode, relay_host_id, relay_host_name, concurrency, uploaded_bytes,
		       total_bytes, status, created_by, staging_dir, created_at, finished_at
		FROM transfer_jobs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.TransferJob, 0)
	for rows.Next() {
		j, err := scanTransferJob(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, j)
	}
	for _, j := range list {
		hrs, _ := s.getTransferHostResults(j.ID)
		j.HostResults = hrs
	}
	return list, rows.Err()
}

func (s *Store) GetTransferJob(id string) (*model.TransferJob, error) {
	row := s.db.QueryRow(`
		SELECT id, files_json, target_dir, conflict_policy, file_mode, post_command, post_use_sudo,
		       relay_mode, relay_host_id, relay_host_name, concurrency, uploaded_bytes,
		       total_bytes, status, created_by, staging_dir, created_at, finished_at
		FROM transfer_jobs WHERE id = ?`, id)
	j, err := scanTransferJob(row)
	if err != nil {
		return nil, err
	}
	j.HostResults, err = s.getTransferHostResults(id)
	return j, err
}

func scanTransferJob(r scannable) (*model.TransferJob, error) {
	j := &model.TransferJob{}
	var filesJSON string
	var postUseSudo int
	var fin sql.NullTime
	err := r.Scan(
		&j.ID, &filesJSON, &j.TargetDir, &j.ConflictPolicy, &j.FileMode, &j.PostCommand, &postUseSudo,
		&j.RelayMode, &j.RelayHostID, &j.RelayHostName, &j.Concurrency, &j.UploadedBytes,
		&j.TotalBytes, &j.Status, &j.CreatedBy, &j.StagingDir, &j.CreatedAt, &fin,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	j.PostUseSudo = postUseSudo != 0
	_ = json.Unmarshal([]byte(filesJSON), &j.Files)
	if fin.Valid {
		ft := fin.Time
		j.FinishedAt = &ft
	}
	return j, nil
}

func (s *Store) getTransferHostResults(jobID string) ([]model.TransferHostResult, error) {
	rows, err := s.db.Query(`
		SELECT id, job_id, host_id, host_name, host_addr, status, via_relay, sent_bytes, total_bytes,
		       speed_bps, current_file, post_output, error, updated_at, finished_at
		FROM transfer_host_results WHERE job_id = ? ORDER BY id ASC`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.TransferHostResult, 0)
	for rows.Next() {
		hr := model.TransferHostResult{}
		var fin sql.NullTime
		if err := rows.Scan(
			&hr.ID, &hr.JobID, &hr.HostID, &hr.HostName, &hr.HostAddr, &hr.Status, &hr.ViaRelay,
			&hr.SentBytes, &hr.TotalBytes, &hr.SpeedBps, &hr.CurrentFile,
			&hr.PostOutput, &hr.Error, &hr.UpdatedAt, &fin,
		); err != nil {
			return nil, err
		}
		if fin.Valid {
			ft := fin.Time
			hr.FinishedAt = &ft
		}
		out = append(out, hr)
	}
	return out, rows.Err()
}

// ---- Audit Logs ----

func (s *Store) InsertAuditLog(a *model.AuditLog) error {
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO audit_logs (user_id, username, action, target_type, target_summary, detail_json, client_ip, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.UserID, a.Username, a.Action, a.TargetType, a.TargetSummary, a.DetailJSON, a.ClientIP, a.Status, a.CreatedAt.UTC(),
	)
	return err
}

func (s *Store) ListAuditLogs(limit int, actionFilter string) ([]*model.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, user_id, username, action, target_type, target_summary, detail_json, client_ip, status, created_at FROM audit_logs`
	var args []any
	if actionFilter != "" {
		query += ` WHERE action LIKE ?`
		args = append(args, "%"+actionFilter+"%")
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.AuditLog, 0)
	for rows.Next() {
		a := &model.AuditLog{}
		if err := rows.Scan(&a.ID, &a.UserID, &a.Username, &a.Action, &a.TargetType, &a.TargetSummary, &a.DetailJSON, &a.ClientIP, &a.Status, &a.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

// ---- Settings ----

func (s *Store) GetSetting(key, def string) string {
	var val string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val); err != nil {
		return def
	}
	return val
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// ---- Terminal History ----

func (s *Store) AddTerminalHistory(hostID, hostName, command string) (*model.TerminalHistoryItem, bool, error) {
	// Skip duplicate commands: if an identical command is already stored, do not record it again.
	existing := &model.TerminalHistoryItem{Source: "webops"}
	err := s.db.QueryRow(
		`SELECT id, host_id, host_name, command, created_at FROM terminal_history WHERE command = ? ORDER BY id DESC LIMIT 1`,
		command,
	).Scan(&existing.ID, &existing.HostID, &existing.HostName, &existing.Command, &existing.CreatedAt)
	if err == nil {
		return existing, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}

	now := time.Now().UTC()
	res, err := s.db.Exec(
		`INSERT INTO terminal_history (host_id, host_name, command, created_at) VALUES (?, ?, ?, ?)`,
		hostID, hostName, command, now,
	)
	if err != nil {
		return nil, false, err
	}
	id, _ := res.LastInsertId()
	// Keep at most 1000 recent unique entries
	_, _ = s.db.Exec(`DELETE FROM terminal_history WHERE id NOT IN (SELECT id FROM terminal_history ORDER BY id DESC LIMIT 1000)`)
	return &model.TerminalHistoryItem{
		ID:        id,
		HostID:    hostID,
		HostName:  hostName,
		Command:   command,
		Source:    "webops",
		CreatedAt: now,
	}, true, nil
}

func (s *Store) ListTerminalHistory(keyword string, limit int) ([]*model.TerminalHistoryItem, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT id, host_id, host_name, command, created_at FROM terminal_history`
	var args []any
	if keyword != "" {
		query += ` WHERE command LIKE ? OR host_name LIKE ?`
		like := "%" + keyword + "%"
		args = append(args, like, like)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.TerminalHistoryItem, 0)
	seen := make(map[string]struct{})
	for rows.Next() {
		item := &model.TerminalHistoryItem{Source: "webops"}
		if err := rows.Scan(&item.ID, &item.HostID, &item.HostName, &item.Command, &item.CreatedAt); err != nil {
			return nil, err
		}
		if _, dup := seen[item.Command]; dup {
			continue
		}
		seen[item.Command] = struct{}{}
		list = append(list, item)
	}
	return list, rows.Err()
}

func (s *Store) DeleteTerminalHistory(id int64) error {
	_, err := s.db.Exec(`DELETE FROM terminal_history WHERE id = ?`, id)
	return err
}

func (s *Store) ClearTerminalHistory() error {
	_, err := s.db.Exec(`DELETE FROM terminal_history`)
	return err
}

// ---- Firewall Snapshots (Versioning) ----

func (s *Store) NextFirewallSnapshotVersion(hostID string) (int, error) {
	var maxVer sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(version) FROM firewall_snapshots WHERE host_id = ?`, hostID).Scan(&maxVer); err != nil {
		return 1, err
	}
	if !maxVer.Valid {
		return 1, nil
	}
	return int(maxVer.Int64) + 1, nil
}

func (s *Store) CreateFirewallSnapshot(snap *model.FirewallSnapshot) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if snap.Version <= 0 {
		var maxVer sql.NullInt64
		_ = tx.QueryRow(`SELECT MAX(version) FROM firewall_snapshots WHERE host_id = ?`, snap.HostID).Scan(&maxVer)
		if maxVer.Valid {
			snap.Version = int(maxVer.Int64) + 1
		} else {
			snap.Version = 1
		}
	}
	if snap.CreatedAt.IsZero() {
		snap.CreatedAt = time.Now().UTC()
	}
	if snap.IsActive {
		if _, err := tx.Exec(`UPDATE firewall_snapshots SET is_active = 0 WHERE host_id = ?`, snap.HostID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`
		INSERT INTO firewall_snapshots
		(id, host_id, version, label, note, engine, has_docker, is_active, config_hash, raw_backup, parsed_json, docker_user_json, source, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID, snap.HostID, snap.Version, snap.Label, snap.Note, snap.Engine,
		boolToInt(snap.HasDocker), boolToInt(snap.IsActive), snap.ConfigHash,
		snap.RawBackup, snap.ParsedJSON, snap.DockerUserJSON, snap.Source, snap.CreatedBy, snap.CreatedAt.UTC(),
	)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetActiveFirewallSnapshot(hostID, snapshotID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE firewall_snapshots SET is_active = 0 WHERE host_id = ?`, hostID); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE firewall_snapshots SET is_active = 1 WHERE id = ? AND host_id = ?`, snapshotID, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// ListFirewallSnapshotSummaries returns lightweight snapshot metadata without loading
// heavy raw_backup / parsed_json / docker_user_json blobs from SQLite.
func (s *Store) ListFirewallSnapshotSummaries(hostID string, limit int) ([]*model.FirewallSnapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT id, host_id, version, label, note, engine, has_docker, is_active, config_hash,
		       COALESCE(LENGTH(raw_backup), 0), source, created_by, created_at
		FROM firewall_snapshots
		WHERE host_id = ?
		ORDER BY version DESC
		LIMIT ?`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.FirewallSnapshot, 0)
	for rows.Next() {
		sn := &model.FirewallSnapshot{}
		var hasDocker, isActive int
		if err := rows.Scan(
			&sn.ID, &sn.HostID, &sn.Version, &sn.Label, &sn.Note, &sn.Engine,
			&hasDocker, &isActive, &sn.ConfigHash, &sn.RawSize,
			&sn.Source, &sn.CreatedBy, &sn.CreatedAt,
		); err != nil {
			return nil, err
		}
		sn.HasDocker = hasDocker != 0
		sn.IsActive = isActive != 0
		list = append(list, sn)
	}
	return list, rows.Err()
}

func (s *Store) ListFirewallSnapshots(hostID string, limit int) ([]*model.FirewallSnapshot, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT id, host_id, version, label, note, engine, has_docker, is_active, config_hash,
		       raw_backup, parsed_json, docker_user_json, source, created_by, created_at
		FROM firewall_snapshots
		WHERE host_id = ?
		ORDER BY version DESC
		LIMIT ?`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]*model.FirewallSnapshot, 0)
	for rows.Next() {
		sn, err := scanFirewallSnapshot(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, sn)
	}
	return list, rows.Err()
}

func (s *Store) GetFirewallSnapshot(id string) (*model.FirewallSnapshot, error) {
	row := s.db.QueryRow(`
		SELECT id, host_id, version, label, note, engine, has_docker, is_active, config_hash,
		       raw_backup, parsed_json, docker_user_json, source, created_by, created_at
		FROM firewall_snapshots WHERE id = ?`, id)
	return scanFirewallSnapshot(row)
}

func (s *Store) GetActiveFirewallSnapshot(hostID string) (*model.FirewallSnapshot, error) {
	row := s.db.QueryRow(`
		SELECT id, host_id, version, label, note, engine, has_docker, is_active, config_hash,
		       raw_backup, parsed_json, docker_user_json, source, created_by, created_at
		FROM firewall_snapshots WHERE host_id = ? AND is_active = 1 ORDER BY version DESC LIMIT 1`, hostID)
	return scanFirewallSnapshot(row)
}

func (s *Store) DeleteFirewallSnapshot(hostID, id string) error {
	res, err := s.db.Exec(`DELETE FROM firewall_snapshots WHERE id = ? AND host_id = ?`, id, hostID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanFirewallSnapshot(r scannable) (*model.FirewallSnapshot, error) {
	sn := &model.FirewallSnapshot{}
	var hasDocker, isActive int
	err := r.Scan(
		&sn.ID, &sn.HostID, &sn.Version, &sn.Label, &sn.Note, &sn.Engine,
		&hasDocker, &isActive, &sn.ConfigHash, &sn.RawBackup,
		&sn.ParsedJSON, &sn.DockerUserJSON, &sn.Source, &sn.CreatedBy, &sn.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sn.HasDocker = hasDocker != 0
	sn.IsActive = isActive != 0
	sn.RawSize = len(sn.RawBackup)
	return sn, nil
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
