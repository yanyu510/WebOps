package db

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func Open(dataDir string) (*Store, error) {
	dbPath := filepath.Join(dataDir, "webops.db")
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent readers well in WAL mode, keep a single writer-friendly pool
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	s := &Store{db: sqlDB}
	if err := s.migrate(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	if err := s.seedBuiltinPlaybooks(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("seed playbooks: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'admin',
	token_version INTEGER NOT NULL DEFAULT 1,
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	totp_secret_enc TEXT NOT NULL DEFAULT '',
	totp_recovery_hashes_json TEXT NOT NULL DEFAULT '[]',
	totp_last_step INTEGER NOT NULL DEFAULT 0,
	passkey_only INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS user_passkeys (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	name TEXT NOT NULL,
	credential_id TEXT NOT NULL UNIQUE,
	public_key_der TEXT NOT NULL,
	alg INTEGER NOT NULL DEFAULT -7,
	aaguid TEXT NOT NULL DEFAULT '',
	sign_count INTEGER NOT NULL DEFAULT 0,
	transports_json TEXT NOT NULL DEFAULT '[]',
	backup_eligible INTEGER NOT NULL DEFAULT 0,
	backup_state INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	last_used_at DATETIME,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_passkeys_user ON user_passkeys(user_id);

CREATE TABLE IF NOT EXISTS refresh_sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	family_id TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	token_version INTEGER NOT NULL DEFAULT 1,
	replaced_by_hash TEXT NOT NULL DEFAULT '',
	revoked INTEGER NOT NULL DEFAULT 0,
	user_agent TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL,
	last_used_at DATETIME,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON refresh_sessions(family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_expires ON refresh_sessions(expires_at);

CREATE TABLE IF NOT EXISTS revoked_jtis (
	jti TEXT PRIMARY KEY,
	expires_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_jtis_exp ON revoked_jtis(expires_at);

CREATE TABLE IF NOT EXISTS clusters (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	tags_json TEXT NOT NULL DEFAULT '[]',
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_keys (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	key_type TEXT NOT NULL,
	public_key TEXT NOT NULL,
	private_key_enc TEXT NOT NULL,
	passphrase_enc TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
	id TEXT PRIMARY KEY,
	cluster_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL DEFAULT 22,
	username TEXT NOT NULL DEFAULT 'root',
	auth_type TEXT NOT NULL DEFAULT 'password',
	password_enc TEXT NOT NULL DEFAULT '',
	ssh_key_id TEXT NOT NULL DEFAULT '',
	host_key_fingerprint TEXT NOT NULL DEFAULT '',
	tags_json TEXT NOT NULL DEFAULT '[]',
	os_info TEXT NOT NULL DEFAULT '',
	kernel_info TEXT NOT NULL DEFAULT '',
	cpu_model TEXT NOT NULL DEFAULT '',
	cpu_cores INTEGER NOT NULL DEFAULT 0,
	mem_total_bytes INTEGER NOT NULL DEFAULT 0,
	gpu_count INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'unknown',
	last_error TEXT NOT NULL DEFAULT '',
	last_seen_at DATETIME,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hosts_cluster ON hosts(cluster_id);

CREATE TABLE IF NOT EXISTS metric_samples (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL,
	timestamp DATETIME NOT NULL,
	cpu_percent REAL NOT NULL DEFAULT 0,
	load1 REAL NOT NULL DEFAULT 0,
	load5 REAL NOT NULL DEFAULT 0,
	load15 REAL NOT NULL DEFAULT 0,
	mem_used INTEGER NOT NULL DEFAULT 0,
	mem_total INTEGER NOT NULL DEFAULT 0,
	swap_used INTEGER NOT NULL DEFAULT 0,
	swap_total INTEGER NOT NULL DEFAULT 0,
	disk_used INTEGER NOT NULL DEFAULT 0,
	disk_total INTEGER NOT NULL DEFAULT 0,
	net_rx_bps REAL NOT NULL DEFAULT 0,
	net_tx_bps REAL NOT NULL DEFAULT 0,
	uptime_seconds INTEGER NOT NULL DEFAULT 0,
	gpu_json TEXT NOT NULL DEFAULT '[]',
	mounts_json TEXT NOT NULL DEFAULT '[]',
	procs_json TEXT NOT NULL DEFAULT '[]',
	FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_metrics_host_ts ON metric_samples(host_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS playbooks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	category TEXT NOT NULL DEFAULT 'general',
	description TEXT NOT NULL DEFAULT '',
	script TEXT NOT NULL,
	is_builtin INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS task_runs (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	command TEXT NOT NULL,
	playbook_id TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'running',
	total_hosts INTEGER NOT NULL DEFAULT 0,
	success_num INTEGER NOT NULL DEFAULT 0,
	failed_num INTEGER NOT NULL DEFAULT 0,
	started_at DATETIME NOT NULL,
	finished_at DATETIME
);

CREATE TABLE IF NOT EXISTS task_host_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id TEXT NOT NULL,
	host_id TEXT NOT NULL,
	host_name TEXT NOT NULL,
	host_addr TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	exit_code INTEGER NOT NULL DEFAULT 0,
	output TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	steps_json TEXT NOT NULL DEFAULT '[]',
	started_at DATETIME,
	finished_at DATETIME,
	FOREIGN KEY(task_id) REFERENCES task_runs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_task_results_task ON task_host_results(task_id);

CREATE TABLE IF NOT EXISTS transfer_jobs (
	id TEXT PRIMARY KEY,
	files_json TEXT NOT NULL DEFAULT '[]',
	target_dir TEXT NOT NULL,
	conflict_policy TEXT NOT NULL DEFAULT 'overwrite',
	file_mode TEXT NOT NULL DEFAULT '',
	post_command TEXT NOT NULL DEFAULT '',
	post_use_sudo INTEGER NOT NULL DEFAULT 0,
	relay_mode TEXT NOT NULL DEFAULT 'relay',
	relay_host_id TEXT NOT NULL DEFAULT '',
	relay_host_name TEXT NOT NULL DEFAULT '',
	concurrency INTEGER NOT NULL DEFAULT 8,
	uploaded_bytes INTEGER NOT NULL DEFAULT 0,
	total_bytes INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'running',
	created_by TEXT NOT NULL,
	staging_dir TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	finished_at DATETIME
);

CREATE TABLE IF NOT EXISTS transfer_host_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id TEXT NOT NULL,
	host_id TEXT NOT NULL,
	host_name TEXT NOT NULL,
	host_addr TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	via_relay TEXT NOT NULL DEFAULT '',
	sent_bytes INTEGER NOT NULL DEFAULT 0,
	total_bytes INTEGER NOT NULL DEFAULT 0,
	speed_bps REAL NOT NULL DEFAULT 0,
	current_file TEXT NOT NULL DEFAULT '',
	post_output TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	updated_at DATETIME NOT NULL,
	finished_at DATETIME,
	FOREIGN KEY(job_id) REFERENCES transfer_jobs(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_transfer_results_job ON transfer_host_results(job_id);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target_type TEXT NOT NULL DEFAULT '',
	target_summary TEXT NOT NULL DEFAULT '',
	detail_json TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'success',
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS terminal_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	host_id TEXT NOT NULL DEFAULT '',
	host_name TEXT NOT NULL DEFAULT '',
	command TEXT NOT NULL,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_term_hist_created ON terminal_history(created_at DESC);

CREATE TABLE IF NOT EXISTS firewall_snapshots (
	id TEXT PRIMARY KEY,
	host_id TEXT NOT NULL,
	version INTEGER NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL DEFAULT '',
	has_docker INTEGER NOT NULL DEFAULT 0,
	is_active INTEGER NOT NULL DEFAULT 0,
	config_hash TEXT NOT NULL DEFAULT '',
	raw_backup TEXT NOT NULL DEFAULT '',
	parsed_json TEXT NOT NULL DEFAULT '{}',
	docker_user_json TEXT NOT NULL DEFAULT '[]',
	source TEXT NOT NULL DEFAULT 'manual',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_fw_snap_host_ver ON firewall_snapshots(host_id, version DESC);

CREATE TABLE IF NOT EXISTS middleware_connections (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	category TEXT NOT NULL,
	engine TEXT NOT NULL,
	host_id TEXT NOT NULL DEFAULT '',
	exec_mode TEXT NOT NULL DEFAULT 'host',
	container_name TEXT NOT NULL DEFAULT '',
	cli_path TEXT NOT NULL DEFAULT '',
	cli_candidates_json TEXT NOT NULL DEFAULT '[]',
	target_host TEXT NOT NULL DEFAULT '127.0.0.1',
	target_port INTEGER NOT NULL DEFAULT 0,
	database_name TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	password_enc TEXT NOT NULL DEFAULT '',
	options_json TEXT NOT NULL DEFAULT '{}',
	extra_secret_enc TEXT NOT NULL DEFAULT '',
	read_only INTEGER NOT NULL DEFAULT 0,
	tags_json TEXT NOT NULL DEFAULT '[]',
	last_status TEXT NOT NULL DEFAULT 'unknown',
	last_version TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mw_conn_cat ON middleware_connections(category, engine);

CREATE TABLE IF NOT EXISTS mw_query_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	connection_id TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT 'database',
	database_name TEXT NOT NULL DEFAULT '',
	query_text TEXT NOT NULL,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	row_count INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'success',
	error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	FOREIGN KEY(connection_id) REFERENCES middleware_connections(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_mw_hist_conn ON mw_query_history(connection_id, created_at DESC);

CREATE TABLE IF NOT EXISTS mw_saved_queries (
	id TEXT PRIMARY KEY,
	connection_id TEXT NOT NULL,
	name TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT 'database',
	database_name TEXT NOT NULL DEFAULT '',
	query_text TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	FOREIGN KEY(connection_id) REFERENCES middleware_connections(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_mw_saved_conn ON mw_saved_queries(connection_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS netdebug_captures (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	host_id TEXT NOT NULL DEFAULT '',
	host_name TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'live',
	iface TEXT NOT NULL DEFAULT 'any',
	container_name TEXT NOT NULL DEFAULT '',
	bpf TEXT NOT NULL DEFAULT '',
	engine TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'running',
	packet_count INTEGER NOT NULL DEFAULT 0,
	byte_count INTEGER NOT NULL DEFAULT 0,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	file_path TEXT NOT NULL DEFAULT '',
	file_format TEXT NOT NULL DEFAULT 'pcap',
	link_type INTEGER NOT NULL DEFAULT 1,
	error TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	finished_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_nd_cap_created ON netdebug_captures(created_at DESC);

CREATE TABLE IF NOT EXISTS netdebug_saved_probes (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'http',
	host_id TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL DEFAULT '{}',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nd_probes_kind ON netdebug_saved_probes(kind, updated_at DESC);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return err
	}
	// Backfill columns for existing databases created prior to newer schema versions
	_, _ = s.db.Exec(`ALTER TABLE task_host_results ADD COLUMN steps_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN post_use_sudo INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN relay_mode TEXT NOT NULL DEFAULT 'direct'`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN relay_host_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN relay_host_name TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN concurrency INTEGER NOT NULL DEFAULT 8`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_jobs ADD COLUMN uploaded_bytes INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE transfer_host_results ADD COLUMN via_relay TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN totp_secret_enc TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN totp_recovery_hashes_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE users ADD COLUMN passkey_only INTEGER NOT NULL DEFAULT 0`)
	return nil
}

func (s *Store) seedBuiltinPlaybooks() error {
	builtins := []struct {
		id, name, category, desc, script string
	}{
		{
			id:       "builtin-sys-inspect",
			name:     "系统健康与环境巡检",
			category: "inspect",
			desc:     "检查主机名、内核、CPU、内存、磁盘、开放端口与负载情况",
			script: `echo "=== Hostname & Uptime ==="
hostname -f 2>/dev/null || hostname
uptime
echo "=== OS & Kernel ==="
uname -a
[ -f /etc/os-release ] && grep -E '^(PRETTY_NAME|VERSION)=' /etc/os-release
echo "=== Memory ==="
free -h 2>/dev/null || cat /proc/meminfo | head -n 5
echo "=== Disk ==="
df -h -P | head -n 20`,
		},
		{
			id:       "builtin-gpu-check",
			name:     "NVIDIA GPU / CUDA 环境检查",
			category: "gpu",
			desc:     "检测 GPU 型号、驱动版本、显存、温度及 NCCL/InfiniBand 设备状态",
			script: `if command -v nvidia-smi >/dev/null 2>&1; then
  nvidia-smi
  echo "=== GPU Topology ==="
  nvidia-smi topo -m 2>/dev/null || true
else
  echo "nvidia-smi not found on $(hostname)"
fi
if command -v ibstat >/dev/null 2>&1; then
  echo "=== InfiniBand ==="
  ibstat | grep -E "CA '|State:|Rate:" || true
fi`,
		},
		{
			id:       "builtin-docker-status",
			name:     "Docker 运行状态巡检",
			category: "container",
			desc:     "检查 Docker 守护进程、运行中容器与镜像空间占用",
			script: `if command -v docker >/dev/null 2>&1; then
  docker version --format 'Client: {{.Client.Version}} | Server: {{.Server.Version}}'
  echo "=== Containers ==="
  docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
  echo "=== Disk Usage ==="
  docker system df
else
  echo "Docker is not installed on $(hostname)"
fi`,
		},
		{
			id:       "builtin-ssh-harden",
			name:     "SSH 安全状态检查",
			category: "security",
			desc:     "检查 sshd 配置（Root 登录、密码认证、授权公钥数量）",
			script: `echo "=== SSHD Effective Settings ==="
grep -E '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Port)' /etc/ssh/sshd_config 2>/dev/null || echo "Cannot read /etc/ssh/sshd_config"
echo "=== Authorized Keys Count ==="
if [ -f ~/.ssh/authorized_keys ]; then
  wc -l ~/.ssh/authorized_keys
else
  echo "0 ~/.ssh/authorized_keys"
fi`,
		},
		{
			id:       "builtin-time-sync",
			name:     "集群时间同步检查",
			category: "cluster",
			desc:     "核查各节点 UTC/本地时间与 chrony/systemd-timesyncd 同步状态",
			script: `date -u '+UTC: %Y-%m-%d %H:%M:%S'
date '+Local: %Y-%m-%d %H:%M:%S %Z'
if command -v timedatectl >/dev/null 2>&1; then
  timedatectl status 2>/dev/null | head -n 10
elif command -v chronyc >/dev/null 2>&1; then
  chronyc tracking
fi`,
		},
	}

	now := time.Now().UTC()
	for _, b := range builtins {
		_, err := s.db.Exec(`
			INSERT OR IGNORE INTO playbooks (id, name, category, description, script, is_builtin, created_at)
			VALUES (?, ?, ?, ?, ?, 1, ?)`,
			b.id, b.name, b.category, b.desc, b.script, now,
		)
		if err != nil {
			return err
		}
	}
	return nil
}
