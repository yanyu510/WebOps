package model

import "time"

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"` // admin, operator, viewer
	CreatedAt    time.Time `json:"createdAt"`
}

type Cluster struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Tags        []string  `json:"tags"`
	HostCount   int       `json:"hostCount,omitempty"`
	OnlineCount int       `json:"onlineCount,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

type SSHKey struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	KeyType       string    `json:"keyType"` // ed25519, rsa, ecdsa
	PublicKey     string    `json:"publicKey"`
	PrivateKeyEnc string    `json:"-"`
	PassphraseEnc string    `json:"-"`
	HasPassphrase bool      `json:"hasPassphrase"`
	Fingerprint   string    `json:"fingerprint"`
	CreatedAt     time.Time `json:"createdAt"`
}

type Host struct {
	ID                 string     `json:"id"`
	ClusterID          string     `json:"clusterId"`
	ClusterName        string     `json:"clusterName,omitempty"`
	Name               string     `json:"name"`
	Host               string     `json:"host"`
	Port               int        `json:"port"`
	Username           string     `json:"username"`
	AuthType           string     `json:"authType"` // password, key
	PasswordEnc        string     `json:"-"`
	HasPassword        bool       `json:"hasPassword"`
	SSHKeyID           string     `json:"sshKeyId"`
	SSHKeyName         string     `json:"sshKeyName,omitempty"`
	HostKeyFingerprint string     `json:"hostKeyFingerprint"`
	Tags               []string   `json:"tags"`
	OSInfo             string     `json:"osInfo"`
	KernelInfo         string     `json:"kernelInfo"`
	CPUModel           string     `json:"cpuModel"`
	CPUCores           int        `json:"cpuCores"`
	MemTotalBytes      uint64     `json:"memTotalBytes"`
	GPUCount           int        `json:"gpuCount"`
	Status             string     `json:"status"` // online, offline, unknown
	LastError          string     `json:"lastError,omitempty"`
	LastSeenAt         *time.Time `json:"lastSeenAt,omitempty"`
	CreatedAt          time.Time  `json:"createdAt"`
}

type GPUMetric struct {
	Index         int     `json:"index"`
	Name          string  `json:"name"`
	UtilPercent   float64 `json:"utilPercent"`
	MemUsedMB     float64 `json:"memUsedMB"`
	MemTotalMB    float64 `json:"memTotalMB"`
	TempC         float64 `json:"tempC"`
	PowerW        float64 `json:"powerW"`
	PowerLimitW   float64 `json:"powerLimitW"`
}

type DiskMount struct {
	Device     string  `json:"device"`
	MountPoint string  `json:"mountPoint"`
	TotalBytes uint64  `json:"totalBytes"`
	UsedBytes  uint64  `json:"usedBytes"`
	UsedPct    float64 `json:"usedPct"`
}

type ProcessInfo struct {
	PID     int     `json:"pid"`
	User    string  `json:"user"`
	CPUPct  float64 `json:"cpuPct"`
	MemPct  float64 `json:"memPct"`
	Command string  `json:"command"`
}

type MetricSample struct {
	ID            int64         `json:"id,omitempty"`
	HostID        string        `json:"hostId"`
	Timestamp     time.Time     `json:"timestamp"`
	CPUPercent    float64       `json:"cpuPercent"`
	Load1         float64       `json:"load1"`
	Load5         float64       `json:"load5"`
	Load15        float64       `json:"load15"`
	MemUsedBytes  uint64        `json:"memUsedBytes"`
	MemTotalBytes uint64        `json:"memTotalBytes"`
	SwapUsedBytes uint64        `json:"swapUsedBytes"`
	SwapTotal     uint64        `json:"swapTotalBytes"`
	DiskUsedBytes uint64        `json:"diskUsedBytes"`
	DiskTotal     uint64        `json:"diskTotalBytes"`
	NetRxBps      float64       `json:"netRxBps"`
	NetTxBps      float64       `json:"netTxBps"`
	UptimeSeconds uint64        `json:"uptimeSeconds"`
	GPUs          []GPUMetric   `json:"gpus,omitempty"`
	Mounts        []DiskMount   `json:"mounts,omitempty"`
	TopProcesses  []ProcessInfo `json:"topProcesses,omitempty"`
}

type Playbook struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Description string    `json:"description"`
	Script      string    `json:"script"`
	IsBuiltin   bool      `json:"isBuiltin"`
	CreatedAt   time.Time `json:"createdAt"`
}

type TaskRun struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Command     string           `json:"command"`
	PlaybookID  string           `json:"playbookId,omitempty"`
	CreatedBy   string           `json:"createdBy"`
	Status      string           `json:"status"` // running, completed, partial_failed, failed
	TotalHosts  int              `json:"totalHosts"`
	SuccessNum  int              `json:"successNum"`
	FailedNum   int              `json:"failedNum"`
	StartedAt   time.Time        `json:"startedAt"`
	FinishedAt  *time.Time       `json:"finishedAt,omitempty"`
	HostResults []TaskHostResult `json:"hostResults,omitempty"`
}

type TaskStepResult struct {
	Index      int    `json:"index"`
	Title      string `json:"title"`
	Command    string `json:"command"`
	Status     string `json:"status"` // pending, running, success, failed, skipped
	ExitCode   int    `json:"exitCode"`
	Output     string `json:"output"`
	DurationMs int64  `json:"durationMs"`
}

type TaskHostResult struct {
	ID         int64            `json:"id"`
	TaskID     string           `json:"taskId"`
	HostID     string           `json:"hostId"`
	HostName   string           `json:"hostName"`
	HostAddr   string           `json:"hostAddr"`
	Status     string           `json:"status"` // pending, running, success, failed
	ExitCode   int              `json:"exitCode"`
	Output     string           `json:"output"`
	Error      string           `json:"error,omitempty"`
	DurationMs int64            `json:"durationMs"`
	Steps      []TaskStepResult `json:"steps,omitempty"`
	StartedAt  *time.Time       `json:"startedAt,omitempty"`
	FinishedAt *time.Time       `json:"finishedAt,omitempty"`
}

type TransferJob struct {
	ID             string               `json:"id"`
	Files          []TransferFileItem   `json:"files"`
	TargetDir      string               `json:"targetDir"`
	ConflictPolicy string               `json:"conflictPolicy"` // overwrite, skip
	FileMode       string               `json:"fileMode"`
	PostCommand    string               `json:"postCommand,omitempty"`
	PostUseSudo    bool                 `json:"postUseSudo,omitempty"`
	RelayMode      string               `json:"relayMode"` // relay, direct
	RelayHostID    string               `json:"relayHostId,omitempty"`
	RelayHostName  string               `json:"relayHostName,omitempty"`
	Concurrency    int                  `json:"concurrency"`
	UploadedBytes  int64                `json:"uploadedBytes"`
	TotalBytes     int64                `json:"totalBytes"`
	Status         string               `json:"status"` // uploading_client, running, paused, stopped, completed, partial_failed, failed
	CreatedBy      string               `json:"createdBy"`
	StagingDir     string               `json:"-"`
	CreatedAt      time.Time            `json:"createdAt"`
	FinishedAt     *time.Time           `json:"finishedAt,omitempty"`
	HostResults    []TransferHostResult `json:"hostResults,omitempty"`
}

type TransferFileItem struct {
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	UploadedBytes int64  `json:"uploadedBytes"`
	ChunkSize     int64  `json:"chunkSize,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	StagedPath    string `json:"-"`
}

type TransferHostResult struct {
	ID          int64      `json:"id"`
	JobID       string     `json:"jobId"`
	HostID      string     `json:"hostId"`
	HostName    string     `json:"hostName"`
	HostAddr    string     `json:"hostAddr"`
	Status      string     `json:"status"` // pending, uploading, paused, stopped, post_cmd, success, failed
	ViaRelay    string     `json:"viaRelay,omitempty"` // relay, via:<host>, direct, fallback-serial
	SentBytes   int64      `json:"sentBytes"`
	TotalBytes  int64      `json:"totalBytes"`
	SpeedBps    float64    `json:"speedBps"`
	CurrentFile string     `json:"currentFile,omitempty"`
	PostOutput  string     `json:"postOutput,omitempty"`
	Error       string     `json:"error,omitempty"`
	UpdatedAt   time.Time  `json:"updatedAt"`
	FinishedAt  *time.Time `json:"finishedAt,omitempty"`
}

type AuditLog struct {
	ID            int64     `json:"id"`
	UserID        string    `json:"userId"`
	Username      string    `json:"username"`
	Action        string    `json:"action"`
	TargetType    string    `json:"targetType"`
	TargetSummary string    `json:"targetSummary"`
	DetailJSON    string    `json:"detailJson,omitempty"`
	ClientIP      string    `json:"clientIp"`
	Status        string    `json:"status"` // success, failed
	CreatedAt     time.Time `json:"createdAt"`
}

type FileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"isDir"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"modTime"`
	IsLink  bool      `json:"isLink"`
}

type ServiceStatus struct {
	Name        string `json:"name"`
	LoadState   string `json:"loadState"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
	Description string `json:"description"`
}

type TerminalHistoryItem struct {
	ID        int64     `json:"id"`
	HostID    string    `json:"hostId"`
	HostName  string    `json:"hostName"`
	Command   string    `json:"command"`
	Source    string    `json:"source,omitempty"` // webops, remote
	CreatedAt time.Time `json:"createdAt"`
}

