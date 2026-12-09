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

// ---- Network & Firewall ----

type NetInterfaceInfo struct {
	Name   string   `json:"name"`
	State  string   `json:"state"`
	MAC    string   `json:"mac,omitempty"`
	MTU    int      `json:"mtu,omitempty"`
	IPv4   []string `json:"ipv4"`
	IPv6   []string `json:"ipv6"`
}

type NetRouteInfo struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Device      string `json:"device,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Metric      int    `json:"metric,omitempty"`
}

type ListeningPortInfo struct {
	Protocol    string `json:"protocol"` // tcp, udp
	BindAddr    string `json:"bindAddr"`
	Port        int    `json:"port"`
	Process     string `json:"process,omitempty"`
	PID         int    `json:"pid,omitempty"`
	IsDocker    bool   `json:"isDocker,omitempty"`
	Container   string `json:"container,omitempty"`
	Exposure    string `json:"exposure"`    // loopback, protected, public, docker_bypass
	FirewallRef string `json:"firewallRef"` // e.g. firewalld(public), DOCKER chain, INPUT
	RiskLevel   string `json:"riskLevel"`   // ok, warn, danger
	RiskReason  string `json:"riskReason,omitempty"`
}

type DockerPortMapping struct {
	ContainerID   string `json:"containerId"`
	ContainerName string `json:"containerName"`
	Image         string `json:"image"`
	HostIP        string `json:"hostIp"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
	PublicBypass  bool   `json:"publicBypass"`
}

type TopConnectionPeer struct {
	RemoteIP string `json:"remoteIp"`
	Count    int    `json:"count"`
	Ports    []int  `json:"ports"`
}

type FirewalldZone struct {
	Name          string   `json:"name"`
	Active        bool     `json:"active"`
	Default       bool     `json:"default"`
	Target        string   `json:"target"`
	Interfaces    []string `json:"interfaces"`
	Sources       []string `json:"sources"`
	Services      []string `json:"services"`
	Ports         []string `json:"ports"`
	ForwardPorts  []string `json:"forwardPorts"`
	RichRules     []string `json:"richRules"`
	Masquerade    bool     `json:"masquerade"`
	PermanentDiff bool     `json:"permanentDiff,omitempty"`
}

type IPTablesRule struct {
	Index    int    `json:"index"`
	Table    string `json:"table"`
	Chain    string `json:"chain"`
	Packets  int64  `json:"packets"`
	Bytes    int64  `json:"bytes"`
	Target   string `json:"target"`   // ACCEPT, DROP, REJECT, RETURN, MASQUERADE, DNAT, ...
	Protocol string `json:"protocol"` // all, tcp, udp, icmp
	InIface  string `json:"inIface,omitempty"`
	OutIface string `json:"outIface,omitempty"`
	Source   string `json:"source"`
	Dest     string `json:"dest"`
	DPort    string `json:"dport,omitempty"`
	SPort    string `json:"sport,omitempty"`
	State    string `json:"state,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Extra    string `json:"extra,omitempty"`
	RawSpec  string `json:"rawSpec"` // exact rule args after `-A CHAIN `
}

type IPTablesChain struct {
	Table           string         `json:"table"`
	Name            string         `json:"name"`
	Policy          string         `json:"policy,omitempty"` // ACCEPT, DROP, - (user chain)
	Packets         int64          `json:"packets"`
	Bytes           int64          `json:"bytes"`
	IsDockerManaged bool           `json:"isDockerManaged,omitempty"`
	ManagedBy       string         `json:"managedBy,omitempty"` // docker, k8s, cni, or "" (editable)
	Rules           []IPTablesRule `json:"rules"`
}

type NFTablesRule struct {
	Handle   int    `json:"handle"`
	Family   string `json:"family"` // inet, ip, ip6, arp, bridge
	Table    string `json:"table"`
	Chain    string `json:"chain"`
	Action   string `json:"action"`   // accept, drop, reject, return, jump, masquerade
	Protocol string `json:"protocol"` // tcp, udp, icmp, all
	Source   string `json:"source"`
	Dest     string `json:"dest"`
	DPort    string `json:"dport,omitempty"`
	InIface  string `json:"inIface,omitempty"`
	OutIface string `json:"outIface,omitempty"`
	State    string `json:"state,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Packets  int64  `json:"packets"`
	Bytes    int64  `json:"bytes"`
	RawExpr  string `json:"rawExpr"`
}

type NFTablesChain struct {
	Family   string         `json:"family"`
	Table    string         `json:"table"`
	Name     string         `json:"name"`
	Type     string         `json:"type,omitempty"`     // filter, nat, route
	Hook     string         `json:"hook,omitempty"`     // input, forward, output, prerouting, postrouting
	Priority string         `json:"priority,omitempty"` // 0, filter, srcnat, dstnat
	Policy   string         `json:"policy,omitempty"`   // accept, drop
	Rules    []NFTablesRule `json:"rules"`
}

type NFTablesSet struct {
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"`
	Elements []string `json:"elements"`
}

type NFTablesTable struct {
	Family    string          `json:"family"`
	Name      string          `json:"name"`
	ManagedBy string          `json:"managedBy,omitempty"` // firewalld, k8s, cni, docker, iptables-nft, or "" (editable)
	Chains    []NFTablesChain `json:"chains"`
	Sets      []NFTablesSet   `json:"sets"`
}

type PendingConfirmState struct {
	Token      string    `json:"token"`
	SnapshotID string    `json:"snapshotId,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt"`
	SecondsLeft int      `json:"secondsLeft"`
}

type FirewallState struct {
	HostID             string               `json:"hostId"`
	HostName           string               `json:"hostName"`
	SSHPort            int                  `json:"sshPort"`
	PrimaryEngine      string               `json:"primaryEngine"` // firewalld, nftables, iptables, none
	FirewalldActive    bool                 `json:"firewalldActive"`
	FirewalldBackend   string               `json:"firewalldBackend,omitempty"`
	NFTablesAvailable  bool                 `json:"nftablesAvailable"`
	NFTablesActive     bool                 `json:"nftablesActive"`
	IPTablesAvailable  bool                 `json:"iptablesAvailable"`
	IPTablesVariant    string               `json:"iptablesVariant,omitempty"` // nf_tables, legacy
	UFWActive          bool                 `json:"ufwActive"`
	DockerRunning      bool                 `json:"dockerRunning"`
	DockerPersistUnit  bool                 `json:"dockerPersistUnit"`
	K8sDetected        bool                 `json:"k8sDetected"`
	Zones              []FirewalldZone      `json:"zones"`
	NFTablesTables     []NFTablesTable      `json:"nftablesTables"`
	IPTablesChains     []IPTablesChain      `json:"iptablesChains"`
	DockerPorts        []DockerPortMapping  `json:"dockerPorts"`
	DockerUserRules    []IPTablesRule       `json:"dockerUserRules"`
	RawIPTablesSave    string               `json:"rawIptablesSave,omitempty"`
	RawFirewalldText   string               `json:"rawFirewalldText,omitempty"`
	RawNFTablesRuleset string               `json:"rawNftablesRuleset,omitempty"`
	ConfigHash         string               `json:"configHash"`
	ActiveVersion      int                  `json:"activeVersion"`
	ActiveSnapshotID   string               `json:"activeSnapshotId,omitempty"`
	Drifted            bool                 `json:"drifted"`
	PendingConfirm     *PendingConfirmState `json:"pendingConfirm,omitempty"`
	CollectedAt        time.Time            `json:"collectedAt"`
	Warnings           []string             `json:"warnings,omitempty"`
}

type NetworkOverview struct {
	HostID         string              `json:"hostId"`
	HostName       string              `json:"hostName"`
	Interfaces     []NetInterfaceInfo  `json:"interfaces"`
	Routes         []NetRouteInfo      `json:"routes"`
	ListeningPorts []ListeningPortInfo `json:"listeningPorts"`
	DockerPorts    []DockerPortMapping `json:"dockerPorts"`
	TopPeers       []TopConnectionPeer `json:"topPeers"`
	Firewall       *FirewallState      `json:"firewall"`
	CollectedAt    time.Time           `json:"collectedAt"`
}

type FirewallSnapshot struct {
	ID             string    `json:"id"`
	HostID         string    `json:"hostId"`
	Version        int       `json:"version"`
	Label          string    `json:"label"`
	Note           string    `json:"note,omitempty"`
	Engine         string    `json:"engine"`
	HasDocker      bool      `json:"hasDocker"`
	IsActive       bool      `json:"isActive"`
	ConfigHash     string    `json:"configHash"`
	RawBackup      string    `json:"rawBackup"`
	ParsedJSON     string    `json:"parsedJson,omitempty"`
	DockerUserJSON string    `json:"dockerUserJson,omitempty"`
	Source         string    `json:"source"` // auto_capture, manual, apply, rollback, quick_ban
	CreatedBy      string    `json:"createdBy"`
	CreatedAt      time.Time `json:"createdAt"`
}

type FirewallDiffItem struct {
	Section    string `json:"section"`    // firewalld:public, iptables:filter/INPUT, docker:DOCKER-USER
	ChangeType string `json:"changeType"` // added, removed, modified
	Rule       string `json:"rule"`
}

type FirewallDiffResult struct {
	FromLabel string             `json:"fromLabel"`
	ToLabel   string             `json:"toLabel"`
	Identical bool               `json:"identical"`
	Added     int                `json:"added"`
	Removed   int                `json:"removed"`
	Items     []FirewallDiffItem `json:"items"`
	FromRaw   string             `json:"fromRaw"`
	ToRaw     string             `json:"toRaw"`
}

type PacketSimRequest struct {
	SourceIP  string `json:"sourceIp" binding:"required"`
	DestPort  int    `json:"destPort" binding:"required"`
	Protocol  string `json:"protocol"` // tcp, udp
	InIface   string `json:"inIface"`
}

type PacketSimStep struct {
	Stage   string `json:"stage"`
	Matched bool   `json:"matched"`
	Rule    string `json:"rule,omitempty"`
	Action  string `json:"action"` // PASS, ACCEPT, DROP, REJECT, DNAT, RETURN
	Detail  string `json:"detail"`
}

type PacketSimResult struct {
	FinalAction string          `json:"finalAction"` // ACCEPT, DROP, REJECT
	MatchedRule string          `json:"matchedRule"`
	PathType    string          `json:"pathType"` // docker_forward, host_input
	Summary     string          `json:"summary"`
	Steps       []PacketSimStep `json:"steps"`
}

type ConnectivityCell struct {
	FromHostID   string  `json:"fromHostId"`
	FromHostName string  `json:"fromHostName"`
	ToHostID     string  `json:"toHostId"`
	ToHostName   string  `json:"toHostName"`
	ToAddr       string  `json:"toAddr"`
	Port         int     `json:"port"`
	Reachable    bool    `json:"reachable"`
	LatencyMs    float64 `json:"latencyMs,omitempty"`
	Error        string  `json:"error,omitempty"`
}

type ConnectivityMatrixResult struct {
	Port  int                `json:"port"`
	Cells []ConnectivityCell `json:"cells"`
}


