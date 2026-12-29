package model

import "time"

type User struct {
	ID                     string    `json:"id"`
	Username               string    `json:"username"`
	PasswordHash           string    `json:"-"`
	Role                   string    `json:"role"` // admin, operator, viewer
	TokenVersion           int       `json:"-"`
	TOTPEnabled            bool      `json:"totpEnabled"`
	TOTPSecretEnc          string    `json:"-"`
	TOTPRecoveryHashesJSON string    `json:"-"`
	TOTPLastStep           int64     `json:"-"`
	RecoveryCodesRemaining int       `json:"recoveryCodesRemaining"`
	PasskeyOnly            bool      `json:"passkeyOnly"`
	CreatedAt              time.Time `json:"createdAt"`
}

type Passkey struct {
	ID             string     `json:"id"`
	UserID         string     `json:"userId"`
	Name           string     `json:"name"`
	CredentialID   string     `json:"credentialId"`
	PublicKeyDER   string     `json:"-"`
	Alg            int        `json:"alg"` // -7 ES256, -257 RS256, -8 EdDSA
	AAGUID         string     `json:"aaguid,omitempty"`
	SignCount      uint32     `json:"signCount"`
	Transports     []string   `json:"transports"`
	BackupEligible bool       `json:"backupEligible"`
	BackupState    bool       `json:"backupState"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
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
	UFWActive              bool                 `json:"ufwActive"`
	DockerRunning          bool                 `json:"dockerRunning"`
	DockerPersistUnit      bool                 `json:"dockerPersistUnit"`
	DockerPersistMode      string               `json:"dockerPersistMode,omitempty"` // webops, system, none
	IPTablesPersistEnabled bool                 `json:"iptablesPersistEnabled"`
	IPTablesPersistMode    string               `json:"iptablesPersistMode,omitempty"` // firewalld, ufw, netfilter-persistent, iptables-service, webops, none
	NFTablesPersistEnabled bool                 `json:"nftablesPersistEnabled"`
	NFTablesPersistMode    string               `json:"nftablesPersistMode,omitempty"` // webops, nftables.service, none
	K8sDetected            bool                 `json:"k8sDetected"`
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
	RawSize        int       `json:"rawSize,omitempty"`
	RawBackup      string    `json:"rawBackup,omitempty"`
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

// ---------- Docker Conntrack Link & Zombie Diagnostics ----------

type DockerConntrackContainer struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Image   string   `json:"image,omitempty"`
	Network string   `json:"network,omitempty"`
	IPs     []string `json:"ips"`
	State   string   `json:"state,omitempty"`
}

type DockerConntrackNetwork struct {
	Name    string `json:"name"`
	Driver  string `json:"driver,omitempty"`
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway,omitempty"`
}

type ConntrackEntry struct {
	ID            string   `json:"id"`
	CTID          string   `json:"ctId,omitempty"`
	Family        string   `json:"family"` // ipv4 | ipv6
	Protocol      string   `json:"protocol"`
	ProtoNum      int      `json:"protoNum,omitempty"`
	Timeout       int      `json:"timeout"`
	State         string   `json:"state,omitempty"`
	OrigSrc       string   `json:"origSrc"`
	OrigDst       string   `json:"origDst"`
	OrigSport     int      `json:"origSport,omitempty"`
	OrigDport     int      `json:"origDport,omitempty"`
	ReplySrc      string   `json:"replySrc"`
	ReplyDst      string   `json:"replyDst"`
	ReplySport    int      `json:"replySport,omitempty"`
	ReplyDport    int      `json:"replyDport,omitempty"`
	ICMPType      int      `json:"icmpType,omitempty"`
	ICMPCode      int      `json:"icmpCode,omitempty"`
	ICMPID        int      `json:"icmpId,omitempty"`
	HasICMP       bool     `json:"hasIcmp,omitempty"`
	PacketsOrig   uint64   `json:"packetsOrig,omitempty"`
	BytesOrig     uint64   `json:"bytesOrig,omitempty"`
	PacketsReply  uint64   `json:"packetsReply,omitempty"`
	BytesReply    uint64   `json:"bytesReply,omitempty"`
	Flags         []string `json:"flags,omitempty"`
	Mark          string   `json:"mark,omitempty"`
	Zone          int      `json:"zone,omitempty"`
	Use           int      `json:"use,omitempty"`
	RawLine       string   `json:"rawLine"`
	IsDocker      bool     `json:"isDocker"`
	NATType       string   `json:"natType"` // NONE, DNAT, SNAT, DNAT+SNAT
	ContainerID   string   `json:"containerId,omitempty"`
	ContainerName string   `json:"containerName,omitempty"`
	DockerNetwork string   `json:"dockerNetwork,omitempty"`
	LinkSummary   string   `json:"linkSummary,omitempty"`
	IsZombie      bool     `json:"isZombie"`
	ZombieLevel   string   `json:"zombieLevel,omitempty"`   // critical, warn
	ZombieReasons []string `json:"zombieReasons,omitempty"` // dead_container_ip, unreplied, stale_tcp
	DeadIPs       []string `json:"deadIps,omitempty"`
}

type ConntrackSummary struct {
	TotalTableCount int  `json:"totalTableCount"`
	TableMax        int  `json:"tableMax"`
	ReturnedCount   int  `json:"returnedCount"`
	DockerCount     int  `json:"dockerCount"`
	ZombieCount     int  `json:"zombieCount"`
	DeadIPCount     int  `json:"deadIpCount"`
	UnrepliedCount  int  `json:"unrepliedCount"`
	StaleTCPCount   int  `json:"staleTcpCount"`
	NATCount        int  `json:"natCount"`
	Truncated       bool `json:"truncated"`
}

type ConntrackListResult struct {
	HostID        string                     `json:"hostId"`
	OS            string                     `json:"os"`
	Source        string                     `json:"source"` // conntrack | proc_nf_conntrack | unsupported | unavailable
	ToolAvailable bool                       `json:"toolAvailable"`
	DockerRunning bool                       `json:"dockerRunning"`
	DockerOnly    bool                       `json:"dockerOnly"`
	Summary       ConntrackSummary           `json:"summary"`
	Networks      []DockerConntrackNetwork   `json:"networks"`
	Containers    []DockerConntrackContainer `json:"containers"`
	Entries       []ConntrackEntry           `json:"entries"`
	Warnings      []string                   `json:"warnings"`
	CollectedAt   time.Time                  `json:"collectedAt"`
}

type ConntrackTuple struct {
	Family     string `json:"family,omitempty"` // ipv4 | ipv6
	Protocol   string `json:"protocol" binding:"required"`
	OrigSrc    string `json:"origSrc" binding:"required"`
	OrigDst    string `json:"origDst" binding:"required"`
	OrigSport  int    `json:"origSport,omitempty"`
	OrigDport  int    `json:"origDport,omitempty"`
	ReplySrc   string `json:"replySrc,omitempty"`
	ReplyDst   string `json:"replyDst,omitempty"`
	ReplySport int    `json:"replySport,omitempty"`
	ReplyDport int    `json:"replyDport,omitempty"`
	ICMPType   int    `json:"icmpType,omitempty"`
	ICMPCode   int    `json:"icmpCode,omitempty"`
	ICMPID     int    `json:"icmpId,omitempty"`
	HasICMP    bool   `json:"hasIcmp,omitempty"`
	Zone       int    `json:"zone,omitempty"`
}

type ConntrackDeleteRequest struct {
	Entries []ConntrackTuple `json:"entries" binding:"required"`
	UseSudo *bool            `json:"useSudo,omitempty"`
}

type ConntrackUpdateRequest struct {
	Mode         string         `json:"mode"` // update (conntrack -U) | replace (conntrack -D + -I)
	Target       ConntrackTuple `json:"target" binding:"required"`
	Timeout      *int           `json:"timeout,omitempty"`
	Mark         string         `json:"mark,omitempty"`
	State        string         `json:"state,omitempty"`
	Status       string         `json:"status,omitempty"`
	NewDstNAT    string         `json:"newDstNat,omitempty"`
	NewSrcNAT    string         `json:"newSrcNat,omitempty"`
	NewOrigSrc   string         `json:"newOrigSrc,omitempty"`
	NewOrigDst   string         `json:"newOrigDst,omitempty"`
	NewOrigSport int            `json:"newOrigSport,omitempty"`
	NewOrigDport int            `json:"newOrigDport,omitempty"`
	UseSudo      *bool          `json:"useSudo,omitempty"`
}

type ConntrackActionResult struct {
	OK      bool     `json:"ok"`
	Deleted int      `json:"deleted,omitempty"`
	Updated int      `json:"updated,omitempty"`
	Failed  int      `json:"failed,omitempty"`
	Command string   `json:"command,omitempty"`
	Output  string   `json:"output,omitempty"`
	Errors  []string `json:"errors,omitempty"`
}

// ---------- Middleware & Database Studio (SSH-CLI Orchestration) ----------

type MiddlewareConnection struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Category       string    `json:"category"` // database, redis, kafka
	Engine         string    `json:"engine"`   // mysql, starrocks, postgres, sqlite, clickhouse, redis, kafka
	HostID         string    `json:"hostId"`   // managed host ID (empty when execMode == "local")
	HostName       string    `json:"hostName,omitempty"`
	ExecMode       string    `json:"execMode"`                // host, docker, podman, local
	ContainerName  string    `json:"containerName,omitempty"` // container name/ID for docker/podman
	CLIPath        string    `json:"cliPath,omitempty"`       // active CLI binary path or Kafka bin directory
	CLICandidates  []string  `json:"cliCandidates"`           // discovered or user-added paths for quick switching
	TargetHost     string    `json:"targetHost"`              // target host or Kafka bootstrap servers
	TargetPort     int       `json:"targetPort"`
	DatabaseName   string    `json:"databaseName,omitempty"` // default DB / SQLite path / Redis DB index
	Username       string    `json:"username,omitempty"`
	PasswordEnc    string    `json:"-"`
	HasPassword    bool      `json:"hasPassword"`
	OptionsJSON    string    `json:"optionsJson,omitempty"`
	ExtraSecretEnc string    `json:"-"`
	HasExtraSecret bool      `json:"hasExtraSecret"`
	ReadOnly       bool      `json:"readOnly"`
	Tags           []string  `json:"tags"`
	LastStatus     string    `json:"lastStatus"` // unknown, ok, error
	LastVersion    string    `json:"lastVersion,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

type MWQueryHistory struct {
	ID           int64     `json:"id"`
	ConnectionID string    `json:"connectionId"`
	Category     string    `json:"category"`
	DatabaseName string    `json:"databaseName,omitempty"`
	QueryText    string    `json:"queryText"`
	DurationMs   int64     `json:"durationMs"`
	RowCount     int       `json:"rowCount"`
	Status       string    `json:"status"` // success, error
	Error        string    `json:"error,omitempty"`
	CreatedBy    string    `json:"createdBy"`
	CreatedAt    time.Time `json:"createdAt"`
}

type MWSavedQuery struct {
	ID           string    `json:"id"`
	ConnectionID string    `json:"connectionId"`
	Name         string    `json:"name"`
	Category     string    `json:"category"`
	DatabaseName string    `json:"databaseName,omitempty"`
	QueryText    string    `json:"queryText"`
	Description  string    `json:"description,omitempty"`
	CreatedBy    string    `json:"createdBy"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type MWContainerPort struct {
	HostIP        string `json:"hostIp,omitempty"`
	HostPort      int    `json:"hostPort,omitempty"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol,omitempty"` // tcp, udp
}

type MWDiscoveryRule struct {
	Engine      string   `json:"engine"`      // mysql, starrocks, postgres, sqlite, clickhouse, redis, kafka
	Category    string   `json:"category"`    // database, redis, kafka
	Enabled     bool     `json:"enabled"`     // whether to probe this engine
	MatchMode   string   `json:"matchMode"`   // any, cli, keyword, port
	Binaries    []string `json:"binaries"`    // executable names (e.g. mysql, mariadb)
	SearchDirs  []string `json:"searchDirs"`  // extra directories to search
	Keywords    []string `json:"keywords"`    // container name / image name keywords
	Ports       []int    `json:"ports"`       // ports to match (host listening or container internal/external)
	DefaultPort int      `json:"defaultPort"` // default port hint
}

type MWDiscoveryConfig struct {
	ScanHost       bool              `json:"scanHost"`
	ScanContainers bool              `json:"scanContainers"`
	MaxContainers  int               `json:"maxContainers"`
	Rules          []MWDiscoveryRule `json:"rules"`
}

type MWDiscoveredCLI struct {
	Engine         string            `json:"engine"`   // mysql, starrocks, postgres, sqlite, clickhouse, redis, kafka
	Category       string            `json:"category"` // database, redis, kafka
	ExecMode       string            `json:"execMode"` // host, docker, podman, local
	ContainerName  string            `json:"containerName,omitempty"`
	ContainerImage string            `json:"containerImage,omitempty"`
	ContainerPorts []MWContainerPort `json:"containerPorts,omitempty"`
	Path           string            `json:"path"`
	Version        string            `json:"version,omitempty"`
	PortHint       int               `json:"portHint,omitempty"`
	KcatPath       string            `json:"kcatPath,omitempty"`
	MatchedBy      []string          `json:"matchedBy,omitempty"` // transparent match reasons: cli:..., keyword:..., port:...
}

type MWDiscoveryResult struct {
	HostID          string            `json:"hostId"`
	HostName        string            `json:"hostName"`
	ExecMode        string            `json:"execMode"`
	DockerAvailable bool              `json:"dockerAvailable"`
	PodmanAvailable bool              `json:"podmanAvailable"`
	ListeningPorts  []int             `json:"listeningPorts"`
	Items           []MWDiscoveredCLI `json:"items"`
	DiscoveredAt    string            `json:"discoveredAt,omitempty"`
	Cached          bool              `json:"cached,omitempty"`
}

type MWTestResult struct {
	Success   bool   `json:"success"`
	Version   string `json:"version,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
	Detail    string `json:"detail,omitempty"`
	Error     string `json:"error,omitempty"`
}

type SQLColumnMeta struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	Key      string `json:"key,omitempty"`
	Default  string `json:"default,omitempty"`
	Extra    string `json:"extra,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

type SQLIndexMeta struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Unique  bool     `json:"unique"`
	Type    string   `json:"type,omitempty"`
}

type SQLTableInfo struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // TABLE, VIEW, MATERIALIZED VIEW
	Engine    string `json:"engine,omitempty"`
	Rows      int64  `json:"rows"`
	SizeBytes int64  `json:"sizeBytes"`
	Comment   string `json:"comment,omitempty"`
}

type SQLTableDetail struct {
	Database string          `json:"database"`
	Table    string          `json:"table"`
	Columns  []SQLColumnMeta `json:"columns"`
	Indexes  []SQLIndexMeta  `json:"indexes"`
	DDL      string          `json:"ddl"`
}

type SQLQueryResult struct {
	Columns      []string `json:"columns"`
	Rows         [][]any  `json:"rows"`
	RowCount     int      `json:"rowCount"`
	Truncated    bool     `json:"truncated"`
	HasMore      bool     `json:"hasMore"`
	AffectedRows int64    `json:"affectedRows"`
	DurationMs   int64    `json:"durationMs"`
	Message      string   `json:"message,omitempty"`
	Page         int      `json:"page"`
	PageSize     int      `json:"pageSize"`
}

type SQLImportResult struct {
	Success      bool     `json:"success"`
	InsertedRows int64    `json:"insertedRows"`
	FailedRows   int64    `json:"failedRows"`
	DurationMs   int64    `json:"durationMs"`
	Message      string   `json:"message,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

type RedisKeyItem struct {
	Key    string `json:"key"`
	Type   string `json:"type"`
	TTL    int64  `json:"ttl"`
	Length int64  `json:"length"`
}

type RedisScanResult struct {
	Cursor string         `json:"cursor"`
	Keys   []RedisKeyItem `json:"keys"`
	Done   bool           `json:"done"`
	DB     int            `json:"db"`
}

type RedisKeyDetail struct {
	Key    string `json:"key"`
	Type   string `json:"type"`
	TTL    int64  `json:"ttl"`
	Length int64  `json:"length"`
	Value  any    `json:"value"`
}

type RedisSlowlogItem struct {
	ID         int64  `json:"id"`
	Timestamp  int64  `json:"timestamp"`
	DurationUs int64  `json:"durationUs"`
	Command    string `json:"command"`
}

type RedisInfoSummary struct {
	Version          string                       `json:"version"`
	Mode             string                       `json:"mode"`
	UptimeSec        int64                        `json:"uptimeSec"`
	ConnectedClients int64                        `json:"connectedClients"`
	UsedMemoryHuman  string                       `json:"usedMemoryHuman"`
	UsedMemoryBytes  int64                        `json:"usedMemoryBytes"`
	HitRate          float64                      `json:"hitRate"`
	TotalKeys        int64                        `json:"totalKeys"`
	Keyspace         map[string]string            `json:"keyspace"`
	Sections         map[string]map[string]string `json:"sections"`
	Slowlog          []RedisSlowlogItem           `json:"slowlog"`
}

type KafkaBrokerInfo struct {
	ID           string `json:"id"`
	Endpoint     string `json:"endpoint"`
	Rack         string `json:"rack,omitempty"`
	Version      string `json:"version,omitempty"`
	IsController bool   `json:"isController,omitempty"`
}

type KafkaClusterInfo struct {
	Brokers   []KafkaBrokerInfo `json:"brokers"`
	ClusterID string            `json:"clusterId,omitempty"`
	Mode      string            `json:"mode,omitempty"`
	HasKcat   bool              `json:"hasKcat"`
	BinDir    string            `json:"binDir,omitempty"`
}

type KafkaTopicSummary struct {
	Name              string `json:"name"`
	Partitions        int    `json:"partitions"`
	ReplicationFactor int    `json:"replicationFactor"`
	Internal          bool   `json:"internal"`
	ApproxMessages    int64  `json:"approxMessages"`
}

type KafkaPartitionInfo struct {
	Partition      int   `json:"partition"`
	Leader         int   `json:"leader"`
	Replicas       []int `json:"replicas"`
	ISR            []int `json:"isr"`
	EarliestOffset int64 `json:"earliestOffset"`
	LatestOffset   int64 `json:"latestOffset"`
	Messages       int64 `json:"messages"`
}

type KafkaTopicDetail struct {
	Name          string               `json:"name"`
	Partitions    []KafkaPartitionInfo `json:"partitions"`
	Configs       map[string]string    `json:"configs"`
	TotalMessages int64                `json:"totalMessages"`
}

type KafkaGroupSummary struct {
	GroupID  string   `json:"groupId"`
	State    string   `json:"state,omitempty"`
	Members  int      `json:"members"`
	Topics   []string `json:"topics"`
	TotalLag int64    `json:"totalLag"`
}

type KafkaGroupOffsetRow struct {
	Group         string `json:"group"`
	Topic         string `json:"topic"`
	Partition     int    `json:"partition"`
	CurrentOffset int64  `json:"currentOffset"`
	LogEndOffset  int64  `json:"logEndOffset"`
	Lag           int64  `json:"lag"`
	ConsumerID    string `json:"consumerId,omitempty"`
	Host          string `json:"host,omitempty"`
	ClientID      string `json:"clientId,omitempty"`
}

type KafkaOffsetResetRow struct {
	Topic     string `json:"topic"`
	Partition int    `json:"partition"`
	NewOffset int64  `json:"newOffset"`
}

type KafkaOffsetResetResult struct {
	Group     string                `json:"group"`
	Topic     string                `json:"topic"`
	Executed  bool                  `json:"executed"`
	Rows      []KafkaOffsetResetRow `json:"rows"`
	RawOutput string                `json:"rawOutput,omitempty"`
}

type KafkaMessage struct {
	Topic     string            `json:"topic"`
	Partition int               `json:"partition"`
	Offset    int64             `json:"offset"`
	Timestamp string            `json:"timestamp,omitempty"`
	Key       string            `json:"key,omitempty"`
	Value     string            `json:"value"`
	Headers   map[string]string `json:"headers,omitempty"`
}

type KafkaBenchResult struct {
	Mode          string  `json:"mode"` // producer, consumer
	Topic         string  `json:"topic"`
	Records       int64   `json:"records"`
	RecordsPerSec float64 `json:"recordsPerSec"`
	MBPerSec      float64 `json:"mbPerSec"`
	AvgLatencyMs  float64 `json:"avgLatencyMs"`
	MaxLatencyMs  float64 `json:"maxLatencyMs"`
	P50Ms         float64 `json:"p50Ms"`
	P95Ms         float64 `json:"p95Ms"`
	P99Ms         float64 `json:"p99Ms"`
	DurationMs    int64   `json:"durationMs"`
	RawSummary    string  `json:"rawSummary,omitempty"`
}

// ---- Network Debugging & Packet Capture ----

type NetDebugCapture struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	HostID        string    `json:"hostId"`
	HostName      string    `json:"hostName"`
	Source        string    `json:"source"` // live, upload
	Interface     string    `json:"interface"`
	ContainerName string    `json:"containerName,omitempty"`
	BPF           string    `json:"bpf"`
	Engine        string    `json:"engine"` // tcpdump, dumpcap, tshark, python3_af_packet, upload
	Status        string    `json:"status"` // running, completed, stopped, error
	PacketCount   int       `json:"packetCount"`
	ByteCount     int64     `json:"byteCount"`
	DurationMs    int64     `json:"durationMs"`
	FilePath      string    `json:"-"`
	FileFormat    string    `json:"fileFormat"` // pcap, pcapng
	LinkType      uint32    `json:"linkType"`
	Error         string    `json:"error,omitempty"`
	CreatedBy     string    `json:"createdBy"`
	CreatedAt     time.Time `json:"createdAt"`
	FinishedAt    time.Time `json:"finishedAt,omitempty"`
}

type NetDebugSavedProbe struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"` // http, tls, dns, raw
	HostID     string    `json:"hostId,omitempty"`
	ConfigJSON string    `json:"configJson"`
	CreatedBy  string    `json:"createdBy"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}



