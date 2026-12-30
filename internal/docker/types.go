package docker

import "time"

type DockerOverview struct {
	HostID              string             `json:"hostId"`
	HostName            string             `json:"hostName"`
	Available           bool               `json:"available"`
	Running             bool               `json:"running"`
	EngineVersion       string             `json:"engineVersion,omitempty"`
	APIVersion          string             `json:"apiVersion,omitempty"`
	ServerOS            string             `json:"serverOs,omitempty"`
	Arch                string             `json:"arch,omitempty"`
	StorageDriver       string             `json:"storageDriver,omitempty"`
	ContainersTotal     int                `json:"containersTotal"`
	ContainersRunning   int                `json:"containersRunning"`
	ContainersPaused    int                `json:"containersPaused"`
	ContainersStopped   int                `json:"containersStopped"`
	ContainersUnhealthy int                `json:"containersUnhealthy"`
	ImagesCount         int                `json:"imagesCount"`
	NetworksCount       int                `json:"networksCount"`
	VolumesCount        int                `json:"volumesCount"`
	Containers          []ContainerSummary `json:"containers"`
	Error               string             `json:"error,omitempty"`
	CollectedAt         time.Time          `json:"collectedAt"`
}

type PortBinding struct {
	HostIP        string `json:"hostIp,omitempty"`
	HostPort      string `json:"hostPort,omitempty"`
	ContainerPort string `json:"containerPort"`
	Protocol      string `json:"protocol"`
}

type ContainerSummary struct {
	ID             string        `json:"id"`
	FullID         string        `json:"fullId"`
	Name           string        `json:"name"`
	Image          string        `json:"image"`
	State          string        `json:"state"` // running, exited, paused, restarting, created, dead
	Status         string        `json:"status"`
	Health         string        `json:"health,omitempty"` // healthy, unhealthy, starting, ""
	CreatedAt      string        `json:"createdAt"`
	Ports          string        `json:"ports,omitempty"`
	PortBindings   []PortBinding `json:"portBindings"`
	Networks       []string      `json:"networks"`
	ComposeProject string        `json:"composeProject,omitempty"`
	ComposeService string        `json:"composeService,omitempty"`
	Command        string        `json:"command,omitempty"`
	Size           string        `json:"size,omitempty"`
}

type ContainerStatsItem struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	CPUPerc         float64 `json:"cpuPerc"`
	MemUsageBytes   int64   `json:"memUsageBytes"`
	MemLimitBytes   int64   `json:"memLimitBytes"`
	MemPerc         float64 `json:"memPerc"`
	MemUsageStr     string  `json:"memUsageStr"`
	NetRxBytes      int64   `json:"netRxBytes"`
	NetTxBytes      int64   `json:"netTxBytes"`
	NetIOStr        string  `json:"netIoStr"`
	BlockReadBytes  int64   `json:"blockReadBytes"`
	BlockWriteBytes int64   `json:"blockWriteBytes"`
	BlockIOStr      string  `json:"blockIoStr"`
	PIDs            int     `json:"pids"`
}

type EnvVar struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Sensitive bool   `json:"sensitive"`
}

type ContainerMount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Mode        string `json:"mode,omitempty"`
	RW          bool   `json:"rw"`
}

type ContainerNetAttachment struct {
	Name       string   `json:"name"`
	NetworkID  string   `json:"networkId,omitempty"`
	IPAddress  string   `json:"ipAddress,omitempty"`
	Gateway    string   `json:"gateway,omitempty"`
	MacAddress string   `json:"macAddress,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
}

type HealthLogEntry struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	ExitCode int    `json:"exitCode"`
	Output   string `json:"output"`
}

type ContainerDetail struct {
	ID              string                   `json:"id"`
	FullID          string                   `json:"fullId"`
	Name            string                   `json:"name"`
	Image           string                   `json:"image"`
	ImageID         string                   `json:"imageId,omitempty"`
	Created         string                   `json:"created"`
	State           string                   `json:"state"`
	Status          string                   `json:"status"`
	Running         bool                     `json:"running"`
	Paused          bool                     `json:"paused"`
	Restarting      bool                     `json:"restarting"`
	OOMKilled       bool                     `json:"oomKilled"`
	Dead            bool                     `json:"dead"`
	PID             int                      `json:"pid"`
	ExitCode        int                      `json:"exitCode"`
	Error           string                   `json:"error,omitempty"`
	StartedAt       string                   `json:"startedAt,omitempty"`
	FinishedAt      string                   `json:"finishedAt,omitempty"`
	RestartCount    int                      `json:"restartCount"`
	HealthStatus    string                   `json:"healthStatus,omitempty"`
	HealthLogs      []HealthLogEntry         `json:"healthLogs,omitempty"`
	RestartPolicy   string                   `json:"restartPolicy,omitempty"`
	RestartMaxRetry int                      `json:"restartMaxRetry,omitempty"`
	Hostname        string                   `json:"hostname,omitempty"`
	WorkingDir      string                   `json:"workingDir,omitempty"`
	User            string                   `json:"user,omitempty"`
	Entrypoint      []string                 `json:"entrypoint,omitempty"`
	Cmd             []string                 `json:"cmd,omitempty"`
	Env             []EnvVar                 `json:"env"`
	Labels          map[string]string        `json:"labels"`
	Mounts          []ContainerMount         `json:"mounts"`
	Ports           []PortBinding            `json:"ports"`
	Networks        []ContainerNetAttachment `json:"networks"`
	MemoryLimit     int64                    `json:"memoryLimit"`
	NanoCPUs        int64                    `json:"nanoCpus"`
	Privileged      bool                     `json:"privileged"`
	NetworkMode     string                   `json:"networkMode,omitempty"`
	RawJSON         string                   `json:"rawJson,omitempty"`
}

type ContainerActionRequest struct {
	IDs           []string `json:"ids"`
	Action        string   `json:"action"` // start, stop, restart, pause, unpause, kill, remove
	Force         bool     `json:"force,omitempty"`
	RemoveVolumes bool     `json:"removeVolumes,omitempty"`
	UseSudo       bool     `json:"useSudo"`
}

type ContainerActionItemResult struct {
	ID      string `json:"id"`
	Success bool   `json:"success"`
	Output  string `json:"output,omitempty"`
	Error   string `json:"error,omitempty"`
}

type ContainerActionResponse struct {
	Action  string                      `json:"action"`
	Total   int                         `json:"total"`
	Success int                         `json:"success"`
	Failed  int                         `json:"failed"`
	Results []ContainerActionItemResult `json:"results"`
}

type ContainerFileEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	IsDir      bool   `json:"isDir"`
	IsSymlink  bool   `json:"isSymlink"`
	LinkTarget string `json:"linkTarget,omitempty"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	ModTime    string `json:"modTime"`
}

type NetworkContainerEndpoint struct {
	ContainerID string `json:"containerId"`
	Name        string `json:"name"`
	IPv4Address string `json:"ipv4Address,omitempty"`
	IPv6Address string `json:"ipv6Address,omitempty"`
	MacAddress  string `json:"macAddress,omitempty"`
}

type DockerNetwork struct {
	ID         string                     `json:"id"`
	ShortID    string                     `json:"shortId"`
	Name       string                     `json:"name"`
	Driver     string                     `json:"driver"`
	Scope      string                     `json:"scope"`
	Internal   bool                       `json:"internal"`
	Attachable bool                       `json:"attachable"`
	EnableIPv6 bool                       `json:"enableIpv6"`
	Created    string                     `json:"created,omitempty"`
	Subnet     string                     `json:"subnet,omitempty"`
	Gateway    string                     `json:"gateway,omitempty"`
	IPRange    string                     `json:"ipRange,omitempty"`
	Containers []NetworkContainerEndpoint `json:"containers"`
	Labels     map[string]string          `json:"labels,omitempty"`
	IsBuiltin  bool                       `json:"isBuiltin"`
}

type CreateNetworkRequest struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Subnet     string `json:"subnet,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	IPRange    string `json:"ipRange,omitempty"`
	Internal   bool   `json:"internal,omitempty"`
	Attachable bool   `json:"attachable,omitempty"`
	UseSudo    bool   `json:"useSudo"`
}

type NetworkContainerReq struct {
	Container string `json:"container"`
	IPv4      string `json:"ipv4,omitempty"`
	Force     bool   `json:"force,omitempty"`
	UseSudo   bool   `json:"useSudo"`
}
