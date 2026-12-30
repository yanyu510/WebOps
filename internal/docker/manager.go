package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"webops/internal/crypto"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

type Manager struct {
	sshMgr *sshmgr.Manager
	vault  *crypto.Vault
}

func NewManager(sshMgr *sshmgr.Manager, vault *crypto.Vault) *Manager {
	return &Manager{
		sshMgr: sshMgr,
		vault:  vault,
	}
}

const dockerOverviewProbeScript = `
export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
echo "===WEBOPS_DK_META==="
if ! command -v docker >/dev/null 2>&1; then
  echo "AVAILABLE=0"
  echo "RUNNING=0"
  exit 0
fi
echo "AVAILABLE=1"
if ! docker info >/dev/null 2>&1; then
  echo "RUNNING=0"
  ERR_MSG=$(docker info 2>&1 | head -n 3 | tr '\n' ' ')
  echo "ERROR=$ERR_MSG"
  exit 0
fi
echo "RUNNING=1"
echo "ENGINE_VERSION=$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
echo "API_VERSION=$(docker version --format '{{.Server.APIVersion}}' 2>/dev/null || true)"
echo "SERVER_OS=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || true)"
echo "ARCH=$(docker info --format '{{.Architecture}}' 2>/dev/null || true)"
echo "STORAGE_DRIVER=$(docker info --format '{{.Driver}}' 2>/dev/null || true)"
echo "IMAGES_COUNT=$(docker image ls -q 2>/dev/null | sort -u | wc -l | tr -d ' ')"
echo "NETWORKS_COUNT=$(docker network ls -q 2>/dev/null | wc -l | tr -d ' ')"
echo "VOLUMES_COUNT=$(docker volume ls -q 2>/dev/null | wc -l | tr -d ' ')"
echo "===WEBOPS_DK_PS==="
docker ps -a --no-trunc --format '{{json .}}' 2>/dev/null || true
`

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	var cur string
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			out[cur] = strings.TrimRight(buf.String(), "\n")
			buf.Reset()
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===WEBOPS_") && strings.HasSuffix(trim, "===") {
			flush()
			cur = strings.TrimSuffix(strings.TrimPrefix(trim, "==="), "===")
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return out
}

// InspectOverview collects Docker engine metadata and all containers in a single SSH round-trip.
func (m *Manager) InspectOverview(ctx context.Context, host *model.Host, useSudo bool) (*DockerOverview, error) {
	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	stdout, stderr, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, dockerOverviewProbeScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("probe docker failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return ParseDockerOverview(host, stdout), nil
}

func ParseDockerOverview(host *model.Host, raw string) *DockerOverview {
	sec := splitSections(raw)
	meta := make(map[string]string)
	for _, line := range strings.Split(sec["WEBOPS_DK_META"], "\n") {
		if kv := strings.SplitN(strings.TrimSpace(line), "=", 2); len(kv) == 2 {
			meta[kv[0]] = strings.TrimSpace(kv[1])
		}
	}

	ov := &DockerOverview{
		HostID:        host.ID,
		HostName:      host.Name,
		Available:     meta["AVAILABLE"] == "1",
		Running:       meta["RUNNING"] == "1",
		EngineVersion: meta["ENGINE_VERSION"],
		APIVersion:    meta["API_VERSION"],
		ServerOS:      meta["SERVER_OS"],
		Arch:          meta["ARCH"],
		StorageDriver: meta["STORAGE_DRIVER"],
		Error:         meta["ERROR"],
		Containers:    []ContainerSummary{},
		CollectedAt:   time.Now().UTC(),
	}
	ov.ImagesCount, _ = strconv.Atoi(meta["IMAGES_COUNT"])
	ov.NetworksCount, _ = strconv.Atoi(meta["NETWORKS_COUNT"])
	ov.VolumesCount, _ = strconv.Atoi(meta["VOLUMES_COUNT"])

	if !ov.Running {
		return ov
	}

	ov.Containers = ParseDockerPSJSONLines(sec["WEBOPS_DK_PS"])
	ov.ContainersTotal = len(ov.Containers)
	for _, c := range ov.Containers {
		switch strings.ToLower(c.State) {
		case "running":
			ov.ContainersRunning++
		case "paused":
			ov.ContainersPaused++
		default:
			ov.ContainersStopped++
		}
		if c.Health == "unhealthy" {
			ov.ContainersUnhealthy++
		}
	}
	return ov
}

type rawDockerPSLine struct {
	ID        string `json:"ID"`
	Image     string `json:"Image"`
	Command   string `json:"Command"`
	CreatedAt string `json:"CreatedAt"`
	Status    string `json:"Status"`
	State     string `json:"State"`
	Ports     string `json:"Ports"`
	Names     string `json:"Names"`
	Networks  string `json:"Networks"`
	Labels    string `json:"Labels"`
	Size      string `json:"Size"`
}

func ParseDockerPSJSONLines(raw string) []ContainerSummary {
	out := make([]ContainerSummary, 0)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r rawDockerPSLine
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		shortID := r.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := strings.TrimPrefix(strings.TrimSpace(r.Names), "/")
		if idx := strings.IndexByte(name, ','); idx >= 0 {
			name = strings.TrimSpace(name[:idx])
		}
		state := strings.ToLower(strings.TrimSpace(r.State))
		if state == "" {
			stLow := strings.ToLower(r.Status)
			switch {
			case strings.Contains(stLow, "(paused)"):
				state = "paused"
			case strings.HasPrefix(stLow, "up"):
				state = "running"
			case strings.HasPrefix(stLow, "restarting"):
				state = "restarting"
			case strings.HasPrefix(stLow, "exited"):
				state = "exited"
			case strings.HasPrefix(stLow, "created"):
				state = "created"
			case strings.HasPrefix(stLow, "dead"):
				state = "dead"
			}
		}

		health := ""
		stLow := strings.ToLower(r.Status)
		switch {
		case strings.Contains(stLow, "(unhealthy)"):
			health = "unhealthy"
		case strings.Contains(stLow, "(healthy)"):
			health = "healthy"
		case strings.Contains(stLow, "(health: starting)"):
			health = "starting"
		}

		nets := make([]string, 0)
		for _, n := range strings.Split(r.Networks, ",") {
			n = strings.TrimSpace(n)
			if n != "" {
				nets = append(nets, n)
			}
		}

		labels := parseCommaLabels(r.Labels)
		out = append(out, ContainerSummary{
			ID:             shortID,
			FullID:         r.ID,
			Name:           name,
			Image:          r.Image,
			State:          state,
			Status:         r.Status,
			Health:         health,
			CreatedAt:      r.CreatedAt,
			Ports:          r.Ports,
			PortBindings:   ParseDockerPortsString(r.Ports),
			Networks:       nets,
			ComposeProject: labels["com.docker.compose.project"],
			ComposeService: labels["com.docker.compose.service"],
			Command:        strings.Trim(r.Command, `"`),
			Size:           r.Size,
		})
	}
	return out
}

func parseCommaLabels(raw string) map[string]string {
	m := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return m
	}
	for _, seg := range strings.Split(raw, ",") {
		if kv := strings.SplitN(seg, "=", 2); len(kv) == 2 {
			k := strings.TrimSpace(kv[0])
			if k != "" {
				m[k] = strings.TrimSpace(kv[1])
			}
		}
	}
	return m
}

// ParseDockerPortsString parses `0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 443/tcp`.
func ParseDockerPortsString(raw string) []PortBinding {
	out := make([]PortBinding, 0)
	seen := make(map[string]bool)
	for _, seg := range strings.Split(raw, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		var hostIP, hostPort, containerPort, proto string
		if arrow := strings.Index(seg, "->"); arrow >= 0 {
			left := strings.TrimSpace(seg[:arrow])
			right := strings.TrimSpace(seg[arrow+2:])
			if colon := strings.LastIndex(left, ":"); colon >= 0 {
				hostIP = strings.Trim(left[:colon], "[]")
				hostPort = left[colon+1:]
			} else {
				hostPort = left
			}
			containerPort, proto = splitPortProto(right)
		} else {
			containerPort, proto = splitPortProto(seg)
		}
		if containerPort == "" {
			continue
		}
		key := fmt.Sprintf("%s:%s->%s/%s", hostIP, hostPort, containerPort, proto)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, PortBinding{
			HostIP:        hostIP,
			HostPort:      hostPort,
			ContainerPort: containerPort,
			Protocol:      proto,
		})
	}
	return out
}

func splitPortProto(s string) (string, string) {
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		return strings.TrimSpace(s[:slash]), strings.ToLower(strings.TrimSpace(s[slash+1:]))
	}
	return strings.TrimSpace(s), "tcp"
}

// GetStats returns live resource metrics for all running containers or a single container ID.
func (m *Manager) GetStats(ctx context.Context, host *model.Host, containerID string, useSudo bool) ([]ContainerStatsItem, error) {
	cmd := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker stats --no-stream --no-trunc --format '{{json .}}'`
	if strings.TrimSpace(containerID) != "" {
		if err := ValidateContainerRef(containerID); err != nil {
			return nil, err
		}
		cmd += " " + ShellQuote(strings.TrimSpace(containerID))
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stdout, stderr, exitCode, err := m.sshMgr.ExecOutputWithSudo(sctx, host, cmd, useSudo)
	if err != nil && exitCode != 0 && strings.TrimSpace(stdout) == "" {
		return nil, fmt.Errorf("docker stats failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return ParseDockerStatsJSONLines(stdout), nil
}

type rawDockerStatsLine struct {
	ID       string `json:"ID"`
	Name     string `json:"Name"`
	CPUPerc  string `json:"CPUPerc"`
	MemUsage string `json:"MemUsage"`
	MemPerc  string `json:"MemPerc"`
	NetIO    string `json:"NetIO"`
	BlockIO  string `json:"BlockIO"`
	PIDs     string `json:"PIDs"`
}

func ParseDockerStatsJSONLines(raw string) []ContainerStatsItem {
	out := make([]ContainerStatsItem, 0)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var r rawDockerStatsLine
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		shortID := r.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		memUse, memLim := parseBytePair(r.MemUsage)
		netRx, netTx := parseBytePair(r.NetIO)
		blkR, blkW := parseBytePair(r.BlockIO)
		pids, _ := strconv.Atoi(strings.TrimSpace(r.PIDs))
		out = append(out, ContainerStatsItem{
			ID:              shortID,
			Name:            strings.TrimPrefix(strings.TrimSpace(r.Name), "/"),
			CPUPerc:         parsePercent(r.CPUPerc),
			MemUsageBytes:   memUse,
			MemLimitBytes:   memLim,
			MemPerc:         parsePercent(r.MemPerc),
			MemUsageStr:     strings.TrimSpace(r.MemUsage),
			NetRxBytes:      netRx,
			NetTxBytes:      netTx,
			NetIOStr:        strings.TrimSpace(r.NetIO),
			BlockReadBytes:  blkR,
			BlockWriteBytes: blkW,
			BlockIOStr:      strings.TrimSpace(r.BlockIO),
			PIDs:            pids,
		})
	}
	return out
}

func parsePercent(s string) float64 {
	s = strings.TrimSuffix(strings.TrimSpace(s), "%")
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func parseBytePair(s string) (int64, int64) {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return parseHumanBytes(s), 0
	}
	return parseHumanBytes(parts[0]), parseHumanBytes(parts[1])
}

func parseHumanBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "--" || s == "N/A" {
		return 0
	}
	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0
	}
	val, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0
	}
	unit := strings.ToLower(strings.TrimSpace(s[i:]))
	switch unit {
	case "", "b":
		return int64(val)
	case "kb", "k":
		return int64(val * 1000)
	case "kib":
		return int64(val * 1024)
	case "mb", "m":
		return int64(val * 1000 * 1000)
	case "mib":
		return int64(val * 1024 * 1024)
	case "gb", "g":
		return int64(val * 1000 * 1000 * 1000)
	case "gib":
		return int64(val * 1024 * 1024 * 1024)
	case "tb", "t":
		return int64(val * 1000 * 1000 * 1000 * 1000)
	case "tib":
		return int64(val * 1024 * 1024 * 1024 * 1024)
	default:
		return int64(val)
	}
}

// InspectContainer runs `docker inspect <id>` and returns structured ContainerDetail.
func (m *Manager) InspectContainer(ctx context.Context, host *model.Host, containerID string, useSudo bool) (*ContainerDetail, error) {
	if err := ValidateContainerRef(containerID); err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker inspect %s`, ShellQuote(containerID))
	ictx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stdout, stderr, exitCode, err := m.sshMgr.ExecOutputWithSudo(ictx, host, cmd, useSudo)
	if err != nil || exitCode != 0 {
		return nil, fmt.Errorf("docker inspect failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return ParseContainerInspectJSON(stdout)
}

func ParseContainerInspectJSON(raw string) (*ContainerDetail, error) {
	var arr []struct {
		ID           string `json:"Id"`
		Created      string `json:"Created"`
		Name         string `json:"Name"`
		Image        string `json:"Image"`
		RestartCount int    `json:"RestartCount"`
		State        struct {
			Status     string `json:"Status"`
			Running    bool   `json:"Running"`
			Paused     bool   `json:"Paused"`
			Restarting bool   `json:"Restarting"`
			OOMKilled  bool   `json:"OOMKilled"`
			Dead       bool   `json:"Dead"`
			Pid        int    `json:"Pid"`
			ExitCode   int    `json:"ExitCode"`
			Error      string `json:"Error"`
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
			Health     *struct {
				Status string           `json:"Status"`
				Log    []HealthLogEntry `json:"Log"`
			} `json:"Health"`
		} `json:"State"`
		HostConfig struct {
			Memory        int64  `json:"Memory"`
			NanoCpus      int64  `json:"NanoCpus"`
			Privileged    bool   `json:"Privileged"`
			NetworkMode   string `json:"NetworkMode"`
			RestartPolicy struct {
				Name              string `json:"Name"`
				MaximumRetryCount int    `json:"MaximumRetryCount"`
			} `json:"RestartPolicy"`
		} `json:"HostConfig"`
		Config struct {
			Hostname   string            `json:"Hostname"`
			User       string            `json:"User"`
			WorkingDir string            `json:"WorkingDir"`
			Image      string            `json:"Image"`
			Env        []string          `json:"Env"`
			Entrypoint []string          `json:"Entrypoint"`
			Cmd        []string          `json:"Cmd"`
			Labels     map[string]string `json:"Labels"`
		} `json:"Config"`
		Mounts []struct {
			Type        string `json:"Type"`
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			Mode        string `json:"Mode"`
			RW          bool   `json:"RW"`
		} `json:"Mounts"`
		NetworkSettings struct {
			Ports    map[string][]struct {
				HostIp   string `json:"HostIp"`
				HostPort string `json:"HostPort"`
			} `json:"Ports"`
			Networks map[string]struct {
				NetworkID  string   `json:"NetworkID"`
				IPAddress  string   `json:"IPAddress"`
				Gateway    string   `json:"Gateway"`
				MacAddress string   `json:"MacAddress"`
				Aliases    []string `json:"Aliases"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}

	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return nil, fmt.Errorf("parse docker inspect json: %w", err)
	}
	if len(arr) == 0 {
		return nil, fmt.Errorf("container not found")
	}
	item := arr[0]
	shortID := item.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}

	envs := make([]EnvVar, 0, len(item.Config.Env))
	for _, e := range item.Config.Env {
		k, v := e, ""
		if eq := strings.IndexByte(e, '='); eq >= 0 {
			k = e[:eq]
			v = e[eq+1:]
		}
		envs = append(envs, EnvVar{
			Key:       k,
			Value:     v,
			Sensitive: IsSensitiveEnvKey(k),
		})
	}

	mounts := make([]ContainerMount, 0, len(item.Mounts))
	for _, mt := range item.Mounts {
		mounts = append(mounts, ContainerMount{
			Type:        mt.Type,
			Source:      mt.Source,
			Destination: mt.Destination,
			Mode:        mt.Mode,
			RW:          mt.RW,
		})
	}

	ports := make([]PortBinding, 0)
	for cPortProto, bindings := range item.NetworkSettings.Ports {
		cp, proto := splitPortProto(cPortProto)
		if len(bindings) == 0 {
			ports = append(ports, PortBinding{ContainerPort: cp, Protocol: proto})
			continue
		}
		for _, b := range bindings {
			ports = append(ports, PortBinding{
				HostIP:        b.HostIp,
				HostPort:      b.HostPort,
				ContainerPort: cp,
				Protocol:      proto,
			})
		}
	}

	nets := make([]ContainerNetAttachment, 0, len(item.NetworkSettings.Networks))
	for netName, n := range item.NetworkSettings.Networks {
		nets = append(nets, ContainerNetAttachment{
			Name:       netName,
			NetworkID:  n.NetworkID,
			IPAddress:  n.IPAddress,
			Gateway:    n.Gateway,
			MacAddress: n.MacAddress,
			Aliases:    n.Aliases,
		})
	}

	labels := item.Config.Labels
	if labels == nil {
		labels = map[string]string{}
	}

	det := &ContainerDetail{
		ID:              shortID,
		FullID:          item.ID,
		Name:            strings.TrimPrefix(item.Name, "/"),
		Image:           item.Config.Image,
		ImageID:         item.Image,
		Created:         item.Created,
		State:           strings.ToLower(item.State.Status),
		Status:          item.State.Status,
		Running:         item.State.Running,
		Paused:          item.State.Paused,
		Restarting:      item.State.Restarting,
		OOMKilled:       item.State.OOMKilled,
		Dead:            item.State.Dead,
		PID:             item.State.Pid,
		ExitCode:        item.State.ExitCode,
		Error:           item.State.Error,
		StartedAt:       item.State.StartedAt,
		FinishedAt:      item.State.FinishedAt,
		RestartCount:    item.RestartCount,
		RestartPolicy:   item.HostConfig.RestartPolicy.Name,
		RestartMaxRetry: item.HostConfig.RestartPolicy.MaximumRetryCount,
		Hostname:        item.Config.Hostname,
		WorkingDir:      item.Config.WorkingDir,
		User:            item.Config.User,
		Entrypoint:      item.Config.Entrypoint,
		Cmd:             item.Config.Cmd,
		Env:             envs,
		Labels:          labels,
		Mounts:          mounts,
		Ports:           ports,
		Networks:        nets,
		MemoryLimit:     item.HostConfig.Memory,
		NanoCPUs:        item.HostConfig.NanoCpus,
		Privileged:      item.HostConfig.Privileged,
		NetworkMode:     item.HostConfig.NetworkMode,
		RawJSON:         strings.TrimSpace(raw),
	}
	if item.State.Health != nil {
		det.HealthStatus = item.State.Health.Status
		det.HealthLogs = item.State.Health.Log
	}
	return det, nil
}

// BuildContainerActionCmd builds the validated docker lifecycle command for one container.
func BuildContainerActionCmd(id string, action string, force bool, removeVolumes bool) (string, error) {
	if err := ValidateContainerRef(id); err != nil {
		return "", err
	}
	qID := ShellQuote(strings.TrimSpace(id))
	prefix := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; `
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		return prefix + "docker start " + qID, nil
	case "stop":
		return prefix + "docker stop " + qID, nil
	case "restart":
		return prefix + "docker restart " + qID, nil
	case "pause":
		return prefix + "docker pause " + qID, nil
	case "unpause":
		return prefix + "docker unpause " + qID, nil
	case "kill":
		return prefix + "docker kill " + qID, nil
	case "remove", "rm":
		flags := ""
		if force {
			flags += " -f"
		}
		if removeVolumes {
			flags += " -v"
		}
		return prefix + "docker rm" + flags + " " + qID, nil
	default:
		return "", fmt.Errorf("unsupported container action: %q", action)
	}
}

// ContainerAction executes a lifecycle action on one or more containers.
func (m *Manager) ContainerAction(ctx context.Context, host *model.Host, req ContainerActionRequest) (*ContainerActionResponse, error) {
	if len(req.IDs) == 0 {
		return nil, fmt.Errorf("at least one container id is required")
	}
	resp := &ContainerActionResponse{
		Action:  req.Action,
		Total:   len(req.IDs),
		Results: make([]ContainerActionItemResult, 0, len(req.IDs)),
	}
	for _, id := range req.IDs {
		cmd, err := BuildContainerActionCmd(id, req.Action, req.Force, req.RemoveVolumes)
		if err != nil {
			resp.Failed++
			resp.Results = append(resp.Results, ContainerActionItemResult{ID: id, Success: false, Error: err.Error()})
			continue
		}
		actx, cancel := context.WithTimeout(ctx, 45*time.Second)
		stdout, stderr, exitCode, execErr := m.sshMgr.ExecOutputWithSudo(actx, host, cmd, req.UseSudo)
		cancel()
		if execErr != nil || exitCode != 0 {
			msg := strings.TrimSpace(stderr)
			if msg == "" && execErr != nil {
				msg = execErr.Error()
			}
			resp.Failed++
			resp.Results = append(resp.Results, ContainerActionItemResult{ID: id, Success: false, Error: msg})
			continue
		}
		resp.Success++
		resp.Results = append(resp.Results, ContainerActionItemResult{
			ID:      id,
			Success: true,
			Output:  strings.TrimSpace(stdout),
		})
	}
	return resp, nil
}

// PrepareExecTerminal prepares an interactive `docker exec -it` command for ServeTerminalCommand.
// If useSudo is requested on a non-root host with a stored SSH password, a 0700 SUDO_ASKPASS helper
// is staged via stdin and scrubbed automatically before exec starts.
func (m *Manager) PrepareExecTerminal(ctx context.Context, host *model.Host, containerID, shell, user, workdir string, useSudo bool) (startCmd string, banner string, cleanup func(), err error) {
	if err := ValidateContainerRef(containerID); err != nil {
		return "", "", nil, err
	}
	sh, err := ValidateExecShell(shell)
	if err != nil {
		return "", "", nil, err
	}
	if err := ValidateExecUser(user); err != nil {
		return "", "", nil, err
	}
	wd := ""
	if strings.TrimSpace(workdir) != "" {
		wd, err = ValidateContainerPath(workdir)
		if err != nil {
			return "", "", nil, err
		}
	}

	var args []string
	args = append(args, "docker", "exec", "-it")
	if strings.TrimSpace(user) != "" {
		args = append(args, "-u", ShellQuote(strings.TrimSpace(user)))
	}
	if wd != "" {
		args = append(args, "-w", ShellQuote(wd))
	}
	args = append(args, ShellQuote(strings.TrimSpace(containerID)))
	if sh == "auto" {
		args = append(args, "sh", "-c", ShellQuote(`if command -v bash >/dev/null 2>&1; then exec bash; elif command -v ash >/dev/null 2>&1; then exec ash; else exec sh; fi`))
	} else {
		args = append(args, ShellQuote(sh))
	}
	dockerCmd := strings.Join(args, " ")
	banner = fmt.Sprintf("Docker Exec [%s @ %s]", containerID, host.Name)

	sshUser := strings.TrimSpace(host.Username)
	if !useSudo || sshUser == "root" {
		return dockerCmd, banner, nil, nil
	}

	// Non-root host with useSudo: if stored password exists, stage a self-cleaning 0700 askpass helper via stdin
	var pw string
	if m.vault != nil && host.PasswordEnc != "" {
		if dec, derr := m.vault.Decrypt(host.PasswordEnc); derr == nil {
			pw = strings.ReplaceAll(strings.ReplaceAll(dec, "\r", ""), "\n", "")
		}
	}
	if pw == "" {
		return "sudo " + dockerCmd, banner, nil, nil
	}

	stageScript := `__d=$(umask 077 && mktemp -d /tmp/.webops-dkexec.XXXXXX)
IFS= read -r __pw
printf '%s\n' "$__pw" > "$__d/pw"
unset __pw
chmod 600 "$__d/pw"
printf '#!/bin/sh\ncat "%s/pw"\n' "$__d" > "$__d/ap"
chmod 700 "$__d/ap"
(sleep 30; rm -rf "$__d") >/dev/null 2>&1 &
printf '%s' "$__d"`
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, stderr, code, serr := m.sshMgr.ExecOutputWithStdin(sctx, host, stageScript, pw+"\n")
	if serr != nil || code != 0 {
		return "", "", nil, fmt.Errorf("stage sudo askpass failed: %v (%s)", serr, strings.TrimSpace(stderr))
	}
	tmpDir := strings.TrimSpace(out)
	if !strings.HasPrefix(tmpDir, "/tmp/.webops-dkexec.") || strings.Contains(tmpDir, "..") {
		return "", "", nil, fmt.Errorf("unexpected askpass staging path")
	}
	cleanup = func() {
		cctx, cc := context.WithTimeout(context.Background(), 5*time.Second)
		defer cc()
		_, _, _, _ = m.sshMgr.ExecOutput(cctx, host, "rm -rf "+ShellQuote(tmpDir))
	}
	// Run sudo -A to authenticate, immediately scrub tmpDir inside root sh, then exec docker
	startCmd = fmt.Sprintf(`SUDO_ASKPASS=%s sudo -A sh -c %s _ %s`,
		ShellQuote(tmpDir+"/ap"),
		ShellQuote(`rm -rf "$1"; export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"; exec `+dockerCmd),
		ShellQuote(tmpDir),
	)
	return startCmd, banner, cleanup, nil
}

// LogStreamHandle streams `docker logs` stdout+stderr over SSH.
type LogStreamHandle struct {
	Output io.ReadCloser
	Close  func()
}

func (m *Manager) StartContainerLogsStream(ctx context.Context, host *model.Host, containerID string, tail int, timestamps bool, since string, follow bool, useSudo bool) (*LogStreamHandle, error) {
	if err := ValidateContainerRef(containerID); err != nil {
		return nil, err
	}
	if err := ValidateLogSince(since); err != nil {
		return nil, err
	}
	if tail <= 0 {
		tail = 200
	}
	if tail > 5000 {
		tail = 5000
	}
	var args []string
	args = append(args, "docker", "logs")
	if follow {
		args = append(args, "-f")
	}
	if timestamps {
		args = append(args, "-t")
	}
	args = append(args, "--tail", strconv.Itoa(tail))
	if strings.TrimSpace(since) != "" {
		args = append(args, "--since", ShellQuote(strings.TrimSpace(since)))
	}
	args = append(args, ShellQuote(strings.TrimSpace(containerID)), "2>&1")
	innerCmd := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; ` + strings.Join(args, " ")

	wrappedCmd, wrappedStdin := m.sshMgr.PrepareSudoCommandWithStdin(host, innerCmd, "", useSudo, "")
	client, err := m.sshMgr.GetClient(ctx, host)
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		m.sshMgr.Invalidate(host.ID)
		client, err = m.sshMgr.GetClient(ctx, host)
		if err != nil {
			return nil, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return nil, err
		}
	}
	if wrappedStdin != "" {
		sess.Stdin = strings.NewReader(wrappedStdin)
	}
	stdoutR, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf

	if err := sess.Start(wrappedCmd); err != nil {
		_ = sess.Close()
		return nil, err
	}

	pr, pw := io.Pipe()
	go func() {
		_, copyErr := io.Copy(pw, stdoutR)
		_ = sess.Wait()
		if copyErr != nil {
			_ = pw.CloseWithError(copyErr)
			return
		}
		if errBuf.Len() > 0 {
			_, _ = pw.Write([]byte("\n[stderr] " + errBuf.String()))
		}
		_ = pw.Close()
	}()

	var once sync.Once
	return &LogStreamHandle{
		Output: pr,
		Close: func() {
			once.Do(func() {
				_ = sess.Close()
				_ = pr.Close()
			})
		},
	}, nil
}
