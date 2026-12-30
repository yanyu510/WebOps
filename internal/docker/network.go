package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"webops/internal/model"
)

func (m *Manager) ListNetworks(ctx context.Context, host *model.Host, useSudo bool) ([]DockerNetwork, error) {
	script := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
IDS=$(docker network ls -q 2>/dev/null)
if [ -z "$IDS" ]; then
  echo "[]"
  exit 0
fi
docker network inspect $IDS 2>/dev/null`
	nctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stdout, stderr, code, err := m.sshMgr.ExecOutputWithSudo(nctx, host, script, useSudo)
	if err != nil || code != 0 {
		return nil, fmt.Errorf("list docker networks failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return ParseDockerNetworksInspectJSON(stdout)
}

func ParseDockerNetworksInspectJSON(raw string) ([]DockerNetwork, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return []DockerNetwork{}, nil
	}
	var items []struct {
		ID         string `json:"Id"`
		Name       string `json:"Name"`
		Created    string `json:"Created"`
		Scope      string `json:"Scope"`
		Driver     string `json:"Driver"`
		EnableIPv6 bool   `json:"EnableIPv6"`
		Internal   bool   `json:"Internal"`
		Attachable bool   `json:"Attachable"`
		IPAM       struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
				IPRange string `json:"IPRange"`
			} `json:"Config"`
		} `json:"IPAM"`
		Containers map[string]struct {
			Name        string `json:"Name"`
			MacAddress  string `json:"MacAddress"`
			IPv4Address string `json:"IPv4Address"`
			IPv6Address string `json:"IPv6Address"`
		} `json:"Containers"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, fmt.Errorf("parse docker network inspect json: %w", err)
	}

	out := make([]DockerNetwork, 0, len(items))
	for _, it := range items {
		shortID := it.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		var subnet, gw, ipRange string
		if len(it.IPAM.Config) > 0 {
			subnet = it.IPAM.Config[0].Subnet
			gw = it.IPAM.Config[0].Gateway
			ipRange = it.IPAM.Config[0].IPRange
		}
		ctrs := make([]NetworkContainerEndpoint, 0, len(it.Containers))
		for cid, c := range it.Containers {
			shortCID := cid
			if len(shortCID) > 12 {
				shortCID = shortCID[:12]
			}
			ctrs = append(ctrs, NetworkContainerEndpoint{
				ContainerID: shortCID,
				Name:        c.Name,
				IPv4Address: c.IPv4Address,
				IPv6Address: c.IPv6Address,
				MacAddress:  c.MacAddress,
			})
		}
		sort.Slice(ctrs, func(i, j int) bool { return ctrs[i].Name < ctrs[j].Name })
		isBuiltin := it.Name == "bridge" || it.Name == "host" || it.Name == "none"
		out = append(out, DockerNetwork{
			ID:         it.ID,
			ShortID:    shortID,
			Name:       it.Name,
			Driver:     it.Driver,
			Scope:      it.Scope,
			Internal:   it.Internal,
			Attachable: it.Attachable,
			EnableIPv6: it.EnableIPv6,
			Created:    it.Created,
			Subnet:     subnet,
			Gateway:    gw,
			IPRange:    ipRange,
			Containers: ctrs,
			Labels:     it.Labels,
			IsBuiltin:  isBuiltin,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsBuiltin != out[j].IsBuiltin {
			return !out[i].IsBuiltin // user networks first
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func BuildCreateNetworkCmd(req CreateNetworkRequest) (string, error) {
	if err := ValidateNetworkRef(req.Name); err != nil {
		return "", err
	}
	driver, err := ValidateNetworkDriver(req.Driver)
	if err != nil {
		return "", err
	}
	if err := ValidateCIDR(req.Subnet); err != nil {
		return "", err
	}
	if err := ValidateIP(req.Gateway); err != nil {
		return "", err
	}
	if err := ValidateCIDR(req.IPRange); err != nil {
		return "", err
	}
	args := []string{"docker", "network", "create", "--driver", ShellQuote(driver)}
	if strings.TrimSpace(req.Subnet) != "" {
		args = append(args, "--subnet", ShellQuote(strings.TrimSpace(req.Subnet)))
	}
	if strings.TrimSpace(req.Gateway) != "" {
		args = append(args, "--gateway", ShellQuote(strings.TrimSpace(req.Gateway)))
	}
	if strings.TrimSpace(req.IPRange) != "" {
		args = append(args, "--ip-range", ShellQuote(strings.TrimSpace(req.IPRange)))
	}
	if req.Internal {
		args = append(args, "--internal")
	}
	if req.Attachable {
		args = append(args, "--attachable")
	}
	args = append(args, ShellQuote(strings.TrimSpace(req.Name)))
	return `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; ` + strings.Join(args, " "), nil
}

func (m *Manager) CreateNetwork(ctx context.Context, host *model.Host, req CreateNetworkRequest) (string, error) {
	cmd, err := BuildCreateNetworkCmd(req)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stdout, stderr, code, err := m.sshMgr.ExecOutputWithSudo(cctx, host, cmd, req.UseSudo)
	if err != nil || code != 0 {
		return "", fmt.Errorf("create network failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(stdout), nil
}

func (m *Manager) RemoveNetwork(ctx context.Context, host *model.Host, name string, useSudo bool) error {
	if err := ValidateNetworkRef(name); err != nil {
		return err
	}
	n := strings.TrimSpace(name)
	if n == "bridge" || n == "host" || n == "none" {
		return fmt.Errorf("cannot remove built-in docker network %q", n)
	}
	cmd := fmt.Sprintf(`export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker network rm %s`, ShellQuote(n))
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(rctx, host, cmd, useSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("remove network failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (m *Manager) PruneNetworks(ctx context.Context, host *model.Host, useSudo bool) (string, error) {
	cmd := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; docker network prune -f`
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stdout, stderr, code, err := m.sshMgr.ExecOutputWithSudo(pctx, host, cmd, useSudo)
	if err != nil || code != 0 {
		return "", fmt.Errorf("prune networks failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return strings.TrimSpace(stdout), nil
}

func (m *Manager) ConnectContainerNetwork(ctx context.Context, host *model.Host, netName string, req NetworkContainerReq) error {
	if err := ValidateNetworkRef(netName); err != nil {
		return err
	}
	if err := ValidateContainerRef(req.Container); err != nil {
		return err
	}
	if err := ValidateIP(req.IPv4); err != nil {
		return err
	}
	args := []string{"docker", "network", "connect"}
	if strings.TrimSpace(req.IPv4) != "" {
		args = append(args, "--ip", ShellQuote(strings.TrimSpace(req.IPv4)))
	}
	args = append(args, ShellQuote(strings.TrimSpace(netName)), ShellQuote(strings.TrimSpace(req.Container)))
	cmd := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; ` + strings.Join(args, " ")
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(cctx, host, cmd, req.UseSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("connect network failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

func (m *Manager) DisconnectContainerNetwork(ctx context.Context, host *model.Host, netName string, req NetworkContainerReq) error {
	if err := ValidateNetworkRef(netName); err != nil {
		return err
	}
	if err := ValidateContainerRef(req.Container); err != nil {
		return err
	}
	args := []string{"docker", "network", "disconnect"}
	if req.Force {
		args = append(args, "-f")
	}
	args = append(args, ShellQuote(strings.TrimSpace(netName)), ShellQuote(strings.TrimSpace(req.Container)))
	cmd := `export PATH="$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"; ` + strings.Join(args, " ")
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, stderr, code, err := m.sshMgr.ExecOutputWithSudo(dctx, host, cmd, req.UseSudo)
	if err != nil || code != 0 {
		return fmt.Errorf("disconnect network failed: %v (%s)", err, strings.TrimSpace(stderr))
	}
	return nil
}
