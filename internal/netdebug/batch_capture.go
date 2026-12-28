package netdebug

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/google/uuid"

	"webops/internal/model"
)

// InspectBatchTargets concurrently probes multiple hosts for interfaces, running Docker/Podman containers,
// capture engine readiness, and sudo availability so the UI can render a unified multi-host/container picker.
func (m *Manager) InspectBatchTargets(ctx context.Context, hosts []*model.Host, lang string) []BatchHostTarget {
	if len(hosts) == 0 {
		return []BatchHostTarget{}
	}
	if len(hosts) > 24 {
		hosts = hosts[:24]
	}

	results := make([]BatchHostTarget, len(hosts))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup

	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host *model.Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			defSudo := strings.TrimSpace(host.Username) == "root" || host.PasswordEnc != ""
			item := BatchHostTarget{
				HostID:         host.ID,
				HostName:       host.Name,
				HostAddr:       host.Host,
				ClusterID:      host.ClusterID,
				Status:         host.Status,
				DefaultUseSudo: defSudo,
				Interfaces:     []string{"any"},
				Containers:     []ContainerNetTarget{},
			}
			rep, err := m.InspectHostTools(ctx, host, lang, defSudo)
			if err != nil {
				item.Error = err.Error()
				results[idx] = item
				return
			}
			item.Arch = rep.Arch
			item.GoHelperAvailable = rep.GoHelperAvailable
			item.CaptureEngine = rep.CaptureEngine
			item.IsRoot = rep.IsRoot
			item.CanSudo = rep.CanSudo
			item.SudoError = rep.SudoError
			item.DefaultUseSudo = rep.IsRoot || rep.CanSudo
			if len(rep.Interfaces) > 0 {
				item.Interfaces = rep.Interfaces
			}
			if rep.Containers != nil {
				item.Containers = rep.Containers
			}
			results[idx] = item
		}(i, h)
	}
	wg.Wait()
	return results
}

// StartBatchCapture starts multiple host and/or container captures concurrently in parallel
// so timestamps across distributed nodes align closely. Partial failures do not abort healthy targets.
func (m *Manager) StartBatchCapture(
	ctx context.Context,
	hostMap map[string]*model.Host,
	req BatchStartCaptureRequest,
	username, lang string,
) (*BatchStartCaptureResult, error) {
	if len(req.Targets) == 0 {
		return nil, fmt.Errorf("at least one capture target is required")
	}
	if len(req.Targets) > 9 {
		return nil, fmt.Errorf("maximum 9 concurrent split-pane capture targets allowed")
	}

	batchID := uuid.NewString()[:8]
	items := make([]BatchStartCaptureItem, len(req.Targets))
	var wg sync.WaitGroup

	for i, spec := range req.Targets {
		wg.Add(1)
		go func(idx int, target BatchCaptureTargetSpec) {
			defer wg.Done()
			item := BatchStartCaptureItem{Target: target}
			host, ok := hostMap[target.HostID]
			if !ok || host == nil {
				item.Error = fmt.Sprintf("host %q not found", target.HostID)
				items[idx] = item
				return
			}

			bpf := strings.TrimSpace(target.BPF)
			if bpf == "" {
				bpf = strings.TrimSpace(req.BPF)
			}
			iface := strings.TrimSpace(target.Interface)
			if iface == "" {
				iface = "any"
			}
			useSudoVal := strings.TrimSpace(host.Username) == "root" || host.PasswordEnc != ""
			if target.UseSudo != nil {
				useSudoVal = *target.UseSudo
			}
			useSudo := useSudoVal

			startReq := StartCaptureRequest{
				HostID:        host.ID,
				Name:          strings.TrimSpace(target.Name),
				Interface:     iface,
				ContainerName: strings.TrimSpace(target.ContainerName),
				ContainerRT:   strings.TrimSpace(target.ContainerRT),
				BPF:           bpf,
				Snaplen:       req.Snaplen,
				MaxPackets:    req.MaxPackets,
				MaxDurationS:  req.MaxDurationS,
				MaxBytesMB:    req.MaxBytesMB,
				ExcludeSSH:    req.ExcludeSSH,
				UseSudo:       &useSudo,
				Engine:        req.Engine,
			}

			rec, err := m.StartCapture(ctx, host, startReq, username, lang)
			if err != nil {
				item.Error = err.Error()
			} else {
				item.Capture = rec
			}
			items[idx] = item
		}(i, spec)
	}
	wg.Wait()

	started, failed := 0, 0
	for _, it := range items {
		if it.Capture != nil {
			started++
		} else {
			failed++
		}
	}

	return &BatchStartCaptureResult{
		BatchID: batchID,
		Started: started,
		Failed:  failed,
		Results: items,
	}, nil
}
