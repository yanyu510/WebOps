package sshmgr

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"webops/internal/crypto"
	"webops/internal/model"
)

type KeyDistributeResult struct {
	HostID        string `json:"hostId"`
	HostName      string `json:"hostName"`
	HostAddr      string `json:"hostAddr"`
	Success       bool   `json:"success"`
	SwitchedToKey bool   `json:"switchedToKey"`
	Message       string `json:"message"`
	Error         string `json:"error,omitempty"`
}

// DistributePublicKey installs key.PublicKey into ~/.ssh/authorized_keys across multiple hosts idempotently.
func (m *Manager) DistributePublicKey(
	ctx context.Context,
	key *model.SSHKey,
	hosts []*model.Host,
	switchHostAuth bool,
) []KeyDistributeResult {
	results := make([]KeyDistributeResult, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	pubB64 := base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(key.PublicKey)))
	script := fmt.Sprintf(`set -e
mkdir -p ~/.ssh && chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
PUBKEY=$(printf '%%s' %s | base64 -d)
if ! grep -Fqx "$PUBKEY" ~/.ssh/authorized_keys 2>/dev/null; then
  printf '%%s\n' "$PUBKEY" >> ~/.ssh/authorized_keys
  echo "ADDED"
else
  echo "EXISTS"
fi`, shellQuote(pubB64))

	for i, host := range hosts {
		wg.Add(1)
		go func(idx int, h *model.Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := KeyDistributeResult{
				HostID:   h.ID,
				HostName: h.Name,
				HostAddr: fmt.Sprintf("%s:%d", h.Host, h.Port),
			}

			tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()

			out, stderr, code, err := m.ExecOutput(tctx, h, script)
			if err != nil || code != 0 {
				res.Success = false
				res.Error = strings.TrimSpace(fmt.Sprintf("%v %s", err, stderr))
				results[idx] = res
				return
			}

			res.Success = true
			if strings.Contains(out, "ADDED") {
				res.Message = "公钥已写入 authorized_keys"
			} else {
				res.Message = "公钥已存在（跳过重复写入）"
			}

			if switchHostAuth {
				// Test key-based login before switching permanently
				testHost := *h
				testHost.AuthType = "key"
				testHost.SSHKeyID = key.ID
				testHost.PasswordEnc = ""
				verifyCtx, vcancel := context.WithTimeout(ctx, 12*time.Second)
				client, dialErr := m.dial(verifyCtx, &testHost)
				vcancel()
				if dialErr == nil {
					_ = client.Close()
					if uerr := m.store.UpdateHostAuthToKey(h.ID, key.ID); uerr == nil {
						m.Invalidate(h.ID)
						res.SwitchedToKey = true
						res.Message += "，已验证并切换为密钥认证"
					}
				} else {
					res.Message += fmt.Sprintf("（密钥验证失败未切换认证: %v）", dialErr)
				}
			}

			results[idx] = res
		}(i, host)
	}

	wg.Wait()
	return results
}

type ClusterMeshOptions struct {
	SyncEtcHosts   bool `json:"syncEtcHosts"`
	ConfigureSSH   bool `json:"configureSsh"`
	VerifyPairwise bool `json:"verifyPairwise"`
}

type MeshNodeReport struct {
	HostID   string `json:"hostId"`
	HostName string `json:"hostName"`
	HostAddr string `json:"hostAddr"`
	Success  bool   `json:"success"`
	Steps    string `json:"steps"`
	Error    string `json:"error,omitempty"`
}

type MeshVerifyCell struct {
	FromHostID string `json:"fromHostId"`
	FromName   string `json:"fromName"`
	ToHostID   string `json:"toHostId"`
	ToName     string `json:"toName"`
	Success    bool   `json:"success"`
	Output     string `json:"output,omitempty"`
}

type ClusterMeshResult struct {
	KeyFingerprint string           `json:"keyFingerprint"`
	NodeReports    []MeshNodeReport `json:"nodeReports"`
	VerifyMatrix   []MeshVerifyCell `json:"verifyMatrix,omitempty"`
}

// SetupClusterMesh configures full-mesh all-to-all passwordless SSH across selected cluster hosts.
func (m *Manager) SetupClusterMesh(
	ctx context.Context,
	hosts []*model.Host,
	opts ClusterMeshOptions,
) (*ClusterMeshResult, error) {
	if len(hosts) < 2 {
		return nil, fmt.Errorf("at least 2 hosts are required for cluster SSH mesh setup")
	}

	// Generate a dedicated Ed25519 cluster mesh keypair so every node can seamlessly SSH into every other node
	meshKey, err := crypto.GenerateSSHKeyPair("ed25519", "webops-cluster-mesh")
	if err != nil {
		return nil, err
	}

	privB64 := base64.StdEncoding.EncodeToString([]byte(meshKey.PrivateKey))
	pubB64 := base64.StdEncoding.EncodeToString([]byte(meshKey.PublicKey))

	// Build /etc/hosts block if requested
	var hostsEntries strings.Builder
	hostsEntries.WriteString("# BEGIN WEBOPS CLUSTER\n")
	for _, h := range hosts {
		safeName := sanitizeHostname(h.Name)
		safeHost := sanitizeSSHConfigToken(h.Host)
		if safeHost == "" {
			continue
		}
		hostsEntries.WriteString(fmt.Sprintf("%s %s\n", safeHost, safeName))
	}
	hostsEntries.WriteString("# END WEBOPS CLUSTER\n")
	hostsBlockB64 := base64.StdEncoding.EncodeToString([]byte(hostsEntries.String()))

	// Build ~/.ssh/config block if requested
	var sshCfg strings.Builder
	sshCfg.WriteString("# BEGIN WEBOPS CLUSTER\n")
	for _, h := range hosts {
		safeName := sanitizeHostname(h.Name)
		safeHost := sanitizeSSHConfigToken(h.Host)
		safeUser := sanitizeSSHConfigToken(h.Username)
		if safeHost == "" || safeUser == "" {
			continue
		}
		sshCfg.WriteString(fmt.Sprintf("Host %s %s\n  HostName %s\n  Port %d\n  User %s\n  IdentityFile ~/.ssh/id_ed25519_webops_mesh\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n\n",
			safeName, safeHost, safeHost, h.Port, safeUser))
	}
	sshCfg.WriteString("# END WEBOPS CLUSTER\n")
	sshCfgB64 := base64.StdEncoding.EncodeToString([]byte(sshCfg.String()))

	setupScript := fmt.Sprintf(`set -e
mkdir -p ~/.ssh && chmod 700 ~/.ssh
printf '%%s' %s | base64 -d > ~/.ssh/id_ed25519_webops_mesh
chmod 600 ~/.ssh/id_ed25519_webops_mesh
printf '%%s' %s | base64 -d > ~/.ssh/id_ed25519_webops_mesh.pub
chmod 644 ~/.ssh/id_ed25519_webops_mesh.pub
touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
PUBKEY=$(cat ~/.ssh/id_ed25519_webops_mesh.pub)
if ! grep -Fqx "$PUBKEY" ~/.ssh/authorized_keys 2>/dev/null; then
  printf '%%s\n' "$PUBKEY" >> ~/.ssh/authorized_keys
fi
echo "KEY_OK"
`, shellQuote(privB64), shellQuote(pubB64))

	if opts.ConfigureSSH {
		setupScript += fmt.Sprintf(`
touch ~/.ssh/config && chmod 600 ~/.ssh/config
awk '/^# BEGIN WEBOPS CLUSTER$/{skip=1;next} /^# END WEBOPS CLUSTER$/{skip=0;next} !skip{print}' ~/.ssh/config > ~/.ssh/config.tmp && mv ~/.ssh/config.tmp ~/.ssh/config
printf '%%s' %s | base64 -d >> ~/.ssh/config
chmod 600 ~/.ssh/config
echo "SSH_CONFIG_OK"
`, shellQuote(sshCfgB64))
	}

	if opts.SyncEtcHosts {
		setupScript += fmt.Sprintf(`
TMP_HOSTS=$(umask 077 && mktemp /tmp/.webops-hosts-XXXXXX)
trap 'rm -f "$TMP_HOSTS"' EXIT INT TERM
awk '/^# BEGIN WEBOPS CLUSTER$/{skip=1;next} /^# END WEBOPS CLUSTER$/{skip=0;next} !skip{print}' /etc/hosts > "$TMP_HOSTS"
printf '%%s' %s | base64 -d >> "$TMP_HOSTS"
if [ -w /etc/hosts ]; then
  cat "$TMP_HOSTS" > /etc/hosts && rm -f "$TMP_HOSTS"
  echo "ETC_HOSTS_OK"
elif command -v sudo >/dev/null 2>&1 && sudo tee /etc/hosts < "$TMP_HOSTS" >/dev/null 2>&1; then
  rm -f "$TMP_HOSTS"
  echo "ETC_HOSTS_OK_SUDO"
else
  rm -f "$TMP_HOSTS"
  echo "ETC_HOSTS_SKIPPED_NO_PERM"
fi
`, shellQuote(hostsBlockB64))
	}

	result := &ClusterMeshResult{
		KeyFingerprint: meshKey.Fingerprint,
		NodeReports:    make([]MeshNodeReport, len(hosts)),
	}

	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		go func(idx int, host *model.Host) {
			defer wg.Done()
			tctx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			out, stderr, code, execErr := m.ExecOutputWithSudo(tctx, host, setupScript, false)
			rep := MeshNodeReport{
				HostID:   host.ID,
				HostName: host.Name,
				HostAddr: fmt.Sprintf("%s:%d", host.Host, host.Port),
				Steps:    strings.TrimSpace(out),
			}
			if execErr != nil || code != 0 {
				rep.Success = false
				rep.Error = strings.TrimSpace(fmt.Sprintf("%v %s", execErr, stderr))
			} else {
				rep.Success = true
			}
			result.NodeReports[idx] = rep
		}(i, h)
	}
	wg.Wait()

	// Optional pairwise verification (up to 6x6 matrix to stay fast)
	if opts.VerifyPairwise && len(hosts) <= 8 {
		var vmu sync.Mutex
		var vwg sync.WaitGroup
		for _, src := range hosts {
			for _, dst := range hosts {
				if src.ID == dst.ID {
					continue
				}
				vwg.Add(1)
				go func(from, to *model.Host) {
					defer vwg.Done()
					tctx, cancel := context.WithTimeout(ctx, 12*time.Second)
					defer cancel()
					verifyCmd := fmt.Sprintf(
						"ssh -i ~/.ssh/id_ed25519_webops_mesh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p %d %s@%s hostname",
						to.Port, shellQuote(to.Username), shellQuote(to.Host),
					)
					out, stderr, code, vErr := m.ExecOutput(tctx, from, verifyCmd)
					cell := MeshVerifyCell{
						FromHostID: from.ID,
						FromName:   from.Name,
						ToHostID:   to.ID,
						ToName:     to.Name,
						Success:    vErr == nil && code == 0,
						Output:     strings.TrimSpace(out + " " + stderr),
					}
					vmu.Lock()
					result.VerifyMatrix = append(result.VerifyMatrix, cell)
					vmu.Unlock()
				}(src, dst)
			}
		}
		vwg.Wait()
	}

	return result, nil
}

func sanitizeHostname(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "node"
	}
	return out
}

func sanitizeSSHConfigToken(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' || r == ':' {
			b.WriteRune(r)
		}
	}
	return strings.TrimLeft(b.String(), "-")
}
