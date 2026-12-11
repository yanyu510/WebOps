package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

type enrollLocalOpts struct {
	ClusterID       string
	SSHKey          *model.SSHKey
	Port            int
	Name            string
	HomeDirOverride string
	SkipSSHTest     bool
}

type enrollLocalResult struct {
	Host          *model.Host        `json:"host"`
	SSHKey        *model.SSHKey      `json:"sshKey,omitempty"`
	AlreadyExists bool               `json:"alreadyExists"`
	TestResult    *sshmgr.TestResult `json:"testResult,omitempty"`
	Warning       string             `json:"warning,omitempty"`
}

func currentLocalUser() (username, homeDir string) {
	if u, err := user.Current(); err == nil && u != nil {
		username = strings.TrimSpace(u.Username)
		homeDir = strings.TrimSpace(u.HomeDir)
	}
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	if username == "" {
		username = strings.TrimSpace(os.Getenv("USER"))
	}
	if username == "" {
		username = "root"
	}
	return username, homeDir
}

// ParseSSHDConfigPorts extracts active Port directives from sshd_config text (stopping at Match blocks).
func ParseSSHDConfigPorts(content string) []int {
	var ports []int
	seen := make(map[int]bool)
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "Match") {
			break
		}
		if strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	return ports
}

// DetectLocalSSHPort detects the local sshd listening port from sshd_config and quick loopback TCP probes.
func DetectLocalSSHPort() (port int, listening bool) {
	var candidates []int
	seen := make(map[int]bool)
	addCand := func(p int) {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			candidates = append(candidates, p)
		}
	}

	if data, err := os.ReadFile("/etc/ssh/sshd_config"); err == nil {
		for _, p := range ParseSSHDConfigPorts(string(data)) {
			addCand(p)
		}
	}
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		for _, path := range matches {
			if data, err := os.ReadFile(path); err == nil {
				for _, p := range ParseSSHDConfigPorts(string(data)) {
					addCand(p)
				}
			}
		}
	}
	addCand(22)

	for _, p := range candidates {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 350*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return p, true
		}
	}
	return candidates[0], false
}

// InstallLocalAuthorizedKey idempotently appends pubKey into <homeDir>/.ssh/authorized_keys with safe permissions.
func InstallLocalAuthorizedKey(homeDir, pubKey string) error {
	pubKey = strings.TrimSpace(pubKey)
	if homeDir == "" {
		return fmt.Errorf("cannot determine home directory for local SSH authorization")
	}
	if pubKey == "" {
		return fmt.Errorf("public key is empty")
	}
	fields := strings.Fields(pubKey)
	if len(fields) < 2 {
		return fmt.Errorf("invalid SSH public key format")
	}
	keyCore := fields[0] + " " + fields[1]

	sshDir := filepath.Join(homeDir, ".ssh")
	if fi, lerr := os.Lstat(sshDir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to use symlinked %s directory", sshDir)
	}
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return fmt.Errorf("create %s: %w", sshDir, err)
	}
	_ = os.Chmod(sshDir, 0700)

	authPath := filepath.Join(sshDir, "authorized_keys")
	if fi, lerr := os.Lstat(authPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to modify symlinked %s", authPath)
	}
	existing, err := os.ReadFile(authPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", authPath, err)
	}

	for _, line := range strings.Split(string(existing), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(t, keyCore) {
			_ = os.Chmod(authPath, 0600)
			return nil
		}
	}

	var toAppend strings.Builder
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		toAppend.WriteByte('\n')
	}
	toAppend.WriteString(keyCore)
	toAppend.WriteString(" webops-local\n")

	f, err := os.OpenFile(authPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("open %s: %w", authPath, err)
	}
	_, writeErr := f.WriteString(toAppend.String())
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write %s: %w", authPath, writeErr)
	}
	if closeErr != nil {
		return closeErr
	}
	_ = os.Chmod(authPath, 0600)
	return nil
}

func (s *Server) ensureDefaultSSHKey() (*model.SSHKey, error) {
	keys, err := s.store.ListSSHKeys()
	if err == nil && len(keys) > 0 {
		for _, k := range keys {
			if k.Name == "webops-default-ed25519" {
				return k, nil
			}
		}
		return keys[0], nil
	}
	kp, err := crypto.GenerateSSHKeyPair("ed25519", "webops-default")
	if err != nil {
		return nil, err
	}
	encPriv, err := s.vault.Encrypt(kp.PrivateKey)
	if err != nil {
		return nil, err
	}
	k := &model.SSHKey{
		ID:            uuid.NewString(),
		Name:          "webops-default-ed25519",
		KeyType:       kp.KeyType,
		PublicKey:     kp.PublicKey,
		PrivateKeyEnc: encPriv,
		Fingerprint:   kp.Fingerprint,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.store.CreateSSHKey(k); err != nil {
		return nil, err
	}
	return k, nil
}

func (s *Server) enrollLocalHost(ctx context.Context, lang string, opts enrollLocalOpts) (*enrollLocalResult, error) {
	username, homeDir := currentLocalUser()
	if opts.HomeDirOverride != "" {
		homeDir = opts.HomeDirOverride
	}

	key := opts.SSHKey
	if key == nil {
		var err error
		key, err = s.ensureDefaultSSHKey()
		if err != nil {
			return nil, fmt.Errorf("prepare SSH key: %w", err)
		}
	}

	if err := InstallLocalAuthorizedKey(homeDir, key.PublicKey); err != nil {
		return nil, err
	}

	port := opts.Port
	if port <= 0 {
		port, _ = DetectLocalSSHPort()
	}

	clusterID := strings.TrimSpace(opts.ClusterID)
	if clusterID == "" {
		if clusters, err := s.store.ListClusters(); err == nil && len(clusters) > 0 {
			clusterID = clusters[0].ID
		}
	}

	hostName := strings.TrimSpace(opts.Name)
	if hostName == "" {
		hn, _ := os.Hostname()
		hn = strings.TrimSpace(hn)
		if hn == "" {
			hn = "control-node"
		}
		hostName = hn + " (Local)"
	}

	// Check if local host already exists
	var targetHost *model.Host
	alreadyExists := false
	if hosts, err := s.store.ListHosts(""); err == nil {
		for _, h := range hosts {
			if (h.Host == "127.0.0.1" || h.Host == "localhost") && h.Port == port && h.Username == username {
				targetHost = h
				alreadyExists = true
				break
			}
		}
	}

	if targetHost != nil {
		targetHost.AuthType = "key"
		targetHost.SSHKeyID = key.ID
		if targetHost.ClusterID == "" && clusterID != "" {
			targetHost.ClusterID = clusterID
		}
		_ = s.store.UpdateHost(targetHost)
	} else {
		targetHost = &model.Host{
			ID:        uuid.NewString(),
			ClusterID: clusterID,
			Name:      hostName,
			Host:      "127.0.0.1",
			Port:      port,
			Username:  username,
			AuthType:  "key",
			SSHKeyID:  key.ID,
			Tags:      []string{"control-node", "local"},
			Status:    "unknown",
			CreatedAt: time.Now().UTC(),
		}
		if err := s.store.CreateHost(targetHost); err != nil {
			return nil, fmt.Errorf("create local host: %w", err)
		}
	}

	res := &enrollLocalResult{
		Host:          targetHost,
		SSHKey:        key,
		AlreadyExists: alreadyExists,
	}

	if !opts.SkipSSHTest {
		tctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		testRes := s.sshMgr.TestConnection(tctx, targetHost)
		cancel()
		res.TestResult = testRes
		if refreshed, err := s.store.GetHost(targetHost.ID); err == nil {
			res.Host = refreshed
		}
		if testRes != nil && !testRes.Success {
			res.Warning = i18n.L(
				lang,
				fmt.Sprintf("已添加本机记录并写入公钥，但 SSH 连通测试未通过（127.0.0.1:%d）：%s。请确认本机 sshd 已启动且允许公钥认证。", port, testRes.Error),
				fmt.Sprintf("Local host added and public key authorized, but SSH test failed on 127.0.0.1:%d: %s. Ensure sshd is running with PubkeyAuthentication enabled.", port, testRes.Error),
			)
		} else if s.monitor != nil {
			s.monitor.TriggerNow()
		}
	}

	return res, nil
}

func (s *Server) handleEnrollLocalHost(c *gin.Context) {
	var req struct {
		ClusterID string `json:"clusterId"`
		Port      int    `json:"port"`
		Name      string `json:"name"`
	}
	_ = c.ShouldBindJSON(&req)
	if req.Port < 0 || req.Port > 65535 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid SSH port"})
		return
	}
	if len(req.Name) > 120 || strings.ContainsAny(req.Name, "\r\n\x00") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid host name"})
		return
	}

	res, err := s.enrollLocalHost(c.Request.Context(), reqLang(c), enrollLocalOpts{
		ClusterID: req.ClusterID,
		Port:      req.Port,
		Name:      req.Name,
	})
	if err != nil {
		s.recordAudit(c, "host.enroll_local", "host", "127.0.0.1", gin.H{"error": err.Error()}, "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "host.enroll_local", "host", fmt.Sprintf("%s (127.0.0.1:%d)", res.Host.Name, res.Host.Port), gin.H{
		"alreadyExists": res.AlreadyExists,
		"online":        res.TestResult != nil && res.TestResult.Success,
	}, "success")
	c.JSON(http.StatusOK, res)
}
