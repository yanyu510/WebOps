package sshmgr

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
)

// startMockSSHNode starts a real SSH + SFTP server bound to 127.0.0.1:0 backed by rootDir.
func startMockSSHNode(t *testing.T, nodeName, password, rootDir string) (host string, port int, cleanup func()) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == password {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSSHConn(conn, cfg, nodeName, rootDir)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", tcpAddr.Port, func() { _ = ln.Close() }
}

func handleMockSSHConn(raw net.Conn, cfg *ssh.ServerConfig, nodeName, rootDir string) {
	defer raw.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func(channel ssh.Channel, in <-chan *ssh.Request) {
			defer channel.Close()
			for req := range in {
				switch req.Type {
				case "exec":
					if len(req.Payload) < 4 {
						_ = req.Reply(false, nil)
						return
					}
					cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
					cmd := string(req.Payload[4 : 4+cmdLen])
					_ = req.Reply(true, nil)
					_, _ = fmt.Fprintf(channel, "node=%s cmd=%s\n", nodeName, strings.TrimSpace(cmd))
					exitPayload := make([]byte, 4)
					_, _ = channel.SendRequest("exit-status", false, exitPayload)
					return
				case "subsystem":
					if len(req.Payload) >= 4 {
						sLen := binary.BigEndian.Uint32(req.Payload[:4])
						sub := string(req.Payload[4 : 4+sLen])
						if sub == "sftp" {
							_ = req.Reply(true, nil)
							srv, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(rootDir))
							if err == nil {
								_ = srv.Serve()
								_ = srv.Close()
							}
							return
						}
					}
					_ = req.Reply(false, nil)
					return
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}(ch, requests)
	}
}

func TestMultiNodeBatchExecAndSyncUpload(t *testing.T) {
	dataDir := t.TempDir()
	store, err := db.Open(dataDir)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	vault, err := crypto.NewVault(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	mgr := NewManager(store, vault)
	defer mgr.Close()

	pwEnc, _ := vault.Encrypt("webops123")

	// Spin up 3 real mock SSH/SFTP nodes
	hosts := make([]*model.Host, 0, 3)
	nodeDirs := make([]string, 3)
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("node-%d", i+1)
		nd := t.TempDir()
		nodeDirs[i] = nd
		ip, port, stop := startMockSSHNode(t, name, "webops123", nd)
		defer stop()

		h := &model.Host{
			ID:          uuid.NewString(),
			Name:        name,
			Host:        ip,
			Port:        port,
			Username:    "root",
			AuthType:    "password",
			PasswordEnc: pwEnc,
			Status:      "unknown",
			CreatedAt:   time.Now().UTC(),
		}
		if err := store.CreateHost(h); err != nil {
			t.Fatalf("CreateHost: %v", err)
		}
		hosts = append(hosts, h)
	}

	// 1. Test concurrent Batch Execution across 3 nodes + TOFU fingerprint persistence
	taskHub := NewTaskHub()
	taskID := uuid.NewString()
	hrs := make([]model.TaskHostResult, 0, len(hosts))
	for _, h := range hosts {
		hrs = append(hrs, model.TaskHostResult{
			TaskID:   taskID,
			HostID:   h.ID,
			HostName: h.Name,
			HostAddr: fmt.Sprintf("%s:%d", h.Host, h.Port),
			Status:   "pending",
		})
	}
	task := &model.TaskRun{
		ID:          taskID,
		Name:        "cluster-echo",
		Command:     "echo hello-cluster",
		CreatedBy:   "admin",
		Status:      "running",
		TotalHosts:  3,
		StartedAt:   time.Now().UTC(),
		HostResults: hrs,
	}
	if err := store.CreateTaskRun(task); err != nil {
		t.Fatalf("CreateTaskRun: %v", err)
	}

	mgr.RunBatchTask(task, hosts, 3, 15, false, taskHub)

	finishedTask, err := store.GetTaskRun(taskID)
	if err != nil {
		t.Fatalf("GetTaskRun: %v", err)
	}
	if finishedTask.Status != "completed" || finishedTask.SuccessNum != 3 || finishedTask.FailedNum != 0 {
		for _, r := range finishedTask.HostResults {
			t.Logf("host=%s status=%s exit=%d err=%s out=%q", r.HostName, r.Status, r.ExitCode, r.Error, r.Output)
		}
		t.Fatalf("expected 3/3 task success, got status=%s success=%d failed=%d", finishedTask.Status, finishedTask.SuccessNum, finishedTask.FailedNum)
	}
	for _, r := range finishedTask.HostResults {
		if !strings.Contains(r.Output, "echo hello-cluster") {
			t.Fatalf("unexpected output for %s: %q", r.HostName, r.Output)
		}
	}

	// Verify TOFU recorded host fingerprints
	h0, _ := store.GetHost(hosts[0].ID)
	if !strings.HasPrefix(h0.HostKeyFingerprint, "SHA256:") {
		t.Fatalf("expected TOFU fingerprint recorded, got %q", h0.HostKeyFingerprint)
	}

	// 2. Test concurrent Multi-Machine Sync File Upload across all 3 nodes
	stagingDir := t.TempDir()
	stagedFile := filepath.Join(stagingDir, "cluster-config.yaml")
	payload := []byte("cluster: webops-ai\nreplicas: 3\n" + strings.Repeat("data-block-", 512))
	if err := os.WriteFile(stagedFile, payload, 0o600); err != nil {
		t.Fatalf("write staged file: %v", err)
	}

	transferHub := NewTransferHub()
	jobID := uuid.NewString()
	// Upload into each node's respective temp target directory via SFTP
	sharedTargetDir := filepath.Join(t.TempDir(), "deployed")
	tHrs := make([]model.TransferHostResult, 0, len(hosts))
	for _, h := range hosts {
		tHrs = append(tHrs, model.TransferHostResult{
			JobID:      jobID,
			HostID:     h.ID,
			HostName:   h.Name,
			HostAddr:   fmt.Sprintf("%s:%d", h.Host, h.Port),
			Status:     "pending",
			TotalBytes: int64(len(payload)),
			UpdatedAt:  time.Now().UTC(),
		})
	}
	job := &model.TransferJob{
		ID: jobID,
		Files: []model.TransferFileItem{
			{Name: "cluster-config.yaml", Size: int64(len(payload)), StagedPath: stagedFile},
		},
		TargetDir:      sharedTargetDir,
		ConflictPolicy: "overwrite",
		FileMode:       "0644",
		TotalBytes:     int64(len(payload)),
		Status:         "running",
		CreatedBy:      "admin",
		StagingDir:     stagingDir,
		CreatedAt:      time.Now().UTC(),
		HostResults:    tHrs,
	}
	if err := store.CreateTransferJob(job); err != nil {
		t.Fatalf("CreateTransferJob: %v", err)
	}

	evCh, unsub := transferHub.Subscribe(jobID)
	defer unsub()

	mgr.RunMultiHostUpload(job, hosts, 3, transferHub)

	// Drain hub events and ensure job_done was emitted
	gotDone := false
	for {
		select {
		case ev := <-evCh:
			if ev.Type == "job_done" && ev.JobStatus == "completed" {
				gotDone = true
			}
		default:
			goto doneDrain
		}
	}
doneDrain:
	if !gotDone {
		t.Fatal("expected job_done completed event from TransferHub")
	}

	finishedJob, err := store.GetTransferJob(jobID)
	if err != nil {
		t.Fatalf("GetTransferJob: %v", err)
	}
	if finishedJob.Status != "completed" {
		t.Fatalf("expected transfer job completed, got %s", finishedJob.Status)
	}
	for _, hr := range finishedJob.HostResults {
		if hr.Status != "success" || hr.SentBytes != int64(len(payload)) {
			t.Fatalf("host %s transfer mismatch: status=%s sent=%d err=%s", hr.HostName, hr.Status, hr.SentBytes, hr.Error)
		}
	}

	// Verify file content via SFTP ReadTextFile
	content, err := mgr.ReadTextFile(context.Background(), hosts[0], filepath.Join(sharedTargetDir, "cluster-config.yaml"), 1024*1024)
	if err != nil {
		t.Fatalf("ReadTextFile: %v", err)
	}
	if content != string(payload) {
		t.Fatalf("uploaded content mismatch: got %d bytes, want %d bytes", len(content), len(payload))
	}

	// 3. Test Ad-Hoc connection (before saving host) — success & wrong password failure
	adhocOK := mgr.TestAdHocConnection(context.Background(), &model.Host{
		Host:        hosts[0].Host,
		Port:        hosts[0].Port,
		Username:    "root",
		AuthType:    "password",
		PasswordEnc: pwEnc,
	})
	if !adhocOK.Success || !strings.HasPrefix(adhocOK.Fingerprint, "SHA256:") {
		t.Fatalf("expected ad-hoc test success with fingerprint, got %+v", adhocOK)
	}
	wrongEnc, _ := vault.Encrypt("wrong-pw")
	adhocFail := mgr.TestAdHocConnection(context.Background(), &model.Host{
		Host:        hosts[0].Host,
		Port:        hosts[0].Port,
		Username:    "root",
		AuthType:    "password",
		PasswordEnc: wrongEnc,
	})
	if adhocFail.Success || adhocFail.Error == "" {
		t.Fatalf("expected ad-hoc test failure with wrong password, got %+v", adhocFail)
	}
	_ = io.EOF
}

func TestPrepareSudoCommand(t *testing.T) {
	dataDir := t.TempDir()
	store, err := db.Open(dataDir)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	vault, _ := crypto.NewVault(bytes.Repeat([]byte{0x22}, 32))
	mgr := NewManager(store, vault)
	defer mgr.Close()

	secret := "My$ecret'Pass!123"
	pwEnc, _ := vault.Encrypt(secret)

	nonRootHost := &model.Host{Username: "ubuntu", PasswordEnc: pwEnc}
	rootHost := &model.Host{Username: "root", PasswordEnc: pwEnc}
	keyOnlyHost := &model.Host{Username: "ubuntu", AuthType: "key"}

	// 1. Root host should never be wrapped
	cmd, stdin := mgr.prepareSudoCommand(rootHost, "apt update", true)
	if cmd != "apt update" || stdin != "" {
		t.Fatalf("root host should not be wrapped: cmd=%q stdin=%q", cmd, stdin)
	}

	// 2. Non-root with useSudo=true wraps entire command & delivers password strictly via stdin (not cmd!)
	cmd, stdin = mgr.prepareSudoCommand(nonRootHost, "apt update", true)
	if strings.Contains(cmd, secret) {
		t.Fatal("sudo password must NEVER appear in wrapped command string")
	}
	if !strings.Contains(cmd, "SUDO_ASKPASS") || !strings.Contains(cmd, "command sudo -A sh -c") {
		t.Fatalf("expected SUDO_ASKPASS + sudo -A wrapper, got: %s", cmd)
	}
	if stdin != secret+"\n" {
		t.Fatalf("expected password on stdin, got %q", stdin)
	}

	// 3. Non-root with useSudo=false but inline `sudo` in script auto-injects SUDO_ASKPASS
	cmd, stdin = mgr.prepareSudoCommand(nonRootHost, "sudo systemctl restart nginx", false)
	if strings.Contains(cmd, secret) {
		t.Fatal("sudo password must NEVER appear in wrapped command string")
	}
	if !strings.Contains(cmd, "SUDO_ASKPASS") || stdin != secret+"\n" {
		t.Fatalf("expected inline sudo auto-injection, got cmd=%q stdin=%q", cmd, stdin)
	}

	// 4. Non-root without sudo in script and useSudo=false is untouched
	cmd, stdin = mgr.prepareSudoCommand(nonRootHost, "uptime", false)
	if cmd != "uptime" || stdin != "" {
		t.Fatalf("expected untouched command, got cmd=%q stdin=%q", cmd, stdin)
	}

	// 5. Key-only host with useSudo=true uses non-interactive sudo -n
	cmd, stdin = mgr.prepareSudoCommand(keyOnlyHost, "apt update", true)
	if !strings.Contains(cmd, "sudo -n sh -c") || stdin != "" {
		t.Fatalf("expected sudo -n for key-only host, got cmd=%q stdin=%q", cmd, stdin)
	}
}

func TestSanitizeArchiveSegment(t *testing.T) {
	cases := map[string]string{
		"":              "root",
		"/":             "root",
		".":             "root",
		"..":            "item",
		"logs/app:1":    "logs_app_1",
		"中文配置.yaml":     "中文配置.yaml",
		"gpu-node-01":   "gpu-node-01",
	}
	for in, want := range cases {
		if got := sanitizeArchiveSegment(in); got != want {
			t.Fatalf("sanitizeArchiveSegment(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildRelayPushScript(t *testing.T) {
	target := &model.Host{
		Name:     "worker-2",
		Host:     "10.0.0.12",
		Port:     2222,
		Username: "ops",
	}
	keyScript := buildRelayPushScript("key", target, "/opt/pkg.tar.gz", "/opt", "/opt/pkg.tar.gz.webops.part", 4096)
	if !strings.Contains(keyScript, "tail -c +4097") || !strings.Contains(keyScript, "trap 'rm -f") {
		t.Fatalf("unexpected key relay script: %s", keyScript)
	}
	pwScript := buildRelayPushScript("password", target, "/opt/pkg.tar.gz", "/opt", "/opt/pkg.tar.gz.webops.part", 0)
	if !strings.Contains(pwScript, "SSH_ASKPASS") || !strings.Contains(pwScript, "tail -c +1") || !strings.Contains(pwScript, "trap 'rm -f") {
		t.Fatalf("unexpected password relay script: %s", pwScript)
	}
}
