package api

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

func TestParseSSHDConfigPorts(t *testing.T) {
	cfg := `
# Commented Port 9999
Port 2222
Port 22
Match User backup
    Port 3333
`
	ports := ParseSSHDConfigPorts(cfg)
	if len(ports) != 2 || ports[0] != 2222 || ports[1] != 22 {
		t.Fatalf("unexpected parsed sshd ports: %v", ports)
	}
}

func TestInstallLocalAuthorizedKeyAndEnrollIdempotency(t *testing.T) {
	fakeHome := t.TempDir()
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForWebOpsLocalEnroll test@host"

	// First install
	if err := InstallLocalAuthorizedKey(fakeHome, pub); err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	// Second install must be idempotent (no duplicate line)
	if err := InstallLocalAuthorizedKey(fakeHome, pub); err != nil {
		t.Fatalf("second install failed: %v", err)
	}

	authPath := filepath.Join(fakeHome, ".ssh", "authorized_keys")
	data, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "webops-local") {
		t.Fatalf("expected exactly 1 authorized_keys line with webops-local comment, got %q", string(data))
	}

	// Symlinked authorized_keys must be refused
	symHome := t.TempDir()
	_ = os.MkdirAll(filepath.Join(symHome, ".ssh"), 0700)
	_ = os.Symlink("/etc/hosts", filepath.Join(symHome, ".ssh", "authorized_keys"))
	if err := InstallLocalAuthorizedKey(symHome, pub); err == nil {
		t.Fatal("expected symlinked authorized_keys to be refused")
	}

	// Test enrollLocalHost creates key + host once, and re-enrolling reuses existing host without duplication
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr: ":0",
		DataDir:    dir,
		DevMode:    true,
		JWTSecret:  []byte("test-jwt-secret-32-bytes-long!!!"),
		MasterKey:  bytes.Repeat([]byte{5}, 32),
	}
	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	defer store.Close()

	sshM := sshmgr.NewManager(store, vault)
	defer sshM.Close()
	mon := monitor.NewScheduler(store, monitor.NewSSHCollector(sshM), 0, 0)
	srv := NewServer(cfg, store, vault, sshM, mon)

	res1, err := srv.enrollLocalHost(context.Background(), "en", enrollLocalOpts{
		Port:            2222,
		HomeDirOverride: fakeHome,
		SkipSSHTest:     true,
	})
	if err != nil {
		t.Fatalf("enroll 1 failed: %v", err)
	}
	if res1.AlreadyExists || res1.Host.Host != "127.0.0.1" || res1.Host.Port != 2222 || res1.Host.AuthType != "key" {
		t.Fatalf("unexpected enroll 1 result: %+v", res1)
	}

	res2, err := srv.enrollLocalHost(context.Background(), "en", enrollLocalOpts{
		Port:            2222,
		HomeDirOverride: fakeHome,
		SkipSSHTest:     true,
	})
	if err != nil {
		t.Fatalf("enroll 2 failed: %v", err)
	}
	if !res2.AlreadyExists || res2.Host.ID != res1.Host.ID {
		t.Fatalf("expected second enroll to reuse existing host %s, got %+v", res1.Host.ID, res2)
	}
}
