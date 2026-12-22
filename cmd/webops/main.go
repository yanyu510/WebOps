package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"webops/internal/api"
	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

var (
	version   = "dev"
	commit    = "none"
	buildTime = "unknown"
)

func main() {
	listen := flag.String("listen", "", "HTTP/HTTPS listen address (default :8080 or WEBOPS_LISTEN)")
	basePath := flag.String("base-path", "", "Optional URL prefix when behind a reverse proxy (e.g. /webops or WEBOPS_BASE_PATH)")
	dataDir := flag.String("data-dir", "", "Data directory path (default ./data or WEBOPS_DATA_DIR)")
	devMode := flag.Bool("dev", false, "Run in development mode without embedded frontend")
	tlsFlag := flag.Bool("tls", true, "Enable HTTPS with auto-generated self-signed certificate (default true)")
	tlsCert := flag.String("tls-cert", "", "Custom TLS certificate file path (optional)")
	tlsKey := flag.String("tls-key", "", "Custom TLS private key file path (optional)")
	showVersion := flag.Bool("version", false, "Print version information and exit")
	resetMFA := flag.String("reset-mfa", "", "Disable 2FA & Passkey-only restriction and revoke active sessions for the given username, then exit")
	resetPassword := flag.String("reset-password", "", "Reset password and revoke active sessions for the given username, then exit")
	newPassword := flag.String("new-password", "", "Optional new password for --reset-password (auto-generates a strong random password if omitted)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("webops %s (commit: %s, built: %s)\n", version, commit, buildTime)
		return
	}

	cfg, err := config.Load(*listen, *dataDir, *devMode)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	// Apply explicit CLI flag overrides
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "base-path":
			cfg.BasePath = config.NormalizeBasePath(*basePath)
		case "tls":
			cfg.TLSEnabled = *tlsFlag
		case "tls-cert":
			cfg.TLSCertFile = *tlsCert
		case "tls-key":
			cfg.TLSKeyFile = *tlsKey
		}
	})

	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		log.Fatalf("init vault: %v", err)
	}

	store, err := db.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer store.Close()

	if targetUser := strings.TrimSpace(*resetMFA); targetUser != "" {
		u, err := store.GetUserByUsername(targetUser)
		if err != nil {
			log.Fatalf("reset-mfa: user %q not found: %v", targetUser, err)
		}
		if _, err := store.DisableUserTOTP(u.ID); err != nil {
			log.Fatalf("reset-mfa: failed to disable 2FA for %q: %v", targetUser, err)
		}
		if _, err := store.SetUserPasskeyOnly(u.ID, false); err != nil {
			log.Fatalf("reset-mfa: failed to disable passkey-only mode for %q: %v", targetUser, err)
		}
		_ = store.RevokeAllUserRefreshSessions(u.ID)
		log.Printf("2FA and Passkey-only login restriction have been disabled, and all active sessions revoked for user %q.", u.Username)
		return
	}

	if targetUser := strings.TrimSpace(*resetPassword); targetUser != "" {
		u, err := store.GetUserByUsername(targetUser)
		if err != nil {
			log.Fatalf("reset-password: user %q not found: %v", targetUser, err)
		}
		pw := *newPassword
		generated := false
		if pw == "" {
			pw, err = generateStrongPassword(16)
			if err != nil {
				log.Fatalf("reset-password: generate password: %v", err)
			}
			generated = true
		} else if issue := crypto.ValidatePasswordStrength(pw, u.Username); issue != crypto.PasswordOK {
			log.Fatalf("reset-password: new password does not meet strength policy (%s)", issue)
		}
		hash, err := crypto.HashPassword(pw)
		if err != nil {
			log.Fatalf("reset-password: hash password: %v", err)
		}
		if _, err := store.UpdateUserPassword(u.ID, hash); err != nil {
			log.Fatalf("reset-password: update database: %v", err)
		}
		_ = store.RevokeAllUserRefreshSessions(u.ID)
		if generated {
			fmt.Printf("Password reset for user %q.\nNew temporary password: %s\nAll previous sessions have been revoked. Please sign in and change it in Account Security.\n", u.Username, pw)
		} else {
			fmt.Printf("Password updated and all previous sessions revoked for user %q.\n", u.Username)
		}
		return
	}

	sshManager := sshmgr.NewManager(store, vault)
	defer sshManager.Close()

	collector := monitor.NewSSHCollector(sshManager)
	monScheduler := monitor.NewScheduler(store, collector, cfg.MonitorInterval, cfg.MetricRetention)
	monScheduler.Start()
	defer monScheduler.Stop()

	srv := api.NewServer(cfg, store, vault, sshManager, monScheduler)
	srv.StartBackgroundAI()
	defer srv.Close()
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB
		ErrorLog:          log.New(&tlsNoiseFilterWriter{dst: os.Stderr}, "", log.LstdFlags),
	}

	var certFile, keyFile string
	if cfg.TLSEnabled {
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			certFile, keyFile = cfg.TLSCertFile, cfg.TLSKeyFile
		} else {
			var generated bool
			certFile, keyFile, generated, err = crypto.EnsureSelfSignedCert(cfg.DataDir)
			if err != nil {
				log.Fatalf("init self-signed TLS cert: %v", err)
			}
			if generated {
				log.Printf("Generated self-signed TLS certificate at %s", certFile)
			}
		}
		httpServer.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Modern AEAD suites only for TLS 1.2 (TLS 1.3 suites and post-quantum X25519MLKEM768 remain Go defaults)
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
		}
	}

	go func() {
		displayAddr := cfg.ListenAddr
		if len(displayAddr) > 0 && displayAddr[0] == ':' {
			displayAddr = "localhost" + displayAddr
		}
		if cfg.TLSEnabled {
			log.Printf("WebOps %s control plane listening on https://%s (TLS cert: %s, data: %s)", version, displayAddr, certFile, cfg.DataDir)
			if err := httpServer.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
				log.Fatalf("listen tls: %v", err)
			}
		} else {
			log.Printf("WebOps %s control plane listening on http://%s (TLS disabled, data: %s)", version, displayAddr, cfg.DataDir)
			if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("listen: %v", err)
			}
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down WebOps...")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}

func generateStrongPassword(length int) (string, error) {
	if length < 12 {
		length = 12
	}
	const (
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower  = "abcdefghijkmnopqrstuvwxyz"
		digits = "23456789"
		syms   = "!@#$%&*-_"
		all    = upper + lower + digits + syms
	)
	pick := func(set string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[n.Int64()], nil
	}
	buf := make([]byte, length)
	sets := []string{upper, lower, digits, syms}
	for i, s := range sets {
		ch, err := pick(s)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	for i := len(sets); i < length; i++ {
		ch, err := pick(all)
		if err != nil {
			return "", err
		}
		buf[i] = ch
	}
	// Fisher-Yates shuffle with crypto/rand
	for i := length - 1; i > 0; i-- {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		j := int(n.Int64())
		buf[i], buf[j] = buf[j], buf[i]
	}
	return string(buf), nil
}

// tlsNoiseFilterWriter suppresses expected self-signed TLS handshake noise from browsers
// (e.g. preconnect/favicon/WebSocket probes that reject an untrusted self-signed cert)
// while preserving all other HTTP server errors.
type tlsNoiseFilterWriter struct {
	dst *os.File
}

func (w *tlsNoiseFilterWriter) Write(p []byte) (int, error) {
	msg := string(p)
	if strings.Contains(msg, "http: TLS handshake error") &&
		(strings.Contains(msg, "tls: unknown certificate") ||
			strings.Contains(msg, "tls: bad certificate") ||
			strings.Contains(msg, "tls: certificate unknown") ||
			strings.Contains(msg, "EOF")) {
		return len(p), nil
	}
	return w.dst.Write(p)
}
