package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr       string
	DataDir          string
	DevMode          bool
	TLSEnabled       bool
	TLSCertFile      string
	TLSKeyFile       string
	AllowedOrigins   []string
	TrustedProxies   []string
	WebAuthnRPID     string
	MasterKey        []byte
	JWTSecret        []byte
	JWTTTL           time.Duration
	MonitorInterval  time.Duration
	MetricRetention  time.Duration
	UploadStagingDir string
}

func Load(listenAddr, dataDir string, devMode bool) (*Config, error) {
	if listenAddr == "" {
		listenAddr = envOrDefault("WEBOPS_LISTEN", ":8080")
	}
	if dataDir == "" {
		dataDir = envOrDefault("WEBOPS_DATA_DIR", "./data")
	}

	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data dir: %w", err)
	}
	if err := os.MkdirAll(absDataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	stagingDir := filepath.Join(absDataDir, "staging")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}

	masterKey, err := loadOrCreateKey(
		os.Getenv("WEBOPS_MASTER_KEY"),
		filepath.Join(absDataDir, ".master.key"),
		32,
	)
	if err != nil {
		return nil, fmt.Errorf("init master key: %w", err)
	}

	jwtSecret, err := loadOrCreateKey(
		os.Getenv("WEBOPS_JWT_SECRET"),
		filepath.Join(absDataDir, ".jwt.key"),
		32,
	)
	if err != nil {
		return nil, fmt.Errorf("init jwt secret: %w", err)
	}

	tlsEnabled := true
	if v := os.Getenv("WEBOPS_TLS"); v == "false" || v == "0" {
		tlsEnabled = false
	}

	var allowedOrigins []string
	if rawOrigins := strings.TrimSpace(os.Getenv("WEBOPS_ALLOWED_ORIGINS")); rawOrigins != "" {
		for _, part := range strings.Split(rawOrigins, ",") {
			if p := strings.TrimSpace(part); p != "" {
				allowedOrigins = append(allowedOrigins, strings.TrimRight(p, "/"))
			}
		}
	}

	var trustedProxies []string
	if rawProxies := strings.TrimSpace(os.Getenv("WEBOPS_TRUSTED_PROXIES")); rawProxies != "" {
		for _, part := range strings.Split(rawProxies, ",") {
			if p := strings.TrimSpace(part); p != "" {
				trustedProxies = append(trustedProxies, p)
			}
		}
	}

	jwtTTL := 12 * time.Hour
	if rawHours := strings.TrimSpace(os.Getenv("WEBOPS_JWT_TTL_HOURS")); rawHours != "" {
		if h, err := strconv.Atoi(rawHours); err == nil && h >= 1 && h <= 168 {
			jwtTTL = time.Duration(h) * time.Hour
		}
	}

	return &Config{
		ListenAddr:       listenAddr,
		DataDir:          absDataDir,
		DevMode:          devMode,
		TLSEnabled:       tlsEnabled,
		TLSCertFile:      os.Getenv("WEBOPS_TLS_CERT"),
		TLSKeyFile:       os.Getenv("WEBOPS_TLS_KEY"),
		AllowedOrigins:   allowedOrigins,
		TrustedProxies:   trustedProxies,
		WebAuthnRPID:     strings.TrimSpace(os.Getenv("WEBOPS_RP_ID")),
		MasterKey:        masterKey,
		JWTSecret:        jwtSecret,
		JWTTTL:           jwtTTL,
		MonitorInterval:  10 * time.Second,
		MetricRetention:  24 * time.Hour,
		UploadStagingDir: stagingDir,
	}, nil
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadOrCreateKey(envHex, filePath string, size int) ([]byte, error) {
	if envHex != "" {
		raw, err := hex.DecodeString(envHex)
		if err != nil {
			return nil, fmt.Errorf("invalid hex key: %w", err)
		}
		if len(raw) != size {
			return nil, fmt.Errorf("key length must be %d bytes, got %d", size, len(raw))
		}
		return raw, nil
	}

	if data, err := os.ReadFile(filePath); err == nil {
		trimmed := string(data)
		for len(trimmed) > 0 && (trimmed[len(trimmed)-1] == '\n' || trimmed[len(trimmed)-1] == '\r') {
			trimmed = trimmed[:len(trimmed)-1]
		}
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != size {
			return nil, fmt.Errorf("corrupted key file %s", filePath)
		}
		return raw, nil
	}

	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	encoded := hex.EncodeToString(raw)
	if err := os.WriteFile(filePath, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, err
	}
	return raw, nil
}
