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
	BasePath         string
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
	JWTTTL           time.Duration // Access token TTL (default 15m)
	RefreshTTL       time.Duration // Refresh session TTL (default 7d)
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

	// Idle session / rotating HttpOnly Refresh Token TTL
	// Default: 30 minutes of inactivity (configurable via WEBOPS_IDLE_TTL_MIN, 5..10080m;
	// legacy WEBOPS_REFRESH_TTL_DAYS 1..30d is still honored when WEBOPS_IDLE_TTL_MIN is unset).
	refreshTTL := 30 * time.Minute
	if rawMin := strings.TrimSpace(os.Getenv("WEBOPS_IDLE_TTL_MIN")); rawMin != "" {
		if m, err := strconv.Atoi(rawMin); err == nil && m >= 5 && m <= 10080 {
			refreshTTL = time.Duration(m) * time.Minute
		}
	} else if rawDays := strings.TrimSpace(os.Getenv("WEBOPS_REFRESH_TTL_DAYS")); rawDays != "" {
		if d, err := strconv.Atoi(rawDays); err == nil && d >= 1 && d <= 30 {
			refreshTTL = time.Duration(d) * 24 * time.Hour
		}
	}

	// Short-lived Access Token TTL (default 15m; configurable via WEBOPS_ACCESS_TTL_MIN, 5..120m;
	// never exceeds refreshTTL so an access token cannot outlive the idle timeout).
	jwtTTL := 15 * time.Minute
	if rawMin := strings.TrimSpace(os.Getenv("WEBOPS_ACCESS_TTL_MIN")); rawMin != "" {
		if m, err := strconv.Atoi(rawMin); err == nil && m >= 5 && m <= 120 {
			jwtTTL = time.Duration(m) * time.Minute
		}
	}
	if jwtTTL > refreshTTL {
		jwtTTL = refreshTTL
	}

	return &Config{
		ListenAddr:       listenAddr,
		BasePath:         NormalizeBasePath(os.Getenv("WEBOPS_BASE_PATH")),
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
		RefreshTTL:       refreshTTL,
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

// NormalizeBasePath cleans an optional URL mount prefix (e.g. "/webops/" -> "/webops", "/" -> "").
func NormalizeBasePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return ""
	}
	return p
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
