package helperbin

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

//go:embed all:assets
var assetsFS embed.FS

type decodedAsset struct {
	raw     []byte
	hash12  string
	gzBytes int
}

var (
	cacheMu  sync.RWMutex
	cache    = map[string]*decodedAsset{}
	extraDir string
)

// SetExtraDir registers an optional local directory (e.g. <dataDir>/helpers) where external
// webops-nethelper-<os>-<arch>[.gz] binaries may be placed for platforms not embedded by default.
func SetExtraDir(dir string) {
	cacheMu.Lock()
	extraDir = dir
	cacheMu.Unlock()
}

// NormalizeArch converts Linux `uname -m` output into Go GOARCH names.
func NormalizeArch(unameM string) string {
	switch unameM {
	case "x86_64", "amd64", "x64":
		return "amd64"
	case "aarch64", "arm64", "armv8l":
		return "arm64"
	default:
		return ""
	}
}

func isSupportedOS(goos string) bool {
	return goos == "linux" || goos == "darwin"
}

// Available reports whether a static Go helper exists (embedded or in the configured extraDir)
// for the given OS and arch.
func Available(goos, goarch string) bool {
	if !isSupportedOS(goos) || goarch == "" {
		return false
	}
	name := fmt.Sprintf("assets/webops-nethelper-%s-%s.gz", goos, goarch)
	if data, err := assetsFS.ReadFile(name); err == nil && len(data) > 32 {
		return true
	}
	cacheMu.RLock()
	dir := extraDir
	cacheMu.RUnlock()
	if dir != "" {
		for _, fn := range []string{
			fmt.Sprintf("webops-nethelper-%s-%s.gz", goos, goarch),
			fmt.Sprintf("webops-nethelper-%s-%s", goos, goarch),
		} {
			if st, err := os.Stat(filepath.Join(dir, fn)); err == nil && !st.IsDir() && st.Size() > 64 {
				return true
			}
		}
	}
	return false
}

// Get returns the decompressed binary bytes (Linux ELF or macOS Mach-O) and its 12-char content SHA256 prefix.
func Get(goos, goarch string) (raw []byte, hash12 string, ok bool) {
	if !isSupportedOS(goos) || goarch == "" {
		return nil, "", false
	}
	key := goos + "/" + goarch
	cacheMu.RLock()
	if hit, exists := cache[key]; exists {
		cacheMu.RUnlock()
		return hit.raw, hit.hash12, true
	}
	dir := extraDir
	cacheMu.RUnlock()

	var bin []byte
	var gzSize int

	name := fmt.Sprintf("assets/webops-nethelper-%s-%s.gz", goos, goarch)
	if gz, err := assetsFS.ReadFile(name); err == nil && len(gz) > 32 {
		gr, gerr := gzip.NewReader(bytes.NewReader(gz))
		if gerr != nil {
			return nil, "", false
		}
		b, rerr := io.ReadAll(gr)
		_ = gr.Close()
		if rerr != nil || len(b) < 64 {
			return nil, "", false
		}
		bin = b
		gzSize = len(gz)
	} else if dir != "" {
		// External helper fallback (e.g. optional darwin helper placed in <dataDir>/helpers/)
		gzPath := filepath.Join(dir, fmt.Sprintf("webops-nethelper-%s-%s.gz", goos, goarch))
		rawPath := filepath.Join(dir, fmt.Sprintf("webops-nethelper-%s-%s", goos, goarch))
		if gz, rerr := os.ReadFile(gzPath); rerr == nil && len(gz) > 32 {
			if gr, gerr := gzip.NewReader(bytes.NewReader(gz)); gerr == nil {
				b, ierr := io.ReadAll(gr)
				_ = gr.Close()
				if ierr == nil && len(b) >= 64 {
					bin = b
					gzSize = len(gz)
				}
			}
		} else if b, rerr := os.ReadFile(rawPath); rerr == nil && len(b) >= 64 {
			bin = b
			gzSize = len(b)
		}
	}

	if len(bin) < 64 {
		return nil, "", false
	}
	sum := sha256.Sum256(bin)
	h12 := hex.EncodeToString(sum[:])[:12]

	cacheMu.Lock()
	cache[key] = &decodedAsset{raw: bin, hash12: h12, gzBytes: gzSize}
	cacheMu.Unlock()
	return bin, h12, true
}
