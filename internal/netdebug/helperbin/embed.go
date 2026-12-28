package helperbin

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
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
	cacheMu sync.RWMutex
	cache   = map[string]*decodedAsset{}
)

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

// Available reports whether an embedded static Go helper exists for the given OS and arch.
func Available(goos, goarch string) bool {
	if !isSupportedOS(goos) || goarch == "" {
		return false
	}
	name := fmt.Sprintf("assets/webops-nethelper-%s-%s.gz", goos, goarch)
	data, err := assetsFS.ReadFile(name)
	return err == nil && len(data) > 32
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
	cacheMu.RUnlock()

	name := fmt.Sprintf("assets/webops-nethelper-%s-%s.gz", goos, goarch)
	gz, err := assetsFS.ReadFile(name)
	if err != nil || len(gz) <= 32 {
		return nil, "", false
	}
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, "", false
	}
	defer gr.Close()
	bin, err := io.ReadAll(gr)
	if err != nil || len(bin) < 64 {
		return nil, "", false
	}
	sum := sha256.Sum256(bin)
	h12 := hex.EncodeToString(sum[:])[:12]

	cacheMu.Lock()
	cache[key] = &decodedAsset{raw: bin, hash12: h12, gzBytes: len(gz)}
	cacheMu.Unlock()
	return bin, h12, true
}
