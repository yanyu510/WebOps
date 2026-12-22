package sshmgr

import (
	"path"
	"strings"
	"testing"
)

func TestPythonProjectPathSanitizationAndPartPathLength(t *testing.T) {
	paths := []string{
		"myproj/pkg/__init__.py",
		"myproj/pkg/__pycache__/__init__.cpython-311.pyc",
		"myproj/pkg/__pycache__/worker.cpython-312.opt-1.pyc",
		"myproj/.pytest_cache/v/cache/nodeids",
		"myproj/.mypy_cache/3.11/pkg/__init__.meta.json",
		"myproj/.ruff_cache/0.8.0/1234567890",
	}
	for _, p := range paths {
		got := SanitizeRelativePath(p)
		if got != p {
			t.Errorf("SanitizeRelativePath(%q) = %q, want %q", p, got, p)
		}
		part := transferPartPath("/srv/apps/"+got, "host-1234567890")
		if len(path.Base(part)) > 255 {
			t.Errorf("part path basename exceeds 255 bytes: %q", part)
		}
	}

	// Very long cache filename (>240 bytes) must stay strictly under 255-byte POSIX NAME_MAX
	longBase := strings.Repeat("a", 245) + ".cpython-311.pyc"
	part := transferPartPath("/srv/apps/myproj/.mypy_cache/"+longBase, "host-abcdef123456")
	if len(path.Base(part)) > 255 {
		t.Fatalf("expected hashed part basename <= 255 bytes, got %d: %s", len(path.Base(part)), part)
	}
	if path.Dir(part) != "/srv/apps/myproj/.mypy_cache" {
		t.Fatalf("unexpected part dir: %s", path.Dir(part))
	}
}
