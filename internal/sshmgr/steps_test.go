package sshmgr

import (
	"strings"
	"testing"
)

func TestSplitScriptSteps(t *testing.T) {
	script := `#!/bin/bash
# Check hostname
hostname
if [ -f /etc/os-release ]; then
  grep PRETTY_NAME /etc/os-release
fi
cat <<EOF > /tmp/test.txt
line 1
line 2
EOF
echo "hello" \
  && echo "world"
df -h
`
	steps := SplitScriptSteps(script)
	if len(steps) != 5 {
		for i, s := range steps {
			t.Logf("step %d: title=%q cmd=%q", i, s.Title, s.Command)
		}
		t.Fatalf("expected 5 steps, got %d", len(steps))
	}
	if !strings.Contains(steps[0].Title, "Check hostname") || steps[0].Command != "hostname" {
		t.Fatalf("unexpected step 0: %+v", steps[0])
	}
	if !strings.Contains(steps[1].Command, "if [ -f /etc/os-release ]") || !strings.HasSuffix(steps[1].Command, "fi") {
		t.Fatalf("unexpected step 1: %+v", steps[1])
	}
	if !strings.Contains(steps[2].Command, "line 2") || !strings.HasSuffix(steps[2].Command, "EOF") {
		t.Fatalf("unexpected step 2 (heredoc): %+v", steps[2])
	}
	if !strings.Contains(steps[3].Command, `echo "world"`) {
		t.Fatalf("unexpected step 3 (continuation): %+v", steps[3])
	}
	if steps[4].Command != "df -h" {
		t.Fatalf("unexpected step 4: %+v", steps[4])
	}
}

func TestStepStreamTracker(t *testing.T) {
	steps := SplitScriptSteps("echo one\nfalse\necho three")
	var clean strings.Builder
	tracker := newStepStreamTracker(steps, func(c string) { clean.WriteString(c) }, nil)

	// Simulate chunked stdout where a marker is split across chunks
	tracker.FeedStdout("\n__WEBOPS_STEP_START__:0\none\n__WEBOPS_STEP_")
	tracker.FeedStdout("END__:0:0\n\n__WEBOPS_STEP_START__:1\n")
	tracker.FeedStderr("boom err\n")
	tracker.FeedStdout("\n__WEBOPS_STEP_END__:1:1\n\n__WEBOPS_STEP_START__:2\nthree\n__WEBOPS_STEP_END__:2:0\n")

	finalSteps := tracker.Finalize(1, nil)
	if len(finalSteps) != 3 {
		t.Fatalf("expected 3 steps, got %d", len(finalSteps))
	}
	if finalSteps[0].Status != "success" || finalSteps[0].Output != "one" {
		t.Fatalf("unexpected step 0: %+v", finalSteps[0])
	}
	if finalSteps[1].Status != "failed" || finalSteps[1].ExitCode != 1 || !strings.Contains(finalSteps[1].Output, "boom err") {
		t.Fatalf("unexpected step 1: %+v", finalSteps[1])
	}
	if finalSteps[2].Status != "success" || finalSteps[2].Output != "three" {
		t.Fatalf("unexpected step 2: %+v", finalSteps[2])
	}
	if strings.Contains(clean.String(), "__WEBOPS_STEP_") {
		t.Fatalf("internal markers leaked into clean output: %q", clean.String())
	}
}

func TestParseShellHistoryOutput(t *testing.T) {
	raw := `#1700000001
ls -la
#1700000002
docker ps
: 1700000003:0;kubectl get pods
ls -la
: 1700000004:0;nvidia-smi
`
	cmds := ParseShellHistoryOutput(raw, 50)
	want := []string{"nvidia-smi", "ls -la", "kubectl get pods", "docker ps"}
	if len(cmds) != len(want) {
		t.Fatalf("expected %v, got %v", want, cmds)
	}
	for i := range want {
		if cmds[i] != want[i] {
			t.Fatalf("index %d: expected %q, got %q (all=%v)", i, want[i], cmds[i], cmds)
		}
	}
}

func TestSanitizeRelativePath(t *testing.T) {
	cases := map[string]string{
		"hello.txt":                      "hello.txt",
		"my-app/src/index.ts":            "my-app/src/index.ts",
		"my-app\\nested\\config.yaml":    "my-app/nested/config.yaml",
		"/leading/slash/a.txt":           "leading/slash/a.txt",
		"../../etc/passwd":               "etc/passwd",
		"my-app/sub/../conf/app.yaml":    "my-app/conf/app.yaml",
		"././dir//sub/./file.bin":        "dir/sub/file.bin",
		"":                               "file",
		"..":                             "file",
		"/":                              "file",
	}
	for in, want := range cases {
		if got := SanitizeRelativePath(in); got != want {
			t.Fatalf("SanitizeRelativePath(%q) = %q, want %q", in, got, want)
		}
	}
}
