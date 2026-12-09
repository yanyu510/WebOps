package sshmgr

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"webops/internal/model"
)

const (
	stepStartPrefix = "__WEBOPS_STEP_START__:"
	stepEndPrefix   = "__WEBOPS_STEP_END__:"
)

var heredocRe = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// SplitScriptSteps splits a shell script into top-level executable steps while preserving
// multi-line constructs (heredocs, line continuations, if/for/while/case blocks, braces).
func SplitScriptSteps(script string) []model.TaskStepResult {
	normalized := strings.ReplaceAll(script, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var steps []model.TaskStepResult
	var buf []string
	var pendingComment string

	heredocDelim := ""
	heredocStripTabs := false
	blockDepth := 0
	inSingleQuote := false
	inDoubleQuote := false

	flush := func() {
		cmd := strings.TrimSpace(strings.Join(buf, "\n"))
		buf = buf[:0]
		if cmd == "" {
			return
		}
		title := firstMeaningfulLine(cmd)
		if pendingComment != "" {
			title = pendingComment + " — " + title
			pendingComment = ""
		}
		if len(title) > 100 {
			title = title[:100] + "..."
		}
		steps = append(steps, model.TaskStepResult{
			Index:   len(steps),
			Title:   title,
			Command: cmd,
			Status:  "pending",
		})
	}

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)

		// Inside heredoc: wait for delimiter line
		if heredocDelim != "" {
			buf = append(buf, rawLine)
			check := rawLine
			if heredocStripTabs {
				check = strings.TrimLeft(check, "\t")
			}
			if strings.TrimRight(check, " \t") == heredocDelim {
				heredocDelim = ""
				heredocStripTabs = false
				if blockDepth == 0 && !inSingleQuote && !inDoubleQuote && !endsWithContinuation(rawLine) {
					flush()
				}
			}
			continue
		}

		// Outside any block: skip blank lines and capture comments
		if len(buf) == 0 {
			if trimmed == "" {
				pendingComment = ""
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				// Ignore shebang, remember human comment as optional step hint
				if !strings.HasPrefix(trimmed, "#!") {
					c := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
					if c != "" {
						pendingComment = c
					}
				}
				continue
			}
		}

		buf = append(buf, rawLine)

		// Detect heredoc opener on this line (outside quotes)
		if !inSingleQuote && !inDoubleQuote {
			if m := heredocRe.FindStringSubmatch(rawLine); len(m) == 2 {
				heredocDelim = m[1]
				heredocStripTabs = strings.Contains(m[0], "<<-")
			}
		}

		// Update quote state and compound block depth
		inSingleQuote, inDoubleQuote = updateQuoteState(rawLine, inSingleQuote, inDoubleQuote)
		if !inSingleQuote && !inDoubleQuote {
			blockDepth += countBlockDelta(rawLine)
			if blockDepth < 0 {
				blockDepth = 0
			}
		}

		if heredocDelim == "" && blockDepth == 0 && !inSingleQuote && !inDoubleQuote && !endsWithContinuation(rawLine) {
			flush()
		}
	}

	// Flush any remaining lines
	flush()

	// Fallback if script had content (e.g. only comments)
	if len(steps) == 0 && strings.TrimSpace(normalized) != "" {
		cmd := strings.TrimSpace(normalized)
		steps = append(steps, model.TaskStepResult{
			Index:   0,
			Title:   firstMeaningfulLine(cmd),
			Command: cmd,
			Status:  "pending",
		})
	}

	return steps
}

func firstMeaningfulLine(cmd string) string {
	for _, l := range strings.Split(cmd, "\n") {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			return t
		}
	}
	return strings.TrimSpace(cmd)
}

func endsWithContinuation(line string) bool {
	trimmed := strings.TrimRight(line, " \t")
	if !strings.HasSuffix(trimmed, "\\") {
		return false
	}
	// Count consecutive trailing backslashes (odd = continuation)
	count := 0
	for i := len(trimmed) - 1; i >= 0 && trimmed[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func updateQuoteState(line string, inSingle, inDouble bool) (bool, bool) {
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '#' && !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break // rest is shell comment
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		}
	}
	return inSingle, inDouble
}

func countBlockDelta(line string) int {
	// Strip quoted strings & comments so keywords inside strings don't affect depth
	cleaned := stripQuotesAndComments(line)
	// Tokenize on whitespace and shell separators (; | &)
	replacer := strings.NewReplacer(";", " ; ", "|", " | ", "&", " & ", "(", " ( ", ")", " ) ")
	tokens := strings.Fields(replacer.Replace(cleaned))
	delta := 0
	expectCmd := true
	for _, tok := range tokens {
		if tok == ";" || tok == "|" || tok == "&" || tok == "(" {
			expectCmd = true
			continue
		}
		if expectCmd {
			switch tok {
			case "if", "for", "while", "until", "case", "{":
				delta++
			case "fi", "done", "esac", "}":
				delta--
			case "then", "do", "else", "elif":
				// stays in command position for next token
				continue
			}
			expectCmd = false
		} else {
			switch tok {
			case "fi", "done", "esac", "}":
				delta--
			case "{":
				delta++
			}
		}
	}
	return delta
}

func stripQuotesAndComments(line string) string {
	var b strings.Builder
	inS, inD, esc := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' && !inS {
			esc = true
			continue
		}
		if c == '#' && !inS && !inD && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if c == '\'' && !inD {
			inS = !inS
			continue
		}
		if c == '"' && !inS {
			inD = !inD
			continue
		}
		if !inS && !inD {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// BuildStepTrackedScript wraps parsed steps into a single POSIX shell script that executes
// sequentially in one shell session (preserving cd/env/vars) while emitting structured step markers.
func BuildStepTrackedScript(steps []model.TaskStepResult) string {
	if len(steps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("__webops_ec=0\n")
	for _, st := range steps {
		b.WriteString(fmt.Sprintf("printf '\\n%s%d\\n'\n", stepStartPrefix, st.Index))
		b.WriteString(st.Command)
		b.WriteString("\n__webops_rc=$?\n")
		b.WriteString(fmt.Sprintf("printf '\\n%s%d:%%d\\n' \"$__webops_rc\"\n", stepEndPrefix, st.Index))
		b.WriteString("if [ \"$__webops_rc\" -ne 0 ]; then __webops_ec=$__webops_rc; fi\n")
	}
	b.WriteString("exit \"$__webops_ec\"\n")
	return b.String()
}

type stepStreamTracker struct {
	mu           sync.Mutex
	steps        []model.TaskStepResult
	stepStarts   map[int]time.Time
	activeIdx    int
	sawMarkers   bool
	linePending  string
	onCleanChunk func(string)
	onSteps      func([]model.TaskStepResult)
}

func newStepStreamTracker(
	steps []model.TaskStepResult,
	onCleanChunk func(string),
	onSteps func([]model.TaskStepResult),
) *stepStreamTracker {
	copied := make([]model.TaskStepResult, len(steps))
	copy(copied, steps)
	return &stepStreamTracker{
		steps:        copied,
		stepStarts:   make(map[int]time.Time),
		activeIdx:    -1,
		onCleanChunk: onCleanChunk,
		onSteps:      onSteps,
	}
}

func (t *stepStreamTracker) FeedStdout(chunk string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.linePending += chunk
	for {
		nl := strings.IndexByte(t.linePending, '\n')
		if nl < 0 {
			break
		}
		line := t.linePending[:nl]
		t.linePending = t.linePending[nl+1:]
		t.processStdoutLine(line, true)
	}
}

func (t *stepStreamTracker) FeedStderr(chunk string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if chunk == "" {
		return
	}
	if t.onCleanChunk != nil {
		t.onCleanChunk(chunk)
	}
	idx := t.activeIdx
	if idx < 0 && len(t.steps) > 0 {
		idx = 0
	}
	if idx >= 0 && idx < len(t.steps) {
		if len(t.steps[idx].Output) < 128*1024 {
			t.steps[idx].Output += chunk
		}
		t.emitStepsLocked()
	}
}

func (t *stepStreamTracker) processStdoutLine(line string, hasNewline bool) {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, stepStartPrefix) {
		idxStr := strings.TrimPrefix(trimmed, stepStartPrefix)
		if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 && idx < len(t.steps) {
			t.sawMarkers = true
			t.activeIdx = idx
			t.steps[idx].Status = "running"
			t.stepStarts[idx] = time.Now()
			t.emitStepsLocked()
			return
		}
	}
	if strings.HasPrefix(trimmed, stepEndPrefix) {
		rest := strings.TrimPrefix(trimmed, stepEndPrefix)
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) == 2 {
			idx, err1 := strconv.Atoi(parts[0])
			rc, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil && idx >= 0 && idx < len(t.steps) {
				t.sawMarkers = true
				t.steps[idx].ExitCode = rc
				if rc == 0 {
					t.steps[idx].Status = "success"
				} else {
					t.steps[idx].Status = "failed"
				}
				if st, ok := t.stepStarts[idx]; ok {
					t.steps[idx].DurationMs = time.Since(st).Milliseconds()
				}
				t.steps[idx].Output = strings.TrimRight(t.steps[idx].Output, "\n")
				t.activeIdx = -1
				t.emitStepsLocked()
				return
			}
		}
	}

	out := line
	if hasNewline {
		out += "\n"
	}
	// Suppress blank lines when outside an active step (e.g. leading newline before first marker)
	if t.activeIdx == -1 && trimmed == "" {
		return
	}
	if t.onCleanChunk != nil {
		t.onCleanChunk(out)
	}
	idx := t.activeIdx
	if idx < 0 && !t.sawMarkers && len(t.steps) > 0 {
		idx = 0
	}
	if idx >= 0 && idx < len(t.steps) {
		if len(t.steps[idx].Output) < 128*1024 {
			t.steps[idx].Output += out
		}
		if t.sawMarkers {
			t.emitStepsLocked()
		}
	}
}

func (t *stepStreamTracker) Finalize(exitCode int, runErr error) []model.TaskStepResult {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.linePending != "" {
		rem := t.linePending
		t.linePending = ""
		t.processStdoutLine(rem, false)
	}

	if !t.sawMarkers {
		for i := range t.steps {
			if i == 0 {
				t.steps[i].ExitCode = exitCode
				if runErr == nil && exitCode == 0 {
					t.steps[i].Status = "success"
				} else {
					t.steps[i].Status = "failed"
				}
				t.steps[i].Output = strings.TrimRight(t.steps[i].Output, "\n")
			} else {
				if runErr == nil && exitCode == 0 {
					t.steps[i].Status = "success"
				} else {
					t.steps[i].Status = "skipped"
				}
			}
		}
	} else {
		for i := range t.steps {
			switch t.steps[i].Status {
			case "running":
				t.steps[i].ExitCode = exitCode
				if runErr == nil && exitCode == 0 {
					t.steps[i].Status = "success"
				} else {
					t.steps[i].Status = "failed"
				}
				if st, ok := t.stepStarts[i]; ok {
					t.steps[i].DurationMs = time.Since(st).Milliseconds()
				}
				t.steps[i].Output = strings.TrimRight(t.steps[i].Output, "\n")
			case "pending":
				t.steps[i].Status = "skipped"
			}
		}
	}

	snap := t.snapshotLocked()
	if t.onSteps != nil {
		t.onSteps(snap)
	}
	return snap
}

func (t *stepStreamTracker) emitStepsLocked() {
	if t.onSteps != nil {
		t.onSteps(t.snapshotLocked())
	}
}

func (t *stepStreamTracker) snapshotLocked() []model.TaskStepResult {
	cp := make([]model.TaskStepResult, len(t.steps))
	copy(cp, t.steps)
	return cp
}
