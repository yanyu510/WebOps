package monitor

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// FoldedStack represents a Brendan Gregg standard folded stack line: "root;mid;leaf <samples>".
type FoldedStack struct {
	Stack   string `json:"stack"`
	Samples int    `json:"samples"`
}

// FlameHotspot summarizes a single hot function frame across all folded stacks.
type FlameHotspot struct {
	Frame        string  `json:"frame"`
	SelfSamples  int     `json:"selfSamples"`
	SelfPct      float64 `json:"selfPct"`
	TotalSamples int     `json:"totalSamples"`
	TotalPct     float64 `json:"totalPct"`
}

var (
	perfFrameRe      = regexp.MustCompile(`^\s+[0-9a-fA-F]+\s+(.+?)\s+\(([^)]*)\)\s*$`)
	perfSymOffsetRe  = regexp.MustCompile(`\+0x[0-9a-fA-F]+$`)
	jstackNidRe      = regexp.MustCompile(`\bnid=(0x[0-9a-fA-F]+)\b`)
	jstackAtFrameRe  = regexp.MustCompile(`^\s*at\s+([^\s(]+)`)
	foldedLineTailRe = regexp.MustCompile(`^(.+)\s+(\d+)$`)
)

// FoldPerfScript parses `perf script` text output into standard root-to-leaf folded stacks.
func FoldPerfScript(raw string) ([]FoldedStack, int) {
	counts := make(map[string]int)
	total := 0

	var curCmd string
	var frames []string

	flush := func() {
		if len(frames) == 0 {
			curCmd = ""
			return
		}
		// perf script outputs leaf-first; reverse to root-first
		rev := make([]string, 0, len(frames)+1)
		if curCmd != "" {
			rev = append(rev, curCmd)
		}
		for i := len(frames) - 1; i >= 0; i-- {
			rev = append(rev, frames[i])
		}
		key := strings.Join(rev, ";")
		counts[key]++
		total++
		frames = frames[:0]
		curCmd = ""
	}

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			// New sample header line, e.g. "nginx  1234 12345.678901:   10101010 cycles:"
			flush()
			fields := strings.Fields(line)
			if len(fields) > 0 {
				curCmd = sanitizeFrameName(fields[0])
			}
			continue
		}
		// Indented stack frame line
		if m := perfFrameRe.FindStringSubmatch(line); len(m) == 3 {
			sym := strings.TrimSpace(m[1])
			mod := strings.TrimSpace(m[2])
			sym = perfSymOffsetRe.ReplaceAllString(sym, "")
			if sym == "[unknown]" || sym == "" {
				if mod != "" && mod != "[unknown]" {
					baseMod := mod
					if idx := strings.LastIndexByte(baseMod, '/'); idx >= 0 {
						baseMod = baseMod[idx+1:]
					}
					sym = "[" + baseMod + "]"
				} else {
					sym = "[unknown]"
				}
			}
			if strings.Contains(mod, "kernel.kallsyms") || strings.Contains(mod, "vmlinux") {
				sym = sym + "_[k]"
			}
			frames = append(frames, sanitizeFrameName(sym))
		} else {
			// Fallback for simplified perf script lines: "<addr> <sym>"
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				sym := perfSymOffsetRe.ReplaceAllString(fields[1], "")
				frames = append(frames, sanitizeFrameName(sym))
			}
		}
	}
	flush()

	return mapToFoldedStacks(counts), total
}

// FoldJStackSamples folds one or more `jstack` snapshots (optionally separated by ===JSTACK_FRAME===)
// into a Java Runnable Flame Graph. Only RUNNABLE threads (excluding pure socket/epoll idle waits)
// are counted when present; if none are RUNNABLE, all threads with non-empty frames are included.
func FoldJStackSamples(raw string) ([]FoldedStack, int) {
	runnableCounts := make(map[string]int)
	allCounts := make(map[string]int)
	runnableTotal := 0
	allTotal := 0

	var threadName string
	var threadState string
	var frames []string

	flushThread := func() {
		if len(frames) == 0 {
			threadName = ""
			threadState = ""
			return
		}
		rev := make([]string, 0, len(frames)+1)
		if threadName != "" {
			rev = append(rev, normalizeJavaThreadGroup(threadName))
		}
		for i := len(frames) - 1; i >= 0; i-- {
			rev = append(rev, frames[i])
		}
		key := strings.Join(rev, ";")
		allCounts[key]++
		allTotal++
		if threadState == "RUNNABLE" && !isIdleJavaLeaf(frames[0]) {
			runnableCounts[key]++
			runnableTotal++
		}
		frames = frames[:0]
		threadName = ""
		threadState = ""
	}

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "===JSTACK_FRAME===") {
			flushThread()
			continue
		}
		if strings.HasPrefix(trim, `"`) {
			flushThread()
			if end := strings.Index(trim[1:], `"`); end > 0 {
				threadName = trim[1 : end+1]
			}
			if strings.Contains(trim, " runnable") {
				threadState = "RUNNABLE"
			}
			continue
		}
		if strings.HasPrefix(trim, "java.lang.Thread.State:") {
			st := strings.TrimSpace(strings.TrimPrefix(trim, "java.lang.Thread.State:"))
			if sp := strings.IndexByte(st, ' '); sp > 0 {
				st = st[:sp]
			}
			threadState = strings.ToUpper(st)
			continue
		}
		if m := jstackAtFrameRe.FindStringSubmatch(line); len(m) == 2 {
			frames = append(frames, sanitizeFrameName(m[1]))
		}
	}
	flushThread()

	if runnableTotal > 0 {
		return mapToFoldedStacks(runnableCounts), runnableTotal
	}
	return mapToFoldedStacks(allCounts), allTotal
}

// ParseFoldedStacksText parses standard folded stack output (`a;b;c 12`) from py-spy or async-profiler.
func ParseFoldedStacksText(raw string) ([]FoldedStack, int) {
	counts := make(map[string]int)
	total := 0
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		m := foldedLineTailRe.FindStringSubmatch(trim)
		if len(m) != 3 {
			continue
		}
		n, err := strconv.Atoi(m[2])
		if err != nil || n <= 0 {
			continue
		}
		stack := strings.TrimSpace(m[1])
		if stack == "" {
			continue
		}
		counts[stack] += n
		total += n
	}
	return mapToFoldedStacks(counts), total
}

// ExtractHotJStackBlocks pins the thread stack blocks matching hotHexTIDs (e.g. "0x1a2b")
// at the top of a raw `jstack` dump so engineers immediately see the hot threads' Java code.
func ExtractHotJStackBlocks(raw string, hotHexTIDs []string) string {
	if len(hotHexTIDs) == 0 || strings.TrimSpace(raw) == "" {
		return raw
	}
	want := make(map[string]int, len(hotHexTIDs))
	for i, h := range hotHexTIDs {
		want[strings.ToLower(strings.TrimSpace(h))] = i
	}

	type block struct {
		order int
		text  string
	}
	var matched []block
	var rest []string

	var cur []string
	curNid := ""
	flush := func() {
		if len(cur) == 0 {
			return
		}
		txt := strings.Join(cur, "\n")
		if idx, ok := want[curNid]; ok {
			matched = append(matched, block{order: idx, text: txt})
		} else {
			rest = append(rest, txt)
		}
		cur = cur[:0]
		curNid = ""
	}

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, `"`) {
			flush()
			if m := jstackNidRe.FindStringSubmatch(line); len(m) == 2 {
				curNid = strings.ToLower(m[1])
			}
		}
		cur = append(cur, line)
	}
	flush()

	if len(matched) == 0 {
		return raw
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].order < matched[j].order })

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("=== HOT THREAD STACKS MATCHED (%d) ===\n\n", len(matched)))
	for _, b := range matched {
		sb.WriteString(b.text)
		sb.WriteString("\n\n")
	}
	sb.WriteString("=== OTHER THREADS (truncated preview) ===\n\n")
	otherText := strings.Join(rest, "\n")
	if len(otherText) > 24000 {
		otherText = otherText[:24000] + "\n...(truncated)"
	}
	sb.WriteString(otherText)
	return sb.String()
}

// ComputeFlameHotspots aggregates Self and Total sample counts & percentages per frame.
func ComputeFlameHotspots(stacks []FoldedStack, topN int) []FlameHotspot {
	if topN <= 0 {
		topN = 15
	}
	totalSamples := 0
	selfMap := make(map[string]int)
	totalMap := make(map[string]int)

	for _, s := range stacks {
		if s.Samples <= 0 || s.Stack == "" {
			continue
		}
		totalSamples += s.Samples
		parts := strings.Split(s.Stack, ";")
		seen := make(map[string]bool, len(parts))
		for i, f := range parts {
			if f == "" {
				continue
			}
			if !seen[f] {
				seen[f] = true
				totalMap[f] += s.Samples
			}
			if i == len(parts)-1 {
				selfMap[f] += s.Samples
			}
		}
	}
	if totalSamples == 0 {
		return nil
	}

	var list []FlameHotspot
	for frame, tot := range totalMap {
		self := selfMap[frame]
		list = append(list, FlameHotspot{
			Frame:        frame,
			SelfSamples:  self,
			SelfPct:      round1(float64(self) * 100 / float64(totalSamples)),
			TotalSamples: tot,
			TotalPct:     round1(float64(tot) * 100 / float64(totalSamples)),
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].SelfSamples != list[j].SelfSamples {
			return list[i].SelfSamples > list[j].SelfSamples
		}
		if list[i].TotalSamples != list[j].TotalSamples {
			return list[i].TotalSamples > list[j].TotalSamples
		}
		return list[i].Frame < list[j].Frame
	})
	if len(list) > topN {
		list = list[:topN]
	}
	return list
}

func mapToFoldedStacks(counts map[string]int) []FoldedStack {
	out := make([]FoldedStack, 0, len(counts))
	for k, v := range counts {
		if v > 0 {
			out = append(out, FoldedStack{Stack: k, Samples: v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Samples != out[j].Samples {
			return out[i].Samples > out[j].Samples
		}
		return out[i].Stack < out[j].Stack
	})
	// Cap at 1500 unique stack paths to keep JSON payloads light and SVG snappy
	if len(out) > 1500 {
		out = out[:1500]
	}
	return out
}

func sanitizeFrameName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, ";", ":")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func normalizeJavaThreadGroup(name string) string {
	// Collapse trailing numeric worker suffix like "http-nio-8080-exec-12" -> "http-nio-8080-exec-*"
	name = sanitizeFrameName(name)
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] < '0' || name[i] > '9' {
			if i < len(name)-1 && (name[i] == '-' || name[i] == '#' || name[i] == '_') {
				return name[:i+1] + "*"
			}
			break
		}
	}
	return name
}

func isIdleJavaLeaf(leaf string) bool {
	l := strings.ToLower(leaf)
	return strings.Contains(l, "epoll.wait") ||
		strings.Contains(l, "epollarraywrapper.epollwait") ||
		strings.Contains(l, "kqueue.poll") ||
		strings.Contains(l, "plainsocketimpl.socketaccept") ||
		strings.Contains(l, "serversocketchannelimpl.accept") ||
		strings.Contains(l, "socketdispatcher.read") ||
		strings.Contains(l, "unsafe.park")
}

func round1(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int64(v*10+0.5)) / 10
}
