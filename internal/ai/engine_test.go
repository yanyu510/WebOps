package ai

import (
	"strings"
	"testing"
)

func TestSplitThinkTagsAndPrompt(t *testing.T) {
	raw := "<think>\nlet me check the command...\n</think>\n使用以下命令：\n```bash\ndf -h\n```"

	replyOff, thinkOff := splitThinkTags(raw, false)
	if strings.Contains(replyOff, "<think>") || thinkOff != "" {
		t.Fatalf("expected thinking stripped when disabled, got reply=%q think=%q", replyOff, thinkOff)
	}
	if !strings.Contains(replyOff, "df -h") {
		t.Fatalf("expected clean reply preserved, got %q", replyOff)
	}

	replyOn, thinkOn := splitThinkTags(raw, true)
	if !strings.Contains(thinkOn, "let me check") || !strings.Contains(replyOn, "df -h") {
		t.Fatalf("expected thinking extracted when enabled, got reply=%q think=%q", replyOn, thinkOn)
	}

	pOff := buildSystemPrompt("node-1", "Ubuntu", "已检查磁盘 95%", "zh-CN", false)
	if !strings.Contains(pOff, "/no_think") || !strings.Contains(pOff, "已检查磁盘 95%") || !strings.Contains(pOff, "不要只输出裸命令") || !strings.Contains(pOff, "只有在确实需要在服务器上执行操作") {
		t.Fatalf("expected /no_think, memory summary & conditional-command instructions when thinking disabled: %q", pOff)
	}
	pEn := buildSystemPrompt("node-1", "Ubuntu", "disk 95% full", "en", true)
	if strings.Contains(pEn, "/no_think") || !strings.Contains(pEn, "[Session Memory]") || !strings.Contains(pEn, "Only include executable") {
		t.Fatalf("expected English prompt with Session Memory, conditional-command rule, and no /no_think: %q", pEn)
	}
}

func TestAttachTerminalContextAndCompaction(t *testing.T) {
	msgs := []ChatMessage{
		{Role: "user", Content: "看看磁盘"},
		{Role: "assistant", Content: "```bash\ndf -h\n```"},
		{Role: "user", Content: "哪个目录最大？"},
	}
	enriched := attachTerminalContext(msgs, "/dev/sda1 95% /", "zh-CN")
	if !strings.Contains(enriched[2].Content, "/dev/sda1 95% /") {
		t.Fatalf("expected terminal context attached to latest user turn: %q", enriched[2].Content)
	}
	enrichedEn := attachTerminalContext(msgs, "/dev/sda1 95% /", "en")
	if !strings.Contains(enrichedEn[2].Content, "[Latest Terminal Output]") {
		t.Fatalf("expected English terminal header: %q", enrichedEn[2].Content)
	}
	// Original slice must not be mutated
	if strings.Contains(msgs[2].Content, "/dev/sda1") {
		t.Fatal("original messages slice was mutated")
	}

	summary := extractiveCompact("之前排查了 nginx", msgs[:2], "zh-CN")
	if !strings.Contains(summary, "nginx") || !strings.Contains(summary, "看看磁盘") {
		t.Fatalf("unexpected extractive summary: %q", summary)
	}
}

func TestNormalizeProviderAndPickModel(t *testing.T) {
	if normalizeProvider("openai") != "openai" {
		t.Fatal("expected openai")
	}
	if normalizeProvider("ollama") != "ollama" || normalizeProvider("auto") != "ollama" || normalizeProvider("") != "ollama" {
		t.Fatal("expected ollama default")
	}
	picked := pickOllamaModel("qwen3:1.7b", []InstalledModel{
		{Name: "llama3.2:1b", Size: 800},
		{Name: "qwen3:1.7b", Size: 1400},
	})
	if picked != "qwen3:1.7b" {
		t.Fatalf("expected qwen3:1.7b, got %s", picked)
	}
}
