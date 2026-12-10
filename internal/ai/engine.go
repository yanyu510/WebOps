package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"webops/internal/db"
	"webops/internal/i18n"
)

const (
	settingsKey  = "ai_config"
	DefaultModel = "qwen3:1.7b"
)

type Config struct {
	Provider        string `json:"provider"` // ollama, openai
	BaseURL         string `json:"baseUrl"`
	Model           string `json:"model"`
	APIKey          string `json:"apiKey,omitempty"`
	EnableThinking  bool   `json:"enableThinking"`  // default false (faster CPU replies for Qwen3)
	AutoStartOllama bool   `json:"autoStartOllama"` // default true
}

type RecommendedModel struct {
	Name        string `json:"name"`
	SizeLabel   string `json:"sizeLabel"`
	Description string `json:"description"`
	Recommended bool   `json:"recommended,omitempty"`
}

type InstalledModel struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

type Status struct {
	Config            Config             `json:"config"`
	Ready             bool               `json:"ready"`
	ActiveEngine      string             `json:"activeEngine"` // ollama, openai
	ActiveModel       string             `json:"activeModel"`
	OllamaAvailable   bool               `json:"ollamaAvailable"`
	OllamaInstalled   bool               `json:"ollamaInstalled"`
	OllamaPath        string             `json:"ollamaPath,omitempty"`
	InstalledModels   []InstalledModel   `json:"installedModels"`
	RecommendedModels []RecommendedModel `json:"recommendedModels"`
	Bootstrap         BootstrapState     `json:"bootstrap"`
	Note              string             `json:"note,omitempty"`
}

type ChatMessage struct {
	Role    string `json:"role"` // user, assistant
	Content string `json:"content"`
}

type ChatRequest struct {
	Messages        []ChatMessage `json:"messages"`
	MemorySummary   string        `json:"memorySummary,omitempty"`
	TerminalContext string        `json:"terminalContext,omitempty"`
	HostName        string        `json:"hostName,omitempty"`
	HostOS          string        `json:"hostOs,omitempty"`
	Lang            string        `json:"lang,omitempty"` // zh-CN, en
}

type ChatResponse struct {
	Reply          string `json:"reply"`
	Thinking       string `json:"thinking,omitempty"`
	MemorySummary  string `json:"memorySummary,omitempty"`
	Compacted      bool   `json:"compacted,omitempty"`
	CompactedCount int    `json:"compactedCount,omitempty"`
	Engine         string `json:"engine"`
	Model          string `json:"model"`
	DurationMs     int64  `json:"durationMs"`
}

type CompactRequest struct {
	Messages      []ChatMessage `json:"messages"`
	MemorySummary string        `json:"memorySummary,omitempty"`
	Lang          string        `json:"lang,omitempty"` // zh-CN, en
}

type CompactResponse struct {
	MemorySummary  string `json:"memorySummary"`
	CompactedCount int    `json:"compactedCount"`
}

var defaultRecommendedModels = []RecommendedModel{
	{
		Name:        "qwen3:1.7b",
		SizeLabel:   "~1.4GB",
		Description: "默认推荐：Qwen3 1.7B 轻量 CPU 模型，默认关闭 Thinking 极速输出",
		Recommended: true,
	},
	{
		Name:        "qwen3:0.6b",
		SizeLabel:   "~522MB",
		Description: "超轻量 Qwen3 0.6B，极低内存占用，低配 CPU 极速响应",
	},
	{
		Name:        "qwen2.5-coder:1.5b",
		SizeLabel:   "~986MB",
		Description: "专为 Shell / Linux / Docker 命令生成优化的代码小模型",
	},
	{
		Name:        "qwen2.5:0.5b",
		SizeLabel:   "~397MB",
		Description: "最小体积 CPU 轻量通用小模型",
	},
}

var preferredSmallModels = []string{
	"qwen3:1.7b",
	"qwen3:0.6b",
	"qwen2.5-coder:1.5b",
	"qwen2.5:0.5b",
	"qwen2.5-coder:0.5b",
	"qwen2.5:1.5b",
	"llama3.2:1b",
}

type Engine struct {
	store      *db.Store
	dataDir    string
	httpClient *http.Client

	procMu    sync.Mutex
	ollamaCmd *exec.Cmd

	bootMu    sync.RWMutex
	bootstrap BootstrapState
}

func NewEngine(store *db.Store, dataDir string) *Engine {
	return &Engine{
		store:   store,
		dataDir: dataDir,
		httpClient: &http.Client{
			Timeout: 90 * time.Second,
		},
		bootstrap: BootstrapState{Stage: "idle"},
	}
}

func normalizeProvider(p string) string {
	if strings.ToLower(strings.TrimSpace(p)) == "openai" {
		return "openai"
	}
	return "ollama"
}

func (e *Engine) GetConfig() Config {
	cfg := Config{
		Provider:        "ollama",
		BaseURL:         "http://127.0.0.1:11434",
		Model:           DefaultModel,
		EnableThinking:  false,
		AutoStartOllama: true,
	}
	raw := e.store.GetSetting(settingsKey, "")
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	cfg.Provider = normalizeProvider(cfg.Provider)
	if cfg.Provider == "ollama" {
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://127.0.0.1:11434"
		}
		if cfg.Model == "" {
			cfg.Model = DefaultModel
		}
	}
	return cfg
}

func (e *Engine) SaveConfig(cfg Config) error {
	cfg.Provider = normalizeProvider(cfg.Provider)
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Provider == "ollama" {
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://127.0.0.1:11434"
		}
		if cfg.Model == "" {
			cfg.Model = DefaultModel
		}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return e.store.SetSetting(settingsKey, string(b))
}

func isEnglish(lang string) bool {
	return i18n.IsEnglish(lang)
}

func recommendedModelsForLang(lang string) []RecommendedModel {
	if isEnglish(lang) {
		return []RecommendedModel{
			{
				Name:        "qwen3:1.7b",
				SizeLabel:   "~1.4GB",
				Description: "Default: Qwen3 1.7B lightweight CPU model, fast with Thinking off",
				Recommended: true,
			},
			{
				Name:        "qwen3:0.6b",
				SizeLabel:   "~522MB",
				Description: "Ultra-light Qwen3 0.6B, lowest RAM & fastest CPU speed",
			},
			{
				Name:        "qwen2.5-coder:1.5b",
				SizeLabel:   "~986MB",
				Description: "Lightweight coder model tuned for Shell / Linux / Docker commands",
			},
			{
				Name:        "qwen2.5:0.5b",
				SizeLabel:   "~397MB",
				Description: "Smallest general CPU model",
			},
		}
	}
	return defaultRecommendedModels
}

func (e *Engine) Status(ctx context.Context, lang ...string) *Status {
	l := ""
	if len(lang) > 0 {
		l = lang[0]
	}
	en := isEnglish(l)
	cfg := e.GetConfig()
	ollamaBin := e.findOllamaBinary()
	st := &Status{
		Config:            cfg,
		ActiveEngine:      cfg.Provider,
		ActiveModel:       cfg.Model,
		OllamaInstalled:   ollamaBin != "",
		OllamaPath:        ollamaBin,
		InstalledModels:   []InstalledModel{},
		RecommendedModels: recommendedModelsForLang(l),
		Bootstrap:         e.getBootstrap(),
	}

	ollamaURL := cfg.BaseURL
	if cfg.Provider == "openai" || ollamaURL == "" {
		ollamaURL = "http://127.0.0.1:11434"
	}
	models, ok := e.probeOllama(ctx, ollamaURL)
	st.OllamaAvailable = ok
	if ok {
		st.InstalledModels = models
	}

	if cfg.Provider == "openai" {
		if cfg.BaseURL != "" && cfg.Model != "" {
			st.Ready = true
		} else if en {
			st.Note = "Please configure the OpenAI-compatible Base URL and Model name in Settings"
		} else {
			st.Note = "请在设置中填写 OpenAI 兼容接口地址和模型名称"
		}
		return st
	}

	// Provider == ollama
	if ok && len(models) > 0 {
		picked := pickOllamaModel(cfg.Model, models)
		st.ActiveModel = picked
		st.Ready = true
		if cfg.Model != "" && !hasInstalledModel(models, cfg.Model) {
			if en {
				st.Note = fmt.Sprintf("Default model %s is not pulled yet; using %s. Click to pull %s.", cfg.Model, picked, cfg.Model)
			} else {
				st.Note = fmt.Sprintf("默认模型 %s 尚未拉取，当前使用已有模型 %s，可一键拉取 %s", cfg.Model, picked, cfg.Model)
			}
		}
	} else if ok {
		if en {
			st.Note = fmt.Sprintf("Ollama is running. Click 'Quick Setup' to pull %s.", cfg.Model)
		} else {
			st.Note = fmt.Sprintf("Ollama 已运行，点击「一键就绪」拉取 %s 即可开始问答", cfg.Model)
		}
	} else if ollamaBin != "" {
		if en {
			st.Note = fmt.Sprintf("Ollama detected (%s) but not running. Click 'Quick Setup' to start it and pull %s.", ollamaBin, cfg.Model)
		} else {
			st.Note = fmt.Sprintf("已检测到本机 Ollama (%s) 但未启动，点击「一键就绪」自动拉起并拉取 %s", ollamaBin, cfg.Model)
		}
	} else {
		if en {
			st.Note = fmt.Sprintf("Ollama not found. Click 'Quick Setup' to auto-download Ollama & %s (or place ollama next to webops).", cfg.Model)
		} else {
			st.Note = fmt.Sprintf("未检测到 Ollama，点击「一键就绪」自动下载并拉起 Ollama + %s（也可将 ollama 放入同目录）", cfg.Model)
		}
	}
	return st
}

func hasInstalledModel(installed []InstalledModel, name string) bool {
	for _, m := range installed {
		if m.Name == name || strings.HasPrefix(m.Name, name+":") {
			return true
		}
	}
	return false
}

func (e *Engine) probeOllama(ctx context.Context, baseURL string) ([]InstalledModel, bool) {
	pctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/tags", nil)
	if err != nil {
		return nil, false
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	var payload struct {
		Models []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, false
	}
	out := make([]InstalledModel, 0, len(payload.Models))
	for _, m := range payload.Models {
		out = append(out, InstalledModel{Name: m.Name, Size: m.Size})
	}
	return out, true
}

func pickOllamaModel(configured string, installed []InstalledModel) string {
	if configured != "" {
		for _, m := range installed {
			if m.Name == configured || strings.HasPrefix(m.Name, configured+":") {
				return m.Name
			}
		}
	}
	for _, pref := range preferredSmallModels {
		for _, m := range installed {
			if m.Name == pref {
				return m.Name
			}
		}
	}
	sorted := make([]InstalledModel, len(installed))
	copy(sorted, installed)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Size < sorted[j].Size })
	return sorted[0].Name
}

func (e *Engine) Chat(ctx context.Context, req ChatRequest) (*ChatResponse, error) {
	start := time.Now()
	if len(req.Messages) == 0 {
		return nil, fmt.Errorf("messages cannot be empty")
	}

	st := e.Status(ctx, req.Lang)
	cfg := st.Config
	enableThinking := cfg.EnableThinking
	en := isEnglish(req.Lang)

	if cfg.Provider == "openai" {
		if cfg.BaseURL == "" || cfg.Model == "" {
			if en {
				return nil, fmt.Errorf("Please configure the OpenAI-compatible Base URL and Model name in AI Settings")
			}
			return nil, fmt.Errorf("请先在 AI 设置中填写 OpenAI 兼容接口地址和模型名称")
		}
	} else {
		if !st.OllamaAvailable {
			if en {
				return nil, fmt.Errorf("Local Ollama is not running. Click 'Quick Setup' above to start Ollama and pull %s", cfg.Model)
			}
			return nil, fmt.Errorf("本地 Ollama 未运行，请点击上方「一键就绪」自动拉起 Ollama 并拉取 %s", cfg.Model)
		}
		if len(st.InstalledModels) == 0 {
			if en {
				return nil, fmt.Errorf("Ollama is running but no model is installed. Click 'Quick Setup' to pull %s", cfg.Model)
			}
			return nil, fmt.Errorf("Ollama 已运行但尚未拉取模型，请点击上方「一键就绪」拉取 %s", cfg.Model)
		}
	}

	// Automatic rolling session compaction to keep CPU small-model context fast & coherent
	memorySummary := strings.TrimSpace(req.MemorySummary)
	workingMsgs := req.Messages
	compacted := false
	compactedCount := 0
	const keepRecent = 4 // keep latest 2 turns verbatim; compress older turns into rolling memory

	if shouldCompact(workingMsgs, keepRecent) {
		toCompress := workingMsgs[:len(workingMsgs)-keepRecent]
		workingMsgs = workingMsgs[len(workingMsgs)-keepRecent:]
		memorySummary = e.summarizeMemory(ctx, cfg, st.ActiveModel, memorySummary, toCompress, req.Lang)
		compacted = true
		compactedCount = len(toCompress)
	}

	sysPrompt := buildSystemPrompt(req.HostName, req.HostOS, memorySummary, req.Lang, enableThinking)
	finalMsgs := attachTerminalContext(workingMsgs, req.TerminalContext, req.Lang)

	var (
		reply    string
		thinking string
		err      error
		engine   string
		model    string
	)

	if cfg.Provider == "openai" {
		engine = "openai"
		model = cfg.Model
		reply, thinking, err = e.callOpenAIChat(ctx, cfg, sysPrompt, finalMsgs, enableThinking)
	} else {
		engine = "ollama"
		model = st.ActiveModel
		reply, thinking, err = e.callOllamaChat(ctx, cfg.BaseURL, st.ActiveModel, sysPrompt, finalMsgs, enableThinking)
	}
	if err != nil {
		return nil, err
	}

	return &ChatResponse{
		Reply:          strings.TrimSpace(reply),
		Thinking:       strings.TrimSpace(thinking),
		MemorySummary:  memorySummary,
		Compacted:      compacted,
		CompactedCount: compactedCount,
		Engine:         engine,
		Model:          model,
		DurationMs:     time.Since(start).Milliseconds(),
	}, nil
}

// Compact manually compresses older conversation turns into rolling memory.
func (e *Engine) Compact(ctx context.Context, req CompactRequest) (*CompactResponse, error) {
	if len(req.Messages) == 0 {
		return &CompactResponse{MemorySummary: strings.TrimSpace(req.MemorySummary), CompactedCount: 0}, nil
	}
	st := e.Status(ctx, req.Lang)
	summary := e.summarizeMemory(ctx, st.Config, st.ActiveModel, strings.TrimSpace(req.MemorySummary), req.Messages, req.Lang)
	return &CompactResponse{
		MemorySummary:  summary,
		CompactedCount: len(req.Messages),
	}, nil
}

func shouldCompact(messages []ChatMessage, keepRecent int) bool {
	if len(messages) <= keepRecent+2 {
		return false
	}
	if len(messages) >= 8 {
		return true
	}
	totalChars := 0
	for _, m := range messages {
		totalChars += len(m.Content)
	}
	return totalChars > 3200
}

func attachTerminalContext(messages []ChatMessage, terminalCtx, lang string) []ChatMessage {
	trimmedCtx := truncateTail(strings.TrimSpace(terminalCtx), 2600, lang)
	out := make([]ChatMessage, len(messages))
	copy(out, messages)
	if trimmedCtx == "" || len(out) == 0 {
		return out
	}
	last := len(out) - 1
	if out[last].Role == "user" {
		if isEnglish(lang) {
			out[last].Content = out[last].Content + "\n\n[Latest Terminal Output]\n```text\n" + trimmedCtx + "\n```"
		} else {
			out[last].Content = out[last].Content + "\n\n【当前终端最新输出】\n```text\n" + trimmedCtx + "\n```"
		}
	}
	return out
}

func truncateTail(s string, maxRunes int, lang string) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if isEnglish(lang) {
		return "...(earlier output truncated)\n" + string(r[len(r)-maxRunes:])
	}
	return "...(已省略更早输出)\n" + string(r[len(r)-maxRunes:])
}

func (e *Engine) summarizeMemory(
	ctx context.Context,
	cfg Config,
	activeModel string,
	prevSummary string,
	olderMsgs []ChatMessage,
	lang string,
) string {
	en := isEnglish(lang)
	var transcript strings.Builder
	if prevSummary != "" {
		if en {
			transcript.WriteString("[Existing Memory]\n")
		} else {
			transcript.WriteString("【已有历史记忆】\n")
		}
		transcript.WriteString(prevSummary)
		transcript.WriteString("\n\n")
	}
	if en {
		transcript.WriteString("[New Conversation Turns to Merge]\n")
	} else {
		transcript.WriteString("【需要合并压缩的新增对话】\n")
	}
	for _, m := range olderMsgs {
		roleLabel := "用户"
		if en {
			roleLabel = "User"
			if m.Role == "assistant" {
				roleLabel = "Assistant"
			}
		} else if m.Role == "assistant" {
			roleLabel = "助手"
		}
		transcript.WriteString(roleLabel)
		transcript.WriteString(": ")
		transcript.WriteString(truncateTail(strings.TrimSpace(m.Content), 450, lang))
		transcript.WriteString("\n")
	}

	sumSys := "你是运维会话压缩器。请将对话合并压缩为不超过 220 字的中文要点记忆，保留：排查目标、已执行的关键命令、终端发现的报错/结论、下一步待办。不要寒暄，不要输出代码块外多余解释。\n/no_think"
	if en {
		sumSys = "You are an ops session compactor. Merge and compress the conversation into concise bullet points (under 180 words) in English, preserving: troubleshooting goal, key executed commands, observed errors/findings, and next steps. No filler.\n/no_think"
	}
	sumMsgs := []ChatMessage{{Role: "user", Content: transcript.String()}}

	sctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	var (
		res string
		err error
	)
	if cfg.Provider == "openai" && cfg.BaseURL != "" && cfg.Model != "" {
		res, _, err = e.callOpenAIChat(sctx, cfg, sumSys, sumMsgs, false)
	} else if activeModel != "" {
		res, _, err = e.callOllamaChat(sctx, cfg.BaseURL, activeModel, sumSys, sumMsgs, false)
	} else {
		err = fmt.Errorf("no active model")
	}
	if err == nil && strings.TrimSpace(res) != "" {
		return truncateTail(strings.TrimSpace(res), 700, lang)
	}
	return extractiveCompact(prevSummary, olderMsgs, lang)
}

func extractiveCompact(prevSummary string, msgs []ChatMessage, lang string) string {
	en := isEnglish(lang)
	var b strings.Builder
	if prevSummary != "" {
		b.WriteString(truncateTail(prevSummary, 300, lang))
		b.WriteString("\n")
	}
	for _, m := range msgs {
		line := strings.ReplaceAll(strings.TrimSpace(m.Content), "\n", " ")
		r := []rune(line)
		if len(r) > 100 {
			line = string(r[:100]) + "..."
		}
		if en {
			if m.Role == "user" {
				b.WriteString("- Q: " + line + "\n")
			} else {
				b.WriteString("- A: " + line + "\n")
			}
		} else {
			if m.Role == "user" {
				b.WriteString("- 问: " + line + "\n")
			} else {
				b.WriteString("- 答: " + line + "\n")
			}
		}
	}
	return truncateTail(strings.TrimSpace(b.String()), 700, lang)
}

func buildSystemPrompt(hostName, hostOS, memorySummary, lang string, enableThinking bool) string {
	if isEnglish(lang) {
		ctxLine := ""
		if hostName != "" || hostOS != "" {
			ctxLine = fmt.Sprintf(" Connected host: %s (%s).", hostName, hostOS)
		}
		base := "You are the WebOps Terminal Ops AI Assistant, specializing in Linux, Docker, Systemd, networking/firewall troubleshooting, and GPU/HPC cluster operations." + ctxLine +
			"\nGuidelines:" +
			"\n1. Always answer with clear, concise natural-language explanation or analysis—never reply with bare commands alone." +
			"\n2. Only include executable ```bash code blocks when the user actually needs to run commands to inspect, fix, or deploy something on the host. For conceptual questions, explanations, log/error interpretation, comparisons, or general Q&A that do not require running a command, answer directly in plain text without outputting ```bash blocks." +
			"\n3. If the user message includes [Latest Terminal Output], analyze the printed output or errors first; if the existing output already answers the question, give the conclusion directly without emitting unnecessary commands." +
			"\n4. When commands are genuinely needed, put runnable shell commands inside ```bash code blocks (provide multi-line scripts or separate step blocks naturally for multi-step tasks rather than artificially compressing into one command), briefly explain what they do, and avoid interactive full-screen tools (e.g., use `top -bn1` instead of `top`)."
		if memorySummary != "" {
			base += "\n\n[Session Memory]\n" + memorySummary
		}
		if !enableThinking {
			base += "\n/no_think"
		}
		return base
	}

	ctxLine := ""
	if hostName != "" || hostOS != "" {
		ctxLine = fmt.Sprintf("当前连接主机：%s (%s)。", hostName, hostOS)
	}
	base := "你是 WebOps 终端运维 AI 助手，擅长 Linux、Docker、Systemd、网络与防火墙排查、GPU/超算集群部署与运维。" + ctxLine +
		"\n回答规范：" +
		"\n1. 始终用简洁清晰的自然语言直接回答问题、解释原因或分析现象，不要只输出裸命令。" +
		"\n2. 只有在确实需要在服务器上执行操作、排查或部署时，才输出可执行的 ```bash 代码块；对于概念问答、原理解释、报错/日志解读、方案对比或无需执行命令的问题，直接用文字清晰作答，不要强行输出 ```bash 代码块。" +
		"\n3. 如果用户消息中附带【当前终端最新输出】，请先结合终端打印内容解读结果或定位报错原因；若已有输出已经足够回答用户问题，直接给出结论，无需再输出多余命令。" +
		"\n4. 确实需要执行命令时：将可直接执行的 Shell 命令放入 ```bash 代码块中，可按实际需要给出完整的多行脚本或分步代码块（不要强行压缩成单条），简要说明作用，并避免交互式全屏命令（如用 `top -bn1` 代替 `top`）。"
	if memorySummary != "" {
		base += "\n\n【本会话历史记忆】\n" + memorySummary
	}
	if !enableThinking {
		base += "\n/no_think"
	}
	return base
}

var thinkBlockRe = regexp.MustCompile(`(?s)<think>(.*?)</think>\s*`)

func splitThinkTags(raw string, keepThinking bool) (reply string, thinking string) {
	matches := thinkBlockRe.FindAllStringSubmatch(raw, -1)
	if len(matches) > 0 && keepThinking {
		parts := make([]string, 0, len(matches))
		for _, m := range matches {
			if t := strings.TrimSpace(m[1]); t != "" {
				parts = append(parts, t)
			}
		}
		thinking = strings.Join(parts, "\n")
	}
	reply = strings.TrimSpace(thinkBlockRe.ReplaceAllString(raw, ""))
	return reply, thinking
}

func (e *Engine) callOllamaChat(
	ctx context.Context,
	baseURL, modelName, sysPrompt string,
	messages []ChatMessage,
	enableThinking bool,
) (reply string, thinking string, err error) {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	ollamaMsgs := make([]map[string]string, 0, len(messages)+1)
	ollamaMsgs = append(ollamaMsgs, map[string]string{"role": "system", "content": sysPrompt})
	startIdx := 0
	if len(messages) > 8 {
		startIdx = len(messages) - 8
	}
	for _, m := range messages[startIdx:] {
		ollamaMsgs = append(ollamaMsgs, map[string]string{"role": m.Role, "content": m.Content})
	}

	numPredict := 1024
	if enableThinking {
		numPredict = 2048
	}
	payload := map[string]any{
		"model":    modelName,
		"messages": ollamaMsgs,
		"stream":   false,
		"think":    enableThinking,
		"options": map[string]any{
			"temperature": 0.3,
			"num_predict": numPredict,
		},
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/chat", bytes.NewReader(b))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", "", fmt.Errorf("ollama status %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Message struct {
			Content  string `json:"content"`
			Thinking string `json:"thinking"`
		} `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", err
	}
	cleanReply, tagThinking := splitThinkTags(out.Message.Content, enableThinking)
	finalThinking := ""
	if enableThinking {
		if strings.TrimSpace(out.Message.Thinking) != "" {
			finalThinking = strings.TrimSpace(out.Message.Thinking)
		} else {
			finalThinking = tagThinking
		}
	}
	return cleanReply, finalThinking, nil
}

func (e *Engine) callOpenAIChat(
	ctx context.Context,
	cfg Config,
	sysPrompt string,
	messages []ChatMessage,
	enableThinking bool,
) (reply string, thinking string, err error) {
	endpoint := strings.TrimRight(cfg.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}
	oaiMsgs := make([]map[string]string, 0, len(messages)+1)
	oaiMsgs = append(oaiMsgs, map[string]string{"role": "system", "content": sysPrompt})
	startIdx := 0
	if len(messages) > 8 {
		startIdx = len(messages) - 8
	}
	for _, m := range messages[startIdx:] {
		oaiMsgs = append(oaiMsgs, map[string]string{"role": m.Role, "content": m.Content})
	}

	maxTokens := 1024
	if enableThinking {
		maxTokens = 2048
	}
	payload := map[string]any{
		"model":       cfg.Model,
		"messages":    oaiMsgs,
		"temperature": 0.3,
		"max_tokens":  maxTokens,
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", "", fmt.Errorf("openai endpoint status %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", err
	}
	if len(out.Choices) == 0 {
		return "", "", fmt.Errorf("empty choices")
	}
	cleanReply, tagThinking := splitThinkTags(out.Choices[0].Message.Content, enableThinking)
	finalThinking := ""
	if enableThinking {
		if strings.TrimSpace(out.Choices[0].Message.ReasoningContent) != "" {
			finalThinking = strings.TrimSpace(out.Choices[0].Message.ReasoningContent)
		} else {
			finalThinking = tagThinking
		}
	}
	return cleanReply, finalThinking, nil
}
