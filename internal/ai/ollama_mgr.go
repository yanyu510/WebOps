package ai

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type BootstrapState struct {
	Running bool   `json:"running"`
	Stage   string `json:"stage"` // idle, installing_ollama, starting_ollama, pulling_model, done, failed
	Model   string `json:"model,omitempty"`
	Percent int    `json:"percent"`
	Message string `json:"message,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (e *Engine) getBootstrap() BootstrapState {
	e.bootMu.RLock()
	defer e.bootMu.RUnlock()
	return e.bootstrap
}

func (e *Engine) setBootstrap(st BootstrapState) {
	e.bootMu.Lock()
	e.bootstrap = st
	e.bootMu.Unlock()
}

func (e *Engine) findOllamaBinary() string {
	candidates := []string{
		filepath.Join(e.dataDir, "ollama-runtime", "bin", "ollama"),
		filepath.Join(e.dataDir, "ollama-runtime", "Ollama.app", "Contents", "Resources", "ollama"),
		filepath.Join(e.dataDir, "bin", "ollama"),
	}
	// Also check alongside the webops executable (for pre-bundled offline deployments)
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "ollama"),
			filepath.Join(exeDir, "ollama-runtime", "bin", "ollama"),
		)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("ollama"); err == nil && p != "" {
		return p
	}
	for _, p := range []string{
		"/usr/local/bin/ollama",
		"/opt/homebrew/bin/ollama",
		"/usr/bin/ollama",
		"/Applications/Ollama.app/Contents/Resources/ollama",
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// StartManagedOllamaIfPresent automatically starts local `ollama serve` on control node boot
// when autoStartOllama is enabled and an ollama binary is already installed.
func (e *Engine) StartManagedOllamaIfPresent() {
	cfg := e.GetConfig()
	if !cfg.AutoStartOllama || cfg.Provider != "ollama" {
		return
	}
	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	if _, ok := e.probeOllama(context.Background(), baseURL); ok {
		return
	}
	binPath := e.findOllamaBinary()
	if binPath == "" {
		return
	}
	go func() {
		_ = e.startOllamaProcess(binPath, baseURL)
	}()
}

// Close stops any managed `ollama serve` subprocess started by WebOps.
func (e *Engine) Close() {
	e.procMu.Lock()
	cmd := e.ollamaCmd
	e.ollamaCmd = nil
	e.procMu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (e *Engine) startOllamaProcess(binPath, baseURL string) error {
	if _, ok := e.probeOllama(context.Background(), baseURL); ok {
		return nil
	}

	e.procMu.Lock()
	if e.ollamaCmd != nil && e.ollamaCmd.Process != nil && e.ollamaCmd.ProcessState == nil {
		e.procMu.Unlock()
	} else {
		logPath := filepath.Join(e.dataDir, "ollama.log")
		logFile, _ := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)

		cmd := exec.Command(binPath, "serve")
		env := append(os.Environ(), "OLLAMA_HOST=127.0.0.1:11434")
		// If using self-contained runtime under dataDir, keep its libs & models self-contained
		if strings.HasPrefix(binPath, e.dataDir) {
			libDir := filepath.Join(e.dataDir, "ollama-runtime", "lib", "ollama")
			if _, err := os.Stat(libDir); err == nil {
				env = append(env, "LD_LIBRARY_PATH="+libDir+":"+os.Getenv("LD_LIBRARY_PATH"))
			}
			modelsDir := filepath.Join(e.dataDir, "ollama-models")
			_ = os.MkdirAll(modelsDir, 0o700)
			env = append(env, "OLLAMA_MODELS="+modelsDir)
		}
		cmd.Env = env
		if logFile != nil {
			cmd.Stdout = logFile
			cmd.Stderr = logFile
		}
		if err := cmd.Start(); err != nil {
			if logFile != nil {
				_ = logFile.Close()
			}
			e.procMu.Unlock()
			return fmt.Errorf("启动 ollama serve 失败: %w", err)
		}
		e.ollamaCmd = cmd
		e.procMu.Unlock()

		go func(c *exec.Cmd, lf *os.File) {
			_ = c.Wait()
			if lf != nil {
				_ = lf.Close()
			}
			e.procMu.Lock()
			if e.ollamaCmd == c {
				e.ollamaCmd = nil
			}
			e.procMu.Unlock()
		}(cmd, logFile)
	}

	// Wait up to 20s for Ollama HTTP API to become ready
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := e.probeOllama(context.Background(), baseURL); ok {
			return nil
		}
		time.Sleep(400 * time.Millisecond)
	}
	return fmt.Errorf("ollama serve 已启动但等待 %s 就绪超时，请检查 %s/ollama.log", baseURL, e.dataDir)
}

// StartBootstrap asynchronously installs Ollama (if missing), starts `ollama serve` (if stopped),
// and pulls the requested model (default: qwen3:1.7b) with live progress tracking.
func (e *Engine) StartBootstrap(modelName string) error {
	e.bootMu.Lock()
	if e.bootstrap.Running {
		e.bootMu.Unlock()
		return fmt.Errorf("当前已有安装或拉取任务正在进行中")
	}
	modelName = strings.TrimSpace(modelName)
	if modelName == "" {
		cfg := e.GetConfig()
		modelName = cfg.Model
		if modelName == "" {
			modelName = DefaultModel
		}
	}
	e.bootstrap = BootstrapState{
		Running: true,
		Stage:   "starting_ollama",
		Model:   modelName,
		Percent: 5,
		Message: "正在检查本机 Ollama 运行环境...",
	}
	e.bootMu.Unlock()

	go e.runBootstrap(modelName)
	return nil
}

func (e *Engine) runBootstrap(modelName string) {
	cfg := e.GetConfig()
	baseURL := cfg.BaseURL
	if baseURL == "" || cfg.Provider == "openai" {
		baseURL = "http://127.0.0.1:11434"
	}

	// Step 1: Check if Ollama API is already reachable
	if _, ok := e.probeOllama(context.Background(), baseURL); !ok {
		binPath := e.findOllamaBinary()
		if binPath == "" {
			e.setBootstrap(BootstrapState{
				Running: true,
				Stage:   "installing_ollama",
				Model:   modelName,
				Percent: 10,
				Message: fmt.Sprintf("未检测到 Ollama，正在自动下载官方轻量运行时 (%s/%s)...", runtime.GOOS, runtime.GOARCH),
			})
			var err error
			binPath, err = e.installOllamaRuntime(modelName)
			if err != nil {
				e.setBootstrap(BootstrapState{
					Running: false,
					Stage:   "failed",
					Model:   modelName,
					Error:   err.Error(),
					Message: "自动安装 Ollama 失败",
				})
				return
			}
		}

		e.setBootstrap(BootstrapState{
			Running: true,
			Stage:   "starting_ollama",
			Model:   modelName,
			Percent: 35,
			Message: "正在后台启动本地 Ollama 服务...",
		})
		if err := e.startOllamaProcess(binPath, baseURL); err != nil {
			e.setBootstrap(BootstrapState{
				Running: false,
				Stage:   "failed",
				Model:   modelName,
				Error:   err.Error(),
				Message: "启动 Ollama 服务失败",
			})
			return
		}
	}

	// Step 2: Check if target model is already installed
	if installed, ok := e.probeOllama(context.Background(), baseURL); ok {
		for _, m := range installed {
			if m.Name == modelName {
				cfg.Model = modelName
				cfg.Provider = "ollama"
				_ = e.SaveConfig(cfg)
				e.setBootstrap(BootstrapState{
					Running: false,
					Stage:   "done",
					Model:   modelName,
					Percent: 100,
					Message: fmt.Sprintf("Ollama 与 %s 已就绪", modelName),
				})
				return
			}
		}
	}

	// Step 3: Pull target model with streaming progress
	e.setBootstrap(BootstrapState{
		Running: true,
		Stage:   "pulling_model",
		Model:   modelName,
		Percent: 40,
		Message: fmt.Sprintf("正在拉取模型 %s ...", modelName),
	})
	if err := e.pullModelStreaming(context.Background(), baseURL, modelName); err != nil {
		e.setBootstrap(BootstrapState{
			Running: false,
			Stage:   "failed",
			Model:   modelName,
			Error:   err.Error(),
			Message: fmt.Sprintf("拉取模型 %s 失败", modelName),
		})
		return
	}

	cfg.Model = modelName
	cfg.Provider = "ollama"
	_ = e.SaveConfig(cfg)
	e.setBootstrap(BootstrapState{
		Running: false,
		Stage:   "done",
		Model:   modelName,
		Percent: 100,
		Message: fmt.Sprintf("模型 %s 已就绪（默认关闭 Thinking，纯 CPU 极速推理）", modelName),
	})
}

func (e *Engine) installOllamaRuntime(modelName string) (string, error) {
	runtimeDir := filepath.Join(e.dataDir, "ollama-runtime")
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		return "", err
	}

	switch runtime.GOOS {
	case "linux":
		arch := runtime.GOARCH
		if arch != "amd64" && arch != "arm64" {
			return "", fmt.Errorf("暂不支持自动安装 %s/%s 的 Ollama，请手动安装后重试", runtime.GOOS, arch)
		}
		url := fmt.Sprintf("https://ollama.com/download/ollama-linux-%s.tgz", arch)
		tgzPath := filepath.Join(e.dataDir, fmt.Sprintf("ollama-linux-%s.tgz", arch))
		defer os.Remove(tgzPath)

		if err := e.downloadFileWithProgress(url, tgzPath, func(pct int, msg string) {
			// Map download 0-100% into overall 10-30%
			e.setBootstrap(BootstrapState{
				Running: true,
				Stage:   "installing_ollama",
				Model:   modelName,
				Percent: 10 + pct/5,
				Message: "正在下载 Ollama 运行时: " + msg,
			})
		}); err != nil {
			return "", fmt.Errorf("下载 Ollama 失败: %w", err)
		}

		e.setBootstrap(BootstrapState{
			Running: true,
			Stage:   "installing_ollama",
			Model:   modelName,
			Percent: 32,
			Message: "正在解压 Ollama 运行时...",
		})
		if err := extractTarGz(tgzPath, runtimeDir); err != nil {
			return "", fmt.Errorf("解压 Ollama 失败: %w", err)
		}
		bin := filepath.Join(runtimeDir, "bin", "ollama")
		if _, err := os.Stat(bin); err != nil {
			return "", fmt.Errorf("解压后未找到 bin/ollama: %w", err)
		}
		_ = os.Chmod(bin, 0o755)
		return bin, nil

	case "darwin":
		if brewPath, err := exec.LookPath("brew"); err == nil && brewPath != "" {
			e.setBootstrap(BootstrapState{
				Running: true,
				Stage:   "installing_ollama",
				Model:   modelName,
				Percent: 20,
				Message: "正在通过 Homebrew 安装 Ollama...",
			})
			cmd := exec.Command(brewPath, "install", "ollama")
			if out, err := cmd.CombinedOutput(); err == nil {
				if p := e.findOllamaBinary(); p != "" {
					return p, nil
				}
			} else {
				_ = out // fall through to direct download
			}
		}
		zipURL := "https://ollama.com/download/Ollama-darwin.zip"
		zipPath := filepath.Join(e.dataDir, "Ollama-darwin.zip")
		defer os.Remove(zipPath)
		if err := e.downloadFileWithProgress(zipURL, zipPath, func(pct int, msg string) {
			e.setBootstrap(BootstrapState{
				Running: true,
				Stage:   "installing_ollama",
				Model:   modelName,
				Percent: 10 + pct/5,
				Message: "正在下载 macOS Ollama: " + msg,
			})
		}); err != nil {
			return "", fmt.Errorf("下载 macOS Ollama 失败: %w", err)
		}
		cmd := exec.Command("/usr/bin/unzip", "-oq", zipPath, "-d", runtimeDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("解压 Ollama-darwin.zip 失败: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		bin := filepath.Join(runtimeDir, "Ollama.app", "Contents", "Resources", "ollama")
		if _, err := os.Stat(bin); err != nil {
			return "", fmt.Errorf("解压后未找到 ollama 可执行文件")
		}
		_ = os.Chmod(bin, 0o755)
		return bin, nil

	default:
		return "", fmt.Errorf("请先在当前系统 (%s) 手动安装 Ollama 后重试", runtime.GOOS)
	}
}

func (e *Engine) downloadFileWithProgress(url, dstPath string, onProgress func(pct int, msg string)) error {
	client := &http.Client{Timeout: 20 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	total := resp.ContentLength
	var written int64
	buf := make([]byte, 64*1024)
	lastReport := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			written += int64(n)
			if time.Since(lastReport) >= 400*time.Millisecond {
				pct := 0
				msg := fmt.Sprintf("%.1f MB", float64(written)/1024/1024)
				if total > 0 {
					pct = int(written * 100 / total)
					msg = fmt.Sprintf("%.1f / %.1f MB (%d%%)", float64(written)/1024/1024, float64(total)/1024/1024, pct)
				}
				onProgress(pct, msg)
				lastReport = time.Now()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}

func extractTarGz(tgzPath, destDir string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	cleanDest := filepath.Clean(destDir)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(cleanDest, filepath.Clean(hdr.Name))
		if !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) && target != cleanDest {
			continue // prevent tar-slip
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return err
			}
			_ = out.Close()
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			_ = os.Symlink(hdr.Linkname, target)
		}
	}
	return nil
}

func (e *Engine) pullModelStreaming(ctx context.Context, baseURL, modelName string) error {
	body, _ := json.Marshal(map[string]any{
		"name":   modelName,
		"stream": true,
	})
	pctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/pull", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("无法连接本机 Ollama (%s): %w", baseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ollama pull HTTP %d: %s", resp.StatusCode, string(raw))
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var line struct {
			Status    string `json:"status"`
			Total     int64  `json:"total"`
			Completed int64  `json:"completed"`
			Error     string `json:"error"`
		}
		if json.Unmarshal(sc.Bytes(), &line) != nil {
			continue
		}
		if line.Error != "" {
			return fmt.Errorf("ollama pull error: %s", line.Error)
		}
		pct := 45
		msg := line.Status
		if line.Total > 0 {
			dlPct := int(line.Completed * 100 / line.Total)
			pct = 40 + (dlPct * 58 / 100)
			msg = fmt.Sprintf("%s (%.0f / %.0f MB · %d%%)", line.Status, float64(line.Completed)/1024/1024, float64(line.Total)/1024/1024, dlPct)
		}
		e.setBootstrap(BootstrapState{
			Running: true,
			Stage:   "pulling_model",
			Model:   modelName,
			Percent: pct,
			Message: msg,
		})
	}
	return sc.Err()
}
