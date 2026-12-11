import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Archive,
  Check,
  Copy,
  Download,
  ExternalLink,
  File as FileIcon,
  Folder,
  FolderPlus,
  FolderUp,
  GripHorizontal,
  History,
  Home,
  Pin,
  PinOff,
  Play,
  RefreshCw,
  Search,
  Send,
  Settings,
  ShieldAlert,
  Sparkles,
  Terminal as TerminalIcon,
  Trash2,
  Upload,
  X,
  Zap,
} from 'lucide-react';
import { api, buildDownloadUrl } from '../api/client';
import { useI18n } from '../i18n';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type { AIChatMessage, AIConfig, AIStatus, FileEntry, TerminalHistoryItem } from '../types';
import { FOLDER_INPUT_ATTRS, extractDroppedFiles } from '../utils/fileUpload';
import { formatBytes, formatTime } from '../utils/format';

interface Props {
  open: boolean;
  floating: boolean;
  onToggleFloating: () => void;
  onClose: () => void;
  historyItems: TerminalHistoryItem[];
  loadingHistory: boolean;
  onRefreshHistory: () => void;
  onDeleteHistory: (id: number) => void;
  onClearHistory: () => void;
  onExecuteCommand: (cmd: string) => void;
  getTerminalContext: () => string;
  hasOpenTerminal: boolean;
  targetLabel: string;
  activeHostId?: string;
  activeHostName?: string;
  activeHostOS?: string;
  syncMode: boolean;
  syncedHostCount: number;
  filesRefreshKey: number;
  onRequestUpload: (files: File[], targetDir: string) => void;
  onOpenFullFilesPage: (hostId?: string) => void;
  embedded?: boolean;
  controlledTab?: 'history' | 'ai' | 'files';
}

const EXEC_SHELL_LANGS = new Set(['', 'bash', 'sh', 'shell', 'zsh', 'console']);

const DANGEROUS_CMD_RE =
  /(?:rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:\/(?:\s|$|\*)|~|\$HOME)|mkfs\b|fdisk\b|parted\b|wipefs\b|dd\s+if=|:\(\)\s*\{|>\s*\/dev\/(?:sd|nvme|vd|hd)[a-z0-9]*|\b(shutdown|reboot|poweroff|halt|init\s+0)\b|chmod\s+-R\s+777\s+\/(?:\s|$)|chown\s+-R\s+[^\s]+\s+\/(?:\s|$)|\b(curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b|\/dev\/tcp\/|\bnc\b[^\n]*\s-e\b|authorized_keys|\/etc\/(?:sudoers|shadow|passwd)|iptables\s+-F\b)/i;

function isDangerousCommand(cmd: string): boolean {
  return DANGEROUS_CMD_RE.test(cmd);
}

function extractFirstExecutableBash(reply: string): string | null {
  const segs = parseMarkdownBlocks(reply);
  for (const s of segs) {
    if (s.type === 'code' && EXEC_SHELL_LANGS.has((s.lang || '').toLowerCase())) {
      const cleaned = s.content.trim();
      if (cleaned) return cleaned;
    }
  }
  return null;
}

const STARTER_PROMPTS_ZH = [
  '查看 8080 端口被谁占用',
  '排查大于 200M 的大文件',
  '查看内存和 CPU 最高进程',
  '查看 GPU 显存和温度',
  '查看 Docker 容器状态',
];

const STARTER_PROMPTS_EN = [
  'Check which process uses port 8080',
  'Find files larger than 200M',
  'Show top CPU and memory processes',
  'Check GPU VRAM and temperature',
  'Inspect Docker container status',
];

interface ParsedSegment {
  type: 'text' | 'code';
  lang?: string;
  content: string;
}

function parseMarkdownBlocks(text: string): ParsedSegment[] {
  const segments: ParsedSegment[] = [];
  const fenceRe = /```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = fenceRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      segments.push({ type: 'text', content: text.slice(lastIndex, match.index) });
    }
    segments.push({
      type: 'code',
      lang: match[1] || 'bash',
      content: match[2].trim(),
    });
    lastIndex = fenceRe.lastIndex;
  }
  if (lastIndex < text.length) {
    segments.push({ type: 'text', content: text.slice(lastIndex) });
  }
  return segments;
}

export const TerminalAssistantPanel: React.FC<Props> = ({
  open,
  floating,
  onToggleFloating,
  onClose,
  historyItems,
  loadingHistory,
  onRefreshHistory,
  onDeleteHistory,
  onClearHistory,
  onExecuteCommand,
  getTerminalContext,
  hasOpenTerminal,
  targetLabel,
  activeHostId,
  activeHostName,
  activeHostOS,
  syncMode,
  syncedHostCount,
  filesRefreshKey,
  onRequestUpload,
  onOpenFullFilesPage,
  embedded = false,
  controlledTab,
}) => {
  const { locale, isEn, L } = useI18n();
  const [tab, setTab] = useState<'history' | 'ai' | 'files'>(controlledTab || 'history');

  useEffect(() => {
    if (controlledTab) {
      setTab(controlledTab);
    }
  }, [controlledTab]);
  const [keyword, setKeyword] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [sentKey, setSentKey] = useState<string | null>(null);

  // Quick SFTP Files tab state
  const [filePath, setFilePath] = useState('~');
  const [filePathInput, setFilePathInput] = useState('~');
  const [fileFilter, setFileFilter] = useState('');
  const [fileEntries, setFileEntries] = useState<FileEntry[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [filesErr, setFilesErr] = useState('');
  const [downloadingFilePath, setDownloadingFilePath] = useState<string | null>(null);
  const [filesDragOver, setFilesDragOver] = useState(false);
  const filesDragDepthRef = useRef(0);
  const panelFileInputRef = useRef<HTMLInputElement | null>(null);
  const panelFolderInputRef = useRef<HTMLInputElement | null>(null);
  const lastLoadedHostRef = useRef<string>('');

  // Floating position & dragging
  const [pos, setPos] = useState<{ x: number; y: number }>({
    x: typeof window !== 'undefined' ? Math.max(24, window.innerWidth - 420) : 800,
    y: 64,
  });
  const dragStateRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);

  // AI state
  const [aiStatus, setAiStatus] = useState<AIStatus | null>(null);
  const [showAISettings, setShowAISettings] = useState(false);
  const [cfgDraft, setCfgDraft] = useState<AIConfig>({
    provider: 'ollama',
    baseUrl: 'http://127.0.0.1:11434',
    model: 'qwen3:1.7b',
    apiKey: '',
    enableThinking: false,
    autoStartOllama: true,
  });
  const [savingCfg, setSavingCfg] = useState(false);
  const [startingBootstrap, setStartingBootstrap] = useState(false);
  const [messages, setMessages] = useState<AIChatMessage[]>([]);
  const [memorySummary, setMemorySummary] = useState('');
  const [compactedUpTo, setCompactedUpTo] = useState(0);
  const [compacting, setCompacting] = useState(false);
  const [includeTerminalCtx, setIncludeTerminalCtx] = useState<boolean>(() => {
    try {
      return localStorage.getItem('webops_ai_read_terminal') !== '0';
    } catch {
      return true;
    }
  });
  const [autoExecute, setAutoExecute] = useState<boolean>(() => {
    try {
      return localStorage.getItem('webops_ai_auto_exec') === '1';
    } catch {
      return false;
    }
  });
  const [prompt, setPrompt] = useState('');
  const [asking, setAsking] = useState(false);
  const chatEndRef = useRef<HTMLDivElement | null>(null);

  const toggleIncludeTerminalCtx = () => {
    setIncludeTerminalCtx((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('webops_ai_read_terminal', next ? '1' : '0');
      } catch {
        // ignore
      }
      return next;
    });
  };

  const toggleAutoExecute = () => {
    setAutoExecute((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('webops_ai_auto_exec', next ? '1' : '0');
      } catch {
        // ignore
      }
      return next;
    });
  };

  const loadAIStatus = async (syncDraft = false) => {
    try {
      const st = await api.get<AIStatus>(`/api/ai/status?lang=${encodeURIComponent(locale)}`);
      setAiStatus(st);
      if (syncDraft) setCfgDraft(st.config);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (open && tab === 'ai') {
      void loadAIStatus(!aiStatus);
    }
  }, [open, tab, locale]);

  const loadFilesDir = async (hostId: string, dirPath: string) => {
    if (!hostId) return;
    setLoadingFiles(true);
    setFilesErr('');
    try {
      const res = await api.get<{ path: string; entries: FileEntry[] }>(
        `/api/files/${hostId}/list?path=${encodeURIComponent(dirPath)}`
      );
      setFilePath(res.path);
      setFilePathInput(res.path);
      setFileEntries(res.entries || []);
    } catch (err: any) {
      setFilesErr(err.message);
      setFileEntries([]);
    } finally {
      setLoadingFiles(false);
    }
  };

  useEffect(() => {
    if (!open || tab !== 'files' || !activeHostId) return;
    if (lastLoadedHostRef.current !== activeHostId) {
      lastLoadedHostRef.current = activeHostId;
      void loadFilesDir(activeHostId, '~');
    } else {
      void loadFilesDir(activeHostId, filePath || '~');
    }
  }, [open, tab, activeHostId, filesRefreshKey]);

  // Poll bootstrap / model pull progress every 1.2s while active
  useEffect(() => {
    if (!open || tab !== 'ai' || !aiStatus?.bootstrap?.running) return;
    const timer = window.setInterval(() => {
      void loadAIStatus(false);
    }, 1200);
    return () => window.clearInterval(timer);
  }, [open, tab, aiStatus?.bootstrap?.running]);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, asking]);

  // Drag handlers for floating mode
  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      const d = dragStateRef.current;
      if (!d) return;
      const nx = Math.max(8, Math.min(window.innerWidth - 340, d.origX + (e.clientX - d.startX)));
      const ny = Math.max(8, Math.min(window.innerHeight - 160, d.origY + (e.clientY - d.startY)));
      setPos({ x: nx, y: ny });
    };
    const onUp = () => {
      dragStateRef.current = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, []);

  const filteredHistory = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    if (!q) return historyItems;
    return historyItems.filter(
      (item) =>
        item.command.toLowerCase().includes(q) ||
        (item.hostName || '').toLowerCase().includes(q)
    );
  }, [historyItems, keyword]);

  const filteredFiles = useMemo(() => {
    const q = fileFilter.trim().toLowerCase();
    if (!q) return fileEntries;
    return fileEntries.filter((e) => e.name.toLowerCase().includes(q));
  }, [fileEntries, fileFilter]);

  const handlePanelDownload = async (entry: FileEntry) => {
    if (!activeHostId) return;
    const downloadUrl = `/api/files/${activeHostId}/download?path=${encodeURIComponent(entry.path)}`;
    if (!entry.isDir && entry.size > 100 * 1024 * 1024) {
      try {
        const a = document.createElement('a');
        a.href = await buildDownloadUrl(downloadUrl);
        a.download = entry.name;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } catch (err: any) {
        setFilesErr(`${L('下载失败', 'Download failed')}: ${err.message}`);
      }
      return;
    }
    setDownloadingFilePath(entry.path);
    setFilesErr('');
    try {
      await api.download(downloadUrl, {
        fallbackFilename: entry.isDir ? `${entry.name}.zip` : entry.name,
      });
    } catch (err: any) {
      setFilesErr(`${L('下载失败', 'Download failed')}: ${err.message}`);
    } finally {
      setDownloadingFilePath(null);
    }
  };

  const handlePanelMkdir = async () => {
    if (!activeHostId) return;
    const name = window.prompt(L('输入新目录名称：', 'New folder name:'));
    if (!name?.trim()) return;
    const full = filePath === '/' ? `/${name.trim()}` : `${filePath}/${name.trim()}`;
    try {
      await api.post(`/api/files/${activeHostId}/mkdir`, { path: full });
      await loadFilesDir(activeHostId, filePath);
    } catch (err: any) {
      setFilesErr(err.message);
    }
  };

  const handlePanelRemove = async (entry: FileEntry) => {
    if (!activeHostId) return;
    const ok = await confirmDialog({
      title: L('删除文件/目录', 'Delete Item'),
      message: L(
        `确定删除 ${entry.isDir ? '目录' : '文件'}「${entry.name}」吗？`,
        `Delete ${entry.isDir ? 'folder' : 'file'} "${entry.name}"?`
      ),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/api/files/${activeHostId}/remove?path=${encodeURIComponent(entry.path)}`);
      await loadFilesDir(activeHostId, filePath);
      toast.success(L(`已删除 ${entry.name}`, `Deleted ${entry.name}`));
    } catch (err: any) {
      setFilesErr(err.message);
    }
  };

  if (!open) return null;

  const handleCopy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1400);
  };

  const handleRun = (key: string, cmd: string) => {
    onExecuteCommand(cmd);
    setSentKey(key);
    setTimeout(() => setSentKey((cur) => (cur === key ? null : cur)), 1200);
  };

  const handleSendAI = async (questionOverride?: string) => {
    const q = (questionOverride ?? prompt).trim();
    if (!q || asking) return;

    const termCtx = includeTerminalCtx && hasOpenTerminal ? getTerminalContext() : '';
    const userMsg: AIChatMessage = {
      role: 'user',
      content: q,
      attachedTerminal: !!termCtx,
    };
    const nextMsgs: AIChatMessage[] = [...messages, userMsg];
    setMessages(nextMsgs);
    if (!questionOverride) setPrompt('');
    setAsking(true);

    // Only send unsummarized recent messages + rolling memory summary for fast CPU inference
    const activeWindow = nextMsgs.slice(compactedUpTo);

    try {
      const res = await api.post<{
        reply: string;
        thinking?: string;
        memorySummary?: string;
        compacted?: boolean;
        compactedCount?: number;
        engine: string;
        model: string;
        durationMs: number;
      }>('/api/ai/chat', {
        messages: activeWindow.map((m) => ({ role: m.role, content: m.content })),
        memorySummary,
        terminalContext: termCtx,
        hostName: activeHostName,
        hostOs: activeHostOS,
        lang: locale,
      });

      if (res.compacted && res.memorySummary) {
        setMemorySummary(res.memorySummary);
        setCompactedUpTo((prev) => Math.min(nextMsgs.length, prev + (res.compactedCount || 0)));
      }

      let autoExecutedCmd: string | undefined;
      let blockedCmd: string | undefined;
      if (autoExecute && hasOpenTerminal) {
        const firstCmd = extractFirstExecutableBash(res.reply);
        if (firstCmd) {
          if (isDangerousCommand(firstCmd)) {
            blockedCmd = firstCmd;
          } else {
            onExecuteCommand(firstCmd);
            autoExecutedCmd = firstCmd;
          }
        }
      }

      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: res.reply,
          thinking: res.thinking,
          engine: res.engine,
          model: res.model,
          durationMs: res.durationMs,
          autoExecutedCmd,
          blockedCmd,
        },
      ]);
    } catch (err: any) {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: `${L('请求失败', 'Request failed')}: ${err.message || L('未知错误', 'Unknown error')}`,
        },
      ]);
    } finally {
      setAsking(false);
    }
  };

  const handleManualCompact = async () => {
    const unsummarized = messages.slice(compactedUpTo);
    if (unsummarized.length < 2 || compacting) return;
    setCompacting(true);
    try {
      const keepTail = unsummarized.length > 2 ? 2 : 0;
      const toCompress = unsummarized.slice(0, unsummarized.length - keepTail);
      const res = await api.post<{ memorySummary: string; compactedCount: number }>('/api/ai/compact', {
        messages: toCompress.map((m) => ({ role: m.role, content: m.content })),
        memorySummary,
        lang: locale,
      });
      setMemorySummary(res.memorySummary || '');
      setCompactedUpTo((prev) => prev + toCompress.length);
      toast.success(L('对话记忆已压缩', 'Conversation memory compacted'));
    } catch (err: any) {
      toast.error(`${L('压缩记忆失败', 'Memory compaction failed')}: ${err.message}`);
    } finally {
      setCompacting(false);
    }
  };

  const handleSaveAIConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingCfg(true);
    try {
      const st = await api.put<AIStatus>('/api/ai/config', cfgDraft);
      setAiStatus(st);
      setCfgDraft(st.config);
      setShowAISettings(false);
      toast.success(L('AI 配置已保存', 'AI settings saved'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingCfg(false);
    }
  };

  const handleBootstrapModel = async (modelName?: string) => {
    setStartingBootstrap(true);
    try {
      const res = await api.post<{ aiStatus: AIStatus }>('/api/ai/bootstrap', {
        model: modelName || cfgDraft.model || 'qwen3:1.7b',
      });
      if (res.aiStatus) {
        setAiStatus(res.aiStatus);
      } else {
        await loadAIStatus(false);
      }
    } catch (err: any) {
      toast.error(`${L('启动自动部署失败', 'Auto-setup failed')}: ${err.message}`);
    } finally {
      setStartingBootstrap(false);
    }
  };

  const panelBody = (
    <>
      {/* Panel Header (draggable when floating; hidden when embedded inside GlobalQuickOpsDock) */}
      {!embedded && (
      <div
        onMouseDown={(e) => {
          if (!floating) return;
          if ((e.target as HTMLElement).closest('button')) return;
          dragStateRef.current = {
            startX: e.clientX,
            startY: e.clientY,
            origX: pos.x,
            origY: pos.y,
          };
        }}
        className={`flex h-11 shrink-0 items-center justify-between border-b border-slate-800/90 bg-[#101725] px-2.5 ${
          floating ? 'cursor-move select-none rounded-t-2xl' : ''
        }`}
      >
        <div className="flex items-center gap-1">
          {floating && <GripHorizontal className="mr-0.5 h-3.5 w-3.5 text-slate-500" />}
          <button
            type="button"
            onClick={() => setTab('history')}
            className={`flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium transition-colors ${
              tab === 'history'
                ? 'bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40'
                : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
            }`}
          >
            <History className="h-3.5 w-3.5" />
            {L('历史', 'History')}
            <span className="rounded bg-black/30 px-1 font-mono text-[10px]">{historyItems.length}</span>
          </button>
          <button
            type="button"
            onClick={() => setTab('ai')}
            className={`flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium transition-colors ${
              tab === 'ai'
                ? 'bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-500/40'
                : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
            }`}
          >
            <Sparkles className="h-3.5 w-3.5" />
            {L('AI', 'AI')}
          </button>
          <button
            type="button"
            onClick={() => setTab('files')}
            className={`flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-medium transition-colors ${
              tab === 'files'
                ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
            }`}
          >
            <Folder className="h-3.5 w-3.5" />
            {L('文件', 'Files')}
          </button>
        </div>

        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onToggleFloating}
            title={floating ? L('固定停靠到右侧', 'Dock panel to right') : L('切换为可拖拽悬浮面板', 'Undock as floating window')}
            className={`rounded p-1.5 transition-colors ${
              floating
                ? 'bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/25'
                : 'text-slate-400 hover:bg-slate-800 hover:text-white'
            }`}
          >
            {floating ? <Pin className="h-3.5 w-3.5" /> : <PinOff className="h-3.5 w-3.5" />}
          </button>
          <button
            type="button"
            onClick={onClose}
            title={L('收起面板', 'Close panel')}
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
      )}

      {/* TAB 1: Command History */}
      {tab === 'history' && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          <div className="flex items-center gap-1.5 border-b border-slate-800/80 p-2.5">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
              <input
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
                placeholder={L('关键字过滤命令或主机...', 'Filter commands or host...')}
                className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 py-1.5 pl-8 pr-7 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              {keyword && (
                <button
                  onClick={() => setKeyword('')}
                  className="absolute right-2 top-2 text-slate-500 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <button
              onClick={onRefreshHistory}
              title={L('重新同步远端主机 Shell history', 'Refresh remote shell history')}
              className="shrink-0 rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingHistory ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
            {historyItems.some((i) => i.source !== 'remote') && (
              <button
                onClick={onClearHistory}
                title={L('清空本地输入历史记录', 'Clear local input history')}
                className="shrink-0 rounded-lg border border-slate-800 px-2 py-1.5 text-[11px] text-slate-400 hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-400"
              >
                {L('清空', 'Clear')}
              </button>
            )}
          </div>

          <div className="border-b border-slate-800/60 bg-slate-950/50 px-3 py-1 text-[10px] text-slate-500">
            {L('已合并去重（远端 history + 已输入）· 执行目标：', 'Deduplicated (remote history + typed) · Target: ')}
            <span className="font-mono text-cyan-400">{targetLabel}</span>
          </div>

          <div className="flex-1 space-y-1.5 overflow-y-auto p-2.5">
            {filteredHistory.length === 0 ? (
              <div className="py-12 text-center text-xs text-slate-500">
                {historyItems.length === 0
                  ? L('暂无历史命令，在终端执行命令后将自动记录在此', 'No command history yet. Run commands in the terminal to record them.')
                  : L('未找到匹配该关键字的历史命令', 'No matching commands found')}
              </div>
            ) : (
              filteredHistory.map((item) => {
                const key = `hist-${item.id}`;
                return (
                  <div
                    key={item.id}
                    className="group rounded-xl border border-slate-800/80 bg-[#0c121e] p-2.5 transition-colors hover:border-slate-700"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <code className="break-all font-mono text-[11px] leading-relaxed text-emerald-200">
                        {item.command}
                      </code>
                      <div className="flex shrink-0 items-center gap-0.5">
                        <button
                          onClick={() => handleCopy(key, item.command)}
                          title={L('复制命令', 'Copy command')}
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                        >
                          {copiedKey === key ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                        <button
                          onClick={() => handleRun(key, item.command)}
                          title={`${L('发送到终端执行', 'Run in terminal')} (${targetLabel})`}
                          className="rounded p-1 text-cyan-400 hover:bg-cyan-500/20 hover:text-cyan-200"
                        >
                          {sentKey === key ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Play className="h-3.5 w-3.5" />
                          )}
                        </button>
                        {item.source !== 'remote' && (
                          <button
                            onClick={() => onDeleteHistory(item.id)}
                            title={L('删除该条本地记录', 'Delete local entry')}
                            className="hidden rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400 group-hover:block"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-slate-500">
                      <span className="flex items-center gap-1.5 truncate">
                        <span
                          className={`rounded px-1 py-0.2 text-[9px] ${
                            item.source === 'remote'
                              ? 'bg-slate-800 text-slate-400'
                              : 'bg-emerald-500/15 text-emerald-300'
                          }`}
                        >
                          {item.source === 'remote' ? 'history' : L('已输入', 'typed')}
                        </span>
                        <span className="truncate">{item.hostName || 'terminal'}</span>
                      </span>
                      <span>{item.createdAt ? formatTime(item.createdAt) : ''}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 2: AI Assistant */}
      {tab === 'ai' && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {/* AI Engine Status Header */}
          <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-950/50 px-3 py-1.5 text-[11px]">
            <div className="flex min-w-0 items-center gap-1.5">
              <span
                className={`h-2 w-2 shrink-0 rounded-full ${
                  aiStatus?.ready ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              <span className="truncate font-mono text-slate-300" title={aiStatus?.note}>
                {aiStatus?.activeEngine === 'openai'
                  ? `OpenAI: ${aiStatus.activeModel || L('未配置', 'Not set')}`
                  : `Ollama: ${aiStatus?.activeModel || 'qwen3:1.7b'}`}
              </span>
              {aiStatus && (
                <span
                  className={`shrink-0 rounded px-1 py-0.2 text-[9px] ${
                    aiStatus.config.enableThinking
                      ? 'bg-amber-500/20 text-amber-300'
                      : 'bg-slate-800 text-slate-400'
                  }`}
                >
                  {aiStatus.config.enableThinking ? L('Thinking 开', 'Thinking ON') : L('无思考', 'No Think')}
                </span>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-1">
              {messages.length - compactedUpTo >= 4 && (
                <button
                  onClick={handleManualCompact}
                  disabled={compacting}
                  title={L('立即压缩早期对话到会话记忆（减轻小模型上下文压力）', 'Compact earlier messages into session memory')}
                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300 disabled:opacity-40"
                >
                  <Archive className={`h-3.5 w-3.5 ${compacting ? 'animate-pulse text-cyan-400' : ''}`} />
                </button>
              )}
              {(messages.length > 0 || memorySummary) && (
                <button
                  onClick={() => {
                    setMessages([]);
                    setMemorySummary('');
                    setCompactedUpTo(0);
                  }}
                  title={L('清空对话与会话记忆', 'Clear chat & session memory')}
                  className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
              <button
                onClick={() => {
                  setShowAISettings((v) => !v);
                  void loadAIStatus(true);
                }}
                title={L('配置本地 Ollama / qwen3:1.7b / Thinking 开关', 'Configure Ollama / OpenAI / Thinking mode')}
                className={`rounded p-1 ${
                  showAISettings
                    ? 'bg-indigo-500/20 text-indigo-300'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <Settings className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Live Ollama Auto-Install / Model Pull Progress Bar */}
          {aiStatus?.bootstrap?.running && (
            <div className="border-b border-indigo-500/30 bg-indigo-500/10 px-3 py-2 text-[11px]">
              <div className="mb-1 flex items-center justify-between gap-2 text-indigo-200">
                <span className="flex items-center gap-1.5 truncate">
                  <RefreshCw className="h-3 w-3 shrink-0 animate-spin text-indigo-400" />
                  <span className="truncate">
                    {aiStatus.bootstrap.message || L('正在准备本地模型...', 'Preparing local model...')}
                  </span>
                </span>
                <span className="shrink-0 font-mono">{aiStatus.bootstrap.percent}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-indigo-500 transition-all duration-300"
                  style={{ width: `${Math.min(100, Math.max(5, aiStatus.bootstrap.percent))}%` }}
                />
              </div>
            </div>
          )}

          {aiStatus?.bootstrap?.stage === 'failed' && aiStatus.bootstrap.error && (
            <div className="border-b border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[11px] text-rose-300">
              {aiStatus.bootstrap.message}: {aiStatus.bootstrap.error}
            </div>
          )}

          {/* One-click Ollama + qwen3:1.7b quick setup banner when not ready yet */}
          {aiStatus &&
            !aiStatus.bootstrap?.running &&
            aiStatus.config.provider === 'ollama' &&
            (!aiStatus.ollamaAvailable ||
              !aiStatus.installedModels.some(
                (m) => m.name === (aiStatus.config.model || 'qwen3:1.7b')
              )) && (
              <div className="flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/70 px-3 py-2 text-[11px]">
                <span className="truncate text-slate-300">
                  {!aiStatus.ollamaInstalled
                    ? L(
                        `一键下载 Ollama 并拉取 ${aiStatus.config.model || 'qwen3:1.7b'}`,
                        `Download Ollama & pull ${aiStatus.config.model || 'qwen3:1.7b'}`
                      )
                    : !aiStatus.ollamaAvailable
                    ? L(
                        `拉起本机 Ollama 并就绪 ${aiStatus.config.model || 'qwen3:1.7b'}`,
                        `Start local Ollama & ready ${aiStatus.config.model || 'qwen3:1.7b'}`
                      )
                    : L(
                        `一键拉取默认模型 ${aiStatus.config.model || 'qwen3:1.7b'}`,
                        `Pull default model ${aiStatus.config.model || 'qwen3:1.7b'}`
                      )}
                </span>
                <button
                  type="button"
                  disabled={startingBootstrap}
                  onClick={() => handleBootstrapModel(aiStatus.config.model || 'qwen3:1.7b')}
                  className="flex shrink-0 items-center gap-1 rounded-md bg-indigo-600 px-2 py-1 text-[10px] font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
                >
                  <Download className="h-3 w-3" />
                  {L('一键就绪', '1-Click Setup')}
                </button>
              </div>
            )}

          {/* Inline AI Settings Drawer */}
          {showAISettings && (
            <div className="max-h-80 overflow-y-auto border-b border-slate-800 bg-[#0b111d] p-3 text-xs">
              <form onSubmit={handleSaveAIConfig} className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-white">{L('本地 Ollama / 模型配置', 'AI Provider & Model Settings')}</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] ${
                      aiStatus?.ollamaAvailable
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : aiStatus?.ollamaInstalled
                        ? 'bg-amber-500/15 text-amber-300'
                        : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {aiStatus?.ollamaAvailable
                      ? L('Ollama 运行中', 'Ollama Running')
                      : aiStatus?.ollamaInstalled
                      ? L('已安装未启动', 'Installed (Stopped)')
                      : L('未安装（支持一键下载）', 'Not Installed (1-Click Ready)')}
                  </span>
                </div>

                {aiStatus?.note && (
                  <p className="text-[11px] leading-relaxed text-slate-400">{aiStatus.note}</p>
                )}

                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">{L('模型来源', 'Provider')}</label>
                  <select
                    value={cfgDraft.provider}
                    onChange={(e) => {
                      const next = e.target.value as AIConfig['provider'];
                      setCfgDraft({
                        ...cfgDraft,
                        provider: next,
                        baseUrl:
                          next === 'ollama' && !cfgDraft.baseUrl
                            ? 'http://127.0.0.1:11434'
                            : cfgDraft.baseUrl,
                        model: next === 'ollama' && !cfgDraft.model ? 'qwen3:1.7b' : cfgDraft.model,
                      });
                    }}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  >
                    <option value="ollama">{L('本机 Ollama（默认 qwen3:1.7b）', 'Local Ollama (default qwen3:1.7b)')}</option>
                    <option value="openai">
                      {L('OpenAI 兼容接口（llama-server / vLLM / 云端 API）', 'OpenAI-Compatible API (llama-server / vLLM / Cloud)')}
                    </option>
                  </select>
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">{L('服务地址', 'Base URL')}</label>
                    <input
                      value={cfgDraft.baseUrl}
                      onChange={(e) => setCfgDraft({ ...cfgDraft, baseUrl: e.target.value })}
                      placeholder={cfgDraft.provider === 'openai' ? 'https://api.openai.com/v1' : 'http://127.0.0.1:11434'}
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-[11px] text-white"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">{L('模型名称', 'Model')}</label>
                    <input
                      value={cfgDraft.model}
                      onChange={(e) => setCfgDraft({ ...cfgDraft, model: e.target.value })}
                      placeholder={cfgDraft.provider === 'openai' ? 'gpt-4o-mini / qwen3' : 'qwen3:1.7b'}
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-[11px] text-white"
                    />
                  </div>
                </div>

                {/* Thinking Mode & Auto-Start Ollama Switches */}
                <div className="space-y-1.5 rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                  <label className="flex cursor-pointer items-center justify-between gap-2 text-[11px] text-slate-200">
                    <div>
                      <div className="font-medium">{L('开启 Thinking 思考模式', 'Enable Thinking Mode')}</div>
                      <div className="text-[10px] text-slate-500">
                        {L('默认关闭（直出命令更快）；开启后展示 Qwen3 思考过程', 'Off by default for faster replies; enables Qwen3 reasoning trace')}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={cfgDraft.enableThinking}
                      onChange={(e) => setCfgDraft({ ...cfgDraft, enableThinking: e.target.checked })}
                      className="h-4 w-4 accent-indigo-500"
                    />
                  </label>
                  {cfgDraft.provider === 'ollama' && (
                    <label className="flex cursor-pointer items-center justify-between gap-2 border-t border-slate-800/80 pt-1.5 text-[11px] text-slate-200">
                      <div>
                        <div className="font-medium">{L('WebOps 启动时自动拉起本机 Ollama', 'Auto-start Local Ollama on Launch')}</div>
                        <div className="text-[10px] text-slate-500">
                          {L('自动识别同目录 / data/ollama-runtime / 系统路径中的 ollama', 'Detects ollama in binary dir, data/ollama-runtime, or system PATH')}
                        </div>
                      </div>
                      <input
                        type="checkbox"
                        checked={cfgDraft.autoStartOllama}
                        onChange={(e) => setCfgDraft({ ...cfgDraft, autoStartOllama: e.target.checked })}
                        className="h-4 w-4 accent-indigo-500"
                      />
                    </label>
                  )}
                </div>

                {cfgDraft.provider === 'openai' && (
                  <div>
                    <label className="mb-1 block text-[11px] text-slate-400">
                      {L('API Key（本地服务可留空）', 'API Key (optional for local servers)')}
                    </label>
                    <input
                      type="password"
                      value={cfgDraft.apiKey || ''}
                      onChange={(e) => setCfgDraft({ ...cfgDraft, apiKey: e.target.value })}
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                    />
                  </div>
                )}

                {/* Recommended Lightweight CPU Models (shown in Ollama mode) */}
                {cfgDraft.provider === 'ollama' && aiStatus && (
                  <div className="space-y-1.5 pt-1">
                    <div className="text-[11px] font-medium text-slate-300">
                      {L('推荐纯 CPU 轻量小模型（未装 Ollama 时自动下载并拉起）', 'Recommended CPU-Friendly Small Models (auto-downloads Ollama if needed)')}
                    </div>
                    {aiStatus.recommendedModels.map((rm) => {
                      const installed = aiStatus.installedModels.some((m) => m.name === rm.name);
                      const isPullingThis =
                        aiStatus.bootstrap?.running && aiStatus.bootstrap.model === rm.name;
                      return (
                        <div
                          key={rm.name}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5 font-mono text-[11px] text-white">
                              <span>{rm.name}</span>
                              <span className="text-[10px] text-slate-400">{rm.sizeLabel}</span>
                              {rm.recommended && (
                                <span className="rounded bg-indigo-500/20 px-1 text-[9px] text-indigo-300">
                                  {L('默认', 'Default')}
                                </span>
                              )}
                            </div>
                            <div className="truncate text-[10px] text-slate-500">{rm.description}</div>
                          </div>
                          {installed ? (
                            <button
                              type="button"
                              onClick={() => setCfgDraft({ ...cfgDraft, model: rm.name, provider: 'ollama' })}
                              className="shrink-0 rounded bg-emerald-500/15 px-2 py-1 text-[10px] text-emerald-300 hover:bg-emerald-500/25"
                            >
                              {L('选用', 'Use')}
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={aiStatus.bootstrap?.running || startingBootstrap}
                              onClick={() => handleBootstrapModel(rm.name)}
                              className="flex shrink-0 items-center gap-1 rounded bg-indigo-600 px-2 py-1 text-[10px] text-white hover:bg-indigo-500 disabled:opacity-40"
                            >
                              {isPullingThis ? (
                                <>
                                  <RefreshCw className="h-3 w-3 animate-spin" />
                                  {aiStatus.bootstrap.percent}%
                                </>
                              ) : (
                                <>
                                  <Download className="h-3 w-3" />
                                  {L('拉取', 'Pull')}
                                </>
                              )}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setShowAISettings(false)}
                    className="rounded-lg border border-slate-700 px-2.5 py-1 text-[11px] text-slate-400"
                  >
                    {L('取消', 'Cancel')}
                  </button>
                  <button
                    type="submit"
                    disabled={savingCfg}
                    className="rounded-lg bg-indigo-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-indigo-500"
                  >
                    {savingCfg ? L('保存中...', 'Saving...') : L('保存配置', 'Save Config')}
                  </button>
                </div>
              </form>
            </div>
          )}

          {/* Rolling Session Memory Summary Preview */}
          {memorySummary && (
            <details className="border-b border-cyan-500/25 bg-cyan-500/5 px-3 py-1.5 text-[11px]">
              <summary className="flex cursor-pointer select-none items-center justify-between text-cyan-300">
                <span className="flex items-center gap-1.5 font-medium">
                  <Archive className="h-3 w-3" />
                  {L(`会话记忆（已压缩 ${compactedUpTo} 条消息）`, `Session Memory (${compactedUpTo} msgs compacted)`)}
                </span>
                <button
                  type="button"
                  onClick={(e) => {
                    e.preventDefault();
                    setMemorySummary('');
                  }}
                  className="text-[10px] text-slate-400 hover:text-rose-400"
                >
                  {L('清除记忆', 'Clear')}
                </button>
              </summary>
              <div className="mt-1.5 max-h-28 overflow-y-auto whitespace-pre-wrap rounded bg-slate-950/70 p-2 text-[10px] leading-relaxed text-slate-300">
                {memorySummary}
              </div>
            </details>
          )}

          {/* Chat Feed */}
          <div className="flex-1 space-y-3 overflow-y-auto p-3 text-xs">
            {messages.length === 0 ? (
              <div className="space-y-3 py-4">
                <div className="rounded-xl border border-indigo-500/20 bg-indigo-500/5 p-3 text-slate-300">
                  <div className="mb-1 flex items-center gap-1.5 font-semibold text-indigo-300">
                    <Sparkles className="h-3.5 w-3.5" />
                    {L('终端 AI 连续运维助手', 'Continuous Terminal AI Ops Assistant')}
                  </div>
                  <p className="text-[11px] leading-relaxed text-slate-400">
                    {L(
                      '提问时自动附带终端最新输出，支持连续追问与自动记忆压缩；回答中的命令行可一键 ',
                      'Automatically attaches latest terminal output for continuous troubleshooting and memory compaction. Commands can be '
                    )}
                    <strong className="text-slate-200">{L('复制', 'copied')}</strong>、{' '}
                    <strong className="text-cyan-300">{L('执行', 'executed')}</strong>{' '}
                    {L('或开启下方 ', 'or run via ')}
                    <strong className="text-amber-300">{L('自动执行', 'Auto-Exec')}</strong>
                    {L('（当前目标：', ' (target: ')}
                    <span className="font-mono text-cyan-400">{targetLabel}</span>
                    {L('）。', ').')}
                  </p>
                </div>
                <div className="space-y-1.5">
                  <div className="text-[11px] text-slate-500">{L('快捷提问：', 'Quick prompts:')}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {(isEn ? STARTER_PROMPTS_EN : STARTER_PROMPTS_ZH).map((sp) => (
                      <button
                        key={sp}
                        onClick={() => handleSendAI(sp)}
                        className="rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-1 text-[11px] text-slate-300 hover:border-indigo-500/50 hover:text-indigo-200"
                      >
                        {sp}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              messages.map((msg, idx) => (
                <React.Fragment key={idx}>
                  {compactedUpTo > 0 && idx === compactedUpTo && (
                    <div className="flex items-center gap-2 py-1 text-[10px] text-slate-500">
                      <span className="h-px flex-1 bg-slate-800" />
                      <span>{L('以上对话已压缩进会话记忆', 'Messages above compacted into memory')}</span>
                      <span className="h-px flex-1 bg-slate-800" />
                    </div>
                  )}
                  <div
                    className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'} ${
                      idx < compactedUpTo ? 'opacity-65' : ''
                    }`}
                  >
                    <div
                      className={`max-w-full rounded-xl px-3 py-2 ${
                        msg.role === 'user'
                          ? 'bg-cyan-600/25 text-cyan-50 ring-1 ring-cyan-500/30'
                          : 'w-full border border-slate-800 bg-[#0b101b] text-slate-200'
                      }`}
                    >
                      {msg.role === 'user' ? (
                        <div>
                          <div className="whitespace-pre-wrap break-words text-xs">{msg.content}</div>
                          {msg.attachedTerminal && (
                            <div className="mt-1 flex items-center justify-end gap-1 text-[9px] text-cyan-300/80">
                              <TerminalIcon className="h-2.5 w-2.5" />
                              {L('已附带终端最新输出', 'Terminal output attached')}
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="space-y-2">
                          {msg.thinking && (
                            <details className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-2.5 py-1.5 text-[11px]">
                              <summary className="cursor-pointer select-none font-medium text-amber-300">
                                {L('查看思考过程 (Thinking)', 'View Reasoning (Thinking)')}
                              </summary>
                              <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-words font-mono text-[10px] leading-relaxed text-amber-100/80">
                                {msg.thinking}
                              </pre>
                            </details>
                          )}
                          {parseMarkdownBlocks(msg.content).map((seg, sIdx) => {
                            if (seg.type === 'text') {
                              const cleaned = seg.content.trim();
                              if (!cleaned) return null;
                              return (
                                <div
                                  key={sIdx}
                                  className="whitespace-pre-wrap break-words text-xs leading-relaxed text-slate-300"
                                >
                                  {cleaned}
                                </div>
                              );
                            }
                            const key = `ai-${idx}-${sIdx}`;
                            const wasAutoRun = msg.autoExecutedCmd === seg.content;
                            const wasBlocked = msg.blockedCmd === seg.content;
                            return (
                              <div
                                key={sIdx}
                                className={`overflow-hidden rounded-lg border bg-[#070a10] ${
                                  wasBlocked
                                    ? 'border-rose-500/50'
                                    : wasAutoRun
                                    ? 'border-emerald-500/40'
                                    : 'border-slate-700/80'
                                }`}
                              >
                                <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/80 px-2.5 py-1">
                                  <div className="flex items-center gap-1.5">
                                    <span className="font-mono text-[10px] uppercase text-slate-400">
                                      {seg.lang || 'bash'}
                                    </span>
                                    {wasAutoRun && (
                                      <span className="rounded bg-emerald-500/15 px-1.5 py-0.2 text-[9px] text-emerald-300">
                                        {L('已自动执行 ✓', 'Auto-executed ✓')}
                                      </span>
                                    )}
                                    {wasBlocked && (
                                      <span className="flex items-center gap-0.5 rounded bg-rose-500/15 px-1.5 py-0.2 text-[9px] text-rose-300">
                                        <ShieldAlert className="h-2.5 w-2.5" />
                                        {L('高危拦截，请手动确认', 'Blocked dangerous cmd')}
                                      </span>
                                    )}
                                  </div>
                                  <div className="flex items-center gap-1">
                                    <button
                                      type="button"
                                      onClick={() => handleCopy(key, seg.content)}
                                      title={L('复制命令', 'Copy command')}
                                      className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-slate-300 hover:bg-slate-800 hover:text-white"
                                    >
                                      {copiedKey === key ? (
                                        <>
                                          <Check className="h-3 w-3 text-emerald-400" />
                                          {L('已复制', 'Copied')}
                                        </>
                                      ) : (
                                        <>
                                          <Copy className="h-3 w-3" />
                                          {L('复制', 'Copy')}
                                        </>
                                      )}
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => handleRun(key, seg.content)}
                                      title={`${L('发送到终端执行', 'Run in terminal')} (${targetLabel})`}
                                      className="flex items-center gap-1 rounded bg-cyan-600/25 px-1.5 py-0.5 text-[10px] font-medium text-cyan-300 hover:bg-cyan-600 hover:text-white"
                                    >
                                      {sentKey === key ? (
                                        <>
                                          <Check className="h-3 w-3 text-emerald-300" />
                                          {L('已发送', 'Sent')}
                                        </>
                                      ) : (
                                        <>
                                          <Play className="h-3 w-3" />
                                          {L('执行', 'Run')}
                                        </>
                                      )}
                                    </button>
                                  </div>
                                </div>
                                <pre className="overflow-x-auto whitespace-pre-wrap break-all p-2.5 font-mono text-[11px] leading-relaxed text-emerald-300">
                                  {seg.content}
                                </pre>
                              </div>
                            );
                          })}
                          {msg.model && (
                            <div className="pt-0.5 text-right font-mono text-[9px] text-slate-500">
                              {msg.model} · {msg.durationMs}ms
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </React.Fragment>
              ))
            )}
            {asking && (
              <div className="flex items-center gap-2 rounded-xl border border-slate-800 bg-[#0b101b] px-3 py-2 text-xs text-slate-400">
                <RefreshCw className="h-3.5 w-3.5 animate-spin text-indigo-400" />
                {L('正在结合终端上下文思考...', 'Analyzing terminal context...')}
              </div>
            )}
            <div ref={chatEndRef} />
          </div>

          {/* Chat Controls + Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSendAI();
            }}
            className="border-t border-slate-800/90 bg-[#0f1623] p-2.5"
          >
            <div className="mb-2 flex flex-wrap items-center justify-between gap-1.5 text-[11px]">
              <button
                type="button"
                onClick={toggleIncludeTerminalCtx}
                title={L(
                  '开启后每次提问自动读取终端最新输出作为上下文，支持连续排查',
                  'Automatically attach latest terminal output to each question for continuous troubleshooting'
                )}
                className={`flex items-center gap-1 rounded-md px-2 py-0.5 transition-colors ${
                  includeTerminalCtx
                    ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/40'
                    : 'bg-slate-800/80 text-slate-400 hover:text-slate-200'
                }`}
              >
                <TerminalIcon className="h-3 w-3" />
                {L('读取终端', 'Read Terminal')}: {includeTerminalCtx ? L('开', 'ON') : L('关', 'OFF')}
              </button>

              <button
                type="button"
                onClick={toggleAutoExecute}
                title={L(
                  '开启后 AI 输出的 bash 命令会自动发送到终端执行（rm -rf /、reboot 等高危命令仍会拦截确认）',
                  'Automatically execute bash commands returned by AI in the terminal (destructive commands like rm -rf / or reboot are blocked)'
                )}
                className={`flex items-center gap-1 rounded-md px-2 py-0.5 font-medium transition-colors ${
                  autoExecute
                    ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/60'
                    : 'bg-slate-800/80 text-slate-400 hover:text-slate-200'
                }`}
              >
                <Zap className="h-3 w-3" />
                {L('自动执行', 'Auto-Exec')}: {autoExecute ? L('开', 'ON') : L('关', 'OFF')}
              </button>
            </div>

            <div className="flex items-end gap-1.5">
              <textarea
                rows={2}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    void handleSendAI();
                  }
                }}
                placeholder={L(
                  '结合终端输出继续提问，Enter 发送（Shift+Enter 换行）...',
                  'Ask with terminal context, Enter to send (Shift+Enter for newline)...'
                )}
                className="flex-1 resize-none rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={asking || !prompt.trim()}
                className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-indigo-600 text-white hover:bg-indigo-500 disabled:opacity-40"
              >
                <Send className="h-4 w-4" />
              </button>
            </div>
          </form>
        </div>
      )}

      {/* TAB 3: Quick SFTP Files Explorer */}
      {tab === 'files' && (
        <div
          onDragEnter={(e) => {
            if (!e.dataTransfer.types.includes('Files') || !activeHostId) return;
            e.preventDefault();
            filesDragDepthRef.current += 1;
            setFilesDragOver(true);
          }}
          onDragOver={(e) => {
            if (!e.dataTransfer.types.includes('Files') || !activeHostId) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'copy';
          }}
          onDragLeave={(e) => {
            if (!e.dataTransfer.types.includes('Files')) return;
            e.preventDefault();
            filesDragDepthRef.current = Math.max(0, filesDragDepthRef.current - 1);
            if (filesDragDepthRef.current === 0) setFilesDragOver(false);
          }}
          onDrop={(e) => {
            if (!e.dataTransfer.types.includes('Files') || !activeHostId) return;
            e.preventDefault();
            filesDragDepthRef.current = 0;
            setFilesDragOver(false);
            const targetDir = filePath || '~';
            void extractDroppedFiles(e.dataTransfer).then((dropped) => {
              if (dropped.length > 0) {
                onRequestUpload(dropped, targetDir);
              }
            });
          }}
          className="relative flex min-h-0 flex-1 flex-col overflow-hidden"
        >
          {!activeHostId ? (
            <div className="flex flex-1 flex-col items-center justify-center p-6 text-center text-xs text-slate-500">
              <Folder className="mb-2 h-8 w-8 text-slate-700" />
              {L('请先在左侧打开至少一台主机的终端窗口', 'Open at least one terminal pane first')}
            </div>
          ) : (
            <>
              {/* Host & Quick Actions Header */}
              <div className="flex items-center justify-between gap-1.5 border-b border-slate-800/80 bg-slate-950/50 px-2.5 py-1.5 text-[11px]">
                <div className="flex min-w-0 items-center gap-1.5">
                  <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-400" />
                  <span className="truncate font-semibold text-slate-200">{activeHostName || 'Host'}</span>
                </div>
                <div className="flex shrink-0 items-center gap-0.5">
                  <button
                    type="button"
                    onClick={() => onExecuteCommand(`cd '${filePath.replace(/'/g, `'\\''`)}'`)}
                    title={L('在终端中 cd 到当前浏览目录', 'cd to this directory in terminal')}
                    className="rounded px-1.5 py-0.5 font-mono text-[10px] text-cyan-300 hover:bg-cyan-500/20"
                  >
                    cd
                  </button>
                  <button
                    type="button"
                    onClick={() => void loadFilesDir(activeHostId, '~')}
                    title={L('主目录', 'Home')}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    <Home className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => void loadFilesDir(activeHostId, filePath)}
                    title={L('刷新', 'Refresh')}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${loadingFiles ? 'animate-spin text-cyan-400' : ''}`} />
                  </button>
                  <button
                    type="button"
                    onClick={handlePanelMkdir}
                    title={L('新建目录', 'New Folder')}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                  </button>
                  <input
                    ref={panelFileInputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      const picked = Array.from(e.target.files || []);
                      if (picked.length > 0) {
                        onRequestUpload(picked, filePath || '~');
                      }
                      e.target.value = '';
                    }}
                  />
                  <input
                    ref={panelFolderInputRef}
                    type="file"
                    multiple
                    {...FOLDER_INPUT_ATTRS}
                    className="hidden"
                    onChange={(e) => {
                      const picked = Array.from(e.target.files || []);
                      if (picked.length > 0) {
                        onRequestUpload(picked, filePath || '~');
                      }
                      e.target.value = '';
                    }}
                  />
                  <button
                    type="button"
                    onClick={() => panelFileInputRef.current?.click()}
                    title={
                      syncMode && syncedHostCount > 1
                        ? L(`上传文件（同步至 ${syncedHostCount} 台主机）`, `Upload files (sync to ${syncedHostCount} hosts)`)
                        : L('上传文件到当前目录', 'Upload files to current directory')
                    }
                    className={`rounded p-1 ${
                      syncMode && syncedHostCount > 1
                        ? 'text-amber-300 hover:bg-amber-500/20'
                        : 'text-emerald-400 hover:bg-emerald-500/15'
                    }`}
                  >
                    <Upload className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => panelFolderInputRef.current?.click()}
                    title={
                      syncMode && syncedHostCount > 1
                        ? L(`上传文件夹（同步至 ${syncedHostCount} 台主机）`, `Upload folder (sync to ${syncedHostCount} hosts)`)
                        : L('上传文件夹到当前目录（保留目录结构）', 'Upload folder to current directory')
                    }
                    className={`rounded p-1 ${
                      syncMode && syncedHostCount > 1
                        ? 'text-amber-300 hover:bg-amber-500/20'
                        : 'text-cyan-400 hover:bg-cyan-500/15'
                    }`}
                  >
                    <FolderUp className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenFullFilesPage(activeHostId)}
                    title={L('打开完整文件管理页', 'Open full Files page')}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Path Input + Filter */}
              <div className="space-y-1.5 border-b border-slate-800/80 p-2">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void loadFilesDir(activeHostId, filePathInput.trim() || '~');
                  }}
                >
                  <input
                    value={filePathInput}
                    onChange={(e) => setFilePathInput(e.target.value)}
                    placeholder="/path/to/dir"
                    className="w-full rounded-lg border border-slate-700/80 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none"
                  />
                </form>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-slate-500" />
                  <input
                    value={fileFilter}
                    onChange={(e) => setFileFilter(e.target.value)}
                    placeholder={L('过滤当前目录文件名...', 'Filter files...')}
                    className="w-full rounded-lg border border-slate-800 bg-slate-900/80 py-1 pl-7 pr-6 text-[11px] text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                  {fileFilter && (
                    <button
                      type="button"
                      onClick={() => setFileFilter('')}
                      className="absolute right-1.5 top-1.5 text-slate-500 hover:text-white"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>

              {/* Upload Hint Banner */}
              <div className="border-b border-slate-800/60 bg-slate-950/40 px-2.5 py-1 text-[10px] text-slate-500">
                {syncMode && syncedHostCount > 1
                  ? L(
                      `拖拽文件到此或终端窗口 → 同步上传至 ${syncedHostCount} 台主机`,
                      `Drop files here or on terminal → sync upload to ${syncedHostCount} hosts`
                    )
                  : L('拖拽文件到此或终端窗口即可上传到当前目录', 'Drop files here or on terminal to upload')}
              </div>

              {filesErr && (
                <div className="flex items-center justify-between border-b border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
                  <span className="truncate">{filesErr}</span>
                  <button type="button" onClick={() => setFilesErr('')}>
                    <X className="h-3 w-3" />
                  </button>
                </div>
              )}

              {/* File Entries List */}
              <div className="flex-1 space-y-0.5 overflow-y-auto p-1.5 text-xs">
                {filePath !== '/' && (
                  <button
                    type="button"
                    onClick={() => {
                      const parent = filePath.split('/').slice(0, -1).join('/') || '/';
                      void loadFilesDir(activeHostId, parent);
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left font-mono text-[11px] text-slate-400 hover:bg-slate-800/60 hover:text-white"
                  >
                    <Folder className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                    .. ({L('上级目录', 'Parent')})
                  </button>
                )}

                {!loadingFiles && filteredFiles.length === 0 && (
                  <div className="py-10 text-center text-[11px] text-slate-500">
                    {L('当前目录为空或无匹配项', 'Empty directory or no matches')}
                  </div>
                )}

                {filteredFiles.map((entry) => {
                  const copyKey = `fpath-${entry.path}`;
                  const isDl = downloadingFilePath === entry.path;
                  return (
                    <div
                      key={entry.path}
                      className="group flex items-center justify-between gap-1.5 rounded-lg px-2 py-1.5 hover:bg-slate-800/50"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          if (entry.isDir) {
                            void loadFilesDir(activeHostId, entry.path);
                          } else {
                            void handlePanelDownload(entry);
                          }
                        }}
                        className="flex min-w-0 flex-1 items-center gap-2 text-left"
                      >
                        {entry.isDir ? (
                          <Folder className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                        ) : (
                          <FileIcon className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                        )}
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-[11px] text-slate-200 group-hover:text-cyan-200">
                            {entry.name}
                          </div>
                          <div className="font-mono text-[9px] text-slate-500">
                            {entry.isDir ? entry.mode : `${formatBytes(entry.size)} · ${entry.mode}`}
                          </div>
                        </div>
                      </button>

                      <div className="flex shrink-0 items-center gap-0.5">
                        <button
                          type="button"
                          onClick={() => void handlePanelDownload(entry)}
                          disabled={isDl}
                          title={entry.isDir ? L('打包下载 (.zip)', 'Download .zip') : L('下载文件', 'Download')}
                          className="rounded p-1 text-emerald-400 hover:bg-emerald-500/15"
                        >
                          {isDl ? (
                            <RefreshCw className="h-3 w-3 animate-spin" />
                          ) : (
                            <Download className="h-3 w-3" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleCopy(copyKey, entry.path)}
                          title={L('复制完整路径', 'Copy full path')}
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                        >
                          {copiedKey === copyKey ? (
                            <Check className="h-3 w-3 text-emerald-400" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handlePanelRemove(entry)}
                          title={L('删除', 'Delete')}
                          className="hidden rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400 group-hover:block"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Drop Overlay inside Files Tab */}
              {filesDragOver && (
                <div className="pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center bg-slate-950/80 p-4 text-center backdrop-blur-xs">
                  <div
                    className={`rounded-xl border-2 border-dashed px-4 py-5 ${
                      syncMode && syncedHostCount > 1
                        ? 'border-amber-400 bg-amber-500/15 text-amber-200'
                        : 'border-emerald-400 bg-emerald-500/15 text-emerald-200'
                    }`}
                  >
                    <Upload className="mx-auto mb-2 h-6 w-6" />
                    <div className="text-xs font-semibold">
                      {syncMode && syncedHostCount > 1
                        ? L(`松开同步上传至 ${syncedHostCount} 台主机`, `Drop to sync upload to ${syncedHostCount} hosts`)
                        : L(`松开上传至 ${filePath}`, `Drop to upload to ${filePath}`)}
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </>
  );

  if (embedded) {
    return <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-[#0d1320]">{panelBody}</div>;
  }

  if (floating) {
    return (
      <div
        style={{ left: pos.x, top: pos.y, width: 390, height: 'min(76vh, 660px)' }}
        className="fixed z-40 flex flex-col overflow-hidden rounded-2xl border border-slate-700/90 bg-[#0d1320]/95 shadow-2xl shadow-black/70 backdrop-blur-md"
      >
        {panelBody}
      </div>
    );
  }

  return (
    <aside className="flex h-full w-80 shrink-0 flex-col overflow-hidden border-l border-slate-800/90 bg-[#0d1320] xl:w-96">
      {panelBody}
    </aside>
  );
};
