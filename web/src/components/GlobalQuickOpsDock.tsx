import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ChevronUp,
  Columns,
  ExternalLink,
  Folder,
  GripHorizontal,
  Maximize2,
  Minimize2,
  Minus,
  Play,
  Server,
  Sparkles,
  Terminal as TerminalIcon,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore, type TerminalPaneConfig } from '../stores/appStore';
import { toast } from '../stores/feedbackStore';
import { useQuickOpsStore, type QuickOpsTab } from '../stores/quickOpsStore';
import { useTransferStore } from '../stores/transferStore';
import { filterReadableFiles } from '../utils/fileUpload';
import { TerminalAssistantPanel } from './TerminalAssistantPanel';
import { TerminalPane, type TerminalPaneHandle } from './TerminalPane';

const DEFAULT_W = 740;
const DEFAULT_H = 490;
const WIDE_W = 1040;
const WIDE_H = 650;
const MIN_W = 460;
const MIN_H = 340;

export const GlobalQuickOpsDock: React.FC = () => {
  const { hosts, openTerminalHosts } = useAppStore();
  const {
    mode,
    activeTab,
    sessionActive,
    openDock,
    toggleDock,
    minimizeDock,
    closeDock,
    setActiveTab,
    setSessionActive,
  } = useQuickOpsStore();
  const { L } = useI18n();
  const navigate = useNavigate();

  const open = mode === 'open';
  const minimized = mode === 'minimized';

  const [splitMode, setSplitMode] = useState(false);
  const [splitRightTab, setSplitRightTab] = useState<'files' | 'ai'>('ai');
  const [expandedSize, setExpandedSize] = useState(false);

  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [paneNonce, setPaneNonce] = useState(1);
  const [filesRefreshKey, setFilesRefreshKey] = useState(0);
  const [uploadingQuick, setUploadingQuick] = useState(false);
  const [quickUploadJobId, setQuickUploadJobId] = useState<string | null>(null);
  const quickUploadJob = useTransferStore((s) =>
    quickUploadJobId ? s.jobs.find((j) => j.id === quickUploadJobId) || null : null
  );

  useEffect(() => {
    if (!quickUploadJob) return;
    if (quickUploadJob.status === 'completed' || quickUploadJob.status === 'partial_failed') {
      setFilesRefreshKey((k) => k + 1);
      setQuickUploadJobId(null);
    }
  }, [quickUploadJob?.id, quickUploadJob?.status]);

  const termRef = useRef<TerminalPaneHandle | null>(null);
  const lastCmdRef = useRef<{ cmd: string; ts: number }>({ cmd: '', ts: 0 });

  // Floating window geometry — default centered near upper-middle (away from left sidebar & bottom controls)
  const [size, setSize] = useState<{ w: number; h: number }>({ w: DEFAULT_W, h: DEFAULT_H });
  const [pos, setPos] = useState<{ x: number; y: number }>(() => {
    if (typeof window === 'undefined') return { x: 260, y: 64 };
    const w = Math.min(DEFAULT_W, window.innerWidth - 48);
    return {
      x: Math.max(84, Math.round((window.innerWidth - w) / 2)),
      y: 56,
    };
  });

  const windowElRef = useRef<HTMLDivElement | null>(null);
  const miniBarElRef = useRef<HTMLDivElement | null>(null);
  const posRef = useRef(pos);
  const sizeRef = useRef(size);
  posRef.current = pos;
  sizeRef.current = size;

  const dragRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const resizeRef = useRef<{ startX: number; startY: number; origW: number; origH: number } | null>(null);
  const rafRef = useRef<number | null>(null);
  const [interacting, setInteracting] = useState(false);

  // Auto-select first online host (or first available host)
  useEffect(() => {
    if (hosts.length === 0) {
      setSelectedHostId('');
      return;
    }
    if (!selectedHostId || !hosts.some((h) => h.id === selectedHostId)) {
      const firstOnline = hosts.find((h) => h.status === 'online') || hosts[0];
      setSelectedHostId(firstOnline.id);
    }
  }, [hosts, selectedHostId]);

  const selectedHost = useMemo(
    () => hosts.find((h) => h.id === selectedHostId) || null,
    [hosts, selectedHostId]
  );

  // Auto-start SSH session the first time user opens the Terminal tab with a host selected
  useEffect(() => {
    if (open && (activeTab === 'terminal' || splitMode) && selectedHost && !sessionActive) {
      setSessionActive(true);
    }
  }, [open, activeTab, splitMode, selectedHost, sessionActive, setSessionActive]);

  const dockPane: TerminalPaneConfig | null = useMemo(() => {
    if (!selectedHost) return null;
    return {
      paneId: `quickops-${selectedHost.id}-${paneNonce}`,
      hostId: selectedHost.id,
      hostName: selectedHost.name,
      hostAddr: `${selectedHost.host}:${selectedHost.port}`,
      syncEnabled: false,
    };
  }, [selectedHost, paneNonce]);

  // Global keyboard shortcut: Cmd/Ctrl + J to summon or hide the floating quick-ops window
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'j') {
        e.preventDefault();
        toggleDock();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [toggleDock]);

  // Zero-rerender GPU-composited drag & resize listeners (mounted once, commit React state only on mouseup)
  useEffect(() => {
    const flushVisual = () => {
      rafRef.current = null;
      const p = posRef.current;
      const s = sizeRef.current;
      const tf = `translate3d(${p.x}px, ${p.y}px, 0)`;
      if (windowElRef.current) {
        windowElRef.current.style.transform = tf;
        windowElRef.current.style.width = `${s.w}px`;
        windowElRef.current.style.height = `${s.h}px`;
      }
      if (miniBarElRef.current) {
        miniBarElRef.current.style.transform = tf;
      }
    };

    const scheduleFlush = () => {
      if (rafRef.current === null) {
        rafRef.current = window.requestAnimationFrame(flushVisual);
      }
    };

    const onMove = (e: MouseEvent) => {
      if (dragRef.current) {
        const d = dragRef.current;
        const maxX = Math.max(8, window.innerWidth - 180);
        const maxY = Math.max(8, window.innerHeight - 44);
        posRef.current = {
          x: Math.max(8, Math.min(maxX, Math.round(d.origX + (e.clientX - d.startX)))),
          y: Math.max(8, Math.min(maxY, Math.round(d.origY + (e.clientY - d.startY)))),
        };
        scheduleFlush();
      } else if (resizeRef.current) {
        const r = resizeRef.current;
        const maxW = Math.max(MIN_W, window.innerWidth - posRef.current.x - 12);
        const maxH = Math.max(MIN_H, window.innerHeight - posRef.current.y - 12);
        sizeRef.current = {
          w: Math.max(MIN_W, Math.min(maxW, Math.round(r.origW + (e.clientX - r.startX)))),
          h: Math.max(MIN_H, Math.min(maxH, Math.round(r.origH + (e.clientY - r.startY)))),
        };
        scheduleFlush();
      }
    };

    const onUp = () => {
      if (!dragRef.current && !resizeRef.current) return;
      const wasResizing = !!resizeRef.current;
      dragRef.current = null;
      resizeRef.current = null;
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      flushVisual();
      setPos({ ...posRef.current });
      if (wasResizing) {
        setSize({ ...sizeRef.current });
        requestAnimationFrame(() => termRef.current?.fit());
      }
      setInteracting(false);
    };

    window.addEventListener('mousemove', onMove, { passive: true });
    window.addEventListener('mouseup', onUp);
    return () => {
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, []);

  // Clamp window inside viewport on browser resize
  useEffect(() => {
    const onWinResize = () => {
      setSize((s) => ({
        w: Math.min(s.w, Math.max(MIN_W, window.innerWidth - 24)),
        h: Math.min(s.h, Math.max(MIN_H, window.innerHeight - 24)),
      }));
      setPos((p) => ({
        x: Math.max(8, Math.min(p.x, Math.max(8, window.innerWidth - 240))),
        y: Math.max(8, Math.min(p.y, Math.max(8, window.innerHeight - 60))),
      }));
      requestAnimationFrame(() => termRef.current?.fit());
    };
    window.addEventListener('resize', onWinResize);
    return () => window.removeEventListener('resize', onWinResize);
  }, []);

  // Re-fit xterm whenever dock opens, switches to terminal, toggles split, or resizes
  const terminalVisible = open && (activeTab === 'terminal' || splitMode);
  useEffect(() => {
    if (!terminalVisible || !sessionActive) return;
    const id = window.setTimeout(() => {
      termRef.current?.fit();
      if (activeTab === 'terminal') {
        termRef.current?.focus();
      }
    }, 60);
    return () => window.clearTimeout(id);
  }, [terminalVisible, sessionActive, activeTab, size.w, size.h, splitMode, expandedSize]);

  const handleSelectTab = (target: QuickOpsTab) => {
    if (target === 'terminal') {
      setSplitMode(false);
    } else {
      setSplitRightTab(target);
    }
    setActiveTab(target);
    if (!open) openDock(target);
  };

  const handleToggleExpandSize = () => {
    setExpandedSize((prev) => {
      const next = !prev;
      const targetW = Math.min(next ? WIDE_W : DEFAULT_W, window.innerWidth - 28);
      const targetH = Math.min(next ? WIDE_H : DEFAULT_H, window.innerHeight - 36);
      setSize({ w: targetW, h: targetH });
      setPos((p) => ({
        x: Math.max(12, Math.min(p.x, window.innerWidth - targetW - 14)),
        y: Math.max(12, Math.min(p.y, window.innerHeight - targetH - 14)),
      }));
      return next;
    });
  };

  const handleToggleSplit = () => {
    setSplitMode((prev) => {
      const next = !prev;
      if (next) {
        if (selectedHost) setSessionActive(true);
        if (activeTab === 'files' || activeTab === 'ai') {
          setSplitRightTab(activeTab);
        }
        const minSplitW = Math.min(960, window.innerWidth - 28);
        setSize((s) => (s.w < minSplitW ? { ...s, w: minSplitW } : s));
        setPos((p) => ({
          ...p,
          x: Math.max(12, Math.min(p.x, window.innerWidth - minSplitW - 14)),
        }));
      }
      return next;
    });
  };

  const handleCommandExecuted = useCallback(
    (cmd: string) => {
      if (!selectedHost) return;
      const trimmed = cmd.replace(/[\r\n]+/g, ' ').trim();
      if (!trimmed) return;
      const now = Date.now();
      if (lastCmdRef.current.cmd === trimmed && now - lastCmdRef.current.ts < 300) return;
      lastCmdRef.current = { cmd: trimmed, ts: now };
      void api
        .post('/api/terminal/history', {
          hostId: selectedHost.id,
          hostName: selectedHost.name,
          command: trimmed,
        })
        .catch(() => {});
    },
    [selectedHost]
  );

  const handleQuickUpload = useCallback(
    async (rawFiles: File[], targetDir = '~') => {
      if (!selectedHost || rawFiles.length === 0) return;
      setUploadingQuick(true);
      try {
        const { readable: files, skipped } = await filterReadableFiles(rawFiles);
        if (skipped.length > 0) {
          toast.warning(
            L(
              `已自动跳过 ${skipped.length} 个不可读/失效软链文件`,
              `Skipped ${skipped.length} unreadable or broken symlink file(s)`
            ),
            6000
          );
        }
        if (files.length === 0) return;
        const job = await useTransferStore.getState().startResumableUpload({
          hostIds: [selectedHost.id],
          files,
          targetDir: targetDir || '~',
          conflictPolicy: 'overwrite',
          relayMode: 'direct',
          concurrency: 1,
        });
        setQuickUploadJobId(job.id);
        toast.info(
          L(
            `已启动分片上传（${files.length} 个文件）至 ${selectedHost.name}:${targetDir || '~'}`,
            `Started chunked upload (${files.length} file(s)) to ${selectedHost.name}:${targetDir || '~'}`
          ),
          5000
        );
      } catch (err: any) {
        toast.error(`${L('上传失败', 'Upload failed')}: ${err.message}`);
      } finally {
        setUploadingQuick(false);
      }
    },
    [selectedHost, L]
  );

  const handleExecuteFromAssistant = useCallback(
    (cmd: string) => {
      if (!selectedHost) {
        toast.warning(L('请先在顶部选择一台目标主机', 'Select a target host in the header first'));
        return;
      }
      const payload = cmd.endsWith('\n') ? cmd : cmd + '\n';
      if (!sessionActive) {
        setSessionActive(true);
        if (!splitMode) setActiveTab('terminal');
        window.setTimeout(() => {
          termRef.current?.sendInput(payload);
        }, 700);
        toast.info(L('正在连接快捷终端并执行命令...', 'Connecting quick terminal and running command...'));
        return;
      }
      termRef.current?.sendInput(payload);
      if (!splitMode && activeTab !== 'terminal') {
        toast.success(L(`已发送至 ${selectedHost.name} 快捷终端`, `Sent to ${selectedHost.name} quick terminal`));
      }
    },
    [selectedHost, sessionActive, splitMode, activeTab, setActiveTab, setSessionActive, L]
  );

  const getTerminalContext = useCallback(() => {
    if (!sessionActive) return '';
    return termRef.current?.getRecentOutput(45) || '';
  }, [sessionActive]);

  const handleOpenFullPage = () => {
    if (activeTab === 'files' || (splitMode && splitRightTab === 'files')) {
      navigate(selectedHost ? `/files?hostId=${encodeURIComponent(selectedHost.id)}` : '/files');
    } else {
      if (selectedHost) {
        openTerminalHosts([selectedHost], false);
      }
      navigate('/terminal');
    }
    closeDock();
  };

  const assistantTab: 'files' | 'ai' = splitMode
    ? splitRightTab
    : activeTab === 'files'
    ? 'files'
    : 'ai';

  const showAssistant = open && (splitMode || activeTab === 'files' || activeTab === 'ai');

  return (
    <>
      {/* Minimized Compact Draggable Bar (only shown when user clicks "缩小") */}
      {minimized && (
        <div
          ref={miniBarElRef}
          onMouseDown={(e) => {
            if ((e.target as HTMLElement).closest('button')) return;
            e.preventDefault();
            dragRef.current = {
              startX: e.clientX,
              startY: e.clientY,
              origX: posRef.current.x,
              origY: posRef.current.y,
            };
            setInteracting(true);
          }}
          style={{
            transform: `translate3d(${pos.x}px, ${pos.y}px, 0)`,
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'var(--border-strong)',
            boxShadow: 'var(--shadow-elevated)',
          }}
          className="fixed left-0 top-0 z-50 flex h-10 cursor-move select-none items-center gap-1.5 rounded-xl border px-2.5 will-change-transform"
        >
          <GripHorizontal className="h-3.5 w-3.5 shrink-0 text-[var(--text-faint)]" />
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${
              sessionActive ? 'bg-emerald-500' : 'bg-[var(--text-faint)]'
            }`}
          />
          <span className="max-w-[140px] truncate text-[12.5px] font-semibold text-[var(--text-primary)]">
            {selectedHost ? selectedHost.name : L('快捷运维', 'Quick Ops')}
          </span>

          <span className="mx-0.5 h-3.5 w-px bg-[var(--border-subtle)]" />

          <button
            type="button"
            onClick={() => handleSelectTab('terminal')}
            title={L('展开到终端', 'Restore to Terminal')}
            className="rounded-md p-1 text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
          >
            <TerminalIcon className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => handleSelectTab('files')}
            title={L('展开到文件', 'Restore to Files')}
            className="rounded-md p-1 text-emerald-500 hover:bg-emerald-500/15"
          >
            <Folder className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => handleSelectTab('ai')}
            title={L('展开到 AI 助手', 'Restore to AI')}
            className="rounded-md p-1 text-indigo-400 hover:bg-indigo-500/15"
          >
            <Sparkles className="h-3.5 w-3.5" />
          </button>

          <span className="mx-0.5 h-3.5 w-px bg-[var(--border-subtle)]" />

          <button
            type="button"
            onClick={() => openDock()}
            title={L('还原悬浮窗', 'Restore window')}
            className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <ChevronUp className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={closeDock}
            title={L('完全收回（后台保活 · ⌘J 唤起）', 'Hide completely (stays alive · ⌘J)')}
            className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Persistent Floating Quick-Ops Window (kept mounted when minimized/closed to preserve live SSH & AI session) */}
      <div
        ref={windowElRef}
        style={{
          transform: `translate3d(${pos.x}px, ${pos.y}px, 0)`,
          width: size.w,
          height: size.h,
          backgroundColor: 'var(--bg-surface)',
          borderColor: 'var(--border-strong)',
          boxShadow: 'var(--shadow-elevated)',
        }}
        className={`fixed left-0 top-0 z-50 flex flex-col overflow-hidden rounded-2xl border will-change-transform ${
          open ? '' : 'pointer-events-none invisible opacity-0'
        }`}
      >
        {/* Draggable Top Header */}
        <div
          onMouseDown={(e) => {
            if ((e.target as HTMLElement).closest('button, select, input')) return;
            e.preventDefault();
            dragRef.current = {
              startX: e.clientX,
              startY: e.clientY,
              origX: posRef.current.x,
              origY: posRef.current.y,
            };
            setInteracting(true);
          }}
          style={{
            backgroundColor: 'var(--bg-sidebar)',
            borderColor: 'var(--border-subtle)',
          }}
          className="flex h-11 shrink-0 cursor-move select-none items-center justify-between gap-2 border-b px-3"
        >
          {/* Left: Drag Handle + 3 Mode Tabs */}
          <div className="flex min-w-0 items-center gap-1">
            <GripHorizontal className="mr-1 h-4 w-4 shrink-0 text-[var(--text-faint)]" />

            <button
              type="button"
              onClick={() => handleSelectTab('terminal')}
              className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12.5px] font-medium ${
                !splitMode && activeTab === 'terminal'
                  ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] ring-1 ring-[var(--accent-border)]'
                  : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <TerminalIcon className="h-3.5 w-3.5" />
              <span>{L('终端', 'Terminal')}</span>
              {sessionActive && <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />}
            </button>

            <button
              type="button"
              onClick={() => handleSelectTab('files')}
              className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12.5px] font-medium ${
                (splitMode && splitRightTab === 'files') || (!splitMode && activeTab === 'files')
                  ? 'bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/35'
                  : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Folder className="h-3.5 w-3.5" />
              <span>{L('文件', 'Files')}</span>
            </button>

            <button
              type="button"
              onClick={() => handleSelectTab('ai')}
              className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[12.5px] font-medium ${
                (splitMode && splitRightTab === 'ai') || (!splitMode && activeTab === 'ai')
                  ? 'bg-indigo-500/15 text-indigo-400 ring-1 ring-indigo-500/35'
                  : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>AI</span>
            </button>
          </div>

          {/* Center/Right: Host Selector + Window Controls */}
          <div className="flex shrink-0 items-center gap-1">
            <select
              value={selectedHostId}
              onChange={(e) => {
                setSelectedHostId(e.target.value);
                setPaneNonce((n) => n + 1);
              }}
              title={L('切换目标主机', 'Switch target host')}
              className="ops-input mr-1 max-w-[180px] truncate rounded-lg px-2 py-1 text-[12px] font-medium"
            >
              {hosts.length === 0 && <option value="">{L('暂无主机', 'No hosts')}</option>}
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.status === 'online' ? '● ' : '○ '}
                  {h.name} ({h.host})
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={handleToggleSplit}
              title={L('分屏对比（左终端 + 右文件/AI）', 'Split View (Terminal + Files/AI)')}
              className={`rounded-md p-1.5 ${
                splitMode
                  ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                  : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Columns className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              onClick={handleOpenFullPage}
              title={L('在完整页面中打开', 'Open in full page')}
              className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <ExternalLink className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              onClick={handleToggleExpandSize}
              title={expandedSize ? L('恢复默认窗口尺寸', 'Restore window size') : L('放大窗口尺寸', 'Expand window size')}
              className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              {expandedSize ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>

            <button
              type="button"
              onClick={minimizeDock}
              title={L('缩小为迷你条（可拖拽）', 'Shrink to compact mini-bar')}
              className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <Minus className="h-3.5 w-3.5" />
            </button>

            <button
              type="button"
              onClick={closeDock}
              title={L('完全收回（保持后台连接 · ⌘J / Ctrl+J 唤起）', 'Hide completely (keeps session alive · ⌘J / Ctrl+J)')}
              className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Upload status bar */}
        {uploadingQuick && (
          <div className="border-b border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[12px] text-emerald-400">
            {L('正在上传文件至远端主机...', 'Uploading file(s) to remote host...')}
          </div>
        )}

        {/* Main Body: Terminal (kept mounted when sessionActive) + Embedded Files/AI Assistant */}
        <div className={`flex min-h-0 flex-1 overflow-hidden ${interacting ? 'pointer-events-none select-none' : ''}`}>
          {/* Terminal View */}
          <div
            className={
              terminalVisible
                ? `flex min-h-0 min-w-0 flex-1 flex-col ${splitMode ? 'border-r border-[var(--border-subtle)]' : ''}`
                : 'hidden'
            }
          >
            {!selectedHost ? (
              <div className="flex flex-1 flex-col items-center justify-center p-6 text-center">
                <Server className="mb-2 h-8 w-8 text-[var(--text-faint)]" />
                <div className="text-[13.5px] font-medium text-[var(--text-secondary)]">
                  {L('暂无可用主机', 'No managed hosts yet')}
                </div>
                <p className="mt-1 text-[12.5px] text-[var(--text-muted)]">
                  {L('请先在「主机与集群」中添加服务器', 'Add servers in "Hosts & Clusters" first')}
                </p>
              </div>
            ) : !sessionActive || !dockPane ? (
              <div className="flex flex-1 flex-col items-center justify-center p-6 text-center">
                <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
                  <TerminalIcon className="h-5 w-5" />
                </div>
                <div className="text-[14px] font-semibold text-[var(--text-primary)]">
                  {selectedHost.name} ({selectedHost.host}:{selectedHost.port})
                </div>
                <p className="mt-1 text-[12.5px] text-[var(--text-muted)]">
                  {L('点击下方按钮建立快捷 SSH 终端会话，缩小或收回后仍会保持后台连接', 'Start a live SSH session; stays connected even when minimized or hidden')}
                </p>
                <button
                  type="button"
                  onClick={() => setSessionActive(true)}
                  className="ops-btn-primary mt-4 flex items-center gap-1.5 rounded-lg px-4 py-2 text-[13px] font-semibold"
                >
                  <Play className="h-3.5 w-3.5" />
                  {L('连接快捷终端', 'Connect Quick Terminal')}
                </button>
              </div>
            ) : (
              <div className="flex min-h-0 flex-1 flex-col p-2">
                <TerminalPane
                  key={dockPane.paneId}
                  ref={termRef}
                  pane={dockPane}
                  globalSyncMode={false}
                  syncedHostCount={0}
                  isMaximized={false}
                  isRecording={false}
                  recordedCount={0}
                  onFocusPane={() => {}}
                  onBroadcastInput={() => {}}
                  onCommandExecuted={handleCommandExecuted}
                  onUploadFiles={(files, currentDir) => void handleQuickUpload(files, currentDir)}
                  onToggleRecord={() =>
                    toast.info(L('如需录制部署剧本，请点击右上角打开完整多窗终端页面', 'Open the full Terminal page to record playbooks'))
                  }
                  onRecordedCountChange={() => {}}
                  onToggleSync={() => {}}
                  onToggleMaximize={handleToggleExpandSize}
                  onClose={() => setSessionActive(false)}
                />
              </div>
            )}
          </div>

          {/* Embedded Files & AI Panel */}
          <div
            className={
              showAssistant
                ? `flex min-h-0 min-w-0 flex-col ${splitMode ? 'w-[380px] shrink-0' : 'flex-1'}`
                : 'hidden'
            }
          >
            <TerminalAssistantPanel
              open={open}
              floating={false}
              embedded
              controlledTab={assistantTab}
              onToggleFloating={() => {}}
              onClose={closeDock}
              historyItems={[]}
              loadingHistory={false}
              onRefreshHistory={() => {}}
              onDeleteHistory={() => {}}
              onClearHistory={() => {}}
              onExecuteCommand={handleExecuteFromAssistant}
              getTerminalContext={getTerminalContext}
              hasOpenTerminal={sessionActive}
              targetLabel={
                selectedHost
                  ? `${selectedHost.name} (${L('快捷终端', 'Quick Terminal')})`
                  : L('未选择主机', 'No host selected')
              }
              activeHostId={selectedHost?.id}
              activeHostName={selectedHost?.name}
              activeHostOS={selectedHost?.osInfo}
              syncMode={false}
              syncedHostCount={0}
              filesRefreshKey={filesRefreshKey}
              onRequestUpload={(files, dir) => void handleQuickUpload(files, dir)}
              onOpenFullFilesPage={(hostId) => {
                navigate(hostId ? `/files?hostId=${encodeURIComponent(hostId)}` : '/files');
                closeDock();
              }}
            />
          </div>
        </div>

        {/* Bottom-Right Resize Corner Grip */}
        <div
          onMouseDown={(e) => {
            e.preventDefault();
            e.stopPropagation();
            resizeRef.current = {
              startX: e.clientX,
              startY: e.clientY,
              origW: sizeRef.current.w,
              origH: sizeRef.current.h,
            };
            setInteracting(true);
          }}
          title={L('拖拽调整窗口大小', 'Drag to resize window')}
          className="absolute bottom-0 right-0 z-20 h-4 w-4 cursor-nwse-resize"
        >
          <svg
            viewBox="0 0 12 12"
            className="h-3.5 w-3.5 text-[var(--text-faint)] opacity-70"
            aria-hidden="true"
          >
            <path d="M11 1L1 11M11 5L5 11M11 9L9 11" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" />
          </svg>
        </div>
      </div>
    </>
  );
};
