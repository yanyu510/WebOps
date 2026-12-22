import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Columns,
  FolderUp,
  Grid2x2,
  Grid3x3,
  Layers,
  Network,
  PanelRight,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Save,
  Server,
  Sparkles,
  Square,
  Terminal as TerminalIcon,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { TerminalAssistantPanel } from '../components/TerminalAssistantPanel';
import { TerminalPane, type TerminalPaneHandle } from '../components/TerminalPane';
import { useI18n } from '../i18n';
import { useAppStore, type TerminalLayout } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import { useTransferStore } from '../stores/transferStore';
import type { Playbook, TerminalHistoryItem } from '../types';
import { FOLDER_INPUT_ATTRS, getFileRelativePath } from '../utils/fileUpload';
import { formatBps, formatBytes } from '../utils/format';

const layoutGridClass: Record<TerminalLayout, string> = {
  '1x1': 'grid-cols-1 grid-rows-1',
  '1x2': 'grid-cols-2 grid-rows-1',
  '2x1': 'grid-cols-1 grid-rows-2',
  '2x2': 'grid-cols-2 grid-rows-2',
  '2x3': 'grid-cols-3 grid-rows-2',
  '3x3': 'grid-cols-3 grid-rows-3',
};

export const TerminalPage: React.FC<{ isActive?: boolean }> = ({ isActive = true }) => {
  const {
    clusters,
    hosts,
    terminalPanes,
    terminalLayout,
    syncMode,
    addTerminalPane,
    openTerminalHosts,
    removeTerminalPane,
    togglePaneSync,
    setAllPanesSync,
    setSyncMode,
    setTerminalLayout,
    setPendingPlaybook,
    setPreselectedHostIds,
  } = useAppStore();

  const navigate = useNavigate();
  const { locale, isEn, L } = useI18n();
  const paneRefs = useRef<Record<string, TerminalPaneHandle | null>>({});
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [maximizedPaneId, setMaximizedPaneId] = useState<string | null>(null);
  const [activePaneId, setActivePaneId] = useState<string | null>(null);

  // Right Assistant Panel (History + AI): dockable or floatable
  const [assistantOpen, setAssistantOpen] = useState(true);
  const [assistantFloating, setAssistantFloating] = useState(false);
  const [historyItems, setHistoryItems] = useState<TerminalHistoryItem[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const lastHistoryPushRef = useRef<{ cmd: string; ts: number }>({ cmd: '', ts: 0 });
  const historyCmdSetRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    historyCmdSetRef.current = new Set(historyItems.map((x) => x.command.trim()));
  }, [historyItems]);

  const activePane =
    terminalPanes.find((p) => p.paneId === activePaneId) || terminalPanes[0] || null;
  const activeHostId = activePane?.hostId || '';

  // When returning to the kept-alive /terminal page, re-fit all xterm panes and restore focus
  useEffect(() => {
    if (!isActive) return;
    const timer = window.setTimeout(() => {
      Object.values(paneRefs.current).forEach((handle) => handle?.fit());
      const focusId = activePane?.paneId;
      if (focusId) {
        paneRefs.current[focusId]?.focus();
      }
    }, 40);
    return () => window.clearTimeout(timer);
  }, [isActive, activePane?.paneId]);

  const loadHistory = useCallback(async (hostId: string) => {
    setLoadingHistory(true);
    try {
      const url = hostId
        ? `/api/terminal/history?limit=300&hostId=${encodeURIComponent(hostId)}`
        : '/api/terminal/history?limit=300';
      const list = await api.get<TerminalHistoryItem[]>(url);
      setHistoryItems(list || []);
    } catch {
      // ignore
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory(activeHostId);
  }, [activeHostId, loadHistory]);

  const recordHistoryCommand = useCallback((hostId: string, hostName: string, cmd: string) => {
    const trimmed = cmd.replace(/[\r\n]+/g, ' ').trim();
    if (!trimmed) return;
    // Skip duplicate commands already present in history (both local & remote)
    if (historyCmdSetRef.current.has(trimmed)) {
      return;
    }
    // Deduplicate identical synced broadcast commands triggered across multiple panes within 300ms
    const now = Date.now();
    if (lastHistoryPushRef.current.cmd === trimmed && now - lastHistoryPushRef.current.ts < 300) {
      return;
    }
    lastHistoryPushRef.current = { cmd: trimmed, ts: now };
    historyCmdSetRef.current.add(trimmed);

    void api
      .post<TerminalHistoryItem & { duplicate?: boolean }>('/api/terminal/history', {
        hostId,
        hostName,
        command: trimmed,
      })
      .then((saved) => {
        if (saved.duplicate) return;
        setHistoryItems((prev) => {
          if (prev.some((x) => x.command.trim() === saved.command.trim())) {
            return prev;
          }
          return [saved, ...prev].slice(0, 300);
        });
      })
      .catch(() => {
        historyCmdSetRef.current.delete(trimmed);
      });
  }, []);

  const handleDeleteHistory = async (id: number) => {
    await api.del(`/api/terminal/history/${id}`);
    setHistoryItems((prev) => prev.filter((x) => x.id !== id));
  };

  const handleClearHistory = async () => {
    const ok = await confirmDialog({
      title: L('清空本地历史命令', 'Clear Command History'),
      message: L(
        '确定清空本地已记录的输入历史命令吗？（不会修改远端服务器的 ~/.bash_history）',
        'Clear locally recorded command history? (Remote ~/.bash_history will not be modified)'
      ),
      confirmText: L('清空', 'Clear'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del('/api/terminal/history');
    await loadHistory(activeHostId);
    toast.success(L('已清空本地历史命令', 'Cleared local command history'));
  };

  // Terminal recording state (single window recording -> reusable host-independent Playbook)
  const [recordingPaneId, setRecordingPaneId] = useState<string | null>(null);
  const [recordedCount, setRecordedCount] = useState(0);
  const [saveRecModal, setSaveRecModal] = useState<{
    sourceHostName: string;
    name: string;
    category: string;
    description: string;
    script: string;
  } | null>(null);
  const [savingRec, setSavingRec] = useState(false);

  const syncedPanes = terminalPanes.filter((p) => p.syncEnabled);
  const uniqueSyncedHostIds = Array.from(new Set(syncedPanes.map((p) => p.hostId)));
  const recordingPane = terminalPanes.find((p) => p.paneId === recordingPaneId) || null;

  // Quick Upload Modal (drag-and-drop onto terminal pane or Files tab) backed by global resumable transferStore
  const [lastUploadDir, setLastUploadDir] = useState('~');
  const [filesRefreshKey, setFilesRefreshKey] = useState(0);
  const [uploadToast, setUploadToast] = useState<{ ok: boolean; msg: string } | null>(null);
  const [quickUpload, setQuickUpload] = useState<{
    sourceHostId: string;
    sourceHostName: string;
    files: File[];
    targetDir: string;
    syncAll: boolean;
    relayMode: 'relay' | 'direct';
    conflictPolicy: 'overwrite' | 'skip';
  } | null>(null);
  const [uploadingQuick, setUploadingQuick] = useState(false);
  const [quickJobId, setQuickJobId] = useState<string | null>(null);
  const quickFileAddRef = useRef<HTMLInputElement | null>(null);
  const quickFolderAddRef = useRef<HTMLInputElement | null>(null);

  const {
    jobs: transferJobs,
    clientSpeedBps,
    startResumableUpload,
    pauseJob,
    resumeJob,
    stopJob,
  } = useTransferStore();

  const activeTransferJob = quickJobId ? transferJobs.find((j) => j.id === quickJobId) || null : null;

  useEffect(() => {
    if (activeTransferJob?.status === 'completed' || activeTransferJob?.status === 'partial_failed') {
      setFilesRefreshKey((k) => k + 1);
    }
  }, [activeTransferJob?.status]);

  const openQuickUpload = (
    hostId: string,
    hostName: string,
    files: File[],
    preferSync: boolean,
    dirOverride?: string
  ) => {
    setQuickJobId(null);
    setQuickUpload({
      sourceHostId: hostId,
      sourceHostName: hostName,
      files,
      targetDir: dirOverride || lastUploadDir || '~',
      syncAll: preferSync && uniqueSyncedHostIds.length > 1,
      relayMode: 'relay',
      conflictPolicy: 'overwrite',
    });
  };

  const handleSubmitQuickUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUpload || quickUpload.files.length === 0) return;
    const dir = quickUpload.targetDir.trim() || '~';
    setLastUploadDir(dir);
    setUploadingQuick(true);
    setUploadToast(null);
    try {
      const targetHostIds =
        quickUpload.syncAll && uniqueSyncedHostIds.length > 1
          ? uniqueSyncedHostIds
          : [quickUpload.sourceHostId];
      const job = await startResumableUpload({
        hostIds: targetHostIds,
        files: quickUpload.files,
        targetDir: dir,
        conflictPolicy: quickUpload.conflictPolicy,
        concurrency: 8,
        relayMode: targetHostIds.length > 1 ? quickUpload.relayMode : 'direct',
        relayHostId: targetHostIds.length > 1 && quickUpload.relayMode === 'relay' ? quickUpload.sourceHostId : '',
      });
      setQuickJobId(job.id);
    } catch (err: any) {
      setUploadToast({
        ok: false,
        msg: `${L('上传失败', 'Upload failed')}: ${err.message}`,
      });
    } finally {
      setUploadingQuick(false);
    }
  };

  const handleToggleRecordPane = async (paneId: string, hostName: string) => {
    if (recordingPaneId === paneId) {
      // Stop recording and open Save Playbook review/edit modal
      const cmds = paneRefs.current[paneId]?.getRecordedCommands() || [];
      setRecordingPaneId(null);
      setRecordedCount(0);
      paneRefs.current[paneId]?.resetRecording();

      const ts = new Date().toLocaleTimeString(locale === 'en' ? 'en-US' : 'zh-CN', { hour12: false }).replace(/:/g, '');
      setSaveRecModal({
        sourceHostName: hostName,
        name: L(`录制剧本-${ts}`, `Recorded-Playbook-${ts}`),
        category: 'recorded',
        description: L(
          '录制自终端操作（不绑定具体主机，可在任意机器/集群修改并复用）',
          'Recorded from terminal session (host-independent, editable & reusable on any host/cluster)'
        ),
        script:
          cmds.length > 0
            ? cmds.join('\n')
            : L('# 录制期间未检测到已提交的命令，可在此手动补充\n', '# No committed commands detected during recording; add commands here\n'),
      });
      return;
    }

    // If another pane was recording, confirm before switching
    if (recordingPaneId && recordingPaneId !== paneId) {
      const ok = await confirmDialog({
        title: L('切换录制窗口', 'Switch Recording Pane'),
        message: L(
          '当前已有其他窗口正在录制，是否放弃该录制并切换到当前窗口重新录制？',
          'Another pane is currently recording. Discard it and start recording in this pane?'
        ),
        confirmText: L('切换录制', 'Switch'),
        cancelText: L('取消', 'Cancel'),
        danger: true,
      });
      if (!ok) return;
      paneRefs.current[recordingPaneId]?.resetRecording();
    }

    paneRefs.current[paneId]?.resetRecording();
    setRecordingPaneId(paneId);
    setRecordedCount(0);
    paneRefs.current[paneId]?.focus();
  };

  const handleSaveRecordedPlaybook = async (andGoExecute: boolean) => {
    if (!saveRecModal) return;
    if (!saveRecModal.name.trim() || !saveRecModal.script.trim()) {
      toast.warning(L('请填写剧本名称和脚本内容', 'Please enter both playbook name and script'));
      return;
    }
    setSavingRec(true);
    try {
      const created = await api.post<Playbook>('/api/playbooks', {
        name: saveRecModal.name.trim(),
        category: saveRecModal.category || 'recorded',
        description: saveRecModal.description.trim(),
        script: saveRecModal.script,
      });
      setSaveRecModal(null);
      toast.success(L(`剧本「${created.name}」已保存`, `Playbook "${created.name}" saved`));
      if (andGoExecute) {
        setPendingPlaybook(created);
        navigate('/tasks');
      }
    } catch (err: any) {
      toast.error(`${L('保存剧本失败', 'Failed to save playbook')}: ${err.message}`);
    } finally {
      setSavingRec(false);
    }
  };

  const handleToggleGlobalSync = () => {
    const next = !syncMode;
    if (next && syncedPanes.length === 0 && terminalPanes.length > 0) {
      setAllPanesSync(true);
    }
    setSyncMode(next);
  };

  const handleBroadcastKeystroke = useCallback(
    (_sourcePaneId: string, data: string) => {
      const state = useAppStore.getState();
      for (const pane of state.terminalPanes) {
        if (pane.syncEnabled) {
          paneRefs.current[pane.paneId]?.sendInput(data);
        }
      }
    },
    []
  );

  const sendQuickCommand = (data: string) => {
    if (syncMode) {
      for (const pane of syncedPanes) {
        paneRefs.current[pane.paneId]?.sendInput(data);
      }
      return;
    }
    const targetId =
      activePaneId && terminalPanes.some((p) => p.paneId === activePaneId)
        ? activePaneId
        : terminalPanes[0]?.paneId;
    if (targetId) {
      paneRefs.current[targetId]?.sendInput(data);
    }
  };

  const activeHostObj = activePane ? hosts.find((h) => h.id === activePane.hostId) : undefined;
  const executeTargetLabel =
    terminalPanes.length === 0
      ? L('请先打开终端窗口', 'Open a terminal pane first')
      : syncMode && syncedPanes.length > 0
      ? L(`${syncedPanes.length} 台同步窗口`, `${syncedPanes.length} synced panes`)
      : activePane?.hostName || L('当前窗口', 'Active pane');

  const handleAssistantExecute = (cmd: string) => {
    if (terminalPanes.length === 0) {
      toast.warning(L('请先在左侧选择至少一台主机打开终端窗口', 'Please open at least one terminal pane from the left sidebar first'));
      return;
    }
    const payload = cmd.endsWith('\n') ? cmd : cmd + '\n';
    sendQuickCommand(payload);
  };

  const getTerminalContext = useCallback((): string => {
    if (terminalPanes.length === 0) return '';
    if (syncMode && syncedPanes.length > 1) {
      const chunks: string[] = [];
      for (const pane of syncedPanes.slice(0, 3)) {
        const text = paneRefs.current[pane.paneId]?.getRecentOutput(22) || '';
        if (text) {
          chunks.push(`=== ${isEn ? 'Host' : '主机'}: ${pane.hostName} ===\n${text}`);
        }
      }
      return chunks.join('\n\n');
    }
    const target = activePane || terminalPanes[0];
    if (!target) return '';
    return paneRefs.current[target.paneId]?.getRecentOutput(55) || '';
  }, [activePane, isEn, syncMode, syncedPanes, terminalPanes]);

  const visiblePanes = maximizedPaneId
    ? terminalPanes.filter((p) => p.paneId === maximizedPaneId)
    : terminalPanes;

  return (
    <div className="flex h-full overflow-hidden bg-[#0b0f17]">
      {/* Left Host Tree Sidebar */}
      {sidebarOpen && (
        <div className="flex w-56 shrink-0 flex-col border-r border-slate-800/80 bg-[#0d1320]">
          <div className="flex h-11 items-center justify-between border-b border-slate-800/80 px-3">
            <span className="text-xs font-semibold text-slate-300">{L('选择主机打开终端', 'Open Host Terminal')}</span>
            <button
              onClick={() => setSidebarOpen(false)}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-2.5 text-xs">
            {/* Cluster Quick Open */}
            {clusters.map((c) => {
              const cHosts = hosts.filter((h) => h.clusterId === c.id);
              if (cHosts.length === 0) return null;
              return (
                <div key={c.id}>
                  <div className="mb-1 flex items-center justify-between px-1">
                    <span className="font-semibold text-slate-400">{c.name}</span>
                    <button
                      onClick={() => openTerminalHosts(cHosts.slice(0, 9), true)}
                      title={L('打开整个集群并开启同步', 'Open entire cluster with sync enabled')}
                      className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] text-cyan-300 hover:bg-cyan-500/30"
                    >
                      {L(`全开(${cHosts.length})`, `All (${cHosts.length})`)}
                    </button>
                  </div>
                  <div className="space-y-1">
                    {cHosts.map((h) => (
                      <button
                        key={h.id}
                        onClick={() => addTerminalPane(h)}
                        className="group flex w-full items-center justify-between rounded-lg bg-slate-900/60 px-2.5 py-1.5 text-left hover:bg-slate-800"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${
                              h.status === 'online'
                                ? 'bg-emerald-400'
                                : h.status === 'offline'
                                ? 'bg-rose-500'
                                : 'bg-slate-500'
                            }`}
                          />
                          <div className="min-w-0">
                            <div className="truncate font-medium text-slate-200">{h.name}</div>
                            <div className="truncate font-mono text-[10px] text-slate-500">{h.host}</div>
                          </div>
                        </div>
                        <Plus className="h-3.5 w-3.5 shrink-0 text-slate-500 group-hover:text-cyan-400" />
                      </button>
                    ))}
                  </div>
                </div>
              );
            })}

            {/* Unclustered hosts */}
            {hosts.filter((h) => !h.clusterId).length > 0 && (
              <div>
                <div className="mb-1 px-1 font-semibold text-slate-400">{L('未分组主机', 'Ungrouped Hosts')}</div>
                <div className="space-y-1">
                  {hosts
                    .filter((h) => !h.clusterId)
                    .map((h) => (
                      <button
                        key={h.id}
                        onClick={() => addTerminalPane(h)}
                        className="group flex w-full items-center justify-between rounded-lg bg-slate-900/60 px-2.5 py-1.5 text-left hover:bg-slate-800"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className={`h-2 w-2 shrink-0 rounded-full ${
                              h.status === 'online' ? 'bg-emerald-400' : 'bg-slate-500'
                            }`}
                          />
                          <span className="truncate text-slate-200">{h.name}</span>
                        </div>
                        <Plus className="h-3.5 w-3.5 text-slate-500 group-hover:text-cyan-400" />
                      </button>
                    ))}
                </div>
              </div>
            )}

            {hosts.length === 0 && (
              <div className="py-8 text-center text-slate-500">
                {L('暂无主机，请先纳管服务器', 'No hosts yet. Add servers first.')}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Right Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Top Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 bg-[#0e1420] px-3 py-2">
          <div className="flex items-center gap-2">
            {!sidebarOpen && (
              <button
                onClick={() => setSidebarOpen(true)}
                className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-300 hover:text-white"
              >
                <ChevronRight className="h-4 w-4" />
              </button>
            )}

            {/* Layout switcher */}
            <div className="flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
              {(
                [
                  { id: '1x1', label: '1×1', icon: Square },
                  { id: '1x2', label: '1×2', icon: Columns },
                  { id: '2x2', label: '2×2', icon: Grid2x2 },
                  { id: '2x3', label: '2×3', icon: Layers },
                  { id: '3x3', label: '3×3', icon: Grid3x3 },
                ] as const
              ).map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setMaximizedPaneId(null);
                      setTerminalLayout(item.id);
                    }}
                    className={`flex items-center gap-1 rounded-md px-2 py-1 font-mono transition-colors ${
                      terminalLayout === item.id && !maximizedPaneId
                        ? 'bg-cyan-600 text-white'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    <Icon className="h-3 w-3" />
                    {item.label}
                  </button>
                );
              })}
            </div>

            {/* Multi-machine Sync Input Switch */}
            <button
              onClick={handleToggleGlobalSync}
              className={`flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all ${
                syncMode
                  ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/60 shadow-sm shadow-amber-500/20'
                  : 'border border-slate-700 bg-slate-800/80 text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Radio className={`h-3.5 w-3.5 ${syncMode ? 'animate-pulse text-amber-400' : ''}`} />
              <span>
                {L('多机同步输入', 'Sync Input')}: {syncMode ? L('已开启', 'ON') : L('已关闭', 'OFF')}
              </span>
              <span className="rounded bg-black/30 px-1.5 py-0.5 font-mono text-[10px]">
                {syncedPanes.length}/{terminalPanes.length}
              </span>
            </button>

            {terminalPanes.length > 1 && (
              <div className="hidden items-center gap-1 text-[11px] sm:flex">
                <button
                  onClick={() => setAllPanesSync(true)}
                  className="rounded border border-slate-800 px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  {L('全选同步', 'Sync All')}
                </button>
                <button
                  onClick={() => setAllPanesSync(false)}
                  className="rounded border border-slate-800 px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  {L('取消全选', 'Unsync All')}
                </button>
              </div>
            )}
          </div>

          {/* Clear Screen + Assistant Panel Toggle */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => sendQuickCommand('clear\n')}
              disabled={terminalPanes.length === 0}
              className="rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300 disabled:opacity-30"
            >
              {L('清屏', 'Clear')}
            </button>
            <button
              onClick={() => setAssistantOpen((v) => !v)}
              title={L('打开/关闭右侧历史命令与 AI 辅助面板', 'Toggle History & AI Assistant panel')}
              className={`ml-1 flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-colors ${
                assistantOpen
                  ? 'bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-500/50'
                  : 'border border-slate-700 bg-slate-800/80 text-slate-300 hover:text-white'
              }`}
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>{L('历史 / AI / 文件', 'History / AI / Files')}</span>
              <PanelRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Recording Banner */}
        {recordingPane && (
          <div className="flex items-center justify-between border-b border-rose-500/30 bg-rose-500/10 px-4 py-1.5 text-xs text-rose-200">
            <span className="flex items-center gap-2">
              <span className="h-2 w-2 animate-pulse rounded-full bg-rose-500" />
              {L('正在录制窗口', 'Recording pane')} <strong className="text-white">{recordingPane.hostName}</strong>（
              {L('已捕获', 'captured')} <strong className="font-mono text-rose-300">{recordedCount}</strong>{' '}
              {L(
                '条命令，自动忽略密码输入与全屏编辑器）',
                'command(s); passwords & full-screen editors are automatically skipped)'
              )}
            </span>
            <button
              onClick={() => handleToggleRecordPane(recordingPane.paneId, recordingPane.hostName)}
              className="flex items-center gap-1 rounded bg-rose-600 px-2.5 py-0.5 text-[11px] font-medium text-white hover:bg-rose-500"
            >
              <Square className="h-2.5 w-2.5 fill-white" />
              {L('结束录制并保存剧本', 'Stop & Save Playbook')}
            </button>
          </div>
        )}

        {/* Upload Result Toast */}
        {uploadToast && (
          <div
            className={`flex items-center justify-between border-b px-4 py-1.5 text-xs ${
              uploadToast.ok
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                : 'border-rose-500/30 bg-rose-500/10 text-rose-200'
            }`}
          >
            <span className="flex items-center gap-2">
              {uploadToast.ok ? (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              ) : (
                <XCircle className="h-3.5 w-3.5 text-rose-400" />
              )}
              {uploadToast.msg}
            </span>
            <button onClick={() => setUploadToast(null)} className="text-slate-400 hover:text-white">
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Sync Warning Banner */}
        {syncMode && syncedPanes.length > 0 && (
          <div className="flex items-center justify-between border-b border-amber-500/30 bg-amber-500/10 px-4 py-1.5 text-xs text-amber-200">
            <span className="flex items-center gap-2">
              <Radio className="h-3.5 w-3.5 animate-pulse text-amber-400" />
              {L(
                '多机同步广播已激活：你在任意琥珀色高亮终端窗格中敲击的键盘输入，将实时同步发送到全部',
                'Multi-host sync broadcast active: keystrokes in any amber-highlighted pane will be sent simultaneously to all'
              )}{' '}
              <strong className="font-mono text-amber-300">{syncedPanes.length}</strong>{' '}
              {L('台已勾选同步的主机', 'synced host(s)')}
            </span>
            <button onClick={() => setSyncMode(false)} className="text-[11px] underline hover:text-white">
              {L('关闭同步', 'Disable Sync')}
            </button>
          </div>
        )}

        {/* Terminal Grid + Dockable/Floatable Right Assistant Panel */}
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <div className="min-h-0 flex-1 overflow-auto p-2.5">
            {terminalPanes.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-[#0d1320]/50 p-8 text-center">
                <TerminalIcon className="mb-3 h-12 w-12 text-slate-700" />
                <h2 className="text-base font-semibold text-slate-200">
                  {L('多窗口同步 Web Terminal', 'Multi-Pane Sync Web Terminal')}
                </h2>
                <p className="mt-1 max-w-md text-xs text-slate-400">
                  {L(
                    '点击左侧任意主机添加到分屏工作区，或点击集群旁的「全开」同时连接多台机器并开启多机同步输入。',
                    'Click any host on the left to open a terminal pane, or click "All" next to a cluster to open multiple hosts with sync enabled.'
                  )}
                </p>
                {hosts.length > 0 && (
                  <button
                    onClick={() => openTerminalHosts(hosts.slice(0, 4), true)}
                    className="mt-4 flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500"
                  >
                    <Server className="h-4 w-4" />
                    {L(
                      `一键打开前 ${Math.min(4, hosts.length)} 台主机并开启同步`,
                      `Open First ${Math.min(4, hosts.length)} Hosts with Sync`
                    )}
                  </button>
                )}
              </div>
            ) : (
              <div
                className={`grid h-full gap-2.5 ${
                  maximizedPaneId ? 'grid-cols-1 grid-rows-1' : layoutGridClass[terminalLayout]
                }`}
              >
                {visiblePanes.map((pane) => (
                  <TerminalPane
                    key={pane.paneId}
                    ref={(el) => {
                      paneRefs.current[pane.paneId] = el;
                    }}
                    pane={pane}
                    globalSyncMode={syncMode}
                    syncedHostCount={uniqueSyncedHostIds.length}
                    isMaximized={maximizedPaneId === pane.paneId}
                    isRecording={recordingPaneId === pane.paneId}
                    recordedCount={recordingPaneId === pane.paneId ? recordedCount : 0}
                    onFocusPane={() => setActivePaneId(pane.paneId)}
                    onBroadcastInput={handleBroadcastKeystroke}
                    onCommandExecuted={(cmd) => recordHistoryCommand(pane.hostId, pane.hostName, cmd)}
                    onUploadFiles={(files, currentDir) =>
                      openQuickUpload(pane.hostId, pane.hostName, files, syncMode && pane.syncEnabled, currentDir)
                    }
                    onToggleRecord={() => handleToggleRecordPane(pane.paneId, pane.hostName)}
                    onRecordedCountChange={(cnt) => {
                      if (recordingPaneId === pane.paneId) setRecordedCount(cnt);
                    }}
                    onToggleSync={() => togglePaneSync(pane.paneId)}
                    onToggleMaximize={() =>
                      setMaximizedPaneId((cur) => (cur === pane.paneId ? null : pane.paneId))
                    }
                    onClose={() => {
                      delete paneRefs.current[pane.paneId];
                      if (recordingPaneId === pane.paneId) {
                        setRecordingPaneId(null);
                        setRecordedCount(0);
                      }
                      if (maximizedPaneId === pane.paneId) setMaximizedPaneId(null);
                      removeTerminalPane(pane.paneId);
                    }}
                  />
                ))}
              </div>
            )}
          </div>

          <TerminalAssistantPanel
            open={assistantOpen}
            floating={assistantFloating}
            onToggleFloating={() => setAssistantFloating((f) => !f)}
            onClose={() => setAssistantOpen(false)}
            historyItems={historyItems}
            loadingHistory={loadingHistory}
            onRefreshHistory={() => void loadHistory(activeHostId)}
            onDeleteHistory={handleDeleteHistory}
            onClearHistory={handleClearHistory}
            onExecuteCommand={handleAssistantExecute}
            getTerminalContext={getTerminalContext}
            hasOpenTerminal={terminalPanes.length > 0}
            targetLabel={executeTargetLabel}
            activeHostId={activeHostId || undefined}
            activeHostName={activeHostObj?.name || activePane?.hostName}
            activeHostOS={activeHostObj?.osInfo}
            syncMode={syncMode}
            syncedHostCount={uniqueSyncedHostIds.length}
            filesRefreshKey={filesRefreshKey}
            onRequestUpload={(files, dir) => {
              if (!activePane) return;
              openQuickUpload(
                activePane.hostId,
                activePane.hostName,
                files,
                syncMode && activePane.syncEnabled,
                dir
              );
            }}
            onOpenFullFilesPage={(hostId) => {
              if (hostId) setPreselectedHostIds([hostId]);
              navigate('/files');
            }}
          />
        </div>
      </div>

      {/* Quick Upload Modal (Single-Host or Multi-Host Sync) */}
      {quickUpload && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-xl rounded-2xl border border-slate-700 bg-[#101725] p-5 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FolderUp
                  className={`h-4 w-4 ${
                    quickUpload.syncAll && uniqueSyncedHostIds.length > 1
                      ? 'text-amber-400'
                      : 'text-cyan-400'
                  }`}
                />
                <h2 className="text-sm font-bold text-white">
                  {quickUpload.syncAll && uniqueSyncedHostIds.length > 1
                    ? L(
                        `多机同步上传 (${uniqueSyncedHostIds.length} 台同步主机)`,
                        `Multi-Host Sync Upload (${uniqueSyncedHostIds.length} synced hosts)`
                      )
                    : L(`快速上传至 ${quickUpload.sourceHostName}`, `Quick Upload to ${quickUpload.sourceHostName}`)}
                </h2>
              </div>
              <button
                onClick={() => {
                  setQuickUpload(null);
                  setQuickJobId(null);
                }}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {activeTransferJob ? (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-900/80 px-3 py-2">
                  <span className="font-mono text-slate-300">
                    {L('目标目录', 'Target')}: <span className="text-cyan-300">{activeTransferJob.targetDir}</span>
                    {activeTransferJob.relayMode === 'relay' && activeTransferJob.relayHostName && (
                      <span className="ml-2 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] text-amber-300">
                        {L(`中转: ${activeTransferJob.relayHostName}`, `Relay: ${activeTransferJob.relayHostName}`)}
                      </span>
                    )}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {(activeTransferJob.status === 'uploading_client' || activeTransferJob.status === 'running') && (
                      <button
                        type="button"
                        onClick={() => void pauseJob(activeTransferJob.id)}
                        className="flex items-center gap-1 rounded bg-amber-500/20 px-2 py-0.5 text-[11px] text-amber-200 hover:bg-amber-500/30"
                      >
                        <Pause className="h-3 w-3" />
                        {L('暂停', 'Pause')}
                      </button>
                    )}
                    {(activeTransferJob.status === 'paused' ||
                      activeTransferJob.status === 'stopped' ||
                      activeTransferJob.status === 'partial_failed') && (
                      <button
                        type="button"
                        onClick={() => void resumeJob(activeTransferJob.id)}
                        className="flex items-center gap-1 rounded bg-emerald-600 px-2 py-0.5 text-[11px] text-white hover:bg-emerald-500"
                      >
                        <Play className="h-3 w-3" />
                        {L('恢复', 'Resume')}
                      </button>
                    )}
                    {(activeTransferJob.status === 'uploading_client' ||
                      activeTransferJob.status === 'running' ||
                      activeTransferJob.status === 'paused') && (
                      <button
                        type="button"
                        onClick={() => void stopJob(activeTransferJob.id)}
                        className="flex items-center gap-1 rounded bg-rose-500/20 px-2 py-0.5 text-[11px] text-rose-200 hover:bg-rose-500/30"
                      >
                        <Square className="h-2.5 w-2.5 fill-current" />
                        {L('停止', 'Stop')}
                      </button>
                    )}
                  </div>
                </div>

                {/* Stage 1 Progress */}
                {(() => {
                  const uploaded = activeTransferJob.uploadedBytes ?? activeTransferJob.totalBytes;
                  if (uploaded >= activeTransferJob.totalBytes && activeTransferJob.status !== 'uploading_client') {
                    return null;
                  }
                  const cPct =
                    activeTransferJob.totalBytes > 0
                      ? Math.min(100, Math.round((uploaded / activeTransferJob.totalBytes) * 100))
                      : 100;
                  const spd = clientSpeedBps[activeTransferJob.id] || 0;
                  return (
                    <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/5 p-2.5">
                      <div className="mb-1 flex justify-between text-[11px] text-indigo-200">
                        <span>{L('分片上传至控制端 (断点续传)', 'Chunked upload to control node')}</span>
                        <span className="font-mono">
                          {spd > 0 && `${formatBps(spd)} · `}
                          {cPct}%
                        </span>
                      </div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                        <div className="h-full bg-indigo-400 transition-all" style={{ width: `${cPct}%` }} />
                      </div>
                    </div>
                  );
                })()}

                <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                  {(activeTransferJob.hostResults || []).map((hr) => {
                    const p =
                      hr.totalBytes > 0
                        ? Math.min(100, Math.round((hr.sentBytes / hr.totalBytes) * 100))
                        : hr.status === 'success'
                        ? 100
                        : 0;
                    return (
                      <div key={hr.hostId} className="rounded-lg border border-slate-800 bg-[#0c121e] p-2.5">
                        <div className="mb-1 flex items-center justify-between">
                          <div className="flex items-center gap-1.5">
                            {hr.status === 'success' ? (
                              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                            ) : hr.status === 'failed' || hr.status === 'stopped' ? (
                              <XCircle className="h-3.5 w-3.5 text-rose-400" />
                            ) : hr.status === 'paused' ? (
                              <Pause className="h-3.5 w-3.5 text-amber-400" />
                            ) : (
                              <RefreshCw className="h-3.5 w-3.5 animate-spin text-cyan-400" />
                            )}
                            <span className="font-semibold text-white">{hr.hostName}</span>
                            {hr.viaRelay && (
                              <span className="rounded bg-slate-800 px-1.5 py-0.2 text-[9px] text-slate-400">
                                {hr.viaRelay === 'relay'
                                  ? L('中转机', 'Relay')
                                  : hr.viaRelay.startsWith('via:')
                                  ? L(`经${hr.viaRelay.slice(4)}中转`, `via ${hr.viaRelay.slice(4)}`)
                                  : hr.viaRelay}
                              </span>
                            )}
                          </div>
                          <span className="font-mono text-[11px] text-slate-400">
                            {hr.status === 'uploading' && hr.speedBps > 0 && `${formatBps(hr.speedBps)} · `}
                            {p}%
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full transition-all ${
                              hr.status === 'failed' || hr.status === 'stopped'
                                ? 'bg-rose-500'
                                : hr.status === 'paused'
                                ? 'bg-amber-400'
                                : hr.status === 'success'
                                ? 'bg-emerald-500'
                                : 'bg-cyan-500'
                            }`}
                            style={{ width: `${p}%` }}
                          />
                        </div>
                        {hr.error && <div className="mt-1 font-mono text-[10px] text-rose-400">{hr.error}</div>}
                      </div>
                    );
                  })}
                </div>

                <div className="flex items-center justify-between pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setQuickUpload(null);
                      setQuickJobId(null);
                      navigate('/files?tab=sync');
                    }}
                    className="text-[11px] text-cyan-400 hover:underline"
                  >
                    {L('转入后台，前往「文件管理」查看 →', 'Keep in background & open Files →')}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setQuickUpload(null);
                      setQuickJobId(null);
                    }}
                    className="rounded-lg bg-slate-800 px-4 py-1.5 text-slate-200 hover:bg-slate-700"
                  >
                    {L('后台运行并关闭', 'Run in Background')}
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleSubmitQuickUpload} className="space-y-3.5 text-xs">
                {/* Target Scope Switch when multiple synced hosts exist */}
                {uniqueSyncedHostIds.length > 1 && (
                  <div className="flex items-center gap-2 rounded-xl border border-slate-800 bg-[#0c121e] p-2">
                    <button
                      type="button"
                      onClick={() => setQuickUpload({ ...quickUpload, syncAll: false })}
                      className={`flex-1 rounded-lg px-3 py-1.5 font-medium transition-colors ${
                        !quickUpload.syncAll
                          ? 'bg-cyan-600/25 text-cyan-200 ring-1 ring-cyan-500/50'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {L(`仅当前主机 (${quickUpload.sourceHostName})`, `Current Only (${quickUpload.sourceHostName})`)}
                    </button>
                    <button
                      type="button"
                      onClick={() => setQuickUpload({ ...quickUpload, syncAll: true })}
                      className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition-colors ${
                        quickUpload.syncAll
                          ? 'bg-amber-500/25 text-amber-200 ring-1 ring-amber-500/60'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      <Radio className="h-3.5 w-3.5" />
                      {L(
                        `全部同步主机 (${uniqueSyncedHostIds.length} 台)`,
                        `All Synced Hosts (${uniqueSyncedHostIds.length})`
                      )}
                    </button>
                  </div>
                )}

                {/* Target Dir */}
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label className="text-slate-300">
                      {L('远端目标目录（不存在将自动创建）', 'Remote Target Directory (auto-created)')}
                    </label>
                    <div className="flex items-center gap-1 font-mono text-[10px]">
                      {['~', '/tmp', '/opt'].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          onClick={() => setQuickUpload({ ...quickUpload, targetDir: preset })}
                          className="rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 text-slate-400 hover:border-cyan-500/50 hover:text-cyan-300"
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                  <input
                    value={quickUpload.targetDir}
                    onChange={(e) => setQuickUpload({ ...quickUpload, targetDir: e.target.value })}
                    required
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>

                {/* Files list */}
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <span className="text-slate-300">
                      {L(
                        `待上传文件 (${quickUpload.files.length} 个 · ${formatBytes(
                          quickUpload.files.reduce((s, f) => s + f.size, 0)
                        )})`,
                        `Files (${quickUpload.files.length} · ${formatBytes(
                          quickUpload.files.reduce((s, f) => s + f.size, 0)
                        )})`
                      )}
                    </span>
                    <input
                      ref={quickFileAddRef}
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => {
                        const more = Array.from(e.target.files || []);
                        if (more.length > 0) {
                          setQuickUpload((prev) => (prev ? { ...prev, files: [...prev.files, ...more] } : prev));
                        }
                        e.target.value = '';
                      }}
                    />
                    <input
                      ref={quickFolderAddRef}
                      type="file"
                      multiple
                      {...FOLDER_INPUT_ATTRS}
                      className="hidden"
                      onChange={(e) => {
                        const more = Array.from(e.target.files || []);
                        if (more.length > 0) {
                          setQuickUpload((prev) => (prev ? { ...prev, files: [...prev.files, ...more] } : prev));
                        }
                        e.target.value = '';
                      }}
                    />
                    <div className="flex items-center gap-2.5">
                      <button
                        type="button"
                        onClick={() => quickFileAddRef.current?.click()}
                        className="flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300"
                      >
                        <Plus className="h-3 w-3" />
                        {L('添加文件', 'Add Files')}
                      </button>
                      <button
                        type="button"
                        onClick={() => quickFolderAddRef.current?.click()}
                        className="flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300"
                      >
                        <FolderUp className="h-3 w-3" />
                        {L('添加文件夹', 'Add Folder')}
                      </button>
                    </div>
                  </div>
                  <div className="max-h-36 space-y-1 overflow-y-auto rounded-xl border border-slate-800 bg-[#0b101b] p-2">
                    {quickUpload.files.map((f, idx) => {
                      const rel = getFileRelativePath(f);
                      return (
                      <div
                        key={`${rel}-${idx}`}
                        className="flex items-center justify-between rounded-lg bg-slate-900/70 px-2.5 py-1.5"
                      >
                        <span title={rel} className="truncate font-mono text-slate-200">{rel}</span>
                        <div className="flex shrink-0 items-center gap-2">
                          <span className="font-mono text-[10px] text-slate-400">{formatBytes(f.size)}</span>
                          <button
                            type="button"
                            onClick={() =>
                              setQuickUpload((prev) =>
                                prev ? { ...prev, files: prev.files.filter((_, i) => i !== idx) } : prev
                              )
                            }
                            className="text-slate-500 hover:text-rose-400"
                          >
                            <X className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                      );
                    })}
                  </div>
                </div>

                {quickUpload.syncAll && uniqueSyncedHostIds.length > 1 && (
                  <div className="space-y-2 rounded-xl border border-amber-500/25 bg-amber-500/5 p-2.5">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 font-medium text-amber-200">
                        <Network className="h-3.5 w-3.5 text-amber-400" />
                        {L('中转分发模式（节省控制端带宽）', 'Transfer Mode (Saves Uplink)')}
                      </span>
                      <select
                        value={quickUpload.relayMode}
                        onChange={(e) =>
                          setQuickUpload({ ...quickUpload, relayMode: e.target.value as 'relay' | 'direct' })
                        }
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white"
                      >
                        <option value="relay">
                          {L(`经 ${quickUpload.sourceHostName} 中转 (推荐)`, `Relay via ${quickUpload.sourceHostName}`)}
                        </option>
                        <option value="direct">{L('控制端直传', 'Direct from Control')}</option>
                      </select>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">{L('同名文件策略', 'Conflict Policy')}</span>
                      <select
                        value={quickUpload.conflictPolicy}
                        onChange={(e) =>
                          setQuickUpload({ ...quickUpload, conflictPolicy: e.target.value as 'overwrite' | 'skip' })
                        }
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-white"
                      >
                        <option value="overwrite">{L('覆盖已有文件', 'Overwrite')}</option>
                        <option value="skip">{L('跳过已存在文件', 'Skip')}</option>
                      </select>
                    </div>
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => setQuickUpload(null)}
                    className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                  >
                    {L('取消', 'Cancel')}
                  </button>
                  <button
                    type="submit"
                    disabled={uploadingQuick || quickUpload.files.length === 0}
                    className={`flex items-center gap-1.5 rounded-lg px-4 py-2 font-medium text-white disabled:opacity-40 ${
                      quickUpload.syncAll && uniqueSyncedHostIds.length > 1
                        ? 'bg-amber-600 hover:bg-amber-500'
                        : 'bg-cyan-600 hover:bg-cyan-500'
                    }`}
                  >
                    {uploadingQuick ? (
                      <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Upload className="h-3.5 w-3.5" />
                    )}
                    {uploadingQuick
                      ? L('上传中...', 'Uploading...')
                      : quickUpload.syncAll && uniqueSyncedHostIds.length > 1
                      ? L(
                          `同步上传至 ${uniqueSyncedHostIds.length} 台主机`,
                          `Sync Upload to ${uniqueSyncedHostIds.length} Hosts`
                        )
                      : L('立即上传', 'Upload Now')}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Save Recorded Playbook Modal */}
      {saveRecModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-base font-bold text-white">
                  {L('保存录制为可复用剧本', 'Save Recording as Reusable Playbook')}
                </h2>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {L(
                    `录制来源仅作参考（${saveRecModal.sourceHostName}），保存后的剧本不绑定任何机器，可在「批量执行与部署」中自由修改并下发到任意主机或集群`,
                    `Source (${saveRecModal.sourceHostName}) is for reference only. The saved playbook is host-independent and can be edited and run on any host or cluster.`
                  )}
                </p>
              </div>
              <button onClick={() => setSaveRecModal(null)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="mb-1 block text-slate-300">{L('剧本名称', 'Playbook Name')}</label>
                  <input
                    value={saveRecModal.name}
                    onChange={(e) => setSaveRecModal({ ...saveRecModal, name: e.target.value })}
                    required
                    placeholder={L('例如：部署环境初始化', 'e.g. Deploy Env Init')}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('分类', 'Category')}</label>
                  <select
                    value={saveRecModal.category}
                    onChange={(e) => setSaveRecModal({ ...saveRecModal, category: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                  >
                    <option value="recorded">{L('终端录制', 'Recorded')}</option>
                    <option value="deploy">{L('集群部署', 'Deploy')}</option>
                    <option value="inspect">{L('巡检运维', 'Inspect')}</option>
                    <option value="custom">{L('自定义', 'Custom')}</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-300">{L('描述（可选）', 'Description (Optional)')}</label>
                <input
                  value={saveRecModal.description}
                  onChange={(e) => setSaveRecModal({ ...saveRecModal, description: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-slate-300">
                  {L(
                    '录制到的命令脚本（保存前可直接删改、补充变量或调整顺序）',
                    'Recorded Script (edit, parameterize, or reorder before saving)'
                  )}
                </label>
                <textarea
                  rows={10}
                  value={saveRecModal.script}
                  onChange={(e) => setSaveRecModal({ ...saveRecModal, script: e.target.value })}
                  spellCheck={false}
                  className="w-full rounded-xl border border-slate-700 bg-[#090d14] p-3 font-mono text-xs leading-relaxed text-emerald-200 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setSaveRecModal(null)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                >
                  {L('放弃', 'Discard')}
                </button>
                <button
                  type="button"
                  disabled={savingRec}
                  onClick={() => handleSaveRecordedPlaybook(false)}
                  className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 font-medium text-cyan-300 hover:bg-cyan-500/25 disabled:opacity-40"
                >
                  <Save className="h-3.5 w-3.5" />
                  {L('仅保存剧本', 'Save Only')}
                </button>
                <button
                  type="button"
                  disabled={savingRec}
                  onClick={() => handleSaveRecordedPlaybook(true)}
                  className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-2 font-medium text-white hover:bg-cyan-500 disabled:opacity-40"
                >
                  <Play className="h-3.5 w-3.5" />
                  {L('保存并前往批量执行', 'Save & Go to Batch Execute')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
