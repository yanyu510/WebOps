import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  Folder,
  FolderPlus,
  Info,
  Link2,
  Loader2,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  Radar,
  RefreshCw,
  RotateCw,
  Save,
  ScrollText,
  Search,
  Square,
  Terminal as TerminalIcon,
  Trash2,
  Unlink,
  Upload,
  X,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, buildDownloadUrl, buildWsUrl } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type {
  DockerContainerDetail,
  DockerContainerFileEntry,
  DockerContainerStatsItem,
  DockerContainerSummary,
} from '../../types';
import { formatBytes } from '../../utils/format';
import { ContainerExecTerminal } from './ContainerExecTerminal';

export type ContainerDetailTab = 'overview' | 'logs' | 'stats' | 'files' | 'terminal';

interface Props {
  hostId: string;
  useSudo: boolean;
  canEdit: boolean;
  container: DockerContainerSummary;
  initialTab: ContainerDetailTab;
  onClose: () => void;
  onAction: (action: string, containerId: string) => Promise<void>;
  onOpenInMainTerminal: (containerId: string, containerName: string, shell: string, user: string) => void;
  onRefreshParent: () => void;
}

interface StatSamplePoint {
  ts: string;
  cpu: number;
  memMB: number;
  memPct: number;
}

export const ContainerDetailPanel: React.FC<Props> = ({
  hostId,
  useSudo,
  canEdit,
  container,
  initialTab,
  onClose,
  onAction,
  onOpenInMainTerminal,
  onRefreshParent,
}) => {
  const { L } = useI18n();
  const navigate = useNavigate();
  const [tab, setTab] = useState<ContainerDetailTab>(initialTab);
  const [maximized, setMaximized] = useState(false);
  const [actionBusy, setActionBusy] = useState(false);

  // Overview / Inspect state
  const [detail, setDetail] = useState<DockerContainerDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [revealSecrets, setRevealSecrets] = useState(false);
  const [showRawJson, setShowRawJson] = useState(false);

  // Logs state
  const [logLines, setLogLines] = useState<string[]>([]);
  const [logTail, setLogTail] = useState(200);
  const [logTimestamps, setLogTimestamps] = useState(true);
  const [logFollow, setLogFollow] = useState(true);
  const [logFilter, setLogFilter] = useState('');
  const [logPausedScroll, setLogPausedScroll] = useState(false);
  const [logStatus, setLogStatus] = useState<'connecting' | 'streaming' | 'closed'>('connecting');
  const [logReloadSeq, setLogReloadSeq] = useState(0);
  const logBoxRef = useRef<HTMLDivElement | null>(null);
  const logWsRef = useRef<WebSocket | null>(null);

  // Stats state
  const [liveStat, setLiveStat] = useState<DockerContainerStatsItem | null>(null);
  const [statSeries, setStatSeries] = useState<StatSamplePoint[]>([]);
  const [loadingStat, setLoadingStat] = useState(false);

  // Files state
  const [curDir, setCurDir] = useState('/');
  const [pathInput, setPathInput] = useState('/');
  const [files, setFiles] = useState<DockerContainerFileEntry[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [uploadingFile, setUploadingFile] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);
  const uploadInputRef = useRef<HTMLInputElement | null>(null);
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [mkdirName, setMkdirName] = useState('');

  // File editor modal state
  const [editFilePath, setEditFilePath] = useState<string | null>(null);
  const [editFileContent, setEditFileContent] = useState('');
  const [loadingEditFile, setLoadingEditFile] = useState(false);
  const [savingEditFile, setSavingEditFile] = useState(false);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab, container.id]);

  // Reset per-container states when switching selected container
  useEffect(() => {
    setDetail(null);
    setLogLines([]);
    setStatSeries([]);
    setLiveStat(null);
    setCurDir('/');
    setPathInput('/');
    setFiles([]);
    setEditFilePath(null);
    setShowRawJson(false);
  }, [container.id]);

  const loadInspect = useCallback(async () => {
    setLoadingDetail(true);
    try {
      const d = await api.get<DockerContainerDetail>(
        `/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/inspect?useSudo=${useSudo ? '1' : '0'}`
      );
      setDetail(d);
    } catch (e: any) {
      toast.error(e?.message || L('加载容器详情失败', 'Failed to inspect container'));
    } finally {
      setLoadingDetail(false);
    }
  }, [hostId, container.id, useSudo, L]);

  useEffect(() => {
    if (tab === 'overview') {
      void loadInspect();
    }
  }, [tab, loadInspect]);

  // Live Logs WebSocket
  useEffect(() => {
    if (tab !== 'logs') {
      logWsRef.current?.close();
      logWsRef.current = null;
      return;
    }
    let disposed = false;
    setLogLines([]);
    setLogStatus('connecting');
    const qs = new URLSearchParams({
      tail: String(logTail),
      timestamps: logTimestamps ? '1' : '0',
      follow: logFollow ? '1' : '0',
      useSudo: useSudo ? '1' : '0',
    });

    void buildWsUrl(`/api/ws/docker/${hostId}/containers/${encodeURIComponent(container.id)}/logs?${qs.toString()}`)
      .then((wsUrl) => {
        if (disposed) return;
        const ws = new WebSocket(wsUrl);
        logWsRef.current = ws;
        ws.onopen = () => {
          if (!disposed) setLogStatus('streaming');
        };
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'log' && typeof msg.line === 'string') {
              setLogLines((prev) => {
                const next = prev.length >= 4000 ? prev.slice(prev.length - 3999) : prev;
                return [...next, msg.line];
              });
            } else if (msg.type === 'error' && msg.message) {
              setLogLines((prev) => [...prev, `[WebOps error] ${msg.message}`]);
            } else if (msg.type === 'done') {
              setLogStatus('closed');
            }
          } catch {
            // ignore
          }
        };
        ws.onclose = () => {
          if (!disposed) setLogStatus('closed');
        };
        ws.onerror = () => {
          if (!disposed) setLogStatus('closed');
        };
      })
      .catch(() => {
        if (!disposed) setLogStatus('closed');
      });

    return () => {
      disposed = true;
      logWsRef.current?.close();
      logWsRef.current = null;
    };
  }, [tab, hostId, container.id, logTail, logTimestamps, logFollow, useSudo, logReloadSeq]);

  useEffect(() => {
    if (tab !== 'logs' || logPausedScroll) return;
    const box = logBoxRef.current;
    if (box) box.scrollTop = box.scrollHeight;
  }, [logLines, tab, logPausedScroll]);

  const filteredLogs = useMemo(() => {
    const q = logFilter.trim().toLowerCase();
    if (!q) return logLines;
    return logLines.filter((ln) => ln.toLowerCase().includes(q));
  }, [logLines, logFilter]);

  const handleDownloadLogs = () => {
    const blob = new Blob([filteredLogs.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${container.name}.log`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  // Live Stats polling while Stats tab is active
  const sampleStats = useCallback(async () => {
    setLoadingStat(true);
    try {
      const res = await api.get<{ items: DockerContainerStatsItem[] }>(
        `/api/docker/${hostId}/stats?containerId=${encodeURIComponent(container.id)}&useSudo=${useSudo ? '1' : '0'}`
      );
      const item = (res.items || [])[0] || null;
      setLiveStat(item);
      if (item) {
        const now = new Date();
        const ts = now.toTimeString().slice(0, 8);
        setStatSeries((prev) => [
          ...prev.slice(-29),
          {
            ts,
            cpu: Number(item.cpuPerc.toFixed(2)),
            memMB: Number((item.memUsageBytes / (1024 * 1024)).toFixed(1)),
            memPct: Number(item.memPerc.toFixed(2)),
          },
        ]);
      }
    } catch {
      // container may be stopped
    } finally {
      setLoadingStat(false);
    }
  }, [hostId, container.id, useSudo]);

  useEffect(() => {
    if (tab !== 'stats') return;
    void sampleStats();
    if (container.state !== 'running') return;
    const timer = window.setInterval(() => void sampleStats(), 3000);
    return () => window.clearInterval(timer);
  }, [tab, container.state, sampleStats]);

  // Container Files listing
  const loadDir = useCallback(
    async (targetPath: string) => {
      setLoadingFiles(true);
      try {
        const res = await api.get<{ path: string; entries: DockerContainerFileEntry[] }>(
          `/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/list?path=${encodeURIComponent(targetPath)}&useSudo=${useSudo ? '1' : '0'}`
        );
        setCurDir(res.path || targetPath);
        setPathInput(res.path || targetPath);
        setFiles(res.entries || []);
      } catch (e: any) {
        toast.error(e?.message || L('读取容器目录失败', 'Failed to list container directory'));
      } finally {
        setLoadingFiles(false);
      }
    },
    [hostId, container.id, useSudo, L]
  );

  useEffect(() => {
    if (tab === 'files') {
      void loadDir(curDir);
    }
  }, [tab, container.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleOpenFileEditor = async (entry: DockerContainerFileEntry) => {
    setEditFilePath(entry.path);
    setEditFileContent('');
    setLoadingEditFile(true);
    try {
      const res = await api.get<{ path: string; content: string }>(
        `/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/read?path=${encodeURIComponent(entry.path)}&useSudo=${useSudo ? '1' : '0'}`
      );
      setEditFileContent(res.content || '');
    } catch (e: any) {
      toast.error(e?.message || L('无法在线打开该文件', 'Cannot open file in editor'));
      setEditFilePath(null);
    } finally {
      setLoadingEditFile(false);
    }
  };

  const handleSaveEditedFile = async () => {
    if (!editFilePath) return;
    setSavingEditFile(true);
    try {
      await api.put(`/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/write`, {
        path: editFilePath,
        content: editFileContent,
        useSudo,
      });
      toast.success(L('文件已写入容器', 'File saved into container'));
      setEditFilePath(null);
      void loadDir(curDir);
    } catch (e: any) {
      toast.error(e?.message || L('保存文件失败', 'Failed to save file'));
    } finally {
      setSavingEditFile(false);
    }
  };

  const handleUploadFiles = async (fileList: FileList | File[]) => {
    const arr = Array.from(fileList);
    if (arr.length === 0) return;
    setUploadingFile(true);
    let okCount = 0;
    try {
      for (const f of arr) {
        const fd = new FormData();
        fd.append('path', curDir);
        fd.append('useSudo', useSudo ? '1' : '0');
        fd.append('file', f);
        await api.post(`/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/upload?useSudo=${useSudo ? '1' : '0'}`, fd);
        okCount++;
      }
      toast.success(L(`已上传 ${okCount} 个文件到容器 ${curDir}`, `Uploaded ${okCount} file(s) to ${curDir}`));
      void loadDir(curDir);
    } catch (e: any) {
      toast.error(e?.message || L('上传文件到容器失败', 'Upload to container failed'));
    } finally {
      setUploadingFile(false);
      if (uploadInputRef.current) uploadInputRef.current.value = '';
    }
  };

  const handleDownloadEntry = async (entry: DockerContainerFileEntry) => {
    try {
      const url = await buildDownloadUrl(
        `/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/download?path=${encodeURIComponent(entry.path)}&useSudo=${useSudo ? '1' : '0'}`
      );
      const a = document.createElement('a');
      a.href = url;
      a.download = '';
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (e: any) {
      toast.error(e?.message || L('下载失败', 'Download failed'));
    }
  };

  const handleMkdir = async (ev: React.FormEvent) => {
    ev.preventDefault();
    const nm = mkdirName.trim().replace(/^\/+/, '');
    if (!nm) return;
    const target = curDir === '/' ? `/${nm}` : `${curDir.replace(/\/+$/, '')}/${nm}`;
    try {
      await api.post(`/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/mkdir`, {
        path: target,
        useSudo,
      });
      toast.success(L(`已新建目录 ${target}`, `Created directory ${target}`));
      setMkdirOpen(false);
      setMkdirName('');
      void loadDir(curDir);
    } catch (e: any) {
      toast.error(e?.message || L('新建目录失败', 'Create directory failed'));
    }
  };

  const handleRemoveEntry = async (entry: DockerContainerFileEntry) => {
    const ok = await confirmDialog({
      title: L('删除容器内文件/目录？', 'Delete Container Path?'),
      message: L(`确认在容器 ${container.name} 内删除 ${entry.path}？此操作不可撤销。`, `Permanently delete ${entry.path} inside ${container.name}?`),
      confirmText: L('删除', 'Delete'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(
        `/api/docker/${hostId}/containers/${encodeURIComponent(container.id)}/files/remove?path=${encodeURIComponent(entry.path)}&useSudo=${useSudo ? '1' : '0'}`
      );
      toast.success(L('已删除', 'Deleted'));
      void loadDir(curDir);
    } catch (e: any) {
      toast.error(e?.message || L('删除失败', 'Delete failed'));
    }
  };

  const handleDisconnectNet = async (netName: string) => {
    const ok = await confirmDialog({
      title: L('断开网络？', 'Disconnect Network?'),
      message: L(`确认将容器 ${container.name} 从网络 ${netName} 断开？`, `Disconnect ${container.name} from ${netName}?`),
      confirmText: L('断开', 'Disconnect'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.post(`/api/docker/${hostId}/networks/${encodeURIComponent(netName)}/disconnect`, {
        container: container.name,
        useSudo,
      });
      toast.success(L(`已断开网络 ${netName}`, `Disconnected from ${netName}`));
      void loadInspect();
      onRefreshParent();
    } catch (e: any) {
      toast.error(e?.message || L('断开失败', 'Disconnect failed'));
    }
  };

  const runQuickAction = async (act: string) => {
    setActionBusy(true);
    try {
      await onAction(act, container.id);
      if (tab === 'overview') void loadInspect();
    } finally {
      setActionBusy(false);
    }
  };

  const breadcrumbs = useMemo(() => {
    const parts = curDir.split('/').filter(Boolean);
    const out: { label: string; path: string }[] = [{ label: '/', path: '/' }];
    let acc = '';
    for (const p of parts) {
      acc += '/' + p;
      out.push({ label: p, path: acc });
    }
    return out;
  }, [curDir]);

  const isRunning = container.state === 'running';

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/45 backdrop-blur-[1px]">
      <div
        className={`flex h-full flex-col border-l border-[var(--border-subtle)] bg-[var(--bg-canvas)] shadow-2xl transition-all ${
          maximized ? 'w-full' : 'w-full max-w-4xl'
        }`}
      >
        {/* Top Drawer Header */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="truncate font-mono text-[15px] font-semibold text-[var(--text-primary)]">
                {container.name}
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                  isRunning
                    ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                    : container.state === 'paused'
                    ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                    : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                }`}
              >
                {container.state}
              </span>
              {container.health && (
                <span
                  className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                    container.health === 'healthy'
                      ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                      : container.health === 'unhealthy'
                      ? 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                      : 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                  }`}
                >
                  {container.health}
                </span>
              )}
              <span className="font-mono text-[11.5px] text-[var(--text-muted)]">{container.id}</span>
            </div>
            <div className="mt-0.5 truncate font-mono text-[12px] text-[var(--text-muted)]">
              {container.image} · {container.status}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() =>
                navigate(
                  `/network?hostId=${encodeURIComponent(hostId)}&tab=conntrack&filter=${encodeURIComponent(container.name)}&dockerOnly=1`
                )
              }
              title={L('查看该容器的 Conntrack 链路与 NAT 映射', 'Inspect Conntrack & NAT links for this container')}
              className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--text-primary)]"
            >
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              Conntrack
            </button>
            <button
              type="button"
              onClick={() =>
                navigate(`/netdebug?hostId=${encodeURIComponent(hostId)}`)
              }
              title={L('前往网络调试与抓包分析', 'Open Network Debug & Packet Capture')}
              className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--text-primary)]"
            >
              <Radar className="h-3.5 w-3.5 text-indigo-400" />
              {L('抓包', 'Capture')}
            </button>
            {canEdit && (
              <>
                {!isRunning ? (
                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={() => void runQuickAction('start')}
                    className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1.5 text-[12px] font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5" />
                    {L('启动', 'Start')}
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={() => void runQuickAction('restart')}
                      className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-primary)] hover:border-[var(--accent-border)] disabled:opacity-50"
                    >
                      <RotateCw className="h-3.5 w-3.5" />
                      {L('重启', 'Restart')}
                    </button>
                    <button
                      type="button"
                      disabled={actionBusy}
                      onClick={() => void runQuickAction('stop')}
                      className="flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[12px] text-amber-400 hover:bg-amber-500/20 disabled:opacity-50"
                    >
                      <Square className="h-3 w-3 fill-current" />
                      {L('停止', 'Stop')}
                    </button>
                  </>
                )}
              </>
            )}
            <button
              type="button"
              onClick={() => setMaximized((v) => !v)}
              title={maximized ? L('还原宽度', 'Restore width') : L('全屏展开', 'Maximize')}
              className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              {maximized ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 pt-1">
          {(
            [
              { id: 'overview', icon: Info, label: L('概览与配置', 'Overview & Inspect') },
              { id: 'logs', icon: ScrollText, label: L('实时日志', 'Live Logs') },
              { id: 'stats', icon: Activity, label: L('实时监控', 'Live Stats') },
              ...(canEdit
                ? [
                    { id: 'files' as ContainerDetailTab, icon: Folder, label: L('容器文件', 'Files') },
                    { id: 'terminal' as ContainerDetailTab, icon: TerminalIcon, label: L('连接终端', 'Exec Terminal') },
                  ]
                : []),
            ] as { id: ContainerDetailTab; icon: React.ComponentType<any>; label: string }[]
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex items-center gap-1.5 border-b-2 px-3 py-2 text-[12.5px] font-medium transition ${
                  active
                    ? 'border-[var(--accent)] text-[var(--accent-text)]'
                    : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>

        {/* Tab Body */}
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden p-4">
          {/* OVERVIEW / INSPECT */}
          {tab === 'overview' && (
            <div className="flex-1 space-y-4 overflow-y-auto pr-1">
              {loadingDetail && !detail ? (
                <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {L('正在获取容器 Inspect 配置...', 'Inspecting container...')}
                </div>
              ) : detail ? (
                <>
                  {/* Runtime Metadata */}
                  <div className="ops-card rounded-xl p-4">
                    <div className="mb-3 flex items-center justify-between">
                      <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                        {L('运行信息', 'Runtime Info')}
                      </span>
                      <button
                        type="button"
                        onClick={() => void loadInspect()}
                        className="flex items-center gap-1 text-[11.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                      >
                        <RefreshCw className={`h-3 w-3 ${loadingDetail ? 'animate-spin' : ''}`} />
                        {L('刷新', 'Refresh')}
                      </button>
                    </div>
                    <div className="grid grid-cols-2 gap-3 text-[12px] sm:grid-cols-3">
                      <div>
                        <div className="text-[var(--text-muted)]">PID</div>
                        <div className="mt-0.5 font-mono text-[var(--text-primary)]">{detail.pid || '—'}</div>
                      </div>
                      <div>
                        <div className="text-[var(--text-muted)]">{L('重启策略 / 次数', 'Restart Policy / Count')}</div>
                        <div className="mt-0.5 font-mono text-[var(--text-primary)]">
                          {detail.restartPolicy || 'no'} ({detail.restartCount})
                        </div>
                      </div>
                      <div>
                        <div className="text-[var(--text-muted)]">{L('OOM / 退出码', 'OOM / ExitCode')}</div>
                        <div className="mt-0.5 font-mono">
                          {detail.oomKilled ? (
                            <span className="rounded bg-[var(--status-danger-soft)] px-1.5 py-0.5 text-[var(--status-danger-text)]">
                              OOMKilled
                            </span>
                          ) : (
                            <span className="text-[var(--text-primary)]">Exit {detail.exitCode}</span>
                          )}
                        </div>
                      </div>
                      <div>
                        <div className="text-[var(--text-muted)]">{L('资源限制', 'Resource Limits')}</div>
                        <div className="mt-0.5 font-mono text-[var(--text-primary)]">
                          CPU: {detail.nanoCpus ? `${(detail.nanoCpus / 1e9).toFixed(2)}c` : '∞'} · Mem:{' '}
                          {detail.memoryLimit ? formatBytes(detail.memoryLimit) : '∞'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[var(--text-muted)]">{L('工作目录 / 用户', 'WorkDir / User')}</div>
                        <div className="mt-0.5 truncate font-mono text-[var(--text-primary)]">
                          {detail.workingDir || '/'} ({detail.user || 'root'})
                        </div>
                      </div>
                      <div>
                        <div className="text-[var(--text-muted)]">{L('启动时间', 'Started At')}</div>
                        <div className="mt-0.5 truncate font-mono text-[var(--text-primary)]">
                          {detail.startedAt ? detail.startedAt.replace('T', ' ').slice(0, 19) : '—'}
                        </div>
                      </div>
                    </div>
                    {(detail.entrypoint?.length || detail.cmd?.length) ? (
                      <div className="mt-3 rounded-lg bg-[var(--bg-code)] px-3 py-2 font-mono text-[11.5px] text-[var(--text-secondary)]">
                        {[...(detail.entrypoint || []), ...(detail.cmd || [])].join(' ')}
                      </div>
                    ) : null}
                  </div>

                  {/* Networks & Ports */}
                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                    <div className="ops-card rounded-xl p-4">
                      <div className="mb-2 text-[13px] font-semibold text-[var(--text-primary)]">
                        {L(`网络挂载 (${detail.networks.length})`, `Networks (${detail.networks.length})`)}
                      </div>
                      {detail.networks.length === 0 ? (
                        <div className="text-[12px] text-[var(--text-muted)]">{L('无附加网络', 'No attached networks')}</div>
                      ) : (
                        <div className="space-y-1.5">
                          {detail.networks.map((n) => (
                            <div
                              key={n.name}
                              className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-2 text-[12px]"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5 font-mono font-medium text-[var(--text-primary)]">
                                  <Link2 className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                                  {n.name}
                                </div>
                                <div className="mt-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                                  IP: {n.ipAddress || '—'} {n.gateway ? `· GW: ${n.gateway}` : ''}
                                </div>
                              </div>
                              {canEdit && n.name !== 'host' && n.name !== 'none' && (
                                <button
                                  type="button"
                                  onClick={() => void handleDisconnectNet(n.name)}
                                  title={L('断开网络', 'Disconnect')}
                                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)]"
                                >
                                  <Unlink className="h-3.5 w-3.5" />
                                </button>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="ops-card rounded-xl p-4">
                      <div className="mb-2 text-[13px] font-semibold text-[var(--text-primary)]">
                        {L(`端口映射 (${detail.ports.length})`, `Port Bindings (${detail.ports.length})`)}
                      </div>
                      {detail.ports.length === 0 ? (
                        <div className="text-[12px] text-[var(--text-muted)]">{L('无暴露端口', 'No exposed ports')}</div>
                      ) : (
                        <div className="flex flex-wrap gap-1.5 font-mono text-[11.5px]">
                          {detail.ports.map((p, idx) => (
                            <span
                              key={idx}
                              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1 text-[var(--text-primary)]"
                            >
                              {p.hostPort ? `${p.hostIp || '0.0.0.0'}:${p.hostPort} → ` : ''}
                              {p.containerPort}/{p.protocol}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Mounts */}
                  <div className="ops-card rounded-xl p-4">
                    <div className="mb-2 text-[13px] font-semibold text-[var(--text-primary)]">
                      {L(`数据卷与挂载点 (${detail.mounts.length})`, `Mounts (${detail.mounts.length})`)}
                    </div>
                    {detail.mounts.length === 0 ? (
                      <div className="text-[12px] text-[var(--text-muted)]">{L('无挂载卷', 'No mounts')}</div>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left font-mono text-[11.5px]">
                          <thead className="ops-table-head border-b text-[11px]">
                            <tr>
                              <th className="px-2 py-1.5">{L('类型', 'Type')}</th>
                              <th className="px-2 py-1.5">{L('宿主机源路径 / 卷', 'Source')}</th>
                              <th className="px-2 py-1.5">{L('容器路径', 'Destination')}</th>
                              <th className="px-2 py-1.5">{L('权限', 'Mode')}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-subtle)]">
                            {detail.mounts.map((mt, idx) => (
                              <tr key={idx}>
                                <td className="px-2 py-1.5 text-[var(--accent-text)]">{mt.type}</td>
                                <td className="max-w-[260px] break-all px-2 py-1.5 text-[var(--text-secondary)]">{mt.source}</td>
                                <td className="max-w-[220px] break-all px-2 py-1.5 text-[var(--text-primary)]">{mt.destination}</td>
                                <td className="px-2 py-1.5 text-[var(--text-muted)]">{mt.rw ? 'rw' : 'ro'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  {/* Environment Variables */}
                  <div className="ops-card rounded-xl p-4">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                        {L(`环境变量 (${detail.env.length})`, `Environment Variables (${detail.env.length})`)}
                      </span>
                      <button
                        type="button"
                        onClick={() => setRevealSecrets((v) => !v)}
                        className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-0.5 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        {revealSecrets ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                        {revealSecrets ? L('隐藏敏感值', 'Mask Secrets') : L('显示敏感值', 'Reveal Secrets')}
                      </button>
                    </div>
                    <div className="max-h-56 divide-y divide-[var(--border-subtle)] overflow-y-auto font-mono text-[11.5px]">
                      {detail.env.map((e, idx) => (
                        <div key={idx} className="flex items-start justify-between gap-3 py-1">
                          <span className="shrink-0 font-semibold text-[var(--text-secondary)]">{e.key}</span>
                          <span className="break-all text-right text-[var(--text-primary)]">
                            {e.sensitive && !revealSecrets ? '••••••••' : e.value}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Healthcheck Logs if present */}
                  {detail.healthLogs && detail.healthLogs.length > 0 && (
                    <div className="ops-card rounded-xl p-4">
                      <div className="mb-2 text-[13px] font-semibold text-[var(--text-primary)]">
                        {L('Healthcheck 最近检查记录', 'Recent Healthcheck Logs')} ({detail.healthStatus})
                      </div>
                      <div className="space-y-1.5 font-mono text-[11.5px]">
                        {detail.healthLogs.slice(-5).reverse().map((hl, i) => (
                          <div key={i} className="rounded-lg bg-[var(--bg-code)] p-2">
                            <div className="flex justify-between text-[10.5px] text-[var(--text-muted)]">
                              <span>{hl.start.replace('T', ' ').slice(0, 19)}</span>
                              <span className={hl.exitCode === 0 ? 'text-emerald-400' : 'text-rose-400'}>
                                exit={hl.exitCode}
                              </span>
                            </div>
                            <pre className="mt-1 whitespace-pre-wrap break-all text-[var(--text-secondary)]">{hl.output.trim() || '(empty)'}</pre>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Raw Inspect JSON */}
                  {detail.rawJson && (
                    <div className="ops-card rounded-xl p-4">
                      <div className="flex items-center justify-between">
                        <button
                          type="button"
                          onClick={() => setShowRawJson((v) => !v)}
                          className="flex items-center gap-1.5 text-[12.5px] font-semibold text-[var(--text-primary)]"
                        >
                          <FileCode2 className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                          {showRawJson ? L('收起原始 Inspect JSON', 'Hide Raw Inspect JSON') : L('展开原始 Inspect JSON', 'Show Raw Inspect JSON')}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard.writeText(detail.rawJson || '');
                            toast.success(L('已复制 Inspect JSON', 'Copied inspect JSON'));
                          }}
                          className="flex items-center gap-1 text-[11.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                        >
                          <Copy className="h-3 w-3" />
                          {L('复制', 'Copy')}
                        </button>
                      </div>
                      {showRawJson && (
                        <pre className="mt-2.5 max-h-96 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[11px] text-[var(--text-secondary)]">
                          {detail.rawJson}
                        </pre>
                      )}
                    </div>
                  )}
                </>
              ) : null}
            </div>
          )}

          {/* LIVE LOGS */}
          {tab === 'logs' && (
            <div className="flex min-h-0 flex-1 flex-col gap-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-[12px]">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex items-center">
                    <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                    <input
                      value={logFilter}
                      onChange={(e) => setLogFilter(e.target.value)}
                      placeholder={L('过滤日志关键字...', 'Filter logs...')}
                      className="ops-input w-48 rounded-md py-1 pl-7 pr-2 text-[12px]"
                    />
                  </div>
                  <select
                    value={logTail}
                    onChange={(e) => setLogTail(Number(e.target.value))}
                    className="ops-input rounded-md px-2 py-1 font-mono text-[11.5px]"
                  >
                    <option value={100}>tail 100</option>
                    <option value={200}>tail 200</option>
                    <option value={500}>tail 500</option>
                    <option value={1000}>tail 1000</option>
                  </select>
                  <label className="flex cursor-pointer items-center gap-1 text-[var(--text-secondary)]">
                    <input type="checkbox" checked={logFollow} onChange={(e) => setLogFollow(e.target.checked)} className="accent-[var(--accent)]" />
                    Follow
                  </label>
                  <label className="flex cursor-pointer items-center gap-1 text-[var(--text-secondary)]">
                    <input type="checkbox" checked={logTimestamps} onChange={(e) => setLogTimestamps(e.target.checked)} className="accent-[var(--accent)]" />
                    {L('时间戳', 'Timestamps')}
                  </label>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium ${
                      logStatus === 'streaming'
                        ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                        : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                    }`}
                  >
                    {logStatus === 'streaming' ? L('流式接收中', 'Streaming') : logStatus === 'connecting' ? L('连接中...', 'Connecting...') : L('已结束', 'Ended')}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setLogPausedScroll((v) => !v)}
                    className={`flex items-center gap-1 rounded-md border px-2 py-1 text-[11.5px] ${
                      logPausedScroll
                        ? 'border-amber-500/50 bg-amber-500/15 text-amber-400'
                        : 'border-[var(--border-subtle)] text-[var(--text-secondary)]'
                    }`}
                  >
                    {logPausedScroll ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                    {logPausedScroll ? L('继续滚动', 'Resume') : L('暂停滚动', 'Pause')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setLogLines([])}
                    className="rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {L('清空', 'Clear')}
                  </button>
                  <button
                    type="button"
                    onClick={() => setLogReloadSeq((n) => n + 1)}
                    className="rounded-md border border-[var(--border-subtle)] p-1 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    title={L('重新拉取', 'Reconnect')}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadLogs}
                    className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] px-2 py-1 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    <Download className="h-3 w-3" />
                    .log
                  </button>
                </div>
              </div>

              <div
                ref={logBoxRef}
                className="min-h-0 flex-1 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-code)] p-3 font-mono text-[11.5px] leading-5 text-[var(--text-primary)]"
              >
                {filteredLogs.length === 0 ? (
                  <div className="py-10 text-center font-sans text-[var(--text-muted)]">
                    {logStatus === 'connecting'
                      ? L('正在连接容器日志流...', 'Connecting to log stream...')
                      : L('暂无匹配日志输出', 'No matching log output')}
                  </div>
                ) : (
                  filteredLogs.map((ln, idx) => {
                    const low = ln.toLowerCase();
                    const isErr = low.includes('error') || low.includes('fatal') || low.includes('panic') || low.includes('exception');
                    const isWarn = !isErr && (low.includes('warn') || low.includes('timeout'));
                    return (
                      <div
                        key={idx}
                        className={`whitespace-pre-wrap break-all rounded px-1 hover:bg-[var(--bg-surface-subtle)] ${
                          isErr
                            ? 'text-[var(--status-danger-text)]'
                            : isWarn
                            ? 'text-[var(--status-warn-text)]'
                            : ''
                        }`}
                      >
                        {ln}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* LIVE STATS */}
          {tab === 'stats' && (
            <div className="flex-1 space-y-4 overflow-y-auto pr-1">
              {!isRunning ? (
                <div className="ops-card rounded-xl py-14 text-center text-[13px] text-[var(--text-muted)]">
                  {L('容器当前未运行，启动后可查看实时资源监控曲线。', 'Container is not running. Start it to view live resource telemetry.')}
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div className="ops-card rounded-xl p-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">CPU</div>
                      <div className="mt-1 font-mono text-[20px] font-semibold text-[var(--accent-text)]">
                        {liveStat ? `${liveStat.cpuPerc.toFixed(2)}%` : '—'}
                      </div>
                    </div>
                    <div className="ops-card rounded-xl p-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">{L('内存占用', 'Memory')}</div>
                      <div className="mt-1 font-mono text-[16px] font-semibold text-emerald-400">
                        {liveStat ? `${liveStat.memPerc.toFixed(1)}%` : '—'}
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">
                        {liveStat?.memUsageStr || '—'}
                      </div>
                    </div>
                    <div className="ops-card rounded-xl p-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">{L('网络 I/O', 'Net I/O')}</div>
                      <div className="mt-1 font-mono text-[13px] font-semibold text-[var(--text-primary)]">
                        {liveStat?.netIoStr || '—'}
                      </div>
                    </div>
                    <div className="ops-card rounded-xl p-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">{L('磁盘 I/O · PIDs', 'Block I/O · PIDs')}</div>
                      <div className="mt-1 font-mono text-[12.5px] font-semibold text-[var(--text-primary)]">
                        {liveStat?.blockIoStr || '—'}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-[var(--text-muted)]">
                        PIDs: {liveStat?.pids ?? '—'} {loadingStat ? '· …' : ''}
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                    <div className="ops-card rounded-xl p-4">
                      <div className="mb-2 text-[12.5px] font-semibold text-[var(--text-primary)]">
                        {L('CPU 使用率趋势 (%) — 每 3 秒采样', 'CPU Usage Trend (%) — 3s interval')}
                      </div>
                      <div className="h-52">
                        <ResponsiveContainer width="100%" height="100%">
                          <AreaChart data={statSeries}>
                            <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                            <XAxis dataKey="ts" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} />
                            <YAxis tick={{ fontSize: 10, fill: 'var(--text-muted)' }} unit="%" />
                            <Tooltip contentStyle={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', fontSize: 12 }} />
                            <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#38bdf8" fill="#38bdf833" strokeWidth={2} isAnimationActive={false} />
                          </AreaChart>
                        </ResponsiveContainer>
                      </div>
                    </div>

                    <div className="ops-card rounded-xl p-4">
                      <div className="mb-2 text-[12.5px] font-semibold text-[var(--text-primary)]">
                        {L('内存占用趋势 (MiB) — 每 3 秒采样', 'Memory Usage Trend (MiB) — 3s interval')}
                      </div>
                      <div className="h-52">
                        <ResponsiveContainer width="100%" height="100%">
                          <AreaChart data={statSeries}>
                            <CartesianGrid strokeDasharray="3 3" stroke="var(--border-subtle)" />
                            <XAxis dataKey="ts" tick={{ fontSize: 10, fill: 'var(--text-muted)' }} />
                            <YAxis tick={{ fontSize: 10, fill: 'var(--text-muted)' }} unit="M" />
                            <Tooltip contentStyle={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', fontSize: 12 }} />
                            <Area type="monotone" dataKey="memMB" name="Mem (MiB)" stroke="#34d399" fill="#34d39933" strokeWidth={2} isAnimationActive={false} />
                          </AreaChart>
                        </ResponsiveContainer>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* CONTAINER FILES */}
          {tab === 'files' && (
            <div
              className={`flex min-h-0 flex-1 flex-col gap-2.5 rounded-xl transition ${
                isDragOver ? 'ring-2 ring-[var(--accent)] ring-offset-2 ring-offset-[var(--bg-canvas)]' : ''
              }`}
              onDragOver={(e) => {
                if (!canEdit) return;
                e.preventDefault();
                setIsDragOver(true);
              }}
              onDragLeave={() => setIsDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragOver(false);
                if (canEdit && e.dataTransfer.files?.length) {
                  void handleUploadFiles(e.dataTransfer.files);
                }
              }}
            >
              {/* Path & Actions Bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void loadDir(pathInput || '/');
                  }}
                  className="flex min-w-[220px] flex-1 items-center gap-1.5"
                >
                  <input
                    value={pathInput}
                    onChange={(e) => setPathInput(e.target.value)}
                    className="ops-input flex-1 rounded-md px-2.5 py-1 font-mono text-[12px]"
                    placeholder="/etc/nginx"
                  />
                  <button
                    type="submit"
                    className="rounded-md border border-[var(--border-subtle)] px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {L('跳转', 'Go')}
                  </button>
                </form>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={loadingFiles}
                    onClick={() => void loadDir(curDir)}
                    className="rounded-md border border-[var(--border-subtle)] p-1.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    title={L('刷新', 'Refresh')}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${loadingFiles ? 'animate-spin' : ''}`} />
                  </button>
                  {canEdit && (
                    <>
                      <button
                        type="button"
                        onClick={() => setMkdirOpen(true)}
                        className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        <FolderPlus className="h-3.5 w-3.5" />
                        {L('新建目录', 'New Folder')}
                      </button>
                      <input
                        ref={uploadInputRef}
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          if (e.target.files?.length) void handleUploadFiles(e.target.files);
                        }}
                      />
                      <button
                        type="button"
                        disabled={uploadingFile}
                        onClick={() => uploadInputRef.current?.click()}
                        className="ops-btn-primary flex items-center gap-1 rounded-md px-2.5 py-1 text-[12px] font-medium disabled:opacity-50"
                      >
                        {uploadingFile ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
                        {L('上传文件到当前目录', 'Upload Here')}
                      </button>
                    </>
                  )}
                </div>
              </div>

              {/* Breadcrumbs */}
              <div className="flex flex-wrap items-center gap-1 px-1 font-mono text-[11.5px] text-[var(--text-muted)]">
                {breadcrumbs.map((b, i) => (
                  <React.Fragment key={b.path}>
                    {i > 0 && <ChevronRight className="h-3 w-3 opacity-60" />}
                    <button
                      type="button"
                      onClick={() => void loadDir(b.path)}
                      className="rounded px-1 py-0.5 hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                    >
                      {b.label}
                    </button>
                  </React.Fragment>
                ))}
                {canEdit && (
                  <span className="ml-auto font-sans text-[11px] text-[var(--text-faint)]">
                    {L('支持拖拽文件到此处直接传入容器 (docker cp)', 'Drag & drop files here to upload via docker cp')}
                  </span>
                )}
              </div>

              {/* Files Table */}
              <div className="ops-card min-h-0 flex-1 overflow-auto rounded-xl">
                {loadingFiles && files.length === 0 ? (
                  <div className="flex items-center justify-center gap-2 py-14 text-[13px] text-[var(--text-muted)]">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {L('正在读取容器目录...', 'Loading directory...')}
                  </div>
                ) : (
                  <table className="w-full text-left text-[12px]">
                    <thead className="ops-table-head sticky top-0 z-10 border-b text-[11px]">
                      <tr>
                        <th className="px-3 py-2">{L('名称', 'Name')}</th>
                        <th className="w-28 px-3 py-2">{L('权限', 'Mode')}</th>
                        <th className="w-24 px-3 py-2 text-right">{L('大小', 'Size')}</th>
                        <th className="w-36 px-3 py-2">{L('修改时间', 'Modified')}</th>
                        <th className="w-32 px-3 py-2 text-right">{L('操作', 'Actions')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                      {curDir !== '/' && (
                        <tr
                          onClick={() => {
                            const parent = curDir.replace(/\/+$/, '').split('/').slice(0, -1).join('/') || '/';
                            void loadDir(parent);
                          }}
                          className="cursor-pointer hover:bg-[var(--bg-surface-subtle)]"
                        >
                          <td colSpan={5} className="px-3 py-2 text-[var(--text-muted)]">
                            ..
                          </td>
                        </tr>
                      )}
                      {files.map((f) => (
                        <tr key={f.path} className="hover:bg-[var(--bg-surface-subtle)]">
                          <td className="px-3 py-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                if (f.isDir) void loadDir(f.path);
                                else void handleOpenFileEditor(f);
                              }}
                              className="flex items-center gap-2 text-left hover:text-[var(--accent-text)]"
                            >
                              {f.isDir ? (
                                <Folder className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                              ) : (
                                <FileText className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                              )}
                              <span className="truncate font-medium text-[var(--text-primary)]">{f.name}</span>
                              {f.isSymlink && f.linkTarget && (
                                <span className="text-[11px] text-[var(--text-muted)]">→ {f.linkTarget}</span>
                              )}
                            </button>
                          </td>
                          <td className="px-3 py-1.5 text-[11px] text-[var(--text-muted)]">{f.mode}</td>
                          <td className="px-3 py-1.5 text-right text-[11px] text-[var(--text-secondary)]">
                            {f.isDir ? '—' : formatBytes(f.size)}
                          </td>
                          <td className="px-3 py-1.5 text-[11px] text-[var(--text-muted)]">{f.modTime}</td>
                          <td className="px-3 py-1.5 text-right">
                            <div className="inline-flex items-center gap-1">
                              {!f.isDir && (
                                <button
                                  type="button"
                                  onClick={() => void handleOpenFileEditor(f)}
                                  title={L('在线查看/编辑', 'View / Edit')}
                                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--accent-text)]"
                                >
                                  <FileCode2 className="h-3.5 w-3.5" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => void handleDownloadEntry(f)}
                                title={f.isDir ? L('打包下载 .tar.gz', 'Download .tar.gz') : L('下载文件', 'Download file')}
                                className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                              >
                                <Download className="h-3.5 w-3.5" />
                              </button>
                              {canEdit && (
                                <button
                                  type="button"
                                  onClick={() => void handleRemoveEntry(f)}
                                  title={L('删除', 'Delete')}
                                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)]"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                      {files.length === 0 && !loadingFiles && (
                        <tr>
                          <td colSpan={5} className="px-4 py-10 text-center font-sans text-[var(--text-muted)]">
                            {L('当前目录为空', 'Directory is empty')}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {/* INLINE EXEC TERMINAL */}
          {tab === 'terminal' && (
            !isRunning ? (
              <div className="ops-card flex flex-1 flex-col items-center justify-center gap-3 rounded-xl p-8 text-center text-[13px] text-[var(--text-muted)]">
                <TerminalIcon className="h-8 w-8 opacity-60" />
                <div>{L('容器当前未运行，无法建立 Exec 交互终端。', 'Container must be running to open an interactive Exec terminal.')}</div>
                {canEdit && (
                  <button
                    type="button"
                    disabled={actionBusy}
                    onClick={() => void runQuickAction('start')}
                    className="ops-btn-primary rounded-lg px-4 py-1.5 text-[12.5px] font-medium"
                  >
                    {L('立即启动容器', 'Start Container Now')}
                  </button>
                )}
              </div>
            ) : !canEdit ? (
              <div className="ops-card flex flex-1 items-center justify-center rounded-xl p-8 text-[13px] text-[var(--text-muted)]">
                {L('当前角色为只读权限，无法连接容器交互式终端。', 'Viewer role cannot open interactive container terminals.')}
              </div>
            ) : (
              <ContainerExecTerminal
                hostId={hostId}
                containerId={container.id}
                containerName={container.name}
                useSudo={useSudo}
                onOpenInMainTerminal={(shell, user) => onOpenInMainTerminal(container.id, container.name, shell, user)}
              />
            )
          )}
        </div>
      </div>

      {/* New Folder Modal */}
      {mkdirOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4">
          <form onSubmit={handleMkdir} className="ops-card w-full max-w-sm rounded-xl p-5">
            <div className="mb-3 flex items-center justify-between">
              <h4 className="text-[14px] font-semibold text-[var(--text-primary)]">{L('新建容器目录', 'New Directory')}</h4>
              <button type="button" onClick={() => setMkdirOpen(false)} className="text-[var(--text-muted)]">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mb-2 font-mono text-[11.5px] text-[var(--text-muted)]">{curDir}</div>
            <input
              autoFocus
              required
              value={mkdirName}
              onChange={(e) => setMkdirName(e.target.value)}
              placeholder={L('目录名称', 'Folder name')}
              className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button type="button" onClick={() => setMkdirOpen(false)} className="rounded-lg border border-[var(--border-subtle)] px-3 py-1.5 text-[12px]">
                {L('取消', 'Cancel')}
              </button>
              <button type="submit" className="ops-btn-primary rounded-lg px-3.5 py-1.5 text-[12px] font-medium">
                {L('创建', 'Create')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Text File Editor Modal */}
      {editFilePath !== null && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[1px]">
          <div className="ops-card flex h-[80vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-3">
              <div className="min-w-0 font-mono text-[13px] font-semibold text-[var(--text-primary)]">
                {container.name}:{editFilePath}
              </div>
              <div className="flex items-center gap-2">
                {canEdit && (
                  <button
                    type="button"
                    disabled={savingEditFile || loadingEditFile}
                    onClick={() => void handleSaveEditedFile()}
                    className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12px] font-medium disabled:opacity-50"
                  >
                    {savingEditFile ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                    {L('保存写入容器', 'Save to Container')}
                  </button>
                )}
                <button type="button" onClick={() => setEditFilePath(null)} className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            {loadingEditFile ? (
              <div className="flex flex-1 items-center justify-center gap-2 text-[13px] text-[var(--text-muted)]">
                <Loader2 className="h-4 w-4 animate-spin" />
                {L('正在读取容器文件...', 'Loading file...')}
              </div>
            ) : (
              <textarea
                value={editFileContent}
                readOnly={!canEdit}
                onChange={(e) => setEditFileContent(e.target.value)}
                spellCheck={false}
                className="min-h-0 flex-1 resize-none bg-[var(--bg-code)] p-4 font-mono text-[12.5px] leading-5 text-[var(--text-primary)] focus:outline-none"
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
};
