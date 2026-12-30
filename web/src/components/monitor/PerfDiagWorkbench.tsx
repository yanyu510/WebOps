import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Container,
  Copy,
  Cpu,
  Flame,
  Gauge,
  Layers,
  Loader2,
  Maximize2,
  MemoryStick,
  Minimize2,
  RefreshCw,
  Search,
  Send,
  Skull,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { useAppStore } from '../../stores/appStore';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type {
  HostPerfOverview,
  PerfProcess,
  ProcessDetailResult,
  ProcessProfileResult,
} from '../../types';
import { formatBytes } from '../../utils/format';
import { FlameGraphView } from './FlameGraphView';

type FocusMode = 'cpu' | 'memory';
type SortField = 'cpu' | 'rss' | 'swap' | 'oom' | 'threads';
type DetailTab = 'threads' | 'memory' | 'profile';

interface AIDiagMsg {
  role: 'user' | 'assistant';
  content: string;
  model?: string;
  durationMs?: number;
}

interface MemBaseline {
  pid: number;
  capturedAt: string;
  rssKb: number;
  privateDirtyKb: number;
  anonKb: number;
  swapKb: number;
  fdCount: number;
  threadCount: number;
}

interface Props {
  initialHostId?: string;
  initialPid?: number | null;
  initialMode?: FocusMode;
  onConsumeInitialTarget?: () => void;
}

function fmtKB(kb: number): string {
  return formatBytes((kb || 0) * 1024);
}

function fmtSignedKB(deltaKb: number): string {
  const sign = deltaKb > 0 ? '+' : deltaKb < 0 ? '-' : '';
  return `${sign}${formatBytes(Math.abs(deltaKb) * 1024)}`;
}

const RUNTIME_BADGE: Record<string, string> = {
  java: 'bg-emerald-500/15 text-emerald-400',
  go: 'bg-cyan-500/15 text-cyan-400',
  python: 'bg-amber-500/15 text-amber-400',
  node: 'bg-lime-500/15 text-lime-400',
  mysql: 'bg-sky-500/15 text-sky-400',
  postgres: 'bg-indigo-500/15 text-indigo-400',
  redis: 'bg-amber-500/15 text-amber-400',
  nginx: 'bg-teal-500/15 text-teal-400',
  native: 'bg-slate-500/15 text-[var(--text-muted)]',
};

export const PerfDiagWorkbench: React.FC<Props> = ({
  initialHostId,
  initialPid,
  initialMode,
  onConsumeInitialTarget,
}) => {
  const { hosts, user } = useAppStore();
  const { L } = useI18n();
  const canEdit = user?.role === 'admin' || user?.role === 'operator';

  const [hostId, setHostId] = useState(initialHostId || '');
  const [sudoOverrides, setSudoOverrides] = useState<Record<string, boolean>>({});
  const [focusMode, setFocusMode] = useState<FocusMode>(initialMode || 'cpu');
  const [sampleSec, setSampleSec] = useState(1);
  const [autoRefreshSec, setAutoRefreshSec] = useState(0);

  // Overview state
  const [overview, setOverview] = useState<HostPerfOverview | null>(null);
  const [loadingOv, setLoadingOv] = useState(false);
  const [ovErr, setOvErr] = useState('');
  const [showPerCore, setShowPerCore] = useState(false);
  const [oomModalOpen, setOomModalOpen] = useState(false);
  const [maximizedPanel, setMaximizedPanel] = useState<'none' | 'list' | 'detail'>('none');
  const [sortBy, setSortBy] = useState<SortField>(initialMode === 'memory' ? 'rss' : 'cpu');
  const [procFilter, setProcFilter] = useState('');
  const [containersOnly, setContainersOnly] = useState(false);

  // Selected process detail state
  const [selectedPid, setSelectedPid] = useState<number | null>(initialPid ?? null);
  const [detailTab, setDetailTab] = useState<DetailTab>(initialMode === 'memory' ? 'memory' : 'threads');
  const [detail, setDetail] = useState<ProcessDetailResult | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailErr, setDetailErr] = useState('');
  const [actionBusy, setActionBusy] = useState(false);
  const [cmdExpanded, setCmdExpanded] = useState(false);

  // Memory leak baseline comparison
  const [memBaseline, setMemBaseline] = useState<MemBaseline | null>(null);

  // Deep profiler & flame graph state
  const [profileDuration, setProfileDuration] = useState(5);
  const [pprofPort, setPprofPort] = useState('6060');
  const [profilingKind, setProfilingKind] = useState('');
  const [profileRes, setProfileRes] = useState<ProcessProfileResult | null>(null);
  const [profileErr, setProfileErr] = useState('');
  const [copiedOut, setCopiedOut] = useState(false);

  // Interactive AI multi-turn diagnosis drawer
  const [aiOpen, setAiOpen] = useState(false);
  const [aiSummary, setAiSummary] = useState('');
  const [aiMessages, setAiMessages] = useState<AIDiagMsg[]>([]);
  const [aiInput, setAiInput] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiErr, setAiErr] = useState('');
  const [aiShowCtx, setAiShowCtx] = useState(false);
  const [aiCopiedIdx, setAiCopiedIdx] = useState<number | null>(null);
  const aiScrollRef = useRef<HTMLDivElement | null>(null);
  const aiInputRef = useRef<HTMLTextAreaElement | null>(null);

  // Consume external jump-in target from Monitor overview
  useEffect(() => {
    if (initialHostId) setHostId(initialHostId);
    if (initialMode) {
      setFocusMode(initialMode);
      setSortBy(initialMode === 'memory' ? 'rss' : 'cpu');
      setDetailTab(initialMode === 'memory' ? 'memory' : 'threads');
    }
    if (initialPid && initialPid > 0) {
      setSelectedPid(initialPid);
    }
    if (initialHostId || initialPid || initialMode) {
      onConsumeInitialTarget?.();
    }
  }, [initialHostId, initialPid, initialMode, onConsumeInitialTarget]);

  useEffect(() => {
    if (!hostId && hosts.length > 0) {
      const firstOnline = hosts.find((h) => h.status === 'online') || hosts[0];
      setHostId(firstOnline.id);
    }
  }, [hosts, hostId]);

  const selectedHost = useMemo(() => hosts.find((h) => h.id === hostId) || null, [hosts, hostId]);

  const useSudo = useMemo(() => {
    if (!hostId) return false;
    if (Object.prototype.hasOwnProperty.call(sudoOverrides, hostId)) {
      return !!sudoOverrides[hostId];
    }
    if (!selectedHost) return false;
    return selectedHost.username === 'root' || !!selectedHost.hasPassword;
  }, [hostId, selectedHost, sudoOverrides]);

  const loadOverview = useCallback(async () => {
    if (!hostId) return;
    setLoadingOv(true);
    setOvErr('');
    try {
      const res = await api.get<HostPerfOverview>(
        `/api/monitor/hosts/${hostId}/perf-overview?sampleSec=${sampleSec}&useSudo=${useSudo ? '1' : '0'}`
      );
      setOverview(res);
    } catch (e: any) {
      setOvErr(e?.message || L('采集主机 CPU / 内存诊断数据失败', 'Failed to collect CPU/Memory diagnostics'));
    } finally {
      setLoadingOv(false);
    }
  }, [hostId, sampleSec, useSudo, L]);

  const loadDetail = useCallback(
    async (pid: number) => {
      if (!hostId || !pid) return;
      setCmdExpanded(false);
      setLoadingDetail(true);
      setDetailErr('');
      try {
        const res = await api.get<ProcessDetailResult>(
          `/api/monitor/hosts/${hostId}/processes/${pid}/detail?sampleSec=1&useSudo=${useSudo ? '1' : '0'}`
        );
        setDetail(res);
      } catch (e: any) {
        setDetailErr(e?.message || L(`采集进程 PID ${pid} 详情失败`, `Failed to inspect PID ${pid}`));
      } finally {
        setLoadingDetail(false);
      }
    },
    [hostId, useSudo, L]
  );

  useEffect(() => {
    if (hostId) {
      setDetail(null);
      setProfileRes(null);
      setMemBaseline(null);
      void loadOverview();
    }
  }, [hostId, useSudo]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (hostId && selectedPid) {
      setProfileRes(null);
      setProfileErr('');
      if (memBaseline && memBaseline.pid !== selectedPid) {
        setMemBaseline(null);
      }
      void loadDetail(selectedPid);
    }
  }, [hostId, selectedPid]); // eslint-disable-line react-hooks/exhaustive-deps

  // Optional periodic refresh (OFF by default to avoid adding load to stressed hosts)
  useEffect(() => {
    if (!autoRefreshSec || !hostId) return;
    const timer = window.setInterval(() => {
      if (!loadingOv) void loadOverview();
    }, autoRefreshSec * 1000);
    return () => window.clearInterval(timer);
  }, [autoRefreshSec, hostId, loadingOv, loadOverview]);

  useEffect(() => {
    if (aiScrollRef.current) {
      aiScrollRef.current.scrollTop = aiScrollRef.current.scrollHeight;
    }
  }, [aiMessages, aiLoading, aiErr]);

  const switchFocusMode = (next: FocusMode) => {
    setFocusMode(next);
    setSortBy(next === 'memory' ? 'rss' : 'cpu');
    if (detailTab !== 'profile') {
      setDetailTab(next === 'memory' ? 'memory' : 'threads');
    }
  };

  const filteredProcesses = useMemo(() => {
    const list = overview?.processes || [];
    const q = procFilter.trim().toLowerCase();
    const filtered = list.filter((p) => {
      if (containersOnly && !p.containerName) return false;
      if (!q) return true;
      return (
        String(p.pid).includes(q) ||
        p.comm.toLowerCase().includes(q) ||
        p.user.toLowerCase().includes(q) ||
        p.runtime.toLowerCase().includes(q) ||
        (p.containerName || '').toLowerCase().includes(q) ||
        p.cmdline.toLowerCase().includes(q)
      );
    });
    return [...filtered].sort((a, b) => {
      switch (sortBy) {
        case 'rss':
          return b.rssBytes - a.rssBytes;
        case 'swap':
          return b.swapBytes - a.swapBytes || b.rssBytes - a.rssBytes;
        case 'oom':
          return b.oomScore - a.oomScore || b.rssBytes - a.rssBytes;
        case 'threads':
          return b.threads - a.threads || b.cpuPct - a.cpuPct;
        default:
          return b.cpuPct - a.cpuPct || b.rssBytes - a.rssBytes;
      }
    });
  }, [overview, procFilter, containersOnly, sortBy]);

  const runProfile = async (kind: string, tid = 0) => {
    if (!hostId || !selectedPid) return;
    if (kind === 'strace') {
      const ok = await confirmDialog({
        title: L('确认执行短时 strace 采样', 'Confirm Short strace Sampling'),
        message: L(
          `将对 PID ${selectedPid}${tid ? ` (TID ${tid})` : ''} 执行 ${profileDuration} 秒 strace -c 系统调用统计。对超高 QPS 进程可能产生短暂延迟抖动，是否继续？`,
          `Run ${profileDuration}s strace -c syscall summary on PID ${selectedPid}${tid ? ` (TID ${tid})` : ''}? High-QPS processes may experience brief latency jitter.`
        ),
        confirmText: L('开始采样', 'Start Sampling'),
      });
      if (!ok) return;
    }

    setDetailTab('profile');
    setProfilingKind(kind);
    setProfileErr('');
    try {
      const hotHexTids = (detail?.threads || [])
        .filter((t) => t.cpuPct > 0)
        .slice(0, 8)
        .map((t) => t.hexTid);
      const res = await api.post<ProcessProfileResult>(
        `/api/monitor/hosts/${hostId}/processes/${selectedPid}/profile`,
        {
          kind,
          durationSec: profileDuration,
          tid,
          hotHexTids,
          containerName: detail?.containerName || '',
          pprofPort: parseInt(pprofPort, 10) || 6060,
          useSudo,
        }
      );
      setProfileRes(res);
    } catch (e: any) {
      setProfileErr(e?.message || L('采样失败', 'Profiling failed'));
    } finally {
      setProfilingKind('');
    }
  };

  const handleProcessAction = async (action: 'renice' | 'signal', opts: { nice?: number; signal?: string }) => {
    if (!hostId || !selectedPid) return;
    const label =
      action === 'renice'
        ? L(`调整 PID ${selectedPid} (${detail?.comm || ''}) 优先级为 nice=${opts.nice}`, `Set PID ${selectedPid} nice=${opts.nice}`)
        : L(`向 PID ${selectedPid} (${detail?.comm || ''}) 发送信号 SIG${opts.signal}`, `Send SIG${opts.signal} to PID ${selectedPid}`);
    const ok = await confirmDialog({
      title: action === 'renice' ? L('调整进程优先级 (renice)', 'Adjust Process Priority') : L('向进程发送信号', 'Send Process Signal'),
      message:
        opts.signal === 'KILL'
          ? L(`高危操作：${label} 会立即强制终止进程且无法清理现场，确认继续？`, `DANGER: ${label} forcefully terminates the process immediately. Continue?`)
          : L(`确认执行：${label}？`, `Confirm: ${label}?`),
      confirmText: L('确认执行', 'Confirm'),
      danger: opts.signal === 'KILL' || opts.signal === 'TERM',
    });
    if (!ok) return;

    setActionBusy(true);
    try {
      await api.post(`/api/monitor/hosts/${hostId}/processes/${selectedPid}/action`, {
        action,
        nice: opts.nice,
        signal: opts.signal,
        useSudo,
      });
      toast.success(L('操作已执行', 'Action executed'));
      await loadOverview();
      if (opts.signal !== 'KILL') {
        await loadDetail(selectedPid);
      }
    } catch (e: any) {
      toast.error(e?.message || L('操作执行失败', 'Action failed'));
    } finally {
      setActionBusy(false);
    }
  };

  const captureMemBaseline = () => {
    if (!detail) return;
    setMemBaseline({
      pid: detail.pid,
      capturedAt: new Date().toLocaleTimeString(),
      rssKb: detail.memory.rssKb,
      privateDirtyKb: detail.memory.privateDirtyKb,
      anonKb: detail.memory.anonKb,
      swapKb: detail.memory.swapKb,
      fdCount: detail.fdCount,
      threadCount: detail.threadCount,
    });
    toast.success(L('已记录内存基线，等待几秒后点「刷新详情」即可查看增量', 'Memory baseline recorded; refresh detail later to compare growth'));
  };

  const memDelta = useMemo(() => {
    if (!memBaseline || !detail || memBaseline.pid !== detail.pid) return null;
    return {
      rssKb: detail.memory.rssKb - memBaseline.rssKb,
      privateDirtyKb: detail.memory.privateDirtyKb - memBaseline.privateDirtyKb,
      anonKb: detail.memory.anonKb - memBaseline.anonKb,
      swapKb: detail.memory.swapKb - memBaseline.swapKb,
      fdCount: detail.fdCount - memBaseline.fdCount,
      threadCount: detail.threadCount - memBaseline.threadCount,
    };
  }, [memBaseline, detail]);

  const buildAIContextSummary = useCallback(() => {
    const payload: Record<string, unknown> = {
      mode: focusMode,
      host: overview
        ? {
            name: overview.hostName,
            os: overview.os,
            cores: overview.cpuCores,
            load: [overview.load1, overview.load5, overview.load15],
            cpu: overview.cpu,
            contextSwSec: overview.contextSwSec,
            procsRunning: overview.procsRunning,
            procsBlocked: overview.procsBlocked,
            memory: overview.memory,
            recentOOM: overview.oomEvents.slice(0, 5),
            topProcesses: overview.processes.slice(0, 10).map((p) => ({
              pid: p.pid,
              comm: p.comm,
              runtime: p.runtime,
              container: p.containerName,
              cpuPct: p.cpuPct,
              userCpuPct: p.userCpuPct,
              sysCpuPct: p.sysCpuPct,
              rssMB: Math.round(p.rssBytes / 1048576),
              swapMB: Math.round(p.swapBytes / 1048576),
              oomScore: p.oomScore,
              threads: p.threads,
              cmdline: p.cmdline.slice(0, 140),
            })),
          }
        : null,
    };
    if (detail) {
      payload.selectedProcess = {
        pid: detail.pid,
        comm: detail.comm,
        runtime: detail.runtime,
        container: detail.containerName,
        wchan: detail.wchan,
        threads: detail.threadCount,
        fdCount: detail.fdCount,
        fdLimit: detail.fdLimit,
        fdByType: detail.fdByType,
        deletedFiles: detail.deletedFiles.slice(0, 10),
        cgroup: detail.cgroup,
        memory: {
          rssKb: detail.memory.rssKb,
          pssKb: detail.memory.pssKb,
          privateDirtyKb: detail.memory.privateDirtyKb,
          anonKb: detail.memory.anonKb,
          swapKb: detail.memory.swapKb,
          topRegions: (detail.memory.regions || []).slice(0, 10),
        },
        memoryDeltaSinceBaseline: memDelta,
        topThreads: (detail.threads || []).slice(0, 12),
      };
    }
    if (profileRes) {
      payload.latestProfile = {
        kind: profileRes.kind,
        engine: profileRes.engine,
        totalSamples: profileRes.totalSamples,
        hotspots: profileRes.hotspots,
        outputPreview: profileRes.output.slice(0, 4500),
      };
    }
    return JSON.stringify(payload, null, 2);
  }, [focusMode, overview, detail, memDelta, profileRes]);

  const openInteractiveAI = (autoPrompt?: string) => {
    const ctxText = buildAIContextSummary();
    setAiSummary(ctxText);
    setAiOpen(true);
    setAiErr('');
    if (autoPrompt) {
      void sendAIMessage(autoPrompt, ctxText, []);
    } else {
      window.setTimeout(() => aiInputRef.current?.focus(), 60);
    }
  };

  const sendAIMessage = async (promptText: string, overrideCtx?: string, overrideHistory?: AIDiagMsg[]) => {
    if (!hostId || !promptText.trim()) return;
    const summary = overrideCtx ?? aiSummary ?? buildAIContextSummary();
    const base = overrideHistory ?? aiMessages;
    const next: AIDiagMsg[] = [...base, { role: 'user', content: promptText.trim() }];
    setAiMessages(next);
    setAiLoading(true);
    setAiErr('');
    try {
      const res = await api.post<{ reply: string; model?: string; durationMs?: number }>(
        `/api/monitor/hosts/${hostId}/perf-ai-diagnose`,
        {
          mode: profileRes?.stacks?.length ? 'flamegraph' : focusMode,
          summary,
          messages: next.map((m) => ({ role: m.role, content: m.content })),
        }
      );
      setAiMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: res.reply || L('AI 未返回内容', 'AI returned empty response'),
          model: res.model,
          durationMs: res.durationMs,
        },
      ]);
    } catch (e: any) {
      setAiErr(e?.message || L('AI 诊断失败（请先配置 Ollama 或 OpenAI 模型）', 'AI diagnosis failed (configure Ollama/OpenAI first)'));
    } finally {
      setAiLoading(false);
    }
  };

  const memTot = Math.max(1, overview?.memory.totalBytes || 1);

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      {/* Main Diagnostic Workspace */}
      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2.5 overflow-hidden pr-1">
        {/* Control Bar (compact, hidden only when maximized? Keep visible for quick host/mode switch!) */}
        {maximizedPanel === 'none' && (
          <div className="ops-card flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-xl px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={hostId}
              onChange={(e) => {
                setHostId(e.target.value);
                setSelectedPid(null);
              }}
              className="ops-input max-w-[230px] rounded-lg px-2.5 py-1.5 text-[13px] font-medium"
            >
              {hosts.length === 0 && <option value="">{L('暂无受管主机', 'No managed hosts')}</option>}
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name} ({h.host})
                </option>
              ))}
            </select>

            <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[12.5px]">
              <button
                type="button"
                onClick={() => switchFocusMode('cpu')}
                className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                  focusMode === 'cpu'
                    ? 'bg-sky-600 text-white'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Cpu className="h-3.5 w-3.5" />
                {L('CPU 飙高', 'High CPU')}
              </button>
              <button
                type="button"
                onClick={() => switchFocusMode('memory')}
                className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                  focusMode === 'memory'
                    ? 'bg-indigo-600 text-white'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <MemoryStick className="h-3.5 w-3.5" />
                {L('内存与泄漏', 'Memory & Leaks')}
                {overview && overview.oomEvents.length > 0 && (
                  <span className="rounded bg-rose-500/25 px-1 font-mono text-[10px] text-rose-200">
                    OOM {overview.oomEvents.length}
                  </span>
                )}
              </button>
            </div>

            <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={useSudo}
                onChange={(e) => setSudoOverrides((p) => ({ ...p, [hostId]: e.target.checked }))}
                className="h-3.5 w-3.5 accent-[var(--accent)]"
              />
              sudo
            </label>

            <select
              value={sampleSec}
              onChange={(e) => setSampleSec(Number(e.target.value) || 1)}
              title={L('差分采样窗口', 'Differential sample window')}
              className="ops-input rounded-lg px-2 py-1 text-[12px] font-mono"
            >
              <option value={1}>1s {L('采样', 'win')}</option>
              <option value={2}>2s {L('采样', 'win')}</option>
              <option value={3}>3s {L('采样', 'win')}</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={autoRefreshSec}
              onChange={(e) => setAutoRefreshSec(Number(e.target.value) || 0)}
              title={L('自动轮询（高负载建议关闭）', 'Auto-refresh (keep OFF on overloaded hosts)')}
              className="ops-input rounded-lg px-2 py-1 text-[12px]"
            >
              <option value={0}>{L('手动采样', 'Manual')}</option>
              <option value={5}>{L('每 5s 刷新', 'Auto 5s')}</option>
              <option value={10}>{L('每 10s 刷新', 'Auto 10s')}</option>
            </select>

            <button
              type="button"
              disabled={loadingOv || !hostId}
              onClick={() => void loadOverview()}
              className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingOv ? 'animate-spin' : ''}`} />
              {loadingOv ? L('采样中...', 'Sampling...') : L('立即采样', 'Sample Now')}
            </button>

            <button
              type="button"
              disabled={!overview}
              onClick={() => openInteractiveAI()}
              className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] disabled:opacity-40"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {L('AI 根因诊断', 'AI Diagnose')}
            </button>
          </div>
        </div>
        )}

        {/* Errors & Warnings */}
        {maximizedPanel === 'none' && ovErr && (
          <div className="shrink-0 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-[12.5px] text-rose-400">
            {ovErr}
          </div>
        )}
        {maximizedPanel === 'none' && overview?.warnings && overview.warnings.length > 0 && (
          <div className="shrink-0 space-y-1 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-[12px] text-amber-300">
            {overview.warnings.map((w, i) => (
              <div key={i} className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                  <span>{w}</span>
                </div>
                {overview.oomEvents.length > 0 && /OOM/i.test(w) && (
                  <button
                    type="button"
                    onClick={() => setOomModalOpen(true)}
                    className="shrink-0 rounded bg-rose-500/25 px-2 py-0.5 text-[11px] font-medium text-rose-200 hover:bg-rose-500/35"
                  >
                    {L('查看 OOM 记录', 'View OOM Log')}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Global CPU or Memory Breakdown Card (Compact) */}
        {maximizedPanel === 'none' && overview && focusMode === 'cpu' && (
          <div className="ops-card shrink-0 space-y-2 rounded-xl px-3.5 py-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-semibold text-[var(--text-primary)]">
                  {L('CPU 归因', 'CPU')} ({overview.cpuCores}C)
                </span>
                <span className="font-mono font-bold text-sky-400">
                  {overview.cpu.totalPct.toFixed(1)}%
                </span>
                <span className="font-mono text-[11.5px] text-[var(--text-secondary)]">
                  user <strong className="text-sky-400">{overview.cpu.userPct}%</strong> · sys{' '}
                  <strong className="text-amber-400">{overview.cpu.sysPct}%</strong> · iowait{' '}
                  <strong className="text-rose-400">{overview.cpu.iowaitPct}%</strong> · softirq{' '}
                  <strong className="text-purple-400">{(overview.cpu.softirqPct + overview.cpu.irqPct).toFixed(1)}%</strong>
                  {overview.cpu.stealPct > 0 ? ` · steal ${overview.cpu.stealPct}%` : ''}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px] text-[var(--text-muted)]">
                <span>
                  Load: <strong className="text-[var(--text-primary)]">{overview.load1.toFixed(2)} {overview.load5.toFixed(2)} {overview.load15.toFixed(2)}</strong>
                </span>
                <span>ctxt/s: {overview.contextSwSec.toLocaleString()}</span>
                <span>
                  run/blk: <strong className="text-[var(--text-primary)]">{overview.procsRunning}</strong>/{overview.procsBlocked}
                </span>
                {overview.perCore.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setShowPerCore((v) => !v)}
                    className="flex items-center gap-0.5 font-sans text-sky-400 hover:underline"
                  >
                    {showPerCore ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                    {L('单核分布', 'Per-Core')}
                  </button>
                )}
              </div>
            </div>

            {/* Stacked CPU bar */}
            <div className="flex h-2 w-full overflow-hidden rounded-full bg-slate-800/80">
              <div style={{ width: `${overview.cpu.userPct}%` }} className="bg-sky-500" title={`user ${overview.cpu.userPct}%`} />
              <div style={{ width: `${overview.cpu.sysPct}%` }} className="bg-amber-500" title={`sys ${overview.cpu.sysPct}%`} />
              <div style={{ width: `${overview.cpu.iowaitPct}%` }} className="bg-rose-500" title={`iowait ${overview.cpu.iowaitPct}%`} />
              <div
                style={{ width: `${overview.cpu.softirqPct + overview.cpu.irqPct}%` }}
                className="bg-purple-500"
                title={`irq+softirq ${(overview.cpu.softirqPct + overview.cpu.irqPct).toFixed(1)}%`}
              />
              <div style={{ width: `${overview.cpu.stealPct}%` }} className="bg-slate-400" title={`steal ${overview.cpu.stealPct}%`} />
            </div>

            {/* Per-core heatmap grid (collapsible, compact max height) */}
            {showPerCore && overview.perCore.length > 0 && (
              <div className="grid max-h-28 grid-cols-4 gap-1.5 overflow-y-auto sm:grid-cols-8">
                {overview.perCore.map((c) => (
                  <div
                    key={c.core}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1"
                    title={`CPU${c.core}: user ${c.userPct}%, sys ${c.sysPct}%, iowait ${c.iowaitPct}%`}
                  >
                    <div className="flex items-center justify-between font-mono text-[10px]">
                      <span className="text-[var(--text-muted)]">C{c.core}</span>
                      <span
                        className={`font-semibold ${
                          c.totalPct >= 85
                            ? 'text-rose-400'
                            : c.totalPct >= 60
                            ? 'text-amber-400'
                            : 'text-[var(--text-secondary)]'
                        }`}
                      >
                        {c.totalPct.toFixed(0)}%
                      </span>
                    </div>
                    <div className="mt-1 flex h-1 overflow-hidden rounded-full bg-slate-800">
                      <div style={{ width: `${c.userPct}%` }} className="bg-sky-500" />
                      <div style={{ width: `${c.sysPct}%` }} className="bg-amber-500" />
                      <div style={{ width: `${c.iowaitPct}%` }} className="bg-rose-500" />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {maximizedPanel === 'none' && overview && focusMode === 'memory' && (
          <div className="ops-card shrink-0 space-y-2 rounded-xl px-3.5 py-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-semibold text-[var(--text-primary)]">
                  {L('宿主机内存', 'Host Memory')}
                </span>
                <span className="font-mono font-bold text-indigo-400">
                  {formatBytes(overview.memory.usedBytes)} / {formatBytes(overview.memory.totalBytes)}
                </span>
                <span className="font-mono text-[11.5px] text-[var(--text-secondary)]">
                  Anon <strong className="text-indigo-400">{formatBytes(overview.memory.anonBytes)}</strong> · Cache{' '}
                  <strong className="text-sky-400">{formatBytes(overview.memory.cacheBytes + overview.memory.buffersBytes)}</strong> · Slab{' '}
                  <strong className="text-rose-400">{formatBytes(overview.memory.slabBytes)}</strong>
                  {overview.memory.sUnreclaimBytes > 0
                    ? ` (Unrecl ${formatBytes(overview.memory.sUnreclaimBytes)})`
                    : ''}
                  {' · '}Shmem <strong className="text-amber-400">{formatBytes(overview.memory.shmemBytes)}</strong>
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px] text-[var(--text-muted)]">
                <span>
                  Avail: <strong className="text-emerald-400">{formatBytes(overview.memory.availableBytes)}</strong>
                </span>
                {overview.memory.swapTotalBytes > 0 && (
                  <span>
                    Swap:{' '}
                    <strong className={overview.memory.swapUsedBytes > 0 ? 'text-amber-400' : ''}>
                      {formatBytes(overview.memory.swapUsedBytes)}/{formatBytes(overview.memory.swapTotalBytes)}
                    </strong>
                  </span>
                )}
                {overview.oomEvents.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setOomModalOpen(true)}
                    className="inline-flex items-center gap-1 rounded-md border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 font-sans text-[11px] font-semibold text-rose-400 hover:bg-rose-500/25"
                  >
                    <Skull className="h-3.5 w-3.5" />
                    {L(`OOM 案发现场 (${overview.oomEvents.length} 条)`, `OOM Log (${overview.oomEvents.length})`)}
                  </button>
                )}
              </div>
            </div>

            {/* Stacked memory bar */}
            <div className="flex h-2 w-full overflow-hidden rounded-full bg-slate-800/80">
              <div style={{ width: `${(overview.memory.anonBytes * 100) / memTot}%` }} className="bg-indigo-500" title="AnonPages" />
              <div style={{ width: `${(overview.memory.sUnreclaimBytes * 100) / memTot}%` }} className="bg-rose-500" title="Slab Unreclaimable" />
              <div style={{ width: `${(overview.memory.shmemBytes * 100) / memTot}%` }} className="bg-amber-500" title="Shmem/tmpfs" />
              <div
                style={{ width: `${((overview.memory.cacheBytes + overview.memory.buffersBytes) * 100) / memTot}%` }}
                className="bg-sky-500/70"
                title="PageCache + Buffers"
              />
            </div>
          </div>
        )}

        {/* Master-Detail Grid: Process List + Deep Process Inspector (fills remaining height & supports maximize) */}
        <div
          className={`grid min-h-0 flex-1 gap-3 ${
            maximizedPanel === 'none' ? 'grid-cols-1 xl:grid-cols-12' : 'grid-cols-1'
          }`}
        >
          {/* Left: Real-Time High CPU / Memory Process Table */}
          {maximizedPanel !== 'detail' && (
          <div
            className={`ops-card flex min-h-0 flex-col overflow-hidden rounded-xl ${
              maximizedPanel === 'list' ? 'col-span-1' : 'xl:col-span-5'
            }`}
          >
            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-3.5 py-2">
              <div className="flex flex-wrap items-center gap-1 text-[11.5px]">
                {(
                  [
                    { id: 'cpu', label: 'CPU%' },
                    { id: 'rss', label: 'RSS' },
                    { id: 'swap', label: 'Swap' },
                    { id: 'oom', label: 'OOM' },
                    { id: 'threads', label: L('线程', 'Thr') },
                  ] as { id: SortField; label: string }[]
                ).map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => setSortBy(s.id)}
                    className={`rounded px-2 py-0.5 font-medium transition ${
                      sortBy === s.id
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
                <label className="ml-1 flex cursor-pointer items-center gap-1 text-[11px] text-[var(--text-muted)]">
                  <input
                    type="checkbox"
                    checked={containersOnly}
                    onChange={(e) => setContainersOnly(e.target.checked)}
                    className="h-3 w-3 accent-[var(--accent)]"
                  />
                  Docker
                </label>
              </div>
              <div className="flex items-center gap-1.5">
                <div className="relative flex items-center">
                  <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
                  <input
                    value={procFilter}
                    onChange={(e) => setProcFilter(e.target.value)}
                    placeholder={L('过滤 PID / 进程 / 容器...', 'Filter PID, proc, container...')}
                    className="ops-input w-40 rounded-lg py-1 pl-7 pr-6 text-[12px]"
                  />
                  {procFilter && (
                    <button
                      type="button"
                      onClick={() => setProcFilter('')}
                      className="absolute right-1.5 text-[var(--text-muted)]"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setMaximizedPanel((m) => (m === 'list' ? 'none' : 'list'))}
                  title={maximizedPanel === 'list' ? L('还原分栏视图', 'Restore split view') : L('放大进程列表', 'Maximize process list')}
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-1.5 text-[var(--text-muted)] hover:border-sky-500/40 hover:text-sky-400"
                >
                  {maximizedPanel === 'list' ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>

            <div className="min-h-0 flex-1 overflow-auto">
              <table className="w-full text-left font-mono text-[11.5px]">
                <thead className="ops-table-head sticky top-0 z-10 border-b text-[11px]">
                  <tr>
                    <th className="px-2.5 py-2">PID / {L('进程', 'Proc')}</th>
                    <th className="px-2 py-2 text-right">CPU%</th>
                    <th className="px-2 py-2 text-right">RSS</th>
                    <th className="px-2 py-2 text-right">{focusMode === 'memory' ? 'OOM' : 'Thr'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {filteredProcesses.map((p: PerfProcess) => {
                    const active = selectedPid === p.pid;
                    return (
                      <tr
                        key={p.pid}
                        onClick={() => {
                          setSelectedPid(p.pid);
                          if (maximizedPanel === 'list') setMaximizedPanel('none');
                        }}
                        className={`cursor-pointer transition ${
                          active ? 'bg-sky-500/15' : 'hover:bg-[var(--bg-surface-subtle)]'
                        }`}
                      >
                        <td className="max-w-[230px] px-2.5 py-2">
                          <div className="flex flex-wrap items-center gap-1">
                            <span className="font-semibold text-[var(--text-primary)]">{p.comm}</span>
                            <span className="text-[10.5px] text-[var(--text-muted)]">#{p.pid}</span>
                            <span
                              className={`rounded px-1 py-0.2 font-sans text-[9.5px] font-semibold uppercase ${
                                RUNTIME_BADGE[p.runtime] || RUNTIME_BADGE.native
                              }`}
                            >
                              {p.runtime}
                            </span>
                            {p.containerName && (
                              <span className="inline-flex items-center gap-0.5 rounded bg-sky-500/15 px-1 py-0.2 font-sans text-[9.5px] text-sky-400">
                                <Container className="h-2.5 w-2.5" />
                                {p.containerName}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-[10px] text-[var(--text-muted)]" title={p.cmdline}>
                            {p.user ? `${p.user} · ` : ''}
                            {p.cmdline}
                          </div>
                        </td>
                        <td className="px-2 py-2 text-right tabular-nums">
                          <div
                            className={`font-semibold ${
                              p.cpuPct >= 80
                                ? 'text-rose-400'
                                : p.cpuPct >= 35
                                ? 'text-amber-400'
                                : 'text-sky-400'
                            }`}
                          >
                            {p.cpuPct.toFixed(1)}%
                          </div>
                          {(p.userCpuPct > 0 || p.sysCpuPct > 0) && (
                            <div className="text-[9.5px] text-[var(--text-muted)]">
                              u{p.userCpuPct.toFixed(0)}/s{p.sysCpuPct.toFixed(0)}
                            </div>
                          )}
                        </td>
                        <td className="px-2 py-2 text-right tabular-nums">
                          <div className="text-[var(--text-primary)]">{formatBytes(p.rssBytes)}</div>
                          <div className="text-[9.5px] text-[var(--text-muted)]">
                            {p.memPct.toFixed(1)}%
                            {p.swapBytes > 0 ? ` · sw ${formatBytes(p.swapBytes)}` : ''}
                          </div>
                        </td>
                        <td className="px-2 py-2 text-right tabular-nums text-[var(--text-secondary)]">
                          {focusMode === 'memory' ? (
                            <span className={p.oomScore >= 500 ? 'font-semibold text-rose-400' : ''}>
                              {p.oomScore}
                            </span>
                          ) : (
                            p.threads
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {filteredProcesses.length === 0 && (
                    <tr>
                      <td colSpan={4} className="px-4 py-10 text-center font-sans text-[12.5px] text-[var(--text-muted)]">
                        {loadingOv
                          ? L('正在进行瞬时差分采样...', 'Running differential sampling...')
                          : L('暂无匹配进程', 'No matching processes')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
          )}

          {/* Right: Deep Process Inspector (Threads, Memory Leak Anatomy, Flame Graph & Profilers) */}
          {maximizedPanel !== 'list' && (
          <div
            className={`ops-card flex min-h-0 flex-col overflow-hidden rounded-xl ${
              maximizedPanel === 'detail' ? 'col-span-1' : 'xl:col-span-7'
            }`}
          >
            {!selectedPid ? (
              <div className="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center text-[13px] text-[var(--text-muted)]">
                <Gauge className="h-8 w-8 opacity-40" />
                <div>
                  {L(
                    '点击左侧任意高 CPU / 高内存进程，下钻查看热点线程、smaps 内存泄漏解剖、交互式火焰图与 AI 根因诊断',
                    'Select any process on the left to inspect hot threads, smaps memory leak anatomy, interactive flame graphs, and AI root-cause diagnosis'
                  )}
                </div>
              </div>
            ) : (
              <>
                {/* Selected Process Header */}
                <div className="space-y-2 border-b border-[var(--border-subtle)] px-4 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
                        <span className="font-mono font-bold text-sky-400">PID {selectedPid}</span>
                        {detail && (
                          <>
                            <span className="font-semibold text-[var(--text-primary)]">{detail.comm}</span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                                RUNTIME_BADGE[detail.runtime] || RUNTIME_BADGE.native
                              }`}
                            >
                              {detail.runtime}
                            </span>
                            {detail.containerName && (
                              <span className="inline-flex items-center gap-1 rounded bg-sky-500/15 px-1.5 py-0.5 text-[10.5px] text-sky-400">
                                <Container className="h-3 w-3" />
                                {detail.containerName}
                              </span>
                            )}
                            <span className="font-mono text-[11px] text-[var(--text-muted)]">
                              nice={detail.nice} · FD {detail.fdCount}
                              {detail.wchan && detail.wchan !== '0' ? ` · wchan:${detail.wchan}` : ''}
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        disabled={loadingDetail}
                        onClick={() => void loadDetail(selectedPid)}
                        className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)] hover:border-sky-500/40"
                      >
                        <RefreshCw className={`h-3 w-3 ${loadingDetail ? 'animate-spin' : ''}`} />
                        {L('刷新详情', 'Refresh')}
                      </button>
                      {canEdit && (
                        <>
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => void handleProcessAction('renice', { nice: 10 })}
                            title={L('温和降权：调高 nice 值让出 CPU 给核心业务', 'Lower scheduling priority (nice +10)')}
                            className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-400 hover:bg-amber-500/20 disabled:opacity-40"
                          >
                            renice +10
                          </button>
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => void handleProcessAction('signal', { signal: 'TERM' })}
                            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-400 hover:bg-rose-500/20 disabled:opacity-40"
                          >
                            SIGTERM
                          </button>
                          <button
                            type="button"
                            disabled={actionBusy}
                            onClick={() => void handleProcessAction('signal', { signal: 'KILL' })}
                            className="rounded-lg bg-rose-600/90 px-2 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:opacity-40"
                          >
                            KILL -9
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => setMaximizedPanel((m) => (m === 'detail' ? 'none' : 'detail'))}
                        title={maximizedPanel === 'detail' ? L('还原分栏视图', 'Restore split view') : L('放大明细与火焰图面板', 'Maximize detail & flamegraph panel')}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-1.5 text-[var(--text-muted)] hover:border-sky-500/40 hover:text-sky-400"
                      >
                        {maximizedPanel === 'detail' ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  </div>

                  {/* Full Command & Executable/Working Directory Paths (collapsible when long) */}
                  {detail && (detail.cmdline || detail.exe || detail.cwd) && (() => {
                    const hasLongMeta =
                      (detail.cmdline?.length || 0) > 85 ||
                      (detail.exe?.length || 0) > 55 ||
                      (detail.cwd?.length || 0) > 55 ||
                      Boolean(detail.exe && detail.cwd);
                    return (
                      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-2 font-mono text-[11px]">
                        <div className="flex items-start justify-between gap-2">
                          <div
                            onClick={() => hasLongMeta && setCmdExpanded((v) => !v)}
                            className={`min-w-0 flex-1 space-y-1 ${hasLongMeta ? 'cursor-pointer' : ''} ${
                              cmdExpanded ? 'max-h-52 overflow-y-auto pr-1' : ''
                            }`}
                            title={hasLongMeta ? (cmdExpanded ? L('点击收起', 'Click to collapse') : L('点击展开完整命令与路径', 'Click to expand full command & paths')) : undefined}
                          >
                            {detail.cmdline && (
                              <div className="flex items-start gap-1.5">
                                <span className="shrink-0 rounded bg-[var(--bg-elevated)] px-1 py-0.2 text-[10px] font-semibold text-[var(--text-muted)]">
                                  CMD
                                </span>
                                <span
                                  className={
                                    cmdExpanded
                                      ? 'whitespace-pre-wrap break-all text-[var(--text-primary)]'
                                      : 'line-clamp-1 break-all text-[var(--text-secondary)]'
                                  }
                                >
                                  {detail.cmdline}
                                </span>
                              </div>
                            )}
                            {(detail.exe || detail.cwd) && (
                              <div
                                className={
                                  cmdExpanded
                                    ? 'space-y-1'
                                    : 'flex flex-wrap items-center gap-x-3 gap-y-0.5'
                                }
                              >
                                {detail.exe && (
                                  <div className="flex min-w-0 items-start gap-1.5">
                                    <span className="shrink-0 rounded bg-[var(--bg-elevated)] px-1 py-0.2 text-[10px] font-semibold text-[var(--text-muted)]">
                                      EXE
                                    </span>
                                    <span
                                      className={
                                        cmdExpanded
                                          ? 'break-all text-[var(--text-primary)]'
                                          : 'truncate text-[var(--text-muted)]'
                                      }
                                    >
                                      {detail.exe}
                                    </span>
                                  </div>
                                )}
                                {detail.cwd && (
                                  <div className="flex min-w-0 items-start gap-1.5">
                                    <span className="shrink-0 rounded bg-[var(--bg-elevated)] px-1 py-0.2 text-[10px] font-semibold text-[var(--text-muted)]">
                                      CWD
                                    </span>
                                    <span
                                      className={
                                        cmdExpanded
                                          ? 'break-all text-[var(--text-primary)]'
                                          : 'truncate text-[var(--text-muted)]'
                                      }
                                    >
                                      {detail.cwd}
                                    </span>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>

                          <div className="flex shrink-0 items-center gap-1 font-sans">
                            <button
                              type="button"
                              onClick={() => {
                                const text = [
                                  detail.cmdline ? `CMD: ${detail.cmdline}` : '',
                                  detail.exe ? `EXE: ${detail.exe}` : '',
                                  detail.cwd ? `CWD: ${detail.cwd}` : '',
                                ]
                                  .filter(Boolean)
                                  .join('\n');
                                void navigator.clipboard.writeText(text);
                                toast.success(L('已复制完整命令与路径', 'Copied full command & paths'));
                              }}
                              title={L('复制命令与路径', 'Copy command & paths')}
                              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </button>
                            {hasLongMeta && (
                              <button
                                type="button"
                                onClick={() => setCmdExpanded((v) => !v)}
                                className="inline-flex items-center gap-0.5 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--accent-text)] hover:border-[var(--accent-border)]"
                              >
                                {cmdExpanded ? (
                                  <>
                                    <ChevronUp className="h-3 w-3" />
                                    {L('收起', 'Collapse')}
                                  </>
                                ) : (
                                  <>
                                    <ChevronDown className="h-3 w-3" />
                                    {L('展开', 'Expand')}
                                  </>
                                )}
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })()}
                </div>

                {/* Detail Sub-tabs */}
                <div className="flex items-center gap-1 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-4 pt-1.5 text-[12px]">
                  {(
                    [
                      { id: 'threads', icon: Activity, label: L(`热点线程 (${detail?.threads.length || 0})`, `Hot Threads (${detail?.threads.length || 0})`) },
                      { id: 'memory', icon: Layers, label: L('内存解剖与泄漏对比', 'Memory & Leak Diff') },
                      { id: 'profile', icon: Flame, label: L('火焰图与深度采样', 'Flame Graph & Profilers') },
                    ] as const
                  ).map((t) => {
                    const Icon = t.icon;
                    return (
                      <button
                        key={t.id}
                        type="button"
                        onClick={() => setDetailTab(t.id)}
                        className={`flex items-center gap-1.5 border-b-2 px-3 py-2 font-medium transition ${
                          detailTab === t.id
                            ? 'border-sky-500 text-sky-400'
                            : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        <Icon className="h-3.5 w-3.5" />
                        {t.label}
                      </button>
                    );
                  })}
                </div>

                {/* Detail Body */}
                <div className="flex-1 space-y-3 overflow-y-auto p-4">
                  {detailErr && (
                    <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-[12px] text-rose-400">
                      {detailErr}
                    </div>
                  )}

                  {detail?.warnings && detail.warnings.length > 0 && (
                    <div className="space-y-1 rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11.5px] text-amber-300">
                      {detail.warnings.map((w, i) => (
                        <div key={i} className="flex items-start gap-1.5">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                          <span>{w}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {loadingDetail && !detail && (
                    <div className="flex items-center justify-center gap-2 py-12 text-[12.5px] text-[var(--text-muted)]">
                      <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                      {L('正在采集线程差分与内存解剖信息...', 'Collecting thread diff & memory anatomy...')}
                    </div>
                  )}

                  {/* SUB-TAB 1: HOT THREADS */}
                  {detail && detailTab === 'threads' && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                          <div className="text-[10.5px] text-[var(--text-muted)]">{L('活跃线程总数', 'Total Threads')}</div>
                          <div className="mt-0.5 font-mono text-[15px] font-semibold text-[var(--text-primary)]">
                            {detail.threadCount}
                          </div>
                        </div>
                        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                          <div className="text-[10.5px] text-[var(--text-muted)]">{L('累计磁盘读 / 写', 'Disk Read / Write')}</div>
                          <div className="mt-0.5 font-mono text-[12px] text-[var(--text-primary)]">
                            {formatBytes(detail.readBytes)} / {formatBytes(detail.writeBytes)}
                          </div>
                        </div>
                        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                          <div className="text-[10.5px] text-[var(--text-muted)]">{L('Cgroup CPU 限流', 'CPU Throttled')}</div>
                          <div
                            className={`mt-0.5 font-mono text-[12.5px] font-semibold ${
                              detail.cgroup.cpuThrottledCount > 0 ? 'text-amber-400' : 'text-emerald-400'
                            }`}
                          >
                            {detail.cgroup.cpuThrottledCount > 0
                              ? `${detail.cgroup.cpuThrottledCount}x (${(detail.cgroup.cpuThrottledUsec / 1e6).toFixed(1)}s)`
                              : L('无限流', 'None')}
                          </div>
                        </div>
                        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                          <div className="text-[10.5px] text-[var(--text-muted)]">{L('FD 句柄 / 上限', 'Open FDs / Limit')}</div>
                          <div className="mt-0.5 font-mono text-[12.5px] text-[var(--text-primary)]">
                            {detail.fdCount} / {detail.fdLimit || '-'}
                          </div>
                        </div>
                      </div>

                      <div className="max-h-[360px] overflow-auto rounded-lg border border-[var(--border-subtle)]">
                        <table className="w-full text-left font-mono text-[11.5px]">
                          <thead className="ops-table-head sticky top-0 border-b text-[10.5px]">
                            <tr>
                              <th className="px-3 py-2">TID / nid (Hex)</th>
                              <th className="px-2.5 py-2">{L('线程名', 'Thread Name')}</th>
                              <th className="px-2 py-2">State</th>
                              <th className="px-2.5 py-2 text-right">CPU% (u/s)</th>
                              <th className="px-2.5 py-2 text-right">Vol / NonVol Ctx</th>
                              {canEdit && <th className="px-2.5 py-2 text-right">{L('下钻', 'Inspect')}</th>}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-subtle)]">
                            {detail.threads.map((th) => (
                              <tr key={th.tid} className="hover:bg-[var(--bg-surface-subtle)]">
                                <td className="px-3 py-1.5">
                                  <span className="text-[var(--text-primary)]">{th.tid}</span>
                                  <span className="ml-1.5 rounded bg-[var(--bg-surface-subtle)] px-1 text-[10px] text-sky-400">
                                    {th.hexTid}
                                  </span>
                                </td>
                                <td className="max-w-[160px] truncate px-2.5 py-1.5 text-[var(--text-secondary)]" title={th.name}>
                                  {th.name}
                                </td>
                                <td className="px-2 py-1.5">
                                  <span
                                    className={`rounded px-1.5 py-0.2 text-[10px] font-semibold ${
                                      th.state === 'R'
                                        ? 'bg-rose-500/20 text-rose-400'
                                        : th.state === 'D'
                                        ? 'bg-amber-500/20 text-amber-400'
                                        : 'bg-slate-500/15 text-[var(--text-muted)]'
                                    }`}
                                  >
                                    {th.state}
                                  </span>
                                </td>
                                <td className="px-2.5 py-1.5 text-right tabular-nums">
                                  <span
                                    className={`font-semibold ${
                                      th.cpuPct >= 50
                                        ? 'text-rose-400'
                                        : th.cpuPct >= 15
                                        ? 'text-amber-400'
                                        : 'text-sky-400'
                                    }`}
                                  >
                                    {th.cpuPct.toFixed(1)}%
                                  </span>
                                  <span className="ml-1 text-[10px] text-[var(--text-muted)]">
                                    ({th.userCpuPct.toFixed(0)}/{th.sysCpuPct.toFixed(0)})
                                  </span>
                                </td>
                                <td className="px-2.5 py-1.5 text-right text-[10.5px] text-[var(--text-muted)]">
                                  {th.volCtx.toLocaleString()} / {th.nonVolCtx.toLocaleString()}
                                </td>
                                {canEdit && (
                                  <td className="px-2.5 py-1.5 text-right">
                                    <button
                                      type="button"
                                      onClick={() => void runProfile('kernel_stack', th.tid)}
                                      className="rounded border border-[var(--border-subtle)] px-1.5 py-0.5 font-sans text-[10.5px] text-sky-400 hover:bg-sky-500/10"
                                    >
                                      {L('内核栈', 'KStack')}
                                    </button>
                                  </td>
                                )}
                              </tr>
                            ))}
                            {detail.threads.length === 0 && (
                              <tr>
                                <td colSpan={6} className="px-4 py-6 text-center font-sans text-[var(--text-muted)]">
                                  {L('未采集到线程信息', 'No thread data')}
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 2: MEMORY ANATOMY & LEAK BASELINE DIFF */}
                  {detail && detailTab === 'memory' && (
                    <div className="space-y-3">
                      {/* Leak Baseline Diff Bar */}
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-indigo-500/30 bg-indigo-500/10 p-3">
                        <div className="text-[12px]">
                          <div className="font-semibold text-indigo-300">
                            {L('内存泄漏趋势对比（基线 Diff）', 'Memory Leak Growth Tracker (Baseline Diff)')}
                          </div>
                          <div className="mt-0.5 text-[11px] text-[var(--text-secondary)]">
                            {memBaseline && memBaseline.pid === detail.pid
                              ? L(
                                  `基线记录于 ${memBaseline.capturedAt}，点击上方「刷新详情」即可持续观测净增量`,
                                  `Baseline recorded at ${memBaseline.capturedAt}; click Refresh to measure net growth`
                                )
                              : L(
                                  '点击右侧「记录当前基线」，隔 10–30 秒再点「刷新详情」，可判断是静态缓存还是持续上涨的真泄漏',
                                  'Record a baseline, wait 10–30s, then Refresh to distinguish static cache from true monotonic leaks'
                                )}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={captureMemBaseline}
                            className="rounded-lg bg-indigo-600 px-3 py-1.5 text-[11.5px] font-medium text-white hover:bg-indigo-500"
                          >
                            {memBaseline && memBaseline.pid === detail.pid
                              ? L('重置基线', 'Reset Baseline')
                              : L('记录当前基线', 'Record Baseline')}
                          </button>
                          {memBaseline && memBaseline.pid === detail.pid && (
                            <button
                              type="button"
                              onClick={() => void loadDetail(detail.pid)}
                              className="rounded-lg border border-indigo-400/40 bg-indigo-500/20 px-2.5 py-1.5 text-[11.5px] text-indigo-200 hover:bg-indigo-500/30"
                            >
                              {L('立即对比', 'Compare Now')}
                            </button>
                          )}
                        </div>
                      </div>

                      {memDelta && (
                        <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
                          {[
                            { label: 'Δ RSS', val: fmtSignedKB(memDelta.rssKb), grew: memDelta.rssKb > 0 },
                            { label: 'Δ Private_Dirty', val: fmtSignedKB(memDelta.privateDirtyKb), grew: memDelta.privateDirtyKb > 0 },
                            { label: 'Δ Anon', val: fmtSignedKB(memDelta.anonKb), grew: memDelta.anonKb > 0 },
                            { label: 'Δ Swap', val: fmtSignedKB(memDelta.swapKb), grew: memDelta.swapKb > 0 },
                            { label: 'Δ FDs', val: `${memDelta.fdCount > 0 ? '+' : ''}${memDelta.fdCount}`, grew: memDelta.fdCount > 0 },
                            { label: 'Δ Threads', val: `${memDelta.threadCount > 0 ? '+' : ''}${memDelta.threadCount}`, grew: memDelta.threadCount > 0 },
                          ].map((d) => (
                            <div
                              key={d.label}
                              className={`rounded-lg border p-2 text-center font-mono ${
                                d.grew
                                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-400'
                                  : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-emerald-400'
                              }`}
                            >
                              <div className="font-sans text-[10px] text-[var(--text-muted)]">{d.label}</div>
                              <div className="mt-0.5 text-[12px] font-bold">{d.val}</div>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* smaps_rollup KPI cards */}
                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                        {[
                          { label: 'RSS / PSS', val: `${fmtKB(detail.memory.rssKb)} / ${detail.memory.pssKb ? fmtKB(detail.memory.pssKb) : '-'}` },
                          { label: 'Private_Dirty', val: fmtKB(detail.memory.privateDirtyKb), accent: 'text-rose-400' },
                          { label: 'Anonymous', val: fmtKB(detail.memory.anonKb), accent: 'text-indigo-400' },
                          { label: 'VmPeak / Swap', val: `${fmtKB(detail.memory.vmPeakKb)} / ${fmtKB(detail.memory.swapKb)}` },
                        ].map((k) => (
                          <div key={k.label} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                            <div className="text-[10.5px] text-[var(--text-muted)]">{k.label}</div>
                            <div className={`mt-0.5 font-mono text-[12.5px] font-semibold ${k.accent || 'text-[var(--text-primary)]'}`}>
                              {k.val}
                            </div>
                          </div>
                        ))}
                      </div>

                      {/* Cgroup memory limit if present */}
                      {detail.cgroup.memMaxBytes > 0 && (
                        <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5 text-[11.5px]">
                          <div className="flex items-center justify-between font-mono">
                            <span className="font-sans text-[var(--text-muted)]">{L('容器/Cgroup 内存限额', 'Cgroup Memory Limit')}</span>
                            <span className="text-[var(--text-primary)]">
                              {formatBytes(detail.cgroup.memCurrentBytes)} / {formatBytes(detail.cgroup.memMaxBytes)} (
                              {((detail.cgroup.memCurrentBytes * 100) / detail.cgroup.memMaxBytes).toFixed(1)}%)
                              {detail.cgroup.memOomKills > 0 && (
                                <span className="ml-2 font-semibold text-rose-400">
                                  OOM kills: {detail.cgroup.memOomKills}
                                </span>
                              )}
                            </span>
                          </div>
                          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className="h-full bg-indigo-500"
                              style={{ width: `${Math.min(100, (detail.cgroup.memCurrentBytes * 100) / detail.cgroup.memMaxBytes)}%` }}
                            />
                          </div>
                        </div>
                      )}

                      {/* Top smaps memory regions */}
                      <div className="max-h-56 overflow-auto rounded-lg border border-[var(--border-subtle)]">
                        <table className="w-full text-left font-mono text-[11px]">
                          <thead className="ops-table-head sticky top-0 border-b text-[10.5px]">
                            <tr>
                              <th className="px-3 py-1.5">{L('映射区域 (smaps Top 25)', 'Memory Region (smaps Top 25)')}</th>
                              <th className="px-2 py-1.5">Kind</th>
                              <th className="px-2 py-1.5 text-right">RSS</th>
                              <th className="px-2 py-1.5 text-right">PSS</th>
                              <th className="px-2 py-1.5 text-right">Private_Dirty</th>
                              <th className="px-2 py-1.5 text-right">Segs</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-subtle)]">
                            {(detail.memory.regions || []).map((r, i) => (
                              <tr key={`${r.name}-${i}`} className="hover:bg-[var(--bg-surface-subtle)]">
                                <td className="max-w-[230px] truncate px-3 py-1.5 text-[var(--text-primary)]" title={r.name}>
                                  {r.name}
                                </td>
                                <td className="px-2 py-1.5">
                                  <span
                                    className={`rounded px-1.5 py-0.2 text-[9.5px] font-semibold ${
                                      r.kind === 'deleted'
                                        ? 'bg-rose-500/20 text-rose-400'
                                        : r.kind === 'anon' || r.kind === 'heap'
                                        ? 'bg-indigo-500/15 text-indigo-400'
                                        : 'bg-slate-500/15 text-[var(--text-muted)]'
                                    }`}
                                  >
                                    {r.kind}
                                  </span>
                                </td>
                                <td className="px-2 py-1.5 text-right text-[var(--text-primary)]">{fmtKB(r.rssKb)}</td>
                                <td className="px-2 py-1.5 text-right text-[var(--text-secondary)]">{fmtKB(r.pssKb)}</td>
                                <td className="px-2 py-1.5 text-right text-rose-400">{fmtKB(r.privateDirtyKb)}</td>
                                <td className="px-2 py-1.5 text-right text-[var(--text-muted)]">{r.count}</td>
                              </tr>
                            ))}
                            {(!detail.memory.regions || detail.memory.regions.length === 0) && (
                              <tr>
                                <td colSpan={6} className="px-4 py-5 text-center font-sans text-[var(--text-muted)]">
                                  {L('无 smaps 数据（可能需要开启 sudo）', 'No smaps data (enable sudo if cross-user)')}
                                </td>
                              </tr>
                            )}
                          </tbody>
                        </table>
                      </div>

                      {/* FD breakdown & (deleted) ghost files */}
                      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3 text-[11.5px]">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-[var(--text-primary)]">
                            {L('FD 句柄分布', 'Open FDs')} ({detail.fdCount} / {detail.fdLimit || '-'}):
                          </span>
                          {Object.entries(detail.fdByType || {}).map(([k, v]) => (
                            <span key={k} className="rounded bg-[var(--bg-surface)] px-2 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)]">
                              {k}: {v}
                            </span>
                          ))}
                        </div>
                        {detail.deletedFiles.length > 0 && (
                          <div className="mt-2 space-y-0.5 border-t border-[var(--border-subtle)] pt-2 font-mono text-[10.5px] text-rose-400">
                            <div className="font-sans font-semibold">{L('已删除未释放句柄 (deleted):', 'Open (deleted) files:')}</div>
                            {detail.deletedFiles.map((f, i) => (
                              <div key={i} className="truncate">
                                {f}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {/* SUB-TAB 3: FLAME GRAPH & ON-DEMAND DEEP PROFILERS */}
                  {detailTab === 'profile' && (
                    <div className="space-y-3">
                      <div className="space-y-2.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                          <span className="font-semibold text-[var(--text-primary)]">
                            {L('按需限时深度采样与火焰图（严格超时保护）', 'On-Demand Bounded Profilers & Flame Graphs')}
                          </span>
                          <div className="flex items-center gap-2 font-mono text-[11.5px]">
                            <span className="text-[var(--text-muted)]">{L('时长', 'Dur')}:</span>
                            <select
                              value={profileDuration}
                              onChange={(e) => setProfileDuration(Number(e.target.value) || 5)}
                              className="ops-input rounded px-2 py-0.5 text-[11.5px]"
                            >
                              <option value={3}>3s</option>
                              <option value={5}>5s</option>
                              <option value={10}>10s</option>
                              <option value={15}>15s</option>
                            </select>
                            <span className="text-[var(--text-muted)]">Go pprof:</span>
                            <input
                              value={pprofPort}
                              onChange={(e) => setPprofPort(e.target.value)}
                              placeholder="6060"
                              className="ops-input w-16 rounded px-1.5 py-0.5 text-center text-[11.5px]"
                            />
                          </div>
                        </div>

                        {canEdit ? (
                          <div className="space-y-2">
                            {/* Flame Graph Triggers */}
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[11px] font-medium text-orange-400">{L('火焰图:', 'Flame Graph:')}</span>
                              <button
                                type="button"
                                disabled={!!profilingKind}
                                onClick={() => void runProfile('flame_perf')}
                                className="flex items-center gap-1 rounded-md border border-orange-500/40 bg-orange-500/15 px-2.5 py-1 text-[11.5px] font-medium text-orange-300 hover:bg-orange-500/25 disabled:opacity-40"
                              >
                                <Flame className="h-3.5 w-3.5" />
                                {L('perf CPU 火焰图', 'perf CPU Flame')}
                              </button>
                              <button
                                type="button"
                                disabled={!!profilingKind}
                                onClick={() => void runProfile('flame_jstack')}
                                className="flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11.5px] font-medium text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-40"
                              >
                                <Flame className="h-3.5 w-3.5" />
                                {L('Java 火焰图 (jstack)', 'Java Flame (jstack)')}
                              </button>
                              {overview?.tools.asprof && (
                                <button
                                  type="button"
                                  disabled={!!profilingKind}
                                  onClick={() => void runProfile('flame_asprof')}
                                  className="flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11.5px] font-medium text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-40"
                                >
                                  <Flame className="h-3.5 w-3.5" />
                                  async-profiler
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={!!profilingKind}
                                onClick={() => void runProfile('flame_pyspy')}
                                className="flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11.5px] font-medium text-amber-300 hover:bg-amber-500/25 disabled:opacity-40"
                              >
                                <Flame className="h-3.5 w-3.5" />
                                {L('Python 火焰图 (py-spy)', 'Python Flame (py-spy)')}
                              </button>
                            </div>

                            {/* CPU / Stack & Memory / Leak Profilers */}
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[11px] font-medium text-[var(--text-muted)]">{L('堆栈/系统:', 'Stack/Sys:')}</span>
                              {[
                                { id: 'kernel_stack', label: L('内核栈 (/proc)', 'Kernel Stack') },
                                { id: 'jstack', label: L('Java jstack (热点置顶)', 'Java jstack (Hot First)') },
                                { id: 'strace', label: L('strace 系统调用汇总', 'strace Syscall Top') },
                              ].map((b) => (
                                <button
                                  key={b.id}
                                  type="button"
                                  disabled={!!profilingKind}
                                  onClick={() => void runProfile(b.id)}
                                  className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)] hover:border-sky-500/50 hover:text-sky-400 disabled:opacity-40"
                                >
                                  {b.label}
                                </button>
                              ))}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[11px] font-medium text-indigo-400">{L('内存/泄漏:', 'Mem/Leak:')}</span>
                              {[
                                { id: 'jstat', label: L('Java GC 趋势 (jstat)', 'Java GC (jstat)') },
                                { id: 'jmap_histo', label: L('Java 对象直方图 (无STW)', 'Java Class Histogram') },
                                { id: 'jcmd_nmt', label: L('Java 堆外内存 (NMT)', 'Java Native Mem (NMT)') },
                                { id: 'go_pprof_heap', label: 'Go pprof Heap' },
                                { id: 'go_pprof_goroutine', label: 'Go pprof Goroutine' },
                              ].map((b) => (
                                <button
                                  key={b.id}
                                  type="button"
                                  disabled={!!profilingKind}
                                  onClick={() => void runProfile(b.id)}
                                  className="rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 text-[11.5px] text-indigo-300 hover:bg-indigo-500/20 disabled:opacity-40"
                                >
                                  {b.label}
                                </button>
                              ))}
                            </div>
                          </div>
                        ) : (
                          <div className="text-[12px] text-[var(--text-muted)]">
                            {L('当前账号为只读权限，无法触发深度采样', 'Read-only role cannot trigger on-demand profiling')}
                          </div>
                        )}
                      </div>

                      {profilingKind && (
                        <div className="flex items-center gap-2 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3.5 py-3 text-[12.5px] text-sky-300">
                          <Loader2 className="h-4 w-4 animate-spin" />
                          {L(`正在执行 ${profilingKind} 采样（限时 ${profileDuration}s）...`, `Running ${profilingKind} profiler (${profileDuration}s)...`)}
                        </div>
                      )}

                      {profileErr && (
                        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-[12px] text-rose-400">
                          {profileErr}
                        </div>
                      )}

                      {profileRes && (
                        <div className="space-y-3">
                          {profileRes.warnings && profileRes.warnings.length > 0 && (
                            <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11.5px] text-amber-300">
                              {profileRes.warnings.join(' ')}
                            </div>
                          )}

                          {/* Interactive Flame Graph when folded stacks are present */}
                          {profileRes.stacks && profileRes.stacks.length > 0 && (
                            <FlameGraphView
                              title={`${profileRes.engine} · PID ${profileRes.pid} (${detail?.comm || ''})`}
                              stacks={profileRes.stacks}
                              totalSamples={profileRes.totalSamples || 0}
                              hotspots={profileRes.hotspots}
                              onAskAIWithHotspots={() =>
                                openInteractiveAI(
                                  L(
                                    '请结合刚刚采集的火焰图热点函数（Self% / Total%）与进程线程信息，分析具体是什么代码逻辑或系统调用导致的 CPU 飙高，并给出优化方案。',
                                    'Analyze the flame graph hotspots (Self%/Total%) and process threads to pinpoint the root cause of high CPU usage and suggest fixes.'
                                  )
                                )
                              }
                            />
                          )}

                          {/* Raw / Formatted Profiler Output */}
                          <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                            <div className="mb-2 flex items-center justify-between text-[11.5px]">
                              <span className="font-mono text-[var(--text-secondary)]">
                                {profileRes.kind} ({profileRes.engine}) · {(profileRes.durationMs / 1000).toFixed(1)}s
                              </span>
                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => openInteractiveAI()}
                                  className="flex items-center gap-1 rounded border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] text-[var(--accent-text)]"
                                >
                                  <Sparkles className="h-3 w-3" />
                                  {L('送给 AI 分析', 'Ask AI')}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    void navigator.clipboard.writeText(profileRes.output || '');
                                    setCopiedOut(true);
                                    window.setTimeout(() => setCopiedOut(false), 1500);
                                  }}
                                  className="flex items-center gap-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] text-[var(--text-secondary)]"
                                >
                                  {copiedOut ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                                  {copiedOut ? L('已复制', 'Copied') : L('复制', 'Copy')}
                                </button>
                              </div>
                            </div>
                            <pre className="max-h-72 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[11px] leading-relaxed text-[var(--text-secondary)]">
                              {profileRes.output || L('(无输出)', '(empty)')}
                            </pre>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
          )}
        </div>
      </div>

      {/* Slide-in Interactive Multi-Turn AI Diagnosis Drawer */}
      {aiOpen && (
        <div className="ops-card ml-3 flex w-[410px] max-w-[44vw] shrink-0 flex-col overflow-hidden rounded-xl">
          <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3.5 py-2.5">
            <div className="flex items-center gap-1.5 text-[13px] font-semibold text-[var(--text-primary)]">
              <Sparkles className="h-4 w-4 text-[var(--accent-text)]" />
              <span>{L('AI 性能根因诊断', 'AI Performance Diagnosis')}</span>
              <span className="font-mono text-[11px] font-normal text-[var(--text-muted)]">
                ({focusMode === 'memory' ? 'memory' : 'cpu'})
              </span>
            </div>
            <div className="flex items-center gap-1">
              {aiMessages.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setAiMessages([]);
                    setAiErr('');
                  }}
                  title={L('清空对话', 'Clear chat')}
                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
              <button
                type="button"
                onClick={() => setAiOpen(false)}
                className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          {aiSummary && (
            <div className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2">
              <button
                type="button"
                onClick={() => setAiShowCtx((v) => !v)}
                className="flex w-full items-center justify-between text-[11.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <span className="flex items-center gap-1">
                  {aiShowCtx ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                  {L('已挂载性能遥测上下文', 'Attached telemetry context')}
                </span>
                <span className="font-mono">{(aiSummary.length / 1024).toFixed(1)} KB</span>
              </button>
              {aiShowCtx && (
                <pre className="mt-2 max-h-36 overflow-auto rounded bg-[var(--bg-code)] p-2 font-mono text-[10px] text-[var(--text-secondary)]">
                  {aiSummary}
                </pre>
              )}
            </div>
          )}

          <div ref={aiScrollRef} className="flex-1 space-y-3 overflow-y-auto p-3.5 text-[12.5px] leading-relaxed">
            {aiMessages.length === 0 && !aiLoading && (
              <div className="space-y-2.5">
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5 text-[12px] text-[var(--text-secondary)]">
                  {L(
                    '已自动挂载 CPU/内存拆解、热点线程、smaps 与最新采样/火焰图热点。可直接提问或选择快捷分析：',
                    'CPU/memory anatomy, hot threads, smaps, and latest profiler/flamegraph hotspots are attached. Ask below or pick a quick prompt:'
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    L('综合分析当前高 CPU / 内存的根因并给出排查与修复建议', 'Diagnose the root cause of current high CPU/memory and suggest fixes'),
                    L('根据 smaps、基线增量与 FD 判断是否存在内存泄漏及泄漏类型', 'Determine whether a memory leak exists from smaps, baseline delta, and FDs'),
                    L('分析热点线程与调用栈，指出是否死循环、Full GC 或锁竞争', 'Analyze hot threads and stacks for spin loops, Full GC, or lock contention'),
                  ].map((pr) => (
                    <button
                      key={pr}
                      type="button"
                      onClick={() => void sendAIMessage(pr)}
                      className="rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1.5 text-left text-[11.5px] text-[var(--accent-text)] hover:opacity-90"
                    >
                      {pr}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {aiMessages.map((m, idx) => (
              <div
                key={idx}
                className={
                  m.role === 'user'
                    ? 'ml-6 rounded-xl bg-[var(--accent-soft)] px-3 py-2 text-[var(--text-primary)]'
                    : 'rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2.5 text-[var(--text-secondary)]'
                }
              >
                <div className="mb-1 flex items-center justify-between text-[10.5px] text-[var(--text-muted)]">
                  <span>
                    {m.role === 'user' ? L('你', 'You') : 'AI Ops'}
                    {m.model ? ` · ${m.model}` : ''}
                    {m.durationMs ? ` · ${(m.durationMs / 1000).toFixed(1)}s` : ''}
                  </span>
                  {m.role === 'assistant' && (
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(m.content);
                        setAiCopiedIdx(idx);
                        window.setTimeout(() => setAiCopiedIdx((c) => (c === idx ? null : c)), 1500);
                      }}
                      className="rounded p-0.5 hover:text-[var(--text-primary)]"
                    >
                      {aiCopiedIdx === idx ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    </button>
                  )}
                </div>
                <div className="whitespace-pre-wrap break-words">{m.content}</div>
              </div>
            ))}

            {aiLoading && (
              <div className="flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2.5 text-[12px] text-[var(--text-muted)]">
                <Loader2 className="h-4 w-4 animate-spin text-[var(--accent-text)]" />
                {L('AI 正在分析性能数据...', 'Analyzing telemetry with AI...')}
              </div>
            )}

            {aiErr && (
              <div className="rounded-lg bg-[var(--status-danger-soft)] p-2.5 text-[12px] text-[var(--status-danger-text)]">
                {aiErr}
              </div>
            )}
          </div>

          <form
            onSubmit={(ev) => {
              ev.preventDefault();
              if (!aiInput.trim() || aiLoading) return;
              const txt = aiInput.trim();
              setAiInput('');
              void sendAIMessage(txt);
            }}
            className="border-t border-[var(--border-subtle)] p-2.5"
          >
            <div className="flex items-end gap-2">
              <textarea
                ref={aiInputRef}
                rows={2}
                value={aiInput}
                disabled={aiLoading}
                onChange={(e) => setAiInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    if (aiInput.trim() && !aiLoading) {
                      const txt = aiInput.trim();
                      setAiInput('');
                      void sendAIMessage(txt);
                    }
                  }
                }}
                placeholder={L('输入问题或追问（Enter 发送）...', 'Ask a question or follow-up (Enter to send)...')}
                className="ops-input max-h-28 min-h-[50px] flex-1 resize-y rounded-lg px-2.5 py-1.5 text-[12px]"
              />
              <button
                type="submit"
                disabled={aiLoading || !aiInput.trim()}
                className="ops-btn-primary flex h-9 shrink-0 items-center gap-1 rounded-lg px-3 text-[12px] font-medium disabled:opacity-40"
              >
                <Send className="h-3.5 w-3.5" />
                {L('发送', 'Send')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Kernel OOM Killer Modal Popup */}
      {oomModalOpen && overview && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs"
          onClick={() => setOomModalOpen(false)}
        >
          <div
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
            }}
            className="flex max-h-[80vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border shadow-2xl"
            onClick={(ev) => ev.stopPropagation()}
          >
            <div
              style={{ borderColor: 'var(--border-subtle)' }}
              className="flex items-center justify-between border-b px-5 py-3.5"
            >
              <div className="flex items-center gap-2">
                <Skull className="h-4 w-4 text-rose-400" />
                <h3 style={{ color: 'var(--text-primary)' }} className="text-[14px] font-semibold">
                  {L(
                    `内核 OOM Killer 案发现场 (${overview.oomEvents.length} 条)`,
                    `Kernel OOM Killer Log (${overview.oomEvents.length} events)`
                  )}
                </h3>
                <span className="font-mono text-[11.5px] text-[var(--text-muted)]">
                  {overview.hostName}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setOomModalOpen(false);
                    openInteractiveAI(
                      L(
                        '请结合宿主机内存拆解与内核 OOM Killer 日志，分析最近被杀进程的根本原因，并给出容器限额 / JVM 参数 / 系统调优建议。',
                        'Analyze the host memory breakdown and kernel OOM Killer logs to identify why processes were killed and recommend fixes.'
                      )
                    );
                  }}
                  className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--accent-text)]"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {L('AI 分析 OOM 原因', 'AI Analyze OOM')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(overview.oomEvents.map((e) => e.rawLine).join('\n'));
                    toast.success(L('已复制 OOM 日志', 'Copied OOM logs'));
                  }}
                  className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)] hover:border-sky-500/40"
                >
                  <Copy className="h-3.5 w-3.5" />
                  {L('复制', 'Copy')}
                </button>
                <button
                  type="button"
                  onClick={() => setOomModalOpen(false)}
                  className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            <div className="flex-1 space-y-2 overflow-y-auto p-4 font-mono text-[11.5px]">
              {overview.oomEvents.map((ev, i) => (
                <div
                  key={i}
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[var(--text-primary)]"
                >
                  <div className="mb-1 flex flex-wrap items-center gap-2">
                    {ev.process && (
                      <span className="rounded bg-rose-500/25 px-1.5 py-0.5 font-semibold text-rose-300">
                        Killed: {ev.process} (PID {ev.pid})
                      </span>
                    )}
                    {ev.timestamp && (
                      <span className="text-[10.5px] text-[var(--text-muted)]">{ev.timestamp}</span>
                    )}
                  </div>
                  <div className="break-all leading-relaxed text-[var(--text-secondary)]">{ev.rawLine}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
