import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  ChevronDown,
  ChevronRight,
  Columns,
  Download,
  FileCode2,
  Filter,
  Grid2x2,
  Layers,
  Loader2,
  Maximize2,
  Minimize2,
  Play,
  Plus,
  RefreshCw,
  Route,
  Sparkles,
  Square,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, buildDownloadUrl, buildWsUrl } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type {
  CapturePathGraph,
  CaptureStats,
  DecodedPacket,
  NetDebugBatchStartResult,
  NetDebugCaptureRecord,
  NetDebugToolsReport,
  TCPStreamResult,
} from '../../types';
import { formatBytes, formatTime } from '../../utils/format';
import { CapturePane, type MultiCapturePaneState } from './CapturePane';
import { MultiTargetPickerModal, type MultiCapturePaneSpec } from './MultiTargetPickerModal';
import { RequestPathGraph } from './RequestPathGraph';

interface Props {
  hostId: string;
  hostName: string;
  useSudo: boolean;
  canEdit: boolean;
  toolsReport: NetDebugToolsReport | null;
  prefillBPF?: string;
  onConsumePrefillBPF?: () => void;
  onAskAI: (kind: string, summary: string) => void;
}

const BPF_PRESETS = [
  { labelZh: '全部', labelEn: 'All', bpf: '' },
  { labelZh: 'HTTP/HTTPS', labelEn: 'HTTP/S', bpf: 'tcp and (port 80 or port 443 or port 8080)' },
  { labelZh: 'SIP 信令', labelEn: 'SIP', bpf: 'port 5060 or port 5061' },
  { labelZh: 'DNS', labelEn: 'DNS', bpf: 'port 53' },
  { labelZh: 'TCP SYN/RST', labelEn: 'SYN/RST', bpf: 'tcp[tcpflags] & (tcp-syn|tcp-rst) != 0' },
  { labelZh: 'ICMP', labelEn: 'ICMP', bpf: 'icmp or icmp6' },
  { labelZh: 'MySQL/Redis', labelEn: 'DB/Redis', bpf: 'tcp and (port 3306 or port 5432 or port 6379)' },
];

function protoColorClass(proto: string, severity?: string): string {
  if (severity === 'error') return 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]';
  if (severity === 'warn') return 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]';
  const p = proto.toUpperCase();
  if (p === 'HTTP') return 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]';
  if (p === 'SIP') return 'bg-cyan-500/15 text-cyan-400';
  if (p === 'DNS') return 'bg-[var(--accent-soft)] text-[var(--accent-text)]';
  if (p.startsWith('TLS') || p.startsWith('SSL')) return 'bg-indigo-500/15 text-indigo-400';
  if (p === 'SSH' || p === 'MYSQL' || p === 'REDIS') return 'bg-amber-500/15 text-amber-400';
  return 'bg-[var(--bg-elevated)] text-[var(--text-secondary)]';
}

function buildHexLines(rawHex: string): { offset: number; bytes: string[]; ascii: string }[] {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < rawHex.length; i += 2) {
    bytes.push(parseInt(rawHex.slice(i, i + 2), 16));
  }
  const lines: { offset: number; bytes: string[]; ascii: string }[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const slice = bytes.slice(off, off + 16);
    lines.push({
      offset: off,
      bytes: slice.map((b) => b.toString(16).padStart(2, '0')),
      ascii: slice.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join(''),
    });
  }
  return lines;
}

export const CaptureWorkbench: React.FC<Props> = ({
  hostId,
  hostName,
  useSudo,
  canEdit,
  toolsReport,
  prefillBPF,
  onConsumePrefillBPF,
  onAskAI,
}) => {
  const { L } = useI18n();

  // Capture launch config
  const [iface, setIface] = useState('any');
  const [containerName, setContainerName] = useState('');
  const [bpf, setBpf] = useState('');
  const [maxDuration, setMaxDuration] = useState(60);
  const [maxPackets, setMaxPackets] = useState(2000);
  const [excludeSSH, setExcludeSSH] = useState(true);
  const [starting, setStarting] = useState(false);
  const [uploading, setUploading] = useState(false);

  // Capture library & active capture
  const [captures, setCaptures] = useState<NetDebugCaptureRecord[]>([]);
  const [activeId, setActiveId] = useState('');
  const [activeRecord, setActiveRecord] = useState<NetDebugCaptureRecord | null>(null);
  const activeIdRef = useRef('');
  activeIdRef.current = activeId;
  const wsRef = useRef<WebSocket | null>(null);
  const livePendingPktsRef = useRef<DecodedPacket[]>([]);
  const liveFlushTimerRef = useRef<number | null>(null);
  const liveMaxPktNumRef = useRef<number>(0);
  const liveCapIdRef = useRef<string>('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Analysis panes
  const [subView, setSubView] = useState<'packets' | 'path' | 'stats'>('packets');
  const [displayFilter, setDisplayFilter] = useState('');
  const [appliedFilter, setAppliedFilter] = useState('');
  const [packets, setPackets] = useState<DecodedPacket[]>([]);
  const [matchedTotal, setMatchedTotal] = useState(0);
  const [allTotal, setAllTotal] = useState(0);
  const [pageOffset, setPageOffset] = useState(0);
  const [pageSize, setPageSize] = useState(1000);
  const [loadingPkts, setLoadingPkts] = useState(false);

  const [selectedNum, setSelectedNum] = useState<number | null>(null);
  const [detail, setDetail] = useState<DecodedPacket | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [expandedLayers, setExpandedLayers] = useState<Record<number, boolean>>({ 0: true, 1: true, 2: true, 3: true, 4: true });
  const [highlightRange, setHighlightRange] = useState<{ start: number; end: number } | null>(null);

  const [stats, setStats] = useState<CaptureStats | null>(null);
  const [loadingStats, setLoadingStats] = useState(false);

  const [pathGraph, setPathGraph] = useState<CapturePathGraph | null>(null);
  const [loadingPathGraph, setLoadingPathGraph] = useState(false);
  const pathGraphAISummaryRef = useRef<(() => string | null) | null>(null);

  // Follow TCP Stream modal
  const [streamData, setStreamData] = useState<TCPStreamResult | null>(null);
  const [streamMode, setStreamMode] = useState<'text' | 'hex'>('text');
  const [loadingStream, setLoadingStream] = useState(false);

  // Multi-Host / Multi-Container Split-Pane Capture Mode
  const [viewMode, setViewMode] = useState<'single' | 'multi'>('single');
  const [multiLayout, setMultiLayout] = useState<'1x2' | '2x1' | '2x2' | '2x3'>('2x2');
  const [multiPanes, setMultiPanes] = useState<MultiCapturePaneState[]>([]);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [batchStarting, setBatchStarting] = useState(false);
  const [batchStopping, setBatchStopping] = useState(false);
  const [syncFilter, setSyncFilter] = useState('');
  const [maximizedPaneId, setMaximizedPaneId] = useState<string | null>(null);
  const [multiInspectTarget, setMultiInspectTarget] = useState<{ captureId: string; pktNum: number; label: string } | null>(null);
  const [multiDetail, setMultiDetail] = useState<DecodedPacket | null>(null);
  const [multiLoadingDetail, setMultiLoadingDetail] = useState(false);
  const [multiHighlightRange, setMultiHighlightRange] = useState<{ start: number; end: number } | null>(null);
  const multiSnapshotsRef = useRef<Record<string, DecodedPacket[]>>({});

  // Resizable & maximizable bottom inspector (Protocol Tree + Hex View) for both single & multi pane modes
  const [inspectorHeight, setInspectorHeight] = useState<number>(() => {
    try {
      const saved = Number(localStorage.getItem('webops_capture_inspector_h'));
      if (Number.isFinite(saved) && saved >= 140 && saved <= 900) return saved;
    } catch {
      // ignore
    }
    return 280;
  });
  const [inspectorMaximized, setInspectorMaximized] = useState(false);
  const singleSplitContainerRef = useRef<HTMLDivElement | null>(null);
  const singleInspectorRef = useRef<HTMLDivElement | null>(null);
  const multiSplitContainerRef = useRef<HTMLDivElement | null>(null);
  const multiInspectorRef = useRef<HTMLDivElement | null>(null);

  const startResizeInspector = useCallback(
    (
      e: React.MouseEvent<HTMLDivElement>,
      containerEl: HTMLDivElement | null,
      inspectorEl: HTMLDivElement | null
    ) => {
      e.preventDefault();
      if (inspectorMaximized) setInspectorMaximized(false);
      const startY = e.clientY;
      const startH = inspectorEl?.getBoundingClientRect().height || inspectorHeight;
      const containerH = containerEl?.getBoundingClientRect().height || window.innerHeight * 0.75;
      const minH = 140;
      const maxH = Math.max(240, Math.floor(containerH - 120));
      let latestH = Math.round(startH);
      let rafId = 0;

      const gripBar = e.currentTarget.firstElementChild as HTMLElement | null;
      const prevCursor = document.body.style.cursor;
      const prevUserSelect = document.body.style.userSelect;
      const prevPointerEvents = containerEl?.style.pointerEvents ?? '';
      document.body.style.cursor = 'row-resize';
      document.body.style.userSelect = 'none';
      if (containerEl) containerEl.style.pointerEvents = 'none';
      if (gripBar) gripBar.style.backgroundColor = 'var(--accent)';

      const applyHeight = () => {
        rafId = 0;
        if (inspectorEl) {
          inspectorEl.style.height = `${latestH}px`;
        }
      };

      const onMove = (ev: MouseEvent) => {
        const delta = startY - ev.clientY; // drag up => taller bottom panel
        latestH = Math.min(maxH, Math.max(minH, Math.round(startH + delta)));
        if (!rafId) {
          rafId = window.requestAnimationFrame(applyHeight);
        }
      };

      const onUp = () => {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        if (inspectorEl) inspectorEl.style.height = `${latestH}px`;
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevUserSelect;
        if (containerEl) containerEl.style.pointerEvents = prevPointerEvents;
        if (gripBar) gripBar.style.backgroundColor = '';
        setInspectorHeight(latestH);
        try {
          localStorage.setItem('webops_capture_inspector_h', String(latestH));
        } catch {
          // ignore
        }
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
        window.removeEventListener('blur', onUp);
      };

      window.addEventListener('mousemove', onMove, { passive: true });
      window.addEventListener('mouseup', onUp);
      window.addEventListener('blur', onUp);
    },
    [inspectorHeight, inspectorMaximized]
  );

  const resetInspectorHeight = useCallback(() => {
    setInspectorMaximized(false);
    setInspectorHeight(280);
    try {
      localStorage.setItem('webops_capture_inspector_h', '280');
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (prefillBPF) {
      setBpf(prefillBPF);
      onConsumePrefillBPF?.();
    }
  }, [prefillBPF, onConsumePrefillBPF]);

  const syncCaptureRecord = useCallback((rec: NetDebugCaptureRecord) => {
    setCaptures((prev) => {
      const idx = prev.findIndex((c) => c.id === rec.id);
      if (idx < 0) return [rec, ...prev];
      const next = [...prev];
      next[idx] = { ...next[idx], ...rec };
      return next;
    });
    if (activeIdRef.current === rec.id) {
      setActiveRecord(rec);
    }
  }, []);

  const loadCaptures = useCallback(async () => {
    try {
      const list = await api.get<NetDebugCaptureRecord[]>('/api/netdebug/captures?limit=100');
      setCaptures(list || []);
      if (!activeIdRef.current && list && list.length > 0) {
        setActiveId(list[0].id);
        setActiveRecord(list[0]);
      } else if (activeIdRef.current && list) {
        const cur = list.find((c) => c.id === activeIdRef.current);
        if (cur) setActiveRecord(cur);
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadCaptures();
  }, [loadCaptures]);

  const clearLiveBuffer = useCallback(() => {
    livePendingPktsRef.current = [];
    if (liveFlushTimerRef.current !== null) {
      window.clearTimeout(liveFlushTimerRef.current);
      liveFlushTimerRef.current = null;
    }
  }, []);

  const flushLivePackets = useCallback(() => {
    liveFlushTimerRef.current = null;
    const batch = livePendingPktsRef.current;
    if (batch.length === 0) return;
    livePendingPktsRef.current = [];

    let maxNum = liveMaxPktNumRef.current;
    for (let i = 0; i < batch.length; i++) {
      if (batch[i].number > maxNum) maxNum = batch[i].number;
    }
    liveMaxPktNumRef.current = maxNum;

    // Keep a responsive rolling window (latest 1000 rows) during live capture so React never
    // freezes even under 20,000-packet bursts. Full packets are persisted to disk and paginated on completion.
    setPackets((prev) => {
      const merged = prev.concat(batch);
      return merged.length > 1000 ? merged.slice(merged.length - 1000) : merged;
    });
    setAllTotal((prev) => Math.max(prev + batch.length, maxNum));
    setMatchedTotal((prev) => Math.max(prev + batch.length, maxNum));

    const capId = liveCapIdRef.current;
    if (capId && maxNum > 0) {
      setCaptures((prev) =>
        prev.map((c) => (c.id === capId && maxNum > c.packetCount ? { ...c, packetCount: maxNum } : c))
      );
      setActiveRecord((prev) =>
        prev && prev.id === capId && maxNum > prev.packetCount ? { ...prev, packetCount: maxNum } : prev
      );
    }
  }, []);

  const scheduleLiveFlush = useCallback(() => {
    if (liveFlushTimerRef.current !== null) return;
    liveFlushTimerRef.current = window.setTimeout(flushLivePackets, 120);
  }, [flushLivePackets]);

  // Clean up WS and live flush timer on unmount
  useEffect(() => {
    return () => {
      wsRef.current?.close();
      clearLiveBuffer();
    };
  }, [clearLiveBuffer]);

  const loadPackets = useCallback(
    async (capId: string, filter: string, offset = 0, limit = pageSize) => {
      if (!capId) return;
      setLoadingPkts(true);
      try {
        const q = new URLSearchParams({
          offset: String(Math.max(0, offset)),
          limit: String(limit),
        });
        if (filter.trim()) q.set('filter', filter.trim());
        const res = await api.get<{
          capture: NetDebugCaptureRecord;
          packets: DecodedPacket[];
          matched: number;
          total: number;
        }>(`/api/netdebug/captures/${capId}/packets?${q.toString()}`);
        syncCaptureRecord(res.capture);
        setPackets(res.packets || []);
        setMatchedTotal(res.matched || 0);
        setAllTotal(res.total || 0);
        setPageOffset(Math.max(0, offset));
      } catch (e: any) {
        toast.error(e?.message || L('加载数据包失败', 'Failed to load packets'));
      } finally {
        setLoadingPkts(false);
      }
    },
    [L, pageSize, syncCaptureRecord]
  );

  const loadStats = useCallback(async (capId: string, filter: string) => {
    if (!capId) return;
    setLoadingStats(true);
    try {
      const q = filter.trim() ? `?filter=${encodeURIComponent(filter.trim())}` : '';
      const res = await api.get<CaptureStats>(`/api/netdebug/captures/${capId}/stats${q}`);
      setStats(res);
    } catch (e: any) {
      toast.error(e?.message || L('统计分析失败', 'Failed to compute stats'));
    } finally {
      setLoadingStats(false);
    }
  }, [L]);

  const loadPathGraph = useCallback(async (capId: string, filter: string) => {
    if (!capId) return;
    setLoadingPathGraph(true);
    try {
      const params = new URLSearchParams();
      if (filter.trim()) params.set('filter', filter.trim());
      params.set('useSudo', useSudo ? '1' : '0');
      const res = await api.get<CapturePathGraph>(`/api/netdebug/captures/${capId}/path-graph?${params.toString()}`);
      setPathGraph(res);
    } catch (e: any) {
      toast.error(e?.message || L('构建请求路径图失败', 'Failed to build request path graph'));
    } finally {
      setLoadingPathGraph(false);
    }
  }, [L, useSudo]);

  // When activeId changes and it is not running, load packets from disk
  const selectCapture = useCallback(
    async (rec: NetDebugCaptureRecord) => {
      wsRef.current?.close();
      wsRef.current = null;
      clearLiveBuffer();
      setActiveId(rec.id);
      setActiveRecord(rec);
      setSelectedNum(null);
      setDetail(null);
      setHighlightRange(null);
      setStats(null);
      setPathGraph(null);
      setPageOffset(0);
      if (rec.status === 'running') {
        void attachLiveWS(rec.id);
      } else {
        await loadPackets(rec.id, appliedFilter, 0);
        if (subView === 'stats') {
          await loadStats(rec.id, appliedFilter);
        } else if (subView === 'path') {
          await loadPathGraph(rec.id, appliedFilter);
        }
      }
    },
    [appliedFilter, clearLiveBuffer, loadPackets, loadPathGraph, loadStats, subView]
  );

  const attachLiveWS = async (capId: string) => {
    wsRef.current?.close();
    clearLiveBuffer();
    liveCapIdRef.current = capId;
    liveMaxPktNumRef.current = 0;
    try {
      const wsUrl = await buildWsUrl(`/api/ws/netdebug/capture/${capId}`);
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;
      setPackets([]);
      setMatchedTotal(0);
      setAllTotal(0);
      setPageOffset(0);
      let gotDone = false;

      const finalizeFromRecord = (rec: NetDebugCaptureRecord) => {
        flushLivePackets();
        syncCaptureRecord(rec);
        if (rec.error) {
          toast.error(rec.error);
        }
        void loadCaptures();
        void loadPackets(capId, '', 0);
        void loadPathGraph(capId, '');
      };

      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'status' && msg.record) {
            const rec = msg.record as NetDebugCaptureRecord;
            if (rec.packetCount > liveMaxPktNumRef.current) {
              liveMaxPktNumRef.current = rec.packetCount;
            }
            syncCaptureRecord(rec);
            setAllTotal((prev) => Math.max(prev, rec.packetCount));
            setMatchedTotal((prev) => Math.max(prev, rec.packetCount));
          } else if (msg.type === 'packet' && msg.packet) {
            livePendingPktsRef.current.push(msg.packet);
            scheduleLiveFlush();
          } else if (msg.type === 'packets' && Array.isArray(msg.packets) && msg.packets.length > 0) {
            livePendingPktsRef.current.push(...msg.packets);
            scheduleLiveFlush();
          } else if (msg.type === 'done' && msg.record) {
            gotDone = true;
            finalizeFromRecord(msg.record as NetDebugCaptureRecord);
          } else if (msg.type === 'error' && msg.message) {
            toast.error(msg.message);
          }
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (wsRef.current === ws) wsRef.current = null;
        flushLivePackets();
        // Recovery fallback: if WS closed before "done" arrived (e.g. proxy reset or burst backpressure),
        // reconcile immediately with server state so dropdown & packet list never freeze at 0 pkts.
        if (!gotDone && activeIdRef.current === capId) {
          void (async () => {
            try {
              const list = await api.get<NetDebugCaptureRecord[]>('/api/netdebug/captures?limit=100');
              setCaptures(list || []);
              const latest = (list || []).find((c) => c.id === capId);
              if (latest) {
                setActiveRecord(latest);
                if (latest.status === 'running') {
                  // Still running on backend — seamlessly re-attach live stream
                  void attachLiveWS(capId);
                } else {
                  void loadPackets(capId, '', 0);
                  void loadPathGraph(capId, '');
                }
              }
            } catch {
              // ignore
            }
          })();
        }
      };
    } catch (e: any) {
      toast.error(e?.message || L('实时抓包流连接失败', 'Live capture WebSocket failed'));
    }
  };

  const handleStartCapture = async () => {
    if (!hostId) {
      toast.error(L('请先选择目标主机', 'Select a host first'));
      return;
    }
    setStarting(true);
    try {
      const selContainer = toolsReport?.containers.find((c) => c.name === containerName);
      const rec = await api.post<NetDebugCaptureRecord>('/api/netdebug/captures', {
        hostId,
        interface: iface,
        containerName: containerName || undefined,
        containerRuntime: selContainer?.runtime || undefined,
        bpf: bpf.trim(),
        maxDurationSec: maxDuration,
        maxPackets,
        excludeSsh: excludeSSH,
        useSudo,
      });
      setActiveId(rec.id);
      setActiveRecord(rec);
      setSelectedNum(null);
      setDetail(null);
      setDisplayFilter('');
      setAppliedFilter('');
      setSubView('packets');
      setCaptures((prev) => [rec, ...prev]);
      toast.success(L(`抓包已启动（引擎：${rec.engine}）`, `Capture started (engine: ${rec.engine})`));
      void attachLiveWS(rec.id);
    } catch (e: any) {
      toast.error(e?.message || L('启动抓包失败', 'Failed to start capture'));
    } finally {
      setStarting(false);
    }
  };

  const handleStopCapture = async () => {
    if (!activeId) return;
    try {
      const res = await api.post<{ capture: NetDebugCaptureRecord }>(`/api/netdebug/captures/${activeId}/stop`, {});
      if (res.capture) syncCaptureRecord(res.capture);
      toast.success(L('已停止抓包', 'Capture stopped'));
    } catch (e: any) {
      toast.error(e?.message || L('停止失败', 'Failed to stop capture'));
    }
  };

  const handleUploadFile = async (file: File) => {
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      const rec = await api.post<NetDebugCaptureRecord>('/api/netdebug/captures/upload', fd);
      setCaptures((prev) => [rec, ...prev]);
      toast.success(L(`已导入 Wireshark 抓包：${rec.packetCount} 个包`, `Imported capture: ${rec.packetCount} packets`));
      await selectCapture(rec);
    } catch (e: any) {
      toast.error(e?.message || L('导入抓包文件失败', 'Failed to import capture file'));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDeleteCapture = async (rec: NetDebugCaptureRecord) => {
    const ok = await confirmDialog({
      title: L('删除抓包记录', 'Delete capture'),
      message: L(`确定删除「${rec.name}」及其磁盘 .pcap 文件？`, `Delete "${rec.name}" and its .pcap file?`),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/api/netdebug/captures/${rec.id}`);
      const next = captures.filter((c) => c.id !== rec.id);
      setCaptures(next);
      if (activeId === rec.id) {
        if (next.length > 0) {
          void selectCapture(next[0]);
        } else {
          setActiveId('');
          setActiveRecord(null);
          setPackets([]);
          setDetail(null);
        }
      }
      toast.success(L('已删除', 'Deleted'));
    } catch (e: any) {
      toast.error(e?.message || L('删除失败', 'Delete failed'));
    }
  };

  const handleDownloadPCAP = async (filtered: boolean) => {
    if (!activeId) return;
    const q = filtered && appliedFilter.trim() ? `?filter=${encodeURIComponent(appliedFilter.trim())}` : '';
    try {
      const url = await buildDownloadUrl(`/api/netdebug/captures/${activeId}/download${q}`);
      const a = document.createElement('a');
      a.href = url;
      a.download = '';
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (e: any) {
      toast.error(e?.message || L('导出失败', 'Download failed'));
    }
  };

  const handleSelectPacket = async (pkt: DecodedPacket) => {
    setSelectedNum(pkt.number);
    setHighlightRange(null);
    if (!activeId) return;
    setLoadingDetail(true);
    try {
      const det = await api.get<DecodedPacket>(`/api/netdebug/captures/${activeId}/packets/${pkt.number}`);
      setDetail(det);
    } catch {
      setDetail(pkt);
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleFollowStream = async (streamId: number, overrideCapId?: string) => {
    const targetCapId = overrideCapId || activeId;
    if (!targetCapId || streamId < 0) return;
    setLoadingStream(true);
    try {
      const res = await api.get<TCPStreamResult>(`/api/netdebug/captures/${targetCapId}/streams/${streamId}`);
      setStreamData(res);
    } catch (e: any) {
      toast.error(e?.message || L('追踪 TCP 流失败', 'Failed to follow TCP stream'));
    } finally {
      setLoadingStream(false);
    }
  };

  // ---- Multi-Pane Handlers ----

  const updateMultiPane = useCallback((paneId: string, patch: Partial<MultiCapturePaneState>) => {
    setMultiPanes((prev) => prev.map((p) => (p.spec.paneId === paneId ? { ...p, ...patch } : p)));
  }, []);

  const updateMultiPaneSpec = useCallback((paneId: string, patch: Partial<MultiCapturePaneSpec>) => {
    setMultiPanes((prev) =>
      prev.map((p) => (p.spec.paneId === paneId ? { ...p, spec: { ...p.spec, ...patch } } : p))
    );
  }, []);

  const handleBatchStartPanes = async (panesToStart: MultiCapturePaneState[]) => {
    if (panesToStart.length === 0) {
      setPickerOpen(true);
      return;
    }
    setBatchStarting(true);
    try {
      const res = await api.post<NetDebugBatchStartResult>('/api/netdebug/captures/batch-start', {
        targets: panesToStart.map((p) => ({
          hostId: p.spec.hostId,
          interface: p.spec.interface || 'any',
          containerName: p.spec.containerName || undefined,
          containerRuntime: p.spec.containerRuntime || undefined,
          bpf: p.spec.bpf.trim() || undefined,
          useSudo: p.spec.useSudo,
        })),
        bpf: bpf.trim(),
        maxDurationSec: maxDuration,
        maxPackets,
        excludeSsh: excludeSSH,
      });

      const paneIdOrder = panesToStart.map((p) => p.spec.paneId);
      setMultiPanes((prev) =>
        prev.map((p) => {
          const idx = paneIdOrder.indexOf(p.spec.paneId);
          if (idx < 0 || idx >= res.results.length) return p;
          const r = res.results[idx];
          return {
            ...p,
            record: r.capture || p.record,
            error: r.error || undefined,
          };
        })
      );
      if (res.started > 0) {
        toast.success(
          L(
            `已并行启动 ${res.started} 个抓包窗口${res.failed > 0 ? `（${res.failed} 个失败）` : ''}`,
            `Started ${res.started} capture panes in parallel${res.failed > 0 ? ` (${res.failed} failed)` : ''}`
          )
        );
      } else {
        toast.error(L('所有目标启动抓包均失败，请检查各窗口错误信息', 'All targets failed to start capture'));
      }
      void loadCaptures();
    } catch (e: any) {
      toast.error(e?.message || L('批量启动抓包失败', 'Batch start failed'));
    } finally {
      setBatchStarting(false);
    }
  };

  const handleBatchStopAll = async () => {
    const runningIds = multiPanes
      .filter((p) => p.record?.status === 'running')
      .map((p) => p.record!.id);
    if (runningIds.length === 0) return;
    setBatchStopping(true);
    try {
      const res = await api.post<{ stoppedCount: number; captures: NetDebugCaptureRecord[] }>(
        '/api/netdebug/captures/batch-stop',
        { ids: runningIds }
      );
      const capMap = new Map((res.captures || []).map((c) => [c.id, c]));
      setMultiPanes((prev) =>
        prev.map((p) => (p.record && capMap.has(p.record.id) ? { ...p, record: capMap.get(p.record.id)! } : p))
      );
      toast.success(L(`已停止 ${res.stoppedCount} 个运行中的抓包`, `Stopped ${res.stoppedCount} running captures`));
      void loadCaptures();
    } catch (e: any) {
      toast.error(e?.message || L('批量停止失败', 'Batch stop failed'));
    } finally {
      setBatchStopping(false);
    }
  };

  const handleConfirmMultiTargets = (specs: MultiCapturePaneSpec[], startNow: boolean) => {
    setPickerOpen(false);
    setViewMode('multi');
    if (specs.length <= 2) setMultiLayout('1x2');
    else if (specs.length <= 4) setMultiLayout('2x2');
    else setMultiLayout('2x3');

    const prevMap = new Map(multiPanes.map((p) => [p.spec.paneId, p]));
    const nextPanes: MultiCapturePaneState[] = specs.map((s) => {
      const old = prevMap.get(s.paneId);
      return old ? { ...old, spec: s } : { spec: s, record: null };
    });
    setMultiPanes(nextPanes);
    if (startNow) {
      void handleBatchStartPanes(nextPanes);
    }
  };

  const handleSelectMultiPacket = async (captureId: string, pkt: DecodedPacket, label: string) => {
    setMultiInspectTarget({ captureId, pktNum: pkt.number, label });
    setMultiHighlightRange(null);
    setMultiLoadingDetail(true);
    try {
      const det = await api.get<DecodedPacket>(`/api/netdebug/captures/${captureId}/packets/${pkt.number}`);
      setMultiDetail(det);
    } catch {
      setMultiDetail(pkt);
    } finally {
      setMultiLoadingDetail(false);
    }
  };

  const triggerMultiAIDiagnose = () => {
    const payload = multiPanes.map((p) => {
      const pkts = multiSnapshotsRef.current[p.spec.paneId] || [];
      const anomalies = pkts.filter((x) => x.anomaly || x.severity === 'error' || x.severity === 'warn').slice(0, 12);
      return {
        target: p.spec.containerName ? `${p.spec.hostName} / ${p.spec.containerName}` : p.spec.hostName,
        hostAddr: p.spec.hostAddr,
        interface: p.spec.interface,
        bpf: p.spec.bpf || bpf,
        engine: p.record?.engine || '',
        status: p.record?.status || 'idle',
        error: p.error || p.record?.error || '',
        totalPacketCount: p.record?.packetCount ?? pkts.length,
        filteredPacketCount: pkts.length,
        anomalies: anomalies.map((x) => ({
          no: x.number,
          t: x.relativeSec,
          proto: x.protocol,
          src: `${x.srcIp}:${x.srcPort || ''}`,
          dst: `${x.dstIp}:${x.dstPort || ''}`,
          info: x.info,
        })),
        samplePackets: pkts.slice(0, 15).map((x) => ({
          no: x.number,
          t: x.relativeSec,
          proto: x.protocol,
          src: `${x.srcIp}:${x.srcPort || ''}`,
          dst: `${x.dstIp}:${x.dstPort || ''}`,
          info: x.info,
        })),
      };
    });
    onAskAI('multi-host-capture', JSON.stringify({ syncFilter, panes: payload }, null, 2));
  };

  const applyFilter = () => {
    setAppliedFilter(displayFilter);
    setStats(null);
    setPathGraph(null);
    if (activeId && activeRecord?.status !== 'running') {
      void loadPackets(activeId, displayFilter);
      if (subView === 'stats') void loadStats(activeId, displayFilter);
      if (subView === 'path') void loadPathGraph(activeId, displayFilter);
    }
  };

  const jumpToFilteredPackets = (flt: string) => {
    setDisplayFilter(flt);
    setAppliedFilter(flt);
    setStats(null);
    setPathGraph(null);
    setSubView('packets');
    if (activeId && activeRecord?.status !== 'running') {
      void loadPackets(activeId, flt);
    }
  };

  const triggerAIDiagnose = async () => {
    if (!activeId) return;
    const effectiveFilter = displayFilter.trim();
    const filterChanged = effectiveFilter !== appliedFilter.trim();

    // If user typed a filter without clicking Apply first, apply it automatically before diagnosing
    if (filterChanged) {
      setAppliedFilter(effectiveFilter);
      setStats(null);
      setPathGraph(null);
    }

    // When currently viewing Path Graph, diagnose the exact filtered Path Graph scope
    if (subView === 'path') {
      if (!filterChanged && pathGraphAISummaryRef.current) {
        const graphSummary = pathGraphAISummaryRef.current();
        if (graphSummary) {
          onAskAI('packet-path-graph', graphSummary);
          return;
        }
      }
      if (filterChanged && activeRecord?.status !== 'running') {
        try {
          const params = new URLSearchParams();
          if (effectiveFilter) params.set('filter', effectiveFilter);
          params.set('useSudo', useSudo ? '1' : '0');
          const freshGraph = await api.get<CapturePathGraph>(
            `/api/netdebug/captures/${activeId}/path-graph?${params.toString()}`
          );
          setPathGraph(freshGraph);
          void loadPackets(activeId, effectiveFilter);
          const summary = JSON.stringify(
            {
              host: freshGraph.hostName || '',
              scope: effectiveFilter ? 'filtered-paths' : 'all-paths',
              filters: { displayFilter: effectiveFilter, statusFilter: 'all', searchText: '' },
              filteredStats: {
                nodes: freshGraph.totalNodes,
                edges: freshGraph.totalEdges,
                errorEdges: freshGraph.errorEdges,
                warnEdges: freshGraph.warnEdges,
                okEdges: freshGraph.okEdges,
                findings: freshGraph.findings.length,
              },
              localIpHint: freshGraph.localIpHint,
              findings: freshGraph.findings.slice(0, 30),
              paths: freshGraph.edges.slice(0, 25).map((e) => ({
                path: `${e.sourceContainer ? `${e.sourceContainer.name}(${e.source})` : e.source} -> ${e.targetContainer ? `${e.targetContainer.name}(${e.target})` : e.target}`,
                status: e.status,
                protocols: e.protocols,
                ports: e.targetPorts,
                packets: e.packets,
                bytes: e.bytes,
                avgHandshakeMs: e.avgHandshakeMs,
                estHops: e.estHops,
                issues: e.issues?.map((i) => ({ code: i.code, severity: i.severity, count: i.count, detail: i.detailZh })),
              })),
            },
            null,
            2
          );
          onAskAI('packet-path-graph', summary);
          return;
        } catch {
          // fall through to packet-level diagnosis
        }
      }
    }

    let diagPackets = packets;
    let diagMatched = matchedTotal;
    let diagTotal = allTotal;
    let st: CaptureStats | null = null;

    if (activeRecord?.status !== 'running') {
      if (filterChanged) {
        try {
          const q = new URLSearchParams({ limit: '500', offset: '0' });
          if (effectiveFilter) q.set('filter', effectiveFilter);
          const res = await api.get<{
            capture: NetDebugCaptureRecord;
            packets: DecodedPacket[];
            matched: number;
            total: number;
          }>(`/api/netdebug/captures/${activeId}/packets?${q.toString()}`);
          diagPackets = res.packets || [];
          diagMatched = res.matched || 0;
          diagTotal = res.total || 0;
          setPackets(diagPackets);
          setMatchedTotal(diagMatched);
          setAllTotal(diagTotal);
        } catch {
          // keep current packets on transient error
        }
        if (subView === 'path') {
          void loadPathGraph(activeId, effectiveFilter);
        }
      }
      // Always fetch stats with the exact effectiveFilter so cached unfiltered stats are never reused
      try {
        const q = effectiveFilter ? `?filter=${encodeURIComponent(effectiveFilter)}` : '';
        st = await api.get<CaptureStats>(`/api/netdebug/captures/${activeId}/stats${q}`);
        setStats(st);
      } catch {
        // fallback to visible packets
      }
    }

    const anomalies = diagPackets
      .filter((p) => p.anomaly || p.severity === 'error' || p.severity === 'warn')
      .slice(0, 25);
    const samplePkts = diagPackets.slice(0, 30);
    const summary = JSON.stringify(
      {
        capture: activeRecord
          ? {
              name: activeRecord.name,
              host: activeRecord.hostName,
              iface: activeRecord.interface,
              container: activeRecord.containerName || undefined,
              bpf: activeRecord.bpf,
              engine: activeRecord.engine,
            }
          : null,
        displayFilter: effectiveFilter || '(none)',
        matchedPackets: diagMatched,
        totalPackets: diagTotal,
        stats: st,
        anomalies: anomalies.map((p) => ({
          no: p.number,
          proto: p.protocol,
          src: `${p.srcIp}:${p.srcPort || ''}`,
          dst: `${p.dstIp}:${p.dstPort || ''}`,
          anomaly: p.anomaly,
          info: p.info,
        })),
        samplePackets: samplePkts.map((p) => ({
          no: p.number,
          proto: p.protocol,
          src: `${p.srcIp}:${p.srcPort || ''}`,
          dst: `${p.dstIp}:${p.dstPort || ''}`,
          len: p.originalLen,
          info: p.info,
        })),
      },
      null,
      2
    );
    onAskAI('packet-capture', summary);
  };

  const hexLines = useMemo(() => (detail?.rawHex ? buildHexLines(detail.rawHex) : []), [detail?.rawHex]);
  const multiHexLines = useMemo(() => (multiDetail?.rawHex ? buildHexLines(multiDetail.rawHex) : []), [multiDetail?.rawHex]);
  const isRunning = activeRecord?.status === 'running';
  const anyMultiRunning = multiPanes.some((p) => p.record?.status === 'running');
  const multiGridClass =
    maximizedPaneId
      ? 'grid-cols-1 grid-rows-1'
      : multiLayout === '1x2'
        ? 'grid-cols-1 lg:grid-cols-2'
        : multiLayout === '2x1'
          ? 'grid-cols-1 grid-rows-2'
          : multiLayout === '2x3'
            ? 'grid-cols-1 md:grid-cols-2 xl:grid-cols-3'
            : 'grid-cols-1 lg:grid-cols-2';

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Capture Mode & Launch Bar */}
      <div className="ops-card rounded-xl p-3.5">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-2.5">
          <div className="flex items-center gap-2">
            <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[12.5px]">
              <button
                type="button"
                onClick={() => setViewMode('single')}
                className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                  viewMode === 'single' ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm' : 'text-[var(--text-muted)]'
                }`}
              >
                <Layers className="h-3.5 w-3.5" />
                {L('单窗口分析 (1×1)', 'Single (1×1)')}
              </button>
              <button
                type="button"
                onClick={() => {
                  setViewMode('multi');
                  if (multiPanes.length === 0) setPickerOpen(true);
                }}
                className={`flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-colors ${
                  viewMode === 'multi' ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm' : 'text-[var(--text-muted)]'
                }`}
              >
                <Grid2x2 className="h-3.5 w-3.5" />
                {L('多主机/多容器分屏抓包', 'Multi-Host / Container Split')}
                {multiPanes.length > 0 && (
                  <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.2 font-mono text-[11px] text-[var(--accent-text)]">
                    {multiPanes.length}
                  </span>
                )}
              </button>
            </div>

            {viewMode === 'multi' && (
              <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 font-mono text-[11.5px]">
                {(['1x2', '2x1', '2x2', '2x3'] as const).map((ly) => (
                  <button
                    key={ly}
                    type="button"
                    onClick={() => {
                      setMaximizedPaneId(null);
                      setMultiLayout(ly);
                    }}
                    className={`rounded px-2 py-0.5 ${
                      multiLayout === ly && !maximizedPaneId
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {ly}
                  </button>
                ))}
              </div>
            )}
          </div>

          {viewMode === 'multi' && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setPickerOpen(true)}
                className="flex items-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1 text-[12.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
              >
                <Plus className="h-3.5 w-3.5" />
                {L('选择主机 / 容器', 'Select Hosts / Containers')}
              </button>
              {canEdit && multiPanes.length > 0 && (
                <>
                  <button
                    type="button"
                    disabled={batchStarting}
                    onClick={() => void handleBatchStartPanes(multiPanes)}
                    className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3 py-1 text-[12.5px] font-medium disabled:opacity-50"
                  >
                    {batchStarting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                    {L('全部启动', 'Start All')}
                  </button>
                  {anyMultiRunning && (
                    <button
                      type="button"
                      disabled={batchStopping}
                      onClick={() => void handleBatchStopAll()}
                      className="flex items-center gap-1.5 rounded-lg bg-[var(--status-danger)] px-3 py-1 text-[12.5px] font-medium text-white hover:opacity-90 disabled:opacity-50"
                    >
                      <Square className="h-3 w-3 fill-current" />
                      {L('全部停止', 'Stop All')}
                    </button>
                  )}
                </>
              )}
              {multiPanes.length > 0 && (
                <button
                  type="button"
                  onClick={triggerMultiAIDiagnose}
                  className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[12px] font-medium text-[var(--accent-text)]"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {L('跨窗口 AI 联调分析', 'Cross-Pane AI Diagnose')}
                </button>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {viewMode === 'single' && (
            <>
              <select
                value={iface}
                onChange={(e) => setIface(e.target.value)}
                disabled={isRunning}
                title={L('抓包网卡', 'Capture interface')}
                className="ops-input w-28 rounded-lg px-2.5 py-1.5 font-mono text-[13px]"
              >
                {(toolsReport?.interfaces?.length ? toolsReport.interfaces : ['any', 'eth0', 'lo']).map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>

              {toolsReport && toolsReport.containers.length > 0 && (
                <select
                  value={containerName}
                  onChange={(e) => setContainerName(e.target.value)}
                  disabled={isRunning}
                  title={L('可选：进入容器网络命名空间抓包', 'Optional: capture inside container netns')}
                  className="ops-input max-w-[180px] rounded-lg px-2.5 py-1.5 text-[13px]"
                >
                  <option value="">{L('宿主机网络', 'Host netns')}</option>
                  {toolsReport.containers.map((c) => (
                    <option key={c.id} value={c.name}>
                      {c.runtime}: {c.name}
                    </option>
                  ))}
                </select>
              )}
            </>
          )}

          <input
            value={bpf}
            onChange={(e) => setBpf(e.target.value)}
            disabled={viewMode === 'single' ? isRunning : anyMultiRunning}
            placeholder={
              viewMode === 'multi'
                ? L('全局默认 BPF（各分屏可单独覆盖，如：port 5060）', 'Global default BPF (per-pane overrideable)')
                : L('BPF 过滤表达式（如：tcp and port 443）', 'BPF capture filter (e.g. tcp and port 443)')
            }
            className="ops-input min-w-[220px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
          />

          <div className="flex items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
            <span>{L('限时', 'Sec')}</span>
            <input
              type="number"
              min={5}
              max={600}
              value={maxDuration}
              disabled={viewMode === 'single' ? isRunning : anyMultiRunning}
              onChange={(e) => setMaxDuration(Number(e.target.value) || 60)}
              className="ops-input w-16 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
            />
            <span>{L('包上限', 'Max')}</span>
            <input
              type="number"
              min={50}
              max={20000}
              value={maxPackets}
              disabled={viewMode === 'single' ? isRunning : anyMultiRunning}
              onChange={(e) => setMaxPackets(Number(e.target.value) || 2000)}
              className="ops-input w-20 rounded-lg px-2 py-1 text-center font-mono text-[13px]"
            />
          </div>

          <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={excludeSSH}
              disabled={viewMode === 'single' ? isRunning : anyMultiRunning}
              onChange={(e) => setExcludeSSH(e.target.checked)}
              className="h-3.5 w-3.5 accent-[var(--accent)]"
            />
            {L('排除自身 SSH', 'Exclude own SSH')}
          </label>

          {viewMode === 'single' && canEdit && (
            isRunning ? (
              <button
                type="button"
                onClick={() => void handleStopCapture()}
                className="flex items-center gap-1.5 rounded-lg bg-[var(--status-danger)] px-3.5 py-1.5 text-[13px] font-medium text-white hover:opacity-90"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                {L('停止抓包', 'Stop')}
              </button>
            ) : (
              <button
                type="button"
                disabled={starting || !hostId}
                onClick={() => void handleStartCapture()}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {starting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {L('开始抓包', 'Start Capture')}
              </button>
            )
          )}
        </div>

        {/* BPF quick templates + Wireshark import/export (or Multi Sync Filter) */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] pt-2.5">
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <span className="text-[var(--text-muted)]">{L('BPF 模板:', 'BPF presets:')}</span>
            {BPF_PRESETS.map((p) => (
              <button
                key={p.labelEn}
                type="button"
                disabled={viewMode === 'single' ? isRunning : anyMultiRunning}
                onClick={() => setBpf(p.bpf)}
                className={`rounded-md px-2 py-0.5 font-mono transition-colors ${
                  bpf === p.bpf
                    ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'bg-[var(--bg-surface-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                }`}
              >
                {L(p.labelZh, p.labelEn)}
              </button>
            ))}
          </div>

          {viewMode === 'multi' ? (
            <div className="flex flex-1 items-center justify-end gap-2">
              <div className="relative flex w-full max-w-xs items-center">
                <Filter className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--accent-text)]" />
                <input
                  value={syncFilter}
                  onChange={(e) => setSyncFilter(e.target.value)}
                  placeholder={L('同步过滤所有窗口 (sip / http / IP / 端口 / error)', 'Sync filter all panes (sip / IP / port / error)')}
                  className="ops-input w-full rounded-lg py-1 pl-8 pr-7 font-mono text-[12px]"
                />
                {syncFilter && (
                  <button
                    type="button"
                    onClick={() => setSyncFilter('')}
                    className="absolute right-2 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
            <select
              value={activeId}
              onChange={(e) => {
                const found = captures.find((c) => c.id === e.target.value);
                if (found) void selectCapture(found);
              }}
              className="ops-input max-w-[260px] rounded-lg px-2.5 py-1 text-[12.5px]"
            >
              {captures.length === 0 && <option value="">{L('暂无抓包记录', 'No captures yet')}</option>}
              {captures.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.packetCount} pkts · {c.engine})
                </option>
              ))}
            </select>

            {canEdit && (
              <>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pcap,.pcapng,.cap"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void handleUploadFile(f);
                  }}
                />
                <button
                  type="button"
                  disabled={uploading}
                  onClick={() => fileInputRef.current?.click()}
                  className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[12.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
                >
                  {uploading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
                  {L('导入 Wireshark 文件', 'Import .pcap/.pcapng')}
                </button>
              </>
            )}

            {activeRecord && (
              <>
                <button
                  type="button"
                  onClick={() => void handleDownloadPCAP(false)}
                  title={L('下载标准 Wireshark .pcap 文件', 'Download standard Wireshark .pcap')}
                  className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[12.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                >
                  <Download className="h-3.5 w-3.5" />
                  {L('导出 .pcap', 'Export .pcap')}
                </button>
                {appliedFilter.trim() && (
                  <button
                    type="button"
                    onClick={() => void handleDownloadPCAP(true)}
                    className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[12.5px] text-[var(--accent-text)]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {L('导出过滤子集', 'Export filtered')}
                  </button>
                )}
                {canEdit && (
                  <button
                    type="button"
                    onClick={() => void handleDeleteCapture(activeRecord)}
                    title={L('删除此抓包', 'Delete capture')}
                    className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)]"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </>
            )}
          </div>
          )}
        </div>
      </div>

      {/* MULTI-PANE SPLIT CAPTURE WORKSPACE */}
      {viewMode === 'multi' && (
        <div ref={multiSplitContainerRef} className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {multiPanes.length === 0 ? (
            <div className="ops-card flex flex-1 flex-col items-center justify-center gap-3 rounded-xl p-10 text-center">
              <Columns className="h-10 w-10 text-[var(--accent-text)] opacity-80" />
              <div className="text-[14.5px] font-semibold text-[var(--text-primary)]">
                {L('多主机 / 多 Docker 容器分屏同步抓包', 'Multi-Host & Container Split-Pane Packet Capture')}
              </div>
              <p className="max-w-md text-[13px] text-[var(--text-muted)]">
                {L(
                  '同时勾选多台主机或多个容器（如 WVP + ZLMediaKit + Nginx），并行启动抓包、同步过滤对照报文，并支持点击任意数据包查看协议树与 Hex 字节。',
                  'Pick multiple hosts and/or containers (e.g. WVP + ZLMediaKit + Nginx) to capture in parallel, compare traffic with sync filters, and inspect any packet.'
                )}
              </p>
              <button
                type="button"
                onClick={() => setPickerOpen(true)}
                className="ops-btn-primary mt-1 flex items-center gap-1.5 rounded-lg px-4 py-2 text-[13px] font-medium"
              >
                <Plus className="h-4 w-4" />
                {L('选择抓包主机与容器', 'Choose Hosts & Containers')}
              </button>
            </div>
          ) : (
            <div
              className={`grid min-h-[120px] flex-1 gap-2.5 overflow-hidden ${multiGridClass} ${
                multiInspectTarget && inspectorMaximized ? 'hidden' : ''
              }`}
            >
              {multiPanes
                .filter((p) => !maximizedPaneId || p.spec.paneId === maximizedPaneId)
                .map((p) => (
                  <CapturePane
                    key={p.spec.paneId}
                    pane={p}
                    canEdit={canEdit}
                    globalBpf={bpf}
                    globalDuration={maxDuration}
                    globalMaxPackets={maxPackets}
                    globalExcludeSsh={excludeSSH}
                    syncFilter={syncFilter}
                    isMaximized={maximizedPaneId === p.spec.paneId}
                    selectedKey={
                      multiInspectTarget ? `${multiInspectTarget.captureId}:${multiInspectTarget.pktNum}` : null
                    }
                    onToggleMaximize={() =>
                      setMaximizedPaneId((cur) => (cur === p.spec.paneId ? null : p.spec.paneId))
                    }
                    onRemove={() => {
                      if (p.record?.status === 'running') {
                        void api.post(`/api/netdebug/captures/${p.record.id}/stop`, {}).catch(() => {});
                      }
                      if (maximizedPaneId === p.spec.paneId) setMaximizedPaneId(null);
                      delete multiSnapshotsRef.current[p.spec.paneId];
                      setMultiPanes((prev) => prev.filter((x) => x.spec.paneId !== p.spec.paneId));
                    }}
                    onUpdatePane={updateMultiPane}
                    onUpdateSpec={updateMultiPaneSpec}
                    onSelectPacket={(capId, pkt, label) => void handleSelectMultiPacket(capId, pkt, label)}
                    onPacketsSnapshot={(pid, pkts) => {
                      multiSnapshotsRef.current[pid] = pkts;
                    }}
                  />
                ))}
            </div>
          )}

          {/* Drag Splitter for Multi-Pane Inspector */}
          {multiInspectTarget && !inspectorMaximized && (
            <div
              role="separator"
              aria-orientation="horizontal"
              onMouseDown={(e) =>
                startResizeInspector(e, multiSplitContainerRef.current, multiInspectorRef.current)
              }
              onDoubleClick={resetInspectorHeight}
              title={L('上下拖动调整解析面板高度（双击恢复默认）', 'Drag up/down to resize inspector height (double-click to reset)')}
              className="group flex h-3 shrink-0 cursor-row-resize select-none items-center justify-center"
            >
              <div className="h-1 w-14 rounded-full bg-[var(--border-strong)] transition-colors group-hover:bg-[var(--accent)]" />
            </div>
          )}

          {/* Shared Bottom Packet Inspector Drawer for Multi-Pane Mode */}
          {multiInspectTarget && (
            <div
              ref={multiInspectorRef}
              style={inspectorMaximized ? undefined : { height: inspectorHeight, contain: 'layout style' }}
              className={`ops-card flex flex-col overflow-hidden rounded-xl border border-[var(--accent-border)] ${
                inspectorMaximized ? 'min-h-0 flex-1' : 'shrink-0'
              }`}
            >
              <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[12px]">
                  <span className="font-semibold text-[var(--accent-text)]">{multiInspectTarget.label}</span>
                  <span className="text-[var(--text-primary)]">Frame #{multiInspectTarget.pktNum}</span>
                  {multiDetail && (
                    <span className="text-[var(--text-muted)]">
                      {multiDetail.protocol} · {multiDetail.srcIp}
                      {multiDetail.srcPort ? `:${multiDetail.srcPort}` : ''} → {multiDetail.dstIp}
                      {multiDetail.dstPort ? `:${multiDetail.dstPort}` : ''} ({multiDetail.originalLen} B)
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1.5">
                  {multiDetail && multiDetail.streamId >= 0 && (
                    <button
                      type="button"
                      onClick={() => void handleFollowStream(multiDetail.streamId, multiInspectTarget.captureId)}
                      className="rounded-md border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-0.5 text-[11.5px] font-medium text-[var(--accent-text)]"
                    >
                      Follow TCP Stream #{multiDetail.streamId}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setInspectorMaximized((v) => !v)}
                    title={inspectorMaximized ? L('还原分屏', 'Restore split view') : L('放大解析面板', 'Maximize inspector')}
                    className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                  >
                    {inspectorMaximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMultiInspectTarget(null);
                      setMultiDetail(null);
                      setInspectorMaximized(false);
                    }}
                    title={L('关闭解析面板', 'Close inspector')}
                    className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {multiLoadingDetail ? (
                <div className="flex flex-1 items-center justify-center gap-2 text-[12.5px] text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {L('正在解析协议层与原始字节...', 'Dissecting packet layers & raw hex...')}
                </div>
              ) : multiDetail ? (
                <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-[var(--border-subtle)] overflow-hidden lg:grid-cols-2 lg:divide-x lg:divide-y-0">
                  <div className="min-h-0 overflow-y-auto p-2.5 text-[12px]">
                    {(multiDetail.layers || []).map((layer, li) => (
                      <div key={li} className="mb-1.5 rounded border border-[var(--border-subtle)]/70">
                        <button
                          type="button"
                          onClick={() => setMultiHighlightRange({ start: layer.offset, end: layer.offset + layer.length })}
                          className="flex w-full items-center justify-between bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-left font-medium text-[var(--text-primary)]"
                        >
                          <span>{layer.name}</span>
                          <span className="truncate pl-2 font-mono text-[11px] text-[var(--text-muted)]">{layer.summary}</span>
                        </button>
                        <div className="divide-y divide-[var(--border-subtle)]/40 px-2.5 py-1 font-mono text-[11px]">
                          {(layer.fields || []).map((f, fi) => (
                            <div
                              key={fi}
                              onClick={() => setMultiHighlightRange({ start: f.offset, end: f.offset + f.length })}
                              className="flex cursor-pointer gap-2 py-0.5 hover:bg-[var(--accent-soft)]/50"
                            >
                              <span className="shrink-0 text-[var(--text-muted)]">{f.name}:</span>
                              <span className="break-all text-[var(--text-primary)]">{f.value}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="min-h-0 overflow-auto bg-[var(--bg-code)] p-2.5 font-mono text-[11px]">
                    {multiHexLines.map((ln) => (
                      <div key={ln.offset} className="flex gap-3 leading-5">
                        <span className="w-10 shrink-0 text-[var(--text-faint)]">
                          {ln.offset.toString(16).padStart(4, '0')}
                        </span>
                        <span className="flex flex-1 flex-wrap gap-1">
                          {ln.bytes.map((b, bi) => {
                            const abs = ln.offset + bi;
                            const hl =
                              multiHighlightRange &&
                              abs >= multiHighlightRange.start &&
                              abs < multiHighlightRange.end;
                            return (
                              <span
                                key={bi}
                                className={
                                  hl
                                    ? 'rounded bg-[var(--accent)] px-0.5 text-white'
                                    : 'text-[var(--text-secondary)]'
                                }
                              >
                                {b}
                              </span>
                            );
                          })}
                        </span>
                        <span className="w-36 shrink-0 text-[var(--text-muted)]">{ln.ascii}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          )}
        </div>
      )}

      {/* SINGLE-PANE: Display Filter & View Mode Bar */}
      {viewMode === 'single' && activeRecord && (
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex min-w-[260px] flex-1 items-center">
            <Filter className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
            <input
              value={displayFilter}
              onChange={(e) => setDisplayFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') applyFilter();
              }}
              placeholder={L(
                'Display Filter（如：http || dns、ip == 10.0.0.1 && tcp.port == 443、tcp.retrans、tcp.ooo、tcp.rst、!dup）',
                'Display Filter (e.g. http || dns, ip == 10.0.0.1 && tcp.port == 443, tcp.retrans, tcp.ooo, !dup)'
              )}
              className="ops-input w-full rounded-lg py-1.5 pl-8 pr-20 font-mono text-[13px]"
            />
            {displayFilter && (
              <button
                type="button"
                onClick={() => {
                  setDisplayFilter('');
                  setAppliedFilter('');
                  setStats(null);
                  setPathGraph(null);
                  if (activeId && !isRunning) {
                    void loadPackets(activeId, '');
                    if (subView === 'stats') void loadStats(activeId, '');
                    if (subView === 'path') void loadPathGraph(activeId, '');
                  }
                }}
                className="absolute right-14 rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
            <button
              type="button"
              onClick={applyFilter}
              disabled={isRunning}
              className="absolute right-1.5 rounded-md bg-[var(--accent-soft)] px-2 py-0.5 text-[12px] font-medium text-[var(--accent-text)] hover:opacity-90 disabled:opacity-40"
            >
              {L('过滤', 'Apply')}
            </button>
          </div>

          <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-0.5 text-[12.5px]">
            <button
              type="button"
              onClick={() => setSubView('packets')}
              className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition-colors ${
                subView === 'packets' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5" />
              {L('数据包', 'Packets')} ({matchedTotal}/{allTotal})
            </button>
            <button
              type="button"
              onClick={() => {
                setSubView('path');
                if (activeId && !isRunning) void loadPathGraph(activeId, appliedFilter);
              }}
              className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition-colors ${
                subView === 'path' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
              }`}
            >
              <Route className="h-3.5 w-3.5" />
              {L('请求路径图', 'Path Graph')}
              {pathGraph && pathGraph.errorEdges + pathGraph.warnEdges > 0 && (
                <span
                  className={`ml-0.5 rounded-full px-1.5 py-0.2 font-mono text-[10.5px] font-semibold ${
                    pathGraph.errorEdges > 0
                      ? 'bg-rose-500/20 text-rose-500 dark:text-rose-300'
                      : 'bg-amber-500/20 text-amber-600 dark:text-amber-300'
                  }`}
                >
                  {pathGraph.errorEdges + pathGraph.warnEdges}
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setSubView('stats');
                if (activeId && !isRunning) void loadStats(activeId, appliedFilter);
              }}
              className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition-colors ${
                subView === 'stats' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
              }`}
            >
              <BarChart3 className="h-3.5 w-3.5" />
              {L('流量统计', 'Statistics')}
            </button>
          </div>

          <button
            type="button"
            onClick={() => void triggerAIDiagnose()}
            disabled={packets.length === 0 && !displayFilter.trim() && !(subView === 'path' && pathGraph && pathGraph.totalEdges > 0)}
            className="flex items-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] hover:opacity-90 disabled:opacity-40"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {displayFilter.trim() || appliedFilter.trim()
              ? L('AI 诊断（当前过滤）', 'AI Diagnose (Filtered)')
              : L('AI 诊断', 'AI Diagnose')}
          </button>

          {!isRunning && (
            <button
              type="button"
              onClick={() => {
                void loadPackets(activeId, appliedFilter);
                if (subView === 'stats') void loadStats(activeId, appliedFilter);
                if (subView === 'path') void loadPathGraph(activeId, appliedFilter);
              }}
              className="rounded-lg border border-[var(--border-subtle)] p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
              title={L('刷新', 'Refresh')}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingPkts || loadingPathGraph ? 'animate-spin' : ''}`} />
            </button>
          )}
        </div>
      )}

      {/* Main Analyzer Content (Single-Pane 1x1) */}
      {viewMode === 'single' && (!activeRecord ? (
        <div className="ops-card flex flex-1 flex-col items-center justify-center rounded-xl p-10 text-center">
          <p className="text-[14px] font-medium text-[var(--text-primary)]">
            {L('尚未选择或启动抓包会话', 'No active packet capture selected')}
          </p>
          <p className="mt-1 max-w-md text-[13px] text-[var(--text-muted)]">
            {L(
              `在上方点击「开始抓包」从 ${hostName || '目标主机'} 实时抓包（无 tcpdump 时自动启用内嵌纯 Go AF_PACKET / macOS BSD BPF 引擎），或切换「多主机/多容器分屏抓包」进行多节点联调，或直接导入 Wireshark .pcap / .pcapng 文件分析。`,
              `Click Start Capture to sniff live traffic on ${hostName || 'the target host'} (auto-uses embedded pure-Go AF_PACKET on Linux or BSD BPF on macOS when tcpdump is absent), switch to Multi-Host / Container Split mode, or import a Wireshark .pcap/.pcapng file.`
            )}
          </p>
        </div>
      ) : subView === 'path' ? (
        <RequestPathGraph
          graph={pathGraph}
          hostId={activeRecord?.hostId || hostId}
          appliedDisplayFilter={appliedFilter}
          loading={loadingPathGraph}
          isLiveRunning={isRunning}
          onJumpToPackets={jumpToFilteredPackets}
          onAskAI={(summary) => onAskAI('packet-path-graph', summary)}
          aiSummaryGetterRef={pathGraphAISummaryRef}
        />
      ) : subView === 'stats' ? (
        <div className="ops-card flex-1 overflow-y-auto rounded-xl p-4">
          {loadingStats ? (
            <div className="flex items-center justify-center gap-2 py-12 text-[13px] text-[var(--text-muted)]">
              <Loader2 className="h-4 w-4 animate-spin" />
              {L('正在计算流量统计...', 'Computing capture statistics...')}
            </div>
          ) : stats ? (
            <div className="space-y-5">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('总包数', 'Packets')}</div>
                  <div className="mt-1 font-mono text-[16px] font-semibold text-[var(--text-primary)]">{stats.totalPackets}</div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('总流量', 'Bytes')}</div>
                  <div className="mt-1 font-mono text-[16px] font-semibold text-[var(--text-primary)]">{formatBytes(stats.totalBytes)}</div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('TCP 重传', 'Retrans')}</div>
                  <div className={`mt-1 font-mono text-[16px] font-semibold ${stats.tcpAnomalies.retransmissions > 0 ? 'text-[var(--status-danger-text)]' : 'text-[var(--text-primary)]'}`}>
                    {stats.tcpAnomalies.retransmissions}
                  </div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('TCP RST', 'TCP RST')}</div>
                  <div className={`mt-1 font-mono text-[16px] font-semibold ${stats.tcpAnomalies.rstCount > 0 ? 'text-[var(--status-danger-text)]' : 'text-[var(--text-primary)]'}`}>
                    {stats.tcpAnomalies.rstCount}
                  </div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('零窗口', 'Zero Win')}</div>
                  <div className={`mt-1 font-mono text-[16px] font-semibold ${stats.tcpAnomalies.zeroWindow > 0 ? 'text-[var(--status-warn-text)]' : 'text-[var(--text-primary)]'}`}>
                    {stats.tcpAnomalies.zeroWindow}
                  </div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                  <div className="text-[12px] text-[var(--text-muted)]">{L('平均握手 RTT', 'Avg SYN RTT')}</div>
                  <div className="mt-1 font-mono text-[16px] font-semibold text-[var(--accent-text)]">
                    {stats.tcpAnomalies.handshakeCount > 0 ? `${stats.tcpAnomalies.avgHandshakeMs.toFixed(1)} ms` : '—'}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                <div>
                  <h3 className="mb-2.5 text-[13.5px] font-semibold text-[var(--text-primary)]">
                    {L('协议分布', 'Protocol Breakdown')}
                  </h3>
                  <div className="space-y-2">
                    {stats.protocols.map((p) => (
                      <div key={p.protocol} className="space-y-1">
                        <div className="flex items-center justify-between text-[12.5px]">
                          <span className="font-mono font-medium text-[var(--text-primary)]">{p.protocol}</span>
                          <span className="font-mono text-[var(--text-muted)]">
                            {p.packets} ({p.percent.toFixed(1)}%) · {formatBytes(p.bytes)}
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                          <div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${Math.max(2, p.percent)}%` }} />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="mb-2.5 text-[13.5px] font-semibold text-[var(--text-primary)]">
                    {L('Top 会话流量 (Talkers)', 'Top Talkers')}
                  </h3>
                  <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                    <table className="w-full text-left font-mono text-[12px]">
                      <thead className="ops-table-head border-b">
                        <tr>
                          <th className="px-2.5 py-1.5">{L('源 IP', 'Src')}</th>
                          <th className="px-2.5 py-1.5">{L('目的 IP', 'Dst')}</th>
                          <th className="px-2.5 py-1.5">{L('协议', 'Proto')}</th>
                          <th className="px-2.5 py-1.5 text-right">{L('流量', 'Bytes')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-subtle)]">
                        {stats.topTalkers.map((t, i) => (
                          <tr key={i} className="hover:bg-[var(--bg-surface-subtle)]">
                            <td className="px-2.5 py-1.5 text-[var(--text-primary)]">{t.srcIp}</td>
                            <td className="px-2.5 py-1.5 text-[var(--text-secondary)]">{t.dstIp}</td>
                            <td className="px-2.5 py-1.5">{t.protocol}</td>
                            <td className="px-2.5 py-1.5 text-right text-[var(--text-muted)]">
                              {formatBytes(t.bytes)} ({t.packets})
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-[13px] text-[var(--text-muted)]">
              {L('停止抓包后即可查看完整统计报告', 'Stop capture to compute full statistics')}
            </div>
          )}
        </div>
      ) : (
        /* Classic Wireshark 3-Pane Split */
        <div ref={singleSplitContainerRef} className="flex min-h-0 flex-1 flex-col overflow-hidden">
          {/* Pane 1: Packet List */}
          <div
            className={`ops-card flex min-h-[120px] flex-1 flex-col overflow-hidden rounded-xl ${
              selectedNum !== null && inspectorMaximized ? 'hidden' : ''
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-3 py-1.5 text-[12px] text-[var(--text-muted)]">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="font-semibold text-[var(--text-primary)]">{activeRecord.name}</span>
                <span>·</span>
                <span>{activeRecord.engine}</span>
                <span>·</span>
                <span>{formatBytes(activeRecord.byteCount)}</span>
                {activeRecord.status === 'running' && (
                  <span className="rounded bg-[var(--status-ok-soft)] px-1.5 py-0.5 text-[11px] font-semibold text-[var(--status-ok-text)]">
                    {L(`实时抓包中（列表展示最新 ${packets.length} / 共 ${allTotal} 包）`, `CAPTURING (latest ${packets.length} / ${allTotal} pkts)`)}
                  </span>
                )}
                {activeRecord.error && (
                  <span className="flex items-center gap-1 text-[var(--status-danger-text)]">
                    <AlertTriangle className="h-3 w-3" /> {activeRecord.error}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2 font-mono">
                {!isRunning && matchedTotal > pageSize && (
                  <div className="flex items-center gap-1.5">
                    <span className="text-[11.5px]">
                      {pageOffset + 1}–{Math.min(pageOffset + packets.length, matchedTotal)} / {matchedTotal}
                    </span>
                    <button
                      type="button"
                      disabled={loadingPkts || pageOffset <= 0}
                      onClick={() => void loadPackets(activeId, appliedFilter, Math.max(0, pageOffset - pageSize), pageSize)}
                      className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-40"
                    >
                      {L('上一页', 'Prev')}
                    </button>
                    <button
                      type="button"
                      disabled={loadingPkts || pageOffset + pageSize >= matchedTotal}
                      onClick={() => void loadPackets(activeId, appliedFilter, pageOffset + pageSize, pageSize)}
                      className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-40"
                    >
                      {L('下一页', 'Next')}
                    </button>
                    <select
                      value={pageSize}
                      onChange={(e) => {
                        const sz = Number(e.target.value) || 1000;
                        setPageSize(sz);
                        void loadPackets(activeId, appliedFilter, 0, sz);
                      }}
                      className="ops-input rounded px-1.5 py-0.5 text-[11px]"
                    >
                      <option value={500}>500/页</option>
                      <option value={1000}>1000/页</option>
                      <option value={2000}>2000/页</option>
                    </select>
                  </div>
                )}
                <span>{formatTime(activeRecord.createdAt)}</span>
              </div>
            </div>

            <div className="flex-1 overflow-auto">
              <table className="w-full text-left font-mono text-[12px]">
                <thead className="ops-table-head sticky top-0 z-10 border-b">
                  <tr>
                    <th className="w-12 px-2.5 py-1.5">No.</th>
                    <th className="w-20 px-2.5 py-1.5">Time</th>
                    <th className="px-2.5 py-1.5">Source</th>
                    <th className="px-2.5 py-1.5">Destination</th>
                    <th className="w-20 px-2.5 py-1.5">Protocol</th>
                    <th className="w-14 px-2.5 py-1.5 text-right">Len</th>
                    <th className="px-2.5 py-1.5">Info</th>
                    <th className="w-24 px-2.5 py-1.5 text-right">Stream</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {packets.map((p) => {
                    const active = selectedNum === p.number;
                    return (
                      <tr
                        key={p.number}
                        onClick={() => void handleSelectPacket(p)}
                        className={`cursor-pointer transition-colors ${
                          active
                            ? 'bg-[var(--accent-soft)]'
                            : p.severity === 'error'
                            ? 'bg-[var(--status-danger-soft)]/40 hover:bg-[var(--status-danger-soft)]/70'
                            : 'hover:bg-[var(--bg-surface-subtle)]'
                        }`}
                      >
                        <td className="px-2.5 py-1 text-[var(--text-muted)]">{p.number}</td>
                        <td className="px-2.5 py-1 text-[var(--text-muted)]">{p.relativeSec.toFixed(4)}</td>
                        <td className="px-2.5 py-1 text-[var(--text-primary)]">
                          {p.srcIp}
                          {p.srcPort ? `:${p.srcPort}` : ''}
                        </td>
                        <td className="px-2.5 py-1 text-[var(--text-secondary)]">
                          {p.dstIp}
                          {p.dstPort ? `:${p.dstPort}` : ''}
                        </td>
                        <td className="px-2.5 py-1">
                          <span className={`inline-block rounded px-1.5 py-0.5 text-[11px] font-semibold ${protoColorClass(p.protocol, p.severity)}`}>
                            {p.protocol}
                          </span>
                        </td>
                        <td className="px-2.5 py-1 text-right text-[var(--text-muted)]">{p.originalLen}</td>
                        <td className="max-w-[420px] truncate px-2.5 py-1 text-[var(--text-secondary)]" title={p.info}>
                          {p.duplicate && (
                            <span
                              title={L('-i any 跨接口转发/GSO 拆包副本（路径图与统计已自动去重）', 'Cross-interface -i any / GSO copy (auto-deduped in Path Graph & Stats)')}
                              className="mr-1.5 inline-block rounded bg-slate-500/20 px-1 py-0.2 font-mono text-[10px] font-semibold text-[var(--text-muted)]"
                            >
                              DUP
                            </span>
                          )}
                          {p.info}
                        </td>
                        <td className="px-2.5 py-1 text-right">
                          {p.streamId >= 0 && !isRunning && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleFollowStream(p.streamId);
                              }}
                              className="rounded border border-[var(--border-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
                            >
                              #{p.streamId}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {packets.length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-4 py-10 text-center font-sans text-[13px] text-[var(--text-muted)]">
                        {isRunning
                          ? L('正在监听网卡流量，等待数据包到达...', 'Listening for packets...')
                          : L('没有匹配当前过滤条件的数据包', 'No packets match the current filter')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Drag Splitter between Packet List and Protocol Tree / Hex View */}
          {selectedNum !== null && !inspectorMaximized && (
            <div
              role="separator"
              aria-orientation="horizontal"
              onMouseDown={(e) =>
                startResizeInspector(e, singleSplitContainerRef.current, singleInspectorRef.current)
              }
              onDoubleClick={resetInspectorHeight}
              title={L('上下拖动调整协议解析与十六进制面板高度（双击恢复默认）', 'Drag up/down to resize Protocol Tree & Hex panel (double-click to reset)')}
              className="group flex h-3 shrink-0 cursor-row-resize select-none items-center justify-center"
            >
              <div className="h-1 w-14 rounded-full bg-[var(--border-strong)] transition-colors group-hover:bg-[var(--accent)]" />
            </div>
          )}

          {/* Pane 2 & 3: Protocol Details Tree + Hex/ASCII Dump */}
          {selectedNum !== null && (
            <div
              ref={singleInspectorRef}
              style={inspectorMaximized ? undefined : { height: inspectorHeight, contain: 'layout style' }}
              className={`grid grid-cols-1 gap-3 lg:grid-cols-12 ${
                inspectorMaximized ? 'min-h-0 flex-1' : 'shrink-0'
              }`}
            >
              {/* Protocol Tree */}
              <div className="ops-card flex min-h-0 flex-col overflow-hidden rounded-xl lg:col-span-6">
                <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-subtle)] px-3 py-1.5 text-[12px]">
                  <span className="font-semibold text-[var(--text-primary)]">
                    {L(`协议解析树 — Frame #${selectedNum}`, `Protocol Tree — Frame #${selectedNum}`)}
                  </span>
                  {detail && detail.streamId >= 0 && !isRunning && (
                    <button
                      type="button"
                      onClick={() => void handleFollowStream(detail.streamId)}
                      className="text-[var(--accent-text)] hover:underline"
                    >
                      {L(`追踪 TCP 流 #${detail.streamId}`, `Follow TCP Stream #${detail.streamId}`)}
                    </button>
                  )}
                </div>
                <div className="flex-1 overflow-auto p-2 text-[12px]">
                  {loadingDetail ? (
                    <div className="flex items-center justify-center gap-2 py-8 text-[var(--text-muted)]">
                      <Loader2 className="h-4 w-4 animate-spin" />
                      {L('解析中...', 'Decoding...')}
                    </div>
                  ) : detail?.layers && detail.layers.length > 0 ? (
                    <div className="space-y-1">
                      {detail.layers.map((layer, idx) => {
                        const open = expandedLayers[idx] !== false;
                        return (
                          <div key={idx} className="rounded border border-[var(--border-subtle)]">
                            <button
                              type="button"
                              onClick={() => {
                                setExpandedLayers((prev) => ({ ...prev, [idx]: !open }));
                                setHighlightRange({ start: layer.offset, end: layer.offset + layer.length });
                              }}
                              className="flex w-full items-center gap-1.5 bg-[var(--bg-surface-subtle)] px-2 py-1 text-left font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
                            >
                              {open ? <ChevronDown className="h-3.5 w-3.5 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0" />}
                              <span>{layer.name}</span>
                              <span className="truncate font-mono text-[11.5px] font-normal text-[var(--text-muted)]">
                                {layer.summary}
                              </span>
                            </button>
                            {open && (
                              <div className="divide-y divide-[var(--border-subtle)]/60 bg-[var(--bg-surface)] px-3 py-1 font-mono text-[11.5px]">
                                {layer.fields.map((f, fi) => (
                                  <div
                                    key={fi}
                                    onClick={() => setHighlightRange({ start: f.offset, end: f.offset + f.length })}
                                    className="flex cursor-pointer items-start justify-between gap-2 py-0.5 hover:bg-[var(--accent-soft)]/50"
                                  >
                                    <span className="shrink-0 text-[var(--text-muted)]">{f.name}:</span>
                                    <span className="break-all text-right text-[var(--text-primary)]">{f.value}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="py-8 text-center text-[var(--text-muted)]">
                      {L('实时抓包中点击暂不加载完整 Hex，停止后可查看全部层详情', 'Stop capture to inspect full packet bytes and protocol tree')}
                    </div>
                  )}
                </div>
              </div>

              {/* Hex + ASCII Inspector */}
              <div className="ops-card flex min-h-0 flex-col overflow-hidden rounded-xl lg:col-span-6">
                <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-subtle)] px-3 py-1.5 text-[12px]">
                  <span className="font-semibold text-[var(--text-primary)]">
                    {L('十六进制 / ASCII 视图', 'Hex & ASCII Dump')}
                  </span>
                  <div className="flex items-center gap-2">
                    {highlightRange && (
                      <span className="font-mono text-[11.5px] text-[var(--accent-text)]">
                        bytes [{highlightRange.start}..{highlightRange.end}) ({highlightRange.end - highlightRange.start} B)
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => setInspectorMaximized((v) => !v)}
                      title={inspectorMaximized ? L('还原分屏', 'Restore split view') : L('放大解析与十六进制面板', 'Maximize inspector panel')}
                      className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                    >
                      {inspectorMaximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedNum(null);
                        setDetail(null);
                        setHighlightRange(null);
                        setInspectorMaximized(false);
                      }}
                      title={L('关闭解析面板', 'Close inspector panel')}
                      className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                <div className="flex-1 overflow-auto bg-[var(--bg-code)] p-2.5 font-mono text-[11.5px] leading-5">
                  {hexLines.length > 0 ? (
                    hexLines.map((ln) => (
                      <div key={ln.offset} className="flex gap-3 whitespace-pre">
                        <span className="select-none text-[var(--text-faint)]">
                          {ln.offset.toString(16).padStart(4, '0')}
                        </span>
                        <span className="flex flex-wrap gap-1">
                          {ln.bytes.map((b, bi) => {
                            const abs = ln.offset + bi;
                            const hl = highlightRange && abs >= highlightRange.start && abs < highlightRange.end;
                            return (
                              <span
                                key={bi}
                                className={
                                  hl
                                    ? 'rounded bg-[var(--accent)] px-0.5 text-white'
                                    : 'text-[var(--text-secondary)]'
                                }
                              >
                                {b}
                              </span>
                            );
                          })}
                        </span>
                        <span className="ml-auto text-[var(--text-muted)]">{ln.ascii}</span>
                      </div>
                    ))
                  ) : (
                    <div className="py-8 text-center font-sans text-[12.5px] text-[var(--text-muted)]">
                      {L('暂无原始字节数据', 'No raw bytes loaded')}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      ))}

      {/* Multi-Host / Multi-Container Target Picker Modal */}
      <MultiTargetPickerModal
        open={pickerOpen}
        onClose={() => setPickerOpen(false)}
        existingPanes={multiPanes.map((p) => p.spec)}
        onConfirm={handleConfirmMultiTargets}
      />

      {/* Follow TCP Stream Modal */}
      {(streamData || loadingStream) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]">
          <div className="ops-card flex max-h-[85vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-3">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[var(--text-primary)]">
                <span>
                  {L(`Follow TCP Stream #${streamData?.streamId ?? ''}`, `Follow TCP Stream #${streamData?.streamId ?? ''}`)}
                </span>
                {streamData && (
                  <span className="font-mono text-[12px] font-normal text-[var(--text-muted)]">
                    {streamData.clientAddr} ↔ {streamData.serverAddr} ({formatBytes(streamData.clientBytes)}↑ / {formatBytes(streamData.serverBytes)}↓)
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <div className="flex rounded-lg border border-[var(--border-subtle)] p-0.5 text-[12px]">
                  <button
                    type="button"
                    onClick={() => setStreamMode('text')}
                    className={`rounded px-2 py-0.5 ${streamMode === 'text' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'}`}
                  >
                    ASCII / UTF-8
                  </button>
                  <button
                    type="button"
                    onClick={() => setStreamMode('hex')}
                    className={`rounded px-2 py-0.5 ${streamMode === 'hex' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'}`}
                  >
                    Hex
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => setStreamData(null)}
                  className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 space-y-2 overflow-auto bg-[var(--bg-code)] p-4 font-mono text-[12px]">
              {loadingStream ? (
                <div className="flex items-center justify-center gap-2 py-12 text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {L('正在重组 TCP 流...', 'Reassembling TCP stream...')}
                </div>
              ) : streamData && streamData.segments.length > 0 ? (
                streamData.segments.map((seg, i) => (
                  <div
                    key={i}
                    className={`rounded-lg border p-2.5 ${
                      seg.direction === 'client'
                        ? 'border-[var(--accent-border)] bg-[var(--accent-soft)]/40 text-[var(--text-primary)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                      <span>
                        #{seg.packetNumber} · {seg.direction === 'client' ? 'C → S' : 'S → C'} ({seg.src} → {seg.dst})
                      </span>
                      <span>{seg.length} bytes</span>
                    </div>
                    <pre className="whitespace-pre-wrap break-all">{streamMode === 'hex' ? seg.hex : seg.text}</pre>
                  </div>
                ))
              ) : (
                <div className="py-12 text-center font-sans text-[var(--text-muted)]">
                  {L('该 TCP 流不含应用层载荷数据（仅握手/控制包）', 'No application payload in this TCP stream')}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
