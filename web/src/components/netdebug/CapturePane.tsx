import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Download,
  Loader2,
  Maximize2,
  Minimize2,
  Play,
  Server,
  Square,
  X,
} from 'lucide-react';
import { api, buildDownloadUrl, buildWsUrl } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type { DecodedPacket, NetDebugCaptureRecord } from '../../types';
import { formatBytes } from '../../utils/format';
import type { MultiCapturePaneSpec } from './MultiTargetPickerModal';

export interface MultiCapturePaneState {
  spec: MultiCapturePaneSpec;
  record: NetDebugCaptureRecord | null;
  error?: string;
}

interface Props {
  pane: MultiCapturePaneState;
  canEdit: boolean;
  globalBpf: string;
  globalDuration: number;
  globalMaxPackets: number;
  globalExcludeSsh: boolean;
  syncFilter: string;
  isMaximized: boolean;
  selectedKey: string | null; // `${captureId}:${pktNum}`
  onToggleMaximize: () => void;
  onRemove: () => void;
  onUpdatePane: (paneId: string, patch: Partial<MultiCapturePaneState>) => void;
  onUpdateSpec: (paneId: string, patch: Partial<MultiCapturePaneSpec>) => void;
  onSelectPacket: (captureId: string, pkt: DecodedPacket, label: string) => void;
  onPacketsSnapshot?: (paneId: string, pkts: DecodedPacket[]) => void;
}

function paneProtoColor(proto: string, severity?: string): string {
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

function matchClientQuickFilter(pkt: DecodedPacket, expr: string): boolean {
  const q = expr.trim().toLowerCase();
  if (!q) return true;
  if (q === 'sip') return pkt.protocol.toUpperCase() === 'SIP';
  if (q === 'http') return pkt.protocol.toUpperCase() === 'HTTP';
  if (q === 'dns') return pkt.protocol.toUpperCase() === 'DNS';
  if (q === 'tcp') return pkt.transport === 'TCP' || pkt.protocol.toUpperCase() === 'TCP';
  if (q === 'udp') return pkt.transport === 'UDP' || pkt.protocol.toUpperCase() === 'UDP';
  if (q === 'tls' || q === 'ssl') return pkt.protocol.toUpperCase().startsWith('TLS') || pkt.protocol.toUpperCase().startsWith('SSL');
  if (q === 'anomaly' || q === 'error') return !!pkt.anomaly || pkt.severity === 'error' || pkt.severity === 'warn';
  return (
    pkt.srcIp.toLowerCase().includes(q) ||
    pkt.dstIp.toLowerCase().includes(q) ||
    pkt.protocol.toLowerCase().includes(q) ||
    (pkt.transport || '').toLowerCase().includes(q) ||
    pkt.info.toLowerCase().includes(q) ||
    String(pkt.srcPort || '') === q ||
    String(pkt.dstPort || '') === q
  );
}

export const CapturePane: React.FC<Props> = ({
  pane,
  canEdit,
  globalBpf,
  globalDuration,
  globalMaxPackets,
  globalExcludeSsh,
  syncFilter,
  isMaximized,
  selectedKey,
  onToggleMaximize,
  onRemove,
  onUpdatePane,
  onUpdateSpec,
  onSelectPacket,
  onPacketsSnapshot,
}) => {
  const { L } = useI18n();
  const { spec, record } = pane;
  const [packets, setPackets] = useState<DecodedPacket[]>([]);
  const [starting, setStarting] = useState(false);
  const [localFilter, setLocalFilter] = useState('');
  const [totalCount, setTotalCount] = useState(0);

  const wsRef = useRef<WebSocket | null>(null);
  const attachedCapIdRef = useRef<string>('');
  const pendingPktsRef = useRef<DecodedPacket[]>([]);
  const flushTimerRef = useRef<number | null>(null);
  const packetsRef = useRef<DecodedPacket[]>([]);
  packetsRef.current = packets;

  const paneLabel = spec.containerName
    ? `${spec.hostName} / ${spec.containerName}`
    : `${spec.hostName} (${spec.interface})`;

  const effectiveFilter = syncFilter.trim() || localFilter.trim();

    const flushPending = useCallback(() => {
    flushTimerRef.current = null;
    const batch = pendingPktsRef.current;
    if (batch.length === 0) return;
    pendingPktsRef.current = [];
    let maxNum = 0;
    for (let i = 0; i < batch.length; i++) {
      if (batch[i].number > maxNum) maxNum = batch[i].number;
    }
    setPackets((prev) => {
      const merged = prev.concat(batch);
      return merged.length > 1000 ? merged.slice(merged.length - 1000) : merged;
    });
    setTotalCount((n) => Math.max(n + batch.length, maxNum));
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimerRef.current !== null) return;
    flushTimerRef.current = window.setTimeout(flushPending, 150);
  }, [flushPending]);

  const loadCompletedPackets = useCallback(
    async (capId: string, filter: string) => {
      try {
        const q = new URLSearchParams({ limit: '1000' });
        if (filter.trim()) q.set('filter', filter.trim());
        const res = await api.get<{
          capture: NetDebugCaptureRecord;
          packets: DecodedPacket[];
          matched: number;
          total: number;
        }>(`/api/netdebug/captures/${capId}/packets?${q.toString()}`);
        onUpdatePane(spec.paneId, { record: res.capture, error: res.capture.error || undefined });
        setPackets(res.packets || []);
        setTotalCount(res.total || 0);
      } catch {
        // ignore transient error
      }
    },
    [onUpdatePane, spec.paneId]
  );

  // Attach WebSocket automatically whenever a new running capture record is assigned to this pane
  useEffect(() => {
    const capId = record?.id || '';
    if (!capId) {
      wsRef.current?.close();
      wsRef.current = null;
      attachedCapIdRef.current = '';
      return;
    }
    if (record?.status !== 'running') {
      if (attachedCapIdRef.current === capId) {
        wsRef.current?.close();
        wsRef.current = null;
      }
      return;
    }
    if (attachedCapIdRef.current === capId && wsRef.current) {
      return;
    }

    wsRef.current?.close();
    attachedCapIdRef.current = capId;
    pendingPktsRef.current = [];
    setPackets([]);
    setTotalCount(0);

    let cancelled = false;
    let gotDone = false;
    void (async () => {
      try {
        const wsUrl = await buildWsUrl(`/api/ws/netdebug/capture/${capId}`);
        if (cancelled) return;
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'status' && msg.record) {
              const rec = msg.record as NetDebugCaptureRecord;
              onUpdatePane(spec.paneId, { record: rec, error: rec.error || undefined });
              setTotalCount((n) => Math.max(n, rec.packetCount || 0));
            } else if (msg.type === 'packet' && msg.packet) {
              pendingPktsRef.current.push(msg.packet);
              scheduleFlush();
            } else if (msg.type === 'packets' && Array.isArray(msg.packets) && msg.packets.length > 0) {
              pendingPktsRef.current.push(...msg.packets);
              scheduleFlush();
            } else if (msg.type === 'done' && msg.record) {
              gotDone = true;
              flushPending();
              onUpdatePane(spec.paneId, { record: msg.record, error: msg.record.error || undefined });
              if (!msg.record.error) {
                void loadCompletedPackets(capId, '');
              }
            } else if (msg.type === 'error' && msg.message) {
              onUpdatePane(spec.paneId, { error: msg.message });
            }
          } catch {
            // ignore
          }
        };
        ws.onclose = () => {
          if (wsRef.current === ws) wsRef.current = null;
          flushPending();
          if (!gotDone && !cancelled) {
            void loadCompletedPackets(capId, '');
          }
        };
      } catch (e: any) {
        onUpdatePane(spec.paneId, { error: e?.message || 'WebSocket connect failed' });
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [record?.id, record?.status]);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      wsRef.current?.close();
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
      }
    };
  }, []);

  const handleStartSingle = async () => {
    setStarting(true);
    onUpdatePane(spec.paneId, { error: undefined });
    try {
      const rec = await api.post<NetDebugCaptureRecord>('/api/netdebug/captures', {
        hostId: spec.hostId,
        interface: spec.interface || 'any',
        containerName: spec.containerName || undefined,
        containerRuntime: spec.containerRuntime || undefined,
        bpf: (spec.bpf || globalBpf).trim(),
        maxDurationSec: globalDuration,
        maxPackets: globalMaxPackets,
        excludeSsh: globalExcludeSsh,
        useSudo: spec.useSudo,
      });
      onUpdatePane(spec.paneId, { record: rec, error: undefined });
    } catch (e: any) {
      const msg = e?.message || L('启动抓包失败', 'Start capture failed');
      onUpdatePane(spec.paneId, { error: msg });
      toast.error(`${paneLabel}: ${msg}`);
    } finally {
      setStarting(false);
    }
  };

  const handleStopSingle = async () => {
    if (!record?.id) return;
    try {
      const res = await api.post<{ capture: NetDebugCaptureRecord }>(`/api/netdebug/captures/${record.id}/stop`, {});
      if (res.capture) {
        onUpdatePane(spec.paneId, { record: res.capture });
      }
    } catch (e: any) {
      toast.error(e?.message || L('停止失败', 'Stop failed'));
    }
  };

  const handleDownload = async () => {
    if (!record?.id) return;
    try {
      const url = await buildDownloadUrl(`/api/netdebug/captures/${record.id}/download`);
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

  const visiblePackets = useMemo(() => {
    if (!effectiveFilter) return packets;
    return packets.filter((p) => matchClientQuickFilter(p, effectiveFilter));
  }, [packets, effectiveFilter]);

  // Always keep parent AI diagnosis snapshot strictly synced with the filtered visiblePackets
  useEffect(() => {
    onPacketsSnapshot?.(spec.paneId, visiblePackets);
  }, [onPacketsSnapshot, spec.paneId, visiblePackets]);

  const isRunning = record?.status === 'running';

  return (
    <div className="ops-card flex min-h-0 flex-col overflow-hidden rounded-xl border border-[var(--border-subtle)]">
      {/* Pane Header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-1.5 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${
              isRunning
                ? 'animate-pulse bg-emerald-400'
                : pane.error || record?.status === 'error'
                  ? 'bg-rose-400'
                  : record
                    ? 'bg-sky-400'
                    : 'bg-[var(--text-faint)]'
            }`}
          />
          {spec.containerName ? (
            <Box className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
          ) : (
            <Server className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
          )}
          <span className="truncate text-[12.5px] font-semibold text-[var(--text-primary)]" title={paneLabel}>
            {spec.hostName}
            {spec.containerName && <span className="text-cyan-400"> / {spec.containerName}</span>}
          </span>
          <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
            {spec.interface}
          </span>
          {record?.engine && (
            <span className="hidden rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)] sm:inline">
              {record.engine}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1">
          <span className="mr-1 font-mono text-[11px] text-[var(--text-muted)]">
            {effectiveFilter ? `${visiblePackets.length}/${totalCount}` : `${totalCount} pkts`}
            {record ? ` · ${formatBytes(record.byteCount)}` : ''}
          </span>

          {canEdit &&
            (isRunning ? (
              <button
                type="button"
                onClick={() => void handleStopSingle()}
                title={L('停止抓包', 'Stop')}
                className="rounded bg-[var(--status-danger-soft)] p-1 text-[var(--status-danger-text)] hover:opacity-85"
              >
                <Square className="h-3 w-3" />
              </button>
            ) : (
              <button
                type="button"
                disabled={starting}
                onClick={() => void handleStartSingle()}
                title={L('启动此窗口抓包', 'Start capture')}
                className="rounded bg-[var(--accent-soft)] p-1 text-[var(--accent-text)] hover:opacity-85 disabled:opacity-50"
              >
                {starting ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
              </button>
            ))}

          {record && (
            <button
              type="button"
              onClick={() => void handleDownload()}
              title={L('下载 .pcap', 'Download .pcap')}
              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <Download className="h-3 w-3" />
            </button>
          )}
          <button
            type="button"
            onClick={onToggleMaximize}
            title={isMaximized ? L('还原分屏', 'Restore') : L('最大化', 'Maximize')}
            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            {isMaximized ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
          </button>
          <button
            type="button"
            onClick={onRemove}
            title={L('关闭窗口', 'Close pane')}
            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--status-danger-text)]"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      </div>

      {/* Inline Per-Pane BPF & Local Filter Strip */}
      <div className="flex shrink-0 items-center gap-1.5 border-b border-[var(--border-subtle)]/70 bg-[var(--bg-surface)] px-2.5 py-1">
        <input
          value={spec.bpf}
          disabled={isRunning}
          onChange={(e) => onUpdateSpec(spec.paneId, { bpf: e.target.value })}
          placeholder={
            globalBpf
              ? L(`BPF (继承: ${globalBpf})`, `BPF (inherited: ${globalBpf})`)
              : L('独立 BPF（可选）', 'Pane BPF (optional)')
          }
          className="ops-input min-w-0 flex-1 rounded px-2 py-0.5 font-mono text-[11px] disabled:opacity-60"
        />
        {!syncFilter && (
          <input
            value={localFilter}
            onChange={(e) => setLocalFilter(e.target.value)}
            placeholder={L('筛选包 (sip / IP / 端口)', 'Filter (sip / IP / port)')}
            className="ops-input w-36 rounded px-2 py-0.5 font-mono text-[11px]"
          />
        )}
      </div>

      {/* Error banner if any */}
      {(pane.error || record?.error) && (
        <div className="shrink-0 border-b border-[var(--status-danger)]/30 bg-[var(--status-danger-soft)] px-2.5 py-1.5 font-mono text-[11px] text-[var(--status-danger-text)]">
          {pane.error || record?.error}
        </div>
      )}

      {/* Packet Table */}
      <div className="min-h-0 flex-1 overflow-auto">
        {visiblePackets.length === 0 ? (
          <div className="flex h-full min-h-[120px] items-center justify-center px-3 text-center text-[12px] text-[var(--text-muted)]">
            {isRunning
              ? L('正在实时抓包，等待匹配数据包...', 'Capturing live, waiting for packets...')
              : record
                ? L('暂无匹配的数据包', 'No matching packets')
                : L('点击右上角「启动」或顶栏「全部启动」开始抓包', 'Click Start or Start All to begin capture')}
          </div>
        ) : (
          <table className="w-full text-left font-mono text-[11.5px]">
            <thead className="ops-table-head sticky top-0 z-10 border-b text-[10.5px]">
              <tr>
                <th className="w-10 px-2 py-1">#</th>
                <th className="w-16 px-1.5 py-1">{L('时间', 'Time')}</th>
                <th className="px-1.5 py-1">{L('源地址', 'Source')}</th>
                <th className="px-1.5 py-1">{L('目的地址', 'Destination')}</th>
                <th className="w-14 px-1.5 py-1">{L('协议', 'Proto')}</th>
                <th className="w-12 px-1.5 py-1 text-right">{L('长度', 'Len')}</th>
                <th className="px-1.5 py-1">Info</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]/50">
              {visiblePackets.map((pkt) => {
                const capId = record?.id || '';
                const isSel = selectedKey === `${capId}:${pkt.number}`;
                const rowTone =
                  pkt.severity === 'error'
                    ? 'bg-[var(--status-danger-soft)]/35'
                    : pkt.severity === 'warn'
                      ? 'bg-[var(--status-warn-soft)]/30'
                      : '';
                return (
                  <tr
                    key={pkt.number}
                    onClick={() => capId && onSelectPacket(capId, pkt, paneLabel)}
                    className={`cursor-pointer transition-colors ${
                      isSel ? 'bg-[var(--accent-soft)]' : `${rowTone} hover:bg-[var(--bg-surface-subtle)]`
                    }`}
                  >
                    <td className="px-2 py-1 text-[var(--text-muted)]">{pkt.number}</td>
                    <td className="px-1.5 py-1 text-[var(--text-muted)]">{pkt.relativeSec.toFixed(3)}s</td>
                    <td className="max-w-[130px] truncate px-1.5 py-1 text-[var(--text-primary)]">
                      {pkt.srcIp}
                      {pkt.srcPort ? `:${pkt.srcPort}` : ''}
                    </td>
                    <td className="max-w-[130px] truncate px-1.5 py-1 text-[var(--text-primary)]">
                      {pkt.dstIp}
                      {pkt.dstPort ? `:${pkt.dstPort}` : ''}
                    </td>
                    <td className="px-1.5 py-1">
                      <span className={`rounded px-1 py-0.5 text-[10px] font-semibold ${paneProtoColor(pkt.protocol, pkt.severity)}`}>
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="px-1.5 py-1 text-right text-[var(--text-muted)]">{pkt.originalLen}</td>
                    <td className="max-w-[260px] truncate px-1.5 py-1 text-[var(--text-secondary)]" title={pkt.info}>
                      {pkt.info}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
