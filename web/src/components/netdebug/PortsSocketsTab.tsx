import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Radar,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type {
  NetDebugPortScanResult,
  NetDebugSocketResult,
} from '../../types';

interface Props {
  hostId: string;
  useSudo: boolean;
  canEdit: boolean;
  onCapturePort: (port: number, proto: string) => void;
}

export const PortsSocketsTab: React.FC<Props> = ({
  hostId,
  useSudo,
  canEdit,
  onCapturePort,
}) => {
  const { L } = useI18n();
  const [subMode, setSubMode] = useState<'sockets' | 'scanner'>('sockets');

  // Sockets state
  const [sockRes, setSockRes] = useState<NetDebugSocketResult | null>(null);
  const [loadingSocks, setLoadingSocks] = useState(false);
  const [stateFilter, setStateFilter] = useState('ALL');
  const [searchText, setSearchText] = useState('');

  // Port scanner state
  const [scanTarget, setScanTarget] = useState('127.0.0.1');
  const [scanPorts, setScanPorts] = useState('22,80,443,3306,5432,6379,8080,9092');
  const [scanProto, setScanProto] = useState<'tcp' | 'udp'>('tcp');
  const [grabBanner, setGrabBanner] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanRes, setScanRes] = useState<NetDebugPortScanResult | null>(null);

  const loadSockets = useCallback(async () => {
    if (!hostId) return;
    setLoadingSocks(true);
    try {
      const res = await api.get<NetDebugSocketResult>(`/api/netdebug/${hostId}/sockets?useSudo=${useSudo ? '1' : '0'}`);
      setSockRes(res);
    } catch (e: any) {
      toast.error(e?.message || L('获取 Socket 列表失败', 'Failed to inspect sockets'));
    } finally {
      setLoadingSocks(false);
    }
  }, [hostId, useSudo, L]);

  useEffect(() => {
    if (hostId && subMode === 'sockets') {
      void loadSockets();
    }
  }, [hostId, subMode, loadSockets]);

  const filteredSockets = useMemo(() => {
    if (!sockRes) return [];
    const q = searchText.trim().toLowerCase();
    return sockRes.sockets.filter((s) => {
      if (stateFilter !== 'ALL' && s.state !== stateFilter) return false;
      if (!q) return true;
      return (
        s.localAddr.toLowerCase().includes(q) ||
        s.remoteAddr.toLowerCase().includes(q) ||
        String(s.localPort).includes(q) ||
        String(s.remotePort).includes(q) ||
        (s.process || '').toLowerCase().includes(q) ||
        String(s.pid || '').includes(q)
      );
    });
  }, [sockRes, stateFilter, searchText]);

  const runPortScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setScanning(true);
    try {
      const res = await api.post<NetDebugPortScanResult>('/api/netdebug/port-scan', {
        hostId,
        target: scanTarget.trim(),
        ports: scanPorts.trim(),
        protocol: scanProto,
        grabBanner,
      });
      setScanRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('端口探测失败', 'Port scan failed'));
    } finally {
      setScanning(false);
    }
  };

  const stateKeys = ['LISTEN', 'ESTABLISHED', 'TIME-WAIT', 'CLOSE-WAIT', 'SYN-RECV', 'FIN-WAIT-2'];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Sub-mode Segmented Switch */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-0.5 text-[13px]">
          <button
            type="button"
            onClick={() => setSubMode('sockets')}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subMode === 'sockets' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
            }`}
          >
            <Activity className="h-3.5 w-3.5" />
            {L('Socket 与连接态观测', 'Socket Inspector')}
          </button>
          <button
            type="button"
            onClick={() => setSubMode('scanner')}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
              subMode === 'scanner' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
            }`}
          >
            <Radar className="h-3.5 w-3.5" />
            {L('端口扫描与指纹识别', 'Port Scanner & Banner')}
          </button>
        </div>

        {subMode === 'sockets' && (
          <div className="flex items-center gap-2">
            {sockRes && (
              <span className="font-mono text-[12px] text-[var(--text-muted)]">
                {L('采集引擎', 'Engine')}: {sockRes.engine} · {sockRes.total} sockets
              </span>
            )}
            <button
              type="button"
              disabled={loadingSocks || !hostId}
              onClick={() => void loadSockets()}
              className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-[13px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingSocks ? 'animate-spin' : ''}`} />
              {L('刷新', 'Refresh')}
            </button>
          </div>
        )}
      </div>

      {/* Mode 1: Socket Inspector */}
      {subMode === 'sockets' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          {/* TCP State Distribution Filter Strip */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setStateFilter('ALL')}
              className={`rounded-lg border px-2.5 py-1 text-[12.5px] font-medium transition-colors ${
                stateFilter === 'ALL'
                  ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
              }`}
            >
              ALL ({sockRes?.total || 0})
            </button>
            {stateKeys.map((st) => {
              const cnt = sockRes?.stateCounts?.[st] || 0;
              const warn = (st === 'CLOSE-WAIT' && cnt > 10) || (st === 'TIME-WAIT' && cnt > 500);
              return (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStateFilter(st)}
                  className={`rounded-lg border px-2.5 py-1 font-mono text-[12px] transition-colors ${
                    stateFilter === st
                      ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                      : warn
                      ? 'border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
                  }`}
                >
                  {st}: {cnt}
                </button>
              );
            })}
            <div className="relative ml-auto flex items-center">
              <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
              <input
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                placeholder={L('搜索端口 / IP / 进程 / PID...', 'Filter port, IP, process, PID...')}
                className="ops-input w-64 rounded-lg py-1.5 pl-8 pr-3 text-[13px]"
              />
            </div>
          </div>

          <div className="ops-card flex-1 overflow-auto rounded-xl">
            <table className="w-full text-left font-mono text-[12px]">
              <thead className="ops-table-head sticky top-0 z-10 border-b">
                <tr>
                  <th className="px-3 py-2">Proto</th>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Local</th>
                  <th className="px-3 py-2">Remote</th>
                  <th className="px-3 py-2 text-right">Recv-Q / Send-Q</th>
                  <th className="px-3 py-2 text-right">RTT / cwnd / Retrans</th>
                  <th className="px-3 py-2">Process / PID</th>
                  <th className="px-3 py-2 text-right">{L('操作', 'Action')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {filteredSockets.slice(0, 500).map((s, idx) => (
                  <tr key={idx} className="hover:bg-[var(--bg-surface-subtle)]">
                    <td className="px-3 py-1.5 text-[var(--text-secondary)]">{s.protocol}</td>
                    <td className="px-3 py-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                          s.state === 'LISTEN'
                            ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                            : s.state === 'CLOSE-WAIT'
                            ? 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                            : s.state === 'ESTABLISHED'
                            ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                            : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)]'
                        }`}
                      >
                        {s.state}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-[var(--text-primary)]">
                      {s.localAddr}:{s.localPort}
                    </td>
                    <td className="px-3 py-1.5 text-[var(--text-secondary)]">
                      {s.remoteAddr}:{s.remotePort}
                    </td>
                    <td className={`px-3 py-1.5 text-right ${s.recvQ > 0 || s.sendQ > 0 ? 'font-semibold text-[var(--status-warn-text)]' : 'text-[var(--text-muted)]'}`}>
                      {s.recvQ} / {s.sendQ}
                    </td>
                    <td className="px-3 py-1.5 text-right text-[var(--text-muted)]">
                      {s.rttMs ? `${s.rttMs.toFixed(1)}ms` : '—'} / {s.cwnd || '—'} /{' '}
                      <span className={s.retrans ? 'font-semibold text-[var(--status-danger-text)]' : ''}>
                        {s.retrans || 0}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-[var(--text-secondary)]">
                      {s.process ? `${s.process} (${s.pid})` : s.pid ? `pid ${s.pid}` : '—'}
                    </td>
                    <td className="px-3 py-1.5 text-right">
                      {s.localPort > 0 && (
                        <button
                          type="button"
                          onClick={() => onCapturePort(s.localPort, s.protocol.startsWith('udp') ? 'udp' : 'tcp')}
                          className="rounded border border-[var(--border-subtle)] px-2 py-0.5 font-sans text-[11.5px] text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
                        >
                          {L('抓此端口', 'Capture')}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
                {filteredSockets.length === 0 && (
                  <tr>
                    <td colSpan={8} className="px-4 py-10 text-center font-sans text-[13px] text-[var(--text-muted)]">
                      {loadingSocks ? L('正在采集主机 Socket 状态...', 'Collecting socket states...') : L('无匹配连接记录', 'No matching sockets')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Mode 2: Active Port Scanner & Service Banner Grabber */}
      {subMode === 'scanner' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          <form onSubmit={runPortScan} className="ops-card flex flex-wrap items-center gap-2.5 rounded-xl p-3.5">
            <input
              value={scanTarget}
              onChange={(e) => setScanTarget(e.target.value)}
              required
              placeholder={L('目标 IP 或域名（从所选主机发起探测）', 'Target IP or hostname')}
              className="ops-input min-w-[200px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <input
              value={scanPorts}
              onChange={(e) => setScanPorts(e.target.value)}
              required
              placeholder={L('端口列表或区间（如 22,80,443,8000-8010）', 'Ports (e.g. 22,80,443,8000-8010)')}
              className="ops-input min-w-[240px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <select
              value={scanProto}
              onChange={(e) => setScanProto(e.target.value as 'tcp' | 'udp')}
              className="ops-input rounded-lg px-2.5 py-1.5 text-[13px]"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
            <label className="flex cursor-pointer items-center gap-1.5 text-[13px] text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={grabBanner}
                onChange={(e) => setGrabBanner(e.target.checked)}
                className="h-3.5 w-3.5 accent-[var(--accent)]"
              />
              {L('抓取服务 Banner', 'Grab Banner')}
            </label>
            {canEdit && (
              <button
                type="submit"
                disabled={scanning || !hostId}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {scanning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {scanning ? L('探测中...', 'Scanning...') : L('开始探测', 'Scan Ports')}
              </button>
            )}
          </form>

          {scanRes && (
            <div className="ops-card flex flex-1 flex-col overflow-hidden rounded-xl">
              <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-4 py-2 text-[12.5px] text-[var(--text-muted)]">
                <span>
                  {L('探测目标', 'Target')}: <strong className="font-mono text-[var(--text-primary)]">{scanRes.target}</strong> ({scanRes.protocol.toUpperCase()})
                </span>
                <span className="font-mono">
                  {L('开放', 'Open')}: <strong className="text-[var(--status-ok-text)]">{scanRes.openCount}</strong> / {scanRes.results.length} · {scanRes.durationMs}ms · {scanRes.engine}
                </span>
              </div>
              <div className="flex-1 overflow-auto">
                <table className="w-full text-left font-mono text-[12.5px]">
                  <thead className="ops-table-head sticky top-0 border-b">
                    <tr>
                      <th className="w-24 px-3 py-2">Port</th>
                      <th className="w-28 px-3 py-2">Status</th>
                      <th className="w-24 px-3 py-2 text-right">Latency</th>
                      <th className="w-36 px-3 py-2">Service</th>
                      <th className="px-3 py-2">Banner / Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {scanRes.results.map((r) => (
                      <tr key={r.port} className="hover:bg-[var(--bg-surface-subtle)]">
                        <td className="px-3 py-1.5 font-semibold text-[var(--text-primary)]">:{r.port}</td>
                        <td className="px-3 py-1.5">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                              r.open
                                ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                                : r.status === 'filtered'
                                ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                                : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                            }`}
                          >
                            {r.status}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right text-[var(--text-muted)]">{r.latencyMs.toFixed(1)} ms</td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)]">{r.service || '—'}</td>
                        <td className="max-w-[420px] truncate px-3 py-1.5 text-[var(--text-muted)]" title={r.banner || r.error}>
                          {r.banner || r.error || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
