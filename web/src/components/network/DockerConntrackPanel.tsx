import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Container,
  Pencil,
  RefreshCw,
  Search,
  Skull,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast as globalToast } from '../../stores/feedbackStore';
import type {
  ConntrackActionResult,
  ConntrackEntry,
  ConntrackListResult,
  ConntrackTuple,
} from '../../types';
import { formatBytes } from '../../utils/format';

type QuickFilter = 'all' | 'zombies' | 'dead_ip' | 'unreplied' | 'stale_tcp' | 'nat' | 'tcp' | 'udp';

interface Props {
  hostId: string;
  useSudo: boolean;
  canEdit: boolean;
  initialFilter?: string;
  onConsumeInitialFilter?: () => void;
  onZombieCountChange?: (count: number) => void;
}

function entryToTuple(e: ConntrackEntry): ConntrackTuple {
  return {
    family: e.family,
    protocol: e.protocol,
    origSrc: e.origSrc,
    origDst: e.origDst,
    origSport: e.origSport || 0,
    origDport: e.origDport || 0,
    replySrc: e.replySrc || undefined,
    replyDst: e.replyDst || undefined,
    replySport: e.replySport || 0,
    replyDport: e.replyDport || 0,
    icmpType: e.icmpType || 0,
    icmpCode: e.icmpCode || 0,
    icmpId: e.icmpId || 0,
    hasIcmp: !!e.hasIcmp,
    zone: e.zone || 0,
  };
}

function fmtEp(ip: string, port?: number): string {
  if (!ip) return '-';
  if (port && port > 0) {
    return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
  }
  return ip;
}

function fmtTTL(sec: number): string {
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`;
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return `${h}h ${m}m`;
}

const TCP_STATE_OPTIONS = [
  '',
  'ESTABLISHED',
  'SYN_SENT',
  'SYN_RECV',
  'FIN_WAIT',
  'CLOSE_WAIT',
  'LAST_ACK',
  'TIME_WAIT',
  'CLOSE',
];

const STATUS_FLAG_OPTIONS = ['', 'ASSURED', 'SEEN_REPLY', 'UNSET', 'FIXED_TIMEOUT'];

export const DockerConntrackPanel: React.FC<Props> = ({
  hostId,
  useSudo,
  canEdit,
  initialFilter,
  onConsumeInitialFilter,
  onZombieCountChange,
}) => {
  const { L } = useI18n();

  const [dockerOnly, setDockerOnly] = useState(true);
  const [data, setData] = useState<ConntrackListResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  const [quickFilter, setQuickFilter] = useState<QuickFilter>('all');
  const [keyword, setKeyword] = useState('');
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Edit modal state
  const [editTarget, setEditTarget] = useState<ConntrackEntry | null>(null);
  const [editMode, setEditMode] = useState<'update' | 'replace'>('update');
  const [editTimeout, setEditTimeout] = useState('');
  const [editMark, setEditMark] = useState('');
  const [editState, setEditState] = useState('');
  const [editStatus, setEditStatus] = useState('');
  const [editNewDstNat, setEditNewDstNat] = useState('');
  const [editNewSrcNat, setEditNewSrcNat] = useState('');
  const [editSubmitting, setEditSubmitting] = useState(false);

  useEffect(() => {
    if (initialFilter) {
      setKeyword(initialFilter);
      setQuickFilter('all');
      onConsumeInitialFilter?.();
    }
  }, [initialFilter, onConsumeInitialFilter]);

  const loadConntrack = useCallback(async () => {
    if (!hostId) return;
    setLoading(true);
    setErrMsg('');
    try {
      const res = await api.get<ConntrackListResult>(
        `/api/network/${hostId}/conntrack?dockerOnly=${dockerOnly ? 'true' : 'false'}&useSudo=${useSudo ? 'true' : 'false'}`
      );
      setData(res);
      setSelectedIds({});
      onZombieCountChange?.(res.summary?.zombieCount || 0);
    } catch (err) {
      setErrMsg((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [hostId, dockerOnly, useSudo, onZombieCountChange]);

  useEffect(() => {
    void loadConntrack();
  }, [loadConntrack]);

  const filteredEntries = useMemo(() => {
    const list = data?.entries || [];
    const q = keyword.trim().toLowerCase();
    return list.filter((e) => {
      if (quickFilter === 'zombies' && !e.isZombie) return false;
      if (quickFilter === 'dead_ip' && !(e.zombieReasons || []).includes('dead_container_ip')) return false;
      if (quickFilter === 'unreplied' && !(e.zombieReasons || []).includes('unreplied')) return false;
      if (quickFilter === 'stale_tcp' && !(e.zombieReasons || []).includes('stale_tcp')) return false;
      if (quickFilter === 'nat' && e.natType === 'NONE') return false;
      if (quickFilter === 'tcp' && e.protocol !== 'tcp') return false;
      if (quickFilter === 'udp' && e.protocol !== 'udp') return false;
      if (!q) return true;
      const hay = [
        e.protocol,
        e.state,
        e.origSrc,
        e.origDst,
        String(e.origSport || ''),
        String(e.origDport || ''),
        e.replySrc,
        e.replyDst,
        String(e.replySport || ''),
        String(e.replyDport || ''),
        e.containerName,
        e.dockerNetwork,
        e.natType,
        e.mark,
        ...(e.flags || []),
        ...(e.zombieReasons || []),
        ...(e.deadIps || []),
        e.rawLine,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [data, quickFilter, keyword]);

  const selectedEntries = useMemo(
    () => filteredEntries.filter((e) => selectedIds[e.id]),
    [filteredEntries, selectedIds]
  );

  const visibleZombies = useMemo(
    () => filteredEntries.filter((e) => e.isZombie),
    [filteredEntries]
  );

  const allVisibleSelected =
    filteredEntries.length > 0 && filteredEntries.every((e) => selectedIds[e.id]);

  const toggleSelectAll = () => {
    if (allVisibleSelected) {
      setSelectedIds({});
    } else {
      const next: Record<string, boolean> = {};
      for (const e of filteredEntries) next[e.id] = true;
      setSelectedIds(next);
    }
  };

  const selectOnlyZombies = () => {
    const next: Record<string, boolean> = {};
    for (const e of visibleZombies) next[e.id] = true;
    setSelectedIds(next);
  };

  const handleDeleteEntries = async (entries: ConntrackEntry[], label?: string) => {
    if (entries.length === 0) return;
    if (!data?.toolAvailable) {
      globalToast.warning(
        L(
          '宿主机未安装 conntrack 工具，无法执行删除（请安装 conntrack / conntrack-tools）',
          'conntrack CLI is not installed on this host (install conntrack / conntrack-tools first)'
        )
      );
      return;
    }
    const ok = await confirmDialog({
      title: L('删除 Conntrack 连接追踪记录', 'Delete Conntrack Entries'),
      message:
        label ||
        L(
          `确认从内核连接追踪表中删除选中的 ${entries.length} 条记录？删除后，对应链路将重新走 NAT / DOCKER-USER 规则匹配（已有长连接可能需要重连）。`,
          `Delete ${entries.length} selected conntrack entries from the kernel table? Affected traffic will re-evaluate NAT & DOCKER-USER rules.`
        ),
      confirmText: L('确认删除', 'Delete'),
      danger: true,
    });
    if (!ok) return;

    setBusy(true);
    setErrMsg('');
    try {
      const res = await api.post<ConntrackActionResult>(`/api/network/${hostId}/conntrack/delete`, {
        entries: entries.map(entryToTuple),
        useSudo,
      });
      if (res.failed && res.failed > 0) {
        globalToast.warning(
          L(
            `已删除 ${res.deleted || 0} 条，失败 ${res.failed} 条：${(res.errors || []).join('; ')}`,
            `Deleted ${res.deleted || 0}, failed ${res.failed}: ${(res.errors || []).join('; ')}`
          )
        );
      } else {
        globalToast.success(
          L(`已成功删除 ${res.deleted || entries.length} 条 conntrack 记录`, `Deleted ${res.deleted || entries.length} conntrack entries`)
        );
      }
      await loadConntrack();
    } catch (err) {
      setErrMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const openEditModal = (entry: ConntrackEntry) => {
    setEditTarget(entry);
    setEditMode('update');
    setEditTimeout(String(entry.timeout || 120));
    setEditMark(entry.mark || '');
    setEditState(entry.protocol === 'tcp' ? entry.state || '' : '');
    setEditStatus('');
    // Pre-fill DNAT/SNAT fields for replace mode if NAT is active
    const hasDNAT = entry.natType === 'DNAT' || entry.natType === 'DNAT+SNAT';
    const hasSNAT = entry.natType === 'SNAT' || entry.natType === 'DNAT+SNAT';
    setEditNewDstNat(hasDNAT ? fmtEp(entry.replySrc, entry.replySport) : '');
    setEditNewSrcNat(hasSNAT ? fmtEp(entry.replyDst, entry.replyDport) : '');
  };

  const handleEditSubmit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (!editTarget) return;
    setEditSubmitting(true);
    setErrMsg('');
    try {
      const payload: Record<string, unknown> = {
        mode: editMode,
        target: entryToTuple(editTarget),
        useSudo,
      };
      if (editTimeout.trim() !== '') {
        const parsed = parseInt(editTimeout.trim(), 10);
        if (!Number.isFinite(parsed) || parsed < 1 || parsed > 864000) {
          throw new Error(L('超时时间需在 1 ~ 864000 秒之间', 'Timeout must be between 1 and 864000 seconds'));
        }
        payload.timeout = parsed;
      }
      if (editMark.trim() !== '') {
        payload.mark = editMark.trim();
      }
      if (editTarget.protocol === 'tcp' && editState.trim() !== '') {
        payload.state = editState.trim();
      }
      if (editStatus.trim() !== '') {
        payload.status = editStatus.trim();
      }
      if (editMode === 'replace') {
        if (editNewDstNat.trim() !== '') payload.newDstNat = editNewDstNat.trim();
        if (editNewSrcNat.trim() !== '') payload.newSrcNat = editNewSrcNat.trim();
      }

      const res = await api.post<ConntrackActionResult>(`/api/network/${hostId}/conntrack/update`, payload);
      globalToast.success(
        editMode === 'replace'
          ? L('已重建 conntrack NAT 映射记录', 'Recreated conntrack NAT entry')
          : L('已更新 conntrack 记录参数', 'Updated conntrack entry')
      );
      if (res.command) {
        setEditTarget(null);
      } else {
        setEditTarget(null);
      }
      await loadConntrack();
    } catch (err) {
      setErrMsg((err as Error).message);
    } finally {
      setEditSubmitting(false);
    }
  };

  const tableUsagePct = useMemo(() => {
    if (!data?.summary.tableMax) return 0;
    return Math.min(100, (data.summary.totalTableCount / data.summary.tableMax) * 100);
  }, [data]);

  const zombieReasonLabel = (reason: string) => {
    switch (reason) {
      case 'dead_container_ip':
        return L('失联容器 IP', 'Dead Container IP');
      case 'unreplied':
        return L('无回包 UNREPLIED', 'UNREPLIED');
      case 'stale_tcp':
        return L('TCP 残留/半开', 'Stale TCP');
      default:
        return reason;
    }
  };

  return (
    <div className="space-y-4">
      {/* Header Banner */}
      <div
        style={{
          backgroundColor: 'var(--bg-surface)',
          borderColor: 'var(--border-subtle)',
        }}
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4"
      >
        <div className="flex items-start gap-3">
          <Activity className="mt-0.5 h-5 w-5 shrink-0 text-sky-400" />
          <div>
            <div style={{ color: 'var(--text-primary)' }} className="text-[14px] font-semibold">
              {L('Docker Conntrack 连接追踪与僵尸链路排查', 'Docker Conntrack Link Tracer & Zombie Cleanup')}
            </div>
            <p style={{ color: 'var(--text-secondary)' }} className="mt-0.5 text-[12.5px] leading-relaxed">
              {L(
                '实时追踪 Linux netfilter conntrack 表中的容器 NAT（DNAT/SNAT）与转发链路，自动识别容器重启后残留的「失联容器 IP」、UDP 无回包（UNREPLIED）黑洞与 TCP 半开僵尸记录，支持原位修改或精准删除。',
                'Inspects Linux netfilter conntrack entries enriched with Docker networks & containers, automatically flagging orphan container IPs, UNREPLIED UDP blackholes, and stale TCP states with safe in-place edits or deletion.'
              )}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            style={{
              backgroundColor: 'var(--bg-surface-subtle)',
              borderColor: 'var(--border-subtle)',
            }}
            className="inline-flex rounded-lg border p-0.5 text-[12px]"
          >
            <button
              type="button"
              onClick={() => setDockerOnly(true)}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                dockerOnly
                  ? 'bg-sky-600 text-white'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              {L('仅 Docker 链路', 'Docker Only')}
            </button>
            <button
              type="button"
              onClick={() => setDockerOnly(false)}
              className={`rounded-md px-2.5 py-1 font-medium transition ${
                !dockerOnly
                  ? 'bg-sky-600 text-white'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              {L('全部宿主机', 'All Host')}
            </button>
          </div>

          <button
            type="button"
            disabled={loading || busy}
            onClick={() => void loadConntrack()}
            style={{
              backgroundColor: 'var(--bg-elevated)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
            }}
            className="flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[12.5px] font-medium hover:border-sky-500/50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            {L('刷新', 'Refresh')}
          </button>
        </div>
      </div>

      {/* Warnings & Errors */}
      {errMsg && (
        <div className="flex items-center justify-between gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-[12.5px] text-rose-400">
          <span className="break-all">{errMsg}</span>
          <button type="button" onClick={() => setErrMsg('')} className="shrink-0 hover:opacity-80">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {data?.warnings && data.warnings.length > 0 && (
        <div className="space-y-1 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-[12.5px] text-amber-300">
          {data.warnings.map((w, i) => (
            <div key={i} className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {/* KPI Metrics Row */}
      {data && data.source !== 'unsupported' && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            className="rounded-xl border p-3.5"
          >
            <div style={{ color: 'var(--text-muted)' }} className="text-[11.5px]">
              {L('内核 Conntrack 表容量', 'Kernel Conntrack Capacity')}
            </div>
            <div className="mt-1 flex items-baseline justify-between gap-2 font-mono">
              <span style={{ color: 'var(--text-primary)' }} className="text-[18px] font-semibold tabular-nums">
                {data.summary.totalTableCount.toLocaleString()}
              </span>
              <span style={{ color: 'var(--text-muted)' }} className="text-[11.5px] tabular-nums">
                / {data.summary.tableMax ? data.summary.tableMax.toLocaleString() : '∞'}
              </span>
            </div>
            {data.summary.tableMax > 0 && (
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${
                    tableUsagePct >= 85
                      ? 'bg-rose-500'
                      : tableUsagePct >= 70
                      ? 'bg-amber-500'
                      : 'bg-sky-500'
                  }`}
                  style={{ width: `${Math.max(2, tableUsagePct)}%` }}
                />
              </div>
            )}
          </div>

          <div
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            className="rounded-xl border p-3.5"
          >
            <div style={{ color: 'var(--text-muted)' }} className="text-[11.5px]">
              {L('Docker 链路 / NAT 映射', 'Docker Flows / NAT')}
            </div>
            <div className="mt-1 flex items-baseline gap-2 font-mono">
              <span className="text-[18px] font-semibold tabular-nums text-sky-400">
                {data.summary.dockerCount.toLocaleString()}
              </span>
              <span style={{ color: 'var(--text-muted)' }} className="text-[12px] tabular-nums">
                · NAT {data.summary.natCount.toLocaleString()}
              </span>
            </div>
            <div style={{ color: 'var(--text-muted)' }} className="mt-1 text-[11px]">
              {L(
                `${data.networks.length} 个 Docker 子网 · ${data.containers.length} 个运行容器`,
                `${data.networks.length} Docker subnets · ${data.containers.length} containers`
              )}
            </div>
          </div>

          <div
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            className="rounded-xl border p-3.5"
          >
            <div style={{ color: 'var(--text-muted)' }} className="text-[11.5px]">
              {L('僵尸 / 异常链路', 'Zombie / Stale Flows')}
            </div>
            <div className="mt-1 flex items-baseline gap-2 font-mono">
              <span
                className={`text-[18px] font-semibold tabular-nums ${
                  data.summary.zombieCount > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {data.summary.zombieCount.toLocaleString()}
              </span>
              {data.summary.deadIpCount > 0 && (
                <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-sans text-[10.5px] font-medium text-rose-400">
                  {L(`失联IP ${data.summary.deadIpCount}`, `Dead IP ${data.summary.deadIpCount}`)}
                </span>
              )}
            </div>
            <div style={{ color: 'var(--text-muted)' }} className="mt-1 text-[11px]">
              {L(
                `UNREPLIED ${data.summary.unrepliedCount} · TCP 残留 ${data.summary.staleTcpCount}`,
                `UNREPLIED ${data.summary.unrepliedCount} · Stale TCP ${data.summary.staleTcpCount}`
              )}
            </div>
          </div>

          <div
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            className="rounded-xl border p-3.5"
          >
            <div style={{ color: 'var(--text-muted)' }} className="text-[11.5px]">
              {L('采集来源与操作能力', 'Data Source & Capability')}
            </div>
            <div className="mt-1 flex items-center gap-2 font-mono text-[13px] font-semibold">
              <span style={{ color: 'var(--text-primary)' }}>
                {data.source === 'netlink_helper'
                  ? L('ctnetlink (内置零依赖)', 'ctnetlink (Built-in)')
                  : data.source}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 font-sans text-[10.5px] font-medium ${
                  data.toolAvailable
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'bg-amber-500/15 text-amber-400'
                }`}
              >
                {data.toolAvailable ? L('支持删改', 'Read/Write') : L('只读', 'Read-Only')}
              </span>
            </div>
            <div style={{ color: 'var(--text-muted)' }} className="mt-1 text-[11px]">
              {data.summary.truncated
                ? L('表记录超过 6000 条，已截断展示前 6000 条', 'Truncated to first 6,000 entries')
                : L(`当前显示 ${filteredEntries.length} / ${data.summary.returnedCount} 条`, `Showing ${filteredEntries.length} / ${data.summary.returnedCount}`)}
            </div>
          </div>
        </div>
      )}

      {/* Docker Subnets & Container Quick-Filter Strip */}
      {data && (data.networks.length > 0 || data.containers.length > 0) && (
        <div
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          className="space-y-2 rounded-xl border px-4 py-3"
        >
          {data.networks.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              <span style={{ color: 'var(--text-muted)' }} className="mr-1 font-medium">
                {L('Docker 子网:', 'Docker Subnets:')}
              </span>
              {data.networks.map((n, idx) => (
                <span
                  key={`${n.name}-${n.subnet}-${idx}`}
                  style={{
                    backgroundColor: 'var(--bg-surface-subtle)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-secondary)',
                  }}
                  className="rounded-md border px-2 py-0.5 font-mono text-[11px]"
                >
                  {n.name}: <strong style={{ color: 'var(--text-primary)' }}>{n.subnet}</strong>
                  {n.gateway ? ` (gw ${n.gateway})` : ''}
                </span>
              ))}
            </div>
          )}

          {data.containers.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              <span style={{ color: 'var(--text-muted)' }} className="mr-1 font-medium">
                {L('按容器速筛:', 'Quick Filter Container:')}
              </span>
              {data.containers.slice(0, 16).map((c) => {
                const active = keyword.trim().toLowerCase() === c.name.toLowerCase();
                return (
                  <button
                    key={`${c.id}-${c.name}`}
                    type="button"
                    onClick={() => setKeyword(active ? '' : c.name)}
                    title={`${c.name} (${c.ips.join(', ')})`}
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] transition ${
                      active
                        ? 'border-sky-500/60 bg-sky-500/15 text-sky-400'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[var(--text-secondary)] hover:border-sky-500/40'
                    }`}
                  >
                    <Container className="h-3 w-3 text-sky-400" />
                    <span className="max-w-[120px] truncate">{c.name}</span>
                    {c.ips[0] && <span className="font-mono text-[10px] opacity-70">{c.ips[0]}</span>}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Filter Toolbar & Batch Actions */}
      <div
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        className="rounded-xl border"
      >
        <div
          style={{ borderColor: 'var(--border-subtle)' }}
          className="flex flex-wrap items-center justify-between gap-2.5 border-b px-4 py-3"
        >
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'all', label: L('全部', 'All') },
                {
                  id: 'zombies',
                  label: L(`僵尸/异常 (${data?.summary.zombieCount || 0})`, `Zombies (${data?.summary.zombieCount || 0})`),
                  tone: (data?.summary.zombieCount || 0) > 0 ? 'rose' : undefined,
                },
                {
                  id: 'dead_ip',
                  label: L(`失联容器IP (${data?.summary.deadIpCount || 0})`, `Dead IP (${data?.summary.deadIpCount || 0})`),
                },
                {
                  id: 'unreplied',
                  label: L(`UNREPLIED (${data?.summary.unrepliedCount || 0})`, `UNREPLIED (${data?.summary.unrepliedCount || 0})`),
                },
                {
                  id: 'stale_tcp',
                  label: L(`TCP残留 (${data?.summary.staleTcpCount || 0})`, `Stale TCP (${data?.summary.staleTcpCount || 0})`),
                },
                { id: 'nat', label: 'DNAT / SNAT' },
                { id: 'tcp', label: 'TCP' },
                { id: 'udp', label: 'UDP' },
              ] as { id: QuickFilter; label: string; tone?: string }[]
            ).map((pill) => {
              const active = quickFilter === pill.id;
              return (
                <button
                  key={pill.id}
                  type="button"
                  onClick={() => setQuickFilter(pill.id)}
                  className={`rounded-md px-2.5 py-1 text-[11.5px] font-medium transition ${
                    active
                      ? pill.tone === 'rose'
                        ? 'bg-rose-600 text-white'
                        : 'bg-sky-600 text-white'
                      : pill.tone === 'rose'
                      ? 'bg-rose-500/15 text-rose-400 hover:bg-rose-500/25'
                      : 'bg-[var(--bg-surface-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {pill.label}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex items-center">
              <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
                placeholder={L('过滤 IP / 端口 / 容器 / 状态 / Mark...', 'Filter IP, port, container, state, mark...')}
                className="ops-input w-56 rounded-lg py-1.5 pl-7 pr-6 text-[12.5px] sm:w-64"
              />
              {keyword && (
                <button
                  type="button"
                  onClick={() => setKeyword('')}
                  className="absolute right-1.5 rounded p-0.5 text-slate-500 hover:text-slate-200"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>

            {canEdit && data?.toolAvailable && (
              <>
                {visibleZombies.length > 0 && selectedEntries.length === 0 && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={selectOnlyZombies}
                    className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[12px] font-medium text-amber-400 hover:bg-amber-500/20 disabled:opacity-50"
                  >
                    {L(`勾选僵尸 (${visibleZombies.length})`, `Select Zombies (${visibleZombies.length})`)}
                  </button>
                )}

                {selectedEntries.length > 0 && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleDeleteEntries(selectedEntries)}
                    className="flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1.5 text-[12px] font-medium text-white hover:bg-rose-500 disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {L(`批量删除 (${selectedEntries.length})`, `Delete Selected (${selectedEntries.length})`)}
                  </button>
                )}

                {visibleZombies.length > 0 && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void handleDeleteEntries(
                        visibleZombies.slice(0, 200),
                        L(
                          `确认一键清理当前列表中的 ${Math.min(visibleZombies.length, 200)} 条僵尸/异常 conntrack 记录？`,
                          `Clean up ${Math.min(visibleZombies.length, 200)} visible zombie/stale conntrack entries?`
                        )
                      )
                    }
                    className="flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1.5 text-[12px] font-medium text-rose-400 hover:bg-rose-500/25 disabled:opacity-50"
                  >
                    <Skull className="h-3.5 w-3.5" />
                    {L('一键清僵尸', 'Purge Zombies')}
                  </button>
                )}
              </>
            )}
          </div>
        </div>

        {/* Conntrack Table */}
        <div className="max-h-[540px] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead
              style={{
                backgroundColor: 'var(--bg-table-head)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-muted)',
              }}
              className="sticky top-0 z-10 border-b text-[11px]"
            >
              <tr>
                {canEdit && (
                  <th className="w-9 px-3 py-2.5 text-center">
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      onChange={toggleSelectAll}
                      className="h-3.5 w-3.5 accent-sky-500"
                    />
                  </th>
                )}
                <th className="px-3 py-2.5">{L('协议 / NAT', 'Proto / NAT')}</th>
                <th className="px-3 py-2.5">{L('状态 / 异常诊断', 'State / Diagnostics')}</th>
                <th className="px-3 py-2.5">{L('链路路径（原始 → 回包 / 容器映射）', 'Link Path (Orig → Reply / Container)')}</th>
                <th className="px-3 py-2.5 text-right">{L('剩余 TTL / Mark', 'TTL / Mark')}</th>
                {canEdit && <th className="px-3 py-2.5 text-right">{L('操作', 'Actions')}</th>}
              </tr>
            </thead>
            <tbody style={{ borderColor: 'var(--border-subtle)' }} className="divide-y">
              {filteredEntries.map((entry) => {
                const isExpanded = expandedId === entry.id;
                const deadSet = new Set(entry.deadIps || []);
                return (
                  <React.Fragment key={entry.id}>
                    <tr
                      className={`transition hover:bg-sky-500/[0.04] ${
                        entry.isZombie && entry.zombieLevel === 'critical'
                          ? 'bg-rose-500/[0.04]'
                          : entry.isZombie
                          ? 'bg-amber-500/[0.03]'
                          : ''
                      }`}
                    >
                      {canEdit && (
                        <td className="px-3 py-2.5 text-center align-top">
                          <input
                            type="checkbox"
                            checked={!!selectedIds[entry.id]}
                            onChange={(ev) =>
                              setSelectedIds((prev) => ({ ...prev, [entry.id]: ev.target.checked }))
                            }
                            className="mt-0.5 h-3.5 w-3.5 accent-sky-500"
                          />
                        </td>
                      )}

                      <td className="px-3 py-2.5 align-top font-mono">
                        <div className="flex flex-wrap items-center gap-1">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase ${
                              entry.protocol === 'udp'
                                ? 'bg-violet-500/15 text-violet-400'
                                : entry.protocol === 'tcp'
                                ? 'bg-sky-500/15 text-sky-400'
                                : 'bg-slate-500/15 text-slate-400'
                            }`}
                          >
                            {entry.protocol}
                          </span>
                          {entry.natType !== 'NONE' && (
                            <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10.5px] font-semibold text-cyan-400">
                              {entry.natType}
                            </span>
                          )}
                        </div>
                        {entry.dockerNetwork && (
                          <div style={{ color: 'var(--text-muted)' }} className="mt-1 text-[10.5px]">
                            net: {entry.dockerNetwork}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-1">
                          {entry.state && (
                            <span
                              className={`rounded px-1.5 py-0.5 font-mono text-[10.5px] font-semibold ${
                                entry.state === 'ESTABLISHED'
                                  ? 'bg-emerald-500/15 text-emerald-400'
                                  : entry.state === 'TIME_WAIT'
                                  ? 'bg-slate-500/15 text-slate-400'
                                  : 'bg-amber-500/15 text-amber-400'
                              }`}
                            >
                              {entry.state}
                            </span>
                          )}
                          {(entry.flags || []).map((f) => (
                            <span
                              key={f}
                              className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                                f === 'UNREPLIED'
                                  ? 'bg-amber-500/20 font-semibold text-amber-400'
                                  : 'bg-slate-500/15 text-[var(--text-muted)]'
                              }`}
                            >
                              {f}
                            </span>
                          ))}
                        </div>
                        {entry.isZombie && entry.zombieReasons && entry.zombieReasons.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {entry.zombieReasons.map((reason) => (
                              <span
                                key={reason}
                                className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] font-medium ${
                                  reason === 'dead_container_ip'
                                    ? 'bg-rose-500/20 text-rose-400'
                                    : 'bg-amber-500/15 text-amber-400'
                                }`}
                              >
                                <Skull className="h-3 w-3" />
                                {zombieReasonLabel(reason)}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11.5px]">
                          <button
                            type="button"
                            onClick={() => setExpandedId(isExpanded ? null : entry.id)}
                            style={{ color: 'var(--text-muted)' }}
                            className="rounded p-0.5 hover:text-sky-400"
                            title={L('展开原始 conntrack 记录', 'Show raw conntrack line')}
                          >
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                          </button>

                          <span
                            className={
                              deadSet.has(entry.origSrc)
                                ? 'rounded bg-rose-500/20 px-1 text-rose-400'
                                : 'text-[var(--text-primary)]'
                            }
                          >
                            {fmtEp(entry.origSrc, entry.origSport)}
                          </span>
                          <ArrowRight className="h-3 w-3 shrink-0 text-slate-500" />
                          <span
                            className={
                              deadSet.has(entry.origDst)
                                ? 'rounded bg-rose-500/20 px-1 text-rose-400'
                                : 'text-sky-400'
                            }
                          >
                            {fmtEp(entry.origDst, entry.origDport)}
                          </span>

                          {entry.containerName && (
                            <span className="inline-flex items-center gap-1 rounded bg-sky-500/15 px-1.5 py-0.5 font-sans text-[10.5px] font-medium text-sky-400">
                              <Container className="h-3 w-3" />
                              {entry.containerName}
                            </span>
                          )}
                        </div>

                        {/* Reply / NAT mapping line */}
                        <div
                          style={{ color: 'var(--text-muted)' }}
                          className="mt-1 flex flex-wrap items-center gap-2 pl-5 font-mono text-[11px]"
                        >
                          <span>
                            {L('回包:', 'Reply:')}{' '}
                            <span className={deadSet.has(entry.replySrc) ? 'font-semibold text-rose-400' : ''}>
                              {fmtEp(entry.replySrc, entry.replySport)}
                            </span>{' '}
                            →{' '}
                            <span className={deadSet.has(entry.replyDst) ? 'font-semibold text-rose-400' : ''}>
                              {fmtEp(entry.replyDst, entry.replyDport)}
                            </span>
                          </span>
                          {(entry.packetsOrig || entry.packetsReply) ? (
                            <span className="opacity-80">
                              · ↑{entry.packetsOrig || 0}p/{formatBytes(entry.bytesOrig || 0)} ↓
                              {entry.packetsReply || 0}p/{formatBytes(entry.bytesReply || 0)}
                            </span>
                          ) : null}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 text-right align-top font-mono text-[11.5px] tabular-nums">
                        <div
                          className={
                            entry.timeout <= 15
                              ? 'font-semibold text-amber-400'
                              : 'text-[var(--text-primary)]'
                          }
                        >
                          {fmtTTL(entry.timeout)}
                        </div>
                        <div style={{ color: 'var(--text-muted)' }} className="mt-0.5 text-[10.5px]">
                          {entry.mark && entry.mark !== '0' ? `mark=${entry.mark}` : ''}
                          {entry.zone ? ` zone=${entry.zone}` : ''}
                        </div>
                      </td>

                      {canEdit && (
                        <td className="px-3 py-2.5 text-right align-top">
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              disabled={busy || !data?.toolAvailable}
                              title={
                                data?.toolAvailable
                                  ? L('修改记录（TTL / Mark / 状态 / 重建 NAT）', 'Edit entry (TTL / Mark / State / Rebuild NAT)')
                                  : L('需要宿主机安装 conntrack 工具', 'Requires conntrack CLI on host')
                              }
                              onClick={() => openEditModal(entry)}
                              className="rounded p-1.5 text-[var(--text-muted)] hover:bg-sky-500/15 hover:text-sky-400 disabled:opacity-40"
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={busy || !data?.toolAvailable}
                              title={
                                data?.toolAvailable
                                  ? L('删除此条 conntrack 记录', 'Delete this conntrack entry')
                                  : L('需要宿主机安装 conntrack 工具', 'Requires conntrack CLI on host')
                              }
                              onClick={() => void handleDeleteEntries([entry])}
                              className="rounded p-1.5 text-[var(--text-muted)] hover:bg-rose-500/15 hover:text-rose-400 disabled:opacity-40"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>

                    {isExpanded && (
                      <tr style={{ backgroundColor: 'var(--bg-surface-subtle)' }}>
                        <td colSpan={canEdit ? 6 : 5} className="px-5 py-2.5">
                          <div style={{ color: 'var(--text-muted)' }} className="mb-1 text-[11px] font-medium">
                            {L('链路摘要', 'Link Summary')}:{' '}
                            <span style={{ color: 'var(--text-primary)' }} className="font-mono">
                              {entry.linkSummary}
                            </span>
                          </div>
                          <pre
                            style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}
                            className="overflow-x-auto rounded-lg px-3 py-2 font-mono text-[11px] leading-relaxed"
                          >
                            {entry.rawLine}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}

              {!loading && filteredEntries.length === 0 && (
                <tr>
                  <td
                    colSpan={canEdit ? 6 : 5}
                    style={{ color: 'var(--text-muted)' }}
                    className="px-4 py-10 text-center text-[13px]"
                  >
                    {keyword || quickFilter !== 'all'
                      ? L('当前筛选条件下没有匹配的 conntrack 记录', 'No conntrack entries match the current filter')
                      : dockerOnly
                      ? L(
                          '暂未检测到 Docker 相关 conntrack 记录（可切换右上角「全部宿主机」查看完整内核表）',
                          'No Docker-related conntrack entries found (switch to "All Host" above to view the full table)'
                        )
                      : L('当前内核 conntrack 表为空或无权读取', 'Conntrack table is empty or unreadable')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Edit / Replace Modal */}
      {editTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
          <div
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
            }}
            className="w-full max-w-xl rounded-xl border shadow-2xl"
          >
            <div
              style={{ borderColor: 'var(--border-subtle)' }}
              className="flex items-center justify-between border-b px-5 py-3.5"
            >
              <div>
                <h3 style={{ color: 'var(--text-primary)' }} className="text-[14px] font-semibold">
                  {L('修改 Conntrack 连接追踪记录', 'Modify Conntrack Entry')}
                </h3>
                <div style={{ color: 'var(--text-muted)' }} className="mt-0.5 font-mono text-[11.5px]">
                  {editTarget.protocol.toUpperCase()} · {fmtEp(editTarget.origSrc, editTarget.origSport)} →{' '}
                  {fmtEp(editTarget.origDst, editTarget.origDport)}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setEditTarget(null)}
                className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={(ev) => void handleEditSubmit(ev)} className="space-y-4 p-5">
              {/* Mode switcher */}
              <div
                style={{
                  backgroundColor: 'var(--bg-surface-subtle)',
                  borderColor: 'var(--border-subtle)',
                }}
                className="grid grid-cols-2 gap-1 rounded-lg border p-1 text-[12px]"
              >
                <button
                  type="button"
                  onClick={() => setEditMode('update')}
                  className={`rounded-md px-3 py-1.5 font-medium transition ${
                    editMode === 'update'
                      ? 'bg-sky-600 text-white'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {L('原位修改 (conntrack -U)', 'In-Place Update (conntrack -U)')}
                </button>
                <button
                  type="button"
                  onClick={() => setEditMode('replace')}
                  className={`rounded-md px-3 py-1.5 font-medium transition ${
                    editMode === 'replace'
                      ? 'bg-amber-600 text-white'
                      : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {L('重建 NAT 映射 (-D && -I)', 'Rebuild NAT Mapping (-D && -I)')}
                </button>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                    {L('超时时间 Timeout (秒)', 'Timeout (seconds)')}
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={864000}
                    value={editTimeout}
                    onChange={(e) => setEditTimeout(e.target.value)}
                    placeholder="120"
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                  />
                  <div className="mt-1 flex gap-1.5 text-[10.5px]">
                    {[5, 30, 120, 3600].map((v) => (
                      <button
                        key={v}
                        type="button"
                        onClick={() => setEditTimeout(String(v))}
                        style={{
                          backgroundColor: 'var(--bg-surface-subtle)',
                          color: 'var(--text-muted)',
                        }}
                        className="rounded px-1.5 py-0.5 font-mono hover:text-sky-400"
                      >
                        {v}s
                      </button>
                    ))}
                  </div>
                </div>

                <div>
                  <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                    {L('连接标记 Mark (十进制或 0x 十六进制)', 'Connmark (dec or 0x hex)')}
                  </label>
                  <input
                    value={editMark}
                    onChange={(e) => setEditMark(e.target.value)}
                    placeholder="0 / 0x1"
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                  />
                </div>

                {editTarget.protocol === 'tcp' && (
                  <div>
                    <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                      {L('TCP 状态 (--state)', 'TCP State (--state)')}
                    </label>
                    <select
                      value={editState}
                      onChange={(e) => setEditState(e.target.value)}
                      className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                    >
                      {TCP_STATE_OPTIONS.map((st) => (
                        <option key={st} value={st}>
                          {st || L('(保持不变)', '(unchanged)')}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div>
                  <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                    {L('状态位 Status (-u)', 'Status Bit (-u)')}
                  </label>
                  <select
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value)}
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                  >
                    {STATUS_FLAG_OPTIONS.map((st) => (
                      <option key={st} value={st}>
                        {st || L('(保持不变)', '(unchanged)')}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {editMode === 'replace' && (
                <div
                  style={{
                    backgroundColor: 'var(--bg-surface-subtle)',
                    borderColor: 'var(--border-subtle)',
                  }}
                  className="space-y-3 rounded-lg border p-3.5"
                >
                  <div className="text-[12px] font-medium text-amber-400">
                    {L(
                      '重建模式将先删除原记录再插入新 NAT 映射，适用于容器重启换 IP 后手动修正目标容器地址。',
                      'Replace mode deletes the old entry and inserts a new NAT mapping (useful to redirect a stuck flow to a restarted container IP).'
                    )}
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                        {L('目标 DNAT (--dst-nat, IP 或 IP:Port)', 'Dst NAT (--dst-nat, IP or IP:Port)')}
                      </label>
                      <input
                        value={editNewDstNat}
                        onChange={(e) => setEditNewDstNat(e.target.value)}
                        placeholder="172.17.0.5:80"
                        className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                      />
                    </div>
                    <div>
                      <label style={{ color: 'var(--text-secondary)' }} className="mb-1 block text-[12px] font-medium">
                        {L('源 SNAT (--src-nat, 可选)', 'Src NAT (--src-nat, optional)')}
                      </label>
                      <input
                        value={editNewSrcNat}
                        onChange={(e) => setEditNewSrcNat(e.target.value)}
                        placeholder="192.168.1.10"
                        className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-[13px]"
                      />
                    </div>
                  </div>
                  {data && data.containers.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span style={{ color: 'var(--text-muted)' }} className="text-[11px]">
                        {L('填入存活容器 IP:', 'Pick active container IP:')}
                      </span>
                      {data.containers.slice(0, 8).map((c) =>
                        c.ips[0] ? (
                          <button
                            key={c.id + c.name}
                            type="button"
                            onClick={() => {
                              const port = editTarget.replySport || editTarget.origDport;
                              setEditNewDstNat(port ? `${c.ips[0]}:${port}` : c.ips[0]);
                            }}
                            style={{
                              backgroundColor: 'var(--bg-elevated)',
                              borderColor: 'var(--border-subtle)',
                              color: 'var(--text-secondary)',
                            }}
                            className="rounded border px-2 py-0.5 font-mono text-[10.5px] hover:border-sky-500/50 hover:text-sky-400"
                          >
                            {c.name} ({c.ips[0]})
                          </button>
                        ) : null
                      )}
                    </div>
                  )}
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setEditTarget(null)}
                  style={{
                    backgroundColor: 'var(--bg-elevated)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-secondary)',
                  }}
                  className="rounded-lg border px-3.5 py-1.5 text-[12.5px] font-medium"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button
                  type="submit"
                  disabled={editSubmitting}
                  className={`rounded-lg px-4 py-1.5 text-[12.5px] font-semibold text-white disabled:opacity-50 ${
                    editMode === 'replace'
                      ? 'bg-amber-600 hover:bg-amber-500'
                      : 'bg-sky-600 hover:bg-sky-500'
                  }`}
                >
                  {editSubmitting
                    ? L('执行中...', 'Applying...')
                    : editMode === 'replace'
                    ? L('删除并重建记录', 'Delete & Recreate')
                    : L('保存修改', 'Save Changes')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
