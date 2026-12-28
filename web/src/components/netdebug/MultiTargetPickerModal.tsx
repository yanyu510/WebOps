import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Box,
  Check,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Server,
  Trash2,
  X,
  AlertTriangle,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type { NetDebugBatchHostTarget } from '../../types';

export interface MultiCapturePaneSpec {
  paneId: string;
  hostId: string;
  hostName: string;
  hostAddr: string;
  interface: string;
  interfaces: string[];
  containerName?: string;
  containerRuntime?: string;
  bpf: string;
  useSudo: boolean;
}

interface Props {
  open: boolean;
  onClose: () => void;
  existingPanes: MultiCapturePaneSpec[];
  onConfirm: (panes: MultiCapturePaneSpec[], startNow: boolean) => void;
}

function targetKey(hostId: string, containerName?: string): string {
  return `${hostId}::${containerName || '__host__'}`;
}

export const MultiTargetPickerModal: React.FC<Props> = ({
  open,
  onClose,
  existingPanes,
  onConfirm,
}) => {
  const { L } = useI18n();
  const [loading, setLoading] = useState(false);
  const [hostTargets, setHostTargets] = useState<NetDebugBatchHostTarget[]>([]);
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<MultiCapturePaneSpec[]>([]);

  const loadTargets = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.post<{ targets: NetDebugBatchHostTarget[] }>('/api/netdebug/batch-targets', {});
      setHostTargets(res.targets || []);
    } catch (e: any) {
      toast.error(e?.message || L('加载主机与容器列表失败', 'Failed to probe hosts and containers'));
    } finally {
      setLoading(false);
    }
  }, [L]);

  useEffect(() => {
    if (!open) return;
    setSelected(existingPanes);
    if (hostTargets.length === 0) {
      void loadTargets();
    }
  }, [open]);

  const selectedKeySet = useMemo(() => {
    const s = new Set<string>();
    for (const p of selected) {
      s.add(targetKey(p.hostId, p.containerName));
    }
    return s;
  }, [selected]);

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return hostTargets;
    return hostTargets.filter((h) => {
      if (h.hostName.toLowerCase().includes(q) || h.hostAddr.toLowerCase().includes(q)) return true;
      return (h.containers || []).some(
        (c) => c.name.toLowerCase().includes(q) || c.image.toLowerCase().includes(q)
      );
    });
  }, [hostTargets, search]);

  if (!open) return null;

  const toggleTarget = (
    host: NetDebugBatchHostTarget,
    container?: { name: string; runtime: string }
  ) => {
    const key = targetKey(host.hostId, container?.name);
    if (selectedKeySet.has(key)) {
      setSelected((prev) => prev.filter((p) => targetKey(p.hostId, p.containerName) !== key));
      return;
    }
    if (selected.length >= 9) {
      toast.error(L('最多同时选择 9 个分屏抓包目标', 'Maximum 9 split-pane capture targets allowed'));
      return;
    }
    const pane: MultiCapturePaneSpec = {
      paneId: `cap-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      hostId: host.hostId,
      hostName: host.hostName,
      hostAddr: host.hostAddr,
      interface: container ? 'any' : host.interfaces?.[0] || 'any',
      interfaces: host.interfaces?.length ? host.interfaces : ['any'],
      containerName: container?.name,
      containerRuntime: container?.runtime,
      bpf: '',
      useSudo: host.defaultUseSudo,
    };
    setSelected((prev) => [...prev, pane]);
  };

  const selectAllContainersOnHost = (host: NetDebugBatchHostTarget) => {
    const next = [...selected];
    const existingKeys = new Set(next.map((p) => targetKey(p.hostId, p.containerName)));
    for (const c of host.containers || []) {
      const k = targetKey(host.hostId, c.name);
      if (existingKeys.has(k)) continue;
      if (next.length >= 9) {
        toast.info(L('已达到 9 个目标上限', 'Reached 9-target limit'));
        break;
      }
      next.push({
        paneId: `cap-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        hostId: host.hostId,
        hostName: host.hostName,
        hostAddr: host.hostAddr,
        interface: 'any',
        interfaces: host.interfaces?.length ? host.interfaces : ['any'],
        containerName: c.name,
        containerRuntime: c.runtime,
        bpf: '',
        useSudo: host.defaultUseSudo,
      });
      existingKeys.add(k);
    }
    setSelected(next);
  };

  const updateSelected = (paneId: string, patch: Partial<MultiCapturePaneSpec>) => {
    setSelected((prev) => prev.map((p) => (p.paneId === paneId ? { ...p, ...patch } : p)));
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]">
      <div className="ops-card flex max-h-[88vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div>
            <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
              {L('选择多主机 / 多容器分屏抓包目标', 'Select Multi-Host & Container Capture Targets')}
            </h2>
            <p className="text-[12px] text-[var(--text-muted)]">
              {L(
                '支持跨主机、同主机多 Docker/Podman 容器任意混选（最多 9 个窗口），可为每个窗口单独设置网卡与 BPF 过滤',
                'Mix any combination of hosts and Docker/Podman containers (up to 9 panes) with optional per-pane interface and BPF overrides'
              )}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadTargets()}
              disabled={loading}
              className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-[12.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              {L('刷新主机与容器', 'Refresh targets')}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Body: Left host/container tree + Right selected queue */}
        <div className="grid min-h-0 flex-1 grid-cols-1 divide-y divide-[var(--border-subtle)] overflow-hidden lg:grid-cols-12 lg:divide-x lg:divide-y-0">
          {/* Left: Host & Container Picker */}
          <div className="flex min-h-0 flex-col overflow-hidden p-4 lg:col-span-7">
            <div className="relative mb-3">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={L('搜索主机名、IP、容器名或镜像...', 'Filter hosts, IPs, container names, or images...')}
                className="ops-input w-full rounded-lg py-1.5 pl-8 pr-3 text-[12.5px]"
              />
            </div>

            <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto pr-1">
              {loading && hostTargets.length === 0 ? (
                <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {L('正在并发探测在线主机网卡与容器...', 'Concurrently probing hosts, interfaces, and containers...')}
                </div>
              ) : filteredHosts.length === 0 ? (
                <div className="py-12 text-center text-[13px] text-[var(--text-muted)]">
                  {L('未找到匹配主机', 'No matching hosts found')}
                </div>
              ) : (
                filteredHosts.map((h) => {
                  const hostChecked = selectedKeySet.has(targetKey(h.hostId));
                  const disabled = !!h.error || h.captureEngine === 'none';
                  return (
                    <div
                      key={h.hostId}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <button
                          type="button"
                          disabled={disabled}
                          onClick={() => toggleTarget(h)}
                          className="flex items-center gap-2 text-left disabled:opacity-50"
                        >
                          <span
                            className={`flex h-4 w-4 shrink-0 items-center justify-center rounded border ${
                              hostChecked
                                ? 'border-[var(--accent)] bg-[var(--accent)] text-white'
                                : 'border-[var(--border-strong)] bg-[var(--bg-surface)]'
                            }`}
                          >
                            {hostChecked && <Check className="h-3 w-3" />}
                          </span>
                          <Server className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                          <span className="text-[13px] font-semibold text-[var(--text-primary)]">{h.hostName}</span>
                          <span className="font-mono text-[12px] text-[var(--text-muted)]">({h.hostAddr})</span>
                        </button>

                        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          {h.captureEngine && (
                            <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[var(--text-secondary)]">
                              {h.captureEngine}
                            </span>
                          )}
                          {h.sudoError && (
                            <span
                              title={h.sudoError}
                              className="flex items-center gap-1 rounded bg-[var(--status-warn-soft)] px-1.5 py-0.5 text-[var(--status-warn-text)]"
                            >
                              <AlertTriangle className="h-3 w-3" />
                              sudo
                            </span>
                          )}
                          {(h.containers?.length || 0) > 1 && !disabled && (
                            <button
                              type="button"
                              onClick={() => selectAllContainersOnHost(h)}
                              className="rounded border border-[var(--border-subtle)] px-1.5 py-0.5 text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
                            >
                              {L(`全选 ${h.containers.length} 容器`, `All ${h.containers.length} containers`)}
                            </button>
                          )}
                        </div>
                      </div>

                      {h.error && (
                        <div className="mt-1.5 font-mono text-[11.5px] text-[var(--status-danger-text)]">
                          {h.error}
                        </div>
                      )}

                      {!h.error && (h.containers?.length || 0) > 0 && (
                        <div className="mt-2.5 grid grid-cols-1 gap-1.5 border-t border-[var(--border-subtle)]/70 pt-2 sm:grid-cols-2">
                          {h.containers.map((c) => {
                            const cChecked = selectedKeySet.has(targetKey(h.hostId, c.name));
                            return (
                              <button
                                key={`${c.runtime}-${c.id}`}
                                type="button"
                                disabled={disabled}
                                onClick={() => toggleTarget(h, { name: c.name, runtime: c.runtime })}
                                className={`flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-left transition-colors ${
                                  cChecked
                                    ? 'border-[var(--accent-border)] bg-[var(--accent-soft)]'
                                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)]'
                                }`}
                              >
                                <span
                                  className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded border ${
                                    cChecked
                                      ? 'border-[var(--accent)] bg-[var(--accent)] text-white'
                                      : 'border-[var(--border-strong)]'
                                  }`}
                                >
                                  {cChecked && <Check className="h-2.5 w-2.5" />}
                                </span>
                                <Box className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                                <div className="min-w-0 flex-1">
                                  <div className="truncate font-mono text-[12px] font-medium text-[var(--text-primary)]">
                                    {c.name}
                                  </div>
                                  <div className="truncate font-mono text-[10.5px] text-[var(--text-muted)]">
                                    {c.runtime} · {c.image}
                                  </div>
                                </div>
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Right: Selected Panes Configuration */}
          <div className="flex min-h-0 flex-col overflow-hidden bg-[var(--bg-surface-subtle)]/40 p-4 lg:col-span-5">
            <div className="mb-2.5 flex items-center justify-between">
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                {L(`已选分屏窗口 (${selected.length}/9)`, `Selected Panes (${selected.length}/9)`)}
              </span>
              {selected.length > 0 && (
                <button
                  type="button"
                  onClick={() => setSelected([])}
                  className="text-[12px] text-[var(--text-muted)] hover:text-[var(--status-danger-text)]"
                >
                  {L('清空', 'Clear')}
                </button>
              )}
            </div>

            <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-1">
              {selected.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[var(--border-subtle)] py-12 text-center text-[12.5px] text-[var(--text-muted)]">
                  {L('请从左侧勾选至少 1 台主机或容器', 'Check one or more hosts / containers on the left')}
                </div>
              ) : (
                selected.map((p, idx) => (
                  <div
                    key={p.paneId}
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5 text-[12.5px]">
                        <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--accent-text)]">
                          #{idx + 1}
                        </span>
                        {p.containerName ? (
                          <Box className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                        ) : (
                          <Server className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
                        )}
                        <span className="truncate font-semibold text-[var(--text-primary)]">
                          {p.hostName}
                          {p.containerName ? ` / ${p.containerName}` : ''}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelected((prev) => prev.filter((x) => x.paneId !== p.paneId))}
                        className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--status-danger-text)]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>

                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <select
                        value={p.interface}
                        onChange={(e) => updateSelected(p.paneId, { interface: e.target.value })}
                        className="ops-input w-24 rounded px-1.5 py-1 font-mono text-[11.5px]"
                        title={L('抓包网卡', 'Interface')}
                      >
                        {(p.containerName ? ['any', 'eth0', 'lo'] : p.interfaces).map((ifc) => (
                          <option key={ifc} value={ifc}>
                            {ifc}
                          </option>
                        ))}
                      </select>
                      <input
                        value={p.bpf}
                        onChange={(e) => updateSelected(p.paneId, { bpf: e.target.value })}
                        placeholder={L('独立 BPF（留空继承全局）', 'Per-pane BPF (optional)')}
                        className="ops-input min-w-[120px] flex-1 rounded px-2 py-1 font-mono text-[11.5px]"
                      />
                      <label className="flex cursor-pointer items-center gap-1 text-[11.5px] text-[var(--text-secondary)]">
                        <input
                          type="checkbox"
                          checked={p.useSudo}
                          onChange={(e) => updateSelected(p.paneId, { useSudo: e.target.checked })}
                          className="accent-[var(--accent)]"
                        />
                        sudo
                      </label>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-subtle)] px-5 py-3">
          <span className="text-[12px] text-[var(--text-muted)]">
            {L(
              '提示：跨主机抓包默认并行启动以对齐时间窗口；容器抓包使用 Go 原生 SYS_SETNS，无需宿主机安装 nsenter',
              'Tip: captures start in parallel to align timestamps; container netns capture uses native Go SYS_SETNS without requiring nsenter'
            )}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-[var(--border-subtle)] px-3.5 py-1.5 text-[13px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
            >
              {L('取消', 'Cancel')}
            </button>
            <button
              type="button"
              disabled={selected.length === 0}
              onClick={() => onConfirm(selected, false)}
              className="rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3.5 py-1.5 text-[13px] font-medium text-[var(--accent-text)] disabled:opacity-50"
            >
              {L('加入分屏（暂不启动）', 'Add panes')}
            </button>
            <button
              type="button"
              disabled={selected.length === 0}
              onClick={() => onConfirm(selected, true)}
              className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {L(`确认并立即全部抓包 (${selected.length})`, `Apply & Start All (${selected.length})`)}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
