import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Container,
  Folder,
  Loader2,
  Network,
  Pause,
  Play,
  RefreshCw,
  RotateCw,
  ScrollText,
  Search,
  Server,
  Square,
  Terminal as TerminalIcon,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import { ContainerDetailPanel, type ContainerDetailTab } from '../components/docker/ContainerDetailPanel';
import { DockerNetworkTab } from '../components/docker/DockerNetworkTab';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type {
  DockerContainerActionResponse,
  DockerContainerStatsItem,
  DockerContainerSummary,
  DockerOverview,
} from '../types';
import { formatBytes } from '../utils/format';

const DOCKER_SUDO_KEY = 'webops_docker_use_sudo_by_host';

function loadSudoMap(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(DOCKER_SUDO_KEY);
    if (raw) return JSON.parse(raw);
  } catch {
    // ignore
  }
  return {};
}

export const DockerPage: React.FC = () => {
  const { L } = useI18n();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { hosts, user, openDockerTerminal } = useAppStore();
  const canEdit = user?.role === 'admin' || user?.role === 'operator';

  const [hostId, setHostId] = useState<string>(() => searchParams.get('hostId') || '');
  const pendingContainerRef = useRef<string | null>(searchParams.get('container'));
  const pendingTabRef = useRef<ContainerDetailTab | null>(
    (searchParams.get('tab') as ContainerDetailTab | null) || null
  );
  const [sudoMap, setSudoMap] = useState<Record<string, boolean>>(loadSudoMap);
  const [mainTab, setMainTab] = useState<'containers' | 'networks'>('containers');

  const [overview, setOverview] = useState<DockerOverview | null>(null);
  const [statsMap, setStatsMap] = useState<Record<string, DockerContainerStatsItem>>({});
  const [loading, setLoading] = useState(false);
  const [loadingStats, setLoadingStats] = useState(false);
  const [autoStats, setAutoStats] = useState(true);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  // Filters & selection
  const [stateFilter, setStateFilter] = useState<'all' | 'running' | 'stopped' | 'unhealthy'>('all');
  const [projectFilter, setProjectFilter] = useState('');
  const [keyword, setKeyword] = useState('');
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});

  // Selected container detail drawer
  const [activeContainerId, setActiveContainerId] = useState<string | null>(null);
  const [activeDetailTab, setActiveDetailTab] = useState<ContainerDetailTab>('overview');

  // Consume deep-link query params (e.g. /docker?hostId=...&container=nginx)
  useEffect(() => {
    const qHost = searchParams.get('hostId');
    const qCtr = searchParams.get('container');
    const qTab = searchParams.get('tab') as ContainerDetailTab | null;
    if (!qHost && !qCtr && !qTab) return;
    if (qHost && hosts.some((h) => h.id === qHost)) {
      setHostId(qHost);
    }
    if (qCtr) {
      pendingContainerRef.current = qCtr;
      setMainTab('containers');
    }
    if (qTab) {
      pendingTabRef.current = qTab;
    }
    setSearchParams({}, { replace: true });
  }, [searchParams, hosts, setSearchParams]);

  // Auto-open deep-linked container once overview finishes loading
  useEffect(() => {
    const wanted = pendingContainerRef.current?.trim();
    if (!wanted || !overview?.containers?.length) return;
    const lower = wanted.toLowerCase();
    const matched = overview.containers.find(
      (c) =>
        c.name.toLowerCase() === lower ||
        c.id.toLowerCase() === lower ||
        c.id.toLowerCase().startsWith(lower)
    );
    if (matched) {
      setActiveDetailTab(pendingTabRef.current || 'overview');
      setActiveContainerId(matched.id);
      pendingContainerRef.current = null;
      pendingTabRef.current = null;
    }
  }, [overview]);

  // Auto-select first online host
  useEffect(() => {
    if (!hostId && hosts.length > 0) {
      const online = hosts.find((h) => h.status === 'online') || hosts[0];
      setHostId(online.id);
    }
  }, [hosts, hostId]);

  const currentHost = useMemo(() => hosts.find((h) => h.id === hostId) || null, [hosts, hostId]);

  const useSudo = useMemo(() => {
    if (!hostId) return false;
    if (hostId in sudoMap) return sudoMap[hostId];
    return currentHost ? currentHost.username !== 'root' : false;
  }, [hostId, sudoMap, currentHost]);

  const toggleUseSudo = () => {
    if (!hostId) return;
    const next = { ...sudoMap, [hostId]: !useSudo };
    setSudoMap(next);
    try {
      localStorage.setItem(DOCKER_SUDO_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  const fetchStats = useCallback(
    async (hid: string, sudo: boolean) => {
      if (!hid) return;
      setLoadingStats(true);
      try {
        const res = await api.get<{ items: DockerContainerStatsItem[] }>(
          `/api/docker/${hid}/stats?useSudo=${sudo ? '1' : '0'}`
        );
        const m: Record<string, DockerContainerStatsItem> = {};
        for (const it of res.items || []) {
          m[it.id] = it;
          if (it.name) m[it.name] = it;
        }
        setStatsMap(m);
      } catch {
        // ignore transient stats failure
      } finally {
        setLoadingStats(false);
      }
    },
    []
  );

  const loadOverview = useCallback(
    async (withStats = true) => {
      if (!hostId) return;
      setLoading(true);
      setErrMsg('');
      try {
        const ov = await api.get<DockerOverview>(
          `/api/docker/${hostId}/overview?useSudo=${useSudo ? '1' : '0'}`
        );
        setOverview(ov);
        setSelectedIds({});
        if (withStats && ov.running && ov.containersRunning > 0) {
          void fetchStats(hostId, useSudo);
        } else if (!ov.running) {
          setStatsMap({});
        }
      } catch (e: any) {
        setErrMsg(e?.message || L('加载 Docker 状态失败', 'Failed to load Docker overview'));
      } finally {
        setLoading(false);
      }
    },
    [hostId, useSudo, fetchStats, L]
  );

  useEffect(() => {
    setActiveContainerId(null);
    setProjectFilter('');
    void loadOverview(true);
  }, [hostId, useSudo]); // eslint-disable-line react-hooks/exhaustive-deps

  // Optional 5s live stats auto-refresh for running containers
  useEffect(() => {
    if (!autoStats || !hostId || !overview?.running || overview.containersRunning === 0 || mainTab !== 'containers') {
      return;
    }
    const timer = window.setInterval(() => {
      void fetchStats(hostId, useSudo);
    }, 6000);
    return () => window.clearInterval(timer);
  }, [autoStats, hostId, useSudo, overview?.running, overview?.containersRunning, mainTab, fetchStats]);

  const composeProjects = useMemo(() => {
    const s = new Set<string>();
    for (const c of overview?.containers || []) {
      if (c.composeProject) s.add(c.composeProject);
    }
    return Array.from(s).sort();
  }, [overview]);

  const filteredContainers = useMemo(() => {
    const list = overview?.containers || [];
    const q = keyword.trim().toLowerCase();
    return list.filter((c) => {
      if (stateFilter === 'running' && c.state !== 'running') return false;
      if (stateFilter === 'stopped' && c.state === 'running') return false;
      if (stateFilter === 'unhealthy' && c.health !== 'unhealthy') return false;
      if (projectFilter && c.composeProject !== projectFilter) return false;
      if (!q) return true;
      const hay = [
        c.id,
        c.name,
        c.image,
        c.state,
        c.status,
        c.ports,
        c.composeProject,
        ...(c.networks || []),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [overview, stateFilter, projectFilter, keyword]);

  const selectedList = useMemo(
    () => filteredContainers.filter((c) => selectedIds[c.id]),
    [filteredContainers, selectedIds]
  );

  const allSelected = filteredContainers.length > 0 && filteredContainers.every((c) => selectedIds[c.id]);

  const activeContainer = useMemo(
    () => (overview?.containers || []).find((c) => c.id === activeContainerId) || null,
    [overview, activeContainerId]
  );

  const executeAction = async (
    action: string,
    ids: string[],
    opts?: { force?: boolean; removeVolumes?: boolean; skipConfirm?: boolean }
  ) => {
    if (!hostId || ids.length === 0) return;
    if (!opts?.skipConfirm && (action === 'remove' || action === 'kill' || (action === 'stop' && ids.length > 1))) {
      const ok = await confirmDialog({
        title:
          action === 'remove'
            ? L(`删除 ${ids.length} 个容器？`, `Remove ${ids.length} Container(s)?`)
            : action === 'kill'
            ? L(`强制终止 ${ids.length} 个容器？`, `Kill ${ids.length} Container(s)?`)
            : L(`批量停止 ${ids.length} 个容器？`, `Stop ${ids.length} Container(s)?`),
        message:
          action === 'remove'
            ? L('将移除所选容器（运行中的容器将强制停止后删除）。数据卷内容不受影响。', 'Selected containers will be removed (running containers will be force-removed). Named volumes are preserved.')
            : L('确认对所选容器执行该操作？', 'Proceed with this operation on selected containers?'),
        confirmText: L('确认执行', 'Confirm'),
        danger: action === 'remove' || action === 'kill',
      });
      if (!ok) return;
    }

    setBusy(true);
    try {
      const res = await api.post<DockerContainerActionResponse>(`/api/docker/${hostId}/containers/action`, {
        ids,
        action,
        force: opts?.force ?? action === 'remove',
        removeVolumes: opts?.removeVolumes ?? false,
        useSudo,
      });
      if (res.failed > 0) {
        const errs = res.results
          .filter((r) => !r.success)
          .map((r) => `${r.id}: ${r.error}`)
          .join('; ');
        toast.warning(L(`成功 ${res.success} 个，失败 ${res.failed} 个：${errs}`, `Succeeded ${res.success}, failed ${res.failed}: ${errs}`));
      } else {
        toast.success(L(`已执行 ${action}（${res.success} 个容器）`, `Executed ${action} (${res.success} container(s))`));
      }
      if (action === 'remove' && activeContainerId && ids.includes(activeContainerId)) {
        setActiveContainerId(null);
      }
      await loadOverview(true);
    } catch (e: any) {
      toast.error(e?.message || L('操作失败', 'Action failed'));
    } finally {
      setBusy(false);
    }
  };

  const handleOpenInMainTerminal = (containerId: string, containerName: string, shell = 'auto', execUser = '') => {
    if (!currentHost) return;
    openDockerTerminal(currentHost, containerId, containerName, {
      shell,
      user: execUser,
      useSudo,
    });
    navigate('/terminal');
  };

  const openDetail = (c: DockerContainerSummary, tab: ContainerDetailTab) => {
    setActiveContainerId(c.id);
    setActiveDetailTab(tab);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4 md:p-5">
      {/* Page Header & Host Switcher */}
      <div className="ops-card flex flex-wrap items-center justify-between gap-3 rounded-xl px-4 py-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <Container className="h-5 w-5 text-[var(--accent-text)]" />
            <h1 className="text-[16px] font-semibold text-[var(--text-primary)]">
              {L('Docker 容器管理', 'Docker Studio')}
            </h1>
          </div>

          <div className="flex items-center gap-1.5">
            <Server className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            <select
              value={hostId}
              onChange={(e) => setHostId(e.target.value)}
              className="ops-input max-w-[240px] rounded-lg px-2.5 py-1.5 text-[13px] font-medium"
            >
              {hosts.length === 0 && <option value="">{L('暂无纳管主机', 'No hosts')}</option>}
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name} ({h.host}) {h.status === 'online' ? '' : '[offline]'}
                </option>
              ))}
            </select>
          </div>

          <label
            className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[12px] text-[var(--text-secondary)]"
            title={L('非 root SSH 用户且未加入 docker 组时开启 sudo', 'Use sudo when SSH user is non-root and not in docker group')}
          >
            <input type="checkbox" checked={useSudo} onChange={toggleUseSudo} className="accent-[var(--accent)]" />
            sudo
          </label>

          {overview?.running && (
            <div className="hidden flex-wrap items-center gap-2 font-mono text-[11.5px] text-[var(--text-muted)] xl:flex">
              <span className="rounded-md bg-[var(--bg-surface-subtle)] px-2 py-0.5">
                v{overview.engineVersion}
              </span>
              <span className="rounded-md bg-[var(--status-ok-soft)] px-2 py-0.5 text-[var(--status-ok-text)]">
                {L(`运行 ${overview.containersRunning}`, `Running ${overview.containersRunning}`)}
              </span>
              <span className="rounded-md bg-[var(--bg-surface-subtle)] px-2 py-0.5">
                {L(`停止 ${overview.containersStopped}`, `Stopped ${overview.containersStopped}`)}
              </span>
              {overview.containersUnhealthy > 0 && (
                <span className="rounded-md bg-[var(--status-danger-soft)] px-2 py-0.5 text-[var(--status-danger-text)]">
                  {L(`异常 ${overview.containersUnhealthy}`, `Unhealthy ${overview.containersUnhealthy}`)}
                </span>
              )}
              <span className="rounded-md bg-[var(--bg-surface-subtle)] px-2 py-0.5">
                {L(`网络 ${overview.networksCount}`, `Nets ${overview.networksCount}`)}
              </span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[12.5px]">
            <button
              type="button"
              onClick={() => setMainTab('containers')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1 font-medium transition ${
                mainTab === 'containers'
                  ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Container className="h-3.5 w-3.5" />
              {L('容器', 'Containers')}
              {overview ? ` (${overview.containersTotal})` : ''}
            </button>
            <button
              type="button"
              onClick={() => setMainTab('networks')}
              className={`flex items-center gap-1.5 rounded-md px-3 py-1 font-medium transition ${
                mainTab === 'networks'
                  ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Network className="h-3.5 w-3.5" />
              {L('网络', 'Networks')}
              {overview ? ` (${overview.networksCount})` : ''}
            </button>
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => void loadOverview(true)}
            className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--text-primary)] hover:border-[var(--accent-border)] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-[var(--accent-text)]' : ''}`} />
            {L('刷新', 'Refresh')}
          </button>
        </div>
      </div>

      {/* Error / Unavailable State */}
      {errMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-[13px] text-rose-400">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span className="break-all">{errMsg}</span>
        </div>
      )}

      {overview && !overview.running ? (
        <div className="ops-card flex flex-col items-center justify-center gap-2 rounded-xl py-16 text-center">
          <Container className="h-10 w-10 text-[var(--text-muted)] opacity-60" />
          <div className="text-[14.5px] font-semibold text-[var(--text-primary)]">
            {overview.available
              ? L('Docker 引擎未运行或当前用户无访问权限', 'Docker daemon is not running or permission denied')
              : L('目标主机未安装 Docker', 'Docker is not installed on this host')}
          </div>
          {overview.error && (
            <div className="max-w-xl rounded-lg bg-[var(--bg-code)] px-3 py-2 font-mono text-[12px] text-[var(--status-danger-text)]">
              {overview.error}
            </div>
          )}
          {overview.available && !useSudo && (
            <button
              type="button"
              onClick={toggleUseSudo}
              className="ops-btn-primary mt-2 rounded-lg px-4 py-1.5 text-[12.5px] font-medium"
            >
              {L('尝试开启 sudo 重新检测', 'Retry with sudo enabled')}
            </button>
          )}
        </div>
      ) : mainTab === 'networks' && hostId ? (
        <DockerNetworkTab
          hostId={hostId}
          useSudo={useSudo}
          canEdit={canEdit}
          containers={overview?.containers || []}
          onChanged={() => void loadOverview(false)}
        />
      ) : (
        /* CONTAINERS VIEW */
        <div className="ops-card flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl">
          {/* Filter & Batch Actions Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--border-subtle)] px-4 py-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'all', label: L(`全部 (${overview?.containersTotal ?? 0})`, `All (${overview?.containersTotal ?? 0})`) },
                  { id: 'running', label: L(`运行中 (${overview?.containersRunning ?? 0})`, `Running (${overview?.containersRunning ?? 0})`) },
                  { id: 'stopped', label: L(`已停止 (${overview?.containersStopped ?? 0})`, `Stopped (${overview?.containersStopped ?? 0})`) },
                  ...(overview && overview.containersUnhealthy > 0
                    ? [{ id: 'unhealthy' as const, label: L(`异常 (${overview.containersUnhealthy})`, `Unhealthy (${overview.containersUnhealthy})`) }]
                    : []),
                ] as { id: 'all' | 'running' | 'stopped' | 'unhealthy'; label: string }[]
              ).map((pill) => (
                <button
                  key={pill.id}
                  type="button"
                  onClick={() => setStateFilter(pill.id)}
                  className={`rounded-md px-2.5 py-1 text-[12px] font-medium transition ${
                    stateFilter === pill.id
                      ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                      : 'bg-[var(--bg-surface-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {pill.label}
                </button>
              ))}

              {composeProjects.length > 0 && (
                <select
                  value={projectFilter}
                  onChange={(e) => setProjectFilter(e.target.value)}
                  className="ops-input rounded-md px-2 py-1 text-[12px]"
                >
                  <option value="">{L('全部 Compose 项目', 'All Compose Projects')}</option>
                  {composeProjects.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {canEdit && selectedList.length > 0 && (
                <div className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)]/50 px-2 py-1 text-[12px]">
                  <span className="mr-1 font-medium text-[var(--accent-text)]">
                    {L(`已选 ${selectedList.length}`, `${selectedList.length} selected`)}
                  </span>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void executeAction('start', selectedList.map((c) => c.id))}
                    className="rounded px-2 py-0.5 text-emerald-400 hover:bg-emerald-500/15"
                  >
                    {L('启动', 'Start')}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void executeAction('restart', selectedList.map((c) => c.id))}
                    className="rounded px-2 py-0.5 text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
                  >
                    {L('重启', 'Restart')}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void executeAction('stop', selectedList.map((c) => c.id))}
                    className="rounded px-2 py-0.5 text-amber-400 hover:bg-amber-500/15"
                  >
                    {L('停止', 'Stop')}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void executeAction('remove', selectedList.map((c) => c.id), { force: true })}
                    className="rounded px-2 py-0.5 text-rose-400 hover:bg-rose-500/15"
                  >
                    {L('删除', 'Remove')}
                  </button>
                </div>
              )}

              <label
                className="flex cursor-pointer items-center gap-1.5 text-[12px] text-[var(--text-muted)]"
                title={L('每 6 秒自动刷新运行中容器的 CPU/内存占用', 'Auto-refresh live CPU/Memory stats every 6s')}
              >
                <input type="checkbox" checked={autoStats} onChange={(e) => setAutoStats(e.target.checked)} className="accent-[var(--accent)]" />
                <Activity className={`h-3.5 w-3.5 ${loadingStats ? 'text-[var(--accent-text)]' : ''}`} />
                {L('实时监控', 'Live Stats')}
              </label>

              <div className="relative flex items-center">
                <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
                <input
                  value={keyword}
                  onChange={(e) => setKeyword(e.target.value)}
                  placeholder={L('搜索容器名 / 镜像 / 端口 / 网络...', 'Search name, image, port, net...')}
                  className="ops-input w-56 rounded-lg py-1.5 pl-8 pr-3 text-[12.5px]"
                />
              </div>
            </div>
          </div>

          {/* Containers Table */}
          <div className="min-h-0 flex-1 overflow-auto">
            {loading && !overview ? (
              <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-[var(--text-muted)]">
                <Loader2 className="h-4 w-4 animate-spin" />
                {L('正在获取容器列表...', 'Loading containers...')}
              </div>
            ) : (
              <table className="w-full text-left text-[12.5px]">
                <thead className="ops-table-head sticky top-0 z-10 border-b text-[11.5px]">
                  <tr>
                    {canEdit && (
                      <th className="w-9 px-3 py-2.5 text-center">
                        <input
                          type="checkbox"
                          checked={allSelected}
                          onChange={() => {
                            if (allSelected) setSelectedIds({});
                            else {
                              const next: Record<string, boolean> = {};
                              for (const c of filteredContainers) next[c.id] = true;
                              setSelectedIds(next);
                            }
                          }}
                          className="h-3.5 w-3.5 accent-[var(--accent)]"
                        />
                      </th>
                    )}
                    <th className="px-3 py-2.5">{L('容器 / 镜像', 'Container / Image')}</th>
                    <th className="px-3 py-2.5">{L('状态', 'Status')}</th>
                    <th className="px-3 py-2.5">{L('CPU / 内存', 'CPU / Memory')}</th>
                    <th className="px-3 py-2.5">{L('端口与网络', 'Ports & Networks')}</th>
                    <th className="px-3 py-2.5 text-right">{L('快捷操作', 'Actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {filteredContainers.map((c) => {
                    const st = statsMap[c.id] || statsMap[c.name];
                    const isRun = c.state === 'running';
                    const isPaused = c.state === 'paused';
                    return (
                      <tr
                        key={c.id}
                        onClick={() => openDetail(c, 'overview')}
                        className="cursor-pointer transition-colors hover:bg-[var(--bg-surface-subtle)]"
                      >
                        {canEdit && (
                          <td
                            className="px-3 py-2.5 text-center"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <input
                              type="checkbox"
                              checked={!!selectedIds[c.id]}
                              onChange={(e) => setSelectedIds((prev) => ({ ...prev, [c.id]: e.target.checked }))}
                              className="h-3.5 w-3.5 accent-[var(--accent)]"
                            />
                          </td>
                        )}
                        <td className="px-3 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-[var(--text-primary)]">{c.name}</span>
                            <span className="font-mono text-[11px] text-[var(--text-faint)]">{c.id}</span>
                            {c.composeProject && (
                              <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-text)]">
                                {c.composeProject}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 max-w-[320px] truncate font-mono text-[11.5px] text-[var(--text-muted)]" title={c.image}>
                            {c.image}
                          </div>
                        </td>

                        <td className="px-3 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                                isRun
                                  ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                                  : isPaused
                                  ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                                  : c.state === 'restarting'
                                  ? 'bg-amber-500/15 text-amber-400'
                                  : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                              }`}
                            >
                              <span className="h-1.5 w-1.5 rounded-full bg-current" />
                              {c.state}
                            </span>
                            {c.health && (
                              <span
                                className={`rounded-full px-1.5 py-0.5 text-[10.5px] font-medium ${
                                  c.health === 'healthy'
                                    ? 'bg-emerald-500/15 text-emerald-400'
                                    : c.health === 'unhealthy'
                                    ? 'bg-rose-500/15 text-rose-400'
                                    : 'bg-amber-500/15 text-amber-400'
                                }`}
                              >
                                {c.health}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">{c.status}</div>
                        </td>

                        <td className="px-3 py-2.5 font-mono text-[11.5px]">
                          {isRun && st ? (
                            <div className="space-y-0.5">
                              <div className="flex items-center gap-2">
                                <span className={st.cpuPerc >= 80 ? 'font-semibold text-rose-400' : 'text-[var(--accent-text)]'}>
                                  CPU {st.cpuPerc.toFixed(1)}%
                                </span>
                                <span className="text-[var(--text-muted)]">·</span>
                                <span className={st.memPerc >= 85 ? 'font-semibold text-rose-400' : 'text-emerald-400'}>
                                  {formatBytes(st.memUsageBytes)} ({st.memPerc.toFixed(1)}%)
                                </span>
                              </div>
                              <div className="text-[10.5px] text-[var(--text-muted)]">
                                Net {st.netIoStr} · PIDs {st.pids}
                              </div>
                            </div>
                          ) : (
                            <span className="text-[var(--text-faint)]">—</span>
                          )}
                        </td>

                        <td className="px-3 py-2.5">
                          <div className="flex max-w-[260px] flex-wrap gap-1 font-mono text-[11px]">
                            {c.portBindings.slice(0, 3).map((p, idx) => (
                              <span
                                key={idx}
                                className="rounded bg-[var(--bg-surface-subtle)] px-1.5 py-0.5 text-[var(--text-secondary)]"
                              >
                                {p.hostPort ? `${p.hostPort}→${p.containerPort}` : p.containerPort}/{p.protocol}
                              </span>
                            ))}
                            {c.portBindings.length > 3 && (
                              <span className="text-[var(--text-muted)]">+{c.portBindings.length - 3}</span>
                            )}
                          </div>
                          {c.networks.length > 0 && (
                            <div className="mt-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                              {c.networks.join(', ')}
                            </div>
                          )}
                        </td>

                        <td
                          className="px-3 py-2.5 text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <div className="inline-flex items-center gap-1">
                            {canEdit && (
                              <>
                                {!isRun && !isPaused && (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => void executeAction('start', [c.id])}
                                    title={L('启动容器', 'Start')}
                                    className="rounded p-1.5 text-emerald-400 hover:bg-emerald-500/15 disabled:opacity-40"
                                  >
                                    <Play className="h-3.5 w-3.5" />
                                  </button>
                                )}
                                {isPaused && (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => void executeAction('unpause', [c.id])}
                                    title={L('恢复运行', 'Unpause')}
                                    className="rounded p-1.5 text-emerald-400 hover:bg-emerald-500/15 disabled:opacity-40"
                                  >
                                    <Play className="h-3.5 w-3.5" />
                                  </button>
                                )}
                                {isRun && (
                                  <>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => void executeAction('restart', [c.id])}
                                      title={L('重启容器', 'Restart')}
                                      className="rounded p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--accent-text)] disabled:opacity-40"
                                    >
                                      <RotateCw className="h-3.5 w-3.5" />
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => void executeAction('pause', [c.id])}
                                      title={L('暂停容器', 'Pause')}
                                      className="rounded p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-amber-400 disabled:opacity-40"
                                    >
                                      <Pause className="h-3.5 w-3.5" />
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => void executeAction('stop', [c.id])}
                                      title={L('停止容器', 'Stop')}
                                      className="rounded p-1.5 text-amber-400 hover:bg-amber-500/15 disabled:opacity-40"
                                    >
                                      <Square className="h-3 w-3 fill-current" />
                                    </button>
                                  </>
                                )}
                              </>
                            )}
                            <button
                              type="button"
                              onClick={() => openDetail(c, 'logs')}
                              title={L('实时日志', 'Live Logs')}
                              className="rounded p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                            >
                              <ScrollText className="h-3.5 w-3.5" />
                            </button>
                            {canEdit && (
                              <button
                                type="button"
                                onClick={() => openDetail(c, 'files')}
                                title={L('容器文件传输', 'Container Files')}
                                className="rounded p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                              >
                                <Folder className="h-3.5 w-3.5" />
                              </button>
                            )}
                            {canEdit && isRun && (
                              <button
                                type="button"
                                onClick={() => openDetail(c, 'terminal')}
                                title={L('连接容器终端 (Exec)', 'Connect Container Terminal')}
                                className="rounded p-1.5 text-[var(--accent-text)] hover:bg-[var(--accent-soft)]"
                              >
                                <TerminalIcon className="h-3.5 w-3.5" />
                              </button>
                            )}
                            {canEdit && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void executeAction('remove', [c.id], { force: true })}
                                title={L('删除容器', 'Remove Container')}
                                className="rounded p-1.5 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)] disabled:opacity-40"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {filteredContainers.length === 0 && !loading && (
                    <tr>
                      <td colSpan={canEdit ? 6 : 5} className="px-4 py-12 text-center text-[13px] text-[var(--text-muted)]">
                        {L('没有匹配的 Docker 容器', 'No matching Docker containers')}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* Container Detail Workspace Drawer */}
      {activeContainer && hostId && (
        <ContainerDetailPanel
          hostId={hostId}
          useSudo={useSudo}
          canEdit={canEdit}
          container={activeContainer}
          initialTab={activeDetailTab}
          onClose={() => setActiveContainerId(null)}
          onAction={async (act, cid) => {
            await executeAction(act, [cid], { skipConfirm: act !== 'remove' && act !== 'kill' });
          }}
          onOpenInMainTerminal={handleOpenInMainTerminal}
          onRefreshParent={() => void loadOverview(true)}
        />
      )}
    </div>
  );
};
