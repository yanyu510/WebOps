import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Container,
  Database,
  Edit3,
  FolderCog,
  KeyRound,
  Layers,
  Loader2,
  Plus,
  RefreshCw,
  Server,
  Shield,
  TerminalSquare,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { ConnectionModal } from '../components/middleware/ConnectionModal';
import { KafkaWorkbench } from '../components/middleware/KafkaWorkbench';
import { RedisWorkbench } from '../components/middleware/RedisWorkbench';
import { SQLWorkbench } from '../components/middleware/SQLWorkbench';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type { MWCategory, MWTestResult, MiddlewareConnection } from '../types';

const ENGINE_BADGE: Record<string, { label: string; color: string }> = {
  mysql: { label: 'MySQL', color: 'bg-sky-500/15 text-sky-400 border-sky-500/30' },
  starrocks: { label: 'StarRocks', color: 'bg-indigo-500/15 text-indigo-400 border-indigo-500/30' },
  postgres: { label: 'PostgreSQL', color: 'bg-blue-500/15 text-blue-400 border-blue-500/30' },
  sqlite: { label: 'SQLite', color: 'bg-teal-500/15 text-teal-400 border-teal-500/30' },
  clickhouse: { label: 'ClickHouse', color: 'bg-amber-500/15 text-amber-400 border-amber-500/30' },
  redis: { label: 'Redis', color: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30' },
  kafka: { label: 'Kafka', color: 'bg-violet-500/15 text-violet-400 border-violet-500/30' },
};

export const MiddlewarePage: React.FC = () => {
  const { L } = useI18n();
  const navigate = useNavigate();
  const { hosts, user, openMiddlewareTerminal } = useAppStore();
  const isViewer = user?.role === 'viewer';

  const [connections, setConnections] = useState<MiddlewareConnection[]>([]);
  const [loading, setLoading] = useState(true);
  const [catFilter, setCatFilter] = useState<'all' | MWCategory>('all');
  const [activeId, setActiveId] = useState<string>('');
  const [mountedIds, setMountedIds] = useState<string[]>([]);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingConn, setEditingConn] = useState<MiddlewareConnection | null>(null);
  const [testingId, setTestingId] = useState<string>('');

  // Quick Path Switcher Popover
  const [pathPopoverOpen, setPathPopoverOpen] = useState(false);
  const [pathDraft, setPathDraft] = useState('');
  const [newCandidate, setNewCandidate] = useState('');
  const [savingPath, setSavingPath] = useState(false);

  const loadConnections = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.get<MiddlewareConnection[]>('/api/mw/connections');
      const items = list || [];
      setConnections(items);
      setActiveId((cur) => {
        if (cur && items.some((c) => c.id === cur)) return cur;
        return items[0]?.id || '';
      });
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadConnections();
  }, [loadConnections]);

  const filteredConnections = useMemo(() => {
    if (catFilter === 'all') return connections;
    return connections.filter((c) => c.category === catFilter);
  }, [connections, catFilter]);

  const activeConn = useMemo(
    () => connections.find((c) => c.id === activeId) || null,
    [connections, activeId]
  );

  useEffect(() => {
    setPathPopoverOpen(false);
    setPathDraft(activeConn?.cliPath || '');
    setNewCandidate('');
  }, [activeConn?.id, activeConn?.cliPath]);

  // Keep every visited connection's workbench mounted so switching connections preserves tabs, results, and drafts
  useEffect(() => {
    if (!activeId) return;
    setMountedIds((prev) => (prev.includes(activeId) ? prev : [...prev, activeId]));
  }, [activeId]);

  // Prune deleted connections from mountedIds
  useEffect(() => {
    const valid = new Set(connections.map((c) => c.id));
    setMountedIds((prev) => {
      const next = prev.filter((id) => valid.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [connections]);

  const handleTestConnection = async (conn: MiddlewareConnection) => {
    setTestingId(conn.id);
    try {
      const res = await api.post<MWTestResult>(`/api/mw/connections/${conn.id}/test`, {});
      if (res.success) {
        toast.success(
          L(`连接成功：${res.version || conn.engine} (${res.latencyMs} ms)`, `Connected: ${res.version || conn.engine} (${res.latencyMs} ms)`)
        );
      } else {
        toast.error(res.error || L('连接测试失败', 'Connection test failed'));
      }
      void loadConnections();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setTestingId('');
    }
  };

  const handleDeleteConnection = async (conn: MiddlewareConnection) => {
    const ok = await confirmDialog({
      title: L('删除连接配置', 'Delete Connection'),
      message: L(`确定删除「${conn.name}」吗？（不会影响远端数据库或中间件数据）`, `Remove connection "${conn.name}"? (Remote data is not affected.)`),
      confirmText: L('确认删除', 'Delete'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.delete(`/api/mw/connections/${conn.id}`);
      toast.success(L('已删除连接', 'Connection removed'));
      setConnections((prev) => {
        const next = prev.filter((c) => c.id !== conn.id);
        if (activeId === conn.id) setActiveId(next[0]?.id || '');
        return next;
      });
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleOpenCLI = (conn: MiddlewareConnection) => {
    if (conn.execMode === 'local') {
      toast.info(L('当前为控制端本机模式，仅受管主机支持直接打开 Web 终端环境', 'Direct Web terminal launch is available for managed SSH hosts'));
      return;
    }
    const host = hosts.find((h) => h.id === conn.hostId);
    if (!host) {
      toast.error(L('找不到关联的受管主机，请检查主机列表', 'Associated managed host not found'));
      return;
    }
    openMiddlewareTerminal(host, conn.id, `${conn.name} (${conn.engine.toUpperCase()})`);
    navigate('/terminal');
  };

  const handlePatchPath = async (nextPath: string, nextCandidates?: string[]) => {
    if (!activeConn) return;
    setSavingPath(true);
    try {
      const updated = await api.patch<MiddlewareConnection>(`/api/mw/connections/${activeConn.id}/cli-path`, {
        cliPath: nextPath.trim(),
        cliCandidates: nextCandidates ?? activeConn.cliCandidates,
      });
      setConnections((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      setPathDraft(updated.cliPath || '');
      toast.success(L('客户端路径已更新', 'Client path updated'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingPath(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      {/* Left Connections Sidebar */}
      <aside className="flex w-72 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]">
        <div className="space-y-2.5 border-b border-[var(--border-subtle)] p-3">
          <div className="flex items-center justify-between">
            <h1 className="text-sm font-semibold text-[var(--text-primary)]">{L('数据与中间件', 'Data & Middleware')}</h1>
            <div className="flex items-center gap-1">
              <button
                onClick={() => void loadConnections()}
                className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                title={L('刷新列表', 'Refresh')}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
              {!isViewer && (
                <button
                  onClick={() => {
                    setEditingConn(null);
                    setModalOpen(true);
                  }}
                  className="keep-white inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {L('新建', 'New')}
                </button>
              )}
            </div>
          </div>

          {/* Category Filter Tabs */}
          <div className="grid grid-cols-4 gap-1 rounded-lg bg-[var(--bg-surface-subtle)] p-1 text-[11px] font-medium">
            {([
              ['all', L('全部', 'All')],
              ['database', L('数据库', 'SQL')],
              ['redis', 'Redis'],
              ['kafka', 'Kafka'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setCatFilter(key)}
                className={`rounded-md py-1 transition-colors ${
                  catFilter === key
                    ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-2xs'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Connections List */}
        <div className="flex-1 space-y-1.5 overflow-y-auto p-2">
          {loading ? (
            <div className="flex items-center justify-center py-10 text-xs text-[var(--text-muted)]">
              <Loader2 className="mr-1.5 h-4 w-4 animate-spin" />
              {L('加载中...', 'Loading...')}
            </div>
          ) : filteredConnections.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[var(--border-subtle)] p-6 text-center">
              <Database className="mx-auto h-7 w-7 text-[var(--text-faint)]" />
              <div className="mt-2 text-xs font-medium text-[var(--text-secondary)]">
                {L('暂无连接配置', 'No connections yet')}
              </div>
              <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                {L('新建连接后可一键自动探测主机与容器内的数据库、Redis、Kafka 客户端', 'Create a connection to auto-discover host & container databases, Redis, and Kafka')}
              </p>
              {!isViewer && (
                <button
                  onClick={() => {
                    setEditingConn(null);
                    setModalOpen(true);
                  }}
                  className="keep-white mt-3 inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {L('新建连接', 'New Connection')}
                </button>
              )}
            </div>
          ) : (
            filteredConnections.map((conn) => {
              const isSelected = conn.id === activeId;
              const badge = ENGINE_BADGE[conn.engine] || { label: conn.engine, color: 'bg-slate-500/15 text-slate-400 border-slate-500/30' };
              return (
                <div
                  key={conn.id}
                  onClick={() => setActiveId(conn.id)}
                  className={`group cursor-pointer rounded-xl border p-2.5 transition-colors ${
                    isSelected
                      ? 'border-[var(--accent-border)] bg-[var(--accent-soft)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] hover:border-[var(--border-strong)]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            conn.lastStatus === 'ok'
                              ? 'bg-emerald-400'
                              : conn.lastStatus === 'error'
                                ? 'bg-rose-400'
                                : 'bg-slate-400'
                          }`}
                        />
                        <span className="truncate text-xs font-semibold text-[var(--text-primary)]">{conn.name}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1">
                        <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${badge.color}`}>
                          {badge.label}
                        </span>
                        <span className="inline-flex items-center gap-0.5 rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                          {conn.execMode === 'docker' || conn.execMode === 'podman' ? (
                            <Container className="h-2.5 w-2.5" />
                          ) : (
                            <Server className="h-2.5 w-2.5" />
                          )}
                          {conn.execMode === 'local'
                            ? 'Local'
                            : conn.containerName
                              ? `${conn.hostName || 'host'}:${conn.containerName}`
                              : conn.hostName || 'Host'}
                        </span>
                        {conn.readOnly && (
                          <span className="rounded bg-amber-500/15 px-1 py-0.5 text-[10px] text-amber-400">RO</span>
                        )}
                      </div>
                      <div className="mt-1 truncate font-mono text-[10.5px] text-[var(--text-muted)]">
                        {conn.engine === 'sqlite'
                          ? conn.databaseName
                          : `${conn.targetHost}${conn.targetPort ? `:${conn.targetPort}` : ''}`}
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-col gap-0.5 opacity-80 group-hover:opacity-100">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleTestConnection(conn);
                        }}
                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-surface)] hover:text-emerald-400"
                        title={L('测试连通性', 'Test connection')}
                      >
                        {testingId === conn.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : conn.lastStatus === 'ok' ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        ) : conn.lastStatus === 'error' ? (
                          <XCircle className="h-3.5 w-3.5 text-rose-400" />
                        ) : (
                          <RefreshCw className="h-3.5 w-3.5" />
                        )}
                      </button>
                      {!isViewer && (
                        <>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setEditingConn(conn);
                              setModalOpen(true);
                            }}
                            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-surface)] hover:text-sky-400"
                            title={L('编辑', 'Edit')}
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleDeleteConnection(conn);
                            }}
                            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-surface)] hover:text-rose-400"
                            title={L('删除', 'Delete')}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </aside>

      {/* Main Workbench Area */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden bg-[var(--bg-canvas)]">
        {!activeConn ? (
          <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
            <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
              <Database className="h-7 w-7" />
            </div>
            <h2 className="mt-4 text-base font-semibold text-[var(--text-primary)]">
              {L('数据与中间件可视化工作台', 'Data & Middleware Studio')}
            </h2>
            <p className="mt-1.5 max-w-md text-xs leading-relaxed text-[var(--text-muted)]">
              {L(
                '支持 MySQL、StarRocks、PostgreSQL、SQLite、ClickHouse、Redis 与 Kafka。直接复用受管服务器或容器内已安装的客户端，零额外依赖、安全加密凭据，并可随时一键切换至原生命令行。',
                'Manage MySQL, StarRocks, PostgreSQL, SQLite, ClickHouse, Redis, and Kafka visually through your managed servers or containers — zero extra drivers, encrypted credentials, and one-click handoff to interactive CLI.'
              )}
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-3 text-xs text-[var(--text-secondary)]">
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5">
                <Database className="h-3.5 w-3.5 text-sky-400" /> SQL Studio
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5">
                <KeyRound className="h-3.5 w-3.5 text-cyan-400" /> Redis Studio
              </span>
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5">
                <Layers className="h-3.5 w-3.5 text-violet-400" /> Kafka Studio
              </span>
            </div>
          </div>
        ) : (
          <>
            {/* Active Connection Header */}
            <header className="relative flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-2.5">
              <div className="flex min-w-0 items-center gap-2.5">
                <span
                  className={`rounded-md border px-2 py-0.5 text-xs font-semibold ${
                    ENGINE_BADGE[activeConn.engine]?.color || ''
                  }`}
                >
                  {ENGINE_BADGE[activeConn.engine]?.label || activeConn.engine}
                </span>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h2 className="truncate text-sm font-semibold text-[var(--text-primary)]">{activeConn.name}</h2>
                    {activeConn.lastVersion && (
                      <span className="hidden truncate rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-muted)] sm:inline">
                        {activeConn.lastVersion}
                      </span>
                    )}
                    {(activeConn.readOnly || isViewer) && (
                      <span className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-400">
                        <Shield className="h-3 w-3" />
                        {L('只读', 'Read-Only')}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                {/* Compact Client Path Switcher / Editor */}
                {!isViewer && (
                  <div className="relative">
                    <button
                      onClick={() => setPathPopoverOpen((v) => !v)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                      title={L('切换或修改客户端路径（多版本支持）', 'Switch or edit client path')}
                    >
                      <FolderCog className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                      <span className="hidden sm:inline">{L('客户端路径', 'Client Path')}</span>
                    </button>

                    {pathPopoverOpen && (
                      <div className="ops-card absolute right-0 top-10 z-40 w-80 space-y-2.5 rounded-xl p-3.5 shadow-xl">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-semibold text-[var(--text-primary)]">
                            {L('切换 / 修改客户端路径', 'Switch / Edit Client Path')}
                          </span>
                          <button onClick={() => setPathPopoverOpen(false)}>
                            <X className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                          </button>
                        </div>
                        <div className="flex gap-1.5">
                          <input
                            value={pathDraft}
                            onChange={(e) => setPathDraft(e.target.value)}
                            placeholder={L('留空使用默认 PATH', 'Blank = default PATH')}
                            className="ops-input flex-1 rounded-lg px-2 py-1 font-mono text-xs"
                          />
                          <button
                            onClick={() => void handlePatchPath(pathDraft)}
                            disabled={savingPath}
                            className="keep-white inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2.5 py-1 text-xs font-medium text-white disabled:opacity-50"
                          >
                            {savingPath && <Loader2 className="h-3 w-3 animate-spin" />}
                            {L('应用', 'Apply')}
                          </button>
                        </div>

                        {(activeConn.cliCandidates || []).length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[11px] text-[var(--text-muted)]">{L('候选路径（点击切换）:', 'Candidates (click to switch):')}</div>
                            <div className="flex flex-wrap gap-1">
                              {activeConn.cliCandidates.map((cand) => (
                                <span
                                  key={cand}
                                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] ${
                                    cand === activeConn.cliPath
                                      ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                                      : 'border-[var(--border-subtle)] text-[var(--text-secondary)]'
                                  }`}
                                >
                                  <button onClick={() => void handlePatchPath(cand)}>{cand}</button>
                                  <button
                                    onClick={() => {
                                      const nextC = activeConn.cliCandidates.filter((x) => x !== cand);
                                      void handlePatchPath(activeConn.cliPath === cand ? nextC[0] || '' : activeConn.cliPath || '', nextC);
                                    }}
                                    className="opacity-60 hover:text-rose-400 hover:opacity-100"
                                  >
                                    ×
                                  </button>
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        <div className="flex gap-1.5 border-t border-[var(--border-subtle)] pt-2">
                          <input
                            value={newCandidate}
                            onChange={(e) => setNewCandidate(e.target.value)}
                            placeholder={L('新增路径，如 /opt/bin/...', 'Add path, e.g. /opt/bin/...')}
                            className="ops-input flex-1 rounded-lg px-2 py-1 font-mono text-xs"
                          />
                          <button
                            onClick={() => {
                              const v = newCandidate.trim();
                              if (!v) return;
                              const nextC = Array.from(new Set([v, ...(activeConn.cliCandidates || [])]));
                              setNewCandidate('');
                              void handlePatchPath(v, nextC);
                            }}
                            className="rounded-lg border border-[var(--border-strong)] px-2 py-1 text-xs hover:bg-[var(--bg-elevated)]"
                          >
                            + {L('添加', 'Add')}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Dedicated Button: Enter Interactive CLI Environment */}
                {!isViewer && !activeConn.readOnly && activeConn.execMode !== 'local' && (
                  <button
                    onClick={() => handleOpenCLI(activeConn)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--accent-text)] hover:opacity-90"
                    title={L('在 Web 终端中直接进入该连接的原生命令行环境', 'Open interactive native CLI session in WebOps Terminal')}
                  >
                    <TerminalSquare className="h-3.5 w-3.5" />
                    {L('进入命令行', 'Open CLI')}
                  </button>
                )}

                {!isViewer && (
                  <button
                    onClick={() => {
                      setEditingConn(activeConn);
                      setModalOpen(true);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                    {L('配置', 'Settings')}
                  </button>
                )}
              </div>
            </header>

            {/* Keep visited connections mounted so switching connections or routes preserves full state */}
            {mountedIds.map((id) => {
              const connItem = connections.find((c) => c.id === id);
              if (!connItem) return null;
              const isVisible = connItem.id === activeConn.id;
              return (
                <div
                  key={connItem.id}
                  className={isVisible ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}
                >
                  {connItem.category === 'database' && <SQLWorkbench conn={connItem} isViewer={isViewer} />}
                  {connItem.category === 'redis' && <RedisWorkbench conn={connItem} isViewer={isViewer} />}
                  {connItem.category === 'kafka' && <KafkaWorkbench conn={connItem} isViewer={isViewer} />}
                </div>
              );
            })}
          </>
        )}
      </main>

      <ConnectionModal
        open={modalOpen}
        hosts={hosts}
        initial={editingConn}
        defaultCategory={catFilter === 'all' ? 'database' : catFilter}
        onClose={() => setModalOpen(false)}
        onSaved={(saved) => {
          setConnections((prev) => {
            const exists = prev.some((c) => c.id === saved.id);
            return exists ? prev.map((c) => (c.id === saved.id ? saved : c)) : [saved, ...prev];
          });
          setActiveId(saved.id);
        }}
      />
    </div>
  );
};
