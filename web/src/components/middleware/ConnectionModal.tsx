import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Container,
  FolderCog,
  Loader2,
  Plus,
  Radar,
  Server,
  Shield,
  SlidersHorizontal,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import { DiscoveryConfigModal } from './DiscoveryConfigModal';
import type {
  Host,
  MWCategory,
  MWDiscoveredCLI,
  MWDiscoveryResult,
  MWEngine,
  MWExecMode,
  MWTestResult,
  MiddlewareConnection,
} from '../../types';

interface Props {
  open: boolean;
  hosts: Host[];
  initial?: MiddlewareConnection | null;
  defaultCategory?: MWCategory;
  onClose: () => void;
  onSaved: (conn: MiddlewareConnection) => void;
}

const ENGINE_META: Record<
  MWEngine,
  { label: string; category: MWCategory; defaultPort: number; pathPlaceholder: string }
> = {
  mysql: { label: 'MySQL 5.x / 8.x', category: 'database', defaultPort: 3306, pathPlaceholder: '/usr/bin/mysql' },
  starrocks: { label: 'StarRocks', category: 'database', defaultPort: 9030, pathPlaceholder: '/usr/bin/mysql' },
  postgres: { label: 'PostgreSQL', category: 'database', defaultPort: 5432, pathPlaceholder: '/usr/bin/psql' },
  sqlite: { label: 'SQLite', category: 'database', defaultPort: 0, pathPlaceholder: '/usr/bin/sqlite3' },
  clickhouse: { label: 'ClickHouse', category: 'database', defaultPort: 9000, pathPlaceholder: '/usr/bin/clickhouse-client' },
  redis: { label: 'Redis / Valkey', category: 'redis', defaultPort: 6379, pathPlaceholder: '/usr/bin/redis-cli' },
  kafka: { label: 'Apache Kafka', category: 'kafka', defaultPort: 9092, pathPlaceholder: '/opt/kafka/bin' },
};

export const ConnectionModal: React.FC<Props> = ({
  open,
  hosts,
  initial,
  defaultCategory = 'database',
  onClose,
  onSaved,
}) => {
  const { L } = useI18n();

  const [name, setName] = useState('');
  const [engine, setEngine] = useState<MWEngine>('mysql');
  const [hostId, setHostId] = useState('');
  const [execMode, setExecMode] = useState<MWExecMode>('host');
  const [containerName, setContainerName] = useState('');
  const [cliPath, setCliPath] = useState('');
  const [cliCandidates, setCliCandidates] = useState<string[]>([]);
  const [newPathInput, setNewPathInput] = useState('');
  const [targetHost, setTargetHost] = useState('127.0.0.1');
  const [targetPort, setTargetPort] = useState<number>(3306);
  const [databaseName, setDatabaseName] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [readOnly, setReadOnly] = useState(false);

  // Engine-specific options
  const [tls, setTls] = useState(false);
  const [charset, setCharset] = useState('utf8mb4');
  const [redisCluster, setRedisCluster] = useState(false);
  const [redisDb, setRedisDb] = useState(0);
  const [chHttpFallback, setChHttpFallback] = useState(true);
  const [kafkaProto, setKafkaProto] = useState('PLAINTEXT');
  const [kafkaSaslMech, setKafkaSaslMech] = useState('PLAIN');
  const [kafkaKcatPath, setKafkaKcatPath] = useState('');
  const [kafkaExtraProps, setKafkaExtraProps] = useState('');

  // Auto-discovery state
  const [discovering, setDiscovering] = useState(false);
  const [loadingCachedDiscovery, setLoadingCachedDiscovery] = useState(false);
  const [discovery, setDiscovery] = useState<MWDiscoveryResult | null>(null);
  const [rulesModalOpen, setRulesModalOpen] = useState(false);

  // Test & save state
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<MWTestResult | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    setTestResult(null);
    setDiscovery(null);
    setNewPathInput('');
    if (initial) {
      setName(initial.name);
      setEngine(initial.engine);
      setHostId(initial.hostId || '');
      setExecMode(initial.execMode || 'host');
      setContainerName(initial.containerName || '');
      setCliPath(initial.cliPath || '');
      setCliCandidates(initial.cliCandidates || []);
      setTargetHost(initial.targetHost || '127.0.0.1');
      setTargetPort(initial.targetPort || ENGINE_META[initial.engine]?.defaultPort || 0);
      setDatabaseName(initial.databaseName || '');
      setUsername(initial.username || '');
      setPassword('');
      setReadOnly(Boolean(initial.readOnly));
      try {
        const opts = initial.optionsJson ? JSON.parse(initial.optionsJson) : {};
        setTls(Boolean(opts.tls));
        setCharset(opts.charset || 'utf8mb4');
        setRedisCluster(Boolean(opts.redisCluster));
        setRedisDb(Number(opts.redisDb || 0));
        setChHttpFallback(opts.clickhouseHttpFallback !== false);
        setKafkaProto(opts.kafkaSecurityProtocol || 'PLAINTEXT');
        setKafkaSaslMech(opts.kafkaSaslMechanism || 'PLAIN');
        setKafkaKcatPath(opts.kafkaKcatPath || '');
        setKafkaExtraProps(opts.kafkaExtraProperties || '');
      } catch {
        // defaults
      }
    } else {
      const defEng: MWEngine =
        defaultCategory === 'redis' ? 'redis' : defaultCategory === 'kafka' ? 'kafka' : 'mysql';
      setName('');
      setEngine(defEng);
      setHostId(hosts[0]?.id || '');
      setExecMode(hosts.length > 0 ? 'host' : 'local');
      setContainerName('');
      setCliPath('');
      setCliCandidates([]);
      setTargetHost('127.0.0.1');
      setTargetPort(ENGINE_META[defEng].defaultPort);
      setDatabaseName('');
      setUsername(defEng === 'mysql' ? 'root' : '');
      setPassword('');
      setReadOnly(false);
      setTls(false);
      setCharset('utf8mb4');
      setRedisCluster(false);
      setRedisDb(0);
      setChHttpFallback(true);
      setKafkaProto('PLAINTEXT');
      setKafkaSaslMech('PLAIN');
      setKafkaKcatPath('');
      setKafkaExtraProps('');
    }
  }, [open, initial, defaultCategory, hosts]);

  // Auto-load persisted discovery cache whenever the modal opens or target host changes
  useEffect(() => {
    if (!open) return;
    const targetId = execMode === 'local' ? 'local' : hostId;
    if (!targetId) {
      setDiscovery(null);
      return;
    }
    let cancelled = false;
    setLoadingCachedDiscovery(true);
    api
      .get<MWDiscoveryResult>(`/api/mw/discover?hostId=${encodeURIComponent(targetId)}&cached=1`)
      .then((res) => {
        if (cancelled) return;
        if (res && res.cached && (res.items?.length > 0 || res.listeningPorts?.length > 0)) {
          setDiscovery(res);
        } else {
          setDiscovery(null);
        }
      })
      .catch(() => {
        if (!cancelled) setDiscovery(null);
      })
      .finally(() => {
        if (!cancelled) setLoadingCachedDiscovery(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, hostId, execMode]);

  if (!open) return null;

  const handleEngineChange = (next: MWEngine) => {
    setEngine(next);
    setTargetPort(ENGINE_META[next].defaultPort);
    if (!initial) {
      if (next === 'mysql' || next === 'starrocks') setUsername('root');
      else if (next === 'postgres') setUsername('postgres');
      else if (next === 'clickhouse') setUsername('default');
      else setUsername('');
    }
  };

  const buildPayload = () => {
    const opts = {
      tls,
      charset: engine === 'mysql' || engine === 'starrocks' ? charset : undefined,
      redisCluster: engine === 'redis' ? redisCluster : undefined,
      redisDb: engine === 'redis' ? redisDb : undefined,
      clickhouseHttpFallback: engine === 'clickhouse' ? chHttpFallback : undefined,
      kafkaSecurityProtocol: engine === 'kafka' ? kafkaProto : undefined,
      kafkaSaslMechanism: engine === 'kafka' ? kafkaSaslMech : undefined,
      kafkaKcatPath: engine === 'kafka' ? kafkaKcatPath.trim() : undefined,
      kafkaExtraProperties: engine === 'kafka' ? kafkaExtraProps.trim() : undefined,
    };
    const mergedCands = Array.from(
      new Set([cliPath.trim(), ...cliCandidates.map((c) => c.trim())].filter(Boolean))
    );
    return {
      id: initial?.id,
      name: name.trim(),
      category: ENGINE_META[engine].category,
      engine,
      hostId: execMode === 'local' ? '' : hostId,
      execMode,
      containerName: execMode === 'docker' || execMode === 'podman' ? containerName.trim() : '',
      cliPath: cliPath.trim(),
      cliCandidates: mergedCands,
      targetHost: engine === 'sqlite' ? '' : targetHost.trim() || '127.0.0.1',
      targetPort: engine === 'sqlite' ? 0 : Number(targetPort) || ENGINE_META[engine].defaultPort,
      databaseName: databaseName.trim(),
      username: username.trim(),
      password,
      optionsJson: JSON.stringify(opts),
      readOnly,
      tags: initial?.tags || [],
    };
  };

  const handleDiscover = async () => {
    const targetId = execMode === 'local' ? 'local' : hostId;
    if (!targetId) {
      toast.warning(L('请先选择一台受管主机', 'Please select a managed host first'));
      return;
    }
    setDiscovering(true);
    try {
      const res = await api.get<MWDiscoveryResult>(`/api/mw/discover?hostId=${encodeURIComponent(targetId)}`);
      setDiscovery(res);
      if (res.items.length === 0) {
        toast.info(L('未自动探测到已知客户端，可手动填写路径', 'No built-in clients detected; you can enter a custom path manually'));
      } else {
        toast.success(
          L(`已探测到 ${res.items.length} 个可用客户端/容器实例`, `Detected ${res.items.length} available client/container instance(s)`)
        );
      }
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setDiscovering(false);
    }
  };

  const applyDiscoveredItem = (item: MWDiscoveredCLI) => {
    setEngine(item.engine);
    setExecMode(item.execMode);
    setContainerName(item.containerName || '');
    setCliPath(item.path || '');
    // Collect all discovered paths for the same engine+mode so user can switch among versions
    const sameEnginePaths = (discovery?.items || [])
      .filter((x) => x.engine === item.engine && x.execMode === item.execMode && (x.containerName || '') === (item.containerName || ''))
      .map((x) => x.path)
      .filter(Boolean);
    setCliCandidates((prev) => Array.from(new Set([item.path, ...sameEnginePaths, ...prev].filter(Boolean))));
    if (item.portHint) {
      setTargetPort(item.portHint);
    }
    if (item.kcatPath) {
      setKafkaKcatPath(item.kcatPath);
    }
    if (!name.trim()) {
      const hostLabel = hosts.find((h) => h.id === hostId)?.name || 'local';
      setName(item.containerName ? `${item.containerName} (${item.engine})` : `${hostLabel}-${item.engine}`);
    }
    toast.success(L('已自动填充客户端与连接信息', 'Applied detected client & connection settings'));
  };

  const handleAddCandidatePath = () => {
    const val = newPathInput.trim();
    if (!val) return;
    setCliCandidates((prev) => Array.from(new Set([val, ...prev])));
    setCliPath(val);
    setNewPathInput('');
  };

  const handleRemoveCandidatePath = (p: string) => {
    setCliCandidates((prev) => prev.filter((item) => item !== p));
    if (cliPath === p) {
      setCliPath('');
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.post<MWTestResult>('/api/mw/connections/test', buildPayload());
      setTestResult(res);
    } catch (err: any) {
      setTestResult({ success: false, latencyMs: 0, error: err.message });
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.warning(L('请输入连接名称', 'Connection name is required'));
      return;
    }
    if (execMode !== 'local' && !hostId) {
      toast.warning(L('请选择执行主机', 'Please select a managed host'));
      return;
    }
    if ((execMode === 'docker' || execMode === 'podman') && !containerName.trim()) {
      toast.warning(L('请输入容器名称', 'Container name is required'));
      return;
    }
    if (engine === 'sqlite' && !databaseName.trim()) {
      toast.warning(L('请输入 SQLite 数据库文件路径', 'SQLite file path is required'));
      return;
    }
    setSaving(true);
    try {
      const payload = buildPayload();
      const saved = initial
        ? await api.put<MiddlewareConnection>(`/api/mw/connections/${initial.id}`, payload)
        : await api.post<MiddlewareConnection>('/api/mw/connections', payload);
      toast.success(initial ? L('连接配置已更新', 'Connection updated') : L('连接已创建', 'Connection created'));
      onSaved(saved);
      onClose();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="ops-card flex max-h-[92vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div>
            <h2 className="text-base font-semibold text-[var(--text-primary)]">
              {initial ? L('编辑连接配置', 'Edit Connection') : L('新建数据与中间件连接', 'New Data & Middleware Connection')}
            </h2>
            <p className="mt-0.5 text-xs text-[var(--text-muted)]">
              {L(
                '通过受管主机 SSH 连接并使用服务器或容器内已安装的客户端，密码采用 AES-256-GCM 加密存储',
                'Connects through managed hosts via host or container clients. Credentials are encrypted with AES-256-GCM.'
              )}
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <form onSubmit={handleSave} className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {/* Step 1: Host + Auto Discover */}
          <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3.5">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
                <Server className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                {L('1. 执行主机与自动探测', '1. Execution Host & Auto-Discovery')}
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setRulesModalOpen(true)}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                  title={L('自定义探测哪些数据库/中间件及匹配规则（关键字/端口/CLI）', 'Customize which engines to scan and how to match (keyword/port/CLI)')}
                >
                  <SlidersHorizontal className="h-3.5 w-3.5" />
                  {L('探测规则', 'Rules')}
                </button>
                <button
                  type="button"
                  onClick={handleDiscover}
                  disabled={discovering}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--accent-text)] hover:opacity-90 disabled:opacity-50"
                >
                  {discovering ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Radar className="h-3.5 w-3.5" />}
                  {discovering
                    ? L('正在探测主机与容器...', 'Scanning host & containers...')
                    : discovery?.cached
                      ? L('重新探测', 'Re-Scan')
                      : L('一键自动探测', 'Auto-Discover')}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('运行模式', 'Execution Mode')}</label>
                <select
                  value={execMode}
                  onChange={(e) => setExecMode(e.target.value as MWExecMode)}
                  className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs"
                >
                  <option value="host">{L('受管主机（宿主机）', 'Managed Host (Native)')}</option>
                  <option value="docker">{L('Docker 容器内执行', 'Docker Container (docker exec)')}</option>
                  <option value="podman">{L('Podman 容器内执行', 'Podman Container (podman exec)')}</option>
                  <option value="local">{L('控制端本机', 'Control Plane Local')}</option>
                </select>
              </div>

              {execMode !== 'local' && (
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('受管主机', 'Managed Host')}</label>
                  <select
                    value={hostId}
                    onChange={(e) => setHostId(e.target.value)}
                    className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs"
                  >
                    <option value="">{L('-- 选择主机 --', '-- Select Host --')}</option>
                    {hosts.map((h) => (
                      <option key={h.id} value={h.id}>
                        {h.name} ({h.host})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {(execMode === 'docker' || execMode === 'podman') && (
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('容器名称 / ID', 'Container Name / ID')}</label>
                  <input
                    value={containerName}
                    onChange={(e) => setContainerName(e.target.value)}
                    placeholder="e.g. mysql-prod / redis-1"
                    className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              )}
            </div>

            {/* Discovery Results List */}
            {loadingCachedDiscovery && !discovery && (
              <div className="mt-3 flex items-center gap-1.5 border-t border-[var(--border-subtle)] pt-2.5 text-xs text-[var(--text-muted)]">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                {L('加载历史探测记录...', 'Loading saved discovery cache...')}
              </div>
            )}
            {discovery && (
              <div className="mt-3 space-y-2 border-t border-[var(--border-subtle)] pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-muted)]">
                  <span className="flex items-center gap-1.5">
                    {discovery.cached ? (
                      <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-400">
                        {L('已保存', 'Saved')}
                      </span>
                    ) : null}
                    {L('探测结果（点击即可自动填入，已自动保存供下次直接选用）：', 'Detected instances (saved automatically for quick reuse):')}
                  </span>
                  {discovery.listeningPorts.length > 0 && (
                    <span className="font-mono text-[11px]">
                      {L('活跃端口:', 'Ports:')} {discovery.listeningPorts.join(', ')}
                    </span>
                  )}
                </div>
                {discovery.items.length === 0 ? (
                  <div className="rounded-md bg-[var(--bg-surface)] px-3 py-2 text-xs text-[var(--text-muted)]">
                    {L('该主机未扫描到预设客户端，请在下方手动指定路径。', 'No default clients found on this host; specify the path manually below.')}
                  </div>
                ) : (
                  <div className="grid max-h-56 grid-cols-1 gap-2 overflow-y-auto sm:grid-cols-2">
                    {discovery.items.map((item, idx) => (
                      <button
                        type="button"
                        key={`${item.execMode}-${item.containerName}-${item.engine}-${item.path}-${idx}`}
                        onClick={() => applyDiscoveredItem(item)}
                        className="flex flex-col gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-2 text-left hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)]"
                      >
                        <div className="flex w-full items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-1.5">
                            {item.execMode === 'docker' || item.execMode === 'podman' ? (
                              <Container className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                            ) : (
                              <Server className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                            )}
                            <span className="text-xs font-semibold text-[var(--text-primary)]">
                              {ENGINE_META[item.engine]?.label || item.engine}
                            </span>
                            {item.containerName && (
                              <span className="truncate rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-secondary)]">
                                {item.containerName}
                              </span>
                            )}
                          </div>
                          <span className="shrink-0 rounded bg-[var(--accent-soft)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-text)]">
                            {L('选用', 'Use')}
                          </span>
                        </div>

                        {item.containerImage && (
                          <div className="truncate font-mono text-[10.5px] text-[var(--text-muted)]" title={item.containerImage}>
                            {L('镜像:', 'Image:')} {item.containerImage}
                          </div>
                        )}

                        {/* Container External & Internal Ports */}
                        {item.containerPorts && item.containerPorts.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1">
                            {item.containerPorts.map((cp, pIdx) => (
                              <span
                                key={`${cp.hostPort}-${cp.containerPort}-${pIdx}`}
                                title={
                                  cp.hostPort
                                    ? `${cp.hostIp || '0.0.0.0'}:${cp.hostPort} -> ${cp.containerPort}/${cp.protocol || 'tcp'}`
                                    : `${cp.containerPort}/${cp.protocol || 'tcp'} (container internal)`
                                }
                                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                  cp.hostPort
                                    ? 'border-amber-500/30 bg-amber-500/10 text-amber-400'
                                    : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                                }`}
                              >
                                {cp.hostPort
                                  ? L(`外 ${cp.hostPort} → 内 ${cp.containerPort}`, `Ext ${cp.hostPort} → Int ${cp.containerPort}`)
                                  : L(`仅内部 ${cp.containerPort}`, `Int ${cp.containerPort}`)}
                                {cp.protocol && cp.protocol !== 'tcp' ? `/${cp.protocol}` : ''}
                              </span>
                            ))}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <span className="truncate font-mono text-[10.5px] text-[var(--text-muted)]" title={item.path}>
                            {item.path || L('(默认 PATH / 未装 CLI)', '(default PATH / no CLI)')}
                          </span>
                          {item.matchedBy && item.matchedBy.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {item.matchedBy.slice(0, 2).map((reason) => (
                                <span
                                  key={reason}
                                  className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[9.5px] text-[var(--text-muted)]"
                                >
                                  {reason}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Step 2: Basic & Connection Settings */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">{L('连接名称 *', 'Connection Name *')}</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={L('例如：生产订单库 / 缓存主节点', 'e.g. Prod Orders DB / Cache Primary')}
                className="ops-input w-full rounded-lg px-3 py-1.5 text-sm"
                required
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">{L('引擎类型 *', 'Engine Type *')}</label>
              <select
                value={engine}
                onChange={(e) => handleEngineChange(e.target.value as MWEngine)}
                className="ops-input w-full rounded-lg px-3 py-1.5 text-sm"
              >
                <optgroup label={L('关系型 / 分析型数据库', 'SQL & Analytical Databases')}>
                  <option value="mysql">MySQL 5.x / 8.x (MariaDB)</option>
                  <option value="starrocks">StarRocks</option>
                  <option value="postgres">PostgreSQL</option>
                  <option value="sqlite">SQLite</option>
                  <option value="clickhouse">ClickHouse</option>
                </optgroup>
                <optgroup label={L('缓存与消息中间件', 'Cache & Messaging')}>
                  <option value="redis">Redis / Valkey</option>
                  <option value="kafka">Apache Kafka</option>
                </optgroup>
              </select>
            </div>
          </div>

          {/* Step 3: Client Path Manager (Manual Edit / Add / Switch) */}
          <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
                <FolderCog className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                {engine === 'kafka'
                  ? L('客户端目录路径（可手动修改 / 多版本切换）', 'Kafka Bin Directory (Editable / Multi-Version Switch)')
                  : L('客户端程序路径（可手动修改 / 多版本切换）', 'Client Binary Path (Editable / Multi-Version Switch)')}
              </div>
              <span className="text-[11px] text-[var(--text-muted)]">
                {L('留空则自动从 PATH 查找', 'Leave blank to use default PATH')}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('当前生效路径（可直接修改）', 'Active Path (editable)')}</label>
                <input
                  value={cliPath}
                  onChange={(e) => setCliPath(e.target.value)}
                  placeholder={ENGINE_META[engine].pathPlaceholder}
                  className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('手动添加备用/多版本路径', 'Add Custom / Alternate Path')}</label>
                <div className="flex gap-1.5">
                  <input
                    value={newPathInput}
                    onChange={(e) => setNewPathInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        handleAddCandidatePath();
                      }
                    }}
                    placeholder={ENGINE_META[engine].pathPlaceholder}
                    className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={handleAddCandidatePath}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {L('添加', 'Add')}
                  </button>
                </div>
              </div>
            </div>

            {cliCandidates.length > 0 && (
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-[var(--text-muted)]">{L('已保存路径（点击切换）:', 'Saved paths (click to switch):')}</span>
                {cliCandidates.map((p) => {
                  const active = p === cliPath;
                  return (
                    <span
                      key={p}
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                        active
                          ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
                      }`}
                    >
                      <button type="button" onClick={() => setCliPath(p)} className="hover:underline">
                        {p}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRemoveCandidatePath(p)}
                        className="ml-0.5 opacity-60 hover:text-rose-400 hover:opacity-100"
                        title={L('移除路径', 'Remove path')}
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </span>
                  );
                })}
              </div>
            )}
          </div>

          {/* Step 4: Target Address & Credentials */}
          {engine === 'sqlite' ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                {L('SQLite 数据库文件路径 *', 'SQLite Database File Path *')}
              </label>
              <input
                value={databaseName}
                onChange={(e) => setDatabaseName(e.target.value)}
                placeholder="/var/lib/app/data.db"
                className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-sm"
                required
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className={engine === 'kafka' ? 'sm:col-span-2' : ''}>
                <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                  {engine === 'kafka' ? L('Bootstrap 地址（支持逗号分隔多节点）', 'Bootstrap Servers (comma-separated)') : L('目标主机地址', 'Target Host')}
                </label>
                <input
                  value={targetHost}
                  onChange={(e) => setTargetHost(e.target.value)}
                  placeholder={engine === 'kafka' ? '127.0.0.1:9092,10.0.0.2:9092' : '127.0.0.1'}
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-sm"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">{L('端口', 'Port')}</label>
                <input
                  type="number"
                  value={targetPort}
                  onChange={(e) => setTargetPort(Number(e.target.value))}
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-sm"
                />
              </div>

              {engine !== 'kafka' && engine !== 'redis' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">{L('默认数据库（可选）', 'Default Database (optional)')}</label>
                  <input
                    value={databaseName}
                    onChange={(e) => setDatabaseName(e.target.value)}
                    placeholder={engine === 'postgres' ? 'postgres' : ''}
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-sm"
                  />
                </div>
              )}
            </div>
          )}

          {engine !== 'sqlite' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                  {engine === 'redis' ? L('ACL 用户名（可选）', 'ACL Username (optional)') : L('用户名', 'Username')}
                </label>
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="ops-input w-full rounded-lg px-3 py-1.5 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-[var(--text-secondary)]">
                  {L('密码', 'Password')}
                  {initial?.hasPassword && (
                    <span className="ml-1.5 text-[11px] font-normal text-emerald-400">
                      {L('(已加密保存，留空则不修改)', '(saved encrypted, leave blank to keep)')}
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={initial?.hasPassword ? '••••••••' : ''}
                  className="ops-input w-full rounded-lg px-3 py-1.5 text-sm"
                />
              </div>
            </div>
          )}

          {/* Engine-specific Options */}
          {engine === 'redis' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('默认 DB 索引', 'Default DB Index')}</label>
                <input
                  type="number"
                  min={0}
                  max={15}
                  value={redisDb}
                  onChange={(e) => setRedisDb(Number(e.target.value))}
                  className="ops-input w-full rounded-lg px-3 py-1.5 text-sm"
                />
              </div>
              <label className="flex items-center gap-2 pt-5 text-xs text-[var(--text-secondary)]">
                <input type="checkbox" checked={redisCluster} onChange={(e) => setRedisCluster(e.target.checked)} />
                {L('Cluster 集群模式', 'Cluster Mode')}
              </label>
              <label className="flex items-center gap-2 pt-5 text-xs text-[var(--text-secondary)]">
                <input type="checkbox" checked={tls} onChange={(e) => setTls(e.target.checked)} />
                {L('启用 TLS 加密', 'Enable TLS')}
              </label>
            </div>
          )}

          {engine === 'kafka' && (
            <div className="space-y-3 rounded-lg border border-[var(--border-subtle)] p-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('安全协议', 'Security Protocol')}</label>
                  <select
                    value={kafkaProto}
                    onChange={(e) => setKafkaProto(e.target.value)}
                    className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs"
                  >
                    <option value="PLAINTEXT">PLAINTEXT</option>
                    <option value="SSL">SSL</option>
                    <option value="SASL_PLAINTEXT">SASL_PLAINTEXT</option>
                    <option value="SASL_SSL">SASL_SSL</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('SASL 认证机制', 'SASL Mechanism')}</label>
                  <select
                    value={kafkaSaslMech}
                    onChange={(e) => setKafkaSaslMech(e.target.value)}
                    className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs"
                  >
                    <option value="PLAIN">PLAIN</option>
                    <option value="SCRAM-SHA-256">SCRAM-SHA-256</option>
                    <option value="SCRAM-SHA-512">SCRAM-SHA-512</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('高速浏览加速（可选）', 'Optional Fast Client')}</label>
                  <input
                    value={kafkaKcatPath}
                    onChange={(e) => setKafkaKcatPath(e.target.value)}
                    placeholder="kcat / kafkacat (optional)"
                    className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('附加属性配置（可选，每行 key=value）', 'Extra Properties (optional, key=value per line)')}</label>
                <textarea
                  rows={2}
                  value={kafkaExtraProps}
                  onChange={(e) => setKafkaExtraProps(e.target.value)}
                  placeholder="ssl.truststore.location=/etc/kafka/truststore.jks"
                  className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
            </div>
          )}

          {(engine === 'mysql' || engine === 'starrocks' || engine === 'postgres' || engine === 'clickhouse') && (
            <div className="flex flex-wrap items-center gap-5 pt-1">
              {(engine === 'mysql' || engine === 'starrocks') && (
                <div className="flex items-center gap-2">
                  <span className="text-xs text-[var(--text-muted)]">{L('字符集', 'Charset')}</span>
                  <input
                    value={charset}
                    onChange={(e) => setCharset(e.target.value)}
                    className="ops-input w-28 rounded-md px-2 py-1 font-mono text-xs"
                  />
                </div>
              )}
              <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input type="checkbox" checked={tls} onChange={(e) => setTls(e.target.checked)} />
                {L('启用 TLS', 'Enable TLS')}
              </label>
              {engine === 'clickhouse' && (
                <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                  <input type="checkbox" checked={chHttpFallback} onChange={(e) => setChHttpFallback(e.target.checked)} />
                  {L('无客户端时自动兼容 HTTP 8123 接口', 'Auto-fallback to HTTP 8123 if client missing')}
                </label>
              )}
            </div>
          )}

          {/* Read-only Guardrail */}
          <label className="flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2 text-xs text-[var(--text-secondary)]">
            <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
            <Shield className="h-3.5 w-3.5 text-amber-400" />
            <span>
              {L('只读安全模式（禁止所有写入、删除与结构变更操作）', 'Read-Only Protection (block all writes, deletes, and schema mutations)')}
            </span>
          </label>

          {/* Test Result Banner */}
          {testResult && (
            <div
              className={`flex items-start gap-2 rounded-lg border px-3 py-2.5 text-xs ${
                testResult.success
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-400'
              }`}
            >
              {testResult.success ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
              )}
              <div className="min-w-0 flex-1">
                {testResult.success ? (
                  <div>
                    <span className="font-semibold">{L('连接成功', 'Connected')}</span>
                    {testResult.version && <span className="ml-2 font-mono">{testResult.version}</span>}
                    <span className="ml-2 opacity-75">({testResult.latencyMs} ms)</span>
                  </div>
                ) : (
                  <div className="break-all">
                    <span className="font-semibold">{L('连接失败：', 'Connection failed: ')}</span>
                    {testResult.error}
                  </div>
                )}
              </div>
            </div>
          )}
        </form>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-[var(--border-subtle)] px-5 py-3">
          <button
            type="button"
            onClick={handleTest}
            disabled={testing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
          >
            {testing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {L('测试连接', 'Test Connection')}
          </button>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
            >
              {L('取消', 'Cancel')}
            </button>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {L('保存连接', 'Save Connection')}
            </button>
          </div>
        </div>
      </div>

      <DiscoveryConfigModal
        open={rulesModalOpen}
        onClose={() => setRulesModalOpen(false)}
        onSaved={(_cfg, rescan) => {
          if (rescan) {
            void handleDiscover();
          }
        }}
      />
    </div>
  );
};
