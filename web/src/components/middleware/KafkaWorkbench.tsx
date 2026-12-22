import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Download,
  Gauge,
  Layers,
  Loader2,
  MessageSquareText,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  RotateCcw,
  Send,
  Server,
  Square,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { api, buildWsUrl } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import { exportRowsToCSV } from '../../utils/resultExport';
import type {
  KafkaBenchResult,
  KafkaClusterInfo,
  KafkaGroupOffsetRow,
  KafkaGroupSummary,
  KafkaMessage,
  KafkaOffsetResetResult,
  KafkaTopicDetail,
  KafkaTopicSummary,
  MiddlewareConnection,
} from '../../types';

interface Props {
  conn: MiddlewareConnection;
  isViewer: boolean;
}

export const KafkaWorkbench: React.FC<Props> = ({ conn, isViewer }) => {
  const { L } = useI18n();
  const readOnly = isViewer || conn.readOnly;

  const [subTab, setSubTab] = useState<'cluster' | 'topics' | 'groups' | 'messages' | 'test'>('topics');

  // Cluster
  const [cluster, setCluster] = useState<KafkaClusterInfo | null>(null);
  const [loadingCluster, setLoadingCluster] = useState(false);

  // Topics
  const [topics, setTopics] = useState<KafkaTopicSummary[]>([]);
  const [includeInternal, setIncludeInternal] = useState(false);
  const [topicSearch, setTopicSearch] = useState('');
  const [loadingTopics, setLoadingTopics] = useState(false);
  const [selectedTopic, setSelectedTopic] = useState('');
  const [topicDetail, setTopicDetail] = useState<KafkaTopicDetail | null>(null);
  const [loadingTopicDetail, setLoadingTopicDetail] = useState(false);

  // Create Topic Modal
  const [createTopicOpen, setCreateTopicOpen] = useState(false);
  const [ctName, setCtName] = useState('');
  const [ctParts, setCtParts] = useState(3);
  const [ctRF, setCtRF] = useState(1);
  const [ctRetentionMs, setCtRetentionMs] = useState('');
  const [ctCleanup, setCtCleanup] = useState('');
  const [creatingTopic, setCreatingTopic] = useState(false);

  // Alter Topic (Expand Partitions / Add Config)
  const [alterParts, setAlterParts] = useState('');
  const [alterCfgKey, setAlterCfgKey] = useState('');
  const [alterCfgVal, setAlterCfgVal] = useState('');
  const [alteringTopic, setAlteringTopic] = useState(false);
  const [deletingTopic, setDeletingTopic] = useState(false);

  // Consumer Groups
  const [groups, setGroups] = useState<KafkaGroupSummary[]>([]);
  const [loadingGroups, setLoadingGroups] = useState(false);
  const [selectedGroup, setSelectedGroup] = useState('');
  const [groupOffsets, setGroupOffsets] = useState<KafkaGroupOffsetRow[]>([]);
  const [loadingGroupDetail, setLoadingGroupDetail] = useState(false);

  // Offset Reset Modal (2-step Dry-Run -> Execute)
  const [resetOpen, setResetOpen] = useState(false);
  const [resetTopic, setResetTopic] = useState('');
  const [resetStrategy, setResetStrategy] = useState<'earliest' | 'latest' | 'offset' | 'datetime'>('latest');
  const [resetOffsetVal, setResetOffsetVal] = useState('0');
  const [resetDatetime, setResetDatetime] = useState('');
  const [resetPreview, setResetPreview] = useState<KafkaOffsetResetResult | null>(null);
  const [resetLoading, setResetLoading] = useState<'' | 'dryrun' | 'execute'>('');

  // Messages & Live Tail
  const [msgTopic, setMsgTopic] = useState('');
  const [msgPartition, setMsgPartition] = useState(-1);
  const [msgStartMode, setMsgStartMode] = useState<'latest' | 'earliest' | 'offset'>('latest');
  const [msgOffset, setMsgOffset] = useState('0');
  const [msgLimit, setMsgLimit] = useState(50);
  const [msgKeyword, setMsgKeyword] = useState('');
  const [messages, setMessages] = useState<KafkaMessage[]>([]);
  const [loadingMsgs, setLoadingMsgs] = useState(false);
  const [msgDetail, setMsgDetail] = useState<KafkaMessage | null>(null);

  const [tailActive, setTailActive] = useState(false);
  const [tailPaused, setTailPaused] = useState(false);
  const tailPausedRef = useRef(false);
  tailPausedRef.current = tailPaused;
  const tailWsRef = useRef<WebSocket | null>(null);

  // Produce & Benchmark
  const [prodTopic, setProdTopic] = useState('');
  const [prodKey, setProdKey] = useState('');
  const [prodValue, setProdValue] = useState('{"event":"test","seq":{{index}},"ts":"{{timestamp}}"}');
  const [selectedProdValue, setSelectedProdValue] = useState('');
  const [prodCount, setProdCount] = useState(1);
  const [producing, setProducing] = useState(false);

  const [benchMode, setBenchMode] = useState<'producer' | 'consumer'>('producer');
  const [benchTopic, setBenchTopic] = useState('');
  const [benchRecords, setBenchRecords] = useState(1000);
  const [benchSize, setBenchSize] = useState(512);
  const [benchRunning, setBenchRunning] = useState(false);
  const [benchResult, setBenchResult] = useState<KafkaBenchResult | null>(null);

  const stopLiveTail = useCallback(() => {
    if (tailWsRef.current) {
      tailWsRef.current.close();
      tailWsRef.current = null;
    }
    setTailActive(false);
    setTailPaused(false);
  }, []);

  useEffect(() => {
    return () => stopLiveTail();
  }, [stopLiveTail]);

  const loadCluster = useCallback(async () => {
    setLoadingCluster(true);
    try {
      const res = await api.get<KafkaClusterInfo>(`/api/mw/kafka/${conn.id}/cluster`);
      setCluster(res);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingCluster(false);
    }
  }, [conn.id]);

  const loadTopics = useCallback(async () => {
    setLoadingTopics(true);
    try {
      const res = await api.get<{ topics: KafkaTopicSummary[] }>(
        `/api/mw/kafka/${conn.id}/topics?includeInternal=${includeInternal ? '1' : '0'}`
      );
      const list = res.topics || [];
      setTopics(list);
      if (list.length > 0) {
        setMsgTopic((cur) => cur || list[0].name);
        setProdTopic((cur) => cur || list[0].name);
        setBenchTopic((cur) => cur || list[0].name);
      }
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingTopics(false);
    }
  }, [conn.id, includeInternal]);

  const loadTopicDetail = useCallback(
    async (topic: string) => {
      setSelectedTopic(topic);
      setLoadingTopicDetail(true);
      try {
        const res = await api.get<KafkaTopicDetail>(`/api/mw/kafka/${conn.id}/topics/${encodeURIComponent(topic)}`);
        setTopicDetail(res);
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setLoadingTopicDetail(false);
      }
    },
    [conn.id]
  );

  const loadGroups = useCallback(async () => {
    setLoadingGroups(true);
    try {
      const res = await api.get<{ groups: KafkaGroupSummary[] }>(`/api/mw/kafka/${conn.id}/groups`);
      setGroups(res.groups || []);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingGroups(false);
    }
  }, [conn.id]);

  const loadGroupDetail = useCallback(
    async (group: string) => {
      setSelectedGroup(group);
      setLoadingGroupDetail(true);
      try {
        const res = await api.get<{ offsets: KafkaGroupOffsetRow[] }>(
          `/api/mw/kafka/${conn.id}/groups/${encodeURIComponent(group)}`
        );
        setGroupOffsets(res.offsets || []);
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setLoadingGroupDetail(false);
      }
    },
    [conn.id]
  );

  useEffect(() => {
    stopLiveTail();
    setCluster(null);
    setTopics([]);
    setSelectedTopic('');
    setTopicDetail(null);
    setGroups([]);
    setSelectedGroup('');
    setGroupOffsets([]);
    setMessages([]);
    setBenchResult(null);
    void loadTopics();
  }, [conn.id, stopLiveTail, loadTopics]);

  useEffect(() => {
    if (subTab === 'cluster' && !cluster) void loadCluster();
    if (subTab === 'groups' && groups.length === 0) void loadGroups();
  }, [subTab, cluster, groups.length, loadCluster, loadGroups]);

  const handleCreateTopic = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ctName.trim()) return;
    const configs: Record<string, string> = {};
    if (ctRetentionMs.trim()) configs['retention.ms'] = ctRetentionMs.trim();
    if (ctCleanup.trim()) configs['cleanup.policy'] = ctCleanup.trim();
    setCreatingTopic(true);
    try {
      await api.post(`/api/mw/kafka/${conn.id}/topics`, {
        name: ctName.trim(),
        partitions: ctParts,
        replicationFactor: ctRF,
        configs,
      });
      toast.success(L('Topic 已创建', 'Topic created'));
      setCreateTopicOpen(false);
      setCtName('');
      void loadTopics();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setCreatingTopic(false);
    }
  };

  const handleAlterTopic = async () => {
    if (!selectedTopic) return;
    const addConfigs: Record<string, string> = {};
    if (alterCfgKey.trim() && alterCfgVal.trim()) {
      addConfigs[alterCfgKey.trim()] = alterCfgVal.trim();
    }
    const newParts = alterParts.trim() ? Number(alterParts) : 0;
    if (newParts <= 0 && Object.keys(addConfigs).length === 0) return;
    setAlteringTopic(true);
    try {
      await api.put(`/api/mw/kafka/${conn.id}/topics/${encodeURIComponent(selectedTopic)}`, {
        partitions: newParts,
        addConfigs,
      });
      toast.success(L('Topic 配置已更新', 'Topic updated'));
      setAlterParts('');
      setAlterCfgKey('');
      setAlterCfgVal('');
      void loadTopicDetail(selectedTopic);
      void loadTopics();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setAlteringTopic(false);
    }
  };

  const handleDeleteTopic = async (topic: string) => {
    const ok = await confirmDialog({
      title: L('删除 Kafka Topic', 'Delete Kafka Topic'),
      message: L(`确定永久删除 Topic「${topic}」及其所有消息数据吗？`, `Permanently delete topic "${topic}" and all its messages?`),
      confirmText: L('确认删除', 'Delete Topic'),
      danger: true,
    });
    if (!ok) return;
    setDeletingTopic(true);
    try {
      await api.delete(`/api/mw/kafka/${conn.id}/topics/${encodeURIComponent(topic)}`);
      toast.success(L('Topic 已删除', 'Topic deleted'));
      setSelectedTopic('');
      setTopicDetail(null);
      void loadTopics();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setDeletingTopic(false);
    }
  };

  const handleOffsetReset = async (execute: boolean) => {
    if (!selectedGroup || !resetTopic) return;
    if (execute) {
      const ok = await confirmDialog({
        title: L('确认重置消费位点', 'Confirm Offset Reset'),
        message: L(
          `将把消费组「${selectedGroup}」在 Topic「${resetTopic}」的位点按预览结果正式更新，确定执行？`,
          `Commit the previewed offset reset for group "${selectedGroup}" on topic "${resetTopic}"?`
        ),
        confirmText: L('正式执行', 'Commit Reset'),
        danger: true,
      });
      if (!ok) return;
    }
    setResetLoading(execute ? 'execute' : 'dryrun');
    try {
      const res = await api.post<KafkaOffsetResetResult>(
        `/api/mw/kafka/${conn.id}/groups/${encodeURIComponent(selectedGroup)}/reset-offsets`,
        {
          group: selectedGroup,
          topic: resetTopic,
          strategy: resetStrategy,
          offset: Number(resetOffsetVal) || 0,
          datetime: resetDatetime.trim(),
          execute,
        }
      );
      setResetPreview(res);
      if (execute) {
        toast.success(L('Offset 重置成功', 'Offsets reset successfully'));
        setResetOpen(false);
        void loadGroupDetail(selectedGroup);
      }
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setResetLoading('');
    }
  };

  const handleQueryMessages = async () => {
    if (!msgTopic) {
      toast.warning(L('请选择 Topic', 'Select a topic'));
      return;
    }
    stopLiveTail();
    setLoadingMsgs(true);
    try {
      const res = await api.post<{ messages: KafkaMessage[] }>(`/api/mw/kafka/${conn.id}/messages/query`, {
        topic: msgTopic,
        partition: msgPartition,
        startMode: msgStartMode,
        offset: Number(msgOffset) || 0,
        limit: msgLimit,
        keyword: msgKeyword.trim(),
      });
      setMessages(res.messages || []);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingMsgs(false);
    }
  };

  const startLiveTail = async () => {
    if (!msgTopic) {
      toast.warning(L('请选择 Topic', 'Select a topic'));
      return;
    }
    stopLiveTail();
    setMessages([]);
    setTailActive(true);
    setTailPaused(false);
    try {
      const wsUrl = await buildWsUrl(
        `/api/ws/mw/kafka/${conn.id}/tail?topic=${encodeURIComponent(msgTopic)}&partition=${msgPartition}`
      );
      const ws = new WebSocket(wsUrl);
      tailWsRef.current = ws;
      ws.onmessage = (ev) => {
        if (tailPausedRef.current) return;
        try {
          const parsed = JSON.parse(ev.data);
          if (parsed.type === 'message' && parsed.data) {
            setMessages((prev) => [parsed.data, ...prev].slice(0, 500));
          } else if (parsed.type === 'error') {
            toast.error(parsed.error);
            stopLiveTail();
          }
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        setTailActive(false);
      };
    } catch (err: any) {
      setTailActive(false);
      toast.error(err.message);
    }
  };

  const handleProduce = async (payloadOverride?: string) => {
    const payload = payloadOverride ?? prodValue;
    if (!prodTopic || !payload.trim()) {
      toast.warning(L('请填写 Topic 与消息内容', 'Topic and payload are required'));
      return;
    }
    setProducing(true);
    try {
      const res = await api.post<{ sent: number; durationMs: number }>(`/api/mw/kafka/${conn.id}/messages/produce`, {
        topic: prodTopic,
        key: prodKey,
        value: payload,
        count: prodCount,
      });
      toast.success(L(`已发送 ${res.sent} 条消息 (${res.durationMs} ms)`, `Sent ${res.sent} message(s) in ${res.durationMs} ms`));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setProducing(false);
    }
  };

  const handleBenchmark = async () => {
    if (!benchTopic) {
      toast.warning(L('请选择压测 Topic', 'Select a topic for benchmark'));
      return;
    }
    setBenchRunning(true);
    setBenchResult(null);
    try {
      const res = await api.post<KafkaBenchResult>(`/api/mw/kafka/${conn.id}/benchmark`, {
        mode: benchMode,
        topic: benchTopic,
        numRecords: benchRecords,
        recordSize: benchSize,
        throughput: -1,
      });
      setBenchResult(res);
      toast.success(L('性能测试完成', 'Benchmark finished'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setBenchRunning(false);
    }
  };

  const filteredTopics = topics.filter((t) => !topicSearch.trim() || t.name.toLowerCase().includes(topicSearch.trim().toLowerCase()));
  const totalGroupLag = groupOffsets.reduce((acc, r) => acc + Math.max(0, r.lag), 0);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-4 py-2">
        <div className="flex flex-wrap items-center gap-1">
          {([
            ['cluster', Server, L('集群概览', 'Cluster')],
            ['topics', Layers, L('Topics 管理', 'Topics')],
            ['groups', Users, L('消费组与积压', 'Consumer Groups')],
            ['messages', MessageSquareText, L('消息查询与实时消费', 'Messages & Live Tail')],
            ['test', Gauge, L('发消息与压测', 'Produce & Benchmark')],
          ] as const).map(([key, Icon, label]) => (
            <button
              key={key}
              onClick={() => setSubTab(key)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                subTab === key
                  ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                  : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* 1. Cluster Overview */}
      {subTab === 'cluster' && (
        <div className="flex-1 space-y-4 overflow-y-auto p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">{L('Kafka 集群与 Broker 节点', 'Kafka Cluster & Brokers')}</h3>
            <button
              onClick={() => void loadCluster()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingCluster ? 'animate-spin' : ''}`} />
              {L('刷新', 'Refresh')}
            </button>
          </div>
          {loadingCluster ? (
            <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
              <Loader2 className="h-4 w-4 animate-spin" />
              {L('加载集群元数据...', 'Loading cluster metadata...')}
            </div>
          ) : cluster ? (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="ops-card rounded-xl p-4">
                  <div className="text-xs text-[var(--text-muted)]">Broker {L('节点数', 'Count')}</div>
                  <div className="mt-1 font-mono text-xl font-bold text-sky-400">{cluster.brokers.length}</div>
                </div>
                <div className="ops-card rounded-xl p-4">
                  <div className="text-xs text-[var(--text-muted)]">Cluster ID</div>
                  <div className="mt-1 truncate font-mono text-sm font-semibold text-[var(--text-primary)]">
                    {cluster.clusterId || '-'}
                  </div>
                </div>
                <div className="ops-card rounded-xl p-4">
                  <div className="text-xs text-[var(--text-muted)]">{L('元数据模式', 'Metadata Mode')}</div>
                  <div className="mt-1 font-mono text-sm font-semibold text-emerald-400">{cluster.mode || 'Standard'}</div>
                </div>
              </div>
              <div className="ops-card overflow-hidden rounded-xl">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                    <tr>
                      <th className="px-4 py-2.5">Broker ID</th>
                      <th className="px-4 py-2.5">{L('接入地址', 'Endpoint')}</th>
                      <th className="px-4 py-2.5">Rack</th>
                      <th className="px-4 py-2.5">{L('角色', 'Role')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                    {cluster.brokers.map((b) => (
                      <tr key={b.id}>
                        <td className="px-4 py-2.5 font-semibold text-[var(--text-primary)]">{b.id}</td>
                        <td className="px-4 py-2.5 text-sky-400">{b.endpoint}</td>
                        <td className="px-4 py-2.5 text-[var(--text-muted)]">{b.rack || '-'}</td>
                        <td className="px-4 py-2.5">
                          {b.isController ? (
                            <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-400">
                              Controller
                            </span>
                          ) : (
                            <span className="text-[var(--text-muted)]">Broker</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* 2. Topics Management */}
      {subTab === 'topics' && (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <div className="flex w-80 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]">
            <div className="space-y-2 border-b border-[var(--border-subtle)] p-2.5">
              <div className="flex gap-1.5">
                <input
                  value={topicSearch}
                  onChange={(e) => setTopicSearch(e.target.value)}
                  placeholder={L('搜索 Topic...', 'Search topics...')}
                  className="ops-input flex-1 rounded-lg px-2.5 py-1.5 text-xs"
                />
                <button
                  onClick={() => void loadTopics()}
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1.5 hover:bg-[var(--bg-elevated)]"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingTopics ? 'animate-spin' : ''}`} />
                </button>
              </div>
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                  <input type="checkbox" checked={includeInternal} onChange={(e) => setIncludeInternal(e.target.checked)} />
                  {L('显示内部 Topic', 'Show internal')}
                </label>
                {!readOnly && (
                  <button
                    onClick={() => setCreateTopicOpen(true)}
                    className="keep-white inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    {L('新建 Topic', 'New Topic')}
                  </button>
                )}
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-1.5">
              {loadingTopics ? (
                <div className="flex items-center justify-center py-8 text-xs text-[var(--text-muted)]">
                  <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
                  {L('加载中...', 'Loading...')}
                </div>
              ) : filteredTopics.length === 0 ? (
                <div className="py-8 text-center text-xs text-[var(--text-muted)]">{L('暂无 Topic', 'No topics found')}</div>
              ) : (
                <div className="space-y-0.5">
                  {filteredTopics.map((t) => (
                    <button
                      key={t.name}
                      onClick={() => void loadTopicDetail(t.name)}
                      className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs ${
                        selectedTopic === t.name
                          ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                          : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-1.5 truncate font-mono font-medium">
                        {loadingTopicDetail && selectedTopic === t.name && <Loader2 className="h-3 w-3 shrink-0 animate-spin text-sky-400" />}
                        <span className="truncate">{t.name}</span>
                      </span>
                      <span className="ml-2 shrink-0 rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
                        P:{t.partitions} / RF:{t.replicationFactor}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="flex-1 overflow-y-auto bg-[var(--bg-surface)] p-4">
            {loadingTopicDetail ? (
              <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <Loader2 className="h-4 w-4 animate-spin" />
                {L('加载 Topic 分区与配置...', 'Loading partitions & configs...')}
              </div>
            ) : !topicDetail ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                {L('点击左侧 Topic 查看分区偏移量、副本 ISR 与动态配置', 'Select a topic on the left to inspect partitions, offsets, and configs')}
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <div>
                    <h3 className="font-mono text-base font-semibold text-[var(--text-primary)]">{topicDetail.name}</h3>
                    <div className="mt-0.5 text-xs text-[var(--text-muted)]">
                      {topicDetail.partitions.length} {L('分区', 'partitions')} · {L('估算总消息数', 'approx messages')}:{' '}
                      <span className="font-mono font-semibold text-sky-400">{topicDetail.totalMessages.toLocaleString()}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => {
                        setMsgTopic(topicDetail.name);
                        setSubTab('messages');
                      }}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
                    >
                      {L('查看消息', 'Browse Messages')}
                    </button>
                    {!readOnly && (
                      <button
                        onClick={() => void handleDeleteTopic(topicDetail.name)}
                        disabled={deletingTopic}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-400 hover:bg-rose-500/20 disabled:opacity-50"
                      >
                        {deletingTopic ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                        {deletingTopic ? L('删除中...', 'Deleting...') : L('删除 Topic', 'Delete')}
                      </button>
                    )}
                  </div>
                </div>

                {/* Partitions Table */}
                <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                      <tr>
                        <th className="px-3 py-2">Partition</th>
                        <th className="px-3 py-2">Leader</th>
                        <th className="px-3 py-2">Replicas</th>
                        <th className="px-3 py-2">ISR</th>
                        <th className="px-3 py-2">Earliest</th>
                        <th className="px-3 py-2">Latest</th>
                        <th className="px-3 py-2">{L('消息数', 'Messages')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                      {topicDetail.partitions.map((p) => (
                        <tr key={p.partition}>
                          <td className="px-3 py-1.5 font-semibold">{p.partition}</td>
                          <td className="px-3 py-1.5 text-sky-400">{p.leader}</td>
                          <td className="px-3 py-1.5">{(p.replicas || []).join(', ')}</td>
                          <td className="px-3 py-1.5 text-emerald-400">{(p.isr || []).join(', ')}</td>
                          <td className="px-3 py-1.5 text-[var(--text-muted)]">{p.earliestOffset}</td>
                          <td className="px-3 py-1.5 text-[var(--text-muted)]">{p.latestOffset}</td>
                          <td className="px-3 py-1.5 font-semibold">{p.messages.toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* Configs & Alter Controls */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <div className="rounded-lg border border-[var(--border-subtle)] p-3">
                    <h4 className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">{L('当前动态配置', 'Topic Configs')}</h4>
                    {Object.keys(topicDetail.configs).length === 0 ? (
                      <div className="text-xs text-[var(--text-muted)]">{L('使用集群默认配置', 'Using broker defaults')}</div>
                    ) : (
                      <div className="space-y-1 font-mono text-xs">
                        {Object.entries(topicDetail.configs).map(([k, v]) => (
                          <div key={k} className="flex justify-between gap-2">
                            <span className="text-[var(--text-muted)]">{k}</span>
                            <span className="text-[var(--text-primary)]">{v}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {!readOnly && (
                    <div className="space-y-2.5 rounded-lg border border-[var(--border-subtle)] p-3">
                      <h4 className="text-xs font-semibold text-[var(--text-secondary)]">{L('扩容分区 / 修改配置', 'Expand Partitions / Alter Config')}</h4>
                      <div className="flex gap-2">
                        <input
                          value={alterParts}
                          onChange={(e) => setAlterParts(e.target.value)}
                          type="number"
                          placeholder={L(`目标分区数 (> ${topicDetail.partitions.length})`, `New partition count (> ${topicDetail.partitions.length})`)}
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                      </div>
                      <div className="flex gap-2">
                        <input
                          value={alterCfgKey}
                          onChange={(e) => setAlterCfgKey(e.target.value)}
                          placeholder="retention.ms"
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <input
                          value={alterCfgVal}
                          onChange={(e) => setAlterCfgVal(e.target.value)}
                          placeholder="604800000"
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                      </div>
                      <button
                        onClick={handleAlterTopic}
                        disabled={alteringTopic}
                        className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                      >
                        {alteringTopic && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                        {alteringTopic ? L('应用中...', 'Applying...') : L('应用变更', 'Apply Changes')}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 3. Consumer Groups & Lag */}
      {subTab === 'groups' && (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <div className="flex w-72 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3 py-2.5">
              <span className="text-xs font-semibold text-[var(--text-secondary)]">Consumer Groups</span>
              <button onClick={() => void loadGroups()} className="rounded p-1 hover:bg-[var(--bg-elevated)]">
                <RefreshCw className={`h-3.5 w-3.5 ${loadingGroups ? 'animate-spin' : ''}`} />
              </button>
            </div>
            <div className="flex-1 space-y-0.5 overflow-y-auto p-1.5">
              {groups.length === 0 ? (
                <div className="py-8 text-center text-xs text-[var(--text-muted)]">{L('暂无消费组', 'No consumer groups')}</div>
              ) : (
                groups.map((g) => (
                  <button
                    key={g.groupId}
                    onClick={() => void loadGroupDetail(g.groupId)}
                    className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs ${
                      selectedGroup === g.groupId
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-1.5 truncate font-mono">
                      {loadingGroupDetail && selectedGroup === g.groupId && <Loader2 className="h-3 w-3 shrink-0 animate-spin text-sky-400" />}
                      <span className="truncate">{g.groupId}</span>
                    </span>
                    {g.state && (
                      <span className="ml-1.5 shrink-0 rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
                        {g.state}
                      </span>
                    )}
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="flex-1 overflow-y-auto bg-[var(--bg-surface)] p-4">
            {loadingGroupDetail ? (
              <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                <Loader2 className="h-4 w-4 animate-spin" />
                {L('查询消费位点与积压...', 'Loading group offsets & lag...')}
              </div>
            ) : !selectedGroup ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                {L('选择左侧消费组查看积压（Lag）与重置 Offset', 'Select a consumer group to inspect lag or reset offsets')}
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <div>
                    <h3 className="font-mono text-base font-semibold text-[var(--text-primary)]">{selectedGroup}</h3>
                    <div className="mt-0.5 text-xs text-[var(--text-muted)]">
                      {L('总积压 Lag', 'Total Lag')}:{' '}
                      <span className={`font-mono font-bold ${totalGroupLag > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
                        {totalGroupLag.toLocaleString()}
                      </span>
                    </div>
                  </div>
                  {!readOnly && (
                    <button
                      onClick={() => {
                        setResetTopic(groupOffsets[0]?.topic || topics[0]?.name || '');
                        setResetPreview(null);
                        setResetOpen(true);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-400 hover:bg-amber-500/20"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      {L('重置 Offset', 'Reset Offsets')}
                    </button>
                  )}
                </div>

                <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                      <tr>
                        <th className="px-3 py-2">Topic</th>
                        <th className="px-3 py-2">Partition</th>
                        <th className="px-3 py-2">Current Offset</th>
                        <th className="px-3 py-2">Log End</th>
                        <th className="px-3 py-2">Lag</th>
                        <th className="px-3 py-2">Client / Host</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                      {groupOffsets.map((row, idx) => (
                        <tr key={`${row.topic}-${row.partition}-${idx}`}>
                          <td className="px-3 py-1.5 font-medium text-[var(--text-primary)]">{row.topic}</td>
                          <td className="px-3 py-1.5">{row.partition}</td>
                          <td className="px-3 py-1.5">{row.currentOffset}</td>
                          <td className="px-3 py-1.5">{row.logEndOffset}</td>
                          <td className="px-3 py-1.5">
                            <span
                              className={`rounded px-1.5 py-0.5 font-semibold ${
                                row.lag > 100
                                  ? 'bg-rose-500/15 text-rose-400'
                                  : row.lag > 0
                                    ? 'bg-amber-500/15 text-amber-400'
                                    : 'bg-emerald-500/15 text-emerald-400'
                              }`}
                            >
                              {row.lag}
                            </span>
                          </td>
                          <td className="px-3 py-1.5 text-[var(--text-muted)]">
                            {row.clientId || '-'} {row.host ? `(${row.host})` : ''}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. Messages & Live Tail */}
      {subTab === 'messages' && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden p-4">
          <div className="mb-3 flex flex-wrap items-end gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
            <div>
              <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Topic</label>
              <select value={msgTopic} onChange={(e) => setMsgTopic(e.target.value)} className="ops-input w-48 rounded-lg px-2 py-1.5 font-mono text-xs">
                <option value="">{L('-- 选择 Topic --', '-- Select Topic --')}</option>
                {topics.map((t) => (
                  <option key={t.name} value={t.name}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('分区', 'Partition')}</label>
              <input
                type="number"
                min={-1}
                value={msgPartition}
                onChange={(e) => setMsgPartition(Number(e.target.value))}
                className="ops-input w-20 rounded-lg px-2 py-1.5 font-mono text-xs"
                title={L('-1 表示全部分区', '-1 for all partitions')}
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('起始位置', 'Start')}</label>
              <select value={msgStartMode} onChange={(e) => setMsgStartMode(e.target.value as any)} className="ops-input rounded-lg px-2 py-1.5 text-xs">
                <option value="latest">{L('最新 N 条', 'Latest N')}</option>
                <option value="earliest">{L('从最早开始', 'Earliest')}</option>
                <option value="offset">{L('指定 Offset', 'Offset')}</option>
              </select>
            </div>
            {msgStartMode === 'offset' && (
              <div>
                <label className="mb-1 block text-[11px] text-[var(--text-muted)]">Offset</label>
                <input value={msgOffset} onChange={(e) => setMsgOffset(e.target.value)} className="ops-input w-24 rounded-lg px-2 py-1.5 font-mono text-xs" />
              </div>
            )}
            <div>
              <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('条数', 'Limit')}</label>
              <input type="number" min={1} max={500} value={msgLimit} onChange={(e) => setMsgLimit(Number(e.target.value))} className="ops-input w-20 rounded-lg px-2 py-1.5 font-mono text-xs" />
            </div>
            <div className="flex-1">
              <label className="mb-1 block text-[11px] text-[var(--text-muted)]">{L('关键字过滤', 'Keyword')}</label>
              <input value={msgKeyword} onChange={(e) => setMsgKeyword(e.target.value)} placeholder={L('按 Key/Value 过滤...', 'Filter key/value...')} className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs" />
            </div>
            <button
              onClick={handleQueryMessages}
              disabled={loadingMsgs}
              className="keep-white inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {loadingMsgs ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              {L('拉取消息', 'Fetch')}
            </button>
            {!tailActive ? (
              <button
                onClick={startLiveTail}
                className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20"
              >
                <Radio className="h-3.5 w-3.5" />
                Live Tail
              </button>
            ) : (
              <>
                <button
                  onClick={() => setTailPaused((p) => !p)}
                  className="inline-flex items-center gap-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-400"
                >
                  {tailPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
                  {tailPaused ? L('继续', 'Resume') : L('暂停', 'Pause')}
                </button>
                <button
                  onClick={stopLiveTail}
                  className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-xs text-rose-400"
                >
                  <Square className="h-3.5 w-3.5" />
                  {L('停止', 'Stop')}
                </button>
              </>
            )}
            <button
              onClick={() => {
                if (messages.length === 0) return;
                const rows = messages.map((m) => [m.partition, m.offset, m.timestamp || '', m.key || '', m.value || '']);
                const fname = exportRowsToCSV(
                  ['partition', 'offset', 'timestamp', 'key', 'value'],
                  rows,
                  `${conn.name}_${msgTopic || 'messages'}`
                );
                toast.success(L(`已导出 ${messages.length} 条消息 (CSV)：${fname}`, `Exported ${messages.length} message(s) to CSV: ${fname}`));
              }}
              disabled={messages.length === 0}
              className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-40"
              title={L('将当前查询到的消息结果导出为 CSV', 'Export fetched messages as CSV')}
            >
              <Download className="h-3.5 w-3.5" />
              {L('导出 CSV', 'CSV')}
            </button>
          </div>

          <div className="min-h-0 flex-1 overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]">
            {messages.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                {tailActive ? L('实时监听中，等待新消息到达...', 'Listening for new messages...') : L('点击“拉取消息”或开启 Live Tail 实时消费', 'Click Fetch or start Live Tail to inspect messages')}
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                  <tr>
                    <th className="w-16 px-3 py-2">Part</th>
                    <th className="w-24 px-3 py-2">Offset</th>
                    <th className="w-44 px-3 py-2">Timestamp</th>
                    <th className="w-36 px-3 py-2">Key</th>
                    <th className="px-3 py-2">Value</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                  {messages.map((m, idx) => (
                    <tr
                      key={`${m.partition}-${m.offset}-${idx}`}
                      onClick={() => setMsgDetail(m)}
                      className="cursor-pointer hover:bg-[var(--bg-surface-hover)]"
                    >
                      <td className="px-3 py-1.5 text-sky-400">{m.partition}</td>
                      <td className="px-3 py-1.5">{m.offset}</td>
                      <td className="px-3 py-1.5 text-[11px] text-[var(--text-muted)]">{m.timestamp || '-'}</td>
                      <td className="max-w-[140px] truncate px-3 py-1.5 text-amber-400">{m.key || '-'}</td>
                      <td className="max-w-lg truncate px-3 py-1.5 text-[var(--text-primary)]">{m.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* 5. Produce & Benchmark */}
      {subTab === 'test' && (
        <div className="grid flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          {/* Quick Producer */}
          <div className="ops-card space-y-3 rounded-xl p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Send className="h-4 w-4 text-sky-400" />
              {L('发送测试消息', 'Send Test Messages')}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">Topic</label>
                <select value={prodTopic} onChange={(e) => setProdTopic(e.target.value)} className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs">
                  <option value="">{L('-- 选择 Topic --', '-- Select Topic --')}</option>
                  {topics.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('批量发送条数 (1-1000)', 'Batch Count (1-1000)')}</label>
                <input type="number" min={1} max={1000} value={prodCount} onChange={(e) => setProdCount(Number(e.target.value))} className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs" />
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">Message Key ({L('可选，支持 {{index}}', 'optional, supports {{index}}')})</label>
              <input value={prodKey} onChange={(e) => setProdKey(e.target.value)} placeholder="order-{{index}}" className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs" />
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">Payload ({L('支持 {{index}} 与 {{timestamp}}，可拖选局部文本点击「选择执行」发送', 'supports {{index}} and {{timestamp}}; select text to send selection only')})</label>
              <textarea
                rows={6}
                value={prodValue}
                onChange={(e) => {
                  setProdValue(e.target.value);
                  const el = e.currentTarget;
                  setSelectedProdValue(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
                }}
                onSelect={(e) => {
                  const el = e.currentTarget;
                  setSelectedProdValue(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
                }}
                onMouseUp={(e) => {
                  const el = e.currentTarget;
                  setSelectedProdValue(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
                }}
                onKeyUp={(e) => {
                  const el = e.currentTarget;
                  setSelectedProdValue(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
                }}
                className="ops-input w-full rounded-lg bg-[var(--bg-code)] p-2.5 font-mono text-xs"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleProduce()}
                disabled={producing || readOnly}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {producing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
                {L('发送消息', 'Send')}
              </button>
              <button
                type="button"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => void handleProduce(selectedProdValue)}
                disabled={producing || readOnly || !selectedProdValue.trim()}
                title={
                  selectedProdValue.trim()
                    ? L('仅发送当前选中的消息文本', 'Send only the selected payload text')
                    : L('请先在 Payload 编辑区拖选文本', 'Select payload text first to enable Run Selected')
                }
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                  selectedProdValue.trim()
                    ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/25'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
                }`}
              >
                <Send className="h-3.5 w-3.5" />
                {L('选择执行', 'Run Selected')}
              </button>
            </div>
          </div>

          {/* Performance Benchmark */}
          <div className="ops-card space-y-3 rounded-xl p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Activity className="h-4 w-4 text-emerald-400" />
              {L('连通性与吞吐延迟测试', 'Throughput & Latency Benchmark')}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('测试模式', 'Mode')}</label>
                <select value={benchMode} onChange={(e) => setBenchMode(e.target.value as any)} className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs">
                  <option value="producer">{L('生产压测 (Producer)', 'Producer Benchmark')}</option>
                  <option value="consumer">{L('消费压测 (Consumer)', 'Consumer Benchmark')}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('目标 Topic', 'Target Topic')}</label>
                <select value={benchTopic} onChange={(e) => setBenchTopic(e.target.value)} className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs">
                  <option value="">{L('-- 选择 Topic --', '-- Select Topic --')}</option>
                  {topics.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('消息数量', 'Num Records')}</label>
                <input type="number" min={10} max={200000} value={benchRecords} onChange={(e) => setBenchRecords(Number(e.target.value))} className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs" />
              </div>
              {benchMode === 'producer' && (
                <div>
                  <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('单条字节数', 'Record Size (B)')}</label>
                  <input type="number" min={16} max={65536} value={benchSize} onChange={(e) => setBenchSize(Number(e.target.value))} className="ops-input w-full rounded-lg px-2.5 py-1.5 font-mono text-xs" />
                </div>
              )}
            </div>
            <button
              onClick={handleBenchmark}
              disabled={benchRunning || (benchMode === 'producer' && readOnly)}
              className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {benchRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Gauge className="h-3.5 w-3.5" />}
              {benchRunning ? L('压测进行中...', 'Benchmarking...') : L('开始压测', 'Run Benchmark')}
            </button>

            {benchResult && (
              <div className="grid grid-cols-2 gap-2.5 pt-2 sm:grid-cols-3">
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                  <div className="text-[11px] text-[var(--text-muted)]">Records / sec</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-sky-400">
                    {benchResult.recordsPerSec.toFixed(1)}
                  </div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                  <div className="text-[11px] text-[var(--text-muted)]">Throughput</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-emerald-400">
                    {benchResult.mbPerSec.toFixed(2)} MB/s
                  </div>
                </div>
                <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5">
                  <div className="text-[11px] text-[var(--text-muted)]">Avg / Max Lat</div>
                  <div className="mt-0.5 font-mono text-sm font-bold text-amber-400">
                    {benchResult.avgLatencyMs.toFixed(1)} / {benchResult.maxLatencyMs.toFixed(1)} ms
                  </div>
                </div>
                {benchResult.p95Ms > 0 && (
                  <div className="col-span-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5 font-mono text-xs text-[var(--text-secondary)]">
                    P50: {benchResult.p50Ms} ms · P95: {benchResult.p95Ms} ms · P99: {benchResult.p99Ms} ms
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Create Topic Modal */}
      {createTopicOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <form onSubmit={handleCreateTopic} className="ops-card w-full max-w-md space-y-3 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{L('新建 Kafka Topic', 'Create Kafka Topic')}</h3>
              <button type="button" onClick={() => setCreateTopicOpen(false)}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">Topic Name *</label>
              <input value={ctName} onChange={(e) => setCtName(e.target.value)} required className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('分区数', 'Partitions')}</label>
                <input type="number" min={1} value={ctParts} onChange={(e) => setCtParts(Number(e.target.value))} className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('副本因子', 'Replication Factor')}</label>
                <input type="number" min={1} value={ctRF} onChange={(e) => setCtRF(Number(e.target.value))} className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">retention.ms ({L('可选', 'optional')})</label>
                <input value={ctRetentionMs} onChange={(e) => setCtRetentionMs(e.target.value)} placeholder="604800000" className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">cleanup.policy</label>
                <select value={ctCleanup} onChange={(e) => setCtCleanup(e.target.value)} className="ops-input w-full rounded-lg px-2 py-1.5 text-xs">
                  <option value="">{L('默认', 'Default')}</option>
                  <option value="delete">delete</option>
                  <option value="compact">compact</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setCreateTopicOpen(false)} className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]">
                {L('取消', 'Cancel')}
              </button>
              <button
                type="submit"
                disabled={creatingTopic}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                {creatingTopic && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {creatingTopic ? L('创建中...', 'Creating...') : L('创建', 'Create')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Offset Reset 2-Step Modal */}
      {resetOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="ops-card w-full max-w-lg space-y-3 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">
                {L('重置消费组 Offset', 'Reset Consumer Group Offsets')} — <span className="font-mono text-sky-400">{selectedGroup}</span>
              </h3>
              <button onClick={() => setResetOpen(false)}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">Topic</label>
                <select value={resetTopic} onChange={(e) => setResetTopic(e.target.value)} className="ops-input w-full rounded-lg px-2 py-1.5 font-mono text-xs">
                  {topics.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('重置策略', 'Strategy')}</label>
                <select value={resetStrategy} onChange={(e) => setResetStrategy(e.target.value as any)} className="ops-input w-full rounded-lg px-2 py-1.5 text-xs">
                  <option value="latest">{L('最新位置 (Latest)', 'Latest')}</option>
                  <option value="earliest">{L('最早位置 (Earliest)', 'Earliest')}</option>
                  <option value="offset">{L('指定 Offset', 'Specific Offset')}</option>
                  <option value="datetime">{L('指定时间点', 'Timestamp')}</option>
                </select>
              </div>
            </div>
            {resetStrategy === 'offset' && (
              <input value={resetOffsetVal} onChange={(e) => setResetOffsetVal(e.target.value)} placeholder="0" className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
            )}
            {resetStrategy === 'datetime' && (
              <input value={resetDatetime} onChange={(e) => setResetDatetime(e.target.value)} placeholder="2026-12-01T00:00:00.000" className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
            )}

            {resetPreview && (
              <div className="max-h-44 overflow-y-auto rounded-lg border border-amber-500/30 bg-amber-500/5 p-2.5">
                <div className="mb-1.5 text-xs font-semibold text-amber-400">
                  {L('预演变更预览（尚未生效，确认后点击“正式执行”）：', 'Dry-Run Preview (not yet committed):')}
                </div>
                <div className="space-y-1 font-mono text-xs">
                  {resetPreview.rows.map((r) => (
                    <div key={`${r.topic}-${r.partition}`}>
                      {r.topic} [P{r.partition}] → <span className="font-bold text-sky-400">{r.newOffset}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setResetOpen(false)} className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]">
                {L('取消', 'Cancel')}
              </button>
              <button
                onClick={() => void handleOffsetReset(false)}
                disabled={resetLoading !== ''}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] disabled:opacity-50"
              >
                {resetLoading === 'dryrun' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {L('1. 预演检查', '1. Preview Dry-Run')}
              </button>
              <button
                onClick={() => void handleOffsetReset(true)}
                disabled={resetLoading !== '' || !resetPreview}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-40"
              >
                {resetLoading === 'execute' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {L('2. 正式执行', '2. Commit Reset')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Message Detail Modal */}
      {msgDetail && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={() => setMsgDetail(null)}>
          <div className="ops-card w-full max-w-2xl rounded-xl p-4" onClick={(e) => e.stopPropagation()}>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">
                {msgDetail.topic} · P{msgDetail.partition} · Offset {msgDetail.offset}
              </span>
              <button onClick={() => setMsgDetail(null)} className="rounded p-1 hover:bg-[var(--bg-elevated)]">
                <X className="h-4 w-4" />
              </button>
            </div>
            {msgDetail.key && (
              <div className="mb-2 font-mono text-xs text-amber-400">Key: {msgDetail.key}</div>
            )}
            <pre className="max-h-96 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-xs text-[var(--text-primary)]">
              {(() => {
                try {
                  return JSON.stringify(JSON.parse(msgDetail.value), null, 2);
                } catch {
                  return msgDetail.value;
                }
              })()}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
