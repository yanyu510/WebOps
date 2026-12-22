import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Check,
  Clock,
  Download,
  KeyRound,
  Loader2,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Terminal,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, apiDownload } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import { exportRowsToCSV } from '../../utils/resultExport';
import type {
  MiddlewareConnection,
  RedisInfoSummary,
  RedisKeyDetail,
  RedisKeyItem,
  RedisScanResult,
} from '../../types';

interface Props {
  conn: MiddlewareConnection;
  isViewer: boolean;
}

const TYPE_COLORS: Record<string, string> = {
  string: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
  hash: 'bg-violet-500/15 text-violet-400 border-violet-500/30',
  list: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  set: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  zset: 'bg-pink-500/15 text-pink-400 border-pink-500/30',
  stream: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
};

export const RedisWorkbench: React.FC<Props> = ({ conn, isViewer }) => {
  const { L } = useI18n();
  const readOnly = isViewer || conn.readOnly;

  const [subTab, setSubTab] = useState<'keys' | 'console' | 'info'>('keys');
  const [dbIdx, setDbIdx] = useState(0);
  const [pattern, setPattern] = useState('*');
  const [typeFilter, setTypeFilter] = useState('all');

  const [keys, setKeys] = useState<RedisKeyItem[]>([]);
  const [cursor, setCursor] = useState('0');
  const [scanDone, setScanDone] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [checkedKeys, setCheckedKeys] = useState<Set<string>>(new Set());

  const [selectedKey, setSelectedKey] = useState<string>('');
  const [keyDetail, setKeyDetail] = useState<RedisKeyDetail | null>(null);
  const [loadingKey, setLoadingKey] = useState(false);

  // Editors
  const [strDraft, setStrDraft] = useState('');
  const [ttlDraft, setTtlDraft] = useState('-1');
  const [newField, setNewField] = useState('');
  const [newVal, setNewVal] = useState('');
  const [newScore, setNewScore] = useState('0');
  const [savingAction, setSavingAction] = useState<string>('');
  const [editingRow, setEditingRow] = useState<{
    type: 'hash' | 'list' | 'set' | 'zset';
    rowKey: string;
    index?: number;
    oldField?: string;
    oldValue?: string;
    field: string;
    value: string;
    score: string;
  } | null>(null);
  const [deletingKeys, setDeletingKeys] = useState(false);
  const [exportingJSON, setExportingJSON] = useState(false);
  const [importingJSON, setImportingJSON] = useState(false);

  // New Key Modal
  const [newKeyOpen, setNewKeyOpen] = useState(false);
  const [nkName, setNkName] = useState('');
  const [nkType, setNkType] = useState<'string' | 'hash' | 'list' | 'set' | 'zset'>('string');
  const [nkField, setNkField] = useState('');
  const [nkScore, setNkScore] = useState('0');
  const [nkValue, setNkValue] = useState('');
  const [nkTTL, setNkTTL] = useState('');

  // Command Console (multi-line scratchpad with Run All + Run Selected)
  const [cmdInput, setCmdInput] = useState('');
  const [selectedCmdText, setSelectedCmdText] = useState('');
  const [cmdLogs, setCmdLogs] = useState<{ cmd: string; output: string; error?: boolean; ms: number }[]>([]);
  const [runningCmd, setRunningCmd] = useState(false);

  // Server Info
  const [info, setInfo] = useState<RedisInfoSummary | null>(null);
  const [loadingInfo, setLoadingInfo] = useState(false);

  const scanKeys = useCallback(
    async (reset: boolean, nextCursor = '0') => {
      setScanning(true);
      try {
        const cur = reset ? '0' : nextCursor;
        const res = await api.get<RedisScanResult>(
          `/api/mw/redis/${conn.id}/scan?db=${dbIdx}&cursor=${encodeURIComponent(cur)}&pattern=${encodeURIComponent(pattern || '*')}&count=100&type=${encodeURIComponent(typeFilter)}`
        );
        setKeys((prev) => (reset ? res.keys || [] : [...prev, ...(res.keys || [])]));
        setCursor(res.cursor || '0');
        setScanDone(Boolean(res.done));
        if (reset) setCheckedKeys(new Set());
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setScanning(false);
      }
    },
    [conn.id, dbIdx, pattern, typeFilter]
  );

  const loadKeyDetail = useCallback(
    async (key: string) => {
      setSelectedKey(key);
      setEditingRow(null);
      setLoadingKey(true);
      try {
        const res = await api.get<RedisKeyDetail>(
          `/api/mw/redis/${conn.id}/key?db=${dbIdx}&key=${encodeURIComponent(key)}`
        );
        setKeyDetail(res);
        setTtlDraft(String(res.ttl));
        if (res.type === 'string') {
          setStrDraft(typeof res.value === 'string' ? res.value : JSON.stringify(res.value ?? ''));
        }
      } catch (err: any) {
        toast.error(err.message);
        setKeyDetail(null);
      } finally {
        setLoadingKey(false);
      }
    },
    [conn.id, dbIdx]
  );

  const loadInfo = useCallback(async () => {
    setLoadingInfo(true);
    try {
      const res = await api.get<RedisInfoSummary>(`/api/mw/redis/${conn.id}/info?db=${dbIdx}`);
      setInfo(res);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingInfo(false);
    }
  }, [conn.id, dbIdx]);

  useEffect(() => {
    let defaultDb = 0;
    try {
      const o = conn.optionsJson ? JSON.parse(conn.optionsJson) : {};
      defaultDb = Number(o.redisDb || 0);
    } catch {
      defaultDb = 0;
    }
    setDbIdx(defaultDb);
    setSelectedKey('');
    setKeyDetail(null);
    setInfo(null);
  }, [conn.id, conn.optionsJson]);

  useEffect(() => {
    if (subTab === 'keys') {
      void scanKeys(true);
    } else if (subTab === 'info') {
      void loadInfo();
    }
  }, [subTab, dbIdx, scanKeys, loadInfo]);

  const mutateKey = async (payload: Record<string, any>, successMsg?: string, actionTag = 'save') => {
    setSavingAction(actionTag);
    try {
      await api.post(`/api/mw/redis/${conn.id}/key`, { db: dbIdx, ...payload });
      toast.success(successMsg || L('已更新', 'Updated'));
      if (payload.key) {
        await loadKeyDetail(payload.key);
      }
      void scanKeys(true);
      return true;
    } catch (err: any) {
      toast.error(err.message);
      return false;
    } finally {
      setSavingAction('');
    }
  };

  const commitInlineRedisEdit = async () => {
    if (!editingRow || !keyDetail) return;
    if (editingRow.type === 'hash') {
      if (!editingRow.field.trim()) {
        toast.warning(L('Field 不能为空', 'Field cannot be empty'));
        return;
      }
      const ok = await mutateKey(
        {
          key: keyDetail.key,
          type: 'hash',
          action: 'update',
          oldField: editingRow.oldField,
          field: editingRow.field,
          value: editingRow.value,
        },
        L('Hash 字段已更新', 'Hash field updated'),
        `edit:${editingRow.rowKey}`
      );
      if (ok) setEditingRow(null);
      return;
    }
    if (editingRow.type === 'list') {
      const ok = await mutateKey(
        {
          key: keyDetail.key,
          type: 'list',
          action: 'update',
          index: editingRow.index ?? 0,
          value: editingRow.value,
        },
        L('List 元素已更新', 'List item updated'),
        `edit:${editingRow.rowKey}`
      );
      if (ok) setEditingRow(null);
      return;
    }
    if (editingRow.type === 'set') {
      const ok = await mutateKey(
        {
          key: keyDetail.key,
          type: 'set',
          action: 'update',
          oldValue: editingRow.oldValue,
          value: editingRow.value,
        },
        L('Set 成员已更新', 'Set member updated'),
        `edit:${editingRow.rowKey}`
      );
      if (ok) setEditingRow(null);
      return;
    }
    if (editingRow.type === 'zset') {
      const scoreNum = Number(editingRow.score);
      if (Number.isNaN(scoreNum)) {
        toast.warning(L('Score 必须为有效数字', 'Score must be a valid number'));
        return;
      }
      const ok = await mutateKey(
        {
          key: keyDetail.key,
          type: 'zset',
          action: 'update',
          oldValue: editingRow.oldValue,
          value: editingRow.value,
          score: scoreNum,
        },
        L('ZSet 成员已更新', 'ZSet member updated'),
        `edit:${editingRow.rowKey}`
      );
      if (ok) setEditingRow(null);
    }
  };

  const handleDeleteKeys = async (targets: string[]) => {
    if (targets.length === 0) return;
    const ok = await confirmDialog({
      title: L('删除 Redis 键', 'Delete Redis Keys'),
      message: L(`确定永久删除选中的 ${targets.length} 个 Key 吗？`, `Permanently delete ${targets.length} selected key(s)?`),
      confirmText: L('确认删除', 'Delete'),
      danger: true,
    });
    if (!ok) return;
    setDeletingKeys(true);
    try {
      await api.delete(`/api/mw/redis/${conn.id}/keys`, { db: dbIdx, keys: targets });
      toast.success(L('删除成功', 'Deleted'));
      if (targets.includes(selectedKey)) {
        setSelectedKey('');
        setKeyDetail(null);
      }
      void scanKeys(true);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setDeletingKeys(false);
    }
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nkName.trim()) return;
    const ttlNum = nkTTL.trim() ? Number(nkTTL) : undefined;
    await mutateKey(
      {
        key: nkName.trim(),
        type: nkType,
        action: 'add',
        field: nkField.trim(),
        value: nkValue,
        score: Number(nkScore) || 0,
        ttl: ttlNum && !Number.isNaN(ttlNum) ? ttlNum : undefined,
      },
      L('已创建键', 'Key created'),
      'create'
    );
    setNewKeyOpen(false);
    setNkName('');
    setNkField('');
    setNkValue('');
    setNkTTL('');
  };

  const handleRunCommand = async (cmdOverride?: string, confirmDangerous = false) => {
    const raw = (cmdOverride ?? cmdInput).trim();
    if (!raw) {
      toast.warning(L('请输入或选中要执行的 Redis 命令', 'Enter or select a Redis command to run'));
      return;
    }
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#') && !l.startsWith('//'));
    if (lines.length === 0) return;

    setRunningCmd(true);
    try {
      for (const line of lines) {
        try {
          const res = await api.post<{ output: string; durationMs: number }>(`/api/mw/redis/${conn.id}/command`, {
            db: dbIdx,
            command: line,
            confirmDangerous,
          });
          setCmdLogs((prev) => [{ cmd: line, output: res.output || '(nil)', ms: res.durationMs }, ...prev.slice(0, 49)]);
        } catch (err: any) {
          if (err.status === 428 && err.data?.confirmError) {
            const ok = await confirmDialog({
              title: L('高危 Redis 操作确认', 'Confirm Dangerous Redis Action'),
              message: `${err.message}`,
              confirmText: L('确认执行', 'Execute'),
              danger: true,
            });
            if (ok) {
              const res2 = await api.post<{ output: string; durationMs: number }>(`/api/mw/redis/${conn.id}/command`, {
                db: dbIdx,
                command: line,
                confirmDangerous: true,
              });
              setCmdLogs((prev) => [{ cmd: line, output: res2.output || '(nil)', ms: res2.durationMs }, ...prev.slice(0, 49)]);
            }
            continue;
          }
          setCmdLogs((prev) => [{ cmd: line, output: err.message, error: true, ms: 0 }, ...prev.slice(0, 49)]);
        }
      }
    } finally {
      setRunningCmd(false);
    }
  };

  const handleExportKeysCSV = () => {
    if (keys.length === 0) {
      toast.warning(L('当前没有可导出的键列表', 'No scanned keys to export'));
      return;
    }
    const rows = keys.map((k) => [k.key, k.type, k.ttl]);
    const fname = exportRowsToCSV(['key', 'type', 'ttl'], rows, `${conn.name}_db${dbIdx}_keys`);
    toast.success(L(`已导出 CSV：${fname}`, `Exported CSV: ${fname}`));
  };

  const handleExportCurrentKeyCSV = () => {
    if (!keyDetail) return;
    let cols: string[] = [];
    let rows: unknown[][] = [];
    if (keyDetail.type === 'string') {
      cols = ['key', 'type', 'ttl', 'value'];
      rows = [[keyDetail.key, 'string', keyDetail.ttl, keyDetail.value ?? '']];
    } else if (keyDetail.type === 'hash') {
      cols = ['field', 'value'];
      rows = ((keyDetail.value as { field: string; value: string }[]) || []).map((r) => [r.field, r.value]);
    } else if (keyDetail.type === 'list' || keyDetail.type === 'set') {
      cols = ['index', 'value'];
      rows = ((keyDetail.value as string[]) || []).map((v, i) => [i, v]);
    } else if (keyDetail.type === 'zset') {
      cols = ['score', 'member'];
      rows = ((keyDetail.value as { member: string; score: number }[]) || []).map((r) => [r.score, r.member]);
    } else if (keyDetail.type === 'stream') {
      cols = ['id', 'fields'];
      rows = ((keyDetail.value as { id: string; fields: Record<string, string> }[]) || []).map((r) => [
        r.id,
        JSON.stringify(r.fields || {}),
      ]);
    }
    const fname = exportRowsToCSV(cols, rows, `${conn.name}_${keyDetail.key}`);
    toast.success(L(`已导出 CSV：${fname}`, `Exported CSV: ${fname}`));
  };

  const handleExportJSON = async () => {
    setExportingJSON(true);
    try {
      const fname = await apiDownload(
        `/api/mw/redis/${conn.id}/export?db=${dbIdx}&pattern=${encodeURIComponent(pattern || '*')}&limit=200`,
        { fallbackFilename: `${conn.name}_db${dbIdx}.json` }
      );
      toast.success(L(`已导出：${fname}`, `Exported: ${fname}`));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setExportingJSON(false);
    }
  };

  const handleImportJSON = async (file: File) => {
    setImportingJSON(true);
    try {
      const text = await file.text();
      const entries = JSON.parse(text);
      if (!Array.isArray(entries)) {
        toast.error(L('JSON 格式须为键值对象数组', 'JSON must be an array of key entries'));
        return;
      }
      const res = await api.post<{ imported: number }>(`/api/mw/redis/${conn.id}/import`, { db: dbIdx, entries });
      toast.success(L(`成功导入 ${res.imported} 个键`, `Imported ${res.imported} key(s)`));
      void scanKeys(true);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setImportingJSON(false);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-4 py-2">
        <div className="flex items-center gap-1">
          {([
            ['keys', KeyRound, L('键空间浏览', 'Key Browser')],
            ['console', Terminal, L('快捷命令', 'Quick Console')],
            ['info', Activity, L('运行状态', 'Server Info')],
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

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1 text-xs text-[var(--text-muted)]">
            <span>DB:</span>
            <select
              value={dbIdx}
              onChange={(e) => setDbIdx(Number(e.target.value))}
              className="ops-input rounded-md px-2 py-1 font-mono text-xs"
            >
              {Array.from({ length: 16 }, (_, i) => (
                <option key={i} value={i}>
                  db{i}
                </option>
              ))}
            </select>
          </div>

          <button
            onClick={handleExportKeysCSV}
            disabled={keys.length === 0}
            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            {L('导出 CSV', 'Export CSV')}
          </button>

          <button
            onClick={handleExportJSON}
            disabled={exportingJSON}
            className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
          >
            {exportingJSON ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            {exportingJSON ? L('导出中...', 'Exporting...') : L('导出 JSON', 'Export JSON')}
          </button>

          {!readOnly && (
            <label className={`inline-flex cursor-pointer items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] ${importingJSON ? 'pointer-events-none opacity-50' : ''}`}>
              {importingJSON ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
              {importingJSON ? L('导入中...', 'Importing...') : L('导入 JSON', 'Import JSON')}
              <input
                type="file"
                accept=".json"
                disabled={importingJSON}
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleImportJSON(f);
                  e.target.value = '';
                }}
              />
            </label>
          )}
        </div>
      </div>

      {/* Tab 1: Key Browser */}
      {subTab === 'keys' && (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {/* Left Key List */}
          <div className="flex w-80 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]">
            <div className="space-y-2 border-b border-[var(--border-subtle)] p-2.5">
              <div className="flex gap-1.5">
                <div className="relative flex-1">
                  <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-[var(--text-faint)]" />
                  <input
                    value={pattern}
                    onChange={(e) => setPattern(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && void scanKeys(true)}
                    placeholder="user:*"
                    className="ops-input w-full rounded-lg py-1.5 pl-7 pr-2 font-mono text-xs"
                  />
                </div>
                <button
                  onClick={() => void scanKeys(true)}
                  className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-xs hover:bg-[var(--bg-elevated)]"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
                </button>
              </div>
              <div className="flex items-center justify-between gap-1.5">
                <select
                  value={typeFilter}
                  onChange={(e) => setTypeFilter(e.target.value)}
                  className="ops-input rounded-md px-2 py-1 text-xs"
                >
                  <option value="all">{L('全部类型', 'All Types')}</option>
                  <option value="string">String</option>
                  <option value="hash">Hash</option>
                  <option value="list">List</option>
                  <option value="set">Set</option>
                  <option value="zset">ZSet</option>
                  <option value="stream">Stream</option>
                </select>
                <div className="flex items-center gap-1">
                  {!readOnly && checkedKeys.size > 0 && (
                    <button
                      onClick={() => void handleDeleteKeys(Array.from(checkedKeys))}
                      disabled={deletingKeys}
                      className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2 py-1 text-xs text-rose-400 hover:bg-rose-500/25 disabled:opacity-50"
                    >
                      {deletingKeys ? <Loader2 className="h-3 w-3 animate-spin" /> : <Trash2 className="h-3 w-3" />}
                      {checkedKeys.size}
                    </button>
                  )}
                  {!readOnly && (
                    <button
                      onClick={() => setNewKeyOpen(true)}
                      className="keep-white inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-sky-500"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      {L('新建', 'New')}
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-1.5">
              {keys.length === 0 && !scanning ? (
                <div className="py-10 text-center text-xs text-[var(--text-muted)]">
                  {L('未扫描到匹配的键', 'No matching keys')}
                </div>
              ) : (
                <div className="space-y-0.5">
                  {keys.map((item) => {
                    const active = selectedKey === item.key;
                    const badge = TYPE_COLORS[item.type] || 'bg-slate-500/15 text-slate-400 border-slate-500/30';
                    return (
                      <div
                        key={item.key}
                        className={`flex items-center gap-1.5 rounded-md px-2 py-1.5 text-xs ${
                          active ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--bg-elevated)]'
                        }`}
                      >
                        {!readOnly && (
                          <input
                            type="checkbox"
                            checked={checkedKeys.has(item.key)}
                            onChange={(e) => {
                              const next = new Set(checkedKeys);
                              if (e.target.checked) next.add(item.key);
                              else next.delete(item.key);
                              setCheckedKeys(next);
                            }}
                          />
                        )}
                        <button
                          onClick={() => void loadKeyDetail(item.key)}
                          className="flex min-w-0 flex-1 items-center justify-between gap-1.5 text-left"
                        >
                          <span className="flex min-w-0 items-center gap-1.5 truncate font-mono text-[var(--text-primary)]" title={item.key}>
                            {loadingKey && selectedKey === item.key && <Loader2 className="h-3 w-3 shrink-0 animate-spin text-sky-400" />}
                            <span className="truncate">{item.key}</span>
                          </span>
                          <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${badge}`}>
                            {item.type}
                          </span>
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}

              {!scanDone && (
                <button
                  onClick={() => void scanKeys(false, cursor)}
                  disabled={scanning}
                  className="mt-2 w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                >
                  {scanning ? L('加载中...', 'Loading...') : L('加载更多 (SCAN 下一页)', 'Load More')}
                </button>
              )}
            </div>
          </div>

          {/* Right Key Value Editor */}
          <div className="flex min-w-0 flex-1 flex-col overflow-auto bg-[var(--bg-surface)] p-4">
            {loadingKey ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                {L('读取键值...', 'Loading value...')}
              </div>
            ) : !keyDetail ? (
              <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                {L('点击左侧任意 Key 查看或编辑内容', 'Select a key on the left to inspect or edit')}
              </div>
            ) : (
              <div className="space-y-4">
                {/* Key Header */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-3">
                  <div className="flex min-w-0 items-center gap-2">
                    <span
                      className={`rounded border px-2 py-0.5 text-[11px] font-semibold uppercase ${
                        TYPE_COLORS[keyDetail.type] || 'bg-slate-500/15 text-slate-400'
                      }`}
                    >
                      {keyDetail.type}
                    </span>
                    <span className="truncate font-mono text-sm font-semibold text-[var(--text-primary)]">
                      {keyDetail.key}
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <div className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1 text-xs">
                      <Clock className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                      <span className="text-[var(--text-muted)]">TTL:</span>
                      <input
                        value={ttlDraft}
                        onChange={(e) => setTtlDraft(e.target.value)}
                        disabled={readOnly}
                        className="w-20 bg-transparent font-mono text-xs outline-none"
                      />
                      {!readOnly && (
                        <button
                          onClick={() =>
                            void mutateKey(
                              { key: keyDetail.key, type: 'ttl', ttl: Number(ttlDraft) },
                              L('TTL 已更新', 'TTL updated'),
                              'ttl'
                            )
                          }
                          disabled={savingAction === 'ttl'}
                          className="inline-flex items-center gap-1 rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[11px] text-[var(--accent-text)] disabled:opacity-50"
                        >
                          {savingAction === 'ttl' && <Loader2 className="h-3 w-3 animate-spin" />}
                          {L('应用', 'Set')}
                        </button>
                      )}
                    </div>
                    <button
                      onClick={handleExportCurrentKeyCSV}
                      className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                      title={L('导出当前键值内容为 CSV', 'Export current key data as CSV')}
                    >
                      <Download className="h-3.5 w-3.5" />
                      {L('导出 CSV', 'CSV')}
                    </button>
                    {!readOnly && (
                      <button
                        onClick={() => void handleDeleteKeys([keyDetail.key])}
                        disabled={deletingKeys}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs text-rose-400 hover:bg-rose-500/20 disabled:opacity-50"
                      >
                        {deletingKeys ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
                        {L('删除', 'Delete')}
                      </button>
                    )}
                  </div>
                </div>

                {/* String Editor */}
                {keyDetail.type === 'string' && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <button
                        onClick={() => {
                          try {
                            setStrDraft(JSON.stringify(JSON.parse(strDraft), null, 2));
                          } catch {
                            toast.info(L('当前值不是标准 JSON', 'Value is not valid JSON'));
                          }
                        }}
                        className="rounded-md border border-[var(--border-subtle)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                      >
                        {L('美化 JSON', 'Format JSON')}
                      </button>
                      {!readOnly && (
                        <button
                          onClick={() =>
                            void mutateKey(
                              { key: keyDetail.key, type: 'string', value: strDraft },
                              L('键值已保存', 'Value saved'),
                              'string'
                            )
                          }
                          disabled={savingAction === 'string'}
                          className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                        >
                          {savingAction === 'string' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
                          {savingAction === 'string' ? L('保存中...', 'Saving...') : L('保存值', 'Save Value')}
                        </button>
                      )}
                    </div>
                    <textarea
                      rows={14}
                      value={strDraft}
                      readOnly={readOnly}
                      onChange={(e) => setStrDraft(e.target.value)}
                      className="ops-input w-full rounded-lg bg-[var(--bg-code)] p-3 font-mono text-xs leading-relaxed"
                    />
                  </div>
                )}

                {/* Hash Editor */}
                {keyDetail.type === 'hash' && (
                  <div className="space-y-3">
                    {!readOnly && (
                      <div className="flex flex-wrap gap-2">
                        <input
                          value={newField}
                          onChange={(e) => setNewField(e.target.value)}
                          placeholder="Field"
                          className="ops-input w-44 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <input
                          value={newVal}
                          onChange={(e) => setNewVal(e.target.value)}
                          placeholder="Value"
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <button
                          onClick={() => {
                            if (!newField.trim()) return;
                            void mutateKey({ key: keyDetail.key, type: 'hash', action: 'set', field: newField, value: newVal });
                            setNewField('');
                            setNewVal('');
                          }}
                          className="keep-white rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
                        >
                          {L('写入字段', 'Set Field')}
                        </button>
                      </div>
                    )}
                    <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                      {!readOnly && (
                        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1 text-[11px] text-[var(--text-muted)]">
                          <span>{L('双击表格单元格或点击编辑按钮可直接修改字段与值', 'Double-click any cell or click Edit to modify field/value inline')}</span>
                        </div>
                      )}
                      <table className="w-full text-left text-xs">
                        <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                          <tr>
                            <th className="w-56 px-3 py-2">Field</th>
                            <th className="px-3 py-2">Value</th>
                            {!readOnly && <th className="w-24 px-3 py-2 text-right">{L('操作', 'Actions')}</th>}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                          {((keyDetail.value as { field: string; value: string }[]) || []).map((row) => {
                            const rowKey = `hash:${row.field}`;
                            const isEditing = editingRow?.type === 'hash' && editingRow.rowKey === rowKey;
                            const isSaving = savingAction === `edit:${rowKey}`;
                            return (
                              <tr key={row.field} className={isEditing ? 'bg-sky-500/5' : 'hover:bg-[var(--bg-surface-hover)]'}>
                                <td
                                  onDoubleClick={() => {
                                    if (readOnly) return;
                                    setEditingRow({
                                      type: 'hash',
                                      rowKey,
                                      oldField: row.field,
                                      field: row.field,
                                      value: row.value,
                                      score: '0',
                                    });
                                  }}
                                  className="px-3 py-1.5 font-medium text-[var(--text-primary)]"
                                >
                                  {isEditing ? (
                                    <input
                                      disabled={isSaving}
                                      value={editingRow.field}
                                      onChange={(e) =>
                                        setEditingRow((prev) => (prev ? { ...prev, field: e.target.value } : prev))
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                          e.preventDefault();
                                          void commitInlineRedisEdit();
                                        } else if (e.key === 'Escape') {
                                          setEditingRow(null);
                                        }
                                      }}
                                      className="ops-input w-full rounded px-2 py-0.5 font-mono text-xs"
                                    />
                                  ) : (
                                    row.field
                                  )}
                                </td>
                                <td
                                  onDoubleClick={() => {
                                    if (readOnly) return;
                                    setEditingRow({
                                      type: 'hash',
                                      rowKey,
                                      oldField: row.field,
                                      field: row.field,
                                      value: row.value,
                                      score: '0',
                                    });
                                  }}
                                  className="break-all px-3 py-1.5 text-[var(--text-secondary)]"
                                >
                                  {isEditing ? (
                                    <input
                                      autoFocus
                                      disabled={isSaving}
                                      value={editingRow.value}
                                      onChange={(e) =>
                                        setEditingRow((prev) => (prev ? { ...prev, value: e.target.value } : prev))
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                          e.preventDefault();
                                          void commitInlineRedisEdit();
                                        } else if (e.key === 'Escape') {
                                          setEditingRow(null);
                                        }
                                      }}
                                      className="ops-input w-full rounded px-2 py-0.5 font-mono text-xs"
                                    />
                                  ) : (
                                    row.value
                                  )}
                                </td>
                                {!readOnly && (
                                  <td className="px-3 py-1.5 text-right">
                                    {isEditing ? (
                                      <div className="inline-flex items-center gap-1">
                                        <button
                                          onClick={() => void commitInlineRedisEdit()}
                                          disabled={isSaving}
                                          className="rounded bg-emerald-600 p-1 text-white hover:bg-emerald-500 disabled:opacity-50"
                                          title={L('保存 (Enter)', 'Save (Enter)')}
                                        >
                                          {isSaving ? <Loader2 className="h-3 w-3 animate-spin" /> : <Check className="h-3 w-3" />}
                                        </button>
                                        <button
                                          onClick={() => setEditingRow(null)}
                                          disabled={isSaving}
                                          className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                                          title={L('取消 (Esc)', 'Cancel (Esc)')}
                                        >
                                          <X className="h-3 w-3" />
                                        </button>
                                      </div>
                                    ) : (
                                      <div className="inline-flex items-center gap-2">
                                        <button
                                          onClick={() =>
                                            setEditingRow({
                                              type: 'hash',
                                              rowKey,
                                              oldField: row.field,
                                              field: row.field,
                                              value: row.value,
                                              score: '0',
                                            })
                                          }
                                          className="text-sky-400 hover:underline"
                                          title={L('行内编辑', 'Edit inline')}
                                        >
                                          <Pencil className="inline h-3 w-3" />
                                        </button>
                                        <button
                                          onClick={() =>
                                            void mutateKey({ key: keyDetail.key, type: 'hash', action: 'remove', field: row.field })
                                          }
                                          className="text-rose-400 hover:underline"
                                        >
                                          {L('删', 'Del')}
                                        </button>
                                      </div>
                                    )}
                                  </td>
                                )}
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* List & Set Editors */}
                {(keyDetail.type === 'list' || keyDetail.type === 'set') && (
                  <div className="space-y-3">
                    {!readOnly && (
                      <div className="flex gap-2">
                        <input
                          value={newVal}
                          onChange={(e) => setNewVal(e.target.value)}
                          placeholder={L('输入新元素...', 'New element...')}
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <button
                          onClick={() => {
                            if (!newVal) return;
                            void mutateKey({ key: keyDetail.key, type: keyDetail.type, action: 'add', value: newVal });
                            setNewVal('');
                          }}
                          className="keep-white rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
                        >
                          {L('添加元素', 'Add Item')}
                        </button>
                      </div>
                    )}
                    <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                      {!readOnly && (
                        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1 text-[11px] text-[var(--text-muted)]">
                          <span>{L('双击表格单元格或点击编辑按钮可直接更新元素值', 'Double-click any item or click Edit to update inline')}</span>
                        </div>
                      )}
                      <table className="w-full text-left text-xs">
                        <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                          <tr>
                            <th className="w-14 px-3 py-2">#</th>
                            <th className="px-3 py-2">{L('元素值', 'Member / Item')}</th>
                            {!readOnly && <th className="w-24 px-3 py-2 text-right">{L('操作', 'Actions')}</th>}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                          {((keyDetail.value as string[]) || []).map((val, idx) => {
                            const kType = keyDetail.type as 'list' | 'set';
                            const rowKey = `${kType}:${idx}`;
                            const isEditing = editingRow?.type === kType && editingRow.rowKey === rowKey;
                            const isSaving = savingAction === `edit:${rowKey}`;
                            return (
                              <tr key={`${idx}-${val}`} className={isEditing ? 'bg-sky-500/5' : 'hover:bg-[var(--bg-surface-hover)]'}>
                                <td className="px-3 py-1.5 text-[var(--text-faint)]">{idx}</td>
                                <td
                                  onDoubleClick={() => {
                                    if (readOnly) return;
                                    setEditingRow({
                                      type: kType,
                                      rowKey,
                                      index: idx,
                                      oldValue: val,
                                      field: '',
                                      value: val,
                                      score: '0',
                                    });
                                  }}
                                  className="break-all px-3 py-1.5 text-[var(--text-primary)]"
                                >
                                  {isEditing ? (
                                    <input
                                      autoFocus
                                      disabled={isSaving}
                                      value={editingRow.value}
                                      onChange={(e) =>
                                        setEditingRow((prev) => (prev ? { ...prev, value: e.target.value } : prev))
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                          e.preventDefault();
                                          void commitInlineRedisEdit();
                                        } else if (e.key === 'Escape') {
                                          setEditingRow(null);
                                        }
                                      }}
                                      className="ops-input w-full rounded px-2 py-0.5 font-mono text-xs"
                                    />
                                  ) : (
                                    val
                                  )}
                                </td>
                                {!readOnly && (
                                  <td className="px-3 py-1.5 text-right">
                                    {isEditing ? (
                                      <div className="inline-flex items-center gap-1">
                                        <button
                                          onClick={() => void commitInlineRedisEdit()}
                                          disabled={isSaving}
                                          className="rounded bg-emerald-600 p-1 text-white hover:bg-emerald-500 disabled:opacity-50"
                                          title={L('保存 (Enter)', 'Save (Enter)')}
                                        >
                                          {isSaving ? <Loader2 className="h-3 w-3 animate-spin" /> : <Check className="h-3 w-3" />}
                                        </button>
                                        <button
                                          onClick={() => setEditingRow(null)}
                                          disabled={isSaving}
                                          className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                                          title={L('取消 (Esc)', 'Cancel (Esc)')}
                                        >
                                          <X className="h-3 w-3" />
                                        </button>
                                      </div>
                                    ) : (
                                      <div className="inline-flex items-center gap-2">
                                        <button
                                          onClick={() =>
                                            setEditingRow({
                                              type: kType,
                                              rowKey,
                                              index: idx,
                                              oldValue: val,
                                              field: '',
                                              value: val,
                                              score: '0',
                                            })
                                          }
                                          className="text-sky-400 hover:underline"
                                          title={L('行内编辑', 'Edit inline')}
                                        >
                                          <Pencil className="inline h-3 w-3" />
                                        </button>
                                        <button
                                          onClick={() =>
                                            void mutateKey({ key: keyDetail.key, type: keyDetail.type, action: 'remove', value: val })
                                          }
                                          className="text-rose-400 hover:underline"
                                        >
                                          {L('删', 'Del')}
                                        </button>
                                      </div>
                                    )}
                                  </td>
                                )}
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* ZSet Editor */}
                {keyDetail.type === 'zset' && (
                  <div className="space-y-3">
                    {!readOnly && (
                      <div className="flex gap-2">
                        <input
                          value={newScore}
                          onChange={(e) => setNewScore(e.target.value)}
                          placeholder="Score"
                          type="number"
                          step="any"
                          className="ops-input w-28 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <input
                          value={newVal}
                          onChange={(e) => setNewVal(e.target.value)}
                          placeholder="Member"
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <button
                          onClick={() => {
                            if (!newVal) return;
                            void mutateKey({
                              key: keyDetail.key,
                              type: 'zset',
                              action: 'add',
                              score: Number(newScore) || 0,
                              value: newVal,
                            });
                            setNewVal('');
                          }}
                          className="keep-white rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
                        >
                          {L('添加成员', 'Add Member')}
                        </button>
                      </div>
                    )}
                    <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                      {!readOnly && (
                        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1 text-[11px] text-[var(--text-muted)]">
                          <span>{L('双击表格单元格或点击编辑按钮可直接修改 Score 或 Member', 'Double-click any cell or click Edit to modify Score or Member inline')}</span>
                        </div>
                      )}
                      <table className="w-full text-left text-xs">
                        <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                          <tr>
                            <th className="w-32 px-3 py-2">Score</th>
                            <th className="px-3 py-2">Member</th>
                            {!readOnly && <th className="w-24 px-3 py-2 text-right">{L('操作', 'Actions')}</th>}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)] font-mono">
                          {((keyDetail.value as { member: string; score: number }[]) || []).map((row) => {
                            const rowKey = `zset:${row.member}`;
                            const isEditing = editingRow?.type === 'zset' && editingRow.rowKey === rowKey;
                            const isSaving = savingAction === `edit:${rowKey}`;
                            return (
                              <tr key={row.member} className={isEditing ? 'bg-sky-500/5' : 'hover:bg-[var(--bg-surface-hover)]'}>
                                <td
                                  onDoubleClick={() => {
                                    if (readOnly) return;
                                    setEditingRow({
                                      type: 'zset',
                                      rowKey,
                                      oldValue: row.member,
                                      field: '',
                                      value: row.member,
                                      score: String(row.score),
                                    });
                                  }}
                                  className="px-3 py-1.5 text-sky-400"
                                >
                                  {isEditing ? (
                                    <input
                                      autoFocus
                                      type="number"
                                      step="any"
                                      disabled={isSaving}
                                      value={editingRow.score}
                                      onChange={(e) =>
                                        setEditingRow((prev) => (prev ? { ...prev, score: e.target.value } : prev))
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                          e.preventDefault();
                                          void commitInlineRedisEdit();
                                        } else if (e.key === 'Escape') {
                                          setEditingRow(null);
                                        }
                                      }}
                                      className="ops-input w-24 rounded px-2 py-0.5 font-mono text-xs"
                                    />
                                  ) : (
                                    row.score
                                  )}
                                </td>
                                <td
                                  onDoubleClick={() => {
                                    if (readOnly) return;
                                    setEditingRow({
                                      type: 'zset',
                                      rowKey,
                                      oldValue: row.member,
                                      field: '',
                                      value: row.member,
                                      score: String(row.score),
                                    });
                                  }}
                                  className="break-all px-3 py-1.5 text-[var(--text-primary)]"
                                >
                                  {isEditing ? (
                                    <input
                                      disabled={isSaving}
                                      value={editingRow.value}
                                      onChange={(e) =>
                                        setEditingRow((prev) => (prev ? { ...prev, value: e.target.value } : prev))
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === 'Enter') {
                                          e.preventDefault();
                                          void commitInlineRedisEdit();
                                        } else if (e.key === 'Escape') {
                                          setEditingRow(null);
                                        }
                                      }}
                                      className="ops-input w-full rounded px-2 py-0.5 font-mono text-xs"
                                    />
                                  ) : (
                                    row.member
                                  )}
                                </td>
                                {!readOnly && (
                                  <td className="px-3 py-1.5 text-right">
                                    {isEditing ? (
                                      <div className="inline-flex items-center gap-1">
                                        <button
                                          onClick={() => void commitInlineRedisEdit()}
                                          disabled={isSaving}
                                          className="rounded bg-emerald-600 p-1 text-white hover:bg-emerald-500 disabled:opacity-50"
                                          title={L('保存 (Enter)', 'Save (Enter)')}
                                        >
                                          {isSaving ? <Loader2 className="h-3 w-3 animate-spin" /> : <Check className="h-3 w-3" />}
                                        </button>
                                        <button
                                          onClick={() => setEditingRow(null)}
                                          disabled={isSaving}
                                          className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                                          title={L('取消 (Esc)', 'Cancel (Esc)')}
                                        >
                                          <X className="h-3 w-3" />
                                        </button>
                                      </div>
                                    ) : (
                                      <div className="inline-flex items-center gap-2">
                                        <button
                                          onClick={() =>
                                            setEditingRow({
                                              type: 'zset',
                                              rowKey,
                                              oldValue: row.member,
                                              field: '',
                                              value: row.member,
                                              score: String(row.score),
                                            })
                                          }
                                          className="text-sky-400 hover:underline"
                                          title={L('行内编辑', 'Edit inline')}
                                        >
                                          <Pencil className="inline h-3 w-3" />
                                        </button>
                                        <button
                                          onClick={() =>
                                            void mutateKey({ key: keyDetail.key, type: 'zset', action: 'remove', value: row.member })
                                          }
                                          className="text-rose-400 hover:underline"
                                        >
                                          {L('删', 'Del')}
                                        </button>
                                      </div>
                                    )}
                                  </td>
                                )}
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                {/* Stream Viewer */}
                {keyDetail.type === 'stream' && (
                  <div className="space-y-3">
                    {!readOnly && (
                      <div className="flex gap-2">
                        <input
                          value={newField}
                          onChange={(e) => setNewField(e.target.value)}
                          placeholder="field"
                          className="ops-input w-40 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <input
                          value={newVal}
                          onChange={(e) => setNewVal(e.target.value)}
                          placeholder="value"
                          className="ops-input flex-1 rounded-lg px-2.5 py-1.5 font-mono text-xs"
                        />
                        <button
                          onClick={() => {
                            if (!newField.trim()) return;
                            void mutateKey({
                              key: keyDetail.key,
                              type: 'stream',
                              action: 'add',
                              fields: { [newField.trim()]: newVal },
                            });
                            setNewField('');
                            setNewVal('');
                          }}
                          className="keep-white rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white"
                        >
                          XADD
                        </button>
                      </div>
                    )}
                    <div className="space-y-2">
                      {((keyDetail.value as { id: string; fields: Record<string, string> }[]) || []).map((entry) => (
                        <div
                          key={entry.id}
                          className="flex items-start justify-between rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5 font-mono text-xs"
                        >
                          <div>
                            <div className="font-semibold text-cyan-400">{entry.id}</div>
                            <pre className="mt-1 text-[11px] text-[var(--text-secondary)]">
                              {JSON.stringify(entry.fields, null, 2)}
                            </pre>
                          </div>
                          {!readOnly && (
                            <button
                              onClick={() =>
                                void mutateKey({ key: keyDetail.key, type: 'stream', action: 'remove', field: entry.id })
                              }
                              className="text-rose-400 hover:underline"
                            >
                              XDEL
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 2: Quick Console */}
      {subTab === 'console' && (
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-3 space-y-2">
            <textarea
              rows={3}
              value={cmdInput}
              onChange={(e) => {
                setCmdInput(e.target.value);
                const el = e.currentTarget;
                setSelectedCmdText(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
              }}
              onSelect={(e) => {
                const el = e.currentTarget;
                setSelectedCmdText(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
              }}
              onMouseUp={(e) => {
                const el = e.currentTarget;
                setSelectedCmdText(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
              }}
              onKeyUp={(e) => {
                const el = e.currentTarget;
                setSelectedCmdText(el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '');
              }}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                  e.preventDefault();
                  const el = e.currentTarget;
                  const sel = el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd).trim() : '';
                  if (e.shiftKey && sel) {
                    void handleRunCommand(sel);
                  } else {
                    void handleRunCommand();
                  }
                }
              }}
              placeholder={L(
                '输入一条或多条 Redis 指令（每行一条，支持拖选部分指令点击「选择执行」；⌘/Ctrl+Enter 执行全部，⌘/Ctrl+Shift+Enter 执行选中）\n例如：\nDBSIZE\nINFO memory',
                'Enter one or more Redis commands (one per line; highlight lines and click "Run Selected"; ⌘/Ctrl+Enter runs all, ⌘/Ctrl+Shift+Enter runs selected)...'
              )}
              className="ops-input w-full resize-y rounded-lg bg-[var(--bg-code)] px-3 py-2 font-mono text-xs leading-relaxed"
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleRunCommand()}
                  disabled={runningCmd || !cmdInput.trim()}
                  className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                >
                  {runningCmd ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {L('执行', 'Run')}
                </button>
                <button
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => {
                    if (!selectedCmdText.trim()) {
                      toast.warning(L('请先在上方输入框拖选需要执行的命令', 'Select command text in the editor first'));
                      return;
                    }
                    void handleRunCommand(selectedCmdText);
                  }}
                  disabled={runningCmd || !selectedCmdText.trim()}
                  title={
                    selectedCmdText.trim()
                      ? L('仅执行当前选中的 Redis 命令 (⌘/Ctrl+Shift+Enter)', 'Run only the selected Redis command(s) (⌘/Ctrl+Shift+Enter)')
                      : L('请先在编辑区选中需要执行的命令文本', 'Highlight command text to enable Run Selected')
                  }
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                    selectedCmdText.trim()
                      ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/25'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
                  }`}
                >
                  <Play className="h-3.5 w-3.5" />
                  {L('选择执行', 'Run Selected')}
                </button>
              </div>
              {cmdLogs.length > 0 && (
                <button
                  type="button"
                  onClick={() => setCmdLogs([])}
                  className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  {L('清空输出', 'Clear Output')}
                </button>
              )}
            </div>
          </div>
          <div className="flex-1 space-y-2 overflow-y-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-code)] p-3 font-mono text-xs">
            {cmdLogs.length === 0 ? (
              <div className="text-[var(--text-faint)]">{L('在此可执行单条 Redis 指令，若需持续交互请点击右上角“进入命令行”。', 'Run single Redis commands here, or click "Open CLI" in the header for a full interactive terminal.')}</div>
            ) : (
              cmdLogs.map((log, i) => (
                <div key={i} className="border-b border-[var(--border-subtle)] pb-2">
                  <div className="flex items-center justify-between text-sky-400">
                    <span>&gt; {log.cmd}</span>
                    <span className="text-[10px] text-[var(--text-faint)]">{log.ms} ms</span>
                  </div>
                  <pre className={`mt-1 whitespace-pre-wrap break-all ${log.error ? 'text-rose-400' : 'text-[var(--text-primary)]'}`}>
                    {log.output}
                  </pre>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Server Info */}
      {subTab === 'info' && (
        <div className="flex-1 overflow-y-auto p-4">
          {loadingInfo ? (
            <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
              <Loader2 className="h-4 w-4 animate-spin" />
              {L('加载节点状态...', 'Loading Redis server info...')}
            </div>
          ) : !info ? (
            <button onClick={() => void loadInfo()} className="rounded-lg border border-[var(--border-subtle)] px-3 py-1.5 text-xs">
              {L('加载状态', 'Load Info')}
            </button>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="ops-card rounded-xl p-3.5">
                  <div className="text-xs text-[var(--text-muted)]">{L('版本 / 模式', 'Version / Mode')}</div>
                  <div className="mt-1 font-mono text-base font-bold text-[var(--text-primary)]">{info.version || '-'}</div>
                  <div className="text-[11px] text-[var(--text-muted)]">{info.mode || 'standalone'}</div>
                </div>
                <div className="ops-card rounded-xl p-3.5">
                  <div className="text-xs text-[var(--text-muted)]">{L('内存使用', 'Used Memory')}</div>
                  <div className="mt-1 font-mono text-base font-bold text-sky-400">{info.usedMemoryHuman || '-'}</div>
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {L('总键数', 'Total Keys')}: {info.totalKeys}
                  </div>
                </div>
                <div className="ops-card rounded-xl p-3.5">
                  <div className="text-xs text-[var(--text-muted)]">{L('缓存命中率', 'Hit Rate')}</div>
                  <div className="mt-1 font-mono text-base font-bold text-emerald-400">{info.hitRate.toFixed(1)}%</div>
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {L('客户端连接', 'Clients')}: {info.connectedClients}
                  </div>
                </div>
                <div className="ops-card rounded-xl p-3.5">
                  <div className="text-xs text-[var(--text-muted)]">{L('运行时长', 'Uptime')}</div>
                  <div className="mt-1 font-mono text-base font-bold text-[var(--text-primary)]">
                    {Math.floor(info.uptimeSec / 86400)}d {Math.floor((info.uptimeSec % 86400) / 3600)}h
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)]">{info.uptimeSec}s</div>
                </div>
              </div>

              {Object.keys(info.keyspace).length > 0 && (
                <div className="ops-card rounded-xl p-4">
                  <h4 className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">Keyspace</h4>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                    {Object.entries(info.keyspace).map(([k, v]) => (
                      <div key={k} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5 font-mono text-xs">
                        <span className="font-semibold text-sky-400">{k}:</span>{' '}
                        <span className="text-[var(--text-secondary)]">{v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* New Key Modal */}
      {newKeyOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <form onSubmit={handleCreateKey} className="ops-card w-full max-w-md space-y-3 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{L('新建 Redis 键', 'New Redis Key')}</h3>
              <button type="button" onClick={() => setNewKeyOpen(false)}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">Key *</label>
              <input value={nkName} onChange={(e) => setNkName(e.target.value)} required className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('类型', 'Type')}</label>
                <select value={nkType} onChange={(e) => setNkType(e.target.value as any)} className="ops-input w-full rounded-lg px-2 py-1.5 text-xs">
                  <option value="string">String</option>
                  <option value="hash">Hash</option>
                  <option value="list">List</option>
                  <option value="set">Set</option>
                  <option value="zset">ZSet</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">TTL ({L('秒，留空永久', 'sec, blank=forever')})</label>
                <input value={nkTTL} onChange={(e) => setNkTTL(e.target.value)} type="number" className="ops-input w-full rounded-lg px-2 py-1.5 font-mono text-xs" />
              </div>
            </div>
            {nkType === 'hash' && (
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">Field *</label>
                <input value={nkField} onChange={(e) => setNkField(e.target.value)} required className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
              </div>
            )}
            {nkType === 'zset' && (
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">Score</label>
                <input value={nkScore} onChange={(e) => setNkScore(e.target.value)} type="number" step="any" className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
              </div>
            )}
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">Value</label>
              <textarea rows={4} value={nkValue} onChange={(e) => setNkValue(e.target.value)} className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs" />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setNewKeyOpen(false)} className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]">
                {L('取消', 'Cancel')}
              </button>
              <button
                type="submit"
                disabled={savingAction === 'create'}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                {savingAction === 'create' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {savingAction === 'create' ? L('创建中...', 'Creating...') : L('创建', 'Create')}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
