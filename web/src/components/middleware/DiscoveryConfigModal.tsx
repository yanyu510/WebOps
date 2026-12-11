import React, { useEffect, useState } from 'react';
import { Loader2, RotateCcw, Save, SlidersHorizontal, X } from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type { MWDiscoveryConfig, MWDiscoveryMatchMode, MWDiscoveryRule } from '../../types';

interface Props {
  open: boolean;
  onClose: () => void;
  onSaved: (cfg: MWDiscoveryConfig, rescan: boolean) => void;
}

const ENGINE_LABELS: Record<string, string> = {
  mysql: 'MySQL / MariaDB',
  starrocks: 'StarRocks',
  postgres: 'PostgreSQL',
  sqlite: 'SQLite',
  clickhouse: 'ClickHouse',
  redis: 'Redis / Valkey',
  kafka: 'Apache Kafka',
};

interface EditableRule {
  engine: MWDiscoveryRule['engine'];
  category: MWDiscoveryRule['category'];
  enabled: boolean;
  matchMode: MWDiscoveryMatchMode;
  binariesText: string;
  searchDirsText: string;
  keywordsText: string;
  portsText: string;
  defaultPort: number;
}

function toEditable(rules: MWDiscoveryRule[]): EditableRule[] {
  return rules.map((r) => ({
    engine: r.engine,
    category: r.category,
    enabled: r.enabled,
    matchMode: r.matchMode || 'any',
    binariesText: (r.binaries || []).join(', '),
    searchDirsText: (r.searchDirs || []).join(', '),
    keywordsText: (r.keywords || []).join(', '),
    portsText: (r.ports || []).join(', '),
    defaultPort: r.defaultPort || 0,
  }));
}

function fromEditable(list: EditableRule[]): MWDiscoveryRule[] {
  return list.map((r) => ({
    engine: r.engine,
    category: r.category,
    enabled: r.enabled,
    matchMode: r.matchMode,
    binaries: r.binariesText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    searchDirs: r.searchDirsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    keywords: r.keywordsText
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    ports: r.portsText
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535),
    defaultPort: r.defaultPort,
  }));
}

export const DiscoveryConfigModal: React.FC<Props> = ({ open, onClose, onSaved }) => {
  const { L } = useI18n();

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState<'' | 'save' | 'rescan'>('');
  const [resetting, setResetting] = useState(false);

  const [scanHost, setScanHost] = useState(true);
  const [scanContainers, setScanContainers] = useState(true);
  const [maxContainers, setMaxContainers] = useState(40);
  const [rules, setRules] = useState<EditableRule[]>([]);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    api
      .get<MWDiscoveryConfig>('/api/mw/discovery-config')
      .then((cfg) => {
        setScanHost(cfg.scanHost);
        setScanContainers(cfg.scanContainers);
        setMaxContainers(cfg.maxContainers || 40);
        setRules(toEditable(cfg.rules || []));
      })
      .catch((err: any) => toast.error(err.message))
      .finally(() => setLoading(false));
  }, [open]);

  if (!open) return null;

  const updateRule = (idx: number, patch: Partial<EditableRule>) => {
    setRules((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const handleSave = async (rescan: boolean) => {
    setSaving(rescan ? 'rescan' : 'save');
    try {
      const payload: MWDiscoveryConfig = {
        scanHost,
        scanContainers,
        maxContainers: Number(maxContainers) || 40,
        rules: fromEditable(rules),
      };
      const saved = await api.put<MWDiscoveryConfig>('/api/mw/discovery-config', payload);
      toast.success(L('探测规则已保存', 'Discovery rules saved'));
      onSaved(saved, rescan);
      onClose();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSaving('');
    }
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      const def = await api.post<MWDiscoveryConfig>('/api/mw/discovery-config/reset', {});
      setScanHost(def.scanHost);
      setScanContainers(def.scanContainers);
      setMaxContainers(def.maxContainers || 40);
      setRules(toEditable(def.rules || []));
      toast.success(L('已恢复默认探测规则', 'Discovery rules reset to defaults'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
      <div className="ops-card flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-[var(--accent-text)]" />
            <div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {L('自动探测规则配置（透明可定制）', 'Auto-Discovery Rules (Customizable)')}
              </h3>
              <p className="text-xs text-[var(--text-muted)]">
                {L(
                  '自由勾选需要探测的数据库/中间件，自定义按关键字、按端口或按客户端程序匹配，并可补充私有镜像名、非标端口与自定义目录',
                  'Enable/disable engines, choose how each engine is matched (keyword, port, CLI binary, or combined), and customize private image keywords, custom ports, or extra directories.'
                )}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          {loading ? (
            <div className="flex items-center justify-center py-12 text-xs text-[var(--text-muted)]">
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              {L('加载探测配置...', 'Loading discovery config...')}
            </div>
          ) : (
            <>
              {/* Global Scan Scope */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                <div className="flex flex-wrap items-center gap-5">
                  <label className="flex items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
                    <input type="checkbox" checked={scanHost} onChange={(e) => setScanHost(e.target.checked)} />
                    {L('探测宿主机客户端与监听端口', 'Scan Host Binaries & Listening Ports')}
                  </label>
                  <label className="flex items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
                    <input type="checkbox" checked={scanContainers} onChange={(e) => setScanContainers(e.target.checked)} />
                    {L('探测 Docker / Podman 容器及内外端口', 'Scan Docker / Podman Containers & Ports')}
                  </label>
                  <div className="flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                    <span>{L('最多扫描容器:', 'Max Containers:')}</span>
                    <input
                      type="number"
                      min={1}
                      max={200}
                      value={maxContainers}
                      onChange={(e) => setMaxContainers(Number(e.target.value))}
                      className="ops-input w-16 rounded-md px-2 py-1 font-mono text-xs"
                    />
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleReset}
                  disabled={resetting}
                  className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
                >
                  {resetting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RotateCcw className="h-3.5 w-3.5" />}
                  {L('恢复默认', 'Reset Defaults')}
                </button>
              </div>

              {/* Per-engine Rules */}
              <div className="space-y-2.5">
                {rules.map((r, idx) => (
                  <div
                    key={r.engine}
                    className={`rounded-xl border p-3 transition-opacity ${
                      r.enabled
                        ? 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] opacity-55'
                    }`}
                  >
                    <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                      <label className="flex items-center gap-2 text-xs font-semibold text-[var(--text-primary)]">
                        <input
                          type="checkbox"
                          checked={r.enabled}
                          onChange={(e) => updateRule(idx, { enabled: e.target.checked })}
                        />
                        <span>{ENGINE_LABELS[r.engine] || r.engine}</span>
                      </label>

                      <div className="flex items-center gap-2">
                        <span className="text-[11px] text-[var(--text-muted)]">{L('匹配方式：', 'Match Rule:')}</span>
                        <select
                          value={r.matchMode}
                          disabled={!r.enabled}
                          onChange={(e) => updateRule(idx, { matchMode: e.target.value as MWDiscoveryMatchMode })}
                          className="ops-input rounded-md px-2 py-1 text-xs"
                        >
                          <option value="any">{L('综合匹配（CLI + 关键字 + 端口）', 'Combined (CLI + Keyword + Port)')}</option>
                          <option value="keyword">{L('按关键字匹配（容器名 / 镜像名）', 'By Keyword (Container / Image)')}</option>
                          <option value="port">{L('按端口匹配（容器内外端口 / 监听端口）', 'By Port (Container / Host Ports)')}</option>
                          <option value="cli">{L('仅按客户端可执行程序', 'By CLI Binary Only')}</option>
                        </select>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                      <div>
                        <label className="mb-0.5 block text-[11px] text-[var(--text-muted)]">
                          {L('容器 / 镜像关键字', 'Container / Image Keywords')}
                        </label>
                        <input
                          value={r.keywordsText}
                          disabled={!r.enabled}
                          onChange={(e) => updateRule(idx, { keywordsText: e.target.value })}
                          placeholder="mysql, mariadb"
                          className="ops-input w-full rounded-md px-2 py-1 font-mono text-xs"
                        />
                      </div>
                      <div>
                        <label className="mb-0.5 block text-[11px] text-[var(--text-muted)]">
                          {L('匹配端口（逗号分隔）', 'Ports (comma-separated)')}
                        </label>
                        <input
                          value={r.portsText}
                          disabled={!r.enabled}
                          onChange={(e) => updateRule(idx, { portsText: e.target.value })}
                          placeholder="3306, 3307"
                          className="ops-input w-full rounded-md px-2 py-1 font-mono text-xs"
                        />
                      </div>
                      <div>
                        <label className="mb-0.5 block text-[11px] text-[var(--text-muted)]">
                          {L('客户端命令名', 'CLI Binaries')}
                        </label>
                        <input
                          value={r.binariesText}
                          disabled={!r.enabled}
                          onChange={(e) => updateRule(idx, { binariesText: e.target.value })}
                          placeholder="mysql, mariadb"
                          className="ops-input w-full rounded-md px-2 py-1 font-mono text-xs"
                        />
                      </div>
                      <div>
                        <label className="mb-0.5 block text-[11px] text-[var(--text-muted)]">
                          {L('附加搜索目录', 'Extra Search Dirs')}
                        </label>
                        <input
                          value={r.searchDirsText}
                          disabled={!r.enabled}
                          onChange={(e) => updateRule(idx, { searchDirsText: e.target.value })}
                          placeholder="/opt/kafka/bin"
                          className="ops-input w-full rounded-md px-2 py-1 font-mono text-xs"
                        />
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 border-t border-[var(--border-subtle)] px-5 py-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
          >
            {L('取消', 'Cancel')}
          </button>
          <button
            type="button"
            onClick={() => void handleSave(false)}
            disabled={saving !== '' || loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
          >
            {saving === 'save' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
            {L('仅保存规则', 'Save Only')}
          </button>
          <button
            type="button"
            onClick={() => void handleSave(true)}
            disabled={saving !== '' || loading}
            className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {saving === 'rescan' && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {L('保存并立即探测', 'Save & Scan Now')}
          </button>
        </div>
      </div>
    </div>
  );
};
