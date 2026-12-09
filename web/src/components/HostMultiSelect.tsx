import React, { useMemo, useState } from 'react';
import { CheckSquare, Search, Square } from 'lucide-react';
import { useI18n } from '../i18n';
import type { Cluster, Host } from '../types';

interface Props {
  clusters: Cluster[];
  hosts: Host[];
  selectedIds: string[];
  onChange: (ids: string[]) => void;
  maxHeightClass?: string;
}

export const HostMultiSelect: React.FC<Props> = ({
  clusters,
  hosts,
  selectedIds,
  onChange,
  maxHeightClass = 'max-h-64',
}) => {
  const { t, L } = useI18n();
  const [search, setSearch] = useState('');
  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return hosts;
    return hosts.filter(
      (h) =>
        h.name.toLowerCase().includes(q) ||
        h.host.toLowerCase().includes(q) ||
        (h.clusterName || '').toLowerCase().includes(q)
    );
  }, [hosts, search]);

  const toggleHost = (id: string) => {
    const next = new Set(selectedSet);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onChange(Array.from(next));
  };

  const toggleCluster = (clusterId: string) => {
    const cHosts = hosts.filter((h) => h.clusterId === clusterId);
    const allSelected = cHosts.length > 0 && cHosts.every((h) => selectedSet.has(h.id));
    const next = new Set(selectedSet);
    for (const h of cHosts) {
      if (allSelected) next.delete(h.id);
      else next.add(h.id);
    }
    onChange(Array.from(next));
  };

  const selectAll = () => onChange(filtered.map((h) => h.id));
  const clearAll = () => onChange([]);

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0f1623] p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="relative flex-1 min-w-[160px]">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={L('筛选主机名 / IP / 集群...', 'Filter hostname / IP / cluster...')}
            className="w-full rounded-lg border border-slate-700/80 bg-slate-900/80 py-1.5 pl-8 pr-2.5 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-1.5 text-xs">
          <span className="font-mono text-cyan-400">{t('common.selectedHosts', { count: selectedIds.length })}</span>
          <button
            type="button"
            onClick={selectAll}
            className="rounded border border-slate-700 px-2 py-1 text-slate-300 hover:bg-slate-800"
          >
            {t('common.selectAll')}
          </button>
          <button
            type="button"
            onClick={clearAll}
            className="rounded border border-slate-700 px-2 py-1 text-slate-400 hover:bg-slate-800"
          >
            {t('common.clearAll')}
          </button>
        </div>
      </div>

      {/* Quick cluster toggles */}
      {clusters.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {clusters.map((c) => {
            const cHosts = hosts.filter((h) => h.clusterId === c.id);
            if (cHosts.length === 0) return null;
            const allSel = cHosts.every((h) => selectedSet.has(h.id));
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => toggleCluster(c.id)}
                className={`rounded-md px-2 py-0.5 text-[11px] transition-colors ${
                  allSel
                    ? 'bg-cyan-500/20 text-cyan-300 ring-1 ring-cyan-500/40'
                    : 'bg-slate-800/80 text-slate-400 hover:text-slate-200'
                }`}
              >
                {L('集群', 'Cluster')}: {c.name} ({cHosts.length})
              </button>
            );
          })}
        </div>
      )}

      <div className={`${maxHeightClass} space-y-1 overflow-y-auto pr-1`}>
        {filtered.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-500">
            {L('暂无可选主机，请先在「主机与集群」中添加', 'No hosts available — add servers in Hosts & Clusters first')}
          </div>
        ) : (
          filtered.map((h) => {
            const checked = selectedSet.has(h.id);
            return (
              <div
                key={h.id}
                onClick={() => toggleHost(h.id)}
                className={`flex cursor-pointer items-center justify-between rounded-lg px-2.5 py-1.5 text-xs transition-colors ${
                  checked
                    ? 'bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-500/30'
                    : 'bg-slate-900/50 text-slate-300 hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center gap-2 min-w-0">
                  {checked ? (
                    <CheckSquare className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                  ) : (
                    <Square className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                  )}
                  <span
                    className={`h-2 w-2 shrink-0 rounded-full ${
                      h.status === 'online'
                        ? 'bg-emerald-400'
                        : h.status === 'offline'
                        ? 'bg-rose-500'
                        : 'bg-slate-500'
                    }`}
                  />
                  <span className="truncate font-medium">{h.name}</span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {h.username}@{h.host}:{h.port}
                  </span>
                </div>
                {h.clusterName && (
                  <span className="ml-2 shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                    {h.clusterName}
                  </span>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
