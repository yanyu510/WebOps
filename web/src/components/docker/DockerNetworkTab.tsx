import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Container,
  Link2,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Trash2,
  Unlink,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type { DockerContainerSummary, DockerNetwork } from '../../types';

interface Props {
  hostId: string;
  useSudo: boolean;
  canEdit: boolean;
  containers: DockerContainerSummary[];
  onChanged?: () => void;
}

export const DockerNetworkTab: React.FC<Props> = ({
  hostId,
  useSudo,
  canEdit,
  containers,
  onChanged,
}) => {
  const { L } = useI18n();
  const [networks, setNetworks] = useState<DockerNetwork[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [keyword, setKeyword] = useState('');

  // Create network modal
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [driver, setDriver] = useState('bridge');
  const [subnet, setSubnet] = useState('');
  const [gateway, setGateway] = useState('');
  const [ipRange, setIpRange] = useState('');
  const [internal, setInternal] = useState(false);
  const [attachable, setAttachable] = useState(true);

  // Connect container modal
  const [connectNet, setConnectNet] = useState<DockerNetwork | null>(null);
  const [connectContainer, setConnectContainer] = useState('');
  const [connectIP, setConnectIP] = useState('');

  const loadNetworks = useCallback(async () => {
    if (!hostId) return;
    setLoading(true);
    try {
      const res = await api.get<{ networks: DockerNetwork[] }>(
        `/api/docker/${hostId}/networks?useSudo=${useSudo ? '1' : '0'}`
      );
      setNetworks(res.networks || []);
    } catch (e: any) {
      toast.error(e?.message || L('加载 Docker 网络失败', 'Failed to load Docker networks'));
    } finally {
      setLoading(false);
    }
  }, [hostId, useSudo, L]);

  useEffect(() => {
    void loadNetworks();
  }, [loadNetworks]);

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    if (!q) return networks;
    return networks.filter((n) => {
      const hay = [
        n.name,
        n.shortId,
        n.driver,
        n.subnet,
        n.gateway,
        ...(n.containers || []).map((c) => `${c.name} ${c.ipv4Address || ''}`),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [networks, keyword]);

  const handleCreate = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await api.post(`/api/docker/${hostId}/networks`, {
        name: name.trim(),
        driver,
        subnet: subnet.trim() || undefined,
        gateway: gateway.trim() || undefined,
        ipRange: ipRange.trim() || undefined,
        internal,
        attachable,
        useSudo,
      });
      toast.success(L(`已创建网络 ${name.trim()}`, `Created network ${name.trim()}`));
      setCreateOpen(false);
      setName('');
      setSubnet('');
      setGateway('');
      setIpRange('');
      setInternal(false);
      await loadNetworks();
      onChanged?.();
    } catch (e: any) {
      toast.error(e?.message || L('创建网络失败', 'Create network failed'));
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async (net: DockerNetwork) => {
    const ok = await confirmDialog({
      title: L(`删除 Docker 网络「${net.name}」？`, `Remove Docker Network "${net.name}"?`),
      message: L(
        '仅当网络下没有正在运行的容器接入时才能删除。确认删除？',
        'A network can only be removed when no active containers are attached. Continue?'
      ),
      confirmText: L('删除', 'Remove'),
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.del(`/api/docker/${hostId}/networks/${encodeURIComponent(net.name)}?useSudo=${useSudo ? '1' : '0'}`);
      toast.success(L(`已删除网络 ${net.name}`, `Removed network ${net.name}`));
      await loadNetworks();
      onChanged?.();
    } catch (e: any) {
      toast.error(e?.message || L('删除网络失败', 'Remove network failed'));
    } finally {
      setBusy(false);
    }
  };

  const handlePrune = async () => {
    const ok = await confirmDialog({
      title: L('清理未使用的 Docker 网络？', 'Prune Unused Docker Networks?'),
      message: L(
        '将执行 docker network prune -f，删除所有没有容器接入的自定义网络（内置 bridge/host/none 不会受影响）。',
        'Runs docker network prune -f to remove all unused user-defined networks (builtin bridge/host/none are unaffected).'
      ),
      confirmText: L('确认清理', 'Prune'),
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.post(`/api/docker/${hostId}/networks/prune`, { useSudo });
      toast.success(L('已清理空闲网络', 'Pruned unused networks'));
      await loadNetworks();
      onChanged?.();
    } catch (e: any) {
      toast.error(e?.message || L('清理失败', 'Prune failed'));
    } finally {
      setBusy(false);
    }
  };

  const handleConnect = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (!connectNet || !connectContainer) return;
    setBusy(true);
    try {
      await api.post(`/api/docker/${hostId}/networks/${encodeURIComponent(connectNet.name)}/connect`, {
        container: connectContainer,
        ipv4: connectIP.trim() || undefined,
        useSudo,
      });
      toast.success(
        L(
          `已将容器 ${connectContainer} 接入网络 ${connectNet.name}`,
          `Connected ${connectContainer} to ${connectNet.name}`
        )
      );
      setConnectNet(null);
      setConnectContainer('');
      setConnectIP('');
      await loadNetworks();
      onChanged?.();
    } catch (e: any) {
      toast.error(e?.message || L('接入网络失败', 'Failed to connect container'));
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async (netName: string, containerName: string) => {
    const ok = await confirmDialog({
      title: L('断开容器网络连接？', 'Disconnect Container from Network?'),
      message: L(
        `确认将容器 ${containerName} 从网络 ${netName} 断开？`,
        `Disconnect container ${containerName} from network ${netName}?`
      ),
      confirmText: L('断开', 'Disconnect'),
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.post(`/api/docker/${hostId}/networks/${encodeURIComponent(netName)}/disconnect`, {
        container: containerName,
        useSudo,
      });
      toast.success(L(`已断开 ${containerName}`, `Disconnected ${containerName}`));
      await loadNetworks();
      onChanged?.();
    } catch (e: any) {
      toast.error(e?.message || L('断开失败', 'Disconnect failed'));
    } finally {
      setBusy(false);
    }
  };

  const connectableContainers = useMemo(() => {
    if (!connectNet) return [];
    const attached = new Set((connectNet.containers || []).map((c) => c.name));
    return containers.filter((c) => !attached.has(c.name));
  }, [connectNet, containers]);

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="ops-card flex flex-wrap items-center justify-between gap-2.5 rounded-xl px-4 py-3">
        <div className="relative flex items-center">
          <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" />
          <input
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder={L('过滤网络名 / 子网 / 驱动 / 容器...', 'Filter network, subnet, driver, container...')}
            className="ops-input w-64 rounded-lg py-1.5 pl-8 pr-3 text-[12.5px]"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/network"
            className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
          >
            <Shield className="h-3.5 w-3.5" />
            {L('DOCKER-USER 防火墙 / Conntrack', 'DOCKER-USER Firewall / Conntrack')}
          </Link>
          <button
            type="button"
            disabled={loading || busy}
            onClick={() => void loadNetworks()}
            className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {L('刷新', 'Refresh')}
          </button>
          {canEdit && (
            <>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handlePrune()}
                className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px] text-[var(--text-secondary)] hover:border-rose-500/40 hover:text-rose-400 disabled:opacity-50"
              >
                {L('清理空闲网络', 'Prune Unused')}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setCreateOpen(true)}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium"
              >
                <Plus className="h-3.5 w-3.5" />
                {L('新建网络', 'Create Network')}
              </button>
            </>
          )}
        </div>
      </div>

      {/* Networks Grid */}
      {loading && networks.length === 0 ? (
        <div className="ops-card flex items-center justify-center gap-2 rounded-xl py-16 text-[13px] text-[var(--text-muted)]">
          <Loader2 className="h-4 w-4 animate-spin" />
          {L('正在加载 Docker 网络...', 'Loading Docker networks...')}
        </div>
      ) : filtered.length === 0 ? (
        <div className="ops-card rounded-xl py-12 text-center text-[13px] text-[var(--text-muted)]">
          {L('没有匹配的 Docker 网络', 'No matching Docker networks')}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          {filtered.map((net) => (
            <div key={net.id} className="ops-card flex flex-col rounded-xl p-4">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Network className="h-4 w-4 shrink-0 text-[var(--accent-text)]" />
                    <span className="truncate font-mono text-[14px] font-semibold text-[var(--text-primary)]">
                      {net.name}
                    </span>
                    <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--accent-text)]">
                      {net.driver}
                    </span>
                    {net.isBuiltin && (
                      <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-muted)]">
                        {L('内置', 'Built-in')}
                      </span>
                    )}
                    {net.internal && (
                      <span className="rounded bg-[var(--status-warn-soft)] px-1.5 py-0.5 text-[10.5px] text-[var(--status-warn-text)]">
                        Internal
                      </span>
                    )}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-[11.5px] text-[var(--text-muted)]">
                    <span>ID: {net.shortId}</span>
                    {net.subnet && <span>Subnet: {net.subnet}</span>}
                    {net.gateway && <span>GW: {net.gateway}</span>}
                    {net.ipRange && <span>Range: {net.ipRange}</span>}
                  </div>
                </div>
                {canEdit && (
                  <div className="flex shrink-0 items-center gap-1.5">
                    {net.name !== 'host' && net.name !== 'none' && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          setConnectNet(net);
                          setConnectContainer('');
                          setConnectIP('');
                        }}
                        className="flex items-center gap-1 rounded-md border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2 py-1 text-[11.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
                      >
                        <Link2 className="h-3 w-3" />
                        {L('接入容器', 'Attach')}
                      </button>
                    )}
                    {!net.isBuiltin && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => void handleRemove(net)}
                        title={L('删除网络', 'Remove network')}
                        className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                )}
              </div>

              {/* Attached containers */}
              <div className="mt-3 border-t border-[var(--border-subtle)] pt-2.5">
                <div className="mb-1.5 text-[11.5px] font-medium text-[var(--text-muted)]">
                  {L(`已接入容器 (${net.containers.length})`, `Attached Containers (${net.containers.length})`)}
                </div>
                {net.containers.length === 0 ? (
                  <div className="text-[12px] text-[var(--text-faint)]">
                    {L('暂无容器接入此网络', 'No containers attached')}
                  </div>
                ) : (
                  <div className="max-h-36 space-y-1 overflow-y-auto pr-1">
                    {net.containers.map((c) => (
                      <div
                        key={c.containerId}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12px]"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <Container className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
                          <span className="truncate font-medium text-[var(--text-primary)]">{c.name}</span>
                          {c.ipv4Address && (
                            <span className="font-mono text-[11.5px] text-[var(--text-secondary)]">
                              {c.ipv4Address}
                            </span>
                          )}
                        </div>
                        {canEdit && net.name !== 'host' && net.name !== 'none' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleDisconnect(net.name, c.name)}
                            title={L('断开连接', 'Disconnect')}
                            className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)]"
                          >
                            <Unlink className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create Network Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]">
          <form onSubmit={handleCreate} className="ops-card w-full max-w-md rounded-xl p-5">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
                {L('新建 Docker 网络', 'Create Docker Network')}
              </h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-[13px]">
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('网络名称 *', 'Network Name *')}</label>
                <input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="app_net"
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('网络驱动', 'Driver')}</label>
                <select value={driver} onChange={(e) => setDriver(e.target.value)} className="ops-input w-full rounded-lg px-3 py-1.5 font-mono">
                  <option value="bridge">bridge</option>
                  <option value="macvlan">macvlan</option>
                  <option value="ipvlan">ipvlan</option>
                  <option value="overlay">overlay</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('子网 CIDR (可选)', 'Subnet CIDR')}</label>
                  <input
                    value={subnet}
                    onChange={(e) => setSubnet(e.target.value)}
                    placeholder="172.30.0.0/16"
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('网关 (可选)', 'Gateway')}</label>
                  <input
                    value={gateway}
                    onChange={(e) => setGateway(e.target.value)}
                    placeholder="172.30.0.1"
                    className="ops-input w-full rounded-lg px-3 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('IP 分配范围 (可选)', 'IP Range (optional)')}</label>
                <input
                  value={ipRange}
                  onChange={(e) => setIpRange(e.target.value)}
                  placeholder="172.30.1.0/24"
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono"
                />
              </div>
              <div className="flex items-center gap-5 pt-1 text-[12.5px] text-[var(--text-secondary)]">
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={internal} onChange={(e) => setInternal(e.target.checked)} className="accent-[var(--accent)]" />
                  {L('内部隔离网络 (--internal)', 'Internal only')}
                </label>
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={attachable} onChange={(e) => setAttachable(e.target.checked)} className="accent-[var(--accent)]" />
                  {L('允许手动挂载 (--attachable)', 'Attachable')}
                </label>
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="rounded-lg border border-[var(--border-subtle)] px-3.5 py-1.5 text-[12.5px] text-[var(--text-secondary)]"
              >
                {L('取消', 'Cancel')}
              </button>
              <button type="submit" disabled={busy} className="ops-btn-primary rounded-lg px-4 py-1.5 text-[12.5px] font-medium disabled:opacity-50">
                {L('创建网络', 'Create')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Attach Container Modal */}
      {connectNet && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]">
          <form onSubmit={handleConnect} className="ops-card w-full max-w-md rounded-xl p-5">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
                {L(`接入容器到网络「${connectNet.name}」`, `Attach Container to "${connectNet.name}"`)}
              </h3>
              <button type="button" onClick={() => setConnectNet(null)} className="text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-[13px]">
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">{L('选择容器 *', 'Container *')}</label>
                <select
                  required
                  value={connectContainer}
                  onChange={(e) => setConnectContainer(e.target.value)}
                  className="ops-input w-full rounded-lg px-3 py-1.5"
                >
                  <option value="">{L('请选择要接入的容器...', 'Select a container...')}</option>
                  {connectableContainers.map((c) => (
                    <option key={c.id} value={c.name}>
                      {c.name} ({c.state})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                  {L('静态 IPv4（可选，需在子网范围内）', 'Static IPv4 (optional)')}
                </label>
                <input
                  value={connectIP}
                  onChange={(e) => setConnectIP(e.target.value)}
                  placeholder={connectNet.subnet ? `e.g. ${connectNet.subnet.split('/')[0]}` : '172.30.0.10'}
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono"
                />
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConnectNet(null)}
                className="rounded-lg border border-[var(--border-subtle)] px-3.5 py-1.5 text-[12.5px] text-[var(--text-secondary)]"
              >
                {L('取消', 'Cancel')}
              </button>
              <button type="submit" disabled={busy || !connectContainer} className="ops-btn-primary rounded-lg px-4 py-1.5 text-[12.5px] font-medium disabled:opacity-50">
                {L('确认接入', 'Attach')}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
