import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Cog,
  Cpu,
  Edit2,
  FolderPlus,
  FolderUp,
  Loader2,
  Play,
  PlaySquare,
  Plus,
  RefreshCw,
  RotateCcw,
  Server,
  ShieldAlert,
  Square,
  Terminal as TerminalIcon,
  Trash2,
  Upload,
  Wifi,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type { Host, ServiceStatus } from '../types';
import { formatBytes } from '../utils/format';

export const Hosts: React.FC = () => {
  const {
    user,
    clusters,
    hosts,
    sshKeys,
    refreshInventory,
    openTerminalHosts,
    setPreselectedHostIds,
  } = useAppStore();
  const navigate = useNavigate();
  const { L } = useI18n();

  const [selectedClusterId, setSelectedClusterId] = useState<string>('');
  const [search, setSearch] = useState('');
  const [checkedIds, setCheckedIds] = useState<string[]>([]);

  // Modals
  const [showHostModal, setShowHostModal] = useState(false);
  const [editingHost, setEditingHost] = useState<Host | null>(null);
  const [showBatchModal, setShowBatchModal] = useState(false);
  const [showClusterModal, setShowClusterModal] = useState(false);

  // Test feedback
  const [testingId, setTestingId] = useState<string | null>(null);
  const [enrollingLocal, setEnrollingLocal] = useState(false);
  const [testToast, setTestToast] = useState<{ ok: boolean; msg: string } | null>(null);
  const [modalTesting, setModalTesting] = useState(false);
  const [modalTestResult, setModalTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // Services drawer
  const [serviceHost, setServiceHost] = useState<Host | null>(null);
  const [services, setServices] = useState<ServiceStatus[]>([]);
  const [loadingSvcs, setLoadingSvcs] = useState(false);
  const [svcFilter, setSvcFilter] = useState('');

  // Form states for Host Modal
  const [form, setForm] = useState({
    name: '',
    clusterId: '',
    host: '',
    port: 22,
    username: 'root',
    authType: 'password' as 'password' | 'key',
    password: '',
    sshKeyId: '',
  });

  // Batch Import form
  const [batchForm, setBatchForm] = useState({
    clusterId: '',
    defaultPort: 22,
    defaultUsername: 'root',
    defaultPassword: '',
    defaultSshKeyId: '',
    lines: '',
  });

  // Cluster form
  const [clusterForm, setClusterForm] = useState({ name: '', description: '' });

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (selectedClusterId && h.clusterId !== selectedClusterId) return false;
      if (!q) return true;
      return (
        h.name.toLowerCase().includes(q) ||
        h.host.toLowerCase().includes(q) ||
        h.username.toLowerCase().includes(q) ||
        (h.osInfo || '').toLowerCase().includes(q)
      );
    });
  }, [hosts, selectedClusterId, search]);

  const openCreateHost = () => {
    setEditingHost(null);
    setModalTestResult(null);
    setForm({
      name: '',
      clusterId: selectedClusterId || clusters[0]?.id || '',
      host: '',
      port: 22,
      username: 'root',
      authType: 'password',
      password: '',
      sshKeyId: sshKeys[0]?.id || '',
    });
    setShowHostModal(true);
  };

  const openEditHost = (h: Host) => {
    setEditingHost(h);
    setModalTestResult(null);
    setForm({
      name: h.name,
      clusterId: h.clusterId,
      host: h.host,
      port: h.port,
      username: h.username,
      authType: h.authType,
      password: '',
      sshKeyId: h.sshKeyId,
    });
    setShowHostModal(true);
  };

  const handleTestFormConnection = async () => {
    if (!form.host.trim()) {
      setModalTestResult({ ok: false, msg: L('请先填写 IP 地址或主机名', 'Please enter an IP address or hostname') });
      return;
    }
    if (form.authType === 'password' && !form.password && !editingHost) {
      setModalTestResult({ ok: false, msg: L('请先填写 SSH 密码', 'Please enter the SSH password') });
      return;
    }
    if (form.authType === 'key' && !form.sshKeyId) {
      setModalTestResult({ ok: false, msg: L('请先选择一个托管 SSH 密钥', 'Please select a managed SSH key') });
      return;
    }
    setModalTesting(true);
    setModalTestResult(null);
    try {
      const res = await api.post('/api/hosts/test-connection', {
        id: editingHost?.id || '',
        host: form.host,
        port: form.port,
        username: form.username,
        authType: form.authType,
        password: form.password,
        sshKeyId: form.sshKeyId,
      });
      if (res.success) {
        const meta = [res.osInfo, res.hostname].filter(Boolean).join(' · ');
        setModalTestResult({
          ok: true,
          msg: `${L('连接成功', 'Connected')} (${res.latencyMs}ms)${meta ? ` · ${meta}` : ''}`,
        });
      } else {
        setModalTestResult({
          ok: false,
          msg: `${L('连接失败', 'Connection failed')}: ${res.error || L('未知错误', 'Unknown error')}`,
        });
      }
    } catch (err: any) {
      setModalTestResult({ ok: false, msg: `${L('连接失败', 'Connection failed')}: ${err.message}` });
    } finally {
      setModalTesting(false);
    }
  };

  const handleSaveHost = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      if (editingHost) {
        await api.put(`/api/hosts/${editingHost.id}`, form);
      } else {
        await api.post('/api/hosts', form);
      }
      setShowHostModal(false);
      await refreshInventory();
      toast.success(editingHost ? L('主机信息已更新', 'Host updated') : L('主机已添加', 'Host added'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleDeleteHost = async (h: Host) => {
    const ok = await confirmDialog({
      title: L('删除主机', 'Delete Host'),
      message: L(`确定删除主机「${h.name} (${h.host})」吗？`, `Delete host "${h.name} (${h.host})"?`),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del(`/api/hosts/${h.id}`);
    setCheckedIds((ids) => ids.filter((id) => id !== h.id));
    await refreshInventory();
    toast.success(L(`已删除主机「${h.name}」`, `Deleted host "${h.name}"`));
  };

  const handleTestHost = async (h: Host) => {
    setTestingId(h.id);
    setTestToast(null);
    try {
      const res = await api.post(`/api/hosts/${h.id}/test`);
      if (res.success) {
        setTestToast({
          ok: true,
          msg: `${h.name} ${L('连接成功', 'connected')} (${res.latencyMs}ms) · ${res.osInfo || res.hostname}`,
        });
      } else {
        setTestToast({ ok: false, msg: `${h.name} ${L('连接失败', 'connection failed')}: ${res.error}` });
      }
      await refreshInventory();
    } catch (err: any) {
      setTestToast({ ok: false, msg: err.message });
    } finally {
      setTestingId(null);
    }
  };

  const handleTrustHostKey = async (h: Host) => {
    const ok = await confirmDialog({
      title: L('重置 SSH Host Key 指纹', 'Reset SSH Host Key'),
      message: L(
        `重置主机「${h.name}」已记录的 SSH Host Key 指纹并信任新指纹？`,
        `Reset recorded SSH Host Key fingerprint for "${h.name}" and trust the new key?`
      ),
      confirmText: L('重置并信任', 'Reset & Trust'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.post(`/api/hosts/${h.id}/trust-hostkey`);
    await refreshInventory();
    setTestToast({
      ok: true,
      msg: L(
        `已重置 ${h.name} 的 Host Key 指纹，下次连接将自动记录新指纹`,
        `Reset Host Key fingerprint for ${h.name}; the new key will be recorded on next connection`
      ),
    });
  };

  const handleBatchImport = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.post('/api/hosts/batch-import', batchForm);
      setShowBatchModal(false);
      setBatchForm((b) => ({ ...b, lines: '' }));
      await refreshInventory();
      setTestToast({
        ok: true,
        msg: L(
          `批量导入成功 ${res.created?.length || 0} 台主机${res.errors?.length ? `（${res.errors.length} 条错误）` : ''}`,
          `Batch imported ${res.created?.length || 0} host(s)${res.errors?.length ? ` (${res.errors.length} errors)` : ''}`
        ),
      });
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleCreateCluster = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/clusters', clusterForm);
      setClusterForm({ name: '', description: '' });
      setShowClusterModal(false);
      await refreshInventory();
      toast.success(L('集群分组已创建', 'Cluster group created'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleDeleteCluster = async (id: string, name: string) => {
    const ok = await confirmDialog({
      title: L('删除集群分组', 'Delete Cluster Group'),
      message: L(
        `确定删除集群分组「${name}」？（组内主机不会被删除）`,
        `Delete cluster group "${name}"? (Hosts inside will not be deleted)`
      ),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del(`/api/clusters/${id}`);
    if (selectedClusterId === id) setSelectedClusterId('');
    await refreshInventory();
    toast.success(L(`已删除分组「${name}」`, `Deleted cluster "${name}"`));
  };

  const openServicesDrawer = async (h: Host) => {
    setServiceHost(h);
    setLoadingSvcs(true);
    setServices([]);
    try {
      const list = await api.get<ServiceStatus[]>(`/api/hosts/${h.id}/services`);
      setServices(list || []);
    } catch (err: any) {
      toast.error(`${L('读取 systemd 服务失败', 'Failed to load systemd services')}: ${err.message}`);
    } finally {
      setLoadingSvcs(false);
    }
  };

  const controlService = async (name: string, action: string) => {
    if (!serviceHost) return;
    try {
      await api.post(`/api/hosts/${serviceHost.id}/services/${encodeURIComponent(name)}/${action}`);
      await openServicesDrawer(serviceHost);
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleEnrollLocalHost = async () => {
    setEnrollingLocal(true);
    try {
      const res = await api.post('/api/hosts/enroll-local', {
        clusterId: selectedClusterId || clusters[0]?.id || '',
      });
      await refreshInventory();
      if (res.warning) {
        toast.warning(res.warning, 7000);
      } else if (res.alreadyExists) {
        toast.success(
          L(
            `本机控制节点已在列表中并验证连通（${res.host?.name || '127.0.0.1'}）`,
            `Local control node verified (${res.host?.name || '127.0.0.1'})`
          )
        );
      } else {
        toast.success(
          L(
            `已一键纳管本机控制节点：${res.host?.name || '127.0.0.1'}`,
            `Local control node enrolled: ${res.host?.name || '127.0.0.1'}`
          )
        );
      }
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setEnrollingLocal(false);
    }
  };

  const toggleCheck = (id: string) => {
    setCheckedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const selectedHosts = hosts.filter((h) => checkedIds.includes(h.id));

  return (
    <div className="flex h-full overflow-hidden">
      {/* Left Cluster Sidebar */}
      <div className="flex w-56 shrink-0 flex-col border-r border-slate-800/80 bg-[#0d1320] p-3">
        <div className="mb-3 flex items-center justify-between px-1">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            {L('集群分组', 'Clusters')}
          </span>
          <button
            onClick={() => setShowClusterModal(true)}
            title={L('新建集群分组', 'New Cluster Group')}
            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-400"
          >
            <FolderPlus className="h-4 w-4" />
          </button>
        </div>

        <button
          onClick={() => setSelectedClusterId('')}
          className={`mb-1 flex items-center justify-between rounded-lg px-2.5 py-2 text-xs font-medium ${
            selectedClusterId === ''
              ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
              : 'text-slate-300 hover:bg-slate-800/60'
          }`}
        >
          <span>{L('全部主机', 'All Hosts')}</span>
          <span className="font-mono text-[11px] text-slate-400">{hosts.length}</span>
        </button>

        <div className="flex-1 space-y-1 overflow-y-auto">
          {clusters.map((c) => (
            <div
              key={c.id}
              onClick={() => setSelectedClusterId(c.id)}
              className={`group flex cursor-pointer items-center justify-between rounded-lg px-2.5 py-2 text-xs ${
                selectedClusterId === c.id
                  ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30'
                  : 'text-slate-300 hover:bg-slate-800/60'
              }`}
            >
              <span className="truncate">{c.name}</span>
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-[11px] text-slate-400">
                  {c.onlineCount ?? 0}/{c.hostCount ?? 0}
                </span>
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleDeleteCluster(c.id, c.name);
                  }}
                  className="hidden rounded p-0.5 text-slate-500 hover:text-rose-400 group-hover:block"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Main Host Table Area */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-bold text-white">{L('主机与集群资产', 'Hosts & Clusters')}</h1>
            <p className="text-xs text-slate-400">
              {L(
                '支持密码/SSH密钥双认证、批量导入、连通性检测与 systemd 服务管理',
                'Password & SSH key auth, batch import, connectivity check, and systemd service control'
              )}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={L('搜索主机名 / IP / 系统...', 'Search hostname / IP / OS...')}
              className="w-52 rounded-lg border border-slate-700 bg-slate-900/90 px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            {user?.role === 'admin' && (
              <button
                onClick={handleEnrollLocalHost}
                disabled={enrollingLocal}
                title={L('自动授权默认 SSH 公钥并将当前运行 WebOps 的本机（127.0.0.1）纳入管理', 'Authorize default SSH key and enroll this local WebOps control node (127.0.0.1)')}
                className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                {enrollingLocal ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Cpu className="h-3.5 w-3.5 text-cyan-400" />}
                {enrollingLocal ? L('纳管中...', 'Enrolling...') : L('纳管本机', 'Enroll Local')}
              </button>
            )}
            <button
              onClick={() => {
                setBatchForm((b) => ({ ...b, clusterId: selectedClusterId || clusters[0]?.id || '' }));
                setShowBatchModal(true);
              }}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
            >
              <Upload className="h-3.5 w-3.5" />
              {L('批量导入', 'Batch Import')}
            </button>
            <button
              onClick={openCreateHost}
              className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
            >
              <Plus className="h-3.5 w-3.5" />
              {L('添加主机', 'Add Host')}
            </button>
          </div>
        </div>

        {testToast && (
          <div
            className={`mb-3 flex items-center justify-between rounded-lg border px-3.5 py-2 text-xs ${
              testToast.ok
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            }`}
          >
            <span>{testToast.msg}</span>
            <button onClick={() => setTestToast(null)}>
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Batch Action Bar */}
        {checkedIds.length > 0 && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-4 py-2 text-xs">
            <span className="font-medium text-cyan-200">
              {L(`已勾选 ${checkedIds.length} 台主机`, `${checkedIds.length} host(s) selected`)}
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => {
                  openTerminalHosts(selectedHosts, true);
                  navigate('/terminal');
                }}
                className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-2.5 py-1 text-white hover:bg-cyan-500"
              >
                <TerminalIcon className="h-3.5 w-3.5" />
                {L('打开多窗同步终端', 'Open Sync Terminal')}
              </button>
              <button
                onClick={() => {
                  setPreselectedHostIds(checkedIds);
                  navigate('/files?tab=sync');
                }}
                className="flex items-center gap-1.5 rounded-lg bg-blue-600 px-2.5 py-1 text-white hover:bg-blue-500"
              >
                <FolderUp className="h-3.5 w-3.5" />
                {L('多机同步上传文件', 'Multi-Host Upload')}
              </button>
              <button
                onClick={() => {
                  setPreselectedHostIds(checkedIds);
                  navigate('/tasks');
                }}
                className="flex items-center gap-1.5 rounded-lg bg-indigo-600 px-2.5 py-1 text-white hover:bg-indigo-500"
              >
                <PlaySquare className="h-3.5 w-3.5" />
                {L('批量执行命令', 'Batch Execute')}
              </button>
              <button onClick={() => setCheckedIds([])} className="text-slate-400 hover:text-white">
                {L('取消选择', 'Clear')}
              </button>
            </div>
          </div>
        )}

        {/* Hosts Table */}
        <div className="flex-1 overflow-auto rounded-xl border border-slate-800 bg-[#101725]">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 border-b border-slate-800 bg-[#0d1320] text-[11px] uppercase text-slate-400">
              <tr>
                <th className="w-9 px-3 py-2.5">
                  <input
                    type="checkbox"
                    checked={filteredHosts.length > 0 && filteredHosts.every((h) => checkedIds.includes(h.id))}
                    onChange={(e) =>
                      setCheckedIds(e.target.checked ? filteredHosts.map((h) => h.id) : [])
                    }
                    className="accent-cyan-500"
                  />
                </th>
                <th className="px-3 py-2.5">{L('状态 / 主机名', 'Status / Hostname')}</th>
                <th className="px-3 py-2.5">{L('SSH 地址', 'SSH Address')}</th>
                <th className="px-3 py-2.5">{L('认证方式', 'Auth')}</th>
                <th className="px-3 py-2.5">{L('硬件与系统', 'Hardware & OS')}</th>
                <th className="px-3 py-2.5 text-right">{L('操作', 'Actions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredHosts.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-slate-500">
                    {L(
                      '暂无主机，点击右上角「添加主机」或「批量导入」',
                      'No hosts yet. Click "Add Host" or "Batch Import" above.'
                    )}
                  </td>
                </tr>
              ) : (
                filteredHosts.map((h) => (
                  <tr key={h.id} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2.5">
                      <input
                        type="checkbox"
                        checked={checkedIds.includes(h.id)}
                        onChange={() => toggleCheck(h.id)}
                        className="accent-cyan-500"
                      />
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2.5 w-2.5 rounded-full ${
                            h.status === 'online'
                              ? 'bg-emerald-400 shadow-sm shadow-emerald-400/60'
                              : h.status === 'offline'
                              ? 'bg-rose-500'
                              : 'bg-slate-500'
                          }`}
                        />
                        <div>
                          <div className="font-semibold text-white">{h.name}</div>
                          {h.clusterName && (
                            <span className="text-[10px] text-slate-400">{h.clusterName}</span>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-slate-300">
                      {h.username}@{h.host}:{h.port}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded px-2 py-0.5 text-[11px] ${
                          h.authType === 'key'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {h.authType === 'key'
                          ? `${L('密钥', 'Key')}: ${h.sshKeyName || 'Key'}`
                          : L('密码认证', 'Password')}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-slate-400">
                      <div className="truncate max-w-[240px]">{h.osInfo || '-'}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {h.cpuCores > 0 ? `${h.cpuCores}C` : '-'} /{' '}
                        {h.memTotalBytes > 0 ? formatBytes(h.memTotalBytes) : '-'}
                        {h.gpuCount > 0 ? ` · ${h.gpuCount} GPU` : ''}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex items-center justify-end gap-1">
                        <button
                          onClick={() => handleTestHost(h)}
                          disabled={testingId === h.id}
                          title={L('测试 SSH 连通性', 'Test SSH connectivity')}
                          className="rounded p-1.5 text-slate-300 hover:bg-slate-800 hover:text-emerald-400"
                        >
                          {testingId === h.id ? (
                            <RefreshCw className="h-3.5 w-3.5 animate-spin text-cyan-400" />
                          ) : (
                            <Wifi className="h-3.5 w-3.5" />
                          )}
                        </button>
                        <button
                          onClick={() => {
                            openTerminalHosts([h], false);
                            navigate('/terminal');
                          }}
                          title={L('打开 Web 终端', 'Open Web Terminal')}
                          className="rounded p-1.5 text-slate-300 hover:bg-slate-800 hover:text-cyan-400"
                        >
                          <TerminalIcon className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => openServicesDrawer(h)}
                          title={L('管理 systemd 服务', 'Manage systemd services')}
                          className="rounded p-1.5 text-slate-300 hover:bg-slate-800 hover:text-indigo-400"
                        >
                          <Cog className="h-3.5 w-3.5" />
                        </button>
                        {h.hostKeyFingerprint && (
                          <button
                            onClick={() => handleTrustHostKey(h)}
                            title={L(
                              `重置已信指纹 (${h.hostKeyFingerprint})`,
                              `Reset trusted fingerprint (${h.hostKeyFingerprint})`
                            )}
                            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-amber-400"
                          >
                            <ShieldAlert className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          onClick={() => openEditHost(h)}
                          title={L('编辑主机', 'Edit host')}
                          className="rounded p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
                        >
                          <Edit2 className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => handleDeleteHost(h)}
                          title={L('删除主机', 'Delete host')}
                          className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add / Edit Host Modal */}
      {showHostModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-base font-bold text-white">
                {editingHost ? L('编辑主机', 'Edit Host') : L('添加主机', 'Add Host')}
              </h2>
              <button onClick={() => setShowHostModal(false)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleSaveHost} className="space-y-3.5 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-slate-300">{L('显示名称', 'Display Name')}</label>
                  <input
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    required
                    placeholder={L('如 gpu-node-01', 'e.g. gpu-node-01')}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('所属集群分组', 'Cluster Group')}</label>
                  <select
                    value={form.clusterId}
                    onChange={(e) => setForm({ ...form, clusterId: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="">{L('未分组', 'Ungrouped')}</option>
                    {clusters.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="mb-1 block text-slate-300">{L('IP 地址 / 主机名', 'IP Address / Hostname')}</label>
                  <input
                    value={form.host}
                    onChange={(e) => setForm({ ...form, host: e.target.value })}
                    required
                    placeholder="192.168.1.10"
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('SSH 端口', 'SSH Port')}</label>
                  <input
                    type="number"
                    value={form.port}
                    onChange={(e) => setForm({ ...form, port: Number(e.target.value) })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-slate-300">{L('SSH 用户名', 'SSH Username')}</label>
                  <input
                    value={form.username}
                    onChange={(e) => setForm({ ...form, username: e.target.value })}
                    required
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('认证方式', 'Auth Method')}</label>
                  <select
                    value={form.authType}
                    onChange={(e) => setForm({ ...form, authType: e.target.value as 'password' | 'key' })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                  >
                    <option value="password">{L('密码认证', 'Password')}</option>
                    <option value="key">{L('SSH 密钥认证', 'SSH Key')}</option>
                  </select>
                </div>
              </div>

              {form.authType === 'password' ? (
                <div>
                  <label className="mb-1 block text-slate-300">
                    {L('SSH 密码', 'SSH Password')}{' '}
                    {editingHost && (
                      <span className="text-slate-500">
                        ({L('留空则保持原密码不变', 'leave blank to keep unchanged')})
                      </span>
                    )}
                  </label>
                  <input
                    type="password"
                    value={form.password}
                    onChange={(e) => setForm({ ...form, password: e.target.value })}
                    required={!editingHost}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                  />
                </div>
              ) : (
                <div className="space-y-3">
                  <div>
                    <label className="mb-1 block text-slate-300">{L('选择托管 SSH 密钥', 'Select Managed SSH Key')}</label>
                    <select
                      value={form.sshKeyId}
                      onChange={(e) => setForm({ ...form, sshKeyId: e.target.value })}
                      required
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                    >
                      <option value="">{L('请选择密钥...', 'Select a key...')}</option>
                      {sshKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.name} ({k.keyType})
                        </option>
                      ))}
                    </select>
                  </div>
                  {form.username.trim() !== 'root' && (
                    <div>
                      <label className="mb-1 block text-slate-300">
                        {L('sudo 密码（可选）', 'sudo Password (optional)')}{' '}
                        <span className="text-slate-500">
                          (
                          {editingHost?.hasPassword
                            ? L('已配置，留空保持不变', 'configured, leave blank to keep')
                            : L('非免密 sudo 抓包/运维提权使用', 'for password-protected sudo escalation')}
                          )
                        </span>
                      </label>
                      <input
                        type="password"
                        value={form.password}
                        onChange={(e) => setForm({ ...form, password: e.target.value })}
                        placeholder={L('若主机已配置 NOPASSWD sudo 可留空', 'Leave blank if NOPASSWD sudo is configured')}
                        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white focus:border-cyan-500 focus:outline-none"
                      />
                    </div>
                  )}
                </div>
              )}

              {modalTestResult && (
                <div
                  className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${
                    modalTestResult.ok
                      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                      : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                  }`}
                >
                  {modalTestResult.ok && <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />}
                  <span className="break-all">{modalTestResult.msg}</span>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-2">
                <button
                  type="button"
                  onClick={handleTestFormConnection}
                  disabled={modalTesting}
                  className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
                >
                  {modalTesting ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Wifi className="h-3.5 w-3.5" />
                  )}
                  {modalTesting ? L('测试中...', 'Testing...') : L('测试连接', 'Test Connection')}
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setShowHostModal(false)}
                    className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                  >
                    {L('取消', 'Cancel')}
                  </button>
                  <button
                    type="submit"
                    className="rounded-lg bg-cyan-600 px-4 py-2 font-medium text-white hover:bg-cyan-500"
                  >
                    {L('保存', 'Save')}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Batch Import Modal */}
      {showBatchModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-xl rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-base font-bold text-white">{L('批量导入主机', 'Batch Import Hosts')}</h2>
              <button onClick={() => setShowBatchModal(false)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleBatchImport} className="space-y-3 text-xs">
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-slate-300">{L('目标集群', 'Target Cluster')}</label>
                  <select
                    value={batchForm.clusterId}
                    onChange={(e) => setBatchForm({ ...batchForm, clusterId: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                  >
                    <option value="">{L('未分组', 'Ungrouped')}</option>
                    {clusters.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('默认用户名', 'Default User')}</label>
                  <input
                    value={batchForm.defaultUsername}
                    onChange={(e) => setBatchForm({ ...batchForm, defaultUsername: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 font-mono text-white"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-slate-300">{L('默认密码', 'Default Password')}</label>
                  <input
                    type="password"
                    value={batchForm.defaultPassword}
                    onChange={(e) => setBatchForm({ ...batchForm, defaultPassword: e.target.value })}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-slate-300">
                  {L('主机清单（每行一台，支持格式：', 'Host list (one per line, formats: ')}
                  <code className="text-cyan-400">{L('名称,IP,端口,用户,密码', 'name,ip,port,user,password')}</code>{' '}
                  {L('或', 'or')}{' '}
                  <code className="text-cyan-400">{L('名称,IP:端口', 'name,ip:port')}</code>
                  {L('）', ')')}
                </label>
                <textarea
                  rows={7}
                  required
                  value={batchForm.lines}
                  onChange={(e) => setBatchForm({ ...batchForm, lines: e.target.value })}
                  placeholder={`node-1,127.0.0.1,2221,root,webops123\nnode-2,127.0.0.1,2222,root,webops123\nnode-3,127.0.0.1,2223,root,webops123`}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowBatchModal(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-slate-300 hover:bg-slate-800"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-cyan-600 px-4 py-2 font-medium text-white hover:bg-cyan-500"
                >
                  {L('开始导入', 'Import')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* New Cluster Modal */}
      {showClusterModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-sm rounded-2xl border border-slate-700 bg-[#101725] p-5 shadow-2xl">
            <h2 className="mb-4 text-sm font-bold text-white">{L('新建集群分组', 'New Cluster Group')}</h2>
            <form onSubmit={handleCreateCluster} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-300">{L('集群名称', 'Cluster Name')}</label>
                <input
                  value={clusterForm.name}
                  onChange={(e) => setClusterForm({ ...clusterForm, name: e.target.value })}
                  required
                  placeholder={L('如 AI-GPU-Cluster-A', 'e.g. AI-GPU-Cluster-A')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('描述', 'Description')}</label>
                <input
                  value={clusterForm.description}
                  onChange={(e) => setClusterForm({ ...clusterForm, description: e.target.value })}
                  placeholder={L('用途说明（可选）', 'Purpose (optional)')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowClusterModal(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button type="submit" className="rounded-lg bg-cyan-600 px-3 py-1.5 text-white">
                  {L('创建', 'Create')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Systemd Services Drawer */}
      {serviceHost && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[1px]"
          onClick={() => setServiceHost(null)}
        >
          <div
            className="flex h-full w-full max-w-4xl flex-col border-l border-slate-800 bg-[#0e1420] p-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-3 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <h2 className="truncate text-[15px] font-bold text-white">
                    {L('Systemd 服务管理', 'Systemd Services')} · {serviceHost.name}
                  </h2>
                  {!loadingSvcs && (
                    <span className="shrink-0 rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                      {services.filter((s) => s.name.toLowerCase().includes(svcFilter.toLowerCase()) || (s.description || '').toLowerCase().includes(svcFilter.toLowerCase())).length} / {services.length}
                    </span>
                  )}
                </div>
                <p className="truncate font-mono text-[12px] text-slate-400">
                  {serviceHost.username}@{serviceHost.host}:{serviceHost.port}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => void openServicesDrawer(serviceHost)}
                  disabled={loadingSvcs}
                  title={L('刷新服务列表', 'Refresh services')}
                  className="rounded-lg border border-slate-700 bg-slate-800/80 p-1.5 text-slate-300 hover:bg-slate-700 hover:text-white disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingSvcs ? 'animate-spin text-cyan-400' : ''}`} />
                </button>
                <button
                  type="button"
                  onClick={() => setServiceHost(null)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <input
              value={svcFilter}
              onChange={(e) => setSvcFilter(e.target.value)}
              placeholder={L('筛选服务名称或描述...', 'Filter service name or description...')}
              className="mb-3 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-[13px] text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex-1 overflow-y-auto overflow-x-hidden rounded-xl border border-slate-800 bg-[#101725]">
              {loadingSvcs ? (
                <div className="py-12 text-center text-[13px] text-slate-400">
                  {L('正在加载 systemd 服务列表...', 'Loading systemd services...')}
                </div>
              ) : services.length === 0 ? (
                <div className="py-12 text-center text-[13px] text-slate-500">
                  {L('该主机未检测到 systemd 或无服务列表', 'No systemd services detected on this host')}
                </div>
              ) : (
                <table className="w-full table-fixed text-left text-[13px]">
                  <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#0d1320] text-[12px] text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5">{L('服务名与描述', 'Service & Description')}</th>
                      <th className="w-36 px-3 py-2.5">{L('状态', 'Status')}</th>
                      <th className="w-28 px-4 py-2.5 text-right">{L('控制', 'Control')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {services
                      .filter(
                        (s) =>
                          s.name.toLowerCase().includes(svcFilter.toLowerCase()) ||
                          (s.description || '').toLowerCase().includes(svcFilter.toLowerCase())
                      )
                      .map((svc) => (
                        <tr key={svc.name} className="hover:bg-slate-800/30">
                          <td className="min-w-0 px-4 py-2.5">
                            <div title={svc.name} className="truncate font-mono text-[13px] font-medium text-slate-200">
                              {svc.name}
                            </div>
                            {svc.description && (
                              <div title={svc.description} className="mt-0.5 truncate text-[12px] text-slate-500">
                                {svc.description}
                              </div>
                            )}
                          </td>
                          <td className="w-36 whitespace-nowrap px-3 py-2.5">
                            <span
                              className={`inline-block max-w-full truncate rounded px-2 py-0.5 font-mono text-[11.5px] ${
                                svc.activeState === 'active'
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-slate-700/60 text-slate-400'
                              }`}
                            >
                              {svc.activeState}/{svc.subState}
                            </span>
                          </td>
                          <td className="w-28 whitespace-nowrap px-4 py-2.5">
                            <div className="flex justify-end gap-1.5">
                              <button
                                onClick={() => controlService(svc.name, 'start')}
                                title={L('启动', 'Start')}
                                className="rounded bg-slate-800 p-1.5 text-emerald-400 hover:bg-emerald-600 hover:text-white"
                              >
                                <Play className="h-3.5 w-3.5" />
                              </button>
                              <button
                                onClick={() => controlService(svc.name, 'restart')}
                                title={L('重启', 'Restart')}
                                className="rounded bg-slate-800 p-1.5 text-cyan-400 hover:bg-cyan-600 hover:text-white"
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                              </button>
                              <button
                                onClick={() => controlService(svc.name, 'stop')}
                                title={L('停止', 'Stop')}
                                className="rounded bg-slate-800 p-1.5 text-rose-400 hover:bg-rose-600 hover:text-white"
                              >
                                <Square className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
