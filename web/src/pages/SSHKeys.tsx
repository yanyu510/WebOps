import React, { useState } from 'react';
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Network,
  Plus,
  Send,
  ShieldCheck,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { HostMultiSelect } from '../components/HostMultiSelect';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type { SSHKey } from '../types';

export const SSHKeys: React.FC = () => {
  const { sshKeys, hosts, clusters, refreshInventory } = useAppStore();
  const { L } = useI18n();

  const [showGenModal, setShowGenModal] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [distKey, setDistKey] = useState<SSHKey | null>(null);

  const [genForm, setGenForm] = useState({ name: '', keyType: 'ed25519', comment: '' });
  const [importForm, setImportForm] = useState({ name: '', privateKey: '', passphrase: '' });

  // Distribute state
  const [distHostIds, setDistHostIds] = useState<string[]>([]);
  const [switchHostAuth, setSwitchHostAuth] = useState(true);
  const [distRunning, setDistRunning] = useState(false);
  const [distResults, setDistResults] = useState<any[] | null>(null);

  // Cluster Mesh state
  const [meshHostIds, setMeshHostIds] = useState<string[]>([]);
  const [syncEtcHosts, setSyncEtcHosts] = useState(true);
  const [configureSsh, setConfigureSsh] = useState(true);
  const [verifyPairwise, setVerifyPairwise] = useState(true);
  const [meshRunning, setMeshRunning] = useState(false);
  const [meshResult, setMeshResult] = useState<any | null>(null);

  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/ssh-keys/generate', genForm);
      setShowGenModal(false);
      setGenForm({ name: '', keyType: 'ed25519', comment: '' });
      await refreshInventory();
      toast.success(L('SSH 密钥已生成', 'SSH key generated'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/ssh-keys', importForm);
      setShowImportModal(false);
      setImportForm({ name: '', privateKey: '', passphrase: '' });
      await refreshInventory();
      toast.success(L('SSH 密钥已导入', 'SSH key imported'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleDeleteKey = async (k: SSHKey) => {
    const ok = await confirmDialog({
      title: L('删除 SSH 密钥', 'Delete SSH Key'),
      message: L(`确定删除密钥「${k.name}」吗？`, `Delete SSH key "${k.name}"?`),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del(`/api/ssh-keys/${k.id}`);
    await refreshInventory();
    toast.success(L(`已删除密钥「${k.name}」`, `Deleted SSH key "${k.name}"`));
  };

  const handleDistribute = async () => {
    if (!distKey || distHostIds.length === 0) return;
    setDistRunning(true);
    setDistResults(null);
    try {
      const res = await api.post(`/api/ssh-keys/${distKey.id}/distribute`, {
        hostIds: distHostIds,
        switchHostAuth,
      });
      setDistResults(res.results || []);
      await refreshInventory();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setDistRunning(false);
    }
  };

  const handleRunMesh = async () => {
    if (meshHostIds.length < 2) {
      toast.warning(L('请至少选择 2 台主机配置集群全网免密互信', 'Please select at least 2 hosts for Cluster Full-Mesh SSH'));
      return;
    }
    setMeshRunning(true);
    setMeshResult(null);
    try {
      const res = await api.post('/api/ssh-keys/cluster-mesh', {
        hostIds: meshHostIds,
        syncEtcHosts,
        configureSsh,
        verifyPairwise,
      });
      setMeshResult(res);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setMeshRunning(false);
    }
  };

  const copyPub = (k: SSHKey) => {
    void navigator.clipboard.writeText(k.publicKey);
    setCopiedId(k.id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-white">
            {L('SSH 密钥库与集群全网互信', 'SSH Key Vault & Cluster Full-Mesh')}
          </h1>
          <p className="text-xs text-slate-400">
            {L(
              '在线生成/加密托管 SSH 密钥、一键批量下发公钥并自动切换免密登录、打通集群节点间 N×N 全网免密互信',
              'Generate/store encrypted SSH keys, distribute public keys in bulk, and configure N×N passwordless SSH mesh across cluster nodes'
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowImportModal(true)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            <Upload className="h-3.5 w-3.5" />
            {L('导入已有私钥', 'Import Private Key')}
          </button>
          <button
            onClick={() => setShowGenModal(true)}
            className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
          >
            <Plus className="h-3.5 w-3.5" />
            {L('在线生成密钥对', 'Generate Key Pair')}
          </button>
        </div>
      </div>

      {/* Key Vault Section */}
      <div className="mb-8">
        <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          {L('托管密钥保险库', 'Managed Key Vault')} ({sshKeys.length})
        </h2>
        {sshKeys.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-[#101725] py-10 text-center text-xs text-slate-500">
            {L(
              '暂无托管密钥，点击右上角「在线生成密钥对」快速创建 Ed25519 / RSA-4096 密钥',
              'No managed keys yet. Click "Generate Key Pair" above to create an Ed25519 / RSA-4096 key.'
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {sshKeys.map((k) => (
              <div
                key={k.id}
                className="rounded-xl border border-slate-800 bg-[#101725] p-4 transition-colors hover:border-slate-700"
              >
                <div className="mb-2 flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white">{k.name}</span>
                      <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                        {k.keyType}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-400">{k.fingerprint}</div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      onClick={() => {
                        setDistKey(k);
                        setDistHostIds(hosts.map((h) => h.id));
                        setDistResults(null);
                      }}
                      className="flex items-center gap-1 rounded-lg bg-cyan-600/20 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-600 hover:text-white"
                    >
                      <Send className="h-3 w-3" />
                      {L('一键下发', 'Distribute')}
                    </button>
                    <button
                      onClick={() => copyPub(k)}
                      title={L('复制公钥', 'Copy Public Key')}
                      className="rounded-lg bg-slate-800 p-1.5 text-slate-300 hover:text-white"
                    >
                      {copiedId === k.id ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </button>
                    <button
                      onClick={() => handleDeleteKey(k)}
                      title={L('删除密钥', 'Delete Key')}
                      className="rounded-lg bg-slate-800 p-1.5 text-slate-400 hover:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                <div className="truncate rounded-lg bg-slate-950/80 px-2.5 py-1.5 font-mono text-[10px] text-slate-400">
                  {k.publicKey}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Cluster Full-Mesh Passwordless SSH Wizard */}
      <div className="rounded-2xl border border-slate-800 bg-[#101725] p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-base font-bold text-white">
              <Network className="h-4 w-4 text-emerald-400" />
              {L(
                '集群节点间 SSH 全网免密互信（Full-Mesh 一键配置）',
                'Cluster Node-to-Node SSH Full-Mesh Trust (1-Click Setup)'
              )}
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              {L(
                '为所选集群节点生成专用互信密钥，自动配置所有节点间无密码 SSH 互通、',
                'Generates a dedicated trust key for selected nodes, configures passwordless SSH between all pairs, '
              )}
              <code>~/.ssh/config</code> {L('与', 'and')} <code>/etc/hosts</code>
              {L(
                '（适用于分布式计算、MPI/NCCL、Ray/Slurm 集群）',
                ' (ideal for distributed compute, MPI/NCCL, Ray/Slurm clusters)'
              )}
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div>
            <div className="mb-2 text-xs font-medium text-slate-300">
              {L('1. 选择参与全网互信的集群主机（至少 2 台）', '1. Select cluster hosts to mesh (at least 2)')}
            </div>
            <HostMultiSelect
              clusters={clusters}
              hosts={hosts}
              selectedIds={meshHostIds}
              onChange={setMeshHostIds}
              maxHeightClass="max-h-56"
            />
          </div>

          <div className="flex flex-col justify-between space-y-4">
            <div className="space-y-2.5 rounded-xl border border-slate-800 bg-[#0d1421] p-4 text-xs">
              <div className="font-medium text-slate-200">{L('2. 互信配置选项', '2. Mesh Options')}</div>
              <label className="flex cursor-pointer items-center gap-2.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={configureSsh}
                  onChange={(e) => setConfigureSsh(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span>
                  {L('自动写入 ', 'Write ')}
                  <code>~/.ssh/config</code>
                  {L(
                    '（节点短名免密直连、跳过首次交互确认）',
                    ' (short hostname aliases, skip strict host key prompts)'
                  )}
                </span>
              </label>
              <label className="flex cursor-pointer items-center gap-2.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={syncEtcHosts}
                  onChange={(e) => setSyncEtcHosts(e.target.checked)}
                  className="accent-emerald-500"
                />
                <span>
                  {L('同步集群节点映射至各主机 ', 'Sync cluster host entries to ')}
                  <code>/etc/hosts</code>
                  {L('（需写权限）', ' (requires write permission)')}
                </span>
              </label>
              <label className="flex cursor-pointer items-center gap-2.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={verifyPairwise}
                  onChange={(e) => setVerifyPairwise(e.target.checked)}
                  className="accent-emerald-500"
                />
                {L(
                  '配置完成后自动执行节点两两免密连通性矩阵验证',
                  'Run pairwise passwordless SSH matrix verification after setup'
                )}
              </label>
            </div>

            <button
              onClick={handleRunMesh}
              disabled={meshRunning || meshHostIds.length < 2}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-600 to-cyan-600 py-2.5 text-xs font-semibold text-white shadow-lg shadow-emerald-600/20 hover:from-emerald-500 hover:to-cyan-500 disabled:opacity-40"
            >
              <ShieldCheck className="h-4 w-4" />
              {meshRunning
                ? L('正在配置全网免密互信并验证...', 'Configuring full-mesh SSH trust & verifying...')
                : L(
                    `一键打通 ${meshHostIds.length} 台主机全网免密互信`,
                    `Configure Full-Mesh SSH for ${meshHostIds.length} Hosts`
                  )}
            </button>
          </div>
        </div>

        {/* Mesh Results */}
        {meshResult && (
          <div className="mt-5 space-y-4 border-t border-slate-800 pt-4">
            <div className="text-xs text-slate-300">
              {L('互信密钥指纹：', 'Mesh Key Fingerprint: ')}
              <span className="font-mono text-emerald-300">{meshResult.keyFingerprint}</span>
            </div>

            <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
              {(meshResult.nodeReports || []).map((r: any) => (
                <div
                  key={r.hostId}
                  className={`rounded-lg border p-3 text-xs ${
                    r.success
                      ? 'border-emerald-500/30 bg-emerald-500/10'
                      : 'border-rose-500/30 bg-rose-500/10'
                  }`}
                >
                  <div className="flex items-center justify-between font-medium text-white">
                    <span>{r.hostName}</span>
                    {r.success ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <XCircle className="h-4 w-4 text-rose-400" />
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-slate-300">{r.steps || r.error}</div>
                </div>
              ))}
            </div>

            {meshResult.verifyMatrix && meshResult.verifyMatrix.length > 0 && (
              <div>
                <div className="mb-2 text-xs font-medium text-slate-300">
                  {L('节点两两免密验证结果', 'Pairwise Verification Matrix')}
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
                  {meshResult.verifyMatrix.map((cell: any, idx: number) => (
                    <div
                      key={idx}
                      className={`flex items-center justify-between rounded-lg px-2.5 py-1.5 font-mono text-[11px] ${
                        cell.success
                          ? 'bg-emerald-500/10 text-emerald-300'
                          : 'bg-rose-500/10 text-rose-300'
                      }`}
                    >
                      <span>
                        {cell.fromName} → {cell.toName}
                      </span>
                      <span>{cell.success ? 'OK' : 'FAIL'}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Generate Key Modal */}
      {showGenModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <h2 className="mb-4 text-sm font-bold text-white">{L('在线生成 SSH 密钥对', 'Generate SSH Key Pair')}</h2>
            <form onSubmit={handleGenerate} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-300">{L('密钥名称', 'Key Name')}</label>
                <input
                  value={genForm.name}
                  onChange={(e) => setGenForm({ ...genForm, name: e.target.value })}
                  required
                  placeholder={L('如 prod-cluster-key', 'e.g. prod-cluster-key')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('算法类型', 'Algorithm')}</label>
                <select
                  value={genForm.keyType}
                  onChange={(e) => setGenForm({ ...genForm, keyType: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                >
                  <option value="ed25519">{L('Ed25519（推荐，更快更安全）', 'Ed25519 (Recommended)')}</option>
                  <option value="rsa">{L('RSA-4096（传统兼容）', 'RSA-4096 (Legacy compatible)')}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('公钥注释（可选）', 'Public Key Comment (Optional)')}</label>
                <input
                  value={genForm.comment}
                  onChange={(e) => setGenForm({ ...genForm, comment: e.target.value })}
                  placeholder="ops@webops"
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowGenModal(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button type="submit" className="rounded-lg bg-cyan-600 px-4 py-1.5 text-white">
                  {L('生成并加密保存', 'Generate & Encrypt')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Import Key Modal */}
      {showImportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <h2 className="mb-4 text-sm font-bold text-white">{L('导入已有 SSH 私钥', 'Import SSH Private Key')}</h2>
            <form onSubmit={handleImport} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-300">{L('密钥名称', 'Key Name')}</label>
                <input
                  value={importForm.name}
                  onChange={(e) => setImportForm({ ...importForm, name: e.target.value })}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">
                  {L('私钥内容（OpenSSH / PEM 格式）', 'Private Key (OpenSSH / PEM format)')}
                </label>
                <textarea
                  rows={7}
                  required
                  value={importForm.privateKey}
                  onChange={(e) => setImportForm({ ...importForm, privateKey: e.target.value })}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 p-2.5 font-mono text-[11px] text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">
                  {L('私钥口令（如无请留空）', 'Passphrase (leave blank if none)')}
                </label>
                <input
                  type="password"
                  value={importForm.passphrase}
                  onChange={(e) => setImportForm({ ...importForm, passphrase: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowImportModal(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button type="submit" className="rounded-lg bg-cyan-600 px-4 py-1.5 text-white">
                  {L('验证并加密保存', 'Verify & Encrypt')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Distribute Key Modal */}
      {distKey && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-slate-700 bg-[#101725] p-6 shadow-2xl">
            <div className="mb-4 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-bold text-white">
                  {L('一键下发公钥', 'Distribute Public Key')} · {distKey.name}
                </h2>
                <p className="font-mono text-[11px] text-slate-400">{distKey.fingerprint}</p>
              </div>
              <button onClick={() => setDistKey(null)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>

            <HostMultiSelect
              clusters={clusters}
              hosts={hosts}
              selectedIds={distHostIds}
              onChange={setDistHostIds}
              maxHeightClass="max-h-48"
            />

            <label className="mt-3 flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={switchHostAuth}
                onChange={(e) => setSwitchHostAuth(e.target.checked)}
                className="accent-cyan-500"
              />
              {L(
                '下发并验证免密登录成功后，自动将该主机认证方式切换为本 SSH 密钥',
                'Automatically switch host auth to this SSH key after distribution & verification succeed'
              )}
            </label>

            {distResults && (
              <div className="mt-4 max-h-44 space-y-1.5 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs">
                {distResults.map((r) => (
                  <div key={r.hostId} className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-200">{r.hostName}</span>
                    <span className={r.success ? 'text-emerald-400' : 'text-rose-400'}>
                      {r.success ? r.message : r.error}
                    </span>
                  </div>
                ))}
              </div>
            )}

            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => setDistKey(null)}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300"
              >
                {L('关闭', 'Close')}
              </button>
              <button
                onClick={handleDistribute}
                disabled={distRunning || distHostIds.length === 0}
                className="rounded-lg bg-cyan-600 px-4 py-2 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-40"
              >
                {distRunning
                  ? L('正在并发下发...', 'Distributing...')
                  : L(`下发至 ${distHostIds.length} 台主机`, `Distribute to ${distHostIds.length} Host(s)`)}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
