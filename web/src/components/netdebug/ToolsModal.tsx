import React, { useMemo, useState } from 'react';
import { CheckCircle2, Download, Loader2, RefreshCw, Wrench, X, AlertTriangle } from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type { NetDebugToolsReport } from '../../types';

interface Props {
  open: boolean;
  onClose: () => void;
  hostId: string;
  useSudo: boolean;
  isAdmin: boolean;
  report: NetDebugToolsReport | null;
  error?: string;
  loading: boolean;
  onRefresh: () => void;
  onReportUpdated: (next: NetDebugToolsReport) => void;
}

export const ToolsModal: React.FC<Props> = ({
  open,
  onClose,
  hostId,
  useSudo,
  isAdmin,
  report,
  error,
  loading,
  onRefresh,
  onReportUpdated,
}) => {
  const { L } = useI18n();
  const [selected, setSelected] = useState<string[]>([]);
  const [installing, setInstalling] = useState(false);
  const [installOutput, setInstallOutput] = useState('');

  const missingTools = useMemo(
    () => (report?.tools || []).filter((t) => !t.available && t.installPkg),
    [report]
  );

  if (!open) return null;

  const toggleTool = (name: string) => {
    setSelected((prev) => (prev.includes(name) ? prev.filter((x) => x !== name) : [...prev, name]));
  };

  const handleInstall = async () => {
    if (!hostId || selected.length === 0) return;
    const ok = await confirmDialog({
      title: L('安装远端调试工具', 'Install remote debug tools'),
      message: L(
        `将在主机 ${report?.hostName || hostId} 上通过 ${report?.packageManager || '包管理器'} 安装：${selected.join(', ')}。确认继续？`,
        `Install ${selected.join(', ')} on ${report?.hostName || hostId} via ${report?.packageManager || 'package manager'}?`
      ),
      confirmText: L('开始安装', 'Install'),
    });
    if (!ok) return;
    setInstalling(true);
    setInstallOutput('');
    try {
      const res = await api.post<{ ok: boolean; output: string; tools?: NetDebugToolsReport }>(
        `/api/netdebug/${hostId}/tools/install`,
        { tools: selected, useSudo }
      );
      setInstallOutput(res.output || L('安装完成', 'Installation finished'));
      if (res.tools) onReportUpdated(res.tools);
      setSelected([]);
      toast.success(L('工具安装成功', 'Tools installed successfully'));
    } catch (e: any) {
      setInstallOutput(e?.data?.output || e?.message || 'Install failed');
      toast.error(e?.message || L('工具安装失败', 'Failed to install tools'));
    } finally {
      setInstalling(false);
    }
  };

  const categoryLabel = (cat: string) => {
    switch (cat) {
      case 'capture':
        return L('抓包', 'Capture');
      case 'socket':
        return L('连接/端口', 'Sockets');
      case 'protocol':
        return L('协议测试', 'Protocol');
      case 'diag':
        return L('链路/内核', 'Path & Kernel');
      case 'speed':
        return L('带宽测速', 'Bandwidth');
      default:
        return cat;
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]">
      <div className="ops-card flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl">
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <Wrench className="h-4 w-4 text-[var(--accent-text)]" />
            <h2 className="text-[15px] font-semibold text-[var(--text-primary)]">
              {L('主机网络调试依赖与降级策略', 'Host Debug Dependencies & Fallback Readiness')}
            </h2>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1.5 text-[13px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              {L('重新检测', 'Re-probe')}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {report ? (
            <>
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
                    {L('当前生效抓包引擎：', 'Active capture engine: ')}
                    <span className="font-mono text-[var(--accent-text)]">{report.captureEngine}</span>
                  </div>
                  <div className="font-mono text-[12px] text-[var(--text-muted)]">
                    {report.arch ? `${report.arch} · ` : ''}
                    {L('内嵌 Go 引擎', 'Go Helper')}: {report.goHelperAvailable ? 'ready' : 'n/a'} ·{' '}
                    {L('包管理器', 'PkgMgr')}: {report.packageManager || 'none'} ·{' '}
                    {report.isRoot ? 'root' : report.canSudo ? 'sudo OK' : 'non-root'}
                  </div>
                </div>
                <p className="mt-1 text-[13px] text-[var(--text-secondary)]">{report.captureNote}</p>
                <p className="mt-1.5 text-[12px] text-[var(--text-muted)]">
                  {L(
                    '纯 Go 零依赖引擎：抓包优先 tcpdump，缺失或无 nsenter 时自动切换内嵌纯 Go AF_PACKET（支持原生容器 SYS_SETNS）；Socket+进程、Ping/MTR/Traceroute/MTU、HTTP/TLS/DNS(+trace)/SIP/TCP·UDP·WS、端口扫描、Echo 与节点测速均由内嵌 Go 助手原生执行，不依赖任何宿主机工具或 Python。',
                    'Pure-Go zero-dependency engine: packet capture prefers tcpdump and auto-uses embedded pure-Go AF_PACKET (with native container SYS_SETNS); Sockets+PID, Ping/MTR/Traceroute/MTU, HTTP/TLS/DNS(+trace)/SIP/TCP·UDP·WS, Port Scan, Echo, and Bandwidth run natively via the embedded Go helper with zero host-tool or Python dependencies.'
                  )}
                </p>
                {(report.sudoError || (!report.isRoot && !report.canSudo)) && (
                  <div className="mt-2.5 rounded-lg border border-[var(--status-warn)]/40 bg-[var(--status-warn-soft)] px-3 py-2 text-[12px] text-[var(--status-warn-text)]">
                    <div className="font-medium">
                      {report.sudoError
                        ? L(`sudo 提权失败：${report.sudoError}`, `sudo escalation failed: ${report.sudoError}`)
                        : L('当前 SSH 用户非 root 且未开启免密 sudo，内核抓包（AF_PACKET / tcpdump）需要 root 或 CAP_NET_RAW 权限。', 'Current SSH user is non-root without passwordless sudo; packet capture requires root or CAP_NET_RAW.')}
                    </div>
                    <div className="mt-1 text-[11.5px] opacity-90">
                      {L(
                        '解决方式：① 在「主机管理」中为该主机保存登录/sudo 密码并勾选 sudo；② 在目标机为该用户配置免密 sudo（NOPASSWD）；③ 或直接用 root 账号连接。',
                        'Fix: (1) store the user password on the host in Hosts and check sudo; (2) configure NOPASSWD sudo on the target host; or (3) connect as root.'
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                <table className="w-full text-left text-[13px]">
                  <thead className="ops-table-head border-b text-[12px]">
                    <tr>
                      <th className="w-10 px-3 py-2 text-center">#</th>
                      <th className="px-3 py-2">{L('工具', 'Tool')}</th>
                      <th className="px-3 py-2">{L('用途', 'Category')}</th>
                      <th className="px-3 py-2">{L('状态 / 路径', 'Status / Path')}</th>
                      <th className="px-3 py-2">{L('对应安装包', 'Package')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {report.tools.map((tool) => {
                      const canPick = isAdmin && !tool.available && !!report.packageManager && !!tool.installPkg;
                      return (
                        <tr key={tool.name} className="hover:bg-[var(--bg-surface-subtle)]">
                          <td className="px-3 py-2 text-center">
                            {canPick ? (
                              <input
                                type="checkbox"
                                checked={selected.includes(tool.name)}
                                onChange={() => toggleTool(tool.name)}
                                className="h-3.5 w-3.5 accent-[var(--accent)]"
                              />
                            ) : tool.available ? (
                              <CheckCircle2 className="mx-auto h-4 w-4 text-[var(--status-ok-text)]" />
                            ) : (
                              <AlertTriangle className="mx-auto h-3.5 w-3.5 text-[var(--status-warn-text)]" />
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono font-medium text-[var(--text-primary)]">{tool.name}</td>
                          <td className="px-3 py-2 text-[var(--text-secondary)]">{categoryLabel(tool.category)}</td>
                          <td className="px-3 py-2 font-mono text-[12px]">
                            {tool.available ? (
                              <span className="text-[var(--status-ok-text)]">{tool.path}</span>
                            ) : (
                              <span className="text-[var(--text-muted)]">{L('未安装（可降级或安装）', 'Not installed')}</span>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[12px] text-[var(--text-muted)]">
                            {tool.installPkg || '—'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {isAdmin && missingTools.length > 0 && report.packageManager && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-[13px] text-[var(--text-secondary)]">
                    <button
                      type="button"
                      onClick={() => setSelected(['tcpdump', 'mtr', 'curl', 'dig', 'iperf3'].filter((n) => missingTools.some((m) => m.name === n)))}
                      className="text-[var(--accent-text)] hover:underline"
                    >
                      {L('勾选推荐组合 (tcpdump/mtr/curl/dig/iperf3)', 'Select recommended')}
                    </button>
                    <span className="text-[var(--text-muted)]">·</span>
                    <span>{L(`已选 ${selected.length} 项`, `${selected.length} selected`)}</span>
                  </div>
                  <button
                    type="button"
                    disabled={installing || selected.length === 0}
                    onClick={() => void handleInstall()}
                    className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[13px] font-medium disabled:opacity-50"
                  >
                    {installing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
                    {installing ? L('安装中...', 'Installing...') : L('一键安装所选工具', 'Install selected')}
                  </button>
                </div>
              )}

              {installOutput && (
                <pre className="max-h-40 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-secondary)]">
                  {installOutput}
                </pre>
              )}
            </>
          ) : (
            <div className="py-10 text-center text-[13px] text-[var(--text-muted)]">
              {loading ? (
                L('正在检测远端主机工具链...', 'Probing remote host tools...')
              ) : error ? (
                <div className="mx-auto max-w-lg rounded-lg border border-[var(--status-danger)]/40 bg-[var(--status-danger-soft)] px-4 py-3 text-left font-mono text-[12px] text-[var(--status-danger-text)]">
                  {error}
                </div>
              ) : !hostId ? (
                L('请先选择一台主机', 'Select a host first')
              ) : (
                L('暂无检测结果，请点击右上角「重新检测」', 'No probe data yet, click Re-probe')
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
