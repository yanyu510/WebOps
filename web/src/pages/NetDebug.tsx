import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Globe,
  Loader2,
  Radar,
  Route,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { CaptureWorkbench } from '../components/netdebug/CaptureWorkbench';
import { PathKernelTab } from '../components/netdebug/PathKernelTab';
import { PortsSocketsTab } from '../components/netdebug/PortsSocketsTab';
import { ProtocolTesterTab } from '../components/netdebug/ProtocolTesterTab';
import { ToolsModal } from '../components/netdebug/ToolsModal';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { toast } from '../stores/feedbackStore';
import type { NetDebugToolsReport } from '../types';

type NetDebugTab = 'capture' | 'ports' | 'protocol' | 'diag';

export const NetDebugPage: React.FC = () => {
  const { hosts, user } = useAppStore();
  const { L } = useI18n();
  const canEdit = user?.role === 'admin' || user?.role === 'operator';
  const isAdmin = user?.role === 'admin';

  const [selectedHostId, setSelectedHostId] = useState('');
  const [useSudo, setUseSudo] = useState(true);
  const [tab, setTab] = useState<NetDebugTab>('capture');
  const [prefillBPF, setPrefillBPF] = useState('');

  // Host tool readiness state
  const [toolsReport, setToolsReport] = useState<NetDebugToolsReport | null>(null);
  const [toolsError, setToolsError] = useState('');
  const [loadingTools, setLoadingTools] = useState(false);
  const [toolsModalOpen, setToolsModalOpen] = useState(false);

  // AI Diagnosis drawer state
  const [aiOpen, setAiOpen] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiTitle, setAiTitle] = useState('');
  const [aiReply, setAiReply] = useState('');
  const [aiErr, setAiErr] = useState('');

  useEffect(() => {
    if (!selectedHostId && hosts.length > 0) {
      const firstOnline = hosts.find((h) => h.status === 'online') || hosts[0];
      setSelectedHostId(firstOnline.id);
    }
  }, [hosts, selectedHostId]);

  const selectedHost = useMemo(
    () => hosts.find((h) => h.id === selectedHostId) || null,
    [hosts, selectedHostId]
  );

  useEffect(() => {
    if (!selectedHost) return;
    setUseSudo(selectedHost.username === 'root' || !!selectedHost.hasPassword);
  }, [selectedHost?.id]);

  const probeTools = useCallback(async () => {
    if (!selectedHostId) {
      setToolsReport(null);
      setToolsError('');
      return;
    }
    setLoadingTools(true);
    setToolsError('');
    try {
      const rep = await api.get<NetDebugToolsReport>(
        `/api/netdebug/${selectedHostId}/tools?useSudo=${useSudo ? '1' : '0'}`
      );
      setToolsReport(rep);
    } catch (e: any) {
      setToolsReport(null);
      setToolsError(e?.message || L('主机工具链检测失败', 'Failed to probe host tools'));
    } finally {
      setLoadingTools(false);
    }
  }, [selectedHostId, useSudo, L]);

  useEffect(() => {
    void probeTools();
  }, [probeTools]);

  const handleCapturePort = (port: number, proto: string) => {
    setPrefillBPF(`${proto} and port ${port}`);
    setTab('capture');
    toast.info(L(`已填充抓包过滤条件：${proto} and port ${port}`, `Prefilled capture BPF: ${proto} and port ${port}`));
  };

  const handleAskAI = async (kind: string, summary: string) => {
    setAiOpen(true);
    setAiTitle(kind);
    setAiReply('');
    setAiErr('');
    setAiLoading(true);
    try {
      const res = await api.post<{ reply: string }>('/api/netdebug/ai-diagnose', {
        kind,
        hostName: selectedHost?.name || '',
        summary,
      });
      setAiReply(res.reply || L('AI 未返回诊断内容', 'AI returned empty response'));
    } catch (e: any) {
      setAiErr(e?.message || L('AI 诊断调用失败（请先在终端 AI 助手中配置 Ollama 或 OpenAI 模型）', 'AI diagnosis failed (configure Ollama or OpenAI in Terminal AI settings)'));
    } finally {
      setAiLoading(false);
    }
  };

  const engineLabel = () => {
    if (loadingTools) return L('检测工具链...', 'Probing tools...');
    if (toolsError) return L('检测失败 (点此查看)', 'Probe failed');
    if (!toolsReport) return L('工具链状态', 'Host tools');
    const sudoSuffix = toolsReport.sudoError ? L(' · sudo失败', ' · sudo err') : '';
    switch (toolsReport.captureEngine) {
      case 'tcpdump':
        return 'tcpdump' + sudoSuffix;
      case 'dumpcap':
        return 'dumpcap' + sudoSuffix;
      case 'tshark':
        return 'tshark' + sudoSuffix;
      case 'go_af_packet':
        return L('Go AF_PACKET (内嵌零依赖)', 'Go AF_PACKET (Embedded)') + sudoSuffix;
      default:
        return L('缺少抓包依赖 (点此查看)', 'Missing capture tool');
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden">
      {/* Top Operational Workspace Header */}
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] px-5 py-3">
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-[17px] font-bold tracking-tight text-[var(--text-primary)]">
            {L('网络调试与抓包分析', 'Network Debug & Packet Analysis')}
          </h1>

          <select
            value={selectedHostId}
            onChange={(e) => setSelectedHostId(e.target.value)}
            className="ops-input max-w-[260px] rounded-lg px-3 py-1.5 text-[13px] font-medium"
          >
            {hosts.length === 0 && <option value="">{L('暂无主机（可导入 .pcap 离线分析）', 'No hosts (offline .pcap upload works)')}</option>}
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.name} ({h.host})
              </option>
            ))}
          </select>

          <label className="flex cursor-pointer items-center gap-1.5 text-[13px] text-[var(--text-secondary)]">
            <input
              type="checkbox"
              checked={useSudo}
              onChange={(e) => setUseSudo(e.target.checked)}
              className="h-3.5 w-3.5 accent-[var(--accent)]"
            />
            sudo
          </label>

          <button
            type="button"
            onClick={() => setToolsModalOpen(true)}
            className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[12.5px] font-medium transition-colors ${
              toolsError || toolsReport?.sudoError || toolsReport?.captureEngine === 'none'
                ? 'border-[var(--status-warn)]/50 bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]'
            }`}
          >
            <Wrench className="h-3.5 w-3.5" />
            <span className="font-mono">{engineLabel()}</span>
          </button>
        </div>

        {/* Primary Tab Switcher */}
        <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[13px]">
          {[
            { id: 'capture', icon: Radar, label: L('抓包与 Wireshark 分析', 'Packet Capture') },
            { id: 'ports', icon: Activity, label: L('端口与 Socket', 'Ports & Sockets') },
            { id: 'protocol', icon: Globe, label: L('协议测试', 'Protocol Tester') },
            { id: 'diag', icon: Route, label: L('链路 / 内核 / 测速', 'Path & Kernel') },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id as NetDebugTab)}
                className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
                  tab === item.id
                    ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Content Area */}
      <div className="flex min-h-0 flex-1 overflow-hidden p-4">
        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          <div className={tab === 'capture' ? 'flex min-h-0 flex-1 flex-col' : 'hidden'}>
            <CaptureWorkbench
              hostId={selectedHostId}
              hostName={selectedHost?.name || ''}
              useSudo={useSudo}
              canEdit={canEdit}
              toolsReport={toolsReport}
              prefillBPF={prefillBPF}
              onConsumePrefillBPF={() => setPrefillBPF('')}
              onAskAI={handleAskAI}
            />
          </div>

          {tab === 'ports' && (
            <PortsSocketsTab
              hostId={selectedHostId}
              useSudo={useSudo}
              canEdit={canEdit}
              onCapturePort={handleCapturePort}
              onAskAI={handleAskAI}
            />
          )}

          {tab === 'protocol' && (
            <ProtocolTesterTab
              hostId={selectedHostId}
              canEdit={canEdit}
              onAskAI={handleAskAI}
            />
          )}

          {tab === 'diag' && (
            <PathKernelTab
              hostId={selectedHostId}
              hosts={hosts}
              useSudo={useSudo}
              canEdit={canEdit}
              onAskAI={handleAskAI}
            />
          )}
        </div>

        {/* Slide-in AI Network Diagnosis Panel */}
        {aiOpen && (
          <div className="ops-card ml-3 flex w-96 shrink-0 flex-col overflow-hidden rounded-xl">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3.5 py-2.5">
              <div className="flex items-center gap-1.5 text-[13.5px] font-semibold text-[var(--text-primary)]">
                <Sparkles className="h-4 w-4 text-[var(--accent-text)]" />
                <span>{L('AI 网络根因诊断', 'AI Network Diagnosis')}</span>
                <span className="font-mono text-[11.5px] font-normal text-[var(--text-muted)]">({aiTitle})</span>
              </div>
              <button
                type="button"
                onClick={() => setAiOpen(false)}
                className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-3.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
              {aiLoading ? (
                <div className="flex items-center gap-2 py-8 text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin text-[var(--accent-text)]" />
                  {L('正在结合抓包与协议指标进行 AI 分析...', 'Analyzing network diagnostics with AI...')}
                </div>
              ) : aiErr ? (
                <div className="rounded-lg bg-[var(--status-danger-soft)] p-3 text-[12.5px] text-[var(--status-danger-text)]">
                  {aiErr}
                </div>
              ) : (
                <div className="whitespace-pre-wrap">{aiReply}</div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Host Tools & One-Click Installer Modal */}
      <ToolsModal
        open={toolsModalOpen}
        onClose={() => setToolsModalOpen(false)}
        hostId={selectedHostId}
        useSudo={useSudo}
        isAdmin={isAdmin}
        report={toolsReport}
        error={toolsError}
        loading={loadingTools}
        onRefresh={() => void probeTools()}
        onReportUpdated={setToolsReport}
      />
    </div>
  );
};
