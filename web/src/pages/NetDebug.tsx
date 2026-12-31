import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Globe,
  Loader2,
  Radar,
  Route,
  Send,
  Sparkles,
  Trash2,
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

interface AIDiagMsg {
  role: 'user' | 'assistant';
  content: string;
  model?: string;
  durationMs?: number;
}

export const NetDebugPage: React.FC = () => {
  const { hosts, user, refreshInventory } = useAppStore();
  const { L } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const canEdit = user?.role === 'admin' || user?.role === 'operator';
  const isAdmin = user?.role === 'admin';

  const [selectedHostId, setSelectedHostId] = useState(() => searchParams.get('hostId') || '');
  const [sudoOverrides, setSudoOverrides] = useState<Record<string, boolean>>({});
  const [tab, setTab] = useState<NetDebugTab>('capture');
  const [prefillBPF, setPrefillBPF] = useState('');

  // Host tool readiness state
  const [toolsReport, setToolsReport] = useState<NetDebugToolsReport | null>(null);
  const [toolsError, setToolsError] = useState('');
  const [loadingTools, setLoadingTools] = useState(false);
  const [toolsModalOpen, setToolsModalOpen] = useState(false);

  // AI Diagnosis interactive drawer state
  const [aiOpen, setAiOpen] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiTitle, setAiTitle] = useState('');
  const [aiSummary, setAiSummary] = useState('');
  const [aiMessages, setAiMessages] = useState<AIDiagMsg[]>([]);
  const [aiInput, setAiInput] = useState('');
  const [aiShowContext, setAiShowContext] = useState(false);
  const [aiCopiedIdx, setAiCopiedIdx] = useState<number | null>(null);
  const [aiErr, setAiErr] = useState('');
  const aiScrollRef = useRef<HTMLDivElement | null>(null);
  const aiInputRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    const qHost = searchParams.get('hostId');
    if (qHost && hosts.some((h) => h.id === qHost)) {
      setSelectedHostId(qHost);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, hosts, setSearchParams]);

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

  // Derive per-host sudo synchronously (prevents initial-render race sending useSudo=1 to key-only hosts)
  const useSudo = useMemo(() => {
    if (!selectedHostId) return false;
    if (Object.prototype.hasOwnProperty.call(sudoOverrides, selectedHostId)) {
      return !!sudoOverrides[selectedHostId];
    }
    if (!selectedHost) return false;
    return selectedHost.username === 'root' || !!selectedHost.hasPassword;
  }, [selectedHostId, selectedHost, sudoOverrides]);

  const setUseSudoForHost = useCallback((hostId: string, val: boolean) => {
    if (!hostId) return;
    setSudoOverrides((prev) => ({ ...prev, [hostId]: val }));
  }, []);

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

  useEffect(() => {
    if (aiScrollRef.current) {
      aiScrollRef.current.scrollTop = aiScrollRef.current.scrollHeight;
    }
  }, [aiMessages, aiLoading, aiErr]);

  const sendAIMessage = useCallback(
    async (
      promptText: string,
      opts?: { kind?: string; summary?: string; history?: AIDiagMsg[] }
    ) => {
      const kind = opts?.kind ?? aiTitle;
      const summary = opts?.summary ?? aiSummary;
      const baseHistory = opts?.history ?? aiMessages;
      const trimmed = promptText.trim();
      if (!trimmed || !kind) return;

      const nextHistory: AIDiagMsg[] = [...baseHistory, { role: 'user', content: trimmed }];
      setAiMessages(nextHistory);
      setAiErr('');
      setAiLoading(true);
      try {
        const res = await api.post<{ reply: string; model?: string; durationMs?: number }>(
          '/api/netdebug/ai-diagnose',
          {
            kind,
            hostName: selectedHost?.name || '',
            summary,
            messages: nextHistory.map((m) => ({ role: m.role, content: m.content })),
          }
        );
        setAiMessages((prev) => [
          ...prev,
          {
            role: 'assistant',
            content: res.reply || L('AI 未返回诊断内容', 'AI returned empty response'),
            model: res.model,
            durationMs: res.durationMs,
          },
        ]);
      } catch (e: any) {
        setAiErr(
          e?.message ||
            L(
              'AI 诊断调用失败（请先在终端 AI 助手中配置 Ollama 或 OpenAI 模型）',
              'AI diagnosis failed (configure Ollama or OpenAI in Terminal AI settings)'
            )
        );
      } finally {
        setAiLoading(false);
      }
    },
    [aiTitle, aiSummary, aiMessages, selectedHost?.name, L]
  );

  const handleAskAI = async (kind: string, summary: string) => {
    setAiOpen(true);
    setAiErr('');
    setAiShowContext(false);

    // For multi-host-capture: open directly in interactive input mode with fresh context attached
    if (kind === 'multi-host-capture') {
      const keepingThread = aiOpen && aiTitle === 'multi-host-capture' && aiMessages.length > 0;
      setAiTitle(kind);
      setAiSummary(summary);
      if (keepingThread) {
        toast.info(L('已刷新多主机抓包上下文，可继续提问', 'Updated multi-host capture context'));
      } else {
        setAiMessages([]);
      }
      window.setTimeout(() => aiInputRef.current?.focus(), 60);
      return;
    }

    // Other tabs: attach context and auto-run initial root-cause diagnosis, while still allowing follow-up chat
    setAiTitle(kind);
    setAiSummary(summary);
    const defaultPrompt = L(
      `请根据当前 ${kind} 网络调试数据，分析可能的根因、瓶颈或异常，并给出可执行的排查与修复建议。`,
      `Analyze the attached ${kind} network diagnostic telemetry, identify root causes or anomalies, and provide actionable remediation commands.`
    );
    await sendAIMessage(defaultPrompt, { kind, summary, history: [] });
  };

  const handleSubmitAIInput = (e?: React.FormEvent) => {
    e?.preventDefault();
    const text = aiInput.trim();
    if (!text || aiLoading) return;
    setAiInput('');
    void sendAIMessage(text);
  };

  const handleCopyAIReply = (idx: number, content: string) => {
    void navigator.clipboard.writeText(content);
    setAiCopiedIdx(idx);
    window.setTimeout(() => setAiCopiedIdx((cur) => (cur === idx ? null : cur)), 1500);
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
      case 'go_bpf':
        return L('Go BSD BPF (macOS 内嵌)', 'Go BSD BPF (macOS)') + sudoSuffix;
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
              onChange={(e) => setUseSudoForHost(selectedHostId, e.target.checked)}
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
            />
          )}

          {tab === 'protocol' && (
            <ProtocolTesterTab
              hostId={selectedHostId}
              useSudo={useSudo}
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

        {/* Slide-in Interactive AI Network Diagnosis Panel */}
        {aiOpen && (
          <div className="ops-card ml-3 flex w-[430px] max-w-[46vw] shrink-0 flex-col overflow-hidden rounded-xl">
            <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3.5 py-2.5">
              <div className="flex min-w-0 items-center gap-1.5 text-[13.5px] font-semibold text-[var(--text-primary)]">
                <Sparkles className="h-4 w-4 shrink-0 text-[var(--accent-text)]" />
                <span className="truncate">{L('AI 网络根因诊断', 'AI Network Diagnosis')}</span>
                <span className="shrink-0 font-mono text-[11.5px] font-normal text-[var(--text-muted)]">
                  ({aiTitle})
                </span>
              </div>
              <div className="flex items-center gap-1">
                {aiMessages.length > 0 && (
                  <button
                    type="button"
                    disabled={aiLoading}
                    onClick={() => {
                      setAiMessages([]);
                      setAiErr('');
                    }}
                    title={L('清空对话', 'Clear conversation')}
                    className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:opacity-40"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setAiOpen(false)}
                  className="rounded-lg p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {/* Attached telemetry context collapsible bar */}
            {aiSummary && (
              <div className="border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2">
                <button
                  type="button"
                  onClick={() => setAiShowContext((v) => !v)}
                  className="flex w-full items-center justify-between text-[11.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <span className="flex items-center gap-1">
                    {aiShowContext ? (
                      <ChevronDown className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" />
                    )}
                    {L('已挂载抓包/诊断上下文', 'Attached diagnostic context')}
                  </span>
                  <span className="font-mono">{(aiSummary.length / 1024).toFixed(1)} KB</span>
                </button>
                {aiShowContext && (
                  <pre className="mt-2 max-h-40 overflow-auto rounded-lg bg-[var(--bg-code)] p-2 font-mono text-[10.5px] leading-relaxed text-[var(--text-secondary)]">
                    {aiSummary}
                  </pre>
                )}
              </div>
            )}

            {/* Conversation message stream */}
            <div ref={aiScrollRef} className="flex-1 space-y-3 overflow-y-auto p-3.5 text-[13px] leading-relaxed">
              {aiMessages.length === 0 && !aiLoading && (
                <div className="space-y-3 py-2">
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3 text-[12.5px] text-[var(--text-secondary)]">
                    {L(
                      '已采集各分屏的抓包摘要与异常包作为上下文。请直接在下方输入你想排查的问题（例如某个端口、SIP/HTTP 交互、两端丢包对比），或点选下方快捷分析指令：',
                      'Captured multi-pane summaries and anomaly packets are attached as context. Ask a specific question below or click a quick prompt:'
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      L(
                        '请综合对比各窗口抓包，定位根因与异常环节，并给出排查命令',
                        'Compare all capture panes, identify the root cause, and provide diagnostic commands'
                      ),
                      L(
                        '检查两端是否存在发包未达、丢包、RST 或 TCP 重传',
                        'Check for packet drops, missing replies, RSTs, or TCP retransmissions across panes'
                      ),
                      L(
                        '排查是否存在 Docker NAT / 防火墙 / conntrack 阻断',
                        'Check whether Docker NAT, firewall rules, or stale conntrack entries are blocking traffic'
                      ),
                      L(
                        '按时间线梳理各节点收发顺序，指出具体卡在哪一跳',
                        'Trace the packet timeline across nodes and pinpoint which hop stalls'
                      ),
                    ].map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => void sendAIMessage(preset)}
                        className="rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1.5 text-left text-[12px] text-[var(--accent-text)] transition hover:opacity-90"
                      >
                        {preset}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {aiMessages.map((msg, idx) => (
                <div
                  key={idx}
                  className={
                    msg.role === 'user'
                      ? 'ml-6 rounded-xl bg-[var(--accent-soft)] px-3 py-2 text-[var(--text-primary)]'
                      : 'rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2.5 text-[var(--text-secondary)]'
                  }
                >
                  <div className="mb-1 flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                    <span className="font-medium">
                      {msg.role === 'user' ? L('你', 'You') : 'AI Ops'}
                      {msg.model ? ` · ${msg.model}` : ''}
                      {msg.durationMs ? ` · ${(msg.durationMs / 1000).toFixed(1)}s` : ''}
                    </span>
                    {msg.role === 'assistant' && (
                      <button
                        type="button"
                        onClick={() => handleCopyAIReply(idx, msg.content)}
                        className="flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                      >
                        {aiCopiedIdx === idx ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                      </button>
                    )}
                  </div>
                  <div className="whitespace-pre-wrap break-words">{msg.content}</div>
                </div>
              ))}

              {aiLoading && (
                <div className="flex items-center gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2.5 text-[12.5px] text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin text-[var(--accent-text)]" />
                  {L('正在结合抓包与协议上下文进行 AI 分析...', 'Analyzing network context with AI...')}
                </div>
              )}

              {aiErr && (
                <div className="rounded-lg bg-[var(--status-danger-soft)] p-3 text-[12.5px] text-[var(--status-danger-text)]">
                  {aiErr}
                </div>
              )}
            </div>

            {/* Interactive Prompt Input Footer */}
            <form
              onSubmit={handleSubmitAIInput}
              className="border-t border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3"
            >
              <div className="flex items-end gap-2">
                <textarea
                  ref={aiInputRef}
                  rows={2}
                  value={aiInput}
                  disabled={aiLoading}
                  onChange={(e) => setAiInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      handleSubmitAIInput();
                    }
                  }}
                  placeholder={L(
                    '输入排查问题或追问（Enter 发送，Shift+Enter 换行）...',
                    'Ask a question or follow-up (Enter to send, Shift+Enter for newline)...'
                  )}
                  className="ops-input max-h-32 min-h-[54px] flex-1 resize-y rounded-lg px-3 py-2 text-[12.5px] leading-snug"
                />
                <button
                  type="submit"
                  disabled={aiLoading || !aiInput.trim()}
                  className="ops-btn-primary flex h-9 shrink-0 items-center gap-1 rounded-lg px-3 text-[12.5px] font-medium disabled:opacity-40"
                >
                  {aiLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Send className="h-3.5 w-3.5" />
                  )}
                  {L('发送', 'Send')}
                </button>
              </div>
            </form>
          </div>
        )}
      </div>

      {/* Host Tools & One-Click Installer Modal */}
      <ToolsModal
        open={toolsModalOpen}
        onClose={() => setToolsModalOpen(false)}
        hostId={selectedHostId}
        host={selectedHost}
        useSudo={useSudo}
        canEdit={canEdit}
        isAdmin={isAdmin}
        report={toolsReport}
        error={toolsError}
        loading={loadingTools}
        onRefresh={() => void probeTools()}
        onReportUpdated={setToolsReport}
        onSudoPasswordSaved={async () => {
          await refreshInventory();
          setUseSudoForHost(selectedHostId, true);
        }}
      />
    </div>
  );
};
