import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Globe,
  Loader2,
  Lock,
  Play,
  Save,
  Search,
  Sparkles,
  Terminal,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type {
  NetDebugDNSResult,
  NetDebugHTTPResult,
  NetDebugRawResult,
  NetDebugSavedProbe,
  NetDebugTLSResult,
} from '../../types';

interface Props {
  hostId: string;
  canEdit: boolean;
  onAskAI: (kind: string, summary: string) => void;
}

export const ProtocolTesterTab: React.FC<Props> = ({ hostId, canEdit, onAskAI }) => {
  const { L } = useI18n();
  const [protoTab, setProtoTab] = useState<'http' | 'tls' | 'dns' | 'raw'>('http');
  const [savedProbes, setSavedProbes] = useState<NetDebugSavedProbe[]>([]);
  const [saveName, setSaveName] = useState('');

  // HTTP state
  const [httpMethod, setHttpMethod] = useState('GET');
  const [httpUrl, setHttpUrl] = useState('https://httpbin.org/get');
  const [httpHeadersText, setHttpHeadersText] = useState('Accept: application/json');
  const [httpBody, setHttpBody] = useState('');
  const [httpFollow, setHttpFollow] = useState(true);
  const [httpInsecure, setHttpInsecure] = useState(false);
  const [httpProxy, setHttpProxy] = useState('');
  const [httpResolve, setHttpResolve] = useState('');
  const [httpRunning, setHttpRunning] = useState(false);
  const [httpRes, setHttpRes] = useState<NetDebugHTTPResult | null>(null);
  const [httpView, setHttpView] = useState<'body' | 'headers'>('body');

  // TLS state
  const [tlsTarget, setTlsTarget] = useState('github.com');
  const [tlsPort, setTlsPort] = useState('443');
  const [tlsSni, setTlsSni] = useState('');
  const [tlsRunning, setTlsRunning] = useState(false);
  const [tlsRes, setTlsRes] = useState<NetDebugTLSResult | null>(null);

  // DNS state
  const [dnsDomain, setDnsDomain] = useState('github.com');
  const [dnsType, setDnsType] = useState('A');
  const [dnsServer, setDnsServer] = useState('');
  const [dnsTcp, setDnsTcp] = useState(false);
  const [dnsTrace, setDnsTrace] = useState(false);
  const [dnsRunning, setDnsRunning] = useState(false);
  const [dnsRes, setDnsRes] = useState<NetDebugDNSResult | null>(null);

  // Raw TCP / UDP / WS state
  const [rawProto, setRawProto] = useState<'tcp' | 'udp' | 'ws'>('tcp');
  const [rawTarget, setRawTarget] = useState('127.0.0.1');
  const [rawPort, setRawPort] = useState('6379');
  const [rawPayload, setRawPayload] = useState('PING');
  const [rawEncoding, setRawEncoding] = useState<'text' | 'hex'>('text');
  const [rawCrlf, setRawCrlf] = useState(true);
  const [rawTls, setRawTls] = useState(false);
  const [rawInsecure, setRawInsecure] = useState(false);
  const [rawRunning, setRawRunning] = useState(false);
  const [rawRes, setRawRes] = useState<NetDebugRawResult | null>(null);

  const loadSavedProbes = useCallback(async () => {
    try {
      const list = await api.get<NetDebugSavedProbe[]>('/api/netdebug/saved-probes');
      setSavedProbes(list || []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadSavedProbes();
  }, [loadSavedProbes]);

  const parseHeaders = (text: string): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const ln of text.split('\n')) {
      const idx = ln.indexOf(':');
      if (idx > 0) {
        const k = ln.slice(0, idx).trim();
        const v = ln.slice(idx + 1).trim();
        if (k) out[k] = v;
      }
    }
    return out;
  };

  const runHTTP = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setHttpRunning(true);
    try {
      const res = await api.post<NetDebugHTTPResult>('/api/netdebug/probe/http', {
        hostId,
        method: httpMethod,
        url: httpUrl.trim(),
        headers: parseHeaders(httpHeadersText),
        body: httpBody,
        followRedirects: httpFollow,
        insecureTls: httpInsecure,
        proxyUrl: httpProxy.trim() || undefined,
        resolveOverride: httpResolve.trim() || undefined,
      });
      setHttpRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('HTTP 测试失败', 'HTTP probe failed'));
    } finally {
      setHttpRunning(false);
    }
  };

  const runTLS = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setTlsRunning(true);
    try {
      const res = await api.post<NetDebugTLSResult>('/api/netdebug/probe/tls', {
        hostId,
        target: tlsTarget.trim(),
        port: Number(tlsPort) || 443,
        serverName: tlsSni.trim() || undefined,
      });
      setTlsRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('TLS 检测失败', 'TLS inspection failed'));
    } finally {
      setTlsRunning(false);
    }
  };

  const runDNS = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setDnsRunning(true);
    try {
      const res = await api.post<NetDebugDNSResult>('/api/netdebug/probe/dns', {
        hostId,
        domain: dnsDomain.trim(),
        recordType: dnsType,
        server: dnsServer.trim() || undefined,
        useTcp: dnsTcp,
        trace: dnsTrace,
      });
      setDnsRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('DNS 诊断失败', 'DNS probe failed'));
    } finally {
      setDnsRunning(false);
    }
  };

  const runRaw = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    setRawRunning(true);
    try {
      const res = await api.post<NetDebugRawResult>('/api/netdebug/probe/raw', {
        hostId,
        protocol: rawProto,
        target: rawTarget.trim(),
        port: rawProto === 'ws' ? 0 : Number(rawPort) || 0,
        payload: rawPayload,
        encoding: rawEncoding,
        appendCrlf: rawCrlf,
        useTls: rawTls,
        insecureTls: rawInsecure,
      });
      setRawRes(res);
    } catch (err: any) {
      toast.error(err?.message || L('报文发送失败', 'Raw protocol probe failed'));
    } finally {
      setRawRunning(false);
    }
  };

  const handleSaveCurrentProbe = async () => {
    const name = saveName.trim();
    if (!name) {
      toast.error(L('请输入模板名称', 'Enter a preset name'));
      return;
    }
    let cfg: any = {};
    if (protoTab === 'http') {
      cfg = { method: httpMethod, url: httpUrl, headersText: httpHeadersText, body: httpBody, follow: httpFollow, insecure: httpInsecure, proxy: httpProxy, resolve: httpResolve };
    } else if (protoTab === 'tls') {
      cfg = { target: tlsTarget, port: tlsPort, sni: tlsSni };
    } else if (protoTab === 'dns') {
      cfg = { domain: dnsDomain, type: dnsType, server: dnsServer, tcp: dnsTcp, trace: dnsTrace };
    } else {
      cfg = { proto: rawProto, target: rawTarget, port: rawPort, payload: rawPayload, encoding: rawEncoding, crlf: rawCrlf, tls: rawTls };
    }
    try {
      const p = await api.post<NetDebugSavedProbe>('/api/netdebug/saved-probes', {
        name,
        kind: protoTab,
        hostId,
        configJson: JSON.stringify(cfg),
      });
      setSavedProbes((prev) => [p, ...prev]);
      setSaveName('');
      toast.success(L('已保存测试模板', 'Probe preset saved'));
    } catch (e: any) {
      toast.error(e?.message || L('保存失败', 'Save failed'));
    }
  };

  const applySavedProbe = (p: NetDebugSavedProbe) => {
    try {
      const cfg = JSON.parse(p.configJson);
      setProtoTab(p.kind as any);
      if (p.kind === 'http') {
        setHttpMethod(cfg.method || 'GET');
        setHttpUrl(cfg.url || '');
        setHttpHeadersText(cfg.headersText || '');
        setHttpBody(cfg.body || '');
        setHttpFollow(cfg.follow !== false);
        setHttpInsecure(!!cfg.insecure);
        setHttpProxy(cfg.proxy || '');
        setHttpResolve(cfg.resolve || '');
      } else if (p.kind === 'tls') {
        setTlsTarget(cfg.target || '');
        setTlsPort(cfg.port || '443');
        setTlsSni(cfg.sni || '');
      } else if (p.kind === 'dns') {
        setDnsDomain(cfg.domain || '');
        setDnsType(cfg.type || 'A');
        setDnsServer(cfg.server || '');
        setDnsTcp(!!cfg.tcp);
        setDnsTrace(!!cfg.trace);
      } else if (p.kind === 'raw') {
        setRawProto(cfg.proto || 'tcp');
        setRawTarget(cfg.target || '');
        setRawPort(cfg.port || '');
        setRawPayload(cfg.payload || '');
        setRawEncoding(cfg.encoding || 'text');
        setRawCrlf(cfg.crlf !== false);
        setRawTls(!!cfg.tls);
      }
    } catch {
      // ignore
    }
  };

  const deleteSavedProbe = async (id: string) => {
    try {
      await api.del(`/api/netdebug/saved-probes/${id}`);
      setSavedProbes((prev) => prev.filter((x) => x.id !== id));
    } catch {
      // ignore
    }
  };

  const totalTiming = Math.max(0.1, httpRes?.timing.totalMs || 0.1);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Sub-mode Switch & Saved Presets */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-0.5 text-[13px]">
          {[
            { id: 'http', icon: Globe, label: 'HTTP / HTTPS' },
            { id: 'tls', icon: Lock, label: 'TLS / SSL' },
            { id: 'dns', icon: Search, label: 'DNS' },
            { id: 'raw', icon: Terminal, label: 'TCP / UDP / WS' },
          ].map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setProtoTab(item.id as any)}
                className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-colors ${
                  protoTab === item.id ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>

        {canEdit && (
          <div className="flex items-center gap-1.5">
            <input
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder={L('保存为预设名...', 'Save preset name...')}
              className="ops-input w-40 rounded-lg px-2.5 py-1 text-[12.5px]"
            />
            <button
              type="button"
              onClick={() => void handleSaveCurrentProbe()}
              className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[12.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
            >
              <Save className="h-3.5 w-3.5" />
              {L('保存', 'Save')}
            </button>
          </div>
        )}
      </div>

      {/* Saved presets strip */}
      {savedProbes.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
          <span className="text-[var(--text-muted)]">{L('已存预设:', 'Presets:')}</span>
          {savedProbes.map((p) => (
            <div
              key={p.id}
              className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5"
            >
              <button
                type="button"
                onClick={() => applySavedProbe(p)}
                className="text-[var(--text-secondary)] hover:text-[var(--accent-text)]"
              >
                <span className="mr-1 font-mono uppercase text-[var(--text-muted)]">{p.kind}</span>
                {p.name}
              </button>
              {canEdit && (
                <button
                  type="button"
                  onClick={() => void deleteSavedProbe(p.id)}
                  className="text-[var(--text-faint)] hover:text-[var(--status-danger-text)]"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      {/* 1. HTTP / HTTPS Tester with Timing Waterfall */}
      {protoTab === 'http' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
          <form onSubmit={runHTTP} className="ops-card space-y-2.5 rounded-xl p-3.5">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={httpMethod}
                onChange={(e) => setHttpMethod(e.target.value)}
                className="ops-input w-24 rounded-lg px-2 py-1.5 font-mono text-[13px] font-semibold"
              >
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
              <input
                value={httpUrl}
                onChange={(e) => setHttpUrl(e.target.value)}
                required
                placeholder="https://internal-service:8080/api/health"
                className="ops-input min-w-[260px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
              />
              {canEdit && (
                <button
                  type="submit"
                  disabled={httpRunning || !hostId}
                  className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
                >
                  {httpRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {L('发送请求', 'Send')}
                </button>
              )}
            </div>

            <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2">
              <textarea
                rows={3}
                value={httpHeadersText}
                onChange={(e) => setHttpHeadersText(e.target.value)}
                placeholder={L('请求头（每行 Key: Value）', 'Headers (one Key: Value per line)')}
                className="ops-input rounded-lg p-2.5 font-mono text-[12px]"
              />
              <textarea
                rows={3}
                value={httpBody}
                onChange={(e) => setHttpBody(e.target.value)}
                placeholder={L('请求正文 Body（JSON / Raw）', 'Request Body (JSON / Raw)')}
                className="ops-input rounded-lg p-2.5 font-mono text-[12px]"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[12.5px] text-[var(--text-secondary)]">
              <label className="flex cursor-pointer items-center gap-1.5">
                <input type="checkbox" checked={httpFollow} onChange={(e) => setHttpFollow(e.target.checked)} className="accent-[var(--accent)]" />
                {L('跟随重定向 (-L)', 'Follow redirects')}
              </label>
              <label className="flex cursor-pointer items-center gap-1.5">
                <input type="checkbox" checked={httpInsecure} onChange={(e) => setHttpInsecure(e.target.checked)} className="accent-[var(--accent)]" />
                {L('忽略 TLS 证书 (-k)', 'Skip TLS verify')}
              </label>
              <input
                value={httpProxy}
                onChange={(e) => setHttpProxy(e.target.value)}
                placeholder={L('代理（可选 http://...）', 'Proxy URL (optional)')}
                className="ops-input w-48 rounded-lg px-2.5 py-1 font-mono text-[12px]"
              />
              <input
                value={httpResolve}
                onChange={(e) => setHttpResolve(e.target.value)}
                placeholder={L('--resolve host:port:ip', '--resolve host:port:ip')}
                className="ops-input w-52 rounded-lg px-2.5 py-1 font-mono text-[12px]"
              />
            </div>
          </form>

          {httpRes && (
            <div className="ops-card flex flex-1 flex-col gap-3 rounded-xl p-4">
              {/* Status & Timing Waterfall */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
                  <span
                    className={`rounded px-2 py-0.5 font-semibold ${
                      httpRes.statusCode >= 200 && httpRes.statusCode < 400
                        ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                        : 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                    }`}
                  >
                    HTTP {httpRes.statusCode} {httpRes.statusText}
                  </span>
                  <span className="text-[var(--text-primary)]">{httpRes.timing.totalMs.toFixed(1)} ms</span>
                  {httpRes.timing.remoteIp && <span className="text-[var(--text-muted)]">IP: {httpRes.timing.remoteIp}</span>}
                  <span className="text-[var(--text-muted)]">({httpRes.engine})</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(httpRes.curlCommand);
                      toast.success(L('已复制 curl 命令', 'Copied curl command'));
                    }}
                    className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                  >
                    <Copy className="h-3 w-3" />
                    {L('复制 curl', 'Copy curl')}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onAskAI(
                        'http-probe',
                        JSON.stringify({ url: httpUrl, method: httpMethod, status: httpRes.statusCode, timing: httpRes.timing, headers: httpRes.headers, error: httpRes.error }, null, 2)
                      )
                    }
                    className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[12px] text-[var(--accent-text)]"
                  >
                    <Sparkles className="h-3 w-3" />
                    {L('AI 诊断', 'AI Diagnose')}
                  </button>
                </div>
              </div>

              {httpRes.error && (
                <div className="rounded-lg bg-[var(--status-danger-soft)] px-3 py-2 font-mono text-[12px] text-[var(--status-danger-text)]">
                  {httpRes.error}
                </div>
              )}

              {/* Timing Waterfall Visual Bar */}
              <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3">
                <div className="flex h-3 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
                  {[
                    { k: 'DNS', v: httpRes.timing.dnsMs, cls: 'bg-sky-500' },
                    { k: 'TCP', v: httpRes.timing.tcpMs, cls: 'bg-amber-500' },
                    { k: 'TLS', v: httpRes.timing.tlsMs, cls: 'bg-indigo-500' },
                    { k: 'TTFB', v: httpRes.timing.ttfbMs, cls: 'bg-emerald-500' },
                    { k: 'Transfer', v: httpRes.timing.transferMs, cls: 'bg-cyan-400' },
                  ].map((seg) =>
                    seg.v > 0 ? (
                      <div
                        key={seg.k}
                        title={`${seg.k}: ${seg.v.toFixed(1)} ms`}
                        className={seg.cls}
                        style={{ width: `${Math.max(2, (seg.v / totalTiming) * 100)}%` }}
                      />
                    ) : null
                  )}
                </div>
                <div className="mt-2 flex flex-wrap gap-4 font-mono text-[12px] text-[var(--text-secondary)]">
                  <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-sky-500" />DNS: {httpRes.timing.dnsMs.toFixed(1)}ms</span>
                  <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-amber-500" />TCP: {httpRes.timing.tcpMs.toFixed(1)}ms</span>
                  <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-indigo-500" />TLS: {httpRes.timing.tlsMs.toFixed(1)}ms</span>
                  <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-emerald-500" />TTFB: {httpRes.timing.ttfbMs.toFixed(1)}ms</span>
                  <span><i className="mr-1 inline-block h-2 w-2 rounded-full bg-cyan-400" />Transfer: {httpRes.timing.transferMs.toFixed(1)}ms</span>
                </div>
              </div>

              <div className="flex items-center gap-2 border-b border-[var(--border-subtle)] pb-2 text-[12.5px]">
                <button
                  type="button"
                  onClick={() => setHttpView('body')}
                  className={`rounded-md px-2.5 py-1 font-medium ${httpView === 'body' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'}`}
                >
                  Response Body
                </button>
                <button
                  type="button"
                  onClick={() => setHttpView('headers')}
                  className={`rounded-md px-2.5 py-1 font-medium ${httpView === 'headers' ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-muted)]'}`}
                >
                  Headers ({Object.keys(httpRes.headers || {}).length})
                </button>
              </div>

              <pre className="max-h-[340px] flex-1 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-secondary)]">
                {httpView === 'body' ? httpRes.body || '(empty body)' : httpRes.rawHeaders || '(no headers)'}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* 2. TLS / SSL Inspector */}
      {protoTab === 'tls' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
          <form onSubmit={runTLS} className="ops-card flex flex-wrap items-center gap-2.5 rounded-xl p-3.5">
            <input
              value={tlsTarget}
              onChange={(e) => setTlsTarget(e.target.value)}
              required
              placeholder={L('目标主机或 IP', 'Target host or IP')}
              className="ops-input min-w-[200px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <input
              value={tlsPort}
              onChange={(e) => setTlsPort(e.target.value)}
              placeholder="443"
              className="ops-input w-24 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <input
              value={tlsSni}
              onChange={(e) => setTlsSni(e.target.value)}
              placeholder={L('SNI 域名（可选，默认同目标）', 'SNI override (optional)')}
              className="ops-input min-w-[180px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            {canEdit && (
              <button
                type="submit"
                disabled={tlsRunning || !hostId}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {tlsRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Lock className="h-3.5 w-3.5" />}
                {L('检测证书与握手', 'Inspect TLS')}
              </button>
            )}
          </form>

          {tlsRes && (
            <div className="ops-card space-y-4 rounded-xl p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5 font-mono text-[13px]">
                  {tlsRes.verified ? (
                    <span className="flex items-center gap-1 rounded bg-[var(--status-ok-soft)] px-2 py-0.5 font-semibold text-[var(--status-ok-text)]">
                      <CheckCircle2 className="h-3.5 w-3.5" /> {L('证书链校验通过', 'Verified')}
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 rounded bg-[var(--status-danger-soft)] px-2 py-0.5 font-semibold text-[var(--status-danger-text)]">
                      <XCircle className="h-3.5 w-3.5" /> {L('证书校验未通过', 'Unverified')}
                    </span>
                  )}
                  <span className="font-semibold text-[var(--text-primary)]">{tlsRes.tlsVersion || '—'}</span>
                  <span className="text-[var(--text-secondary)]">{tlsRes.cipherSuite}</span>
                  <span className="text-[var(--text-muted)]">{tlsRes.handshakeMs} ms · {tlsRes.engine}</span>
                </div>
              </div>
              {tlsRes.verifyError && (
                <div className="rounded-lg bg-[var(--status-warn-soft)] px-3 py-2 font-mono text-[12px] text-[var(--status-warn-text)]">
                  {tlsRes.verifyError}
                </div>
              )}
              {tlsRes.error && (
                <div className="rounded-lg bg-[var(--status-danger-soft)] px-3 py-2 font-mono text-[12px] text-[var(--status-danger-text)]">
                  {tlsRes.error}
                </div>
              )}
              {tlsRes.certificates.map((cert, i) => (
                <div key={i} className="space-y-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-3.5 text-[13px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[var(--text-primary)]">{cert.subject}</span>
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[12px] font-semibold ${
                        cert.expired
                          ? 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                          : cert.daysRemaining < 30
                          ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                          : 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                      }`}
                    >
                      {cert.expired ? L('已过期', 'EXPIRED') : L(`剩余 ${cert.daysRemaining} 天`, `${cert.daysRemaining}d left`)}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 font-mono text-[12px] text-[var(--text-secondary)] sm:grid-cols-2">
                    <div><span className="text-[var(--text-muted)]">Issuer:</span> {cert.issuer}</div>
                    <div><span className="text-[var(--text-muted)]">Serial:</span> {cert.serial || '—'}</div>
                    <div><span className="text-[var(--text-muted)]">Not Before:</span> {cert.notBefore}</div>
                    <div><span className="text-[var(--text-muted)]">Not After:</span> {cert.notAfter}</div>
                  </div>
                  {cert.sans && cert.sans.length > 0 && (
                    <div className="text-[12px]">
                      <span className="text-[var(--text-muted)]">SANs: </span>
                      <span className="font-mono text-[var(--text-secondary)]">{cert.sans.join(', ')}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 3. DNS Diagnostics */}
      {protoTab === 'dns' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
          <form onSubmit={runDNS} className="ops-card flex flex-wrap items-center gap-2.5 rounded-xl p-3.5">
            <input
              value={dnsDomain}
              onChange={(e) => setDnsDomain(e.target.value)}
              required
              placeholder="api.example.com"
              className="ops-input min-w-[200px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <select value={dnsType} onChange={(e) => setDnsType(e.target.value)} className="ops-input w-24 rounded-lg px-2.5 py-1.5 font-mono text-[13px]">
              {['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'PTR', 'ANY'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <input
              value={dnsServer}
              onChange={(e) => setDnsServer(e.target.value)}
              placeholder={L('@DNS 服务器（默认系统 resolv.conf）', '@DNS Server (default system)')}
              className="ops-input w-52 rounded-lg px-3 py-1.5 font-mono text-[13px]"
            />
            <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <input type="checkbox" checked={dnsTcp} onChange={(e) => setDnsTcp(e.target.checked)} className="accent-[var(--accent)]" />
              TCP
            </label>
            <label className="flex cursor-pointer items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
              <input type="checkbox" checked={dnsTrace} onChange={(e) => setDnsTrace(e.target.checked)} className="accent-[var(--accent)]" />
              +trace
            </label>
            {canEdit && (
              <button
                type="submit"
                disabled={dnsRunning || !hostId}
                className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
              >
                {dnsRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Search className="h-3.5 w-3.5" />}
                {L('解析查询', 'Resolve')}
              </button>
            )}
          </form>

          {dnsRes && (
            <div className="ops-card space-y-3 rounded-xl p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[13px]">
                <div className="flex items-center gap-2">
                  <span className={`rounded px-2 py-0.5 text-[12px] font-semibold ${dnsRes.status === 'NOERROR' ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]' : 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'}`}>
                    {dnsRes.status || 'DONE'}
                  </span>
                  <span className="text-[var(--text-primary)]">{dnsRes.domain} ({dnsRes.type})</span>
                  {dnsRes.server && <span className="text-[var(--text-muted)]">@{dnsRes.server}</span>}
                </div>
                <span className="text-[var(--text-muted)]">{dnsRes.latencyMs} ms · {dnsRes.engine}</span>
              </div>

              <div className="overflow-hidden rounded-lg border border-[var(--border-subtle)]">
                <table className="w-full text-left font-mono text-[12.5px]">
                  <thead className="ops-table-head border-b">
                    <tr>
                      <th className="px-3 py-1.5">Name</th>
                      <th className="w-20 px-3 py-1.5">TTL</th>
                      <th className="w-20 px-3 py-1.5">Type</th>
                      <th className="px-3 py-1.5">Value</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {dnsRes.records.map((r, i) => (
                      <tr key={i} className="hover:bg-[var(--bg-surface-subtle)]">
                        <td className="px-3 py-1.5 text-[var(--text-secondary)]">{r.name}</td>
                        <td className="px-3 py-1.5 text-[var(--text-muted)]">{r.ttl}</td>
                        <td className="px-3 py-1.5 font-semibold text-[var(--accent-text)]">{r.type}</td>
                        <td className="break-all px-3 py-1.5 text-[var(--text-primary)]">{r.value}</td>
                      </tr>
                    ))}
                    {dnsRes.records.length === 0 && (
                      <tr>
                        <td colSpan={4} className="px-3 py-4 text-center font-sans text-[var(--text-muted)]">
                          {L('无解析记录返回', 'No DNS answer records')}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {dnsRes.rawOutput && (
                <pre className="max-h-52 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-muted)]">
                  {dnsRes.rawOutput}
                </pre>
              )}
            </div>
          )}
        </div>
      )}

      {/* 4. Raw TCP / UDP / WebSocket Tester */}
      {protoTab === 'raw' && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
          <form onSubmit={runRaw} className="ops-card space-y-2.5 rounded-xl p-3.5">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={rawProto}
                onChange={(e) => {
                  const v = e.target.value as 'tcp' | 'udp' | 'ws';
                  setRawProto(v);
                  if (v === 'ws' && !rawTarget.startsWith('ws')) setRawTarget('wss://echo.websocket.events');
                }}
                className="ops-input w-28 rounded-lg px-2.5 py-1.5 font-mono text-[13px]"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="ws">WebSocket</option>
              </select>
              <input
                value={rawTarget}
                onChange={(e) => setRawTarget(e.target.value)}
                required
                placeholder={rawProto === 'ws' ? 'ws://127.0.0.1:8080/ws' : '127.0.0.1'}
                className="ops-input min-w-[220px] flex-1 rounded-lg px-3 py-1.5 font-mono text-[13px]"
              />
              {rawProto !== 'ws' && (
                <input
                  value={rawPort}
                  onChange={(e) => setRawPort(e.target.value)}
                  required
                  placeholder="Port"
                  className="ops-input w-24 rounded-lg px-3 py-1.5 font-mono text-[13px]"
                />
              )}
              {canEdit && (
                <button
                  type="submit"
                  disabled={rawRunning || !hostId}
                  className="ops-btn-primary flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
                >
                  {rawRunning ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  {L('发送报文', 'Send')}
                </button>
              )}
            </div>

            <textarea
              rows={3}
              value={rawPayload}
              onChange={(e) => setRawPayload(e.target.value)}
              placeholder={
                rawEncoding === 'hex'
                  ? L('十六进制报文（如：00 01 02 ff）', 'Hex bytes (e.g. 00 01 02 ff)')
                  : L('发送文本载荷（如 Redis PING、HTTP 请求、JSON 消息）', 'Payload text (e.g. PING, JSON message)')
              }
              className="ops-input w-full rounded-lg p-2.5 font-mono text-[12.5px]"
            />

            <div className="flex flex-wrap items-center gap-4 text-[12.5px] text-[var(--text-secondary)]">
              <div className="flex items-center gap-2">
                <span>{L('编码:', 'Encoding:')}</span>
                <label className="flex cursor-pointer items-center gap-1">
                  <input type="radio" checked={rawEncoding === 'text'} onChange={() => setRawEncoding('text')} className="accent-[var(--accent)]" />
                  Text
                </label>
                <label className="flex cursor-pointer items-center gap-1">
                  <input type="radio" checked={rawEncoding === 'hex'} onChange={() => setRawEncoding('hex')} className="accent-[var(--accent)]" />
                  Hex
                </label>
              </div>
              {rawEncoding === 'text' && rawProto !== 'ws' && (
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={rawCrlf} onChange={(e) => setRawCrlf(e.target.checked)} className="accent-[var(--accent)]" />
                  {L('末尾附加 CRLF (\\r\\n)', 'Append CRLF')}
                </label>
              )}
              {rawProto === 'tcp' && (
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={rawTls} onChange={(e) => setRawTls(e.target.checked)} className="accent-[var(--accent)]" />
                  TLS
                </label>
              )}
              {(rawTls || rawProto === 'ws') && (
                <label className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={rawInsecure} onChange={(e) => setRawInsecure(e.target.checked)} className="accent-[var(--accent)]" />
                  {L('跳过证书校验', 'Skip TLS verify')}
                </label>
              )}
            </div>
          </form>

          {rawRes && (
            <div className="ops-card space-y-3 rounded-xl p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[12.5px]">
                <span className={`rounded px-2 py-0.5 font-semibold ${rawRes.connected ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]' : 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'}`}>
                  {rawRes.connected ? 'CONNECTED' : 'FAILED'} · {rawRes.protocol.toUpperCase()}
                </span>
                <span className="text-[var(--text-muted)]">
                  Connect: {rawRes.connectMs}ms · Total: {rawRes.totalMs}ms · Sent: {rawRes.bytesSent}B · Recv: {rawRes.bytesRecv}B ({rawRes.engine})
                </span>
              </div>
              {rawRes.error && (
                <div className="rounded-lg bg-[var(--status-danger-soft)] px-3 py-2 font-mono text-[12px] text-[var(--status-danger-text)]">
                  {rawRes.error}
                </div>
              )}
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div>
                  <div className="mb-1 text-[12px] font-medium text-[var(--text-muted)]">Response Text</div>
                  <pre className="max-h-56 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-primary)]">
                    {rawRes.responseText || '(no response data)'}
                  </pre>
                </div>
                <div>
                  <div className="mb-1 text-[12px] font-medium text-[var(--text-muted)]">Response Hex</div>
                  <pre className="max-h-56 overflow-auto break-all whitespace-pre-wrap rounded-lg bg-[var(--bg-code)] p-3 font-mono text-[12px] text-[var(--text-muted)]">
                    {rawRes.responseHex ? rawRes.responseHex.match(/.{1,2}/g)?.join(' ') : '(empty)'}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
