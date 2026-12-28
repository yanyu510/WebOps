import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  Eraser,
  Loader2,
  Play,
  Radio,
  Sparkles,
  Square,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type {
  NetDebugProtoServerMessage,
  NetDebugProtoServerSession,
} from '../../types';

export type ProtoKind = 'http' | 'tls' | 'dns' | 'sip' | 'raw';

interface Props {
  hostId: string;
  protocol: ProtoKind;
  useSudo: boolean;
  canEdit: boolean;
  onSessionsChange?: (runningCount: number) => void;
  onTestFromClient: (sess: NetDebugProtoServerSession, extra?: { password?: string; username?: string }) => void;
  onAskAI: (kind: string, summary: string) => void;
}

const DEFAULT_PORTS: Record<ProtoKind, string> = {
  http: '18080',
  tls: '18443',
  dns: '15353',
  sip: '5060',
  raw: '19090',
};

function parseHeadersText(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k) out[k] = v;
    }
  }
  return out;
}

export const ProtoServerPanel: React.FC<Props> = ({
  hostId,
  protocol,
  useSudo,
  canEdit,
  onSessionsChange,
  onTestFromClient,
  onAskAI,
}) => {
  const { L } = useI18n();

  // Common server form state
  const [bindAddr, setBindAddr] = useState('0.0.0.0');
  const [port, setPort] = useState(DEFAULT_PORTS[protocol]);
  const [durationSec, setDurationSec] = useState(180);
  const [transport, setTransport] = useState<string>('http');

  // HTTP / SIP response config
  const [responseCode, setResponseCode] = useState('200');
  const [contentType, setContentType] = useState('');
  const [responseBody, setResponseBody] = useState('');
  const [headersText, setHeadersText] = useState('');

  // TLS options
  const [serverName, setServerName] = useState('webops-test.local');
  const [minTlsVersion, setMinTlsVersion] = useState<'1.2' | '1.3'>('1.2');

  // DNS options
  const [dnsAnswerIp, setDnsAnswerIp] = useState('127.0.0.1');
  const [dnsAnswerIpv6, setDnsAnswerIpv6] = useState('::1');
  const [dnsAnswerText, setDnsAnswerText] = useState('webops-dns-mock');
  const [dnsRcode, setDnsRcode] = useState<'NOERROR' | 'NXDOMAIN' | 'SERVFAIL' | 'REFUSED'>('NOERROR');
  const [dnsTtl, setDnsTtl] = useState('60');

  // SIP options
  const [sipServerId, setSipServerId] = useState('34020000002000000001');
  const [sipRealm, setSipRealm] = useState('3402000000');
  const [sipServerHeader, setSipServerHeader] = useState('WebOps-SIP-Server/1.0');
  const [sipRequireAuth, setSipRequireAuth] = useState(false);
  const [sipUsername, setSipUsername] = useState('');
  const [sipPassword, setSipPassword] = useState('');

  // Raw / WS options
  const [replyMode, setReplyMode] = useState<'echo' | 'fixed' | 'none'>('echo');

  // Active sessions & inspector state
  const [starting, setStarting] = useState(false);
  const [sessions, setSessions] = useState<NetDebugProtoServerSession[]>([]);
  const [activeSessId, setActiveSessId] = useState('');
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  // Reset protocol-specific defaults whenever protocol tab changes
  useEffect(() => {
    setPort(DEFAULT_PORTS[protocol]);
    setResponseCode('200');
    setContentType('');
    setHeadersText('');
    setSelectedSeq(null);
    switch (protocol) {
      case 'http':
        setTransport('http');
        setResponseBody('{"ok":true,"server":"WebOps-NetDebug"}');
        break;
      case 'tls':
        setTransport('tls');
        setResponseBody('');
        break;
      case 'dns':
        setTransport('udp');
        setResponseBody('');
        break;
      case 'sip':
        setTransport('udp');
        setResponseBody('');
        break;
      case 'raw':
        setTransport('tcp');
        setReplyMode('echo');
        setResponseBody('PONG\r\n');
        break;
    }
  }, [protocol]);

  const loadSessions = useCallback(async () => {
    if (!hostId) {
      setSessions([]);
      onSessionsChange?.(0);
      return;
    }
    try {
      const list = await api.get<NetDebugProtoServerSession[]>(
        `/api/netdebug/proto-servers?hostId=${encodeURIComponent(hostId)}`
      );
      const all = list || [];
      onSessionsChange?.(all.filter((s) => s.status === 'running').length);
      const filtered = all.filter((s) => s.protocol === protocol);
      setSessions(filtered);
      setActiveSessId((prev) => {
        if (prev && filtered.some((s) => s.id === prev)) return prev;
        return filtered[0]?.id || '';
      });
    } catch {
      // ignore transient poll errors
    }
  }, [hostId, protocol, onSessionsChange]);

  useEffect(() => {
    void loadSessions();
    const poll = window.setInterval(() => {
      setNowTick(Date.now());
      void loadSessions();
    }, 1500);
    return () => window.clearInterval(poll);
  }, [loadSessions]);

  const activeSession = useMemo(
    () => sessions.find((s) => s.id === activeSessId) || sessions[0] || null,
    [sessions, activeSessId]
  );

  const selectedMessage: NetDebugProtoServerMessage | null = useMemo(() => {
    if (!activeSession || activeSession.messages.length === 0) return null;
    if (selectedSeq !== null) {
      const hit = activeSession.messages.find((m) => m.seq === selectedSeq);
      if (hit) return hit;
    }
    return activeSession.messages[activeSession.messages.length - 1] || null;
  }, [activeSession, selectedSeq]);

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hostId) return;
    const p = Number(port);
    if (!p || p < 1 || p > 65535) {
      toast.error(L('请输入合法端口 (1-65535)', 'Enter a valid port (1-65535)'));
      return;
    }
    setStarting(true);
    try {
      const payload: Record<string, any> = {
        hostId,
        protocol,
        transport,
        bindAddr: bindAddr.trim() || '0.0.0.0',
        port: p,
        durationSec,
        useSudo: p < 1024 ? true : useSudo,
        responseCode: Number(responseCode) || 200,
        contentType: contentType.trim() || undefined,
        responseBody: responseBody || undefined,
        headers: headersText.trim() ? parseHeadersText(headersText) : undefined,
      };
      if (protocol === 'http' || protocol === 'tls') {
        payload.serverName = serverName.trim() || 'webops-test.local';
        payload.minTlsVersion = minTlsVersion;
      }
      if (protocol === 'dns') {
        payload.dnsAnswerIp = dnsAnswerIp.trim() || '127.0.0.1';
        payload.dnsAnswerIpv6 = dnsAnswerIpv6.trim() || '::1';
        payload.dnsAnswerText = dnsAnswerText.trim() || 'webops-dns-mock';
        payload.dnsRcode = dnsRcode;
        payload.dnsTtl = Number(dnsTtl) || 60;
      }
      if (protocol === 'sip') {
        payload.serverId = sipServerId.trim() || undefined;
        payload.realm = sipRealm.trim() || (sipServerId.trim().length >= 10 ? sipServerId.trim().slice(0, 10) : '3402000000');
        payload.serverHeader = sipServerHeader.trim() || 'WebOps-SIP-Server/1.0';
        payload.requireAuth = sipRequireAuth;
        payload.username = sipUsername.trim() || undefined;
        payload.password = sipPassword || undefined;
      }
      if (protocol === 'raw') {
        payload.replyMode = replyMode;
      }

      const sess = await api.post<NetDebugProtoServerSession>('/api/netdebug/proto-servers', payload);
      setSessions((prev) => [sess, ...prev.filter((x) => x.id !== sess.id)]);
      setActiveSessId(sess.id);
      setSelectedSeq(null);
      toast.success(
        L(
          `${protocol.toUpperCase()} 服务端已启动：${sess.transport.toUpperCase()} ${sess.listenAddr}`,
          `${protocol.toUpperCase()} server listening on ${sess.transport.toUpperCase()} ${sess.listenAddr}`
        )
      );
      void loadSessions();
    } catch (err: any) {
      toast.error(err?.message || L('启动模拟服务端失败', 'Failed to start protocol server'));
    } finally {
      setStarting(false);
    }
  };

  const handleStop = async (id: string) => {
    try {
      await api.post(`/api/netdebug/proto-servers/${id}/stop`, {});
      toast.success(L('服务端已停止', 'Server stopped'));
      void loadSessions();
    } catch (err: any) {
      toast.error(err?.message || L('停止失败', 'Stop failed'));
    }
  };

  const handleClear = async (id: string) => {
    try {
      await api.post(`/api/netdebug/proto-servers/${id}/clear`, {});
      setSelectedSeq(null);
      void loadSessions();
    } catch {
      // ignore
    }
  };

  const remainingSec = (sess: NetDebugProtoServerSession) => {
    if (sess.status !== 'running') return 0;
    const ms = new Date(sess.expiresAt).getTime() - nowTick;
    return Math.max(0, Math.ceil(ms / 1000));
  };

  const authBadge = (st?: string) => {
    switch (st) {
      case 'authenticated':
        return (
          <span className="rounded bg-[var(--status-ok-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--status-ok-text)]">
            AUTH OK
          </span>
        );
      case 'challenged':
        return (
          <span className="rounded bg-[var(--status-warn-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--status-warn-text)]">
            401 CHAL
          </span>
        );
      case 'failed':
        return (
          <span className="rounded bg-[var(--status-danger-soft)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--status-danger-text)]">
            AUTH FAIL
          </span>
        );
      default:
        return null;
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
      {/* Start Server Form */}
      <form onSubmit={handleStart} className="ops-card space-y-2.5 rounded-xl p-3.5">
        {/* Protocol-specific quick presets */}
        {protocol === 'sip' && (
          <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
            <span className="text-[var(--text-muted)]">{L('服务端场景:', 'Server presets:')}</span>
            <button
              type="button"
              onClick={() => {
                setTransport('udp');
                setPort('5060');
                setSipServerId('34020000002000000001');
                setSipRealm('3402000000');
                setSipRequireAuth(true);
                setSipPassword('12345678');
                setResponseCode('200');
              }}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-0.5 text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
            >
              {L('GB28181 模拟平台 (401 Digest)', 'GB28181 Registrar (401 Digest)')}
            </button>
            <button
              type="button"
              onClick={() => {
                setSipRequireAuth(false);
                setResponseCode('200');
              }}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-0.5 text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
            >
              {L('通用 SIP 200 OK 应答', 'Generic SIP 200 OK')}
            </button>
            <button
              type="button"
              onClick={() => {
                setSipRequireAuth(false);
                setResponseCode('503');
              }}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-0.5 text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
            >
              {L('模拟 503 服务不可用', 'Simulate 503 Unavailable')}
            </button>
          </div>
        )}

        {/* Row 1: Transport, Bind, Port, Duration, Start */}
        <div className="flex flex-wrap items-center gap-2">
          {protocol === 'http' && (
            <select
              value={transport}
              onChange={(e) => {
                const v = e.target.value;
                setTransport(v);
                if (v === 'https' && port === '18080') setPort('18443');
                if (v === 'http' && port === '18443') setPort('18080');
              }}
              className="ops-input w-24 rounded-lg px-2 py-1.5 font-mono text-[13px] font-semibold uppercase"
            >
              <option value="http">HTTP</option>
              <option value="https">HTTPS</option>
            </select>
          )}
          {(protocol === 'dns' || protocol === 'sip') && (
            <select
              value={transport}
              onChange={(e) => setTransport(e.target.value)}
              className="ops-input w-24 rounded-lg px-2 py-1.5 font-mono text-[13px] font-semibold uppercase"
            >
              <option value="udp">UDP</option>
              <option value="tcp">TCP</option>
            </select>
          )}
          {protocol === 'raw' && (
            <select
              value={transport}
              onChange={(e) => setTransport(e.target.value)}
              className="ops-input w-28 rounded-lg px-2 py-1.5 font-mono text-[13px] font-semibold uppercase"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="ws">WebSocket</option>
            </select>
          )}
          {protocol === 'tls' && (
            <span className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 font-mono text-[12.5px] font-semibold text-[var(--accent-text)]">
              TLS
            </span>
          )}

          <input
            value={bindAddr}
            onChange={(e) => setBindAddr(e.target.value)}
            placeholder="0.0.0.0"
            className="ops-input w-36 rounded-lg px-2.5 py-1.5 font-mono text-[13px]"
          />
          <input
            value={port}
            onChange={(e) => setPort(e.target.value)}
            required
            placeholder={L('端口', 'Port')}
            className="ops-input w-24 rounded-lg px-2.5 py-1.5 font-mono text-[13px]"
          />

          <div className="flex items-center gap-1.5 text-[12.5px] text-[var(--text-secondary)]">
            <span>{L('超时自动停(秒)', 'Auto-stop (s)')}</span>
            <input
              type="number"
              min={10}
              max={600}
              value={durationSec}
              onChange={(e) => setDurationSec(Number(e.target.value) || 120)}
              className="ops-input w-16 rounded-lg px-2 py-1 text-center font-mono text-[12.5px]"
            />
          </div>

          {canEdit && (
            <button
              type="submit"
              disabled={starting || !hostId}
              className="ops-btn-primary ml-auto flex items-center gap-1.5 rounded-lg px-4 py-1.5 text-[13px] font-medium disabled:opacity-50"
            >
              {starting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Radio className="h-3.5 w-3.5" />}
              {L(`启动 ${protocol.toUpperCase()} 服务端`, `Start ${protocol.toUpperCase()} Server`)}
            </button>
          )}
        </div>

        {/* Protocol-specific configuration fields */}
        {protocol === 'http' && (
          <div className="space-y-2">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <select
                value={responseCode}
                onChange={(e) => setResponseCode(e.target.value)}
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              >
                {['200', '201', '204', '302', '400', '401', '403', '404', '500', '502', '503'].map((c) => (
                  <option key={c} value={c}>HTTP {c}</option>
                ))}
              </select>
              <input
                value={contentType}
                onChange={(e) => setContentType(e.target.value)}
                placeholder="Content-Type (auto)"
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              />
              {transport === 'https' && (
                <input
                  value={serverName}
                  onChange={(e) => setServerName(e.target.value)}
                  placeholder={L('自签证书 CN/SAN 域名', 'Self-signed cert CN/SAN')}
                  className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
                />
              )}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <textarea
                rows={2}
                value={responseBody}
                onChange={(e) => setResponseBody(e.target.value)}
                placeholder={L('响应 Body 内容（如 JSON / HTML）', 'Response Body (JSON / HTML / text)')}
                className="ops-input rounded-lg p-2 font-mono text-[12px]"
              />
              <textarea
                rows={2}
                value={headersText}
                onChange={(e) => setHeadersText(e.target.value)}
                placeholder={L('自定义响应头（每行 Key: Value）', 'Custom Response Headers (Key: Value per line)')}
                className="ops-input rounded-lg p-2 font-mono text-[12px]"
              />
            </div>
          </div>
        )}

        {protocol === 'tls' && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <input
              value={serverName}
              onChange={(e) => setServerName(e.target.value)}
              placeholder={L('自签证书 CN / SAN 域名', 'Self-signed Cert CN / SAN')}
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
            <select
              value={minTlsVersion}
              onChange={(e) => setMinTlsVersion(e.target.value as '1.2' | '1.3')}
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            >
              <option value="1.2">Min TLS 1.2</option>
              <option value="1.3">Min TLS 1.3</option>
            </select>
            <input
              value={responseBody}
              onChange={(e) => setResponseBody(e.target.value)}
              placeholder={L('握手后回显 Banner（可选）', 'Optional post-handshake banner')}
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
          </div>
        )}

        {protocol === 'dns' && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
            <select
              value={dnsRcode}
              onChange={(e) => setDnsRcode(e.target.value as any)}
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            >
              <option value="NOERROR">NOERROR</option>
              <option value="NXDOMAIN">NXDOMAIN</option>
              <option value="SERVFAIL">SERVFAIL</option>
              <option value="REFUSED">REFUSED</option>
            </select>
            <input
              value={dnsAnswerIp}
              onChange={(e) => setDnsAnswerIp(e.target.value)}
              placeholder="A 记录返回 IP (127.0.0.1)"
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
            <input
              value={dnsAnswerIpv6}
              onChange={(e) => setDnsAnswerIpv6(e.target.value)}
              placeholder="AAAA 返回 IPv6 (::1)"
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
            <input
              value={dnsAnswerText}
              onChange={(e) => setDnsAnswerText(e.target.value)}
              placeholder="TXT / CNAME 返回值"
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
            <input
              value={dnsTtl}
              onChange={(e) => setDnsTtl(e.target.value)}
              placeholder="TTL (60)"
              className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
            />
          </div>
        )}

        {protocol === 'sip' && (
          <div className="space-y-2">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
              <input
                value={sipServerId}
                onChange={(e) => {
                  const next = e.target.value;
                  const oldPrefix = sipServerId.trim().slice(0, 10);
                  setSipServerId(next);
                  if (next.trim().length >= 10 && (!sipRealm || sipRealm === oldPrefix)) {
                    setSipRealm(next.trim().slice(0, 10));
                  }
                }}
                placeholder={L('服务端国标编码 (20位 Server ID)', 'SIP Server GB ID (20-digit)')}
                title={L('GB28181 平台/服务器 20 位国标编码（如 34020000002000000001）', '20-digit GB28181 SIP Server ID (e.g. 34020000002000000001)')}
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              />
              <input
                value={sipRealm}
                onChange={(e) => setSipRealm(e.target.value)}
                placeholder={L('SIP 域 / Realm (10位国标域)', 'SIP Realm (10-digit domain)')}
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              />
              <select
                value={responseCode}
                onChange={(e) => setResponseCode(e.target.value)}
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              >
                <option value="200">200 OK</option>
                <option value="403">403 Forbidden</option>
                <option value="404">404 Not Found</option>
                <option value="480">480 Temporarily Unavailable</option>
                <option value="486">486 Busy Here</option>
                <option value="503">503 Service Unavailable</option>
              </select>
              <input
                value={sipServerHeader}
                onChange={(e) => setSipServerHeader(e.target.value)}
                placeholder="Server Header"
                className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              />
              <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1.5 text-[12.5px] text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={sipRequireAuth}
                  onChange={(e) => setSipRequireAuth(e.target.checked)}
                  className="accent-[var(--accent)]"
                />
                {L('401 Digest 鉴权', '401 Digest Auth')}
              </label>
            </div>
            {sipRequireAuth && (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  value={sipUsername}
                  onChange={(e) => setSipUsername(e.target.value)}
                  placeholder={L('期望用户名（留空允许任意设备 ID）', 'Expected username (blank = any)')}
                  className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
                />
                <input
                  type="password"
                  value={sipPassword}
                  onChange={(e) => setSipPassword(e.target.value)}
                  placeholder={L('Digest 鉴权密码（如 12345678）', 'Digest password (e.g. 12345678)')}
                  className="ops-input rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
                />
              </div>
            )}
            <textarea
              rows={2}
              value={responseBody}
              onChange={(e) => setResponseBody(e.target.value)}
              placeholder={L('可选响应 Body（如 INVITE 应答 SDP 或 XML）', 'Optional response body (e.g. SDP answer / XML)')}
              className="ops-input w-full rounded-lg p-2 font-mono text-[12px]"
            />
          </div>
        )}

        {protocol === 'raw' && (
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <select
              value={replyMode}
              onChange={(e) => setReplyMode(e.target.value as any)}
              className="ops-input rounded-lg px-2.5 py-1.5 text-[12.5px]"
            >
              <option value="echo">{L('原样回显 (Echo)', 'Echo incoming data')}</option>
              <option value="fixed">{L('返回固定内容 (Fixed)', 'Send fixed reply')}</option>
              <option value="none">{L('仅接收不回复 (Silent)', 'Receive only (no reply)')}</option>
            </select>
            {replyMode === 'fixed' && (
              <input
                value={responseBody}
                onChange={(e) => setResponseBody(e.target.value)}
                placeholder={L('固定返回内容（如 +PONG）', 'Fixed reply payload (e.g. +PONG)')}
                className="ops-input sm:col-span-2 rounded-lg px-2.5 py-1.5 font-mono text-[12.5px]"
              />
            )}
          </div>
        )}
      </form>

      {/* Active / Recent Server Sessions Strip */}
      {sessions.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          {sessions.map((s) => {
            const active = activeSession?.id === s.id;
            const rem = remainingSec(s);
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => {
                  setActiveSessId(s.id);
                  setSelectedSeq(null);
                }}
                className={`flex items-center gap-2 rounded-lg border px-2.5 py-1 font-mono text-[12px] transition-colors ${
                  active
                    ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-surface-subtle)]'
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    s.status === 'running'
                      ? 'animate-pulse bg-[var(--status-ok)]'
                      : s.status === 'error'
                      ? 'bg-[var(--status-danger)]'
                      : 'bg-[var(--text-muted)]'
                  }`}
                />
                <span>
                  {s.transport.toUpperCase()} {s.listenAddr}
                </span>
                <span className="text-[11px] opacity-80">
                  ({s.hits}{s.status === 'running' ? ` · ${rem}s` : ` · ${s.status}`})
                </span>
              </button>
            );
          })}
        </div>
      )}

      {/* Active Session Live Monitor & Request/Response Inspector */}
      {activeSession ? (
        <div className="ops-card flex min-h-0 flex-1 flex-col gap-3 rounded-xl p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] pb-2.5">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[12.5px]">
              <span
                className={`rounded px-2 py-0.5 text-[11px] font-semibold uppercase ${
                  activeSession.status === 'running'
                    ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                    : activeSession.status === 'error'
                    ? 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
                    : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                }`}
              >
                {activeSession.status}
              </span>
              <span className="font-semibold text-[var(--text-primary)]">
                {activeSession.transport.toUpperCase()}://{activeSession.listenAddr}
              </span>
              <span className="text-[var(--text-muted)]">
                · {L('已收消息', 'Received')}: {activeSession.hits}
                {activeSession.status === 'running' && ` · ${L('剩余', 'TTL')} ${remainingSec(activeSession)}s`}
              </span>
              {activeSession.serverId && (
                <span className="rounded bg-[var(--bg-surface-subtle)] px-1.5 py-0.5 text-[11px] text-[var(--text-secondary)]">
                  ID: {activeSession.serverId}
                </span>
              )}
              {activeSession.requireAuth && (
                <span className="rounded bg-[var(--accent-soft)] px-1.5 py-0.5 text-[11px] text-[var(--accent-text)]">
                  Realm: {activeSession.realm || '3402000000'}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {activeSession.status === 'running' && (
                <button
                  type="button"
                  onClick={() =>
                    onTestFromClient(activeSession, {
                      username: sipUsername || undefined,
                      password: sipPassword || undefined,
                    })
                  }
                  className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[12px] font-medium text-[var(--accent-text)] hover:opacity-90"
                >
                  <ArrowLeftRight className="h-3.5 w-3.5" />
                  {L('切到客户端自测', 'Test with Client')}
                </button>
              )}
              {selectedMessage && (
                <button
                  type="button"
                  onClick={() =>
                    onAskAI(
                      `${protocol}_server`,
                      JSON.stringify(
                        {
                          server: `${activeSession.transport}://${activeSession.listenAddr}`,
                          message: selectedMessage,
                        },
                        null,
                        2
                      )
                    )
                  }
                  className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-1 text-[12px] text-[var(--text-secondary)] hover:text-[var(--accent-text)]"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {L('AI 诊断', 'AI Analyze')}
                </button>
              )}
              {canEdit && activeSession.messages.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleClear(activeSession.id)}
                  className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] px-2 py-1 text-[12px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <Eraser className="h-3.5 w-3.5" />
                  {L('清空', 'Clear')}
                </button>
              )}
              {canEdit && activeSession.status === 'running' && (
                <button
                  type="button"
                  onClick={() => void handleStop(activeSession.id)}
                  className="flex items-center gap-1 rounded-lg bg-[var(--status-danger-soft)] px-2.5 py-1 text-[12px] font-medium text-[var(--status-danger-text)]"
                >
                  <Square className="h-3 w-3 fill-current" />
                  {L('停止', 'Stop')}
                </button>
              )}
            </div>
          </div>

          {activeSession.error && (
            <div className="rounded-lg bg-[var(--status-danger-soft)] px-3 py-2 font-mono text-[12px] text-[var(--status-danger-text)]">
              {activeSession.error}
            </div>
          )}

          {/* Incoming Messages Table */}
          <div className="max-h-56 overflow-auto rounded-lg border border-[var(--border-subtle)]">
            <table className="w-full text-left font-mono text-[12px]">
              <thead className="ops-table-head sticky top-0 border-b">
                <tr>
                  <th className="w-12 px-2.5 py-1.5">#</th>
                  <th className="w-24 px-2.5 py-1.5">{L('时间', 'Time')}</th>
                  <th className="w-40 px-2.5 py-1.5">{L('来源客户端', 'Remote')}</th>
                  <th className="w-24 px-2.5 py-1.5">{L('方法/类型', 'Method')}</th>
                  <th className="px-2.5 py-1.5">{L('目标 / 摘要', 'Target / Summary')}</th>
                  <th className="w-32 px-2.5 py-1.5 text-right">{L('状态 / 响应', 'Status')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {[...activeSession.messages].reverse().map((m) => {
                  const isSel = selectedMessage?.seq === m.seq;
                  const timeShort = m.timestamp ? m.timestamp.slice(11, 19) : '';
                  return (
                    <tr
                      key={m.seq}
                      onClick={() => setSelectedSeq(m.seq)}
                      className={`cursor-pointer transition-colors ${
                        isSel ? 'bg-[var(--accent-soft)]/60' : 'hover:bg-[var(--bg-surface-subtle)]'
                      }`}
                    >
                      <td className="px-2.5 py-1.5 text-[var(--text-muted)]">{m.seq}</td>
                      <td className="px-2.5 py-1.5 text-[var(--text-muted)]">{timeShort}</td>
                      <td className="px-2.5 py-1.5 text-[var(--text-secondary)]">{m.remoteAddr}</td>
                      <td className="px-2.5 py-1.5 font-semibold text-[var(--accent-text)]">{m.method || m.transport.toUpperCase()}</td>
                      <td className="max-w-[320px] truncate px-2.5 py-1.5 text-[var(--text-primary)]" title={m.summary || m.target}>
                        {m.summary || m.target || '—'}
                      </td>
                      <td className="px-2.5 py-1.5 text-right">
                        <span className="inline-flex items-center gap-1">
                          {authBadge(m.authStatus)}
                          <span
                            className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                              m.error || (m.statusCode && m.statusCode >= 400)
                                ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                                : 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                            }`}
                          >
                            {m.statusCode ? `${m.statusCode}` : m.statusText || 'OK'}
                          </span>
                        </span>
                      </td>
                    </tr>
                  );
                })}
                {activeSession.messages.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-3 py-6 text-center font-sans text-[12.5px] text-[var(--text-muted)]">
                      {activeSession.status === 'running'
                        ? L(
                            `服务端正在 ${activeSession.transport.toUpperCase()}://${activeSession.listenAddr} 监听中，等待客户端发包（可点右上角「切到客户端自测」快速验证）...`,
                            `Listening on ${activeSession.transport.toUpperCase()}://${activeSession.listenAddr}, waiting for incoming traffic...`
                          )
                        : L('该会话未收到任何请求记录', 'No incoming requests recorded in this session')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Selected Message Raw Request / Response Side-by-Side */}
          {selectedMessage && (
            <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-2">
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between text-[11.5px] font-medium text-[var(--text-muted)]">
                  <span>{L(`收到请求报文 (#${selectedMessage.seq} · ${selectedMessage.remoteAddr})`, `Incoming Request (#${selectedMessage.seq} · ${selectedMessage.remoteAddr})`)}</span>
                </div>
                <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-[var(--bg-code)] p-2.5 font-mono text-[11.5px] text-[var(--text-primary)]">
                  {selectedMessage.requestRaw || selectedMessage.error || L('（无请求负载）', '(empty payload)')}
                </pre>
              </div>
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between text-[11.5px] font-medium text-[var(--text-muted)]">
                  <span>{L('服务端返回报文', 'Server Response')}</span>
                </div>
                <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-[var(--bg-code)] p-2.5 font-mono text-[11.5px] text-[var(--text-secondary)]">
                  {selectedMessage.responseRaw || L('（无应答报文，如 ACK 或静默模式）', '(no response sent, e.g. ACK or silent mode)')}
                </pre>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="ops-card flex flex-1 flex-col items-center justify-center rounded-xl p-8 text-center">
          <Play className="mb-2 h-6 w-6 text-[var(--text-muted)] opacity-60" />
          <p className="text-[13.5px] font-medium text-[var(--text-primary)]">
            {L(`尚未启动 ${protocol.toUpperCase()} 模拟服务端`, `No active ${protocol.toUpperCase()} mock server`)}
          </p>
          <p className="mt-1 max-w-lg text-[12.5px] text-[var(--text-muted)]">
            {L(
              '在上方配置监听端口与响应策略并点击启动，即可在当前托管主机上拉起带自动超时回收的模拟服务端，实时抓看客户端发来的请求与交互细节。',
              'Configure the listen port and response settings above to launch an auto-expiring mock server on the managed host and inspect live incoming client traffic.'
            )}
          </p>
        </div>
      )}
    </div>
  );
};
