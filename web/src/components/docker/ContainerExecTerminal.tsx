import React, { useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { ExternalLink, RefreshCw, Terminal as TerminalIcon } from 'lucide-react';
import { buildWsUrl } from '../../api/client';
import { useI18n } from '../../i18n';

interface Props {
  hostId: string;
  containerId: string;
  containerName: string;
  useSudo: boolean;
  onOpenInMainTerminal: (shell: string, user: string) => void;
}

export const ContainerExecTerminal: React.FC<Props> = ({
  hostId,
  containerId,
  containerName,
  useSudo,
  onOpenInMainTerminal,
}) => {
  const { L } = useI18n();
  const [shell, setShell] = useState('auto');
  const [user, setUser] = useState('');
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [status, setStatus] = useState<'connecting' | 'connected' | 'closed'>('connecting');
  const elRef = useRef<HTMLDivElement | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    const el = elRef.current;
    if (!el) return;

    const term = new XTerm({
      cursorBlink: true,
      fontFamily: "'JetBrains Mono', 'Fira Code', Menlo, Monaco, Consolas, monospace",
      fontSize: 13,
      lineHeight: 1.3,
      theme: {
        background: '#0b1220',
        foreground: '#e2e8f0',
        cursor: '#38bdf8',
        selectionBackground: '#0284c755',
        black: '#1e293b',
        red: '#f87171',
        green: '#34d399',
        yellow: '#fbbf24',
        blue: '#60a5fa',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#f1f5f9',
      },
      scrollback: 4000,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(new WebLinksAddon());
    term.open(el);
    fitAddon.fit();

    setStatus('connecting');
    let disposed = false;
    const params = new URLSearchParams({
      cols: String(term.cols || 100),
      rows: String(term.rows || 28),
      dockerContainer: containerId,
      dockerShell: shell,
      useSudo: useSudo ? '1' : '0',
    });
    if (user.trim()) params.set('dockerUser', user.trim());

    void buildWsUrl(`/api/ws/terminal/${hostId}?${params.toString()}`)
      .then((wsUrl) => {
        if (disposed) return;
        const ws = new WebSocket(wsUrl);
        ws.binaryType = 'arraybuffer';
        wsRef.current = ws;

        ws.onopen = () => {
          setStatus('connected');
          fitAddon.fit();
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
          term.focus();
        };
        ws.onmessage = (ev) => {
          if (ev.data instanceof ArrayBuffer) {
            term.write(new Uint8Array(ev.data));
          } else if (typeof ev.data === 'string') {
            try {
              const p = JSON.parse(ev.data);
              if (p.type === 'pong') return;
            } catch {
              // plain text
            }
            term.write(ev.data);
          }
        };
        ws.onclose = () => {
          if (!disposed) setStatus('closed');
        };
        ws.onerror = () => {
          if (!disposed) setStatus('closed');
        };
      })
      .catch(() => {
        if (!disposed) setStatus('closed');
      });

    const dataDisp = term.onData((data) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    });

    const ro = new ResizeObserver(() => {
      try {
        if (el.clientWidth < 40 || el.clientHeight < 40) return;
        fitAddon.fit();
        const ws = wsRef.current;
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        }
      } catch {
        // ignore
      }
    });
    ro.observe(el);

    const ping = window.setInterval(() => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'ping' }));
      }
    }, 25000);

    return () => {
      disposed = true;
      window.clearInterval(ping);
      ro.disconnect();
      dataDisp.dispose();
      wsRef.current?.close();
      wsRef.current = null;
      term.dispose();
    };
  }, [hostId, containerId, shell, user, useSudo, reconnectSeq]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2 text-[12px]">
        <div className="flex flex-wrap items-center gap-2">
          <TerminalIcon className="h-3.5 w-3.5 text-[var(--accent-text)]" />
          <span className="font-mono font-medium text-[var(--text-primary)]">{containerName}</span>
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
              status === 'connected'
                ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                : status === 'connecting'
                ? 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                : 'bg-[var(--status-danger-soft)] text-[var(--status-danger-text)]'
            }`}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-current" />
            {status === 'connected'
              ? L('已连接', 'Connected')
              : status === 'connecting'
              ? L('连接中...', 'Connecting...')
              : L('已断开', 'Disconnected')}
          </span>
          <select
            value={shell}
            onChange={(e) => setShell(e.target.value)}
            className="ops-input rounded-md px-2 py-1 font-mono text-[11.5px]"
            title={L('选择容器 Shell', 'Container shell')}
          >
            <option value="auto">{L('自动探测 (bash/ash/sh)', 'Auto (bash/ash/sh)')}</option>
            <option value="/bin/bash">/bin/bash</option>
            <option value="/bin/sh">/bin/sh</option>
            <option value="/bin/ash">/bin/ash</option>
          </select>
          <input
            value={user}
            onChange={(e) => setUser(e.target.value)}
            placeholder={L('用户 (可选，如 root)', 'User (optional, e.g. root)')}
            className="ops-input w-36 rounded-md px-2 py-1 font-mono text-[11.5px]"
          />
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setReconnectSeq((n) => n + 1)}
            className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <RefreshCw className="h-3 w-3" />
            {L('重连', 'Reconnect')}
          </button>
          <button
            type="button"
            onClick={() => onOpenInMainTerminal(shell, user)}
            className="flex items-center gap-1 rounded-md border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
          >
            <ExternalLink className="h-3 w-3" />
            {L('在主终端分屏打开', 'Open in Multi-Pane Terminal')}
          </button>
        </div>
      </div>

      <div className="relative min-h-[340px] flex-1 overflow-hidden rounded-xl border border-[var(--border-subtle)] bg-[#0b1220] p-2">
        <div ref={elRef} className="h-full w-full" />
      </div>
    </div>
  );
};
