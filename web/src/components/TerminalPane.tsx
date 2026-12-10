import React, { useEffect, useImperativeHandle, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { Circle, Maximize2, Minimize2, Radio, RefreshCw, Square, Upload, X } from 'lucide-react';
import { buildWsUrl } from '../api/client';
import { useI18n } from '../i18n';
import type { TerminalPaneConfig } from '../stores/appStore';
import { TerminalCommandRecorder } from '../utils/terminalRecorder';

export interface TerminalPaneHandle {
  sendInput: (data: string) => void;
  focus: () => void;
  fit: () => void;
  getRecordedCommands: () => string[];
  resetRecording: () => void;
  getRecentOutput: (maxLines?: number) => string;
}

interface Props {
  pane: TerminalPaneConfig;
  globalSyncMode: boolean;
  syncedHostCount: number;
  isMaximized: boolean;
  isRecording: boolean;
  recordedCount: number;
  onFocusPane: () => void;
  onBroadcastInput: (sourcePaneId: string, data: string) => void;
  onCommandExecuted: (cmd: string) => void;
  onUploadFiles: (files: File[]) => void;
  onToggleRecord: () => void;
  onRecordedCountChange: (count: number) => void;
  onToggleSync: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
}

export const TerminalPane = React.forwardRef<TerminalPaneHandle, Props>(
  (
    {
      pane,
      globalSyncMode,
      syncedHostCount,
      isMaximized,
      isRecording,
      recordedCount,
      onFocusPane,
      onBroadcastInput,
      onCommandExecuted,
      onUploadFiles,
      onToggleRecord,
      onRecordedCountChange,
      onToggleSync,
      onToggleMaximize,
      onClose,
    },
    ref
  ) => {
    const { L } = useI18n();
    const containerRef = useRef<HTMLDivElement | null>(null);
    const fileInputRef = useRef<HTMLInputElement | null>(null);
    const dragDepthRef = useRef(0);
    const [isDragOver, setIsDragOver] = useState(false);
    const termRef = useRef<XTerm | null>(null);
    const fitRef = useRef<FitAddon | null>(null);
    const wsRef = useRef<WebSocket | null>(null);
    const recorderRef = useRef<TerminalCommandRecorder>(new TerminalCommandRecorder());
    const historyRecorderRef = useRef<TerminalCommandRecorder>(new TerminalCommandRecorder());

    // Keep latest props in refs so xterm onData always reads fresh sync & recording settings
    const syncRef = useRef({
      globalSyncMode,
      syncEnabled: pane.syncEnabled,
      isRecording,
      onBroadcastInput,
      onCommandExecuted,
      onRecordedCountChange,
    });
    syncRef.current = {
      globalSyncMode,
      syncEnabled: pane.syncEnabled,
      isRecording,
      onBroadcastInput,
      onCommandExecuted,
      onRecordedCountChange,
    };

    const [status, setStatus] = useState<'connecting' | 'connected' | 'closed'>('connecting');
    const [reconnectTick, setReconnectTick] = useState(0);

    const sendRaw = (data: string) => {
      if (syncRef.current.isRecording) {
        if (recorderRef.current.feedInput(data, termRef.current)) {
          syncRef.current.onRecordedCountChange(recorderRef.current.getCount());
        }
      }
      const committed = historyRecorderRef.current.feedAndDrain(data, termRef.current);
      for (const cmd of committed) {
        syncRef.current.onCommandExecuted(cmd);
      }
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    };

    useImperativeHandle(ref, () => ({
      sendInput: (data: string) => sendRaw(data),
      focus: () => termRef.current?.focus(),
      fit: () => {
        try {
          fitRef.current?.fit();
          const t = termRef.current;
          const ws = wsRef.current;
          if (t && ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'resize', cols: t.cols, rows: t.rows }));
          }
        } catch {
          // ignore
        }
      },
      getRecordedCommands: () => recorderRef.current.getCommands(),
      resetRecording: () => {
        recorderRef.current.reset();
        syncRef.current.onRecordedCountChange(0);
      },
      getRecentOutput: (maxLines = 55) => {
        const term = termRef.current;
        if (!term) return '';
        const buf = term.buffer.active;
        const endRow = Math.min(buf.length - 1, buf.baseY + buf.cursorY);
        const logicalLines: string[] = [];
        let row = endRow;
        while (row >= 0 && logicalLines.length < maxLines) {
          let start = row;
          while (start > 0) {
            const line = buf.getLine(start);
            if (!line || !line.isWrapped) break;
            start--;
          }
          let text = '';
          for (let r = start; r <= row; r++) {
            const l = buf.getLine(r);
            if (l) text += l.translateToString(true);
          }
          text = text.trimEnd();
          if (text !== '' || logicalLines.length > 0) {
            logicalLines.push(text);
          }
          row = start - 1;
        }
        logicalLines.reverse();
        return logicalLines.join('\n').trim();
      },
    }));

    useEffect(() => {
      const el = containerRef.current;
      if (!el) return;

      const term = new XTerm({
        cursorBlink: true,
        fontSize: 13,
        lineHeight: 1.2,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        theme: {
          background: '#090d14',
          foreground: '#e2e8f0',
          cursor: '#22d3ee',
          selectionBackground: 'rgba(34, 211, 238, 0.25)',
          black: '#1e293b',
          red: '#f87171',
          green: '#34d399',
          yellow: '#fbbf24',
          blue: '#60a5fa',
          magenta: '#c084fc',
          cyan: '#22d3ee',
          white: '#f1f5f9',
        },
        scrollback: 5000,
      });

      const fitAddon = new FitAddon();
      term.loadAddon(fitAddon);
      term.loadAddon(new WebLinksAddon());
      term.open(el);
      fitAddon.fit();

      termRef.current = term;
      fitRef.current = fitAddon;

      setStatus('connecting');
      const wsUrl = buildWsUrl(`/api/ws/terminal/${pane.hostId}?cols=${term.cols}&rows=${term.rows}`);
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = () => {
        setStatus('connected');
        fitAddon.fit();
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
      };

      ws.onmessage = (ev) => {
        if (ev.data instanceof ArrayBuffer) {
          term.write(new Uint8Array(ev.data));
        } else if (typeof ev.data === 'string') {
          try {
            const parsed = JSON.parse(ev.data);
            if (parsed.type === 'pong') return;
          } catch {
            // plain text
          }
          term.write(ev.data);
        }
      };

      ws.onclose = () => {
        setStatus('closed');
      };

      ws.onerror = () => {
        setStatus('closed');
      };

      const dataDisp = term.onData((data) => {
        const { globalSyncMode: gSync, syncEnabled: pSync, onBroadcastInput: broadcast } = syncRef.current;
        if (gSync && pSync) {
          broadcast(pane.paneId, data);
        } else {
          sendRaw(data);
        }
      });

      const resizeObserver = new ResizeObserver(() => {
        try {
          fitAddon.fit();
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
          }
        } catch {
          // ignore
        }
      });
      resizeObserver.observe(el);

      const pingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'ping' }));
        }
      }, 25000);

      return () => {
        window.clearInterval(pingTimer);
        resizeObserver.disconnect();
        dataDisp.dispose();
        ws.close();
        term.dispose();
        wsRef.current = null;
        termRef.current = null;
        fitRef.current = null;
      };
    }, [pane.hostId, pane.paneId, reconnectTick]);

    const syncActive = globalSyncMode && pane.syncEnabled;
    const willSyncUpload = syncActive && syncedHostCount > 1;

    const handleDragEnter = (e: React.DragEvent) => {
      if (!e.dataTransfer.types.includes('Files')) return;
      e.preventDefault();
      dragDepthRef.current += 1;
      setIsDragOver(true);
    };

    const handleDragOver = (e: React.DragEvent) => {
      if (!e.dataTransfer.types.includes('Files')) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
    };

    const handleDragLeave = (e: React.DragEvent) => {
      if (!e.dataTransfer.types.includes('Files')) return;
      e.preventDefault();
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) {
        setIsDragOver(false);
      }
    };

    const handleDrop = (e: React.DragEvent) => {
      if (!e.dataTransfer.types.includes('Files')) return;
      e.preventDefault();
      dragDepthRef.current = 0;
      setIsDragOver(false);
      const dropped = Array.from(e.dataTransfer.files || []);
      if (dropped.length > 0) {
        onFocusPane();
        onUploadFiles(dropped);
      }
    };

    return (
      <div
        onDragEnter={handleDragEnter}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`relative flex h-full min-h-[220px] flex-col overflow-hidden rounded-xl border bg-[#090d14] transition-all ${
          isDragOver
            ? willSyncUpload
              ? 'border-amber-400 ring-2 ring-amber-400/60'
              : 'border-cyan-400 ring-2 ring-cyan-400/60'
            : isRecording
            ? 'border-rose-500/80 shadow-lg shadow-rose-500/15 ring-1 ring-rose-500/50'
            : syncActive
            ? 'border-amber-500/80 shadow-lg shadow-amber-500/10 ring-1 ring-amber-500/40'
            : 'border-slate-800'
        }`}
      >
        {/* Pane Header */}
        <div
          className={`flex h-9 shrink-0 items-center justify-between border-b px-2.5 text-xs ${
            isRecording
              ? 'border-rose-500/30 bg-rose-500/10'
              : syncActive
              ? 'border-amber-500/30 bg-amber-500/10'
              : 'border-slate-800/90 bg-[#101725]'
          }`}
        >
          <div className="flex min-w-0 items-center gap-2">
            <span
              className={`h-2 w-2 shrink-0 rounded-full ${
                status === 'connected'
                  ? 'bg-emerald-400'
                  : status === 'connecting'
                  ? 'animate-pulse bg-amber-400'
                  : 'bg-rose-500'
              }`}
            />
            <span className="truncate font-semibold text-white">{pane.hostName}</span>
            <span className="hidden truncate font-mono text-[10px] text-slate-400 sm:inline">
              {pane.hostAddr}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                const picked = Array.from(e.target.files || []);
                if (picked.length > 0) {
                  onFocusPane();
                  onUploadFiles(picked);
                }
                e.target.value = '';
              }}
            />
            <button
              onClick={() => fileInputRef.current?.click()}
              title={
                willSyncUpload
                  ? L(`上传文件（同步分发至 ${syncedHostCount} 台主机）`, `Upload files (sync to ${syncedHostCount} hosts)`)
                  : L(`上传文件至 ${pane.hostName}（也支持直接拖拽进终端）`, `Upload files to ${pane.hostName} (or drag & drop here)`)
              }
              className={`rounded p-1 transition-colors ${
                willSyncUpload
                  ? 'text-amber-300 hover:bg-amber-500/20'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-cyan-300'
              }`}
            >
              <Upload className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={onToggleRecord}
              title={
                isRecording
                  ? L('结束录制并保存为可复用剧本', 'Stop recording and save as a reusable playbook')
                  : L('开始录制该窗口命令（结束后可保存为剧本）', 'Start recording commands in this pane')
              }
              className={`flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
                isRecording
                  ? 'bg-rose-500/25 text-rose-200 ring-1 ring-rose-500/60 hover:bg-rose-500/40'
                  : 'bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-rose-300'
              }`}
            >
              {isRecording ? (
                <>
                  <Square className="h-2.5 w-2.5 fill-rose-400 text-rose-400" />
                  <span className="font-mono">REC {recordedCount}</span>
                </>
              ) : (
                <>
                  <Circle className="h-2.5 w-2.5 text-rose-400" />
                  <span>{L('录制', 'Rec')}</span>
                </>
              )}
            </button>
            <button
              onClick={onToggleSync}
              title={
                pane.syncEnabled
                  ? L('已加入同步组（点击取消）', 'In sync group (click to exclude)')
                  : L('未加入同步组（点击加入）', 'Excluded from sync group (click to include)')
              }
              className={`flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
                pane.syncEnabled
                  ? globalSyncMode
                    ? 'bg-amber-500/25 text-amber-300 ring-1 ring-amber-500/50'
                    : 'bg-cyan-500/15 text-cyan-300'
                  : 'bg-slate-800 text-slate-500 hover:text-slate-300'
              }`}
            >
              <Radio className="h-3 w-3" />
              {pane.syncEnabled ? L('同步', 'Sync') : L('独立', 'Solo')}
            </button>
            <button
              onClick={() => setReconnectTick((t) => t + 1)}
              title={L('重新连接', 'Reconnect')}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={onToggleMaximize}
              title={isMaximized ? L('还原分屏', 'Restore Split') : L('最大化当前窗口', 'Maximize Pane')}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              {isMaximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
            <button
              onClick={onClose}
              title={L('关闭窗口', 'Close Pane')}
              className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* xterm Container */}
        <div
          ref={containerRef}
          onMouseDown={() => {
            onFocusPane();
            termRef.current?.focus();
          }}
          className="ops-terminal-dark min-h-0 flex-1 overflow-hidden bg-[#090d14] p-1.5"
        />

        {/* Drag & Drop File Upload Overlay */}
        {isDragOver && (
          <div
            className={`pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center backdrop-blur-xs ${
              willSyncUpload ? 'bg-amber-950/70 text-amber-200' : 'bg-slate-950/75 text-cyan-200'
            }`}
          >
            <div
              className={`flex flex-col items-center rounded-2xl border-2 border-dashed px-6 py-4 text-center ${
                willSyncUpload ? 'border-amber-400/80 bg-amber-500/15' : 'border-cyan-400/80 bg-cyan-500/15'
              }`}
            >
              <Upload className="mb-2 h-7 w-7" />
              <div className="text-xs font-semibold">
                {willSyncUpload
                  ? L(
                      `松开即可同步上传至 ${syncedHostCount} 台同步主机`,
                      `Drop to sync-upload to ${syncedHostCount} synced hosts`
                    )
                  : L(`松开上传文件至 ${pane.hostName}`, `Drop files to upload to ${pane.hostName}`)}
              </div>
              <div className="mt-1 text-[10px] opacity-80">
                {L('松开后可确认远端目标目录', 'Confirm target directory after drop')}
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }
);
