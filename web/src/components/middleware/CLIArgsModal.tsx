import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Loader2,
  Radar,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import { useI18n } from '../../i18n';
import { toast } from '../../stores/feedbackStore';
import type { MWCLIOption, MWCLIOptionsResult, MWEngine, MWExecMode } from '../../types';

interface Props {
  open: boolean;
  engine: MWEngine;
  hostId: string;
  execMode: MWExecMode;
  containerName: string;
  cliPath: string;
  useSudo: boolean;
  runAsUser: string;
  value: string;
  onClose: () => void;
  onApply: (nextArgs: string) => void;
}

// Shell-style tokenizer matching backend ParseCLIArgs
function tokenizeArgs(raw: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inTok = false;
  let quote = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === quote) {
        quote = '';
        continue;
      }
      if (quote === '"' && ch === '\\' && i + 1 < raw.length && (raw[i + 1] === '"' || raw[i + 1] === '\\')) {
        cur += raw[i + 1];
        i++;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      if (inTok) {
        out.push(cur);
        cur = '';
        inTok = false;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      inTok = true;
    } else if (ch === '\\' && i + 1 < raw.length) {
      cur += raw[i + 1];
      i++;
      inTok = true;
    } else {
      cur += ch;
      inTok = true;
    }
  }
  if (inTok) out.push(cur);
  return out;
}

function formatToken(tok: string): string {
  if (tok === '') return '""';
  if (/[\s"'\\$`|&;<>()!]/.test(tok)) {
    return `"${tok.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return tok;
}

function formatFlagValue(opt: MWCLIOption, val: string): string {
  const trimmed = val.trim();
  if (!opt.takesValue) return opt.flag;
  if (!trimmed) return opt.flag;
  // Prefer --flag=value for long flags, and `-s value` for short flags
  if (opt.flag.startsWith('--')) {
    return `${opt.flag}=${formatToken(trimmed)}`;
  }
  return `${opt.flag} ${formatToken(trimmed)}`;
}

export const CLIArgsModal: React.FC<Props> = ({
  open,
  engine,
  hostId,
  execMode,
  containerName,
  cliPath,
  useSudo,
  runAsUser,
  value,
  onClose,
  onApply,
}) => {
  const { L } = useI18n();

  const [probing, setProbing] = useState(false);
  const [probeRes, setProbeRes] = useState<MWCLIOptionsResult | null>(null);
  const [search, setSearch] = useState('');
  const [onlySelected, setOnlySelected] = useState(false);

  // Selected flags map: canonical flag -> { enabled, val }
  const [selected, setSelected] = useState<Record<string, { enabled: boolean; val: string }>>({});
  // Unrecognized / manually entered tokens preserved across modal open/apply
  const [customTokens, setCustomTokens] = useState<string[]>([]);

  const hydrateSelectionFromValue = useCallback((rawValue: string, options: MWCLIOption[]) => {
    const tokens = tokenizeArgs(rawValue);
    const byFlag = new Map<string, MWCLIOption>();
    for (const opt of options) {
      byFlag.set(opt.flag, opt);
      if (opt.shortFlag) byFlag.set(opt.shortFlag, opt);
    }

    const nextSel: Record<string, { enabled: boolean; val: string }> = {};
    const leftovers: string[] = [];

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 0 && tok.startsWith('-')) {
        const flagPart = tok.slice(0, eqIdx);
        const valPart = tok.slice(eqIdx + 1);
        const opt = byFlag.get(flagPart);
        if (opt) {
          nextSel[opt.flag] = { enabled: true, val: valPart };
          continue;
        }
      }
      const opt = byFlag.get(tok);
      if (opt) {
        if (opt.takesValue && i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
          nextSel[opt.flag] = { enabled: true, val: tokens[i + 1] };
          i++;
        } else {
          nextSel[opt.flag] = { enabled: true, val: '' };
        }
        continue;
      }
      leftovers.push(tok);
    }

    setSelected(nextSel);
    setCustomTokens(leftovers);
  }, []);

  const handleProbe = useCallback(
    async (silent = false) => {
      if (execMode !== 'local' && !hostId) {
        if (!silent) {
          toast.warning(L('请先选择目标主机再探测参数项', 'Select a managed host first to probe CLI options'));
        }
        return;
      }
      if ((execMode === 'docker' || execMode === 'podman') && !containerName.trim()) {
        if (!silent) {
          toast.warning(L('请先填写容器名称再探测参数项', 'Enter container name first to probe CLI options'));
        }
        return;
      }
      setProbing(true);
      try {
        const res = await api.post<MWCLIOptionsResult>('/api/mw/cli-options', {
          hostId: execMode === 'local' ? '' : hostId,
          execMode,
          containerName: containerName.trim(),
          engine,
          cliPath: cliPath.trim(),
          useSudo,
          runAsUser: runAsUser.trim(),
        });
        setProbeRes(res);
        hydrateSelectionFromValue(value, res.options || []);
        if (!silent) {
          if (res.detected) {
            toast.success(
              L(`已自动探测到 ${res.options.length} 个可用参数项`, `Detected ${res.options.length} CLI option(s)`)
            );
          } else {
            toast.info(res.warning || L('未探测到目标客户端，已加载内置常用参数', 'Client not detected; showing built-in options'));
          }
        }
      } catch (err: any) {
        if (!silent) toast.error(err.message);
      } finally {
        setProbing(false);
      }
    },
    [execMode, hostId, containerName, engine, cliPath, useSudo, runAsUser, value, hydrateSelectionFromValue, L]
  );

  // Auto-probe when opening the modal
  useEffect(() => {
    if (!open) return;
    setSearch('');
    setOnlySelected(false);
    void handleProbe(true);
  }, [open, handleProbe]);

  const options = probeRes?.options || [];

  const filteredOptions = useMemo(() => {
    const q = search.trim().toLowerCase();
    return options.filter((opt) => {
      if (onlySelected && !selected[opt.flag]?.enabled) return false;
      if (!q) return true;
      return (
        opt.flag.toLowerCase().includes(q) ||
        (opt.shortFlag || '').toLowerCase().includes(q) ||
        (opt.description || '').toLowerCase().includes(q) ||
        (opt.valueHint || '').toLowerCase().includes(q)
      );
    });
  }, [options, search, onlySelected, selected]);

  const selectedCount = useMemo(
    () => Object.values(selected).filter((v) => v.enabled).length,
    [selected]
  );

  const previewArgs = useMemo(() => {
    const parts: string[] = [];
    for (const opt of options) {
      const st = selected[opt.flag];
      if (!st?.enabled) continue;
      parts.push(formatFlagValue(opt, st.val));
    }
    for (const tok of customTokens) {
      parts.push(formatToken(tok));
    }
    return parts.join(' ');
  }, [options, selected, customTokens]);

  if (!open) return null;

  const toggleFlag = (opt: MWCLIOption, enabled: boolean) => {
    setSelected((prev) => ({
      ...prev,
      [opt.flag]: { enabled, val: prev[opt.flag]?.val ?? '' },
    }));
  };

  const setFlagVal = (opt: MWCLIOption, val: string) => {
    setSelected((prev) => ({
      ...prev,
      [opt.flag]: { enabled: val.trim() !== '' ? true : Boolean(prev[opt.flag]?.enabled), val },
    }));
  };

  return (
    <div
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="ops-card flex max-h-[86vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-[var(--accent-text)]" />
            <h3 className="text-sm font-semibold text-[var(--text-primary)]">
              {L('命令行参数配置', 'CLI Arguments Configuration')}
            </h3>
            <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[11px] uppercase text-[var(--text-secondary)]">
              {engine}
            </span>
            {probeRes?.version && (
              <span className="hidden max-w-[260px] truncate rounded bg-[var(--bg-surface-subtle)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-muted)] sm:inline">
                {probeRes.version}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleProbe(false)}
              disabled={probing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-400 hover:bg-sky-500/20 disabled:opacity-50"
            >
              {probing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Radar className="h-3.5 w-3.5" />}
              {probing ? L('探测中...', 'Detecting...') : L('自动探测参数项', 'Auto-Detect Options')}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Filter & Status Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-5 py-2.5">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[var(--text-faint)]" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={L('搜索参数名或说明（如 ssl、timeout、socket、compress）...', 'Filter flags or description (e.g. ssl, timeout, socket)...')}
              className="ops-input w-full rounded-lg py-1.5 pl-8 pr-3 text-xs"
            />
          </div>
          <div className="flex items-center gap-2 text-xs">
            <label className="flex cursor-pointer items-center gap-1.5 text-[var(--text-secondary)]">
              <input
                type="checkbox"
                checked={onlySelected}
                onChange={(e) => setOnlySelected(e.target.checked)}
              />
              {L(`仅看已选 (${selectedCount})`, `Selected (${selectedCount})`)}
            </label>
            {(selectedCount > 0 || customTokens.length > 0) && (
              <button
                type="button"
                onClick={() => {
                  setSelected({});
                  setCustomTokens([]);
                }}
                className="rounded px-2 py-1 text-[11px] text-rose-400 hover:bg-rose-500/10"
              >
                {L('清空已选', 'Clear All')}
              </button>
            )}
          </div>
        </div>

        {probeRes?.warning && (
          <div className="flex items-center gap-2 border-b border-amber-500/30 bg-amber-500/10 px-5 py-2 text-[11px] text-amber-400">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">{probeRes.warning}</span>
          </div>
        )}

        {/* Options Table */}
        <div className="flex-1 overflow-y-auto px-5 py-3">
          {probing && options.length === 0 ? (
            <div className="flex items-center justify-center py-12 text-xs text-[var(--text-muted)]">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-sky-400" />
              {L('正在从目标客户端自动探测支持的命令行参数...', 'Probing supported CLI options from target client...')}
            </div>
          ) : filteredOptions.length === 0 ? (
            <div className="py-10 text-center text-xs text-[var(--text-muted)]">
              {L('未匹配到参数项，可在配置后回到文本框手动输入任意合法参数', 'No matching options; you can also type custom flags directly in the textarea')}
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-subtle)] rounded-lg border border-[var(--border-subtle)]">
              {filteredOptions.map((opt) => {
                const st = selected[opt.flag] || { enabled: false, val: '' };
                return (
                  <div
                    key={opt.flag}
                    className={`flex flex-wrap items-center gap-3 px-3 py-2 text-xs transition-colors ${
                      st.enabled ? 'bg-[var(--accent-soft)]/50' : 'hover:bg-[var(--bg-surface-hover)]'
                    }`}
                  >
                    <label className="flex min-w-[210px] cursor-pointer items-center gap-2">
                      <input
                        type="checkbox"
                        checked={st.enabled}
                        onChange={(e) => toggleFlag(opt, e.target.checked)}
                      />
                      <span className="font-mono font-semibold text-[var(--text-primary)]">{opt.flag}</span>
                      {opt.shortFlag && (
                        <span className="font-mono text-[11px] text-[var(--text-muted)]">{opt.shortFlag}</span>
                      )}
                      <span
                        className={`rounded px-1 py-0.5 text-[9.5px] ${
                          opt.source === 'detected'
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : 'bg-slate-500/15 text-[var(--text-faint)]'
                        }`}
                      >
                        {opt.source === 'detected' ? L('探测', 'detected') : L('常用', 'common')}
                      </span>
                    </label>

                    {opt.takesValue && (
                      <input
                        value={st.val}
                        onChange={(e) => setFlagVal(opt, e.target.value)}
                        placeholder={opt.valueHint || L('参数值...', 'value...')}
                        className="ops-input w-48 rounded-md px-2 py-1 font-mono text-xs"
                      />
                    )}

                    <span className="min-w-[160px] flex-1 text-[11.5px] text-[var(--text-muted)]">
                      {opt.description || (opt.takesValue ? `${opt.flag}=${opt.valueHint || 'value'}` : L('布尔开关参数', 'Boolean flag'))}
                    </span>
                  </div>
                );
              })}
            </div>
          )}

          {customTokens.length > 0 && (
            <div className="mt-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-2 text-[11px] text-[var(--text-muted)]">
              <span>{L('保留的自定义参数：', 'Preserved custom tokens: ')}</span>
              <code className="font-mono text-[var(--text-primary)]">{customTokens.map(formatToken).join(' ')}</code>
            </div>
          )}
        </div>

        {/* Live Preview & Footer */}
        <div className="space-y-2.5 border-t border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-5 py-3">
          <div className="flex items-center gap-2 text-[11px]">
            <span className="shrink-0 text-[var(--text-muted)]">{L('生成参数预览：', 'Preview:')}</span>
            <code className="min-w-0 flex-1 truncate rounded bg-[var(--bg-surface)] px-2 py-1 font-mono text-[11px] text-sky-400">
              {previewArgs || L('（未选择参数）', '(no arguments selected)')}
            </code>
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg px-3.5 py-1.5 text-xs font-medium text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
            >
              {L('取消', 'Cancel')}
            </button>
            <button
              type="button"
              onClick={() => {
                onApply(previewArgs);
                onClose();
              }}
              className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
            >
              <Check className="h-3.5 w-3.5" />
              {L('应用参数', 'Apply Arguments')}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
