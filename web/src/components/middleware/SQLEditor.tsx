import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { SQLColumnMeta } from '../../types';

const SQL_KEYWORDS = [
  'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'IN', 'IS', 'NULL', 'LIKE', 'ILIKE', 'BETWEEN',
  'AS', 'DISTINCT', 'ORDER', 'BY', 'GROUP', 'HAVING', 'LIMIT', 'OFFSET', 'ASC', 'DESC',
  'JOIN', 'INNER', 'LEFT', 'RIGHT', 'OUTER', 'FULL', 'CROSS', 'ON', 'USING',
  'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'REPLACE',
  'CREATE', 'ALTER', 'DROP', 'TRUNCATE', 'TABLE', 'VIEW', 'INDEX', 'DATABASE', 'SCHEMA',
  'IF', 'EXISTS', 'PRIMARY', 'KEY', 'FOREIGN', 'DEFAULT', 'UNIQUE', 'CONSTRAINT',
  'UNION', 'ALL', 'CASE', 'WHEN', 'THEN', 'ELSE', 'END', 'WITH', 'RECURSIVE',
  'SHOW', 'DATABASES', 'TABLES', 'COLUMNS', 'DESCRIBE', 'EXPLAIN', 'PRAGMA',
  'COUNT', 'SUM', 'AVG', 'MIN', 'MAX', 'COALESCE', 'CAST', 'NOW', 'CURRENT_TIMESTAMP',
];

const KEYWORD_SET = new Set(SQL_KEYWORDS);

interface Suggestion {
  kind: 'column' | 'table' | 'keyword';
  label: string;
  insertText: string;
  detail?: string;
}

interface Props {
  value: string;
  onChange: (val: string) => void;
  onRun: () => void;
  onRunSelected?: (selectedText: string) => void;
  onSelectionChange?: (selectedText: string) => void;
  tables: string[];
  tableColumns: Record<string, SQLColumnMeta[]>;
  activeTable?: string;
  quoteIdent: (ident: string) => string;
  onTablesReferenced?: (tableNames: string[]) => void;
  placeholder?: string;
  dropHint?: string;
}

// Extract table names and optional aliases referenced in FROM / JOIN / UPDATE / INTO clauses.
function extractReferencedTables(sql: string, knownTables: Set<string>): { tables: string[]; aliases: Record<string, string> } {
  const found: string[] = [];
  const aliases: Record<string, string> = {};
  const seen = new Set<string>();
  const re = /\b(?:FROM|JOIN|UPDATE|INTO)\s+[`"]?([a-zA-Z0-9_.$]+)[`"]?(?:\s+(?:AS\s+)?([a-zA-Z_][a-zA-Z0-9_]*))?/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(sql)) !== null) {
    const rawTbl = m[1];
    const lower = rawTbl.toLowerCase();
    // Match full name or suffix after schema dot
    let resolved = '';
    for (const kt of knownTables) {
      if (kt.toLowerCase() === lower || kt.toLowerCase().endsWith('.' + lower)) {
        resolved = kt;
        break;
      }
    }
    if (resolved) {
      if (!seen.has(resolved)) {
        seen.add(resolved);
        found.push(resolved);
      }
      if (m[2] && !KEYWORD_SET.has(m[2].toUpperCase())) {
        aliases[m[2].toLowerCase()] = resolved;
      }
      aliases[resolved.toLowerCase()] = resolved;
      const shortName = resolved.includes('.') ? resolved.split('.').pop()! : resolved;
      aliases[shortName.toLowerCase()] = resolved;
    }
  }
  return { tables: found, aliases };
}

export const SQLEditor: React.FC<Props> = ({
  value,
  onChange,
  onRun,
  onRunSelected,
  onSelectionChange,
  tables,
  tableColumns,
  activeTable,
  quoteIdent,
  onTablesReferenced,
  placeholder,
  dropHint,
}) => {
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const preRef = useRef<HTMLPreElement | null>(null);

  const reportSelection = (el: HTMLTextAreaElement | null) => {
    if (!el || !onSelectionChange) return;
    const sel = el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd) : '';
    onSelectionChange(sel);
  };

  const [cursorPos, setCursorPos] = useState(0);
  const [acOpen, setAcOpen] = useState(false);
  const [acIdx, setAcIdx] = useState(0);
  const [isDragOver, setIsDragOver] = useState(false);

  const tableSet = useMemo(() => new Set(tables), [tables]);
  const tableLowerSet = useMemo(() => new Set(tables.map((t) => t.toLowerCase())), [tables]);

  const referenced = useMemo(() => extractReferencedTables(value, tableSet), [value, tableSet]);

  // Trigger background column prefetch when new tables are referenced in SQL
  const lastRefKey = useRef('');
  useEffect(() => {
    const key = referenced.tables.join('|');
    if (key && key !== lastRefKey.current) {
      lastRefKey.current = key;
      onTablesReferenced?.(referenced.tables);
    }
  }, [referenced.tables, onTablesReferenced]);

  // Active columns available for highlighting & completion
  const activeColSet = useMemo(() => {
    const set = new Set<string>();
    const targetTables = referenced.tables.length > 0 ? referenced.tables : activeTable ? [activeTable] : [];
    for (const t of targetTables) {
      for (const col of tableColumns[t] || []) {
        set.add(col.name.toLowerCase());
      }
    }
    return set;
  }, [referenced.tables, activeTable, tableColumns]);

  // Lightweight syntax highlighter
  // IMPORTANT: Never apply font-weight or font-style (bold/medium/italic) to tokens here.
  // Because the visible <pre> is overlaid by a transparent <textarea> (which renders at
  // normal 400 weight / normal style), any weight or style change can widen glyphs (especially
  // with synthetic bold or CJK/system monospace fallbacks) and shift the caret left of the text.
  const highlightedNodes = useMemo(() => {
    if (!value) return null;
    const normalized = value.replace(/\r\n?/g, '\n');
    const tokenRe = /(--[^\n]*|\/\*[\s\S]*?\*\/|'(?:''|\\.|[^'\\])*'|"(?:""|\\.|[^"\\])*"|`(?:``|[^`])*`|\b\d+(?:\.\d+)?\b|\b[a-zA-Z_][a-zA-Z0-9_]*\b)/g;
    const nodes: React.ReactNode[] = [];
    let last = 0;
    let m: RegExpExecArray | null;
    let key = 0;

    while ((m = tokenRe.exec(normalized)) !== null) {
      if (m.index > last) {
        nodes.push(normalized.slice(last, m.index));
      }
      const tok = m[0];
      if (tok.startsWith('--') || tok.startsWith('/*')) {
        nodes.push(
          <span key={key++} className="text-[var(--text-faint)]">
            {tok}
          </span>
        );
      } else if (tok.startsWith("'")) {
        nodes.push(
          <span key={key++} className="text-amber-400">
            {tok}
          </span>
        );
      } else if (tok.startsWith('`') || tok.startsWith('"')) {
        const inner = tok.slice(1, -1).toLowerCase();
        const cls = tableLowerSet.has(inner)
          ? 'text-emerald-400'
          : activeColSet.has(inner)
            ? 'text-cyan-400'
            : 'text-[var(--text-primary)]';
        nodes.push(
          <span key={key++} className={cls}>
            {tok}
          </span>
        );
      } else if (/^\d/.test(tok)) {
        nodes.push(
          <span key={key++} className="text-violet-400">
            {tok}
          </span>
        );
      } else {
        const up = tok.toUpperCase();
        const low = tok.toLowerCase();
        if (KEYWORD_SET.has(up)) {
          nodes.push(
            <span key={key++} className="text-sky-400">
              {tok}
            </span>
          );
        } else if (tableLowerSet.has(low)) {
          nodes.push(
            <span key={key++} className="text-emerald-400">
              {tok}
            </span>
          );
        } else if (activeColSet.has(low)) {
          nodes.push(
            <span key={key++} className="text-cyan-400">
              {tok}
            </span>
          );
        } else {
          nodes.push(tok);
        }
      }
      last = m.index + tok.length;
    }
    if (last < normalized.length) {
      nodes.push(normalized.slice(last));
    }
    // Trailing newline keeps <pre> height synced with <textarea>
    if (normalized.endsWith('\n')) {
      nodes.push('\n');
    }
    return nodes;
  }, [value, tableLowerSet, activeColSet]);

  // Compute autocomplete suggestions based on text before cursor
  const { suggestions, replaceStart } = useMemo(() => {
    const before = value.slice(0, cursorPos);
    // Match optional `tableOrAlias.` + partial identifier
    const match = before.match(/(?:([a-zA-Z0-9_]+)\.)?([a-zA-Z0-9_]*)$/);
    const qualifier = match?.[1]?.toLowerCase() || '';
    const prefix = match?.[2] || '';
    const start = cursorPos - prefix.length;

    if (!qualifier && prefix.length === 0) {
      return { suggestions: [] as Suggestion[], replaceStart: start };
    }

    const prefixLow = prefix.toLowerCase();
    const scoreMatch = (cand: string) => {
      const low = cand.toLowerCase();
      if (!prefixLow) return 2;
      if (low === prefixLow) return 0; // exact match already typed
      if (low.startsWith(prefixLow)) return 3;
      if (low.includes(prefixLow)) return 1;
      return 0;
    };

    const items: (Suggestion & { score: number })[] = [];

    // Case 1: Qualified `table.` or `alias.` -> only show columns of that table
    if (qualifier) {
      const targetTable = referenced.aliases[qualifier] || tables.find((t) => t.toLowerCase() === qualifier);
      if (targetTable) {
        for (const col of tableColumns[targetTable] || []) {
          const sc = scoreMatch(col.name);
          if (sc > 0) {
            items.push({
              kind: 'column',
              label: col.name,
              insertText: col.name,
              detail: `${col.type} · ${targetTable}`,
              score: sc + 10,
            });
          }
        }
      }
      items.sort((a, b) => b.score - a.score || a.label.localeCompare(b.label));
      return { suggestions: items.slice(0, 10), replaceStart: start };
    }

    // Detect preceding SQL clause for smart priority
    const prevClause = before.slice(0, start).trimEnd().split(/\s+/).pop()?.toUpperCase() || '';
    const expectsTable = ['FROM', 'JOIN', 'UPDATE', 'INTO', 'TABLE', 'DESCRIBE', 'DESC', 'TRUNCATE'].includes(prevClause);

    // Columns from referenced tables (or active table)
    const colSources = referenced.tables.length > 0 ? referenced.tables : activeTable ? [activeTable] : [];
    const seenCols = new Set<string>();
    for (const tbl of colSources) {
      for (const col of tableColumns[tbl] || []) {
        const sc = scoreMatch(col.name);
        if (sc > 0 && !seenCols.has(col.name)) {
          seenCols.add(col.name);
          items.push({
            kind: 'column',
            label: col.name,
            insertText: col.name,
            detail: `${col.type} · ${tbl}`,
            score: sc + (expectsTable ? 2 : 8),
          });
        }
      }
    }

    // Tables
    for (const tbl of tables) {
      const sc = scoreMatch(tbl);
      if (sc > 0) {
        items.push({
          kind: 'table',
          label: tbl,
          insertText: tbl,
          detail: 'table',
          score: sc + (expectsTable ? 10 : 5),
        });
      }
    }

    // Keywords
    for (const kw of SQL_KEYWORDS) {
      const sc = scoreMatch(kw);
      if (sc > 0) {
        items.push({
          kind: 'keyword',
          label: kw,
          insertText: kw,
          score: sc + (expectsTable ? 1 : 4),
        });
      }
    }

    items.sort((a, b) => b.score - a.score || a.label.localeCompare(b.label));
    return { suggestions: items.slice(0, 10), replaceStart: start };
  }, [value, cursorPos, referenced, tables, tableColumns, activeTable]);

  useEffect(() => {
    setAcIdx(0);
    if (suggestions.length === 0) {
      setAcOpen(false);
    }
  }, [suggestions.length, replaceStart]);

  const syncScroll = useCallback(() => {
    if (textareaRef.current && preRef.current) {
      preRef.current.scrollTop = textareaRef.current.scrollTop;
      preRef.current.scrollLeft = textareaRef.current.scrollLeft;
    }
  }, []);

  useLayoutEffect(() => {
    syncScroll();
  }, [value, syncScroll]);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => syncScroll());
    ro.observe(el);
    return () => ro.disconnect();
  }, [syncScroll]);

  const applySuggestion = (s: Suggestion) => {
    const nextVal = value.slice(0, replaceStart) + s.insertText + value.slice(cursorPos);
    const nextCursor = replaceStart + s.insertText.length;
    onChange(nextVal);
    setAcOpen(false);
    requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextCursor, nextCursor);
        setCursorPos(nextCursor);
      }
    });
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      setAcOpen(false);
      const el = e.currentTarget;
      const sel = el.selectionStart !== el.selectionEnd ? el.value.slice(el.selectionStart, el.selectionEnd).trim() : '';
      if (e.shiftKey && sel && onRunSelected) {
        onRunSelected(sel);
      } else {
        onRun();
      }
      return;
    }
    if (e.ctrlKey && e.key === ' ') {
      e.preventDefault();
      if (suggestions.length > 0) setAcOpen(true);
      return;
    }
    if (acOpen && suggestions.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setAcIdx((i) => (i + 1) % suggestions.length);
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        setAcIdx((i) => (i - 1 + suggestions.length) % suggestions.length);
        return;
      }
      if (e.key === 'Tab' || e.key === 'Enter') {
        e.preventDefault();
        applySuggestion(suggestions[acIdx] || suggestions[0]);
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        setAcOpen(false);
        return;
      }
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const el = e.currentTarget;
      const start = el.selectionStart;
      const end = el.selectionEnd;
      const next = value.slice(0, start) + '  ' + value.slice(end);
      onChange(next);
      requestAnimationFrame(() => {
        el.setSelectionRange(start + 2, start + 2);
        setCursorPos(start + 2);
      });
    }
  };

  // Drag-and-drop table / column into SQL editor
  const handleDragOver = (e: React.DragEvent) => {
    if (
      e.dataTransfer.types.includes('text/webops-sql-table') ||
      e.dataTransfer.types.includes('text/webops-sql-col') ||
      e.dataTransfer.types.includes('text/plain')
    ) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
      if (!isDragOver) setIsDragOver(true);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    const rawTable = e.dataTransfer.getData('text/webops-sql-table');
    const rawCol = e.dataTransfer.getData('text/webops-sql-col');
    const fallbackText = e.dataTransfer.getData('text/plain');

    let insertText = '';
    if (rawTable) {
      insertText = quoteIdent(rawTable);
      onTablesReferenced?.([rawTable]);
    } else if (rawCol) {
      insertText = rawCol;
    } else if (fallbackText) {
      insertText = fallbackText;
    }
    if (!insertText) return;

    const el = textareaRef.current;
    const pos = el ? el.selectionStart : value.length;
    const end = el ? el.selectionEnd : value.length;
    const charBefore = pos > 0 ? value[pos - 1] : '';
    const charAfter = end < value.length ? value[end] : '';
    const padLeft = charBefore && !/[\s,(.]/.test(charBefore) ? ' ' : '';
    const padRight = charAfter && !/[\s,);.]/.test(charAfter) ? ' ' : '';

    const fullInsert = padLeft + insertText + padRight;
    const nextVal = value.slice(0, pos) + fullInsert + value.slice(end);
    const nextCursor = pos + fullInsert.length;
    onChange(nextVal);
    requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(nextCursor, nextCursor);
        setCursorPos(nextCursor);
      }
    });
  };

  // Estimate caret row/col for popup placement
  const popupPos = useMemo(() => {
    const before = value.slice(0, cursorPos);
    const lines = before.split('\n');
    const lineIdx = lines.length - 1;
    const colIdx = lines[lines.length - 1].length;
    const scrollTop = textareaRef.current?.scrollTop || 0;
    const top = Math.max(24, Math.min((lineIdx + 1) * 21 + 12 - scrollTop, 180));
    const left = Math.max(12, Math.min(colIdx * 7.8 + 12, 420));
    return { top, left };
  }, [value, cursorPos]);

  return (
    <div
      onDragOver={handleDragOver}
      onDragLeave={() => setIsDragOver(false)}
      onDrop={handleDrop}
      className={`relative h-full w-full overflow-hidden bg-[var(--bg-code)] transition-shadow ${
        isDragOver ? 'ring-2 ring-inset ring-sky-500/70' : ''
      }`}
    >
      {/* Syntax Highlight Mirror Layer */}
      <pre
        ref={preRef}
        aria-hidden="true"
        className="ops-sql-layer ops-sql-mirror pointer-events-none absolute inset-0 text-[var(--text-primary)]"
      >
        {highlightedNodes}
      </pre>

      {/* Transparent Input Layer */}
      <textarea
        ref={textareaRef}
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
          setCursorPos(e.target.selectionStart);
          setAcOpen(true);
          reportSelection(e.currentTarget);
        }}
        onSelect={(e) => {
          reportSelection(e.currentTarget);
        }}
        onMouseUp={(e) => {
          reportSelection(e.currentTarget);
        }}
        onClick={(e) => {
          setCursorPos(e.currentTarget.selectionStart);
          setAcOpen(false);
          reportSelection(e.currentTarget);
        }}
        onKeyUp={(e) => {
          if (!['ArrowDown', 'ArrowUp', 'Enter', 'Tab', 'Escape'].includes(e.key)) {
            setCursorPos(e.currentTarget.selectionStart);
          }
          reportSelection(e.currentTarget);
        }}
        onKeyDown={handleKeyDown}
        onScroll={syncScroll}
        onBlur={() => {
          window.setTimeout(() => setAcOpen(false), 150);
        }}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        placeholder={placeholder}
        className="ops-sql-layer ops-sql-textarea relative z-10 block h-full w-full resize-none bg-transparent text-transparent caret-[var(--text-primary)] outline-none selection:bg-sky-500/30 selection:text-transparent placeholder:text-[var(--text-faint)]"
      />

      {/* Drop Hint Overlay */}
      {isDragOver && (
        <div className="pointer-events-none absolute inset-0 z-20 flex items-center justify-center bg-sky-500/10">
          <span className="rounded-lg border border-sky-500/40 bg-[var(--bg-surface)] px-3 py-1.5 text-xs font-medium text-sky-400 shadow-lg">
            {dropHint || 'Drop to insert table name'}
          </span>
        </div>
      )}

      {/* Lightweight Autocomplete Dropdown */}
      {acOpen && suggestions.length > 0 && (
        <div
          style={{ top: popupPos.top, left: popupPos.left }}
          className="ops-card absolute z-30 w-72 overflow-hidden rounded-lg border border-[var(--border-strong)] py-1 shadow-xl"
        >
          {suggestions.map((s, idx) => (
            <button
              type="button"
              key={`${s.kind}-${s.label}-${idx}`}
              onMouseDown={(e) => {
                e.preventDefault();
                applySuggestion(s);
              }}
              className={`flex w-full items-center justify-between gap-2 px-2.5 py-1 text-left text-xs ${
                idx === acIdx ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]' : 'text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'
              }`}
            >
              <span className="flex min-w-0 items-center gap-1.5">
                <span
                  className={`w-7 shrink-0 rounded px-1 py-0.5 text-center font-mono text-[9px] font-bold uppercase ${
                    s.kind === 'column'
                      ? 'bg-cyan-500/15 text-cyan-400'
                      : s.kind === 'table'
                        ? 'bg-emerald-500/15 text-emerald-400'
                        : 'bg-sky-500/15 text-sky-400'
                  }`}
                >
                  {s.kind === 'column' ? 'COL' : s.kind === 'table' ? 'TBL' : 'KW'}
                </span>
                <span className="truncate font-mono">{s.label}</span>
              </span>
              {s.detail && <span className="truncate font-mono text-[10px] text-[var(--text-muted)]">{s.detail}</span>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
};
