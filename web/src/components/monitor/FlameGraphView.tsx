import React, { useMemo, useRef, useState } from 'react';
import { Download, Flame, RotateCcw, Search, Sparkles, X } from 'lucide-react';
import { useI18n } from '../../i18n';
import type { FlameHotspot, FoldedStack } from '../../types';

interface Props {
  title: string;
  stacks: FoldedStack[];
  totalSamples: number;
  hotspots?: FlameHotspot[];
  onAskAIWithHotspots?: () => void;
}

interface TrieNode {
  id: string;
  name: string;
  depth: number;
  total: number;
  self: number;
  xStart: number; // in samples
  children: TrieNode[];
}

interface LayoutRect {
  node: TrieNode;
  xPct: number;
  wPct: number;
  dimmed: boolean;
  matched: boolean;
}

function hashStr(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function frameColor(name: string, matched: boolean, dimmed: boolean): string {
  if (matched) return '#a855f7';
  const h = hashStr(name);
  let fill: string;
  if (name === 'all') {
    fill = '#475569';
  } else if (name.endsWith('_[k]')) {
    // Kernel frames: warm coral-red
    const l = 48 + (h % 14);
    fill = `hsl(${4 + (h % 14)}, 76%, ${l}%)`;
  } else if (
    name.startsWith('java.') ||
    name.startsWith('javax.') ||
    name.startsWith('sun.') ||
    name.startsWith('jdk.') ||
    name.startsWith('com.') ||
    name.startsWith('org.')
  ) {
    // Java / JVM frames: warm emerald-teal
    const l = 38 + (h % 14);
    fill = `hsl(${152 + (h % 24)}, 62%, ${l}%)`;
  } else {
    // User / native / Go / Python: classic flame amber-orange
    const hue = 18 + (h % 28);
    const sat = 78 + (h % 14);
    const light = 46 + (h % 14);
    fill = `hsl(${hue}, ${sat}%, ${light}%)`;
  }
  return dimmed ? fill : fill;
}

function buildFlameTrie(stacks: FoldedStack[]): { root: TrieNode; maxDepth: number } {
  const root: TrieNode = {
    id: 'root',
    name: 'all',
    depth: 0,
    total: 0,
    self: 0,
    xStart: 0,
    children: [],
  };
  const childMaps = new Map<TrieNode, Map<string, TrieNode>>();
  let maxDepth = 0;

  for (const s of stacks) {
    if (!s.stack || s.samples <= 0) continue;
    const frames = s.stack.split(';').filter(Boolean);
    if (frames.length === 0) continue;
    root.total += s.samples;
    let cur = root;
    for (let i = 0; i < frames.length; i++) {
      const f = frames[i];
      let map = childMaps.get(cur);
      if (!map) {
        map = new Map<string, TrieNode>();
        childMaps.set(cur, map);
      }
      let next = map.get(f);
      if (!next) {
        next = {
          id: `${cur.id}/${i}:${f}`,
          name: f,
          depth: i + 1,
          total: 0,
          self: 0,
          xStart: 0,
          children: [],
        };
        map.set(f, next);
        cur.children.push(next);
      }
      next.total += s.samples;
      if (i === frames.length - 1) {
        next.self += s.samples;
      }
      if (next.depth > maxDepth) maxDepth = next.depth;
      cur = next;
    }
  }

  // Sort children alphabetically for clean, stable Brendan Gregg flame layout and assign xStart
  const assignOffsets = (node: TrieNode, start: number) => {
    node.xStart = start;
    node.children.sort((a, b) => a.name.localeCompare(b.name));
    let cursor = start;
    for (const ch of node.children) {
      assignOffsets(ch, cursor);
      cursor += ch.total;
    }
  };
  assignOffsets(root, 0);

  return { root, maxDepth };
}

export const FlameGraphView: React.FC<Props> = ({
  title,
  stacks,
  totalSamples,
  hotspots,
  onAskAIWithHotspots,
}) => {
  const { L } = useI18n();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [zoomNodeId, setZoomNodeId] = useState<string>('root');
  const [searchText, setSearchText] = useState('');
  const [hovered, setHovered] = useState<TrieNode | null>(null);

  const { root, maxDepth, nodeById } = useMemo(() => {
    const built = buildFlameTrie(stacks);
    const map = new Map<string, TrieNode>();
    const walk = (n: TrieNode) => {
      map.set(n.id, n);
      for (const ch of n.children) walk(ch);
    };
    walk(built.root);
    return { ...built, nodeById: map };
  }, [stacks]);

  const zoomNode = nodeById.get(zoomNodeId) || root;

  const searchRe = useMemo(() => {
    const q = searchText.trim();
    if (!q) return null;
    try {
      return new RegExp(q, 'i');
    } catch {
      return new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
    }
  }, [searchText]);

  const { rects, matchedPct } = useMemo(() => {
    const out: LayoutRect[] = [];
    const baseTotal = Math.max(1, zoomNode.total);
    const zoomStart = zoomNode.xStart;
    const zoomEnd = zoomNode.xStart + zoomNode.total;

    let matchedSamples = 0;

    const walk = (n: TrieNode, ancestorMatched: boolean) => {
      const nEnd = n.xStart + n.total;
      const isMatch = !!searchRe && n.depth > 0 && searchRe.test(n.name);
      if (isMatch && !ancestorMatched && n.xStart >= zoomStart && nEnd <= zoomEnd) {
        matchedSamples += n.total;
      }

      // Check overlap with zoomed window
      const isAncestor = n.depth < zoomNode.depth && n.xStart <= zoomStart && nEnd >= zoomEnd;
      const isWithin = n.depth >= zoomNode.depth && n.xStart >= zoomStart && nEnd <= zoomEnd;

      if (isAncestor) {
        out.push({
          node: n,
          xPct: 0,
          wPct: 100,
          dimmed: true,
          matched: isMatch,
        });
      } else if (isWithin) {
        const xPct = ((n.xStart - zoomStart) / baseTotal) * 100;
        const wPct = (n.total / baseTotal) * 100;
        // Skip ultra-thin fragments (< 0.25%) to keep SVG crisp and fast
        if (wPct >= 0.25) {
          out.push({
            node: n,
            xPct,
            wPct,
            dimmed: false,
            matched: isMatch,
          });
        }
      }

      for (const ch of n.children) {
        const chEnd = ch.xStart + ch.total;
        if (chEnd > zoomStart && ch.xStart < zoomEnd) {
          walk(ch, ancestorMatched || isMatch);
        }
      }
    };

    walk(root, false);
    return {
      rects: out,
      matchedPct: searchRe ? (matchedSamples * 100) / baseTotal : 0,
    };
  }, [root, zoomNode, searchRe]);

  const rowHeight = 20;
  const effectiveDepth = Math.min(maxDepth, 48);
  const svgHeight = Math.max(120, (effectiveDepth + 1) * rowHeight + 16);

  const exportSVG = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgRef.current);
    const blob = new Blob([raw], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `webops-flamegraph-${Date.now()}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (stacks.length === 0 || root.total === 0) {
    return (
      <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-6 text-center text-[12.5px] text-[var(--text-muted)]">
        {L('未采集到可用于绘制火焰图的有效调用栈样本。', 'No stack samples available to render flame graph.')}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <Flame className="h-4 w-4 text-orange-400" />
          <span className="font-semibold text-[var(--text-primary)]">{title}</span>
          <span className="rounded bg-[var(--bg-surface-subtle)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-muted)]">
            {totalSamples.toLocaleString()} {L('样本', 'samples')} · {stacks.length} {L('栈路径', 'stacks')}
          </span>
          {zoomNode.id !== 'root' && (
            <button
              type="button"
              onClick={() => setZoomNodeId('root')}
              className="flex items-center gap-1 rounded-md border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-[11.5px] font-medium text-sky-400 hover:bg-sky-500/25"
            >
              <RotateCcw className="h-3 w-3" />
              {L('重置缩放', 'Reset Zoom')} ({((zoomNode.total * 100) / Math.max(1, root.total)).toFixed(1)}%)
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
            <input
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder={L('搜索函数名 / 正则高亮...', 'Highlight function / regex...')}
              className="ops-input w-48 rounded-lg py-1 pl-7 pr-6 font-mono text-[11.5px]"
            />
            {searchText && (
              <button
                type="button"
                onClick={() => setSearchText('')}
                className="absolute right-1.5 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>
          {searchRe && (
            <span className="rounded bg-purple-500/20 px-2 py-1 font-mono text-[11px] font-semibold text-purple-300">
              Matched: {matchedPct.toFixed(1)}%
            </span>
          )}
          <button
            type="button"
            onClick={exportSVG}
            className="flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11.5px] text-[var(--text-secondary)] hover:border-sky-500/40"
          >
            <Download className="h-3.5 w-3.5" />
            SVG
          </button>
          {onAskAIWithHotspots && (
            <button
              type="button"
              onClick={onAskAIWithHotspots}
              className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--accent-text)]"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {L('AI 分析火焰图', 'AI Analyze Flame')}
            </button>
          )}
        </div>
      </div>

      {/* Top Hotspots Quick Chips */}
      {hotspots && hotspots.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="font-medium text-[var(--text-muted)]">{L('热点函数 (Self%):', 'Top Self%:')}</span>
          {hotspots.slice(0, 6).map((h) => (
            <button
              key={h.frame}
              type="button"
              onClick={() => setSearchText(h.frame)}
              title={`${h.frame} — Self ${h.selfPct}% / Total ${h.totalPct}%`}
              className="inline-flex max-w-[230px] items-center gap-1 rounded border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-0.5 font-mono text-[10.5px] text-[var(--text-secondary)] hover:border-orange-500/50 hover:text-orange-400"
            >
              <span className="shrink-0 font-semibold text-orange-400">{h.selfPct.toFixed(1)}%</span>
              <span className="truncate">{h.frame}</span>
            </button>
          ))}
        </div>
      )}

      {/* Interactive Hover Status Bar */}
      <div className="flex min-h-[26px] items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1 font-mono text-[11.5px]">
        {hovered ? (
          <>
            <span className="min-w-0 flex-1 truncate text-[var(--text-primary)]" title={hovered.name}>
              {hovered.name}
            </span>
            <span className="shrink-0 text-[var(--text-secondary)]">
              Total: <strong className="text-orange-400">{((hovered.total * 100) / Math.max(1, root.total)).toFixed(2)}%</strong> ({hovered.total})
              {' · '}
              Self: <strong className="text-sky-400">{((hovered.self * 100) / Math.max(1, root.total)).toFixed(2)}%</strong> ({hovered.self})
            </span>
          </>
        ) : (
          <span className="font-sans text-[var(--text-muted)]">
            {L(
              '悬停任意色块查看函数耗时占比；点击色块放大该调用栈（橙=用户态 / 绿=Java / 红=内核态 / 紫=搜索命中）',
              'Hover any frame for Total%/Self%; click to zoom into a call stack (orange=user, green=Java, red=kernel, purple=search match)'
            )}
          </span>
        )}
      </div>

      {/* Interactive SVG Flame Graph */}
      <div className="max-h-[440px] overflow-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-code)] p-2">
        <svg
          ref={svgRef}
          width="100%"
          height={svgHeight}
          viewBox={`0 0 1000 ${svgHeight}`}
          preserveAspectRatio="none"
          className="block w-full select-none"
        >
          {rects.map(({ node, xPct, wPct, dimmed, matched }) => {
            if (node.depth > effectiveDepth) return null;
            const x = (xPct / 100) * 1000;
            const w = Math.max(1, (wPct / 100) * 1000 - 0.8);
            const y = svgHeight - (node.depth + 1) * rowHeight - 4;
            const fill = frameColor(node.name, matched, dimmed);
            const maxChars = Math.floor(w / 6.2);
            const label =
              maxChars >= 4
                ? node.name.length > maxChars
                  ? node.name.slice(0, maxChars - 1) + '…'
                  : node.name
                : '';

            return (
              <g
                key={node.id}
                onClick={() => setZoomNodeId(node.id)}
                onMouseEnter={() => setHovered(node)}
                onMouseLeave={() => setHovered(null)}
                style={{ cursor: 'pointer', opacity: dimmed ? 0.42 : 0.96 }}
              >
                <rect
                  x={x}
                  y={y}
                  width={w}
                  height={rowHeight - 1.5}
                  rx={2}
                  fill={fill}
                  stroke="rgba(15,23,42,0.45)"
                  strokeWidth={0.6}
                />
                {label && (
                  <text
                    x={x + 4}
                    y={y + 13.5}
                    fill="#ffffff"
                    fontSize={11}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                    style={{ pointerEvents: 'none', textShadow: '0 1px 1px rgba(0,0,0,0.55)' }}
                  >
                    {label}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
