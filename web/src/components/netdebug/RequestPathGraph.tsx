import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Container,
  ExternalLink,
  Filter,
  Loader2,
  Minus,
  Plus,
  RotateCcw,
  Search,
  Sparkles,
  X,
  XCircle,
} from 'lucide-react';
import { useI18n } from '../../i18n';
import type { CapturePathGraph, PathGraphContainerInfo, PathGraphEdge, PathGraphNode } from '../../types';
import { formatBytes } from '../../utils/format';

interface Props {
  graph: CapturePathGraph | null;
  hostId?: string;
  appliedDisplayFilter?: string;
  loading: boolean;
  isLiveRunning?: boolean;
  onJumpToPackets: (displayFilter: string) => void;
  onAskAI?: (summary: string) => void;
  aiSummaryGetterRef?: React.MutableRefObject<(() => string | null) | null>;
}

type StatusFilter = 'all' | 'problems' | 'error';

const NODE_W = 204;
const NODE_H = 70;
const ROW_GAP = 18;
const PAD_X = 18;
const PAD_Y = 40;

const ZONE_META: Record<string, { zh: string; en: string; badgeBg: string; badgeText: string }> = {
  local: { zh: '本机', en: 'LOCAL', badgeBg: 'rgba(14,165,233,0.18)', badgeText: '#38bdf8' },
  gateway: { zh: '网桥', en: 'GW', badgeBg: 'rgba(6,182,212,0.18)', badgeText: '#22d3ee' },
  docker: { zh: '容器', en: 'DOCKER', badgeBg: 'rgba(99,102,241,0.22)', badgeText: '#818cf8' },
  lan: { zh: '内网', en: 'LAN', badgeBg: 'rgba(16,185,129,0.16)', badgeText: '#34d399' },
  external: { zh: '公网', en: 'EXT', badgeBg: 'rgba(245,158,11,0.16)', badgeText: '#fbbf24' },
};

function shortIssueTag(edge: PathGraphEdge, isZh: boolean): string {
  if (!edge.issues || edge.issues.length === 0) {
    if (edge.nat?.type === 'dnat') {
      const hp = edge.nat.hostPort;
      const tp = edge.nat.targetPort;
      if (edge.target === edge.nat.viaHostIp) {
        return hp ? `:${hp} → DNAT` : 'DNAT';
      }
      if (hp && tp) return `DNAT :${hp}→:${tp}`;
      if (tp) return `DNAT :${tp}`;
      return 'DNAT';
    }
    if (edge.nat?.type === 'snat') {
      const tp = edge.nat.targetPort || edge.targetPorts?.[0];
      return tp ? `SNAT :${tp}` : 'SNAT';
    }
    const proto = edge.protocols?.[0] || 'IP';
    const port = edge.targetPorts?.[0];
    return port ? `:${port} ${proto}` : proto;
  }
  const top = edge.issues[0];
  const labelMap: Record<string, [string, string]> = {
    syn_no_reply: ['SYN无响应', 'SYN No Reply'],
    tcp_rst: ['RST重置', 'TCP RST'],
    tcp_retrans: ['重传', 'Retrans'],
    zero_window: ['零窗口', 'ZeroWin'],
    out_of_order: ['乱序', 'OOO'],
    high_rtt: ['高延迟', 'High RTT'],
    http_5xx: ['HTTP 5xx', 'HTTP 5xx'],
    http_4xx: ['HTTP 4xx', 'HTTP 4xx'],
    dns_error: ['DNS失败', 'DNS Err'],
    icmp_error: ['ICMP不可达', 'ICMP Err'],
    tls_alert: ['TLS告警', 'TLS Alert'],
    sip_error: ['SIP错误', 'SIP Err'],
    db_error: ['DB错误', 'DB Err'],
  };
  const pair = labelMap[top.code];
  const base = pair ? (isZh ? pair[0] : pair[1]) : isZh ? top.titleZh : top.titleEn;
  const suffix = top.count > 1 ? ` ×${top.count}` : '';
  const extra = edge.issues.length > 1 ? ` +${edge.issues.length - 1}` : '';
  return `${base}${suffix}${extra}`;
}

function truncateText(s: string, maxLen: number): string {
  if (!s || s.length <= maxLen) return s;
  return s.slice(0, Math.max(1, maxLen - 1)) + '…';
}

export const RequestPathGraph: React.FC<Props> = ({
  graph,
  hostId,
  appliedDisplayFilter,
  loading,
  isLiveRunning,
  onJumpToPackets,
  onAskAI,
  aiSummaryGetterRef,
}) => {
  const { locale, L } = useI18n();
  const navigate = useNavigate();
  const isZh = locale !== 'en';

  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [searchText, setSearchText] = useState('');
  const [foldDnat, setFoldDnat] = useState(true);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const [canvasWidth, setCanvasWidth] = useState(0);

  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth;
      if (w > 0) setCanvasWidth(w);
    };
    update();
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(update);
      ro.observe(el);
      return () => ro.disconnect();
    }
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);

  const effectiveHostId = graph?.hostId || hostId || '';

  const openDockerContainer = (containerNameOrId: string) => {
    if (!effectiveHostId || !containerNameOrId) return;
    const params = new URLSearchParams();
    params.set('hostId', effectiveHostId);
    params.set('container', containerNameOrId);
    navigate(`/docker?${params.toString()}`);
  };

  const openConntrack = (filterVal: string, preferDockerOnly: boolean) => {
    if (!effectiveHostId) return;
    const params = new URLSearchParams();
    params.set('hostId', effectiveHostId);
    params.set('tab', 'conntrack');
    if (filterVal.trim()) params.set('filter', filterVal.trim());
    params.set('dockerOnly', preferDockerOnly ? '1' : '0');
    navigate(`/network?${params.toString()}`);
  };

  const hasDnatEdges = useMemo(() => {
    if (!graph) return false;
    return graph.edges.some(
      (e) =>
        e.nat?.type === 'dnat' &&
        e.nat.viaHostIp &&
        e.source !== e.nat.viaHostIp &&
        e.target !== e.nat.viaHostIp
    );
  }, [graph]);

  // Fold post-DNAT Client->Container edges cleanly through viaHostIp (Client -> Host -> Container)
  // when foldDnat is ON so real NAT traversal is crystal clear without confusing bypass lines.
  const { effectiveEdges, foldedEdgeIdMap } = useMemo(() => {
    const idMap = new Map<string, string>();
    if (!graph) return { effectiveEdges: [] as PathGraphEdge[], foldedEdgeIdMap: idMap };
    if (!foldDnat) return { effectiveEdges: graph.edges, foldedEdgeIdMap: idMap };

    const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
    const kept = new Map<string, PathGraphEdge>();
    const postDnatToFold: PathGraphEdge[] = [];

    for (const e of graph.edges) {
      const via = e.nat?.type === 'dnat' ? e.nat.viaHostIp : '';
      if (via && e.source !== via && e.target !== via && nodeById.has(via)) {
        postDnatToFold.push(e);
      } else {
        kept.set(e.id, { ...e, nat: e.nat ? { ...e.nat } : undefined, issues: e.issues ? [...e.issues] : undefined });
      }
    }

    for (const pe of postDnatToFold) {
      const via = pe.nat!.viaHostIp!;
      const hostEdgeId = `${via}->${pe.target}`;
      idMap.set(pe.id, hostEdgeId);
      const existing = kept.get(hostEdgeId);
      const srcName = pe.sourceContainer ? `${pe.sourceContainer.name}(${pe.source})` : pe.source;
      if (existing) {
        const origSources = Array.from(new Set([...(existing.nat?.origSources || []), srcName]));
        existing.nat = {
          type: 'dnat',
          viaHostIp: via,
          hostPort: pe.nat?.hostPort || existing.nat?.hostPort,
          targetPort: pe.nat?.targetPort || existing.nat?.targetPort || existing.targetPorts?.[0],
          targetIp: pe.target,
          targetName: pe.targetContainer?.name || existing.targetContainer?.name || '',
          origSources,
        };
        if (pe.status === 'error') existing.status = 'error';
        else if (pe.status === 'warn' && existing.status === 'ok') existing.status = 'warn';
        if (pe.issues && pe.issues.length > 0) {
          existing.issues = [...(existing.issues || []), ...pe.issues];
        }
        existing.packets += pe.packets;
        existing.bytes += pe.bytes;
        existing.retransCount = (existing.retransCount || 0) + (pe.retransCount || 0);
        existing.outOfOrderCount = (existing.outOfOrderCount || 0) + (pe.outOfOrderCount || 0);
        existing.rstCount = (existing.rstCount || 0) + (pe.rstCount || 0);
        existing.unansweredSyns = (existing.unansweredSyns || 0) + (pe.unansweredSyns || 0);
      } else {
        const hostNode = nodeById.get(via);
        kept.set(hostEdgeId, {
          ...pe,
          id: hostEdgeId,
          source: via,
          sourceContainer: hostNode?.container,
          nat: {
            type: 'dnat',
            viaHostIp: via,
            hostPort: pe.nat?.hostPort,
            targetPort: pe.nat?.targetPort || pe.targetPorts?.[0],
            targetIp: pe.target,
            targetName: pe.targetContainer?.name || '',
            origSources: [srcName],
          },
        });
      }
    }

    return { effectiveEdges: Array.from(kept.values()), foldedEdgeIdMap: idMap };
  }, [graph, foldDnat]);

  // Filter edges & participating nodes (also matches Docker container name / image / network / NAT)
  const { visibleNodes, visibleEdges } = useMemo(() => {
    if (!graph) return { visibleNodes: [] as PathGraphNode[], visibleEdges: [] as PathGraphEdge[] };
    const q = searchText.trim().toLowerCase();
    const edges = effectiveEdges.filter((e) => {
      if (statusFilter === 'problems' && e.status === 'ok') return false;
      if (statusFilter === 'error' && e.status !== 'error') return false;
      if (q) {
        const hay = [
          e.source,
          e.target,
          e.sourceContainer?.name,
          e.sourceContainer?.image,
          e.sourceContainer?.network,
          e.targetContainer?.name,
          e.targetContainer?.image,
          e.targetContainer?.network,
          e.nat?.type,
          e.nat?.bridgeNetwork,
          ...(e.nat?.origSources || []),
          ...(e.protocols || []),
          ...(e.targetPorts || []).map(String),
          ...(e.issues || []).map((i) => `${i.code} ${i.titleZh} ${i.titleEn}`),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const nodeSet = new Set<string>();
    for (const e of edges) {
      nodeSet.add(e.source);
      nodeSet.add(e.target);
    }
    const nodes = graph.nodes.filter((n) => nodeSet.has(n.id));
    return { visibleNodes: nodes, visibleEdges: edges };
  }, [graph, effectiveEdges, statusFilter, searchText]);

  // Deterministic static left-to-right column layout (Clients -> Hubs/Local -> Servers)
  const layout = useMemo(() => {
    const clients: PathGraphNode[] = [];
    const hubs: PathGraphNode[] = [];
    const servers: PathGraphNode[] = [];

    for (const n of visibleNodes) {
      if (n.role === 'hub') hubs.push(n);
      else if (n.role === 'client') clients.push(n);
      else servers.push(n);
    }

    // Sort Clients & Targets by zone: External (public) -> LAN (intranet) -> Docker (container) -> Bridge GW -> Local
    const zoneOrder = (zone: string) => {
      switch (zone) {
        case 'external':
          return 0;
        case 'lan':
          return 1;
        case 'docker':
          return 2;
        case 'gateway':
          return 3;
        case 'local':
          return 4;
        default:
          return 5;
      }
    };
    const statusOrder = (st: string) => (st === 'error' ? 0 : st === 'warn' ? 1 : 2);
    const baseCompare = (a: PathGraphNode, b: PathGraphNode) => {
      const sa = statusOrder(a.status);
      const sb = statusOrder(b.status);
      if (sa !== sb) return sa - sb;
      const ta = a.inPackets + a.outPackets;
      const tb = b.inPackets + b.outPackets;
      if (ta !== tb) return tb - ta;
      return a.id.localeCompare(b.id);
    };
    const zoneCompare = (a: PathGraphNode, b: PathGraphNode) => {
      const za = zoneOrder(a.zone);
      const zb = zoneOrder(b.zone);
      if (za !== zb) return za - zb;
      return baseCompare(a, b);
    };

    clients.sort(zoneCompare);
    hubs.sort(baseCompare);
    servers.sort(zoneCompare);

    // Sugiyama barycenter ordering (3 sweeps) to minimize edge crossings across columns
    // while strictly preserving zone order (External -> LAN -> Docker -> Gateway -> Local) on both Clients and Targets.
    const adj = new Map<string, Array<{ peer: string; weight: number }>>();
    const addAdj = (u: string, v: string, w: number) => {
      let arr = adj.get(u);
      if (!arr) {
        arr = [];
        adj.set(u, arr);
      }
      arr.push({ peer: v, weight: w });
    };
    for (const e of visibleEdges) {
      const w = Math.max(1, Math.log2(e.packets + 2));
      addAdj(e.source, e.target, w);
      addAdj(e.target, e.source, w);
    }

    const columns: { key: string; titleZh: string; titleEn: string; items: PathGraphNode[] }[] = [];
    if (clients.length > 0) {
      columns.push({ key: 'clients', titleZh: '发起端 / 客户端', titleEn: 'Clients / Sources', items: clients });
    }
    if (hubs.length > 0) {
      columns.push({ key: 'hubs', titleZh: '枢纽 / 中继 / 本机', titleEn: 'Hubs / Local / Relays', items: hubs });
    }
    if (servers.length > 0) {
      columns.push({ key: 'servers', titleZh: '目标端 / 服务端', titleEn: 'Targets / Services', items: servers });
    }

    const buildNormRanks = () => {
      const m = new Map<string, { col: number; rank: number }>();
      columns.forEach((col, ci) => {
        const len = Math.max(1, col.items.length);
        col.items.forEach((n, idx) => {
          m.set(n.id, { col: ci, rank: (idx + 0.5) / len });
        });
      });
      return m;
    };

    const barycenter = (
      nodeId: string,
      ranks: Map<string, { col: number; rank: number }>,
      targetColFilter: (peerCol: number) => boolean,
      fallback: number
    ) => {
      const peers = adj.get(nodeId);
      if (!peers || peers.length === 0) return fallback;
      let sum = 0;
      let wSum = 0;
      for (const { peer, weight } of peers) {
        const info = ranks.get(peer);
        if (!info || !targetColFilter(info.col)) continue;
        sum += info.rank * weight;
        wSum += weight;
      }
      return wSum > 0 ? sum / wSum : fallback;
    };

    const isZoneGroupedCol = (key: string) => key === 'clients' || key === 'servers';

    if (columns.length >= 2) {
      for (let pass = 0; pass < 3; pass++) {
        // Forward sweep: align each column to columns on its left (keeping Clients & Targets grouped by zone)
        for (let ci = 1; ci < columns.length; ci++) {
          const ranks = buildNormRanks();
          const col = columns[ci];
          const scores = new Map<string, number>();
          col.items.forEach((n, idx) => {
            const fallback = (idx + 0.5) / Math.max(1, col.items.length);
            scores.set(n.id, barycenter(n.id, ranks, (pc) => pc < ci, fallback));
          });
          col.items.sort((a, b) => {
            if (isZoneGroupedCol(col.key)) {
              const za = zoneOrder(a.zone);
              const zb = zoneOrder(b.zone);
              if (za !== zb) return za - zb;
            }
            const da = scores.get(a.id) ?? 0.5;
            const db = scores.get(b.id) ?? 0.5;
            if (Math.abs(da - db) > 1e-4) return da - db;
            return baseCompare(a, b);
          });
        }

        // Backward sweep: align middle/left columns to neighbors (keeping Clients & Targets grouped by zone)
        for (let ci = columns.length - 2; ci >= 0; ci--) {
          const ranks = buildNormRanks();
          const col = columns[ci];
          const scores = new Map<string, number>();
          col.items.forEach((n, idx) => {
            const fallback = (idx + 0.5) / Math.max(1, col.items.length);
            const filterFn = ci === 0 ? (pc: number) => pc > ci : (pc: number) => pc !== ci;
            scores.set(n.id, barycenter(n.id, ranks, filterFn, fallback));
          });
          col.items.sort((a, b) => {
            if (isZoneGroupedCol(col.key)) {
              const za = zoneOrder(a.zone);
              const zb = zoneOrder(b.zone);
              if (za !== zb) return za - zb;
            }
            const da = scores.get(a.id) ?? 0.5;
            const db = scores.get(b.id) ?? 0.5;
            if (Math.abs(da - db) > 1e-4) return da - db;
            return baseCompare(a, b);
          });
        }
      }
    }

    // Exact adjacent-swap crossing minimization (respects zone order on both Clients & Targets)
    if (columns.length >= 2) {
      const countTotalCrossings = () => {
        const posOf = new Map<string, { col: number; row: number }>();
        columns.forEach((col, ci) => {
          col.items.forEach((n, ri) => posOf.set(n.id, { col: ci, row: ri }));
        });
        let crossings = 0;
        const interEdges: Array<{ c1: number; r1: number; c2: number; r2: number }> = [];
        for (const e of visibleEdges) {
          const a = posOf.get(e.source);
          const b = posOf.get(e.target);
          if (!a || !b || a.col === b.col) continue;
          if (a.col < b.col) interEdges.push({ c1: a.col, r1: a.row, c2: b.col, r2: b.row });
          else interEdges.push({ c1: b.col, r1: b.row, c2: a.col, r2: a.row });
        }
        for (let i = 0; i < interEdges.length; i++) {
          const e1 = interEdges[i];
          for (let j = i + 1; j < interEdges.length; j++) {
            const e2 = interEdges[j];
            if (e1.c1 === e2.c1 && e1.c2 === e2.c2) {
              if ((e1.r1 - e2.r1) * (e1.r2 - e2.r2) < 0) crossings++;
            }
          }
        }
        return crossings;
      };

      let bestCross = countTotalCrossings();
      for (let round = 0; round < 4 && bestCross > 0; round++) {
        let improved = false;
        for (let ci = 0; ci < columns.length; ci++) {
          const col = columns[ci];
          for (let i = 0; i < col.items.length - 1; i++) {
            if (isZoneGroupedCol(col.key) && zoneOrder(col.items[i].zone) !== zoneOrder(col.items[i + 1].zone)) {
              continue;
            }
            const tmp = col.items[i];
            col.items[i] = col.items[i + 1];
            col.items[i + 1] = tmp;
            const c = countTotalCrossings();
            if (c < bestCross) {
              bestCross = c;
              improved = true;
            } else {
              col.items[i + 1] = col.items[i];
              col.items[i] = tmp;
            }
          }
        }
        if (!improved) break;
      }
    }

    const positions = new Map<string, { x: number; y: number; colIdx: number }>();
    let maxRows = 1;
    for (const col of columns) {
      if (col.items.length > maxRows) maxRows = col.items.length;
    }

    const colGap = columns.length >= 3 ? 172 : 210;
    const baseContentH = maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP;
    const colXs: number[] = [];

    // Pre-detect skip-column edges (e.g. Col 0 -> Col 2 bypassing Col 1 Hubs) so we reserve clean top/bottom lanes
    const nodeColMap = new Map<string, number>();
    const nodeRowMap = new Map<string, number>();
    columns.forEach((col, ci) => {
      col.items.forEach((n, ri) => {
        nodeColMap.set(n.id, ci);
        nodeRowMap.set(n.id, ri);
      });
    });

    const topSkipEdgeIds: string[] = [];
    const botSkipEdgeIds: string[] = [];
    for (const e of visibleEdges) {
      const sc = nodeColMap.get(e.source);
      const tc = nodeColMap.get(e.target);
      if (sc === undefined || tc === undefined || Math.abs(sc - tc) <= 1) continue;
      const sr = (nodeRowMap.get(e.source) ?? 0) / Math.max(1, columns[sc].items.length - 1 || 1);
      const tr = (nodeRowMap.get(e.target) ?? 0) / Math.max(1, columns[tc].items.length - 1 || 1);
      if ((sr + tr) / 2 <= 0.5) topSkipEdgeIds.push(e.id);
      else botSkipEdgeIds.push(e.id);
    }

    // Sort skip-lane edges strictly by source row ascending so outer/inner skip lanes NEVER cross each other
    const srcRowOfEdge = (edgeId: string) => {
      const ed = visibleEdges.find((x) => x.id === edgeId);
      return ed ? (nodeRowMap.get(ed.source) ?? 0) : 0;
    };
    topSkipEdgeIds.sort((a, b) => srcRowOfEdge(a) - srcRowOfEdge(b));
    botSkipEdgeIds.sort((a, b) => srcRowOfEdge(a) - srcRowOfEdge(b));

    const topSkipPad = topSkipEdgeIds.length > 0 ? topSkipEdgeIds.length * 24 + 14 : 0;
    const botSkipPad = botSkipEdgeIds.length > 0 ? botSkipEdgeIds.length * 24 + 14 : 0;
    const topBaseY = PAD_Y + topSkipPad;
    const totalH = Math.max(260, topBaseY + baseContentH + PAD_Y + botSkipPad);

    columns.forEach((col, ci) => {
      const x = PAD_X + ci * (NODE_W + colGap);
      colXs.push(x);
      const colContentH = col.items.length * NODE_H + Math.max(0, col.items.length - 1) * ROW_GAP;
      const startY = topBaseY + Math.max(0, Math.floor((baseContentH - colContentH) / 2));
      col.items.forEach((node, ri) => {
        positions.set(node.id, {
          x,
          y: startY + ri * (NODE_H + ROW_GAP),
          colIdx: ci,
        });
      });
    });

    // Precompute skip-lane Y coordinates above and below the middle Hubs column
    const skipLaneY = new Map<string, number>();
    topSkipEdgeIds.forEach((id, idx) => {
      skipLaneY.set(id, PAD_Y + 10 + idx * 24);
    });
    botSkipEdgeIds.forEach((id, idx) => {
      skipLaneY.set(id, topBaseY + baseContentH + 18 + idx * 24);
    });

    // Assign ordered side-rail anchor ports on every node (sorted by connected peer/lane Y)
    // so edges NEVER pinch into a single center point and stay cleanly parallel without crossing!
    type PortRef = { edgeId: string; end: 'src' | 'dst'; sortY: number; isSkipTop: boolean; isSkipBot: boolean };
    const leftPorts = new Map<string, PortRef[]>();
    const rightPorts = new Map<string, PortRef[]>();
    const topSkipSet = new Set(topSkipEdgeIds);
    const botSkipSet = new Set(botSkipEdgeIds);

    const pushPort = (map: Map<string, PortRef[]>, nodeId: string, item: PortRef) => {
      let arr = map.get(nodeId);
      if (!arr) {
        arr = [];
        map.set(nodeId, arr);
      }
      arr.push(item);
    };

    for (const e of visibleEdges) {
      const sp = positions.get(e.source);
      const tp = positions.get(e.target);
      if (!sp || !tp) continue;
      const sCenterY = sp.y + NODE_H / 2;
      const tCenterY = tp.y + NODE_H / 2;
      const isSkipTop = topSkipSet.has(e.id);
      const isSkipBot = botSkipSet.has(e.id);
      const lane = skipLaneY.get(e.id);
      const srcSortY = lane !== undefined ? lane : tCenterY;
      const dstSortY = lane !== undefined ? lane : sCenterY;
      if (sp.colIdx === tp.colIdx) {
        pushPort(rightPorts, e.source, { edgeId: e.id, end: 'src', sortY: srcSortY, isSkipTop, isSkipBot });
        pushPort(rightPorts, e.target, { edgeId: e.id, end: 'dst', sortY: dstSortY, isSkipTop, isSkipBot });
      } else if (sp.colIdx < tp.colIdx) {
        pushPort(rightPorts, e.source, { edgeId: e.id, end: 'src', sortY: srcSortY, isSkipTop, isSkipBot });
        pushPort(leftPorts, e.target, { edgeId: e.id, end: 'dst', sortY: dstSortY, isSkipTop, isSkipBot });
      } else {
        pushPort(leftPorts, e.source, { edgeId: e.id, end: 'src', sortY: srcSortY, isSkipTop, isSkipBot });
        pushPort(rightPorts, e.target, { edgeId: e.id, end: 'dst', sortY: dstSortY, isSkipTop, isSkipBot });
      }
    }

    const portY = new Map<string, number>(); // key = `${edgeId}:src` or `${edgeId}:dst`
    const assignRail = (railMap: Map<string, PortRef[]>) => {
      railMap.forEach((list, nodeId) => {
        const np = positions.get(nodeId);
        if (!np) return;
        list.sort((a, b) => {
          const aSkip = a.isSkipTop ? -1 : a.isSkipBot ? 1 : 0;
          const bSkip = b.isSkipTop ? -1 : b.isSkipBot ? 1 : 0;
          if (aSkip !== bSkip) return aSkip - bSkip;
          if (a.sortY !== b.sortY) return a.sortY - b.sortY;
          return a.edgeId.localeCompare(b.edgeId);
        });
        const k = list.length;
        const pad = k >= 5 ? 8 : 13;
        const span = Math.max(0, NODE_H - pad * 2);
        list.forEach((p, idx) => {
          const y = k === 1 ? np.y + NODE_H / 2 : np.y + pad + (span * idx) / (k - 1);
          portY.set(`${p.edgeId}:${p.end}`, y);
        });
      });
    };
    assignRail(leftPorts);
    assignRail(rightPorts);

    // Reserve right-side arc space only when a same-column edge exists in the rightmost column
    const lastColIdx = Math.max(0, columns.length - 1);
    const hasRightMostArc = visibleEdges.some((e) => {
      const sp = positions.get(e.source);
      const tp = positions.get(e.target);
      return sp && tp && sp.colIdx === tp.colIdx && sp.colIdx === lastColIdx;
    });
    const extraRightPad = hasRightMostArc ? 110 : 0;

    const totalW = Math.max(
      540,
      PAD_X * 2 + Math.max(1, columns.length) * NODE_W + Math.max(0, columns.length - 1) * colGap + extraRightPad
    );

    const orderedEdges = [...visibleEdges].sort((a, b) => {
      const score = (e: PathGraphEdge) => {
        if (e.id === selectedEdgeId) return 100;
        if (selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)) return 50;
        if (e.status === 'error') return 30;
        if (e.status === 'warn') return 20;
        return 10;
      };
      return score(a) - score(b);
    });

    return { columns, colXs, positions, portY, skipLaneY, totalW, totalH, orderedEdges };
  }, [visibleNodes, visibleEdges, selectedEdgeId, selectedNodeId]);

  const selectedEdge = useMemo(
    () => (selectedEdgeId ? effectiveEdges.find((e) => e.id === selectedEdgeId) || null : null),
    [effectiveEdges, selectedEdgeId]
  );

  const selectedNode = useMemo(
    () => (selectedNodeId && graph ? graph.nodes.find((n) => n.id === selectedNodeId) || null : null),
    [graph, selectedNodeId]
  );

  const nodeConnectedEdges = useMemo(() => {
    if (!selectedNode || !graph) return [];
    return visibleEdges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [selectedNode, visibleEdges, graph]);

  const visibleFindings = useMemo(() => {
    if (!graph) return [];
    const edgeIds = new Set(visibleEdges.map((e) => e.id));
    return graph.findings.filter((f) => edgeIds.has(foldedEdgeIdMap.get(f.edgeId) || f.edgeId));
  }, [graph, visibleEdges, foldedEdgeIdMap]);

  const isGraphFiltered =
    statusFilter !== 'all' ||
    searchText.trim() !== '' ||
    Boolean(appliedDisplayFilter && appliedDisplayFilter.trim());

  const buildFilteredAISummary = (opts?: { forceEdge?: PathGraphEdge | null; forceNode?: PathGraphNode | null }): string | null => {
    if (!graph) return null;
    const focusEdge = opts?.forceEdge !== undefined ? opts.forceEdge : selectedEdge;
    const focusNode = opts?.forceNode !== undefined ? opts.forceNode : selectedNode;

    let scopeEdges = visibleEdges;
    let scopeLabel = isGraphFiltered ? 'filtered-paths' : 'all-paths';
    if (focusEdge) {
      scopeEdges = [focusEdge];
      scopeLabel = `selected-edge:${focusEdge.id}`;
    } else if (focusNode) {
      scopeEdges = visibleEdges.filter((e) => e.source === focusNode.id || e.target === focusNode.id);
      scopeLabel = `selected-node:${focusNode.container ? `${focusNode.container.name}(${focusNode.id})` : focusNode.id}`;
    }

    const scopeEdgeIds = new Set(scopeEdges.map((e) => e.id));
    const scopeFindings = graph.findings.filter((f) => scopeEdgeIds.has(foldedEdgeIdMap.get(f.edgeId) || f.edgeId));
    const scopeNodeIds = new Set<string>();
    for (const e of scopeEdges) {
      scopeNodeIds.add(e.source);
      scopeNodeIds.add(e.target);
    }

    return JSON.stringify(
      {
        host: graph.hostName || '',
        scope: scopeLabel,
        filters: {
          displayFilter: appliedDisplayFilter?.trim() || '',
          statusFilter,
          searchText: searchText.trim(),
        },
        filteredStats: {
          nodes: scopeNodeIds.size,
          edges: scopeEdges.length,
          errorEdges: scopeEdges.filter((e) => e.status === 'error').length,
          warnEdges: scopeEdges.filter((e) => e.status === 'warn').length,
          okEdges: scopeEdges.filter((e) => e.status === 'ok').length,
          findings: scopeFindings.length,
        },
        captureTotals: {
          totalPackets: graph.totalPackets,
          totalNodes: graph.totalNodes,
          totalEdges: graph.totalEdges,
          dockerNodes: graph.dockerNodes || 0,
        },
        localIpHint: graph.localIpHint,
        findings: scopeFindings.slice(0, 30),
        paths: scopeEdges.slice(0, 25).map((e) => ({
          path: `${e.sourceContainer ? `${e.sourceContainer.name}(${e.source})` : e.source} -> ${e.targetContainer ? `${e.targetContainer.name}(${e.target})` : e.target}`,
          status: e.status,
          nat: e.nat,
          protocols: e.protocols,
          ports: e.targetPorts,
          packets: e.packets,
          bytes: e.bytes,
          avgHandshakeMs: e.avgHandshakeMs,
          estHops: e.estHops,
          retransCount: e.retransCount || 0,
          retransPct: e.retransPct || 0,
          outOfOrderCount: e.outOfOrderCount || 0,
          outOfOrderPct: e.outOfOrderPct || 0,
          rstCount: e.rstCount || 0,
          unansweredSyns: e.unansweredSyns || 0,
          issues: e.issues?.map((i) => ({ code: i.code, severity: i.severity, count: i.count, detail: isZh ? i.detailZh : i.detailEn })),
        })),
      },
      null,
      2
    );
  };

  if (aiSummaryGetterRef) {
    aiSummaryGetterRef.current = () => buildFilteredAISummary();
  }

  if (loading) {
    return (
      <div className="ops-card flex flex-1 items-center justify-center gap-2 rounded-xl py-16 text-[13px] text-[var(--text-muted)]">
        <Loader2 className="h-4 w-4 animate-spin" />
        {L('正在解析数据包、匹配 Docker 容器并构建请求路径图...', 'Analyzing packets, matching Docker containers & building request path graph...')}
      </div>
    );
  }

  if (isLiveRunning && !graph) {
    return (
      <div className="ops-card flex flex-1 flex-col items-center justify-center gap-2 rounded-xl p-10 text-center">
        <p className="text-[14px] font-medium text-[var(--text-primary)]">
          {L('实时抓包进行中', 'Live Capture Running')}
        </p>
        <p className="max-w-md text-[13px] text-[var(--text-muted)]">
          {L(
            '停止抓包后将自动生成完整的请求路径图与异常路径诊断；也可以随时切换到左侧「数据包」查看实时报文流。',
            'Stop the live capture to generate the full request path graph and problem triage findings.'
          )}
        </p>
      </div>
    );
  }

  if (!graph || graph.totalEdges === 0) {
    return (
      <div className="ops-card flex flex-1 flex-col items-center justify-center gap-1.5 rounded-xl p-10 text-center">
        <p className="text-[14px] font-medium text-[var(--text-primary)]">
          {L('当前过滤条件下暂无 IP 通信路径', 'No IP request paths found for current filter')}
        </p>
        <p className="text-[12.5px] text-[var(--text-muted)]">
          {L('请确认抓包文件包含 IP/TCP/UDP/ICMP 报文，或清空上方 Display Filter 后重试。', 'Ensure the capture contains IP traffic or clear the Display Filter.')}
        </p>
      </div>
    );
  }

  const handleSelectEdge = (edgeId: string) => {
    const resolvedId = foldedEdgeIdMap.get(edgeId) || edgeId;
    setSelectedNodeId(null);
    setSelectedEdgeId((prev) => (prev === resolvedId ? null : resolvedId));
  };

  const handleSelectNode = (nodeId: string) => {
    setSelectedEdgeId(null);
    setSelectedNodeId((prev) => (prev === nodeId ? null : nodeId));
  };

  const handleTriggerAI = (opts?: { forceEdge?: PathGraphEdge | null; forceNode?: PathGraphNode | null }) => {
    if (!onAskAI || !graph) return;
    const summary = buildFilteredAISummary(opts);
    if (summary) onAskAI(summary);
  };

  const renderContainerCard = (roleLabel: string, ip: string, ctr: PathGraphContainerInfo) => (
    <div
      key={`${roleLabel}-${ip}-${ctr.name}`}
      className="rounded-lg border border-indigo-500/35 bg-indigo-500/8 p-2.5 text-[12px]"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <Container className="h-3.5 w-3.5 shrink-0 text-indigo-400" />
          <span className="truncate font-mono font-semibold text-[var(--text-primary)]" title={ctr.name}>
            {ctr.name}
          </span>
        </div>
        <span className="shrink-0 rounded bg-indigo-500/20 px-1.5 py-0.2 text-[10px] font-semibold text-indigo-600 dark:text-indigo-300">
          {roleLabel}
        </span>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
        <span>{ip}</span>
        {ctr.network && <span>· net: {ctr.network}</span>}
        {ctr.status && (
          <span className={ctr.status === 'running' ? 'text-emerald-500' : 'text-amber-500'}>
            · {ctr.status}
          </span>
        )}
      </div>
      {ctr.image && (
        <div className="mt-0.5 truncate font-mono text-[10.5px] text-[var(--text-muted)]" title={ctr.image}>
          {ctr.image}
        </div>
      )}
      {effectiveHostId && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => openDockerContainer(ctr.name || ctr.id || '')}
            className="flex items-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-[11px] font-medium text-indigo-600 hover:bg-indigo-500/25 dark:text-indigo-300"
          >
            <Container className="h-3 w-3" />
            {L('管理容器', 'Manage Container')}
            <ExternalLink className="h-2.5 w-2.5 opacity-70" />
          </button>
          <button
            type="button"
            onClick={() => openConntrack(ip, true)}
            className="flex items-center gap-1 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <Activity className="h-3 w-3 text-cyan-400" />
            {L('Conntrack 链路', 'Conntrack')}
          </button>
        </div>
      )}
    </div>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden">
      {/* Top Triage Summary & Filter Bar */}
      <div className="ops-card flex flex-wrap items-center justify-between gap-2 rounded-xl px-3.5 py-2">
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1 font-mono text-[var(--text-secondary)]">
            {L('节点', 'Nodes')}: <strong className="text-[var(--text-primary)]">{graph.totalNodes}</strong>
          </span>
          {(graph.dockerNodes || 0) > 0 && (
            <span className="flex items-center gap-1 rounded-md border border-indigo-500/35 bg-indigo-500/12 px-2 py-1 font-mono font-medium text-indigo-600 dark:text-indigo-300">
              <Container className="h-3.5 w-3.5" />
              {L('容器', 'Containers')}: {graph.dockerNodes}
            </span>
          )}
          <span className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1 font-mono text-[var(--text-secondary)]">
            {L('路径', 'Paths')}: <strong className="text-[var(--text-primary)]">{graph.totalEdges}</strong>
          </span>

          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'error' ? 'all' : 'error')}
            className={`flex items-center gap-1 rounded-md border px-2 py-1 font-mono font-medium transition-colors ${
              graph.errorEdges > 0
                ? 'border-rose-500/40 bg-rose-500/15 text-rose-500 dark:text-rose-300'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[var(--text-muted)]'
            } ${statusFilter === 'error' ? 'ring-1 ring-rose-500' : ''}`}
          >
            <XCircle className="h-3.5 w-3.5" />
            {L('异常路径', 'Errors')}: {graph.errorEdges}
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'problems' ? 'all' : 'problems')}
            className={`flex items-center gap-1 rounded-md border px-2 py-1 font-mono font-medium transition-colors ${
              graph.warnEdges > 0
                ? 'border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-300'
                : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[var(--text-muted)]'
            } ${statusFilter === 'problems' ? 'ring-1 ring-amber-500' : ''}`}
          >
            <AlertTriangle className="h-3.5 w-3.5" />
            {L('告警路径', 'Warnings')}: {graph.warnEdges}
          </button>

          <span className="flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-emerald-600 dark:text-emerald-300">
            <CheckCircle2 className="h-3.5 w-3.5" />
            {L('正常', 'Healthy')}: {graph.okEdges}
          </span>

          {(graph.dedupedDuplicates || 0) > 0 && (
            <span
              title={L(
                '在 Linux -i any 抓包中自动识别并去重了跨网桥/veth 转发与 GSO 拆包产生的重复副本，避免误报重传与乱序',
                'Automatically deduplicated cross-interface bridge/veth & GSO-split copies from Linux -i any captures'
              )}
              className="rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-1 font-mono text-[11px] text-[var(--text-muted)]"
            >
              {L(`已去重 ${graph.dedupedDuplicates} 跨接口副本`, `Deduped ${graph.dedupedDuplicates} any-iface copies`)}
            </span>
          )}

          {graph.truncated && (
            <span className="text-[11.5px] text-[var(--text-muted)]">
              {L('（已优先保留全部异常/高流量前 80 条路径）', '(Top 80 paths shown, prioritizing problem paths)')}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {hasDnatEdges && (
            <button
              type="button"
              onClick={() => setFoldDnat((v) => !v)}
              title={L(
                '开启时将 Docker DNAT 改写后的“客户端→容器”直连边折叠回“客户端→宿主机→容器”真实转发路径；关闭可查看原始 IP 五元组边',
                'When ON, folds post-DNAT Client->Container edges through the host node; turn OFF to inspect raw IP pairs'
              )}
              className={`rounded-lg border px-2 py-1 text-[11.5px] font-medium transition-colors ${
                foldDnat
                  ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-600 dark:text-cyan-300'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[var(--text-muted)]'
              }`}
            >
              {foldDnat ? L('已折叠 DNAT 路径', 'DNAT Folded') : L('原始 NAT 视图', 'Raw NAT Edges')}
            </button>
          )}

          {/* Status Filter Switch */}
          <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-0.5 text-[12px]">
            {(
              [
                ['all', L('全部', 'All')],
                ['problems', L('仅问题路径', 'Problems')],
                ['error', L('仅异常', 'Errors')],
              ] as [StatusFilter, string][]
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                onClick={() => setStatusFilter(k)}
                className={`rounded-md px-2 py-0.5 font-medium ${
                  statusFilter === k ? 'bg-[var(--bg-surface)] text-[var(--accent-text)] shadow-sm' : 'text-[var(--text-muted)]'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          {/* Search IP / Container / Port / Protocol */}
          <div className="relative flex items-center">
            <Search className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-[var(--text-muted)]" />
            <input
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder={L('筛选容器 / IP / 端口 / 协议', 'Filter container / IP / port')}
              className="ops-input w-48 rounded-lg py-1 pl-7 pr-6 font-mono text-[12px]"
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

          {/* Simple Static Zoom */}
          <div className="flex items-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] text-[12px]">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
              className="p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              title={L('缩小', 'Zoom out')}
            >
              <Minus className="h-3.5 w-3.5" />
            </button>
            <span className="w-10 text-center font-mono text-[11px] text-[var(--text-secondary)]">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
              className="p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              title={L('放大', 'Zoom in')}
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom(1)}
              className="border-l border-[var(--border-subtle)] p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              title={L('重置缩放', 'Reset zoom')}
            >
              <RotateCcw className="h-3 w-3" />
            </button>
          </div>

          {onAskAI && visibleEdges.length > 0 && (
            <button
              type="button"
              onClick={() => handleTriggerAI()}
              className="flex items-center gap-1 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-1 text-[12px] font-medium text-[var(--accent-text)] hover:opacity-90"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {selectedEdge
                ? L('AI 诊断选中路径', 'AI Triage Selected Path')
                : selectedNode
                ? L('AI 诊断选中节点', 'AI Triage Selected Node')
                : isGraphFiltered
                ? L(`AI 诊断筛选结果 (${visibleEdges.length})`, `AI Triage Filtered (${visibleEdges.length})`)
                : L('AI 路径诊断', 'AI Triage')}
            </button>
          )}
        </div>
      </div>

      {/* Main Split: Static SVG Request Path Diagram + Right Triage Inspector */}
      <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-hidden lg:flex-row">
        {/* Left/Center Graph Canvas */}
        <div className="ops-card relative flex min-h-[340px] flex-1 flex-col overflow-hidden rounded-xl">
          {/* Legend Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-1.5 text-[11.5px] text-[var(--text-muted)]">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex items-center gap-1.5">
                <span className="inline-block h-0.5 w-4 bg-rose-500" />
                {L('异常 Error（严重重传/建连超时/大量RST/高延迟/5xx）', 'Error (Severe Retrans/SYN Timeout/RST/5xx)')}
              </span>
              <span className="flex items-center gap-1.5">
                <span className="inline-block h-0.5 w-4 bg-amber-500" />
                {L('告警 Warn（持续乱序>1%或伴随重传/中度重传/高RTT）', 'Warn (Sustained OOO>1% or w/ Retrans/High RTT)')}
              </span>
              <span className="flex items-center gap-1.5">
                <span className="inline-block h-0.5 w-4 bg-emerald-500/70" />
                {L('正常 OK（含偶发低比例乱序）', 'Healthy OK (incl. minor OOO)')}
              </span>
            </div>
            <span>{L('点击连线或节点可联动 Conntrack / Docker 容器管理', 'Click any path or node to jump to Packets, Conntrack or Docker')}</span>
          </div>

          {/* Scrollable Static SVG Surface (auto-fits container width at 100% with zero horizontal scrollbar) */}
          <div
            ref={canvasRef}
            className={`flex-1 bg-[var(--bg-canvas)]/50 p-2 overflow-y-auto ${zoom > 1 ? 'overflow-x-auto' : 'overflow-x-hidden'}`}
            onClick={(e) => {
              if (e.target === e.currentTarget) {
                setSelectedEdgeId(null);
                setSelectedNodeId(null);
              }
            }}
          >
            {visibleEdges.length === 0 ? (
              <div className="flex h-full min-h-[240px] flex-col items-center justify-center gap-1 text-[13px] text-[var(--text-muted)]">
                <CheckCircle2 className="h-7 w-7 text-emerald-500" />
                <p>{L('当前筛选下没有匹配的路径', 'No paths match the current filter')}</p>
                {statusFilter !== 'all' && (
                  <button
                    type="button"
                    onClick={() => setStatusFilter('all')}
                    className="mt-1 text-[12px] text-[var(--accent-text)] underline"
                  >
                    {L('显示全部路径', 'Show all paths')}
                  </button>
                )}
              </div>
            ) : (() => {
              const availW = canvasWidth > 24 ? canvasWidth - 16 : layout.totalW;
              const fitScale = Math.min(1, availW / layout.totalW);
              const renderW = Math.max(300, Math.floor(layout.totalW * fitScale * zoom));
              const renderH = Math.max(180, Math.floor(layout.totalH * fitScale * zoom));
              return (
              <svg
                width={renderW}
                height={renderH}
                viewBox={`0 0 ${layout.totalW} ${layout.totalH}`}
                className="mx-auto block select-none"
                onClick={(e) => {
                  if ((e.target as Element).tagName === 'svg') {
                    setSelectedEdgeId(null);
                    setSelectedNodeId(null);
                  }
                }}
              >
                <defs>
                  <marker id="wo-arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#10b981" fillOpacity="0.85" />
                  </marker>
                  <marker id="wo-arrow-warn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#f59e0b" />
                  </marker>
                  <marker id="wo-arrow-error" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#ef4444" />
                  </marker>
                  <marker id="wo-arrow-selected" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7.5" markerHeight="7.5" orient="auto-start-reverse">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#38bdf8" />
                  </marker>
                </defs>

                {/* Column Headers */}
                {layout.columns.map((col, ci) => (
                  <g key={col.key}>
                    <rect
                      x={layout.colXs[ci]}
                      y={10}
                      width={NODE_W}
                      height={22}
                      rx={6}
                      fill="var(--bg-surface-subtle)"
                      stroke="var(--border-subtle)"
                    />
                    <text
                      x={layout.colXs[ci] + NODE_W / 2}
                      y={24}
                      textAnchor="middle"
                      fontSize="11"
                      fontWeight={600}
                      fill="var(--text-secondary)"
                    >
                      {isZh ? col.titleZh : col.titleEn} ({col.items.length})
                    </text>
                  </g>
                ))}

                {/* Static Directional Edges */}
                {layout.orderedEdges.map((edge, edgeIdx) => {
                  const sp = layout.positions.get(edge.source);
                  const tp = layout.positions.get(edge.target);
                  if (!sp || !tp) return null;

                  const isSelected = edge.id === selectedEdgeId;
                  const isNodeFocus =
                    selectedNodeId != null && (edge.source === selectedNodeId || edge.target === selectedNodeId);
                  const isDimmed =
                    (selectedEdgeId != null && !isSelected) ||
                    (selectedNodeId != null && !isNodeFocus);

                  const sameCol = sp.colIdx === tp.colIdx;
                  const leftToRight = sp.colIdx < tp.colIdx;

                  let dPath = '';
                  let labelX = 0;
                  let labelY = 0;

                  const y1 = layout.portY.get(`${edge.id}:src`) ?? sp.y + NODE_H / 2;
                  const y2 = layout.portY.get(`${edge.id}:dst`) ?? tp.y + NODE_H / 2;
                  const laneY = layout.skipLaneY.get(edge.id);

                  if (sameCol) {
                    const x1 = sp.x + NODE_W;
                    const x2 = tp.x + NODE_W;
                    const arcOffset = 58 + (edgeIdx % 3) * 18;
                    dPath = `M ${x1} ${y1} C ${x1 + arcOffset} ${y1}, ${x2 + arcOffset} ${y2}, ${x2} ${y2}`;
                    labelX = x1 + arcOffset * 0.78;
                    labelY = (y1 + y2) / 2;
                  } else if (laneY !== undefined) {
                    // Route skip-column edges cleanly around the top/bottom of the middle Hubs column
                    const x1 = leftToRight ? sp.x + NODE_W : sp.x;
                    const x2 = leftToRight ? tp.x : tp.x + NODE_W;
                    const lead = leftToRight ? 38 : -38;
                    const midX1 = x1 + lead;
                    const midX2 = x2 - lead;
                    dPath = `M ${x1} ${y1} C ${midX1} ${y1}, ${midX1} ${laneY}, ${(x1 + x2) / 2} ${laneY} C ${midX2} ${laneY}, ${midX2} ${y2}, ${x2} ${y2}`;
                    labelX = (x1 + x2) / 2;
                    labelY = laneY;
                  } else {
                    const x1 = leftToRight ? sp.x + NODE_W : sp.x;
                    const x2 = leftToRight ? tp.x : tp.x + NODE_W;
                    const dx = Math.abs(x2 - x1);
                    const ctrl = Math.max(54, dx * 0.45);
                    const c1x = leftToRight ? x1 + ctrl : x1 - ctrl;
                    const c2x = leftToRight ? x2 - ctrl : x2 + ctrl;
                    dPath = `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`;

                    const t = 0.5;
                    const mt = 1 - t;
                    labelX = mt * mt * mt * x1 + 3 * mt * mt * t * c1x + 3 * mt * t * t * c2x + t * t * t * x2;
                    labelY = mt * mt * mt * y1 + 3 * mt * mt * t * y1 + 3 * mt * t * t * y2 + t * t * t * y2;
                  }

                  const strokeColor = isSelected
                    ? '#38bdf8'
                    : edge.status === 'error'
                    ? '#ef4444'
                    : edge.status === 'warn'
                    ? '#f59e0b'
                    : '#10b981';

                  const strokeWidth = isSelected
                    ? 3
                    : edge.status === 'error'
                    ? 2.4
                    : edge.status === 'warn'
                    ? 2
                    : 1.3;

                  const strokeOpacity = isDimmed
                    ? 0.14
                    : isSelected || edge.status === 'error' || edge.status === 'warn'
                    ? 0.95
                    : 0.45;

                  const markerId = isSelected
                    ? 'url(#wo-arrow-selected)'
                    : edge.status === 'error'
                    ? 'url(#wo-arrow-error)'
                    : edge.status === 'warn'
                    ? 'url(#wo-arrow-warn)'
                    : 'url(#wo-arrow-ok)';

                  const showPill = edge.status !== 'ok' || isSelected || isNodeFocus || layout.orderedEdges.length <= 16;
                  const pillText = truncateText(shortIssueTag(edge, isZh), 24);
                  const pillW = Math.max(66, Math.min(180, pillText.length * 7.2 + 16));
                  const pillBg =
                    edge.status === 'error'
                      ? '#991b1b'
                      : edge.status === 'warn'
                      ? '#92400e'
                      : 'var(--bg-elevated)';
                  const pillStroke =
                    isSelected
                      ? '#38bdf8'
                      : edge.status === 'error'
                      ? '#ef4444'
                      : edge.status === 'warn'
                      ? '#f59e0b'
                      : 'var(--border-strong)';
                  const pillTextColor =
                    edge.status === 'error' || edge.status === 'warn' ? '#ffffff' : 'var(--text-secondary)';

                  return (
                    <g
                      key={edge.id}
                      className="cursor-pointer"
                      onClick={(ev) => {
                        ev.stopPropagation();
                        handleSelectEdge(edge.id);
                      }}
                    >
                      <path d={dPath} fill="none" stroke="transparent" strokeWidth={14} />
                      <path
                        d={dPath}
                        fill="none"
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                        strokeOpacity={strokeOpacity}
                        strokeDasharray={edge.unansweredSyns && edge.unansweredSyns > 0 ? '6 4' : undefined}
                        markerEnd={markerId}
                      />
                      {showPill && !isDimmed && (
                        <g transform={`translate(${labelX}, ${labelY})`}>
                          <rect
                            x={-pillW / 2}
                            y={-10}
                            width={pillW}
                            height={20}
                            rx={10}
                            fill={pillBg}
                            stroke={pillStroke}
                            strokeWidth={isSelected ? 1.5 : 1}
                          />
                          <text
                            x={0}
                            y={3.5}
                            textAnchor="middle"
                            fontSize="10.5"
                            fontWeight={edge.status !== 'ok' ? 600 : 500}
                            fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                            fill={pillTextColor}
                          >
                            {pillText}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}

                {/* Static Node Cards (Container Name highlighted when Docker container is matched) */}
                {visibleNodes.map((node) => {
                  const pos = layout.positions.get(node.id);
                  if (!pos) return null;

                  const isSelected = node.id === selectedNodeId;
                  const isEdgeParticipant =
                    selectedEdge != null && (selectedEdge.source === node.id || selectedEdge.target === node.id);
                  const isDimmed =
                    (selectedEdge != null && !isEdgeParticipant) ||
                    (selectedNodeId != null &&
                      !isSelected &&
                      !nodeConnectedEdges.some((e) => e.source === node.id || e.target === node.id));

                  const hasContainer = Boolean(node.container?.name);
                  const isGateway = !hasContainer && node.zone === 'gateway';
                  const accentColor =
                    node.status === 'error'
                      ? '#ef4444'
                      : node.status === 'warn'
                      ? '#f59e0b'
                      : hasContainer
                      ? '#818cf8'
                      : isGateway
                      ? '#22d3ee'
                      : '#10b981';

                  const zm = ZONE_META[node.zone] || ZONE_META.lan;
                  const titleText = hasContainer
                    ? node.container!.name
                    : isGateway
                    ? `${node.bridgeNetwork || 'Docker'} ${isZh ? '网桥' : 'GW'}`
                    : node.label;
                  const line2 = hasContainer
                    ? `${node.id}${node.container?.network ? ` · ${node.container.network}` : ''}`
                    : isGateway
                    ? `${node.id} · ${isZh ? '宿主机网桥网关' : 'Host Bridge GW'}`
                    : node.services && node.services.length > 0
                    ? node.services.slice(0, 2).join(' · ')
                    : `${node.inPackets + node.outPackets} pkts · ${formatBytes(node.inBytes + node.outBytes)}`;
                  const hopsTag = node.estHops >= 0 && node.zone !== 'local' && !hasContainer && !isGateway ? `~${node.estHops}h` : '';

                  return (
                    <g
                      key={node.id}
                      transform={`translate(${pos.x}, ${pos.y})`}
                      opacity={isDimmed ? 0.3 : 1}
                      className="cursor-pointer"
                      onClick={(ev) => {
                        ev.stopPropagation();
                        handleSelectNode(node.id);
                      }}
                    >
                      <rect
                        x={0}
                        y={0}
                        width={NODE_W}
                        height={NODE_H}
                        rx={9}
                        fill="var(--bg-surface)"
                        stroke={
                          isSelected || isEdgeParticipant
                            ? '#38bdf8'
                            : node.status === 'error'
                            ? '#ef4444'
                            : node.status === 'warn'
                            ? '#f59e0b'
                            : hasContainer
                            ? 'rgba(129,140,248,0.65)'
                            : 'var(--border-strong)'
                        }
                        strokeWidth={isSelected || isEdgeParticipant ? 2 : node.status !== 'ok' || hasContainer ? 1.5 : 1}
                      />
                      {/* Left status strip */}
                      <rect x={0} y={0} width={5} height={NODE_H} rx={2.5} fill={accentColor} />

                      {/* Primary Title: Container Name (if Docker) or IP */}
                      <text
                        x={13}
                        y={21}
                        fontSize="11.5"
                        fontWeight={700}
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                        fill={hasContainer ? '#a5b4fc' : isGateway ? '#22d3ee' : 'var(--text-primary)'}
                      >
                        {truncateText(titleText, 16)}
                      </text>

                      {/* Zone / Docker Badge */}
                      <rect x={NODE_W - 52} y={8} width={44} height={17} rx={4} fill={zm.badgeBg} />
                      <text
                        x={NODE_W - 30}
                        y={19.5}
                        textAnchor="middle"
                        fontSize="9"
                        fontWeight={700}
                        fill={zm.badgeText}
                      >
                        {isZh ? zm.zh : zm.en}
                      </text>

                      {/* Line 2: Container IP + Network, or Services */}
                      <text
                        x={13}
                        y={39}
                        fontSize="10"
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                        fill="var(--text-secondary)"
                      >
                        {truncateText(line2, 26)}
                      </text>

                      {/* Line 3: Error/Warn count or services/traffic */}
                      <text
                        x={13}
                        y={57}
                        fontSize="9.5"
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                        fill={node.errorCount > 0 ? '#f87171' : node.warnCount > 0 ? '#fbbf24' : 'var(--text-muted)'}
                      >
                        {node.errorCount > 0
                          ? `${isZh ? '异常' : 'Err'}: ${node.errorCount}${node.warnCount > 0 ? ` · ${isZh ? '告警' : 'Warn'}: ${node.warnCount}` : ''}`
                          : node.warnCount > 0
                          ? `${isZh ? '告警' : 'Warn'}: ${node.warnCount}`
                          : hasContainer && node.services && node.services.length > 0
                          ? truncateText(node.services.slice(0, 2).join(' · '), 25)
                          : `${node.inPackets + node.outPackets} pkts · ${formatBytes(node.inBytes + node.outBytes)}`}
                      </text>

                      {hopsTag && (
                        <text
                          x={NODE_W - 9}
                          y={57}
                          textAnchor="end"
                          fontSize="9.5"
                          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                          fill="var(--text-muted)"
                        >
                          {hopsTag}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
              );
            })()}
          </div>
        </div>

        {/* Right Inspector: Selected Path / Selected Node / Global Problem Triage List */}
        <div className="ops-card flex max-h-[420px] w-full shrink-0 flex-col overflow-hidden rounded-xl lg:max-h-none lg:w-[320px] xl:w-[360px]">
          {selectedEdge ? (
            <>
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-[var(--text-muted)]">
                    {L('选中请求路径详情', 'Selected Request Path')}
                  </div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1 font-mono text-[12px] font-semibold text-[var(--text-primary)]">
                    <span className="truncate">
                      {selectedEdge.sourceContainer ? selectedEdge.sourceContainer.name : selectedEdge.source}
                    </span>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                    <span className="truncate">
                      {selectedEdge.targetContainer ? selectedEdge.targetContainer.name : selectedEdge.target}
                    </span>
                  </div>
                  {(selectedEdge.sourceContainer || selectedEdge.targetContainer) && (
                    <div className="mt-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                      {selectedEdge.source} → {selectedEdge.target}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedEdgeId(null)}
                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
                {/* Status Banner */}
                <div
                  className={`flex items-center justify-between rounded-lg border px-3 py-2 text-[12px] font-medium ${
                    selectedEdge.status === 'error'
                      ? 'border-rose-500/40 bg-rose-500/12 text-rose-600 dark:text-rose-300'
                      : selectedEdge.status === 'warn'
                      ? 'border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300'
                      : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  }`}
                >
                  <span className="flex items-center gap-1.5">
                    {selectedEdge.status === 'error' ? (
                      <XCircle className="h-4 w-4" />
                    ) : selectedEdge.status === 'warn' ? (
                      <AlertTriangle className="h-4 w-4" />
                    ) : (
                      <CheckCircle2 className="h-4 w-4" />
                    )}
                    {selectedEdge.status === 'error'
                      ? L('路径存在严重异常', 'Critical Path Issue Detected')
                      : selectedEdge.status === 'warn'
                      ? L('路径存在性能/质量告警', 'Path Quality Warning')
                      : L('路径通信正常', 'Path Healthy')}
                  </span>
                  <span className="font-mono text-[11px]">
                    {selectedEdge.bidirectional ? L('双向', 'Bi-dir') : L('单向', 'One-way')}
                  </span>
                </div>

                {/* Docker DNAT / Bridge SNAT Traversal Explanation */}
                {selectedEdge.nat && (
                  <div className="rounded-lg border border-cyan-500/35 bg-cyan-500/10 p-2.5 text-[12px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-cyan-600 dark:text-cyan-300">
                        {selectedEdge.nat.type === 'dnat'
                          ? L('Docker DNAT 端口映射转发', 'Docker DNAT Port Forwarding')
                          : L('Docker 网桥 SNAT / Hairpin 转发', 'Docker Bridge SNAT / Hairpin')}
                      </span>
                      <span className="rounded bg-cyan-500/20 px-1.5 py-0.2 font-mono text-[10.5px] font-semibold uppercase text-cyan-700 dark:text-cyan-200">
                        {selectedEdge.nat.type}
                      </span>
                    </div>
                    <div className="mt-1.5 space-y-1 font-mono text-[11px] text-[var(--text-secondary)]">
                      {selectedEdge.nat.origSources && selectedEdge.nat.origSources.length > 0 && (
                        <div>
                          {L('原始客户端', 'Client(s)')}:{' '}
                          <span className="text-[var(--text-primary)]">{selectedEdge.nat.origSources.join(', ')}</span>
                        </div>
                      )}
                      {selectedEdge.nat.viaHostIp && (
                        <div>
                          {L('经宿主机入口', 'Via Host')}:{' '}
                          <span className="text-[var(--text-primary)]">
                            {selectedEdge.nat.viaHostIp}
                            {selectedEdge.nat.hostPort ? `:${selectedEdge.nat.hostPort}` : ''}
                          </span>
                        </div>
                      )}
                      {selectedEdge.nat.targetIp && (
                        <div>
                          {L('映射目标容器', 'Target')}:{' '}
                          <span className="text-[var(--text-primary)]">
                            {selectedEdge.nat.targetName ? `${selectedEdge.nat.targetName} (` : ''}
                            {selectedEdge.nat.targetIp}
                            {selectedEdge.nat.targetName ? ')' : ''}
                            {selectedEdge.nat.targetPort ? `:${selectedEdge.nat.targetPort}` : ''}
                          </span>
                        </div>
                      )}
                      {selectedEdge.nat.bridgeNetwork && (
                        <div>
                          {L('所属网桥', 'Bridge')}:{' '}
                          <span className="text-[var(--text-primary)]">{selectedEdge.nat.bridgeNetwork}</span>
                        </div>
                      )}
                    </div>
                    <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--text-muted)]">
                      {selectedEdge.nat.type === 'dnat'
                        ? L(
                            'Linux nat/PREROUTING 将目标地址改写为容器内网 IP 并保留原客户端 IP，因此 -i any 抓包会先后看到改写前与改写后两段报文。',
                            'Linux nat/PREROUTING rewrites destination to container IP while preserving original client IP, so -i any captures both pre-DNAT and post-DNAT legs.'
                          )
                        : L(
                            '宿主机网桥网关对该流量执行了 SNAT / MASQUERADE（常见于跨容器访问宿主机映射端口或 docker-proxy 转发）。',
                            'Host bridge gateway performed SNAT/MASQUERADE (typical for cross-container hairpin access or docker-proxy forwarding).'
                          )}
                    </p>
                  </div>
                )}

                {/* Linked Docker Containers on this path */}
                {(selectedEdge.sourceContainer || selectedEdge.targetContainer) && (
                  <div className="space-y-2">
                    <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                      {L('涉及 Docker 容器', 'Involved Docker Containers')}
                    </div>
                    {selectedEdge.sourceContainer &&
                      renderContainerCard(L('源容器', 'SRC Container'), selectedEdge.source, selectedEdge.sourceContainer)}
                    {selectedEdge.targetContainer &&
                      renderContainerCard(L('目标容器', 'DST Container'), selectedEdge.target, selectedEdge.targetContainer)}
                  </div>
                )}

                {/* Metrics Grid */}
                <div className="grid grid-cols-2 gap-2 text-[12px]">
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('报文 / 流量', 'Packets / Bytes')}</div>
                    <div className="mt-0.5 font-mono font-semibold text-[var(--text-primary)]">
                      {selectedEdge.packets} / {formatBytes(selectedEdge.bytes)}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('协议', 'Protocols')}</div>
                    <div className="mt-0.5 truncate font-mono font-semibold text-[var(--text-primary)]">
                      {selectedEdge.protocols?.join(', ') || 'IP'}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('目标端口', 'Target Ports')}</div>
                    <div className="mt-0.5 truncate font-mono font-semibold text-[var(--text-primary)]">
                      {selectedEdge.targetPorts && selectedEdge.targetPorts.length > 0
                        ? selectedEdge.targetPorts.map((p) => `:${p}`).join(', ')
                        : '—'}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('握手 RTT / 跳数', 'Handshake / Hops')}</div>
                    <div className="mt-0.5 font-mono font-semibold text-[var(--text-primary)]">
                      {selectedEdge.avgHandshakeMs ? `${selectedEdge.avgHandshakeMs.toFixed(1)}ms` : '—'}
                      {' · '}
                      {selectedEdge.estHops >= 0 ? `~${selectedEdge.estHops} hops` : '—'}
                    </div>
                  </div>
                </div>

                {/* Info-level occasional out_of_order reference (edge remains green OK) */}
                {(selectedEdge.outOfOrderCount || 0) > 0 &&
                  !(selectedEdge.issues || []).some((i) => i.code === 'out_of_order') && (
                    <div className="rounded-lg border border-sky-500/30 bg-sky-500/8 p-2.5 text-[12px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sky-600 dark:text-sky-300">
                          {L('偶发乱序参考（OK / Info）', 'Minor Out-of-Order Info (OK)')}
                        </span>
                        <span className="shrink-0 rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-sky-600 dark:text-sky-300">
                          out_of_order: {selectedEdge.outOfOrderCount} ({(selectedEdge.outOfOrderPct || 0).toFixed(2)}%)
                        </span>
                      </div>
                      <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                        {L(
                          '偶发乱序（乱序率低于告警阈值或总包数较少）且未伴随重传或延迟劣化，路径保持绿色正常，仅记录计数供排查参考。',
                          'Occasional out-of-order packets below warning threshold with no retransmissions or latency degradation; edge stays green for reference.'
                        )}
                      </p>
                      <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
                        <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                          {selectedEdge.outOfOrderSamples && selectedEdge.outOfOrderSamples.length > 0
                            ? `${L('示例帧', 'Frames')}: ${selectedEdge.outOfOrderSamples.map((n) => `#${n}`).join(', ')}`
                            : ''}
                        </span>
                        <button
                          type="button"
                          onClick={() => onJumpToPackets(`(${selectedEdge.displayFilter}) && tcp.ooo`)}
                          className="flex items-center gap-1 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-text)] hover:bg-[var(--bg-elevated)]"
                        >
                          <Filter className="h-3 w-3" />
                          {L('查看乱序包', 'Inspect OOO')}
                        </button>
                      </div>
                    </div>
                  )}

                {/* Issues Breakdown */}
                {selectedEdge.issues && selectedEdge.issues.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                      {L('识别出的问题项', 'Detected Path Issues')} ({selectedEdge.issues.length})
                    </div>
                    {selectedEdge.issues.map((iss) => (
                      <div
                        key={iss.code}
                        className={`rounded-lg border p-2.5 text-[12px] ${
                          iss.severity === 'error'
                            ? 'border-rose-500/35 bg-rose-500/8'
                            : 'border-amber-500/35 bg-amber-500/8'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span
                            className={`font-semibold ${
                              iss.severity === 'error'
                                ? 'text-rose-600 dark:text-rose-300'
                                : 'text-amber-700 dark:text-amber-300'
                            }`}
                          >
                            {isZh ? iss.titleZh : iss.titleEn}
                          </span>
                          <span className="shrink-0 rounded bg-black/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-[var(--text-primary)]">
                            ×{iss.count}
                          </span>
                        </div>
                        <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-secondary)]">
                          {isZh ? iss.detailZh : iss.detailEn}
                        </p>
                        <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
                          {iss.samplePackets && iss.samplePackets.length > 0 ? (
                            <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                              {L('示例帧', 'Frames')}: {iss.samplePackets.map((n) => `#${n}`).join(', ')}
                            </span>
                          ) : (
                            <span />
                          )}
                          <button
                            type="button"
                            onClick={() => onJumpToPackets(iss.displayFilter)}
                            className="flex items-center gap-1 rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent-text)] hover:bg-[var(--bg-elevated)]"
                          >
                            <Filter className="h-3 w-3" />
                            {L('定位报文', 'Inspect')}
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {/* Quick Drilldown & Cross-Module Linkage Actions */}
                <div className="flex flex-col gap-1.5 pt-1">
                  <button
                    type="button"
                    onClick={() => onJumpToPackets(selectedEdge.displayFilter)}
                    className="ops-btn-primary flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium"
                  >
                    <Filter className="h-3.5 w-3.5" />
                    {L('在数据包列表中查看整条路径', 'View All Packets on This Path')}
                  </button>
                  {selectedEdge.problemFilter && (
                    <button
                      type="button"
                      onClick={() => onJumpToPackets(selectedEdge.problemFilter!)}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/12 px-3 py-1.5 text-[12.5px] font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <AlertTriangle className="h-3.5 w-3.5" />
                      {L('仅过滤此路径的异常报文', 'Filter Problem Packets Only')}
                    </button>
                  )}
                  {onAskAI && (
                    <button
                      type="button"
                      onClick={() => handleTriggerAI({ forceEdge: selectedEdge })}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {L('AI 诊断此条路径', 'AI Diagnose This Path')}
                    </button>
                  )}
                  {effectiveHostId && (
                    <button
                      type="button"
                      onClick={() =>
                        openConntrack(
                          selectedEdge.targetContainer
                            ? selectedEdge.target
                            : selectedEdge.sourceContainer
                            ? selectedEdge.source
                            : selectedEdge.target,
                          Boolean(selectedEdge.sourceContainer || selectedEdge.targetContainer)
                        )
                      }
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface-subtle)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
                    >
                      <Activity className="h-3.5 w-3.5 text-cyan-400" />
                      {L('联动查看 Conntrack 追踪与 NAT 映射', 'Inspect Conntrack & NAT State')}
                      <ExternalLink className="h-3 w-3 opacity-70" />
                    </button>
                  )}
                </div>
              </div>
            </>
          ) : selectedNode ? (
            <>
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2.5">
                <div className="min-w-0">
                  <div className="text-[11px] font-medium text-[var(--text-muted)]">
                    {selectedNode.container ? L('Docker 容器节点', 'Docker Container Node') : L('节点详情', 'Endpoint Node')}
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[13px] font-bold text-[var(--text-primary)]">
                    {selectedNode.container ? selectedNode.container.name : selectedNode.label}
                  </div>
                  {selectedNode.container && (
                    <div className="font-mono text-[11px] text-[var(--text-muted)]">{selectedNode.id}</div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(null)}
                  className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
                {selectedNode.container &&
                  renderContainerCard(
                    selectedNode.container.runtime?.toUpperCase() || 'DOCKER',
                    selectedNode.id,
                    selectedNode.container
                  )}

                <div className="grid grid-cols-2 gap-2 text-[12px]">
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('出向 / 入向包', 'Out / In Pkts')}</div>
                    <div className="mt-0.5 font-mono font-semibold text-[var(--text-primary)]">
                      {selectedNode.outPackets} / {selectedNode.inPackets}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2">
                    <div className="text-[11px] text-[var(--text-muted)]">{L('估算跳数 (TTL)', 'Est. Hops')}</div>
                    <div className="mt-0.5 font-mono font-semibold text-[var(--text-primary)]">
                      {selectedNode.estHops >= 0 ? `~${selectedNode.estHops} hops` : '—'}
                    </div>
                  </div>
                </div>

                {selectedNode.services && selectedNode.services.length > 0 && (
                  <div>
                    <div className="mb-1 text-[11px] font-medium text-[var(--text-muted)]">
                      {L('观测到的服务端口', 'Observed Services')}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {selectedNode.services.map((s) => (
                        <span
                          key={s}
                          className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2 py-0.5 font-mono text-[11.5px] text-[var(--text-primary)]"
                        >
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                    {L('关联路径', 'Connected Paths')} ({nodeConnectedEdges.length})
                  </div>
                  {nodeConnectedEdges.map((e) => (
                    <button
                      key={e.id}
                      type="button"
                      onClick={() => handleSelectEdge(e.id)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2.5 py-2 text-left text-[12px] hover:border-[var(--accent-border)]"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-mono text-[11.5px] font-medium text-[var(--text-primary)]">
                          {e.sourceContainer ? e.sourceContainer.name : e.source} →{' '}
                          {e.targetContainer ? e.targetContainer.name : e.target}
                        </div>
                        <div className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                          {shortIssueTag(e, isZh)} · {e.packets} pkts
                        </div>
                      </div>
                      <span
                        className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                          e.status === 'error' ? 'bg-rose-500' : e.status === 'warn' ? 'bg-amber-500' : 'bg-emerald-500'
                        }`}
                      />
                    </button>
                  ))}
                </div>

                <div className="flex flex-col gap-1.5">
                  {onAskAI && (
                    <button
                      type="button"
                      onClick={() => handleTriggerAI({ forceNode: selectedNode })}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {L('AI 诊断此节点关联路径', 'AI Diagnose Node Paths')}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onJumpToPackets(`ip == ${selectedNode.id}`)}
                    className="ops-btn-primary flex w-full items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-medium"
                  >
                    <Filter className="h-3.5 w-3.5" />
                    {L('过滤该节点全部报文', 'Filter All Packets for This IP')}
                  </button>
                  {effectiveHostId && !selectedNode.container && (
                    <button
                      type="button"
                      onClick={() => openConntrack(selectedNode.id, false)}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-surface-subtle)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]"
                    >
                      <Activity className="h-3.5 w-3.5 text-cyan-400" />
                      {L('查看 Conntrack 链路', 'Inspect Conntrack')}
                    </button>
                  )}
                </div>
              </div>
            </>
          ) : (
            <>
              <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3.5 py-2.5">
                <div className="text-[12.5px] font-semibold text-[var(--text-primary)]">
                  {L('问题路径诊断清单', 'Problematic Paths Triage')} ({visibleFindings.length}
                  {visibleFindings.length !== graph.findings.length ? `/${graph.findings.length}` : ''})
                </div>
              </div>
              <div className="flex-1 space-y-2 overflow-y-auto p-3">
                {visibleFindings.length === 0 ? (
                  <div className="flex flex-col items-center justify-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-5 text-center">
                    <CheckCircle2 className="h-6 w-6 text-emerald-500" />
                    <div className="text-[13px] font-semibold text-emerald-700 dark:text-emerald-300">
                      {isGraphFiltered
                        ? L('当前筛选条件下无异常路径', 'No Problematic Paths in Current Filter')
                        : L('未检测到异常请求路径', 'No Problematic Paths Detected')}
                    </div>
                    <p className="text-[11.5px] text-[var(--text-muted)]">
                      {L('可点击左侧任意连线或节点查看详情、Conntrack 链路或管理 Docker 容器。', 'Click any edge or node on the graph to inspect details, Conntrack, or Docker containers.')}
                    </p>
                  </div>
                ) : (
                  visibleFindings.map((f, idx) => {
                    const involvedContainer = f.targetContainer || f.sourceContainer || '';
                    return (
                      <div
                        key={`${f.edgeId}-${f.code}-${idx}`}
                        onClick={() => handleSelectEdge(f.edgeId)}
                        className={`cursor-pointer rounded-lg border p-2.5 text-[12px] transition-colors ${
                          f.severity === 'error'
                            ? 'border-rose-500/35 bg-rose-500/8 hover:border-rose-500/65'
                            : 'border-amber-500/35 bg-amber-500/8 hover:border-amber-500/65'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span
                            className={`font-semibold ${
                              f.severity === 'error'
                                ? 'text-rose-600 dark:text-rose-300'
                                : 'text-amber-700 dark:text-amber-300'
                            }`}
                          >
                            {isZh ? f.titleZh : f.titleEn}
                          </span>
                          <span className="shrink-0 rounded bg-black/15 px-1.5 py-0.5 font-mono text-[10.5px] font-semibold text-[var(--text-primary)]">
                            ×{f.count}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[11px] text-[var(--text-primary)]">
                          <span className="truncate">
                            {f.sourceContainer ? `${f.sourceContainer} (${f.source})` : f.source}
                          </span>
                          <ArrowRight className="h-3 w-3 shrink-0 text-[var(--text-muted)]" />
                          <span className="truncate">
                            {f.targetContainer ? `${f.targetContainer} (${f.target})` : f.target}
                          </span>
                        </div>
                        <p className="mt-1 line-clamp-2 text-[11.5px] text-[var(--text-secondary)]">
                          {isZh ? f.detailZh : f.detailEn}
                        </p>
                        <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
                          <span className="font-mono text-[10.5px] text-[var(--text-muted)]">
                            {f.samplePackets && f.samplePackets.length > 0
                              ? f.samplePackets.slice(0, 3).map((n) => `#${n}`).join(', ')
                              : ''}
                          </span>
                          <div className="flex items-center gap-1">
                            {effectiveHostId && involvedContainer && (
                              <button
                                type="button"
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  openDockerContainer(involvedContainer);
                                }}
                                className="flex items-center gap-0.5 rounded border border-indigo-500/40 bg-indigo-500/15 px-1.5 py-0.5 text-[10.5px] font-medium text-indigo-600 hover:bg-indigo-500/25 dark:text-indigo-300"
                              >
                                <Container className="h-2.5 w-2.5" />
                                {L('容器', 'Docker')}
                              </button>
                            )}
                            {onAskAI && (
                    <button
                      type="button"
                      onClick={() => handleTriggerAI({ forceEdge: selectedEdge })}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-[12.5px] font-medium text-[var(--accent-text)] hover:opacity-90"
                    >
                      <Sparkles className="h-3.5 w-3.5" />
                      {L('AI 诊断此条路径', 'AI Diagnose This Path')}
                    </button>
                  )}
                  {effectiveHostId && (
                              <button
                                type="button"
                                onClick={(ev) => {
                                  ev.stopPropagation();
                                  openConntrack(f.targetContainer ? f.target : f.sourceContainer ? f.source : f.target, Boolean(involvedContainer));
                                }}
                                className="flex items-center gap-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                              >
                                <Activity className="h-2.5 w-2.5 text-cyan-400" />
                                Conntrack
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={(ev) => {
                                ev.stopPropagation();
                                onJumpToPackets(f.displayFilter);
                              }}
                              className="flex items-center gap-0.5 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--accent-text)] hover:bg-[var(--bg-elevated)]"
                            >
                              <Filter className="h-2.5 w-2.5" />
                              {L('定位包', 'Packets')}
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
