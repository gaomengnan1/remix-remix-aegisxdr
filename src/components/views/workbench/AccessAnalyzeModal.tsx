import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useReducedMotion } from 'motion/react';
import {
  ArrowDownLeft,
  ArrowUpRight,
  Box,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Table2,
  X,
} from 'lucide-react';
import type { AccessAnalyzeGraph, AccessPeer, AssetPortGraph } from '../../../data/assetAccessGraph';
import { AegisButton, AegisModal } from '../../ui';

interface AccessAnalyzeModalProps {
  open: boolean;
  graph: AccessAnalyzeGraph | null;
  onClose: () => void;
}

type DirectionFilter = 'all' | 'inbound' | 'outbound';
type RelationTier = 'high' | 'medium' | 'anomalous';

interface EnrichedRelationRow {
  id: string;
  direction: 'inbound' | 'outbound';
  peerIp: string;
  peerPort?: number;
  peerHost: string;
  localPort?: number;
  localProtocol?: 'TCP' | 'UDP';
  localService?: string;
  highRiskPort: boolean;
  isPublicIp: boolean;
  hits24h: number;
  tier: RelationTier;
  tierLabel: string;
  lastSeen: string;
}

interface AnchorPoint {
  x: number;
  y: number;
  visible: boolean;
}

interface StageGeometry {
  width: number;
  height: number;
  leftListTop: number;
  leftListBottom: number;
  rightListTop: number;
  rightListBottom: number;
  inbound: Record<string, AnchorPoint>;
  outbound: Record<string, AnchorPoint>;
  centerLeft: AnchorPoint;
  centerRight: AnchorPoint;
}

const TIER_META: Record<
  RelationTier,
  {
    textTone: string;
    pillTone: string;
    dotTone: string;
    barTone: string;
    beamStroke: string;
  }
> = {
  high: {
    textTone: 'text-emerald-700 dark:text-emerald-300',
    pillTone: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
    dotTone: 'bg-emerald-500',
    barTone: 'bg-emerald-500/85 dark:bg-emerald-400/85',
    beamStroke: '#10B981',
  },
  medium: {
    textTone: 'text-amber-700 dark:text-amber-300',
    pillTone: 'bg-amber-500/12 text-amber-700 dark:text-amber-300',
    dotTone: 'bg-amber-500',
    barTone: 'bg-amber-500/85 dark:bg-amber-400/85',
    beamStroke: '#8B5CF6',
  },
  anomalous: {
    textTone: 'text-rose-700 dark:text-rose-300',
    pillTone: 'bg-rose-500/12 text-rose-700 dark:text-rose-300',
    dotTone: 'bg-rose-500',
    barTone: 'bg-rose-500/85 dark:bg-rose-400/85',
    beamStroke: '#F43F5E',
  },
};

function isPrivateIp(ip: string): boolean {
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('127.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    return second >= 16 && second <= 31;
  }
  return false;
}

function stableHash(seed: string): number {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function deriveMetrics(
  seed: string,
  ip: string,
  host: string | undefined,
  highRiskPort: boolean,
  direction: 'inbound' | 'outbound',
): {
  isPublicIp: boolean;
  hits24h: number;
  tier: RelationTier;
  tierLabel: string;
  lastSeen: string;
} {
  const hash = stableHash(seed);
  const publicIp = !isPrivateIp(ip);
  const hostLower = (host || '').toLowerCase();
  const suspicious =
    hostLower.includes('scanner') ||
    hostLower.includes('unknown') ||
    hostLower.includes('attack') ||
    (publicIp && highRiskPort);

  const minutesAgo = (hash % 48) + 1;
  const lastSeen = minutesAgo <= 2 ? '刚刚' : `${minutesAgo} 分钟前`;

  if (suspicious) {
    return {
      isPublicIp: publicIp,
      hits24h: 18 + (hash % 240),
      tier: 'anomalous',
      tierLabel: publicIp ? '公网异常来源' : '异常来源',
      lastSeen,
    };
  }

  if (publicIp) {
    return {
      isPublicIp: true,
      hits24h: 180 + (hash % 1800),
      tier: 'medium',
      tierLabel: direction === 'inbound' ? '公网访问源' : '公网外联',
      lastSeen,
    };
  }

  if (highRiskPort || hash % 5 === 0) {
    return {
      isPublicIp: false,
      hits24h: 95 + (hash % 620),
      tier: 'medium',
      tierLabel: '低频业务',
      lastSeen,
    };
  }

  return {
    isPublicIp: false,
    hits24h: 1200 + (hash % 8400),
    tier: 'high',
    tierLabel: '高频稳定',
    lastSeen,
  };
}

function buildRelationRows(graph: AccessAnalyzeGraph): {
  inbound: EnrichedRelationRow[];
  outbound: EnrichedRelationRow[];
} {
  const inbound: EnrichedRelationRow[] = [];
  graph.ports.forEach((port: AssetPortGraph) => {
    port.visitors.forEach((visitor: AccessPeer, idx: number) => {
      const id = `in-${port.port}-${port.protocol}-${visitor.ip}-${idx}`;
      const metrics = deriveMetrics(
        `${graph.id}:${id}`,
        visitor.ip,
        visitor.host,
        Boolean(port.highRisk),
        'inbound',
      );
      inbound.push({
        id,
        direction: 'inbound',
        peerIp: visitor.ip,
        peerPort: visitor.port,
        peerHost: visitor.host || '未识别业务节点',
        localPort: port.port,
        localProtocol: port.protocol,
        localService: port.service,
        highRiskPort: Boolean(port.highRisk),
        ...metrics,
      });
    });
  });

  const outbound: EnrichedRelationRow[] = (graph.destinations ?? []).map(
    (dest: AccessPeer, idx: number) => {
      const id = `out-${dest.ip}-${dest.port ?? 0}-${idx}`;
      const highRiskDestPort = dest.port === 22 || dest.port === 3389 || dest.port === 6379;
      const metrics = deriveMetrics(
        `${graph.id}:${id}`,
        dest.ip,
        dest.host,
        highRiskDestPort,
        'outbound',
      );
      return {
        id,
        direction: 'outbound',
        peerIp: dest.ip,
        peerPort: dest.port,
        peerHost: dest.host || '外部目的节点',
        highRiskPort: highRiskDestPort,
        ...metrics,
      };
    },
  );

  return { inbound, outbound };
}

/** 2.5D 高精度等轴测资产服务器立体基座（与微隔离收敛图保持一致） */
function AssetServerIsoDiorama({
  hasAnomalous,
  inboundCount,
  outboundCount,
  uid,
}: {
  hasAnomalous: boolean;
  inboundCount: number;
  outboundCount: number;
  uid: string;
}) {
  const accent = hasAnomalous ? '#8B5CF6' : '#10B981';
  const secondary = hasAnomalous ? '#6366F1' : '#14B8A6';
  const topGrad = hasAnomalous ? `isoTopViolet-${uid}` : `isoTopTeal-${uid}`;
  const leftFill = hasAnomalous ? '#6D28D9' : '#0D9488';
  const rightFill = hasAnomalous ? '#4C1D95' : '#115E59';

  return (
    <svg
      viewBox="0 0 210 166"
      className="mx-auto h-32 w-44 select-none overflow-visible"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={`isoTopTeal-${uid}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#99F6E4" />
          <stop offset="100%" stopColor="#14B8A6" />
        </linearGradient>
        <linearGradient id={`isoTopViolet-${uid}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#DDD6FE" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
        <linearGradient id={`isoRim-${uid}`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor={accent} stopOpacity="0.16" />
          <stop offset="50%" stopColor={accent} stopOpacity="0.56" />
          <stop offset="100%" stopColor={accent} stopOpacity="0.16" />
        </linearGradient>
        <radialGradient id={`isoHalo-${uid}`} cx="50%" cy="55%" r="50%">
          <stop offset="0%" stopColor={accent} stopOpacity="0.26" />
          <stop offset="65%" stopColor={secondary} stopOpacity="0.08" />
          <stop offset="100%" stopColor={accent} stopOpacity="0" />
        </radialGradient>
      </defs>

      <ellipse cx="105" cy="126" rx="92" ry="34" fill={`url(#isoHalo-${uid})`} />
      <ellipse
        cx="105"
        cy="126"
        rx="82"
        ry="29"
        fill="none"
        stroke={accent}
        strokeOpacity="0.24"
        strokeWidth="1"
        strokeDasharray="4 4"
      />
      <ellipse cx="105" cy="133" rx="68" ry="25" className="fill-slate-950/15 dark:fill-black/65" />

      <path
        d="M 37 122 A 68 24 0 0 0 173 122 L 173 130 A 68 24 0 0 1 37 130 Z"
        className="fill-slate-300/85 dark:fill-slate-800/95"
      />
      <ellipse
        cx="105"
        cy="122"
        rx="68"
        ry="24"
        className="fill-white/95 stroke-slate-300 dark:fill-[#162038] dark:stroke-white/15"
        strokeWidth="1.2"
      />
      <ellipse
        cx="105"
        cy="122"
        rx="68"
        ry="24"
        fill={accent}
        fillOpacity="0.08"
        stroke={`url(#isoRim-${uid})`}
        strokeWidth="1.4"
      />

      <path
        d="M 55 113 A 50 17 0 0 0 155 113 L 155 118 A 50 17 0 0 1 55 118 Z"
        className="fill-slate-200 dark:fill-slate-900"
      />
      <ellipse
        cx="105"
        cy="113"
        rx="50"
        ry="17"
        className="fill-slate-50 stroke-slate-300/90 dark:fill-[#1F2C4C] dark:stroke-white/18"
        strokeWidth="1"
      />

      <g strokeLinejoin="round">
        <path d="M 71 54 L 105 71 L 105 115 L 71 98 Z" fill={leftFill} />
        <path d="M 105 71 L 139 54 L 139 98 L 105 115 Z" fill={rightFill} />
        <path
          d="M 105 37 L 139 54 L 105 71 L 71 54 Z"
          fill={`url(#${topGrad})`}
          stroke="rgba(255,255,255,0.55)"
          strokeWidth="0.9"
        />

        <g stroke="rgba(255,255,255,0.48)" strokeWidth="1.15" strokeLinecap="round">
          <line x1="77" y1="66" x2="98" y2="76.5" />
          <line x1="77" y1="76" x2="98" y2="86.5" />
          <line x1="77" y1="86" x2="98" y2="96.5" />
        </g>
        <circle cx="74" cy="79" r="3" fill={accent} stroke="white" strokeWidth="1" />

        <circle cx="131" cy="67" r="2.3" fill={inboundCount > 0 ? '#A7F3D0' : '#CBD5E1'} />
        <circle cx="131" cy="77" r="2.3" fill={outboundCount > 0 ? '#BAE6FD' : '#CBD5E1'} />
        <circle cx="131" cy="87" r="2.3" fill={hasAnomalous ? '#FDA4AF' : '#A7F3D0'} />
      </g>

      <ellipse
        cx="105"
        cy="34"
        rx="34"
        ry="11"
        fill="none"
        stroke={accent}
        strokeWidth="1.2"
        strokeOpacity="0.55"
        strokeDasharray="5 3"
      />
      <g transform="translate(105, 19)">
        <path
          d="M 0 -10 L 9 -6 L 9 2 C 9 7.5 4.5 11 0 12.5 C -4.5 11 -9 7.5 -9 2 L -9 -6 Z"
          fill={accent}
          fillOpacity="0.92"
          stroke="white"
          strokeWidth="1.1"
        />
        {hasAnomalous ? (
          <path
            d="M 0 -4 L 0 2 M 0 5.5 L 0 6"
            fill="none"
            stroke="white"
            strokeWidth="1.7"
            strokeLinecap="round"
          />
        ) : (
          <path
            d="M -3.5 1.5 L -1 4 L 4 -1.5"
            fill="none"
            stroke="white"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}
      </g>
    </svg>
  );
}

export function AccessAnalyzeModal({ open, graph, onClose }: AccessAnalyzeModalProps) {
  const uid = useId().replace(/:/g, '');
  const prefersReducedMotion = Boolean(useReducedMotion());

  const [viewMode, setViewMode] = useState<'3d' | 'table'>('3d');
  const [directionFilter, setDirectionFilter] = useState<DirectionFilter>('all');
  const [selectedPort, setSelectedPort] = useState<number | 'all'>('all');
  const [query, setQuery] = useState('');
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const stageRef = useRef<HTMLDivElement>(null);
  const leftListRef = useRef<HTMLDivElement>(null);
  const rightListRef = useRef<HTMLDivElement>(null);
  const centerCardRef = useRef<HTMLDivElement>(null);
  const inboundRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const outboundRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const rafRef = useRef<number | null>(null);
  const [geometry, setGeometry] = useState<StageGeometry | null>(null);

  useEffect(() => {
    if (!open) return;
    setDirectionFilter('all');
    setSelectedPort('all');
    setQuery('');
    setHoveredId(null);
  }, [open, graph?.id]);

  const { inbound: allInbound, outbound: allOutbound } = useMemo(
    () => (graph ? buildRelationRows(graph) : { inbound: [], outbound: [] }),
    [graph],
  );

  const maxHits = useMemo(
    () => Math.max(1, ...allInbound.map((r) => r.hits24h), ...allOutbound.map((r) => r.hits24h)),
    [allInbound, allOutbound],
  );

  const filteredInbound = useMemo(() => {
    if (directionFilter === 'outbound') return [];
    const q = query.trim().toLowerCase();
    return allInbound.filter((row) => {
      if (selectedPort !== 'all' && row.localPort !== selectedPort) return false;
      if (q) {
        const hay = `${row.peerIp} ${row.peerHost} ${row.localPort ?? ''} ${row.localService ?? ''} ${row.tierLabel}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allInbound, directionFilter, selectedPort, query]);

  const filteredOutbound = useMemo(() => {
    if (directionFilter === 'inbound') return [];
    const q = query.trim().toLowerCase();
    return allOutbound.filter((row) => {
      if (q) {
        const hay = `${row.peerIp} ${row.peerPort ?? ''} ${row.peerHost} ${row.tierLabel}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [allOutbound, directionFilter, query]);

  const tableRows = useMemo(
    () => [...filteredInbound, ...filteredOutbound],
    [filteredInbound, filteredOutbound],
  );

  const anomalousCount = useMemo(
    () =>
      allInbound.filter((r) => r.tier === 'anomalous').length +
      allOutbound.filter((r) => r.tier === 'anomalous').length,
    [allInbound, allOutbound],
  );

  const showInboundCol = directionFilter !== 'outbound';
  const showOutboundCol = directionFilter !== 'inbound';

  const measure = useCallback(() => {
    if (!open || viewMode !== '3d') return;
    const stage = stageRef.current;
    if (!stage) return;

    const stageRect = stage.getBoundingClientRect();
    if (stageRect.width === 0 || stageRect.height === 0) return;

    const leftRect = leftListRef.current?.getBoundingClientRect() ?? stageRect;
    const rightRect = rightListRef.current?.getBoundingClientRect() ?? stageRect;
    const leftListTop = Math.max(0, leftRect.top - stageRect.top);
    const leftListBottom = Math.min(stageRect.height, leftRect.bottom - stageRect.top);
    const rightListTop = Math.max(0, rightRect.top - stageRect.top);
    const rightListBottom = Math.min(stageRect.height, rightRect.bottom - stageRect.top);

    const inboundAnchors: Record<string, AnchorPoint> = {};
    for (const row of filteredInbound) {
      const el = inboundRefs.current[row.id];
      if (!el) continue;
      const r = el.getBoundingClientRect();
      const midY = r.top - stageRect.top + r.height / 2;
      inboundAnchors[row.id] = {
        x: r.right - stageRect.left,
        y: midY,
        visible: midY >= leftListTop - 6 && midY <= leftListBottom + 6,
      };
    }

    const outboundAnchors: Record<string, AnchorPoint> = {};
    for (const row of filteredOutbound) {
      const el = outboundRefs.current[row.id];
      if (!el) continue;
      const r = el.getBoundingClientRect();
      const midY = r.top - stageRect.top + r.height / 2;
      outboundAnchors[row.id] = {
        x: r.left - stageRect.left,
        y: midY,
        visible: midY >= rightListTop - 6 && midY <= rightListBottom + 6,
      };
    }

    const centerEl = centerCardRef.current;
    const centerRect = centerEl?.getBoundingClientRect();
    const centerLeft: AnchorPoint = centerRect
      ? {
          x: centerRect.left - stageRect.left + 6,
          y: centerRect.top - stageRect.top + centerRect.height * 0.44,
          visible: true,
        }
      : { x: stageRect.width * 0.45, y: stageRect.height / 2, visible: true };
    const centerRight: AnchorPoint = centerRect
      ? {
          x: centerRect.right - stageRect.left - 6,
          y: centerRect.top - stageRect.top + centerRect.height * 0.44,
          visible: true,
        }
      : { x: stageRect.width * 0.55, y: stageRect.height / 2, visible: true };

    setGeometry({
      width: stageRect.width,
      height: stageRect.height,
      leftListTop,
      leftListBottom,
      rightListTop,
      rightListBottom,
      inbound: inboundAnchors,
      outbound: outboundAnchors,
      centerLeft,
      centerRight,
    });
  }, [open, viewMode, filteredInbound, filteredOutbound]);

  const scheduleMeasure = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure]);

  useLayoutEffect(() => {
    if (!open || viewMode !== '3d') return;
    measure();
    const stage = stageRef.current;
    if (!stage) return;

    const ro = new ResizeObserver(measure);
    ro.observe(stage);
    if (leftListRef.current) ro.observe(leftListRef.current);
    if (rightListRef.current) ro.observe(rightListRef.current);
    if (centerCardRef.current) ro.observe(centerCardRef.current);
    Object.values(inboundRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });
    Object.values(outboundRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });

    return () => {
      ro.disconnect();
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [open, measure, viewMode, directionFilter, selectedPort]);

  if (!graph) return null;

  const kindLabel = graph.kind === 'asset' ? '资产端口与访问关系' : '服务端口访问关系';
  const is3D = viewMode === '3d';
  const totalCount = allInbound.length + allOutbound.length;
  const stageGridClass =
    showInboundCol && showOutboundCol
      ? 'lg:grid-cols-[minmax(0,1.15fr)_minmax(216px,0.82fr)_minmax(0,1.15fr)] lg:gap-12'
      : showInboundCol
        ? 'lg:grid-cols-[minmax(0,1.45fr)_minmax(220px,0.85fr)] lg:gap-14'
        : 'lg:grid-cols-[minmax(220px,0.85fr)_minmax(0,1.45fr)] lg:gap-14';

  let animatedCount = 0;

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${graph.title} · 访问关系分析`}
      subtitle={`${kindLabel} · ${graph.ip}${graph.hostname ? ` · ${graph.hostname}` : ''}`}
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-3">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            左侧展示访问本机开放端口的入站来源，右侧展示本机主动发起的出站访问目的，可切换 2.5D 立体视图或表格视图排查
          </span>
          <AegisButton variant="default" onClick={onClose}>
            关闭
          </AegisButton>
        </div>
      }
    >
      <div className="space-y-3" role="group" aria-label={`${graph.title} 访问关系分析`}>
        {/* 顶部工具栏：关系摘要 + 2.5D 立体视图 / 表格视图切换（与微隔离收敛一致） */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
            <span className="font-semibold text-slate-900 dark:text-white">
              {graph.kind === 'asset' ? '主机访问关系拓扑' : '服务访问关系拓扑'}
            </span>
            <span className="font-mono text-slate-600 dark:text-slate-300 tabular-nums">
              {graph.ip}
            </span>
            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
            <div className="inline-flex flex-wrap items-center gap-2 text-[11.5px] tabular-nums">
              <span className="font-medium text-slate-600 dark:text-slate-300">
                开放端口 <strong className="font-mono text-slate-900 dark:text-white">{graph.ports.length}</strong>
              </span>
              <span className="font-medium text-emerald-700 dark:text-emerald-400">
                入站访问源 <strong className="font-mono">{allInbound.length}</strong>
              </span>
              <span className="font-medium text-sky-700 dark:text-sky-400">
                出站目的 <strong className="font-mono">{allOutbound.length}</strong>
              </span>
              {anomalousCount > 0 && (
                <span className="font-semibold text-rose-600 dark:text-rose-400">
                  异常/高危关注 <strong className="font-mono">{anomalousCount}</strong>
                </span>
              )}
            </div>
          </div>

          <div className="inline-flex items-center gap-1 rounded-xl border border-slate-200/90 bg-slate-100/75 p-0.5 dark:border-white/10 dark:bg-white/[0.04]">
            <button
              type="button"
              onClick={() => setViewMode('3d')}
              aria-pressed={is3D}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                is3D
                  ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Box className="size-3.5" aria-hidden="true" />
              2.5D 立体视图
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={!is3D}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                !is3D
                  ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Table2 className="size-3.5" aria-hidden="true" />
              表格视图
            </button>
          </div>
        </div>

        {/* 方向 + 开放端口分层筛选与检索条（与微隔离收敛一致） */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-2.5 py-1.5 dark:border-white/[0.08] dark:bg-white/[0.025]">
          <div className="flex flex-wrap items-center gap-1 text-[11px]">
            {(
              [
                { id: 'all', label: `全部关系 ${totalCount}` },
                { id: 'inbound', label: `入站访问源 ${allInbound.length}` },
                { id: 'outbound', label: `出站目的 ${allOutbound.length}` },
              ] as const
            ).map((tab) => {
              const active = directionFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setDirectionFilter(tab.id)}
                  className={`rounded-lg px-2 py-1 font-medium tabular-nums transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'bg-white text-violet-700 shadow-xs ring-1 ring-violet-500/25 dark:bg-slate-800 dark:text-violet-300'
                      : 'text-slate-600 hover:bg-white/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/[0.04] dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}

            {directionFilter !== 'outbound' && graph.ports.length > 1 && (
              <>
                <span className="mx-1 h-3.5 w-px bg-slate-200 dark:bg-white/10" aria-hidden="true" />
                <button
                  type="button"
                  aria-pressed={selectedPort === 'all'}
                  onClick={() => setSelectedPort('all')}
                  className={`rounded-lg px-2 py-1 font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    selectedPort === 'all'
                      ? 'bg-white text-slate-900 shadow-xs ring-1 ring-slate-300/80 dark:bg-slate-800 dark:text-white dark:ring-white/15'
                      : 'text-slate-500 hover:bg-white/60 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  全部端口
                </button>
                {graph.ports.map((port) => {
                  const active = selectedPort === port.port;
                  return (
                    <button
                      key={`${port.port}-${port.protocol}`}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setSelectedPort((cur) => (cur === port.port ? 'all' : port.port))}
                      className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 font-mono tabular-nums transition-colors whitespace-nowrap cursor-pointer ${
                        active
                          ? 'bg-white text-violet-700 shadow-xs ring-1 ring-violet-500/25 dark:bg-slate-800 dark:text-violet-300'
                          : 'text-slate-600 hover:bg-white/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/[0.04] dark:hover:text-slate-200'
                      }`}
                    >
                      {port.highRisk && (
                        <span className="size-1.5 rounded-full bg-rose-500 shrink-0" aria-hidden="true" />
                      )}
                      <span>:{port.port}</span>
                      <span className="font-sans text-[10px] opacity-75">{port.service}</span>
                    </button>
                  );
                })}
              </>
            )}
          </div>

          <div className="relative flex items-center">
            <Search
              className="pointer-events-none absolute left-2 size-3 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="筛选 IP、主机名或端口..."
              aria-label="筛选访问关系 IP、主机名或端口"
              className="h-7 w-48 rounded-lg border border-slate-200/90 bg-white pl-6.5 pr-6 text-[11px] font-mono text-slate-800 placeholder:font-sans placeholder:text-slate-400 focus:border-violet-500 focus:outline-none dark:border-white/12 dark:bg-slate-900/90 dark:text-slate-100"
            />
            {query && (
              <button
                type="button"
                aria-label="清空筛选"
                onClick={() => setQuery('')}
                className="absolute right-1.5 rounded p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="size-3" />
              </button>
            )}
          </div>
        </div>

        {/* 视图 A：2.5D 立体空间拓扑图（与微隔离收敛 & 阻断日志外联分析一致） */}
        {is3D ? (
          <div className="relative overflow-hidden rounded-2xl border border-slate-200/90 bg-gradient-to-br from-slate-50 via-white to-violet-50/40 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:border-white/12 dark:from-[#070B16] dark:via-[#0D1426] dark:to-[#131B33] dark:shadow-none">
            {/* 30° 等轴测菱形网格底纹 */}
            <svg
              className="pointer-events-none absolute inset-0 size-full opacity-55 dark:opacity-35"
              aria-hidden="true"
            >
              <defs>
                <pattern
                  id={`accessIsoGrid-${uid}`}
                  width="48"
                  height="28"
                  patternUnits="userSpaceOnUse"
                >
                  <path
                    d="M 24 0 L 48 14 L 24 28 L 0 14 Z"
                    fill="none"
                    className="stroke-slate-300/55 dark:stroke-indigo-400/20"
                    strokeWidth="0.75"
                  />
                </pattern>
                <radialGradient id={`accessStageGlow-${uid}`} cx="50%" cy="50%" r="54%">
                  <stop
                    offset="0%"
                    stopColor={anomalousCount > 0 ? '#8B5CF6' : '#10B981'}
                    stopOpacity="0.14"
                  />
                  <stop offset="55%" stopColor="#8B5CF6" stopOpacity="0.05" />
                  <stop offset="100%" stopColor="transparent" stopOpacity="0" />
                </radialGradient>
              </defs>
              <rect width="100%" height="100%" fill={`url(#accessIsoGrid-${uid})`} />
              <rect width="100%" height="100%" fill={`url(#accessStageGlow-${uid})`} />
            </svg>

            <div
              ref={stageRef}
              className={`relative grid min-h-[340px] items-center gap-5 ${stageGridClass}`}
            >
              {/* SVG 多层光束导管 + 方向箭头 + 2.5D 棱镜 */}
              {geometry && geometry.width > 560 && (
                <svg
                  className="pointer-events-none absolute inset-0 hidden size-full overflow-visible lg:block"
                  viewBox={`0 0 ${geometry.width} ${geometry.height}`}
                  aria-hidden="true"
                >
                  <defs>
                    <filter id={`accessGlow-${uid}`} x="-20%" y="-20%" width="140%" height="140%">
                      <feGaussianBlur stdDeviation="2.8" result="blur" />
                      <feMerge>
                        <feMergeNode in="blur" />
                        <feMergeNode in="SourceGraphic" />
                      </feMerge>
                    </filter>
                    <clipPath id={`accessLeftClip-${uid}`}>
                      <rect
                        x="0"
                        y={Math.max(0, geometry.leftListTop - 10)}
                        width={geometry.width}
                        height={Math.max(60, geometry.leftListBottom - geometry.leftListTop + 20)}
                      />
                    </clipPath>
                    <clipPath id={`accessRightClip-${uid}`}>
                      <rect
                        x="0"
                        y={Math.max(0, geometry.rightListTop - 10)}
                        width={geometry.width}
                        height={Math.max(60, geometry.rightListBottom - geometry.rightListTop + 20)}
                      />
                    </clipPath>
                  </defs>

                  {/* 入站访问源 → 当前资产 光束 */}
                  {showInboundCol && (
                    <g clipPath={`url(#accessLeftClip-${uid})`}>
                      {filteredInbound.map((row, idx) => {
                        const start = geometry.inbound[row.id];
                        if (!start || !start.visible) return null;
                        const end = geometry.centerLeft;
                        const isHovered = hoveredId === row.id;
                        const dimmed = hoveredId !== null && !isHovered;
                        const meta = TIER_META[row.tier];

                        const arrowTipX = end.x - 1;
                        const arrowBaseX = end.x - 8;
                        const dx = Math.max(40, arrowBaseX - start.x);
                        const c1x = start.x + dx * 0.45;
                        const c2x = arrowBaseX - dx * 0.45;
                        const pathD = `M ${start.x} ${start.y} C ${c1x} ${start.y}, ${c2x} ${end.y}, ${arrowBaseX} ${end.y}`;
                        const arrowPoints = `${arrowTipX},${end.y} ${arrowTipX - 9},${end.y - 4.2} ${arrowTipX - 6.6},${end.y} ${arrowTipX - 9},${end.y + 4.2}`;
                        const weightRatio =
                          Math.log10(Math.max(10, row.hits24h)) / Math.log10(Math.max(100, maxHits));
                        const coreWidth = isHovered ? 3 : Math.max(1.5, 1.5 + weightRatio * 1.4);
                        const animateBeam = !prefersReducedMotion && animatedCount < 8;
                        if (animateBeam) animatedCount += 1;

                        return (
                          <g
                            key={row.id}
                            opacity={dimmed ? 0.2 : 1}
                            className="transition-opacity duration-150"
                          >
                            <path
                              d={pathD}
                              fill="none"
                              stroke={meta.beamStroke}
                              strokeWidth={coreWidth + (isHovered ? 5.5 : 3.2)}
                              strokeOpacity={isHovered ? 0.24 : 0.12}
                              strokeLinecap="round"
                            />
                            <path
                              d={pathD}
                              fill="none"
                              stroke={meta.beamStroke}
                              strokeWidth={coreWidth}
                              strokeOpacity={isHovered ? 1 : 0.82}
                              strokeDasharray={row.tier === 'anomalous' ? '5 4' : undefined}
                              strokeLinecap="round"
                              filter={isHovered ? `url(#accessGlow-${uid})` : undefined}
                            />
                            <circle
                              cx={start.x}
                              cy={start.y}
                              r="3.2"
                              fill={meta.beamStroke}
                              stroke="white"
                              strokeWidth="1.2"
                            />
                            <polygon points={arrowPoints} fill={meta.beamStroke} opacity={0.9} />
                            {animateBeam && (
                              <circle
                                r={isHovered ? '3.1' : '2.4'}
                                fill="#FFFFFF"
                                stroke={meta.beamStroke}
                                strokeWidth="1.4"
                              >
                                <animateMotion
                                  dur={`${Math.max(1.4, 2.7 - weightRatio * 1.1)}s`}
                                  begin={`${(idx * 0.28) % 1.4}s`}
                                  repeatCount="indefinite"
                                  path={pathD}
                                />
                              </circle>
                            )}
                          </g>
                        );
                      })}
                    </g>
                  )}

                  {/* 当前资产 → 出站访问目的 光束 */}
                  {showOutboundCol && (
                    <g clipPath={`url(#accessRightClip-${uid})`}>
                      {filteredOutbound.map((row, idx) => {
                        const end = geometry.outbound[row.id];
                        if (!end || !end.visible) return null;
                        const start = geometry.centerRight;
                        const isHovered = hoveredId === row.id;
                        const dimmed = hoveredId !== null && !isHovered;
                        const strokeColor =
                          row.tier === 'anomalous'
                            ? '#F43F5E'
                            : row.tier === 'medium'
                              ? '#8B5CF6'
                              : '#0EA5E9';

                        const arrowTipX = end.x - 1;
                        const arrowBaseX = end.x - 8;
                        const dx = Math.max(40, arrowBaseX - start.x);
                        const c1x = start.x + dx * 0.45;
                        const c2x = arrowBaseX - dx * 0.45;
                        const pathD = `M ${start.x} ${start.y} C ${c1x} ${start.y}, ${c2x} ${end.y}, ${arrowBaseX} ${end.y}`;
                        const arrowPoints = `${arrowTipX},${end.y} ${arrowTipX - 9},${end.y - 4.2} ${arrowTipX - 6.6},${end.y} ${arrowTipX - 9},${end.y + 4.2}`;
                        const weightRatio =
                          Math.log10(Math.max(10, row.hits24h)) / Math.log10(Math.max(100, maxHits));
                        const coreWidth = isHovered ? 3 : Math.max(1.5, 1.5 + weightRatio * 1.4);
                        const animateBeam = !prefersReducedMotion && animatedCount < 14;
                        if (animateBeam) animatedCount += 1;

                        return (
                          <g
                            key={row.id}
                            opacity={dimmed ? 0.2 : 1}
                            className="transition-opacity duration-150"
                          >
                            <path
                              d={pathD}
                              fill="none"
                              stroke={strokeColor}
                              strokeWidth={coreWidth + (isHovered ? 5.5 : 3.2)}
                              strokeOpacity={isHovered ? 0.24 : 0.12}
                              strokeLinecap="round"
                            />
                            <path
                              d={pathD}
                              fill="none"
                              stroke={strokeColor}
                              strokeWidth={coreWidth}
                              strokeOpacity={isHovered ? 1 : 0.82}
                              strokeDasharray={row.tier === 'anomalous' ? '5 4' : undefined}
                              strokeLinecap="round"
                              filter={isHovered ? `url(#accessGlow-${uid})` : undefined}
                            />
                            <circle
                              cx={start.x}
                              cy={start.y}
                              r="3.2"
                              fill={strokeColor}
                              stroke="white"
                              strokeWidth="1.2"
                            />
                            <polygon points={arrowPoints} fill={strokeColor} opacity={0.9} />
                            {animateBeam && (
                              <circle
                                r={isHovered ? '3.1' : '2.4'}
                                fill="#FFFFFF"
                                stroke={strokeColor}
                                strokeWidth="1.4"
                              >
                                <animateMotion
                                  dur={`${Math.max(1.4, 2.7 - weightRatio * 1.1)}s`}
                                  begin={`${(idx * 0.32) % 1.5}s`}
                                  repeatCount="indefinite"
                                  path={pathD}
                                />
                              </circle>
                            )}
                          </g>
                        );
                      })}
                    </g>
                  )}
                </svg>
              )}

              {/* 左侧：入站访问源节点清单 */}
              {showInboundCol && (
                <div className="relative z-10 min-w-0 space-y-2">
                  <div className="flex items-center justify-between px-1">
                    <span className="inline-flex items-center gap-1.5 text-[11.5px] font-semibold text-slate-700 dark:text-slate-200">
                      <ArrowDownLeft className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                      入站访问源
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                      {filteredInbound.length} 条
                    </span>
                  </div>

                  <div
                    ref={leftListRef}
                    onScroll={scheduleMeasure}
                    className="max-h-[344px] overflow-y-auto workspace-scroll space-y-2 pr-1"
                  >
                    {filteredInbound.length === 0 ? (
                      <div className="rounded-xl border border-dashed border-slate-300/80 bg-white/80 px-3.5 py-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-white/[0.03] dark:text-slate-400">
                        暂无匹配的入站访问源记录
                      </div>
                    ) : (
                      filteredInbound.map((row) => {
                        const meta = TIER_META[row.tier];
                        const isHovered = hoveredId === row.id;
                        const barWidthPct = Math.max(10, Math.round((row.hits24h / maxHits) * 100));
                        return (
                          <div
                            key={row.id}
                            ref={(el) => {
                              inboundRefs.current[row.id] = el;
                            }}
                            onMouseEnter={() => setHoveredId(row.id)}
                            onMouseLeave={() => setHoveredId((cur) => (cur === row.id ? null : cur))}
                            className={`rounded-xl border px-3 py-2.5 transition-all duration-150 ${
                              isHovered
                                ? 'border-violet-400/85 bg-white shadow-[0_8px_20px_-12px_rgba(124,58,237,0.32)] dark:border-violet-400/60 dark:bg-slate-900/95'
                                : row.tier === 'anomalous'
                                  ? 'border-rose-200/90 bg-rose-50/45 dark:border-rose-500/30 dark:bg-rose-500/[0.07]'
                                  : 'border-slate-200/90 bg-white/90 hover:border-slate-300 dark:border-white/10 dark:bg-slate-900/75 dark:hover:border-white/25'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                                  {row.peerIp}
                                </span>
                                {row.localPort !== undefined && (
                                  <span
                                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
                                      row.highRiskPort
                                        ? 'bg-rose-500/12 text-rose-700 dark:text-rose-300'
                                        : 'bg-slate-100 text-slate-600 dark:bg-white/[0.07] dark:text-slate-300'
                                    }`}
                                  >
                                    → :{row.localPort} {row.localService}
                                  </span>
                                )}
                              </div>
                              <span className="font-mono text-[11px] font-medium tabular-nums text-slate-600 dark:text-slate-300">
                                {row.hits24h.toLocaleString('zh-CN')} 次/24h
                              </span>
                            </div>

                            <div
                              className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.06]"
                              aria-hidden="true"
                            >
                              <div
                                className={`h-full rounded-full transition-all duration-300 ${meta.barTone}`}
                                style={{ width: `${barWidthPct}%` }}
                              />
                            </div>

                            <div className="mt-1 flex flex-wrap items-center justify-between gap-x-2 text-[11px]">
                              <span className="flex min-w-0 items-center gap-1.5">
                                <span
                                  className={`inline-flex items-center gap-1 font-medium whitespace-nowrap ${meta.textTone}`}
                                >
                                  <span
                                    className={`size-1.5 rounded-full ${meta.dotTone}`}
                                    aria-hidden="true"
                                  />
                                  {row.tierLabel}
                                </span>
                                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                                  ·
                                </span>
                                <span className="truncate text-slate-600 dark:text-slate-400">
                                  {row.peerHost}
                                </span>
                              </span>
                              <span className="text-[10.5px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                                {row.lastSeen}
                              </span>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              )}

              {/* 中央：2.5D 等轴测当前资产/服务平台 */}
              <div
                ref={centerCardRef}
                className="relative z-10 flex flex-col items-center justify-center rounded-2xl border border-slate-200/85 bg-white/92 px-4 py-4 text-center shadow-[0_14px_36px_-16px_rgba(15,23,42,0.2)] backdrop-blur-md dark:border-white/12 dark:bg-slate-900/90"
              >
                <AssetServerIsoDiorama
                  hasAnomalous={anomalousCount > 0}
                  inboundCount={allInbound.length}
                  outboundCount={allOutbound.length}
                  uid={uid}
                />

                <div className="mt-1 space-y-1.5 w-full">
                  <div className="inline-flex items-center gap-1.5 text-[11px] font-medium text-violet-700 dark:text-violet-300">
                    {anomalousCount > 0 ? (
                      <ShieldAlert className="size-3.5 text-rose-500" aria-hidden="true" />
                    ) : (
                      <ShieldCheck className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                    )}
                    <span>{graph.kind === 'asset' ? '当前测绘资产' : '当前服务主机'}</span>
                  </div>
                  <p className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-white">
                    {graph.ip}
                  </p>
                  {graph.hostname && (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {graph.hostname}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center justify-center gap-1 pt-1">
                    {graph.ports.map((port) => (
                      <span
                        key={`${port.port}-${port.protocol}`}
                        className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 font-mono text-[10px] font-medium tabular-nums ${
                          port.highRisk
                            ? 'bg-rose-500/12 text-rose-700 dark:text-rose-300'
                            : 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300'
                        }`}
                      >
                        {port.port}/{port.protocol}
                      </span>
                    ))}
                  </div>

                  <div className="flex items-center justify-center gap-2.5 pt-1 text-[11px] tabular-nums">
                    <span className="font-medium text-emerald-700 dark:text-emerald-300">
                      入站 {allInbound.length}
                    </span>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">/</span>
                    <span className="font-medium text-sky-700 dark:text-sky-300">
                      出站 {allOutbound.length}
                    </span>
                  </div>
                </div>
              </div>

              {/* 右侧：出站访问目的节点清单 */}
              {showOutboundCol && (
                <div className="relative z-10 min-w-0 space-y-2">
                  <div className="flex items-center justify-between px-1">
                    <span className="inline-flex items-center gap-1.5 text-[11.5px] font-semibold text-slate-700 dark:text-slate-200">
                      <ArrowUpRight className="size-3.5 text-sky-600 dark:text-sky-400" />
                      出站访问目的
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                      {filteredOutbound.length} 条
                    </span>
                  </div>

                  <div
                    ref={rightListRef}
                    onScroll={scheduleMeasure}
                    className="max-h-[344px] overflow-y-auto workspace-scroll space-y-2 pr-1"
                  >
                    {filteredOutbound.length === 0 ? (
                      <div className="rounded-xl border border-dashed border-slate-300/80 bg-white/80 px-3.5 py-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-white/[0.03] dark:text-slate-400">
                        暂无匹配的出站访问目的记录
                      </div>
                    ) : (
                      filteredOutbound.map((row) => {
                        const meta = TIER_META[row.tier];
                        const isHovered = hoveredId === row.id;
                        const barWidthPct = Math.max(10, Math.round((row.hits24h / maxHits) * 100));
                        const barTone =
                          row.tier === 'high' ? 'bg-sky-500/85 dark:bg-sky-400/85' : meta.barTone;
                        return (
                          <div
                            key={row.id}
                            ref={(el) => {
                              outboundRefs.current[row.id] = el;
                            }}
                            onMouseEnter={() => setHoveredId(row.id)}
                            onMouseLeave={() => setHoveredId((cur) => (cur === row.id ? null : cur))}
                            className={`rounded-xl border px-3 py-2.5 transition-all duration-150 ${
                              isHovered
                                ? 'border-violet-400/85 bg-white shadow-[0_8px_20px_-12px_rgba(124,58,237,0.32)] dark:border-violet-400/60 dark:bg-slate-900/95'
                                : row.tier === 'anomalous'
                                  ? 'border-rose-200/90 bg-rose-50/45 dark:border-rose-500/30 dark:bg-rose-500/[0.07]'
                                  : 'border-slate-200/90 bg-white/90 hover:border-slate-300 dark:border-white/10 dark:bg-slate-900/75 dark:hover:border-white/25'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                              <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                                {row.peerIp}
                                {row.peerPort ? `:${row.peerPort}` : ''}
                              </span>
                              <span className="font-mono text-[11px] font-medium tabular-nums text-slate-600 dark:text-slate-300">
                                {row.hits24h.toLocaleString('zh-CN')} 次/24h
                              </span>
                            </div>

                            <div
                              className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.06]"
                              aria-hidden="true"
                            >
                              <div
                                className={`h-full rounded-full transition-all duration-300 ${barTone}`}
                                style={{ width: `${barWidthPct}%` }}
                              />
                            </div>

                            <div className="mt-1 flex flex-wrap items-center justify-between gap-x-2 text-[11px]">
                              <span className="flex min-w-0 items-center gap-1.5">
                                <span
                                  className={`inline-flex items-center gap-1 font-medium whitespace-nowrap ${
                                    row.tier === 'high'
                                      ? 'text-sky-700 dark:text-sky-300'
                                      : meta.textTone
                                  }`}
                                >
                                  <span
                                    className={`size-1.5 rounded-full ${
                                      row.tier === 'high' ? 'bg-sky-500' : meta.dotTone
                                    }`}
                                    aria-hidden="true"
                                  />
                                  {row.tierLabel}
                                </span>
                                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                                  ·
                                </span>
                                <span className="truncate text-slate-600 dark:text-slate-400">
                                  {row.peerHost}
                                </span>
                              </span>
                              <span className="text-[10.5px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                                {row.lastSeen}
                              </span>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        ) : (
          /* 视图 B：高密度表格视图（与微隔离收敛 & 阻断日志表格完全一致） */
          <div className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white dark:border-white/10 dark:bg-white/[0.02]">
            {tableRows.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                <span>当前筛选条件下暂无匹配的访问关系记录</span>
                {(query || selectedPort !== 'all' || directionFilter !== 'all') && (
                  <button
                    type="button"
                    onClick={() => {
                      setQuery('');
                      setSelectedPort('all');
                      setDirectionFilter('all');
                    }}
                    className="ml-2 font-medium text-violet-700 hover:underline dark:text-violet-300 cursor-pointer"
                  >
                    恢复全部
                  </button>
                )}
              </div>
            ) : (
              <div className="max-h-[410px] overflow-auto workspace-scroll">
                <table className="w-full min-w-[680px] border-separate border-spacing-0 text-left text-xs">
                  <thead className="sticky top-0 z-10 bg-slate-50/95 backdrop-blur-sm text-[11px] text-slate-500 dark:bg-slate-900/95 dark:text-slate-400">
                    <tr>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        方向
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        对端 IP / 端口
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        业务节点标识
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        本机端口 / 服务
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        24h 访问频次
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                        基线属性
                      </th>
                      <th className="border-b border-slate-200/80 px-3.5 py-2.5 text-right font-medium dark:border-white/[0.08]">
                        最近活跃
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/75 dark:divide-white/[0.06]">
                    {tableRows.map((row) => {
                      const meta = TIER_META[row.tier];
                      const barWidthPct = Math.max(8, Math.round((row.hits24h / maxHits) * 100));
                      return (
                        <tr
                          key={row.id}
                          className={`transition-colors ${
                            row.tier === 'anomalous'
                              ? 'bg-rose-50/40 hover:bg-rose-50/70 dark:bg-rose-500/[0.06] dark:hover:bg-rose-500/[0.1]'
                              : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.025]'
                          }`}
                        >
                          <td className="px-3.5 py-2.5 whitespace-nowrap">
                            {row.direction === 'inbound' ? (
                              <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/12 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                                <ArrowDownLeft className="size-3" aria-hidden="true" />
                                入站访问
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-md bg-sky-500/12 px-2 py-0.5 text-[11px] font-medium text-sky-700 dark:text-sky-300">
                                <ArrowUpRight className="size-3" aria-hidden="true" />
                                出站目的
                              </span>
                            )}
                          </td>
                          <td className="px-3.5 py-2.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100 whitespace-nowrap">
                            {row.peerIp}
                            {row.peerPort ? `:${row.peerPort}` : ''}
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-600 dark:text-slate-300">
                            {row.peerHost}
                          </td>
                          <td className="px-3.5 py-2.5 whitespace-nowrap">
                            {row.direction === 'inbound' && row.localPort !== undefined ? (
                              <span className="inline-flex items-center gap-1.5">
                                <span className="font-mono font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                                  {row.localPort}/{row.localProtocol}
                                </span>
                                <span className="text-slate-400 dark:text-slate-500">
                                  {row.localService}
                                </span>
                                {row.highRiskPort && (
                                  <span className="rounded bg-rose-500/12 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                                    高危
                                  </span>
                                )}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-slate-400 dark:text-slate-500">
                                <Server className="size-3" aria-hidden="true" />
                                主动外联
                              </span>
                            )}
                          </td>
                          <td className="px-3.5 py-2.5">
                            <div className="flex items-center gap-2">
                              <span className="w-16 font-mono tabular-nums text-slate-700 dark:text-slate-200">
                                {row.hits24h.toLocaleString('zh-CN')}
                              </span>
                              <div
                                className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.08]"
                                aria-hidden="true"
                              >
                                <div
                                  className={`h-full rounded-full ${
                                    row.direction === 'outbound' && row.tier === 'high'
                                      ? 'bg-sky-500/85 dark:bg-sky-400/85'
                                      : meta.barTone
                                  }`}
                                  style={{ width: `${barWidthPct}%` }}
                                />
                              </div>
                            </div>
                          </td>
                          <td className="px-3.5 py-2.5 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ${meta.pillTone}`}
                            >
                              <span
                                className={`size-1.5 rounded-full ${meta.dotTone}`}
                                aria-hidden="true"
                              />
                              {row.tierLabel}
                            </span>
                          </td>
                          <td className="px-3.5 py-2.5 text-right text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {row.lastSeen}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </AegisModal>
  );
}
