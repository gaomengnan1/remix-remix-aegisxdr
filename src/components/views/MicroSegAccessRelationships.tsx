import React, { useCallback, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useReducedMotion } from 'motion/react';
import { Box, Check, Lock, Search, ShieldAlert, ShieldCheck, Table2, TrendingUp, X } from 'lucide-react';
import type { Neo4jInboundPeer } from './MicroSegmentationDrawer';
import { PeerAccessTrendPopover } from './PeerAccessTrendPopover';

interface MicroSegAccessRelationshipsProps {
  peers: readonly Neo4jInboundPeer[];
  selectedIds: readonly string[];
  onToggle: (peerId: string, checked: boolean) => void;
  onBatchSelect: (peerIds: string[]) => void;
  destination: string;
  protocol: string;
  existingPolicyCount?: number;
  viewMode?: '3d' | 'table';
  onViewModeChange?: (mode: '3d' | 'table') => void;
  showHeaderToolbar?: boolean;
  fillHeight?: boolean;
}

interface AnchorPoint {
  x: number;
  y: number;
  visible: boolean;
}

interface GraphGeometry {
  width: number;
  height: number;
  listTop: number;
  listBottom: number;
  peers: Record<string, AnchorPoint>;
  defaultDeny?: AnchorPoint;
  target: AnchorPoint;
}

type StabilityFilter = 'all' | 'high' | 'medium' | 'anomalous' | 'allowed';

const STABILITY_META = {
  high: {
    label: '高频稳定',
    textTone: 'text-emerald-700 dark:text-emerald-300',
    pillTone: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
    dotTone: 'bg-emerald-500',
    barTone: 'bg-emerald-500/85 dark:bg-emerald-400/85',
    beamStroke: '#10B981',
    beamGlow: 'rgba(16, 185, 129, 0.28)',
  },
  medium: {
    label: '低频业务',
    textTone: 'text-amber-700 dark:text-amber-300',
    pillTone: 'bg-amber-500/12 text-amber-700 dark:text-amber-300',
    dotTone: 'bg-amber-500',
    barTone: 'bg-amber-500/85 dark:bg-amber-400/85',
    beamStroke: '#8B5CF6',
    beamGlow: 'rgba(139, 92, 246, 0.28)',
  },
  anomalous: {
    label: '异常来源',
    textTone: 'text-rose-700 dark:text-rose-300',
    pillTone: 'bg-rose-500/12 text-rose-700 dark:text-rose-300',
    dotTone: 'bg-rose-500',
    barTone: 'bg-rose-500/85 dark:bg-rose-400/85',
    beamStroke: '#8B5CF6',
    beamGlow: 'rgba(139, 92, 246, 0.28)',
  },
} as const;

function cubicBezierAt(t: number, p0: number, p1: number, p2: number, p3: number) {
  const mt = 1 - t;
  return mt * mt * mt * p0 + 3 * mt * mt * t * p1 + 3 * mt * t * t * p2 + t * t * t * p3;
}

/** 2.5D 高精度等轴测目标服务器立体基座 */
function TargetServerIsoDiorama({
  shielded,
  allowCount,
  denyCount,
  uid,
}: {
  shielded: boolean;
  allowCount: number;
  denyCount: number;
  uid: string;
}) {
  const accent = shielded ? '#10B981' : '#F43F5E';
  const secondary = shielded ? '#14B8A6' : '#FB7185';
  const topGrad = shielded ? `isoTopSafe-${uid}` : `isoTopDeny-${uid}`;
  const leftFill = shielded ? '#0D9488' : '#E11D48';
  const rightFill = shielded ? '#115E59' : '#9F1239';

  return (
    <svg viewBox="0 0 210 166" className="mx-auto h-36 w-48 select-none overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id={`isoTopSafe-${uid}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#99F6E4" />
          <stop offset="100%" stopColor="#14B8A6" />
        </linearGradient>
        <linearGradient id={`isoTopDeny-${uid}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#FECDD3" />
          <stop offset="100%" stopColor="#F43F5E" />
        </linearGradient>
        <linearGradient id={`isoRim-${uid}`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor={accent} stopOpacity="0.15" />
          <stop offset="50%" stopColor={accent} stopOpacity="0.55" />
          <stop offset="100%" stopColor={accent} stopOpacity="0.15" />
        </linearGradient>
        <radialGradient id={`isoHalo-${uid}`} cx="50%" cy="55%" r="50%">
          <stop offset="0%" stopColor={accent} stopOpacity="0.28" />
          <stop offset="65%" stopColor={secondary} stopOpacity="0.08" />
          <stop offset="100%" stopColor={accent} stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* 地面能量光晕 */}
      <ellipse cx="105" cy="126" rx="92" ry="34" fill={`url(#isoHalo-${uid})`} />

      {/* 外围防御波纹环 */}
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

      {/* 第一层厚玻璃等轴测平台阴影 */}
      <ellipse cx="105" cy="133" rx="68" ry="25" className="fill-slate-950/15 dark:fill-black/65" />

      {/* 第一层悬浮平台侧面与顶面 */}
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

      {/* 第二层核心基座圆台 */}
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

      {/* 2.5D 等轴测双层服务器主机立方体 */}
      <g strokeLinejoin="round">
        {/* 左侧面 */}
        <path d="M 71 54 L 105 71 L 105 115 L 71 98 Z" fill={leftFill} />
        {/* 右侧面 */}
        <path d="M 105 71 L 139 54 L 139 98 L 105 115 Z" fill={rightFill} />
        {/* 顶面 */}
        <path
          d="M 105 37 L 139 54 L 105 71 L 71 54 Z"
          fill={`url(#${topGrad})`}
          stroke="rgba(255,255,255,0.55)"
          strokeWidth="0.9"
        />

        {/* 左侧机柜入站接口槽与高光 */}
        <g stroke="rgba(255,255,255,0.48)" strokeWidth="1.15" strokeLinecap="round">
          <line x1="77" y1="66" x2="98" y2="76.5" />
          <line x1="77" y1="76" x2="98" y2="86.5" />
          <line x1="77" y1="86" x2="98" y2="96.5" />
        </g>
        <circle cx="74" cy="79" r="3" fill={accent} stroke="white" strokeWidth="1" />

        {/* 右侧状态指示灯矩阵 */}
        <circle cx="131" cy="67" r="2.3" fill={shielded ? '#A7F3D0' : '#FECDD3'} />
        <circle cx="131" cy="77" r="2.3" fill={allowCount > 0 ? '#A7F3D0' : '#FDE68A'} />
        <circle cx="131" cy="87" r="2.3" fill={denyCount > 0 ? '#FDA4AF' : '#A7F3D0'} />
      </g>

      {/* 顶部悬浮空间轨道环 + 卫士微盾 */}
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
        {shielded ? (
          <path d="M -3.5 1.5 L -1 4 L 4 -1.5" fill="none" stroke="white" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
        ) : (
          <path d="M -3 -2 L 3 4 M 3 -2 L -3 4" fill="none" stroke="white" strokeWidth="1.6" strokeLinecap="round" />
        )}
      </g>
    </svg>
  );
}

export function MicroSegAccessRelationships({
  peers,
  selectedIds,
  onToggle,
  onBatchSelect,
  destination,
  protocol,
  existingPolicyCount = 0,
  viewMode: controlledViewMode,
  onViewModeChange,
  showHeaderToolbar = true,
  fillHeight = false,
}: MicroSegAccessRelationshipsProps) {
  const uid = useId().replace(/:/g, '');
  const prefersReducedMotion = Boolean(useReducedMotion());
  const [internalViewMode, setInternalViewMode] = useState<'3d' | 'table'>('3d');
  const viewMode = controlledViewMode ?? internalViewMode;
  const setViewMode = onViewModeChange ?? setInternalViewMode;

  const [hoveredPeerId, setHoveredPeerId] = useState<string | null>(null);
  const [ipQuery, setIpQuery] = useState('');
  const [stabilityFilter, setStabilityFilter] = useState<StabilityFilter>('all');
  const [trendPopover, setTrendPopover] = useState<{
    peer: Neo4jInboundPeer;
    anchorEl: HTMLElement;
  } | null>(null);

  const handleToggleTrendPopover = useCallback(
    (peer: Neo4jInboundPeer, event: React.MouseEvent<HTMLButtonElement>) => {
      event.preventDefault();
      event.stopPropagation();
      const triggerEl = event.currentTarget;
      setTrendPopover((current) =>
        current && current.peer.id === peer.id ? null : { peer, anchorEl: triggerEl }
      );
    },
    []
  );

  const closeTrendPopover = useCallback(() => {
    setTrendPopover(null);
  }, []);

  const stageRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const defaultDenyAnchorRef = useRef<HTMLDivElement>(null);
  const targetAnchorRef = useRef<HTMLDivElement>(null);
  const peerRefs = useRef<Record<string, HTMLLabelElement | null>>({});
  const rafRef = useRef<number | null>(null);
  const [geometry, setGeometry] = useState<GraphGeometry | null>(null);

  const selected = useMemo(() => new Set(selectedIds), [selectedIds]);
  const selectedCount = peers.filter((peer) => selected.has(peer.id)).length;
  const blockedCount = peers.length - selectedCount;
  const maxHits = useMemo(() => Math.max(1, ...peers.map((p) => p.hits24h)), [peers]);
  const recommendedIds = useMemo(
    () => peers.filter((p) => p.stability === 'high' && p.recommendedAllow).map((p) => p.id),
    [peers]
  );

  const countsByTier = useMemo(() => {
    let high = 0;
    let medium = 0;
    let anomalous = 0;
    for (const p of peers) {
      if (p.stability === 'high') high += 1;
      else if (p.stability === 'medium') medium += 1;
      else anomalous += 1;
    }
    return { high, medium, anomalous };
  }, [peers]);

  const filteredPeers = useMemo(() => {
    const q = ipQuery.trim().toLowerCase();
    return peers.filter((peer) => {
      if (stabilityFilter === 'allowed') {
        if (!selected.has(peer.id)) return false;
      } else if (stabilityFilter !== 'all' && peer.stability !== stabilityFilter) {
        return false;
      }
      if (q) {
        return (
          peer.sourceIp.toLowerCase().includes(q) ||
          peer.sourceLabel.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [peers, ipQuery, stabilityFilter, selected]);

  const isManyPeers = peers.length > 5;
  const isFiltered = Boolean(ipQuery.trim()) || stabilityFilter !== 'all';

  const measure = useCallback(() => {
    if (viewMode !== '3d') return;
    const stage = stageRef.current;
    if (!stage) return;

    const stageRect = stage.getBoundingClientRect();
    if (stageRect.width === 0 || stageRect.height === 0) return;

    const listRect = listRef.current?.getBoundingClientRect() ?? stageRect;
    const listTop = Math.max(0, listRect.top - stageRect.top);
    const listBottom = Math.min(stageRect.height, listRect.bottom - stageRect.top);

    const peerAnchors: Record<string, AnchorPoint> = {};
    for (const peer of filteredPeers) {
      const el = peerRefs.current[peer.id];
      if (!el) continue;
      const r = el.getBoundingClientRect();
      const midY = r.top - stageRect.top + r.height / 2;
      peerAnchors[peer.id] = {
        x: r.right - stageRect.left,
        y: midY,
        visible: midY >= listTop - 6 && midY <= listBottom + 6,
      };
    }

    const defaultDenyEl = defaultDenyAnchorRef.current;
    const defaultDenyAnchor: AnchorPoint | undefined = defaultDenyEl
      ? (() => {
          const dr = defaultDenyEl.getBoundingClientRect();
          return {
            x: dr.right - stageRect.left,
            y: dr.top - stageRect.top + dr.height / 2,
            visible: true,
          };
        })()
      : undefined;

    const targetEl = targetAnchorRef.current;
    const targetAnchor: AnchorPoint = targetEl
      ? (() => {
          const tr = targetEl.getBoundingClientRect();
          return {
            x: tr.left - stageRect.left + 8,
            y: tr.top - stageRect.top + tr.height * 0.42,
            visible: true,
          };
        })()
      : { x: stageRect.width * 0.72, y: stageRect.height / 2, visible: true };

    setGeometry({
      width: stageRect.width,
      height: stageRect.height,
      listTop,
      listBottom,
      peers: peerAnchors,
      defaultDeny: defaultDenyAnchor,
      target: targetAnchor,
    });
  }, [filteredPeers, viewMode]);

  const scheduleMeasure = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure]);

  useLayoutEffect(() => {
    if (viewMode !== '3d') return;
    measure();
    const stage = stageRef.current;
    if (!stage) return;

    const ro = new ResizeObserver(measure);
    ro.observe(stage);
    if (listRef.current) ro.observe(listRef.current);
    Object.values(peerRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });
    if (targetAnchorRef.current) ro.observe(targetAnchorRef.current);

    return () => {
      ro.disconnect();
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [measure, viewMode, selectedIds]);

  const is3D = viewMode === '3d';
  const filteredSelectedCount = filteredPeers.filter((p) => selected.has(p.id)).length;
  const allFilteredChecked = filteredPeers.length > 0 && filteredSelectedCount === filteredPeers.length;

  const handleToggleFiltered = () => {
    if (allFilteredChecked) {
      const drop = new Set(filteredPeers.map((p) => p.id));
      onBatchSelect(selectedIds.filter((id) => !drop.has(id)));
    } else {
      onBatchSelect(Array.from(new Set([...selectedIds, ...filteredPeers.map((p) => p.id)])));
    }
  };

  let visibleAnimatedCount = 0;

  return (
    <div
      className={fillHeight ? 'flex flex-1 min-h-0 flex-col gap-2.5' : 'space-y-2.5'}
      role="group"
      aria-label={`到 ${destination} 的访问关系`}
    >
      {/* 可选独立工具栏：2.5D 立体视图 / 表格视图 + 快捷筛选 */}
      {showHeaderToolbar && (
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1 rounded-xl border border-slate-200/90 bg-slate-100/75 p-0.5 dark:border-white/10 dark:bg-white/[0.04]">
            <button
              type="button"
              onClick={() => setViewMode('3d')}
              aria-pressed={is3D}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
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
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                !is3D
                  ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Table2 className="size-3.5" aria-hidden="true" />
              表格视图
            </button>
          </div>

          {peers.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <button
                type="button"
                onClick={() => onBatchSelect(recommendedIds)}
                className="rounded-lg border border-emerald-200 bg-emerald-50/80 px-2.5 py-1 font-medium text-emerald-700 transition-colors hover:bg-emerald-100 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:bg-emerald-500/20 whitespace-nowrap"
              >
                仅选高频稳定 ({recommendedIds.length})
              </button>
              <button
                type="button"
                onClick={() => onBatchSelect(peers.map((p) => p.id))}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 transition-colors hover:border-slate-300 dark:border-white/12 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:border-white/25 whitespace-nowrap"
              >
                全选
              </button>
              <button
                type="button"
                onClick={() => onBatchSelect([])}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-600 transition-colors hover:border-slate-300 dark:border-white/12 dark:bg-white/[0.04] dark:text-slate-400 dark:hover:border-white/25 whitespace-nowrap"
              >
                全不选
              </button>
            </div>
          )}
        </div>
      )}

      {/* 大规模源 IP 检索与基线分层筛选条（源 IP > 5 时展示，支持快速按 IP/节点搜索与分层批量勾选） */}
      {isManyPeers && (
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-2.5 py-1.5 dark:border-white/[0.08] dark:bg-white/[0.025]">
          <div className="flex flex-wrap items-center gap-1 text-[11px]">
            {(
              [
                { id: 'all', label: `全部 ${peers.length}` },
                countsByTier.high > 0 && { id: 'high', label: `高频稳定 ${countsByTier.high}` },
                countsByTier.medium > 0 && { id: 'medium', label: `低频业务 ${countsByTier.medium}` },
                countsByTier.anomalous > 0 && { id: 'anomalous', label: `异常来源 ${countsByTier.anomalous}` },
                { id: 'allowed', label: `已放行 ${selectedCount}` },
              ].filter(Boolean) as Array<{ id: StabilityFilter; label: string }>
            ).map((tab) => {
              const active = stabilityFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setStabilityFilter(tab.id)}
                  className={`rounded-lg px-2 py-1 font-medium tabular-nums transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-white text-violet-700 shadow-xs ring-1 ring-violet-500/25 dark:bg-slate-800 dark:text-violet-300'
                      : 'text-slate-600 hover:bg-white/60 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/[0.04] dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-1.5">
            <div className="relative flex items-center">
              <Search className="pointer-events-none absolute left-2 size-3 text-slate-400" aria-hidden="true" />
              <input
                type="text"
                value={ipQuery}
                onChange={(e) => setIpQuery(e.target.value)}
                placeholder="筛选源 IP 或业务节点..."
                aria-label="筛选源 IP 或业务节点"
                className="h-7 w-44 rounded-lg border border-slate-200/90 bg-white pl-6.5 pr-6 text-[11px] font-mono text-slate-800 placeholder:font-sans placeholder:text-slate-400 focus:border-violet-500 focus:outline-none dark:border-white/12 dark:bg-slate-900/90 dark:text-slate-100"
              />
              {ipQuery && (
                <button
                  type="button"
                  aria-label="清空源 IP 筛选"
                  onClick={() => setIpQuery('')}
                  className="absolute right-1.5 rounded p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="size-3" />
                </button>
              )}
            </div>

            {isFiltered && filteredPeers.length > 0 && (
              <button
                type="button"
                onClick={handleToggleFiltered}
                className="h-7 rounded-lg border border-violet-200/90 bg-violet-50/80 px-2 text-[11px] font-medium text-violet-700 transition-colors hover:bg-violet-100 dark:border-violet-400/30 dark:bg-violet-500/15 dark:text-violet-200 whitespace-nowrap tabular-nums"
              >
                {allFilteredChecked
                  ? `取消当前 (${filteredPeers.length})`
                  : `全选当前 (${filteredPeers.length})`}
              </button>
            )}
          </div>
        </div>
      )}

      {/* 视图 A：高级 2.5D 立体空间拓扑图 */}
      {is3D ? (
        <div
          className={`relative overflow-hidden rounded-2xl border border-slate-200/90 bg-gradient-to-br from-slate-50 via-white to-violet-50/40 p-3.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:border-white/12 dark:from-[#070B16] dark:via-[#0D1426] dark:to-[#131B33] dark:shadow-none ${
            fillHeight ? 'flex flex-1 min-h-0 flex-col' : ''
          }`}
        >
          {/* 30° 等轴测空间网格背景 SVG */}
          <svg className="pointer-events-none absolute inset-0 size-full opacity-55 dark:opacity-35" aria-hidden="true">
            <defs>
              <pattern id={`isoGrid-${uid}`} width="48" height="28" patternUnits="userSpaceOnUse">
                <path
                  d="M 24 0 L 48 14 L 24 28 L 0 14 Z"
                  fill="none"
                  className="stroke-slate-300/55 dark:stroke-indigo-400/20"
                  strokeWidth="0.75"
                />
              </pattern>
              <radialGradient id={`isoStageGlow-${uid}`} cx="78%" cy="50%" r="55%">
                <stop offset="0%" stopColor={selectedCount > 0 ? '#10B981' : '#8B5CF6'} stopOpacity="0.16" />
                <stop offset="55%" stopColor="#8B5CF6" stopOpacity="0.06" />
                <stop offset="100%" stopColor="transparent" stopOpacity="0" />
              </radialGradient>
            </defs>
            <rect width="100%" height="100%" fill={`url(#isoGrid-${uid})`} />
            <rect width="100%" height="100%" fill={`url(#isoStageGlow-${uid})`} />
          </svg>

          <div
            ref={stageRef}
            className={`relative grid gap-5 sm:grid-cols-[minmax(0,1.45fr)_minmax(204px,0.88fr)] sm:gap-12 ${
              fillHeight
                ? 'flex-1 min-h-0 sm:grid-rows-[minmax(0,1fr)] items-stretch'
                : 'min-h-[248px] items-center'
            }`}
          >
            {/* SVG 多层光束导管 + 2.5D 玻璃防火墙隔离棱镜（随左侧滚动实时同步并裁剪） */}
            {geometry && geometry.target.x > 180 && (
              <svg
                className="pointer-events-none absolute inset-0 hidden size-full overflow-visible sm:block"
                viewBox={`0 0 ${geometry.width} ${geometry.height}`}
                aria-hidden="true"
              >
                <defs>
                  <linearGradient id={`prismGlass-${uid}`} x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={selectedCount > 0 ? '#10B981' : '#F43F5E'} stopOpacity="0.22" />
                    <stop offset="100%" stopColor="#8B5CF6" stopOpacity="0.08" />
                  </linearGradient>
                  <filter id={`conduitGlow-${uid}`} x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  <clipPath id={`beamClip-${uid}`}>
                    <rect
                      x="0"
                      y={Math.max(0, geometry.listTop - 8)}
                      width={geometry.width}
                      height={Math.max(48, geometry.listBottom - geometry.listTop + 16)}
                    />
                  </clipPath>
                </defs>

                {/* 2.5D 立体斜切微隔离护盾面 */}
                {(() => {
                  const shieldX = Math.max(geometry.target.x - 42, 60);
                  const visibleYs = [
                    ...Object.values(geometry.peers)
                      .filter((p) => p.visible)
                      .map((p) => p.y),
                    ...(geometry.defaultDeny ? [geometry.defaultDeny.y] : []),
                  ];
                  const minY = Math.max(12, Math.min(...visibleYs, geometry.target.y) - 26);
                  const maxY = Math.min(geometry.height - 12, Math.max(...visibleYs, geometry.target.y) + 26);
                  const skew = 14;
                  const prismPoints = `${shieldX - 5},${minY + skew} ${shieldX + 9},${minY} ${shieldX + 9},${maxY - skew} ${shieldX - 5},${maxY}`;
                  const edgeColor = selectedCount > 0 ? '#10B981' : '#F43F5E';
                  return (
                    <g>
                      <polygon
                        points={prismPoints}
                        fill={`url(#prismGlass-${uid})`}
                        stroke={edgeColor}
                        strokeOpacity="0.45"
                        strokeWidth="1.2"
                      />
                      <line
                        x1={shieldX - 5}
                        y1={minY + skew}
                        x2={shieldX - 5}
                        y2={maxY}
                        stroke={edgeColor}
                        strokeOpacity="0.7"
                        strokeWidth="1.6"
                      />
                    </g>
                  );
                })()}

                {/* 源节点到目标节点的双层立体流光束 */}
                <g clipPath={`url(#beamClip-${uid})`}>
                  {filteredPeers.map((peer, idx) => {
                    const start = geometry.peers[peer.id];
                    if (!start || !start.visible) return null;
                    const end = geometry.target;
                    const isChecked = selected.has(peer.id);
                    const isHovered = hoveredPeerId === peer.id;
                    const dimmed = hoveredPeerId !== null && !isHovered;
                    const meta = STABILITY_META[peer.stability];

                    const dx = Math.max(48, end.x - start.x);
                    const c1x = start.x + dx * 0.46;
                    const c2x = end.x - dx * 0.44;
                    const pathD = `M ${start.x} ${start.y} C ${c1x} ${start.y}, ${c2x} ${end.y}, ${end.x} ${end.y}`;

                    const weightRatio =
                      Math.log10(Math.max(10, peer.hits24h)) / Math.log10(Math.max(100, maxHits));
                    const coreWidth = isHovered ? 3.2 : Math.max(1.6, 1.6 + weightRatio * 1.5);

                    if (isChecked) {
                      const color = meta.beamStroke;
                      const dur = Math.max(1.3, 2.8 - weightRatio * 1.2);
                      const animateBeam = !prefersReducedMotion && visibleAnimatedCount < 8;
                      if (animateBeam) visibleAnimatedCount += 1;

                      return (
                        <g key={peer.id} opacity={dimmed ? 0.22 : 1} className="transition-opacity duration-150">
                          <path
                            d={pathD}
                            fill="none"
                            stroke={color}
                            strokeWidth={coreWidth + (isHovered ? 6 : 3.5)}
                            strokeOpacity={isHovered ? 0.26 : 0.13}
                            strokeLinecap="round"
                          />
                          <path
                            d={pathD}
                            fill="none"
                            stroke={color}
                            strokeWidth={coreWidth}
                            strokeOpacity={isHovered ? 1 : 0.85}
                            strokeLinecap="round"
                            filter={isHovered ? `url(#conduitGlow-${uid})` : undefined}
                          />
                          <circle cx={start.x} cy={start.y} r="3.5" fill={color} stroke="white" strokeWidth="1.2" />

                          {animateBeam && (
                            <>
                              <circle r={isHovered ? '3.3' : '2.6'} fill="#FFFFFF" stroke={color} strokeWidth="1.4">
                                <animateMotion
                                  dur={`${dur}s`}
                                  begin={`${(idx * 0.3) % 1.4}s`}
                                  repeatCount="indefinite"
                                  path={pathD}
                                />
                              </circle>
                              <circle r="1.8" fill={color} opacity="0.75">
                                <animateMotion
                                  dur={`${dur}s`}
                                  begin={`${((idx * 0.3) + dur / 2) % 2.8}s`}
                                  repeatCount="indefinite"
                                  path={pathD}
                                />
                              </circle>
                            </>
                          )}
                        </g>
                      );
                    }

                    const tPrism = 0.77;
                    const ix = cubicBezierAt(tPrism, start.x, c1x, c2x, end.x);
                    const iy = cubicBezierAt(tPrism, start.y, start.y, end.y, end.y);
                    return (
                      <g key={peer.id} opacity={dimmed ? 0.2 : 0.8} className="transition-opacity duration-150">
                        <path
                          d={pathD}
                          fill="none"
                          stroke="#F43F5E"
                          strokeWidth={isHovered ? 2.1 : 1.35}
                          strokeOpacity={isHovered ? 0.65 : 0.32}
                          strokeDasharray="4 4"
                        />
                        <circle cx={start.x} cy={start.y} r="2.8" className="fill-rose-400/75" />
                        <g transform={`translate(${ix}, ${iy})`}>
                          <circle r="8" fill="#F43F5E" fillOpacity="0.13" />
                          <circle
                            r="6"
                            className="fill-white stroke-rose-500 dark:fill-slate-900 dark:stroke-rose-400"
                            strokeWidth="1.2"
                          />
                          <path
                            d="M -2 -2 L 2 2 M 2 -2 L -2 2"
                            stroke="#F43F5E"
                            strokeWidth="1.3"
                            strokeLinecap="round"
                          />
                        </g>
                      </g>
                    );
                  })}
                </g>

                {/* 默认 all 黑名单兜底规则连线（始终展示，不可删除） */}
                {geometry.defaultDeny &&
                  (() => {
                    const start = geometry.defaultDeny;
                    const end = geometry.target;
                    const dx = Math.max(48, end.x - start.x);
                    const c1x = start.x + dx * 0.46;
                    const c2x = end.x - dx * 0.44;
                    const pathD = `M ${start.x} ${start.y} C ${c1x} ${start.y}, ${c2x} ${end.y}, ${end.x} ${end.y}`;
                    const tPrism = 0.77;
                    const ix = cubicBezierAt(tPrism, start.x, c1x, c2x, end.x);
                    const iy = cubicBezierAt(tPrism, start.y, start.y, end.y, end.y);
                    return (
                      <g opacity={hoveredPeerId !== null ? 0.45 : 0.92}>
                        <path
                          d={pathD}
                          fill="none"
                          stroke="#F43F5E"
                          strokeWidth="1.75"
                          strokeOpacity="0.58"
                          strokeDasharray="5 4"
                        />
                        <circle cx={start.x} cy={start.y} r="3.2" fill="#F43F5E" stroke="white" strokeWidth="1" />
                        <g transform={`translate(${ix}, ${iy})`}>
                          <circle r="8.5" fill="#F43F5E" fillOpacity="0.16" />
                          <circle
                            r="6.5"
                            className="fill-white stroke-rose-500 dark:fill-slate-900 dark:stroke-rose-400"
                            strokeWidth="1.3"
                          />
                          <path
                            d="M -2.2 -2.2 L 2.2 2.2 M 2.2 -2.2 L -2.2 2.2"
                            stroke="#F43F5E"
                            strokeWidth="1.4"
                            strokeLinecap="round"
                          />
                        </g>
                      </g>
                    );
                  })()}
              </svg>
            )}

            {/* 左侧：独立源 IP 节点清单（源 IP 较多时自动收紧行高并启用受控滚动视口） */}
            <div
              className={
                fillHeight
                  ? 'relative z-10 flex h-full min-h-0 min-w-0 flex-col justify-center'
                  : 'relative z-10 min-w-0'
              }
            >
              <div
                ref={listRef}
                onScroll={() => {
                  scheduleMeasure();
                  if (trendPopover) setTrendPopover(null);
                }}
                className={
                  fillHeight
                    ? 'min-h-0 overflow-y-auto workspace-scroll space-y-1.5 pr-1'
                    : isManyPeers
                    ? 'max-h-[304px] overflow-y-auto workspace-scroll space-y-1.5 pr-1'
                    : 'space-y-2'
                }
              >
                {peers.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-300/80 bg-white/80 px-4 py-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-white/[0.03] dark:text-slate-400">
                    暂无观测到的入站来源 IP，可直接下发兜底拒绝策略或前往策略列表手动添加白名单。
                  </div>
                ) : filteredPeers.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-300/80 bg-white/80 px-4 py-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-white/[0.03] dark:text-slate-400">
                    <span>当前筛选条件下无匹配源 IP</span>
                    <button
                      type="button"
                      onClick={() => {
                        setIpQuery('');
                        setStabilityFilter('all');
                      }}
                      className="ml-2 font-medium text-violet-700 hover:underline dark:text-violet-300"
                    >
                      恢复全部
                    </button>
                  </div>
                ) : (
                  filteredPeers.map((peer) => {
                    const isChecked = selected.has(peer.id);
                    const meta = STABILITY_META[peer.stability];
                    const barWidthPct = Math.max(10, Math.round((peer.hits24h / maxHits) * 100));

                    return (
                      <label
                        key={peer.id}
                        ref={(el) => {
                          peerRefs.current[peer.id] = el;
                        }}
                        onMouseEnter={() => setHoveredPeerId(peer.id)}
                        onMouseLeave={() => setHoveredPeerId((cur) => (cur === peer.id ? null : cur))}
                        className={`group relative flex cursor-pointer items-start gap-2.5 rounded-xl border transition-all duration-150 ${
                          isManyPeers ? 'px-2.5 py-2' : 'px-3 py-2.5'
                        } ${
                          isChecked
                            ? 'border-violet-400/85 bg-white/95 shadow-[0_8px_20px_-12px_rgba(124,58,237,0.34)] dark:border-violet-400/60 dark:bg-slate-900/95'
                            : 'border-slate-200/90 bg-white/85 hover:border-slate-300 dark:border-white/10 dark:bg-slate-900/70 dark:hover:border-white/25'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={isChecked}
                          onChange={(e) => onToggle(peer.id, e.currentTarget.checked)}
                          aria-label={`将 ${peer.sourceIp} 加入白名单`}
                          className="sr-only"
                        />
                        <span
                          aria-hidden="true"
                          className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-[5px] border transition-colors ${
                            isChecked
                              ? 'border-violet-600 bg-violet-600 text-white'
                              : 'border-slate-300 bg-white group-hover:border-violet-400 dark:border-white/25 dark:bg-slate-800'
                          }`}
                        >
                          {isChecked && <Check className="size-3 stroke-[2.5]" />}
                        </span>

                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                            <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                              {peer.sourceIp}
                            </span>
                            <button
                              type="button"
                              onClick={(e) => handleToggleTrendPopover(peer, e)}
                              aria-expanded={trendPopover?.peer.id === peer.id}
                              aria-haspopup="dialog"
                              aria-label={`查看 ${peer.sourceIp} 近 24 小时访问趋势，共 ${peer.hits24h} 次`}
                              className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 -mr-1 font-mono text-[11px] font-medium tabular-nums transition-colors cursor-pointer ${
                                trendPopover?.peer.id === peer.id
                                  ? 'bg-violet-100 text-violet-700 ring-1 ring-violet-300/80 dark:bg-violet-500/20 dark:text-violet-200 dark:ring-violet-400/40'
                                  : 'text-slate-600 hover:bg-violet-50 hover:text-violet-700 dark:text-slate-300 dark:hover:bg-violet-500/15 dark:hover:text-violet-300'
                              }`}
                            >
                              <TrendingUp className="size-3 shrink-0 opacity-70" aria-hidden="true" />
                              <span className="underline decoration-slate-300 decoration-dashed underline-offset-2 dark:decoration-slate-600">
                                {peer.hits24h.toLocaleString('zh-CN')} 次/24h
                              </span>
                            </button>
                          </div>

                          <div className="h-1 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.06]" aria-hidden="true">
                            <div
                              className={`h-full rounded-full transition-all duration-300 ${
                                isChecked ? meta.barTone : 'bg-slate-300 dark:bg-slate-600'
                              }`}
                              style={{ width: `${barWidthPct}%` }}
                            />
                          </div>

                          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5 text-[11px]">
                            <span className="flex min-w-0 items-center gap-1.5">
                              <span className={`inline-flex items-center gap-1 font-medium whitespace-nowrap ${meta.textTone}`}>
                                <span className={`size-1.5 rounded-full ${meta.dotTone}`} aria-hidden="true" />
                                {meta.label}
                              </span>
                              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                              <span className="truncate text-slate-600 dark:text-slate-400">{peer.sourceLabel}</span>
                            </span>
                            <span className="text-[10px] font-medium whitespace-nowrap text-slate-500 dark:text-slate-400">
                              {isChecked ? '白名单放行' : '默认拦截'} · {peer.lastSeen}
                            </span>
                          </div>
                        </div>
                      </label>
                    );
                  })
                )}
              </div>

              {isManyPeers && filteredPeers.length > 5 && (
                <p className="mt-1.5 px-1 text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                  显示 {filteredPeers.length} 个独立源 IP（可上下滚动、按基线分层筛选或切换表格视图）
                </p>
              )}

              {/* 默认 all 黑名单兜底规则卡片（固定展示，不可删除） */}
              <div
                ref={defaultDenyAnchorRef}
                aria-label="默认 all 黑名单兜底规则（不可删除）"
                className="shrink-0 mt-2 flex items-start gap-2.5 rounded-xl border border-rose-200/90 bg-rose-50/70 px-3 py-2.5 dark:border-rose-500/30 dark:bg-rose-500/[0.08]"
              >
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-[5px] border border-rose-300 bg-rose-500/15 text-rose-600 dark:border-rose-400/40 dark:bg-rose-500/20 dark:text-rose-300"
                >
                  <Lock className="size-2.5" />
                </span>
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-xs font-semibold text-rose-700 dark:text-rose-300">
                        all
                      </span>
                      <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                        默认黑名单 · 不可删除
                      </span>
                    </div>
                    <span className="text-[10.5px] font-semibold text-rose-600 dark:text-rose-400">
                      默认拒绝
                    </span>
                  </div>
                  <p className="text-[11px] text-rose-700/80 dark:text-rose-300/80">
                    除上方勾选放行的白名单外，其余全部入站来源流量由系统默认兜底拒绝
                  </p>
                </div>
              </div>
            </div>

            {/* 右侧：2.5D 等轴测目标资产空间平台 */}
            <div
              ref={targetAnchorRef}
              className="relative z-10 self-center flex flex-col items-center justify-center rounded-2xl border border-slate-200/85 bg-white/90 px-4 py-4 text-center shadow-[0_14px_36px_-16px_rgba(15,23,42,0.2)] backdrop-blur-md dark:border-white/12 dark:bg-slate-900/90"
            >
              <TargetServerIsoDiorama
                shielded={selectedCount > 0 || peers.length === 0}
                allowCount={selectedCount}
                denyCount={blockedCount}
                uid={uid}
              />

              <div className="mt-1 space-y-1">
                <div className="inline-flex items-center gap-1.5 text-[11px] font-medium text-teal-700 dark:text-teal-300">
                  {selectedCount > 0 ? (
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="size-3.5 text-rose-500" aria-hidden="true" />
                  )}
                  入站收敛目标 · {protocol}
                </div>
                <p className="wrap-anywhere font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-white">
                  {destination}
                </p>
                <div className="flex flex-wrap items-center justify-center gap-x-2.5 gap-y-1 pt-0.5 text-[11px] tabular-nums">
                  <span className="font-medium text-emerald-700 dark:text-emerald-300">放行 {selectedCount}</span>
                  <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">/</span>
                  <span className="font-medium text-rose-600 dark:text-rose-400">拦截 {blockedCount}</span>
                </div>
                {existingPolicyCount > 0 && (
                  <p className="text-[11px] text-violet-700 dark:text-violet-300">
                    已有 {existingPolicyCount} 条生效策略
                  </p>
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* 视图 B：高密度交互式表格视图（吸顶表头 + 受控滚动，从容承载数十上百个独立源 IP） */
        <div
          className={`overflow-hidden rounded-2xl border border-slate-200/90 bg-white dark:border-white/10 dark:bg-white/[0.02] ${
            fillHeight ? 'flex flex-1 min-h-0 flex-col' : ''
          }`}
        >
          {peers.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              暂无观测到的入站来源 IP，可直接下发兜底拒绝策略或前往策略列表手动添加白名单。
            </div>
          ) : filteredPeers.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              <span>当前筛选条件下无匹配源 IP</span>
              <button
                type="button"
                onClick={() => {
                  setIpQuery('');
                  setStabilityFilter('all');
                }}
                className="ml-2 font-medium text-violet-700 hover:underline dark:text-violet-300"
              >
                恢复全部
              </button>
            </div>
          ) : (
            <div
              onScroll={() => {
                if (trendPopover) setTrendPopover(null);
              }}
              className={
                fillHeight
                  ? 'flex-1 min-h-0 overflow-auto workspace-scroll'
                  : 'max-h-[308px] overflow-auto workspace-scroll'
              }
            >
              <table className="w-full min-w-[620px] border-separate border-spacing-0 text-left text-xs">
                <thead className="sticky top-0 z-10 bg-slate-50/95 backdrop-blur-sm text-[11px] text-slate-500 dark:bg-slate-900/95 dark:text-slate-400">
                  <tr>
                    <th className="w-10 border-b border-slate-200/80 px-3 py-2.5 dark:border-white/[0.08]">
                      <input
                        type="checkbox"
                        checked={allFilteredChecked}
                        onChange={handleToggleFiltered}
                        aria-label="全选当前筛选的访问关系来源"
                        className="size-3.5 cursor-pointer accent-violet-600"
                      />
                    </th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08]">源 IP</th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08]">业务节点标识</th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08]">24h 访问频次</th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08]">基线稳定性</th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08]">最近活跃</th>
                    <th className="border-b border-slate-200/80 px-3 py-2.5 text-right font-medium dark:border-white/[0.08]">收敛动作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/75 dark:divide-white/[0.06]">
                  {filteredPeers.map((peer) => {
                    const isChecked = selected.has(peer.id);
                    const meta = STABILITY_META[peer.stability];
                    const barWidthPct = Math.max(8, Math.round((peer.hits24h / maxHits) * 100));

                    return (
                      <tr
                        key={peer.id}
                        onClick={() => onToggle(peer.id, !isChecked)}
                        className={`cursor-pointer transition-colors ${
                          isChecked
                            ? 'bg-violet-50/45 hover:bg-violet-50/75 dark:bg-violet-500/[0.07] dark:hover:bg-violet-500/[0.12]'
                            : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.025]'
                        }`}
                      >
                        <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={(e) => onToggle(peer.id, e.currentTarget.checked)}
                            aria-label={`选择 ${peer.sourceIp}`}
                            className="size-3.5 cursor-pointer accent-violet-600"
                          />
                        </td>
                        <td className="px-3 py-2 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          {peer.sourceIp}
                        </td>
                        <td className="px-3 py-2 text-slate-600 dark:text-slate-300">{peer.sourceLabel}</td>
                        <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={(e) => handleToggleTrendPopover(peer, e)}
                            aria-expanded={trendPopover?.peer.id === peer.id}
                            aria-haspopup="dialog"
                            aria-label={`查看 ${peer.sourceIp} 近 24 小时访问趋势，共 ${peer.hits24h} 次`}
                            className={`inline-flex items-center gap-2 rounded-lg px-1.5 py-1 -mx-1.5 transition-colors cursor-pointer ${
                              trendPopover?.peer.id === peer.id
                                ? 'bg-violet-100/90 text-violet-700 ring-1 ring-violet-300/80 dark:bg-violet-500/20 dark:text-violet-200 dark:ring-violet-400/40'
                                : 'hover:bg-violet-50/90 hover:text-violet-700 dark:hover:bg-violet-500/15 dark:hover:text-violet-300'
                            }`}
                          >
                            <span className="inline-flex min-w-[68px] items-center gap-1 font-mono tabular-nums text-slate-700 dark:text-slate-200">
                              <TrendingUp className="size-3 shrink-0 text-violet-500/80 dark:text-violet-400/80" aria-hidden="true" />
                              <span className="underline decoration-slate-300 decoration-dashed underline-offset-2 dark:decoration-slate-600">
                                {peer.hits24h.toLocaleString('zh-CN')}
                              </span>
                            </span>
                            <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.08]" aria-hidden="true">
                              <div
                                className={`h-full rounded-full ${isChecked ? meta.barTone : 'bg-slate-300 dark:bg-slate-600'}`}
                                style={{ width: `${barWidthPct}%` }}
                              />
                            </div>
                          </button>
                        </td>
                        <td className="px-3 py-2">
                          <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ${meta.pillTone}`}>
                            <span className={`size-1.5 rounded-full ${meta.dotTone}`} aria-hidden="true" />
                            {meta.label}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-slate-500 dark:text-slate-400">{peer.lastSeen}</td>
                        <td className="px-3 py-2 text-right">
                          <span
                            className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                              isChecked
                                ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
                                : 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300'
                            }`}
                          >
                            {isChecked ? '白名单放行' : '默认拦截'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                  {/* 表格默认 all 黑名单兜底行（始终展示，不可删除） */}
                  <tr className="bg-rose-50/55 dark:bg-rose-500/[0.07]">
                    <td className="px-3 py-2" title="系统默认规则，不可取消或删除">
                      <span className="inline-flex size-4 items-center justify-center rounded border border-rose-300/90 bg-rose-500/15 text-rose-600 dark:border-rose-400/40 dark:text-rose-300">
                        <Lock className="size-2.5" aria-hidden="true" />
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono font-semibold text-rose-700 dark:text-rose-300">all</td>
                    <td className="px-3 py-2 text-rose-700/90 dark:text-rose-300/90">
                      默认兜底黑名单（其余全部入站来源）
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400 dark:text-slate-500">—</td>
                    <td className="px-3 py-2">
                      <span className="inline-flex rounded-md bg-rose-500/12 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300">
                        默认基线
                      </span>
                    </td>
                    <td className="px-3 py-2 text-slate-500 dark:text-slate-400">始终生效</td>
                    <td className="px-3 py-2 text-right">
                      <span className="inline-flex items-center gap-1 rounded-md bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-700 dark:bg-rose-500/15 dark:text-rose-300">
                        <Lock className="size-2.5" aria-hidden="true" />
                        默认拒绝 · 不可删除
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* 点击访问次数弹出的近 24h 访问趋势 Popover */}
      <PeerAccessTrendPopover
        peer={trendPopover?.peer ?? null}
        anchorEl={trendPopover?.anchorEl ?? null}
        destination={destination}
        onClose={closeTrendPopover}
      />
    </div>
  );
}
