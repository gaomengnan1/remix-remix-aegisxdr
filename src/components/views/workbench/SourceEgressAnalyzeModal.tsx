import React, { useCallback, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useReducedMotion } from 'motion/react';
import {
  Box,
  Check,
  ShieldAlert,
  ShieldCheck,
  Table2,
} from 'lucide-react';
import {
  buildSourceEgressGraph,
  type AccessPeer,
} from '../../../data/assetAccessGraph';
import { AegisButton, AegisModal } from '../../ui';
import {
  DispositionAdviceContext,
  DispositionAdvicePanel,
} from '../threat/DispositionAdvicePanel';

export interface SourceEgressBlockContext {
  action: string;
  reason: string;
  sensor: string;
  time: string;
  whitelisted: boolean;
  onWhitelist?: () => void;
}

interface SourceEgressAnalyzeModalProps {
  open: boolean;
  srcIp: string | null;
  seed?: { dstIp: string; dstPort: number; host?: string } | null;
  policyName?: string;
  /** 仅在「阻断日志」场景下传入，用于开启后端预置处置规则 + AI 分析处置建议与弹窗内加白 */
  blockContext?: SourceEgressBlockContext | null;
  onClose: () => void;
}

type ConnectionActionKind = 'whitelisted' | 'blocked' | 'alert' | 'allowed';

interface EnrichedDestination {
  id: string;
  ip: string;
  port?: number;
  host?: string;
  isSeedHit: boolean;
  /** 原始记录动作（不受当前单条加白影响） */
  originalActionLabel: string;
  /** 最终展示动作类型：仅当前命中条加白后变为 whitelisted，其余保持原样 */
  actionKind: ConnectionActionKind;
  actionLabel: string;
  categoryLabel: string;
  timeHint: string;
  weightPct: number;
}

interface AnchorPoint {
  x: number;
  y: number;
  visible: boolean;
}

interface EgressGraphGeometry {
  width: number;
  height: number;
  listTop: number;
  listBottom: number;
  source: AnchorPoint;
  destinations: Record<string, AnchorPoint>;
}

const HIGH_RISK_PORTS = new Set([22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017]);

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip.startsWith('127.')
  );
}

function cubicBezierAt(t: number, p0: number, p1: number, p2: number, p3: number) {
  const mt = 1 - t;
  return mt * mt * mt * p0 + 3 * mt * mt * t * p1 + 3 * mt * t * t * p2 + t * t * t * p3;
}

const ACTION_VISUAL: Record<
  ConnectionActionKind,
  {
    labelClass: string;
    barClass: string;
    stroke: string;
    cardClass: string;
  }
> = {
  whitelisted: {
    labelClass: 'text-emerald-600 dark:text-emerald-400',
    barClass: 'bg-emerald-500/90 dark:bg-emerald-400/90',
    stroke: '#10B981',
    cardClass:
      'border-emerald-400/90 bg-emerald-50/55 shadow-[0_8px_22px_-14px_rgba(16,185,129,0.38)] dark:border-emerald-500/55 dark:bg-emerald-500/[0.11]',
  },
  blocked: {
    labelClass: 'text-rose-600 dark:text-rose-400',
    barClass: 'bg-rose-500/80 dark:bg-rose-400/80',
    stroke: '#F43F5E',
    cardClass:
      'border-slate-200/90 bg-white/88 hover:border-rose-300/80 dark:border-white/10 dark:bg-slate-900/75 dark:hover:border-rose-500/35',
  },
  alert: {
    labelClass: 'text-amber-600 dark:text-amber-400',
    barClass: 'bg-amber-500/80 dark:bg-amber-400/80',
    stroke: '#F59E0B',
    cardClass:
      'border-slate-200/90 bg-white/88 hover:border-amber-300/80 dark:border-white/10 dark:bg-slate-900/75 dark:hover:border-amber-500/35',
  },
  allowed: {
    labelClass: 'text-slate-600 dark:text-slate-300',
    barClass: 'bg-slate-300 dark:bg-slate-600',
    stroke: '#64748B',
    cardClass:
      'border-slate-200/90 bg-white/86 hover:border-slate-300 dark:border-white/10 dark:bg-slate-900/70 dark:hover:border-white/25',
  },
};

/** 2.5D 等轴测出站源主机立体基座 */
function SourceServerIsoDiorama({
  tone,
  whitelistedCount,
  blockedCount,
  uid,
}: {
  tone: 'emerald' | 'rose' | 'violet';
  whitelistedCount: number;
  blockedCount: number;
  uid: string;
}) {
  const palette =
    tone === 'emerald'
      ? {
          accent: '#10B981',
          secondary: '#14B8A6',
          topStart: '#99F6E4',
          topEnd: '#14B8A6',
          left: '#0D9488',
          right: '#115E59',
        }
      : tone === 'rose'
      ? {
          accent: '#F43F5E',
          secondary: '#FB7185',
          topStart: '#FECDD3',
          topEnd: '#F43F5E',
          left: '#E11D48',
          right: '#9F1239',
        }
      : {
          accent: '#7C3AED',
          secondary: '#8B5CF6',
          topStart: '#DDD6FE',
          topEnd: '#7C3AED',
          left: '#6D28D9',
          right: '#4C1D95',
        };

  const topGradId = `egressIsoTop-${tone}-${uid}`;

  return (
    <svg viewBox="0 0 210 162" className="mx-auto h-32 w-44 select-none overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id={topGradId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor={palette.topStart} />
          <stop offset="100%" stopColor={palette.topEnd} />
        </linearGradient>
        <linearGradient id={`egressIsoRim-${uid}`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor={palette.accent} stopOpacity="0.15" />
          <stop offset="50%" stopColor={palette.accent} stopOpacity="0.55" />
          <stop offset="100%" stopColor={palette.accent} stopOpacity="0.15" />
        </linearGradient>
        <radialGradient id={`egressIsoHalo-${uid}`} cx="50%" cy="55%" r="50%">
          <stop offset="0%" stopColor={palette.accent} stopOpacity="0.24" />
          <stop offset="65%" stopColor={palette.secondary} stopOpacity="0.07" />
          <stop offset="100%" stopColor={palette.accent} stopOpacity="0" />
        </radialGradient>
      </defs>

      <ellipse cx="105" cy="122" rx="90" ry="32" fill={`url(#egressIsoHalo-${uid})`} />
      <ellipse
        cx="105"
        cy="122"
        rx="80"
        ry="28"
        fill="none"
        stroke={palette.accent}
        strokeOpacity="0.24"
        strokeWidth="1"
        strokeDasharray="4 4"
      />
      <ellipse cx="105" cy="129" rx="66" ry="23" className="fill-slate-950/15 dark:fill-black/65" />

      <path
        d="M 39 118 A 66 23 0 0 0 171 118 L 171 126 A 66 23 0 0 1 39 126 Z"
        className="fill-slate-300/85 dark:fill-slate-800/95"
      />
      <ellipse
        cx="105"
        cy="118"
        rx="66"
        ry="23"
        className="fill-white/95 stroke-slate-300 dark:fill-[#162038] dark:stroke-white/15"
        strokeWidth="1.2"
      />
      <ellipse
        cx="105"
        cy="118"
        rx="66"
        ry="23"
        fill={palette.accent}
        fillOpacity="0.08"
        stroke={`url(#egressIsoRim-${uid})`}
        strokeWidth="1.4"
      />

      <path
        d="M 56 109 A 49 16 0 0 0 154 109 L 154 114 A 49 16 0 0 1 56 114 Z"
        className="fill-slate-200 dark:fill-slate-900"
      />
      <ellipse
        cx="105"
        cy="109"
        rx="49"
        ry="16"
        className="fill-slate-50 stroke-slate-300/90 dark:fill-[#1F2C4C] dark:stroke-white/18"
        strokeWidth="1"
      />

      <g strokeLinejoin="round">
        <path d="M 71 52 L 105 69 L 105 111 L 71 94 Z" fill={palette.left} />
        <path d="M 105 69 L 139 52 L 139 94 L 105 111 Z" fill={palette.right} />
        <path
          d="M 105 35 L 139 52 L 105 69 L 71 52 Z"
          fill={`url(#${topGradId})`}
          stroke="rgba(255,255,255,0.55)"
          strokeWidth="0.9"
        />
        <g stroke="rgba(255,255,255,0.48)" strokeWidth="1.15" strokeLinecap="round">
          <line x1="77" y1="64" x2="98" y2="74.5" />
          <line x1="77" y1="74" x2="98" y2="84.5" />
          <line x1="77" y1="84" x2="98" y2="94.5" />
        </g>
        <circle cx="136" cy="77" r="3" fill={palette.accent} stroke="white" strokeWidth="1" />
        <circle cx="131" cy="65" r="2.2" fill={whitelistedCount > 0 ? '#A7F3D0' : '#E2E8F0'} />
        <circle cx="131" cy="75" r="2.2" fill="#FDE68A" />
        <circle cx="131" cy="85" r="2.2" fill={blockedCount > 0 ? '#FDA4AF' : '#A7F3D0'} />
      </g>

      <ellipse
        cx="105"
        cy="32"
        rx="34"
        ry="11"
        fill="none"
        stroke={palette.accent}
        strokeWidth="1.2"
        strokeOpacity="0.55"
        strokeDasharray="5 3"
      />
      <g transform="translate(105, 17)">
        <path
          d="M 0 -10 L 9 -6 L 9 2 C 9 7.5 4.5 11 0 12.5 C -4.5 11 -9 7.5 -9 2 L -9 -6 Z"
          fill={palette.accent}
          fillOpacity="0.92"
          stroke="white"
          strokeWidth="1.1"
        />
        {tone === 'emerald' ? (
          <path
            d="M -3.5 1.5 L -1 4 L 4 -1.5"
            fill="none"
            stroke="white"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        ) : tone === 'rose' ? (
          <path
            d="M -3 -2 L 3 4 M 3 -2 L -3 4"
            fill="none"
            stroke="white"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        ) : (
          <path
            d="M 0 -3.5 L 0 2 M 0 4.5 L 0 5"
            fill="none"
            stroke="white"
            strokeWidth="1.7"
            strokeLinecap="round"
          />
        )}
      </g>
    </svg>
  );
}

/**
 * 为该源 IP 近期访问过的每个目的 IP:端口赋予各自独立的历史动作（阻断 / 告警 / 放行）。
 * 当操作员在当前阻断日志中点击「确认加白」时，仅当前命中的这条外联记录变为「已加白放行」，
 * 其余历史外联记录严格保持各自原有的真实动作不变。
 */
function enrichDestinations(
  peers: AccessPeer[],
  seed: { dstIp: string; dstPort: number; host?: string } | null | undefined,
  blockContext: SourceEgressBlockContext | null | undefined
): EnrichedDestination[] {
  const whitelisted = Boolean(blockContext?.whitelisted);
  const seedActionLabel = blockContext?.action || '阻断';
  const relativeTimes = ['12 分钟前', '28 分钟前', '1 小时前', '2 小时前', '3 小时前'];

  return peers.map((peer, idx) => {
    const id = `${peer.ip}-${peer.port ?? 0}-${idx}`;
    const isSeedHit = Boolean(
      seed && peer.ip === seed.dstIp && (!seed.dstPort || peer.port === seed.dstPort)
    );
    const isSuspectHost = Boolean(peer.host && /c2|suspect|mal|bot|scan/i.test(peer.host));
    const isExternal = !isPrivateIp(peer.ip);
    const isHighPort = Boolean(peer.port && HIGH_RISK_PORTS.has(peer.port));

    if (isSeedHit) {
      if (whitelisted) {
        return {
          id,
          ip: peer.ip,
          port: peer.port,
          host: peer.host,
          isSeedHit: true,
          originalActionLabel: seedActionLabel,
          actionKind: 'whitelisted',
          actionLabel: '已加白 · 放行',
          categoryLabel: `当前日志 · 原动作「${seedActionLabel}」已放行`,
          timeHint: blockContext?.time || '当前记录',
          weightPct: 100,
        };
      }
      return {
        id,
        ip: peer.ip,
        port: peer.port,
        host: peer.host,
        isSeedHit: true,
        originalActionLabel: seedActionLabel,
        actionKind: 'blocked',
        actionLabel: seedActionLabel,
        categoryLabel: '当前命中日志 · 策略拦截',
        timeHint: blockContext?.time || '当前记录',
        weightPct: 96,
      };
    }

    // 其余历史出站访问记录：保持自身真实动作，不随当前单条加白改变
    if (isSuspectHost || (isExternal && isHighPort)) {
      return {
        id,
        ip: peer.ip,
        port: peer.port,
        host: peer.host,
        isSeedHit: false,
        originalActionLabel: '阻断',
        actionKind: 'blocked',
        actionLabel: '阻断',
        categoryLabel: isSuspectHost ? '历史外联 · 疑似异常外联' : '历史外联 · 公网高危端口',
        timeHint: relativeTimes[idx % relativeTimes.length],
        weightPct: 78,
      };
    }

    if (isExternal || isHighPort) {
      return {
        id,
        ip: peer.ip,
        port: peer.port,
        host: peer.host,
        isSeedHit: false,
        originalActionLabel: '告警',
        actionKind: 'alert',
        actionLabel: '告警',
        categoryLabel: isExternal ? '历史外联 · 公网访问告警' : '历史外联 · 内网高危端口',
        timeHint: relativeTimes[idx % relativeTimes.length],
        weightPct: 58,
      };
    }

    return {
      id,
      ip: peer.ip,
      port: peer.port,
      host: peer.host,
      isSeedHit: false,
      originalActionLabel: '放行',
      actionKind: 'allowed',
      actionLabel: '放行',
      categoryLabel: '历史外联 · 内网正常业务',
      timeHint: relativeTimes[idx % relativeTimes.length],
      weightPct: 40,
    };
  });
}

function SourceEgress25DStage({
  srcIp,
  destinations,
  blockContext,
}: {
  srcIp: string;
  destinations: EnrichedDestination[];
  blockContext?: SourceEgressBlockContext | null;
}) {
  const uid = useId().replace(/:/g, '');
  const prefersReducedMotion = Boolean(useReducedMotion());
  const [viewMode, setViewMode] = useState<'25d' | 'table'>('25d');
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const stageRef = useRef<HTMLDivElement>(null);
  const sourceCardRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const destRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const rafRef = useRef<number | null>(null);
  const [geometry, setGeometry] = useState<EgressGraphGeometry | null>(null);

  const counts = useMemo(() => {
    let whitelisted = 0;
    let blocked = 0;
    let alert = 0;
    let allowed = 0;
    for (const d of destinations) {
      if (d.actionKind === 'whitelisted') whitelisted += 1;
      else if (d.actionKind === 'blocked') blocked += 1;
      else if (d.actionKind === 'alert') alert += 1;
      else allowed += 1;
    }
    return { whitelisted, blocked, alert, allowed };
  }, [destinations]);

  const isMany = destinations.length > 5;
  const serverTone: 'emerald' | 'rose' | 'violet' =
    counts.whitelisted > 0 && counts.blocked === 0
      ? 'emerald'
      : counts.whitelisted > 0
      ? 'violet'
      : counts.blocked > 0
      ? 'rose'
      : 'emerald';

  const measure = useCallback(() => {
    if (viewMode !== '25d') return;
    const stage = stageRef.current;
    if (!stage) return;

    const stageRect = stage.getBoundingClientRect();
    if (stageRect.width === 0 || stageRect.height === 0) return;

    const listRect = listRef.current?.getBoundingClientRect() ?? stageRect;
    const listTop = Math.max(0, listRect.top - stageRect.top);
    const listBottom = Math.min(stageRect.height, listRect.bottom - stageRect.top);

    const srcEl = sourceCardRef.current;
    const sourceAnchor: AnchorPoint = srcEl
      ? (() => {
          const sr = srcEl.getBoundingClientRect();
          return {
            x: sr.right - stageRect.left - 4,
            y: sr.top - stageRect.top + sr.height * 0.45,
            visible: true,
          };
        })()
      : { x: stageRect.width * 0.28, y: stageRect.height / 2, visible: true };

    const destAnchors: Record<string, AnchorPoint> = {};
    for (const dest of destinations) {
      const el = destRefs.current[dest.id];
      if (!el) continue;
      const r = el.getBoundingClientRect();
      const midY = r.top - stageRect.top + r.height / 2;
      destAnchors[dest.id] = {
        x: r.left - stageRect.left,
        y: midY,
        visible: midY >= listTop - 6 && midY <= listBottom + 6,
      };
    }

    setGeometry({
      width: stageRect.width,
      height: stageRect.height,
      listTop,
      listBottom,
      source: sourceAnchor,
      destinations: destAnchors,
    });
  }, [destinations, viewMode]);

  const scheduleMeasure = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      measure();
    });
  }, [measure]);

  useLayoutEffect(() => {
    if (viewMode !== '25d') return;
    measure();
    const stage = stageRef.current;
    if (!stage) return;

    const ro = new ResizeObserver(measure);
    ro.observe(stage);
    if (sourceCardRef.current) ro.observe(sourceCardRef.current);
    if (listRef.current) ro.observe(listRef.current);
    Object.values(destRefs.current).forEach((el) => {
      if (el) ro.observe(el);
    });

    return () => {
      ro.disconnect();
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [measure, viewMode, counts.whitelisted]);

  const is25D = viewMode === '25d';
  const prismEdgeColor =
    serverTone === 'emerald' ? '#10B981' : serverTone === 'rose' ? '#F43F5E' : '#8B5CF6';

  return (
    <div className="space-y-2.5" role="group" aria-label={`源 ${srcIp} 近期出站访问关系`}>
      {/* 顶部工具栏：展示该源近期访问了哪些目的 IP 及各自动作 */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span className="font-semibold text-slate-900 dark:text-white">近期出站访问关系</span>
          <span className="text-slate-400 dark:text-slate-500 tabular-nums">
            源 <span className="font-mono text-slate-600 dark:text-slate-300">{srcIp}</span> · 共访问 {destinations.length} 个目的
          </span>
          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
          <div className="inline-flex items-center gap-2 text-[11.5px] tabular-nums">
            {counts.whitelisted > 0 && (
              <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                已加白 {counts.whitelisted}
              </span>
            )}
            {counts.blocked > 0 && (
              <span className="font-medium text-rose-600 dark:text-rose-400">
                阻断 {counts.blocked}
              </span>
            )}
            {counts.alert > 0 && (
              <span className="font-medium text-amber-600 dark:text-amber-400">
                告警 {counts.alert}
              </span>
            )}
            {counts.allowed > 0 && (
              <span className="font-medium text-slate-500 dark:text-slate-400">
                放行 {counts.allowed}
              </span>
            )}
          </div>
        </div>

        <div className="inline-flex items-center gap-1 rounded-xl border border-slate-200/90 bg-slate-100/75 p-0.5 dark:border-white/10 dark:bg-white/[0.04]">
          <button
            type="button"
            onClick={() => setViewMode('25d')}
            aria-pressed={is25D}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              is25D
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
            aria-pressed={!is25D}
            className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              !is25D
                ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            <Table2 className="size-3.5" aria-hidden="true" />
            表格视图
          </button>
        </div>
      </div>

      {is25D ? (
        <div className="relative overflow-hidden rounded-2xl border border-slate-200/90 bg-gradient-to-br from-slate-50 via-white to-violet-50/35 p-3.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.92)] dark:border-white/12 dark:from-[#070B16] dark:via-[#0D1426] dark:to-[#131B33] dark:shadow-none">
          {/* 30° 等轴测菱形网格底纹 */}
          <svg className="pointer-events-none absolute inset-0 size-full opacity-55 dark:opacity-35" aria-hidden="true">
            <defs>
              <pattern id={`egressIsoGrid-${uid}`} width="48" height="28" patternUnits="userSpaceOnUse">
                <path
                  d="M 24 0 L 48 14 L 24 28 L 0 14 Z"
                  fill="none"
                  className="stroke-slate-300/55 dark:stroke-indigo-400/20"
                  strokeWidth="0.75"
                />
              </pattern>
              <radialGradient id={`egressStageGlow-${uid}`} cx="22%" cy="50%" r="55%">
                <stop offset="0%" stopColor={prismEdgeColor} stopOpacity="0.13" />
                <stop offset="55%" stopColor="#8B5CF6" stopOpacity="0.04" />
                <stop offset="100%" stopColor="transparent" stopOpacity="0" />
              </radialGradient>
            </defs>
            <rect width="100%" height="100%" fill={`url(#egressIsoGrid-${uid})`} />
            <rect width="100%" height="100%" fill={`url(#egressStageGlow-${uid})`} />
          </svg>

          <div
            ref={stageRef}
            className="relative grid min-h-[236px] items-center gap-5 sm:grid-cols-[minmax(204px,0.86fr)_minmax(0,1.45fr)] sm:gap-12"
          >
            {/* 中间 SVG：2.5D 策略检测棱镜面 + 按每条记录独立动作绘制连线 */}
            {geometry && geometry.width > 360 && (
              <svg
                className="pointer-events-none absolute inset-0 hidden size-full overflow-visible sm:block"
                viewBox={`0 0 ${geometry.width} ${geometry.height}`}
                aria-hidden="true"
              >
                <defs>
                  <linearGradient id={`egressPrismGlass-${uid}`} x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={prismEdgeColor} stopOpacity="0.20" />
                    <stop offset="100%" stopColor="#8B5CF6" stopOpacity="0.07" />
                  </linearGradient>
                  <filter id={`egressGlow-${uid}`} x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="2.8" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  <clipPath id={`egressBeamClip-${uid}`}>
                    <rect
                      x="0"
                      y={Math.max(0, geometry.listTop - 10)}
                      width={geometry.width}
                      height={Math.max(60, geometry.listBottom - geometry.listTop + 20)}
                    />
                  </clipPath>
                </defs>

                {/* 2.5D 斜切策略检测面 */}
                {(() => {
                  const firstDest = Object.values(geometry.destinations)[0];
                  const midGapX = firstDest
                    ? geometry.source.x + (firstDest.x - geometry.source.x) * 0.42
                    : geometry.source.x + 28;
                  const visibleYs = Object.values(geometry.destinations)
                    .filter((p) => p.visible)
                    .map((p) => p.y);
                  const minY = Math.max(12, Math.min(...visibleYs, geometry.source.y) - 24);
                  const maxY = Math.min(geometry.height - 12, Math.max(...visibleYs, geometry.source.y) + 24);
                  const skew = 14;
                  const prismPoints = `${midGapX - 5},${minY + skew} ${midGapX + 9},${minY} ${midGapX + 9},${maxY - skew} ${midGapX - 5},${maxY}`;

                  return (
                    <g>
                      <polygon
                        points={prismPoints}
                        fill={`url(#egressPrismGlass-${uid})`}
                        stroke={prismEdgeColor}
                        strokeOpacity="0.42"
                        strokeWidth="1.2"
                      />
                      <line
                        x1={midGapX + 9}
                        y1={minY}
                        x2={midGapX + 9}
                        y2={maxY - skew}
                        stroke={prismEdgeColor}
                        strokeOpacity="0.65"
                        strokeWidth="1.6"
                      />
                    </g>
                  );
                })()}

                {/* 源主机 → 各出站目的连线（每条线严格对应自身动作） */}
                <g clipPath={`url(#egressBeamClip-${uid})`}>
                  {destinations.map((dest) => {
                    const end = geometry.destinations[dest.id];
                    if (!end || !end.visible) return null;
                    const start = geometry.source;
                    const isHovered = hoveredId === dest.id;
                    const dimmed = hoveredId !== null && !isHovered;

                    const dx = Math.max(44, end.x - start.x);
                    const c1x = start.x + dx * 0.44;
                    const c2x = end.x - dx * 0.46;
                    const pathD = `M ${start.x} ${start.y} C ${c1x} ${start.y}, ${c2x} ${end.y}, ${end.x} ${end.y}`;
                    const tPrism = 0.42;
                    const ix = cubicBezierAt(tPrism, start.x, c1x, c2x, end.x);
                    const iy = cubicBezierAt(tPrism, start.y, start.y, end.y, end.y);

                    // 1. 已加白放行（仅当前加白的这一条）：亮绿流光实线 + 棱镜绿盾 ✓ 标
                    if (dest.actionKind === 'whitelisted') {
                      return (
                        <g key={dest.id} opacity={dimmed ? 0.25 : 1} className="transition-opacity duration-150">
                          <path
                            d={pathD}
                            fill="none"
                            stroke="#10B981"
                            strokeWidth={isHovered ? 8.5 : 6}
                            strokeOpacity={isHovered ? 0.28 : 0.16}
                            strokeLinecap="round"
                          />
                          <path
                            d={pathD}
                            fill="none"
                            stroke="#10B981"
                            strokeWidth={isHovered ? 3.2 : 2.5}
                            strokeOpacity={0.96}
                            strokeLinecap="round"
                            filter={`url(#egressGlow-${uid})`}
                          />
                          <circle cx={end.x} cy={end.y} r="3.6" fill="#10B981" stroke="white" strokeWidth="1.2" />
                          {!prefersReducedMotion && (
                            <circle r="2.8" fill="#FFFFFF" stroke="#10B981" strokeWidth="1.5">
                              <animateMotion dur="1.7s" repeatCount="indefinite" path={pathD} />
                            </circle>
                          )}
                          <g transform={`translate(${ix}, ${iy})`}>
                            <circle r="9" fill="#10B981" fillOpacity="0.18" />
                            <circle
                              r="6.5"
                              className="fill-white stroke-emerald-500 dark:fill-slate-900 dark:stroke-emerald-400"
                              strokeWidth="1.4"
                            />
                            <path
                              d="M -2.5 0.2 L -0.7 2.2 L 2.7 -1.8"
                              fill="none"
                              stroke="#10B981"
                              strokeWidth="1.5"
                              strokeLinecap="round"
                              strokeLinejoin="round"
                            />
                          </g>
                        </g>
                      );
                    }

                    // 2. 阻断记录：红色虚线 + 棱镜红 × 拦截标
                    if (dest.actionKind === 'blocked') {
                      return (
                        <g key={dest.id} opacity={dimmed ? 0.2 : 0.9} className="transition-opacity duration-150">
                          <path
                            d={pathD}
                            fill="none"
                            stroke="#F43F5E"
                            strokeWidth={isHovered ? 2.3 : dest.isSeedHit ? 2 : 1.45}
                            strokeOpacity={isHovered ? 0.85 : dest.isSeedHit ? 0.72 : 0.45}
                            strokeDasharray="4 4"
                          />
                          <circle cx={end.x} cy={end.y} r="3" className="fill-rose-400/85" />
                          <g transform={`translate(${ix}, ${iy})`}>
                            <circle r="8" fill="#F43F5E" fillOpacity="0.14" />
                            <circle
                              r="6"
                              className="fill-white stroke-rose-500 dark:fill-slate-900 dark:stroke-rose-400"
                              strokeWidth="1.25"
                            />
                            <path
                              d="M -2 -2 L 2 2 M 2 -2 L -2 2"
                              stroke="#F43F5E"
                              strokeWidth="1.35"
                              strokeLinecap="round"
                            />
                          </g>
                        </g>
                      );
                    }

                    // 3. 告警记录：琥珀色虚线 + 棱镜 ! 标
                    if (dest.actionKind === 'alert') {
                      return (
                        <g key={dest.id} opacity={dimmed ? 0.2 : 0.85} className="transition-opacity duration-150">
                          <path
                            d={pathD}
                            fill="none"
                            stroke="#F59E0B"
                            strokeWidth={isHovered ? 2.1 : 1.45}
                            strokeOpacity={isHovered ? 0.85 : 0.55}
                            strokeDasharray="6 3"
                          />
                          <circle cx={end.x} cy={end.y} r="2.8" className="fill-amber-400/90" />
                          <g transform={`translate(${ix}, ${iy})`}>
                            <circle r="7.5" fill="#F59E0B" fillOpacity="0.14" />
                            <circle
                              r="5.8"
                              className="fill-white stroke-amber-500 dark:fill-slate-900 dark:stroke-amber-400"
                              strokeWidth="1.25"
                            />
                            <path
                              d="M 0 -2.4 L 0 0.9 M 0 2.5 L 0 2.8"
                              stroke="#D97706"
                              strokeWidth="1.4"
                              strokeLinecap="round"
                            />
                          </g>
                        </g>
                      );
                    }

                    // 4. 历史正常放行记录：安静的细实线
                    return (
                      <g key={dest.id} opacity={dimmed ? 0.2 : 0.72} className="transition-opacity duration-150">
                        <path
                          d={pathD}
                          fill="none"
                          stroke="#94A3B8"
                          strokeWidth={isHovered ? 2.2 : 1.4}
                          strokeOpacity={isHovered ? 0.9 : 0.65}
                          strokeLinecap="round"
                        />
                        <circle cx={end.x} cy={end.y} r="2.8" fill="#94A3B8" stroke="white" strokeWidth="1" />
                      </g>
                    );
                  })}
                </g>
              </svg>
            )}

            {/* 左侧：2.5D 等轴测出站源主机空间平台 */}
            <div
              ref={sourceCardRef}
              className="relative z-10 flex flex-col items-center justify-center rounded-2xl border border-slate-200/85 bg-white/92 px-4 py-4 text-center shadow-[0_14px_36px_-16px_rgba(15,23,42,0.18)] backdrop-blur-md dark:border-white/12 dark:bg-slate-900/90"
            >
              <SourceServerIsoDiorama
                tone={serverTone}
                whitelistedCount={counts.whitelisted}
                blockedCount={counts.blocked}
                uid={uid}
              />

              <div className="mt-1 space-y-1">
                <div
                  className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${
                    serverTone === 'emerald'
                      ? 'text-emerald-700 dark:text-emerald-300'
                      : serverTone === 'rose'
                      ? 'text-rose-600 dark:text-rose-400'
                      : 'text-violet-700 dark:text-violet-300'
                  }`}
                >
                  {serverTone === 'emerald' ? (
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                  ) : (
                    <ShieldAlert className="size-3.5" aria-hidden="true" />
                  )}
                  <span>
                    出站源主机 · {blockContext ? blockContext.sensor : '流量观测'}
                  </span>
                </div>
                <p className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-white">
                  {srcIp}
                </p>
                <div className="flex flex-wrap items-center justify-center gap-x-2 gap-y-0.5 pt-0.5 text-[11px] tabular-nums">
                  {counts.whitelisted > 0 && (
                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                      已加白 {counts.whitelisted}
                    </span>
                  )}
                  {counts.blocked > 0 && (
                    <span className="font-medium text-rose-600 dark:text-rose-400">
                      阻断 {counts.blocked}
                    </span>
                  )}
                  {counts.alert > 0 && (
                    <span className="font-medium text-amber-600 dark:text-amber-400">
                      告警 {counts.alert}
                    </span>
                  )}
                  {counts.allowed > 0 && (
                    <span className="font-medium text-slate-500 dark:text-slate-400">
                      放行 {counts.allowed}
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* 右侧：该源访问过的全部目的 IP:端口清单（仅展示真实目的端点与各自动作） */}
            <div className="relative z-10 min-w-0">
              <div
                ref={listRef}
                onScroll={scheduleMeasure}
                className={
                  isMany
                    ? 'max-h-[280px] overflow-y-auto workspace-scroll space-y-1.5 pr-1'
                    : 'space-y-2'
                }
              >
                {destinations.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-300/80 bg-white/80 px-4 py-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-white/[0.03] dark:text-slate-400">
                    暂无观测到的出站访问目的 IP。
                  </div>
                ) : (
                  destinations.map((dest) => {
                    const visual = ACTION_VISUAL[dest.actionKind];
                    const isHovered = hoveredId === dest.id;
                    const cardEmphasis =
                      dest.isSeedHit && dest.actionKind === 'blocked'
                        ? 'border-rose-300/95 bg-rose-50/35 shadow-[0_8px_20px_-14px_rgba(244,63,94,0.34)] dark:border-rose-500/50 dark:bg-rose-500/[0.09]'
                        : visual.cardClass;

                    return (
                      <div
                        key={dest.id}
                        ref={(el) => {
                          destRefs.current[dest.id] = el;
                        }}
                        onMouseEnter={() => setHoveredId(dest.id)}
                        onMouseLeave={() => setHoveredId((cur) => (cur === dest.id ? null : cur))}
                        className={`rounded-xl border px-3 py-2.5 transition-all duration-150 ${cardEmphasis} ${
                          isHovered && dest.actionKind !== 'whitelisted'
                            ? 'ring-1 ring-violet-400/40'
                            : ''
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                              {dest.ip}
                              {dest.port ? `:${dest.port}` : ''}
                            </span>
                            {dest.host && (
                              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 truncate">
                                {dest.host}
                              </span>
                            )}
                          </div>

                          <span
                            className={`inline-flex items-center gap-1 text-[11.5px] font-semibold whitespace-nowrap ${visual.labelClass}`}
                          >
                            {dest.actionKind === 'whitelisted' && (
                              <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            )}
                            <span>{dest.actionLabel}</span>
                          </span>
                        </div>

                        <div
                          className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-white/[0.06]"
                          aria-hidden="true"
                        >
                          <div
                            className={`h-full rounded-full transition-all duration-300 ${visual.barClass}`}
                            style={{ width: `${dest.weightPct}%` }}
                          />
                        </div>

                        <div className="mt-1 flex flex-wrap items-center justify-between gap-x-2 text-[11px]">
                          <span
                            className={
                              dest.actionKind === 'whitelisted'
                                ? 'font-medium text-emerald-700 dark:text-emerald-300'
                                : dest.isSeedHit
                                ? 'font-medium text-rose-600 dark:text-rose-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }
                          >
                            {dest.categoryLabel}
                          </span>
                          <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                            {dest.timeHint}
                          </span>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* 视图 B：紧凑表格视图 */
        <div className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white dark:border-white/10 dark:bg-white/[0.02]">
          {destinations.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              暂无观测到的出站访问目的 IP。
            </div>
          ) : (
            <div className="max-h-[280px] overflow-auto workspace-scroll">
              <table className="w-full min-w-[560px] border-separate border-spacing-0 text-left text-xs">
                <thead className="sticky top-0 z-10 bg-slate-50/95 backdrop-blur-sm text-[11px] text-slate-500 dark:bg-slate-900/95 dark:text-slate-400">
                  <tr>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                      目的 IP
                    </th>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                      目的端口
                    </th>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                      资产 / 主机标识
                    </th>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                      记录说明
                    </th>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 font-medium dark:border-white/[0.08]">
                      时间
                    </th>
                    <th className="border-b border-slate-200/80 px-3.5 py-2.5 text-right font-medium dark:border-white/[0.08]">
                      执行动作
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/75 dark:divide-white/[0.06]">
                  {destinations.map((dest) => {
                    const visual = ACTION_VISUAL[dest.actionKind];
                    return (
                      <tr
                        key={dest.id}
                        className={
                          dest.actionKind === 'whitelisted'
                            ? 'bg-emerald-50/45 dark:bg-emerald-500/[0.07]'
                            : dest.isSeedHit
                            ? 'bg-rose-50/40 dark:bg-rose-500/[0.06]'
                            : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.025]'
                        }
                      >
                        <td className="px-3.5 py-2.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          {dest.ip}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                          {dest.port ?? '—'}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                          {dest.host || '—'}
                        </td>
                        <td className="px-3.5 py-2.5 text-slate-600 dark:text-slate-300">
                          {dest.categoryLabel}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                          {dest.timeHint}
                        </td>
                        <td className="px-3.5 py-2.5 text-right font-semibold whitespace-nowrap">
                          <span className={`inline-flex items-center gap-1 ${visual.labelClass}`}>
                            {dest.actionKind === 'whitelisted' && (
                              <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                            )}
                            <span>{dest.actionLabel}</span>
                          </span>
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
  );
}

export function SourceEgressAnalyzeModal({
  open,
  srcIp,
  seed,
  policyName,
  blockContext,
  onClose,
}: SourceEgressAnalyzeModalProps) {
  const graph = useMemo(() => {
    if (!srcIp) return null;
    return buildSourceEgressGraph(srcIp, seed ?? undefined);
  }, [srcIp, seed]);

  const rawDestinations = useMemo(() => graph?.destinations ?? [], [graph]);

  const enrichedDestinations = useMemo(
    () => enrichDestinations(rawDestinations, seed, blockContext),
    [rawDestinations, seed, blockContext]
  );

  const adviceContext = useMemo<DispositionAdviceContext | null>(() => {
    if (!srcIp || !blockContext) return null;
    return {
      scenario: 'block_log',
      srcIp,
      dstIp: seed?.dstIp,
      dstPort: seed?.dstPort,
      policyName,
      blockAction: blockContext.action,
      blockReason: blockContext.reason,
      sensor: blockContext.sensor,
      destinationsCount: rawDestinations.length,
      destinationsPreview: rawDestinations.map((d) => `${d.ip}${d.port ? `:${d.port}` : ''}`),
      whitelisted: blockContext.whitelisted,
    };
  }, [srcIp, blockContext, seed, policyName, rawDestinations]);

  if (!srcIp || !graph) return null;

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${srcIp} · 源侧外联分析与处置`}
      subtitle={
        blockContext
          ? `${policyName ? `${policyName} · ` : ''}${blockContext.sensor} · ${blockContext.action} · ${blockContext.time}`
          : `${policyName ? `${policyName} · ` : ''}查看该源近期出站访问的目的 IP 与执行动作`
      }
      footer={
        <div className="w-full flex flex-wrap items-center justify-between gap-3">
          {blockContext ? (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {blockContext.whitelisted
                ? `已对当前阻断记录（${srcIp} → ${seed?.dstIp ?? ''}${seed?.dstPort ? `:${seed.dstPort}` : ''}）执行加白放行`
                : '核实该源近期出站访问与研判建议后，若属正常业务误拦可对当前记录执行加白'}
            </span>
          ) : (
            <span />
          )}

          <div className="flex items-center gap-2 shrink-0">
            <AegisButton variant="default" onClick={onClose}>
              关闭
            </AegisButton>
            {blockContext?.onWhitelist && (
              <AegisButton
                variant={blockContext.whitelisted ? 'default' : 'primary'}
                disabled={blockContext.whitelisted}
                leftIcon={
                  blockContext.whitelisted ? (
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5" />
                  )
                }
                onClick={blockContext.onWhitelist}
              >
                {blockContext.whitelisted ? '已加入白名单' : '确认加白'}
              </AegisButton>
            )}
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <SourceEgress25DStage
          srcIp={srcIp}
          destinations={enrichedDestinations}
          blockContext={blockContext}
        />

        {adviceContext && blockContext && (
          <DispositionAdvicePanel
            context={adviceContext}
            activeActionId={blockContext.whitelisted ? 'review_whitelist' : undefined}
            adoptableActionIds={
              !blockContext.whitelisted && blockContext.onWhitelist
                ? ['review_whitelist']
                : []
            }
            onAdoptAction={(actionId) => {
              if (actionId === 'review_whitelist') {
                blockContext.onWhitelist?.();
              }
            }}
          />
        )}
      </div>
    </AegisModal>
  );
}
