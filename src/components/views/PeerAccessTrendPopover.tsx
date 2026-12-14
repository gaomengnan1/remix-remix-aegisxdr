import React, { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { Clock, TrendingUp, X } from 'lucide-react';
import type { Neo4jInboundPeer } from './MicroSegmentationDrawer';

interface PeerAccessTrendPopoverProps {
  peer: Neo4jInboundPeer | null;
  anchorEl: HTMLElement | null;
  destination: string;
  onClose: () => void;
}

interface HourlyAccessPoint {
  hour: number;
  timeTick: string;
  timeRange: string;
  count: number;
}

const TIER_THEME = {
  high: {
    label: '高频稳定',
    stroke: '#10B981',
    barFill: 'rgba(16, 185, 129, 0.16)',
    barActive: 'rgba(16, 185, 129, 0.36)',
    gradTop: 'rgba(16, 185, 129, 0.26)',
    gradBottom: 'rgba(16, 185, 129, 0.01)',
    pillClass: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
    dotClass: 'bg-emerald-500',
    valueClass: 'text-emerald-700 dark:text-emerald-300',
  },
  medium: {
    label: '低频业务',
    stroke: '#F59E0B',
    barFill: 'rgba(245, 158, 11, 0.16)',
    barActive: 'rgba(245, 158, 11, 0.36)',
    gradTop: 'rgba(245, 158, 11, 0.26)',
    gradBottom: 'rgba(245, 158, 11, 0.01)',
    pillClass: 'bg-amber-500/12 text-amber-700 dark:text-amber-300',
    dotClass: 'bg-amber-500',
    valueClass: 'text-amber-700 dark:text-amber-300',
  },
  anomalous: {
    label: '异常来源',
    stroke: '#F43F5E',
    barFill: 'rgba(244, 63, 94, 0.16)',
    barActive: 'rgba(244, 63, 94, 0.36)',
    gradTop: 'rgba(244, 63, 94, 0.26)',
    gradBottom: 'rgba(244, 63, 94, 0.01)',
    pillClass: 'bg-rose-500/12 text-rose-700 dark:text-rose-300',
    dotClass: 'bg-rose-500',
    valueClass: 'text-rose-600 dark:text-rose-400',
  },
} as const;

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function createPrng(seed: number) {
  let s = seed || 1;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/** 根据源 IP、稳定性与 24h 总访问次数确定性生成 24 小时访问趋势（总和严格等于 hits24h） */
function buildHourlyTrend(peer: Neo4jInboundPeer): HourlyAccessPoint[] {
  const rand = createPrng(hashString(`${peer.id}:${peer.sourceIp}:${peer.hits24h}`));
  const weights: number[] = [];

  if (peer.stability === 'high') {
    const peakShift = Math.floor(rand() * 3) - 1; // -1, 0, +1
    for (let h = 0; h < 24; h += 1) {
      const morningBell = Math.exp(-Math.pow((h - (10.5 + peakShift)) / 3.4, 2));
      const afternoonBell = Math.exp(-Math.pow((h - (15.5 + peakShift)) / 3.8, 2));
      const base = 0.34 + 0.52 * morningBell + 0.62 * afternoonBell;
      const jitter = 0.88 + rand() * 0.24;
      weights.push(base * jitter);
    }
  } else if (peer.stability === 'medium') {
    const period = rand() > 0.5 ? 4 : 6;
    const phase = Math.floor(rand() * period);
    for (let h = 0; h < 24; h += 1) {
      const isPulse = (h - phase + 24) % period === 0;
      const isNeighbor = (h - phase + 25) % period === 0 || (h - phase + 23) % period === 0;
      const base = isPulse ? 1.55 + rand() * 0.55 : isNeighbor ? 0.45 + rand() * 0.2 : 0.14 + rand() * 0.14;
      weights.push(base);
    }
  } else {
    // anomalous: 静默 + 1~2 次突发扫描/探测尖峰
    const burst1 = 1 + Math.floor(rand() * 20);
    const burst2 = (burst1 + 7 + Math.floor(rand() * 6)) % 24;
    for (let h = 0; h < 24; h += 1) {
      const d1 = Math.abs(h - burst1);
      const d2 = Math.abs(h - burst2);
      if (d1 === 0) {
        weights.push(4.2 + rand() * 1.4);
      } else if (d1 === 1) {
        weights.push(1.4 + rand() * 0.6);
      } else if (d2 === 0) {
        weights.push(2.1 + rand() * 0.9);
      } else {
        weights.push(0.03 + rand() * 0.08);
      }
    }
  }

  const totalWeight = weights.reduce((sum, w) => sum + w, 0) || 1;
  const raw = weights.map((w) => (w / totalWeight) * peer.hits24h);
  const counts = raw.map((v) => Math.floor(v));
  let remainder = peer.hits24h - counts.reduce((sum, c) => sum + c, 0);

  // 将取整余数按小数部分由大到小分配，保证总和精确等于 peer.hits24h
  const order = raw
    .map((v, idx) => ({ idx, frac: v - counts[idx] }))
    .sort((a, b) => b.frac - a.frac);
  for (let i = 0; i < remainder && i < order.length; i += 1) {
    counts[order[i].idx] += 1;
  }

  return counts.map((count, hour) => ({
    hour,
    timeTick: `${pad2(hour)}:00`,
    timeRange: `${pad2(hour)}:00 - ${pad2(hour + 1)}:00`,
    count,
  }));
}

function formatAxisTick(val: number): string {
  if (val >= 10000) return `${(val / 1000).toFixed(1)}k`;
  if (val >= 1000) return `${(val / 1000).toFixed(val % 1000 === 0 ? 0 : 1)}k`;
  return String(val);
}

/** 将折线点转换为平滑贝塞尔路径（单调保形，避免过冲到负值） */
function buildSmoothPath(points: Array<{ x: number; y: number }>, baselineY: number): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];
    const c1x = p1.x + (p2.x - p0.x) / 6;
    const c1y = Math.min(baselineY, Math.max(8, p1.y + (p2.y - p0.y) / 6));
    const c2x = p2.x - (p3.x - p1.x) / 6;
    const c2y = Math.min(baselineY, Math.max(8, p2.y - (p3.y - p1.y) / 6));
    d += ` C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export function PeerAccessTrendPopover({
  peer,
  anchorEl,
  destination,
  onClose,
}: PeerAccessTrendPopoverProps) {
  const uid = useId().replace(/:/g, '');
  const prefersReducedMotion = useReducedMotion();
  const popoverRef = useRef<HTMLDivElement>(null);
  const [coords, setCoords] = useState<{ top: number; left: number; placement: 'bottom' | 'top' } | null>(null);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const series = useMemo(() => (peer ? buildHourlyTrend(peer) : []), [peer]);
  const peakIdx = useMemo(() => {
    if (series.length === 0) return 0;
    let best = 0;
    for (let i = 1; i < series.length; i += 1) {
      if (series[i].count > series[best].count) best = i;
    }
    return best;
  }, [series]);

  // 切换 peer 时重置悬停索引
  useEffect(() => {
    setHoveredIdx(null);
  }, [peer?.id]);

  // 智能定位（自动避开视口底部与左右边缘）
  useLayoutEffect(() => {
    if (!peer || !anchorEl) {
      setCoords(null);
      return;
    }

    const updatePosition = () => {
      const rect = anchorEl.getBoundingClientRect();
      const popW = popoverRef.current?.offsetWidth ?? 360;
      const popH = popoverRef.current?.offsetHeight ?? 308;
      const margin = 12;
      const gap = 8;

      const spaceBelow = window.innerHeight - rect.bottom - margin;
      const spaceAbove = rect.top - margin;
      const placement: 'bottom' | 'top' =
        spaceBelow >= popH || spaceBelow >= spaceAbove ? 'bottom' : 'top';

      let top =
        placement === 'bottom'
          ? rect.bottom + gap
          : Math.max(margin, rect.top - popH - gap);
      top = Math.min(Math.max(margin, top), Math.max(margin, window.innerHeight - popH - margin));

      // 优先右对齐触发按钮（与右侧次数位置对齐更自然），若超出左边界则左夹紧
      let left = rect.right - popW;
      if (left < margin) {
        left = rect.left;
      }
      left = Math.min(Math.max(margin, left), Math.max(margin, window.innerWidth - popW - margin));

      setCoords({ top, left, placement });
    };

    updatePosition();
    const raf = requestAnimationFrame(updatePosition);
    window.addEventListener('resize', updatePosition);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', updatePosition);
    };
  }, [peer, anchorEl]);

  // 点击外部或按 Escape 关闭（捕获阶段拦截 Escape，避免误关闭外层抽屉）
  useEffect(() => {
    if (!peer) return;

    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (popoverRef.current?.contains(target)) return;
      if (anchorEl?.contains(target)) return;
      onClose();
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        onClose();
      }
    };

    document.addEventListener('mousedown', handlePointerDown);
    window.addEventListener('keydown', handleKeyDown, true);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      window.removeEventListener('keydown', handleKeyDown, true);
    };
  }, [peer, anchorEl, onClose]);

  if (typeof document === 'undefined') return null;

  const isOpen = Boolean(peer && anchorEl);
  const theme = peer ? TIER_THEME[peer.stability] : TIER_THEME.high;
  const activeIdx = hoveredIdx ?? peakIdx;
  const activePoint = series[activeIdx];
  const peakPoint = series[peakIdx];
  const maxCount = Math.max(1, ...series.map((p) => p.count));
  const yCeiling = Math.max(4, Math.ceil(maxCount * 1.15));

  // SVG 坐标系参数
  const svgW = 332;
  const svgH = 128;
  const padL = 34;
  const padR = 10;
  const padT = 14;
  const padB = 22;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;
  const baselineY = padT + plotH;
  const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW;

  const plotPoints = series.map((pt, idx) => ({
    x: padL + idx * stepX,
    y: baselineY - (pt.count / yCeiling) * plotH,
    pt,
  }));

  const linePath = buildSmoothPath(plotPoints, baselineY);
  const areaPath =
    plotPoints.length > 0
      ? `${linePath} L ${plotPoints[plotPoints.length - 1].x.toFixed(1)} ${baselineY.toFixed(1)} L ${plotPoints[0].x.toFixed(1)} ${baselineY.toFixed(1)} Z`
      : '';

  const activePlot = plotPoints[activeIdx];
  const activePct =
    peer && peer.hits24h > 0 && activePoint
      ? ((activePoint.count / peer.hits24h) * 100).toFixed(1)
      : '0.0';

  const yTicks = [0, Math.round(yCeiling / 2), yCeiling];
  const xTickIndices = [0, 6, 12, 18, 23];

  return createPortal(
    <AnimatePresence>
      {isOpen && peer && activePoint && peakPoint && (
        <motion.div
          ref={popoverRef}
          role="dialog"
          aria-label={`${peer.sourceIp} 近 24 小时访问趋势`}
          initial={
            prefersReducedMotion
              ? false
              : { opacity: 0, y: coords?.placement === 'top' ? 6 : -6, scale: 0.98 }
          }
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={
            prefersReducedMotion
              ? undefined
              : { opacity: 0, y: coords?.placement === 'top' ? 4 : -4, scale: 0.98 }
          }
          transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
          style={{
            position: 'fixed',
            top: coords?.top ?? -9999,
            left: coords?.left ?? -9999,
            visibility: coords ? 'visible' : 'hidden',
          }}
          onClick={(e) => e.stopPropagation()}
          onMouseDown={(e) => e.stopPropagation()}
          className="z-[960] w-[364px] max-w-[calc(100vw-24px)] rounded-2xl border border-slate-200/90 bg-white/98 p-3.5 text-slate-800 shadow-[0_20px_50px_-12px_rgba(15,23,42,0.22),0_4px_14px_-4px_rgba(15,23,42,0.08)] backdrop-blur-xl dark:border-white/12 dark:bg-slate-900/98 dark:text-slate-100 dark:shadow-[0_24px_60px_-10px_rgba(0,0,0,0.78)]"
        >
          {/* 顶部标题栏：源 IP + 基线等级 + 关闭 */}
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <TrendingUp className="size-3.5 shrink-0 text-violet-600 dark:text-violet-400" aria-hidden="true" />
                <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-white">
                  {peer.sourceIp}
                </span>
                <span className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-medium ${theme.pillClass}`}>
                  <span className={`size-1.5 rounded-full ${theme.dotClass}`} aria-hidden="true" />
                  {theme.label}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                {peer.sourceLabel} → <span className="font-mono">{destination}</span>
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="关闭访问趋势弹窗"
              className="rounded-lg p-1 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200"
            >
              <X className="size-3.5" />
            </button>
          </div>

          {/* 实时选中时段读数条（具体时间 + 精确访问次数） */}
          <div className="mt-2.5 flex items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/85 px-2.5 py-2 dark:border-white/[0.08] dark:bg-white/[0.03]">
            <div className="flex min-w-0 items-center gap-1.5">
              <Clock className="size-3.5 shrink-0 text-slate-400 dark:text-slate-500" aria-hidden="true" />
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-white">
                    {activePoint.timeRange}
                  </span>
                  {activeIdx === peakIdx ? (
                    <span className="rounded bg-violet-500/12 px-1.5 py-0.5 text-[10px] font-medium text-violet-700 dark:text-violet-300">
                      峰值时段
                    </span>
                  ) : (
                    <span className="text-[10px] text-slate-400 dark:text-slate-500">
                      选定时段
                    </span>
                  )}
                </div>
                <p className="text-[10px] text-slate-400 dark:text-slate-500">
                  {hoveredIdx !== null ? '近 24h 分时访问统计' : '移动鼠标至趋势图查看各小时详情'}
                </p>
              </div>
            </div>

            <div className="shrink-0 text-right">
              <div className={`font-mono text-sm font-semibold leading-tight tabular-nums ${theme.valueClass}`}>
                {activePoint.count.toLocaleString('zh-CN')}
                <span className="ml-0.5 font-sans text-[10.5px] font-medium opacity-85">次</span>
              </div>
              <div className="font-mono text-[10px] tabular-nums text-slate-400 dark:text-slate-500">
                占 24h {activePct}%
              </div>
            </div>
          </div>

          {/* 交互式 24 小时访问趋势图 */}
          <div className="mt-2.5 rounded-xl border border-slate-200/70 bg-white px-1.5 pt-2 pb-1 dark:border-white/[0.07] dark:bg-slate-950/45">
            <svg
              viewBox={`0 0 ${svgW} ${svgH}`}
              className="block h-[132px] w-full select-none overflow-visible"
              onMouseLeave={() => setHoveredIdx(null)}
              role="img"
              aria-label={`近 24 小时访问趋势折线图，峰值 ${peakPoint.timeRange} 共 ${peakPoint.count} 次`}
            >
              <defs>
                <linearGradient id={`trendArea-${uid}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={theme.gradTop} />
                  <stop offset="100%" stopColor={theme.gradBottom} />
                </linearGradient>
              </defs>

              {/* 水平虚线网格 + Y 轴刻度 */}
              {yTicks.map((tickVal) => {
                const y = baselineY - (tickVal / yCeiling) * plotH;
                return (
                  <g key={tickVal}>
                    <line
                      x1={padL}
                      y1={y}
                      x2={svgW - padR}
                      y2={y}
                      className="stroke-slate-200/80 dark:stroke-white/[0.08]"
                      strokeWidth="0.75"
                      strokeDasharray={tickVal === 0 ? undefined : '2.5 2.5'}
                    />
                    <text
                      x={padL - 5}
                      y={y + 3}
                      textAnchor="end"
                      className="fill-slate-400 font-mono text-[9px] tabular-nums dark:fill-slate-500"
                    >
                      {formatAxisTick(tickVal)}
                    </text>
                  </g>
                );
              })}

              {/* 24 小时细柱底图 */}
              {plotPoints.map((p, idx) => {
                const barW = Math.max(4, stepX * 0.56);
                const barH = Math.max(1.5, baselineY - p.y);
                const isActive = idx === activeIdx;
                return (
                  <rect
                    key={p.pt.hour}
                    x={p.x - barW / 2}
                    y={baselineY - barH}
                    width={barW}
                    height={barH}
                    rx="1.5"
                    fill={isActive ? theme.barActive : theme.barFill}
                  />
                );
              })}

              {/* 渐变填充面积 */}
              {areaPath && <path d={areaPath} fill={`url(#trendArea-${uid})`} />}

              {/* 主趋势平滑曲线 */}
              {linePath && (
                <path
                  d={linePath}
                  fill="none"
                  stroke={theme.stroke}
                  strokeWidth="1.75"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )}

              {/* 当前悬停/峰值十字引导线与高亮圆点 */}
              {activePlot && (
                <g className="pointer-events-none">
                  <line
                    x1={activePlot.x}
                    y1={padT - 2}
                    x2={activePlot.x}
                    y2={baselineY}
                    stroke={theme.stroke}
                    strokeOpacity="0.45"
                    strokeWidth="1"
                    strokeDasharray="2.5 2.5"
                  />
                  <circle cx={activePlot.x} cy={activePlot.y} r="5.5" fill={theme.stroke} fillOpacity="0.2" />
                  <circle
                    cx={activePlot.x}
                    cy={activePlot.y}
                    r="3.1"
                    fill={theme.stroke}
                    className="stroke-white dark:stroke-slate-900"
                    strokeWidth="1.4"
                  />
                </g>
              )}

              {/* X 轴时间刻度 */}
              {xTickIndices.map((idx) => {
                const p = plotPoints[idx];
                if (!p) return null;
                return (
                  <text
                    key={idx}
                    x={p.x}
                    y={svgH - 4}
                    textAnchor={idx === 0 ? 'start' : idx === 23 ? 'end' : 'middle'}
                    className="fill-slate-400 font-mono text-[9px] tabular-nums dark:fill-slate-500"
                  >
                    {p.pt.timeTick}
                  </text>
                );
              })}

              {/* 24 个全高交互热区（支持鼠标移入与点击锁定查看） */}
              {plotPoints.map((p, idx) => (
                <rect
                  key={`hit-${p.pt.hour}`}
                  x={p.x - stepX / 2}
                  y={padT - 4}
                  width={stepX}
                  height={plotH + 10}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onClick={() => setHoveredIdx(idx)}
                />
              ))}
            </svg>
          </div>

          {/* 底部量化摘要（24h 总计 · 峰值时段 · 最近活跃） */}
          <div className="mt-2.5 grid grid-cols-3 divide-x divide-slate-200/80 rounded-xl border border-slate-200/70 bg-slate-50/70 py-1.5 text-center dark:divide-white/[0.08] dark:border-white/[0.06] dark:bg-white/[0.02]">
            <div className="px-1.5">
              <div className="font-mono text-[11.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                {peer.hits24h.toLocaleString('zh-CN')}
              </div>
              <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">24h 总次数</div>
            </div>
            <div className="px-1.5">
              <div className="font-mono text-[11.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                {peakPoint.timeTick}
              </div>
              <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                峰值 {peakPoint.count.toLocaleString('zh-CN')} 次
              </div>
            </div>
            <div className="px-1.5">
              <div className="truncate text-[11.5px] font-semibold text-slate-900 dark:text-white">
                {peer.lastSeen}
              </div>
              <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">最近活跃</div>
            </div>
          </div>
        </motion.div>
      )}
    </AnimatePresence>,
    document.body
  );
}
