import React, { useMemo, useState } from 'react';
import { BarChart3 } from 'lucide-react';
import { AegisSelect } from '../../ui';
import type { WorkbenchSeriesPoint, WorkbenchTrafficRange } from '../../../data/workbenchData';

export interface RailBreakdownItem {
  label: string;
  count: number;
  barClass: string;
  accentTextClass?: string;
}

export interface RailDistributionSegment {
  label: string;
  count: number;
  pct: number;
  barClass: string;
}

export interface RailBucketItem {
  label: string;
  primary: number;
  secondary: number;
  total: number;
}

export interface RailEndpointRow {
  id: string;
  title: string;
  subTitle: string;
  metricValue: number;
  metricLabel: string;
  maxValue: number;
  isPublic: boolean;
  secondaryMetric?: string;
}

export type RailChartSpec =
  | {
      mode: 'dual-trend';
      title: string;
      subtitle: string;
      badge: string;
      primaryName: string;
      secondaryName: string;
      unit: string;
      tone: 'violet' | 'emerald' | 'rose';
      points: WorkbenchSeriesPoint[];
    }
  | {
      mode: 'stacked-columns';
      title: string;
      subtitle: string;
      badge: string;
      primaryName: string;
      secondaryName: string;
      unit: string;
      tone: 'violet' | 'sky';
      points: WorkbenchSeriesPoint[];
    }
  | {
      mode: 'bucket-bars';
      title: string;
      subtitle: string;
      badge: string;
      primaryName: string;
      secondaryName: string;
      unit: string;
      tone: 'rose' | 'amber';
      buckets: RailBucketItem[];
    }
  | {
      mode: 'ranked-telemetry';
      title: string;
      subtitle: string;
      badge: string;
      rows: RailEndpointRow[];
    };

export interface RailBottomSpec {
  title: string;
  total: number;
  unit: string;
  segments: RailDistributionSegment[];
}

export interface WorkbenchAnalyticsRailProps {
  overviewTitle: string;
  overviewIcon?: React.ReactNode;
  donutPct: number;
  donutLabel: string;
  gaugeTone?: 'violet' | 'emerald' | 'rose' | 'amber';
  breakdown: RailBreakdownItem[];
  throughputLabel: string;
  throughputValue: string;
  throughputDelta: string;
  throughputPositive?: boolean;
  range: WorkbenchTrafficRange;
  onRangeChange: (range: WorkbenchTrafficRange) => void;
  chart: RailChartSpec;
  bottom: RailBottomSpec;
}

const RANGE_SELECT_OPTIONS: { value: WorkbenchTrafficRange; label: string }[] = [
  { value: '7d', label: '最近 7 天' },
  { value: '1d', label: '近 24 小时' },
  { value: '30d', label: '最近 30 天' },
];

const GLASS_CARD_CLASS =
  'relative overflow-hidden rounded-[22px] bg-white/78 dark:bg-[#172136]/82 backdrop-blur-2xl backdrop-saturate-150 border border-white/95 dark:border-white/[0.10] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_1px_rgba(255,255,255,0.95),inset_0_-1px_1px_rgba(148,163,184,0.12),0_14px_30px_-16px_rgba(15,23,42,0.12),0_4px_12px_-4px_rgba(124,58,237,0.06)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.10),inset_0_-1px_1px_rgba(0,0,0,0.45),0_16px_34px_-14px_rgba(0,0,0,0.68)] p-3.5 xl:p-4';

const GAUGE_GRADIENTS: Record<NonNullable<WorkbenchAnalyticsRailProps['gaugeTone']>, [string, string]> = {
  violet: ['#8b5cf6', '#6d28d9'],
  emerald: ['#34d399', '#059669'],
  rose: ['#fb7185', '#e11d48'],
  amber: ['#fbbf24', '#d97706'],
};

function buildSmoothPath(pts: { x: number; y: number }[], minY: number, maxY: number): string {
  if (pts.length === 0) return '';
  if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  const clampY = (y: number) => Math.max(minY, Math.min(maxY, y));
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampY(p1.y + (p2.y - p0.y) / 6);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampY(p2.y - (p3.y - p1.y) / 6);
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export function WorkbenchAnalyticsRail({
  overviewTitle,
  overviewIcon,
  donutPct,
  donutLabel,
  gaugeTone = 'violet',
  breakdown,
  throughputValue,
  throughputDelta,
  range,
  onRangeChange,
  chart,
  bottom,
}: WorkbenchAnalyticsRailProps) {
  const safePct = Math.max(0, Math.min(100, Math.round(donutPct)));
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (safePct / 100) * circumference;

  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [hoveredBucketIdx, setHoveredBucketIdx] = useState<number | null>(null);
  const [hoveredSegment, setHoveredSegment] = useState<string | null>(null);

  // Dual-Trend / Stacked-Columns 坐标系准备
  const seriesGeometry = useMemo(() => {
    if (chart.mode !== 'dual-trend' && chart.mode !== 'stacked-columns') return null;
    const pts = chart.points;
    const width = 356;
    const height = 160;
    const padLeft = 28;
    const padRight = 12;
    const padTop = 16;
    const padBottom = 20;
    const usableW = width - padLeft - padRight;
    const usableH = height - padTop - padBottom;

    const maxVal =
      chart.mode === 'stacked-columns'
        ? Math.max(1, ...pts.map((p) => p.primary + p.secondary))
        : Math.max(1, ...pts.flatMap((p) => [p.primary, p.secondary]));

    const yMax = Math.max(4, Math.ceil(maxVal * 1.15));

    const coords = pts.map((p, idx) => {
      const slotW = usableW / Math.max(1, pts.length);
      const x =
        chart.mode === 'stacked-columns'
          ? padLeft + idx * slotW + slotW / 2
          : pts.length === 1
            ? padLeft + usableW / 2
            : padLeft + (idx / (pts.length - 1)) * usableW;
      const yPrimary = padTop + usableH - (p.primary / yMax) * usableH;
      const ySecondary = padTop + usableH - (p.secondary / yMax) * usableH;
      const yTotal = padTop + usableH - ((p.primary + p.secondary) / yMax) * usableH;
      return {
        x,
        slotW,
        yPrimary,
        ySecondary,
        yTotal,
        label: p.label,
        primary: p.primary,
        secondary: p.secondary,
      };
    });

    const baseLineY = padTop + usableH;
    const primaryLine = buildSmoothPath(
      coords.map((c) => ({ x: c.x, y: c.yPrimary })),
      padTop,
      baseLineY,
    );
    const secondaryLine = buildSmoothPath(
      coords.map((c) => ({ x: c.x, y: c.ySecondary })),
      padTop,
      baseLineY,
    );
    const primaryArea =
      coords.length > 0
        ? `${primaryLine} L ${coords[coords.length - 1].x.toFixed(1)} ${baseLineY.toFixed(1)} L ${coords[0].x.toFixed(1)} ${baseLineY.toFixed(1)} Z`
        : '';

    const ticks = [1, 0.5, 0].map((ratio) => ({
      y: padTop + (1 - ratio) * usableH,
      value: Math.round(yMax * ratio),
    }));

    return {
      width,
      height,
      padLeft,
      padRight,
      padTop,
      usableW,
      usableH,
      baseLineY,
      yMax,
      coords,
      primaryLine,
      secondaryLine,
      primaryArea,
      ticks,
    };
  }, [chart]);

  // Bucket-Bars 统一高精度 SVG 柱状坐标系
  const bucketGeometry = useMemo(() => {
    if (chart.mode !== 'bucket-bars') return null;
    const buckets = chart.buckets;
    const width = 356;
    const height = 160;
    const padLeft = 28;
    const padRight = 14;
    const padTop = 18;
    const padBottom = 22;
    const usableW = width - padLeft - padRight;
    const usableH = height - padTop - padBottom;
    const maxVal = Math.max(1, ...buckets.map((b) => b.total));
    const yMax = Math.max(2, Math.ceil(maxVal * 1.15));
    const baseLineY = padTop + usableH;
    const slotW = usableW / Math.max(1, buckets.length);

    const coords = buckets.map((b, idx) => {
      const x = padLeft + idx * slotW + slotW / 2;
      const yPrimary = baseLineY - (b.primary / yMax) * usableH;
      const yTotal = baseLineY - (b.total / yMax) * usableH;
      return {
        ...b,
        x,
        slotW,
        yPrimary,
        yTotal,
      };
    });

    const ticks = [1, 0.5, 0].map((ratio) => ({
      y: padTop + (1 - ratio) * usableH,
      value: Math.round(yMax * ratio),
    }));

    return {
      width,
      height,
      padLeft,
      padRight,
      padTop,
      usableW,
      usableH,
      baseLineY,
      coords,
      ticks,
    };
  }, [chart]);

  const activeSeriesPt =
    seriesGeometry && hoveredIdx !== null ? seriesGeometry.coords[hoveredIdx] : null;

  const [gStart, gEnd] = GAUGE_GRADIENTS[gaugeTone];

  return (
    <div className="h-full min-h-0 flex flex-col justify-between gap-2 xl:gap-2.5">
      {/* 1. 顶部概览卡：极简核心圆环 + 2x2 清晰数值矩阵 */}
      <section className={`${GLASS_CARD_CLASS} shrink-0`}>
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-90 dark:opacity-20"
        />
        <div className="relative z-10 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-violet-500/10 dark:bg-violet-500/18 text-violet-600 dark:text-violet-300 shrink-0">
              {overviewIcon ?? <BarChart3 className="w-3.5 h-3.5" />}
            </span>
            <h3 className="text-[14px] xl:text-[14.5px] font-semibold tracking-[-0.01em] text-slate-900 dark:text-white font-display truncate">
              {overviewTitle}
            </h3>
          </div>
          <div className="w-[96px] xl:w-[102px] shrink-0">
            <AegisSelect
              value={range}
              onChange={(val) => {
                setHoveredIdx(null);
                setHoveredBucketIdx(null);
                onRangeChange(val as WorkbenchTrafficRange);
              }}
              options={RANGE_SELECT_OPTIONS}
            />
          </div>
        </div>

        <div className="relative z-10 mt-3 flex items-center gap-3.5">
          {/* 左侧：单环极简进度表 + 关键摘要 */}
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="relative w-[56px] h-[56px] xl:w-[60px] xl:h-[60px] shrink-0 flex items-center justify-center">
              <svg viewBox="0 0 88 88" className="w-full h-full -rotate-90">
                <defs>
                  <linearGradient id={`wbGauge-${gaugeTone}`} x1="0" y1="0" x2="1" y2="1">
                    <stop offset="0%" stopColor={gStart} />
                    <stop offset="100%" stopColor={gEnd} />
                  </linearGradient>
                </defs>
                <circle
                  cx="44"
                  cy="44"
                  r={radius}
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="6.5"
                  className="text-slate-200/75 dark:text-white/[0.08]"
                />
                <circle
                  cx="44"
                  cy="44"
                  r={radius}
                  fill="none"
                  stroke={`url(#wbGauge-${gaugeTone})`}
                  strokeWidth="6.5"
                  strokeLinecap="round"
                  strokeDasharray={circumference}
                  strokeDashoffset={strokeDashoffset}
                  className="transition-all duration-500"
                />
              </svg>
              <span className="absolute font-mono tabular-nums text-[13.5px] font-semibold text-slate-900 dark:text-white leading-none">
                {safePct}%
              </span>
            </div>

            <div className="min-w-0">
              <p className="text-[11px] font-medium text-slate-400 dark:text-slate-400 whitespace-nowrap">
                {donutLabel}
              </p>
              <p className="mt-0.5 font-mono tabular-nums text-[15px] font-semibold text-slate-900 dark:text-white leading-tight whitespace-nowrap">
                {throughputValue}
              </p>
              <p className="mt-0.5 font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {throughputDelta}
              </p>
            </div>
          </div>

          <span
            aria-hidden="true"
            className="w-px self-stretch bg-slate-200/75 dark:bg-white/[0.08] shrink-0"
          />

          {/* 右侧：干净的 2×2 数值网格 */}
          <div className="flex-1 min-w-0 grid grid-cols-2 gap-x-3 gap-y-2">
            {breakdown.slice(0, 4).map((item) => (
              <div
                key={item.label}
                className="min-w-0 flex items-baseline justify-between gap-1.5"
              >
                <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">
                  {item.label}
                </span>
                <span
                  className={`font-mono tabular-nums text-[13.5px] font-semibold shrink-0 ${
                    item.accentTextClass ?? 'text-slate-800 dark:text-slate-100'
                  }`}
                >
                  {item.count}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 2. 中部专属可视化图卡 */}
      <section className={`${GLASS_CARD_CLASS} flex-1 min-h-[168px] lg:min-h-0 flex flex-col justify-between`}>
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-90 dark:opacity-20"
        />

        <div className="relative z-10 flex items-start justify-between gap-2 shrink-0">
          <div className="min-w-0">
            <h3 className="text-[14px] xl:text-[14.5px] font-semibold tracking-[-0.01em] text-slate-900 dark:text-white font-display truncate">
              {chart.title}
            </h3>
            <p className="mt-0.5 text-[11.5px] text-slate-400 dark:text-slate-400 truncate font-mono tabular-nums">
              {chart.mode === 'dual-trend' || chart.mode === 'stacked-columns'
                ? activeSeriesPt
                  ? `${activeSeriesPt.label} · ${chart.primaryName} ${activeSeriesPt.primary}${chart.unit} / ${chart.secondaryName} ${activeSeriesPt.secondary}${chart.unit}`
                  : chart.badge
                : chart.mode === 'bucket-bars' &&
                    hoveredBucketIdx !== null &&
                    chart.buckets[hoveredBucketIdx]
                  ? `${chart.buckets[hoveredBucketIdx].label} · ${chart.primaryName} ${chart.buckets[hoveredBucketIdx].primary}${chart.unit} / ${chart.secondaryName} ${chart.buckets[hoveredBucketIdx].secondary}${chart.unit}`
                  : chart.badge}
            </p>
          </div>

          {(chart.mode === 'dual-trend' || chart.mode === 'stacked-columns') && (
            <div className="flex items-center gap-2.5 text-[11px] text-slate-500 dark:text-slate-400 shrink-0 pt-0.5">
              <span className="inline-flex items-center gap-1 whitespace-nowrap">
                <span
                  className={`w-2.5 h-1 rounded-full ${
                    chart.mode === 'dual-trend'
                      ? chart.tone === 'emerald'
                        ? 'bg-emerald-500'
                        : chart.tone === 'rose'
                          ? 'bg-rose-500'
                          : 'bg-violet-600'
                      : chart.tone === 'sky'
                        ? 'bg-sky-500'
                        : 'bg-violet-600'
                  }`}
                />
                <span>{chart.primaryName}</span>
              </span>
              <span className="inline-flex items-center gap-1 whitespace-nowrap">
                <span className="w-2.5 h-1 rounded-full bg-amber-400 dark:bg-amber-300" />
                <span>{chart.secondaryName}</span>
              </span>
            </div>
          )}

          {chart.mode === 'bucket-bars' && (
            <div className="flex items-center gap-2.5 text-[11px] text-slate-500 dark:text-slate-400 shrink-0 pt-0.5">
              <span className="inline-flex items-center gap-1 whitespace-nowrap">
                <span
                  className={`w-2.5 h-1 rounded-full ${
                    chart.tone === 'rose' ? 'bg-rose-500' : 'bg-amber-500'
                  }`}
                />
                <span>{chart.primaryName}</span>
              </span>
              <span className="inline-flex items-center gap-1 whitespace-nowrap">
                <span className="w-2.5 h-1 rounded-full bg-violet-500/80" />
                <span>{chart.secondaryName}</span>
              </span>
            </div>
          )}

          {chart.mode === 'ranked-telemetry' && (
            <span className="text-[11.5px] font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0 pt-0.5">
              {chart.badge}
            </span>
          )}
        </div>

        {/* 图表画布 */}
        <div
          className="relative z-10 mt-2 flex-1 min-h-[112px] lg:min-h-0 flex flex-col"
          onMouseLeave={() => {
            setHoveredIdx(null);
            setHoveredBucketIdx(null);
          }}
        >
          {/* 模式 A: 平滑双曲线面积图 */}
          {chart.mode === 'dual-trend' && seriesGeometry && (
            <svg
              viewBox={`0 0 ${seriesGeometry.width} ${seriesGeometry.height}`}
              preserveAspectRatio="xMidYMid meet"
              className="w-full h-full flex-1 min-h-0"
              role="img"
              aria-label={chart.title}
            >
              <defs>
                <linearGradient id={`wbDualArea-${chart.tone}`} x1="0" y1="0" x2="0" y2="1">
                  <stop
                    offset="0%"
                    stopColor={
                      chart.tone === 'emerald'
                        ? '#10b981'
                        : chart.tone === 'rose'
                          ? '#f43f5e'
                          : '#7c3aed'
                    }
                    stopOpacity="0.18"
                  />
                  <stop
                    offset="100%"
                    stopColor={
                      chart.tone === 'emerald'
                        ? '#10b981'
                        : chart.tone === 'rose'
                          ? '#f43f5e'
                          : '#7c3aed'
                    }
                    stopOpacity="0.00"
                  />
                </linearGradient>
              </defs>

              {seriesGeometry.ticks.map((t, i) => (
                <g key={i}>
                  <line
                    x1={seriesGeometry.padLeft}
                    y1={t.y}
                    x2={seriesGeometry.width - seriesGeometry.padRight}
                    y2={t.y}
                    stroke="currentColor"
                    className="text-slate-200/80 dark:text-white/[0.06]"
                    strokeDasharray={t.value > 0 ? '2 4' : undefined}
                    strokeWidth="1"
                  />
                  <text
                    x={seriesGeometry.padLeft - 6}
                    y={t.y + 3}
                    textAnchor="end"
                    className="fill-slate-400 dark:fill-slate-500 text-[9.5px] font-mono tabular-nums"
                  >
                    {t.value}
                  </text>
                </g>
              ))}

              <path d={seriesGeometry.primaryArea} fill={`url(#wbDualArea-${chart.tone})`} />
              <path
                d={seriesGeometry.secondaryLine}
                fill="none"
                stroke="#f59e0b"
                strokeOpacity="0.65"
                strokeDasharray="3 3"
                strokeWidth="1.5"
                strokeLinecap="round"
              />
              <path
                d={seriesGeometry.primaryLine}
                fill="none"
                stroke={
                  chart.tone === 'emerald'
                    ? '#059669'
                    : chart.tone === 'rose'
                      ? '#e11d48'
                      : '#7c3aed'
                }
                strokeWidth="2"
                strokeLinecap="round"
              />

              {activeSeriesPt && (
                <line
                  x1={activeSeriesPt.x}
                  y1={seriesGeometry.padTop}
                  x2={activeSeriesPt.x}
                  y2={seriesGeometry.baseLineY}
                  stroke="currentColor"
                  className="text-slate-300 dark:text-white/20"
                  strokeDasharray="2 2"
                  strokeWidth="1"
                />
              )}

              {seriesGeometry.coords.map((pt, idx) => {
                const isHovered = idx === hoveredIdx;
                const isLast = hoveredIdx === null && idx === seriesGeometry.coords.length - 1;
                const strokeHex =
                  chart.tone === 'emerald'
                    ? '#059669'
                    : chart.tone === 'rose'
                      ? '#e11d48'
                      : '#7c3aed';
                return (
                  <g
                    key={pt.label}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredIdx(idx)}
                  >
                    <rect
                      x={pt.x - 18}
                      y={seriesGeometry.padTop}
                      width={36}
                      height={seriesGeometry.usableH}
                      fill="transparent"
                    />
                    {isHovered && (
                      <>
                        <circle
                          cx={pt.x}
                          cy={pt.ySecondary}
                          r="2.8"
                          fill="#f59e0b"
                          stroke="#ffffff"
                          strokeWidth="1.2"
                        />
                        <circle cx={pt.x} cy={pt.yPrimary} r="6.5" fill={strokeHex} fillOpacity="0.16" />
                        <circle
                          cx={pt.x}
                          cy={pt.yPrimary}
                          r="3.5"
                          fill={strokeHex}
                          stroke="#ffffff"
                          strokeWidth="1.6"
                        />
                      </>
                    )}
                    {isLast && (
                      <circle
                        cx={pt.x}
                        cy={pt.yPrimary}
                        r="3"
                        fill={strokeHex}
                        stroke="#ffffff"
                        strokeWidth="1.5"
                      />
                    )}
                    <text
                      x={pt.x}
                      y={seriesGeometry.height - 4}
                      textAnchor="middle"
                      className={`text-[9.5px] font-mono tabular-nums transition-colors ${
                        isHovered
                          ? 'fill-slate-800 dark:fill-slate-100 font-semibold'
                          : 'fill-slate-400 dark:fill-slate-500'
                      }`}
                    >
                      {pt.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          {/* 模式 B: 光感渐变轨道堆叠柱状图 */}
          {chart.mode === 'stacked-columns' && seriesGeometry && (
            <svg
              viewBox={`0 0 ${seriesGeometry.width} ${seriesGeometry.height}`}
              preserveAspectRatio="xMidYMid meet"
              className="w-full h-full flex-1 min-h-0"
              role="img"
              aria-label={chart.title}
            >
              <defs>
                <linearGradient id="wbBarViolet" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#8b5cf6" />
                  <stop offset="100%" stopColor="#6d28d9" />
                </linearGradient>
                <linearGradient id="wbBarSky" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#0284c7" />
                </linearGradient>
                <linearGradient id="wbBarAmber" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#fbbf24" />
                  <stop offset="100%" stopColor="#d97706" />
                </linearGradient>
              </defs>

              {seriesGeometry.ticks.map((t, i) => (
                <g key={i}>
                  <line
                    x1={seriesGeometry.padLeft}
                    y1={t.y}
                    x2={seriesGeometry.width - seriesGeometry.padRight}
                    y2={t.y}
                    stroke="currentColor"
                    className="text-slate-200/80 dark:text-white/[0.06]"
                    strokeDasharray={t.value > 0 ? '2 4' : undefined}
                    strokeWidth="1"
                  />
                  <text
                    x={seriesGeometry.padLeft - 6}
                    y={t.y + 3}
                    textAnchor="end"
                    className="fill-slate-400 dark:fill-slate-500 text-[9.5px] font-mono tabular-nums"
                  >
                    {t.value}
                  </text>
                </g>
              ))}

              {seriesGeometry.coords.map((pt, idx) => {
                const isHovered = idx === hoveredIdx;
                const dimmed = hoveredIdx !== null && !isHovered;
                const barW = Math.min(18, Math.max(12, pt.slotW * 0.42));
                const pH = seriesGeometry.baseLineY - pt.yPrimary;
                const sH = pt.yPrimary - pt.yTotal;
                const primaryFill = chart.tone === 'sky' ? 'url(#wbBarSky)' : 'url(#wbBarViolet)';

                return (
                  <g
                    key={pt.label}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredIdx(idx)}
                  >
                    <rect
                      x={pt.x - pt.slotW / 2}
                      y={seriesGeometry.padTop}
                      width={pt.slotW}
                      height={seriesGeometry.usableH}
                      fill="transparent"
                    />
                    {/* 纤细背景引导轨 */}
                    <rect
                      x={pt.x - barW / 2}
                      y={seriesGeometry.padTop}
                      width={barW}
                      height={seriesGeometry.usableH}
                      rx="4"
                      fill="currentColor"
                      className={
                        isHovered
                          ? 'text-violet-500/[0.09] dark:text-violet-400/[0.12]'
                          : 'text-slate-400/[0.06] dark:text-white/[0.035]'
                      }
                    />
                    {pH > 0 && (
                      <rect
                        x={pt.x - barW / 2}
                        y={pt.yPrimary}
                        width={barW}
                        height={Math.max(3, pH)}
                        rx={sH <= 0 ? 4 : 2.5}
                        fill={primaryFill}
                        opacity={dimmed ? 0.42 : 1}
                      />
                    )}
                    {sH > 0 && (
                      <rect
                        x={pt.x - barW / 2}
                        y={pt.yTotal}
                        width={barW}
                        height={Math.max(3, sH - 2)}
                        rx="4"
                        fill="url(#wbBarAmber)"
                        opacity={dimmed ? 0.38 : 0.92}
                      />
                    )}
                    {isHovered && (
                      <text
                        x={pt.x}
                        y={Math.max(11, pt.yTotal - 5)}
                        textAnchor="middle"
                        className="fill-slate-800 dark:fill-white text-[10px] font-mono font-semibold tabular-nums"
                      >
                        {pt.primary + pt.secondary}
                        {chart.unit}
                      </text>
                    )}
                    <text
                      x={pt.x}
                      y={seriesGeometry.height - 4}
                      textAnchor="middle"
                      className={`text-[9.5px] font-mono tabular-nums ${
                        isHovered
                          ? 'fill-slate-800 dark:fill-slate-100 font-semibold'
                          : 'fill-slate-400 dark:fill-slate-500'
                      }`}
                    >
                      {pt.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          {/* 模式 C: 高精度 SVG 梯度分档柱状图（统一网格、背景轨与渐变柱体） */}
          {chart.mode === 'bucket-bars' && bucketGeometry && (
            <svg
              viewBox={`0 0 ${bucketGeometry.width} ${bucketGeometry.height}`}
              preserveAspectRatio="xMidYMid meet"
              className="w-full h-full flex-1 min-h-0"
              role="img"
              aria-label={chart.title}
            >
              <defs>
                <linearGradient id="wbBucketRose" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#fb7185" />
                  <stop offset="100%" stopColor="#e11d48" />
                </linearGradient>
                <linearGradient id="wbBucketAmber" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#fbbf24" />
                  <stop offset="100%" stopColor="#d97706" />
                </linearGradient>
                <linearGradient id="wbBucketViolet" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#a78bfa" />
                  <stop offset="100%" stopColor="#7c3aed" />
                </linearGradient>
              </defs>

              {bucketGeometry.ticks.map((t, i) => (
                <g key={i}>
                  <line
                    x1={bucketGeometry.padLeft}
                    y1={t.y}
                    x2={bucketGeometry.width - bucketGeometry.padRight}
                    y2={t.y}
                    stroke="currentColor"
                    className="text-slate-200/80 dark:text-white/[0.06]"
                    strokeDasharray={t.value > 0 ? '2 4' : undefined}
                    strokeWidth="1"
                  />
                  <text
                    x={bucketGeometry.padLeft - 6}
                    y={t.y + 3}
                    textAnchor="end"
                    className="fill-slate-400 dark:fill-slate-500 text-[9.5px] font-mono tabular-nums"
                  >
                    {t.value}
                  </text>
                </g>
              ))}

              {bucketGeometry.coords.map((b, idx) => {
                const isHover = hoveredBucketIdx === idx;
                const dimmed = hoveredBucketIdx !== null && !isHover;
                const barW = Math.min(24, b.slotW * 0.34);
                const pH = bucketGeometry.baseLineY - b.yPrimary;
                const sH = b.yPrimary - b.yTotal;
                const primaryFill = chart.tone === 'rose' ? 'url(#wbBucketRose)' : 'url(#wbBucketAmber)';

                return (
                  <g
                    key={b.label}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredBucketIdx(idx)}
                  >
                    <rect
                      x={b.x - b.slotW / 2}
                      y={bucketGeometry.padTop}
                      width={b.slotW}
                      height={bucketGeometry.usableH}
                      fill="transparent"
                    />
                    <rect
                      x={b.x - barW / 2}
                      y={bucketGeometry.padTop}
                      width={barW}
                      height={bucketGeometry.usableH}
                      rx="5"
                      fill="currentColor"
                      className={
                        isHover
                          ? 'text-violet-500/[0.09] dark:text-violet-400/[0.12]'
                          : 'text-slate-400/[0.06] dark:text-white/[0.035]'
                      }
                    />
                    {pH > 0 && (
                      <rect
                        x={b.x - barW / 2}
                        y={b.yPrimary}
                        width={barW}
                        height={Math.max(4, pH)}
                        rx={sH <= 0 ? 5 : 2.5}
                        fill={primaryFill}
                        opacity={dimmed ? 0.42 : 1}
                      />
                    )}
                    {sH > 0 && (
                      <rect
                        x={b.x - barW / 2}
                        y={b.yTotal}
                        width={barW}
                        height={Math.max(4, sH - 2)}
                        rx="5"
                        fill="url(#wbBucketViolet)"
                        opacity={dimmed ? 0.4 : 0.9}
                      />
                    )}
                    <text
                      x={b.x}
                      y={Math.max(12, b.yTotal - 5)}
                      textAnchor="middle"
                      className={`text-[10px] font-mono font-semibold tabular-nums ${
                        isHover
                          ? 'fill-slate-900 dark:fill-white'
                          : 'fill-slate-600 dark:fill-slate-300'
                      }`}
                    >
                      {b.total}
                    </text>
                    <text
                      x={b.x}
                      y={bucketGeometry.height - 4}
                      textAnchor="middle"
                      className={`text-[10px] font-mono ${
                        isHover
                          ? 'fill-slate-800 dark:fill-slate-100 font-semibold'
                          : 'fill-slate-400 dark:fill-slate-500'
                      }`}
                    >
                      {b.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}

          {/* 模式 D: 高危端口关联风险排行 */}
          {chart.mode === 'ranked-telemetry' && (
            <div className="flex-1 min-h-0 flex flex-col justify-evenly gap-1.5 pt-1">
              {chart.rows.length === 0 ? (
                <div className="flex-1 flex items-center justify-center text-xs text-slate-400">
                  暂无活跃暴露面记录
                </div>
              ) : (
                chart.rows.slice(0, 4).map((row) => {
                  const pct =
                    row.metricValue === 0
                      ? 12
                      : Math.min(
                          100,
                          Math.max(18, Math.round((row.metricValue / Math.max(1, row.maxValue)) * 100)),
                        );
                  return (
                    <div key={row.id} className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-[12px] leading-none">
                        <span className="inline-flex items-center gap-1.5 min-w-0">
                          <span className="font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-100 shrink-0">
                            {row.title}
                          </span>
                          <span className="text-slate-500 dark:text-slate-400 truncate">
                            {row.subTitle}
                          </span>
                        </span>
                        <span className="inline-flex items-center gap-2 shrink-0 font-mono tabular-nums text-[11.5px]">
                          {row.secondaryMetric && (
                            <span className="text-slate-400 dark:text-slate-500 text-[11px]">
                              {row.secondaryMetric}
                            </span>
                          )}
                          <span
                            className={`font-semibold ${
                              row.isPublic
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-slate-700 dark:text-slate-200'
                            }`}
                          >
                            {row.metricLabel}
                          </span>
                        </span>
                      </div>
                      <div className="h-1 w-full rounded-full bg-slate-200/70 dark:bg-white/[0.08] overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-300 ${
                            row.isPublic
                              ? 'bg-rose-500 dark:bg-rose-400'
                              : 'bg-violet-500/80 dark:bg-violet-400/80'
                          }`}
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </div>
      </section>

      {/* 3. 底部统计卡：统一采用单条分段进度条 + 3 列结构化说明 */}
      <section className={`${GLASS_CARD_CLASS} shrink-0`}>
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-6 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-90 dark:opacity-20"
        />

        <div className="relative z-10 flex items-center justify-between gap-2">
          <h3 className="text-[14px] xl:text-[14.5px] font-semibold tracking-[-0.01em] text-slate-900 dark:text-white font-display truncate">
            {bottom.title}
          </h3>
          <span className="text-xs font-mono tabular-nums text-slate-400 dark:text-slate-400 shrink-0 whitespace-nowrap">
            共 {bottom.total} {bottom.unit}
          </span>
        </div>

        <div
          className="relative z-10 mt-2.5 h-2 w-full rounded-full bg-slate-200/75 dark:bg-white/[0.08] overflow-hidden flex gap-0.5"
          onMouseLeave={() => setHoveredSegment(null)}
        >
          {bottom.total === 0 ? (
            <div className="h-full w-full bg-slate-200 dark:bg-white/[0.08]" />
          ) : (
            bottom.segments
              .filter((s) => s.count > 0)
              .map((seg) => (
                <div
                  key={seg.label}
                  onMouseEnter={() => setHoveredSegment(seg.label)}
                  className={`h-full first:rounded-l-full last:rounded-r-full transition-opacity duration-150 cursor-pointer ${
                    seg.barClass
                  } ${hoveredSegment && hoveredSegment !== seg.label ? 'opacity-40' : 'opacity-100'}`}
                  style={{ width: `${Math.max(5, seg.pct)}%` }}
                  title={`${seg.label}: ${seg.count} ${bottom.unit} (${seg.pct}%)`}
                />
              ))
          )}
        </div>

        <div className="relative z-10 mt-2.5 grid grid-cols-3 gap-2">
          {bottom.segments.map((seg) => {
            const dimmed = hoveredSegment !== null && hoveredSegment !== seg.label;
            return (
              <div
                key={seg.label}
                onMouseEnter={() => setHoveredSegment(seg.label)}
                onMouseLeave={() => setHoveredSegment(null)}
                className={`min-w-0 transition-opacity duration-150 cursor-default ${
                  dimmed ? 'opacity-45' : 'opacity-100'
                }`}
              >
                <div className="flex items-center gap-1.5">
                  <span className={`w-2.5 h-1 rounded-full shrink-0 ${seg.barClass}`} />
                  <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">
                    {seg.label}
                  </span>
                </div>
                <div className="mt-0.5 flex items-baseline gap-1 font-mono tabular-nums pl-4">
                  <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                    {seg.count}
                  </span>
                  <span className="text-[11px] text-slate-400 dark:text-slate-500">
                    {seg.pct}%
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
