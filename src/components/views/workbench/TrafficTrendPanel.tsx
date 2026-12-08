import React, { useMemo, useState } from 'react';
import { Activity } from 'lucide-react';
import {
  WORKBENCH_TRAFFIC_TREND,
  type WorkbenchTrafficRange,
} from '../../../data/workbenchData';

const RANGE_OPTIONS: { id: WorkbenchTrafficRange; label: string }[] = [
  { id: '1d', label: '24h' },
  { id: '7d', label: '7天' },
  { id: '30d', label: '30天' },
];

function formatPeakMb(mb: number) {
  if (mb >= 100) return `${mb.toFixed(0)} MB/s`;
  if (mb >= 10) return `${mb.toFixed(1)} MB/s`;
  return `${mb.toFixed(2)} MB/s`;
}

interface TrafficTrendPanelProps {
  className?: string;
}

export function TrafficTrendPanel({ className = '' }: TrafficTrendPanelProps) {
  const [range, setRange] = useState<WorkbenchTrafficRange>('1d');
  const bundle = WORKBENCH_TRAFFIC_TREND[range];

  const peakMb = useMemo(
    () => Math.max(...bundle.points.map((p) => p.trafficMb), 0),
    [bundle.points],
  );

  const chart = useMemo(() => {
    const pts = bundle.points;
    const width = range === '1d' ? 1100 : range === '30d' ? 1100 : 720;
    const height = 100;
    const padX = range === '1d' ? 10 : 16;
    const padY = 10;
    const usableW = width - padX * 2;
    const usableH = height - padY * 2 - 14;
    const maxTraffic = Math.max(...pts.map((p) => p.trafficMb), 1);

    const trafficPts = pts.map((p, idx) => {
      const x = pts.length === 1 ? width / 2 : padX + (idx / (pts.length - 1)) * usableW;
      const y = padY + usableH - (p.trafficMb / (maxTraffic * 1.06)) * usableH;
      return { x, y, time: p.time, val: p.trafficMb };
    });

    const line = trafficPts
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
      .join(' ');
    const area = `${line} L ${trafficPts[trafficPts.length - 1].x.toFixed(1)} ${(padY + usableH).toFixed(1)} L ${trafficPts[0].x.toFixed(1)} ${(padY + usableH).toFixed(1)} Z`;
    const peakPt = trafficPts.reduce((best, cur) => (cur.val > best.val ? cur : best), trafficPts[0]);

    const shouldLabel = (idx: number) => {
      if (idx === 0 || idx === trafficPts.length - 1) return true;
      return idx % bundle.tickEvery === 0;
    };

    // 24h 刻度用 0-23 更紧凑
    const formatTick = (time: string) => {
      if (range === '1d') return time.replace(':00', '');
      if (range === '30d') return time.replace(/^0?2-/, '');
      return time;
    };

    return {
      width,
      height,
      padY,
      usableH,
      trafficPts,
      trafficLine: line,
      trafficArea: area,
      peakPt,
      shouldLabel,
      formatTick,
    };
  }, [bundle, range]);

  const rangeHint =
    range === '1d' ? '每小时一个刻度' : range === '7d' ? '每天一个刻度' : '每天采样 · 每 5 日标注';

  return (
    <section
      className={`relative overflow-hidden rounded-2xl bg-white/90 dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 shadow-[0_1px_0_rgba(15,23,42,0.03)] ${className}`}
    >
      <div className="absolute inset-y-0 left-0 w-1 bg-gradient-to-b from-sky-500/80 to-sky-500/10" />
      <div className="p-4 pl-5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 dark:text-sky-300">
              <Activity className="w-4 h-4" />
            </span>
            <div className="min-w-0">
              <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                流量趋势
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                NDR 旁路汇聚 · {rangeHint}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-4 rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-slate-50/80 dark:bg-slate-950/30 px-3 py-1.5">
              <div>
                <p className="text-[10px] text-slate-400">总量</p>
                <p className="text-[13px] font-semibold font-mono tabular-nums text-violet-600 dark:text-violet-300">
                  {bundle.summary.trafficLabel}
                </p>
              </div>
              <div className="w-px h-7 bg-slate-200 dark:bg-slate-700" />
              <div>
                <p className="text-[10px] text-slate-400">实时峰值</p>
                <p className="text-[13px] font-semibold font-mono tabular-nums text-sky-600 dark:text-sky-300">
                  {formatPeakMb(peakMb)}
                </p>
              </div>
            </div>

            <div className="inline-flex rounded-xl border border-slate-200/80 dark:border-slate-700/70 p-0.5 bg-slate-50/80 dark:bg-slate-950/40">
              {RANGE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setRange(opt.id)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition-colors ${
                    range === opt.id
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-500 hover:text-slate-700 dark:hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-slate-100/90 dark:border-slate-800/80 bg-slate-50/50 dark:bg-slate-950/20 px-1.5 pt-1.5 pb-0.5">
          <svg
            viewBox={`0 0 ${chart.width} ${chart.height}`}
            className="w-full h-[92px] overflow-visible"
            role="img"
            aria-label="流量趋势"
          >
            <defs>
              <linearGradient id="wbTrafficGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#7c3aed" stopOpacity="0.22" />
                <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
              </linearGradient>
            </defs>

            {[0.5, 1].map((ratio) => {
              const y = chart.padY + ratio * chart.usableH;
              return (
                <line
                  key={ratio}
                  x1="6"
                  y1={y}
                  x2={chart.width - 6}
                  y2={y}
                  stroke="currentColor"
                  className="text-slate-200/90 dark:text-white/[0.06]"
                  strokeDasharray={ratio < 1 ? '3 3' : undefined}
                  strokeWidth="1"
                />
              );
            })}

            <path d={chart.trafficArea} fill="url(#wbTrafficGrad)" />
            <path
              d={chart.trafficLine}
              fill="none"
              stroke="#7c3aed"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            {chart.peakPt ? (
              <circle
                cx={chart.peakPt.x}
                cy={chart.peakPt.y}
                r="3.2"
                fill="#0284c7"
                stroke="#fff"
                strokeWidth="1.2"
              />
            ) : null}

            {chart.trafficPts.map((pt, idx) =>
              chart.shouldLabel(idx) ? (
                <text
                  key={`${pt.time}-${idx}`}
                  x={pt.x}
                  y={chart.height - 1}
                  textAnchor="middle"
                  className="fill-slate-400 dark:fill-slate-500 text-[8px] font-mono"
                >
                  {chart.formatTick(pt.time)}
                </text>
              ) : null,
            )}
          </svg>
        </div>
      </div>
    </section>
  );
}
