import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

export interface KpiProgressSegment {
  id: string;
  label: string;
  count: number;
  percent: number;
  barWidthPct: number;
  colorClass: string;
  dotClass: string;
}

export interface KpiProgressRemainder {
  label: string;
  count: number;
  percent: number;
}

interface KpiProgressBarProps {
  tooltipTitle: string;
  tooltipSubtitle: string;
  totalLabel: string;
  segments: KpiProgressSegment[];
  remainderInfo?: KpiProgressRemainder;
}

/**
 * 将真实占比转换为视觉进度条宽度：保证极小比例分段（如 0.7% 的关键漏洞）
 * 在进度条上依然可见且易于鼠标悬停，同时所有分段视觉宽度之和不超过 100%。
 */
export function computeVisualBarWidths(
  counts: number[],
  total: number,
  minVisiblePct = 3.5,
): number[] {
  if (total <= 0 || counts.length === 0) return counts.map(() => 0);

  const rawPcts = counts.map((c) => (c > 0 ? (c / total) * 100 : 0));
  const sumRaw = rawPcts.reduce((acc, v) => acc + v, 0);

  // 对非零但小于保底宽度的分段提升到 minVisiblePct，超出的差额从最大分段等比扣减
  let deficit = 0;
  let adjustableSum = 0;
  const adjusted = rawPcts.map((p) => {
    if (p > 0 && p < minVisiblePct) {
      deficit += minVisiblePct - p;
      return minVisiblePct;
    }
    if (p >= minVisiblePct) {
      adjustableSum += p - minVisiblePct;
    }
    return p;
  });

  if (deficit <= 0 || adjustableSum <= 0) {
    return adjusted;
  }

  return adjusted.map((p, idx) => {
    const raw = rawPcts[idx];
    if (raw >= minVisiblePct) {
      const share = (raw - minVisiblePct) / adjustableSum;
      const next = Math.max(minVisiblePct, p - deficit * share);
      return Number(next.toFixed(2));
    }
    return Number(p.toFixed(2));
  }).map((p, _, arr) => {
    // 若总和略微超过 sumRaw（通常为 100%），微调最大项保证严格不溢出轨道
    const currentSum = arr.reduce((a, b) => a + b, 0);
    if (currentSum > sumRaw + 0.05) {
      const maxVal = Math.max(...arr);
      if (p === maxVal) {
        return Number(Math.max(minVisiblePct, p - (currentSum - sumRaw)).toFixed(2));
      }
    }
    return p;
  });
}

export function KpiProgressBar({
  tooltipTitle,
  tooltipSubtitle,
  totalLabel,
  segments,
  remainderInfo,
}: KpiProgressBarProps) {
  const barRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [hoveredSegId, setHoveredSegId] = useState<string | null>(null);
  const [coords, setCoords] = useState<{ left: number; top: number; placement: 'bottom' | 'top' }>({
    left: 0,
    top: 0,
    placement: 'bottom',
  });

  const updatePosition = useCallback(() => {
    const el = barRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const tooltipWidth = 256;
    const margin = 12;
    const rawLeft = rect.left + rect.width / 2 - tooltipWidth / 2;
    const clampedLeft = Math.max(margin, Math.min(window.innerWidth - tooltipWidth - margin, rawLeft));
    const preferBottom = rect.bottom + 185 < window.innerHeight;
    setCoords({
      left: clampedLeft,
      top: preferBottom ? rect.bottom + 8 : rect.top - 8,
      placement: preferBottom ? 'bottom' : 'top',
    });
  }, []);

  useEffect(() => {
    if (!open) return;
    updatePosition();
    window.addEventListener('scroll', updatePosition, true);
    window.addEventListener('resize', updatePosition);
    return () => {
      window.removeEventListener('scroll', updatePosition, true);
      window.removeEventListener('resize', updatePosition);
    };
  }, [open, updatePosition]);

  const handleEnter = () => {
    updatePosition();
    setOpen(true);
  };

  const handleLeave = () => {
    setOpen(false);
    setHoveredSegId(null);
  };

  return (
    <>
      <div
        ref={barRef}
        tabIndex={0}
        role="group"
        aria-label={tooltipTitle}
        onMouseEnter={handleEnter}
        onMouseLeave={handleLeave}
        onFocus={handleEnter}
        onBlur={handleLeave}
        className="mt-2 py-1.5 -my-1.5 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/70 rounded-md"
      >
        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200/80 dark:bg-white/[0.10] gap-[2px]">
          {segments.map((seg) => {
            const isDimmed = hoveredSegId !== null && hoveredSegId !== seg.id;
            return (
              <div
                key={seg.id}
                onMouseEnter={() => setHoveredSegId(seg.id)}
                onMouseLeave={() => setHoveredSegId(null)}
                className={`h-full rounded-full transition-opacity duration-150 ${seg.colorClass} ${
                  isDimmed ? 'opacity-40' : 'opacity-100'
                }`}
                style={{ width: `${seg.barWidthPct}%` }}
              />
            );
          })}
        </div>
      </div>

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="tooltip"
            style={{
              left: `${coords.left}px`,
              top: `${coords.top}px`,
              transform: coords.placement === 'top' ? 'translateY(-100%)' : undefined,
            }}
            className="fixed z-[9999] pointer-events-none w-64 rounded-2xl bg-white/94 dark:bg-slate-900/95 backdrop-blur-2xl border border-white/95 dark:border-white/[0.14] ring-1 ring-slate-900/[0.06] dark:ring-white/[0.06] shadow-[0_18px_38px_-12px_rgba(15,23,42,0.22),0_4px_14px_-4px_rgba(124,58,237,0.14)] dark:shadow-[0_22px_46px_-12px_rgba(0,0,0,0.78)] p-3 text-xs"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-slate-900 dark:text-white leading-tight">
                {tooltipTitle}
              </span>
              <span className="font-mono tabular-nums text-[11px] font-medium text-slate-500 dark:text-slate-400 shrink-0">
                {totalLabel}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
              {tooltipSubtitle}
            </p>

            <div className="mt-2 pt-2 border-t border-slate-200/75 dark:border-white/[0.08] space-y-1">
              {segments.map((seg) => {
                const isActive = hoveredSegId === seg.id;
                return (
                  <div
                    key={seg.id}
                    className={`flex items-center justify-between gap-2 px-1.5 py-0.5 -mx-1.5 rounded-lg transition-colors ${
                      isActive ? 'bg-violet-500/[0.10] dark:bg-violet-400/[0.16]' : ''
                    }`}
                  >
                    <span className="flex items-center gap-1.5 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${seg.dotClass}`} />
                      <span
                        className={`truncate ${
                          isActive
                            ? 'font-semibold text-slate-900 dark:text-white'
                            : 'text-slate-700 dark:text-slate-200'
                        }`}
                      >
                        {seg.label}
                      </span>
                    </span>
                    <span className="font-mono tabular-nums text-[11px] text-slate-700 dark:text-slate-200 shrink-0">
                      {seg.count.toLocaleString()}{' '}
                      <span className="text-slate-400 dark:text-slate-400">
                        ({seg.percent.toFixed(1)}%)
                      </span>
                    </span>
                  </div>
                );
              })}

              {remainderInfo && (
                <div className="flex items-center justify-between gap-2 pt-0.5 text-slate-500 dark:text-slate-400">
                  <span className="flex items-center gap-1.5 min-w-0">
                    <span className="w-2 h-2 rounded-full shrink-0 bg-slate-300 dark:bg-slate-600" />
                    <span className="truncate">{remainderInfo.label}</span>
                  </span>
                  <span className="font-mono tabular-nums text-[11px] shrink-0">
                    {remainderInfo.count.toLocaleString()}{' '}
                    <span className="text-slate-400 dark:text-slate-500">
                      ({remainderInfo.percent.toFixed(1)}%)
                    </span>
                  </span>
                </div>
              )}
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
