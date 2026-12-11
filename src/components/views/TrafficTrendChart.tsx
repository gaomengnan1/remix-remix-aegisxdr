import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as echarts from 'echarts';
import { Activity } from 'lucide-react';
import type { TrafficTrendBucket } from '../../data/threatModuleData';

export type TrafficTrendQueryDays = 1 | 7 | 30;
export type TrafficSeriesKey = 'traffic' | 'alerts' | 'blocks';

interface TrafficTrendChartProps {
  trendList: TrafficTrendBucket[];
  queryDays?: TrafficTrendQueryDays;
  onQueryDaysChange?: (days: TrafficTrendQueryDays) => void;
  embedded?: boolean;
  chartHeightClass?: string;
  className?: string;
}

const QUERY_DAY_OPTIONS: { id: TrafficTrendQueryDays; label: string }[] = [
  { id: 1, label: '1 天' },
  { id: 7, label: '7 天' },
  { id: 30, label: '30 天' },
];

const SERIES_COLORS: Record<TrafficSeriesKey, string> = {
  traffic: '#7c3aed',
  alerts: '#f59e0b',
  blocks: '#ea580c',
};

function withAlpha(hex: string, alpha: number): string {
  const cleaned = hex.replace('#', '');
  if (cleaned.length !== 6) return hex;
  const r = parseInt(cleaned.slice(0, 2), 16);
  const g = parseInt(cleaned.slice(2, 4), 16);
  const b = parseInt(cleaned.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function formatTime(timeValue?: string): string {
  if (!timeValue) return '-';
  const date = new Date(timeValue);
  if (Number.isNaN(date.getTime())) return '-';
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(
    date.getHours()
  )}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

function formatAxisTime(timeValue: string | undefined, queryDays: TrafficTrendQueryDays): string {
  const fullText = formatTime(timeValue);
  if (!fullText || fullText === '-') return '--';
  const parts = fullText.split(' ');
  if (parts.length < 2) return fullText;
  const timePart = parts[1].slice(0, 5);
  if (queryDays > 1) return `${parts[0].slice(5)} ${timePart}`;
  return timePart;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function TrafficTrendChart({
  trendList,
  queryDays = 1,
  onQueryDaysChange,
  embedded = false,
  chartHeightClass = 'h-[144px]',
  className = '',
}: TrafficTrendChartProps) {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const chartInstanceRef = useRef<echarts.ECharts | null>(null);

  const [activeSeries, setActiveSeries] = useState<Record<TrafficSeriesKey, boolean>>({
    traffic: true,
    alerts: true,
    blocks: true,
  });

  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark')
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const root = document.documentElement;
    const syncTheme = () => setIsDark(root.classList.contains('dark'));
    syncTheme();
    const observer = new MutationObserver(syncTheme);
    observer.observe(root, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  const summaryTotals = useMemo(() => {
    return trendList.reduce(
      (acc, item) => {
        acc.traffic += Number(item.traffic) || 0;
        acc.alerts += Number(item.alerts) || 0;
        acc.blocks += Number(item.alerts_suppressed) || 0;
        return acc;
      },
      { traffic: 0, alerts: 0, blocks: 0 }
    );
  }, [trendList]);

  const seriesMeta = useMemo(
    () => [
      {
        key: 'traffic' as const,
        name: '流量',
        color: SERIES_COLORS.traffic,
        totalText: `${summaryTotals.traffic.toLocaleString('zh-CN', {
          minimumFractionDigits: 1,
          maximumFractionDigits: 1,
        })} MB`,
      },
      {
        key: 'alerts' as const,
        name: '告警',
        color: SERIES_COLORS.alerts,
        totalText: `${summaryTotals.alerts.toLocaleString('zh-CN')} 次`,
      },
      {
        key: 'blocks' as const,
        name: '阻断',
        color: SERIES_COLORS.blocks,
        totalText: `${summaryTotals.blocks.toLocaleString('zh-CN')} 次`,
      },
    ],
    [summaryTotals]
  );

  const chartOption = useMemo<echarts.EChartsOption>(() => {
    const timeLabels = trendList.map((item) =>
      formatAxisTime(item.first_time || item.latest_time, queryDays)
    );
    const trafficValues = trendList.map((item) => Number(item.traffic) || 0);
    const alertValues = trendList.map((item) => Number(item.alerts) || 0);
    const blockValues = trendList.map((item) => Number(item.alerts_suppressed) || 0);

    const seriesConfigList = [
      {
        key: 'traffic' as const,
        name: '流量',
        color: SERIES_COLORS.traffic,
        yAxisIndex: 0,
        data: trafficValues,
      },
      {
        key: 'alerts' as const,
        name: '告警',
        color: SERIES_COLORS.alerts,
        yAxisIndex: 1,
        data: alertValues,
      },
      {
        key: 'blocks' as const,
        name: '阻断',
        color: SERIES_COLORS.blocks,
        yAxisIndex: 1,
        data: blockValues,
      },
    ].filter((item) => activeSeries[item.key]);

    const axisLabelColor = isDark ? '#94a3b8' : '#64748b';
    const axisLineColor = isDark ? 'rgba(255, 255, 255, 0.08)' : 'rgba(148, 163, 184, 0.28)';
    const splitLineColor = isDark ? 'rgba(255, 255, 255, 0.05)' : 'rgba(226, 232, 240, 0.75)';

    return {
      color: seriesConfigList.map((item) => item.color),
      tooltip: {
        trigger: 'axis',
        confine: true,
        backgroundColor: isDark ? 'rgba(15, 23, 42, 0.92)' : 'rgba(255, 255, 255, 0.96)',
        borderColor: isDark ? 'rgba(255, 255, 255, 0.12)' : 'rgba(226, 232, 240, 0.95)',
        borderWidth: 1,
        borderRadius: 10,
        padding: [9, 12],
        extraCssText: isDark
          ? 'box-shadow: 0 12px 28px -8px rgba(0, 0, 0, 0.45); backdrop-filter: blur(8px);'
          : 'box-shadow: 0 10px 26px -8px rgba(15, 23, 42, 0.14); backdrop-filter: blur(8px);',
        textStyle: {
          color: isDark ? '#f8fafc' : '#0f172a',
          fontSize: 12,
        },
        axisPointer: {
          type: 'line',
          lineStyle: {
            color: isDark ? 'rgba(167, 139, 250, 0.4)' : 'rgba(124, 58, 237, 0.28)',
            type: 'dashed',
          },
        },
        formatter: (rawParams: unknown) => {
          const list = Array.isArray(rawParams) ? rawParams : [rawParams];
          const firstItem = list[0] as { dataIndex?: number } | undefined;
          const idx = typeof firstItem?.dataIndex === 'number' ? firstItem.dataIndex : -1;
          const bucket = idx >= 0 ? trendList[idx] : undefined;
          const startStr = formatTime(bucket?.first_time);
          const endStr = formatTime(bucket?.latest_time);
          const rangeLabel =
            startStr !== '-' && endStr !== '-'
              ? `${startStr} ~ ${endStr}`
              : startStr !== '-'
              ? startStr
              : endStr !== '-'
              ? endStr
              : '--';

          const rowsHtml = list
            .map((entry) => {
              const item = entry as {
                seriesName?: string;
                color?: string;
                value?: number | string;
              };
              const seriesName = item.seriesName || '';
              const unit = seriesName === '流量' ? 'MB' : '次';
              const numVal = Number(item.value) || 0;
              const formattedVal =
                seriesName === '流量'
                  ? numVal.toLocaleString('zh-CN', {
                      minimumFractionDigits: 1,
                      maximumFractionDigits: 1,
                    })
                  : numVal.toLocaleString('zh-CN');
              const dotColor = typeof item.color === 'string' ? item.color : '#7c3aed';
              return `
                <div style="display:flex;align-items:center;justify-content:space-between;gap:18px;margin-top:4px;font-size:12px;">
                  <span style="display:inline-flex;align-items:center;gap:6px;color:${
                    isDark ? '#cbd5e1' : '#475569'
                  };">
                    <span style="width:7px;height:7px;border-radius:9999px;background:${escapeHtml(
                      dotColor
                    )};display:inline-block;"></span>
                    ${escapeHtml(seriesName)}
                  </span>
                  <span style="font-family:var(--font-mono);font-variant-numeric:tabular-nums;font-weight:600;">
                    ${escapeHtml(formattedVal)} ${unit}
                  </span>
                </div>
              `;
            })
            .join('');

          return `
            <div style="min-width:210px;">
              <div style="font-family:var(--font-mono);font-variant-numeric:tabular-nums;font-size:11px;color:${
                isDark ? '#94a3b8' : '#64748b'
              };padding-bottom:5px;border-bottom:1px solid ${
                isDark ? 'rgba(255,255,255,0.08)' : 'rgba(226,232,240,0.8)'
              };">
                ${escapeHtml(rangeLabel)}
              </div>
              <div style="margin-top:5px;">${rowsHtml}</div>
            </div>
          `;
        },
      },
      legend: { show: false },
      grid: { left: 6, right: 6, top: 22, bottom: 2, containLabel: true },
      dataZoom: [{ type: 'inside', xAxisIndex: 0, filterMode: 'none' }],
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: timeLabels,
        axisLine: { lineStyle: { color: axisLineColor } },
        axisTick: { show: false },
        axisLabel: {
          color: axisLabelColor,
          fontSize: 10.5,
          margin: 8,
          hideOverlap: true,
          fontFamily: 'JetBrains Mono, ui-monospace, monospace',
        },
      },
      yAxis: [
        {
          type: 'value',
          name: 'MB',
          splitNumber: 3,
          nameGap: 8,
          nameTextStyle: {
            color: axisLabelColor,
            fontSize: 10,
            align: 'left',
            padding: [0, 0, 0, -2],
          },
          axisLabel: {
            color: axisLabelColor,
            fontSize: 10.5,
            fontFamily: 'JetBrains Mono, ui-monospace, monospace',
          },
          splitLine: { lineStyle: { color: splitLineColor, type: 'dashed' } },
        },
        {
          type: 'value',
          name: '次',
          splitNumber: 3,
          minInterval: 1,
          nameGap: 8,
          nameTextStyle: {
            color: axisLabelColor,
            fontSize: 10,
            align: 'right',
            padding: [0, -2, 0, 0],
          },
          axisLabel: {
            color: axisLabelColor,
            fontSize: 10.5,
            fontFamily: 'JetBrains Mono, ui-monospace, monospace',
          },
          splitLine: { show: false },
        },
      ],
      series: seriesConfigList.map((seriesItem) => ({
        name: seriesItem.name,
        type: 'line',
        smooth: 0.4,
        showSymbol: false,
        symbol: 'circle',
        symbolSize: 6,
        sampling: 'lttb',
        yAxisIndex: seriesItem.yAxisIndex,
        data: seriesItem.data,
        emphasis: { focus: 'series' },
        areaStyle: {
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: withAlpha(seriesItem.color, 0.22) },
            { offset: 1, color: withAlpha(seriesItem.color, 0.01) },
          ]),
        },
        lineStyle: { width: 2 },
        itemStyle: { color: seriesItem.color },
      })),
    };
  }, [trendList, queryDays, activeSeries, isDark]);

  useEffect(() => {
    const container = chartContainerRef.current;
    if (!container) return;

    const instance = echarts.init(container);
    chartInstanceRef.current = instance;

    const rafId = window.requestAnimationFrame(() => {
      instance.resize();
    });

    const resizeObserver = new ResizeObserver(() => {
      instance.resize();
    });
    resizeObserver.observe(container);

    return () => {
      window.cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      instance.dispose();
      chartInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!chartInstanceRef.current) return;
    chartInstanceRef.current.setOption(chartOption, { notMerge: true });
  }, [chartOption]);

  const toggleSeries = (key: TrafficSeriesKey) => {
    setActiveSeries((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  const hasActiveSeries = activeSeries.traffic || activeSeries.alerts || activeSeries.blocks;

  const wrapperClass = embedded
    ? `space-y-3 ${className}`
    : `rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] px-4 py-3 space-y-2.5 ${className}`;

  return (
    <section className={wrapperClass}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {!embedded && (
          <div className="flex items-center gap-2 min-w-0">
            <span className="inline-flex h-6 w-6 items-center justify-center rounded-md bg-violet-500/10 text-violet-600 dark:text-violet-400 shrink-0">
              <Activity className="w-3.5 h-3.5" />
            </span>
            <h2 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              流量趋势
            </h2>
          </div>
        )}

        <div
          className={`flex flex-wrap items-center gap-2 ${
            embedded ? 'w-full justify-between' : ''
          }`}
        >
          <div
            className="flex flex-wrap items-center gap-1"
            role="group"
            aria-label="切换流量趋势曲线指标"
          >
            {seriesMeta.map((item) => {
              const active = activeSeries[item.key];
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => toggleSeries(item.key)}
                  aria-pressed={active}
                  className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] leading-tight transition-all cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-slate-100/85 dark:bg-white/[0.06] border-slate-200/80 dark:border-white/[0.1] text-slate-800 dark:text-slate-100'
                      : 'bg-transparent border-transparent text-slate-400 dark:text-slate-500 opacity-50 hover:opacity-80 hover:bg-slate-50/60 dark:hover:bg-white/[0.03]'
                  }`}
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0 transition-opacity"
                    style={{
                      backgroundColor: item.color,
                      opacity: active ? 1 : 0.45,
                    }}
                  />
                  <span className={active ? 'text-slate-500 dark:text-slate-400' : 'line-through'}>
                    {item.name}
                  </span>
                  <strong className="font-mono tabular-nums font-semibold text-[11.5px]">
                    {item.totalText}
                  </strong>
                </button>
              );
            })}
          </div>

          {onQueryDaysChange && (
            <div className="flex items-center gap-2 shrink-0">
              {!embedded && (
                <span
                  aria-hidden="true"
                  className="hidden sm:inline-block w-px h-3.5 bg-slate-200/90 dark:bg-white/10"
                />
              )}
              <div
                role="tablist"
                aria-label="流量趋势查询时间范围"
                className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-100/90 dark:bg-slate-800/85 border border-slate-200/80 dark:border-white/[0.08] shrink-0"
              >
                {QUERY_DAY_OPTIONS.map((opt) => {
                  const active = queryDays === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => onQueryDaysChange(opt.id)}
                      className={`px-2 py-0.5 rounded-md text-[11px] leading-tight font-medium transition-all cursor-pointer whitespace-nowrap ${
                        active
                          ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-[0_1px_2px_rgba(15,23,42,0.08)] ring-1 ring-slate-900/[0.04] dark:ring-white/10'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      <div
        className={`relative ${chartHeightClass} w-full rounded-xl bg-slate-50/65 dark:bg-slate-950/30 border border-slate-200/65 dark:border-white/[0.06] px-2.5 pt-2.5 pb-1.5`}
      >
        <div
          ref={chartContainerRef}
          className="h-full w-full"
          role="img"
          aria-label="NDR 旁路流量、告警与阻断趋势图"
        />
        {trendList.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-400 dark:text-slate-500 pointer-events-none">
            当前时间范围内暂无流量趋势数据
          </div>
        )}
        {trendList.length > 0 && !hasActiveSeries && (
          <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-400 dark:text-slate-500 pointer-events-none">
            点击上方「流量 / 告警 / 阻断」图例可重新开启趋势曲线
          </div>
        )}
      </div>
    </section>
  );
}
