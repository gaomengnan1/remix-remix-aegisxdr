import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Minimize2,
  Maximize2,
  ShieldAlert,
  ShieldCheck,
  Server,
  Radar,
} from 'lucide-react';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import {
  ASSET_INVENTORY,
  INITIAL_ALERTS,
  INITIAL_INCIDENTS,
} from '../../data/mockSecurityData';
import { GLOBAL_NDR_TREND_BY_RANGE } from '../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { PageHeader, SeverityText } from '../common/SecurityPrimitives';
import { AegisSelect, AegisTabs } from '../ui';

interface DashboardViewProps {
  isBigScreen: boolean;
  onToggleBigScreen: (open: boolean) => void;
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function DashboardView({
  isBigScreen,
  onToggleBigScreen,
  onNavigate,
}: DashboardViewProps) {
  const { engineConfig, setTrafficCacheDays } = useThreatEngine();
  const [trendRange, setTrendRange] = useState<'1d' | '7d' | '30d'>('1d');
  const trendBundle = GLOBAL_NDR_TREND_BY_RANGE[trendRange];

  const chartGeom = useMemo(() => {
    const pts = trendBundle.points;
    const width = 760;
    const height = 188;
    const padX = 24;
    const padY = 18;
    const usableW = width - padX * 2;
    const usableH = height - padY * 2;

    const maxTraffic = Math.max(...pts.map((p) => p.trafficMb), 1);
    const maxBlock = Math.max(...pts.map((p) => p.blocks), 1);
    const maxAlert = Math.max(...pts.map((p) => p.alerts), 1);

    const mapSeries = (getter: (p: (typeof pts)[number]) => number, maxV: number) =>
      pts.map((p, idx) => {
        const x = pts.length === 1 ? width / 2 : padX + (idx / (pts.length - 1)) * usableW;
        const y = padY + usableH - (getter(p) / maxV) * usableH;
        return { x, y, time: p.time, val: getter(p) };
      });

    const trafficPts = mapSeries((p) => p.trafficMb, maxTraffic * 1.15);
    const blockPts = mapSeries((p) => p.blocks, maxBlock * 1.1);
    const alertPts = mapSeries((p) => p.alerts, maxAlert * 1.35);

    const buildLine = (arr: typeof trafficPts) =>
      arr.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');

    const buildArea = (arr: typeof trafficPts) =>
      `${buildLine(arr)} L ${arr[arr.length - 1].x.toFixed(1)} ${(height - padY).toFixed(1)} L ${arr[0].x.toFixed(1)} ${(
        height - padY
      ).toFixed(1)} Z`;

    return {
      width,
      height,
      padY,
      trafficPts,
      trafficLine: buildLine(trafficPts),
      trafficArea: buildArea(trafficPts),
      blockLine: buildLine(blockPts),
      blockArea: buildArea(blockPts),
      alertLine: buildLine(alertPts),
    };
  }, [trendBundle]);

  if (isBigScreen) {
    return (
      <div className="fixed inset-0 z-50 bg-[#070B14] text-slate-100 flex flex-col overflow-hidden">
        <div className="px-8 py-4 border-b border-white/10 flex items-center justify-end shrink-0 bg-[#0B111F]/90">
          <button
            type="button"
            onClick={() => onToggleBigScreen(false)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-medium bg-white/10 hover:bg-white/15 text-white border border-white/15 transition-colors whitespace-nowrap shrink-0"
          >
            <Minimize2 className="w-3.5 h-3.5" />
            <span>退出大屏</span>
          </button>
        </div>
        <div className="flex-1" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="安全态势总览"
        subtitle="全网资产、边界暴露面、威胁告警与安全事件响应实时汇聚"
        actions={
          <button
            type="button"
            onClick={() => onToggleBigScreen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-medium bg-violet-600 text-white hover:bg-violet-700 transition-colors whitespace-nowrap shrink-0 shadow-xs"
          >
            <Maximize2 className="w-3.5 h-3.5" />
            <span>进入态势大屏</span>
          </button>
        }
      />

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('incident')}
          className="text-left p-5 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>处置中安全事件</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <p className="mt-2.5 text-3xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
            {INITIAL_INCIDENTS.filter((i) => i.status === '处置中' || i.status === '待研判').length}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            1 起 P0 严重事件 · SLA 剩余 01:42:00
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('risk-governance', 'alert-logs')}
          className="text-left p-5 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>24h 威胁告警总量</span>
            <Activity className="w-4 h-4 text-amber-500" />
          </div>
          <p className="mt-2.5 text-3xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
            253
          </p>
          <p className="mt-1.5 text-xs text-emerald-700 dark:text-emerald-400">
            自动阻断 230 次 · 阻断率 90.9%
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('assets', 'asset-list')}
          className="text-left p-5 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>纳管主机与容器资产</span>
            <Server className="w-4 h-4 text-violet-600 dark:text-violet-400" />
          </div>
          <p className="mt-2.5 text-3xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
            142
          </p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Agent 在线 138 台 · 离线 4 台
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('risk', 'vuln-intel')}
          className="text-left p-5 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>在野利用高危漏洞</span>
            <ShieldCheck className="w-4 h-4 text-slate-600 dark:text-slate-400" />
          </div>
          <p className="mt-2.5 text-3xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
            18
          </p>
          <p className="mt-1.5 text-xs text-rose-600 dark:text-rose-400">
            含 2 个零日活跃利用 CVE
          </p>
        </button>
      </div>

      {/* Main Focal Chart + High Risk Assets */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-8 p-6 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 flex flex-col justify-between">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white font-display">
                全网流量与威胁阻断趋势
              </h2>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 rounded-full bg-violet-600 dark:bg-violet-400" />
                  <span>流量</span>
                  <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                    {trendBundle.summary.trafficLabel}
                  </strong>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 rounded-full bg-amber-500" />
                  <span>告警</span>
                  <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                    {trendBundle.summary.alertsLabel}
                  </strong>
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2.5 h-0.5 rounded-full bg-orange-600" />
                  <span>阻断</span>
                  <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                    {trendBundle.summary.blocksLabel}
                  </strong>
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <AegisTabs
                variant="segmented"
                value={trendRange}
                onChange={setTrendRange}
                ariaLabel="全网流量趋势周期"
                items={[
                  { id: '1d', label: '1D' },
                  { id: '7d', label: '7D' },
                  { id: '30d', label: '30D' },
                ]}
              />
              <div className="w-28 shrink-0">
                <AegisSelect
                  variant="standard"
                  value={String(engineConfig.trafficCacheDays)}
                  onChange={(v) => setTrafficCacheDays(Number(v) as 30 | 60 | 90)}
                  options={[
                    { value: '30', label: '缓存 30 天' },
                    { value: '60', label: '缓存 60 天' },
                    { value: '90', label: '缓存 90 天' },
                  ]}
                />
              </div>
            </div>
          </div>

          {/* Global Network Traffic / Alert / Block Area & Line Chart */}
          <div className="mt-5">
            <svg
              viewBox={`0 0 ${chartGeom.width} ${chartGeom.height}`}
              className="w-full h-[188px] overflow-visible"
              role="img"
              aria-label="全网流量、告警与阻断趋势图"
            >
              <defs>
                <linearGradient id="dashBlockGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ea580c" stopOpacity="0.16" />
                  <stop offset="100%" stopColor="#ea580c" stopOpacity="0" />
                </linearGradient>
                <linearGradient id="dashTrafficGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#7c3aed" stopOpacity="0.18" />
                  <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
                </linearGradient>
              </defs>

              {[0.25, 0.6, 1].map((ratio) => {
                const y =
                  chartGeom.padY + ratio * (chartGeom.height - chartGeom.padY * 2);
                return (
                  <line
                    key={ratio}
                    x1="24"
                    y1={y}
                    x2={chartGeom.width - 24}
                    y2={y}
                    stroke="currentColor"
                    className="text-slate-200/80 dark:text-white/[0.06]"
                    strokeDasharray={ratio < 1 ? '3 3' : undefined}
                    strokeWidth="1"
                  />
                );
              })}

              <path d={chartGeom.blockArea} fill="url(#dashBlockGrad)" />
              <path d={chartGeom.trafficArea} fill="url(#dashTrafficGrad)" />

              <path
                d={chartGeom.blockLine}
                fill="none"
                stroke="#ea580c"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d={chartGeom.trafficLine}
                fill="none"
                stroke="#7c3aed"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <path
                d={chartGeom.alertLine}
                fill="none"
                stroke="#f59e0b"
                strokeWidth="1.5"
                strokeDasharray="4 3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />

              {chartGeom.trafficPts.map((pt) => (
                <text
                  key={pt.time}
                  x={pt.x}
                  y={chartGeom.height - 2}
                  textAnchor="middle"
                  className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
                >
                  {pt.time}
                </text>
              ))}
            </svg>
          </div>

          <div className="mt-3 pt-3 border-t border-slate-100 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>NDR 旁路镜像流量实时汇聚，统一支撑漏洞利用与扫描探测联动</span>
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => onNavigate('risk-governance', 'alert-logs')}
                className="inline-flex items-center gap-1 text-violet-700 dark:text-violet-400 hover:text-violet-800 dark:hover:text-violet-300 font-medium"
              >
                <span>威胁告警监测</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* Right Summary Panel: Embedded Big Screen Preview & Sensor Posture */}
        <div className="xl:col-span-4 rounded-2xl bg-[#0F172A] text-white p-6 flex flex-col justify-between border border-slate-800">
          <div>
            <div className="flex items-center justify-between">
              <span className="text-xs text-violet-400 font-medium">实时指挥中心</span>
              <Radar className="w-4 h-4 text-violet-400" />
            </div>
            <h2 className="mt-2 text-lg font-semibold font-display">
              NDR + EDR 协同防御态势
            </h2>
            <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">
              当前捕获 1 起高危跨边界横向移动链条，边界网关已自动对外部 C2 地址下发微隔离阻断。
            </p>
          </div>

          <div className="my-5 space-y-3 border-y border-white/10 py-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">核心风险资产</span>
              <span className="font-mono text-white">prod-api-gw-02</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">旁路镜像吞吐</span>
              <span className="font-mono text-violet-300 tabular-nums">1.84 Gbps</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">云渗透基线评分</span>
              <span className="font-mono text-amber-300 tabular-nums">86 / 100</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onToggleBigScreen(true)}
            className="w-full py-2.5 px-5 rounded-xl bg-violet-600 hover:bg-violet-500 text-white text-[15px] font-medium transition-colors flex items-center justify-center gap-2"
          >
            <Maximize2 className="w-3.5 h-3.5" />
            <span>全屏打开态势大屏视图</span>
          </button>
        </div>
      </div>

      {/* Bottom Table: Priority Assets & Recent Alerts */}
      <div className="rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white font-display">
              重点关注资产与风险分布
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              点击资产行可快速跳转至资产台账详情
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('assets', 'asset-list')}
            className="text-xs font-medium text-violet-700 dark:text-violet-400 hover:text-violet-800 dark:hover:text-violet-300 whitespace-nowrap"
          >
            查看全部 {ASSET_INVENTORY.length} 类重点节点
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200/80 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-6">主机名称</th>
                <th className="py-2.5 px-4">内/外网 IP</th>
                <th className="py-2.5 px-4">业务分组</th>
                <th className="py-2.5 px-4">Agent 状态</th>
                <th className="py-2.5 px-4 text-right">开放端口</th>
                <th className="py-2.5 px-6 text-right">待修复漏洞</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-[13px]">
              {ASSET_INVENTORY.slice(0, 5).map((asset) => (
                <tr
                  key={asset.id}
                  onClick={() => onNavigate('assets', 'asset-list')}
                  className="hover:bg-slate-50/90 dark:hover:bg-slate-800/50 cursor-pointer transition-colors"
                >
                  <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100 font-mono">
                    {asset.hostname}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300 tabular-nums">
                    {asset.ip}
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-300">{asset.group}</td>
                  <td className="py-3 px-4">
                    <span
                      className={
                        asset.agentStatus === '在线'
                          ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                          : 'text-slate-400 dark:text-slate-500'
                      }
                    >
                      {asset.agentStatus}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-slate-700 dark:text-slate-300 tabular-nums">
                    {asset.openPorts}
                  </td>
                  <td className="py-3 px-6 text-right font-mono tabular-nums">
                    {asset.vulnCount > 0 ? (
                      <span className="text-rose-600 dark:text-rose-400 font-semibold">
                        {asset.vulnCount}
                      </span>
                    ) : (
                      <span className="text-slate-400 dark:text-slate-500">0</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Latest Critical Alert Preview */}
      <div className="rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4 min-w-0">
          <SeverityText severity={INITIAL_ALERTS[0].severity} />
          <div className="min-w-0">
            <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
              {INITIAL_ALERTS[0].title}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5 truncate">
              {INITIAL_ALERTS[0].sourceAsset} · {INITIAL_ALERTS[0].sourceIp} →{' '}
              {INITIAL_ALERTS[0].destIp}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('risk-governance', 'alert-logs')}
          className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
        >
          进入研判处置
        </button>
      </div>
    </div>
  );
}
