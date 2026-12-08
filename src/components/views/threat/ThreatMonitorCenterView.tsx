import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Radio,
  Search,
  Settings2,
  ShieldAlert,
  ShieldBan,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import {
  GLOBAL_NDR_TREND_BY_RANGE,
  INITIAL_LIVE_RISK_EVENTS,
  LiveRiskEvent,
} from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import { PageHeader } from '../../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisInput,
  AegisSelect,
  AegisTabs,
} from '../../ui';
import { ExploitMonitorView } from './ExploitMonitorView';
import { ScanDefenseView } from './ScanDefenseView';

interface ThreatMonitorCenterViewProps {
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

type ScenarioMode = 'exploit' | 'scan';

interface RankingEntry {
  key: string;
  label: string;
  sublabel?: string;
  count: number;
  unit: string;
  filterValue: string;
  filterKind: 'keyword' | 'srcIp' | 'dstIp' | 'scanQuery';
}

interface RankingGroup {
  id: string;
  title: string;
  totalUnit: string;
  accentClass: string;
  items: RankingEntry[];
}

export function ThreatMonitorCenterView({ onNavigate }: ThreatMonitorCenterViewProps) {
  const {
    engineConfig,
    setTrafficCacheDays,
    rules,
    exploitAlerts,
    scanLogs,
    setReturnToThreatSub,
  } = useThreatEngine();

  // Top global NDR trend controls
  const [trendRange, setTrendRange] = useState<'1d' | '7d' | '30d'>('1d');
  const [trendCollapsed, setTrendCollapsed] = useState(false);
  const [liveDrawerOpen, setLiveDrawerOpen] = useState(false);

  // Lower scenario controls
  const [scenario, setScenario] = useState<ScenarioMode>('exploit');
  const [scenarioTimeRange, setScenarioTimeRange] = useState<'today' | '24h' | '7d' | '30d'>('7d');

  // Top-3 drilldown filter state passed down to embedded views
  const [exploitDrilldown, setExploitDrilldown] = useState<{
    kind: 'keyword' | 'srcIp' | 'dstIp';
    value: string;
    label: string;
  } | null>(null);
  const [scanDrilldown, setScanDrilldown] = useState<{
    value: string;
    label: string;
    preferredAgg?: 'src_ip' | 'dst_subnet' | 'single';
  } | null>(null);

  // "查看更多" ranking drawer
  const [rankingDrawerGroup, setRankingDrawerGroup] = useState<RankingGroup | null>(null);
  const [rankingDrawerSearch, setRankingDrawerSearch] = useState('');

  const handleGoEngineConfig = () => {
    setReturnToThreatSub('alert-logs');
    onNavigate('config', 'ndr-config');
  };

  // Global trend SVG geometry
  const trendBundle = GLOBAL_NDR_TREND_BY_RANGE[trendRange];
  const chartGeom = useMemo(() => {
    const pts = trendBundle.points;
    const width = 920;
    const height = 136;
    const padX = 28;
    const padY = 16;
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
      blockPts,
      alertPts,
      trafficLine: buildLine(trafficPts),
      trafficArea: buildArea(trafficPts),
      blockLine: buildLine(blockPts),
      blockArea: buildArea(blockPts),
      alertLine: buildLine(alertPts),
    };
  }, [trendBundle]);

  // Strategy linkage summary
  const engineModeSummary = useMemo(() => {
    if (!engineConfig.scanDetectionEnabled) {
      return { text: '扫描检测已关闭', className: 'text-slate-500 dark:text-slate-400' };
    }
    if (engineConfig.globalBlockEnabled) {
      return {
        text: 'RST 模拟阻断与旁路封禁生效中',
        className: 'text-emerald-600 dark:text-emerald-400 font-semibold',
      };
    }
    return {
      text: '仅告警模式（全局阻断关闭，封禁不生效）',
      className: 'text-amber-600 dark:text-amber-400 font-medium',
    };
  }, [engineConfig.scanDetectionEnabled, engineConfig.globalBlockEnabled]);

  const enabledRulesCount = useMemo(
    () => rules.filter((r) => r.status === 'enabled').length,
    [rules]
  );
  const verifiedRulesCount = useMemo(
    () => rules.filter((r) => r.status === 'enabled' && r.verifyStatus === 'passed').length,
    [rules]
  );

  // Exploit Top-3 Ranking Groups (1.8)
  const exploitRankingGroups = useMemo<RankingGroup[]>(() => {
    const behaviorMap = new Map<string, { label: string; sublabel: string; count: number }>();
    const attackerMap = new Map<string, number>();
    const targetMap = new Map<string, { host: string; count: number }>();

    exploitAlerts.forEach((a) => {
      const prevB = behaviorMap.get(a.cve);
      behaviorMap.set(a.cve, {
        label: a.vulnName,
        sublabel: a.cve,
        count: (prevB?.count || 0) + 1,
      });
      attackerMap.set(a.srcIp, (attackerMap.get(a.srcIp) || 0) + 1);
      const prevT = targetMap.get(a.dstIp);
      targetMap.set(a.dstIp, {
        host: a.dstHost,
        count: (prevT?.count || 0) + 1,
      });
    });

    const behaviors: RankingEntry[] = Array.from(behaviorMap.entries())
      .map(([cve, info]) => ({
        key: cve,
        label: info.label,
        sublabel: info.sublabel,
        count: info.count,
        unit: '命中',
        filterValue: cve,
        filterKind: 'keyword' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const attackers: RankingEntry[] = Array.from(attackerMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '攻击',
        filterValue: ip,
        filterKind: 'srcIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const targets: RankingEntry[] = Array.from(targetMap.entries())
      .map(([ip, info]) => ({
        key: ip,
        label: ip,
        sublabel: info.host,
        count: info.count,
        unit: '受击',
        filterValue: ip,
        filterKind: 'dstIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    return [
      {
        id: 'exploit-behaviors',
        title: '漏洞利用行为',
        totalUnit: '条',
        accentClass: 'text-violet-600 dark:text-violet-400',
        items: behaviors,
      },
      {
        id: 'exploit-attackers',
        title: '活跃攻击者',
        totalUnit: '个',
        accentClass: 'text-rose-600 dark:text-rose-400',
        items: attackers,
      },
      {
        id: 'exploit-targets',
        title: '受害目标',
        totalUnit: '个',
        accentClass: 'text-blue-600 dark:text-blue-400',
        items: targets,
      },
    ];
  }, [exploitAlerts]);

  // Scan Defense Top-3 Ranking Groups (1.7)
  const scanRankingGroups = useMemo<RankingGroup[]>(() => {
    const activeLogs = scanLogs.filter((l) => !l.ignored);
    const behaviorMap = new Map<string, number>();
    const scannerMap = new Map<string, number>();
    const subnetMap = new Map<string, number>();

    activeLogs.forEach((l) => {
      behaviorMap.set(l.ruleName, (behaviorMap.get(l.ruleName) || 0) + l.packets);
      scannerMap.set(l.srcIp, (scannerMap.get(l.srcIp) || 0) + l.packets);
      subnetMap.set(l.dstSubnet, (subnetMap.get(l.dstSubnet) || 0) + l.packets);
    });

    const behaviors: RankingEntry[] = Array.from(behaviorMap.entries())
      .map(([name, count]) => ({
        key: name,
        label: name,
        count,
        unit: '命中',
        filterValue: name,
        filterKind: 'scanQuery' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const scanners: RankingEntry[] = Array.from(scannerMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '扫描包',
        filterValue: ip,
        filterKind: 'scanQuery' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const subnets: RankingEntry[] = Array.from(subnetMap.entries())
      .map(([subnet, count]) => ({
        key: subnet,
        label: subnet,
        count,
        unit: '被扫包',
        filterValue: subnet,
        filterKind: 'scanQuery' as const,
      }))
      .sort((a, b) => b.count - a.count);

    return [
      {
        id: 'scan-behaviors',
        title: '扫描探测行为',
        totalUnit: '类',
        accentClass: 'text-violet-600 dark:text-violet-400',
        items: behaviors,
      },
      {
        id: 'scan-sources',
        title: '活跃扫描源',
        totalUnit: '个',
        accentClass: 'text-rose-600 dark:text-rose-400',
        items: scanners,
      },
      {
        id: 'scan-subnets',
        title: '被扫目标 /24 网段',
        totalUnit: '个',
        accentClass: 'text-blue-600 dark:text-blue-400',
        items: subnets,
      },
    ];
  }, [scanLogs]);

  const activeRankingGroups =
    scenario === 'exploit' ? exploitRankingGroups : scanRankingGroups;

  const handleApplyRankingItem = (groupId: string, entry: RankingEntry) => {
    if (scenario === 'exploit') {
      const kind = entry.filterKind === 'scanQuery' ? 'keyword' : entry.filterKind;
      setExploitDrilldown({
        kind,
        value: entry.filterValue,
        label: `${entry.label}${entry.sublabel ? ` (${entry.sublabel})` : ''}`,
      });
    } else {
      setScanDrilldown({
        value: entry.filterValue,
        label: entry.label,
        preferredAgg:
          groupId === 'scan-subnets'
            ? 'dst_subnet'
            : groupId === 'scan-behaviors'
            ? 'single'
            : 'src_ip',
      });
    }
    setRankingDrawerGroup(null);
  };

  const handleClickLiveEvent = (evt: LiveRiskEvent) => {
    setScenario(evt.scenario);
    if (evt.scenario === 'exploit') {
      setExploitDrilldown({
        kind: 'srcIp',
        value: evt.srcIp,
        label: `实时流攻击源 ${evt.srcIp}`,
      });
    } else {
      setScanDrilldown({
        value: evt.srcIp,
        label: `实时流扫描源 ${evt.srcIp}`,
        preferredAgg: 'single',
      });
    }
    setLiveDrawerOpen(false);
  };

  const filteredDrawerEntries = useMemo(() => {
    if (!rankingDrawerGroup) return [];
    const q = rankingDrawerSearch.trim().toLowerCase();
    return rankingDrawerGroup.items.filter(
      (i) =>
        !q ||
        i.label.toLowerCase().includes(q) ||
        (i.sublabel && i.sublabel.toLowerCase().includes(q))
    );
  }, [rankingDrawerGroup, rankingDrawerSearch]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="威胁监测中心"
        subtitle="全网流量、告警与阻断统一态势感知，联动漏洞利用研判（1.8）与扫描防护无效化（1.7）"
      />

      {/* 上半区：全网 NDR 合并态势层（LIVE 实时流 + 全网流量趋势 + 统一引擎策略状态） */}
      <div className="rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
        {/* 1. LIVE 风险监测实时条 */}
        <div className="px-4 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center gap-3 bg-slate-50/60 dark:bg-white/[0.02]">
          <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400 shrink-0">
            <Radio className="w-3.5 h-3.5" />
            <span>LIVE</span>
            <span className="text-slate-400 dark:text-slate-500 font-normal">风险监测</span>
          </div>

          <div className="flex-1 min-w-0 flex items-center gap-4 overflow-x-auto workspace-scroll py-0.5">
            {INITIAL_LIVE_RISK_EVENTS.map((evt) => (
              <button
                key={evt.id}
                type="button"
                onClick={() => handleClickLiveEvent(evt)}
                className="group inline-flex items-center gap-1.5 text-xs whitespace-nowrap shrink-0 text-slate-700 dark:text-slate-200 hover:text-violet-700 dark:hover:text-violet-300 transition-colors"
              >
                <span
                  className={`font-medium ${
                    evt.scenario === 'exploit'
                      ? 'text-rose-600 dark:text-rose-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {evt.label}
                </span>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {evt.src} → {evt.dst}
                </span>
                <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                  {evt.time}
                </span>
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setLiveDrawerOpen(true)}
            className="inline-flex items-center gap-1 text-xs font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap shrink-0"
          >
            <span>全部 {INITIAL_LIVE_RISK_EVENTS.length}</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* 2. 全网流量趋势折线图 */}
        <div className="px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
              <button
                type="button"
                onClick={() => setTrendCollapsed((c) => !c)}
                className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-slate-900 dark:text-white hover:text-violet-600 dark:hover:text-violet-400 transition-colors"
              >
                <Activity className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <span>全网流量趋势</span>
                {trendCollapsed ? (
                  <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                ) : (
                  <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
                )}
              </button>

              <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <span className="w-2.5 h-0.5 rounded-full bg-violet-600 dark:bg-violet-400" />
                <span>流量</span>
                <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                  {trendBundle.summary.trafficLabel}
                </strong>
              </span>

              <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <span className="w-2.5 h-0.5 rounded-full bg-amber-500" />
                <span>告警</span>
                <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                  {trendBundle.summary.alertsLabel}
                </strong>
              </span>

              <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <span className="w-2.5 h-0.5 rounded-full bg-orange-600" />
                <span>阻断</span>
                <strong className="font-mono tabular-nums text-slate-900 dark:text-white">
                  {trendBundle.summary.blocksLabel}
                </strong>
              </span>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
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

          {!trendCollapsed && (
            <div className="mt-3">
              <svg
                viewBox={`0 0 ${chartGeom.width} ${chartGeom.height}`}
                className="w-full h-[136px] overflow-visible"
                role="img"
                aria-label="全网流量、告警与阻断趋势图"
              >
                <defs>
                  <linearGradient id="ndrBlockGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ea580c" stopOpacity="0.14" />
                    <stop offset="100%" stopColor="#ea580c" stopOpacity="0" />
                  </linearGradient>
                  <linearGradient id="ndrTrafficGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#7c3aed" stopOpacity="0.16" />
                    <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
                  </linearGradient>
                </defs>

                {[0.25, 0.6, 1].map((ratio) => {
                  const y =
                    chartGeom.padY + ratio * (chartGeom.height - chartGeom.padY * 2);
                  return (
                    <line
                      key={ratio}
                      x1="28"
                      y1={y}
                      x2={chartGeom.width - 28}
                      y2={y}
                      stroke="currentColor"
                      className="text-slate-200/80 dark:text-white/[0.06]"
                      strokeDasharray={ratio < 1 ? '3 3' : undefined}
                      strokeWidth="1"
                    />
                  );
                })}

                <path d={chartGeom.blockArea} fill="url(#ndrBlockGrad)" />
                <path d={chartGeom.trafficArea} fill="url(#ndrTrafficGrad)" />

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
                    y={chartGeom.height - 1}
                    textAnchor="middle"
                    className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
                  >
                    {pt.time}
                  </text>
                ))}
              </svg>
            </div>
          )}
        </div>

        {/* 3. 统一引擎策略状态条 */}
        <div className="px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/45 dark:bg-white/[0.015] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs">
            <span className="text-slate-500 dark:text-slate-400">
              扫描检测：
              <strong
                className={
                  engineConfig.scanDetectionEnabled
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }
              >
                {engineConfig.scanDetectionEnabled ? '已开启' : '已关闭'}
              </strong>
            </span>
            <span className="text-slate-500 dark:text-slate-400">
              全局阻断：
              <strong
                className={
                  engineConfig.globalBlockEnabled
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }
              >
                {engineConfig.globalBlockEnabled ? '已开启' : '已关闭'}
              </strong>
            </span>
            <span className={engineModeSummary.className}>{engineModeSummary.text}</span>
            <span aria-hidden="true" className="hidden lg:inline text-slate-300 dark:text-slate-700">
              |
            </span>
            <span className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              垂直 {engineConfig.verticalScan.windowSec}s/{engineConfig.verticalScan.threshold}端口 · 水平{' '}
              {engineConfig.horizontalScan.windowSec}s/{engineConfig.horizontalScan.threshold}IP
            </span>
            <span className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              · 检测规则 {enabledRulesCount} 启用 / {verifiedRulesCount} 已验证
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <AegisButton
              variant="default"
              leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
              onClick={() => onNavigate('objects', 'detection-rules')}
            >
              检测规则库
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Settings2 className="w-3.5 h-3.5" />}
              rightIcon={<ArrowRight className="w-3.5 h-3.5" />}
              onClick={handleGoEngineConfig}
            >
              前往引擎配置
            </AegisButton>
          </div>
        </div>
      </div>

      {/* 下半区场景切换控制栏 */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2.5 min-w-0">
          {scenario === 'exploit' ? (
            <ShieldAlert className="w-4 h-4 text-rose-500 shrink-0" />
          ) : (
            <ShieldBan className="w-4 h-4 text-violet-600 dark:text-violet-400 shrink-0" />
          )}
          <h2 className="text-base font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
            {scenario === 'exploit' ? '漏洞利用行为监测' : '扫描探测防护（漏洞无效化）'}
          </h2>
          <span className="hidden md:inline text-xs text-slate-500 dark:text-slate-400 truncate">
            {scenario === 'exploit'
              ? '关键漏洞告警单条研判 · 误报闭环 · Agent / 旁路联动处置'
              : '垂直/水平扫描识别 · RST 模拟阻断 · /24 网段白名单防误杀封禁'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <AegisTabs
            variant="capsule"
            value={scenario}
            onChange={(next) => setScenario(next)}
            ariaLabel="监测场景切换"
            items={[
              { id: 'exploit', label: '漏洞利用', count: exploitAlerts.length },
              {
                id: 'scan',
                label: '扫描探测',
                count: scanLogs.filter((l) => !l.ignored).length,
              },
            ]}
          />
          <AegisTabs
            variant="segmented"
            value={scenarioTimeRange}
            onChange={setScenarioTimeRange}
            ariaLabel="监测时间范围"
            items={[
              { id: 'today', label: '当天' },
              { id: '24h', label: '24h' },
              { id: '7d', label: '7D' },
              { id: '30d', label: '30D' },
            ]}
          />
        </div>
      </div>

      {/* 场景专属三列横向 Top 概览卡（带「查看更多 →」与点击下钻过滤） */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {activeRankingGroups.map((group) => {
          const top3 = group.items.slice(0, 3);
          return (
            <div
              key={group.id}
              className="rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-4 flex flex-col justify-between"
            >
              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/70 dark:border-white/[0.07]">
                <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                  {group.title}
                </h3>
                <div className="flex items-center gap-2.5 shrink-0 text-xs">
                  <span className="font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                    {group.items.length} {group.totalUnit}
                  </span>
                  {group.items.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        setRankingDrawerSearch('');
                        setRankingDrawerGroup(group);
                      }}
                      className="inline-flex items-center gap-0.5 text-violet-600 dark:text-violet-400 hover:underline font-medium whitespace-nowrap"
                    >
                      <span>查看更多</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>

              {top3.length === 0 ? (
                <div className="py-5 text-center text-xs text-slate-400 dark:text-slate-500">
                  当前时间范围内暂无记录
                </div>
              ) : (
                <div className="mt-2 divide-y divide-slate-100 dark:divide-white/[0.05]">
                  {top3.map((entry) => {
                    const isDrillActive =
                      scenario === 'exploit'
                        ? exploitDrilldown?.value === entry.filterValue
                        : scanDrilldown?.value === entry.filterValue;
                    return (
                      <button
                        key={entry.key}
                        type="button"
                        onClick={() => handleApplyRankingItem(group.id, entry)}
                        className={`w-full py-2 px-1.5 -mx-1.5 rounded-lg flex items-center justify-between gap-3 text-left transition-colors hover:bg-slate-50/90 dark:hover:bg-white/[0.04] ${
                          isDrillActive ? 'bg-violet-50/75 dark:bg-violet-500/12' : ''
                        }`}
                      >
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-800 dark:text-slate-100 truncate font-mono">
                            {entry.label}
                          </p>
                          {entry.sublabel && (
                            <p className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                              {entry.sublabel}
                            </p>
                          )}
                        </div>
                        <span
                          className={`text-xs font-mono font-semibold tabular-nums whitespace-nowrap shrink-0 ${group.accentClass}`}
                        >
                          {entry.unit}: {entry.count.toLocaleString()}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 下钻过滤提示条 */}
      {scenario === 'exploit' && exploitDrilldown && (
        <div className="px-4 py-2 rounded-xl bg-violet-50/80 dark:bg-violet-500/12 border border-violet-200/80 dark:border-violet-500/30 flex items-center justify-between gap-3 text-xs text-violet-900 dark:text-violet-200">
          <span>
            已按 Top 概览下钻筛选：<strong className="font-mono">{exploitDrilldown.label}</strong>
          </span>
          <button
            type="button"
            onClick={() => setExploitDrilldown(null)}
            className="inline-flex items-center gap-1 font-medium text-violet-700 dark:text-violet-300 hover:underline shrink-0"
          >
            <X className="w-3.5 h-3.5" />
            <span>清除下钻</span>
          </button>
        </div>
      )}

      {scenario === 'scan' && scanDrilldown && (
        <div className="px-4 py-2 rounded-xl bg-violet-50/80 dark:bg-violet-500/12 border border-violet-200/80 dark:border-violet-500/30 flex items-center justify-between gap-3 text-xs text-violet-900 dark:text-violet-200">
          <span>
            已按 Top 概览下钻筛选：<strong className="font-mono">{scanDrilldown.label}</strong>
          </span>
          <button
            type="button"
            onClick={() => setScanDrilldown(null)}
            className="inline-flex items-center gap-1 font-medium text-violet-700 dark:text-violet-300 hover:underline shrink-0"
          >
            <X className="w-3.5 h-3.5" />
            <span>清除下钻</span>
          </button>
        </div>
      )}

      {/* 下方专属工作区（完全独立的 1.8 与 1.7 业务闭环） */}
      {scenario === 'exploit' ? (
        <ExploitMonitorView
          embedded
          externalDrilldown={exploitDrilldown}
          onClearExternalDrilldown={() => setExploitDrilldown(null)}
          onNavigate={onNavigate}
        />
      ) : (
        <ScanDefenseView
          embedded
          externalDrilldown={scanDrilldown}
          onClearExternalDrilldown={() => setScanDrilldown(null)}
          onNavigate={onNavigate}
        />
      )}

      {/* LIVE 全部实时风险流抽屉 */}
      <AegisDrawer
        open={liveDrawerOpen}
        onClose={() => setLiveDrawerOpen(false)}
        size="sm"
        title="LIVE 全网实时风险监测流"
        subtitle={`共 ${INITIAL_LIVE_RISK_EVENTS.length} 条最新事件 · 点击任意条目可定位至对应场景`}
      >
        <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
          {INITIAL_LIVE_RISK_EVENTS.map((evt) => (
            <button
              key={evt.id}
              type="button"
              onClick={() => handleClickLiveEvent(evt)}
              className="w-full py-3 first:pt-0 text-left hover:bg-slate-50/75 dark:hover:bg-white/[0.03] rounded-lg px-2 -mx-2 transition-colors space-y-1"
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span
                  className={`font-semibold ${
                    evt.scenario === 'exploit'
                      ? 'text-rose-600 dark:text-rose-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {evt.scenario === 'exploit' ? '漏洞利用' : '扫描探测'} · {evt.label}
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {evt.time}
                </span>
              </div>
              <p className="font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                {evt.src} → {evt.dst}
              </p>
            </button>
          ))}
        </div>
      </AegisDrawer>

      {/* Top 榜「查看更多」全量排行抽屉 */}
      <AegisDrawer
        open={Boolean(rankingDrawerGroup)}
        onClose={() => setRankingDrawerGroup(null)}
        size="sm"
        title={rankingDrawerGroup ? `${rankingDrawerGroup.title} · 完整排行` : ''}
        subtitle={
          rankingDrawerGroup
            ? `共 ${rankingDrawerGroup.items.length} ${rankingDrawerGroup.totalUnit} · 点击任意一项即可联动筛选下方列表`
            : undefined
        }
      >
        {rankingDrawerGroup && (
          <div className="space-y-4">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="快速搜索 IP、漏洞编号或行为名称..."
              value={rankingDrawerSearch}
              onChange={(e) => setRankingDrawerSearch(e.target.value)}
            />
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
              {filteredDrawerEntries.map((entry, idx) => (
                <button
                  key={entry.key}
                  type="button"
                  onClick={() => handleApplyRankingItem(rankingDrawerGroup.id, entry)}
                  className="w-full py-2.5 px-2 -mx-2 rounded-lg flex items-center justify-between gap-3 text-left hover:bg-slate-50/85 dark:hover:bg-white/[0.04] transition-colors"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="w-5 font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <div className="min-w-0">
                      <p className="text-xs font-medium text-slate-900 dark:text-slate-100 font-mono truncate">
                        {entry.label}
                      </p>
                      {entry.sublabel && (
                        <p className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                          {entry.sublabel}
                        </p>
                      )}
                    </div>
                  </div>
                  <span
                    className={`text-xs font-mono font-semibold tabular-nums shrink-0 ${rankingDrawerGroup.accentClass}`}
                  >
                    {entry.unit}: {entry.count.toLocaleString()}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </AegisDrawer>
    </div>
  );
}
