import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  Ban,
  Crosshair,
  Eye,
  EyeOff,
  Link2,
  Search,
  Settings2,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  ExploitDrilldownFilter,
  ScanDispositionStatus,
  ScanDrilldownFilter,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import { ExploitAlertRecord, ScanRealtimeLog } from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId, Severity } from '../../../types/navigation';
import { PageHeader } from '../../common/SecurityPrimitives';
import { AegisButton, AegisDrawer, AegisInput, AegisTabs } from '../../ui';
import { ExploitMonitorView } from './ExploitMonitorView';
import { ScanDefenseView } from './ScanDefenseView';
import {
  ThreatRankingEntry,
  ThreatRankingGroup,
  ThreatTopRankingCards,
} from './ThreatTopRankingCards';
import {
  THREAT_TAG_STYLE_OPTIONS,
  ThreatTagStylePreset,
} from './ThreatTagStyles';

interface ThreatDetectionViewProps {
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

type DetectionScenario = 'exploit' | 'scan';
type TimeRangeKey = 'today' | '24h' | '7d' | '30d';

const TIME_RANGE_LABEL: Record<TimeRangeKey, string> = {
  today: '当天',
  '24h': '近 24 小时',
  '7d': '近 7 天',
  '30d': '近 30 天',
};

const SEVERITY_META: Record<Severity, { label: string; className: string }> = {
  critical: { label: '严重', className: 'text-rose-600 dark:text-rose-400 font-semibold' },
  high: { label: '高危', className: 'text-orange-600 dark:text-orange-400 font-semibold' },
  medium: { label: '中危', className: 'text-amber-600 dark:text-amber-400 font-medium' },
  low: { label: '低危', className: 'text-sky-600 dark:text-sky-400 font-medium' },
};

const SCAN_STATUS_META: Record<ScanDispositionStatus, { label: string; className: string }> = {
  pending: { label: '未处理', className: 'text-amber-600 dark:text-amber-400 font-medium' },
  banned: { label: '已封禁', className: 'text-rose-600 dark:text-rose-400 font-semibold' },
  whitelisted: { label: '已加白', className: 'text-emerald-600 dark:text-emerald-400 font-medium' },
  ignored: { label: '已忽略', className: 'text-slate-500 dark:text-slate-400' },
};

const EXPLOIT_STATUS_META: Record<
  ExploitAlertRecord['status'],
  { label: string; className: string }
> = {
  pending: { label: '未处理', className: 'text-amber-600 dark:text-amber-400 font-medium' },
  handled: { label: '已处置', className: 'text-emerald-600 dark:text-emerald-400 font-medium' },
  ignored: { label: '已忽略', className: 'text-slate-500 dark:text-slate-400' },
};

function parseEventMs(timestamp: string): number {
  const normalized = timestamp.includes('T') ? timestamp : timestamp.replace(' ', 'T');
  const parsed = Date.parse(normalized);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function isWithinTimeRange(timestamp: string, range: TimeRangeKey, anchorMs: number): boolean {
  const ts = parseEventMs(timestamp);
  if (ts <= 0) return true;
  if (range === 'today') {
    const anchorDate = new Date(anchorMs);
    const eventDate = new Date(ts);
    return (
      anchorDate.getFullYear() === eventDate.getFullYear() &&
      anchorDate.getMonth() === eventDate.getMonth() &&
      anchorDate.getDate() === eventDate.getDate()
    );
  }
  const windowHours = range === '24h' ? 24 : range === '7d' ? 24 * 7 : 24 * 30;
  return anchorMs - ts <= windowHours * 3600 * 1000;
}

export function ThreatDetectionView({ onNavigate }: ThreatDetectionViewProps) {
  const {
    engineConfig,
    exploitAlerts,
    scanLogs,
    scanHistory,
    bannedIps,
    whitelist,
    getIpScanStatus,
    banSourceIp,
    addWhitelistIp,
    ignoreScanBySrcIp,
    ignoreExploitAlerts,
    executeResponseAction,
    setReturnToThreatSub,
    pushToast,
  } = useThreatEngine();

  const [scenario, setScenario] = useState<DetectionScenario>('exploit');
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('7d');
  const [exploitDrilldown, setExploitDrilldown] = useState<ExploitDrilldownFilter | null>(null);
  const [scanDrilldown, setScanDrilldown] = useState<ScanDrilldownFilter | null>(null);

  // 跨视角源 IP 锁定联动与重置计数器（不改动子视图核心逻辑即可同步与清空筛选）
  const [ipSearchDraft, setIpSearchDraft] = useState('');
  const [lockedSrcIp, setLockedSrcIp] = useState<string | null>(null);
  const [filterResetNonce, setFilterResetNonce] = useState(0);

  // 同源双阶段攻击链对比抽屉 & 无关联态样式预览 & 状态标签样式预设
  const [correlatedDrawerIp, setCorrelatedDrawerIp] = useState<string | null>(null);
  const [previewNoCorrelation, setPreviewNoCorrelation] = useState(false);
  const [tagStyle, setTagStyle] = useState<ThreatTagStylePreset>('split-dot');

  const handleGoEngineConfig = () => {
    setReturnToThreatSub('threat-detection');
    onNavigate('config', 'ndr-config');
  };

  // 以现有数据最新事件时间作为时间窗锚点，保证时间范围切换具备真实数据反馈
  const anchorMs = useMemo(() => {
    let maxMs = parseEventMs('2026-11-26 14:15:00');
    exploitAlerts.forEach((a) => {
      const ms = parseEventMs(a.timestamp);
      if (ms > maxMs) maxMs = ms;
    });
    scanLogs.forEach((l) => {
      const ms = parseEventMs(l.timestamp);
      if (ms > maxMs) maxMs = ms;
    });
    return maxMs;
  }, [exploitAlerts, scanLogs]);

  const timeFilteredExploits = useMemo(
    () => exploitAlerts.filter((a) => isWithinTimeRange(a.timestamp, timeRange, anchorMs)),
    [exploitAlerts, timeRange, anchorMs]
  );

  const timeFilteredScanLogs = useMemo(
    () => scanLogs.filter((l) => isWithinTimeRange(l.timestamp, timeRange, anchorMs)),
    [scanLogs, timeRange, anchorMs]
  );

  // 汇总统计与同源跨阶段 IP 计算
  const overviewStats = useMemo(() => {
    const exploitGroupMap = new Map<string, { pending: boolean }>();
    const exploitIpSet = new Set<string>();
    timeFilteredExploits.forEach((a) => {
      exploitIpSet.add(a.srcIp);
      const key = `${a.vulnName}::${a.srcIp}`;
      const prev = exploitGroupMap.get(key);
      const isPending = a.status === 'pending' && !a.banned && !a.isolated;
      exploitGroupMap.set(key, { pending: Boolean(prev?.pending || isPending) });
    });

    const exploitGroupCount = exploitGroupMap.size;
    const pendingExploitCount = Array.from(exploitGroupMap.values()).filter((g) => g.pending).length;

    const whitelistIpSet = new Set(whitelist.map((w) => w.ip));
    const bannedIpSet = new Set(bannedIps);
    const scanIpMap = new Map<string, { allIgnored: boolean }>();
    timeFilteredScanLogs.forEach((l) => {
      const prev = scanIpMap.get(l.srcIp);
      scanIpMap.set(l.srcIp, {
        allIgnored: prev ? prev.allIgnored && l.ignored : l.ignored,
      });
    });

    const scanSourceCount = scanIpMap.size;
    let pendingScanCount = 0;
    const scanIpSet = new Set<string>();
    scanIpMap.forEach((meta, ip) => {
      scanIpSet.add(ip);
      if (!whitelistIpSet.has(ip) && !bannedIpSet.has(ip) && !meta.allIgnored) {
        pendingScanCount += 1;
      }
    });

    const correlatedIpList = Array.from(exploitIpSet).filter((ip) => scanIpSet.has(ip));

    return {
      exploitGroupCount,
      pendingExploitCount,
      scanSourceCount,
      pendingScanCount,
      correlatedIpList,
      correlatedIpSet: new Set(correlatedIpList),
    };
  }, [timeFilteredExploits, timeFilteredScanLogs, whitelist, bannedIps]);

  const effectiveCorrelatedIpList = useMemo(
    () => (previewNoCorrelation ? [] : overviewStats.correlatedIpList),
    [previewNoCorrelation, overviewStats.correlatedIpList]
  );

  const effectiveCorrelatedIpSet = useMemo(
    () => (previewNoCorrelation ? new Set<string>() : overviewStats.correlatedIpSet),
    [previewNoCorrelation, overviewStats.correlatedIpSet]
  );

  // 漏洞利用 Top-3 聚合（随时间范围实时更新）
  const exploitRankingGroups = useMemo<ThreatRankingGroup[]>(() => {
    const behaviorMap = new Map<string, number>();
    const attackerMap = new Map<string, number>();
    const targetMap = new Map<string, number>();

    timeFilteredExploits.forEach((a) => {
      behaviorMap.set(a.vulnName, (behaviorMap.get(a.vulnName) || 0) + 1);
      attackerMap.set(a.srcIp, (attackerMap.get(a.srcIp) || 0) + 1);
      targetMap.set(a.dstIp, (targetMap.get(a.dstIp) || 0) + 1);
    });

    const behaviors: ThreatRankingEntry[] = Array.from(behaviorMap.entries())
      .map(([vulnName, count]) => ({
        key: vulnName,
        label: vulnName,
        count,
        unit: '次',
        filterValue: vulnName,
        filterKind: 'keyword' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const attackers: ThreatRankingEntry[] = Array.from(attackerMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '次',
        filterValue: ip,
        filterKind: 'srcIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const targets: ThreatRankingEntry[] = Array.from(targetMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '次',
        filterValue: ip,
        filterKind: 'dstIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    return [
      {
        id: 'exploit-behaviors',
        title: '漏洞利用行为',
        subtitle: '按名称聚合',
        totalUnit: '类',
        accentClass: 'text-violet-600 dark:text-violet-400',
        tone: 'violet',
        isMono: false,
        items: behaviors,
      },
      {
        id: 'exploit-attackers',
        title: '活跃攻击者',
        subtitle: '按源 IP 聚合',
        totalUnit: '个',
        accentClass: 'text-rose-600 dark:text-rose-400',
        tone: 'rose',
        isMono: true,
        items: attackers,
      },
      {
        id: 'exploit-targets',
        title: '受害目标',
        subtitle: '按目的 IP 聚合',
        totalUnit: '个',
        accentClass: 'text-blue-600 dark:text-blue-400',
        tone: 'blue',
        isMono: true,
        items: targets,
      },
    ];
  }, [timeFilteredExploits]);

  // 扫描探测 Top-3 聚合（随时间范围实时更新）
  const scanRankingGroups = useMemo<ThreatRankingGroup[]>(() => {
    const behaviorMap = new Map<string, number>();
    const scannerMap = new Map<string, number>();
    const dstIpMap = new Map<string, number>();

    timeFilteredScanLogs.forEach((l) => {
      behaviorMap.set(l.ruleName, (behaviorMap.get(l.ruleName) || 0) + 1);
      scannerMap.set(l.srcIp, (scannerMap.get(l.srcIp) || 0) + 1);
      dstIpMap.set(l.dstIp, (dstIpMap.get(l.dstIp) || 0) + 1);
    });

    const behaviors: ThreatRankingEntry[] = Array.from(behaviorMap.entries())
      .map(([name, count]) => ({
        key: name,
        label: name,
        count,
        unit: '次',
        filterValue: name,
        filterKind: 'scanQuery' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const scanners: ThreatRankingEntry[] = Array.from(scannerMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '次',
        filterValue: ip,
        filterKind: 'srcIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    const targets: ThreatRankingEntry[] = Array.from(dstIpMap.entries())
      .map(([ip, count]) => ({
        key: ip,
        label: ip,
        count,
        unit: '次',
        filterValue: ip,
        filterKind: 'dstIp' as const,
      }))
      .sort((a, b) => b.count - a.count);

    return [
      {
        id: 'scan-behaviors',
        title: '扫描探测行为',
        subtitle: '按告警名称聚合',
        totalUnit: '类',
        accentClass: 'text-violet-600 dark:text-violet-400',
        tone: 'violet',
        isMono: false,
        items: behaviors,
      },
      {
        id: 'scan-sources',
        title: '活跃扫描源',
        subtitle: '按源 IP 聚合',
        totalUnit: '个',
        accentClass: 'text-rose-600 dark:text-rose-400',
        tone: 'rose',
        isMono: true,
        items: scanners,
      },
      {
        id: 'scan-targets',
        title: '被扫目的 IP',
        subtitle: '按目的 IP 聚合',
        totalUnit: '个',
        accentClass: 'text-blue-600 dark:text-blue-400',
        tone: 'blue',
        isMono: true,
        items: targets,
      },
    ];
  }, [timeFilteredScanLogs]);

  // 锁定/解锁跨视角源 IP
  const lockSharedSrcIp = (rawIp: string, targetScenario?: DetectionScenario) => {
    const trimmed = rawIp.trim();
    if (!trimmed) {
      clearLockedSrcIp();
      return;
    }
    setIpSearchDraft(trimmed);
    setLockedSrcIp(trimmed);
    setExploitDrilldown({
      kind: 'srcIp',
      value: trimmed,
      label: `跨视角锁定 ${trimmed}`,
    });
    setScanDrilldown({
      value: trimmed,
      label: `跨视角锁定 ${trimmed}`,
      preferredAgg: 'src_ip',
    });
    if (targetScenario) {
      setScenario(targetScenario);
    }
  };

  const clearLockedSrcIp = () => {
    setIpSearchDraft('');
    setLockedSrcIp(null);
    setExploitDrilldown(null);
    setScanDrilldown(null);
    setFilterResetNonce((n) => n + 1);
  };

  const handleIpLockSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = ipSearchDraft.trim();
    if (!trimmed) {
      if (lockedSrcIp) clearLockedSrcIp();
      return;
    }
    lockSharedSrcIp(trimmed);
  };

  const handleSelectRankingEntry = (_groupId: string, entry: ThreatRankingEntry) => {
    if (entry.filterKind === 'srcIp') {
      lockSharedSrcIp(entry.filterValue, scenario);
      return;
    }
    setLockedSrcIp(null);
    setIpSearchDraft('');
    if (scenario === 'exploit') {
      const kind = entry.filterKind === 'scanQuery' ? 'keyword' : entry.filterKind;
      setExploitDrilldown({
        kind,
        value: entry.filterValue,
        label: entry.label,
      });
    } else {
      setScanDrilldown({
        value: entry.filterValue,
        label: entry.label,
        preferredAgg: 'single',
      });
    }
  };

  const handleClearExploitExternal = () => {
    setExploitDrilldown(null);
    if (lockedSrcIp) {
      setLockedSrcIp(null);
      setIpSearchDraft('');
      setScanDrilldown(null);
    }
  };

  const handleClearScanExternal = () => {
    setScanDrilldown(null);
    if (lockedSrcIp) {
      setLockedSrcIp(null);
      setIpSearchDraft('');
      setExploitDrilldown(null);
    }
  };

  const lockedIpMatchCounts = useMemo(() => {
    if (!lockedSrcIp) return { exploit: 0, scan: 0 };
    const q = lockedSrcIp.toLowerCase();
    return {
      exploit: exploitAlerts.filter((a) => a.srcIp.toLowerCase().includes(q)).length,
      scan: scanLogs.filter((l) => l.srcIp.toLowerCase().includes(q)).length,
    };
  }, [lockedSrcIp, exploitAlerts, scanLogs]);

  // 双阶段关联对比抽屉数据聚合
  const drawerAnalysis = useMemo(() => {
    if (!correlatedDrawerIp) return null;
    const ip = correlatedDrawerIp;
    const scanHits: ScanRealtimeLog[] = scanLogs
      .filter((l) => l.srcIp === ip)
      .sort((a, b) => parseEventMs(b.timestamp) - parseEventMs(a.timestamp));
    const exploitHits: ExploitAlertRecord[] = exploitAlerts
      .filter((a) => a.srcIp === ip)
      .sort((a, b) => parseEventMs(b.timestamp) - parseEventMs(a.timestamp));
    const historyRecord = scanHistory.find((h) => h.srcIp === ip) ?? null;

    const scanStatus = getIpScanStatus(ip);
    const isWhitelisted = whitelist.some((w) => w.ip === ip);
    const isBanned = bannedIps.includes(ip) || exploitHits.some((a) => a.banned);

    const pendingExploitAlerts = exploitHits.filter(
      (a) => a.status === 'pending' && !a.banned && !a.isolated
    );
    const handledExploitCount = exploitHits.filter(
      (a) => a.status === 'handled' || a.banned || a.isolated
    ).length;
    const ignoredExploitCount = exploitHits.filter((a) => a.status === 'ignored').length;
    const pendingScanLogs = scanHits.filter((l) => !l.ignored);

    const hasPendingWork =
      pendingExploitAlerts.length > 0 ||
      (!isWhitelisted && !isBanned && pendingScanLogs.length > 0);

    const ruleTypeLabels: string[] = [];
    if (scanHits.some((l) => l.ruleType === 'horizontal')) ruleTypeLabels.push('水平扫描');
    if (scanHits.some((l) => l.ruleType === 'vertical')) ruleTypeLabels.push('垂直扫描');

    return {
      ip,
      scanHits,
      exploitHits,
      historyRecord,
      scanStatus,
      isWhitelisted,
      isBanned,
      pendingExploitAlerts,
      handledExploitCount,
      ignoredExploitCount,
      pendingScanLogs,
      hasPendingWork,
      ruleTypeLabels,
    };
  }, [
    correlatedDrawerIp,
    scanLogs,
    exploitAlerts,
    scanHistory,
    getIpScanStatus,
    whitelist,
    bannedIps,
  ]);

  const handleUnifiedBanIp = () => {
    if (!drawerAnalysis) return;
    const { ip, isWhitelisted, pendingExploitAlerts } = drawerAnalysis;
    if (isWhitelisted) {
      pushToast('error', `源 IP ${ip} 位于全局白名单中，禁止封禁`);
      return;
    }
    if (!engineConfig.globalBlockEnabled) {
      pushToast(
        'warning',
        '全局阻断开关已关闭，封禁动作不生效',
        '请先前往「引擎配置」开启全局阻断开关'
      );
      return;
    }
    if (!bannedIps.includes(ip)) {
      banSourceIp(ip);
      return;
    }
    if (pendingExploitAlerts.length > 0) {
      executeResponseAction({
        alert: pendingExploitAlerts[0],
        method: 'bypass_ban_src',
      });
    }
  };

  const handleUnifiedWhitelistIp = () => {
    if (!drawerAnalysis) return;
    addWhitelistIp(
      drawerAnalysis.ip,
      '同源双阶段关联研判确认为可信源加白',
      '监控加白'
    );
  };

  const handleUnifiedIgnore = () => {
    if (!drawerAnalysis) return;
    const { ip, pendingScanLogs, pendingExploitAlerts } = drawerAnalysis;
    if (pendingScanLogs.length > 0) {
      ignoreScanBySrcIp(ip);
    }
    if (pendingExploitAlerts.length > 0) {
      ignoreExploitAlerts(pendingExploitAlerts.map((a) => a.id));
    }
  };

  const activeRankingGroups =
    scenario === 'exploit' ? exploitRankingGroups : scanRankingGroups;
  const activeDrilldownValue =
    scenario === 'exploit' ? exploitDrilldown?.value : scanDrilldown?.value;
  const activeRecordCount =
    scenario === 'exploit' ? timeFilteredExploits.length : timeFilteredScanLogs.length;

  return (
    <div className="space-y-4">
      <PageHeader
        title="威胁检测"
        subtitle="漏洞利用研判与扫描探测防护统一监测，支持跨视角源 IP 锁定与同源双阶段攻击链对比处置"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <AegisButton
              variant={previewNoCorrelation ? 'subtle' : 'default'}
              leftIcon={
                previewNoCorrelation ? (
                  <Eye className="w-3.5 h-3.5" />
                ) : (
                  <EyeOff className="w-3.5 h-3.5" />
                )
              }
              onClick={() => setPreviewNoCorrelation((prev) => !prev)}
            >
              {previewNoCorrelation ? '恢复同源关联态' : '预览无关联态'}
            </AegisButton>
            <AegisButton
              variant="default"
              leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
              onClick={() => onNavigate('objects', 'detection-rules')}
            >
              检测规则库
            </AegisButton>
            <AegisButton
              variant="default"
              leftIcon={<Settings2 className="w-3.5 h-3.5" />}
              onClick={handleGoEngineConfig}
            >
              引擎配置
            </AegisButton>
            <AegisTabs
              variant="segmented"
              value={timeRange}
              onChange={setTimeRange}
              ariaLabel="威胁检测时间范围"
              items={[
                { id: 'today', label: '当天' },
                { id: '24h', label: '24h' },
                { id: '7d', label: '7D' },
                { id: '30d', label: '30D' },
              ]}
            />
          </div>
        }
      />

      {/* 紧凑统一工作台控制条 */}
      <div className="rounded-2xl bg-white/95 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
        <div className="px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          {/* 左侧：场景切换 + 轻量运行态摘要 */}
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <div
              role="tablist"
              aria-label="威胁检测场景切换"
              className="inline-flex items-center p-1 rounded-xl bg-slate-200/75 dark:bg-white/[0.06] border border-slate-200/80 dark:border-white/[0.08]"
            >
              <button
                type="button"
                role="tab"
                aria-selected={scenario === 'exploit'}
                onClick={() => setScenario('exploit')}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  scenario === 'exploit'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>漏洞利用</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  待处理{' '}
                  <strong
                    className={
                      overviewStats.pendingExploitCount > 0
                        ? 'text-rose-600 dark:text-rose-400 font-semibold'
                        : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                    }
                  >
                    {overviewStats.pendingExploitCount}
                  </strong>{' '}
                  / {overviewStats.exploitGroupCount}
                </span>
              </button>

              <button
                type="button"
                role="tab"
                aria-selected={scenario === 'scan'}
                onClick={() => setScenario('scan')}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
                  scenario === 'scan'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <ShieldBan className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
                <span>扫描探测</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  待处理{' '}
                  <strong
                    className={
                      overviewStats.pendingScanCount > 0
                        ? 'text-amber-600 dark:text-amber-400 font-semibold'
                        : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                    }
                  >
                    {overviewStats.pendingScanCount}
                  </strong>{' '}
                  / {overviewStats.scanSourceCount}
                </span>
              </button>
            </div>

            <button
              type="button"
              onClick={handleGoEngineConfig}
              title="点击前往引擎配置调整全局阻断或白名单策略"
              className="hidden xl:inline-flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 transition-colors whitespace-nowrap shrink-0"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  engineConfig.globalBlockEnabled ? 'bg-emerald-500' : 'bg-amber-500'
                }`}
              />
              <span className="font-medium">
                {engineConfig.globalBlockEnabled ? '全局阻断生效中' : '仅告警模式'}
              </span>
              <span className="text-slate-300 dark:text-slate-700">·</span>
              <span className="font-mono tabular-nums">封禁 {bannedIps.length}</span>
              <span className="text-slate-300 dark:text-slate-700">·</span>
              <span className="font-mono tabular-nums">白名单 {whitelist.length}</span>
            </button>
          </div>

          {/* 右侧：跨视角源 IP 锁定筛选 + 同源双阶段对比抽屉入口 */}
          <div className="flex flex-wrap items-center gap-2">
            <form onSubmit={handleIpLockSubmit} className="flex items-center gap-1.5">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="跨视角锁定源 IP（回车同步）"
                value={ipSearchDraft}
                onChange={(e) => setIpSearchDraft(e.target.value)}
                onClear={clearLockedSrcIp}
                containerClassName="w-52 sm:w-56"
                className="font-mono text-xs"
              />
              <AegisButton type="submit" size="default" variant={lockedSrcIp ? 'primary' : 'default'}>
                锁定 IP
              </AegisButton>
            </form>

            {effectiveCorrelatedIpList.length > 0 ? (
              <AegisButton
                size="default"
                variant="default"
                leftIcon={<Link2 className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />}
                onClick={() => setCorrelatedDrawerIp(effectiveCorrelatedIpList[0])}
              >
                同源攻击链 · {effectiveCorrelatedIpList.length}
              </AegisButton>
            ) : (
              <span
                title="持续实时比对漏洞利用与扫描探测源 IP；当前未发现同时命中两阶段规则的源 IP，可在左侧输入任意 IP 进行双阶段溯源"
                className="inline-flex items-center gap-1.5 px-1.5 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" />
                <span>同源关联 0 · 监测中</span>
              </span>
            )}
          </div>
        </div>

        {/* 状态标签样式对比切换条（仅作用于威胁检测页内嵌列表/卡片） */}
        <div className="px-5 py-2 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
              状态标签样式：
            </span>
            <div
              role="radiogroup"
              aria-label="状态标签样式对比选择"
              className="inline-flex flex-wrap items-center gap-1"
            >
              {THREAT_TAG_STYLE_OPTIONS.map((opt) => {
                const active = tagStyle === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setTagStyle(opt.id)}
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-violet-600 text-white shadow-2xs'
                        : 'bg-white/90 dark:bg-white/[0.05] border border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-violet-300 dark:hover:border-violet-500/40 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
          <span className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
            {THREAT_TAG_STYLE_OPTIONS.find((o) => o.id === tagStyle)?.hint}
          </span>
        </div>

        {/* 跨视角锁定状态提示条 */}
        {lockedSrcIp && (
          <div className="px-5 py-2 border-t border-slate-200/75 dark:border-white/[0.07] bg-violet-50/55 dark:bg-violet-500/[0.07] flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-slate-700 dark:text-slate-200">
              <Crosshair className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
              <span>
                已跨视角锁定源 IP：<strong className="font-mono">{lockedSrcIp}</strong>
              </span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                漏洞利用 {lockedIpMatchCounts.exploit} 条
              </span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                扫描探测 {lockedIpMatchCounts.scan} 条
              </span>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              {(lockedIpMatchCounts.exploit > 0 || lockedIpMatchCounts.scan > 0) && (
                <button
                  type="button"
                  onClick={() => setCorrelatedDrawerIp(lockedSrcIp)}
                  className="text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap"
                >
                  打开双阶段对比研判 →
                </button>
              )}
              <button
                type="button"
                onClick={clearLockedSrcIp}
                className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 whitespace-nowrap"
              >
                <X className="w-3 h-3" />
                <span>取消锁定</span>
              </button>
            </div>
          </div>
        )}

        {/* 同源双阶段关联提示条（仅存在重叠源 IP 时展示；无关联时自动收起保持单行紧凑） */}
        {effectiveCorrelatedIpList.length > 0 && (
          <div className="px-5 py-2 border-t border-slate-200/75 dark:border-white/[0.07] bg-amber-50/55 dark:bg-amber-500/[0.06] flex flex-wrap items-center justify-between gap-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-amber-900 dark:text-amber-200 min-w-0">
              <Link2 className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
              <span>
                同源双阶段关联：检测到{' '}
                <strong className="font-mono">{effectiveCorrelatedIpList.length}</strong> 个源 IP
                同时命中「扫描探测」与「漏洞利用」
              </span>
              <span className="text-amber-300 dark:text-amber-600">·</span>
              <div className="flex flex-wrap items-center gap-2.5">
                {effectiveCorrelatedIpList.map((ip) => {
                  const scanCount = timeFilteredScanLogs.filter((l) => l.srcIp === ip).length;
                  const expCount = timeFilteredExploits.filter((a) => a.srcIp === ip).length;
                  return (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => setCorrelatedDrawerIp(ip)}
                      className="inline-flex items-center gap-1 font-mono font-semibold text-violet-700 dark:text-violet-300 hover:underline"
                    >
                      <span>{ip}</span>
                      <span className="font-sans font-normal text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                        ({scanCount}扫 / {expCount}利用)
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <button
              type="button"
              onClick={() => setCorrelatedDrawerIp(effectiveCorrelatedIpList[0])}
              className="inline-flex items-center gap-1 text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap shrink-0"
            >
              <span>双阶段对比研判</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        )}
      </div>

      {/* 当前场景 Top-3 排行卡（随时间范围实时响应） */}
      <ThreatTopRankingCards
        title={`威胁聚合概览 · ${TIME_RANGE_LABEL[timeRange]}（${activeRecordCount} 条命中）`}
        groups={activeRankingGroups}
        activeFilterValue={activeDrilldownValue}
        onSelectEntry={handleSelectRankingEntry}
      />

      {/* 下方复用漏洞利用 / 扫描探测工作区（通过 embedded=true 仅在威胁检测页启用可选状态标签样式） */}
      {scenario === 'exploit' ? (
        <ExploitMonitorView
          key={`exploit-${filterResetNonce}`}
          embedded
          tagStyle={tagStyle}
          returnTargetSub="threat-detection"
          externalDrilldown={exploitDrilldown}
          onClearExternalDrilldown={handleClearExploitExternal}
          correlatedIps={effectiveCorrelatedIpSet}
          onJumpCorrelatedIp={(srcIp) => setCorrelatedDrawerIp(srcIp)}
          onNavigate={onNavigate}
        />
      ) : (
        <ScanDefenseView
          key={`scan-${filterResetNonce}`}
          embedded
          tagStyle={tagStyle}
          returnTargetSub="threat-detection"
          externalDrilldown={scanDrilldown}
          onClearExternalDrilldown={handleClearScanExternal}
          correlatedIps={effectiveCorrelatedIpSet}
          onJumpCorrelatedIp={(srcIp) => setCorrelatedDrawerIp(srcIp)}
          onNavigate={onNavigate}
        />
      )}

      {/* 同源双阶段攻击链对比抽屉 */}
      <AegisDrawer
        open={Boolean(drawerAnalysis)}
        onClose={() => setCorrelatedDrawerIp(null)}
        size="lg"
        title={drawerAnalysis ? `同源双阶段攻击链对比 · ${drawerAnalysis.ip}` : ''}
        subtitle="将同一源 IP 的扫描探测踩点记录与漏洞利用载荷记录并列核查，支持统一研判与协同处置"
        footerLeft={
          drawerAnalysis && (
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              {drawerAnalysis.isWhitelisted
                ? '该源 IP 已在全局白名单中，底层引擎已豁免拦截'
                : !engineConfig.globalBlockEnabled
                ? '当前处于仅告警模式，如需封禁请先开启全局阻断'
                : drawerAnalysis.isBanned
                ? '当前源 IP 已处于封禁状态（已写入自定义策略）'
                : '支持一键同步处置扫描探测与漏洞利用告警'}
            </span>
          )
        }
        footer={
          drawerAnalysis && (
            <>
              <AegisButton
                size="default"
                variant="default"
                leftIcon={<ShieldOff className="w-3.5 h-3.5" />}
                disabled={!drawerAnalysis.hasPendingWork}
                onClick={handleUnifiedIgnore}
              >
                忽略双阶段告警
              </AegisButton>
              <AegisButton
                size="default"
                variant="default"
                leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                disabled={drawerAnalysis.isWhitelisted}
                onClick={handleUnifiedWhitelistIp}
              >
                {drawerAnalysis.isWhitelisted ? '已在白名单' : '加入全局白名单'}
              </AegisButton>
              <AegisButton
                size="default"
                variant="danger"
                leftIcon={<Ban className="w-3.5 h-3.5" />}
                disabled={
                  drawerAnalysis.isWhitelisted ||
                  (drawerAnalysis.isBanned && drawerAnalysis.pendingExploitAlerts.length === 0)
                }
                onClick={handleUnifiedBanIp}
              >
                {drawerAnalysis.isBanned && drawerAnalysis.pendingExploitAlerts.length === 0
                  ? '源 IP 已封禁'
                  : '一键封禁源 IP'}
              </AegisButton>
            </>
          )
        }
      >
        {drawerAnalysis && (
          <div className="space-y-5">
            {effectiveCorrelatedIpList.length > 1 && (
              <div className="flex flex-wrap items-center gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <span className="text-xs text-slate-500 dark:text-slate-400">切换同源 IP：</span>
                {effectiveCorrelatedIpList.map((ip) => (
                  <button
                    key={ip}
                    type="button"
                    onClick={() => setCorrelatedDrawerIp(ip)}
                    className={`px-2.5 py-1 rounded-lg font-mono text-xs transition-colors ${
                      ip === drawerAnalysis.ip
                        ? 'bg-violet-600 text-white font-semibold'
                        : 'bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-white/[0.12]'
                    }`}
                  >
                    {ip}
                  </button>
                ))}
              </div>
            )}

            <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                    {drawerAnalysis.ip}
                  </span>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className={SCAN_STATUS_META[drawerAnalysis.scanStatus].className}>
                    扫描态：{SCAN_STATUS_META[drawerAnalysis.scanStatus].label}
                  </span>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="text-slate-600 dark:text-slate-300 tabular-nums">
                    漏洞利用：未处理 {drawerAnalysis.pendingExploitAlerts.length} / 已处置{' '}
                    {drawerAnalysis.handledExploitCount} / 已忽略{' '}
                    {drawerAnalysis.ignoredExploitCount}
                  </span>
                </div>
                {drawerAnalysis.historyRecord && (
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    历史累计扫描 {drawerAnalysis.historyRecord.totalHits.toLocaleString()} 次（
                    {drawerAnalysis.historyRecord.firstHitAt} ~{' '}
                    {drawerAnalysis.historyRecord.lastHitAt}）
                    {drawerAnalysis.historyRecord.operationTags[0]
                      ? ` · ${drawerAnalysis.historyRecord.operationTags[0]}`
                      : ''}
                  </p>
                )}
              </div>

              <div className="flex items-center gap-3 shrink-0 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    lockSharedSrcIp(drawerAnalysis.ip, 'scan');
                    setCorrelatedDrawerIp(null);
                  }}
                  className="text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap"
                >
                  切到扫描列表定位 →
                </button>
                <button
                  type="button"
                  onClick={() => {
                    lockSharedSrcIp(drawerAnalysis.ip, 'exploit');
                    setCorrelatedDrawerIp(null);
                  }}
                  className="text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap"
                >
                  切到漏洞列表定位 →
                </button>
              </div>
            </div>

            <section className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldBan className="w-4 h-4 text-violet-600 dark:text-violet-400 shrink-0" />
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                    阶段 01 · 扫描探测踩点（{drawerAnalysis.scanHits.length} 条）
                  </h3>
                  {drawerAnalysis.ruleTypeLabels.length > 0 && (
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      · {drawerAnalysis.ruleTypeLabels.join(' / ')}
                    </span>
                  )}
                </div>
              </div>

              {drawerAnalysis.scanHits.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.1] px-4 py-5 text-center text-xs text-slate-400">
                  当前尚未检索到该源 IP 的扫描探测记录
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06] overflow-hidden">
                  {drawerAnalysis.scanHits.map((log) => (
                    <div
                      key={log.id}
                      className="px-4 py-3 bg-white/75 dark:bg-[#172136]/50 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-semibold text-slate-900 dark:text-white">
                            {log.ruleName}
                          </span>
                          <span className="text-[11px] font-mono text-slate-400">
                            {log.id}
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          {log.timestamp}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-slate-600 dark:text-slate-300">
                        <span className="font-mono tabular-nums">
                          目的 {log.dstIp}:{log.dstPort} ({log.dstSubnet})
                        </span>
                        <span className="text-slate-300 dark:text-slate-600">·</span>
                        <span className="font-mono tabular-nums">{log.packets} 包</span>
                        <span className="text-slate-300 dark:text-slate-600">·</span>
                        <span
                          className={
                            !engineConfig.globalBlockEnabled
                              ? 'text-amber-600 dark:text-amber-400'
                              : log.blockResult === '阻断成功'
                              ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                              : 'text-rose-600 dark:text-rose-400 font-medium'
                          }
                        >
                          {engineConfig.globalBlockEnabled ? log.blockResult : '仅告警（未阻断）'}
                        </span>
                        {log.ignored && (
                          <>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span className="text-slate-400">已忽略</span>
                          </>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <ShieldAlert className="w-4 h-4 text-rose-500 shrink-0" />
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                    阶段 02 · 漏洞利用攻击（{drawerAnalysis.exploitHits.length} 条）
                  </h3>
                </div>
              </div>

              {drawerAnalysis.exploitHits.length === 0 ? (
                <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.1] px-4 py-5 text-center text-xs text-slate-400">
                  当前尚未检索到该源 IP 的漏洞利用告警记录
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06] overflow-hidden">
                  {drawerAnalysis.exploitHits.map((alert) => {
                    const sev = SEVERITY_META[alert.severity];
                    const statusMeta = EXPLOIT_STATUS_META[alert.status];
                    return (
                      <div
                        key={alert.id}
                        className="px-4 py-3 bg-white/75 dark:bg-[#172136]/50 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2 min-w-0">
                            <span className={sev.className}>{sev.label}</span>
                            <span className="font-semibold text-slate-900 dark:text-white">
                              {alert.vulnName}
                            </span>
                            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {alert.cve}
                            </span>
                          </div>
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                            {alert.timestamp}
                          </span>
                        </div>

                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-slate-600 dark:text-slate-300">
                          <span className="font-mono tabular-nums">
                            目的 {alert.dstHost} ({alert.dstIp}:{alert.dstPort})
                          </span>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span>动作：{alert.ruleAction}</span>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span
                            className={
                              alert.blockResult === '阻断成功'
                                ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                : alert.blockResult === '仅告警'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-rose-600 dark:text-rose-400 font-medium'
                            }
                          >
                            {alert.blockResult}
                          </span>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className={statusMeta.className}>{statusMeta.label}</span>
                        </div>

                        <div className="rounded-lg bg-slate-950/[0.04] dark:bg-black/35 border border-slate-200/70 dark:border-white/[0.06] px-3 py-2 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all leading-relaxed">
                          {alert.payloadSnippet}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}
      </AegisDrawer>
    </div>
  );
}
