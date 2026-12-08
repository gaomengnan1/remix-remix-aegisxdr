import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Ban,
  ChevronRight,
  FileText,
  LayoutGrid,
  Link2,
  Plus,
  Search,
  Settings2,
  ShieldCheck,
  Table2,
  Trash2,
  X,
} from 'lucide-react';
import {
  ScanDispositionStatus,
  ScanDrilldownFilter,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import {
  ScanBlockResult,
  ScanRealtimeLog,
  ScanRuleType,
} from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import { PageHeader } from '../../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisTabs,
} from '../../ui';
import { ScanPhase2SpecModal } from './ScanPhase2SpecModal';
import {
  ThreatRankingEntry,
  ThreatRankingGroup,
  ThreatTopRankingCards,
} from './ThreatTopRankingCards';
import {
  ThreatActionResultTag,
  ThreatDispositionTag,
  ThreatRoleBadge,
  ThreatTagStylePreset,
} from './ThreatTagStyles';

interface ScanDefenseViewProps {
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
  embedded?: boolean;
  tagStyle?: ThreatTagStylePreset;
  externalDrilldown?: ScanDrilldownFilter | null;
  onClearExternalDrilldown?: () => void;
  returnTargetSub?: SecondaryMenuId;
  correlatedIps?: Set<string>;
  onJumpCorrelatedIp?: (srcIp: string) => void;
}

type StatusFilterKey = 'all' | 'pending' | 'banned' | 'whitelisted' | 'ignored';
type DisplayStyle = 'cards' | 'table';

interface ScanAggregatedAlert {
  srcIp: string;
  ruleTypes: ScanRuleType[];
  ruleNames: string[];
  latestRuleName: string;
  latestTime: string;
  latestAction: 'BLOCK' | 'ALERT';
  latestBlockResult: ScanBlockResult;
  totalHits: number;
  dstIpCount: number;
  dstPortCount: number;
  sampleDstIp: string;
  sampleDstPort: number;
  dstIps: string[];
  dstPorts: number[];
  status: ScanDispositionStatus;
}

interface TargetIpSummaryRow {
  dstIp: string;
  hitCount: number;
  portCount: number;
  samplePorts: number[];
  latestTime: string;
  latestBlockResult: ScanBlockResult;
}

const DISPOSITION_META: Record<
  ScanDispositionStatus,
  { label: string; className: string }
> = {
  pending: {
    label: '未处理',
    className: 'text-amber-600 dark:text-amber-400 font-medium',
  },
  banned: {
    label: '已封禁',
    className: 'text-rose-600 dark:text-rose-400 font-semibold',
  },
  whitelisted: {
    label: '已加白',
    className: 'text-emerald-600 dark:text-emerald-400 font-medium',
  },
  ignored: {
    label: '已忽略',
    className: 'text-slate-500 dark:text-slate-400',
  },
};

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

function resolveBlockResult(
  log: ScanRealtimeLog,
  globalBlockEnabled: boolean
): ScanBlockResult {
  if (!globalBlockEnabled) return '目标未响应';
  return log.blockResult;
}

function getBlockResultClass(result: ScanBlockResult): string {
  if (result === '阻断成功') return 'text-emerald-600 dark:text-emerald-400 font-medium';
  if (result === '阻断失败') return 'text-rose-600 dark:text-rose-400 font-medium';
  return 'text-amber-600 dark:text-amber-400';
}

export function ScanDefenseView({
  onNavigate,
  embedded = false,
  tagStyle = 'split-dot',
  externalDrilldown,
  onClearExternalDrilldown,
  returnTargetSub = 'scan-defense',
  correlatedIps,
  onJumpCorrelatedIp,
}: ScanDefenseViewProps) {
  const {
    engineConfig,
    scanLogs,
    scanHistory,
    whitelist,
    bannedIps,
    customRules,
    deleteCustomRule,
    addWhitelistIp,
    removeWhitelistIp,
    banSourceIp,
    ignoreScanBySrcIp,
    setReturnToThreatSub,
    setPendingRuleLibraryTab,
    pendingScanDrilldown,
    setPendingScanDrilldown,
  } = useThreatEngine();

  const [timeRange, setTimeRange] = useState<'today' | '24h' | '7d' | '30d'>('7d');
  const [previewEmptyState, setPreviewEmptyState] = useState(false);
  const [activeDrilldown, setActiveDrilldown] = useState<ScanDrilldownFilter | null>(null);
  const [specModalOpen, setSpecModalOpen] = useState(false);

  // Unified alert filters (aligned with ExploitMonitorView)
  const [ruleKeyword, setRuleKeyword] = useState('');
  const [srcIpQuery, setSrcIpQuery] = useState('');
  const [dstIpQuery, setDstIpQuery] = useState('');
  const [dstPortQuery, setDstPortQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilterKey>('all');
  const [displayStyle, setDisplayStyle] = useState<DisplayStyle>('cards');
  const [selectedSrcIps, setSelectedSrcIps] = useState<string[]>([]);
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  // Detail drawer keyed by srcIp
  const [inspectSrcIp, setInspectSrcIp] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<'targets' | 'logs'>('targets');
  const [drawerDstSearch, setDrawerDstSearch] = useState('');
  const [drawerLogFilterDstIp, setDrawerLogFilterDstIp] = useState<string | null>(null);
  const [drawerTargetsPage, setDrawerTargetsPage] = useState(1);
  const [drawerLogsPage, setDrawerLogsPage] = useState(1);

  // Whitelist drawer (far-right entry on status bar, no top-level Tab)
  const [whitelistDrawerOpen, setWhitelistDrawerOpen] = useState(false);
  const [wlQuery, setWlQuery] = useState('');
  const [showAddWlForm, setShowAddWlForm] = useState(false);
  const [newWlIp, setNewWlIp] = useState('');
  const [newWlNote, setNewWlNote] = useState('');
  const [newWlError, setNewWlError] = useState('');
  const [confirmRemoveWlId, setConfirmRemoveWlId] = useState<string | null>(null);

  const whitelistIpSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);
  const bannedIpSet = useMemo(() => new Set(bannedIps), [bannedIps]);

  const applyDrilldownFilter = (filter: ScanDrilldownFilter) => {
    setActiveDrilldown(filter);
    setStatusFilter('all');
    setDstPortQuery('');
    const val = filter.value.trim();
    if (IPV4_REGEX.test(val)) {
      const matchesSrc = scanLogs.some((l) => l.srcIp === val);
      if (matchesSrc) {
        setSrcIpQuery(val);
        setDstIpQuery('');
        setRuleKeyword('');
      } else {
        setDstIpQuery(val);
        setSrcIpQuery('');
        setRuleKeyword('');
      }
    } else if (val.includes('/')) {
      const prefix = val.split('.').slice(0, 3).join('.');
      setDstIpQuery(prefix);
      setSrcIpQuery('');
      setRuleKeyword('');
    } else {
      setRuleKeyword(val);
      setSrcIpQuery('');
      setDstIpQuery('');
    }
  };

  useEffect(() => {
    if (!pendingScanDrilldown) return;
    applyDrilldownFilter(pendingScanDrilldown);
    setPendingScanDrilldown(null);
  }, [pendingScanDrilldown, setPendingScanDrilldown]);

  useEffect(() => {
    if (!externalDrilldown) return;
    applyDrilldownFilter(externalDrilldown);
  }, [externalDrilldown]);

  const handleGoEngineConfig = () => {
    setReturnToThreatSub(returnTargetSub);
    onNavigate('config', 'ndr-config');
  };

  const openInspectDrawer = (srcIp: string) => {
    setInspectSrcIp(srcIp);
    setDrawerTab('targets');
    setDrawerDstSearch('');
    setDrawerLogFilterDstIp(null);
    setDrawerTargetsPage(1);
    setDrawerLogsPage(1);
  };

  // Active raw logs (empty when previewing zero-alert initial state)
  const activeLogs = useMemo(
    () => (previewEmptyState ? [] : scanLogs),
    [previewEmptyState, scanLogs]
  );

  // Top 3 ranking cards: 扫描探测行为 / 活跃扫描源 / 被扫目的 IP
  const scanRankingGroups = useMemo<ThreatRankingGroup[]>(() => {
    const behaviorMap = new Map<string, number>();
    const scannerMap = new Map<string, number>();
    const dstIpMap = new Map<string, number>();

    activeLogs.forEach((l) => {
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
  }, [activeLogs]);

  const handleSelectRankingEntry = (_groupId: string, entry: ThreatRankingEntry) => {
    setActiveDrilldown({ value: entry.filterValue, label: entry.label });
    setStatusFilter('all');
    setDstPortQuery('');
    if (entry.filterKind === 'srcIp') {
      setSrcIpQuery(entry.filterValue);
      setDstIpQuery('');
      setRuleKeyword('');
    } else if (entry.filterKind === 'dstIp') {
      setDstIpQuery(entry.filterValue);
      setSrcIpQuery('');
      setRuleKeyword('');
    } else {
      setRuleKeyword(entry.filterValue);
      setSrcIpQuery('');
      setDstIpQuery('');
    }
  };

  // Query-time GROUP BY src_ip aggregation (simulating GET /api/v2/scan-alerts/aggregated)
  const allAggregatedAlerts = useMemo<ScanAggregatedAlert[]>(() => {
    const map = new Map<string, ScanRealtimeLog[]>();
    activeLogs.forEach((log) => {
      const list = map.get(log.srcIp) || [];
      list.push(log);
      map.set(log.srcIp, list);
    });

    const rows: ScanAggregatedAlert[] = [];
    map.forEach((logs, srcIp) => {
      const sorted = [...logs].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latest = sorted[0];
      const ruleTypes = Array.from(new Set(sorted.map((l) => l.ruleType)));
      const ruleNames = Array.from(new Set(sorted.map((l) => l.ruleName)));
      const dstIps = Array.from(new Set(sorted.map((l) => l.dstIp)));
      const dstPorts = Array.from(new Set(sorted.map((l) => l.dstPort)));

      let status: ScanDispositionStatus = 'pending';
      if (whitelistIpSet.has(srcIp)) {
        status = 'whitelisted';
      } else if (bannedIpSet.has(srcIp)) {
        status = 'banned';
      } else if (sorted.every((l) => l.ignored)) {
        status = 'ignored';
      }

      rows.push({
        srcIp,
        ruleTypes,
        ruleNames,
        latestRuleName: latest.ruleName,
        latestTime: latest.timestamp,
        latestAction: latest.action,
        latestBlockResult: resolveBlockResult(latest, engineConfig.globalBlockEnabled),
        totalHits: sorted.length,
        dstIpCount: dstIps.length,
        dstPortCount: dstPorts.length,
        sampleDstIp: latest.dstIp,
        sampleDstPort: latest.dstPort,
        dstIps,
        dstPorts,
        status,
      });
    });

    const weight = (s: ScanDispositionStatus) =>
      s === 'pending' ? 0 : s === 'banned' ? 1 : s === 'whitelisted' ? 2 : 3;
    return rows.sort((a, b) => {
      const diff = weight(a.status) - weight(b.status);
      if (diff !== 0) return diff;
      return b.latestTime > a.latestTime ? 1 : -1;
    });
  }, [activeLogs, whitelistIpSet, bannedIpSet, engineConfig.globalBlockEnabled]);

  const statusCounts = useMemo(
    () => ({
      all: allAggregatedAlerts.length,
      pending: allAggregatedAlerts.filter((a) => a.status === 'pending').length,
      banned: allAggregatedAlerts.filter((a) => a.status === 'banned').length,
      whitelisted: allAggregatedAlerts.filter((a) => a.status === 'whitelisted').length,
      ignored: allAggregatedAlerts.filter((a) => a.status === 'ignored').length,
    }),
    [allAggregatedAlerts]
  );

  const filteredAggregatedAlerts = useMemo(() => {
    const rq = ruleKeyword.trim().toLowerCase();
    const sq = srcIpQuery.trim();
    const dq = dstIpQuery.trim();
    const pq = dstPortQuery.trim();

    return allAggregatedAlerts.filter((item) => {
      if (statusFilter !== 'all' && item.status !== statusFilter) return false;
      if (sq && !item.srcIp.includes(sq)) return false;
      if (dq && !item.dstIps.some((ip) => ip.includes(dq))) return false;
      if (pq && !item.dstPorts.some((p) => String(p).includes(pq))) return false;
      if (rq && !item.ruleNames.some((n) => n.toLowerCase().includes(rq))) return false;
      return true;
    });
  }, [allAggregatedAlerts, statusFilter, ruleKeyword, srcIpQuery, dstIpQuery, dstPortQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredAggregatedAlerts.length / pageSize));
  const safeCurrentPage = Math.min(currentPage, totalPages);

  useEffect(() => {
    setCurrentPage(1);
  }, [ruleKeyword, srcIpQuery, dstIpQuery, dstPortQuery, statusFilter, pageSize]);

  const paginatedAlerts = useMemo(() => {
    const start = (safeCurrentPage - 1) * pageSize;
    return filteredAggregatedAlerts.slice(start, start + pageSize);
  }, [filteredAggregatedAlerts, safeCurrentPage, pageSize]);

  const hasFilters = Boolean(
    ruleKeyword.trim() ||
      srcIpQuery.trim() ||
      dstIpQuery.trim() ||
      dstPortQuery.trim() ||
      statusFilter !== 'all'
  );

  const resetFilters = () => {
    setRuleKeyword('');
    setSrcIpQuery('');
    setDstIpQuery('');
    setDstPortQuery('');
    setStatusFilter('all');
    setActiveDrilldown(null);
    onClearExternalDrilldown?.();
  };

  // Detail drawer computed data (simulating GET /targets and GET /logs scoped by srcIp)
  const inspectSummary = useMemo(() => {
    if (!inspectSrcIp) return null;
    return allAggregatedAlerts.find((a) => a.srcIp === inspectSrcIp) ?? null;
  }, [inspectSrcIp, allAggregatedAlerts]);

  const inspectRawLogs = useMemo(() => {
    if (!inspectSrcIp) return [];
    return activeLogs
      .filter((l) => l.srcIp === inspectSrcIp)
      .sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
  }, [inspectSrcIp, activeLogs]);

  const inspectTargetRows = useMemo<TargetIpSummaryRow[]>(() => {
    const map = new Map<string, ScanRealtimeLog[]>();
    inspectRawLogs.forEach((l) => {
      const list = map.get(l.dstIp) || [];
      list.push(l);
      map.set(l.dstIp, list);
    });

    const q = drawerDstSearch.trim();
    const rows: TargetIpSummaryRow[] = [];
    map.forEach((logs, dstIp) => {
      if (q && !dstIp.includes(q)) return;
      const latest = logs[0];
      const ports = Array.from(new Set(logs.map((l) => l.dstPort)));
      rows.push({
        dstIp,
        hitCount: logs.length,
        portCount: ports.length,
        samplePorts: ports.slice(0, 4),
        latestTime: latest.timestamp,
        latestBlockResult: resolveBlockResult(latest, engineConfig.globalBlockEnabled),
      });
    });

    return rows.sort(
      (a, b) => b.hitCount - a.hitCount || (b.latestTime > a.latestTime ? 1 : -1)
    );
  }, [inspectRawLogs, drawerDstSearch, engineConfig.globalBlockEnabled]);

  const drawerTargetsPageSize = 5;
  const drawerTargetsTotalPages = Math.max(
    1,
    Math.ceil(inspectTargetRows.length / drawerTargetsPageSize)
  );
  const safeDrawerTargetsPage = Math.min(drawerTargetsPage, drawerTargetsTotalPages);
  const paginatedDrawerTargets = useMemo(() => {
    const start = (safeDrawerTargetsPage - 1) * drawerTargetsPageSize;
    return inspectTargetRows.slice(start, start + drawerTargetsPageSize);
  }, [inspectTargetRows, safeDrawerTargetsPage]);

  const filteredDrawerLogs = useMemo(() => {
    if (!drawerLogFilterDstIp) return inspectRawLogs;
    return inspectRawLogs.filter((l) => l.dstIp === drawerLogFilterDstIp);
  }, [inspectRawLogs, drawerLogFilterDstIp]);

  const drawerLogsPageSize = 6;
  const drawerLogsTotalPages = Math.max(
    1,
    Math.ceil(filteredDrawerLogs.length / drawerLogsPageSize)
  );
  const safeDrawerLogsPage = Math.min(drawerLogsPage, drawerLogsTotalPages);
  const paginatedDrawerLogs = useMemo(() => {
    const start = (safeDrawerLogsPage - 1) * drawerLogsPageSize;
    return filteredDrawerLogs.slice(start, start + drawerLogsPageSize);
  }, [filteredDrawerLogs, safeDrawerLogsPage]);

  const inspectHistoryForIp = useMemo(() => {
    if (!inspectSrcIp) return null;
    return scanHistory.find((h) => h.srcIp === inspectSrcIp) ?? null;
  }, [inspectSrcIp, scanHistory]);

  const inspectBanRule = useMemo(() => {
    if (!inspectSrcIp) return null;
    return (
      customRules.find(
        (r) => r.policyType === 'ban_src_ip' && r.srcIp === inspectSrcIp
      ) ?? null
    );
  }, [inspectSrcIp, customRules]);

  // Whitelist drawer filter & submit
  const filteredWhitelist = useMemo(() => {
    const q = wlQuery.trim().toLowerCase();
    return whitelist.filter((w) => {
      if (!q) return true;
      return (
        w.ip.includes(q) ||
        w.note.toLowerCase().includes(q) ||
        w.operator.toLowerCase().includes(q)
      );
    });
  }, [whitelist, wlQuery]);

  const handleAddWhitelistSubmit = () => {
    const ip = newWlIp.trim();
    if (!IPV4_REGEX.test(ip)) {
      setNewWlError('请输入有效的 IPv4 地址（例如 10.60.66.10）');
      return;
    }
    const added = addWhitelistIp(ip, newWlNote, '手动录入');
    if (added) {
      setNewWlIp('');
      setNewWlNote('');
      setNewWlError('');
      setShowAddWlForm(false);
    }
  };

  // Engine status bar helper text
  const engineResultSemantics = useMemo(() => {
    if (!engineConfig.scanDetectionEnabled) {
      return {
        text: '扫描检测已关闭（不产生新告警）',
        className: 'text-slate-500 dark:text-slate-400',
      };
    }
    if (engineConfig.globalBlockEnabled) {
      return {
        text: '动作：拒绝 · 返回阻断成功 / 阻断失败',
        className: 'text-emerald-600 dark:text-emerald-400 font-medium',
      };
    }
    return {
      text: '动作：拒绝 · 未下发阻断（结果：目标未响应）',
      className: 'text-amber-600 dark:text-amber-400 font-medium',
    };
  }, [engineConfig.scanDetectionEnabled, engineConfig.globalBlockEnabled]);

  const toggleSelectSrcIp = (srcIp: string) => {
    setSelectedSrcIps((prev) =>
      prev.includes(srcIp) ? prev.filter((ip) => ip !== srcIp) : [...prev, srcIp]
    );
  };

  const toggleSelectAllOnPage = () => {
    const pageIps = paginatedAlerts.map((a) => a.srcIp);
    const allSelected =
      pageIps.length > 0 && pageIps.every((ip) => selectedSrcIps.includes(ip));
    if (allSelected) {
      setSelectedSrcIps((prev) => prev.filter((ip) => !pageIps.includes(ip)));
    } else {
      setSelectedSrcIps((prev) => Array.from(new Set([...prev, ...pageIps])));
    }
  };

  const handleBatchIgnore = () => {
    selectedSrcIps.forEach((ip) => ignoreScanBySrcIp(ip));
    setSelectedSrcIps([]);
  };

  const renderRuleTypeLabel = (item: ScanAggregatedAlert) => {
    if (item.ruleTypes.includes('vertical') && item.ruleTypes.includes('horizontal')) {
      return '垂直 + 水平扫描';
    }
    return item.latestRuleName;
  };

  const formatTargetSummary = (item: ScanAggregatedAlert) => {
    if (item.dstIpCount === 1 && item.totalHits === 1) {
      return (
        <span className="font-mono text-slate-800 dark:text-slate-100 tabular-nums">
          {item.sampleDstIp}
          <span className="text-slate-400 dark:text-slate-500">:{item.sampleDstPort}</span>
        </span>
      );
    }
    if (item.dstIpCount === 1) {
      return (
        <>
          <span className="font-mono text-slate-800 dark:text-slate-100 tabular-nums">
            {item.sampleDstIp}
          </span>
          <span className="text-slate-400 dark:text-slate-500 ml-1.5 text-xs">
            ({item.dstPortCount} 个端口 · {item.totalHits} 条)
          </span>
        </>
      );
    }
    return (
      <>
        <span className="font-mono text-slate-800 dark:text-slate-100 tabular-nums">
          {item.sampleDstIp}
        </span>
        <span className="text-slate-500 dark:text-slate-400 ml-1 text-xs">
          等{' '}
          <strong className="font-mono font-medium text-slate-800 dark:text-slate-200">
            {item.dstIpCount}
          </strong>{' '}
          个目的 IP
        </span>
        <span className="text-slate-400 dark:text-slate-500 ml-1.5 text-xs">
          ({item.dstPortCount} 端口 · {item.totalHits} 条)
        </span>
      </>
    );
  };

  return (
    <div className="space-y-4">
      {!embedded && (
        <PageHeader
          title="扫描探测"
          subtitle="按源 IP 实时聚合展示扫描行为与处置闭环，支持一键封禁、防扫描白名单与分页明细下钻"
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <AegisButton
                variant="default"
                leftIcon={<FileText className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />}
                onClick={() => setSpecModalOpen(true)}
              >
                二期需求确认
              </AegisButton>
              <AegisButton
                variant="default"
                onClick={() => {
                  setPreviewEmptyState((prev) => !prev);
                  setSelectedSrcIps([]);
                  setInspectSrcIp(null);
                }}
              >
                {previewEmptyState ? '恢复告警数据' : '空状态预览'}
              </AegisButton>
              <AegisTabs
                variant="segmented"
                value={timeRange}
                onChange={setTimeRange}
                ariaLabel="扫描监测时间范围"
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
      )}

      {/* 引擎配置状态监控栏 */}
      <div className="rounded-2xl bg-white/95 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] px-5 py-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-slate-500 dark:text-slate-400">扫描行为检测</span>
              <span
                className={
                  engineConfig.scanDetectionEnabled
                    ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                    : 'text-slate-500 dark:text-slate-400 font-medium'
                }
              >
                {engineConfig.scanDetectionEnabled ? '已开启' : '已关闭'}
              </span>
            </div>

            <span aria-hidden="true" className="hidden sm:inline text-slate-300 dark:text-slate-700">
              |
            </span>

            <div className="flex items-center gap-2">
              <span className="text-slate-500 dark:text-slate-400">全局阻断</span>
              <span
                className={
                  engineConfig.globalBlockEnabled
                    ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                    : 'text-amber-600 dark:text-amber-400 font-semibold'
                }
              >
                {engineConfig.globalBlockEnabled ? '已开启' : '已关闭'}
              </span>
            </div>

            <span aria-hidden="true" className="hidden sm:inline text-slate-300 dark:text-slate-700">
              |
            </span>

            <div className="flex items-center gap-1.5">
              <span className="text-slate-500 dark:text-slate-400">日志执行语义</span>
              <span className={engineResultSemantics.className}>
                {engineResultSemantics.text}
              </span>
            </div>
          </div>

          <AegisButton
            variant="default"
            leftIcon={<Settings2 className="w-3.5 h-3.5" />}
            rightIcon={<ArrowRight className="w-3.5 h-3.5" />}
            onClick={handleGoEngineConfig}
          >
            前往引擎配置
          </AegisButton>
        </div>

        <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600 dark:text-slate-300">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
            <span>
              垂直扫描阈值：
              <strong className="font-mono tabular-nums text-slate-900 dark:text-white ml-1">
                {engineConfig.verticalScan.windowSec}s / {engineConfig.verticalScan.threshold} 端口
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
              ·
            </span>
            <span>
              水平扫描阈值：
              <strong className="font-mono tabular-nums text-slate-900 dark:text-white ml-1">
                {engineConfig.horizontalScan.windowSec}s / {engineConfig.horizontalScan.threshold} IP
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
              ·
            </span>
            <span>
              恶意 IP 老化时间：
              <strong className="font-mono tabular-nums text-slate-900 dark:text-white ml-1">
                {engineConfig.agingMinutes} 分钟
              </strong>
            </span>
          </div>
          <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
            配置同步于 {engineConfig.updatedAt}
          </span>
        </div>
      </div>

      {/* 三列横向 Top 概览卡 */}
      {!embedded && (
        <ThreatTopRankingCards
          groups={scanRankingGroups}
          activeFilterValue={activeDrilldown?.value}
          onSelectEntry={handleSelectRankingEntry}
        />
      )}

      {/* 统一告警工作区容器：按源 IP 实时聚合 */}
      <div className="rounded-2xl bg-white/95 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
        {/* 顶部标题与四字段检索栏 */}
        <div className="px-5 pt-4 pb-3 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <h2 className="text-[14px] font-semibold text-slate-900 dark:text-white">
                防扫描告警
              </h2>
              <span className="text-xs font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                按源 IP 聚合 · 共 {filteredAggregatedAlerts.length} 条
              </span>
              {activeDrilldown && (
                <span className="inline-flex items-center gap-1.5 text-xs text-violet-600 dark:text-violet-400">
                  <span>·</span>
                  <span>
                    已筛选 <strong className="font-mono font-medium">{activeDrilldown.label}</strong>
                  </span>
                  <button
                    type="button"
                    aria-label="清除下钻筛选"
                    onClick={resetFilters}
                    className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </span>
              )}
            </div>

            {selectedSrcIps.length > 0 && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-slate-600 dark:text-slate-300 font-mono tabular-nums">
                  已选 {selectedSrcIps.length} 个源 IP
                </span>
                <AegisButton variant="default" onClick={handleBatchIgnore}>
                  批量忽略
                </AegisButton>
                <AegisButton variant="text" onClick={() => setSelectedSrcIps([])}>
                  取消
                </AegisButton>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex-1 min-w-[200px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索告警名称..."
                value={ruleKeyword}
                onChange={(e) => setRuleKeyword(e.target.value)}
              />
            </div>
            <div className="w-36 sm:w-40 shrink-0">
              <AegisInput
                placeholder="搜索源 IP..."
                value={srcIpQuery}
                onChange={(e) => setSrcIpQuery(e.target.value)}
              />
            </div>
            <div className="w-36 sm:w-40 shrink-0">
              <AegisInput
                placeholder="搜索目的 IP..."
                value={dstIpQuery}
                onChange={(e) => setDstIpQuery(e.target.value)}
              />
            </div>
            <div className="w-28 sm:w-32 shrink-0">
              <AegisInput
                placeholder="目的端口..."
                value={dstPortQuery}
                onChange={(e) => setDstPortQuery(e.target.value)}
              />
            </div>
            {hasFilters && (
              <AegisButton variant="text" onClick={resetFilters}>
                重置
              </AegisButton>
            )}
          </div>
        </div>

        {/* 状态筛选栏（5 态）+ 右侧样式切换与「防扫描白名单」入口 */}
        <div className="px-5 border-t border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-6 overflow-x-auto">
            {(
              [
                { id: 'all', label: '全部', count: statusCounts.all },
                { id: 'pending', label: '未处理', count: statusCounts.pending },
                { id: 'banned', label: '已封禁', count: statusCounts.banned },
                { id: 'whitelisted', label: '已加白', count: statusCounts.whitelisted },
                { id: 'ignored', label: '已忽略', count: statusCounts.ignored },
              ] as { id: StatusFilterKey; label: string; count: number }[]
            ).map((tab) => {
              const active = statusFilter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`relative py-2.5 text-[13px] whitespace-nowrap transition-colors inline-flex items-center gap-1.5 ${
                    active
                      ? 'text-violet-700 dark:text-violet-300 font-semibold'
                      : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      active
                        ? 'text-violet-600 dark:text-violet-300'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {tab.count}
                  </span>
                  {active && (
                    <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400" />
                  )}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2.5 py-1.5">
            <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-100/85 dark:bg-white/[0.04] border border-slate-200/75 dark:border-white/[0.08]">
              {(
                [
                  { id: 'cards', label: '独立卡片', icon: LayoutGrid },
                  { id: 'table', label: '标准表格', icon: Table2 },
                ] as const
              ).map((mode) => {
                const Icon = mode.icon;
                const active = displayStyle === mode.id;
                return (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setDisplayStyle(mode.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs whitespace-nowrap transition-colors ${
                      active
                        ? 'bg-white dark:bg-slate-800 text-violet-700 dark:text-violet-300 font-medium shadow-xs'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{mode.label}</span>
                  </button>
                );
              })}
            </div>

            <span aria-hidden="true" className="h-4 w-px bg-slate-200 dark:bg-white/10" />

            <button
              type="button"
              onClick={() => {
                setShowAddWlForm(false);
                setConfirmRemoveWlId(null);
                setWhitelistDrawerOpen(true);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-white dark:bg-white/[0.04] border border-slate-200/90 dark:border-white/[0.12] hover:border-emerald-300 dark:hover:border-emerald-500/40 hover:bg-emerald-50/50 dark:hover:bg-emerald-500/10 transition-colors whitespace-nowrap"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>防扫描白名单</span>
              <span className="font-mono text-[11px] tabular-nums text-emerald-600/80 dark:text-emerald-400/80">
                {whitelist.length}
              </span>
            </button>
          </div>
        </div>

        {/* 主内容区 */}
        {activeLogs.length === 0 ? (
          <div className="p-10">
            <AegisEmptyState
              variant="glass"
              title="当前时间范围内暂无扫描探测告警"
              description={
                engineConfig.scanDetectionEnabled
                  ? '扫描行为检测引擎运行正常，暂无源 IP 触发垂直或水平扫描阈值；产生告警后将按源 IP 自动实时聚合呈现。'
                  : '扫描行为检测当前已关闭，如需监测内外部扫描探测，请前往「引擎配置」开启。'
              }
              actionLabel={previewEmptyState ? '恢复告警数据' : '前往引擎配置'}
              onAction={
                previewEmptyState
                  ? () => setPreviewEmptyState(false)
                  : handleGoEngineConfig
              }
            />
          </div>
        ) : filteredAggregatedAlerts.length === 0 ? (
          <div className="p-10">
            <AegisEmptyState
              variant="glass"
              title="没有符合条件的扫描告警"
              description="请调整搜索关键词、IP / 端口或处置状态筛选条件。"
              actionLabel="重置筛选"
              onAction={resetFilters}
            />
          </div>
        ) : displayStyle === 'cards' ? (
          <div className="p-5 grid grid-cols-1 xl:grid-cols-2 gap-4 bg-slate-50/40 dark:bg-transparent">
            {paginatedAlerts.map((item) => {
              const checked = selectedSrcIps.includes(item.srcIp);
              const meta = DISPOSITION_META[item.status];
              return (
                <div
                  key={item.srcIp}
                  className={`rounded-2xl bg-white dark:bg-[#172136]/90 border transition-colors flex flex-col justify-between ${
                    checked
                      ? 'border-violet-400/90 dark:border-violet-500/60'
                      : 'border-slate-200/90 dark:border-white/[0.09] hover:border-slate-300 dark:hover:border-white/20'
                  }`}
                >
                  {/* 卡片主体 */}
                  <div className="p-4 space-y-3">
                    {/* 第一行：多选 + 扫描行为标题 + 处置状态 */}
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelectSrcIp(item.srcIp)}
                          aria-label={`选择源 IP ${item.srcIp}`}
                          className="mt-1 h-4 w-4 rounded border-slate-300 dark:border-slate-600 text-violet-600 focus:ring-violet-500/40 cursor-pointer shrink-0"
                        />
                        <div className="min-w-0">
                          <button
                            type="button"
                            onClick={() => openInspectDrawer(item.srcIp)}
                            className="text-left text-[14px] font-semibold text-slate-900 dark:text-white hover:text-violet-700 dark:hover:text-violet-300 transition-colors truncate block"
                          >
                            {renderRuleTypeLabel(item)}
                          </button>
                          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                            <span className="font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                              {item.latestTime}
                            </span>
                            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                              ·
                            </span>
                            {embedded ? (
                              <ThreatActionResultTag
                                actionLabel="拒绝"
                                actionTone="block"
                                resultLabel={item.latestBlockResult}
                                resultTone={
                                  item.latestBlockResult === '阻断成功'
                                    ? 'success'
                                    : item.latestBlockResult === '阻断失败'
                                    ? 'failed'
                                    : 'warn'
                                }
                                preset={tagStyle}
                              />
                            ) : (
                              <>
                                <span className="text-rose-600 dark:text-rose-400 font-medium">
                                  拒绝
                                </span>
                                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                                  /
                                </span>
                                <span className={getBlockResultClass(item.latestBlockResult)}>
                                  {item.latestBlockResult}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                      </div>

                      {embedded ? (
                        <div className="shrink-0">
                          <ThreatDispositionTag kind={item.status} preset={tagStyle} />
                        </div>
                      ) : (
                        <span className={`text-xs shrink-0 whitespace-nowrap ${meta.className}`}>
                          {meta.label}
                        </span>
                      )}
                    </div>

                    {/* 第二行：单行清爽 源 → 目的聚合摘要 */}
                    <div className="pt-2.5 border-t border-slate-100 dark:border-white/[0.06] flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
                      {embedded ? (
                        <ThreatRoleBadge role="src" preset={tagStyle} />
                      ) : (
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">源</span>
                      )}
                      <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                        {item.srcIp}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-300 dark:text-slate-600 shrink-0" />
                      {embedded ? (
                        <ThreatRoleBadge role="dst" preset={tagStyle} />
                      ) : (
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">目的</span>
                      )}
                      <span className="min-w-0 truncate">{formatTargetSummary(item)}</span>
                      {correlatedIps?.has(item.srcIp) && onJumpCorrelatedIp && (
                        <button
                          type="button"
                          onClick={() => onJumpCorrelatedIp(item.srcIp)}
                          className="ml-auto inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap shrink-0"
                        >
                          <Link2 className="w-3 h-3 shrink-0" />
                          <span>同时命中漏洞利用 · 查看</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {/* 卡片底栏：左 详情 → | 右 三层操作按钮 */}
                  <div className="px-4 py-2.5 border-t border-slate-100 dark:border-white/[0.06] flex items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => openInspectDrawer(item.srcIp)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 transition-colors"
                    >
                      <span>详情</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={item.status === 'ignored'}
                        onClick={() => ignoreScanBySrcIp(item.srcIp)}
                        className="px-2 py-1 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white disabled:opacity-35 disabled:pointer-events-none transition-colors"
                      >
                        {item.status === 'ignored' ? '已忽略' : '忽略'}
                      </button>

                      <button
                        type="button"
                        disabled={item.status === 'whitelisted'}
                        onClick={() =>
                          addWhitelistIp(item.srcIp, '防扫描告警一键加白', '监控加白')
                        }
                        className="px-2.5 py-1 rounded-lg text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200/90 dark:border-white/[0.12] hover:border-emerald-300 dark:hover:border-emerald-500/40 hover:text-emerald-700 dark:hover:text-emerald-300 disabled:opacity-40 disabled:pointer-events-none transition-colors"
                      >
                        {item.status === 'whitelisted' ? '已加白' : '加白名单'}
                      </button>

                      <button
                        type="button"
                        disabled={item.status === 'banned' || item.status === 'whitelisted'}
                        onClick={() => banSourceIp(item.srcIp)}
                        className={`px-3 py-1 rounded-lg text-xs font-medium border transition-colors disabled:opacity-40 disabled:pointer-events-none ${
                          item.status === 'banned'
                            ? 'text-slate-500 dark:text-slate-400 border-slate-200 dark:border-white/10'
                            : 'text-violet-700 dark:text-violet-300 border-violet-300/90 dark:border-violet-500/45 hover:bg-violet-50 dark:hover:bg-violet-500/15'
                        }`}
                      >
                        {item.status === 'banned' ? '已封禁' : '封禁源 IP'}
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          /* 标准表格视图 */
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200/80 dark:border-white/[0.07] text-[12px] font-medium text-slate-500 dark:text-slate-400 bg-slate-50/60 dark:bg-white/[0.02]">
                  <th className="py-2.5 pl-5 pr-2 w-10">
                    <input
                      type="checkbox"
                      aria-label="全选当前页"
                      checked={
                        paginatedAlerts.length > 0 &&
                        paginatedAlerts.every((a) => selectedSrcIps.includes(a.srcIp))
                      }
                      onChange={toggleSelectAllOnPage}
                      className="h-4 w-4 rounded border-slate-300 dark:border-slate-600 text-violet-600 focus:ring-violet-500/40 cursor-pointer"
                    />
                  </th>
                  <th className="py-2.5 px-3">扫描行为 / 最近命中</th>
                  <th className="py-2.5 px-3">攻击源 IP</th>
                  <th className="py-2.5 px-3">被扫目的汇总</th>
                  <th className="py-2.5 px-3">动作 / 结果</th>
                  <th className="py-2.5 px-3">处置状态</th>
                  <th className="py-2.5 pl-3 pr-5 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-white/[0.06] text-[13px]">
                {paginatedAlerts.map((item) => {
                  const checked = selectedSrcIps.includes(item.srcIp);
                  const meta = DISPOSITION_META[item.status];
                  return (
                    <tr
                      key={item.srcIp}
                      onClick={() => openInspectDrawer(item.srcIp)}
                      className="hover:bg-slate-50/80 dark:hover:bg-white/[0.03] transition-colors cursor-pointer"
                    >
                      <td
                        className="py-3 pl-5 pr-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelectSrcIp(item.srcIp)}
                          aria-label={`选择源 IP ${item.srcIp}`}
                          className="h-4 w-4 rounded border-slate-300 dark:border-slate-600 text-violet-600 focus:ring-violet-500/40 cursor-pointer"
                        />
                      </td>
                      <td className="py-3 px-3">
                        <p className="font-medium text-slate-900 dark:text-white whitespace-nowrap">
                          {renderRuleTypeLabel(item)}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-slate-400 tabular-nums whitespace-nowrap">
                          {item.latestTime}
                        </p>
                      </td>
                      <td className="py-3 px-3 font-mono font-semibold text-slate-900 dark:text-white tabular-nums whitespace-nowrap">
                        <div>{item.srcIp}</div>
                        {correlatedIps?.has(item.srcIp) && onJumpCorrelatedIp && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onJumpCorrelatedIp(item.srcIp);
                            }}
                            className="mt-0.5 inline-flex items-center gap-1 font-sans text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline"
                          >
                            <Link2 className="w-3 h-3 shrink-0" />
                            <span>同时命中漏洞利用</span>
                          </button>
                        )}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        {formatTargetSummary(item)}
                      </td>
                      <td className="py-3 px-3 text-xs whitespace-nowrap">
                        {embedded ? (
                          <ThreatActionResultTag
                            actionLabel="拒绝"
                            actionTone="block"
                            resultLabel={item.latestBlockResult}
                            resultTone={
                              item.latestBlockResult === '阻断成功'
                                ? 'success'
                                : item.latestBlockResult === '阻断失败'
                                ? 'failed'
                                : 'warn'
                            }
                            preset={tagStyle}
                          />
                        ) : (
                          <>
                            <span className="text-rose-600 dark:text-rose-400 font-medium">拒绝</span>
                            <span className="mx-1 text-slate-300 dark:text-slate-700">/</span>
                            <span className={getBlockResultClass(item.latestBlockResult)}>
                              {item.latestBlockResult}
                            </span>
                          </>
                        )}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap">
                        {embedded ? (
                          <ThreatDispositionTag kind={item.status} preset={tagStyle} />
                        ) : (
                          <span className={`text-xs ${meta.className}`}>{meta.label}</span>
                        )}
                      </td>
                      <td
                        className="py-3 pl-3 pr-5 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            disabled={item.status === 'banned' || item.status === 'whitelisted'}
                            onClick={() => banSourceIp(item.srcIp)}
                            className="text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline disabled:opacity-35 disabled:pointer-events-none"
                          >
                            封禁源 IP
                          </button>
                          <span className="text-slate-200 dark:text-slate-700">|</span>
                          <button
                            type="button"
                            disabled={item.status === 'whitelisted'}
                            onClick={() =>
                              addWhitelistIp(item.srcIp, '防扫描告警一键加白', '监控加白')
                            }
                            className="text-xs text-slate-600 dark:text-slate-300 hover:text-emerald-700 dark:hover:text-emerald-400 disabled:opacity-35 disabled:pointer-events-none"
                          >
                            加白
                          </button>
                          <span className="text-slate-200 dark:text-slate-700">|</span>
                          <button
                            type="button"
                            disabled={item.status === 'ignored'}
                            onClick={() => ignoreScanBySrcIp(item.srcIp)}
                            className="text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white disabled:opacity-35 disabled:pointer-events-none"
                          >
                            忽略
                          </button>
                          <ChevronRight className="w-3.5 h-3.5 text-slate-300 dark:text-slate-600 ml-0.5" />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* 底部分页 */}
        {filteredAggregatedAlerts.length > 0 && (
          <div className="px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07]">
            <AegisPagination
              variant="capsule-bar"
              currentPage={safeCurrentPage}
              totalPages={totalPages}
              totalItems={filteredAggregatedAlerts.length}
              pageSize={pageSize}
              pageSizeOptions={[5, 10, 20, 50]}
              onPageChange={setCurrentPage}
              onPageSizeChange={(size) => {
                setPageSize(size);
                setCurrentPage(1);
              }}
            />
          </div>
        )}
      </div>

      {/* 源 IP 扫描详情抽屉 */}
      <AegisDrawer
        open={Boolean(inspectSrcIp)}
        onClose={() => setInspectSrcIp(null)}
        size="lg"
        title={inspectSrcIp ? `扫描源详情 · ${inspectSrcIp}` : ''}
        subtitle={
          inspectSummary
            ? `${renderRuleTypeLabel(inspectSummary)} · 共 ${inspectSummary.totalHits} 条扫描记录 · 波及 ${inspectSummary.dstIpCount} 个目的 IP`
            : undefined
        }
      >
        {inspectSrcIp && inspectSummary && (
          <div className="space-y-5 text-[13px]">
            {/* 顶部 2×2 核心摘要 */}
            <div className="grid grid-cols-2 gap-3 p-4 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08]">
              <div>
                <p className="text-[11px] text-slate-400 dark:text-slate-500">处置状态</p>
                <p className={`mt-1 text-sm ${DISPOSITION_META[inspectSummary.status].className}`}>
                  {DISPOSITION_META[inspectSummary.status].label}
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400 dark:text-slate-500">动作 / 执行结果</p>
                <p className="mt-1 text-sm">
                  <span className="text-rose-600 dark:text-rose-400 font-medium">拒绝</span>
                  <span className="mx-1.5 text-slate-300 dark:text-slate-600">/</span>
                  <span className={getBlockResultClass(inspectSummary.latestBlockResult)}>
                    {inspectSummary.latestBlockResult}
                  </span>
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400 dark:text-slate-500">波及规模</p>
                <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200 tabular-nums">
                  {inspectSummary.dstIpCount} 个目的 IP · {inspectSummary.dstPortCount} 个端口 ·{' '}
                  {inspectSummary.totalHits} 条记录
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400 dark:text-slate-500">最近命中时间</p>
                <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200 tabular-nums">
                  {inspectSummary.latestTime}
                </p>
              </div>
            </div>

            {correlatedIps?.has(inspectSrcIp) && onJumpCorrelatedIp && (
              <div className="px-4 py-2.5 rounded-xl bg-violet-50/75 dark:bg-violet-500/10 border border-violet-200/80 dark:border-violet-500/25 flex items-center justify-between gap-3 text-xs">
                <span className="text-violet-900 dark:text-violet-200">
                  关联提示：源 IP <strong className="font-mono">{inspectSrcIp}</strong> 同时触发了漏洞利用告警
                </span>
                <button
                  type="button"
                  onClick={() => {
                    const targetIp = inspectSrcIp;
                    setInspectSrcIp(null);
                    onJumpCorrelatedIp(targetIp);
                  }}
                  className="inline-flex items-center gap-1 font-medium text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap shrink-0"
                >
                  <Link2 className="w-3.5 h-3.5 shrink-0" />
                  <span>前往漏洞利用研判 →</span>
                </button>
              </div>
            )}

            {/* 已生效封禁策略回显 */}
            {inspectSummary.status === 'banned' && inspectBanRule && (
              <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    已下发封禁规则（自定义规则）
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setInspectSrcIp(null);
                      setPendingRuleLibraryTab('custom');
                      onNavigate('objects', 'detection-rules');
                    }}
                    className="text-xs text-violet-600 dark:text-violet-400 hover:underline"
                  >
                    编辑自定义规则 →
                  </button>
                </div>
                <div className="flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <p className="font-mono text-slate-800 dark:text-slate-200">
                      封禁源 IP {inspectBanRule.srcIp} · 动作：拒绝（BLOCK）
                    </p>
                    <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                      规则 ID：{inspectBanRule.id} · 下发于 {inspectBanRule.createdAt}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => deleteCustomRule(inspectBanRule.id)}
                    className="text-xs text-rose-600 dark:text-rose-400 hover:underline shrink-0"
                  >
                    解除封禁
                  </button>
                </div>
              </div>
            )}

            {/* 双维度按需分页子列表 */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/75 dark:border-white/[0.08]">
                <div className="flex items-center gap-5">
                  <button
                    type="button"
                    onClick={() => setDrawerTab('targets')}
                    className={`relative pb-2 text-xs transition-colors inline-flex items-center gap-1.5 ${
                      drawerTab === 'targets'
                        ? 'text-violet-700 dark:text-violet-300 font-semibold'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    <span>被扫目的 IP 汇总</span>
                    <span className="font-mono text-[11px]">{inspectTargetRows.length}</span>
                    {drawerTab === 'targets' && (
                      <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setDrawerTab('logs')}
                    className={`relative pb-2 text-xs transition-colors inline-flex items-center gap-1.5 ${
                      drawerTab === 'logs'
                        ? 'text-violet-700 dark:text-violet-300 font-semibold'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    <span>原始扫描日志明细</span>
                    <span className="font-mono text-[11px]">{filteredDrawerLogs.length}</span>
                    {drawerTab === 'logs' && (
                      <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400" />
                    )}
                  </button>
                </div>
                <span className="text-[11px] text-slate-400 pb-2">按需分页拉取</span>
              </div>

              {drawerTab === 'targets' ? (
                <div className="space-y-3">
                  <AegisInput
                    prefixIcon={<Search className="w-3.5 h-3.5" />}
                    placeholder="检索被扫目的 IP..."
                    value={drawerDstSearch}
                    onChange={(e) => {
                      setDrawerDstSearch(e.target.value);
                      setDrawerTargetsPage(1);
                    }}
                  />

                  {paginatedDrawerTargets.length === 0 ? (
                    <p className="py-6 text-center text-xs text-slate-400">
                      未找到匹配的目的 IP
                    </p>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                      {paginatedDrawerTargets.map((row) => (
                        <div
                          key={row.dstIp}
                          className="px-3.5 py-2.5 bg-white dark:bg-transparent hover:bg-slate-50/80 dark:hover:bg-white/[0.03] flex items-center justify-between gap-3 transition-colors"
                        >
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-white tabular-nums">
                                {row.dstIp}
                              </span>
                              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                                命中 {row.hitCount} 次
                              </span>
                            </div>
                            <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              端口：{row.samplePorts.join(', ')}
                              {row.portCount > row.samplePorts.length
                                ? ` 等 ${row.portCount} 个`
                                : ''}
                              {' · '}最近 {row.latestTime.slice(5)}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setDrawerLogFilterDstIp(row.dstIp);
                              setDrawerLogsPage(1);
                              setDrawerTab('logs');
                            }}
                            className="text-xs text-violet-600 dark:text-violet-400 hover:underline shrink-0 whitespace-nowrap"
                          >
                            看明细 →
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  {inspectTargetRows.length > drawerTargetsPageSize && (
                    <AegisPagination
                      variant="minimal"
                      currentPage={safeDrawerTargetsPage}
                      totalPages={drawerTargetsTotalPages}
                      totalItems={inspectTargetRows.length}
                      pageSize={drawerTargetsPageSize}
                      onPageChange={setDrawerTargetsPage}
                    />
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  {drawerLogFilterDstIp && (
                    <div className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-violet-50/70 dark:bg-violet-500/10 border border-violet-200/70 dark:border-violet-500/25 text-xs text-violet-800 dark:text-violet-200">
                      <span>
                        已限定目的 IP：<strong className="font-mono">{drawerLogFilterDstIp}</strong>
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerLogFilterDstIp(null);
                          setDrawerLogsPage(1);
                        }}
                        className="inline-flex items-center gap-1 hover:underline"
                      >
                        <X className="w-3 h-3" />
                        <span>查看全部</span>
                      </button>
                    </div>
                  )}

                  <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                    {paginatedDrawerLogs.map((log) => {
                      const result = resolveBlockResult(log, engineConfig.globalBlockEnabled);
                      return (
                        <div
                          key={log.id}
                          className="px-3.5 py-2.5 bg-white dark:bg-transparent space-y-1 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                              目的 {log.dstIp}:{log.dstPort}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                              {log.timestamp.slice(5)}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="text-slate-500 dark:text-slate-400">
                              {log.ruleName} · 源端口 {log.srcPort}
                            </span>
                            <span className="whitespace-nowrap">
                              <span className="text-rose-600 dark:text-rose-400 font-medium">
                                拒绝
                              </span>
                              <span className="mx-1 text-slate-300 dark:text-slate-700">/</span>
                              <span className={getBlockResultClass(result)}>{result}</span>
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {filteredDrawerLogs.length > drawerLogsPageSize && (
                    <AegisPagination
                      variant="minimal"
                      currentPage={safeDrawerLogsPage}
                      totalPages={drawerLogsTotalPages}
                      totalItems={filteredDrawerLogs.length}
                      pageSize={drawerLogsPageSize}
                      onPageChange={setDrawerLogsPage}
                    />
                  )}
                </div>
              )}
            </div>

            {/* 历史处置痕迹 */}
            {inspectHistoryForIp && inspectHistoryForIp.operationTags.length > 0 && (
              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-500 dark:text-slate-400">
                    历史处置痕迹
                  </span>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    首次 {inspectHistoryForIp.firstHitAt.slice(5)}
                  </span>
                </div>
                <div className="space-y-1">
                  {inspectHistoryForIp.operationTags.map((tag, idx) => (
                    <p
                      key={`${tag}-${idx}`}
                      className="text-xs text-slate-600 dark:text-slate-300 flex items-start gap-1.5"
                    >
                      <span className="text-slate-400 select-none">·</span>
                      <span>{tag}</span>
                    </p>
                  ))}
                </div>
              </div>
            )}

            {/* 底部结构化处置操作区（不含隔离受害主机） */}
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] p-4 space-y-3">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                告警处置操作
              </p>
              <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07]">
                <div className="py-2.5 first:pt-0 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      封禁源 IP（Drop）
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      下发自定义封禁策略阻断该扫描源流量（需在引擎配置开启全局阻断）
                    </p>
                  </div>
                  <AegisButton
                    variant="danger"
                    leftIcon={<Ban className="w-3.5 h-3.5" />}
                    disabled={
                      inspectSummary.status === 'banned' ||
                      inspectSummary.status === 'whitelisted'
                    }
                    onClick={() => banSourceIp(inspectSrcIp)}
                  >
                    {inspectSummary.status === 'banned' ? '已封禁' : '封禁源 IP'}
                  </AegisButton>
                </div>

                <div className="py-2.5 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      加入防扫描白名单
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      确认为内部漏扫器或可信探针，加入全局白名单停止后续扫描告警
                    </p>
                  </div>
                  <AegisButton
                    variant="default"
                    leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                    disabled={inspectSummary.status === 'whitelisted'}
                    onClick={() =>
                      addWhitelistIp(inspectSrcIp, '扫描详情抽屉加白', '监控加白')
                    }
                  >
                    {inspectSummary.status === 'whitelisted' ? '已加白' : '加入白名单'}
                  </AegisButton>
                </div>

                <div className="py-2.5 last:pb-0 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      忽略当前告警
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      将该源 IP 当前时段扫描记录标记为已忽略，后续复发自动恢复未处理
                    </p>
                  </div>
                  <AegisButton
                    variant="default"
                    disabled={inspectSummary.status === 'ignored'}
                    onClick={() => ignoreScanBySrcIp(inspectSrcIp)}
                  >
                    {inspectSummary.status === 'ignored' ? '已忽略' : '忽略告警'}
                  </AegisButton>
                </div>
              </div>
            </div>
          </div>
        )}
      </AegisDrawer>

      {/* 防扫描白名单管理抽屉 */}
      <AegisDrawer
        open={whitelistDrawerOpen}
        onClose={() => setWhitelistDrawerOpen(false)}
        size="md"
        title={`防扫描白名单（${whitelist.length}）`}
        subtitle="命中白名单的源 IP 将全局停止扫描检测与阻断，防止误伤内部漏扫器与拨测探针"
      >
        <div className="space-y-4">
          <div className="flex items-center gap-2.5">
            <div className="flex-1">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索白名单 IP、用途备注或操作人..."
                value={wlQuery}
                onChange={(e) => setWlQuery(e.target.value)}
              />
            </div>
            <AegisButton
              variant="primary"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={() => {
                setShowAddWlForm((prev) => !prev);
                setNewWlError('');
              }}
            >
              添加 IP
            </AegisButton>
          </div>

          {showAddWlForm && (
            <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/30 bg-violet-50/40 dark:bg-violet-500/[0.06] p-4 space-y-3">
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold text-slate-900 dark:text-white">
                  新增防扫描白名单 IP
                </p>
                <button
                  type="button"
                  onClick={() => setShowAddWlForm(false)}
                  className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <AegisInput
                label="源 IPv4 地址"
                required
                placeholder="例如：10.60.66.10"
                value={newWlIp}
                status={newWlError ? 'error' : 'default'}
                helperText={newWlError || undefined}
                onChange={(e) => {
                  setNewWlIp(e.target.value);
                  if (newWlError) setNewWlError('');
                }}
              />
              <AegisInput
                label="用途与备注"
                placeholder="例如：内部漏扫节点 / 监控拨测服务器"
                value={newWlNote}
                onChange={(e) => setNewWlNote(e.target.value)}
              />
              <div className="flex items-center justify-end gap-2 pt-1">
                <AegisButton variant="default" onClick={() => setShowAddWlForm(false)}>
                  取消
                </AegisButton>
                <AegisButton variant="primary" onClick={handleAddWhitelistSubmit}>
                  确认加入白名单
                </AegisButton>
              </div>
            </div>
          )}

          {filteredWhitelist.length === 0 ? (
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的白名单 IP"
              description="可将内部合规漏扫器或拨测探针加入全局防扫描白名单。"
              actionLabel="添加白名单 IP"
              onAction={() => setShowAddWlForm(true)}
            />
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
              {filteredWhitelist.map((entry) => {
                const isConfirming = confirmRemoveWlId === entry.id;
                return (
                  <div
                    key={entry.id}
                    className="p-3.5 bg-white dark:bg-transparent space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[13px] font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                        {entry.ip}
                      </span>

                      {isConfirming ? (
                        <div className="flex items-center gap-2 text-xs">
                          <button
                            type="button"
                            onClick={() => {
                              removeWhitelistIp(entry.id);
                              setConfirmRemoveWlId(null);
                            }}
                            className="font-medium text-rose-600 dark:text-rose-400 hover:underline"
                          >
                            确认移出
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRemoveWlId(null)}
                            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                          >
                            取消
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRemoveWlId(entry.id)}
                          className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>移出</span>
                        </button>
                      )}
                    </div>

                    <p className="text-xs text-slate-700 dark:text-slate-200">{entry.note}</p>
                    <p className="text-[11px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                      {entry.source} · {entry.operator} · {entry.addedAt}
                    </p>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </AegisDrawer>

      {/* 二期需求确认弹窗 */}
      <ScanPhase2SpecModal
        open={specModalOpen}
        onClose={() => setSpecModalOpen(false)}
      />
    </div>
  );
}
