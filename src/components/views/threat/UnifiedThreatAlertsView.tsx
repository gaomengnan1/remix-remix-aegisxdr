import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Ban,
  Check,
  Layers,
  CheckCircle2,
  Copy,
  Eye,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ScanDispositionStatus,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import {
  ExploitAlertRecord,
  getSourceHostAgentMeta,
  NDR_TRAFFIC_TREND_BUCKETS,
  ScanRealtimeLog,
  SourceHostAgentMeta,
} from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisTableRowAction,
  AegisTabs,
} from '../../ui';
import { PageHeader } from '../../common/SecurityPrimitives';
import { TrafficTrendChart, TrafficTrendQueryDays } from '../TrafficTrendChart';
import {
  ExploitAlertDetailDrawer,
  ExploitAlertGroup,
  ExploitLinkageModal,
} from './ExploitAlertDetailDrawer';
import { ScanAlertDetailDrawer, ScanDispositionModal } from './ScanAlertDetailDrawer';
import { ScanWhitelistDrawer } from './ScanWhitelistDrawer';
import {
  clearThreatAlertRowFocus,
  clearThreatAlertTimeRange,
  peekThreatAlertRowFocus,
  peekThreatAlertTimeRange,
} from '../../../utils/threatAlertIntent';

interface UnifiedThreatAlertsViewProps {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

type AlertKind = 'exploit' | 'scan';
type TimeRangeKey = 'today' | '24h' | '7d' | '30d';
type StatusTone = 'pending' | 'done' | 'ignored';
type ActionFilterKey = 'all' | 'BLOCK' | 'ALERT';
type AgentFilterKey = 'all' | 'installed' | 'uninstalled';

interface UnifiedAlertRow {
  id: string;
  kind: AlertKind;
  name: string;
  subMeta: string;
  hitCount: number;
  latestTime: string;
  srcIp: string;
  srcPort: number;
  srcMeta: SourceHostAgentMeta;
  primaryDst: string;
  dstSubtext: string;
  dstSearchText: string;
  ruleAction: 'BLOCK' | 'ALERT' | 'PASS';
  actionText: string;
  blockResult: string;
  statusLabel: string;
  statusTone: StatusTone;
  exploitGroupKey?: string;
  exploitAlertIds?: string[];
  latestExploitAlert?: ExploitAlertRecord;
  scanSrcIp?: string;
}

const KIND_META: Record<AlertKind, { label: string; textClass: string }> = {
  exploit: {
    label: '漏洞利用',
    textClass: 'text-violet-600 dark:text-violet-400',
  },
  scan: {
    label: '扫描探测',
    textClass: 'text-sky-600 dark:text-sky-400',
  },
};

const ACTION_CN: Record<'BLOCK' | 'ALERT' | 'PASS', string> = {
  BLOCK: '拒绝',
  ALERT: '告警',
  PASS: '允许',
};

const ANCHOR_DATE = '2026-11-26';
const ANCHOR_MS = new Date('2026-11-26T14:30:00').getTime();

function parseLogTimeMs(ts: string): number {
  const normalized = ts.includes('T') ? ts : ts.replace(' ', 'T');
  const parsed = new Date(normalized).getTime();
  return Number.isNaN(parsed) ? ANCHOR_MS : parsed;
}

function isWithinTimeRange(timestamp: string, range: TimeRangeKey): boolean {
  const nowDay = new Date().toISOString().slice(0, 10);
  if (range === 'today') {
    return timestamp.startsWith(ANCHOR_DATE) || timestamp.startsWith(nowDay);
  }
  const tsMs = parseLogTimeMs(timestamp);
  if (tsMs >= ANCHOR_MS) return true;
  const diffHours = (ANCHOR_MS - tsMs) / (1000 * 60 * 60);
  if (range === '24h') return diffHours <= 24;
  if (range === '7d') return diffHours <= 24 * 7;
  return diffHours <= 24 * 30;
}

function splitTimestamp(ts: string): { date: string; time: string } {
  const parts = ts.trim().split(/\s+/);
  if (parts.length >= 2) {
    return { date: parts[0], time: parts[1] };
  }
  return { date: '', time: ts };
}

function deriveExploitStatus(
  records: ExploitAlertRecord[],
  hasConvergedPort: boolean
): {
  label: string;
  tone: StatusTone;
} {
  const banned = records.some((r) => r.banned);
  const isolated = records.some((r) => r.isolated);
  if (banned && isolated) {
    return { label: hasConvergedPort ? '已封禁 / 已收敛' : '已封禁 / 已隔离', tone: 'done' };
  }
  if (banned && hasConvergedPort) return { label: '已封禁 / 已收敛', tone: 'done' };
  if (banned) return { label: '已封禁', tone: 'done' };
  if (hasConvergedPort) return { label: '已收敛', tone: 'done' };
  if (isolated) return { label: '已隔离', tone: 'done' };
  if (records.some((r) => r.status === 'pending')) return { label: '待处置', tone: 'pending' };
  if (records.some((r) => r.status === 'handled')) return { label: '已处置', tone: 'done' };
  return { label: '已忽略', tone: 'ignored' };
}

function dispositionActionLabel(tone: StatusTone): string {
  if (tone === 'pending') return '联动处置';
  if (tone === 'done') return '补充处置';
  return '重新处置';
}

function deriveScanStatus(status: ScanDispositionStatus): {
  label: string;
  tone: StatusTone;
} {
  if (status === 'banned') return { label: '已封禁', tone: 'done' };
  if (status === 'whitelisted') return { label: '已加白', tone: 'done' };
  if (status === 'pending') return { label: '待处置', tone: 'pending' };
  return { label: '已忽略', tone: 'ignored' };
}

export function UnifiedThreatAlertsView({ onNavigate }: UnifiedThreatAlertsViewProps) {
  const {
    exploitAlerts,
    scanLogs,
    whitelist,
    convergedPorts,
    getIpScanStatus,
  } = useThreatEngine();

  const openingRow = peekThreatAlertRowFocus();
  const [timeRange, setTimeRange] = useState<TimeRangeKey>(
    () => peekThreatAlertTimeRange() ?? '7d'
  );
  const [focusIps, setFocusIps] = useState(openingRow);
  const [keyword, setKeyword] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | AlertKind>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | StatusTone>('all');
  const [agentFilter, setAgentFilter] = useState<AgentFilterKey>('all');
  const [onlyConvergeable, setOnlyConvergeable] = useState(false);
  const [actionFilter, setActionFilter] = useState<ActionFilterKey>('all');
  const [sortKey, setSortKey] = useState<string>('');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      clearThreatAlertTimeRange();
      clearThreatAlertRowFocus();
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);

  // Detail drawers & disposition modals state
  const [inspectExploitGroupKey, setInspectExploitGroupKey] = useState<string | null>(null);
  const [inspectScanSrcIp, setInspectScanSrcIp] = useState<string | null>(null);
  const [linkageTarget, setLinkageTarget] = useState<{
    alertId: string;
    alertIds: string[];
  } | null>(null);
  const [scanDispositionSrcIp, setScanDispositionSrcIp] = useState<string | null>(null);
  const [whitelistDrawerOpen, setWhitelistDrawerOpen] = useState(false);
  const [trafficTrendOpen, setTrafficTrendOpen] = useState(false);
  const [trendDays, setTrendDays] = useState<TrafficTrendQueryDays>(7);

  const handleOpenTrafficTrend = () => {
    const mappedDays: TrafficTrendQueryDays =
      timeRange === '30d' ? 30 : timeRange === '7d' ? 7 : 1;
    setTrendDays(mappedDays);
    setTrafficTrendOpen(true);
  };

  const convergedKeySet = useMemo(
    () => new Set(convergedPorts.map((p) => `${p.ip}:${p.port}`)),
    [convergedPorts]
  );

  const timeFilteredExploitAlerts = useMemo(
    () => exploitAlerts.filter((a) => isWithinTimeRange(a.timestamp, timeRange)),
    [exploitAlerts, timeRange]
  );

  const timeFilteredScanLogs = useMemo(
    () => scanLogs.filter((l) => isWithinTimeRange(l.timestamp, timeRange)),
    [scanLogs, timeRange]
  );

  const exploitGroupMap = useMemo(() => {
    const map = new Map<string, ExploitAlertGroup>();
    const grouped = new Map<string, ExploitAlertRecord[]>();
    timeFilteredExploitAlerts.forEach((alert) => {
      const key = `${alert.vulnName}::${alert.srcIp}`;
      const list = grouped.get(key) || [];
      list.push(alert);
      grouped.set(key, list);
    });

    grouped.forEach((list, groupKey) => {
      const records = [...list].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latestAlert = records[0];
      const dstTargets = Array.from(new Set(records.map((r) => `${r.dstIp}:${r.dstPort}`)));
      const banned = records.some((r) => r.banned);
      const isolated = records.some((r) => r.isolated);
      const status: ExploitAlertRecord['status'] =
        banned || isolated
          ? 'handled'
          : records.some((r) => r.status === 'pending')
          ? 'pending'
          : records.some((r) => r.status === 'handled')
          ? 'handled'
          : 'ignored';

      map.set(groupKey, {
        groupKey,
        vulnName: latestAlert.vulnName,
        srcIp: latestAlert.srcIp,
        records,
        latestAlert,
        hitCount: records.length,
        alertIds: records.map((r) => r.id),
        dstTargets,
        status,
        banned,
        isolated,
      });
    });

    return map;
  }, [timeFilteredExploitAlerts]);

  const unifiedRows = useMemo<UnifiedAlertRow[]>(() => {
    const exploitRows: UnifiedAlertRow[] = [];
    exploitGroupMap.forEach((group) => {
      const latest = group.latestAlert;
      // Agent 端口收敛作用于源主机 IP:端口
      const hasConverged = group.records.some((r) =>
        convergedKeySet.has(`${r.srcIp}:${r.srcPort}`)
      );
      const status = deriveExploitStatus(group.records, hasConverged);
      const srcMeta = getSourceHostAgentMeta(latest.srcIp);
      const primaryDst = group.dstTargets[0] ?? `${latest.dstIp}:${latest.dstPort}`;
      const dstSubtext =
        group.dstTargets.length > 1
          ? `波及 ${group.dstTargets.length} 个目标`
          : latest.dstHost;

      exploitRows.push({
        id: `exploit-${group.groupKey}`,
        kind: 'exploit',
        name: latest.vulnName,
        subMeta: latest.cve || latest.ruleId,
        hitCount: group.hitCount,
        latestTime: latest.timestamp,
        srcIp: latest.srcIp,
        srcPort: latest.srcPort,
        srcMeta,
        primaryDst,
        dstSubtext,
        dstSearchText: `${group.dstTargets.join(' ')} ${latest.dstHost}`,
        ruleAction: latest.ruleAction,
        actionText: ACTION_CN[latest.ruleAction],
        blockResult: latest.blockResult,
        statusLabel: status.label,
        statusTone: status.tone,
        exploitGroupKey: group.groupKey,
        exploitAlertIds: group.alertIds,
        latestExploitAlert: latest,
      });
    });

    const scanMap = new Map<string, ScanRealtimeLog[]>();
    timeFilteredScanLogs.forEach((log) => {
      const list = scanMap.get(log.srcIp) || [];
      list.push(log);
      scanMap.set(log.srcIp, list);
    });

    const scanRows: UnifiedAlertRow[] = [];
    scanMap.forEach((logs, srcIp) => {
      const sorted = [...logs].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latest = sorted[0];
      const status = deriveScanStatus(getIpScanStatus(srcIp));
      const srcMeta = getSourceHostAgentMeta(srcIp);
      const dstIps = Array.from(new Set(sorted.map((l) => l.dstIp)));
      const dstPorts = Array.from(new Set(sorted.map((l) => l.dstPort)));
      const primaryDst = `${latest.dstIp}:${latest.dstPort}`;
      const dstSubtext =
        dstIps.length > 1
          ? `波及 ${dstIps.length} 主机 · ${dstPorts.length} 端口`
          : `探测 ${dstPorts.length} 个端口`;

      scanRows.push({
        id: `scan-${srcIp}`,
        kind: 'scan',
        name: latest.ruleName,
        subMeta: `${dstIps.length > 1 ? '水平探测' : '垂直探测'} · ${dstPorts.length} 端口`,
        hitCount: sorted.length,
        latestTime: latest.timestamp,
        srcIp,
        srcPort: latest.srcPort,
        srcMeta,
        primaryDst,
        dstSubtext,
        dstSearchText: `${dstIps.join(' ')} ${dstPorts.join(' ')}`,
        ruleAction: latest.action,
        actionText: ACTION_CN[latest.action],
        blockResult: latest.blockResult,
        statusLabel: status.label,
        statusTone: status.tone,
        scanSrcIp: srcIp,
      });
    });

    const weight = (tone: StatusTone) => (tone === 'pending' ? 0 : tone === 'done' ? 1 : 2);

    return [...exploitRows, ...scanRows].sort((a, b) => {
      const diff = weight(a.statusTone) - weight(b.statusTone);
      if (diff !== 0) return diff;
      return b.latestTime > a.latestTime ? 1 : -1;
    });
  }, [exploitGroupMap, timeFilteredScanLogs, getIpScanStatus, convergedKeySet]);

  const matchesShared = (row: UnifiedAlertRow, q: string, includeConverge: boolean) => {
    if (actionFilter !== 'all' && row.ruleAction !== actionFilter) return false;
    if (agentFilter === 'installed' && !row.srcMeta.hasAgent) return false;
    if (agentFilter === 'uninstalled' && row.srcMeta.hasAgent) return false;
    if (includeConverge && onlyConvergeable && !(row.kind === 'exploit' && row.srcMeta.hasAgent)) {
      return false;
    }
    if (
      q &&
      !`${row.name} ${row.subMeta} ${row.srcIp}:${row.srcPort} ${row.srcMeta.host} ${row.dstSearchText} ${KIND_META[row.kind].label} ${row.statusLabel}`
        .toLowerCase()
        .includes(q)
    ) {
      return false;
    }
    return true;
  };

  const facetCounts = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const forType = unifiedRows.filter(
      (row) =>
        (statusFilter === 'all' || row.statusTone === statusFilter) && matchesShared(row, q, true)
    );
    const forAgent = unifiedRows.filter(
      (row) =>
        matchesShared(row, q, false) &&
        (typeFilter === 'all' || row.kind === typeFilter) &&
        (statusFilter === 'all' || row.statusTone === statusFilter) &&
        row.kind === 'exploit' &&
        row.srcMeta.hasAgent
    );
    return {
      pending: unifiedRows.filter((row) => row.statusTone === 'pending').length,
      done: unifiedRows.filter((row) => row.statusTone === 'done').length,
      ignored: unifiedRows.filter((row) => row.statusTone === 'ignored').length,
      exploit: forType.filter((row) => row.kind === 'exploit').length,
      scan: forType.filter((row) => row.kind === 'scan').length,
      agentCapable: forAgent.length,
    };
  }, [
    unifiedRows,
    keyword,
    typeFilter,
    statusFilter,
    actionFilter,
    agentFilter,
    onlyConvergeable,
  ]);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const list = unifiedRows.filter((row) => {
      if (typeFilter !== 'all' && row.kind !== typeFilter) return false;
      if (statusFilter !== 'all' && row.statusTone !== statusFilter) return false;
      return matchesShared(row, q, true);
    });

    const weight = (tone: StatusTone) => (tone === 'pending' ? 0 : tone === 'done' ? 1 : 2);

    return [...list].sort((a, b) => {
      if (statusFilter === 'all') {
        const toneDiff = weight(a.statusTone) - weight(b.statusTone);
        if (toneDiff !== 0) return toneDiff;
      }
      if (!sortKey) {
        return parseLogTimeMs(b.latestTime) - parseLogTimeMs(a.latestTime);
      }
      let cmp = 0;
      if (sortKey === 'hitCount') {
        cmp = a.hitCount - b.hitCount;
      } else if (sortKey === 'latestTime') {
        cmp = parseLogTimeMs(a.latestTime) - parseLogTimeMs(b.latestTime);
      }
      return sortOrder === 'asc' ? cmp : -cmp;
    });
  }, [
    unifiedRows,
    keyword,
    typeFilter,
    statusFilter,
    actionFilter,
    agentFilter,
    onlyConvergeable,
    sortKey,
    sortOrder,
  ]);

  const focusedRowId = useMemo(() => {
    if (!focusIps) return null;
    const exact = filteredRows.find((row) => row.id === focusIps.alertRowId);
    if (exact) return exact.id;
    const { srcIp, dstIp } = focusIps;
    const hit =
      filteredRows.find((row) => row.srcIp === srcIp && row.dstSearchText.includes(dstIp)) ??
      filteredRows.find((row) => row.srcIp === srcIp);
    return hit?.id ?? null;
  }, [filteredRows, focusIps]);

  const hasActiveFilter =
    keyword.trim().length > 0 ||
    typeFilter !== 'all' ||
    agentFilter !== 'all' ||
    onlyConvergeable ||
    actionFilter !== 'all';

  const resetFilters = () => {
    setKeyword('');
    setTypeFilter('all');
    setAgentFilter('all');
    setOnlyConvergeable(false);
    setActionFilter('all');
    setSortKey('');
    setFocusIps(null);
    setPage(1);
  };

  const handleSort = (key: string) => {
    if (sortKey === key) {
      if (sortOrder === 'desc') {
        setSortOrder('asc');
      } else {
        setSortKey('');
        setSortOrder('desc');
      }
    } else {
      setSortKey(key);
      setSortOrder('desc');
    }
  };

  const handleCopyText = (e: React.MouseEvent, text: string, key: string) => {
    e.stopPropagation();
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  };

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    setPage(1);
  }, [timeRange, keyword, typeFilter, statusFilter, agentFilter, onlyConvergeable, actionFilter, pageSize]);

  useEffect(() => {
    if (!focusedRowId) return;
    const index = filteredRows.findIndex((row) => row.id === focusedRowId);
    if (index < 0) return;
    setPage(Math.floor(index / pageSize) + 1);
  }, [focusedRowId, filteredRows, pageSize]);

  useEffect(() => {
    if (!focusedRowId) return;
    const timer = window.setTimeout(() => {
      const el = document.querySelector(
        `tr[data-row-key="${CSS.escape(focusedRowId)}"]`,
      );
      el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }, 60);
    return () => window.clearTimeout(timer);
  }, [focusedRowId, safePage]);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, safePage, pageSize]);

  const inspectedExploitGroup = useMemo(() => {
    if (!inspectExploitGroupKey) return null;
    return exploitGroupMap.get(inspectExploitGroupKey) || null;
  }, [inspectExploitGroupKey, exploitGroupMap]);

  const liveLinkageAlert = useMemo(() => {
    if (!linkageTarget) return null;
    return exploitAlerts.find((a) => a.id === linkageTarget.alertId) || null;
  }, [linkageTarget, exploitAlerts]);

  const handleOpenDetail = (row: UnifiedAlertRow) => {
    if (row.kind === 'exploit' && row.exploitGroupKey) {
      setInspectScanSrcIp(null);
      setInspectExploitGroupKey(row.exploitGroupKey);
      return;
    }
    if (row.kind === 'scan' && row.scanSrcIp) {
      setInspectExploitGroupKey(null);
      setInspectScanSrcIp(row.scanSrcIp);
    }
  };

  const columns = useMemo<AegisTableColumn<UnifiedAlertRow>[]>(
    () => [
      {
        key: 'name',
        header: '告警名称 / 分类',
        widthClass: 'min-w-[210px]',
        render: (row) => {
          const kind = KIND_META[row.kind];
          return (
            <div className="min-w-0">
              <p
                title={row.name}
                className="text-[13px] font-semibold text-slate-900 dark:text-white truncate max-w-[230px] leading-5"
              >
                {row.name}
              </p>
              <div className="mt-0.5 flex items-center gap-1.5 text-[11px] leading-4 whitespace-nowrap">
                <span className={`font-medium ${kind.textClass}`}>{kind.label}</span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="font-mono text-slate-400 dark:text-slate-500 truncate max-w-[150px]">
                  {row.subMeta}
                </span>
              </div>
            </div>
          );
        },
      },
      {
        key: 'srcIp',
        header: '攻击源 IP',
        widthClass: 'w-[162px]',
        render: (row) => {
          const copyId = `src-${row.id}`;
          const isCopied = copiedKey === copyId;
          return (
            <div className="min-w-0 whitespace-nowrap group/ip">
              <div className="flex items-center gap-1.5 leading-5">
                <span className="font-mono text-[12.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                  {row.srcIp}
                </span>
                <button
                  type="button"
                  aria-label={`复制源 IP ${row.srcIp}`}
                  onClick={(e) => handleCopyText(e, row.srcIp, copyId)}
                  className={`p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-opacity ${
                    isCopied
                      ? 'opacity-100 text-emerald-600 dark:text-emerald-400'
                      : 'opacity-0 group-hover/ip:opacity-100 focus-visible:opacity-100'
                  }`}
                >
                  {isCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                </button>
              </div>
              <div className="mt-0.5 flex items-center gap-1.5 text-[11px] leading-4">
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    row.srcMeta.hasAgent
                      ? 'bg-emerald-500'
                      : 'bg-slate-300 dark:bg-slate-600'
                  }`}
                />
                <span
                  className={
                    row.srcMeta.hasAgent
                      ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                      : 'text-slate-400 dark:text-slate-500'
                  }
                >
                  {row.srcMeta.hasAgent ? 'Agent 在线' : '未装 Agent'}
                </span>
                <span className="font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                  :{row.srcPort}
                </span>
              </div>
            </div>
          );
        },
      },
      {
        key: 'dst',
        header: '受害目的',
        widthClass: 'w-[164px]',
        render: (row) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="font-mono text-[12px] font-medium text-slate-800 dark:text-slate-200 tabular-nums leading-5">
              {row.primaryDst}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[158px] leading-4">
              {row.dstSubtext}
            </div>
          </div>
        ),
      },
      {
        key: 'hitCount',
        header: '命中',
        align: 'right',
        sortable: true,
        widthClass: 'w-[72px]',
        render: (row) => (
          <div className="whitespace-nowrap">
            <div className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums leading-5">
              {row.hitCount}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
              次
            </div>
          </div>
        ),
      },
      {
        key: 'latestTime',
        header: '最近发生',
        sortable: true,
        widthClass: 'w-[106px]',
        render: (row) => {
          const { date, time } = splitTimestamp(row.latestTime);
          return (
            <div className="whitespace-nowrap font-mono tabular-nums">
              <div className="text-[12px] font-medium text-slate-800 dark:text-slate-200 leading-5">
                {time}
              </div>
              {date && (
                <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                  {date}
                </div>
              )}
            </div>
          );
        },
      },
      {
        key: 'action',
        header: '动作 / 结果',
        widthClass: 'w-[96px]',
        render: (row) => {
          const actionColor =
            row.ruleAction === 'BLOCK'
              ? 'text-rose-600 dark:text-rose-400'
              : row.ruleAction === 'ALERT'
              ? 'text-amber-600 dark:text-amber-400'
              : 'text-slate-600 dark:text-slate-300';
          return (
            <div className="whitespace-nowrap">
              <div className={`text-[12px] font-semibold leading-5 ${actionColor}`}>
                {row.actionText}
              </div>
              <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                {row.blockResult}
              </div>
            </div>
          );
        },
      },
      {
        key: 'status',
        header: '处置状态',
        widthClass: 'w-[132px]',
        render: (row) => {
          const bucket =
            row.statusTone === 'pending' ? '待处置' : row.statusTone === 'done' ? '已处置' : '已忽略';
          const detail = row.statusLabel !== bucket ? row.statusLabel : '';
          const badgeClass =
            row.statusTone === 'pending'
              ? 'bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40'
              : row.statusTone === 'done'
              ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/12 dark:text-emerald-300 dark:border-emerald-500/35'
              : 'bg-slate-100 text-slate-500 border-slate-200 dark:bg-white/[0.04] dark:text-slate-400 dark:border-white/[0.08]';
          return (
            <div className="min-w-0">
              <span
                className={`inline-flex items-center h-[20px] px-1.5 rounded-md border text-[11px] font-semibold leading-none whitespace-nowrap ${badgeClass}`}
              >
                {bucket}
              </span>
              {detail && (
                <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4 truncate">
                  {detail}
                </div>
              )}
            </div>
          );
        },
      },
    ],
    [copiedKey]
  );

  const getRowActions = (row: UnifiedAlertRow): AegisTableRowAction<UnifiedAlertRow>[] => {
    const actions: AegisTableRowAction<UnifiedAlertRow>[] = [];
    if (row.kind === 'exploit' && row.latestExploitAlert) {
      actions.push({
        id: 'linkage',
        label: dispositionActionLabel(row.statusTone),
        tone: row.statusTone === 'pending' ? 'primary' : 'default',
        icon: <ShieldAlert className="w-3 h-3" />,
        onClick: () =>
          setLinkageTarget({
            alertId: row.latestExploitAlert!.id,
            alertIds: row.exploitAlertIds?.length
              ? row.exploitAlertIds
              : [row.latestExploitAlert!.id],
          }),
      });
    } else if (row.scanSrcIp) {
      actions.push({
        id: 'disposition',
        label: dispositionActionLabel(row.statusTone),
        tone: row.statusTone === 'pending' ? 'primary' : 'default',
        icon: <ShieldAlert className="w-3 h-3" />,
        onClick: () => setScanDispositionSrcIp(row.scanSrcIp!),
      });
    }

    actions.push({
      id: 'detail',
      label: '详情',
      tone: 'default',
      icon: <Eye className="w-3 h-3" />,
      onClick: (r) => handleOpenDetail(r),
    });

    return actions;
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3.5">
      <PageHeader
        title="威胁告警"
        count={unifiedRows.length}
        subtitle="漏洞利用与水平/垂直扫描统一聚合监测 · 所有告警均在「联动处置」内先看研判建议再选动作闭环"
        actions={
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <AegisButton
              variant="default"
              size="default"
              leftIcon={<Activity className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />}
              onClick={handleOpenTrafficTrend}
            >
              流量趋势
            </AegisButton>
            <AegisTabs
              variant="segmented"
              size="compact"
              value={timeRange}
              onChange={(val) => setTimeRange(val as TimeRangeKey)}
              ariaLabel="告警时间范围"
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

      <section
        aria-label="威胁告警处置状态"
        className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
          {(
            [
              {
                id: 'all' as const,
                label: '全部',
                count: unifiedRows.length,
                icon: <Layers className="w-3.5 h-3.5 text-slate-500 shrink-0" />,
                activeClass: 'text-slate-900 dark:text-white font-semibold',
              },
              {
                id: 'pending' as const,
                label: '待处置',
                count: facetCounts.pending,
                icon: <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />,
                activeClass: 'text-amber-700 dark:text-amber-300 font-semibold',
              },
              {
                id: 'done' as const,
                label: '已处置',
                count: facetCounts.done,
                icon: <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />,
                activeClass: 'text-emerald-600 dark:text-emerald-400 font-semibold',
              },
              {
                id: 'ignored' as const,
                label: '已忽略',
                count: facetCounts.ignored,
                icon: <Ban className="w-3.5 h-3.5 text-slate-400 shrink-0" />,
                activeClass: 'text-slate-700 dark:text-slate-200 font-semibold',
              },
            ] as const
          ).map((item, index) => {
            const active = statusFilter === item.id;
            return (
              <React.Fragment key={item.id}>
                {index > 0 && (
                  <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
                    |
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setStatusFilter(item.id)}
                  className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                    active
                      ? item.activeClass
                      : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                  <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                    {item.count}
                  </strong>
                </button>
              </React.Fragment>
            );
          })}
        </div>
      </section>

      {/* 主工作区：筛选与列表 */}
      <div className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] px-3 py-2.5 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[220px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索告警名称、CVE、攻击源 IP、受害目的或主机名..."
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
              />
            </div>

            <div className="w-32 shrink-0">
              <AegisSelect
                variant="standard"
                value={agentFilter}
                active={agentFilter !== 'all'}
                onChange={(v) => setAgentFilter(v as AgentFilterKey)}
                options={[
                  { value: 'all', label: '全部源 Agent' },
                  { value: 'installed', label: '源已装 Agent' },
                  { value: 'uninstalled', label: '源未装 Agent' },
                ]}
              />
            </div>

            <div className="w-28 shrink-0">
              <AegisSelect
                variant="standard"
                value={actionFilter}
                active={actionFilter !== 'all'}
                onChange={(v) => setActionFilter(v as ActionFilterKey)}
                options={[
                  { value: 'all', label: '全部动作' },
                  { value: 'BLOCK', label: '拒绝' },
                  { value: 'ALERT', label: '告警' },
                ]}
              />
            </div>

            {typeFilter !== 'exploit' && (
              <button
                type="button"
                onClick={() => setWhitelistDrawerOpen(true)}
                className="inline-flex items-center gap-1.5 h-[31px] px-3 rounded-xl border border-emerald-300/80 dark:border-emerald-500/35 bg-emerald-50/75 dark:bg-emerald-500/[0.10] hover:bg-emerald-50 dark:hover:bg-emerald-500/[0.18] text-xs font-medium text-emerald-700 dark:text-emerald-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>防扫描白名单</span>
                <span className="font-mono tabular-nums text-[11px] opacity-85">
                  {whitelist.length}
                </span>
              </button>
            )}
          </div>

          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">
                告警分类
              </span>
              {(
                [
                  { id: 'exploit' as const, label: '漏洞利用', count: facetCounts.exploit },
                  { id: 'scan' as const, label: '扫描探测', count: facetCounts.scan },
                ] as const
              ).map((facet) => {
                const active = typeFilter === facet.id;
                return (
                  <button
                    key={facet.id}
                    type="button"
                    role="checkbox"
                    aria-checked={active}
                    onClick={() => setTypeFilter((prev) => (prev === facet.id ? 'all' : facet.id))}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-violet-50/90 dark:bg-violet-500/15 border-violet-300 dark:border-violet-500/40 text-violet-800 dark:text-violet-200 font-medium'
                        : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                    }`}
                  >
                    <span
                      className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                        active
                          ? 'bg-violet-600 border-violet-600 text-white'
                          : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                      }`}
                    >
                      {active && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                    </span>
                    <span>{facet.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active ? 'text-violet-600 dark:text-violet-300' : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {facet.count}
                    </span>
                  </button>
                );
              })}
              <button
                type="button"
                role="checkbox"
                aria-checked={onlyConvergeable}
                onClick={() => setOnlyConvergeable((prev) => !prev)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  onlyConvergeable
                    ? 'bg-violet-50/90 dark:bg-violet-500/15 border-violet-300 dark:border-violet-500/40 text-violet-800 dark:text-violet-200 font-medium'
                    : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                    onlyConvergeable
                      ? 'bg-violet-600 border-violet-600 text-white'
                      : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                  }`}
                >
                  {onlyConvergeable && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
                <span>可 Agent 收敛</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    onlyConvergeable ? 'text-violet-600 dark:text-violet-300' : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {facetCounts.agentCapable}
                </span>
              </button>
            </div>
            <div className="flex items-center gap-2 text-[11px] shrink-0">
              <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {hasActiveFilter
                  ? `命中 ${filteredRows.length}/${
                      statusFilter === 'all'
                        ? unifiedRows.length
                        : statusFilter === 'pending'
                        ? facetCounts.pending
                        : statusFilter === 'done'
                        ? facetCounts.done
                        : facetCounts.ignored
                    }`
                  : `共 ${filteredRows.length} 条`}
              </span>
              {hasActiveFilter && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="inline-flex items-center gap-1 font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3 shrink-0" />
                  <span>重置</span>
                </button>
              )}
            </div>
          </div>
        </div>

        {/* 磨砂表格 + 极光胶囊分页 */}
        {filteredRows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的威胁告警"
              description="当前时间范围、分类或关键词筛选未命中告警记录，可重置筛选后查看当前处置状态的列表。"
              actionLabel={hasActiveFilter ? '重置全部筛选' : undefined}
              onAction={hasActiveFilter ? resetFilters : undefined}
            />
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="flex min-h-0 flex-1 flex-col">
              <AegisTable
                variant="glass"
                fillHeight
                rowLines={2}
                columns={columns}
                data={pagedRows}
                rowKey={(r) => r.id}
                activeRowKey={focusedRowId}
                rowClassName={(row) =>
                  row.id === focusedRowId
                    ? 'bg-sky-500/20 dark:bg-sky-400/25 shadow-[inset_4px_0_0_#0284c7] ring-1 ring-inset ring-sky-500/50'
                    : ''
                }
                onRowClick={handleOpenDetail}
                sortKey={sortKey}
                sortOrder={sortOrder}
                onSort={handleSort}
                rowActions={getRowActions}
                className="[&_th]:px-3 [&_td]:px-3 [&_th:first-child]:pl-4 [&_td:first-child]:pl-4 [&_th:last-child]:pr-4 [&_td:last-child]:pr-4"
              />
            </div>

            <div className="shrink-0">
              <AegisPagination
                variant="capsule-bar"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={filteredRows.length}
                pageSize={pageSize}
                pageSizeOptions={[10, 20, 50]}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </div>
          </div>
        )}
      </div>

      {/* 漏洞利用详情抽屉（触发检测规则、源主机已收敛端口、自定义规则、载荷、轨迹） */}
      <ExploitAlertDetailDrawer
        group={inspectedExploitGroup}
        onClose={() => setInspectExploitGroupKey(null)}
        onOpenLinkage={(alert, ids) =>
          setLinkageTarget({
            alertId: alert.id,
            alertIds: ids && ids.length > 0 ? ids : [alert.id],
          })
        }
        onNavigate={onNavigate}
      />

      {/* 漏洞利用联动处置弹窗（源主机 Agent 端口收敛 / 封禁源 IP / 隔离受害主机 / 忽略告警） */}
      <ExploitLinkageModal
        alert={liveLinkageAlert}
        alertIds={linkageTarget?.alertIds}
        onClose={() => setLinkageTarget(null)}
        onNavigate={onNavigate}
      />

      {/* 扫描探测详情抽屉（封禁自定义规则、加白回显、目的汇总与原始日志） */}
      <ScanAlertDetailDrawer
        srcIp={inspectScanSrcIp}
        logs={timeFilteredScanLogs}
        onClose={() => setInspectScanSrcIp(null)}
        onOpenWhitelist={() => setWhitelistDrawerOpen(true)}
        onOpenDisposition={(ip) => setScanDispositionSrcIp(ip)}
        onNavigate={onNavigate}
      />

      {/* 扫描探测联动处置弹窗（按源 IP 聚合：封禁源 IP / 加入白名单） */}
      <ScanDispositionModal
        srcIp={scanDispositionSrcIp}
        logs={timeFilteredScanLogs}
        onClose={() => setScanDispositionSrcIp(null)}
      />

      {/* 防扫描白名单管理抽屉 */}
      <ScanWhitelistDrawer
        open={whitelistDrawerOpen}
        onClose={() => setWhitelistDrawerOpen(false)}
      />

      {/* 流量趋势分析弹框 */}
      <AegisModal
        open={trafficTrendOpen}
        onClose={() => setTrafficTrendOpen(false)}
        size="ultra"
        title="流量趋势"
        subtitle="全网旁路流量（MB）与告警、阻断双轴趋势"
      >
        <TrafficTrendChart
          embedded
          chartHeightClass="h-[280px]"
          trendList={NDR_TRAFFIC_TREND_BUCKETS[trendDays]}
          queryDays={trendDays}
          onQueryDaysChange={setTrendDays}
        />
      </AegisModal>
    </div>
  );
}
