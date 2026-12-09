import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  Radar,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Zap,
} from 'lucide-react';
import {
  ScanDispositionStatus,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import {
  ExploitAlertRecord,
  getSourceHostAgentMeta,
  ScanRealtimeLog,
  SourceHostAgentMeta,
} from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisTableRowAction,
  AegisTabs,
} from '../../ui';
import {
  ExploitAlertDetailDrawer,
  ExploitAlertGroup,
  ExploitLinkageModal,
} from './ExploitAlertDetailDrawer';
import { ScanAlertDetailDrawer, ScanDispositionModal } from './ScanAlertDetailDrawer';
import { ScanWhitelistDrawer } from './ScanWhitelistDrawer';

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
  if (records.some((r) => r.status === 'pending')) return { label: '未处理', tone: 'pending' };
  if (records.some((r) => r.status === 'handled')) return { label: '已处置', tone: 'done' };
  return { label: '已忽略', tone: 'ignored' };
}

function deriveScanStatus(
  status: ScanDispositionStatus,
  hasConvergedPort: boolean
): {
  label: string;
  tone: StatusTone;
} {
  if (status === 'banned' && hasConvergedPort) return { label: '已封禁 / 已收敛', tone: 'done' };
  if (status === 'banned') return { label: '已封禁', tone: 'done' };
  if (status === 'whitelisted') return { label: '已加白', tone: 'done' };
  if (hasConvergedPort) return { label: '已收敛', tone: 'done' };
  if (status === 'pending') return { label: '未处理', tone: 'pending' };
  return { label: '已忽略', tone: 'ignored' };
}

export function UnifiedThreatAlertsView({ onNavigate }: UnifiedThreatAlertsViewProps) {
  const {
    exploitAlerts,
    scanLogs,
    whitelist,
    convergedPorts,
    getIpScanStatus,
    ignoreExploitAlerts,
    ignoreScanBySrcIp,
  } = useThreatEngine();

  // 默认收起顶部 4 指标概览，保持首屏列表主次清晰（对齐攻击面与两高一弱）
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  const [timeRange, setTimeRange] = useState<TimeRangeKey>('7d');
  const [keyword, setKeyword] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | AlertKind>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | StatusTone>('all');
  const [agentFilter, setAgentFilter] = useState<AgentFilterKey>('all');
  const [actionFilter, setActionFilter] = useState<ActionFilterKey>('all');
  const [sortKey, setSortKey] = useState<string>('');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Detail drawers & disposition modals state
  const [inspectExploitGroupKey, setInspectExploitGroupKey] = useState<string | null>(null);
  const [inspectScanSrcIp, setInspectScanSrcIp] = useState<string | null>(null);
  const [linkageAlertId, setLinkageAlertId] = useState<string | null>(null);
  const [scanDispositionSrcIp, setScanDispositionSrcIp] = useState<string | null>(null);
  const [whitelistDrawerOpen, setWhitelistDrawerOpen] = useState(false);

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
      // Agent 端口收敛作用于源主机 IP:端口
      const hasConverged = sorted.some((l) => convergedKeySet.has(`${l.srcIp}:${l.srcPort}`));
      const status = deriveScanStatus(getIpScanStatus(srcIp), hasConverged);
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

  const kpiStats = useMemo(() => {
    const exploitRows = unifiedRows.filter((r) => r.kind === 'exploit');
    const scanRows = unifiedRows.filter((r) => r.kind === 'scan');
    const pendingRows = unifiedRows.filter((r) => r.statusTone === 'pending');
    const doneRows = unifiedRows.filter((r) => r.statusTone === 'done');
    const ignoredRows = unifiedRows.filter((r) => r.statusTone === 'ignored');
    const agentCapable = unifiedRows.filter((r) => r.srcMeta.hasAgent);
    const totalHits = unifiedRows.reduce((sum, r) => sum + r.hitCount, 0);

    return {
      total: unifiedRows.length,
      exploitTotal: exploitRows.length,
      exploitPending: exploitRows.filter((r) => r.statusTone === 'pending').length,
      scanTotal: scanRows.length,
      scanPending: scanRows.filter((r) => r.statusTone === 'pending').length,
      pendingTotal: pendingRows.length,
      doneTotal: doneRows.length,
      ignoredTotal: ignoredRows.length,
      agentCapableTotal: agentCapable.length,
      totalHits,
    };
  }, [unifiedRows]);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const list = unifiedRows.filter((row) => {
      if (typeFilter !== 'all' && row.kind !== typeFilter) return false;
      if (statusFilter !== 'all' && row.statusTone !== statusFilter) return false;
      if (actionFilter !== 'all' && row.ruleAction !== actionFilter) return false;
      if (agentFilter === 'installed' && !row.srcMeta.hasAgent) return false;
      if (agentFilter === 'uninstalled' && row.srcMeta.hasAgent) return false;
      if (
        q &&
        !`${row.name} ${row.subMeta} ${row.srcIp}:${row.srcPort} ${row.srcMeta.host} ${row.dstSearchText} ${KIND_META[row.kind].label} ${row.statusLabel}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    if (!sortKey) return list;

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'hitCount') {
        cmp = a.hitCount - b.hitCount;
      } else if (sortKey === 'latestTime') {
        cmp = parseLogTimeMs(a.latestTime) - parseLogTimeMs(b.latestTime);
      }
      return sortOrder === 'asc' ? cmp : -cmp;
    });
  }, [unifiedRows, keyword, typeFilter, statusFilter, actionFilter, agentFilter, sortKey, sortOrder]);

  const hasActiveFilter =
    keyword.trim().length > 0 ||
    typeFilter !== 'all' ||
    statusFilter !== 'all' ||
    agentFilter !== 'all' ||
    actionFilter !== 'all';

  const resetFilters = () => {
    setKeyword('');
    setTypeFilter('all');
    setStatusFilter('all');
    setAgentFilter('all');
    setActionFilter('all');
    setSortKey('');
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
  }, [timeRange, keyword, typeFilter, statusFilter, agentFilter, actionFilter, pageSize]);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, safePage, pageSize]);

  const inspectedExploitGroup = useMemo(() => {
    if (!inspectExploitGroupKey) return null;
    return exploitGroupMap.get(inspectExploitGroupKey) || null;
  }, [inspectExploitGroupKey, exploitGroupMap]);

  const liveLinkageAlert = useMemo(() => {
    if (!linkageAlertId) return null;
    return exploitAlerts.find((a) => a.id === linkageAlertId) || null;
  }, [linkageAlertId, exploitAlerts]);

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

  const handleIgnore = (row: UnifiedAlertRow) => {
    if (row.kind === 'exploit' && row.exploitAlertIds?.length) {
      ignoreExploitAlerts(row.exploitAlertIds);
      return;
    }
    if (row.kind === 'scan' && row.scanSrcIp) {
      ignoreScanBySrcIp(row.scanSrcIp, row.name);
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
        widthClass: 'w-[108px]',
        render: (row) => {
          const dotColor =
            row.statusTone === 'pending'
              ? 'bg-amber-500'
              : row.statusTone === 'done'
              ? 'bg-emerald-500'
              : 'bg-slate-400 dark:bg-slate-500';
          const textColor =
            row.statusTone === 'pending'
              ? 'text-amber-700 dark:text-amber-400 font-semibold'
              : row.statusTone === 'done'
              ? 'text-emerald-700 dark:text-emerald-400 font-medium'
              : 'text-slate-400 dark:text-slate-500';
          return (
            <span className={`inline-flex items-center gap-1.5 text-[12px] whitespace-nowrap ${textColor}`}>
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotColor}`} />
              <span>{row.statusLabel}</span>
            </span>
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
        label: row.statusTone === 'done' ? '补充处置' : '联动处置',
        tone: row.statusTone === 'pending' ? 'primary' : 'default',
        icon: <ShieldAlert className="w-3 h-3" />,
        onClick: () => setLinkageAlertId(row.latestExploitAlert!.id),
      });
    } else if (row.scanSrcIp) {
      actions.push({
        id: 'disposition',
        label: row.statusTone === 'done' ? '补充处置' : '联动处置',
        tone: row.statusTone === 'pending' ? 'primary' : 'default',
        icon: <ShieldAlert className="w-3 h-3" />,
        onClick: () => setScanDispositionSrcIp(row.scanSrcIp!),
      });
    }

    actions.push({
      id: 'ignore',
      label: '忽略',
      tone: 'default',
      icon: <ShieldOff className="w-3 h-3" />,
      disabled: row.statusTone !== 'pending',
      onClick: (r) => handleIgnore(r),
    });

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
    <div className="space-y-4">
      {/* 顶部页头：对齐攻击面 / 暴露面规范 */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            威胁告警
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            漏洞利用与扫描探测统一聚合监测 · 支持源侧 Agent 端口收敛、封禁源 IP 与隔离受害主机联动处置
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <AegisButton
            variant="ghost"
            size="table"
            leftIcon={
              kpiCollapsed ? (
                <ChevronDown className="w-3.5 h-3.5" />
              ) : (
                <ChevronUp className="w-3.5 h-3.5" />
              )
            }
            onClick={() => setKpiCollapsed((prev) => !prev)}
          >
            {kpiCollapsed ? '展开概览' : '收起概览'}
          </AegisButton>

          <AegisTabs
            variant="segmented"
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
      </div>

      {/* 顶部 4 指标概览：默认收起为单行磨砂摘要条，点击任意维度直接联动筛选 */}
      {kpiCollapsed ? (
        <section
          aria-label="威胁告警概览收起摘要"
          className="rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() =>
                setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                statusFilter === 'pending'
                  ? 'text-amber-700 dark:text-amber-300 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>待处理</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.pendingTotal}
              </strong>
              <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500">
                / {kpiStats.total}
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() =>
                setTypeFilter((prev) => (prev === 'exploit' ? 'all' : 'exploit'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                typeFilter === 'exploit'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Zap className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>漏洞利用</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.exploitTotal}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() =>
                setTypeFilter((prev) => (prev === 'scan' ? 'all' : 'scan'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                typeFilter === 'scan'
                  ? 'text-sky-600 dark:text-sky-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Radar className="w-3.5 h-3.5 text-sky-500 shrink-0" />
              <span>扫描探测</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.scanTotal}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() =>
                setAgentFilter((prev) => (prev === 'installed' ? 'all' : 'installed'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                agentFilter === 'installed'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <Server className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>源可 Agent 收敛</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.agentCapableTotal}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() =>
                setStatusFilter((prev) => (prev === 'done' ? 'all' : 'done'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                statusFilter === 'done'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>已处置闭环</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpiStats.doneTotal}
              </strong>
            </button>
          </div>

          <button
            type="button"
            onClick={() => setKpiCollapsed(false)}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors shrink-0 cursor-pointer"
          >
            <span>展开指标卡</span>
            <ChevronDown className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="威胁告警聚合概览"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          {/* 指标 1：待处理告警 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'pending'
                ? 'border-amber-300/90 dark:border-amber-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>待处理告警</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                累计命中 {kpiStats.totalHits}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.pendingTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">
                条（共 {kpiStats.total} 条聚合）
              </span>
            </div>
            <div className="mt-2.5 flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-amber-600 dark:text-amber-400 font-medium">
                漏洞利用 {kpiStats.exploitPending}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>扫描探测 {kpiStats.scanPending}</span>
            </div>
          </div>

          {/* 指标 2：漏洞利用 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setTypeFilter((prev) => (prev === 'exploit' ? 'all' : 'exploit'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setTypeFilter((prev) => (prev === 'exploit' ? 'all' : 'exploit'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              typeFilter === 'exploit'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Zap className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>漏洞利用行为</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">同源聚合</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.exploitTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>支持封禁源 IP / 隔离目的 / Agent 收敛</span>
            </div>
          </div>

          {/* 指标 3：扫描探测 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setTypeFilter((prev) => (prev === 'scan' ? 'all' : 'scan'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setTypeFilter((prev) => (prev === 'scan' ? 'all' : 'scan'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              typeFilter === 'scan'
                ? 'border-sky-300/90 dark:border-sky-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Radar className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                <span>扫描探测源</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">按源 IP 聚合</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.scanTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个源</span>
            </div>
            <div className="mt-2.5 flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                防扫描白名单 {whitelist.length}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>源装 Agent {kpiStats.agentCapableTotal}</span>
            </div>
          </div>

          {/* 指标 4：已处置闭环 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setStatusFilter((prev) => (prev === 'done' ? 'all' : 'done'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'done' ? 'all' : 'done'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'done'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>已处置闭环</span>
              </span>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                已收敛端口 {convergedPorts.length}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpiStats.doneTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条闭环</span>
            </div>
            <div className="mt-2.5 flex items-center gap-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>已忽略 {kpiStats.ignoredTotal} 条</span>
            </div>
          </div>
        </section>
      )}

      {/* 主工作区：磨砂过滤工具栏 + 磨砂表格 + 极光胶囊分页 */}
      <div className="space-y-3">
        {/* 结构化磨砂过滤工具栏（对齐暴露面两层结构） */}
        <div className="rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
          {/* 第一行：检索输入 + 源 Agent / 动作下拉 + 防扫描白名单 */}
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

          {/* 第二行：全部状态 + 告警分类切换 + 复选快筛 + 命中计数与重置 */}
          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <div className="w-28 shrink-0">
                <AegisSelect
                  variant="standard"
                  value={statusFilter}
                  active={statusFilter !== 'all'}
                  onChange={(v) => setStatusFilter(v as 'all' | StatusTone)}
                  options={[
                    { value: 'all', label: '全部状态' },
                    { value: 'pending', label: '未处理' },
                    { value: 'done', label: '已处置' },
                    { value: 'ignored', label: '已忽略' },
                  ]}
                />
              </div>

              <span aria-hidden="true" className="h-4 w-px bg-slate-200/80 dark:bg-white/[0.08] shrink-0" />

              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap">
                  告警分类
                </span>
                <div
                  role="group"
                  aria-label="按告警类型筛选"
                  className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.06]"
                >
                  {(
                    [
                      { id: 'all' as const, label: '全部', count: kpiStats.total },
                      { id: 'exploit' as const, label: '漏洞利用', count: kpiStats.exploitTotal },
                      { id: 'scan' as const, label: '扫描探测', count: kpiStats.scanTotal },
                    ] as const
                  ).map((seg) => {
                    const active = typeFilter === seg.id;
                    return (
                      <button
                        key={seg.id}
                        type="button"
                        onClick={() => setTypeFilter(seg.id)}
                        className={`inline-flex items-center gap-1.5 h-[26px] px-2.5 rounded-lg text-xs transition-colors whitespace-nowrap cursor-pointer ${
                          active
                            ? 'bg-slate-900 dark:bg-white text-white dark:text-slate-900 font-medium shadow-xs'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                        }`}
                      >
                        <span>{seg.label}</span>
                        <span
                          className={`font-mono text-[11px] tabular-nums ${
                            active ? 'opacity-80' : 'text-slate-400 dark:text-slate-500'
                          }`}
                        >
                          {seg.count}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                role="checkbox"
                aria-checked={agentFilter === 'installed'}
                onClick={() =>
                  setAgentFilter((prev) => (prev === 'installed' ? 'all' : 'installed'))
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  agentFilter === 'installed'
                    ? 'bg-violet-50/90 dark:bg-violet-500/15 border-violet-300 dark:border-violet-500/40 text-violet-800 dark:text-violet-200 font-medium'
                    : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                    agentFilter === 'installed'
                      ? 'bg-violet-600 border-violet-600 text-white'
                      : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                  }`}
                >
                  {agentFilter === 'installed' && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
                <span>可 Agent 收敛</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    agentFilter === 'installed'
                      ? 'text-violet-600 dark:text-violet-300'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {kpiStats.agentCapableTotal}
                </span>
              </button>

              <button
                type="button"
                role="checkbox"
                aria-checked={statusFilter === 'pending'}
                onClick={() =>
                  setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'))
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  statusFilter === 'pending'
                    ? 'bg-amber-50/90 dark:bg-amber-500/15 border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-200 font-medium'
                    : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                    statusFilter === 'pending'
                      ? 'bg-amber-600 border-amber-600 text-white'
                      : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                  }`}
                >
                  {statusFilter === 'pending' && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
                <span>仅看未处理</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    statusFilter === 'pending'
                      ? 'text-amber-700 dark:text-amber-300'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {kpiStats.pendingTotal}
                </span>
              </button>

              <div className="flex items-center gap-2 pl-2.5 border-l border-slate-200/80 dark:border-white/[0.08] text-[11px] shrink-0">
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {hasActiveFilter
                    ? `命中 ${filteredRows.length}/${unifiedRows.length}`
                    : `共 ${unifiedRows.length} 条`}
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
        </div>

        {/* 磨砂表格 + 极光胶囊分页 */}
        {filteredRows.length === 0 ? (
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的威胁告警"
            description="当前时间范围、分类、状态或关键词筛选未命中告警记录，可一键重置恢复全量列表。"
            actionLabel={hasActiveFilter ? '重置全部筛选' : undefined}
            onAction={hasActiveFilter ? resetFilters : undefined}
          />
        ) : (
          <>
            <AegisTable
              variant="glass"
              rowLines={2}
              columns={columns}
              data={pagedRows}
              rowKey={(r) => r.id}
              onRowClick={handleOpenDetail}
              sortKey={sortKey}
              sortOrder={sortOrder}
              onSort={handleSort}
              rowActions={getRowActions}
              className="[&_th]:px-3 [&_td]:px-3 [&_th:first-child]:pl-4 [&_td:first-child]:pl-4 [&_th:last-child]:pr-4 [&_td:last-child]:pr-4"
            />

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
          </>
        )}
      </div>

      {/* 漏洞利用详情抽屉（触发检测规则、源主机已收敛端口、自定义规则、载荷、轨迹） */}
      <ExploitAlertDetailDrawer
        group={inspectedExploitGroup}
        onClose={() => setInspectExploitGroupKey(null)}
        onOpenLinkage={(alert) => setLinkageAlertId(alert.id)}
        onNavigate={onNavigate}
      />

      {/* 漏洞利用联动处置弹窗（源主机 Agent 端口收敛 / 封禁源 IP / 隔离受害主机） */}
      <ExploitLinkageModal
        alert={liveLinkageAlert}
        onClose={() => setLinkageAlertId(null)}
        onNavigate={onNavigate}
      />

      {/* 扫描探测详情抽屉（封禁自定义规则、源主机 Agent 端口收敛、加白回显、目的汇总与原始日志） */}
      <ScanAlertDetailDrawer
        srcIp={inspectScanSrcIp}
        logs={timeFilteredScanLogs}
        onClose={() => setInspectScanSrcIp(null)}
        onOpenWhitelist={() => setWhitelistDrawerOpen(true)}
        onOpenDisposition={(ip) => setScanDispositionSrcIp(ip)}
        onNavigate={onNavigate}
      />

      {/* 扫描探测联动处置弹窗（源主机 Agent 端口收敛 / 封禁源 IP / 加入白名单） */}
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
    </div>
  );
}
