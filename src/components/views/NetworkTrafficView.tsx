import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowDownLeft,
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  Download,
  ExternalLink,
  FileSpreadsheet,
  GitBranch,
  Image as ImageIcon,
  Info,
  List,
  Maximize2,
  Play,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';
import {
  AegisButton,
  AegisTabs,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { ASSET_INVENTORY, NETWORK_FLOWS } from '../../data/mockSecurityData';
import {
  AssetRecord,
  NetworkFlowRecord,
  NetworkL4Protocol,
} from '../../types/navigation';
import {
  type AccessGraphMode,
  type AggregatedAccessPeer,
  CosmicAccessRelation3D,
  type CosmicAccessRelation3DHandle,
  type GraphThemeMode,
} from './traffic/CosmicAccessRelation3D';
import { LearningScopeModal } from './workbench/LearningScopeModal';

type TrafficTab = 'graph' | 'raw';
type ProtocolFilter = 'all' | NetworkL4Protocol;
type TimeRangePreset = '24h' | '7d' | '30d' | 'all';

interface AccessRelationQuery {
  direction: AccessGraphMode;
  ip: string;
  dstPort: string;
  timeRange: TimeRangePreset;
}

interface TupleFilter {
  srcIp: string;
  srcPort: string;
  dstIp: string;
  dstPort: string;
  protocol: ProtocolFilter;
}

interface TimeFilter {
  start: string;
  end: string;
}

const EMPTY_ACCESS_QUERY: AccessRelationQuery = {
  direction: 'who_visited_it',
  ip: '',
  dstPort: '',
  timeRange: '7d',
};

const TIME_RANGE_OPTIONS: Array<{ value: TimeRangePreset; label: string }> = [
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
  { value: '30d', label: '近 30 天' },
  { value: 'all', label: '全部时间' },
];

const EMPTY_TUPLE: TupleFilter = {
  srcIp: '',
  srcPort: '',
  dstIp: '',
  dstPort: '',
  protocol: 'all',
};

const EMPTY_TIME: TimeFilter = { start: '', end: '' };

const VERDICT_RANK: Record<NetworkFlowRecord['verdict'], number> = {
  正常: 1,
  扫描探测: 2,
  异常外连: 3,
};

function worstVerdict(
  a: NetworkFlowRecord['verdict'],
  b: NetworkFlowRecord['verdict']
): NetworkFlowRecord['verdict'] {
  return VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a;
}

function parseFlowTime(value: string): number {
  const normalized = value.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? 0 : ts;
}

function minTimeStr(a: string, b: string): string {
  if (!a) return b;
  if (!b) return a;
  return parseFlowTime(a) <= parseFlowTime(b) ? a : b;
}

function maxTimeStr(a: string, b: string): string {
  if (!a) return b;
  if (!b) return a;
  return parseFlowTime(a) >= parseFlowTime(b) ? a : b;
}

function matchTuple(row: NetworkFlowRecord, filter: TupleFilter): boolean {
  const srcIp = filter.srcIp.trim().toLowerCase();
  const dstIp = filter.dstIp.trim().toLowerCase();
  const srcPort = filter.srcPort.trim();
  const dstPort = filter.dstPort.trim();

  if (srcIp && !row.srcIp.toLowerCase().includes(srcIp)) return false;
  if (dstIp && !row.dstIp.toLowerCase().includes(dstIp)) return false;
  if (srcPort && String(row.srcPort) !== srcPort) return false;
  if (dstPort && String(row.dstPort) !== dstPort) return false;
  if (filter.protocol !== 'all' && row.protocol !== filter.protocol) return false;
  return true;
}

function matchTime(row: NetworkFlowRecord, filter: TimeFilter): boolean {
  const start = filter.start.trim();
  const end = filter.end.trim();
  if (!start && !end) return true;
  const ts = parseFlowTime(row.timestamp);
  if (start) {
    const startTs = parseFlowTime(start.length === 16 ? `${start}:00` : start);
    if (startTs && ts < startTs) return false;
  }
  if (end) {
    const endTs = parseFlowTime(end.length === 16 ? `${end}:59` : end);
    if (endTs && ts > endTs) return false;
  }
  return true;
}

const LATEST_FLOW_TS = NETWORK_FLOWS.reduce(
  (max, row) => Math.max(max, parseFlowTime(row.timestamp)),
  0
);

function matchTimePreset(row: NetworkFlowRecord, preset: TimeRangePreset): boolean {
  if (preset === 'all' || LATEST_FLOW_TS === 0) return true;
  const ts = parseFlowTime(row.timestamp);
  if (!ts) return true;
  const spanMs =
    preset === '24h'
      ? 24 * 3600 * 1000
      : preset === '7d'
      ? 7 * 24 * 3600 * 1000
      : 30 * 24 * 3600 * 1000;
  return ts >= LATEST_FLOW_TS - spanMs;
}

function hasAccessQueryInput(query: AccessRelationQuery): boolean {
  if (query.direction === 'who_visited_it') {
    return Boolean(query.ip.trim() || query.dstPort.trim());
  }
  return Boolean(query.ip.trim());
}

/** 监听全局 document.documentElement 的 .dark 类以同步深浅色主题 */
function useDocumentTheme(): GraphThemeMode {
  const [theme, setTheme] = useState<GraphThemeMode>(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark')
      ? 'dark'
      : 'light'
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const html = document.documentElement;
    const sync = () => {
      setTheme(html.classList.contains('dark') ? 'dark' : 'light');
    };
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(html, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  return theme;
}

interface AggregatedQueryResult {
  centerIp: string | null;
  peers: AggregatedAccessPeer[];
  matchedFlows: NetworkFlowRecord[];
  centerPorts: number[];
  totalRelationCount: number;
  firstSeen: string;
  lastSeen: string;
}

/** 按查询方向聚合访问关系：谁访问了它（按源 IP 聚合目的端口）；它访问了谁（纯 IP 互联聚合） */
function buildAggregatedResult(query: AccessRelationQuery): AggregatedQueryResult {
  const empty: AggregatedQueryResult = {
    centerIp: null,
    peers: [],
    matchedFlows: [],
    centerPorts: [],
    totalRelationCount: 0,
    firstSeen: '',
    lastSeen: '',
  };

  const timeMatched = NETWORK_FLOWS.filter((row) => matchTimePreset(row, query.timeRange));
  const ipKey = query.ip.trim().toLowerCase();
  const portKey = query.direction === 'who_visited_it' ? query.dstPort.trim() : '';

  if (query.direction === 'who_visited_it') {
    const direct = timeMatched.filter((row) => {
      if (ipKey && !row.dstIp.toLowerCase().includes(ipKey)) return false;
      if (portKey && String(row.dstPort) !== portKey) return false;
      return true;
    });
    if (direct.length === 0) return empty;

    // 确定中心目的 IP
    let centerIp = direct[0].dstIp;
    if (ipKey) {
      const exact = direct.find((f) => f.dstIp.toLowerCase() === ipKey);
      centerIp = exact ? exact.dstIp : direct[0].dstIp;
    } else {
      const freq = new Map<string, number>();
      for (const f of direct) freq.set(f.dstIp, (freq.get(f.dstIp) ?? 0) + 1);
      let best = -1;
      for (const [ip, cnt] of freq) {
        if (cnt > best) {
          best = cnt;
          centerIp = ip;
        }
      }
    }

    const centerFlows = direct.filter((f) => f.dstIp === centerIp && f.srcIp !== centerIp);
    if (centerFlows.length === 0) return empty;

    const peerMap = new Map<
      string,
      {
        ports: Set<number>;
        protocols: Set<string>;
        relationKeys: Set<string>;
        flows: NetworkFlowRecord[];
        firstSeen: string;
        lastSeen: string;
        worstVerdict: NetworkFlowRecord['verdict'];
      }
    >();
    const allCenterPorts = new Set<number>();
    let globalFirst = '';
    let globalLast = '';

    for (const f of centerFlows) {
      const fFirst = f.firstSeen ?? f.timestamp;
      const fLast = f.timestamp;
      globalFirst = minTimeStr(globalFirst, fFirst);
      globalLast = maxTimeStr(globalLast, fLast);
      if (f.dstPort > 0) allCenterPorts.add(f.dstPort);

      const existing = peerMap.get(f.srcIp);
      const relKey = `${f.srcIp}->${f.dstIp}:${f.dstPort}/${f.protocol}`;
      if (!existing) {
        peerMap.set(f.srcIp, {
          ports: new Set(f.dstPort > 0 ? [f.dstPort] : []),
          protocols: new Set([f.protocol]),
          relationKeys: new Set([relKey]),
          flows: [f],
          firstSeen: fFirst,
          lastSeen: fLast,
          worstVerdict: f.verdict,
        });
      } else {
        if (f.dstPort > 0) existing.ports.add(f.dstPort);
        existing.protocols.add(f.protocol);
        existing.relationKeys.add(relKey);
        existing.flows.push(f);
        existing.firstSeen = minTimeStr(existing.firstSeen, fFirst);
        existing.lastSeen = maxTimeStr(existing.lastSeen, fLast);
        existing.worstVerdict = worstVerdict(existing.worstVerdict, f.verdict);
      }
    }

    const peers: AggregatedAccessPeer[] = Array.from(peerMap.entries())
      .map(([srcIp, info]) => ({
        peerIp: srcIp,
        srcIp,
        dstIp: centerIp,
        ports: Array.from(info.ports).sort((a, b) => a - b),
        protocols: Array.from(info.protocols),
        relationCount: info.relationKeys.size,
        flows: info.flows,
        firstSeen: info.firstSeen,
        lastSeen: info.lastSeen,
        worstVerdict: info.worstVerdict,
      }))
      .sort((a, b) => b.ports.length - a.ports.length || b.relationCount - a.relationCount);

    const totalRelationCount = peers.reduce((sum, p) => sum + p.relationCount, 0);
    return {
      centerIp,
      peers,
      matchedFlows: centerFlows,
      centerPorts: Array.from(allCenterPorts).sort((a, b) => a - b),
      totalRelationCount,
      firstSeen: globalFirst,
      lastSeen: globalLast,
    };
  }

  // 「它访问了谁」：纯 IP 级互联聚合（中心=源 IP，外围=目的 IP）
  const direct = timeMatched.filter((row) => {
    if (ipKey && !row.srcIp.toLowerCase().includes(ipKey)) return false;
    return true;
  });
  if (direct.length === 0) return empty;

  const exact = direct.find((f) => f.srcIp.toLowerCase() === ipKey);
  const centerIp = exact ? exact.srcIp : direct[0].srcIp;
  const centerFlows = direct.filter((f) => f.srcIp === centerIp && f.dstIp !== centerIp);
  if (centerFlows.length === 0) return empty;

  const peerMap = new Map<
    string,
    {
      protocols: Set<string>;
      flows: NetworkFlowRecord[];
      firstSeen: string;
      lastSeen: string;
      worstVerdict: NetworkFlowRecord['verdict'];
    }
  >();
  let globalFirst = '';
  let globalLast = '';

  for (const f of centerFlows) {
    const fFirst = f.firstSeen ?? f.timestamp;
    const fLast = f.timestamp;
    globalFirst = minTimeStr(globalFirst, fFirst);
    globalLast = maxTimeStr(globalLast, fLast);

    const existing = peerMap.get(f.dstIp);
    if (!existing) {
      peerMap.set(f.dstIp, {
        protocols: new Set([f.protocol]),
        flows: [f],
        firstSeen: fFirst,
        lastSeen: fLast,
        worstVerdict: f.verdict,
      });
    } else {
      existing.protocols.add(f.protocol);
      existing.flows.push(f);
      existing.firstSeen = minTimeStr(existing.firstSeen, fFirst);
      existing.lastSeen = maxTimeStr(existing.lastSeen, fLast);
      existing.worstVerdict = worstVerdict(existing.worstVerdict, f.verdict);
    }
  }

  const peers: AggregatedAccessPeer[] = Array.from(peerMap.entries())
    .map(([dstIp, info]) => ({
      peerIp: dstIp,
      srcIp: centerIp,
      dstIp,
      ports: [], // 「它访问了谁」纯 IP 级互联聚合，不展示端口
      protocols: Array.from(info.protocols),
      relationCount: info.flows.length,
      flows: info.flows,
      firstSeen: info.firstSeen,
      lastSeen: info.lastSeen,
      worstVerdict: info.worstVerdict,
    }))
    .sort((a, b) => VERDICT_RANK[b.worstVerdict] - VERDICT_RANK[a.worstVerdict]);

  return {
    centerIp,
    peers,
    matchedFlows: centerFlows,
    centerPorts: [],
    totalRelationCount: peers.length,
    firstSeen: globalFirst,
    lastSeen: globalLast,
  };
}

function escapeCsvCell(value: string | number): string {
  const s = String(value ?? '');
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function triggerFileDownload(href: string, filename: string, revokeAfter = false) {
  const link = document.createElement('a');
  link.href = href;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  if (revokeAfter) {
    window.setTimeout(() => URL.revokeObjectURL(href), 1000);
  }
}

interface QuickExample {
  id: string;
  label: string;
  sub: string;
  query: AccessRelationQuery;
}

const QUICK_EXAMPLES: QuickExample[] = [
  {
    id: 'who-visited-gw',
    label: '谁访问了 10.24.18.14',
    sub: '7 个源 IP · 单端口连线 + 多端口聚合',
    query: { direction: 'who_visited_it', ip: '10.24.18.14', dstPort: '', timeRange: '7d' },
  },
  {
    id: 'who-visited-gw-443',
    label: '谁访问了 10.24.18.14:443',
    sub: '按目的端口 443 精准聚焦',
    query: { direction: 'who_visited_it', ip: '10.24.18.14', dstPort: '443', timeRange: '7d' },
  },
  {
    id: 'gw-visited-who',
    label: '10.24.18.14 访问了谁',
    sub: '6 个目的 IP · 纯 IP 互联视图',
    query: { direction: 'who_it_visited', ip: '10.24.18.14', dstPort: '', timeRange: '7d' },
  },
  {
    id: 'who-visited-db',
    label: '谁访问了 10.24.50.8',
    sub: '数据库入站访问聚合',
    query: { direction: 'who_visited_it', ip: '10.24.50.8', dstPort: '', timeRange: '7d' },
  },
];

function FilterInput({
  label,
  value,
  onChange,
  placeholder,
  className = '',
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  className?: string;
}) {
  return (
    <label className={`flex flex-col gap-1 ${className}`}>
      <span className="text-[11px] text-[var(--c-text-muted)]">{label}</span>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="h-8 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] font-mono tabular-nums text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
      />
    </label>
  );
}

function VerdictBadge({ verdict }: { verdict: NetworkFlowRecord['verdict'] }) {
  const tone =
    verdict === '正常'
      ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
      : verdict === '扫描探测'
      ? 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300'
      : 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300';
  return (
    <span className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold ${tone}`}>
      {verdict}
    </span>
  );
}

export function NetworkTrafficView() {
  const { learningPhase, publicAccessSources, startLearning } = useRiskDiscovery();
  const themeMode = useDocumentTheme();
  const graphRef = useRef<CosmicAccessRelation3DHandle>(null);
  const exportMenuRef = useRef<HTMLDivElement>(null);

  const [activeTab, setActiveTab] = useState<TrafficTab>('graph');
  const [scopeModalOpen, setScopeModalOpen] = useState(false);
  const [scopeConfirmEnd, setScopeConfirmEnd] = useState(false);

  // 访问关系方向查询状态（默认未提交，保持空画布） + 钻取历史栈（支持返回上一步）
  const [draftQuery, setDraftQuery] = useState<AccessRelationQuery>(EMPTY_ACCESS_QUERY);
  const [committedQuery, setCommittedQuery] = useState<AccessRelationQuery | null>(null);
  const [queryHistory, setQueryHistory] = useState<AccessRelationQuery[]>([]);
  const [queryHint, setQueryHint] = useState<string | null>(null);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [exportMenuOpen, setExportMenuOpen] = useState(false);

  // 原始流量检索状态
  const [rawFilter, setRawFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [timeFilter, setTimeFilter] = useState<TimeFilter>(EMPTY_TIME);
  const [keyword, setKeyword] = useState('');

  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `traffic-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev,
      { id, variant: 'aurora-pill-detail', tone, title, description },
    ]);
  };

  // 点击外部关闭导出下拉菜单
  useEffect(() => {
    if (!exportMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [exportMenuOpen]);

  const assetByIp = useMemo(() => {
    const map = new Map<string, AssetRecord>();
    for (const a of ASSET_INVENTORY) map.set(a.ip, a);
    return map;
  }, []);

  const aggregated = useMemo(() => {
    if (!committedQuery) {
      return {
        centerIp: null,
        peers: [] as AggregatedAccessPeer[],
        matchedFlows: [] as NetworkFlowRecord[],
        centerPorts: [] as number[],
        totalRelationCount: 0,
        firstSeen: '',
        lastSeen: '',
      };
    }
    return buildAggregatedResult(committedQuery);
  }, [committedQuery]);

  const activeMode: AccessGraphMode = committedQuery?.direction ?? draftQuery.direction;
  const hasGraphData = Boolean(committedQuery && aggregated.centerIp && aggregated.peers.length > 0);

  const selectedPeer = useMemo(() => {
    if (!selectedIp || !aggregated.centerIp || selectedIp === aggregated.centerIp) return null;
    return aggregated.peers.find((p) => p.peerIp === selectedIp) ?? null;
  }, [selectedIp, aggregated.centerIp, aggregated.peers]);

  const isInspectingCenter = Boolean(
    selectedIp && aggregated.centerIp && selectedIp === aggregated.centerIp
  );

  const updateDraft = <K extends keyof AccessRelationQuery>(
    key: K,
    value: AccessRelationQuery[K]
  ) => {
    setDraftQuery((prev) => ({ ...prev, [key]: value }));
    if (queryHint) setQueryHint(null);
  };

  const isSameQuery = (a: AccessRelationQuery, b: AccessRelationQuery) =>
    a.direction === b.direction &&
    a.ip.trim() === b.ip.trim() &&
    a.dstPort.trim() === b.dstPort.trim() &&
    a.timeRange === b.timeRange;

  const executeGraphSearch = (
    nextQuery: AccessRelationQuery,
    options?: { recordHistory?: boolean }
  ) => {
    if (!hasAccessQueryInput(nextQuery)) {
      setQueryHint(
        nextQuery.direction === 'who_visited_it'
          ? '请输入目的 IP 或目的端口后再查询'
          : '请输入源 IP 后再查询'
      );
      return;
    }
    setQueryHint(null);
    const normalized: AccessRelationQuery = {
      ...nextQuery,
      dstPort: nextQuery.direction === 'who_visited_it' ? nextQuery.dstPort : '',
    };
    const shouldRecord = options?.recordHistory ?? true;
    if (shouldRecord && committedQuery && !isSameQuery(committedQuery, normalized)) {
      setQueryHistory((prev) => [...prev.slice(-19), committedQuery]);
    }
    setDraftQuery(normalized);
    setCommittedQuery(normalized);
    setSelectedIp(null);
  };

  const handleStepBack = () => {
    if (queryHistory.length === 0) return;
    const prevQuery = queryHistory[queryHistory.length - 1];
    setQueryHistory((prev) => prev.slice(0, -1));
    setDraftQuery(prevQuery);
    setCommittedQuery(prevQuery);
    setSelectedIp(null);
    setQueryHint(null);
  };

  const handleSwitchDirection = (nextDirection: AccessGraphMode) => {
    if (nextDirection === draftQuery.direction) return;
    const nextDraft: AccessRelationQuery = {
      ...draftQuery,
      direction: nextDirection,
      dstPort: nextDirection === 'who_visited_it' ? draftQuery.dstPort : '',
    };
    setDraftQuery(nextDraft);
    setQueryHint(null);
    if (committedQuery && hasAccessQueryInput(nextDraft)) {
      if (!isSameQuery(committedQuery, nextDraft)) {
        setQueryHistory((prev) => [...prev.slice(-19), committedQuery]);
      }
      setCommittedQuery(nextDraft);
      setSelectedIp(null);
    }
  };

  const handleResetGraph = () => {
    setDraftQuery((prev) => ({
      ...EMPTY_ACCESS_QUERY,
      direction: prev.direction,
    }));
    setCommittedQuery(null);
    setQueryHistory([]);
    setSelectedIp(null);
    setQueryHint(null);
  };

  const handlePivotToIp = (ip: string, direction: AccessGraphMode) => {
    executeGraphSearch(
      {
        direction,
        ip,
        dstPort: '',
        timeRange: draftQuery.timeRange,
      },
      { recordHistory: true }
    );
  };

  const previousStep = queryHistory.length > 0 ? queryHistory[queryHistory.length - 1] : null;

  const handleJumpRawFlowsByIp = (ip: string) => {
    setRawFilter({
      ...EMPTY_TUPLE,
      srcIp: activeMode === 'who_it_visited' ? ip : '',
      dstIp: activeMode === 'who_visited_it' ? ip : '',
    });
    setKeyword('');
    setActiveTab('raw');
  };

  const handleExportCsv = () => {
    setExportMenuOpen(false);
    if (!hasGraphData || !aggregated.centerIp || !committedQuery) {
      pushToast('warning', '暂无可导出数据', '请先查询访问关系后再导出 CSV。');
      return;
    }

    const isWhoVisited = committedQuery.direction === 'who_visited_it';
    const dirLabel = isWhoVisited ? '谁访问了它' : '它访问了谁';
    const headers = isWhoVisited
      ? ['查询方向', '源 IP', '目的 IP', '涉及目的端口', '端口数', '访问关系数', '判定结果', '首次发现', '最近发现']
      : ['查询方向', '源 IP', '目的 IP', '互联记录数', '判定结果', '首次发现', '最近发现'];

    const rows = aggregated.peers.map((p) =>
      isWhoVisited
        ? [
            dirLabel,
            p.srcIp,
            p.dstIp,
            p.ports.length > 0 ? p.ports.join(' / ') : '-',
            p.ports.length,
            p.relationCount,
            p.worstVerdict,
            p.firstSeen,
            p.lastSeen,
          ]
        : [
            dirLabel,
            p.srcIp,
            p.dstIp,
            p.relationCount,
            p.worstVerdict,
            p.firstSeen,
            p.lastSeen,
          ]
    );

    const csvLines = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((r) => r.map(escapeCsvCell).join(',')),
    ];
    const bom = '\uFEFF';
    const blob = new Blob([bom + csvLines.join('\r\n')], {
      type: 'text/csv;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const timeTag = new Date().toISOString().slice(0, 10);
    const filename = `访问关系_${dirLabel}_${aggregated.centerIp}_${timeTag}.csv`;
    triggerFileDownload(url, filename, true);
    pushToast('success', 'CSV 导出成功', `已导出 ${aggregated.peers.length} 条聚合访问关系。`);
  };

  const handleExportPng = () => {
    setExportMenuOpen(false);
    if (!hasGraphData || !aggregated.centerIp || !committedQuery) {
      pushToast('warning', '暂无可导出关系图', '请先查询访问关系后再导出 PNG。');
      return;
    }

    const isWhoVisited = committedQuery.direction === 'who_visited_it';
    const dirLabel = isWhoVisited ? '谁访问了它' : '它访问了谁';
    const title = isWhoVisited
      ? `谁访问了 ${aggregated.centerIp}${committedQuery.dstPort ? ` (端口 ${committedQuery.dstPort})` : ''}`
      : `${aggregated.centerIp} 访问了谁（IP 级互联）`;
    const subtitle = isWhoVisited
      ? `源 IP ${aggregated.peers.length} 个 · 访问关系 ${aggregated.totalRelationCount} 条 · 涉及目的端口 ${aggregated.centerPorts.length} 个`
      : `目的 IP ${aggregated.peers.length} 个 · 互联关系 ${aggregated.totalRelationCount} 条`;

    const dataUrl = graphRef.current?.exportPng({ title, subtitle });
    if (!dataUrl) {
      pushToast('error', 'PNG 导出失败', '当前画布尚未就绪，请稍后重试。');
      return;
    }
    const timeTag = new Date().toISOString().slice(0, 10);
    const filename = `访问关系图_${dirLabel}_${aggregated.centerIp}_${timeTag}.png`;
    triggerFileDownload(dataUrl, filename, false);
    pushToast('success', '关系图 PNG 导出成功', `已保存当前视图及全部 IP / 端口标注。`);
  };

  // 原始流量过滤
  const rawFlows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return NETWORK_FLOWS.filter((row) => {
      if (!matchTuple(row, rawFilter)) return false;
      if (!matchTime(row, timeFilter)) return false;
      if (q) {
        const hay =
          `${row.timestamp} ${row.srcIp}:${row.srcPort} ${row.dstIp}:${row.dstPort} ${row.protocol} ${row.appProtocol ?? ''} ${row.verdict}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rawFilter, timeFilter, keyword]);

  const updateRaw = <K extends keyof TupleFilter>(key: K, val: TupleFilter[K]) =>
    setRawFilter((prev) => ({ ...prev, [key]: val }));

  const isLearning = learningPhase === 'learning';
  const publicSourceCount = publicAccessSources.length;

  const isLight = themeMode === 'light';

  return (
    <div className="flex flex-col h-full min-h-0 gap-2.5">
      {/* 顶部栏：Style B 标准竖排双行 + 右侧学习期操作 */}
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-slate-800">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight whitespace-nowrap">
              网络流量
            </h1>
            <AegisTabs
              variant="segmented"
              size="compact"
              value={activeTab}
              onChange={(v) => setActiveTab(v)}
              items={[
                {
                  id: 'graph' as TrafficTab,
                  label: '访问关系',
                  icon: GitBranch,
                  count: hasGraphData ? aggregated.peers.length : undefined,
                },
                {
                  id: 'raw' as TrafficTab,
                  label: '原始流量',
                  icon: List,
                  count: NETWORK_FLOWS.length,
                },
              ]}
            />
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {isLearning ? '学习中 · 覆盖私网、资产子网与公网源' : '学习已结束 · 访问关系与原始流量检索'}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <AegisButton
            variant="default"
            size="default"
            leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
            onClick={() => {
              setScopeConfirmEnd(false);
              setScopeModalOpen(true);
            }}
          >
            学习范围 ({publicSourceCount}/20)
          </AegisButton>
          {isLearning ? (
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<Square className="w-3 h-3" />}
              onClick={() => {
                setScopeConfirmEnd(true);
                setScopeModalOpen(true);
              }}
            >
              结束学习
            </AegisButton>
          ) : (
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<Play className="w-3 h-3" />}
              onClick={() => {
                startLearning();
                pushToast('success', '已重新开始学习期', '新的访问会话将继续自动纳入基线。');
              }}
            >
              开始学习
            </AegisButton>
          )}
        </div>
      </div>

      {activeTab === 'graph' ? (
        <div className="flex-1 min-h-0 flex flex-col gap-2.5">
          {/* 顶部横排筛选栏（方向 + 动态源/目的输入框 + 时间范围 + 查询/重置 + 导出） */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              executeGraphSearch(draftQuery);
            }}
            className="shrink-0 rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-3.5 py-2.5"
          >
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              {/* 查询方向分段切换 */}
              <div className="flex items-center gap-2 shrink-0">
                <span className="text-[12px] font-medium text-[var(--c-text-secondary)] whitespace-nowrap">
                  查询方向
                </span>
                <div className="inline-flex items-center rounded-full border border-[var(--c-border)] bg-[var(--c-bg-elevated)] p-0.5">
                  <button
                    type="button"
                    onClick={() => handleSwitchDirection('who_visited_it')}
                    className={`h-7 px-3 rounded-full text-[12px] whitespace-nowrap transition-colors cursor-pointer ${
                      draftQuery.direction === 'who_visited_it'
                        ? 'bg-[var(--c-primary)] text-white font-semibold'
                        : 'text-[var(--c-text-secondary)] hover:text-[var(--c-text)]'
                    }`}
                  >
                    谁访问了它
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSwitchDirection('who_it_visited')}
                    className={`h-7 px-3 rounded-full text-[12px] whitespace-nowrap transition-colors cursor-pointer ${
                      draftQuery.direction === 'who_it_visited'
                        ? 'bg-[var(--c-primary)] text-white font-semibold'
                        : 'text-[var(--c-text-secondary)] hover:text-[var(--c-text)]'
                    }`}
                  >
                    它访问了谁
                  </button>
                </div>
              </div>

              {/* 目的 IP / 源 IP 输入框 */}
              <label className="flex items-center gap-2 shrink-0">
                <span className="text-[12px] font-medium text-[var(--c-text-secondary)] whitespace-nowrap">
                  {draftQuery.direction === 'who_visited_it' ? '目的 IP' : '源 IP'}
                </span>
                <input
                  type="text"
                  value={draftQuery.ip}
                  onChange={(e) => updateDraft('ip', e.target.value)}
                  placeholder="如 10.24.18.14"
                  className="h-8 w-[164px] px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12.5px] font-mono tabular-nums text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                />
              </label>

              {/* 仅「谁访问了它」显示可选目的端口 */}
              {draftQuery.direction === 'who_visited_it' && (
                <label className="flex items-center gap-2 shrink-0">
                  <span className="text-[12px] font-medium text-[var(--c-text-secondary)] whitespace-nowrap">
                    目的端口
                  </span>
                  <input
                    type="text"
                    value={draftQuery.dstPort}
                    onChange={(e) => updateDraft('dstPort', e.target.value)}
                    placeholder="可选，如 443"
                    className="h-8 w-[112px] px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12.5px] font-mono tabular-nums text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                  />
                </label>
              )}

              {/* 时间范围 */}
              <div className="flex items-center gap-2 shrink-0">
                <span className="text-[12px] font-medium text-[var(--c-text-secondary)] whitespace-nowrap">
                  时间范围
                </span>
                <AegisSelect
                  value={draftQuery.timeRange}
                  onChange={(v) => {
                    const nextRange = v as TimeRangePreset;
                    updateDraft('timeRange', nextRange);
                    if (committedQuery) {
                      setCommittedQuery({ ...committedQuery, timeRange: nextRange });
                      setSelectedIp(null);
                    }
                  }}
                  groupLabel="时间范围"
                  options={TIME_RANGE_OPTIONS}
                  className="w-[118px]"
                />
              </div>

              {/* 操作按钮区 */}
              <div className="flex items-center gap-2 ml-auto shrink-0">
                <AegisButton
                  type="submit"
                  variant="primary"
                  size="default"
                  leftIcon={<Search className="w-3.5 h-3.5" />}
                >
                  查询
                </AegisButton>
                <AegisButton
                  type="button"
                  variant="default"
                  size="default"
                  leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                  onClick={handleResetGraph}
                >
                  重置
                </AegisButton>

                {/* 导出下拉菜单（CSV 聚合关系 / 关系图 PNG） */}
                <div ref={exportMenuRef} className="relative">
                  <AegisButton
                    type="button"
                    variant="default"
                    size="default"
                    leftIcon={<Download className="w-3.5 h-3.5" />}
                    rightIcon={<ChevronDown className="w-3.5 h-3.5" />}
                    onClick={() => setExportMenuOpen((prev) => !prev)}
                  >
                    导出
                  </AegisButton>

                  {exportMenuOpen && (
                    <div className="absolute right-0 top-[calc(100%+6px)] z-40 w-[212px] rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-1.5 shadow-lg">
                      <button
                        type="button"
                        onClick={handleExportCsv}
                        className="w-full flex items-center gap-2.5 rounded-[var(--r-md)] px-2.5 py-2 text-left text-[12.5px] text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                      >
                        <FileSpreadsheet className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                        <div className="min-w-0">
                          <div className="font-medium leading-tight">导出 CSV 数据</div>
                          <div className="text-[11px] text-[var(--c-text-muted)] truncate">
                            当前查询的聚合访问关系
                          </div>
                        </div>
                      </button>
                      <button
                        type="button"
                        onClick={handleExportPng}
                        className="w-full flex items-center gap-2.5 rounded-[var(--r-md)] px-2.5 py-2 text-left text-[12.5px] text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                      >
                        <ImageIcon className="w-4 h-4 text-[var(--c-primary)] shrink-0" />
                        <div className="min-w-0">
                          <div className="font-medium leading-tight">导出关系图 PNG</div>
                          <div className="text-[11px] text-[var(--c-text-muted)] truncate">
                            高清画布含 IP 与端口标注
                          </div>
                        </div>
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {queryHint && (
              <p className="mt-2 text-[11.5px] text-amber-600 dark:text-amber-300">
                {queryHint}
              </p>
            )}
          </form>

          {/* 主视口：全宽 3D 粒子关系图 + 右侧按需滑出语义化汇总抽屉 */}
          <div className="flex-1 min-h-[420px] rounded-[var(--r-xl)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden flex flex-col">
            {/* 画布顶部简洁图例与缩放工具条 */}
            <div className="shrink-0 px-3.5 py-2 border-b border-[var(--c-border)] bg-[var(--c-bg-card)] flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-[var(--c-text-secondary)]">
                {previousStep && (
                  <button
                    type="button"
                    onClick={handleStepBack}
                    title={`返回上一步：${
                      previousStep.direction === 'who_visited_it' ? '谁访问了' : '访问了谁'
                    } ${previousStep.ip || previousStep.dstPort}`}
                    className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-[var(--r-md)] border border-[var(--c-primary)]/40 bg-[var(--c-primary-bg)] text-[12px] font-medium text-[var(--c-primary)] hover:bg-[var(--c-primary)]/15 transition-colors cursor-pointer shrink-0"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>返回上一步</span>
                    {previousStep.ip && (
                      <span className="font-mono text-[11px] tabular-nums opacity-85">
                        ({previousStep.ip})
                      </span>
                    )}
                  </button>
                )}
                {activeMode === 'who_visited_it' ? (
                  <>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-amber-500 shrink-0" />
                      中心目的资产（当前查询）
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-indigo-500 shrink-0" />
                      正常源（单端口）
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-teal-500 shrink-0" />
                      正常源（多端口聚合）
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-rose-500 shrink-0" />
                      异常 / 扫描源（连线标红）
                    </span>
                  </>
                ) : (
                  <>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-amber-500 shrink-0" />
                      中心源资产（当前查询）
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-indigo-500 shrink-0" />
                      正常互联目的
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-medium text-[var(--c-text)]">
                      <span className="h-2.5 w-2.5 rounded-full bg-rose-500 shrink-0" />
                      异常 / 扫描目的（连线标红）
                    </span>
                    <span className="text-[var(--c-text-muted)]">
                      纯 IP 级互联 · 不标端口
                    </span>
                  </>
                )}
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => graphRef.current?.fitView()}
                  disabled={!hasGraphData}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] disabled:opacity-45 transition-colors cursor-pointer"
                >
                  <Maximize2 className="w-3 h-3" />
                  适应画布
                </button>
                <button
                  type="button"
                  onClick={() => graphRef.current?.zoomIn()}
                  disabled={!hasGraphData}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] disabled:opacity-45 transition-colors cursor-pointer"
                >
                  <ZoomIn className="w-3 h-3" />
                  放大
                </button>
                <button
                  type="button"
                  onClick={() => graphRef.current?.zoomOut()}
                  disabled={!hasGraphData}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] disabled:opacity-45 transition-colors cursor-pointer"
                >
                  <ZoomOut className="w-3 h-3" />
                  缩小
                </button>
                <button
                  type="button"
                  onClick={() => graphRef.current?.resetView()}
                  disabled={!hasGraphData}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] disabled:opacity-45 transition-colors cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  重新布局
                </button>
              </div>
            </div>

            {/* 画布主体 + 右侧语义化汇总抽屉（并列分割，零遮挡） */}
            <div className="flex-1 min-h-0 flex relative overflow-hidden">
              {/* 左侧 3D 粒子画布区域 */}
              <div className="flex-1 min-w-0 relative">
                <CosmicAccessRelation3D
                  ref={graphRef}
                  mode={activeMode}
                  centerIp={aggregated.centerIp}
                  peers={aggregated.peers}
                  centerPortCount={aggregated.centerPorts.length}
                  themeMode={themeMode}
                  selectedIp={selectedIp}
                  assetByIp={assetByIp}
                  onSelectIp={(ip) => setSelectedIp(ip)}
                  onPivotIp={(ip) => {
                    // 双击对端节点：切换以该节点为中心继续查询
                    handlePivotToIp(
                      ip,
                      activeMode === 'who_visited_it' ? 'who_it_visited' : 'who_visited_it'
                    );
                  }}
                />

                {/* 默认空态引导（适配浅/深色 3D 画布，无 backdrop-filter） */}
                {!committedQuery && (
                  <div className="pointer-events-none absolute inset-0 z-20 flex items-center justify-center p-6">
                    <div
                      className={`pointer-events-auto max-w-[520px] w-full rounded-2xl border px-6 py-5 text-center ${
                        themeMode === 'light'
                          ? 'border-slate-200/90 bg-white/95 text-slate-900 shadow-lg'
                          : 'border-indigo-400/25 bg-[#0C1024]/95 text-slate-100 shadow-2xl'
                      }`}
                    >
                      <div
                        className={`mx-auto mb-2.5 flex h-10 w-10 items-center justify-center rounded-xl border ${
                          themeMode === 'light'
                            ? 'bg-violet-50 text-violet-600 border-violet-200'
                            : 'bg-violet-500/18 text-violet-300 border-violet-400/30'
                        }`}
                      >
                        <GitBranch className="w-5 h-5" />
                      </div>
                      <h2
                        className={`text-[15px] font-semibold ${
                          themeMode === 'light' ? 'text-slate-900' : 'text-white'
                        }`}
                      >
                        输入 IP 或端口，按方向检索资产访问关系
                      </h2>
                      <p
                        className={`mt-1.5 text-[12.5px] leading-relaxed ${
                          themeMode === 'light' ? 'text-slate-500' : 'text-slate-400'
                        }`}
                      >
                        「谁访问了它」自动聚合源 IP 与目的端口，单端口直标连线、多端口右侧汇总；
                        「它访问了谁」聚焦纯 IP 级互联拓扑。
                      </p>

                      <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-2 text-left">
                        {QUICK_EXAMPLES.map((ex) => (
                          <button
                            key={ex.id}
                            type="button"
                            onClick={() => executeGraphSearch(ex.query)}
                            className={`rounded-xl border px-3 py-2.5 transition-colors cursor-pointer ${
                              themeMode === 'light'
                                ? 'border-slate-200 bg-slate-50/80 hover:border-violet-400 hover:bg-violet-50/60'
                                : 'border-slate-700/75 bg-slate-900/80 hover:border-violet-400/70 hover:bg-slate-800/85'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span
                                className={`text-[12px] font-semibold font-mono tabular-nums truncate ${
                                  themeMode === 'light' ? 'text-slate-800' : 'text-slate-100'
                                }`}
                              >
                                {ex.label}
                              </span>
                              <ArrowRight
                                className={`w-3.5 h-3.5 shrink-0 ${
                                  themeMode === 'light' ? 'text-violet-500' : 'text-violet-300'
                                }`}
                              />
                            </div>
                            <div
                              className={`mt-0.5 text-[11px] truncate ${
                                themeMode === 'light' ? 'text-slate-500' : 'text-slate-400'
                              }`}
                            >
                              {ex.sub}
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {/* 查询无命中空态 */}
                {committedQuery && !hasGraphData && (
                  <div className="pointer-events-none absolute inset-0 z-20 flex items-center justify-center p-6">
                    <div
                      className={`pointer-events-auto max-w-[400px] w-full rounded-2xl border px-6 py-5 text-center ${
                        themeMode === 'light'
                          ? 'border-slate-200 bg-white/95 text-slate-900 shadow-lg'
                          : 'border-slate-700/80 bg-[#0C1024]/95 text-slate-100 shadow-2xl'
                      }`}
                    >
                      <div
                        className={`mx-auto mb-2.5 flex h-10 w-10 items-center justify-center rounded-xl border ${
                          themeMode === 'light'
                            ? 'bg-amber-50 text-amber-600 border-amber-200'
                            : 'bg-amber-500/18 text-amber-300 border-amber-400/30'
                        }`}
                      >
                        <Search className="w-5 h-5" />
                      </div>
                      <h3
                        className={`text-[14px] font-semibold ${
                          themeMode === 'light' ? 'text-slate-900' : 'text-white'
                        }`}
                      >
                        未检索到匹配的访问关系
                      </h3>
                      <p
                        className={`mt-1.5 text-[12px] ${
                          themeMode === 'light' ? 'text-slate-500' : 'text-slate-400'
                        }`}
                      >
                        当前方向与时间范围内暂无对应通信记录，可尝试切换查询方向或放宽时间范围。
                      </p>
                      <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                        {previousStep && (
                          <button
                            type="button"
                            onClick={handleStepBack}
                            className={`inline-flex items-center gap-1.5 h-8 px-3.5 rounded-xl border text-[13px] font-medium transition-colors cursor-pointer ${
                              themeMode === 'light'
                                ? 'border-violet-200 bg-violet-50 text-violet-700 hover:bg-violet-100'
                                : 'border-violet-400/50 bg-violet-500/20 text-violet-200 hover:bg-violet-500/30'
                            }`}
                          >
                            <ArrowLeft className="w-3.5 h-3.5" />
                            返回上一步
                          </button>
                        )}
                        {committedQuery.ip.trim() && (
                          <AegisButton
                            variant="primary"
                            size="default"
                            onClick={() =>
                              handleSwitchDirection(
                                committedQuery.direction === 'who_visited_it'
                                  ? 'who_it_visited'
                                  : 'who_visited_it'
                              )
                            }
                          >
                            查「
                            {committedQuery.direction === 'who_visited_it'
                              ? '它访问了谁'
                              : '谁访问了它'}
                            」
                          </AegisButton>
                        )}
                        <button
                          type="button"
                          onClick={handleResetGraph}
                          className={`h-8 px-3.5 rounded-xl border text-[13px] transition-colors cursor-pointer ${
                            themeMode === 'light'
                              ? 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                              : 'border-slate-600/80 bg-slate-800/85 text-slate-200 hover:text-white'
                          }`}
                        >
                          重置
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* 底部左右角轻量化信息条（零额外垂直占位，最大化 3D 画布视野） */}
                {hasGraphData && (
                  <>
                    <div
                      className={`pointer-events-none absolute bottom-3 left-3.5 z-20 rounded-lg border px-2.5 py-1 text-[11px] ${
                        themeMode === 'light'
                          ? 'border-slate-200/90 bg-white/92 text-slate-500 shadow-xs'
                          : 'border-slate-700/75 bg-[#0C1024]/92 text-slate-400'
                      }`}
                    >
                      点击节点或连线查看右侧访问汇总 · 双击外围节点反向钻取 · 拖拽旋转 / 滚轮缩放
                    </div>

                    <div
                      className={`pointer-events-none absolute bottom-3 right-3.5 z-20 inline-flex items-center gap-2.5 rounded-lg border px-3 py-1 text-[11.5px] ${
                        themeMode === 'light'
                          ? 'border-slate-200/90 bg-white/92 text-slate-600 shadow-xs'
                          : 'border-slate-700/75 bg-[#0C1024]/92 text-slate-300'
                      }`}
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <span className="text-[11px] opacity-80">
                          {activeMode === 'who_visited_it' ? '源 IP' : '目的 IP'}
                        </span>
                        <span
                          className={`font-mono font-semibold tabular-nums ${
                            themeMode === 'light' ? 'text-slate-900' : 'text-white'
                          }`}
                        >
                          {aggregated.peers.length}
                        </span>
                      </span>
                      <span
                        className={`h-3 w-px ${
                          themeMode === 'light' ? 'bg-slate-200' : 'bg-slate-700/80'
                        }`}
                      />
                      <span className="inline-flex items-center gap-1.5">
                        <span className="text-[11px] opacity-80">
                          {activeMode === 'who_visited_it' ? '访问关系' : '互联关系'}
                        </span>
                        <span
                          className={`font-mono font-semibold tabular-nums ${
                            themeMode === 'light' ? 'text-slate-900' : 'text-white'
                          }`}
                        >
                          {aggregated.totalRelationCount}
                        </span>
                      </span>
                      <span
                        className={`h-3 w-px ${
                          themeMode === 'light' ? 'bg-slate-200' : 'bg-slate-700/80'
                        }`}
                      />
                      <span className="inline-flex items-center gap-1.5">
                        <span className="text-[11px] opacity-80">
                          {activeMode === 'who_visited_it' ? '涉及端口' : '匹配记录'}
                        </span>
                        <span
                          className={`font-mono font-semibold tabular-nums ${
                            themeMode === 'light' ? 'text-slate-900' : 'text-white'
                          }`}
                        >
                          {activeMode === 'who_visited_it'
                            ? aggregated.centerPorts.length
                            : aggregated.matchedFlows.length}
                        </span>
                      </span>
                    </div>
                  </>
                )}
              </div>

              {/* 右侧按需滑出语义化汇总抽屉（仅在选中节点/连线时展示，结构直接清晰易懂） */}
              {hasGraphData && (selectedPeer || isInspectingCenter) && (
                <aside className="w-[348px] shrink-0 border-l border-[var(--c-border)] bg-[var(--c-bg-card)] flex flex-col overflow-hidden">
                  {selectedPeer ? (
                    (() => {
                      const isWhoVisited = activeMode === 'who_visited_it';
                      const isMultiPort = isWhoVisited && selectedPeer.ports.length > 1;
                      const srcAsset = assetByIp.get(selectedPeer.srcIp);
                      const dstAsset = assetByIp.get(selectedPeer.dstIp);
                      return (
                        <>
                          {/* 抽屉头部 */}
                          <div className="px-4 py-3.5 border-b border-[var(--c-border)] flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <span className="text-[11.5px] font-semibold text-[var(--c-primary)]">
                                {isWhoVisited
                                  ? isMultiPort
                                    ? '多端口汇总'
                                    : '单端口访问'
                                  : 'IP 互联汇总'}
                              </span>
                              <h3 className="mt-0.5 text-[15px] font-semibold text-[var(--c-text)]">
                                {isWhoVisited ? '源资产访问汇总' : '目的资产互联汇总'}
                              </h3>
                            </div>
                            <button
                              type="button"
                              aria-label="关闭汇总面板"
                              onClick={() => setSelectedIp(null)}
                              className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--c-border)] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                            >
                              <X className="w-4 h-4" />
                            </button>
                          </div>

                          {/* 抽屉内容 */}
                          <div className="flex-1 overflow-y-auto workspace-scroll p-4 space-y-3.5">
                            {/* 1. 一句话关系总览 */}
                            <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] px-3.5 py-2.5 space-y-1.5">
                              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[12.5px] font-semibold tabular-nums">
                                <span className="text-blue-600 dark:text-sky-400">
                                  {selectedPeer.srcIp}
                                </span>
                                <ArrowRight className="w-3.5 h-3.5 text-[var(--c-text-muted)] shrink-0" />
                                <span className="text-rose-600 dark:text-rose-400">
                                  {selectedPeer.dstIp}
                                </span>
                              </div>
                              <div className="flex items-center justify-between gap-2 text-[12px]">
                                <span className="text-amber-700 dark:text-amber-300 font-medium">
                                  {isWhoVisited
                                    ? selectedPeer.ports.length > 1
                                      ? `访问了 ${selectedPeer.ports.length} 个目的端口`
                                      : selectedPeer.ports.length === 1
                                      ? `访问目的端口 ${selectedPeer.ports[0]}`
                                      : '聚合访问关系'
                                    : `IP 级互联（${selectedPeer.relationCount} 条会话记录）`}
                                </span>
                                <VerdictBadge verdict={selectedPeer.worstVerdict} />
                              </div>
                            </div>

                            {/* 2. 源 → 目的 结构化卡片 */}
                            <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3 space-y-2">
                              <div className="rounded-[var(--r-md)] border border-blue-200/80 dark:border-blue-500/25 bg-blue-50/60 dark:bg-blue-500/8 px-3 py-2.5">
                                <div className="flex items-center justify-between gap-2 text-[11px] text-blue-700 dark:text-sky-300">
                                  <span className="font-semibold">源 IP</span>
                                  {srcAsset && (
                                    <span className="truncate max-w-[160px] text-[var(--c-text-muted)]">
                                      {srcAsset.hostname}
                                    </span>
                                  )}
                                </div>
                                <div className="mt-1 font-mono text-[14px] font-semibold tabular-nums text-[var(--c-text)]">
                                  {selectedPeer.srcIp}
                                </div>
                              </div>

                              <div className="flex items-center justify-center gap-1 text-[11px] font-medium text-[var(--c-primary)]">
                                <ArrowDown className="w-3.5 h-3.5" />
                                <span>访问</span>
                              </div>

                              <div className="rounded-[var(--r-md)] border border-rose-200/80 dark:border-rose-500/25 bg-rose-50/60 dark:bg-rose-500/8 px-3 py-2.5">
                                <div className="flex items-center justify-between gap-2 text-[11px] text-rose-700 dark:text-rose-300">
                                  <span className="font-semibold">目的 IP</span>
                                  {dstAsset && (
                                    <span className="truncate max-w-[160px] text-[var(--c-text-muted)]">
                                      {dstAsset.hostname}
                                    </span>
                                  )}
                                </div>
                                <div className="mt-1 font-mono text-[14px] font-semibold tabular-nums text-[var(--c-text)]">
                                  {selectedPeer.dstIp}
                                </div>
                                {isWhoVisited && selectedPeer.ports.length > 0 && (
                                  <div className="mt-2 pt-2 border-t border-rose-200/70 dark:border-rose-500/20 flex items-center justify-between text-[11.5px]">
                                    <span className="text-[var(--c-text-muted)]">目的端口</span>
                                    <span className="font-mono font-semibold text-rose-700 dark:text-rose-300 tabular-nums">
                                      {selectedPeer.ports.length > 1
                                        ? `访问了 ${selectedPeer.ports.length} 个端口`
                                        : selectedPeer.ports[0]}
                                    </span>
                                  </div>
                                )}
                              </div>
                            </div>

                            {/* 3. 涉及目的端口（仅「谁访问了它」模式展示） */}
                            {isWhoVisited && (
                              <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-3.5 py-3">
                                <div className="flex items-center justify-between text-[12px]">
                                  <span className="font-medium text-[var(--c-text-secondary)]">
                                    涉及目的端口
                                  </span>
                                  <span className="font-mono font-semibold tabular-nums text-[var(--c-text)]">
                                    {selectedPeer.ports.length}
                                  </span>
                                </div>
                                {selectedPeer.ports.length > 0 ? (
                                  <div className="mt-2.5 flex flex-wrap gap-1.5">
                                    {selectedPeer.ports.map((port) => (
                                      <button
                                        key={port}
                                        type="button"
                                        title={`按目的端口 ${port} 过滤`}
                                        onClick={() =>
                                          executeGraphSearch({
                                            direction: 'who_visited_it',
                                            ip: selectedPeer.dstIp,
                                            dstPort: String(port),
                                            timeRange: draftQuery.timeRange,
                                          })
                                        }
                                        className="px-2.5 py-1 rounded-[var(--r-sm)] border border-amber-200 dark:border-amber-500/35 bg-amber-50/80 dark:bg-amber-500/12 font-mono text-[12px] font-semibold tabular-nums text-amber-700 dark:text-amber-300 hover:border-amber-400 transition-colors cursor-pointer"
                                      >
                                        {port}
                                      </button>
                                    ))}
                                  </div>
                                ) : (
                                  <p className="mt-1.5 text-[11.5px] text-[var(--c-text-muted)]">
                                    非端口协议（{selectedPeer.protocols.join(' / ')}）
                                  </p>
                                )}
                              </div>
                            )}

                            {/* 4. 记录信息：首次发现 & 最近发现 */}
                            <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-3.5 py-3 space-y-2.5">
                              <div className="text-[12px] font-medium text-[var(--c-text-secondary)]">
                                记录信息
                              </div>
                              <div className="flex items-center justify-between text-[12px]">
                                <span className="text-[var(--c-text-muted)]">首次发现</span>
                                <span className="font-mono font-medium tabular-nums text-[var(--c-text)]">
                                  {selectedPeer.firstSeen}
                                </span>
                              </div>
                              <div className="flex items-center justify-between text-[12px]">
                                <span className="text-[var(--c-text-muted)]">最近发现</span>
                                <span className="font-mono font-medium tabular-nums text-[var(--c-text)]">
                                  {selectedPeer.lastSeen}
                                </span>
                              </div>
                            </div>

                            {/* 5. 快捷钻取按钮 */}
                            <div className="space-y-2">
                              <div className="grid grid-cols-2 gap-2">
                                <AegisButton
                                  variant="default"
                                  size="default"
                                  leftIcon={
                                    isWhoVisited ? (
                                      <ArrowUpRight className="w-3.5 h-3.5" />
                                    ) : (
                                      <ArrowDownLeft className="w-3.5 h-3.5" />
                                    )
                                  }
                                  onClick={() =>
                                    handlePivotToIp(
                                      selectedPeer.peerIp,
                                      isWhoVisited ? 'who_it_visited' : 'who_visited_it'
                                    )
                                  }
                                >
                                  {isWhoVisited ? '查它访问了谁' : '查谁访问了它'}
                                </AegisButton>
                                <AegisButton
                                  variant="default"
                                  size="default"
                                  leftIcon={<ExternalLink className="w-3.5 h-3.5" />}
                                  onClick={() => handleJumpRawFlowsByIp(selectedPeer.peerIp)}
                                >
                                  查看原始流量
                                </AegisButton>
                              </div>
                              {previousStep && (
                                <AegisButton
                                  variant="default"
                                  size="default"
                                  className="w-full justify-center"
                                  leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
                                  onClick={handleStepBack}
                                >
                                  返回上一步（{previousStep.ip || `端口 ${previousStep.dstPort}`}）
                                </AegisButton>
                              )}
                            </div>
                          </div>

                          {/* 底部一句话清晰总结 */}
                          <div className="shrink-0 px-4 py-2.5 border-t border-[var(--c-border)] bg-[var(--c-primary-bg)] flex items-center gap-2 text-[12px] text-[var(--c-primary)]">
                            <Info className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {isWhoVisited
                                ? `该源 IP 共 ${selectedPeer.relationCount} 条访问关系，访问了 ${selectedPeer.ports.length} 个端口。`
                                : `源 IP 与该目的 IP 共命中 ${selectedPeer.relationCount} 条互联记录。`}
                            </span>
                          </div>
                        </>
                      );
                    })()
                  ) : (
                    /* 点击中心节点：展示中心资产总览与所有聚合对端快速跳转 */
                    (() => {
                      const isWhoVisited = activeMode === 'who_visited_it';
                      const centerAsset = aggregated.centerIp
                        ? assetByIp.get(aggregated.centerIp)
                        : undefined;
                      return (
                        <>
                          <div className="px-4 py-3.5 border-b border-[var(--c-border)] flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <span className="text-[11.5px] font-semibold text-rose-600 dark:text-rose-400">
                                {isWhoVisited ? '中心目的资产' : '中心源资产'}
                              </span>
                              <h3 className="mt-0.5 text-[15px] font-semibold text-[var(--c-text)] font-mono tabular-nums">
                                {aggregated.centerIp}
                              </h3>
                              {centerAsset && (
                                <p className="mt-0.5 text-[11.5px] text-[var(--c-text-muted)] truncate">
                                  {centerAsset.hostname} · {centerAsset.group}
                                </p>
                              )}
                            </div>
                            <button
                              type="button"
                              aria-label="关闭中心概览"
                              onClick={() => setSelectedIp(null)}
                              className="inline-flex h-7 w-7 items-center justify-center rounded-lg border border-[var(--c-border)] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                            >
                              <X className="w-4 h-4" />
                            </button>
                          </div>

                          <div className="flex-1 overflow-y-auto workspace-scroll p-4 space-y-3.5">
                            <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-3.5 py-3 space-y-2.5">
                              <div className="text-[12px] font-medium text-[var(--c-text-secondary)]">
                                活跃时间范围
                              </div>
                              <div className="flex items-center justify-between text-[12px]">
                                <span className="text-[var(--c-text-muted)]">首次发现</span>
                                <span className="font-mono font-medium tabular-nums text-[var(--c-text)]">
                                  {aggregated.firstSeen}
                                </span>
                              </div>
                              <div className="flex items-center justify-between text-[12px]">
                                <span className="text-[var(--c-text-muted)]">最近发现</span>
                                <span className="font-mono font-medium tabular-nums text-[var(--c-text)]">
                                  {aggregated.lastSeen}
                                </span>
                              </div>
                            </div>

                            {isWhoVisited && aggregated.centerPorts.length > 0 && (
                              <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-3.5 py-3">
                                <div className="flex items-center justify-between text-[12px]">
                                  <span className="font-medium text-[var(--c-text-secondary)]">
                                    被访问目的端口
                                  </span>
                                  <span className="font-mono font-semibold tabular-nums text-[var(--c-text)]">
                                    {aggregated.centerPorts.length}
                                  </span>
                                </div>
                                <div className="mt-2.5 flex flex-wrap gap-1.5">
                                  {aggregated.centerPorts.map((port) => (
                                    <button
                                      key={port}
                                      type="button"
                                      onClick={() =>
                                        executeGraphSearch({
                                          direction: 'who_visited_it',
                                          ip: aggregated.centerIp ?? '',
                                          dstPort: String(port),
                                          timeRange: draftQuery.timeRange,
                                        })
                                      }
                                      className="px-2.5 py-1 rounded-[var(--r-sm)] border border-amber-200 dark:border-amber-500/35 bg-amber-50/80 dark:bg-amber-500/12 font-mono text-[12px] font-semibold tabular-nums text-amber-700 dark:text-amber-300 hover:border-amber-400 transition-colors cursor-pointer"
                                    >
                                      {port}
                                    </button>
                                  ))}
                                </div>
                              </div>
                            )}

                            <div className="space-y-2">
                              <div className="text-[12px] font-medium text-[var(--c-text-secondary)]">
                                {isWhoVisited
                                  ? `访问来源列表（${aggregated.peers.length} 个源 IP）`
                                  : `互联目标列表（${aggregated.peers.length} 个目的 IP）`}
                              </div>
                              <div className="space-y-1.5">
                                {aggregated.peers.map((peer) => (
                                  <button
                                    key={peer.peerIp}
                                    type="button"
                                    onClick={() => setSelectedIp(peer.peerIp)}
                                    className="w-full rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-card)] hover:bg-[var(--c-bg-hover)] hover:border-[var(--c-primary)] px-3 py-2 text-left transition-colors cursor-pointer"
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-mono text-[12.5px] font-semibold tabular-nums text-[var(--c-text)]">
                                        {peer.peerIp}
                                      </span>
                                      {isWhoVisited ? (
                                        <span className="font-mono text-[11.5px] text-blue-600 dark:text-sky-400 tabular-nums">
                                          {peer.ports.length > 1
                                            ? `${peer.ports.length} 个端口`
                                            : peer.ports.length === 1
                                            ? `端口 ${peer.ports[0]}`
                                            : peer.protocols.join('/')}
                                        </span>
                                      ) : (
                                        <VerdictBadge verdict={peer.worstVerdict} />
                                      )}
                                    </div>
                                    <div className="mt-1 text-[11px] font-mono tabular-nums text-[var(--c-text-muted)]">
                                      最近 {peer.lastSeen}
                                    </div>
                                  </button>
                                ))}
                              </div>
                            </div>
                          </div>

                          <div className="shrink-0 px-4 py-2.5 border-t border-[var(--c-border)] bg-[var(--c-primary-bg)] flex items-center gap-2 text-[12px] text-[var(--c-primary)]">
                            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {isWhoVisited
                                ? `共 ${aggregated.peers.length} 个源 IP 访问了该资产的 ${aggregated.centerPorts.length} 个端口。`
                                : `该源资产共与 ${aggregated.peers.length} 个目的 IP 建立互联。`}
                            </span>
                          </div>
                        </>
                      );
                    })()
                  )}
                </aside>
              )}
            </div>
          </div>
        </div>
      ) : (
        /* 原始流量明细视图（保持原有完整筛选与表格能力） */
        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll space-y-3 pr-0.5">
          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3.5 space-y-3">
            <div className="flex flex-wrap items-end gap-2.5">
              <label className="flex flex-col gap-1 w-[180px]">
                <span className="text-[11px] text-[var(--c-text-muted)]">开始时间</span>
                <input
                  type="datetime-local"
                  value={timeFilter.start}
                  onChange={(e) => setTimeFilter((prev) => ({ ...prev, start: e.target.value }))}
                  className="h-8 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] focus:outline-none focus:border-[var(--c-primary)]"
                />
              </label>
              <label className="flex flex-col gap-1 w-[180px]">
                <span className="text-[11px] text-[var(--c-text-muted)]">结束时间</span>
                <input
                  type="datetime-local"
                  value={timeFilter.end}
                  onChange={(e) => setTimeFilter((prev) => ({ ...prev, end: e.target.value }))}
                  className="h-8 px-2.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] focus:outline-none focus:border-[var(--c-primary)]"
                />
              </label>
              <FilterInput
                label="源 IP"
                value={rawFilter.srcIp}
                onChange={(v) => updateRaw('srcIp', v)}
                placeholder="源 IP"
                className="w-[140px]"
              />
              <FilterInput
                label="源端口"
                value={rawFilter.srcPort}
                onChange={(v) => updateRaw('srcPort', v)}
                placeholder="源端口"
                className="w-[96px]"
              />
              <FilterInput
                label="目的 IP"
                value={rawFilter.dstIp}
                onChange={(v) => updateRaw('dstIp', v)}
                placeholder="目的 IP"
                className="w-[140px]"
              />
              <FilterInput
                label="目的端口"
                value={rawFilter.dstPort}
                onChange={(v) => updateRaw('dstPort', v)}
                placeholder="目的端口"
                className="w-[96px]"
              />
              <label className="flex flex-col gap-1 w-[110px]">
                <span className="text-[11px] text-[var(--c-text-muted)]">协议</span>
                <AegisSelect
                  value={rawFilter.protocol}
                  onChange={(v) => updateRaw('protocol', v as ProtocolFilter)}
                  groupLabel="协议"
                  options={[
                    { value: 'all', label: '全部' },
                    { value: 'TCP', label: 'TCP' },
                    { value: 'UDP', label: 'UDP' },
                    { value: 'ICMP', label: 'ICMP' },
                  ]}
                  className="w-full"
                />
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative w-[260px]">
                <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={keyword}
                  onChange={(e) => setKeyword(e.target.value)}
                  placeholder="快速搜索时间 / 五元组"
                  className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                />
                {keyword ? (
                  <button
                    type="button"
                    aria-label="清空搜索"
                    onClick={() => setKeyword('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                ) : null}
              </div>
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={() => {
                  setRawFilter(EMPTY_TUPLE);
                  setTimeFilter(EMPTY_TIME);
                  setKeyword('');
                }}
              >
                重置过滤
              </AegisButton>
              <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
                共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rawFlows.length}</span> 条
              </p>
            </div>
          </div>

          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[980px]">
                <thead>
                  <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                    <th className="px-4 py-3 w-[168px]">最近发现</th>
                    <th className="px-3 py-3 min-w-[120px]">源 IP</th>
                    <th className="px-3 py-3 w-[88px] text-right">源端口</th>
                    <th className="px-3 py-3 min-w-[120px]">目的 IP</th>
                    <th className="px-3 py-3 w-[88px] text-right">目的端口</th>
                    <th className="px-3 py-3 w-[72px]">协议</th>
                    <th className="px-3 py-3 w-[96px]">应用</th>
                    <th className="px-3 py-3 w-[88px] text-right">字节</th>
                    <th className="px-4 py-3 w-[96px]">判定</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
                  {rawFlows.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="p-0">
                        <AegisEmptyState
                          variant="no-results"
                          size="md"
                          title="未匹配到流量"
                          description="可调整时间范围或五元组条件后重试。"
                        />
                      </td>
                    </tr>
                  ) : (
                    rawFlows.map((row) => (
                      <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                        <td className="px-4 py-3.5 align-middle">
                          <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                            {row.timestamp}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                            {row.srcIp}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle text-right">
                          <span className="font-mono tabular-nums text-[var(--c-text)]">
                            {row.srcPort}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                            {row.dstIp}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle text-right">
                          <span className="font-mono tabular-nums text-[var(--c-text)]">
                            {row.dstPort}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12px] text-[var(--c-text)]">
                            {row.protocol}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-muted)]">
                          {row.appProtocol ?? '-'}
                        </td>
                        <td className="px-3 py-3.5 align-middle text-right">
                          <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                            {row.bytes}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 align-middle">
                          <VerdictBadge verdict={row.verdict} />
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <LearningScopeModal
        open={scopeModalOpen}
        onClose={() => {
          setScopeModalOpen(false);
          setScopeConfirmEnd(false);
        }}
        initialConfirmEnd={scopeConfirmEnd}
        onPhaseChanged={(msg) => pushToast('success', '学习期状态已更新', msg)}
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
