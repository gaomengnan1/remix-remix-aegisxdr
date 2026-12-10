import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  GitBranch,
  List,
  Play,
  Plus,
  Radio,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
} from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisTableRowAction,
  AegisTabs,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import type { BaselineAccessRelation } from '../../data/baselineLearning';
import { NETWORK_FLOWS } from '../../data/mockSecurityData';
import {
  NetworkFlowRecord,
  NetworkL4Protocol,
} from '../../types/navigation';
import { TrafficAccessTopology } from './traffic/TrafficAccessTopology';
import { LearningScopeModal } from './workbench/LearningScopeModal';

type TrafficTab = 'graph' | 'baseline' | 'raw';
type BaselineStatusFilter = 'all' | 'confirmed' | 'unconfirmed';
type ProtocolFilter = 'all' | NetworkL4Protocol;
type VerdictFilter = 'all' | NetworkFlowRecord['verdict'];

interface TupleFilter {
  keyword: string;
  srcIp: string;
  srcPort: string;
  dstIp: string;
  dstPort: string;
  protocol: ProtocolFilter;
  verdict: VerdictFilter;
}

interface TimeFilter {
  start: string;
  end: string;
}

const EMPTY_TUPLE: TupleFilter = {
  keyword: '',
  srcIp: '',
  srcPort: '',
  dstIp: '',
  dstPort: '',
  protocol: 'all',
  verdict: 'all',
};

const EMPTY_TIME: TimeFilter = { start: '', end: '' };

function parseFlowTime(value: string): number {
  const normalized = value.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? 0 : ts;
}

function parseBytesToKb(label: string): number {
  const num = parseFloat(label) || 0;
  const upper = label.toUpperCase();
  if (upper.includes('GB')) return num * 1024 * 1024;
  if (upper.includes('MB')) return num * 1024;
  if (upper.includes('KB')) return num;
  return num / 1024;
}

function matchTuple(row: NetworkFlowRecord, filter: TupleFilter): boolean {
  const srcIp = filter.srcIp.trim().toLowerCase();
  const dstIp = filter.dstIp.trim().toLowerCase();
  const srcPort = filter.srcPort.trim();
  const dstPort = filter.dstPort.trim();
  const q = filter.keyword.trim().toLowerCase();

  if (srcIp && !row.srcIp.toLowerCase().includes(srcIp)) return false;
  if (dstIp && !row.dstIp.toLowerCase().includes(dstIp)) return false;
  if (srcPort && String(row.srcPort) !== srcPort) return false;
  if (dstPort && String(row.dstPort) !== dstPort) return false;
  if (filter.protocol !== 'all' && row.protocol !== filter.protocol) return false;
  if (filter.verdict !== 'all' && row.verdict !== filter.verdict) return false;

  if (q) {
    const blob =
      `${row.timestamp} ${row.srcIp} ${row.srcPort} ${row.dstIp} ${row.dstPort} ${row.protocol} ${row.appProtocol ?? ''} ${row.verdict}`.toLowerCase();
    if (!blob.includes(q)) return false;
  }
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

function hasActiveTupleFilter(f: TupleFilter): boolean {
  return Boolean(
    f.keyword.trim() ||
      f.srcIp.trim() ||
      f.srcPort.trim() ||
      f.dstIp.trim() ||
      f.dstPort.trim() ||
      f.protocol !== 'all' ||
      f.verdict !== 'all'
  );
}

function VerdictLabel({ verdict }: { verdict: NetworkFlowRecord['verdict'] }) {
  if (verdict === '异常外连') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-600 dark:text-rose-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        <span>异常外连</span>
      </span>
    );
  }
  if (verdict === '扫描探测') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>扫描探测</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
      <span>正常</span>
    </span>
  );
}

export function NetworkTrafficView() {
  const {
    assetList,
    learningPhase,
    assetSubnets,
    publicAccessSources,
    maxPublicAccessSources,
    baselineRelations,
    startLearning,
    confirmBaselineRelation,
    confirmAllBaselineRelations,
    observeTrafficFlow,
  } = useRiskDiscovery();

  const [tab, setTab] = useState<TrafficTab>('graph');
  const [graphFilter, setGraphFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [graphExactOpen, setGraphExactOpen] = useState(false);

  const [rawFilter, setRawFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [timeFilter, setTimeFilter] = useState<TimeFilter>(EMPTY_TIME);
  const [rawAdvancedOpen, setRawAdvancedOpen] = useState(false);
  const [rawSortKey, setRawSortKey] = useState<'timestamp' | 'bytes'>('timestamp');
  const [rawSortOrder, setRawSortOrder] = useState<'asc' | 'desc'>('desc');
  const [rawPage, setRawPage] = useState(1);
  const [rawPageSize, setRawPageSize] = useState(10);
  const [selectedRawFlow, setSelectedRawFlow] = useState<NetworkFlowRecord | null>(null);

  const [baselineFilter, setBaselineFilter] = useState<BaselineStatusFilter>('all');
  const [obsSrcIp, setObsSrcIp] = useState('198.51.100.24');
  const [obsDstIp, setObsDstIp] = useState('10.24.50.8');
  const [obsDstPort, setObsDstPort] = useState('443');
  const [obsProtocol, setObsProtocol] = useState<'TCP' | 'UDP' | 'ICMP'>('TCP');
  const [observeFeedback, setObserveFeedback] = useState<{
    tone: 'success' | 'warning' | 'neutral';
    message: string;
  } | null>(null);

  const [scopeModalOpen, setScopeModalOpen] = useState(false);
  const [scopeConfirmEnd, setScopeConfirmEnd] = useState(false);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, variant: description ? 'aurora-pill-detail' : 'aurora-pill', tone, title, description },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  };

  const assetByIp = useMemo(() => {
    const m = new Map<string, (typeof assetList)[number]>();
    assetList.forEach((a) => m.set(a.ip, a));
    return m;
  }, [assetList]);

  const graphFlows = useMemo(
    () => NETWORK_FLOWS.filter((row) => matchTuple(row, graphFilter)),
    [graphFilter]
  );

  const rawFlows = useMemo(() => {
    const matched = NETWORK_FLOWS.filter(
      (row) => matchTuple(row, rawFilter) && matchTime(row, timeFilter)
    );
    return [...matched].sort((a, b) => {
      const mul = rawSortOrder === 'asc' ? 1 : -1;
      if (rawSortKey === 'bytes') {
        return (parseBytesToKb(a.bytes) - parseBytesToKb(b.bytes)) * mul;
      }
      return (parseFlowTime(a.timestamp) - parseFlowTime(b.timestamp)) * mul;
    });
  }, [rawFilter, timeFilter, rawSortKey, rawSortOrder]);

  const rawTotalPages = Math.max(1, Math.ceil(rawFlows.length / rawPageSize));
  const pagedRawFlows = useMemo(() => {
    const safePage = Math.min(rawPage, rawTotalPages);
    const start = (safePage - 1) * rawPageSize;
    return rawFlows.slice(start, start + rawPageSize);
  }, [rawFlows, rawPage, rawPageSize, rawTotalPages]);

  const alertFlowCount = useMemo(
    () => NETWORK_FLOWS.filter((f) => f.verdict === '异常外连').length,
    []
  );
  const scanFlowCount = useMemo(
    () => NETWORK_FLOWS.filter((f) => f.verdict === '扫描探测').length,
    []
  );

  const confirmedBaselineCount = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'confirmed').length,
    [baselineRelations]
  );
  const unconfirmedBaselineCount = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'unconfirmed').length,
    [baselineRelations]
  );

  const filteredBaselineRelations = useMemo(() => {
    if (baselineFilter === 'all') return baselineRelations;
    return baselineRelations.filter((r) => r.confirmStatus === baselineFilter);
  }, [baselineRelations, baselineFilter]);

  const updateGraph = <K extends keyof TupleFilter>(key: K, value: TupleFilter[K]) => {
    setGraphFilter((prev) => ({ ...prev, [key]: value }));
  };

  const updateRaw = <K extends keyof TupleFilter>(key: K, value: TupleFilter[K]) => {
    setRawPage(1);
    setRawFilter((prev) => ({ ...prev, [key]: value }));
  };

  const handleJumpToRawFlows = (ip: string) => {
    setRawFilter({ ...EMPTY_TUPLE, keyword: ip });
    setTimeFilter(EMPTY_TIME);
    setRawPage(1);
    setTab('raw');
  };

  const handleJumpToGraph = (ip: string) => {
    setSelectedRawFlow(null);
    setGraphFilter({ ...EMPTY_TUPLE, keyword: ip });
    setTab('graph');
  };

  const handleObserveSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const res = observeTrafficFlow({
      srcIp: obsSrcIp,
      dstIp: obsDstIp,
      dstPort: Number(obsDstPort) || 443,
      protocol: obsProtocol,
    });
    if (res.outcome === 'learned_confirmed' || res.outcome === 'baseline_hit') {
      setObserveFeedback({ tone: 'success', message: res.message });
      pushToast('success', '访问关系已处理', res.message);
    } else if (res.outcome === 'anomaly_unconfirmed') {
      setObserveFeedback({ tone: 'warning', message: res.message });
      pushToast('warning', '发现基线异常', res.message);
    } else {
      setObserveFeedback({ tone: 'neutral', message: res.message });
      pushToast('info', '未写入访问关系', res.message);
    }
  };

  const baselineColumns = useMemo<AegisTableColumn<BaselineAccessRelation>[]>(
    () => [
      {
        key: 'srcIp',
        header: '源 IP',
        render: (row) => (
          <span className="font-mono text-[12.5px] font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {row.srcIp}
          </span>
        ),
      },
      {
        key: 'dstIp',
        header: '目的 IP : 端口',
        render: (row) => (
          <span className="font-mono text-[12.5px] tabular-nums text-slate-800 dark:text-slate-200">
            {row.dstIp}
            <span className="text-violet-600 dark:text-violet-300 font-semibold">
              :{row.dstPort}
            </span>
          </span>
        ),
      },
      {
        key: 'protocol',
        header: '协议',
        render: (row) => (
          <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
            {row.protocol}
            {row.appProtocol ? ` · ${row.appProtocol}` : ''}
          </span>
        ),
      },
      {
        key: 'scopeHint',
        header: '范围匹配',
        render: (row) => (
          <span className="text-xs text-slate-500 dark:text-slate-400 truncate block max-w-[200px]">
            {row.scopeHint}
          </span>
        ),
      },
      {
        key: 'hitCount',
        header: '命中次数',
        align: 'right',
        render: (row) => (
          <span className="font-mono text-xs tabular-nums text-slate-700 dark:text-slate-200">
            {row.hitCount}
          </span>
        ),
      },
      {
        key: 'lastSeenAt',
        header: '最近活跃',
        render: (row) => (
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {row.lastSeenAt}
          </span>
        ),
      },
      {
        key: 'confirmStatus',
        header: '基线状态',
        render: (row) =>
          row.confirmStatus === 'confirmed' ? (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>已确认 · 正常基线</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-600 dark:text-amber-400 whitespace-nowrap">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>未确认 · 基线异常</span>
            </span>
          ),
      },
    ],
    []
  );

  const baselineRowActions = useMemo<AegisTableRowAction<BaselineAccessRelation>[]>(
    () => [
      {
        id: 'confirm',
        label: '确认基线',
        tone: 'primary',
        hidden: (row) => row.confirmStatus === 'confirmed',
        onClick: (row) => {
          confirmBaselineRelation(row.id);
          pushToast(
            'success',
            '已确认纳入正常基线',
            `${row.srcIp} → ${row.dstIp}:${row.dstPort}`
          );
        },
      },
    ],
    [confirmBaselineRelation]
  );

  const rawColumns = useMemo<AegisTableColumn<NetworkFlowRecord>[]>(
    () => [
      {
        key: 'timestamp',
        header: '采集时间',
        sortable: true,
        widthClass: 'w-[164px]',
        render: (row) => (
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {row.timestamp}
          </span>
        ),
      },
      {
        key: 'srcIp',
        header: '源地址',
        render: (row) => (
          <span className="font-mono text-[12.5px] font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {row.srcIp}
            <span className="text-slate-400 dark:text-slate-500 font-normal">
              :{row.srcPort}
            </span>
          </span>
        ),
      },
      {
        key: 'dstIp',
        header: '目的地址',
        render: (row) => (
          <span className="font-mono text-[12.5px] font-medium tabular-nums text-slate-900 dark:text-slate-100">
            {row.dstIp}
            <span className="text-violet-600 dark:text-violet-300 font-semibold">
              :{row.dstPort}
            </span>
          </span>
        ),
      },
      {
        key: 'protocol',
        header: '协议 / 应用',
        render: (row) => (
          <span className="font-mono text-xs text-slate-700 dark:text-slate-300">
            {row.protocol}
            {row.appProtocol ? (
              <span className="text-slate-400 dark:text-slate-500 font-sans">
                {' '}
                · {row.appProtocol}
              </span>
            ) : null}
          </span>
        ),
      },
      {
        key: 'direction',
        header: '方向',
        render: (row) => (
          <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {row.direction}
          </span>
        ),
      },
      {
        key: 'bytes',
        header: '字节量',
        align: 'right',
        sortable: true,
        render: (row) => (
          <span className="font-mono text-xs tabular-nums text-slate-600 dark:text-slate-300">
            {row.bytes}
          </span>
        ),
      },
      {
        key: 'verdict',
        header: '安全判定',
        render: (row) => <VerdictLabel verdict={row.verdict} />,
      },
    ],
    []
  );

  const graphHasFilter = hasActiveTupleFilter(graphFilter);
  const rawHasFilter =
    hasActiveTupleFilter(rawFilter) || Boolean(timeFilter.start || timeFilter.end);

  return (
    <div className="space-y-4">
      <PageHeader
        title="网络流量"
        subtitle="访问关系拓扑、基线学习与原始五元组审计"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <AegisButton
              variant="default"
              leftIcon={
                <SlidersHorizontal className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
              }
              onClick={() => {
                setScopeConfirmEnd(false);
                setScopeModalOpen(true);
              }}
            >
              管理学习范围 ({publicAccessSources.length}/{maxPublicAccessSources})
            </AegisButton>
            {learningPhase === 'learning' ? (
              <AegisButton
                variant="primary"
                leftIcon={<Square className="w-3.5 h-3.5" />}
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
                leftIcon={<Play className="w-3.5 h-3.5" />}
                onClick={() => {
                  startLearning();
                  pushToast(
                    'success',
                    '已开启基线学习期',
                    '不设到期日，手动结束前范围内新访问将记为正常基线。'
                  );
                }}
              >
                {learningPhase === 'ended' ? '重新开启学习' : '开始学习'}
              </AegisButton>
            )}
          </div>
        }
      />

      {/* 极简基线学习状态条（单层发丝线，无呼吸圆点或厚重胶囊） */}
      <div
        className={`rounded-xl border px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 ${
          learningPhase === 'learning'
            ? 'border-violet-200/90 dark:border-violet-500/30 bg-violet-50/55 dark:bg-violet-500/[0.08]'
            : learningPhase === 'ended'
            ? 'border-emerald-200/85 dark:border-emerald-500/25 bg-emerald-50/45 dark:bg-emerald-500/[0.06]'
            : 'border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.025]'
        }`}
      >
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          {learningPhase === 'learning' ? (
            <span className="inline-flex items-center gap-1.5 font-semibold text-violet-700 dark:text-violet-300">
              <Radio className="w-3.5 h-3.5 shrink-0" />
              <span>基线学习进行中</span>
            </span>
          ) : learningPhase === 'ended' ? (
            <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>常态基线监控中</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-200">
              <Clock className="w-3.5 h-3.5 shrink-0 text-slate-400" />
              <span>基线学习未开启</span>
            </span>
          )}
          <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
            ·
          </span>
          <span className="text-slate-600 dark:text-slate-300">
            {learningPhase === 'learning'
              ? `自动覆盖 RFC1918 私网、资产子网（${assetSubnets.length} 段）与公网源（${publicAccessSources.length}/${maxPublicAccessSources}），范围内新访问将直记为正常基线`
              : learningPhase === 'ended'
              ? `已确认基线 ${confirmedBaselineCount} 条生效中，范围内新访问将进入基线异常（待确认 ${unconfirmedBaselineCount} 条）`
              : '点击右上角「开始学习」收敛访问关系基线，覆盖标准私网、资产子网与指定公网访问源'}
          </span>
        </div>

        <button
          type="button"
          onClick={() => {
            setScopeConfirmEnd(false);
            setScopeModalOpen(true);
          }}
          className="text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 transition-colors whitespace-nowrap shrink-0"
        >
          查看学习范围 →
        </button>
      </div>

      {/* 视图切换与右侧简洁指标联动 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <AegisTabs
          variant="segmented"
          value={tab}
          onChange={setTab}
          ariaLabel="网络流量视图切换"
          items={[
            { id: 'graph', label: '访问关系', icon: GitBranch, count: graphFlows.length },
            {
              id: 'baseline',
              label: '访问关系基线',
              icon: ShieldCheck,
              count: baselineRelations.length,
            },
            { id: 'raw', label: '原始流量', icon: List, count: rawFlows.length },
          ]}
        />

        <div className="hidden lg:flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          <button
            type="button"
            onClick={() => {
              setTab('graph');
              setGraphFilter({ ...EMPTY_TUPLE, verdict: '异常外连' });
            }}
            className="hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
          >
            异常外连{' '}
            <strong className="font-mono text-rose-600 dark:text-rose-400">
              {alertFlowCount}
            </strong>
          </button>
          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
            ·
          </span>
          <button
            type="button"
            onClick={() => {
              setTab('graph');
              setGraphFilter({ ...EMPTY_TUPLE, verdict: '扫描探测' });
            }}
            className="hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
          >
            扫描探测{' '}
            <strong className="font-mono text-amber-600 dark:text-amber-400">
              {scanFlowCount}
            </strong>
          </button>
          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
            ·
          </span>
          <button
            type="button"
            onClick={() => {
              setTab('baseline');
              setBaselineFilter('unconfirmed');
            }}
            className="hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
          >
            待确认基线{' '}
            <strong className="font-mono text-slate-800 dark:text-slate-200">
              {unconfirmedBaselineCount}
            </strong>
          </button>
        </div>
      </div>

      {tab === 'graph' ? (
        <div className="space-y-3">
          {/* 统一 31px 高紧凑筛选工具栏 */}
          <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-slate-900/65 px-4 py-3 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                value={graphFilter.keyword}
                onChange={(e) => updateGraph('keyword', e.target.value)}
                onClear={() => updateGraph('keyword', '')}
                placeholder="搜索源/目的 IP、端口或应用协议..."
                containerClassName="flex-1 min-w-[220px] max-w-[340px]"
              />

              <AegisSelect
                variant="standard"
                value={graphFilter.protocol}
                onChange={(v) => updateGraph('protocol', v as ProtocolFilter)}
                options={[
                  { value: 'all', label: '全部协议' },
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                  { value: 'ICMP', label: 'ICMP' },
                ]}
                className="w-[120px]"
              />

              <AegisSelect
                variant="standard"
                value={graphFilter.verdict}
                onChange={(v) => updateGraph('verdict', v as VerdictFilter)}
                options={[
                  { value: 'all', label: '全部判定' },
                  { value: '异常外连', label: '异常外连' },
                  { value: '扫描探测', label: '扫描探测' },
                  { value: '正常', label: '正常' },
                ]}
                className="w-[128px]"
              />

              <AegisButton
                variant={graphExactOpen ? 'subtle' : 'default'}
                size="table"
                leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
                rightIcon={
                  graphExactOpen ? (
                    <ChevronUp className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5" />
                  )
                }
                onClick={() => setGraphExactOpen((prev) => !prev)}
                className="h-[31px]"
              >
                精确五元组
              </AegisButton>

              {graphHasFilter && (
                <AegisButton
                  variant="text"
                  size="table"
                  leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                  onClick={() => setGraphFilter(EMPTY_TUPLE)}
                  className="h-[31px]"
                >
                  重置
                </AegisButton>
              )}

              <p className="ml-auto text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                匹配{' '}
                <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                  {graphFlows.length}
                </span>{' '}
                条流量
              </p>
            </div>

            {graphExactOpen && (
              <div className="pt-2.5 border-t border-slate-200/75 dark:border-white/[0.07] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <AegisInput
                  label="源 IP"
                  value={graphFilter.srcIp}
                  onChange={(e) => updateGraph('srcIp', e.target.value)}
                  onClear={() => updateGraph('srcIp', '')}
                  placeholder="例如 10.24.18.14"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="源端口"
                  value={graphFilter.srcPort}
                  onChange={(e) => updateGraph('srcPort', e.target.value)}
                  onClear={() => updateGraph('srcPort', '')}
                  placeholder="任意端口"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="目的 IP"
                  value={graphFilter.dstIp}
                  onChange={(e) => updateGraph('dstIp', e.target.value)}
                  onClear={() => updateGraph('dstIp', '')}
                  placeholder="例如 10.24.50.8"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="目的端口"
                  value={graphFilter.dstPort}
                  onChange={(e) => updateGraph('dstPort', e.target.value)}
                  onClear={() => updateGraph('dstPort', '')}
                  placeholder="例如 443"
                  className="font-mono tabular-nums"
                />
              </div>
            )}
          </div>

          {graphFlows.length > 0 ? (
            <TrafficAccessTopology
              flows={graphFlows}
              assetList={assetList}
              onInspectRawFlows={handleJumpToRawFlows}
            />
          ) : (
            <AegisEmptyState
              variant="inline"
              title="暂无匹配的访问关系"
              description="调整搜索关键词或五元组筛选条件后，访问关系拓扑将实时重绘。"
              actionLabel="重置筛选条件"
              onAction={() => setGraphFilter(EMPTY_TUPLE)}
            />
          )}
        </div>
      ) : tab === 'baseline' ? (
        <div className="space-y-3">
          {/* 模拟观测流量写入判定条 */}
          <form
            onSubmit={handleObserveSubmit}
            className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-slate-900/65 p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                观测新流量写入访问关系基线
              </div>
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400">
                仅当源 IP 与目的 IP 同时命中「标准私网 / 资产子网 / 公网访问源」之一时才写入
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_120px_120px_auto] gap-3 items-end">
              <AegisInput
                label="源 IP"
                value={obsSrcIp}
                onChange={(e) => setObsSrcIp(e.target.value)}
                onClear={() => setObsSrcIp('')}
                placeholder="198.51.100.24"
                className="font-mono tabular-nums"
              />
              <AegisInput
                label="目的 IP"
                value={obsDstIp}
                onChange={(e) => setObsDstIp(e.target.value)}
                onClear={() => setObsDstIp('')}
                placeholder="10.24.50.8"
                className="font-mono tabular-nums"
              />
              <AegisInput
                label="目的端口"
                value={obsDstPort}
                onChange={(e) => setObsDstPort(e.target.value)}
                onClear={() => setObsDstPort('')}
                placeholder="443"
                className="font-mono tabular-nums"
              />
              <AegisSelect
                label="协议"
                variant="standard"
                value={obsProtocol}
                onChange={(v) => setObsProtocol(v as 'TCP' | 'UDP' | 'ICMP')}
                options={[
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                  { value: 'ICMP', label: 'ICMP' },
                ]}
              />
              <AegisButton
                type="submit"
                variant="primary"
                size="default"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
                className="h-[31px]"
              >
                采集并判定
              </AegisButton>
            </div>

            {observeFeedback && (
              <div
                className={`rounded-xl px-3 py-2 text-xs flex items-center gap-2 border ${
                  observeFeedback.tone === 'success'
                    ? 'border-emerald-300/70 bg-emerald-50/70 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200'
                    : observeFeedback.tone === 'warning'
                    ? 'border-amber-300/80 bg-amber-50/80 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200'
                    : 'border-slate-200 bg-slate-50 text-slate-600 dark:border-white/[0.08] dark:bg-slate-900/50 dark:text-slate-300'
                }`}
              >
                {observeFeedback.tone === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : observeFeedback.tone === 'warning' ? (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                ) : (
                  <Clock className="w-4 h-4 shrink-0" />
                )}
                <span>{observeFeedback.message}</span>
              </div>
            )}
          </form>

          {/* 基线状态筛选与批量确认 */}
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <AegisTabs
              variant="segmented"
              value={baselineFilter}
              onChange={setBaselineFilter}
              ariaLabel="基线确认状态筛选"
              items={[
                { id: 'all', label: '全部访问关系', count: baselineRelations.length },
                { id: 'confirmed', label: '已确认基线', count: confirmedBaselineCount },
                { id: 'unconfirmed', label: '基线异常', count: unconfirmedBaselineCount },
              ]}
            />

            {unconfirmedBaselineCount > 0 && (
              <AegisButton
                variant="primary"
                size="table"
                leftIcon={<Check className="w-3.5 h-3.5" />}
                onClick={() => {
                  const count = confirmAllBaselineRelations();
                  pushToast('success', `已批量确认 ${count} 条基线异常`, '已全部纳入正常基线。');
                }}
              >
                全部确认纳入基线 ({unconfirmedBaselineCount})
              </AegisButton>
            )}
          </div>

          {filteredBaselineRelations.length === 0 ? (
            <AegisEmptyState
              variant="inline"
              title="暂无符合条件的访问关系"
              description={
                baselineFilter === 'unconfirmed'
                  ? learningPhase === 'learning'
                    ? '学习期内范围内的访问直接记为正常基线，不进入基线异常。'
                    : '当前无待确认的基线异常。'
                  : '可通过上方流量采集框观测并记录新访问关系。'
              }
            />
          ) : (
            <AegisTable
              variant="glass"
              rowLines={1}
              columns={baselineColumns}
              data={filteredBaselineRelations}
              rowKey={(row) => row.id}
              rowActions={baselineRowActions}
            />
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {/* 原始流量筛选栏 */}
          <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-slate-900/65 px-4 py-3 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                value={rawFilter.keyword}
                onChange={(e) => updateRaw('keyword', e.target.value)}
                onClear={() => updateRaw('keyword', '')}
                placeholder="搜索时间、源/目的 IP、端口或协议..."
                containerClassName="flex-1 min-w-[220px] max-w-[340px]"
              />

              <AegisSelect
                variant="standard"
                value={rawFilter.protocol}
                onChange={(v) => updateRaw('protocol', v as ProtocolFilter)}
                options={[
                  { value: 'all', label: '全部协议' },
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                  { value: 'ICMP', label: 'ICMP' },
                ]}
                className="w-[120px]"
              />

              <AegisSelect
                variant="standard"
                value={rawFilter.verdict}
                onChange={(v) => updateRaw('verdict', v as VerdictFilter)}
                options={[
                  { value: 'all', label: '全部判定' },
                  { value: '异常外连', label: '异常外连' },
                  { value: '扫描探测', label: '扫描探测' },
                  { value: '正常', label: '正常' },
                ]}
                className="w-[128px]"
              />

              <AegisButton
                variant={rawAdvancedOpen ? 'subtle' : 'default'}
                size="table"
                leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
                rightIcon={
                  rawAdvancedOpen ? (
                    <ChevronUp className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5" />
                  )
                }
                onClick={() => setRawAdvancedOpen((prev) => !prev)}
                className="h-[31px]"
              >
                时间与五元组
              </AegisButton>

              {rawHasFilter && (
                <AegisButton
                  variant="text"
                  size="table"
                  leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setRawFilter(EMPTY_TUPLE);
                    setTimeFilter(EMPTY_TIME);
                    setRawPage(1);
                  }}
                  className="h-[31px]"
                >
                  重置
                </AegisButton>
              )}

              <p className="ml-auto text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                共{' '}
                <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                  {rawFlows.length}
                </span>{' '}
                条
              </p>
            </div>

            {rawAdvancedOpen && (
              <div className="pt-2.5 border-t border-slate-200/75 dark:border-white/[0.07] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
                <AegisInput
                  label="开始时间"
                  type="datetime-local"
                  clearable={false}
                  value={timeFilter.start}
                  onChange={(e) => {
                    setRawPage(1);
                    setTimeFilter((prev) => ({ ...prev, start: e.target.value }));
                  }}
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="结束时间"
                  type="datetime-local"
                  clearable={false}
                  value={timeFilter.end}
                  onChange={(e) => {
                    setRawPage(1);
                    setTimeFilter((prev) => ({ ...prev, end: e.target.value }));
                  }}
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="源 IP"
                  value={rawFilter.srcIp}
                  onChange={(e) => updateRaw('srcIp', e.target.value)}
                  onClear={() => updateRaw('srcIp', '')}
                  placeholder="源 IP"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="源端口"
                  value={rawFilter.srcPort}
                  onChange={(e) => updateRaw('srcPort', e.target.value)}
                  onClear={() => updateRaw('srcPort', '')}
                  placeholder="源端口"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="目的 IP"
                  value={rawFilter.dstIp}
                  onChange={(e) => updateRaw('dstIp', e.target.value)}
                  onClear={() => updateRaw('dstIp', '')}
                  placeholder="目的 IP"
                  className="font-mono tabular-nums"
                />
                <AegisInput
                  label="目的端口"
                  value={rawFilter.dstPort}
                  onChange={(e) => updateRaw('dstPort', e.target.value)}
                  onClear={() => updateRaw('dstPort', '')}
                  placeholder="目的端口"
                  className="font-mono tabular-nums"
                />
              </div>
            )}
          </div>

          {rawFlows.length === 0 ? (
            <AegisEmptyState
              variant="inline"
              title="未匹配到流量"
              description="可调整时间范围、五元组条件或安全判定筛选后重试。"
              actionLabel="重置全部筛选"
              onAction={() => {
                setRawFilter(EMPTY_TUPLE);
                setTimeFilter(EMPTY_TIME);
                setRawPage(1);
              }}
            />
          ) : (
            <div className="space-y-3">
              <AegisTable
                variant="glass"
                rowLines={1}
                columns={rawColumns}
                data={pagedRawFlows}
                rowKey={(row) => row.id}
                sortKey={rawSortKey}
                sortOrder={rawSortOrder}
                onSort={(key) => {
                  const nextKey = key === 'bytes' ? 'bytes' : 'timestamp';
                  if (rawSortKey === nextKey) {
                    setRawSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'));
                  } else {
                    setRawSortKey(nextKey);
                    setRawSortOrder('desc');
                  }
                }}
                activeRowKey={selectedRawFlow?.id ?? null}
                onRowClick={(row) => setSelectedRawFlow(row)}
              />

              <div className="flex justify-end">
                <AegisPagination
                  variant="capsule-bar"
                  currentPage={Math.min(rawPage, rawTotalPages)}
                  totalPages={rawTotalPages}
                  totalItems={rawFlows.length}
                  pageSize={rawPageSize}
                  onPageChange={setRawPage}
                  onPageSizeChange={(size) => {
                    setRawPageSize(size);
                    setRawPage(1);
                  }}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {/* 原始五元组流量审计抽屉 */}
      <AegisDrawer
        open={Boolean(selectedRawFlow)}
        onClose={() => setSelectedRawFlow(null)}
        size="sm"
        title="五元组流量审计详情"
        subtitle={
          selectedRawFlow
            ? `${selectedRawFlow.id} · ${selectedRawFlow.timestamp}`
            : undefined
        }
        footer={
          selectedRawFlow ? (
            <>
              <AegisButton variant="default" onClick={() => setSelectedRawFlow(null)}>
                关闭
              </AegisButton>
              <AegisButton
                variant="primary"
                leftIcon={<ExternalLink className="w-3.5 h-3.5" />}
                onClick={() => handleJumpToGraph(selectedRawFlow.srcIp)}
              >
                在访问关系图中查看
              </AegisButton>
            </>
          ) : undefined
        }
      >
        {selectedRawFlow && (
          <div className="space-y-5">
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  连接五元组
                </span>
                <VerdictLabel verdict={selectedRawFlow.verdict} />
              </div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums">
                <span>
                  {selectedRawFlow.srcIp}:{selectedRawFlow.srcPort}
                </span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span className="text-violet-700 dark:text-violet-300">
                  {selectedRawFlow.dstIp}:{selectedRawFlow.dstPort}
                </span>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {[
                { label: '传输协议', value: selectedRawFlow.protocol },
                { label: '应用识别', value: selectedRawFlow.appProtocol ?? '未识别' },
                { label: '流量方向', value: selectedRawFlow.direction },
                { label: '累计字节', value: selectedRawFlow.bytes },
                {
                  label: '源端关联资产',
                  value: assetByIp.get(selectedRawFlow.srcIp)
                    ? `${assetByIp.get(selectedRawFlow.srcIp)!.name} · ${
                        assetByIp.get(selectedRawFlow.srcIp)!.securityZone
                      }`
                    : '未匹配台账资产',
                },
                {
                  label: '目的端关联资产',
                  value: assetByIp.get(selectedRawFlow.dstIp)
                    ? `${assetByIp.get(selectedRawFlow.dstIp)!.name} · ${
                        assetByIp.get(selectedRawFlow.dstIp)!.securityZone
                      }`
                    : '未匹配台账资产',
                },
              ].map((item) => (
                <div
                  key={item.label}
                  className="px-4 py-2.5 flex items-center justify-between gap-4 text-xs"
                >
                  <span className="text-slate-500 dark:text-slate-400 shrink-0">
                    {item.label}
                  </span>
                  <span className="font-mono text-slate-900 dark:text-slate-100 text-right truncate">
                    {item.value}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </AegisDrawer>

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
