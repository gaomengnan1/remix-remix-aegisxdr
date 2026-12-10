import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Check,
  CheckCircle2,
  Clock,
  GitBranch,
  List,
  Moon,
  Play,
  Plus,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Sun,
  Target,
  X,
} from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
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
import { NETWORK_FLOWS } from '../../data/mockSecurityData';
import type { AccessAnalyzeGraph, AccessPeer, AssetPortGraph } from '../../data/assetAccessGraph';
import {
  NetworkFlowRecord,
  NetworkL4Protocol,
} from '../../types/navigation';
import {
  AccessRelation3D,
  type AccessRelation3DTheme,
} from './workbench/AccessRelation3D';
import { LearningScopeModal } from './workbench/LearningScopeModal';

type TrafficTab = 'graph' | 'baseline' | 'raw';
type BaselineStatusFilter = 'all' | 'confirmed' | 'unconfirmed';
type ProtocolFilter = 'all' | NetworkL4Protocol;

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

const EMPTY_TUPLE: TupleFilter = {
  srcIp: '',
  srcPort: '',
  dstIp: '',
  dstPort: '',
  protocol: 'all',
};

const EMPTY_TIME: TimeFilter = { start: '', end: '' };

function parseFlowTime(value: string): number {
  const normalized = value.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? 0 : ts;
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

function pickCenterIp(flows: NetworkFlowRecord[], filter: TupleFilter): string {
  const dstHint = filter.dstIp.trim();
  if (dstHint) {
    const exact = flows.find((f) => f.dstIp === dstHint || f.srcIp === dstHint);
    if (exact) return dstHint;
  }
  const srcHint = filter.srcIp.trim();
  if (srcHint) {
    const exact = flows.find((f) => f.srcIp === srcHint || f.dstIp === srcHint);
    if (exact) return srcHint;
  }

  const score = new Map<string, number>();
  for (const flow of flows) {
    score.set(flow.dstIp, (score.get(flow.dstIp) ?? 0) + 2);
    score.set(flow.srcIp, (score.get(flow.srcIp) ?? 0) + 1);
  }
  let bestIp = flows[0]?.dstIp ?? '';
  let bestScore = -1;
  for (const [ip, value] of score) {
    if (value > bestScore) {
      bestIp = ip;
      bestScore = value;
    }
  }
  return bestIp;
}

function toPortProtocol(protocol: NetworkL4Protocol): 'TCP' | 'UDP' {
  return protocol === 'UDP' ? 'UDP' : 'TCP';
}

/** 将过滤后的流量转为收敛同款 AccessAnalyzeGraph，供 AccessRelation3D 渲染 */
function buildTrafficAccessGraph(
  flows: NetworkFlowRecord[],
  filter: TupleFilter
): AccessAnalyzeGraph | null {
  if (flows.length === 0) return null;

  const centerIp = pickCenterIp(flows, filter);
  const inbound = flows.filter((f) => f.dstIp === centerIp);
  const outbound = flows.filter((f) => f.srcIp === centerIp && f.dstIp !== centerIp);

  const portMap = new Map<string, AssetPortGraph>();
  for (const flow of inbound) {
    const protocol = toPortProtocol(flow.protocol);
    const key = `${flow.dstPort}/${protocol}`;
    let port = portMap.get(key);
    if (!port) {
      port = {
        port: flow.dstPort,
        protocol,
        service: flow.appProtocol || protocol,
        highRisk: flow.verdict !== '正常',
        visitors: [],
      };
      portMap.set(key, port);
    }
    if (!port.visitors.some((v) => v.ip === flow.srcIp)) {
      port.visitors.push({ ip: flow.srcIp });
    }
  }

  // 仅有出站时，用出站目的端口合成中心端口环，避免三维图空心
  if (portMap.size === 0 && outbound.length > 0) {
    for (const flow of outbound) {
      const protocol = toPortProtocol(flow.protocol);
      const key = `${flow.srcPort || 0}/${protocol}`;
      if (!portMap.has(key)) {
        portMap.set(key, {
          port: flow.srcPort || 0,
          protocol,
          service: flow.appProtocol || 'egress',
          visitors: [],
        });
      }
    }
  }

  const destinations: AccessPeer[] = [];
  for (const flow of outbound) {
    if (!destinations.some((d) => d.ip === flow.dstIp && d.port === flow.dstPort)) {
      destinations.push({
        ip: flow.dstIp,
        port: flow.dstPort,
      });
    }
  }

  const ports = Array.from(portMap.values());
  if (ports.length === 0) {
    ports.push({
      port: Number(filter.dstPort) || 0,
      protocol: filter.protocol === 'UDP' ? 'UDP' : 'TCP',
      service: 'flow',
      visitors: [],
    });
  }

  return {
    kind: 'service',
    id: `traffic-${centerIp}`,
    title: centerIp,
    ip: centerIp,
    hostname: centerIp,
    ports,
    destinations,
  };
}

export function NetworkTrafficView() {
  const {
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
  const [graphTheme, setGraphTheme] = useState<AccessRelation3DTheme>(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark')
      ? 'dark'
      : 'light'
  );
  const [graphFilter, setGraphFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [rawFilter, setRawFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [timeFilter, setTimeFilter] = useState<TimeFilter>(EMPTY_TIME);
  const [keyword, setKeyword] = useState('');
  const [graphKey, setGraphKey] = useState(0);

  useEffect(() => {
    const syncTheme = () => {
      const dark = document.documentElement.classList.contains('dark');
      setGraphTheme((prev) => {
        const next: AccessRelation3DTheme = dark ? 'dark' : 'light';
        return prev === next ? prev : next;
      });
    };
    syncTheme();
    const observer = new MutationObserver(syncTheme);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });
    return () => observer.disconnect();
  }, []);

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

  const graphFlows = useMemo(
    () => NETWORK_FLOWS.filter((row) => matchTuple(row, graphFilter)),
    [graphFilter]
  );

  const accessGraph = useMemo(
    () => buildTrafficAccessGraph(graphFlows, graphFilter),
    [graphFlows, graphFilter]
  );

  const graphStats = useMemo(() => {
    if (!accessGraph) {
      return { ports: 0, visitors: 0, destinations: 0 };
    }
    const visitors = new Set<string>();
    for (const port of accessGraph.ports) {
      for (const v of port.visitors) visitors.add(v.ip);
    }
    return {
      ports: accessGraph.ports.length,
      visitors: visitors.size,
      destinations: accessGraph.destinations.length,
    };
  }, [accessGraph]);

  const isGraphDark = graphTheme === 'dark' || graphTheme === 'space';

  const rawFlows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return NETWORK_FLOWS.filter((row) => {
      if (!matchTuple(row, rawFilter)) return false;
      if (!matchTime(row, timeFilter)) return false;
      if (!q) return true;
      const blob =
        `${row.timestamp} ${row.srcIp} ${row.srcPort} ${row.dstIp} ${row.dstPort} ${row.protocol} ${row.appProtocol ?? ''}`.toLowerCase();
      return blob.includes(q);
    });
  }, [rawFilter, timeFilter, keyword]);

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
    setRawFilter((prev) => ({ ...prev, [key]: value }));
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

  return (
    <div className="space-y-4">
      <PageHeader
        title="网络流量"
        subtitle="访问关系与原始流量列表 · 自动覆盖默认私网（RFC1918）、资产子网与公网访问源"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <AegisButton
              variant="default"
              leftIcon={<SlidersHorizontal className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />}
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
                  pushToast('success', '已开启基线学习期', '不设到期日，手动结束前范围内新访问将记为正常基线。');
                }}
              >
                {learningPhase === 'ended' ? '重新开启学习' : '开始学习'}
              </AegisButton>
            )}
          </div>
        }
      />

      {learningPhase === 'learning' ? (
        <div className="rounded-2xl border border-violet-300/85 dark:border-violet-400/35 bg-violet-50/75 dark:bg-violet-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 text-[12px] text-slate-700 dark:text-slate-200">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-violet-600 text-white">
              <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
              学习中，新的访问会记为正常基线
            </span>
            <span>
              范围包含：标准私网（RFC1918）+ 资产子网（{assetSubnets.length} 段）+ 公网访问源（{publicAccessSources.length}/{maxPublicAccessSources} 个）；任一端不在范围内不写入。
            </span>
          </div>
          <span className="text-[11.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
            不设到期日 · 仅手动结束
          </span>
        </div>
      ) : learningPhase === 'ended' ? (
        <div className="rounded-2xl border border-emerald-300/75 dark:border-emerald-400/25 bg-emerald-50/65 dark:bg-emerald-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 text-[12px] text-slate-700 dark:text-slate-200">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-600 text-white">
              <ShieldCheck className="w-3.5 h-3.5" />
              常态基线监控中
            </span>
            <span>
              已确认基线 {confirmedBaselineCount} 条持续生效；范围内新出现访问将标为未确认并进入基线异常（当前 {unconfirmedBaselineCount} 条待确认）。
            </span>
          </div>
          <span className="text-[11.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
            资产子网自动同步 · 公网源可编辑
          </span>
        </div>
      ) : (
        <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-slate-900/50 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 text-[12px] text-slate-600 dark:text-slate-300">
            <Clock className="w-4 h-4 text-slate-500" />
            <span>尚未开启基线学习，点击右上角「开始学习」开始收敛访问基线。</span>
          </div>
        </div>
      )}

      <AegisTabs
        variant="segmented"
        value={tab}
        onChange={setTab}
        ariaLabel="网络流量视图切换"
        items={[
          { id: 'graph', label: '访问关系', icon: GitBranch, count: graphFlows.length },
          { id: 'baseline', label: '访问关系基线', icon: ShieldCheck, count: baselineRelations.length },
          { id: 'raw', label: '原始流量', icon: List, count: rawFlows.length },
        ]}
      />

      {tab === 'graph' ? (
        <div className="space-y-3">
          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-[12.5px] font-semibold text-[var(--c-text)]">五元组过滤</p>
                <p className="mt-0.5 text-[11.5px] text-[var(--c-text-muted)]">
                  过滤后以命中最多的目的 IP 为中心，重建端口访问关系立体图
                </p>
              </div>
              <p className="text-[12px] text-[var(--c-text-muted)]">
                匹配{' '}
                <span className="font-mono tabular-nums font-semibold text-[var(--c-text)]">
                  {graphFlows.length}
                </span>{' '}
                条流量
              </p>
            </div>
            <div className="flex flex-wrap items-end gap-2.5">
              <FilterInput
                label="源 IP"
                value={graphFilter.srcIp}
                onChange={(v) => updateGraph('srcIp', v)}
                placeholder="10.24.18.14"
                className="w-[150px]"
              />
              <FilterInput
                label="源端口"
                value={graphFilter.srcPort}
                onChange={(v) => updateGraph('srcPort', v)}
                placeholder="任意"
                className="w-[100px]"
              />
              <span className="hidden sm:inline-flex h-8 items-center text-[var(--c-text-muted)] pb-0.5">
                <ArrowRightLeft className="w-3.5 h-3.5" />
              </span>
              <FilterInput
                label="目的 IP"
                value={graphFilter.dstIp}
                onChange={(v) => updateGraph('dstIp', v)}
                placeholder="10.24.50.8"
                className="w-[150px]"
              />
              <FilterInput
                label="目的端口"
                value={graphFilter.dstPort}
                onChange={(v) => updateGraph('dstPort', v)}
                placeholder="443"
                className="w-[100px]"
              />
              <label className="flex flex-col gap-1 w-[120px]">
                <span className="text-[11px] text-[var(--c-text-muted)]">协议</span>
                <AegisSelect
                  value={graphFilter.protocol}
                  onChange={(v) => updateGraph('protocol', v as ProtocolFilter)}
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
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={() => setGraphFilter(EMPTY_TUPLE)}
              >
                重置
              </AegisButton>
            </div>
          </div>

          <div className="relative min-h-[calc(100vh-280px)] h-[calc(100vh-280px)] rounded-[var(--r-lg)] border border-[var(--c-border)] overflow-hidden bg-[var(--c-bg-elevated)] shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]">
            {accessGraph ? (
              <>
                <AccessRelation3D
                  key={`${accessGraph.id}-${graphTheme}-${graphKey}`}
                  graph={accessGraph}
                  theme={graphTheme}
                  showDestinations={accessGraph.destinations.length > 0}
                  className="absolute inset-0 h-full w-full min-h-0 rounded-none"
                />

                {/* 顶部：中心信息 + 图例 + 操作 */}
                <div
                  className={`absolute top-3 left-3 right-3 z-10 flex flex-wrap items-start justify-between gap-3 pointer-events-none`}
                >
                  <div
                    className={`pointer-events-auto rounded-2xl border px-3.5 py-2.5 backdrop-blur-md shadow-lg ${
                      isGraphDark
                        ? 'border-white/10 bg-[#0b1220]/78 text-slate-100'
                        : 'border-slate-200/90 bg-white/88 text-slate-800'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex h-7 w-7 items-center justify-center rounded-xl ${
                          isGraphDark ? 'bg-amber-400/15 text-amber-300' : 'bg-amber-500/12 text-amber-700'
                        }`}
                      >
                        <Server className="w-3.5 h-3.5" />
                      </span>
                      <div className="min-w-0">
                        <p className="text-[11px] opacity-70">中心资产</p>
                        <p className="font-mono text-[13px] font-semibold tabular-nums tracking-tight">
                          {accessGraph.ip}
                        </p>
                      </div>
                    </div>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      <span
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] ${
                          isGraphDark ? 'bg-white/6' : 'bg-slate-100'
                        }`}
                      >
                        <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                        端口 {graphStats.ports}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] ${
                          isGraphDark ? 'bg-white/6' : 'bg-slate-100'
                        }`}
                      >
                        <span className="w-1.5 h-1.5 rounded-full bg-sky-400" />
                        访问源 {graphStats.visitors}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11px] ${
                          isGraphDark ? 'bg-white/6' : 'bg-slate-100'
                        }`}
                      >
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                        目的 {graphStats.destinations}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 pointer-events-auto">
                    <div
                      className={`rounded-2xl border px-3 py-2 backdrop-blur-md shadow-lg text-[11px] ${
                        isGraphDark
                          ? 'border-white/10 bg-[#0b1220]/78 text-slate-200'
                          : 'border-slate-200/90 bg-white/88 text-slate-700'
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                        <span className="inline-flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-amber-400 shadow-[0_0_8px_rgba(245,197,66,0.7)]" />
                          中心 / 端口
                        </span>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-sky-400 shadow-[0_0_8px_rgba(56,189,248,0.7)]" />
                          访问源
                        </span>
                        <span className="inline-flex items-center gap-1.5">
                          <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]" />
                          访问目的
                        </span>
                      </div>
                      <p className={`mt-1.5 ${isGraphDark ? 'text-slate-400' : 'text-slate-500'}`}>
                        拖拽旋转 · 滚轮缩放 · 管线粒子表示流向
                      </p>
                    </div>

                    <div
                      className={`inline-flex items-center gap-1 rounded-2xl border p-1 backdrop-blur-md shadow-lg ${
                        isGraphDark
                          ? 'border-white/10 bg-[#0b1220]/78'
                          : 'border-slate-200/90 bg-white/88'
                      }`}
                      role="group"
                      aria-label="图表主题"
                    >
                      <button
                        type="button"
                        title="浅色图表"
                        onClick={() => setGraphTheme('light')}
                        className={`inline-flex h-8 w-8 items-center justify-center rounded-xl cursor-pointer transition-colors ${
                          !isGraphDark
                            ? 'bg-amber-500 text-white shadow-sm'
                            : 'text-slate-300 hover:bg-white/10 hover:text-white'
                        }`}
                      >
                        <Sun className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        title="深色图表"
                        onClick={() => setGraphTheme('dark')}
                        className={`inline-flex h-8 w-8 items-center justify-center rounded-xl cursor-pointer transition-colors ${
                          isGraphDark
                            ? 'bg-violet-500 text-white shadow-sm'
                            : 'text-slate-500 hover:bg-slate-100'
                        }`}
                      >
                        <Moon className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        title="重置视角"
                        onClick={() => setGraphKey((k) => k + 1)}
                        className={`inline-flex h-8 w-8 items-center justify-center rounded-xl cursor-pointer transition-colors ${
                          isGraphDark
                            ? 'text-slate-300 hover:bg-white/10 hover:text-white'
                            : 'text-slate-500 hover:bg-slate-100'
                        }`}
                      >
                        <Target className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <div className="absolute inset-0 flex items-center justify-center">
                <AegisEmptyState
                  variant="no-results"
                  size="md"
                  title="暂无访问关系"
                  description="调整五元组过滤条件后重试。"
                />
              </div>
            )}
          </div>
        </div>
      ) : tab === 'baseline' ? (
        <div className="space-y-3">
          {/* 模拟观测流量写入判定条 */}
          <form
            onSubmit={handleObserveSubmit}
            className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3.5 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[12.5px] font-semibold text-[var(--c-text)]">
                观测新流量写入访问关系基线（实时范围校验）
              </div>
              <span className="text-[11.5px] text-[var(--c-text-muted)]">
                仅当源 IP 与目的 IP 同时命中「标准私网 / 资产子网 / 公网访问源」之一时才写入
              </span>
            </div>
            <div className="flex flex-wrap items-end gap-2.5">
              <FilterInput
                label="源 IP"
                value={obsSrcIp}
                onChange={setObsSrcIp}
                placeholder="198.51.100.24"
                className="w-[160px]"
              />
              <FilterInput
                label="目的 IP"
                value={obsDstIp}
                onChange={setObsDstIp}
                placeholder="10.24.50.8"
                className="w-[160px]"
              />
              <FilterInput
                label="目的端口"
                value={obsDstPort}
                onChange={setObsDstPort}
                placeholder="443"
                className="w-[96px]"
              />
              <label className="flex flex-col gap-1 w-[110px]">
                <span className="text-[11px] text-[var(--c-text-muted)]">协议</span>
                <AegisSelect
                  value={obsProtocol}
                  onChange={(v) => setObsProtocol(v as 'TCP' | 'UDP' | 'ICMP')}
                  groupLabel="协议"
                  options={[
                    { value: 'TCP', label: 'TCP' },
                    { value: 'UDP', label: 'UDP' },
                    { value: 'ICMP', label: 'ICMP' },
                  ]}
                  className="w-full"
                />
              </label>
              <AegisButton
                type="submit"
                variant="primary"
                size="table"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
              >
                采集并判定入库
              </AegisButton>
            </div>
            {observeFeedback && (
              <div
                className={`rounded-xl px-3 py-2 text-[12px] flex items-center gap-2 border ${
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
            <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]">
              {(
                [
                  { id: 'all', label: '全部访问关系', count: baselineRelations.length },
                  { id: 'confirmed', label: '已确认（正常基线）', count: confirmedBaselineCount },
                  { id: 'unconfirmed', label: '未确认（基线异常）', count: unconfirmedBaselineCount },
                ] as { id: BaselineStatusFilter; label: string; count: number }[]
              ).map((opt) => {
                const active = baselineFilter === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setBaselineFilter(opt.id)}
                    className={`inline-flex items-center gap-1.5 h-[28px] px-3 rounded-[9px] text-xs transition-colors whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <span>{opt.label}</span>
                    <span className="font-mono text-[11px] tabular-nums opacity-75">{opt.count}</span>
                  </button>
                );
              })}
            </div>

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

          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[920px]">
                <thead>
                  <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                    <th className="px-4 py-3 min-w-[140px]">源 IP</th>
                    <th className="px-3 py-3 min-w-[170px]">目的 IP : 端口</th>
                    <th className="px-3 py-3 w-[90px]">协议</th>
                    <th className="px-3 py-3 min-w-[160px]">范围匹配</th>
                    <th className="px-3 py-3 w-[88px] text-right">命中次数</th>
                    <th className="px-3 py-3 w-[156px]">最近活跃</th>
                    <th className="px-3 py-3 w-[150px]">基线状态</th>
                    <th className="px-4 py-3 w-[130px] text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
                  {filteredBaselineRelations.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="p-0">
                        <AegisEmptyState
                          variant="no-results"
                          size="md"
                          title="暂无符合条件的访问关系"
                          description={
                            baselineFilter === 'unconfirmed'
                              ? learningPhase === 'learning'
                                ? '学习期内范围内的访问直接记为正常基线，不进入基线异常。'
                                : '当前无待确认的基线异常。'
                              : '可通过上方流量采集框观测并记录新访问关系。'
                          }
                        />
                      </td>
                    </tr>
                  ) : (
                    filteredBaselineRelations.map((row) => (
                      <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                        <td className="px-4 py-3 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                          {row.srcIp}
                        </td>
                        <td className="px-3 py-3 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                          {row.dstIp}
                          <span className="text-violet-600 dark:text-violet-300">:{row.dstPort}</span>
                        </td>
                        <td className="px-3 py-3 align-middle font-mono text-[12px] text-[var(--c-text-muted)]">
                          {row.protocol}
                          {row.appProtocol ? ` · ${row.appProtocol}` : ''}
                        </td>
                        <td className="px-3 py-3 align-middle text-[12px] text-[var(--c-text-muted)]">
                          {row.scopeHint}
                        </td>
                        <td className="px-3 py-3 align-middle text-right font-mono text-[12px] tabular-nums text-[var(--c-text)]">
                          {row.hitCount}
                        </td>
                        <td className="px-3 py-3 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                          {row.lastSeenAt}
                        </td>
                        <td className="px-3 py-3 align-middle">
                          {row.confirmStatus === 'confirmed' ? (
                            <span className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300">
                              <CheckCircle2 className="w-3 h-3" />
                              已确认 · 正常基线
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-semibold bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300">
                              <AlertTriangle className="w-3 h-3" />
                              未确认 · 基线异常
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 align-middle text-right">
                          {row.confirmStatus === 'unconfirmed' ? (
                            <AegisButton
                              variant="primary"
                              size="table"
                              onClick={() => {
                                confirmBaselineRelation(row.id);
                                pushToast(
                                  'success',
                                  '已确认纳入正常基线',
                                  `${row.srcIp} → ${row.dstIp}:${row.dstPort}`
                                );
                              }}
                            >
                              确认基线
                            </AegisButton>
                          ) : (
                            <span className="text-[11.5px] text-[var(--c-text-muted)]">已纳入基线</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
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
                    <th className="px-4 py-3 w-[168px]">时间</th>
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
                          <span className="font-mono tabular-nums text-[var(--c-text)]">{row.srcPort}</span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                            {row.dstIp}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle text-right">
                          <span className="font-mono tabular-nums text-[var(--c-text)]">{row.dstPort}</span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12px] text-[var(--c-text)]">{row.protocol}</span>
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
