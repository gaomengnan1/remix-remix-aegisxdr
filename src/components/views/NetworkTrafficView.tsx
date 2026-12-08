import React, { useMemo, useState } from 'react';
import { GitBranch, List, RotateCcw, Search, X } from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';
import { AegisButton, AegisTabs } from '../ui';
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

type TrafficTab = 'graph' | 'raw';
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
  const [tab, setTab] = useState<TrafficTab>('graph');
  const [graphTheme, setGraphTheme] = useState<AccessRelation3DTheme>('space');
  const [graphFilter, setGraphFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [rawFilter, setRawFilter] = useState<TupleFilter>(EMPTY_TUPLE);
  const [timeFilter, setTimeFilter] = useState<TimeFilter>(EMPTY_TIME);
  const [keyword, setKeyword] = useState('');

  const graphFlows = useMemo(
    () => NETWORK_FLOWS.filter((row) => matchTuple(row, graphFilter)),
    [graphFilter]
  );

  const accessGraph = useMemo(
    () => buildTrafficAccessGraph(graphFlows, graphFilter),
    [graphFlows, graphFilter]
  );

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

  const updateGraph = <K extends keyof TupleFilter>(key: K, value: TupleFilter[K]) => {
    setGraphFilter((prev) => ({ ...prev, [key]: value }));
  };

  const updateRaw = <K extends keyof TupleFilter>(key: K, value: TupleFilter[K]) => {
    setRawFilter((prev) => ({ ...prev, [key]: value }));
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="网络流量"
        subtitle="访问关系与原始流量列表，按时间与五元组检索"
      />

      <AegisTabs
        variant="segmented"
        value={tab}
        onChange={setTab}
        ariaLabel="网络流量视图切换"
        items={[
          { id: 'graph', label: '访问关系', icon: GitBranch, count: graphFlows.length },
          { id: 'raw', label: '原始流量', icon: List, count: rawFlows.length },
        ]}
      />

      {tab === 'graph' ? (
        <div className="space-y-3">
          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3.5">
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
              <p className="ml-auto text-[12px] text-[var(--c-text-muted)] pb-1.5">
                匹配{' '}
                <span className="font-mono tabular-nums text-[var(--c-text)]">{graphFlows.length}</span>{' '}
                条流量
              </p>
            </div>
          </div>

          <div className="relative min-h-[calc(100vh-260px)] h-[calc(100vh-260px)] rounded-[var(--r-lg)] border border-[var(--c-border)] overflow-hidden">
            {accessGraph ? (
              <>
                  <div
                    className={`absolute top-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2 rounded-lg px-3 py-2 text-[11px] backdrop-blur-sm ${
                    graphTheme === 'space'
                      ? 'bg-black/55 text-slate-200'
                      : 'bg-slate-700/55 text-slate-100'
                  }`}
                >
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-full bg-[#f5c542]" />
                      中心节点 {accessGraph.ip}
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2 h-2 rounded-full border border-[#f5c542] bg-[#f5c542]/40" />
                      开放端口
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-full bg-[#7dd3fc]" />
                      访问源
                    </span>
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-full bg-[#6ee7b7]" />
                      访问目的
                    </span>
                    <span className="opacity-70">拖拽旋转 · 滚轮缩放</span>
                  </div>

                  <div
                    className="inline-flex items-center rounded-md border border-white/15 bg-black/20 p-0.5"
                    role="group"
                    aria-label="背景切换"
                  >
                    <button
                      type="button"
                      onClick={() => setGraphTheme('space')}
                      className={`px-2.5 py-1 rounded-[5px] text-[11px] cursor-pointer transition-colors ${
                        graphTheme === 'space'
                          ? 'bg-[#f5c542] text-slate-900 font-semibold'
                          : 'text-slate-300 hover:text-white'
                      }`}
                    >
                      深色
                    </button>
                    <button
                      type="button"
                      onClick={() => setGraphTheme('grid')}
                      className={`px-2.5 py-1 rounded-[5px] text-[11px] cursor-pointer transition-colors ${
                        graphTheme === 'grid'
                          ? 'bg-slate-700 text-white font-semibold'
                          : graphTheme === 'space'
                            ? 'text-slate-300 hover:text-white'
                            : 'text-slate-500 hover:text-slate-800'
                      }`}
                    >
                      灰色网格
                    </button>
                  </div>
                </div>
                <AccessRelation3D
                  key={`${accessGraph.id}-${graphTheme}`}
                  graph={accessGraph}
                  theme={graphTheme}
                  showDestinations={accessGraph.destinations.length > 0}
                  className="absolute inset-0 h-full w-full min-h-0 rounded-none"
                />
              </>
            ) : (
              <AegisEmptyState
                variant="no-results"
                size="md"
                title="暂无访问关系"
                description="调整五元组过滤条件后重试。"
              />
            )}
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
    </div>
  );
}
