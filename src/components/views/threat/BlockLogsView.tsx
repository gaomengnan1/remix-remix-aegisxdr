import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Ban,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Network,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Telescope,
} from 'lucide-react';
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
  INITIAL_LIVE_BLOCKS,
  LIVE_BLOCK_POOL,
  LiveBlockRecord,
  POLICY_BLOCK_LOGS,
  PolicyBlockLog,
} from '../../../data/workbenchData';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import { SecondaryMenuId } from '../../../types/navigation';
import { SourceEgressAnalyzeModal } from '../workbench/SourceEgressAnalyzeModal';

export type BlockLogsTab = 'policy' | 'ndr';

interface BlockLogsViewProps {
  activeSubId: SecondaryMenuId;
  onTabNavigate: (tab: BlockLogsTab) => void;
}

function resolveTab(activeSubId: SecondaryMenuId): BlockLogsTab {
  if (activeSubId === 'block-logs-ndr') return 'ndr';
  return 'policy';
}

const NDR_SEED: LiveBlockRecord[] = [
  ...INITIAL_LIVE_BLOCKS,
  ...LIVE_BLOCK_POOL.slice(0, 6).map((row, idx) => ({
    ...row,
    id: `ndr-seed-${idx + 1}`,
    blockedAt: `07:${String(50 - idx * 3).padStart(2, '0')}:${String(12 + idx * 7).padStart(2, '0')}`,
  })),
];

function splitDateTime(ts: string): { date: string; time: string } {
  const parts = ts.trim().split(/\s+/);
  if (parts.length >= 2) {
    return { date: parts[0], time: parts[1] };
  }
  return { date: '', time: ts };
}

function getPolicyActionStyle(action: PolicyBlockLog['action']) {
  if (action === '隔离') {
    return {
      dot: 'bg-amber-500',
      text: 'text-amber-700 dark:text-amber-400',
    };
  }
  if (action === '告警并阻断') {
    return {
      dot: 'bg-rose-500',
      text: 'text-rose-600 dark:text-rose-400',
    };
  }
  return {
    dot: 'bg-violet-500',
    text: 'text-violet-700 dark:text-violet-400',
  };
}

function PolicyLogsSection({
  kpiCollapsed,
  onExpandKpi,
}: {
  kpiCollapsed: boolean;
  onExpandKpi: () => void;
}) {
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const [keyword, setKeyword] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | PolicyBlockLog['action']>('all');
  const [sensorFilter, setSensorFilter] = useState<'all' | PolicyBlockLog['sensor']>('all');
  const [hideWhitelisted, setHideWhitelisted] = useState(false);
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [sortActive, setSortActive] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [analyzeRow, setAnalyzeRow] = useState<PolicyBlockLog | null>(null);

  const stats = useMemo(() => {
    const blockCount = POLICY_BLOCK_LOGS.filter((r) => r.action === '阻断').length;
    const alertBlockCount = POLICY_BLOCK_LOGS.filter((r) => r.action === '告警并阻断').length;
    const isolateCount = POLICY_BLOCK_LOGS.filter((r) => r.action === '隔离').length;
    const agentCount = POLICY_BLOCK_LOGS.filter((r) => r.sensor === 'AGENT').length;
    const ndrCount = POLICY_BLOCK_LOGS.filter((r) => r.sensor === 'NDR').length;
    const whitelistedCount = POLICY_BLOCK_LOGS.filter((r) => whitelistSet.has(r.srcIp)).length;
    return {
      total: POLICY_BLOCK_LOGS.length,
      blockCount,
      alertBlockCount,
      isolateCount,
      agentCount,
      ndrCount,
      whitelistedCount,
    };
  }, [whitelistSet]);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const list = POLICY_BLOCK_LOGS.filter((r) => {
      if (actionFilter !== 'all' && r.action !== actionFilter) return false;
      if (sensorFilter !== 'all' && r.sensor !== sensorFilter) return false;
      if (hideWhitelisted && whitelistSet.has(r.srcIp)) return false;
      if (
        q &&
        !`${r.policyName} ${r.action} ${r.srcIp} ${r.dstIp}:${r.dstPort} ${r.reason} ${r.sensor}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    if (!sortActive) return list;
    return [...list].sort((a, b) => {
      const cmp = a.time.localeCompare(b.time);
      return sortOrder === 'asc' ? cmp : -cmp;
    });
  }, [keyword, actionFilter, sensorFilter, hideWhitelisted, whitelistSet, sortActive, sortOrder]);

  const hasActiveFilter =
    keyword.trim().length > 0 ||
    actionFilter !== 'all' ||
    sensorFilter !== 'all' ||
    hideWhitelisted;

  const resetFilters = () => {
    setKeyword('');
    setActionFilter('all');
    setSensorFilter('all');
    setHideWhitelisted(false);
    setSortActive(false);
    setPage(1);
  };

  useEffect(() => {
    setPage(1);
  }, [keyword, actionFilter, sensorFilter, hideWhitelisted, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize));
  const safePage = Math.min(page, totalPages);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, safePage, pageSize]);

  const handleCopyIp = (e: React.MouseEvent, ip: string, key: string) => {
    e.stopPropagation();
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ip).catch(() => {});
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  };

  const columns = useMemo<AegisTableColumn<PolicyBlockLog>[]>(
    () => [
      {
        key: 'policyName',
        header: '策略名称 / 阻断原因',
        widthClass: 'min-w-[230px]',
        render: (row) => (
          <div className="min-w-0">
            <p
              title={row.policyName}
              className="text-[13px] font-semibold text-slate-900 dark:text-white truncate max-w-[250px] leading-5"
            >
              {row.policyName}
            </p>
            <p
              title={row.reason}
              className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[270px] leading-4"
            >
              {row.reason}
            </p>
          </div>
        ),
      },
      {
        key: 'srcIp',
        header: '攻击源 IP',
        widthClass: 'w-[164px]',
        render: (row) => {
          const whitelisted = whitelistSet.has(row.srcIp);
          const copyId = `policy-src-${row.id}`;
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
                  onClick={(e) => handleCopyIp(e, row.srcIp, copyId)}
                  className={`p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-opacity ${
                    isCopied
                      ? 'opacity-100 text-emerald-600 dark:text-emerald-400'
                      : 'opacity-0 group-hover/ip:opacity-100 focus-visible:opacity-100'
                  }`}
                >
                  {isCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                </button>
              </div>
              <div className="mt-0.5 text-[11px] leading-4">
                {whitelisted ? (
                  <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                    已加入白名单
                  </span>
                ) : (
                  <span className="text-slate-400 dark:text-slate-500">策略命中源</span>
                )}
              </div>
            </div>
          );
        },
      },
      {
        key: 'dst',
        header: '受访目的',
        widthClass: 'w-[168px]',
        render: (row) => (
          <div className="min-w-0 whitespace-nowrap font-mono tabular-nums">
            <div className="text-[12.5px] font-medium text-slate-800 dark:text-slate-200 leading-5">
              {row.dstIp}:{row.dstPort}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
              目的端口 {row.dstPort}
            </div>
          </div>
        ),
      },
      {
        key: 'action',
        header: '执行动作',
        widthClass: 'w-[110px]',
        render: (row) => {
          const st = getPolicyActionStyle(row.action);
          return (
            <span
              className={`inline-flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap ${st.text}`}
            >
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${st.dot}`} />
              <span>{row.action}</span>
            </span>
          );
        },
      },
      {
        key: 'sensor',
        header: '探针类型',
        widthClass: 'w-[88px]',
        render: (row) => (
          <span
            className={`font-mono text-[12px] font-semibold whitespace-nowrap ${
              row.sensor === 'AGENT'
                ? 'text-sky-600 dark:text-sky-400'
                : 'text-violet-600 dark:text-violet-400'
            }`}
          >
            {row.sensor}
          </span>
        ),
      },
      {
        key: 'time',
        header: '触发时间',
        sortable: true,
        widthClass: 'w-[116px]',
        render: (row) => {
          const { date, time } = splitDateTime(row.time);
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
    ],
    [copiedKey, whitelistSet]
  );

  const getRowActions = (row: PolicyBlockLog): AegisTableRowAction<PolicyBlockLog>[] => {
    const whitelisted = whitelistSet.has(row.srcIp);
    return [
      {
        id: 'analyze',
        label: '外联分析',
        tone: 'primary',
        icon: <Telescope className="w-3 h-3" />,
        onClick: (r) => setAnalyzeRow(r),
      },
      {
        id: 'whitelist',
        label: whitelisted ? '已加白' : '加白',
        tone: 'default',
        icon: <ShieldCheck className="w-3 h-3" />,
        disabled: whitelisted,
        onClick: (r) =>
          addWhitelistIp(r.srcIp, `策略阻断加白 · ${r.policyName}`, '监控加白'),
      },
    ];
  };

  return (
    <div className="space-y-4">
      {/* 可折叠概览区（对齐攻击面） */}
      {kpiCollapsed ? (
        <section
          aria-label="策略阻断概览收起摘要"
          className="rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => setActionFilter('all')}
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                actionFilter === 'all'
                  ? 'text-slate-900 dark:text-white font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldBan className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>策略阻断</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.total}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() =>
                setActionFilter((prev) => (prev === '告警并阻断' ? 'all' : '告警并阻断'))
              }
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                actionFilter === '告警并阻断'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-rose-600 dark:hover:text-rose-400'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>告警并阻断</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.alertBlockCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => setActionFilter((prev) => (prev === '隔离' ? 'all' : '隔离'))}
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                actionFilter === '隔离'
                  ? 'text-amber-600 dark:text-amber-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-amber-600 dark:hover:text-amber-400'
              }`}
            >
              <Ban className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>主机隔离</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.isolateCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <Server className="w-3.5 h-3.5 text-sky-500 shrink-0" />
              <span>AGENT / NDR</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.agentCount}
              </strong>
              <span className="text-slate-400 font-mono">/ {stats.ndrCount}</span>
            </span>
          </div>

          <button
            type="button"
            onClick={onExpandKpi}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors shrink-0 cursor-pointer"
          >
            <span>展开指标卡</span>
            <ChevronDown className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="策略阻断审计概览"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          <div
            role="button"
            tabIndex={0}
            onClick={() => setActionFilter((prev) => (prev === '阻断' ? 'all' : '阻断'))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActionFilter((prev) => (prev === '阻断' ? 'all' : '阻断'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              actionFilter === '阻断'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldBan className="w-3.5 h-3.5 text-violet-500" />
                <span>纯策略阻断</span>
              </span>
              <span className="text-[11px]">共 {stats.total} 条</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {stats.blockCount}
              </strong>
              <span className="text-xs text-slate-400">条命中</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setActionFilter((prev) => (prev === '告警并阻断' ? 'all' : '告警并阻断'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActionFilter((prev) => (prev === '告警并阻断' ? 'all' : '告警并阻断'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              actionFilter === '告警并阻断'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
                <span>告警并阻断</span>
              </span>
              <span className="text-[11px] text-rose-500">高优先级</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-rose-600 dark:text-rose-400 tabular-nums leading-none">
                {stats.alertBlockCount}
              </strong>
              <span className="text-xs text-slate-400">条命中</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => setActionFilter((prev) => (prev === '隔离' ? 'all' : '隔离'))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActionFilter((prev) => (prev === '隔离' ? 'all' : '隔离'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              actionFilter === '隔离'
                ? 'border-amber-300/90 dark:border-amber-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Ban className="w-3.5 h-3.5 text-amber-500" />
                <span>主机隔离执行</span>
              </span>
              <span className="text-[11px]">自动遏制</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-amber-600 dark:text-amber-400 tabular-nums leading-none">
                {stats.isolateCount}
              </strong>
              <span className="text-xs text-slate-400">条记录</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => setSensorFilter((prev) => (prev === 'AGENT' ? 'all' : 'AGENT'))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setSensorFilter((prev) => (prev === 'AGENT' ? 'all' : 'AGENT'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              sensorFilter === 'AGENT'
                ? 'border-sky-300/90 dark:border-sky-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Server className="w-3.5 h-3.5 text-sky-500" />
                <span>Agent / NDR 执行</span>
              </span>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                已加白 {stats.whitelistedCount}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {stats.agentCount}
              </strong>
              <span className="text-xs text-slate-400 font-mono">/ NDR {stats.ndrCount}</span>
            </div>
          </div>
        </section>
      )}

      {/* 两层磨砂过滤工具栏 + 表格 + 胶囊分页 */}
      <div className="space-y-3">
        <div className="rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[220px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索策略名称、源/目的 IP、端口或阻断原因..."
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
              />
            </div>

            <div className="w-32 shrink-0">
              <AegisSelect
                variant="standard"
                value={actionFilter}
                active={actionFilter !== 'all'}
                onChange={(v) => setActionFilter(v as 'all' | PolicyBlockLog['action'])}
                options={[
                  { value: 'all', label: '全部动作' },
                  { value: '阻断', label: '阻断' },
                  { value: '告警并阻断', label: '告警并阻断' },
                  { value: '隔离', label: '隔离' },
                ]}
              />
            </div>

            <div className="w-28 shrink-0">
              <AegisSelect
                variant="standard"
                value={sensorFilter}
                active={sensorFilter !== 'all'}
                onChange={(v) => setSensorFilter(v as 'all' | PolicyBlockLog['sensor'])}
                options={[
                  { value: 'all', label: '全部探针' },
                  { value: 'AGENT', label: 'AGENT' },
                  { value: 'NDR', label: 'NDR' },
                ]}
              />
            </div>
          </div>

          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">
                快捷筛选
              </span>

              {(
                [
                  { id: 'AGENT' as const, label: '仅看 AGENT', count: stats.agentCount },
                  { id: 'NDR' as const, label: '仅看 NDR', count: stats.ndrCount },
                ] as const
              ).map((item) => {
                const active = sensorFilter === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="checkbox"
                    aria-checked={active}
                    onClick={() => setSensorFilter((prev) => (prev === item.id ? 'all' : item.id))}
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
                    <span>{item.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active
                          ? 'text-violet-600 dark:text-violet-300'
                          : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {item.count}
                    </span>
                  </button>
                );
              })}

              <button
                type="button"
                role="checkbox"
                aria-checked={hideWhitelisted}
                onClick={() => setHideWhitelisted((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  hideWhitelisted
                    ? 'bg-emerald-50/90 dark:bg-emerald-500/15 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-200 font-medium'
                    : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                    hideWhitelisted
                      ? 'bg-emerald-600 border-emerald-600 text-white'
                      : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                  }`}
                >
                  {hideWhitelisted && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
                <span>排除已加白</span>
              </button>
            </div>

            <div className="flex items-center gap-2 pl-2.5 border-l border-slate-200/80 dark:border-white/[0.08] text-[11px] shrink-0">
              <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {hasActiveFilter
                  ? `命中 ${filteredRows.length}/${POLICY_BLOCK_LOGS.length}`
                  : `共 ${POLICY_BLOCK_LOGS.length} 条`}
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

        {filteredRows.length === 0 ? (
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的策略阻断日志"
            description="当前筛选条件未命中任何策略阻断记录，可重置筛选后查看全量审计日志。"
            actionLabel="重置全部筛选"
            onAction={resetFilters}
          />
        ) : (
          <>
            <AegisTable
              variant="glass"
              rowLines={2}
              columns={columns}
              data={pagedRows}
              rowKey={(r) => r.id}
              sortKey={sortActive ? 'time' : ''}
              sortOrder={sortOrder}
              onSort={() => {
                if (!sortActive) {
                  setSortActive(true);
                  setSortOrder('asc');
                } else if (sortOrder === 'asc') {
                  setSortOrder('desc');
                } else {
                  setSortActive(false);
                }
              }}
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

      <SourceEgressAnalyzeModal
        open={Boolean(analyzeRow)}
        srcIp={analyzeRow?.srcIp ?? null}
        seed={
          analyzeRow
            ? { dstIp: analyzeRow.dstIp, dstPort: analyzeRow.dstPort }
            : null
        }
        policyName={analyzeRow?.policyName}
        blockContext={
          analyzeRow
            ? {
                action: analyzeRow.action,
                reason: analyzeRow.reason,
                sensor: analyzeRow.sensor,
                time: analyzeRow.time,
                whitelisted: whitelistSet.has(analyzeRow.srcIp),
                onWhitelist: () =>
                  addWhitelistIp(
                    analyzeRow.srcIp,
                    `策略阻断加白 · ${analyzeRow.policyName}`,
                    '监控加白'
                  ),
              }
            : null
        }
        onClose={() => setAnalyzeRow(null)}
      />
    </div>
  );
}

function NdrLogsSection({
  kpiCollapsed,
  onExpandKpi,
}: {
  kpiCollapsed: boolean;
  onExpandKpi: () => void;
}) {
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const [keyword, setKeyword] = useState('');
  const [protocolFilter, setProtocolFilter] = useState<'all' | 'TCP' | 'UDP' | 'ICMP'>('all');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [sortActive, setSortActive] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [analyzeRow, setAnalyzeRow] = useState<LiveBlockRecord | null>(null);

  const stats = useMemo(() => {
    const tcpCount = NDR_SEED.filter((r) => r.protocol.toUpperCase() === 'TCP').length;
    const udpCount = NDR_SEED.filter((r) => r.protocol.toUpperCase() === 'UDP').length;
    const icmpCount = NDR_SEED.filter((r) => r.protocol.toUpperCase() === 'ICMP').length;
    const uniqueSrc = new Set(NDR_SEED.map((r) => r.srcIp)).size;
    return {
      total: NDR_SEED.length,
      tcpCount,
      udpCount,
      icmpCount,
      uniqueSrc,
    };
  }, []);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const list = NDR_SEED.filter((r) => {
      if (protocolFilter !== 'all' && r.protocol.toUpperCase() !== protocolFilter) return false;
      if (
        q &&
        !`${r.srcIp}:${r.srcPort} ${r.dstIp}:${r.dstPort} ${r.protocol} ${r.reason} ${r.blockedAt}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    if (!sortActive) return list;
    return [...list].sort((a, b) => {
      const cmp = a.blockedAt.localeCompare(b.blockedAt);
      return sortOrder === 'asc' ? cmp : -cmp;
    });
  }, [keyword, protocolFilter, sortActive, sortOrder]);

  const hasActiveFilter = keyword.trim().length > 0 || protocolFilter !== 'all';

  const resetFilters = () => {
    setKeyword('');
    setProtocolFilter('all');
    setSortActive(false);
    setPage(1);
  };

  useEffect(() => {
    setPage(1);
  }, [keyword, protocolFilter, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize));
  const safePage = Math.min(page, totalPages);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, safePage, pageSize]);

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

  const columns = useMemo<AegisTableColumn<LiveBlockRecord>[]>(
    () => [
      {
        key: 'src',
        header: '攻击源（IP : 端口）',
        widthClass: 'w-[210px]',
        render: (row) => {
          const text = `${row.srcIp}:${row.srcPort}`;
          const copyId = `ndr-src-${row.id}`;
          const isCopied = copiedKey === copyId;
          return (
            <div className="min-w-0 whitespace-nowrap group/ip">
              <div className="flex items-center gap-1.5 leading-5">
                <span className="font-mono text-[12.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  {row.srcIp}
                </span>
                <button
                  type="button"
                  aria-label={`复制源端点 ${text}`}
                  onClick={(e) => handleCopyText(e, text, copyId)}
                  className={`p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-opacity ${
                    isCopied
                      ? 'opacity-100 text-emerald-600 dark:text-emerald-400'
                      : 'opacity-0 group-hover/ip:opacity-100 focus-visible:opacity-100'
                  }`}
                >
                  {isCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                </button>
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums leading-4">
                源端口 :{row.srcPort}
              </div>
            </div>
          );
        },
      },
      {
        key: 'dst',
        header: '受访目的（IP : 端口）',
        widthClass: 'w-[200px]',
        render: (row) => (
          <div className="min-w-0 whitespace-nowrap font-mono tabular-nums">
            <div className="text-[12.5px] font-medium text-slate-800 dark:text-slate-200 leading-5">
              {row.dstIp}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
              目的端口 :{row.dstPort}
            </div>
          </div>
        ),
      },
      {
        key: 'protocol',
        header: '协议',
        widthClass: 'w-[92px]',
        render: (row) => (
          <span
            className={`font-mono text-[12px] font-semibold whitespace-nowrap ${
              row.protocol.toUpperCase() === 'TCP'
                ? 'text-violet-600 dark:text-violet-400'
                : row.protocol.toUpperCase() === 'UDP'
                ? 'text-sky-600 dark:text-sky-400'
                : 'text-amber-600 dark:text-amber-400'
            }`}
          >
            {row.protocol}
          </span>
        ),
      },
      {
        key: 'reason',
        header: '阻断原因',
        widthClass: 'min-w-[230px]',
        render: (row) => (
          <div className="min-w-0">
            <p className="text-[13px] font-medium text-slate-800 dark:text-slate-200 truncate max-w-[320px] leading-5">
              {row.reason}
            </p>
            <p className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
              旁路 NDR 实时阻断 · 五元组拦截
            </p>
          </div>
        ),
      },
      {
        key: 'blockedAt',
        header: '阻断时间',
        sortable: true,
        align: 'right',
        widthClass: 'w-[116px]',
        render: (row) => (
          <div className="whitespace-nowrap font-mono tabular-nums">
            <div className="text-[12.5px] font-semibold text-rose-600 dark:text-rose-400 leading-5">
              {row.blockedAt}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
              实时拦截
            </div>
          </div>
        ),
      },
    ],
    [copiedKey]
  );

  const getRowActions = (row: LiveBlockRecord): AegisTableRowAction<LiveBlockRecord>[] => {
    const whitelisted = whitelistSet.has(row.srcIp);
    return [
      {
        id: 'analyze',
        label: '外联分析',
        tone: 'primary',
        icon: <Telescope className="w-3 h-3" />,
        onClick: (r) => setAnalyzeRow(r),
      },
      {
        id: 'whitelist',
        label: whitelisted ? '已加白' : '加白',
        tone: 'default',
        icon: <ShieldCheck className="w-3 h-3" />,
        disabled: whitelisted,
        onClick: (r) =>
          addWhitelistIp(r.srcIp, `NDR 实时阻断加白 · ${r.reason}`, '监控加白'),
      },
    ];
  };

  return (
    <div className="space-y-4">
      {/* 可折叠概览区 */}
      {kpiCollapsed ? (
        <section
          aria-label="NDR 阻断概览收起摘要"
          className="rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => setProtocolFilter('all')}
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                protocolFilter === 'all'
                  ? 'text-slate-900 dark:text-white font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Activity className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>实时阻断</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.total}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => setProtocolFilter((prev) => (prev === 'TCP' ? 'all' : 'TCP'))}
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                protocolFilter === 'TCP'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-400'
              }`}
            >
              <Network className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>TCP</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.tcpCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => setProtocolFilter((prev) => (prev === 'UDP' ? 'all' : 'UDP'))}
              className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
                protocolFilter === 'UDP'
                  ? 'text-sky-600 dark:text-sky-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-sky-600 dark:hover:text-sky-400'
              }`}
            >
              <Network className="w-3.5 h-3.5 text-sky-500 shrink-0" />
              <span>UDP</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.udpCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <span>独立源 IP</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {stats.uniqueSrc}
              </strong>
            </span>
          </div>

          <button
            type="button"
            onClick={onExpandKpi}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors shrink-0 cursor-pointer"
          >
            <span>展开指标卡</span>
            <ChevronDown className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="NDR 阻断日志概览"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          <div
            role="button"
            tabIndex={0}
            onClick={() => setProtocolFilter('all')}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setProtocolFilter('all');
              }
            }}
            className="rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]"
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Activity className="w-3.5 h-3.5 text-rose-500" />
                <span>NDR 实时阻断</span>
              </span>
              <span className="text-[11px]">五元组审计</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-rose-600 dark:text-rose-400 tabular-nums leading-none">
                {stats.total}
              </strong>
              <span className="text-xs text-slate-400">条拦截</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => setProtocolFilter((prev) => (prev === 'TCP' ? 'all' : 'TCP'))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setProtocolFilter((prev) => (prev === 'TCP' ? 'all' : 'TCP'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              protocolFilter === 'TCP'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Network className="w-3.5 h-3.5 text-violet-500" />
                <span>TCP 协议阻断</span>
              </span>
              <span className="text-[11px]">RST / Drop</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {stats.tcpCount}
              </strong>
              <span className="text-xs text-slate-400">条</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => setProtocolFilter((prev) => (prev === 'UDP' ? 'all' : 'UDP'))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setProtocolFilter((prev) => (prev === 'UDP' ? 'all' : 'UDP'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl ${
              protocolFilter === 'UDP'
                ? 'border-sky-300/90 dark:border-sky-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Network className="w-3.5 h-3.5 text-sky-500" />
                <span>UDP 协议阻断</span>
              </span>
              <span className="text-[11px]">ICMP {stats.icmpCount}</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {stats.udpCount}
              </strong>
              <span className="text-xs text-slate-400">条</span>
            </div>
          </div>

          <div className="rounded-2xl px-4 py-3.5 text-left border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border-slate-200/90 dark:border-white/[0.08]">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldBan className="w-3.5 h-3.5 text-amber-500" />
                <span>独立攻击源 IP</span>
              </span>
              <span className="text-[11px]">去重统计</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {stats.uniqueSrc}
              </strong>
              <span className="text-xs text-slate-400">个源</span>
            </div>
          </div>
        </section>
      )}

      {/* 两层磨砂过滤工具栏 + 磨砂表格 + 胶囊分页 */}
      <div className="space-y-3">
        <div className="rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[220px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索源/目的 IP、端口、协议或阻断原因..."
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
              />
            </div>

            <div className="w-28 shrink-0">
              <AegisSelect
                variant="standard"
                value={protocolFilter}
                active={protocolFilter !== 'all'}
                onChange={(v) => setProtocolFilter(v as 'all' | 'TCP' | 'UDP' | 'ICMP')}
                options={[
                  { value: 'all', label: '全部协议' },
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                  { value: 'ICMP', label: 'ICMP' },
                ]}
              />
            </div>
          </div>

          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">
                传输协议
              </span>
              <div
                role="group"
                aria-label="按协议筛选"
                className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.06]"
              >
                {(
                  [
                    { id: 'all' as const, label: '全部', count: stats.total },
                    { id: 'TCP' as const, label: 'TCP', count: stats.tcpCount },
                    { id: 'UDP' as const, label: 'UDP', count: stats.udpCount },
                    { id: 'ICMP' as const, label: 'ICMP', count: stats.icmpCount },
                  ] as const
                ).map((seg) => {
                  const active = protocolFilter === seg.id;
                  return (
                    <button
                      key={seg.id}
                      type="button"
                      onClick={() => setProtocolFilter(seg.id)}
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

            <div className="flex items-center gap-2 pl-2.5 border-l border-slate-200/80 dark:border-white/[0.08] text-[11px] shrink-0">
              <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {hasActiveFilter
                  ? `命中 ${filteredRows.length}/${NDR_SEED.length}`
                  : `共 ${NDR_SEED.length} 条`}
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

        {filteredRows.length === 0 ? (
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的 NDR 阻断日志"
            description="当前检索词或协议筛选未命中实时阻断记录，可一键重置恢复全量流水。"
            actionLabel="重置全部筛选"
            onAction={resetFilters}
          />
        ) : (
          <>
            <AegisTable
              variant="glass"
              rowLines={2}
              columns={columns}
              data={pagedRows}
              rowKey={(r) => r.id}
              sortKey={sortActive ? 'blockedAt' : ''}
              sortOrder={sortOrder}
              onSort={() => {
                if (!sortActive) {
                  setSortActive(true);
                  setSortOrder('asc');
                } else if (sortOrder === 'asc') {
                  setSortOrder('desc');
                } else {
                  setSortActive(false);
                }
              }}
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

      <SourceEgressAnalyzeModal
        open={Boolean(analyzeRow)}
        srcIp={analyzeRow?.srcIp ?? null}
        seed={
          analyzeRow
            ? { dstIp: analyzeRow.dstIp, dstPort: analyzeRow.dstPort }
            : null
        }
        policyName={analyzeRow ? `NDR 实时阻断（${analyzeRow.protocol}）` : undefined}
        blockContext={
          analyzeRow
            ? {
                action: '实时阻断',
                reason: analyzeRow.reason,
                sensor: 'NDR',
                time: analyzeRow.blockedAt,
                whitelisted: whitelistSet.has(analyzeRow.srcIp),
                onWhitelist: () =>
                  addWhitelistIp(
                    analyzeRow.srcIp,
                    `NDR 实时阻断加白 · ${analyzeRow.reason}`,
                    '监控加白'
                  ),
              }
            : null
        }
        onClose={() => setAnalyzeRow(null)}
      />
    </div>
  );
}

export function BlockLogsView({ activeSubId, onTabNavigate }: BlockLogsViewProps) {
  const tab = resolveTab(activeSubId);
  const [localTab, setLocalTab] = useState<BlockLogsTab>(tab);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  useEffect(() => {
    setLocalTab(tab);
  }, [tab]);

  return (
    <div className="space-y-4">
      {/* 顶部页头：对齐攻击面 / 暴露面规范 */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            阻断日志
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            策略命中阻断与 NDR 实时五元组阻断审计 · 支持源 IP 外联研判与一键加白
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
            ariaLabel="阻断日志类型"
            value={localTab}
            onChange={(id) => {
              setLocalTab(id);
              onTabNavigate(id);
            }}
            items={[
              { id: 'policy', label: '策略日志', count: POLICY_BLOCK_LOGS.length },
              { id: 'ndr', label: 'NDR 阻断日志', count: NDR_SEED.length },
            ]}
          />
        </div>
      </div>

      {localTab === 'policy' ? (
        <PolicyLogsSection
          kpiCollapsed={kpiCollapsed}
          onExpandKpi={() => setKpiCollapsed(false)}
        />
      ) : (
        <NdrLogsSection
          kpiCollapsed={kpiCollapsed}
          onExpandKpi={() => setKpiCollapsed(false)}
        />
      )}
    </div>
  );
}
