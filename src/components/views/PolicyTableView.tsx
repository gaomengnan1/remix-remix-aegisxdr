import React, { useMemo, useState } from 'react';
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Ban,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Search,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import {
  AGENT_POLICY_ROWS,
  AgentPolicyAction,
  AgentPolicyDirection,
  AgentPolicyProtocol,
  AgentPolicyRow,
} from '../../data/agentPolicyData';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
} from '../ui';

type ActionFilter = 'all' | AgentPolicyAction;

function formatDestPort(port: number, protocol: AgentPolicyProtocol): string {
  if (protocol === 'ICMP' || protocol === '任意' || port <= 0) return '-';
  return String(port);
}

function PolicyActionBadge({ action }: { action: AgentPolicyAction }) {
  const allow = action === '允许';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-full whitespace-nowrap ring-1 ring-inset ${
        allow
          ? 'bg-white text-emerald-700 ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35'
          : 'bg-white text-rose-700 ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35'
      }`}
    >
      {allow ? (
        <CheckCircle2 className="w-3 h-3 shrink-0 text-emerald-500 dark:text-emerald-400" />
      ) : (
        <Ban className="w-3 h-3 shrink-0 text-rose-500 dark:text-rose-400" />
      )}
      <span className="text-[11px] font-medium tracking-tight leading-none">{action}</span>
    </span>
  );
}

function DirectionBadge({ direction }: { direction: AgentPolicyDirection }) {
  const inbound = direction === '入站';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-md whitespace-nowrap ring-1 ring-inset ${
        inbound
          ? 'bg-sky-50 text-sky-700 ring-sky-200/90 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30'
          : 'bg-violet-50 text-violet-700 ring-violet-200/90 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/30'
      }`}
    >
      {inbound ? (
        <ArrowDownToLine className="w-3 h-3 shrink-0" />
      ) : (
        <ArrowUpFromLine className="w-3 h-3 shrink-0" />
      )}
      <span className="text-[11px] font-medium tracking-tight leading-none">{direction}</span>
    </span>
  );
}

function ProtocolBadge({ protocol }: { protocol: AgentPolicyProtocol }) {
  return (
    <span className="inline-flex items-center h-[22px] px-1.5 rounded-md whitespace-nowrap font-mono text-[11px] font-semibold tabular-nums tracking-tight bg-slate-100 text-slate-700 ring-1 ring-inset ring-slate-200/90 dark:bg-white/[0.06] dark:text-slate-200 dark:ring-white/[0.1]">
      {protocol}
    </span>
  );
}

function MonoCell({ value, title }: { value: string; title?: string }) {
  return (
    <span
      title={title ?? value}
      className="block min-w-0 max-w-full truncate font-mono text-[12.5px] font-semibold tabular-nums tracking-tight text-slate-900 dark:text-white"
    >
      {value}
    </span>
  );
}

export function PolicyTableView() {
  const [policies] = useState<AgentPolicyRow[]>(() => [...AGENT_POLICY_ROWS]);

  const [ipQuery, setIpQuery] = useState('');
  const [portQuery, setPortQuery] = useState('');
  const [actionFilter, setActionFilter] = useState<ActionFilter>('all');

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  const kpiStats = useMemo(() => {
    let allow = 0;
    let deny = 0;
    let hitSum = 0;
    policies.forEach((row) => {
      if (row.action === '允许') allow += 1;
      else deny += 1;
      hitSum += row.hitCount;
    });
    return {
      total: policies.length,
      allow,
      deny,
      hitSum,
      agents: new Set(policies.map((p) => p.agentId)).size,
    };
  }, [policies]);

  const rows = useMemo(() => {
    const ipQ = ipQuery.trim().toLowerCase();
    const portQ = portQuery.trim().toLowerCase();

    return policies.filter((row) => {
      if (actionFilter !== 'all' && row.action !== actionFilter) return false;
      if (ipQ) {
        const blob = `${row.srcIp} ${row.dstIp}`.toLowerCase();
        if (!blob.includes(ipQ)) return false;
      }
      if (portQ) {
        const portLabel = formatDestPort(row.port, row.protocol).toLowerCase();
        if (!String(row.port).includes(portQ) && !portLabel.includes(portQ)) return false;
      }
      return true;
    });
  }, [policies, ipQuery, portQuery, actionFilter]);

  const activeFilterCount =
    (ipQuery.trim() ? 1 : 0) + (portQuery.trim() ? 1 : 0) + (actionFilter !== 'all' ? 1 : 0);

  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedRows = rows.slice((safePage - 1) * pageSize, safePage * pageSize);

  const resetFilters = () => {
    setIpQuery('');
    setPortQuery('');
    setActionFilter('all');
    setPage(1);
  };

  const columns: AegisTableColumn<AgentPolicyRow>[] = useMemo(
    () => [
      {
        key: 'ruleId',
        header: '规则 ID',
        widthClass: 'w-[112px] whitespace-nowrap',
        render: (row) => <MonoCell value={row.ruleId} />,
      },
      {
        key: 'agentId',
        header: 'Agent ID',
        widthClass: 'w-[108px] whitespace-nowrap',
        render: (row) => <MonoCell value={row.agentId} />,
      },
      {
        key: 'hostname',
        header: '主机名',
        widthClass: 'w-[148px]',
        render: (row) => (
          <span
            title={row.hostname}
            className="block min-w-0 max-w-[140px] truncate text-[12.5px] text-slate-800 dark:text-slate-200"
          >
            {row.hostname}
          </span>
        ),
      },
      {
        key: 'direction',
        header: '方向',
        widthClass: 'w-[84px] whitespace-nowrap',
        render: (row) => <DirectionBadge direction={row.direction} />,
      },
      {
        key: 'protocol',
        header: '协议',
        widthClass: 'w-[72px] whitespace-nowrap',
        render: (row) => <ProtocolBadge protocol={row.protocol} />,
      },
      {
        key: 'srcIp',
        header: '源地址',
        widthClass: 'w-[132px]',
        render: (row) => <MonoCell value={row.srcIp} />,
      },
      {
        key: 'dstIp',
        header: '目的地址',
        widthClass: 'w-[132px]',
        render: (row) => <MonoCell value={row.dstIp} />,
      },
      {
        key: 'port',
        header: '目的端口',
        widthClass: 'w-[88px] whitespace-nowrap',
        render: (row) => (
          <span className="font-mono text-[12.5px] font-semibold tabular-nums text-slate-800 dark:text-slate-200">
            {formatDestPort(row.port, row.protocol)}
          </span>
        ),
      },
      {
        key: 'action',
        header: '动作',
        widthClass: 'w-[88px] whitespace-nowrap',
        render: (row) => <PolicyActionBadge action={row.action} />,
      },
      {
        key: 'hitCount',
        header: '命中次数',
        widthClass: 'w-[88px] whitespace-nowrap',
        render: (row) => (
          <span className="font-mono text-[12.5px] font-semibold tabular-nums text-slate-800 dark:text-slate-200">
            {row.hitCount.toLocaleString()}
          </span>
        ),
      },
      {
        key: 'updatedAt',
        header: '更新时间',
        widthClass: 'w-[112px] whitespace-nowrap',
        render: (row) => (
          <div className="min-w-0">
            <p className="text-[12px] text-slate-700 dark:text-slate-200">{row.updatedDay}</p>
            <p className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              {row.updatedTime}
            </p>
          </div>
        ),
      },
    ],
    []
  );

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      <div className="flex shrink-0 flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            策略列表
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
            Agent 微隔离策略 · 规则 / 方向 / 协议与五元组
          </span>
        </div>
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
      </div>

      {kpiCollapsed ? (
        <section
          aria-label="策略列表概览收起摘要"
          className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={resetFilters}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                activeFilterCount === 0
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Shield className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>策略总数</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.total}
              </strong>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                (Agent {kpiStats.agents})
              </span>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <button
              type="button"
              onClick={() => {
                setActionFilter((prev) => (prev === '允许' ? 'all' : '允许'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                actionFilter === '允许'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>允许</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.allow}
              </strong>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <button
              type="button"
              onClick={() => {
                setActionFilter((prev) => (prev === '拒绝' ? 'all' : '拒绝'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                actionFilter === '拒绝'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Ban className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>拒绝</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.deny}
              </strong>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <span>累计命中</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.hitSum.toLocaleString()}
              </strong>
            </span>
          </div>
          <button
            type="button"
            onClick={() => setKpiCollapsed(false)}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors shrink-0"
          >
            <span>展开指标卡</span>
            <ChevronDown className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="策略全局统计概览"
          className="shrink-0 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          <div
            role="button"
            tabIndex={0}
            onClick={resetFilters}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                resetFilters();
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              activeFilterCount === 0
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Shield className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>策略总数</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                {kpiStats.agents} 个 Agent
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.total}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              含方向 / 协议完整规则台账
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActionFilter((prev) => (prev === '允许' ? 'all' : '允许'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActionFilter((prev) => (prev === '允许' ? 'all' : '允许'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              actionFilter === '允许'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>允许策略</span>
              </span>
              <span className="text-[11px] text-emerald-600/80 dark:text-emerald-400/80">放行</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpiStats.allow}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              占全量{' '}
              {kpiStats.total > 0 ? Math.round((kpiStats.allow / kpiStats.total) * 100) : 0}%
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActionFilter((prev) => (prev === '拒绝' ? 'all' : '拒绝'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActionFilter((prev) => (prev === '拒绝' ? 'all' : '拒绝'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              actionFilter === '拒绝'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Ban className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>拒绝策略</span>
              </span>
              <span className="text-[11px] text-rose-600/80 dark:text-rose-400/80">拦截</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-rose-600 dark:text-rose-400 tabular-nums leading-none">
                {kpiStats.deny}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              占全量{' '}
              {kpiStats.total > 0 ? Math.round((kpiStats.deny / kpiStats.total) * 100) : 0}%
            </div>
          </div>

          <div className="rounded-2xl px-4 py-3.5 text-left border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border-slate-200/90 dark:border-white/[0.08]">
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>累计命中</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">全量统计</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.hitSum.toLocaleString()}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">次</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              均值{' '}
              {kpiStats.total > 0 ? Math.round(kpiStats.hitSum / kpiStats.total).toLocaleString() : 0}{' '}
              次 / 条
            </div>
          </div>
        </section>
      )}

      <div className="shrink-0 rounded-2xl backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-[#161F33]/80 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] overflow-hidden">
        <div className="px-4 py-2.5 flex flex-wrap items-center gap-2.5">
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2.5 gap-y-1 mr-auto">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              策略台账
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
              共 {rows.length} 条
              {activeFilterCount > 0 ? ` · ${activeFilterCount} 项筛选` : ''}
            </span>
            {activeFilterCount > 0 ? (
              <button
                type="button"
                onClick={resetFilters}
                className="text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
              >
                重置
              </button>
            ) : null}
          </div>

          <div className="w-[200px] max-w-full">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="源 / 目的 IP"
              value={ipQuery}
              onChange={(e) => {
                setIpQuery(e.target.value);
                setPage(1);
              }}
              onClear={() => {
                setIpQuery('');
                setPage(1);
              }}
            />
          </div>
          <div className="w-[112px] max-w-full">
            <AegisInput
              placeholder="目的端口"
              value={portQuery}
              onChange={(e) => {
                setPortQuery(e.target.value);
                setPage(1);
              }}
              onClear={() => {
                setPortQuery('');
                setPage(1);
              }}
            />
          </div>
          <div className="w-[112px] max-w-full">
            <AegisSelect
              variant="standard"
              value={actionFilter}
              onChange={(v) => {
                setActionFilter(v as ActionFilter);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部动作' },
                { value: '允许', label: '允许' },
                { value: '拒绝', label: '拒绝' },
              ]}
            />
          </div>
        </div>
      </div>

      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col gap-3">
        {rows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="未匹配到策略"
              description="可调整 IP、端口或动作筛选后重试。"
              actionLabel={activeFilterCount > 0 ? '重置全部筛选' : undefined}
              onAction={activeFilterCount > 0 ? resetFilters : undefined}
            />
          </div>
        ) : (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
            <AegisTable
              variant="glass"
              rowLines={1}
              compact
              fillHeight
              className="min-w-0"
              tableClassName="w-full min-w-[1180px]"
              rowKey={(r) => r.id}
              data={pagedRows}
              emptyText="暂无匹配的策略记录"
              columns={columns}
            />
            <div className="shrink-0">
              <AegisPagination
                variant="capsule-bar"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={rows.length}
                pageSize={pageSize}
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
    </div>
  );
}
