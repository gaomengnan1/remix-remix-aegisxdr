import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Copy,
  EyeOff,
  Layers,
  Search,
  ShieldBan,
  ShieldCheck,
  Telescope,
} from 'lucide-react';
import {
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisTable,
  AegisTableColumn,
  AegisTableRowAction,
} from '../../ui';
import { POLICY_BLOCK_LOGS, PolicyBlockLog } from '../../../data/workbenchData';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import { SourceEgressAnalyzeModal } from '../workbench/SourceEgressAnalyzeModal';
import { clearBlockLogFocus, peekBlockLogFocus } from '../../../utils/blockLogFocus';

type PolicyDisposition = 'whitelist' | 'ignore';

function splitDateTime(ts: string): { date: string; time: string } {
  const parts = ts.trim().split(/\s+/);
  if (parts.length >= 2) {
    return { date: parts[0], time: parts[1] };
  }
  return { date: '', time: ts };
}

function PolicyLogsSection({
  dispositions,
  onDispose,
}: {
  dispositions: Record<string, PolicyDisposition>;
  onDispose: (id: string, action: PolicyDisposition) => void;
}) {
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const openingFocus = peekBlockLogFocus();
  const [keyword, setKeyword] = useState('');
  const [srcQuery, setSrcQuery] = useState('');
  const [dstQuery, setDstQuery] = useState('');
  const [pinnedLog, setPinnedLog] = useState<PolicyBlockLog | null>(
    openingFocus && !POLICY_BLOCK_LOGS.some((row) => row.id === openingFocus.log.id)
      ? openingFocus.log
      : null
  );
  const [focusedLogId, setFocusedLogId] = useState<string | null>(openingFocus?.log.id ?? null);
  const [statusView, setStatusView] = useState<'all' | 'pending' | 'whitelist' | 'ignore'>('all');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [sortActive, setSortActive] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [analyzeRow, setAnalyzeRow] = useState<PolicyBlockLog | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => clearBlockLogFocus(), 0);
    return () => window.clearTimeout(timer);
  }, []);

  const stats = useMemo(() => {
    let pendingCount = 0;
    let whitelistCount = 0;
    let ignoreCount = 0;
    for (const row of POLICY_BLOCK_LOGS) {
      const disposition = dispositions[row.id];
      if (disposition === 'whitelist') whitelistCount += 1;
      else if (disposition === 'ignore') ignoreCount += 1;
      else pendingCount += 1;
    }
    return {
      total: POLICY_BLOCK_LOGS.length,
      pendingCount,
      whitelistCount,
      ignoreCount,
    };
  }, [dispositions]);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const src = srcQuery.trim().toLowerCase();
    const dst = dstQuery.trim().toLowerCase();
    const sourceRows =
      pinnedLog && !POLICY_BLOCK_LOGS.some((row) => row.id === pinnedLog.id)
        ? [pinnedLog, ...POLICY_BLOCK_LOGS]
        : POLICY_BLOCK_LOGS;
    const list = sourceRows.filter((r) => {
      const disposition = dispositions[r.id];
      if (statusView === 'pending' && disposition) return false;
      if (statusView === 'whitelist' && disposition !== 'whitelist') return false;
      if (statusView === 'ignore' && disposition !== 'ignore') return false;
      if (q && !`${r.policyName} ${r.reason}`.toLowerCase().includes(q)) return false;
      if (src && !r.srcIp.toLowerCase().includes(src)) return false;
      if (
        dst &&
        !`${r.dstIp}:${r.dstPort}`.toLowerCase().includes(dst) &&
        !String(r.dstPort).includes(dst)
      ) {
        return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (statusView === 'all') {
        const pendingDelta = Number(Boolean(dispositions[a.id])) - Number(Boolean(dispositions[b.id]));
        if (pendingDelta !== 0) return pendingDelta;
      }
      const cmp = a.time.localeCompare(b.time);
      if (!sortActive) return -cmp;
      return sortOrder === 'asc' ? cmp : -cmp;
    });
  }, [dispositions, statusView, keyword, srcQuery, dstQuery, pinnedLog, sortActive, sortOrder]);

  const hasActiveFilter =
    keyword.trim().length > 0 || srcQuery.trim().length > 0 || dstQuery.trim().length > 0;

  const resetFilters = () => {
    setKeyword('');
    setSrcQuery('');
    setDstQuery('');
    setPinnedLog(null);
    setFocusedLogId(null);
    setSortActive(false);
    setPage(1);
  };

  useEffect(() => {
    setPage(1);
  }, [keyword, srcQuery, dstQuery, pageSize, dispositions, statusView]);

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
        widthClass: 'w-[96px]',
        render: () => (
          <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap text-violet-700 dark:text-violet-400">
            <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-violet-500" />
            <span>阻断</span>
          </span>
        ),
      },
      {
        key: 'disposition',
        header: '处置状态',
        widthClass: 'w-[96px]',
        render: (row) => {
          const disposition = dispositions[row.id];
          if (disposition === 'whitelist') {
            return (
              <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap text-emerald-700 dark:text-emerald-400">
                <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-emerald-500" />
                <span>加白</span>
              </span>
            );
          }
          if (disposition === 'ignore') {
            return (
              <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap text-slate-500 dark:text-slate-400">
                <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-slate-400" />
                <span>忽略</span>
              </span>
            );
          }
          return (
            <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold whitespace-nowrap text-amber-700 dark:text-amber-400">
              <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-amber-500" />
              <span>待处置</span>
            </span>
          );
        },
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
    [copiedKey, whitelistSet, dispositions]
  );

  const getRowActions = (): AegisTableRowAction<PolicyBlockLog>[] => [
    {
      id: 'analyze',
      label: '分析处置',
      tone: 'primary',
      icon: <Telescope className="w-3 h-3" />,
      onClick: (r) => setAnalyzeRow(r),
    },
  ];

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3.5">
      {/* 顶部单行指标摘要条 */}
      <section
        aria-label="策略阻断概览摘要"
        className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] flex flex-wrap items-center justify-between gap-2.5"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
          <button
            type="button"
            onClick={() => setStatusView('all')}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusView === 'all'
                ? 'text-slate-900 dark:text-white font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <Layers className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <span>全部</span>
            <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
              {stats.total}
            </strong>
          </button>
          <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>
          <button
            type="button"
            onClick={() => setStatusView('pending')}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusView === 'pending'
                ? 'text-slate-900 dark:text-white font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <ShieldBan className="w-3.5 h-3.5 text-amber-500 shrink-0" />
            <span>待处置</span>
            <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
              {stats.pendingCount}
            </strong>
          </button>
          <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>
          <button
            type="button"
            onClick={() => setStatusView('whitelist')}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusView === 'whitelist'
                ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
            <span>已加白</span>
            <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
              {stats.whitelistCount}
            </strong>
          </button>
          <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>
          <button
            type="button"
            onClick={() => setStatusView('ignore')}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusView === 'ignore'
                ? 'text-slate-700 dark:text-slate-200 font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <EyeOff className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span>已忽略</span>
            <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
              {stats.ignoreCount}
            </strong>
          </button>
        </div>
        <p className="text-[11px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
          点击进行筛选
        </p>
      </section>

      {/* 两层磨砂过滤工具栏 + 表格 + 胶囊分页 */}
      <div className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[180px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="策略名称或阻断原因"
                aria-label="搜索策略名称或阻断原因"
                value={keyword}
                onChange={(e) => setKeyword(e.target.value)}
              />
            </div>
            <div className="w-[168px] shrink-0">
              <AegisInput
                placeholder="源 IP"
                aria-label="搜索攻击源 IP"
                value={srcQuery}
                onChange={(e) => setSrcQuery(e.target.value)}
              />
            </div>
            <div className="w-[188px] shrink-0">
              <AegisInput
                placeholder="目的 IP 或端口"
                aria-label="搜索受访目的 IP 或端口"
                value={dstQuery}
                onChange={(e) => setDstQuery(e.target.value)}
              />
            </div>
          </div>
        </div>

        {filteredRows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title={
                hasActiveFilter
                  ? '暂无匹配的策略阻断日志'
                  : statusView === 'pending'
                  ? '暂无待处置阻断日志'
                  : statusView === 'whitelist'
                  ? '暂无已加白记录'
                  : statusView === 'ignore'
                  ? '暂无已忽略记录'
                  : '暂无阻断日志'
              }
              description={
                hasActiveFilter
                  ? '当前筛选条件未命中任何策略阻断记录，可重置筛选后查看当前列表。'
                  : statusView === 'pending'
                  ? '待处置记录都已处理，可切回全部，或查看已加白、已忽略。'
                  : statusView === 'whitelist'
                  ? '还没有执行加白的阻断日志。'
                  : statusView === 'ignore'
                  ? '还没有忽略的阻断日志。忽略只作用于当前这一条。'
                  : '当前没有可展示的阻断日志。'
              }
              actionLabel={hasActiveFilter ? '重置全部筛选' : statusView === 'all' ? undefined : '返回全部'}
              onAction={
                hasActiveFilter
                  ? resetFilters
                  : statusView === 'all'
                  ? undefined
                  : () => setStatusView('all')
              }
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
                activeRowKey={focusedLogId}
                rowClassName={(r) =>
                  r.id === focusedLogId
                    ? 'bg-sky-500/[0.12] dark:bg-sky-400/[0.16] shadow-[inset_3px_0_0_#0ea5e9]'
                    : ''
                }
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
                onRowClick={(r) => setAnalyzeRow(r)}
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
                action: '阻断',
                reason: analyzeRow.reason,
                sensor: analyzeRow.sensor,
                time: analyzeRow.time,
                whitelisted:
                  dispositions[analyzeRow.id] === 'whitelist' ||
                  whitelistSet.has(analyzeRow.srcIp),
                ignored: dispositions[analyzeRow.id] === 'ignore',
                settled: Boolean(dispositions[analyzeRow.id]),
                onWhitelist: () => {
                  if (dispositions[analyzeRow.id]) return;
                  addWhitelistIp(
                    analyzeRow.srcIp,
                    `策略阻断加白 · ${analyzeRow.policyName}`,
                    '监控加白'
                  );
                  onDispose(analyzeRow.id, 'whitelist');
                },
                onIgnore: () => {
                  if (dispositions[analyzeRow.id]) return;
                  onDispose(analyzeRow.id, 'ignore');
                },
              }
            : null
        }
        onClose={() => setAnalyzeRow(null)}
      />
    </div>
  );
}

export function BlockLogsView() {
  const [dispositions, setDispositions] = useState<Record<string, PolicyDisposition>>({});

  const disposePolicyLog = (id: string, action: PolicyDisposition) => {
    setDispositions((prev) => (prev[id] ? prev : { ...prev, [id]: action }));
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3.5">
      <div className="shrink-0 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            阻断日志
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            策略命中阻断审计 · 点击「分析处置」加白或忽略当前这条日志
          </span>
        </div>
      </div>

      <PolicyLogsSection dispositions={dispositions} onDispose={disposePolicyLog} />
    </div>
  );
}
