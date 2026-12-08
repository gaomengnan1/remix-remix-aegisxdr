import React from 'react';
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Copy,
  ListTree,
  Loader2,
  Play,
  RefreshCw,
  Search,
  Table2,
  X,
  XCircle,
} from 'lucide-react';
import { ScanSubTaskRecord, ScanTaskRecord, ScanTaskStatus } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisPagination } from '../../aegis/AegisPagination';
import {
  buildAssetResultRows,
  buildVulnResultRows,
  SubTaskProgressRing,
  SubTaskStatusIndicator,
  VULN_SEVERITY_META,
  VulnBreakdownDots,
  VulnLevelKey,
  VulnSeverityBar,
} from './scanTaskMeta';

export interface ScanTaskDetailContentProps {
  task: ScanTaskRecord;
  detailSubView: 'timeline' | 'table';
  setDetailSubView: (view: 'timeline' | 'table') => void;
  portsOpen: boolean;
  setPortsOpen: React.Dispatch<React.SetStateAction<boolean>>;
  portSearch: string;
  setPortSearch: (v: string) => void;
  subTaskStatusFilter: 'all' | Exclude<ScanTaskStatus, 'idle'>;
  setSubTaskStatusFilter: (v: 'all' | Exclude<ScanTaskStatus, 'idle'>) => void;
  subTaskPage: number;
  setSubTaskPage: (page: number) => void;
  confirmDeleteSubId: string | null;
  setConfirmDeleteSubId: (id: string | null) => void;
  syncingSubIds: Record<string, boolean>;
  syncedSubIds: Record<string, boolean>;
  activeResultSubId: string | null;
  setActiveResultSubId: (id: string | null) => void;
  resultSearch: string;
  setResultSearch: (v: string) => void;
  resultSeverityFilter: 'all' | VulnLevelKey;
  setResultSeverityFilter: (v: 'all' | VulnLevelKey) => void;
  copiedText: string | null;
  onCopyText: (text: string, e?: React.MouseEvent) => void;
  onStartTask: (task: ScanTaskRecord) => void;
  onDeleteSubTask: (parentTaskId: string, subTask: ScanSubTaskRecord) => void;
  onSyncSubTask: (subTask: ScanSubTaskRecord) => void;
  onOpenSubTaskResult: (subId: string) => void;
}

const SUB_TASK_PAGE_SIZE = 5;

export function ScanTaskDetailContent({
  task,
  detailSubView,
  setDetailSubView,
  portsOpen,
  setPortsOpen,
  portSearch,
  setPortSearch,
  subTaskStatusFilter,
  setSubTaskStatusFilter,
  subTaskPage,
  setSubTaskPage,
  confirmDeleteSubId,
  setConfirmDeleteSubId,
  syncingSubIds,
  syncedSubIds,
  activeResultSubId,
  setActiveResultSubId,
  resultSearch,
  setResultSearch,
  resultSeverityFilter,
  setResultSeverityFilter,
  copiedText,
  onCopyText,
  onStartTask,
  onDeleteSubTask,
  onSyncSubTask,
  onOpenSubTaskResult,
}: ScanTaskDetailContentProps) {
  const isAsset = task.tab === 'asset';
  const allSubTasks = task.subTasks ?? [];
  const latestSub = allSubTasks[0];
  const runningCount = allSubTasks.filter((s) => s.status === 'running').length;

  const filteredSubTasks =
    subTaskStatusFilter === 'all'
      ? allSubTasks
      : allSubTasks.filter((s) => s.status === subTaskStatusFilter);

  const totalSubPages = Math.max(1, Math.ceil(filteredSubTasks.length / SUB_TASK_PAGE_SIZE));
  const safePage = Math.min(subTaskPage, totalSubPages);
  const pagedSubTasks = filteredSubTasks.slice(
    (safePage - 1) * SUB_TASK_PAGE_SIZE,
    safePage * SUB_TASK_PAGE_SIZE
  );

  const trimmedPortQ = portSearch.trim();
  const matchedPorts = trimmedPortQ
    ? task.targetPorts.filter((p) => String(p).includes(trimmedPortQ))
    : task.targetPorts;

  const subStatusCounts = {
    all: allSubTasks.length,
    running: runningCount,
    completed: allSubTasks.filter((s) => s.status === 'completed').length,
    failed: allSubTasks.filter((s) => s.status === 'failed').length,
  };

  const splitDateTime = (dt: string) => {
    const parts = dt.trim().split(/\s+/);
    return {
      date: parts[0] ?? dt,
      time: parts[1] ?? '',
    };
  };

  const activeResultSub = activeResultSubId
    ? allSubTasks.find((s) => s.id === activeResultSubId) ?? null
    : null;

  if (activeResultSub) {
    const activeIdx = allSubTasks.findIndex((s) => s.id === activeResultSub.id);
    const activeRunNumber = allSubTasks.length - activeIdx;
    const isSubSyncing = Boolean(syncingSubIds[activeResultSub.id]);
    const isSubSynced = Boolean(syncedSubIds[activeResultSub.id]);
    const q = resultSearch.trim().toLowerCase();

    const assetRows = isAsset ? buildAssetResultRows(task, activeResultSub) : [];
    const filteredAssetRows = q
      ? assetRows.filter(
          (r) =>
            r.ip.toLowerCase().includes(q) ||
            r.openPorts.some((p) => String(p).includes(q))
        )
      : assetRows;

    const vulnRows = !isAsset ? buildVulnResultRows(task, activeResultSub) : [];
    const filteredVulnRows = vulnRows.filter((r) => {
      const matchLevel = resultSeverityFilter === 'all' || r.level === resultSeverityFilter;
      const matchQ =
        !q ||
        r.title.toLowerCase().includes(q) ||
        r.targetIp.toLowerCase().includes(q) ||
        String(r.port).includes(q);
      return matchLevel && matchQ;
    });

    return (
      <div className="flex flex-col">
        {/* Top Drill-Down Navigation Bar */}
        <div className="px-6 py-3 bg-[var(--c-bg-hover)]/75 border-b border-[var(--c-border)] flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setActiveResultSubId(null)}
              className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-bg-card)] hover:border-[var(--c-border-strong)] text-[12px] font-medium text-[var(--c-text)] transition-colors cursor-pointer shrink-0"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>返回执行日志</span>
            </button>
            <span aria-hidden="true" className="h-4 w-px bg-[var(--c-border)] shrink-0" />
            <div className="min-w-0 flex items-center gap-2">
              <span className="font-mono text-[11.5px] text-[var(--c-text-muted)] tabular-nums shrink-0">
                第 {activeRunNumber} 次扫描结果
              </span>
              <span
                title={activeResultSub.name}
                className="text-[13px] font-semibold text-[var(--c-text)] truncate"
              >
                {activeResultSub.name}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {allSubTasks.length > 1 && (
              <div
                role="group"
                aria-label="切换执行批次"
                className="inline-flex items-center p-0.5 rounded-[7px] border border-[var(--c-border)] bg-[var(--c-bg-card)]"
              >
                {allSubTasks.slice(0, 4).map((item, i) => {
                  const num = allSubTasks.length - i;
                  const isCurrent = item.id === activeResultSub.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onOpenSubTaskResult(item.id)}
                      className={`h-6 px-2 rounded-[5px] font-mono text-[11px] tabular-nums transition-colors cursor-pointer ${
                        isCurrent
                          ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-semibold'
                          : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                      }`}
                    >
                      #{num}
                    </button>
                  );
                })}
              </div>
            )}

            <SubTaskStatusIndicator
              status={activeResultSub.status}
              progress={activeResultSub.status === 'running' ? activeResultSub.progress : undefined}
            />
          </div>
        </div>

        {/* Sub-task Real Metadata Summary Strip */}
        <div className="bg-[var(--c-bg-card)] border-b border-[var(--c-border)]">
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--c-border-light)]">
            <div className="px-6 py-3.5 space-y-1 min-w-0">
              <div className="text-[11.5px] text-[var(--c-text-muted)]">扫描目标</div>
              <div className="flex items-center gap-1.5 min-w-0">
                <span
                  title={task.targetAssets.join(', ')}
                  className="font-mono text-[13.5px] font-semibold text-[var(--c-text)] tabular-nums truncate"
                >
                  {task.targetAssets.join(', ')}
                </span>
                <button
                  type="button"
                  title="复制扫描目标"
                  onClick={() => onCopyText(task.targetAssets.join(', '))}
                  className="p-1 rounded-[5px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer shrink-0"
                >
                  {copiedText === task.targetAssets.join(', ') ? (
                    <Check className="w-3 h-3 text-[var(--rs-status-fixed)]" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                </button>
              </div>
            </div>

            <div className="px-6 py-3.5 space-y-1">
              <div className="text-[11.5px] text-[var(--c-text-muted)]">目标端口</div>
              <div className="font-mono text-[16px] font-bold tabular-nums text-[var(--c-text)]">
                {task.portCount}{' '}
                <span className="text-[11.5px] font-sans font-normal text-[var(--c-text-muted)]">
                  个
                </span>
              </div>
            </div>

            <div className="px-6 py-3.5 space-y-1">
              <div className="text-[11.5px] text-[var(--c-text-muted)]">
                {isAsset ? '本次存活主机' : '本次扫出漏洞'}
              </div>
              <div className="font-mono text-[16px] font-bold tabular-nums">
                {isAsset ? (
                  <>
                    <span
                      style={{
                        color:
                          (activeResultSub.aliveHosts ?? 0) > 0
                            ? 'var(--rs-status-fixed)'
                            : 'var(--c-text)',
                      }}
                    >
                      {activeResultSub.aliveHosts ?? 0}
                    </span>{' '}
                    <span className="text-[11.5px] font-sans font-normal text-[var(--c-text-muted)]">
                      台
                    </span>
                  </>
                ) : (
                  <>
                    <span
                      style={{
                        color:
                          (activeResultSub.vulnCount ?? 0) > 0
                            ? 'var(--rs-status-unfixed)'
                            : 'var(--c-text)',
                      }}
                    >
                      {activeResultSub.vulnCount ?? 0}
                    </span>{' '}
                    <span className="text-[11.5px] font-sans font-normal text-[var(--c-text-muted)]">
                      个
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="px-6 py-3.5 space-y-1">
              <div className="text-[11.5px] text-[var(--c-text-muted)]">
                {isAsset ? '最近执行' : '创建时间'}
              </div>
              <div className="font-mono text-[13px] font-medium tabular-nums text-[var(--c-text-secondary)] pt-0.5">
                {isAsset
                  ? activeResultSub.lastExecutedAt ?? activeResultSub.createdAt
                  : activeResultSub.createdAt}
              </div>
            </div>
          </div>

          {!isAsset && (activeResultSub.vulnCount ?? 0) > 0 && (
            <div className="px-6 py-2.5 border-t border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/35 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <VulnBreakdownDots breakdown={activeResultSub.vulnBreakdown} showLabels />
                <button
                  type="button"
                  disabled={activeResultSub.status !== 'completed' || isSubSyncing}
                  onClick={() => onSyncSubTask(activeResultSub)}
                  className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[6px] text-[12px] font-medium transition-colors ${
                    activeResultSub.status !== 'completed'
                      ? 'text-[var(--c-text-muted)] opacity-45 cursor-not-allowed'
                      : isSubSynced
                        ? 'text-[var(--rs-status-fixed)] cursor-pointer'
                        : 'text-[var(--c-primary-light)] hover:bg-[var(--c-primary-bg)]/60 cursor-pointer'
                  }`}
                >
                  {isSubSyncing ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : isSubSynced ? (
                    <Check className="w-3 h-3" />
                  ) : (
                    <RefreshCw className="w-3 h-3" />
                  )}
                  <span>
                    {isSubSyncing ? '同步中' : isSubSynced ? '已同步至漏洞台账' : '同步本次漏洞'}
                  </span>
                </button>
              </div>
              <VulnSeverityBar breakdown={activeResultSub.vulnBreakdown} />
            </div>
          )}
        </div>

        {/* Sub-task Scan Result Table / State Area */}
        <div className="px-6 py-5 bg-[var(--c-bg-hover)]/35 space-y-3.5">
          {activeResultSub.status === 'running' ? (
            <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-6 py-10 text-center space-y-3">
              <div className="inline-flex items-center gap-2 text-[13.5px] font-semibold text-[var(--c-primary-light)]">
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>子任务扫描执行中（{activeResultSub.progress}%）</span>
              </div>
              <div className="max-w-[320px] mx-auto h-1.5 rounded-full bg-[var(--c-border-light)] overflow-hidden">
                <div
                  className="h-full rounded-full bg-[var(--c-primary)] transition-all duration-300"
                  style={{ width: `${Math.max(8, activeResultSub.progress)}%` }}
                />
              </div>
              <p className="text-[12px] text-[var(--c-text-muted)]">
                {isAsset
                  ? `当前已探测到 ${activeResultSub.aliveHosts ?? 0} 台存活主机，扫描完成后将呈现完整结果。`
                  : `当前已发现 ${activeResultSub.vulnCount ?? 0} 个漏洞，扫描完成后可查看完整清单并一键同步。`}
              </p>
            </div>
          ) : activeResultSub.status === 'failed' ? (
            <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-6 py-10 text-center space-y-2">
              <div
                className="inline-flex items-center gap-1.5 text-[13.5px] font-semibold"
                style={{ color: 'var(--rs-status-unfixed)' }}
              >
                <XCircle className="w-4 h-4" />
                <span>本次子任务执行失败（中断进度 {activeResultSub.progress}%）</span>
              </div>
              <p className="text-[12px] text-[var(--c-text-muted)]">
                未生成完整扫描结果，可返回并重新启动子任务。
              </p>
            </div>
          ) : isAsset ? (
            (activeResultSub.aliveHosts ?? 0) === 0 ? (
              <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-6 py-10 text-center space-y-1.5">
                <div className="text-[13.5px] font-semibold text-[var(--c-text)]">
                  未发现存活主机
                </div>
                <p className="text-[12px] text-[var(--c-text-muted)]">
                  本次针对 {task.targetAssets.join(', ')} 的探测已完成，共检测 {task.portCount} 个端口。
                </p>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2.5">
                  <div className="text-[12.5px] text-[var(--c-text-secondary)]">
                    <span className="font-semibold text-[var(--c-text)]">存活主机结果</span>
                    <span className="ml-2 text-[11.5px] text-[var(--c-text-muted)] font-mono tabular-nums">
                      共 {activeResultSub.aliveHosts} 台
                      {(activeResultSub.aliveHosts ?? 0) > assetRows.length
                        ? `（展示前 ${assetRows.length} 台样本）`
                        : ''}
                    </span>
                  </div>
                  <div className="relative w-[200px]">
                    <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={resultSearch}
                      onChange={(e) => setResultSearch(e.target.value)}
                      placeholder="搜索主机 IP 或端口..."
                      className="w-full h-7 pl-8 pr-6 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-bg-card)] font-mono text-[11.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                    />
                    {resultSearch && (
                      <button
                        type="button"
                        onClick={() => setResultSearch('')}
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>

                <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse min-w-[620px]">
                      <thead>
                        <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[11.5px] font-medium text-[var(--c-text-muted)]">
                          <th className="px-4 py-2.5 w-[160px]">存活主机 IP</th>
                          <th className="px-3 py-2.5">命中开放端口</th>
                          <th className="px-3 py-2.5 w-[92px]">状态</th>
                          <th className="px-4 py-2.5 w-[160px] text-right">最近执行</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                        {filteredAssetRows.length === 0 ? (
                          <tr>
                            <td
                              colSpan={4}
                              className="px-4 py-8 text-center text-[12px] text-[var(--c-text-muted)]"
                            >
                              未匹配到包含「{resultSearch}」的存活主机记录
                            </td>
                          </tr>
                        ) : (
                          filteredAssetRows.map((row) => (
                            <tr
                              key={row.ip}
                              className="hover:bg-[var(--c-bg-hover)]/50 transition-colors"
                            >
                              <td className="px-4 py-2.5 font-mono font-medium text-[var(--c-text)] tabular-nums">
                                <div className="inline-flex items-center gap-1.5">
                                  <span>{row.ip}</span>
                                  <button
                                    type="button"
                                    title="复制 IP"
                                    onClick={() => onCopyText(row.ip)}
                                    className="p-0.5 rounded text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                                  >
                                    {copiedText === row.ip ? (
                                      <Check className="w-3 h-3 text-[var(--rs-status-fixed)]" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                  </button>
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {row.openPorts.map((p) => (
                                    <span
                                      key={p}
                                      className="px-1.5 py-0.5 rounded-[4px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/60 font-mono text-[11px] tabular-nums text-[var(--c-text-secondary)]"
                                    >
                                      {p}
                                    </span>
                                  ))}
                                </div>
                              </td>
                              <td className="px-3 py-2.5 whitespace-nowrap">
                                <span
                                  className="inline-flex items-center gap-1.5 text-[12px] font-medium"
                                  style={{ color: 'var(--rs-status-fixed)' }}
                                >
                                  <span
                                    className="w-1.5 h-1.5 rounded-full"
                                    style={{ backgroundColor: 'var(--rs-status-fixed)' }}
                                  />
                                  <span>存活</span>
                                </span>
                              </td>
                              <td className="px-4 py-2.5 text-right font-mono text-[12px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                                {row.lastExecutedAt}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            )
          ) : (activeResultSub.vulnCount ?? 0) === 0 ? (
            <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] px-6 py-10 text-center space-y-1.5">
              <div
                className="inline-flex items-center gap-1.5 text-[13.5px] font-semibold"
                style={{ color: 'var(--rs-status-fixed)' }}
              >
                <CheckCircle2 className="w-4 h-4" />
                <span>本次扫描未发现漏洞</span>
              </div>
              <p className="text-[12px] text-[var(--c-text-muted)]">
                目标 {task.targetAssets.join(', ')}（共 {task.portCount} 个端口）已检测完毕，漏洞数量为 0。
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="text-[12.5px] font-semibold text-[var(--c-text)]">
                    扫出漏洞清单
                  </span>
                  <div className="inline-flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => setResultSeverityFilter('all')}
                      className={`pb-0.5 text-[12px] border-b-2 transition-colors cursor-pointer ${
                        resultSeverityFilter === 'all'
                          ? 'border-[var(--c-primary)] text-[var(--c-text)] font-semibold'
                          : 'border-transparent text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                      }`}
                    >
                      全部 {vulnRows.length}
                    </button>
                    {VULN_SEVERITY_META.map((m) => {
                      const cnt = activeResultSub.vulnBreakdown?.[m.key] ?? 0;
                      if (cnt <= 0) return null;
                      const active = resultSeverityFilter === m.key;
                      return (
                        <button
                          key={m.key}
                          type="button"
                          onClick={() => setResultSeverityFilter(m.key)}
                          className={`inline-flex items-center gap-1 pb-0.5 text-[12px] border-b-2 transition-colors cursor-pointer ${
                            active
                              ? 'border-[var(--c-primary)] text-[var(--c-text)] font-semibold'
                              : 'border-transparent text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                          }`}
                        >
                          <span
                            className="w-1.5 h-1.5 rounded-full"
                            style={{ backgroundColor: m.color }}
                          />
                          <span>
                            {m.label} {cnt}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="relative w-[200px]">
                  <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={resultSearch}
                    onChange={(e) => setResultSearch(e.target.value)}
                    placeholder="搜索漏洞或目标 IP..."
                    className="w-full h-7 pl-8 pr-6 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                  />
                  {resultSearch && (
                    <button
                      type="button"
                      onClick={() => setResultSearch('')}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>

              <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]">
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse min-w-[660px]">
                    <thead>
                      <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[11.5px] font-medium text-[var(--c-text-muted)]">
                        <th className="px-4 py-2.5 w-[76px]">等级</th>
                        <th className="px-3 py-2.5">发现漏洞项</th>
                        <th className="px-3 py-2.5 w-[150px]">目标资产</th>
                        <th className="px-3 py-2.5 w-[76px] text-right">端口</th>
                        <th className="px-4 py-2.5 w-[156px] text-right">发现时间</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                      {filteredVulnRows.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            className="px-4 py-8 text-center text-[12px] text-[var(--c-text-muted)]"
                          >
                            当前筛选条件下暂无漏洞结果
                          </td>
                        </tr>
                      ) : (
                        filteredVulnRows.map((row) => (
                          <tr
                            key={row.id}
                            className="hover:bg-[var(--c-bg-hover)]/50 transition-colors"
                          >
                            <td className="px-4 py-2.5 whitespace-nowrap">
                              <span
                                className="inline-flex items-center gap-1.5 text-[12px] font-semibold"
                                style={{ color: row.levelColor }}
                              >
                                <span
                                  className="w-2 h-2 rounded-full"
                                  style={{ backgroundColor: row.levelColor }}
                                />
                                <span>{row.levelLabel}</span>
                              </span>
                            </td>
                            <td className="px-3 py-2.5 font-medium text-[var(--c-text)]">
                              {row.title}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)]">
                              {row.targetIp}
                            </td>
                            <td className="px-3 py-2.5 text-right font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)]">
                              {row.port}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-[12px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                              {row.createdAt}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col">
      {/* ==================== 1. 顶部全宽内嵌概览带（资产属性 + 最新产出） ==================== */}
      <div className="bg-[var(--c-bg-hover)]/75 border-b border-[var(--c-border)]">
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--c-border-light)]">
          {/* 目标资产 */}
          <div className="px-6 py-4 space-y-1.5 min-w-0">
            <div className="flex items-center justify-between text-[11.5px] text-[var(--c-text-muted)]">
              <span>目标资产</span>
              <span className="font-mono tabular-nums">{task.targetAssets.length} 个</span>
            </div>
            <div className="flex items-center gap-1.5 min-w-0 pt-0.5">
              <span
                title={task.targetAssets.join(', ')}
                className="font-mono text-[14.5px] font-semibold text-[var(--c-text)] tabular-nums truncate"
              >
                {task.targetAssets.length > 1
                  ? `${task.targetAssets[0]} +${task.targetAssets.length - 1}`
                  : task.targetAssets[0]}
              </span>
              <button
                type="button"
                title="复制目标资产"
                onClick={() => onCopyText(task.targetAssets.join(', '))}
                className="p-1 rounded-[5px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-card)] transition-colors cursor-pointer shrink-0"
              >
                {copiedText === task.targetAssets.join(', ') ? (
                  <Check className="w-3.5 h-3.5 text-[var(--rs-status-fixed)]" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
          </div>

          {/* 目标端口 */}
          <div className="px-6 py-4 space-y-1.5 min-w-0">
            <div className="flex items-center justify-between text-[11.5px] text-[var(--c-text-muted)]">
              <span>目标端口</span>
              <button
                type="button"
                onClick={() => {
                  setPortsOpen((v) => !v);
                  if (portsOpen) setPortSearch('');
                }}
                className="inline-flex items-center gap-0.5 text-[11.5px] font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
              >
                <span>{portsOpen ? '收起明细' : '端口明细'}</span>
                {portsOpen ? (
                  <ChevronUp className="w-3 h-3" />
                ) : (
                  <ChevronDown className="w-3 h-3" />
                )}
              </button>
            </div>
            <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
              <span className="text-[20px] leading-none font-bold tracking-tight text-[var(--c-text)]">
                {task.portCount}
              </span>
              <span className="text-[12px] font-sans text-[var(--c-text-muted)]">个</span>
            </div>
          </div>

          {/* 累计执行 */}
          <div className="px-6 py-4 space-y-1.5 min-w-0">
            <div className="flex items-center justify-between text-[11.5px] text-[var(--c-text-muted)]">
              <span>累计执行</span>
              {runningCount > 0 && (
                <span className="font-mono text-[11px] font-medium text-[var(--c-primary-light)]">
                  {runningCount} 运行中
                </span>
              )}
            </div>
            <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
              <span className="text-[20px] leading-none font-bold tracking-tight text-[var(--c-text)]">
                {allSubTasks.length}
              </span>
              <span className="text-[12px] font-sans text-[var(--c-text-muted)]">次子任务</span>
            </div>
          </div>

          {/* 最新一次扫出结果 */}
          <div className="px-6 py-4 space-y-1.5 min-w-0">
            <div className="flex items-center justify-between text-[11.5px] text-[var(--c-text-muted)]">
              <span>{isAsset ? '最新存活主机' : '最新扫出漏洞'}</span>
              {latestSub && (
                <span className="font-mono text-[11px] tabular-nums">
                  {latestSub.createdAt.slice(5, 16)}
                </span>
              )}
            </div>
            {!latestSub ? (
              <div className="text-[13px] text-[var(--c-text-muted)] pt-0.5">尚未执行</div>
            ) : isAsset ? (
              <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
                <span
                  className="text-[20px] leading-none font-bold tracking-tight"
                  style={{
                    color:
                      (latestSub.aliveHosts ?? 0) > 0
                        ? 'var(--rs-status-fixed)'
                        : 'var(--c-text)',
                  }}
                >
                  {latestSub.aliveHosts ?? 0}
                </span>
                <span className="text-[12px] font-sans text-[var(--c-text-muted)]">台存活</span>
              </div>
            ) : (
              <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 font-mono tabular-nums">
                <div className="flex items-baseline gap-1">
                  <span
                    className="text-[20px] leading-none font-bold tracking-tight"
                    style={{
                      color:
                        (latestSub.vulnCount ?? 0) > 0
                          ? 'var(--rs-status-unfixed)'
                          : 'var(--c-text)',
                    }}
                  >
                    {latestSub.vulnCount ?? 0}
                  </span>
                  <span className="text-[12px] font-sans text-[var(--c-text-muted)]">个</span>
                </div>
                {latestSub.vulnBreakdown &&
                  (latestSub.vulnBreakdown.critical > 0 || latestSub.vulnBreakdown.high > 0) && (
                    <span className="text-[11px] font-sans text-[var(--c-danger)]">
                      严重 {latestSub.vulnBreakdown.critical} · 高危 {latestSub.vulnBreakdown.high}
                    </span>
                  )}
              </div>
            )}
          </div>
        </div>

        {/* 展开的端口 & 多目标明细抽屉带 */}
        {portsOpen && (
          <div className="px-6 py-3.5 border-t border-[var(--c-border-light)] bg-[var(--c-bg-card)] space-y-3">
            {task.targetAssets.length > 1 && (
              <div className="space-y-1.5">
                <div className="text-[11.5px] font-medium text-[var(--c-text-muted)]">
                  全部目标资产（{task.targetAssets.length} 个）
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {task.targetAssets.map((asset) => (
                    <button
                      key={asset}
                      type="button"
                      onClick={() => onCopyText(asset)}
                      className="px-2 py-0.5 rounded-[5px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/60 hover:border-[var(--c-primary)]/50 font-mono text-[11.5px] text-[var(--c-text)] transition-colors cursor-pointer"
                    >
                      {asset}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11.5px] font-medium text-[var(--c-text-muted)]">
                  目标端口清单（共 {task.portCount} 个）
                </span>
                <div className="relative w-[156px]">
                  <Search className="w-3 h-3 text-[var(--c-text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={portSearch}
                    onChange={(e) => setPortSearch(e.target.value)}
                    placeholder="搜索端口号..."
                    className="w-full h-7 pl-7 pr-6 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-bg-input)] font-mono text-[11.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                  />
                  {portSearch && (
                    <button
                      type="button"
                      onClick={() => setPortSearch('')}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5 max-h-[112px] overflow-y-auto">
                {matchedPorts.length === 0 ? (
                  <span className="text-[12px] text-[var(--c-text-muted)]">
                    未在端口样本中找到「{portSearch}」
                  </span>
                ) : (
                  matchedPorts.map((port) => (
                    <span
                      key={port}
                      className="px-2 py-0.5 rounded-[5px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55 font-mono text-[11.5px] tabular-nums text-[var(--c-text-secondary)]"
                    >
                      {port}
                    </span>
                  ))
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* ==================== 2. 扫描执行日志区 ==================== */}
      <section className="px-6 py-5 bg-[var(--c-bg-hover)]/35 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4">
            <h4 className="text-[13.5px] font-semibold text-[var(--c-text)]">执行日志</h4>

            {allSubTasks.length > 1 && (
              <div
                role="tablist"
                aria-label="按子任务状态筛选"
                className="inline-flex items-center gap-3.5"
              >
                {(
                  [
                    { id: 'all', label: '全部', count: subStatusCounts.all },
                    { id: 'running', label: '进行中', count: subStatusCounts.running },
                    { id: 'completed', label: '已完成', count: subStatusCounts.completed },
                    { id: 'failed', label: '失败', count: subStatusCounts.failed },
                  ] as const
                )
                  .filter((item) => item.id === 'all' || item.count > 0)
                  .map((item) => {
                    const active = subTaskStatusFilter === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => {
                          setSubTaskStatusFilter(item.id);
                          setSubTaskPage(1);
                        }}
                        className={`inline-flex items-center gap-1 pb-1 text-[12px] border-b-2 transition-colors cursor-pointer whitespace-nowrap ${
                          active
                            ? 'border-[var(--c-primary)] text-[var(--c-text)] font-semibold'
                            : 'border-transparent text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                        }`}
                      >
                        <span>{item.label}</span>
                        <span className="font-mono text-[11px] tabular-nums opacity-75">
                          {item.count}
                        </span>
                      </button>
                    );
                  })}
              </div>
            )}
          </div>

          {allSubTasks.length > 0 && (
            <div
              role="group"
              aria-label="子任务展示方式"
              className="inline-flex items-center p-0.5 rounded-[8px] border border-[var(--c-border)] bg-[var(--c-bg-card)]"
            >
              <button
                type="button"
                onClick={() => setDetailSubView('timeline')}
                className={`inline-flex items-center gap-1.5 h-7 px-2.5 rounded-[6px] text-[12px] transition-colors cursor-pointer whitespace-nowrap ${
                  detailSubView === 'timeline'
                    ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-medium'
                    : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                }`}
              >
                <ListTree className="w-3.5 h-3.5" />
                <span>时间线</span>
              </button>
              <button
                type="button"
                onClick={() => setDetailSubView('table')}
                className={`inline-flex items-center gap-1.5 h-7 px-2.5 rounded-[6px] text-[12px] transition-colors cursor-pointer whitespace-nowrap ${
                  detailSubView === 'table'
                    ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-medium'
                    : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                }`}
              >
                <Table2 className="w-3.5 h-3.5" />
                <span>明细表</span>
              </button>
            </div>
          )}
        </div>

        {allSubTasks.length === 0 ? (
          <div className="rounded-[10px] border border-dashed border-[var(--c-border-strong)] bg-[var(--c-bg-card)] py-10 px-4 text-center space-y-2.5">
            <div className="text-[13.5px] font-medium text-[var(--c-text)]">
              暂无扫描执行日志
            </div>
            <div className="text-[12px] text-[var(--c-text-muted)]">
              启动首次扫描后，每次执行时间、进度与扫出结果都将自动记录在此时间线中。
            </div>
            <div className="pt-1.5">
              <AegisButton
                variant="primary"
                size="sm"
                leftIcon={<Play className="w-3.5 h-3.5" />}
                onClick={() => onStartTask(task)}
              >
                启动首次扫描
              </AegisButton>
            </div>
          </div>
        ) : detailSubView === 'timeline' ? (
          <div className="space-y-3">
            {pagedSubTasks.length === 0 ? (
              <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] py-8 text-center text-[12.5px] text-[var(--c-text-muted)]">
                当前状态筛选下暂无执行记录
              </div>
            ) : (
              <div>
                {pagedSubTasks.map((sub, idx) => {
                  const isFirst = idx === 0;
                  const isLast = idx === pagedSubTasks.length - 1;
                  const globalIdx = allSubTasks.findIndex((x) => x.id === sub.id);
                  const runNumber = allSubTasks.length - globalIdx;
                  const prevRun =
                    globalIdx >= 0 && globalIdx + 1 < allSubTasks.length
                      ? allSubTasks[globalIdx + 1]
                      : null;

                  const { date: runDate, time: runTime } = splitDateTime(sub.createdAt);

                  const assetDelta =
                    isAsset &&
                    sub.status === 'completed' &&
                    prevRun &&
                    prevRun.status === 'completed'
                      ? (sub.aliveHosts ?? 0) - (prevRun.aliveHosts ?? 0)
                      : null;

                  const vulnDelta =
                    !isAsset &&
                    sub.status === 'completed' &&
                    prevRun &&
                    prevRun.status === 'completed'
                      ? (sub.vulnCount ?? 0) - (prevRun.vulnCount ?? 0)
                      : null;

                  const isConfirmingDel = confirmDeleteSubId === sub.id;
                  const isSubSyncing = Boolean(syncingSubIds[sub.id]);
                  const isSubSynced = Boolean(syncedSubIds[sub.id]);

                  return (
                    <div
                      key={sub.id}
                      className="grid grid-cols-1 sm:grid-cols-[100px_24px_1fr] gap-x-3 items-stretch"
                    >
                      {/* 左列：时间刻度轴 */}
                      <div className="hidden sm:flex flex-col items-end pt-3 pr-1 text-right select-none">
                        <span className="font-mono text-[13px] font-semibold tabular-nums text-[var(--c-text)] leading-none">
                          {runTime || sub.createdAt}
                        </span>
                        <span className="mt-1.5 font-mono text-[11px] tabular-nums text-[var(--c-text-muted)] leading-none">
                          {runDate}
                        </span>
                        <span className="mt-1.5 text-[11px] text-[var(--c-text-muted)]/80 font-mono tabular-nums leading-none">
                          第 {runNumber} 次
                        </span>
                      </div>

                      {/* 中列：垂直时间轨道 */}
                      <div className="hidden sm:flex flex-col items-center relative">
                        <div
                          aria-hidden="true"
                          className={`w-[1.5px] h-[18px] shrink-0 ${
                            isFirst ? 'bg-transparent' : 'bg-[var(--c-border-strong)]/70'
                          }`}
                        />
                        <div className="relative z-10 flex items-center justify-center shrink-0">
                          {sub.status === 'running' ? (
                            <span className="w-5 h-5 rounded-full bg-[var(--c-primary-bg)] ring-4 ring-[var(--c-primary-bg)]/50 flex items-center justify-center text-[var(--c-primary-light)]">
                              <Loader2 className="w-3 h-3 animate-spin" />
                            </span>
                          ) : sub.status === 'failed' ? (
                            <span
                              className="w-2.5 h-2.5 rounded-full ring-4"
                              style={{
                                backgroundColor: 'var(--rs-status-unfixed)',
                                boxShadow: '0 0 0 4px var(--rs-status-unfixed-bg)',
                              }}
                            />
                          ) : (
                            <span
                              className="w-2.5 h-2.5 rounded-full"
                              style={{
                                backgroundColor: 'var(--rs-status-fixed)',
                                boxShadow: '0 0 0 4px var(--rs-status-fixed-bg)',
                              }}
                            />
                          )}
                        </div>
                        <div
                          aria-hidden="true"
                          className={`w-[1.5px] flex-1 ${
                            isLast ? 'bg-transparent' : 'bg-[var(--c-border-strong)]/70'
                          }`}
                        />
                      </div>

                      {/* 右列：整卡可点击进入扫描结果 */}
                      <div className={isLast ? 'pb-0' : 'pb-3.5'}>
                        <div
                          role="button"
                          tabIndex={0}
                          onClick={() => onOpenSubTaskResult(sub.id)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onOpenSubTaskResult(sub.id);
                            }
                          }}
                          className="group rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)] hover:border-[var(--c-primary)]/45 hover:shadow-[var(--shadow-md)] transition-all overflow-hidden cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--c-primary)]"
                        >
                          <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                            <div className="min-w-0 flex items-center gap-2">
                              <span className="sm:hidden font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums shrink-0">
                                #{runNumber} · {sub.createdAt}
                              </span>
                              <span
                                title={`${sub.name}（点击查看扫描结果）`}
                                className="inline-flex items-center gap-1 min-w-0 text-[13px] font-semibold text-[var(--c-text)] group-hover:text-[var(--c-primary-light)] transition-colors"
                              >
                                <span className="truncate">{sub.name}</span>
                                <ArrowUpRight className="w-3.5 h-3.5 shrink-0 opacity-0 group-hover:opacity-80 transition-opacity" />
                              </span>
                            </div>

                            <div className="flex items-center gap-2.5 shrink-0">
                              {sub.status === 'running' ? (
                                <div className="inline-flex items-center gap-2">
                                  <span className="inline-flex items-center gap-1 text-[12px] font-medium text-[var(--c-primary-light)]">
                                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                    <span>扫描中</span>
                                  </span>
                                  <div className="w-[72px] h-1.5 rounded-full bg-[var(--c-border-light)] overflow-hidden">
                                    <div
                                      className="h-full rounded-full bg-[var(--c-primary)] transition-all duration-300"
                                      style={{ width: `${Math.max(8, sub.progress)}%` }}
                                    />
                                  </div>
                                  <span className="font-mono text-[12px] font-semibold tabular-nums text-[var(--c-primary-light)]">
                                    {sub.progress}%
                                  </span>
                                </div>
                              ) : sub.status === 'failed' ? (
                                <span
                                  className="inline-flex items-center gap-1.5 text-[12px] font-medium whitespace-nowrap"
                                  style={{ color: 'var(--rs-status-unfixed)' }}
                                >
                                  <XCircle className="w-3.5 h-3.5 shrink-0" />
                                  <span>失败</span>
                                  <span className="font-mono text-[11.5px] tabular-nums opacity-75">
                                    · {sub.progress}%
                                  </span>
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1.5 text-[12px] whitespace-nowrap">
                                  <CheckCircle2
                                    className="w-3.5 h-3.5 shrink-0"
                                    style={{ color: 'var(--rs-status-fixed)' }}
                                  />
                                  <span
                                    className="font-medium"
                                    style={{ color: 'var(--rs-status-fixed)' }}
                                  >
                                    已完成
                                  </span>
                                  <span className="font-mono text-[11.5px] tabular-nums text-[var(--c-text-muted)]">
                                    · {sub.progress}%
                                  </span>
                                </span>
                              )}
                            </div>
                          </div>

                          {sub.status === 'running' && (
                            <div className="h-[2px] w-full bg-[var(--c-border-light)] overflow-hidden">
                              <div
                                className="h-full bg-[var(--c-primary)] transition-all duration-300"
                                style={{ width: `${Math.max(8, sub.progress)}%` }}
                              />
                            </div>
                          )}

                          <div className="px-4 py-2.5 border-t border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/45 flex flex-wrap items-center justify-between gap-3">
                            {isAsset ? (
                              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px]">
                                <div className="flex items-baseline gap-1.5">
                                  <span className="text-[var(--c-text-muted)]">扫出存活主机</span>
                                  <span className="font-mono text-[16px] font-bold tabular-nums text-[var(--c-text)]">
                                    {sub.aliveHosts ?? 0}
                                  </span>
                                  <span className="text-[var(--c-text-muted)]">台</span>
                                  {assetDelta !== null && (
                                    <span
                                      className="ml-1 font-mono text-[11.5px] tabular-nums"
                                      style={{
                                        color:
                                          assetDelta > 0
                                            ? 'var(--c-primary-light)'
                                            : assetDelta < 0
                                              ? 'var(--c-warn)'
                                              : 'var(--c-text-muted)',
                                      }}
                                    >
                                      {assetDelta === 0
                                        ? '· 与上次持平'
                                        : assetDelta > 0
                                          ? `· 较上次 +${assetDelta}`
                                          : `· 较上次 ${assetDelta}`}
                                    </span>
                                  )}
                                </div>

                                <span
                                  aria-hidden="true"
                                  className="hidden sm:inline-block h-3.5 w-px bg-[var(--c-border)]"
                                />

                                <div className="flex items-center gap-1.5 text-[var(--c-text-muted)]">
                                  <span>最近执行</span>
                                  <span className="font-mono tabular-nums text-[var(--c-text-secondary)]">
                                    {sub.lastExecutedAt ?? sub.createdAt}
                                  </span>
                                </div>
                              </div>
                            ) : (
                              <div className="flex-1 min-w-[260px] space-y-2">
                                <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px]">
                                  <div className="flex items-baseline gap-1.5">
                                    <span className="text-[var(--c-text-muted)]">扫出漏洞</span>
                                    <span className="font-mono text-[16px] font-bold tabular-nums text-[var(--c-text)]">
                                      {sub.vulnCount ?? 0}
                                    </span>
                                    <span className="text-[var(--c-text-muted)]">个</span>
                                    {vulnDelta !== null && (
                                      <span
                                        className="ml-1 font-mono text-[11.5px] tabular-nums"
                                        style={{
                                          color:
                                            vulnDelta > 0
                                              ? 'var(--rs-status-unfixed)'
                                              : vulnDelta < 0
                                                ? 'var(--rs-status-fixed)'
                                                : 'var(--c-text-muted)',
                                        }}
                                      >
                                        {vulnDelta === 0
                                          ? '· 与上次持平'
                                          : vulnDelta > 0
                                            ? `· 较上次 +${vulnDelta}`
                                            : `· 较上次 ${vulnDelta}`}
                                      </span>
                                    )}
                                  </div>

                                  <span
                                    aria-hidden="true"
                                    className="hidden sm:inline-block h-3.5 w-px bg-[var(--c-border)]"
                                  />

                                  <VulnBreakdownDots breakdown={sub.vulnBreakdown} showLabels />
                                </div>

                                <VulnSeverityBar breakdown={sub.vulnBreakdown} />
                              </div>
                            )}

                            <div
                              className="flex items-center gap-1.5 shrink-0"
                              onClick={(e) => e.stopPropagation()}
                            >
                              {isAsset ? (
                                <button
                                  type="button"
                                  onClick={() => onOpenSubTaskResult(sub.id)}
                                  className="inline-flex items-center gap-0.5 h-7 px-2.5 rounded-[6px] text-[12px] font-medium text-[var(--c-primary-light)] group-hover:bg-[var(--c-primary-bg)]/60 transition-colors cursor-pointer whitespace-nowrap"
                                >
                                  <span>结果</span>
                                  <ChevronRight className="w-3.5 h-3.5 transition-transform group-hover:translate-x-0.5" />
                                </button>
                              ) : isConfirmingDel ? (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => onDeleteSubTask(task.id, sub)}
                                    className="px-2.5 h-7 rounded-[6px] text-[11.5px] font-medium text-white bg-[var(--c-danger)] hover:opacity-90 transition-opacity cursor-pointer"
                                  >
                                    确认删除
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteSubId(null)}
                                    className="px-2 h-7 rounded-[6px] text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-card)] transition-colors cursor-pointer"
                                  >
                                    取消
                                  </button>
                                </>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    disabled={sub.status !== 'completed' || isSubSyncing}
                                    onClick={() => onSyncSubTask(sub)}
                                    className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[6px] text-[12px] font-medium transition-colors whitespace-nowrap ${
                                      sub.status !== 'completed'
                                        ? 'text-[var(--c-text-muted)] opacity-45 cursor-not-allowed'
                                        : isSubSynced
                                          ? 'text-[var(--rs-status-fixed)] cursor-pointer'
                                          : 'text-[var(--c-primary-light)] hover:bg-[var(--c-primary-bg)]/60 cursor-pointer'
                                    }`}
                                  >
                                    {isSubSyncing ? (
                                      <Loader2 className="w-3 h-3 animate-spin" />
                                    ) : isSubSynced ? (
                                      <Check className="w-3 h-3" />
                                    ) : null}
                                    <span>
                                      {isSubSyncing ? '同步中' : isSubSynced ? '已同步' : '同步'}
                                    </span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteSubId(sub.id)}
                                    className="h-7 px-2 rounded-[6px] text-[12px] text-[var(--c-text-muted)] hover:text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]/60 transition-colors cursor-pointer"
                                  >
                                    删除
                                  </button>
                                  <ChevronRight className="w-3.5 h-3.5 text-[var(--c-text-muted)] group-hover:text-[var(--c-primary-light)] group-hover:translate-x-0.5 transition-all ml-0.5" />
                                </>
                              )}
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {filteredSubTasks.length > SUB_TASK_PAGE_SIZE && (
              <div className="pt-1">
                <AegisPagination
                  total={filteredSubTasks.length}
                  page={safePage}
                  pageSize={SUB_TASK_PAGE_SIZE}
                  onPageChange={setSubTaskPage}
                />
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]">
            <div className="overflow-x-auto">
              {isAsset ? (
                <table className="w-full text-left border-collapse min-w-[740px]">
                  <thead>
                    <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[11.5px] font-medium text-[var(--c-text-muted)]">
                      <th className="px-4 py-2.5 min-w-[210px]">扫描任务名称</th>
                      <th className="px-3 py-2.5 w-[84px] text-center whitespace-nowrap">任务进度</th>
                      <th className="px-3 py-2.5 w-[108px] whitespace-nowrap">状态</th>
                      <th className="px-3 py-2.5 w-[88px] text-right whitespace-nowrap">存活主机</th>
                      <th className="px-3 py-2.5 w-[156px] whitespace-nowrap">创建时间</th>
                      <th className="px-3 py-2.5 w-[156px] whitespace-nowrap">最近执行</th>
                      <th className="px-4 py-2.5 w-[88px] text-right whitespace-nowrap">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                    {pagedSubTasks.map((sub) => (
                      <tr key={sub.id} className="hover:bg-[var(--c-bg-hover)]/50 transition-colors">
                        <td className="px-4 py-2.5 align-middle max-w-[240px]">
                          <button
                            type="button"
                            title={`${sub.name}（点击查看扫描结果）`}
                            onClick={() => onOpenSubTaskResult(sub.id)}
                            className="block max-w-full truncate text-left font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
                          >
                            {sub.name}
                          </button>
                        </td>
                        <td className="px-3 py-2.5 align-middle text-center">
                          <SubTaskProgressRing progress={sub.progress} status={sub.status} />
                        </td>
                        <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                          <SubTaskStatusIndicator status={sub.status} />
                        </td>
                        <td className="px-3 py-2.5 align-middle text-right font-mono font-semibold tabular-nums text-[var(--c-text)]">
                          {sub.aliveHosts ?? 0}
                        </td>
                        <td className="px-3 py-2.5 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                          {sub.createdAt}
                        </td>
                        <td className="px-3 py-2.5 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)] whitespace-nowrap">
                          {sub.lastExecutedAt ?? sub.createdAt}
                        </td>
                        <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => onOpenSubTaskResult(sub.id)}
                            className="px-2.5 h-7 rounded-[var(--r-sm)] text-[12px] font-medium text-[var(--c-primary-light)] hover:bg-[var(--c-primary-bg)]/60 transition-colors cursor-pointer"
                          >
                            结果
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <table className="w-full text-left border-collapse min-w-[800px]">
                  <thead>
                    <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[11.5px] font-medium text-[var(--c-text-muted)]">
                      <th className="px-4 py-2.5 min-w-[210px]">扫描任务名称</th>
                      <th className="px-3 py-2.5 w-[84px] text-center whitespace-nowrap">任务进度</th>
                      <th className="px-3 py-2.5 w-[108px] whitespace-nowrap">状态</th>
                      <th className="px-3 py-2.5 w-[156px] whitespace-nowrap">创建时间</th>
                      <th className="px-3 py-2.5 w-[84px] text-right whitespace-nowrap">漏洞数量</th>
                      <th className="px-3 py-2.5 w-[184px] whitespace-nowrap">漏洞</th>
                      <th className="px-4 py-2.5 w-[144px] text-right whitespace-nowrap">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                    {pagedSubTasks.map((sub) => {
                      const isConfirmingDel = confirmDeleteSubId === sub.id;
                      const isSubSyncing = Boolean(syncingSubIds[sub.id]);
                      const isSubSynced = Boolean(syncedSubIds[sub.id]);
                      return (
                        <tr
                          key={sub.id}
                          className="hover:bg-[var(--c-bg-hover)]/50 transition-colors"
                        >
                          <td className="px-4 py-2.5 align-middle max-w-[240px]">
                            <button
                              type="button"
                              title={`${sub.name}（点击查看扫描结果）`}
                              onClick={() => onOpenSubTaskResult(sub.id)}
                              className="block max-w-full truncate text-left font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
                            >
                              {sub.name}
                            </button>
                          </td>
                          <td className="px-3 py-2.5 align-middle text-center">
                            <SubTaskProgressRing progress={sub.progress} status={sub.status} />
                          </td>
                          <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                            <SubTaskStatusIndicator status={sub.status} />
                          </td>
                          <td className="px-3 py-2.5 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                            {sub.createdAt}
                          </td>
                          <td className="px-3 py-2.5 align-middle text-right font-mono font-semibold tabular-nums text-[var(--c-text)]">
                            {sub.vulnCount ?? 0}
                          </td>
                          <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                            <VulnBreakdownDots breakdown={sub.vulnBreakdown} />
                          </td>
                          <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                            {isConfirmingDel ? (
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => onDeleteSubTask(task.id, sub)}
                                  className="px-2 h-7 rounded-[var(--r-sm)] text-[11.5px] font-medium text-white bg-[var(--c-danger)] hover:opacity-90 cursor-pointer"
                                >
                                  确认删除
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteSubId(null)}
                                  className="px-2 h-7 rounded-[var(--r-sm)] text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                                >
                                  取消
                                </button>
                              </div>
                            ) : (
                              <div className="inline-flex items-center justify-end gap-1">
                                <button
                                  type="button"
                                  disabled={sub.status !== 'completed' || isSubSyncing}
                                  onClick={() => onSyncSubTask(sub)}
                                  className={`inline-flex items-center gap-1 px-2.5 h-7 rounded-[var(--r-sm)] text-[12px] font-medium transition-colors ${
                                    sub.status !== 'completed'
                                      ? 'text-[var(--c-text-muted)] opacity-45 cursor-not-allowed'
                                      : isSubSynced
                                        ? 'text-[var(--rs-status-fixed)] cursor-pointer'
                                        : 'text-[var(--c-primary-light)] hover:bg-[var(--c-primary-bg)]/60 cursor-pointer'
                                  }`}
                                >
                                  {isSubSyncing && <Loader2 className="w-3 h-3 animate-spin" />}
                                  <span>
                                    {isSubSyncing ? '同步中' : isSubSynced ? '已同步' : '同步'}
                                  </span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteSubId(sub.id)}
                                  className="px-2 h-7 rounded-[var(--r-sm)] text-[12px] text-[var(--c-text-muted)] hover:text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]/60 cursor-pointer"
                                >
                                  删除
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            {filteredSubTasks.length > 0 && (
              <div className="px-4 py-2.5 border-t border-[var(--c-border-light)]">
                <AegisPagination
                  total={filteredSubTasks.length}
                  page={safePage}
                  pageSize={SUB_TASK_PAGE_SIZE}
                  onPageChange={setSubTaskPage}
                />
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
