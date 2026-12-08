import React, { useEffect, useMemo, useState } from 'react';
import {
  Columns3,
  Info,
  Loader2,
  Maximize2,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  Table2,
  X,
} from 'lucide-react';
import {
  TriageConclusion,
  TriageEntrySource,
  TriageMainStatus,
  TriageQueueTask,
} from '../../../data/vulnIntel';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisSeverityBadge } from '../../aegis/AegisBadge';
import { AegisSelect } from '../../aegis/AegisSelect';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { AegisPagination } from '../../aegis/AegisPagination';
import { AegisRowActions, AegisRowActionItem } from '../../aegis/AegisRowActions';
import {
  CellHoverTooltip,
  CONCLUSION_META,
  ConclusionBadge,
  EXCEPTION_META,
  ExceptionBadge,
  IngestProgressText,
  MainStatusIndicator,
  ToolEvidenceChip,
} from './vulnIntelMeta';

export interface TriageQueueTabProps {
  edition?: RiskUiEdition;
  autoTriageEnabled: boolean;
  onToggleAutoTriage: () => void;
  queueCounts: {
    pending: number;
    running: number;
    completed: number;
    error: number;
    affected: number;
    blindSpot: number;
    unaffected: number;
  };
  pendingIngestAssetsTotal: number;
  isAffectedFocused: boolean;
  onToggleFocusAffected: () => void;
  runningTask: TriageQueueTask | null;
  onManualTriggerQueue: () => void;
  queueKeyword: string;
  setQueueKeyword: (v: string) => void;
  queueMainFilter: 'all' | TriageMainStatus;
  setQueueMainFilter: (v: 'all' | TriageMainStatus) => void;
  queueConclusionFilter: 'all' | TriageConclusion;
  setQueueConclusionFilter: (v: 'all' | TriageConclusion) => void;
  queueSourceFilter: 'all' | TriageEntrySource;
  setQueueSourceFilter: (v: 'all' | TriageEntrySource) => void;
  completedColFilter: 'all' | TriageConclusion;
  setCompletedColFilter: (v: 'all' | TriageConclusion) => void;
  queueViewMode: 'kanban' | 'table';
  onSwitchQueueViewMode: (mode: 'kanban' | 'table') => void;
  collapsibleEmptyColKeys: TriageMainStatus[];
  collapsedColCount: number;
  expandedColCount: number;
  collapsedCols: Record<TriageMainStatus, boolean>;
  onCollapseEmptyCols: () => void;
  onExpandAllCols: () => void;
  onToggleCollapseCol: (key: TriageMainStatus) => void;
  onResetConclusionFocus: () => void;
  filteredQueue: TriageQueueTask[];
  orderedPendingIds: string[];
  getTaskIngestStats: (task: TriageQueueTask) => {
    total: number;
    ingested: number;
    pending: number;
    dismissed: number;
  };
  getTaskBlindSpotStats: (task: TriageQueueTask) => {
    total: number;
    unscanned: number;
    scanning: number;
    found: number;
    notDetected: number;
    allScannedNotDetected: boolean;
  };
  onExecuteSingleTask: (task: TriageQueueTask) => void;
  onAbortRunningTask: (task: TriageQueueTask) => void;
  onRetryTask: (task: TriageQueueTask, bypassConfirm?: boolean) => void;
  onOpenTaskDetail: (id: string) => void;
  onOpenConditionModal: () => void;
}

export function TriageQueueTab({
  edition = 'classic',
  autoTriageEnabled,
  onToggleAutoTriage,
  queueCounts,
  pendingIngestAssetsTotal,
  isAffectedFocused,
  onToggleFocusAffected,
  runningTask,
  onManualTriggerQueue,
  queueKeyword,
  setQueueKeyword,
  queueMainFilter,
  setQueueMainFilter,
  queueConclusionFilter,
  setQueueConclusionFilter,
  queueSourceFilter,
  setQueueSourceFilter,
  completedColFilter,
  setCompletedColFilter,
  queueViewMode,
  onSwitchQueueViewMode,
  collapsibleEmptyColKeys,
  collapsedColCount,
  expandedColCount,
  collapsedCols,
  onCollapseEmptyCols,
  onExpandAllCols,
  onToggleCollapseCol,
  onResetConclusionFocus,
  filteredQueue,
  orderedPendingIds,
  getTaskIngestStats,
  getTaskBlindSpotStats,
  onExecuteSingleTask,
  onAbortRunningTask,
  onRetryTask,
  onOpenTaskDetail,
  onOpenConditionModal,
}: TriageQueueTabProps) {
  const isRefined = edition === 'refined';
  const [queuePage, setQueuePage] = useState(1);
  const [queuePageSize, setQueuePageSize] = useState(10);

  useEffect(() => {
    setQueuePage(1);
  }, [
    queueKeyword,
    queueMainFilter,
    queueConclusionFilter,
    queueSourceFilter,
    completedColFilter,
    queueViewMode,
  ]);

  const totalQueuePages = Math.max(1, Math.ceil(filteredQueue.length / queuePageSize));
  const safeQueuePage = Math.min(queuePage, totalQueuePages);

  const pagedQueue = useMemo(() => {
    const start = (safeQueuePage - 1) * queuePageSize;
    return filteredQueue.slice(start, start + queuePageSize);
  }, [filteredQueue, safeQueuePage, queuePageSize]);

  const hasQueueFilters = Boolean(
    queueKeyword.trim() ||
      queueMainFilter !== 'all' ||
      queueConclusionFilter !== 'all' ||
      queueSourceFilter !== 'all' ||
      completedColFilter !== 'all'
  );
  const resetAllQueueFilters = () => {
    setQueueKeyword('');
    setQueueMainFilter('all');
    setQueueConclusionFilter('all');
    setQueueSourceFilter('all');
    setCompletedColFilter('all');
    setQueuePage(1);
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-2.5 overflow-hidden">
      {/* Compact Single-Row Auto-Triage Control Strip & Queue Metrics */}
      <div
        className={
          isRefined
            ? 'shrink-0 px-3 py-1.5 rounded-xl border border-slate-200/75 dark:border-white/[0.07] bg-slate-50/85 dark:bg-white/[0.03] flex flex-wrap items-center justify-between gap-2'
            : 'shrink-0 px-3 py-1.5 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/65 flex flex-wrap items-center justify-between gap-2'
        }
      >
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          {/* Auto-Triage Switch + Label + Tooltip */}
          <div className="inline-flex items-center gap-2 shrink-0">
            <button
              type="button"
              role="switch"
              aria-checked={autoTriageEnabled}
              aria-label="自动排查开关"
              onClick={onToggleAutoTriage}
              className={`relative inline-flex h-[18px] w-8 shrink-0 items-center rounded-full p-0.5 transition-colors duration-200 cursor-pointer ${
                autoTriageEnabled
                  ? 'bg-[var(--c-primary)]'
                  : 'bg-[var(--c-border-strong)]/70 hover:bg-[var(--c-border-strong)]'
              }`}
            >
              <span
                className={`inline-block h-[14px] w-[14px] rounded-full bg-white shadow-[var(--shadow-sm)] transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] ${
                  autoTriageEnabled ? 'translate-x-[14px]' : 'translate-x-0'
                }`}
              />
            </button>

            <span className="text-[12.5px] font-semibold text-[var(--c-text)] whitespace-nowrap">
              自动排查
            </span>
            <span
              className="inline-flex items-center px-1.5 py-0.5 rounded-[5px] text-[10.5px] font-medium whitespace-nowrap"
              style={{
                color: autoTriageEnabled ? 'var(--c-success)' : 'var(--c-text-muted)',
                backgroundColor: autoTriageEnabled
                  ? 'var(--c-success-bg)'
                  : 'var(--c-neutral-bg)',
              }}
            >
              {autoTriageEnabled ? '已开启' : '已关闭'}
            </span>
            <CellHoverTooltip
              content={
                <div className="space-y-1 whitespace-normal">
                  <div className="font-semibold text-[var(--c-text)]">自动排查调度说明</div>
                  <p className="text-[11.5px] text-[var(--c-text-secondary)] leading-relaxed">
                    开启后，新同步及下发的漏洞情报将按入队顺序自动匹配资产指纹与受影响版本，并输出受影响资产、安全占比与排查盲区；关闭后需手动触发。
                  </p>
                </div>
              }
            >
              <span className="inline-flex items-center text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)] cursor-help">
                <Info className="w-3.5 h-3.5" />
              </span>
            </CellHoverTooltip>
          </div>

          <span aria-hidden="true" className="hidden sm:inline-block h-3.5 w-px bg-[var(--c-border)]" />

          {/* Inline Clickable Queue Status Counters */}
          <div
            role="group"
            aria-label="按队列主状态快速筛选"
            className="flex flex-wrap items-center gap-1 text-[11.5px] tabular-nums"
          >
            {(
              [
                { key: 'pending' as const, label: '待排查', count: queueCounts.pending, countClass: 'text-[var(--c-text)]' },
                { key: 'running' as const, label: '排查中', count: queueCounts.running, countClass: 'text-[var(--c-primary-light)]' },
                { key: 'completed' as const, label: '已完成', count: queueCounts.completed, countClass: 'text-[var(--c-success)]' },
                { key: 'error' as const, label: '异常', count: queueCounts.error, countClass: 'text-[var(--c-warn)]' },
              ] as const
            ).map((stat) => {
              const active = queueMainFilter === stat.key;
              return (
                <button
                  key={stat.key}
                  type="button"
                  onClick={() => setQueueMainFilter(active ? 'all' : stat.key)}
                  className={`h-6 px-2 rounded-[6px] inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] font-semibold shadow-[var(--shadow-sm)] border border-[var(--c-border)]'
                      : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-card)]/70 hover:text-[var(--c-text)] border border-transparent'
                  }`}
                >
                  <span>{stat.label}</span>
                  <strong className={`font-mono ${stat.countClass}`}>{stat.count}</strong>
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {queueCounts.affected > 0 && (
            <button
              type="button"
              onClick={onToggleFocusAffected}
              title={
                isAffectedFocused
                  ? '点击退出筛选并返回全部任务'
                  : '在当前视图中一键筛选全部「发现受影响资产」任务并确认入库'
              }
              className={`h-7 px-2.5 rounded-[8px] inline-flex items-center gap-1.5 text-[11.5px] font-semibold transition-all cursor-pointer whitespace-nowrap tabular-nums border ${
                isAffectedFocused
                  ? isRefined
                    ? 'bg-rose-600 text-white border-rose-500 shadow-xs hover:bg-rose-700'
                    : 'bg-[var(--c-danger)] text-white border-[var(--c-danger)] shadow-[var(--shadow-sm)]'
                  : isRefined
                    ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/35 hover:bg-rose-600 hover:text-white hover:border-rose-500'
                    : 'bg-[var(--c-danger-bg)] text-[var(--c-danger)] border-[var(--c-danger)]/45 hover:bg-[var(--c-danger)] hover:text-white'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
              <span>发现受影响 {queueCounts.affected}</span>
              {pendingIngestAssetsTotal > 0 && (
                <span
                  className={`px-1.5 py-0.5 rounded-[4px] text-[10px] font-mono leading-none ${
                    isAffectedFocused
                      ? 'bg-white/20 text-white'
                      : 'bg-[var(--c-bg-card)]/90 text-[var(--c-danger)]'
                  }`}
                >
                  待入库 {pendingIngestAssetsTotal} 台
                </span>
              )}
              {isAffectedFocused && <X className="w-3 h-3 ml-0.5 shrink-0" />}
            </button>
          )}

          {!autoTriageEnabled && queueCounts.pending > 0 && !runningTask && (
            <AegisButton
              variant="primary"
              size="xs"
              leftIcon={<Play className="w-3 h-3" />}
              onClick={onManualTriggerQueue}
            >
              按序触发排查 ({queueCounts.pending})
            </AegisButton>
          )}
        </div>
      </div>

      {/* Compact Single-Row Queue Filter & View Bar */}
      <div
        className={
          isRefined
            ? 'shrink-0 rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] px-3 py-2 flex flex-wrap lg:flex-nowrap items-center justify-between gap-2'
            : 'shrink-0 flex flex-wrap lg:flex-nowrap items-center justify-between gap-2'
        }
      >
        <div className="flex flex-wrap lg:flex-nowrap items-center gap-1.5 flex-1 min-w-0">
          <div className="relative flex-1 min-w-[160px] max-w-[228px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={queueKeyword}
              onChange={(e) => setQueueKeyword(e.target.value)}
              placeholder="搜索漏洞名称、CVE、组件..."
              className="w-full h-8 pl-8 pr-7 rounded-[9px] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-card)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
            />
            {queueKeyword && (
              <button
                type="button"
                onClick={() => setQueueKeyword('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <AegisSelect
            value={queueMainFilter}
            onChange={(v) => setQueueMainFilter(v as typeof queueMainFilter)}
            groupLabel="主状态（4 态生命周期）"
            options={[
              { value: 'all', label: '全部主状态' },
              { value: 'pending', label: '待排查' },
              { value: 'running', label: '排查中' },
              { value: 'completed', label: '已完成' },
              { value: 'error', label: '排查异常' },
            ]}
            className="w-[108px] shrink-0"
          />

          <AegisSelect
            value={queueConclusionFilter}
            onChange={(v) => setQueueConclusionFilter(v as typeof queueConclusionFilter)}
            groupLabel="结论子状态（已完成）"
            options={[
              { value: 'all', label: '全部结论' },
              { value: 'affected', label: '发现受影响资产' },
              { value: 'blind_spot', label: '存在未确认盲区' },
              { value: 'unaffected', label: '确认不受影响' },
            ]}
            className="w-[112px] shrink-0"
          />

          <AegisSelect
            value={queueSourceFilter}
            onChange={(v) => setQueueSourceFilter(v as typeof queueSourceFilter)}
            groupLabel="任务入队来源"
            options={[
              { value: 'all', label: '全部入队来源' },
              { value: 'auto-sync', label: '授权后自动进入' },
              { value: 'manual-condition', label: '条件排查手动下发' },
            ]}
            className="w-[122px] shrink-0"
          />
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {/* View Mode Switcher: 状态看板 | 表格 */}
          <div
            role="tablist"
            aria-label="待排查列表展示方式"
            className="inline-flex items-center h-8 p-0.5 rounded-[9px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/75 shrink-0"
          >
            {(
              [
                { id: 'kanban', label: '状态看板', icon: <Columns3 className="w-3.5 h-3.5" /> },
                { id: 'table', label: '表格', icon: <Table2 className="w-3.5 h-3.5" /> },
              ] as const
            ).map((mode) => {
              const active = queueViewMode === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => onSwitchQueueViewMode(mode.id)}
                  className={`h-7 px-2 rounded-[7px] inline-flex items-center gap-1 text-[12px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] shadow-[var(--shadow-sm)]'
                      : 'text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)]'
                  }`}
                >
                  {mode.icon}
                  <span>{mode.label}</span>
                </button>
              );
            })}
          </div>

          {queueViewMode === 'kanban' && collapsibleEmptyColKeys.length > 0 && (
            <button
              type="button"
              onClick={onCollapseEmptyCols}
              title="一键收起当前暂无任务的空白列，给有任务的列腾出更宽视野"
              className="h-8 px-2 rounded-[9px] border border-[var(--c-border)] bg-[var(--c-bg-card)] hover:border-[var(--c-border-strong)] hover:bg-[var(--c-bg-hover)] text-[12px] font-medium text-[var(--c-text-secondary)] hover:text-[var(--c-text)] inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Minimize2 className="w-3.5 h-3.5 text-[var(--c-text-muted)]" />
              <span>收起空列</span>
              <span className="font-mono text-[11px] px-1 rounded-[5px] bg-[var(--c-bg-hover)] text-[var(--c-text-muted)] tabular-nums">
                {collapsibleEmptyColKeys.length}
              </span>
            </button>
          )}

          {queueViewMode === 'kanban' && collapsedColCount > 0 && (
            <button
              type="button"
              onClick={onExpandAllCols}
              title="展开全部已收起的状态列"
              className="h-8 px-2.5 rounded-[10px] border border-[var(--c-primary)]/40 bg-[var(--c-primary-bg)]/70 hover:bg-[var(--c-primary-bg)] text-[12px] font-medium text-[var(--c-primary-light)] inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Maximize2 className="w-3.5 h-3.5" />
              <span>展开全部</span>
              <span className="font-mono text-[11px] px-1 rounded-[5px] bg-[var(--c-bg-card)]/80 text-[var(--c-primary-light)] tabular-nums">
                {collapsedColCount}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* Active Global Conclusion Focus Banner */}
      {queueConclusionFilter !== 'all' && (
        <div
          className="shrink-0 px-3.5 py-2 rounded-[11px] border flex flex-wrap items-center justify-between gap-2 text-[12px]"
          style={{
            borderColor:
              queueConclusionFilter === 'affected'
                ? 'color-mix(in srgb, var(--c-danger) 40%, transparent)'
                : 'var(--c-border)',
            backgroundColor:
              queueConclusionFilter === 'affected'
                ? 'color-mix(in srgb, var(--c-danger-bg) 55%, transparent)'
                : 'var(--c-bg-card)',
          }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{ backgroundColor: CONCLUSION_META[queueConclusionFilter].colorVar }}
            />
            <span className="font-semibold text-[var(--c-text)]">
              当前聚焦结论：{CONCLUSION_META[queueConclusionFilter].label}
            </span>
            <span className="text-[var(--c-text-muted)]">
              共 {filteredQueue.length} 条
              {queueConclusionFilter === 'affected' && pendingIngestAssetsTotal > 0
                ? ` · 仍有 ${pendingIngestAssetsTotal} 台命中资产待确认入库`
                : ''}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {queueViewMode === 'kanban' && (
              <button
                type="button"
                onClick={() => onSwitchQueueViewMode('table')}
                className="px-2.5 py-1 rounded-[7px] text-[11.5px] font-medium bg-[var(--c-bg-card)] border border-[var(--c-border)] text-[var(--c-primary-light)] hover:border-[var(--c-primary)] transition-colors cursor-pointer"
              >
                切换全宽表格查看
              </button>
            )}
            <button
              type="button"
              onClick={onResetConclusionFocus}
              className="px-2.5 py-1 rounded-[7px] text-[11.5px] font-medium text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
            >
              显示全部任务
            </button>
          </div>
        </div>
      )}

      {/* ===== Queue View A: 4 列状态看板 (优化版为宽裕双列网格 + 统一空态) ===== */}
      {queueViewMode === 'kanban' && isRefined && filteredQueue.length === 0 ? (
        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain flex items-center justify-center rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02]">
          <AegisEmptyState
            variant={hasQueueFilters ? 'no-results' : 'no-data'}
            size="md"
            title={hasQueueFilters ? '当前筛选下暂无匹配排查任务' : '待排查队列为空'}
            description={
              hasQueueFilters
                ? '可尝试调整状态筛选、结论过滤或清空搜索关键词。'
                : '授权生效后新同步的漏洞将自动加入此列表，也可通过「基于条件的排查」手动下发。'
            }
            action={
              <div className="flex items-center gap-2">
                {hasQueueFilters && (
                  <AegisButton variant="outline" size="sm" onClick={resetAllQueueFilters}>
                    重置筛选
                  </AegisButton>
                )}
                <AegisButton variant="primary" size="sm" onClick={onOpenConditionModal}>
                  发起条件排查
                </AegisButton>
              </div>
            }
          />
        </div>
      ) : null}

      {queueViewMode === 'kanban' && (!isRefined || filteredQueue.length > 0) && (
        <div className="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
          <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain pr-1 pb-1">
          <div
            className={
              isRefined
                ? 'grid grid-cols-1 lg:grid-cols-2 gap-4 items-start'
                : 'flex flex-col xl:flex-row xl:items-start gap-3.5'
            }
          >
          {(
            [
              {
                key: 'pending' as const,
                title: '待排查',
                hint: '已入队，按进入时间排队',
                dotVar: 'var(--c-text-muted)',
              },
              {
                key: 'running' as const,
                title: '排查中',
                hint: '两步查询执行中',
                dotVar: 'var(--c-primary-light)',
              },
              {
                key: 'completed' as const,
                title: '已完成',
                hint: '受影响置顶 · 可按结论列内快筛',
                dotVar: 'var(--c-success)',
              },
              {
                key: 'error' as const,
                title: '排查异常',
                hint: '接口失败 / 断连 / 中止，不补数字',
                dotVar: 'var(--c-warn)',
              },
            ]
          ).map((col) => {
            const isCollapsed = collapsedCols[col.key];
            const rawColTasks = pagedQueue.filter((t) => t.mainStatus === col.key);
            const activeCompletedFilter: 'all' | TriageConclusion =
              queueConclusionFilter !== 'all' ? queueConclusionFilter : completedColFilter;
            const colTasks =
              col.key === 'completed' &&
              queueConclusionFilter === 'all' &&
              completedColFilter !== 'all'
                ? rawColTasks.filter((t) => t.conclusion === completedColFilter)
                : rawColTasks;

            const colAffectedCount =
              col.key === 'completed'
                ? rawColTasks.filter((t) => t.conclusion === 'affected').length
                : 0;
            const colBlindCount =
              col.key === 'completed'
                ? rawColTasks.filter((t) => t.conclusion === 'blind_spot').length
                : 0;
            const colUnaffectedCount =
              col.key === 'completed'
                ? rawColTasks.filter((t) => t.conclusion === 'unaffected').length
                : 0;

            if (isCollapsed) {
              const hasHotAffected = col.key === 'completed' && colAffectedCount > 0;
              const railTooltip =
                col.key === 'completed'
                  ? `点击展开「${col.title}」列（共 ${colTasks.length} 条：受影响 ${colAffectedCount} · 盲区 ${colBlindCount} · 安全 ${colUnaffectedCount}）`
                  : `点击展开「${col.title}」列（共 ${colTasks.length} 条任务）`;

              return (
                <button
                  key={col.key}
                  type="button"
                  onClick={() => onToggleCollapseCol(col.key)}
                  title={railTooltip}
                  aria-label={`展开${col.title}列`}
                  className={
                    isRefined
                      ? 'group w-full rounded-2xl border border-slate-200/80 dark:border-white/[0.08] bg-white/65 dark:bg-[#172136]/55 backdrop-blur-xl hover:bg-white/90 dark:hover:bg-[#172136]/80 hover:border-slate-300 dark:hover:border-white/[0.15] px-4 py-3 flex items-center justify-between gap-2.5 transition-all cursor-pointer select-none'
                      : 'group w-full xl:w-[46px] xl:shrink-0 xl:min-h-[260px] rounded-[14px] border border-[var(--c-border)]/85 bg-[var(--c-bg-hover)]/55 hover:bg-[var(--c-bg-card)] hover:border-[var(--c-border-strong)] hover:shadow-[var(--shadow-sm)] px-3.5 py-2.5 xl:px-0 xl:py-3 flex flex-row xl:flex-col items-center justify-between xl:justify-start gap-2.5 transition-all cursor-pointer select-none'
                  }
                >
                  <div className={isRefined ? 'flex items-center gap-2.5' : 'flex flex-row xl:flex-col items-center gap-2.5'}>
                    {!isRefined && (
                      <>
                        <span className="hidden xl:inline-flex w-6 h-6 rounded-[7px] items-center justify-center text-[var(--c-text-muted)] group-hover:text-[var(--c-primary-light)] group-hover:bg-[var(--c-primary-bg)]/70 transition-colors shrink-0">
                          <PanelLeftOpen className="w-3.5 h-3.5" />
                        </span>
                        <span className="hidden xl:block w-4 h-px bg-[var(--c-border)]/80" />
                      </>
                    )}

                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        col.key === 'running' && colTasks.length > 0 ? 'animate-pulse' : ''
                      }`}
                      style={{ backgroundColor: col.dotVar }}
                    />

                    <span
                      className={`text-[12px] font-semibold transition-colors ${
                        isRefined ? '' : 'xl:[writing-mode:vertical-rl] xl:tracking-[0.2em]'
                      } ${
                        colTasks.length > 0
                          ? 'text-[var(--c-text-secondary)] group-hover:text-[var(--c-text)]'
                          : 'text-[var(--c-text-muted)] group-hover:text-[var(--c-text-secondary)]'
                      }`}
                    >
                      {col.title}
                    </span>

                    <span
                      className={`relative min-w-[22px] h-5 px-1.5 rounded-[6px] border inline-flex items-center justify-center font-mono text-[11px] font-medium tabular-nums ${
                        colTasks.length > 0
                          ? 'bg-[var(--c-bg-card)] border-[var(--c-border-light)] text-[var(--c-text-secondary)]'
                          : 'bg-[var(--c-bg-card)]/70 border-transparent text-[var(--c-text-muted)]'
                      }`}
                    >
                      {colTasks.length}
                      {hasHotAffected && (
                        <span
                          aria-label={`${colAffectedCount} 条发现受影响资产`}
                          className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-[var(--c-danger)] ring-2 ring-[var(--c-bg-hover)] group-hover:ring-[var(--c-bg-card)]"
                        />
                      )}
                    </span>
                  </div>

                  <span
                    className={`${
                      isRefined ? '' : 'xl:hidden'
                    } inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--c-text-muted)] group-hover:text-[var(--c-primary-light)] transition-colors`}
                  >
                    <span>展开</span>
                    <PanelLeftOpen className="w-3.5 h-3.5" />
                  </span>
                </button>
              );
            }

            const cardContainerClass =
              !isRefined && expandedColCount <= 2
                ? 'grid grid-cols-[repeat(auto-fill,minmax(268px,1fr))] gap-2.5 items-start'
                : 'space-y-2.5';

            return (
              <div
                key={col.key}
                className={
                  isRefined
                    ? 'w-full rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/74 dark:bg-[#172136]/65 backdrop-blur-xl p-3.5 space-y-3 min-h-[220px] transition-all'
                    : 'w-full xl:flex-1 xl:min-w-0 rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/45 p-3 space-y-2.5 min-h-[260px] transition-all'
                }
              >
                {/* Column Header */}
                <div className="px-1 pb-2 border-b border-[var(--c-border-light)] space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            col.key === 'running' && colTasks.length > 0 ? 'animate-pulse' : ''
                          }`}
                          style={{ backgroundColor: col.dotVar }}
                        />
                        <span className="text-[13px] font-semibold text-[var(--c-text)]">
                          {col.title}
                        </span>
                        <span className="font-mono text-[11px] px-1.5 py-0.5 rounded-[6px] bg-[var(--c-bg-card)] border border-[var(--c-border-light)] text-[var(--c-text-secondary)] tabular-nums">
                          {colTasks.length}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[11px] text-[var(--c-text-muted)]">{col.hint}</p>
                    </div>
                    <button
                      type="button"
                      disabled={expandedColCount <= 1}
                      onClick={() => onToggleCollapseCol(col.key)}
                      title={
                        expandedColCount <= 1
                          ? '至少保留 1 列处于展开状态'
                          : `收起「${col.title}」列`
                      }
                      aria-label={`收起${col.title}列`}
                      className={`w-6 h-6 rounded-[7px] inline-flex items-center justify-center border border-transparent transition-colors shrink-0 ${
                        expandedColCount <= 1
                          ? 'text-[var(--c-text-muted)]/40 cursor-not-allowed'
                          : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-card)] hover:border-[var(--c-border-light)] cursor-pointer'
                      }`}
                    >
                      <PanelLeftClose className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  {/* In-column Conclusion Quick Filter Strip for 「已完成」 */}
                  {col.key === 'completed' && (
                    <div className="flex flex-wrap items-center gap-1 pt-0.5">
                      {(
                        [
                          {
                            id: 'all' as const,
                            label: '全部',
                            count: rawColTasks.length,
                            tone: 'neutral' as const,
                          },
                          {
                            id: 'affected' as const,
                            label: '受影响',
                            count: colAffectedCount,
                            tone: 'danger' as const,
                          },
                          {
                            id: 'blind_spot' as const,
                            label: '盲区',
                            count: colBlindCount,
                            tone: 'warn' as const,
                          },
                          {
                            id: 'unaffected' as const,
                            label: '安全',
                            count: colUnaffectedCount,
                            tone: 'success' as const,
                          },
                        ] as const
                      ).map((chip) => {
                        const isActive = activeCompletedFilter === chip.id;
                        const isHotAffected = chip.id === 'affected' && chip.count > 0 && !isActive;

                        let chipStyle: React.CSSProperties | undefined;
                        if (isActive) {
                          if (chip.tone === 'danger') {
                            chipStyle = isRefined
                              ? {
                                  backgroundColor: '#e11d48',
                                  color: '#ffffff',
                                  borderColor: '#e11d48',
                                }
                              : {
                                  backgroundColor: 'var(--c-danger)',
                                  color: '#ffffff',
                                  borderColor: 'var(--c-danger)',
                                };
                          } else if (chip.tone === 'warn') {
                            chipStyle = {
                              backgroundColor: 'var(--c-warn-bg)',
                              color: 'var(--c-warn)',
                              borderColor: 'color-mix(in srgb, var(--c-warn) 45%, transparent)',
                            };
                          } else if (chip.tone === 'success') {
                            chipStyle = {
                              backgroundColor: 'var(--c-success-bg)',
                              color: 'var(--c-success)',
                              borderColor: 'color-mix(in srgb, var(--c-success) 45%, transparent)',
                            };
                          } else {
                            chipStyle = {
                              backgroundColor: 'var(--c-bg-card)',
                              color: 'var(--c-text)',
                              borderColor: 'var(--c-border-strong)',
                            };
                          }
                        } else if (isHotAffected) {
                          chipStyle = {
                            backgroundColor: 'var(--c-danger-bg)',
                            color: 'var(--c-danger)',
                            borderColor: 'color-mix(in srgb, var(--c-danger) 40%, transparent)',
                          };
                        }

                        return (
                          <button
                            key={chip.id}
                            type="button"
                            onClick={() => {
                              if (queueConclusionFilter !== 'all') {
                                setQueueConclusionFilter('all');
                                setQueueMainFilter('all');
                              }
                              setCompletedColFilter(chip.id);
                            }}
                            style={chipStyle}
                            className={`h-6 px-2 rounded-[7px] border text-[11px] font-medium inline-flex items-center gap-1 transition-colors cursor-pointer tabular-nums ${
                              isActive || isHotAffected
                                ? 'font-semibold'
                                : 'border-transparent bg-[var(--c-bg-card)]/65 text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:border-[var(--c-border)]'
                            }`}
                          >
                            {chip.id === 'affected' && chip.count > 0 && (
                              <span
                                className="w-1.5 h-1.5 rounded-full shrink-0"
                                style={{
                                  backgroundColor: isActive ? '#ffffff' : 'var(--c-danger)',
                                }}
                              />
                            )}
                            <span>{chip.label}</span>
                            <span className="font-mono text-[10.5px] opacity-90">{chip.count}</span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Column Cards */}
                {colTasks.length === 0 ? (
                  <div className="py-10 text-center text-[12px] text-[var(--c-text-muted)] border border-dashed border-[var(--c-border-light)] rounded-[10px]">
                    暂无{col.title}任务
                  </div>
                ) : (
                  <div className={cardContainerClass}>
                    {colTasks.map((task) => {
                      const excMeta =
                        task.mainStatus === 'error' && task.exceptionSubStatus
                          ? EXCEPTION_META[task.exceptionSubStatus]
                          : null;
                      const queuePos =
                        task.mainStatus === 'pending'
                          ? orderedPendingIds.indexOf(task.id) + 1
                          : -1;
                      const isAffectedCard =
                        task.mainStatus === 'completed' && task.conclusion === 'affected';
                      const cardIngestStats =
                        task.mainStatus === 'completed' && task.matchedAssets.length > 0
                          ? getTaskIngestStats(task)
                          : null;

                      return (
                        <div
                          key={task.id}
                          className={`rounded-[12px] border bg-[var(--c-bg-card)] p-3 shadow-[var(--shadow-sm)] hover:border-[var(--c-border-strong)] transition-all space-y-2.5 ${
                            task.mainStatus === 'running'
                              ? 'border-[var(--c-primary)]/55'
                              : task.mainStatus === 'error'
                                ? 'border-[var(--c-warn)]/40'
                                : isAffectedCard
                                  ? 'border-[var(--c-danger)]/45 border-l-[3px] border-l-[var(--c-danger)]'
                                  : 'border-[var(--c-border)]'
                          }`}
                        >
                          {/* Row 1 */}
                          <div className="flex items-center justify-between gap-1.5 min-w-0">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <AegisSeverityBadge severity={task.severity} size="sm" showIcon={false} />
                              <span className="font-mono text-[11.5px] font-semibold text-[var(--c-primary-light)] truncate">
                                {task.cveId}
                              </span>
                            </div>
                            {queuePos > 0 && (
                              <span className="font-mono text-[10.5px] font-semibold px-1.5 py-0.5 rounded-[5px] bg-[var(--c-neutral-bg)] text-[var(--c-text-secondary)] shrink-0">
                                #{queuePos}
                              </span>
                            )}
                            {task.mainStatus === 'completed' && task.conclusion && (
                              <ConclusionBadge conclusion={task.conclusion} compact short square={isRefined} />
                            )}
                            {task.mainStatus === 'error' && task.exceptionSubStatus && (
                              <ExceptionBadge subStatus={task.exceptionSubStatus} compact />
                            )}
                          </div>

                          {/* Row 2 */}
                          <button
                            type="button"
                            title={task.vulnTitle}
                            onClick={() => onOpenTaskDetail(task.id)}
                            className="block w-full text-left text-[13px] font-semibold text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer line-clamp-2 leading-snug"
                          >
                            {task.vulnTitle}
                          </button>

                          {/* Structured 3-item Metrics Strip (Completed Only) */}
                          {task.mainStatus === 'completed' && (
                            <div className="grid grid-cols-3 gap-1.5 p-2 rounded-[9px] bg-[var(--c-bg-hover)]/65 border border-[var(--c-border-light)] text-center tabular-nums">
                              <div>
                                <div className="text-[10px] text-[var(--c-text-muted)]">命中受影响</div>
                                <div
                                  className={`font-mono text-[12.5px] font-semibold ${
                                    task.matchedAssets.length > 0
                                      ? 'text-[var(--c-danger)]'
                                      : 'text-[var(--c-text)]'
                                  }`}
                                >
                                  {task.matchedAssets.length} 台
                                </div>
                              </div>
                              <div className="border-x border-[var(--c-border-light)]">
                                <div className="text-[10px] text-[var(--c-text-muted)]">不受影响</div>
                                <div className="font-mono text-[12.5px] font-semibold text-[var(--c-success)]">
                                  {task.unaffectedRatio ?? '—'}
                                </div>
                              </div>
                              <div>
                                <div className="text-[10px] text-[var(--c-text-muted)]">无法确认</div>
                                <div
                                  className={`font-mono text-[12.5px] font-semibold ${
                                    (task.unconfirmedCount ?? 0) > 0
                                      ? 'text-[var(--c-warn)]'
                                      : 'text-[var(--c-text-muted)]'
                                  }`}
                                >
                                  {task.unconfirmedCount ?? 0} 台
                                </div>
                              </div>
                            </div>
                          )}

                          {/* Running Tool Chips */}
                          {task.mainStatus === 'running' && task.toolRecords.length > 0 && (
                            <div className="flex flex-wrap items-center gap-1">
                              {task.toolRecords.map((rec) => (
                                <ToolEvidenceChip key={rec.id} record={rec} />
                              ))}
                            </div>
                          )}

                          {/* Pending Hint */}
                          {task.mainStatus === 'pending' && (
                            <div className="text-[11px] text-[var(--c-text-muted)]">
                              待执行：指纹匹配 → 未命中资产 Agent 覆盖统计
                            </div>
                          )}

                          {/* Error Box */}
                          {task.mainStatus === 'error' && (
                            <p className="text-[11px] px-2 py-1.5 rounded-[8px] line-clamp-2 leading-relaxed text-[var(--c-warn)] bg-[var(--c-warn-bg)]/55">
                              {task.exceptionDetail ?? task.summary}
                            </p>
                          )}

                          {/* Card Footer */}
                          <div className="pt-2 border-t border-[var(--c-border-light)] flex items-center justify-between gap-2">
                            {(() => {
                              const blindStats =
                                task.mainStatus === 'completed'
                                  ? getTaskBlindSpotStats(task)
                                  : null;
                              if (cardIngestStats) {
                                return (
                                  <div
                                    title={`来源：${
                                      task.entrySource === 'auto-sync'
                                        ? '授权后自动进入'
                                        : '条件排查手动下发'
                                    }`}
                                    className="min-w-0 truncate"
                                  >
                                    <IngestProgressText
                                      ingested={cardIngestStats.ingested}
                                      total={cardIngestStats.total}
                                      dismissed={cardIngestStats.dismissed}
                                    />
                                  </div>
                                );
                              }
                              if (blindStats?.allScannedNotDetected) {
                                return (
                                  <span
                                    title="全部盲区主机均已执行过远程 POC 扫描且未检出，建议补装 Agent 消除本地视角盲区"
                                    className="text-[10.5px] text-[var(--c-text-secondary)] truncate"
                                  >
                                    盲区已补扫（未检出）
                                  </span>
                                );
                              }
                              return (
                                <span className="text-[10.5px] text-[var(--c-text-muted)] truncate flex items-center gap-1">
                                  {task.entrySource === 'auto-sync' ? '自动进入' : '手动下发'}
                                </span>
                              );
                            })()}
                            <div className="flex items-center gap-1 shrink-0">
                              {task.mainStatus === 'pending' && (
                                <AegisButton
                                  variant="primary"
                                  size="xs"
                                  disabled={Boolean(runningTask)}
                                  onClick={() => onExecuteSingleTask(task)}
                                >
                                  {runningTask ? '排队' : '排查'}
                                </AegisButton>
                              )}
                              {task.mainStatus === 'running' && (
                                <>
                                  <AegisButton
                                    variant="outline"
                                    size="xs"
                                    onClick={() => onAbortRunningTask(task)}
                                  >
                                    中止
                                  </AegisButton>
                                  <AegisButton
                                    variant="outline"
                                    size="xs"
                                    onClick={() => onOpenTaskDetail(task.id)}
                                  >
                                    详情
                                  </AegisButton>
                                </>
                              )}
                              {task.mainStatus === 'completed' &&
                                (() => {
                                  const blindStats = getTaskBlindSpotStats(task);
                                  const hasPendingIngest =
                                    task.conclusion === 'affected' &&
                                    (cardIngestStats?.pending ?? 0) > 0;
                                  const hasUnscannedBlindSpot =
                                    task.conclusion === 'blind_spot' && blindStats.unscanned > 0;
                                  return (
                                    <AegisButton
                                      variant={hasPendingIngest ? 'primary' : 'outline'}
                                      size="xs"
                                      onClick={() => onOpenTaskDetail(task.id)}
                                    >
                                      {hasPendingIngest
                                        ? '验证/入库'
                                        : hasUnscannedBlindSpot
                                          ? '盲区补扫'
                                          : '详情'}
                                    </AegisButton>
                                  );
                                })()}
                              {task.mainStatus === 'error' && (
                                <>
                                  <AegisButton
                                    variant="outline"
                                    size="xs"
                                    onClick={() => onOpenTaskDetail(task.id)}
                                  >
                                    详情
                                  </AegisButton>
                                  <AegisButton
                                    variant="primary"
                                    size="xs"
                                    onClick={() => onRetryTask(task)}
                                  >
                                    {excMeta?.actionLabel ?? '重试'}
                                  </AegisButton>
                                </>
                              )}
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
          </div>
          </div>

          {filteredQueue.length > 0 && (
            <div
              className={
                isRefined
                  ? 'shrink-0 px-3.5 py-2 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03]'
                  : 'shrink-0 px-3.5 py-2 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)]'
              }
            >
              <AegisPagination
                total={filteredQueue.length}
                page={safeQueuePage}
                pageSize={queuePageSize}
                pageSizeOptions={[6, 10, 20, 50]}
                onPageChange={setQueuePage}
                onPageSizeChange={(s) => {
                  setQueuePageSize(s);
                  setQueuePage(1);
                }}
              />
            </div>
          )}
        </div>
      )}

      {/* ===== Queue View B: 队列表格视图 ===== */}
      {queueViewMode === 'table' && (
        <div
          className={
            isRefined
              ? 'flex-1 min-h-0 flex flex-col rounded-xl bg-white/90 dark:bg-[#172136]/82 border border-slate-200/85 dark:border-white/[0.09] overflow-hidden'
              : 'flex-1 min-h-0 flex flex-col rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]'
          }
        >
          <div className="flex-1 min-h-0 overflow-auto workspace-scroll overscroll-contain">
            <table className="w-full text-left border-collapse min-w-[1040px]">
              <thead className="sticky top-0 z-10">
                <tr className="border-b border-[var(--c-border)] bg-[var(--c-bg-elevated)] text-[12px] font-semibold text-[var(--c-text-muted)]">
                  <th className="px-4 py-3 min-w-[300px]">漏洞名称 / CVE</th>
                  <th className="px-3 py-3 w-[74px]">等级</th>
                  <th className="px-3 py-3 w-[142px]">进入列表时间</th>
                  <th className="px-3 py-3 w-[228px]">比对结果</th>
                  <th className="px-3 py-3 w-[88px]">主状态</th>
                  <th className="px-3 py-3 w-[158px]">结论 / 异常原因</th>
                  <th className="px-4 py-3 text-right w-[152px]">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                {filteredQueue.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="p-0">
                      <AegisEmptyState
                        variant="no-data"
                        size="md"
                        title="当前筛选下暂无待排查任务"
                        description="授权生效后新同步的漏洞将自动加入此列表，也可通过「基于条件的排查」手动下发。"
                        action={
                          <AegisButton variant="outline" size="sm" onClick={onOpenConditionModal}>
                            发起条件排查
                          </AegisButton>
                        }
                      />
                    </td>
                  </tr>
                ) : (
                  pagedQueue.map((task) => {
                    const excMeta =
                      task.mainStatus === 'error' && task.exceptionSubStatus
                        ? EXCEPTION_META[task.exceptionSubStatus]
                        : null;
                    const queuePos =
                      task.mainStatus === 'pending' ? orderedPendingIds.indexOf(task.id) + 1 : -1;
                    const ingestStats =
                      task.mainStatus === 'completed' && task.matchedAssets.length > 0
                        ? getTaskIngestStats(task)
                        : null;
                    const blindStats =
                      task.mainStatus === 'completed' ? getTaskBlindSpotStats(task) : null;
                    const hasPendingIngest =
                      task.mainStatus === 'completed' &&
                      task.conclusion === 'affected' &&
                      (ingestStats?.pending ?? 0) > 0;
                    const hasUnscannedBlindSpot =
                      task.mainStatus === 'completed' &&
                      task.conclusion === 'blind_spot' &&
                      (blindStats?.unscanned ?? 0) > 0;

                    const actions: AegisRowActionItem[] = [];
                    if (task.mainStatus === 'pending') {
                      actions.push({
                        id: 'run',
                        label: runningTask ? '排队中' : '立即排查',
                        primary: true,
                        disabled: Boolean(runningTask),
                        onClick: () => onExecuteSingleTask(task),
                      });
                    } else if (task.mainStatus === 'running') {
                      actions.push({
                        id: 'abort',
                        label: '中止',
                        onClick: () => onAbortRunningTask(task),
                      });
                    } else if (task.mainStatus === 'error') {
                      actions.push({
                        id: 'retry',
                        label: excMeta?.actionLabel ?? '重试',
                        primary: true,
                        icon: <RotateCcw className="w-3.5 h-3.5" />,
                        onClick: () => onRetryTask(task),
                      });
                    }

                    actions.push({
                      id: 'detail',
                      label: hasPendingIngest
                        ? '验证/入库'
                        : hasUnscannedBlindSpot
                          ? '盲区补扫'
                          : '排查详情',
                      primary:
                        hasPendingIngest ||
                        hasUnscannedBlindSpot ||
                        task.mainStatus === 'completed' ||
                        task.mainStatus === 'running',
                      onClick: () => onOpenTaskDetail(task.id),
                    });

                    if (task.mainStatus === 'completed') {
                      actions.push({
                        id: 'rerun',
                        label: '重新排查',
                        onClick: () => onRetryTask(task),
                      });
                    }

                    return (
                      <tr key={task.id} className="hover:bg-[var(--c-bg-hover)] transition-colors">
                        <td className="px-4 py-3 align-middle">
                          <button
                            type="button"
                            title={task.vulnTitle}
                            onClick={() => onOpenTaskDetail(task.id)}
                            className="text-left font-medium text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer line-clamp-1 leading-snug"
                          >
                            {task.vulnTitle}
                          </button>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
                            <span className="font-mono font-semibold text-[var(--c-primary-light)]">
                              {task.cveId}
                            </span>
                            <span className="text-[var(--c-border-strong)]">·</span>
                            <span className="text-[var(--c-text-muted)]">
                              {task.entrySource === 'auto-sync' ? '自动进入' : '手动下发'}
                            </span>
                            {queuePos > 0 && (
                              <span className="font-mono text-[10.5px] font-semibold px-1.5 py-0.5 rounded-[4px] bg-[var(--c-neutral-bg)] text-[var(--c-text-secondary)]">
                                #{queuePos}
                              </span>
                            )}
                          </div>
                        </td>

                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          <AegisSeverityBadge severity={task.severity} size="sm" showIcon={false} />
                        </td>

                        <td className="px-3 py-3 align-middle whitespace-nowrap font-mono text-[11.5px] text-[var(--c-text-muted)] tabular-nums">
                          {task.enqueuedAt}
                        </td>

                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          {task.mainStatus === 'completed' ? (
                            <CellHoverTooltip
                              content={
                                <div className="space-y-1.5">
                                  <div className="font-semibold text-[var(--c-text)]">
                                    比对结果明细
                                  </div>
                                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] tabular-nums">
                                    <span>
                                      命中受影响：
                                      <strong
                                        className={`font-mono ${
                                          task.matchedAssets.length > 0
                                            ? 'text-[var(--c-danger)]'
                                            : 'text-[var(--c-text)]'
                                        }`}
                                      >
                                        {task.matchedAssets.length} 台
                                      </strong>
                                    </span>
                                    <span>
                                      不受影响：
                                      <strong className="font-mono text-[var(--c-success)]">
                                        {task.unaffectedRatio ?? '—'}
                                        {typeof task.unaffectedCount === 'number'
                                          ? ` (${task.unaffectedCount} 台)`
                                          : ''}
                                      </strong>
                                    </span>
                                    <span>
                                      无法确认：
                                      <strong
                                        className={`font-mono ${
                                          (task.unconfirmedCount ?? 0) > 0
                                            ? 'text-[var(--c-warn)]'
                                            : 'text-[var(--c-text-muted)]'
                                        }`}
                                      >
                                        {task.unconfirmedCount ?? 0} 台
                                      </strong>
                                    </span>
                                  </div>
                                  {task.summary && (
                                    <p className="text-[11px] text-[var(--c-text-secondary)] border-t border-[var(--c-border-light)] pt-1.5 whitespace-normal">
                                      {task.summary}
                                    </p>
                                  )}
                                </div>
                              }
                            >
                              <div className="grid grid-cols-3 gap-1 py-1.5 px-2 rounded-[8px] bg-[var(--c-bg-hover)]/55 border border-[var(--c-border-light)] text-center tabular-nums w-[212px] cursor-default">
                                <div className="whitespace-nowrap">
                                  <div className="text-[10px] text-[var(--c-text-muted)] leading-tight">
                                    命中受影响
                                  </div>
                                  <div
                                    className={`font-mono text-[12px] font-semibold leading-snug mt-0.5 ${
                                      task.matchedAssets.length > 0
                                        ? 'text-[var(--c-danger)]'
                                        : 'text-[var(--c-text)]'
                                    }`}
                                  >
                                    {task.matchedAssets.length} 台
                                  </div>
                                </div>
                                <div className="border-x border-[var(--c-border-light)] whitespace-nowrap">
                                  <div className="text-[10px] text-[var(--c-text-muted)] leading-tight">
                                    不受影响
                                  </div>
                                  <div className="font-mono text-[12px] font-semibold text-[var(--c-success)] leading-snug mt-0.5">
                                    {task.unaffectedRatio ?? '—'}
                                  </div>
                                </div>
                                <div className="whitespace-nowrap">
                                  <div className="text-[10px] text-[var(--c-text-muted)] leading-tight">
                                    无法确认
                                  </div>
                                  <div
                                    className={`font-mono text-[12px] font-semibold leading-snug mt-0.5 ${
                                      (task.unconfirmedCount ?? 0) > 0
                                        ? 'text-[var(--c-warn)]'
                                        : 'text-[var(--c-text-muted)]'
                                    }`}
                                  >
                                    {task.unconfirmedCount ?? 0} 台
                                  </div>
                                </div>
                              </div>
                            </CellHoverTooltip>
                          ) : task.mainStatus === 'running' ? (
                            <CellHoverTooltip
                              content={
                                <div className="space-y-1 whitespace-normal">
                                  <div className="font-semibold text-[var(--c-text)]">
                                    正在执行排查
                                  </div>
                                  {task.toolRecords.length > 0 ? (
                                    task.toolRecords.map((rec) => (
                                      <div
                                        key={rec.id}
                                        className="text-[11px] text-[var(--c-text-secondary)]"
                                      >
                                        · {rec.toolLabel}：{rec.resultTag}
                                      </div>
                                    ))
                                  ) : (
                                    <div className="text-[11px] text-[var(--c-text-secondary)]">
                                      正在执行指纹匹配与未命中资产 Agent 覆盖统计…
                                    </div>
                                  )}
                                </div>
                              }
                            >
                              <div className="inline-flex items-center gap-1.5 max-w-[212px] overflow-hidden whitespace-nowrap cursor-default">
                                <Loader2 className="w-3 h-3 animate-spin shrink-0 text-[var(--c-primary-light)]" />
                                <span className="truncate text-[11.5px] text-[var(--c-primary-light)]">
                                  {task.toolRecords.length > 0
                                    ? task.toolRecords
                                        .map((r) => `${r.toolLabel}·${r.resultTag}`)
                                        .join(' / ')
                                    : '两步查询执行中…'}
                                </span>
                              </div>
                            </CellHoverTooltip>
                          ) : task.mainStatus === 'error' ? (
                            <CellHoverTooltip
                              content={
                                <div className="space-y-1 whitespace-normal">
                                  <div className="font-semibold text-[var(--c-warn)]">
                                    排查异常说明
                                  </div>
                                  <p className="text-[11.5px] text-[var(--c-text-secondary)]">
                                    {task.exceptionDetail ?? task.summary}
                                  </p>
                                </div>
                              }
                            >
                              <span className="block max-w-[212px] truncate whitespace-nowrap text-[11.5px] px-2 py-1 rounded-[7px] text-[var(--c-warn)] bg-[var(--c-warn-bg)]/55 cursor-default">
                                {task.exceptionDetail ?? task.summary}
                              </span>
                            </CellHoverTooltip>
                          ) : (
                            <CellHoverTooltip
                              content={
                                <div className="space-y-1 whitespace-normal">
                                  <div className="font-semibold text-[var(--c-text)]">
                                    待排查任务说明
                                  </div>
                                  <p className="text-[11.5px] text-[var(--c-text-secondary)]">
                                    待执行：指纹匹配 → 未命中资产 Agent 覆盖统计
                                  </p>
                                  {task.summary && (
                                    <p className="text-[11px] text-[var(--c-text-muted)]">
                                      {task.summary}
                                    </p>
                                  )}
                                </div>
                              }
                            >
                              <span className="block max-w-[212px] truncate whitespace-nowrap text-[11.5px] text-[var(--c-text-muted)] cursor-default">
                                待执行：指纹匹配 → 未命中资产 Agent 覆盖统计
                              </span>
                            </CellHoverTooltip>
                          )}
                        </td>

                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          <MainStatusIndicator status={task.mainStatus} />
                        </td>

                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          {task.mainStatus === 'completed' && task.conclusion ? (
                            <div className="flex flex-col items-start gap-1">
                              <ConclusionBadge conclusion={task.conclusion} square={isRefined} />
                              {ingestStats ? (
                                <div className="pl-1">
                                  <IngestProgressText
                                    ingested={ingestStats.ingested}
                                    total={ingestStats.total}
                                    dismissed={ingestStats.dismissed}
                                  />
                                </div>
                              ) : blindStats?.allScannedNotDetected ? (
                                <span className="pl-1 text-[10.5px] text-[var(--c-text-muted)]">
                                  盲区已补扫（未检出）
                                </span>
                              ) : null}
                            </div>
                          ) : task.mainStatus === 'error' && task.exceptionSubStatus ? (
                            <ExceptionBadge subStatus={task.exceptionSubStatus} />
                          ) : (
                            <span className="text-[12px] text-[var(--c-text-muted)]">—</span>
                          )}
                        </td>

                        <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                          <AegisRowActions mode="two-plus-more" actions={actions} />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {filteredQueue.length > 0 && (
            <div className="shrink-0 px-4 py-2 border-t border-[var(--c-border-light)] bg-[var(--c-bg-card)]">
              <AegisPagination
                total={filteredQueue.length}
                page={safeQueuePage}
                pageSize={queuePageSize}
                pageSizeOptions={[6, 10, 20, 50]}
                onPageChange={setQueuePage}
                onPageSizeChange={(s) => {
                  setQueuePageSize(s);
                  setQueuePage(1);
                }}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}
