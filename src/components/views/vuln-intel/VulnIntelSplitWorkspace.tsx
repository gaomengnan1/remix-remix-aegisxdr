import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Columns3,
  Eye,
  Filter,
  Info,
  Layers,
  LayoutGrid,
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
  VulnIntelRecord,
} from '../../../data/vulnIntel';
import { PendingVerifyVuln } from '../../../data/workbenchData';
import { SeverityLevel } from '../../../types/aegis';
import {
  AegisButton as HostAegisButton,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
} from '../../ui';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisSeverityBadge } from '../../aegis/AegisBadge';
import { AegisRowActions, AegisRowActionItem } from '../../aegis/AegisRowActions';
import { useRiskDiscovery } from '../../../context/RiskDiscoveryContext';
import {
  computePendingFilterCounts,
  PendingVerifyVulnsTab,
  VerifyFilterKey,
} from './PendingVerifyVulnsTab';
import {
  CellHoverTooltip,
  CONCLUSION_META,
  ConclusionBadge,
  EXCEPTION_META,
  ExceptionBadge,
  IngestProgressText,
  MainStatusIndicator,
  ToolEvidenceChip,
  WorkspaceTabId,
} from './vulnIntelMeta';

export interface VulnIntelSplitWorkspaceProps {
  activeTab: WorkspaceTabId;
  setActiveTab: (tab: WorkspaceTabId) => void;
  // Intel Library state
  intelList: VulnIntelRecord[];
  filteredIntel: VulnIntelRecord[];
  intelViewMode: 'card' | 'severity-group' | 'table';
  setIntelViewMode: (mode: 'card' | 'severity-group' | 'table') => void;
  intelKeyword: string;
  setIntelKeyword: (v: string) => void;
  intelSeverity: 'all' | SeverityLevel;
  setIntelSeverity: (v: 'all' | SeverityLevel) => void;
  intelLifecycleFilter: 'all' | 'active' | 'offline';
  setIntelLifecycleFilter: (v: 'all' | 'active' | 'offline') => void;
  selectedIntelIds: string[];
  setSelectedIntelIds: React.Dispatch<React.SetStateAction<string[]>>;
  intelPage: number;
  setIntelPage: (page: number) => void;
  intelPageSize: number;
  setIntelPageSize: (size: number) => void;
  // Triage Queue state
  queueTasks: TriageQueueTask[];
  filteredQueue: TriageQueueTask[];
  orderedPendingIds: string[];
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
  autoTriageEnabled: boolean;
  onToggleAutoTriage: () => void;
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
  // Shared helpers & callbacks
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
  onBatchEnqueue: () => void;
  onOpenConditionModal: () => void;
  onOpenIntelDetail: (id: string) => void;
  onOpenFeedbackModal: (record: VulnIntelRecord) => void;
  onTriggerSingleFromIntel: (record: VulnIntelRecord) => void;
  verifyingIntelIds?: string[];
  onExecuteSingleTask: (task: TriageQueueTask) => void;
  onAbortRunningTask: (task: TriageQueueTask) => void;
  onRetryTask: (task: TriageQueueTask) => void;
  onOpenTaskDetail: (id: string, assetTab?: 'matched' | 'blind_spot') => void;
  onVendorFeedback?: (row: PendingVerifyVuln) => void;
}

const GLASS_CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function VulnIntelSplitWorkspace({
  activeTab,
  setActiveTab,
  intelList,
  filteredIntel,
  intelViewMode,
  setIntelViewMode,
  intelKeyword,
  setIntelKeyword,
  intelSeverity,
  setIntelSeverity,
  intelLifecycleFilter,
  setIntelLifecycleFilter,
  selectedIntelIds,
  setSelectedIntelIds,
  intelPage,
  setIntelPage,
  intelPageSize,
  setIntelPageSize,
  queueTasks,
  filteredQueue,
  orderedPendingIds,
  queueCounts,
  pendingIngestAssetsTotal,
  isAffectedFocused,
  onToggleFocusAffected,
  autoTriageEnabled,
  onToggleAutoTriage,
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
  getTaskIngestStats,
  getTaskBlindSpotStats,
  onBatchEnqueue,
  onOpenConditionModal,
  onOpenIntelDetail,
  onOpenFeedbackModal,
  onTriggerSingleFromIntel,
  verifyingIntelIds = [],
  onExecuteSingleTask,
  onAbortRunningTask,
  onRetryTask,
  onOpenTaskDetail,
  onVendorFeedback,
}: VulnIntelSplitWorkspaceProps) {
  const { pendingVerifyVulns } = useRiskDiscovery();
  const activePendingRows = useMemo(
    () =>
      pendingVerifyVulns.filter(
        (v) => v.status === '待验证' || v.status === '验证中'
      ),
    [pendingVerifyVulns]
  );
  const pendingVerifyCount = activePendingRows.length;
  const [onlyHasPoc, setOnlyHasPoc] = useState(false);
  const [pendingKeyword, setPendingKeyword] = useState('');
  const [pendingFilterKey, setPendingFilterKey] = useState<VerifyFilterKey>('all');
  const [queuePage, setQueuePage] = useState(1);
  const [queuePageSize, setQueuePageSize] = useState(10);

  const pendingFilterCounts = useMemo(
    () => computePendingFilterCounts(activePendingRows),
    [activePendingRows]
  );

  const pendingFilteredCount = useMemo(() => {
    const byStatus = activePendingRows.filter((v) => {
      if (pendingFilterKey === 'all') return true;
      if (pendingFilterKey === 'no_poc') return !v.hasPoc;
      if (pendingFilterKey === 'verified') {
        return v.hasPoc && (v.verifyResult === 'exists' || v.verifyResult === 'not_exists');
      }
      if (pendingFilterKey === 'exists') return v.hasPoc && v.verifyResult === 'exists';
      if (pendingFilterKey === 'not_exists') return v.hasPoc && v.verifyResult === 'not_exists';
      return v.hasPoc && !v.verifyResult;
    });
    const q = pendingKeyword.trim().toLowerCase();
    if (!q) return byStatus.length;
    return byStatus.filter((v) =>
      `${v.title} ${v.cve} ${v.assetName} ${v.assetIp} ${v.assetPort} ${v.fingerprint} ${v.version}`
        .toLowerCase()
        .includes(q)
    ).length;
  }, [activePendingRows, pendingFilterKey, pendingKeyword]);

  const hasPendingFilters = Boolean(pendingKeyword.trim() || pendingFilterKey !== 'all');
  const pendingFilterCount =
    (pendingKeyword.trim() ? 1 : 0) + (pendingFilterKey !== 'all' ? 1 : 0);
  const resetPendingFilters = () => {
    setPendingKeyword('');
    setPendingFilterKey('all');
  };

  // Intel list with optional POC filter
  const displayIntel = useMemo(
    () => (onlyHasPoc ? filteredIntel.filter((item) => item.hasPoc) : filteredIntel),
    [filteredIntel, onlyHasPoc]
  );

  const intelTotalPages = Math.max(1, Math.ceil(displayIntel.length / intelPageSize));
  const safeIntelPage = Math.min(intelPage, intelTotalPages);
  const pagedIntel = useMemo(() => {
    const start = (safeIntelPage - 1) * intelPageSize;
    return displayIntel.slice(start, start + intelPageSize);
  }, [displayIntel, safeIntelPage, intelPageSize]);

  // Queue pagination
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

  const queueTotalPages = Math.max(1, Math.ceil(filteredQueue.length / queuePageSize));
  const safeQueuePage = Math.min(queuePage, queueTotalPages);
  const pagedQueue = useMemo(() => {
    const start = (safeQueuePage - 1) * queuePageSize;
    return filteredQueue.slice(start, start + queuePageSize);
  }, [filteredQueue, safeQueuePage, queuePageSize]);

  const hasIntelFilters = Boolean(
    intelKeyword.trim() ||
      intelSeverity !== 'all' ||
      intelLifecycleFilter !== 'all' ||
      onlyHasPoc
  );
  const intelFilterCount =
    (intelKeyword.trim() ? 1 : 0) +
    (intelSeverity !== 'all' ? 1 : 0) +
    (intelLifecycleFilter !== 'all' ? 1 : 0) +
    (onlyHasPoc ? 1 : 0);

  const hasQueueFilters = Boolean(
    queueKeyword.trim() ||
      queueMainFilter !== 'all' ||
      queueConclusionFilter !== 'all' ||
      queueSourceFilter !== 'all' ||
      completedColFilter !== 'all'
  );
  const queueFilterCount =
    (queueKeyword.trim() ? 1 : 0) +
    (queueMainFilter !== 'all' ? 1 : 0) +
    (queueConclusionFilter !== 'all' ? 1 : 0) +
    (queueSourceFilter !== 'all' ? 1 : 0) +
    (completedColFilter !== 'all' ? 1 : 0);

  const resetIntelFilters = () => {
    setIntelKeyword('');
    setIntelSeverity('all');
    setIntelLifecycleFilter('all');
    setOnlyHasPoc(false);
    setIntelPage(1);
  };

  const resetQueueFilters = () => {
    setQueueKeyword('');
    setQueueMainFilter('all');
    setQueueConclusionFilter('all');
    setQueueSourceFilter('all');
    setCompletedColFilter('all');
    setQueuePage(1);
  };

  const intelScrollRef = useRef<HTMLDivElement>(null);

  const scrollIntelToTop = () => {
    intelScrollRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const renderIntelCard = (item: VulnIntelRecord) => {
    const isOffline = item.lifecycleStatus === 'offline';
    const isChecked = selectedIntelIds.includes(item.id);
    const accentVar =
      item.severity === 'critical'
        ? 'var(--rs-level-critical)'
        : item.severity === 'high'
          ? 'var(--rs-level-high)'
          : item.severity === 'medium'
            ? 'var(--rs-level-medium)'
            : 'var(--rs-level-low)';

    return (
      <article
        key={item.id}
        className={`group relative rounded-2xl backdrop-blur-xl border p-4 pl-5 transition-all flex flex-col justify-between gap-3 ${
          isChecked
            ? 'border-violet-500/75 bg-violet-50/75 dark:bg-violet-500/12 shadow-[0_6px_20px_-12px_rgba(124,58,237,0.3)]'
            : 'border-slate-200/90 dark:border-white/[0.08] bg-white/92 dark:bg-[#161F33]/88 hover:border-slate-300 dark:hover:border-white/[0.16] hover:shadow-[0_10px_28px_-18px_rgba(15,23,42,0.22)]'
        } ${isOffline ? 'opacity-65' : ''}`}
      >
        {/* Subtle Severity Indicator Bar */}
        <span
          aria-hidden="true"
          className="absolute left-0 top-3.5 bottom-3.5 w-[3px] rounded-r-full"
          style={{ backgroundColor: isOffline ? 'var(--c-border-strong)' : accentVar }}
        />

        <div className="space-y-2.5">
          {/* Top Row: Checkbox + Severity + CVE | Component */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <input
                type="checkbox"
                checked={isChecked}
                disabled={isOffline}
                aria-label={`选择 ${item.cveId}`}
                onChange={(e) => {
                  setSelectedIntelIds((prev) =>
                    e.target.checked
                      ? [...prev, item.id]
                      : prev.filter((id) => id !== item.id)
                  );
                }}
                className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-35"
              />
              <AegisSeverityBadge severity={item.severity} size="sm" showIcon={false} />
              <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)] tabular-nums">
                {item.cveId}
              </span>
              {isOffline && (
                <span className="text-[11px] font-medium text-amber-600 dark:text-amber-400">
                  · 已下线
                </span>
              )}
            </div>

            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 truncate max-w-[140px]">
              {item.component}
            </span>
          </div>

          {/* Title + Description */}
          <div>
            <button
              type="button"
              onClick={() => onOpenIntelDetail(item.id)}
              className="text-left text-[14px] font-semibold text-slate-900 dark:text-white hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer leading-snug"
            >
              {item.title}
            </button>
            <p className="mt-1 text-[12px] text-slate-600 dark:text-slate-300/90 line-clamp-2 leading-relaxed">
              {item.description}
            </p>
          </div>

          {/* Impact Summary Strip */}
          <div className="px-3 py-2 rounded-xl bg-slate-50/85 dark:bg-white/[0.035] border border-slate-200/70 dark:border-white/[0.06] text-[11.5px] text-slate-600 dark:text-slate-300 flex items-baseline gap-2">
            <span className="text-slate-400 dark:text-slate-500 shrink-0 font-medium">
              影响范围
            </span>
            <span className="truncate">{item.impact}</span>
          </div>
        </div>

        {/* Footer: UpdatedAt + 发起验证 */}
        <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.07] flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0 text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
            <span className="font-mono truncate">{item.updatedAt.slice(5, 16)}</span>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              disabled={isOffline || verifyingIntelIds.includes(item.id)}
              onClick={() => onTriggerSingleFromIntel(item)}
              className="inline-flex items-center justify-center gap-1.5 h-[26px] px-2.5 rounded-lg text-xs font-medium bg-violet-600/[0.09] dark:bg-violet-500/[0.16] text-violet-700 dark:text-violet-300 border border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.25] hover:border-violet-500/35 transition-colors cursor-pointer disabled:opacity-60 disabled:pointer-events-none whitespace-nowrap"
            >
              {verifyingIntelIds.includes(item.id) && (
                <Loader2 className="w-3 h-3 animate-spin" />
              )}
              {verifyingIntelIds.includes(item.id) ? '验证中...' : '发起验证'}
            </button>
          </div>
        </div>
      </article>
    );
  };

  return (
    <section
      id="vuln-intel-split-controls"
      aria-label="漏洞情报分块工作区"
      className="flex-1 min-h-0 flex flex-col gap-3.5"
    >
      {/* ==================== 1. 独立标签与双排筛选控制卡 ==================== */}
      <div className={`relative z-20 shrink-0 ${GLASS_CARD_SURFACE}`}>
        {/* 第一排：业务标签切换 + 计数 + 搜索 / 视图切换 / 条件排查 */}
        <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 min-w-0">
            <div
              role="tablist"
              aria-label="漏洞情报工作区标签"
              className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]"
            >
              {(
                [
                  {
                    id: 'intel-db' as const,
                    label: '漏洞情报库',
                    count: intelList.length,
                  },
                  {
                    id: 'triage-queue' as const,
                    label: '待处置漏洞',
                    count: pendingVerifyCount,
                  },
                ] as const
              ).map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setActiveTab(tab.id)}
                    className={`h-[29px] px-3 rounded-[9px] text-xs inline-flex items-center gap-1.5 transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                      active
                        ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                        : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/60 dark:hover:bg-white/[0.04]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active
                          ? 'text-violet-600 dark:text-violet-300'
                          : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {tab.count}
                    </span>
                  </button>
                );
              })}
            </div>

            <span className="text-xs text-slate-400 dark:text-slate-500 tabular-nums whitespace-nowrap">
              {activeTab === 'intel-db'
                ? hasIntelFilters
                  ? `已筛 ${displayIntel.length} / ${intelList.length} 条`
                  : `共 ${displayIntel.length} 条`
                : hasPendingFilters
                  ? `已筛 ${pendingFilteredCount} / ${pendingVerifyCount} 条`
                  : `共 ${pendingVerifyCount} 条`}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {activeTab === 'intel-db' ? (
              <>
                <AegisInput
                  value={intelKeyword}
                  onChange={(e) => {
                    setIntelKeyword(e.target.value);
                    setIntelPage(1);
                  }}
                  placeholder="搜索漏洞名称、CVE、指纹、组件..."
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  onClear={() => {
                    setIntelKeyword('');
                    setIntelPage(1);
                  }}
                  containerClassName="w-56 sm:w-64"
                />

                {/* View Mode Switcher: 卡片 | 等级分组 | 表格 */}
                <div
                  role="tablist"
                  aria-label="漏洞情报库展示方式"
                  className="inline-flex items-center h-8 p-0.5 rounded-[10px] border border-slate-200/85 dark:border-white/[0.08] bg-slate-100/85 dark:bg-slate-900/70"
                >
                  {(
                    [
                      { id: 'card', label: '卡片', icon: <LayoutGrid className="w-3.5 h-3.5" /> },
                      {
                        id: 'severity-group',
                        label: '等级分组',
                        icon: <Layers className="w-3.5 h-3.5" />,
                      },
                      { id: 'table', label: '表格', icon: <Table2 className="w-3.5 h-3.5" /> },
                    ] as const
                  ).map((mode) => {
                    const active = intelViewMode === mode.id;
                    return (
                      <button
                        key={mode.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setIntelViewMode(mode.id)}
                        className={`h-7 px-2.5 rounded-[8px] inline-flex items-center gap-1.5 text-[12px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                          active
                            ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-xs'
                            : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        {mode.icon}
                        <span>{mode.label}</span>
                      </button>
                    );
                  })}
                </div>

                <HostAegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Filter className="w-3.5 h-3.5" />}
                  onClick={onOpenConditionModal}
                >
                  按条件发起验证
                </HostAegisButton>
              </>
            ) : (
              <AegisInput
                value={pendingKeyword}
                onChange={(e) => setPendingKeyword(e.target.value)}
                placeholder="搜索名称 / CVE / IP / 指纹 / 版本..."
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                onClear={() => setPendingKeyword('')}
                containerClassName="w-56 sm:w-64"
              />
            )}
          </div>
        </div>

        {/* 第二排：上下文多维筛选与调度条 */}
        <div className="px-4 py-2.5 border-t border-slate-200/70 dark:border-white/[0.06] bg-slate-50/45 dark:bg-white/[0.015] rounded-b-2xl flex flex-wrap items-center justify-between gap-2.5">
          {activeTab === 'intel-db' ? (
            <>
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <div
                  role="group"
                  aria-label="风险等级筛选"
                  className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]"
                >
                  {(
                    [
                      { id: 'all', label: '全部等级' },
                      { id: 'critical', label: '紧急' },
                      { id: 'high', label: '高危' },
                      { id: 'medium', label: '中危' },
                      { id: 'low', label: '低危' },
                    ] as const
                  ).map((sev) => {
                    const active = intelSeverity === sev.id;
                    return (
                      <button
                        key={sev.id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => {
                          setIntelSeverity(sev.id);
                          setIntelPage(1);
                        }}
                        className={`h-[27px] px-2.5 rounded-[9px] text-xs inline-flex items-center transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer ${
                          active
                            ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                            : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/60 dark:hover:bg-white/[0.04]'
                        }`}
                      >
                        {sev.label}
                      </button>
                    );
                  })}
                </div>

                <span className="hidden sm:block h-4 w-px bg-slate-200/85 dark:bg-white/[0.08] mx-0.5" />

                <AegisSelect
                  value={intelLifecycleFilter}
                  active={intelLifecycleFilter !== 'all'}
                  onChange={(v) => {
                    setIntelLifecycleFilter(v as 'all' | 'active' | 'offline');
                    setIntelPage(1);
                  }}
                  variant="standard"
                  options={[
                    { value: 'all', label: '全部情报' },
                    { value: 'active', label: '有效情报' },
                    { value: 'offline', label: '云端已下线' },
                  ]}
                  className="w-[118px]"
                />

                <button
                  type="button"
                  aria-pressed={onlyHasPoc}
                  onClick={() => {
                    setOnlyHasPoc((prev) => !prev);
                    setIntelPage(1);
                  }}
                  className={`h-[31px] px-2.5 rounded-xl border text-xs font-medium inline-flex items-center gap-1.5 transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer ${
                    onlyHasPoc
                      ? 'bg-violet-50/80 dark:bg-violet-500/15 border-violet-400/75 dark:border-violet-400/50 text-violet-700 dark:text-violet-200'
                      : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {onlyHasPoc && <Check className="w-3 h-3 shrink-0" />}
                  <span>仅看含 POC</span>
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {selectedIntelIds.length > 0 && (
                  <>
                    <HostAegisButton
                      variant="primary"
                      size="table"
                      leftIcon={<Play className="w-3 h-3" />}
                      onClick={onBatchEnqueue}
                    >
                      批量发起验证 ({selectedIntelIds.length})
                    </HostAegisButton>
                    <button
                      type="button"
                      onClick={() => setSelectedIntelIds([])}
                      className="text-xs text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 whitespace-nowrap cursor-pointer"
                    >
                      取消勾选
                    </button>
                  </>
                )}

                {hasIntelFilters && (
                  <button
                    type="button"
                    onClick={resetIntelFilters}
                    className="h-[31px] px-2.5 rounded-xl text-xs font-medium inline-flex items-center gap-1 text-slate-500 hover:text-violet-700 dark:text-slate-400 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3 shrink-0" />
                    <span>{intelFilterCount > 1 ? `重置 (${intelFilterCount})` : '重置'}</span>
                  </button>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <div
                  role="tablist"
                  aria-label="待验证状态筛选"
                  className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]"
                >
                  {(
                    [
                      { key: 'all', label: '全部', count: pendingFilterCounts.all },
                      { key: 'unverified', label: '待验证', count: pendingFilterCounts.unverified },
                      { key: 'verified', label: '已验证', count: pendingFilterCounts.verified },
                      { key: 'exists', label: '验证存在', count: pendingFilterCounts.exists },
                      { key: 'not_exists', label: '验证不存在', count: pendingFilterCounts.not_exists },
                      { key: 'no_poc', label: '无 POC', count: pendingFilterCounts.no_poc },
                    ] as const
                  ).map((item) => {
                    const active = pendingFilterKey === item.key;
                    return (
                      <button
                        key={item.key}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setPendingFilterKey(item.key)}
                        className={`h-[27px] px-2.5 rounded-[9px] text-xs inline-flex items-center gap-1 transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer ${
                          active
                            ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                            : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/60 dark:hover:bg-white/[0.04]'
                        }`}
                      >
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
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <span className="text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                  有 POC 验证存在后确认入库，不存在可忽略误报 · 无 POC 不可验证，可直接入库
                </span>
                {hasPendingFilters && (
                  <button
                    type="button"
                    onClick={resetPendingFilters}
                    className="h-[31px] px-2.5 rounded-xl text-xs font-medium inline-flex items-center gap-1 text-slate-500 hover:text-violet-700 dark:text-slate-400 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3 shrink-0" />
                    <span>{pendingFilterCount > 1 ? `重置 (${pendingFilterCount})` : '重置'}</span>
                  </button>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {/* ==================== 2. 漏洞情报库分块内容区（中间滚动，分页始终固定底部） ==================== */}
      {activeTab === 'intel-db' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3.5">
          {/* View A: 3 列流畅毛玻璃情报卡片 */}
          {intelViewMode === 'card' && (
            <>
              <div
                ref={intelScrollRef}
                className="flex-1 min-h-0 overflow-y-auto workspace-scroll pr-1"
              >
                {pagedIntel.length === 0 ? (
                  <AegisEmptyState
                    variant="glass"
                    title="未匹配到符合条件的漏洞情报"
                    description="可调整搜索关键词、风险等级或状态筛选后重试。"
                    actionLabel="重置筛选"
                    onAction={resetIntelFilters}
                  />
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5 pb-1">
                    {pagedIntel.map(renderIntelCard)}
                  </div>
                )}
              </div>

              {displayIntel.length > 0 && (
                <div className="shrink-0">
                  <AegisPagination
                    variant="capsule-bar"
                    currentPage={safeIntelPage}
                    totalPages={intelTotalPages}
                    totalItems={displayIntel.length}
                    pageSize={intelPageSize}
                    pageSizeOptions={[9, 12, 20, 50]}
                    onPageChange={(next) => {
                      setIntelPage(next);
                      scrollIntelToTop();
                    }}
                    onPageSizeChange={(size) => {
                      setIntelPageSize(size);
                      setIntelPage(1);
                      scrollIntelToTop();
                    }}
                  />
                </div>
              )}
            </>
          )}

          {/* View B: 按风险等级分组（独立分组块自然流式排列） */}
          {intelViewMode === 'severity-group' && (
            <div
              ref={intelScrollRef}
              className="flex-1 min-h-0 overflow-y-auto workspace-scroll pr-1"
            >
              {displayIntel.length === 0 ? (
                <AegisEmptyState
                  variant="glass"
                  title="未匹配到符合条件的漏洞情报"
                  description="可调整搜索关键词或风险等级筛选条件后重试。"
                  actionLabel="重置筛选"
                  onAction={resetIntelFilters}
                />
              ) : (
                <div className="space-y-4 pb-2">
                  {(
                    [
                      { key: 'critical' as const, label: '紧急漏洞情报', colorVar: 'var(--rs-level-critical)' },
                      { key: 'high' as const, label: '高危漏洞情报', colorVar: 'var(--rs-level-high)' },
                      { key: 'medium' as const, label: '中危漏洞情报', colorVar: 'var(--rs-level-medium)' },
                      { key: 'low' as const, label: '低危漏洞情报', colorVar: 'var(--rs-level-low)' },
                    ] as const
                  ).map((group) => {
                    const rows = displayIntel.filter((item) => item.severity === group.key);
                    if (rows.length === 0) return null;
                    return (
                      <div key={group.key} className="space-y-2.5">
                        <div className="flex items-center justify-between gap-2 px-1">
                          <div className="flex items-center gap-2">
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{ backgroundColor: group.colorVar }}
                            />
                            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
                              {group.label}
                            </h3>
                            <span className="font-mono text-xs text-slate-400 dark:text-slate-500 tabular-nums">
                              {rows.length} 条
                            </span>
                          </div>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
                          {rows.map(renderIntelCard)}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* View C: 独立毛玻璃表格卡片 */}
          {intelViewMode === 'table' && (
            <>
              <div className="flex-1 min-h-0 flex flex-col">
                {pagedIntel.length === 0 ? (
                  <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll">
                    <AegisEmptyState
                      variant="glass"
                      title="未匹配到符合条件的漏洞情报"
                      description="可调整搜索关键词或风险等级筛选条件后重试。"
                      actionLabel="重置筛选"
                      onAction={resetIntelFilters}
                    />
                  </div>
                ) : (
                  <div
                    className={`${GLASS_CARD_SURFACE} max-h-full flex flex-col overflow-hidden`}
                  >
                    <div
                      ref={intelScrollRef}
                      className="flex-1 min-h-0 overflow-auto workspace-scroll"
                    >
                      <table className="w-full text-left border-collapse">
                        <thead className="sticky top-0 z-10 bg-slate-50/95 dark:bg-[#192338]/95 backdrop-blur-md">
                          <tr className="border-b border-slate-200/80 dark:border-white/[0.07] text-[12px] text-slate-500 dark:text-slate-400">
                            <th className="py-3 px-4 w-10">
                              <input
                                type="checkbox"
                                aria-label="全选当前页有效情报"
                                checked={
                                  pagedIntel.filter((i) => i.lifecycleStatus === 'active').length >
                                    0 &&
                                  pagedIntel
                                    .filter((i) => i.lifecycleStatus === 'active')
                                    .every((i) => selectedIntelIds.includes(i.id))
                                }
                                onChange={(e) => {
                                  const activeIds = pagedIntel
                                    .filter((i) => i.lifecycleStatus === 'active')
                                    .map((i) => i.id);
                                  if (e.target.checked) {
                                    setSelectedIntelIds((prev) =>
                                      Array.from(new Set([...prev, ...activeIds]))
                                    );
                                  } else {
                                    setSelectedIntelIds((prev) =>
                                      prev.filter((id) => !activeIds.includes(id))
                                    );
                                  }
                                }}
                                className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer"
                              />
                            </th>
                            <th className="py-3 px-3 font-medium">CVE / 漏洞名称</th>
                            <th className="py-3 px-3 font-medium w-[86px]">风险等级</th>
                            <th className="py-3 px-3 font-medium w-[150px]">受影响组件</th>
                            <th className="py-3 px-3 font-medium">影响版本范围</th>
                            <th className="py-3 px-3 font-medium w-[142px]">更新时间</th>
                            <th className="py-3 px-4 font-medium text-right w-[180px]">操作</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12.5px]">
                          {pagedIntel.map((item) => {
                            const isOffline = item.lifecycleStatus === 'offline';
                            const isChecked = selectedIntelIds.includes(item.id);

                            return (
                              <tr
                                key={item.id}
                                className={`transition-colors hover:bg-slate-50/75 dark:hover:bg-white/[0.025] ${
                                  isOffline ? 'opacity-65' : ''
                                }`}
                              >
                                <td className="py-3 px-4">
                                  <input
                                    type="checkbox"
                                    checked={isChecked}
                                    disabled={isOffline}
                                    aria-label={`选择 ${item.cveId}`}
                                    onChange={(e) => {
                                      setSelectedIntelIds((prev) =>
                                        e.target.checked
                                          ? [...prev, item.id]
                                          : prev.filter((id) => id !== item.id)
                                      );
                                    }}
                                    className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-35"
                                  />
                                </td>
                                <td className="py-3 px-3">
                                  <div className="flex items-center gap-2">
                                    <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)] tabular-nums">
                                      {item.cveId}
                                    </span>
                                    {isOffline && (
                                      <span className="text-[11px] text-amber-600 dark:text-amber-400">
                                        · 已下线
                                      </span>
                                    )}
                                  </div>
                                  <button
                                    type="button"
                                    onClick={() => onOpenIntelDetail(item.id)}
                                    className="mt-0.5 text-left font-medium text-slate-900 dark:text-white hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer line-clamp-1"
                                  >
                                    {item.title}
                                  </button>
                                </td>
                                <td className="py-3 px-3">
                                  <AegisSeverityBadge
                                    severity={item.severity}
                                    size="sm"
                                    showIcon={false}
                                  />
                                </td>
                                <td className="py-3 px-3 text-slate-600 dark:text-slate-300">
                                  {item.component}
                                </td>
                                <td className="py-3 px-3 text-slate-500 dark:text-slate-400 max-w-[260px]">
                                  <span className="line-clamp-1">{item.impact}</span>
                                </td>
                                <td className="py-3 px-3 font-mono text-[11.5px] text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                                  {item.updatedAt}
                                </td>
                                <td className="py-3 px-4 text-right">
                                  <div className="inline-flex justify-end">
                                    <button
                                      type="button"
                                      disabled={isOffline || verifyingIntelIds.includes(item.id)}
                                      onClick={() => onTriggerSingleFromIntel(item)}
                                      className="inline-flex items-center justify-center gap-1.5 h-[26px] px-2.5 rounded-lg text-xs font-medium bg-violet-600/[0.09] dark:bg-violet-500/[0.16] text-violet-700 dark:text-violet-300 border border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.25] hover:border-violet-500/35 transition-colors cursor-pointer disabled:opacity-60 disabled:pointer-events-none whitespace-nowrap"
                                    >
                                      {verifyingIntelIds.includes(item.id) && (
                                        <Loader2 className="w-3 h-3 animate-spin" />
                                      )}
                                      {verifyingIntelIds.includes(item.id) ? '验证中...' : '发起验证'}
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>

              {displayIntel.length > 0 && (
                <div className="shrink-0">
                  <AegisPagination
                    variant="capsule-bar"
                    currentPage={safeIntelPage}
                    totalPages={intelTotalPages}
                    totalItems={displayIntel.length}
                    pageSize={intelPageSize}
                    pageSizeOptions={[10, 20, 50]}
                    onPageChange={(next) => {
                      setIntelPage(next);
                      scrollIntelToTop();
                    }}
                    onPageSizeChange={(size) => {
                      setIntelPageSize(size);
                      setIntelPage(1);
                      scrollIntelToTop();
                    }}
                  />
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* ==================== 3. 待处置漏洞 ==================== */}
      {activeTab === 'triage-queue' && (
        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll pr-1">
          <PendingVerifyVulnsTab
            mode="split"
            keyword={pendingKeyword}
            filterKey={pendingFilterKey}
            onVendorFeedback={onVendorFeedback}
          />
        </div>
      )}
    </section>
  );
}
