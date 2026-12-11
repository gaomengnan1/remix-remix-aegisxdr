import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import {
  ScanScheduleMode,
  ScanSubTaskRecord,
  ScanTabType,
  ScanTaskRecord,
  ScanTaskStatus,
} from '../../types/aegis';
import { RiskUiEdition, useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { AegisButton } from '../aegis/AegisButton';
import { AegisSelect } from '../aegis/AegisSelect';
import { AegisPagination } from '../aegis/AegisPagination';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import {
  AegisButton as HostAegisButton,
  AegisEmptyState as HostAegisEmptyState,
  AegisInput as HostAegisInput,
  AegisPagination as HostAegisPagination,
} from '../ui';
import { PageHeader } from '../common/SecurityPrimitives';
import { useAegisToast } from '../aegis/AegisToast';
import {
  DEFAULT_PORT_LIST,
  deriveTaskStatus,
  formatDateTime,
  LAYOUT_OPTIONS,
  SCAN_CATEGORIES,
  ScanLayoutVariant,
  ScheduleModeText,
  SubTaskStatusIndicator,
  VulnLevelKey,
} from './scan-task/scanTaskMeta';
import { ScanTaskDetailContent } from './scan-task/ScanTaskDetailContent';
import { ScanTaskModals } from './scan-task/ScanTaskModals';

export type { ScanLayoutVariant };

export interface ScanTaskWorkspaceProps {
  edition?: RiskUiEdition;
  pageTitle?: string;
  pageSubtitle?: string;
  externalTasks?: ScanTaskRecord[];
  onTasksChange?: React.Dispatch<React.SetStateAction<ScanTaskRecord[]>>;
  initialTab?: ScanTabType;
}

const GLASS_CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function ScanTaskWorkspace({
  edition = 'refined',
  pageTitle,
  pageSubtitle,
  externalTasks,
  onTasksChange,
  initialTab,
}: ScanTaskWorkspaceProps = {}) {
  const isRefined = edition === 'refined';
  const { pushToast } = useAegisToast();
  const {
    scanTasks: contextScanTasks,
    setScanTasks: setContextScanTasks,
    scanTargetTab,
    setScanTargetTab,
  } = useRiskDiscovery();

  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
      timersRef.current = [];
    };
  }, []);

  const scheduleTimeout = (fn: () => void, ms: number) => {
    const id = window.setTimeout(() => {
      timersRef.current = timersRef.current.filter((t) => t !== id);
      fn();
    }, ms);
    timersRef.current.push(id);
  };

  // 页面只保留左右分栏与标准表格，默认左右分栏
  const [layout, setLayout] = useState<ScanLayoutVariant>('split');
  const pageLayoutOptions = LAYOUT_OPTIONS.filter(
    (opt) => opt.id === 'split' || opt.id === 'table',
  ).sort((a, b) => Number(a.id !== 'split') - Number(b.id !== 'split'));

  // Task dataset & filters
  const scanTasks = externalTasks ?? contextScanTasks;
  const setScanTasks = onTasksChange ?? setContextScanTasks;
  const resolvedInitialTab = initialTab ?? scanTargetTab;
  const [typeFilter, setTypeFilter] = useState<'all' | ScanTabType>(resolvedInitialTab ?? 'all');

  useEffect(() => {
    if (resolvedInitialTab) {
      setTypeFilter(resolvedInitialTab);
      if (!initialTab && scanTargetTab) {
        setScanTargetTab(undefined);
      }
    }
  }, [resolvedInitialTab, initialTab, scanTargetTab, setScanTargetTab]);

  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | ScanTaskStatus>('all');
  const [modeFilter, setModeFilter] = useState('all');
  const [previewEmpty, setPreviewEmpty] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [syncing, setSyncing] = useState(false);
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Split view selected task
  const [selectedTaskId, setSelectedTaskId] = useState<string>(scanTasks[0]?.id ?? '');

  // Strict Overlay Mutex
  const [detailTaskId, setDetailTaskId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<ScanTaskRecord | null>(null);

  // Detail modal local states
  const [detailSubView, setDetailSubView] = useState<'timeline' | 'table'>('timeline');
  const [portsOpen, setPortsOpen] = useState(false);
  const [portSearch, setPortSearch] = useState('');
  const [subTaskStatusFilter, setSubTaskStatusFilter] = useState<
    'all' | Exclude<ScanTaskStatus, 'idle'>
  >('all');
  const [subTaskPage, setSubTaskPage] = useState(1);
  const [confirmDeleteSubId, setConfirmDeleteSubId] = useState<string | null>(null);
  const [syncingSubIds, setSyncingSubIds] = useState<Record<string, boolean>>({});
  const [syncedSubIds, setSyncedSubIds] = useState<Record<string, boolean>>({});
  const [activeResultSubId, setActiveResultSubId] = useState<string | null>(null);
  const [resultSearch, setResultSearch] = useState('');
  const [resultSeverityFilter, setResultSeverityFilter] = useState<'all' | VulnLevelKey>('all');

  // Create modal type & fallback state
  const [createTaskType, setCreateTaskType] = useState<ScanTabType>('asset');
  const [newTaskName, setNewTaskName] = useState('');
  const [newTaskTarget, setNewTaskTarget] = useState('10.60.66.0/24');
  const [newTaskPorts, setNewTaskPorts] = useState('1010');
  const [newTaskMode, setNewTaskMode] = useState<ScanScheduleMode>('manual');

  const closeAllOverlays = () => {
    setDetailTaskId(null);
    setCreateOpen(false);
    setDeleteTarget(null);
  };

  const resetDetailLocalStates = () => {
    setPortsOpen(false);
    setPortSearch('');
    setSubTaskStatusFilter('all');
    setSubTaskPage(1);
    setConfirmDeleteSubId(null);
    setActiveResultSubId(null);
    setResultSearch('');
    setResultSeverityFilter('all');
  };

  const openSubTaskResult = (subId: string) => {
    setActiveResultSubId(subId);
    setResultSearch('');
    setResultSeverityFilter('all');
    setConfirmDeleteSubId(null);
  };

  const filteredCategory = useMemo(
    () =>
      typeFilter === 'all'
        ? null
        : SCAN_CATEGORIES.find((c) => c.id === typeFilter) ?? null,
    [typeFilter]
  );

  const createCategory = useMemo(
    () => SCAN_CATEGORIES.find((c) => c.id === createTaskType) ?? SCAN_CATEGORIES[0],
    [createTaskType]
  );

  const categoryById = (tab: ScanTabType) =>
    SCAN_CATEGORIES.find((c) => c.id === tab) ?? SCAN_CATEGORIES[0];

  const applyCreateTypeDefaults = (tab: ScanTabType, keepName = false) => {
    const cat = SCAN_CATEGORIES.find((c) => c.id === tab) ?? SCAN_CATEGORIES[0];
    const nowStr = formatDateTime();
    if (!keepName) {
      setNewTaskName(
        tab === 'asset'
          ? `资产扫描 - ${nowStr}`
          : tab === 'vuln'
            ? `漏洞扫描-${nowStr}`
            : `${cat.label}-${nowStr}`
      );
    }
    setNewTaskPorts(tab === 'vuln' ? '1002' : '1010');
  };

  const openDetail = (task: ScanTaskRecord) => {
    closeAllOverlays();
    resetDetailLocalStates();
    setDetailTaskId(task.id);
  };

  const openCreate = () => {
    closeAllOverlays();
    const initialType: ScanTabType = typeFilter !== 'all' ? typeFilter : 'asset';
    setCreateTaskType(initialType);
    applyCreateTypeDefaults(initialType);
    setNewTaskTarget('10.60.66.0/24');
    setNewTaskMode('manual');
    setCreateOpen(true);
  };

  const openDelete = (task: ScanTaskRecord) => {
    closeAllOverlays();
    setDeleteTarget(task);
  };

  const handleCopyText = (text: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedText(text);
    pushToast({ tone: 'success', title: `已复制：${text}` });
    scheduleTimeout(() => {
      setCopiedText((prev) => (prev === text ? null : prev));
    }, 1500);
  };

  const detailTask = useMemo(
    () => (detailTaskId ? scanTasks.find((t) => t.id === detailTaskId) ?? null : null),
    [detailTaskId, scanTasks]
  );

  const tabCounts = useMemo(() => {
    const map: Record<ScanTabType, { total: number; running: number }> = {
      asset: { total: 0, running: 0 },
      vuln: { total: 0, running: 0 },
      critical_vuln: { total: 0, running: 0 },
      weakpass: { total: 0, running: 0 },
    };
    scanTasks.forEach((t) => {
      map[t.tab].total += 1;
      if (deriveTaskStatus(t.subTasks) === 'running') map[t.tab].running += 1;
    });
    return map;
  }, [scanTasks]);

  const scopedTasks = useMemo(
    () => (typeFilter === 'all' ? scanTasks : scanTasks.filter((t) => t.tab === typeFilter)),
    [scanTasks, typeFilter]
  );

  const statusCounts = useMemo(() => {
    const c = { all: 0, running: 0, completed: 0, failed: 0, idle: 0 };
    scopedTasks.forEach((t) => {
      c.all += 1;
      c[deriveTaskStatus(t.subTasks)] += 1;
    });
    return c;
  }, [scopedTasks]);

  const activeFilterCount =
    (keyword.trim() ? 1 : 0) +
    (statusFilter !== 'all' ? 1 : 0) +
    (modeFilter !== 'all' ? 1 : 0) +
    (typeFilter !== 'all' ? 1 : 0);

  const hasActiveFilter = activeFilterCount > 0;

  const filteredTasks = useMemo(() => {
    if (!isRefined && previewEmpty) return [];
    const q = keyword.trim().toLowerCase();
    return scopedTasks.filter((t) => {
      const derivedStatus = deriveTaskStatus(t.subTasks);
      const matchStatus = statusFilter === 'all' || derivedStatus === statusFilter;
      const matchMode = modeFilter === 'all' || t.scheduleMode === modeFilter;
      const matchKw =
        !q ||
        t.name.toLowerCase().includes(q) ||
        t.target.toLowerCase().includes(q) ||
        t.targetAssets.some((a) => a.toLowerCase().includes(q)) ||
        (t.engine ?? '').toLowerCase().includes(q) ||
        (t.portTemplateName ?? '').toLowerCase().includes(q) ||
        categoryById(t.tab).label.toLowerCase().includes(q);
      return matchStatus && matchMode && matchKw;
    });
  }, [scopedTasks, statusFilter, modeFilter, keyword, previewEmpty, isRefined]);

  const activePageSize = isRefined ? (layout === 'cards' && pageSize === 10 ? 9 : pageSize) : 10;
  const totalPages = Math.max(1, Math.ceil(filteredTasks.length / activePageSize));
  const safePage = Math.min(page, totalPages);

  const pagedTasks = useMemo(
    () => filteredTasks.slice((safePage - 1) * activePageSize, safePage * activePageSize),
    [filteredTasks, safePage, activePageSize]
  );

  const splitPageSize = 6;
  const splitTotalPages = Math.max(1, Math.ceil(filteredTasks.length / splitPageSize));
  const splitSafePage = Math.min(page, splitTotalPages);
  const splitPagedTasks = useMemo(
    () =>
      filteredTasks.slice((splitSafePage - 1) * splitPageSize, splitSafePage * splitPageSize),
    [filteredTasks, splitSafePage],
  );
  const splitPageNumbers = useMemo(() => {
    const width = 5;
    let start = Math.max(1, splitSafePage - 2);
    const end = Math.min(splitTotalPages, start + width - 1);
    start = Math.max(1, end - width + 1);
    return Array.from({ length: end - start + 1 }, (_, index) => start + index);
  }, [splitSafePage, splitTotalPages]);

  const resetFilters = () => {
    setKeyword('');
    setModeFilter('all');
    setStatusFilter('all');
    setTypeFilter('all');
    setPreviewEmpty(false);
    setPage(1);
  };

  useEffect(() => {
    if (filteredTasks.length === 0) return;
    if (!filteredTasks.some((t) => t.id === selectedTaskId)) {
      setSelectedTaskId(filteredTasks[0].id);
      resetDetailLocalStates();
    }
  }, [filteredTasks, selectedTaskId]);

  const selectedTask = useMemo(
    () => filteredTasks.find((t) => t.id === selectedTaskId) ?? filteredTasks[0] ?? null,
    [filteredTasks, selectedTaskId]
  );

  const categoryStats = useMemo(() => {
    const allSubTasks = scopedTasks.flatMap((t) => t.subTasks ?? []);
    return {
      totalTasks: scopedTasks.length,
      totalSubTasks: allSubTasks.length,
      runningSubTasks: allSubTasks.filter((s) => s.status === 'running').length,
      completedSubTasks: allSubTasks.filter((s) => s.status === 'completed').length,
    };
  }, [scopedTasks]);

  const handleSync = () => {
    if (syncing) return;
    setSyncing(true);
    scheduleTimeout(() => {
      setSyncing(false);
      const scopeLabel = filteredCategory?.label ?? '全部类型';
      pushToast({
        tone: 'success',
        title: '扫描任务状态已刷新',
        description: `已同步「${scopeLabel}」下 ${categoryStats.totalTasks} 个任务（共 ${categoryStats.totalSubTasks} 条执行记录）。`,
      });
    }, 480);
  };

  /** 点击「启动」或创建并立即执行：新增运行中子任务并模拟进度 */
  const handleStartTask = (task: ScanTaskRecord) => {
    const nowText = formatDateTime();
    const newSubId = `sub-${Date.now()}`;
    const isAsset = task.tab === 'asset';
    const newSubTask: ScanSubTaskRecord = isAsset
      ? {
          id: newSubId,
          name: `${task.name}(${nowText})`,
          progress: 18,
          status: 'running',
          aliveHosts: 0,
          createdAt: nowText,
          lastExecutedAt: nowText,
        }
      : {
          id: newSubId,
          name: `${task.name}(${nowText})`,
          progress: 18,
          status: 'running',
          createdAt: nowText,
          vulnCount: 0,
          vulnBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        };

    setScanTasks((prev) =>
      prev.map((t) => {
        if (t.id !== task.id) return t;
        const nextSubTasks = [newSubTask, ...(t.subTasks ?? [])];
        return {
          ...t,
          status: deriveTaskStatus(nextSubTasks),
          subTasks: nextSubTasks,
        };
      })
    );

    pushToast({
      tone: 'info',
      title: `已启动新子任务：${task.name}`,
      description: `目标 ${task.target}（${task.portCount} 个端口），可在「详情」时间线中实时查看扫出结果。`,
    });

    scheduleTimeout(() => {
      const midTime = formatDateTime();
      setScanTasks((prev) =>
        prev.map((t) => {
          if (t.id !== task.id) return t;
          const nextSubTasks = (t.subTasks ?? []).map((s) =>
            s.id === newSubId
              ? {
                  ...s,
                  progress: 64,
                  ...(isAsset ? { aliveHosts: 142, lastExecutedAt: midTime } : {}),
                }
              : s
          );
          return { ...t, status: deriveTaskStatus(nextSubTasks), subTasks: nextSubTasks };
        })
      );
    }, 1150);

    scheduleTimeout(() => {
      const doneTime = formatDateTime();
      setScanTasks((prev) =>
        prev.map((t) => {
          if (t.id !== task.id) return t;
          const nextSubTasks = (t.subTasks ?? []).map((s) =>
            s.id === newSubId
              ? isAsset
                ? {
                    ...s,
                    progress: 100,
                    status: 'completed' as const,
                    aliveHosts: 255,
                    lastExecutedAt: doneTime,
                  }
                : {
                    ...s,
                    progress: 100,
                    status: 'completed' as const,
                    vulnCount: 3,
                    vulnBreakdown: { critical: 0, high: 1, medium: 2, low: 0, info: 0 },
                  }
              : s
          );
          return { ...t, status: deriveTaskStatus(nextSubTasks), subTasks: nextSubTasks };
        })
      );
      pushToast({
        tone: 'success',
        title: `子任务扫描完成：${task.name}`,
        description: isAsset
          ? '本次共探测到 255 台存活主机，已记入执行时间线。'
          : '本次共扫出 3 个漏洞（高危 1 / 中危 2），已记入执行时间线。',
      });
    }, 2500);
  };

  const handleDeleteSubTask = (parentTaskId: string, subTask: ScanSubTaskRecord) => {
    setScanTasks((prev) =>
      prev.map((t) => {
        if (t.id !== parentTaskId) return t;
        const nextSubTasks = (t.subTasks ?? []).filter((s) => s.id !== subTask.id);
        return {
          ...t,
          status: deriveTaskStatus(nextSubTasks),
          subTasks: nextSubTasks,
        };
      })
    );
    setConfirmDeleteSubId(null);
    pushToast({
      tone: 'success',
      title: '已删除该条子任务记录',
      description: subTask.name,
    });
  };

  const handleSyncSubTask = (subTask: ScanSubTaskRecord) => {
    if (syncingSubIds[subTask.id]) return;
    setSyncingSubIds((prev) => ({ ...prev, [subTask.id]: true }));
    scheduleTimeout(() => {
      setSyncingSubIds((prev) => ({ ...prev, [subTask.id]: false }));
      setSyncedSubIds((prev) => ({ ...prev, [subTask.id]: true }));
      pushToast({
        tone: 'success',
        title: '子任务漏洞已同步',
        description: `${subTask.name}（共 ${subTask.vulnCount ?? 0} 个漏洞）已同步完成。`,
      });
    }, 600);
  };

  const handleSubmitCreatedTask = (created: ScanTaskRecord, startImmediately: boolean) => {
    setScanTasks((prev) => [created, ...prev]);
    setPreviewEmpty(false);
    setSelectedTaskId(created.id);
    setTypeFilter((prev) => (prev === 'all' || prev === created.tab ? prev : 'all'));
    setPage(1);
    setCreateOpen(false);

    if (startImmediately) {
      handleStartTask(created);
      return;
    }

    const catLabel = categoryById(created.tab).label;
    pushToast({
      tone: 'success',
      title: `已创建${catLabel}：${created.name}`,
      description:
        created.scheduleMode === 'manual'
          ? '当前状态为「未启动」，点击列表「启动」可随时发起扫描。'
          : `已按${created.scheduleMode === 'periodic' ? '周期' : '定时'}计划创建（${
              created.scheduleSummary ?? '待调度触发'
            }）。`,
    });
  };

  const handleCreateTask = () => {
    const parsedPorts = Math.max(1, Number(newTaskPorts) || 1010);
    const parsedAssets = newTaskTarget
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const targetAssets = parsedAssets.length > 0 ? parsedAssets : ['10.60.66.0/24'];
    const nowText = formatDateTime();

    const created: ScanTaskRecord = {
      id: `scan-${Date.now()}`,
      tab: createTaskType,
      name: newTaskName.trim(),
      target: targetAssets.join(', '),
      targetAssets,
      portCount: parsedPorts,
      targetPorts: DEFAULT_PORT_LIST.slice(0, Math.min(parsedPorts, DEFAULT_PORT_LIST.length)),
      scheduleMode: newTaskMode,
      status: 'idle',
      createdAt: nowText,
      subTasks: [],
    };
    handleSubmitCreatedTask(created, false);
  };

  const handleConfirmDelete = () => {
    if (!deleteTarget) return;
    setScanTasks((prev) => prev.filter((t) => t.id !== deleteTarget.id));
    if (detailTaskId === deleteTarget.id) {
      setDetailTaskId(null);
    }
    pushToast({
      tone: 'success',
      title: `已删除扫描任务：${deleteTarget.name}`,
    });
    setDeleteTarget(null);
  };

  const renderTabEmptyState = (
    size: 'sm' | 'md' = 'md',
    surface: 'plain' | 'card' | 'dashed' = 'plain'
  ) => {
    if (isRefined) {
      if (hasActiveFilter) {
        return (
          <HostAegisEmptyState
            variant="glass"
            title={
              filteredCategory
                ? `未找到匹配的${filteredCategory.label}任务`
                : '未找到匹配的扫描任务'
            }
            description={
              keyword.trim()
                ? `未检索到包含「${keyword.trim()}」的扫描任务，请更换关键词或重置筛选条件。`
                : '当前类型、扫描模式或状态筛选条件下暂无命中任务，可一键重置恢复全部列表。'
            }
            actionLabel="重置筛选"
            onAction={resetFilters}
          />
        );
      }

      return (
        <HostAegisEmptyState
          variant="glass"
          title={filteredCategory?.emptyTitle ?? '暂无扫描任务'}
          description={
            filteredCategory?.emptyDesc ??
            '尚未创建扫描任务，可新建资产扫描或漏洞扫描任务并发起探测。'
          }
          actionLabel="新建扫描任务"
          onAction={openCreate}
        />
      );
    }

    const ActiveIcon = filteredCategory?.icon ?? SCAN_CATEGORIES[0].icon;
    if (hasActiveFilter) {
      return (
        <AegisEmptyState
          variant="no-results"
          size={size}
          surface={surface}
          title={
            filteredCategory
              ? `未找到匹配的${filteredCategory.label}任务`
              : '未找到匹配的扫描任务'
          }
          description={
            keyword.trim()
              ? `未检索到包含「${keyword.trim()}」的扫描任务，请更换关键词或重置筛选条件。`
              : '当前类型、扫描模式或状态筛选条件下暂无命中任务，可一键重置恢复全部列表。'
          }
          action={
            <AegisButton variant="outline" size="sm" onClick={resetFilters}>
              重置筛选条件
            </AegisButton>
          }
        />
      );
    }

    return (
      <AegisEmptyState
        variant="no-data"
        size={size}
        surface={surface}
        icon={<ActiveIcon className={size === 'sm' ? 'w-4 h-4' : 'w-5 h-5'} />}
        title={filteredCategory?.emptyTitle ?? '暂无扫描任务'}
        description={
          filteredCategory?.emptyDesc ??
          '尚未创建扫描任务，可先选择任务类型后配置目标与端口并发起扫描。'
        }
        action={
          <>
            <AegisButton
              variant="primary"
              size="sm"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openCreate}
            >
              新建扫描任务
            </AegisButton>
            <AegisButton
              variant="outline"
              size="sm"
              loading={syncing}
              leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={handleSync}
            >
              刷新
            </AegisButton>
          </>
        }
      />
    );
  };

  const renderTaskTypeBadge = (tab: ScanTabType) => {
    const cat = categoryById(tab);
    const Icon = cat.icon;
    return (
      <span
        className={
          isRefined
            ? 'inline-flex items-center gap-1 rounded-lg border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/90 dark:bg-white/[0.04] px-2 py-0.5 text-[11.5px] font-medium text-slate-600 dark:text-slate-300 whitespace-nowrap'
            : 'inline-flex items-center gap-1 rounded-lg border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/70 px-2 py-0.5 text-[11.5px] text-[var(--c-text-secondary)] whitespace-nowrap'
        }
      >
        <Icon className="w-3 h-3 shrink-0 opacity-80" />
        {cat.label}
      </span>
    );
  };

  const renderDerivedStatusCell = (task: ScanTaskRecord) => {
    const subTasks = task.subTasks ?? [];
    const status = deriveTaskStatus(subTasks);
    const runningSub = subTasks.find((s) => s.status === 'running');
    const latestSub = subTasks[0];

    let metaText = '暂无执行记录';
    if (runningSub) {
      metaText = `共 ${subTasks.length} 次执行`;
    } else if (latestSub) {
      metaText =
        task.tab === 'asset'
          ? `${subTasks.length} 次 · 存活 ${latestSub.aliveHosts ?? 0}`
          : `${subTasks.length} 次 · 漏洞 ${latestSub.vulnCount ?? 0}`;
    }

    return (
      <div className="inline-flex flex-col items-start gap-1">
        <SubTaskStatusIndicator status={status} progress={runningSub?.progress} />
        {runningSub ? (
          <div className="w-[110px] h-1 rounded-full bg-[var(--c-border-light)] overflow-hidden">
            <div
              className="h-full rounded-full bg-[var(--c-primary)] transition-all duration-300"
              style={{ width: `${Math.max(8, runningSub.progress)}%` }}
            />
          </div>
        ) : (
          <button
            type="button"
            onClick={() => openDetail(task)}
            className="text-[11px] text-[var(--c-text-muted)] hover:text-violet-600 dark:hover:text-violet-300 font-mono tabular-nums transition-colors cursor-pointer whitespace-nowrap"
          >
            {metaText}
          </button>
        )}
      </div>
    );
  };

  // ==================== Refined Header Actions (Same Row as Page Title) ====================
  const refinedHeaderActions = (
    <div className="flex flex-wrap items-center gap-2">
      <div
        role="tablist"
        aria-label="扫描任务展示方式"
        className="inline-flex h-8 items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08] shrink-0"
      >
        {pageLayoutOptions.map((opt) => {
          const Icon = opt.icon;
          const active = layout === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => {
                setLayout(opt.id);
                setPage(1);
              }}
              className={`h-full px-2.5 rounded-[9px] inline-flex items-center gap-1.5 text-[12px] transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                active
                  ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                  : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{opt.label}</span>
            </button>
          );
        })}
      </div>

      <HostAegisButton
        variant="default"
        size="default"
        loading={syncing}
        leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
        onClick={handleSync}
      >
        刷新
      </HostAegisButton>

      <HostAegisButton
        variant="primary"
        size="default"
        leftIcon={<Plus className="w-3.5 h-3.5" />}
        onClick={openCreate}
      >
        新建扫描任务
      </HostAegisButton>
    </div>
  );

  // ==================== Refined Clean Underline Tabs + Uncrowded Filter Toolbar ====================
  const renderRefinedControlCard = () => {
    const typeTabs: {
      id: 'all' | ScanTabType;
      label: string;
      count: number;
      running: number;
    }[] = [
      {
        id: 'all',
        label: '全部任务',
        count: scanTasks.length,
        running: Object.values(tabCounts).reduce((acc, item) => acc + item.running, 0),
      },
      ...SCAN_CATEGORIES.map((cat) => ({
        id: cat.id,
        label: cat.label,
        count: tabCounts[cat.id].total,
        running: tabCounts[cat.id].running,
      })),
    ];

    return (
      <div className={`relative z-20 shrink-0 ${GLASS_CARD_SURFACE}`}>
        <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
            <HostAegisInput
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
              placeholder="搜索任务名称、扫描目标、引擎..."
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              onClear={() => {
                setKeyword('');
                setPage(1);
              }}
              containerClassName="w-full sm:w-72 md:w-80"
            />

            <AegisSelect
              value={statusFilter}
              onChange={(v) => {
                setStatusFilter(v as 'all' | ScanTaskStatus);
                setPage(1);
              }}
              groupLabel="任务状态"
              options={[
                { value: 'all', label: `全部状态 (${statusCounts.all})` },
                { value: 'running', label: `进行中 (${statusCounts.running})` },
                { value: 'completed', label: `已完成 (${statusCounts.completed})` },
                { value: 'failed', label: `失败 (${statusCounts.failed})` },
                { value: 'idle', label: `未启动 (${statusCounts.idle})` },
              ]}
              className="w-[144px]"
            />

            <AegisSelect
              value={modeFilter}
              onChange={(v) => {
                setModeFilter(v);
                setPage(1);
              }}
              groupLabel="扫描模式"
              options={[
                { value: 'all', label: '全部模式' },
                { value: 'manual', label: '手动' },
                { value: 'periodic', label: '周期' },
                { value: 'scheduled', label: '定时' },
              ]}
              className="w-[116px]"
            />

            {hasActiveFilter && (
              <button
                type="button"
                onClick={resetFilters}
                className="h-8 px-2.5 rounded-xl text-xs font-medium inline-flex items-center gap-1 text-slate-500 hover:text-violet-700 dark:text-slate-400 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer"
              >
                <RotateCcw className="w-3 h-3 shrink-0" />
                <span>{activeFilterCount > 1 ? `重置 (${activeFilterCount})` : '重置'}</span>
              </button>
            )}
          </div>

          <span className="hidden xl:inline-block text-[12px] text-slate-400 dark:text-slate-500 shrink-0">
            点击任务名称查看执行时间线、目标端口与扫描结果
          </span>
        </div>

        <div className="px-4 pb-3 flex flex-wrap items-center justify-between gap-3">
          <div
            role="group"
            aria-label="按任务类型筛选"
            className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-[10px] bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
          >
            {typeTabs.map((tab) => {
              const active = typeFilter === tab.id;
              const Icon = tab.id === 'all' ? undefined : SCAN_CATEGORIES.find((cat) => cat.id === tab.id)?.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setTypeFilter(tab.id);
                    setPage(1);
                  }}
                  className={`h-7 px-2.5 rounded-[8px] inline-flex items-center gap-1.5 text-[12px] transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                    active
                      ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                      : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {Icon && <Icon className="w-3.5 h-3.5 shrink-0" />}
                  {tab.running > 0 && (
                    <Loader2 className="w-3 h-3 animate-spin text-violet-500 shrink-0" />
                  )}
                  <span>{tab.label}</span>
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      active ? 'text-violet-600/80 dark:text-violet-300/80' : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          <span className="text-[12px] text-slate-400 dark:text-slate-500 tabular-nums whitespace-nowrap">
            {hasActiveFilter
              ? `已筛选 ${filteredTasks.length} / ${scanTasks.length} 条任务`
              : `共 ${scanTasks.length} 条任务`}
          </span>
        </div>
      </div>
    );
  };

  // ==================== Classic Filter Bar (Preserved for external non-refined callers if ever passed) ====================
  const renderClassicFilterBar = () => {
    const statusSegments: { id: 'all' | ScanTaskStatus; label: string; count: number }[] = [
      { id: 'all', label: '全部', count: statusCounts.all },
      { id: 'running', label: '进行中', count: statusCounts.running },
      { id: 'completed', label: '已完成', count: statusCounts.completed },
      { id: 'failed', label: '失败', count: statusCounts.failed },
      { id: 'idle', label: '未启动', count: statusCounts.idle },
    ];

    return (
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[228px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
              placeholder="搜索任务名称、扫描目标..."
              className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] transition-colors duration-150 focus:outline-none focus:border-[var(--c-primary)]"
            />
            {keyword && (
              <button
                type="button"
                aria-label="清空搜索"
                onClick={() => {
                  setKeyword('');
                  setPage(1);
                }}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div
            role="group"
            aria-label="按子任务状态筛选"
            className="inline-flex items-center p-0.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/60"
          >
            {statusSegments.map((seg) => {
              const active = statusFilter === seg.id;
              return (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => {
                    setStatusFilter(seg.id);
                    setPage(1);
                  }}
                  className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[6px] text-[12px] transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] font-medium shadow-[var(--shadow-sm)]'
                      : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                  }`}
                >
                  <span>{seg.label}</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-75">{seg.count}</span>
                </button>
              );
            })}
          </div>

          <AegisSelect
            value={typeFilter}
            onChange={(v) => {
              setTypeFilter(v as 'all' | ScanTabType);
              setPage(1);
            }}
            groupLabel="任务类型"
            options={[
              { value: 'all', label: '全部类型' },
              ...SCAN_CATEGORIES.map((c) => ({ value: c.id, label: c.label })),
            ]}
            className="w-[148px]"
          />

          <AegisSelect
            value={modeFilter}
            onChange={(v) => {
              setModeFilter(v);
              setPage(1);
            }}
            groupLabel="扫描模式"
            options={[
              { value: 'all', label: '全部模式' },
              { value: 'manual', label: '手动' },
              { value: 'periodic', label: '周期' },
              { value: 'scheduled', label: '定时' },
            ]}
            className="w-[108px]"
          />

          {hasActiveFilter && (
            <AegisButton variant="ghost" size="sm" onClick={resetFilters}>
              重置
            </AegisButton>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <AegisButton
            variant="outline"
            size="sm"
            loading={syncing}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={handleSync}
          >
            刷新
          </AegisButton>
          <AegisButton
            variant="primary"
            size="sm"
            leftIcon={<Plus className="w-3.5 h-3.5" />}
            onClick={openCreate}
          >
            新建扫描任务
          </AegisButton>
        </div>
      </div>
    );
  };

  const renderPaginationBar = () => {
    if (isRefined) {
      if (filteredTasks.length === 0) return null;
      return (
        <HostAegisPagination
          variant="capsule-bar"
          currentPage={safePage}
          totalPages={totalPages}
          totalItems={filteredTasks.length}
          pageSize={activePageSize}
          pageSizeOptions={[9, 10, 20, 50]}
          onPageChange={setPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setPage(1);
          }}
        />
      );
    }

    return (
      <div className="px-4 py-2.5 border-t border-[var(--c-border)]">
        <AegisPagination
          total={filteredTasks.length}
          page={safePage}
          pageSize={10}
          onPageChange={setPage}
        />
      </div>
    );
  };

  const renderCleanTable = (minWidthClass = 'min-w-[860px]') => {
    if (isRefined && pagedTasks.length === 0) {
      return renderTabEmptyState('md', 'plain');
    }

    return (
      <div className={isRefined ? 'flex-1 min-h-0 flex flex-col gap-2.5' : 'space-y-3.5'}>
        <div
          className={
            isRefined
              ? `${GLASS_CARD_SURFACE} flex-1 min-h-0 flex flex-col overflow-hidden`
              : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden'
          }
        >
          <div className={isRefined ? 'flex-1 min-h-0 overflow-auto workspace-scroll' : 'overflow-x-auto'}>
            <table className={`w-full text-left border-collapse ${minWidthClass}`}>
              <thead className={isRefined ? 'sticky top-0 z-10' : undefined}>
                <tr
                  className={
                    isRefined
                      ? 'sticky top-0 border-b border-slate-200/80 dark:border-white/[0.07] bg-slate-50/95 dark:bg-[#1A2438] text-[12px] text-slate-500 dark:text-slate-400'
                      : 'border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]'
                  }
                >
                  <th className="px-4 py-3 min-w-[210px] font-medium">任务名称</th>
                  <th className="px-3 py-3 w-[132px] whitespace-nowrap font-medium">任务类型</th>
                  <th className="px-3 py-3 w-[188px] font-medium">扫描目标</th>
                  <th className="px-3 py-3 w-[104px] text-right whitespace-nowrap font-medium">
                    目标端口
                  </th>
                  <th className="px-3 py-3 w-[124px] whitespace-nowrap font-medium">扫描模式</th>
                  <th className="px-3 py-3 w-[156px] whitespace-nowrap font-medium">状态</th>
                  <th className="px-3 py-3 w-[160px] whitespace-nowrap font-medium">创建时间</th>
                  <th className="px-4 py-3 w-[172px] text-right whitespace-nowrap font-medium">
                    操作
                  </th>
                </tr>
              </thead>
              <tbody
                className={
                  isRefined
                    ? 'divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12.5px]'
                    : 'divide-y divide-[var(--c-border-light)] text-[13px]'
                }
              >
                {pagedTasks.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-0">
                      {renderTabEmptyState('md', 'plain')}
                    </td>
                  </tr>
                ) : (
                  pagedTasks.map((task) => {
                    const displayTarget =
                      task.targetAssets.length > 1
                        ? `${task.targetAssets[0]} 等 ${task.targetAssets.length} 个`
                        : task.targetAssets[0] ?? task.target;
                    const copyPayload = task.targetAssets.join(', ');
                    const isCopied = copiedText === copyPayload;
                    const isRunning = deriveTaskStatus(task.subTasks) === 'running';

                    return (
                      <tr
                        key={task.id}
                        className={
                          isRefined
                            ? 'group hover:bg-slate-50/75 dark:hover:bg-white/[0.025] transition-colors'
                            : 'group hover:bg-[var(--c-bg-hover)]/65 transition-colors'
                        }
                      >
                        <td className="px-4 py-2.5 align-middle max-w-[290px]">
                          <button
                            type="button"
                            title={task.name}
                            onClick={() => openDetail(task)}
                            className="inline-flex items-center gap-1 max-w-full font-medium text-left text-slate-900 dark:text-white hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer"
                          >
                            <span className="truncate">{task.name}</span>
                            <ArrowUpRight className="w-3.5 h-3.5 shrink-0 opacity-0 group-hover:opacity-70 transition-opacity" />
                          </button>
                          {(task.engine || task.portTemplateName || task.hostDiscoveryMethod) && (
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
                              {task.engine && (
                                <span className="font-mono text-violet-600/85 dark:text-violet-300/85">
                                  {task.engine}
                                </span>
                              )}
                              {task.hostDiscoveryMethod && (
                                <span>发现: {task.hostDiscoveryMethod}</span>
                              )}
                              {task.portTemplateName && (
                                <span className="truncate max-w-[160px]">
                                  · {task.portTemplateName}
                                </span>
                              )}
                            </div>
                          )}
                        </td>

                        <td className="px-3 py-2.5 align-middle">{renderTaskTypeBadge(task.tab)}</td>

                        <td className="px-3 py-2.5 align-middle">
                          <div className="inline-flex items-center gap-1.5 max-w-[180px]">
                            <span
                              title={copyPayload}
                              className="font-mono text-[12px] text-slate-600 dark:text-slate-300 tabular-nums truncate"
                            >
                              {displayTarget}
                            </span>
                            <button
                              type="button"
                              title="复制扫描目标"
                              onClick={(e) => handleCopyText(copyPayload, e)}
                              className="p-1 rounded-[5px] text-slate-400 opacity-0 group-hover:opacity-100 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-all cursor-pointer shrink-0"
                            >
                              {isCopied ? (
                                <Check className="w-3 h-3 text-[var(--rs-status-fixed)]" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </button>
                          </div>
                        </td>

                        <td className="px-3 py-2.5 align-middle text-right font-mono text-[12px] tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                          {task.portCount} 个
                        </td>

                        <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                          <div className="flex flex-col items-start gap-0.5">
                            <ScheduleModeText
                              mode={task.scheduleMode}
                              summary={task.scheduleSummary}
                            />
                            {task.scheduleSummary && (
                              <span
                                title={task.scheduleSummary}
                                className="text-[11px] font-mono tabular-nums text-slate-400 dark:text-slate-500 max-w-[132px] truncate"
                              >
                                {task.scheduleSummary}
                              </span>
                            )}
                          </div>
                        </td>

                        <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                          {renderDerivedStatusCell(task)}
                        </td>

                        <td className="px-3 py-2.5 align-middle font-mono text-[11.5px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {task.createdAt}
                        </td>

                        <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                          <div className="inline-flex items-center justify-end gap-1">
                            {isRefined ? (
                              <button
                                type="button"
                                disabled={isRunning}
                                title={isRunning ? '当前任务已有子任务执行中' : undefined}
                                onClick={() => handleStartTask(task)}
                                className={`inline-flex items-center justify-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium border transition-colors ${
                                  isRunning
                                    ? 'bg-violet-500/10 text-violet-600 dark:text-violet-300 border-violet-500/20 opacity-75 cursor-not-allowed'
                                    : 'bg-violet-600/[0.09] dark:bg-violet-500/[0.16] text-violet-700 dark:text-violet-300 border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.25] hover:border-violet-500/35 cursor-pointer'
                                }`}
                              >
                                {isRunning ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Play className="w-3 h-3" />
                                )}
                                <span>{isRunning ? '扫描中' : '启动'}</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                onClick={() => handleStartTask(task)}
                                className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium transition-colors cursor-pointer ${
                                  isRunning
                                    ? 'text-[var(--c-primary-light)] bg-[var(--c-primary-bg)]/55 hover:bg-[var(--c-primary-bg)]'
                                    : 'text-[var(--c-primary-light)] bg-[var(--c-primary-bg)] hover:bg-[var(--c-primary)] hover:text-white'
                                }`}
                              >
                                <Play className="w-3 h-3" />
                                <span>启动</span>
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => openDetail(task)}
                              className="h-[26px] px-2.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                            >
                              详情
                            </button>
                            <button
                              type="button"
                              title="删除任务"
                              onClick={() => openDelete(task)}
                              className="h-[26px] px-2 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer inline-flex items-center"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {!isRefined && renderPaginationBar()}
        </div>

        {isRefined && renderPaginationBar()}
      </div>
    );
  };

  const renderTaskDetailContent = (task: ScanTaskRecord) => (
    <ScanTaskDetailContent
      task={task}
      detailSubView={detailSubView}
      setDetailSubView={setDetailSubView}
      portsOpen={portsOpen}
      setPortsOpen={setPortsOpen}
      portSearch={portSearch}
      setPortSearch={setPortSearch}
      subTaskStatusFilter={subTaskStatusFilter}
      setSubTaskStatusFilter={setSubTaskStatusFilter}
      subTaskPage={subTaskPage}
      setSubTaskPage={setSubTaskPage}
      confirmDeleteSubId={confirmDeleteSubId}
      setConfirmDeleteSubId={setConfirmDeleteSubId}
      syncingSubIds={syncingSubIds}
      syncedSubIds={syncedSubIds}
      activeResultSubId={activeResultSubId}
      setActiveResultSubId={setActiveResultSubId}
      resultSearch={resultSearch}
      setResultSearch={setResultSearch}
      resultSeverityFilter={resultSeverityFilter}
      setResultSeverityFilter={setResultSeverityFilter}
      copiedText={copiedText}
      onCopyText={handleCopyText}
      onStartTask={handleStartTask}
      onDeleteSubTask={handleDeleteSubTask}
      onSyncSubTask={handleSyncSubTask}
      onOpenSubTaskResult={openSubTaskResult}
    />
  );

  const renderClassicHeader = () => (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0">
        <h3 className="text-[15px] font-semibold text-[var(--c-text)]">扫描任务</h3>
        <p className="mt-0.5 text-[12px] text-[var(--c-text-muted)]">
          资产 / 漏洞 / 关键漏洞 / 弱口令统一管理，可按任务类型筛选
        </p>
      </div>
      <div className="flex items-center gap-2 pb-1.5">
        <div
          role="group"
          aria-label="切换页面布局"
          className="inline-flex items-center p-0.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/60"
        >
          {pageLayoutOptions.map((opt) => {
            const Icon = opt.icon;
            const active = layout === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLayout(opt.id)}
                className={`inline-flex items-center gap-1.5 h-7 px-2.5 rounded-[8px] text-[12px] transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] font-medium shadow-[var(--shadow-sm)]'
                    : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{opt.label}</span>
              </button>
            );
          })}
        </div>
        <label className="hidden xl:inline-flex items-center gap-1.5 text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)] cursor-pointer select-none whitespace-nowrap pl-1">
          <input
            type="checkbox"
            checked={previewEmpty}
            onChange={(e) => setPreviewEmpty(e.target.checked)}
            className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer"
          />
          <span>空态预览</span>
        </label>
      </div>
    </div>
  );

  const cardsToRender = isRefined ? pagedTasks : filteredTasks;

  return (
    <div
      className={
        isRefined
          ? 'flex-1 min-h-0 flex flex-col gap-3'
          : 'rounded-2xl bg-white/92 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-5 shadow-sm space-y-4'
      }
    >
      {/* 顶部标题行与操作按钮同行（视图切换 / 刷新 / 新建扫描任务） */}
      {isRefined &&
        (pageTitle ? (
          <PageHeader
            title={pageTitle}
            subtitle={pageSubtitle ?? ''}
            count={scanTasks.length}
            actions={refinedHeaderActions}
            compact
          />
        ) : (
          <div className="flex justify-end">{refinedHeaderActions}</div>
        ))}

      {/* 风格优化版（匹配漏洞情报新版样式）：下划线分类页签 + 宽松筛选栏 */}
      {isRefined && renderRefinedControlCard()}

      {/* VIEW 1 (DEFAULT): CLEAN FLAT TABLE */}
      {layout === 'table' && (
        <div className={isRefined ? 'flex-1 min-h-0 flex flex-col min-w-0' : 'space-y-3.5'}>
          {!isRefined && renderClassicHeader()}
          {!isRefined && renderClassicFilterBar()}
          {renderCleanTable('min-w-[980px]')}
        </div>
      )}

      {/* VIEW 2: LEFT CATEGORY SIDEBAR + RIGHT WORKSPACE */}
      {layout === 'sidebar' && (
        <div className="space-y-3.5">
          {!isRefined && renderClassicHeader()}
          <div className="grid grid-cols-1 lg:grid-cols-[204px_1fr] gap-4 items-start">
            <aside
              className={
                isRefined
                  ? `${GLASS_CARD_SURFACE} p-2.5 space-y-1`
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-2 space-y-1'
              }
            >
              <div className="px-2.5 py-1.5 text-[11.5px] font-semibold text-slate-400 dark:text-slate-500">
                扫描任务类型
              </div>
              <button
                type="button"
                onClick={() => {
                  setTypeFilter('all');
                  setPage(1);
                }}
                className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl text-[13px] transition-colors cursor-pointer ${
                  typeFilter === 'all'
                    ? 'bg-violet-500/10 text-violet-700 dark:text-violet-300 font-semibold ring-1 ring-violet-500/20'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100/80 dark:hover:bg-white/[0.05] font-medium'
                }`}
              >
                <span className="truncate">全部类型</span>
                <span className="font-mono text-[11.5px] tabular-nums opacity-75">
                  {scanTasks.length}
                </span>
              </button>
              {SCAN_CATEGORIES.map((cat) => {
                const Icon = cat.icon;
                const isActive = typeFilter === cat.id;
                const stats = tabCounts[cat.id];
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => {
                      setTypeFilter(cat.id);
                      setPage(1);
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-xl text-[13px] transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-violet-500/10 text-violet-700 dark:text-violet-300 font-semibold ring-1 ring-violet-500/20'
                        : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100/80 dark:hover:bg-white/[0.05] font-medium'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <Icon className="w-3.5 h-3.5 shrink-0 opacity-85" />
                      <span className="truncate">{cat.label}</span>
                    </span>
                    <span className="inline-flex items-center gap-1.5 shrink-0 font-mono text-[11.5px] tabular-nums">
                      {stats.running > 0 && (
                        <Loader2 className="w-3 h-3 animate-spin text-violet-500" />
                      )}
                      <span className={isActive ? 'text-violet-600 dark:text-violet-300' : 'opacity-70'}>
                        {stats.total}
                      </span>
                    </span>
                  </button>
                );
              })}
            </aside>

            <div className="min-w-0 space-y-3.5">
              <div
                className={
                  isRefined
                    ? `${GLASS_CARD_SURFACE} grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/75 dark:divide-white/[0.08]`
                    : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--c-border-light)]'
                }
              >
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-slate-400 dark:text-slate-500">
                    {filteredCategory?.label ?? '全部任务'}
                  </div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-slate-900 dark:text-white">
                    {categoryStats.totalTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-slate-400 dark:text-slate-500">累计子任务</div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-slate-900 dark:text-white">
                    {categoryStats.totalSubTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-slate-400 dark:text-slate-500">进行中子任务</div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-violet-600 dark:text-violet-300">
                    {categoryStats.runningSubTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-slate-400 dark:text-slate-500">已完成子任务</div>
                  <div
                    className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums"
                    style={{ color: 'var(--rs-status-fixed)' }}
                  >
                    {categoryStats.completedSubTasks}
                  </div>
                </div>
              </div>

              {!isRefined && renderClassicFilterBar()}
              {renderCleanTable('min-w-[840px]')}
            </div>
          </div>
        </div>
      )}

      {/* VIEW 3: MASTER-DETAIL SPLIT VIEW */}
      {layout === 'split' && (
        <div className={isRefined ? 'flex-1 min-h-0 flex flex-col min-w-0' : 'space-y-3.5'}>
          {!isRefined && renderClassicHeader()}
          {!isRefined && renderClassicFilterBar()}

          <div
            className={
              isRefined
                ? 'flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[400px_minmax(0,1fr)] gap-3'
                : 'grid grid-cols-1 lg:grid-cols-[336px_1fr] gap-4 items-start'
            }
          >
            <div
              className={
                isRefined
                  ? `${GLASS_CARD_SURFACE} flex flex-col min-h-0 overflow-hidden`
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden'
              }
            >
              <div
                className={
                  isRefined
                    ? 'shrink-0 px-3.5 py-2 border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] flex items-center justify-between text-[12px]'
                    : 'px-3.5 py-2.5 border-b border-[var(--c-border)] bg-[var(--c-table-head)] flex items-center justify-between text-[12px]'
                }
              >
                <span className="font-medium text-slate-500 dark:text-slate-400">
                  {filteredCategory?.label ?? '全部'}任务清单
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {filteredTasks.length} 条
                </span>
              </div>

              {filteredTasks.length === 0 ? (
                <div className="p-4">{renderTabEmptyState('sm', 'plain')}</div>
              ) : (
                <>
                <div
                  className={
                    isRefined
                      ? 'flex-1 min-h-0 overflow-y-auto workspace-scroll divide-y divide-slate-200/65 dark:divide-white/[0.06]'
                      : 'divide-y divide-slate-200/65 dark:divide-white/[0.06] max-h-[600px] overflow-y-auto'
                  }
                >
                  {(isRefined ? splitPagedTasks : filteredTasks).map((task) => {
                    const isSelected = selectedTask?.id === task.id;
                    const derivedStatus = deriveTaskStatus(task.subTasks);
                    const runningSub = task.subTasks.find((s) => s.status === 'running');
                    return (
                      <div
                        key={task.id}
                        role="button"
                        tabIndex={0}
                        onClick={() => {
                          setSelectedTaskId(task.id);
                          resetDetailLocalStates();
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedTaskId(task.id);
                            resetDetailLocalStates();
                          }
                        }}
                        className={`px-3.5 py-3.5 transition-colors cursor-pointer ${
                          isSelected
                            ? 'bg-violet-500/[0.08] dark:bg-violet-500/14 border-l-2 border-l-violet-500'
                            : 'border-l-2 border-l-transparent hover:bg-slate-50/75 dark:hover:bg-white/[0.03]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 min-w-0">
                          <div
                            title={task.name}
                            className={`min-w-0 text-[13px] font-medium leading-5 truncate ${
                              isSelected
                                ? 'text-violet-700 dark:text-violet-300'
                                : 'text-slate-900 dark:text-white'
                            }`}
                          >
                            {task.name}
                          </div>
                          <SubTaskStatusIndicator
                            status={derivedStatus}
                            progress={runningSub?.progress}
                          />
                        </div>

                        <div className="mt-2.5 flex items-center gap-1.5 min-w-0 text-[12px] leading-5 text-slate-400 dark:text-slate-500">
                          {renderTaskTypeBadge(task.tab)}
                          <span
                            title={task.target}
                            className="font-mono text-slate-600 dark:text-slate-300 truncate"
                          >
                            {task.target}
                          </span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <span className="font-mono tabular-nums whitespace-nowrap">
                            {task.portCount} 端口
                          </span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <ScheduleModeText mode={task.scheduleMode} summary={task.scheduleSummary} />
                          <span className="ml-auto font-mono tabular-nums whitespace-nowrap">
                            {task.subTasks.length} 次
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
                {isRefined && (
                  <div className="shrink-0 h-10 px-2.5 border-t border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] tabular-nums text-slate-400 whitespace-nowrap">
                      {(splitSafePage - 1) * splitPageSize + 1}–
                      {Math.min(splitSafePage * splitPageSize, filteredTasks.length)}
                      <span className="text-slate-300 dark:text-slate-600"> / </span>
                      {filteredTasks.length}
                    </span>
                    <div className="inline-flex items-center gap-0.5">
                      <button
                        type="button"
                        aria-label="上一页"
                        disabled={splitSafePage <= 1}
                        onClick={() => setPage(splitSafePage - 1)}
                        className="h-7 w-7 inline-flex items-center justify-center rounded-lg text-slate-500 hover:bg-white dark:hover:bg-white/[0.06] disabled:opacity-35 disabled:hover:bg-transparent cursor-pointer"
                      >
                        <ChevronLeft className="w-3.5 h-3.5" />
                      </button>
                      {splitPageNumbers.map((pageNo) => (
                        <button
                          key={pageNo}
                          type="button"
                          aria-current={pageNo === splitSafePage ? 'page' : undefined}
                          onClick={() => setPage(pageNo)}
                          className={`h-7 min-w-7 px-1.5 rounded-lg font-mono text-[11px] tabular-nums cursor-pointer ${
                            pageNo === splitSafePage
                              ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25'
                              : 'text-slate-500 hover:bg-white/80 dark:hover:bg-white/[0.06]'
                          }`}
                        >
                          {pageNo}
                        </button>
                      ))}
                      <button
                        type="button"
                        aria-label="下一页"
                        disabled={splitSafePage >= splitTotalPages}
                        onClick={() => setPage(splitSafePage + 1)}
                        className="h-7 w-7 inline-flex items-center justify-center rounded-lg text-slate-500 hover:bg-white dark:hover:bg-white/[0.06] disabled:opacity-35 disabled:hover:bg-transparent cursor-pointer"
                      >
                        <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )}
                </>
              )}
            </div>

            <div
              className={
                isRefined
                  ? `${GLASS_CARD_SURFACE} flex flex-col min-h-0 overflow-hidden`
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden min-h-[480px]'
              }
            >
              {!selectedTask ? (
                <div className="flex-1 min-h-0 flex items-center justify-center p-6">
                  <HostAegisEmptyState
                    variant="glass"
                    title="暂无可查看的扫描任务详情"
                    description={
                      hasActiveFilter
                        ? '左侧筛选结果为空，重置筛选后可查看任务的执行时间线与扫出结果。'
                        : '当前尚无扫描任务，新建后可在此查看目标资产、目标端口与执行日志。'
                    }
                  />
                </div>
              ) : (
                <div className={isRefined ? 'flex flex-col min-h-0 flex-1' : undefined}>
                  <div className="px-4 py-3 border-b border-slate-200/80 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3 shrink-0">
                    <div className="min-w-0 space-y-1">
                      <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white truncate">
                        {selectedTask.name}
                      </h2>
                      <div className="flex flex-wrap items-center gap-2 text-[12px] text-slate-500 dark:text-slate-400">
                        {renderTaskTypeBadge(selectedTask.tab)}
                        <ScheduleModeText
                          mode={selectedTask.scheduleMode}
                          summary={selectedTask.scheduleSummary}
                        />
                        {selectedTask.scheduleSummary && (
                          <span className="font-mono text-[11px] text-slate-400">
                            ({selectedTask.scheduleSummary})
                          </span>
                        )}
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">
                          创建于 {selectedTask.createdAt}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {(() => {
                        const selectedRunning =
                          deriveTaskStatus(selectedTask.subTasks) === 'running';
                        return (
                          <HostAegisButton
                            variant="primary"
                            size="default"
                            disabled={isRefined && selectedRunning}
                            title={
                              isRefined && selectedRunning ? '当前任务已有子任务执行中' : undefined
                            }
                            leftIcon={
                              isRefined && selectedRunning ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : (
                                <Play className="w-3.5 h-3.5" />
                              )
                            }
                            onClick={() => handleStartTask(selectedTask)}
                          >
                            {isRefined && selectedRunning ? '子任务扫描中' : '启动新子任务'}
                          </HostAegisButton>
                        );
                      })()}
                      <HostAegisButton
                        variant="default"
                        size="default"
                        onClick={() => openDelete(selectedTask)}
                      >
                        删除
                      </HostAegisButton>
                    </div>
                  </div>
                  <div className={isRefined ? 'flex-1 min-h-0 overflow-y-auto workspace-scroll' : undefined}>
                    {renderTaskDetailContent(selectedTask)}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* VIEW 4: STRUCTURED TASK CARD GRID */}
      {layout === 'cards' && (
        <div className="space-y-3.5">
          {!isRefined && renderClassicHeader()}
          {!isRefined && renderClassicFilterBar()}

          {filteredTasks.length === 0 ? (
            renderTabEmptyState('md', 'dashed')
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
                {cardsToRender.map((task) => {
                  const derivedStatus = deriveTaskStatus(task.subTasks);
                  const latestSub = task.subTasks[0];
                  const runningSub = task.subTasks.find((s) => s.status === 'running');
                  const isRunning = derivedStatus === 'running';
                  return (
                    <div
                      key={task.id}
                      className={
                        isRefined
                          ? `${GLASS_CARD_SURFACE} hover:border-violet-400/55 dark:hover:border-violet-400/40 p-4 flex flex-col justify-between gap-4 transition-all hover:shadow-md`
                          : 'rounded-[var(--r-lg)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-card)] p-4 flex flex-col justify-between gap-4 transition-colors'
                      }
                    >
                      <div className="space-y-3">
                        <div className="flex items-start justify-between gap-2.5">
                          <button
                            type="button"
                            title={task.name}
                            onClick={() => openDetail(task)}
                            className="text-[14px] font-semibold text-left text-slate-900 dark:text-white hover:text-violet-600 dark:hover:text-violet-300 transition-colors leading-snug truncate cursor-pointer"
                          >
                            {task.name}
                          </button>
                          <SubTaskStatusIndicator
                            status={derivedStatus}
                            progress={runningSub?.progress}
                          />
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          {renderTaskTypeBadge(task.tab)}
                          {task.engine && (
                            <span className="px-1.5 py-0.5 rounded-md bg-violet-500/10 text-violet-700 dark:text-violet-300 font-mono text-[10.5px]">
                              {task.engine}
                            </span>
                          )}
                          {task.portTemplateName && (
                            <span className="text-[11px] text-slate-400 truncate max-w-[140px]">
                              {task.portTemplateName}
                            </span>
                          )}
                        </div>

                        <div className="grid grid-cols-2 gap-3 pt-1 text-[12px]">
                          <div>
                            <div className="text-[11px] text-slate-400 dark:text-slate-500">
                              扫描目标
                            </div>
                            <div
                              title={task.target}
                              className="mt-0.5 font-mono font-medium text-slate-700 dark:text-slate-200 tabular-nums truncate"
                            >
                              {task.target}
                            </div>
                          </div>
                          <div>
                            <div className="text-[11px] text-slate-400 dark:text-slate-500">
                              目标端口 / 模式
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 flex-wrap">
                              <span className="font-mono text-slate-700 dark:text-slate-200 tabular-nums">
                                {task.portCount} 个
                              </span>
                              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                ·
                              </span>
                              <ScheduleModeText
                                mode={task.scheduleMode}
                                summary={task.scheduleSummary}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-[11.5px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                            <span>执行 {task.subTasks.length} 次</span>
                            {latestSub ? (
                              <span>
                                最新进度 {latestSub.progress}%
                                {task.tab === 'asset'
                                  ? ` · 存活 ${latestSub.aliveHosts ?? 0} 台`
                                  : ` · 漏洞 ${latestSub.vulnCount ?? 0} 个`}
                              </span>
                            ) : (
                              <span>尚未启动</span>
                            )}
                          </div>
                          {runningSub && (
                            <div className="h-1 w-full rounded-full bg-[var(--c-border-light)] overflow-hidden">
                              <div
                                className="h-full rounded-full bg-[var(--c-primary)] transition-all duration-300"
                                style={{ width: `${Math.max(8, runningSub.progress)}%` }}
                              />
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="pt-3 border-t border-slate-200/75 dark:border-white/[0.06] flex items-center justify-between gap-2">
                        <span className="font-mono text-[11.5px] text-slate-400 tabular-nums">
                          {task.createdAt}
                        </span>
                        <div className="flex items-center gap-1">
                          {isRefined ? (
                            <button
                              type="button"
                              disabled={isRunning}
                              title={isRunning ? '当前任务已有子任务执行中' : undefined}
                              onClick={() => handleStartTask(task)}
                              className={`inline-flex items-center justify-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium border transition-colors ${
                                isRunning
                                  ? 'bg-violet-500/10 text-violet-600 dark:text-violet-300 border-violet-500/20 opacity-75 cursor-not-allowed'
                                  : 'bg-violet-600/[0.09] dark:bg-violet-500/[0.16] text-violet-700 dark:text-violet-300 border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.25] hover:border-violet-500/35 cursor-pointer'
                              }`}
                            >
                              {isRunning ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <Play className="w-3 h-3" />
                              )}
                              <span>{isRunning ? '扫描中' : '启动'}</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleStartTask(task)}
                              className="inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium text-[var(--c-primary-light)] bg-[var(--c-primary-bg)] hover:bg-[var(--c-primary)] hover:text-white transition-colors cursor-pointer"
                            >
                              <Play className="w-3 h-3" />
                              <span>启动</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => openDetail(task)}
                            className="h-[26px] px-2.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                          >
                            详情
                          </button>
                          <button
                            type="button"
                            title="删除任务"
                            onClick={() => openDelete(task)}
                            className="h-[26px] px-2 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-500/10 transition-colors cursor-pointer inline-flex items-center"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {isRefined && renderPaginationBar()}
            </>
          )}
        </div>
      )}

      {/* DETAIL / CREATE / DELETE MODALS */}
      <ScanTaskModals
        edition={edition}
        detailTask={detailTask}
        onCloseDetail={() => setDetailTaskId(null)}
        activeResultSubId={activeResultSubId}
        onBackToLogs={() => setActiveResultSubId(null)}
        onStartTask={handleStartTask}
        renderTaskDetailContent={renderTaskDetailContent}
        createOpen={createOpen}
        onCloseCreate={() => setCreateOpen(false)}
        createTaskType={createTaskType}
        onCreateTaskTypeChange={(tab) => {
          setCreateTaskType(tab);
          applyCreateTypeDefaults(tab);
        }}
        createCategory={createCategory}
        onSubmitCreatedTask={handleSubmitCreatedTask}
        newTaskName={newTaskName}
        setNewTaskName={setNewTaskName}
        newTaskTarget={newTaskTarget}
        setNewTaskTarget={setNewTaskTarget}
        newTaskPorts={newTaskPorts}
        setNewTaskPorts={setNewTaskPorts}
        newTaskMode={newTaskMode}
        setNewTaskMode={setNewTaskMode}
        onCreateTask={handleCreateTask}
        deleteTarget={deleteTarget}
        onCloseDelete={() => setDeleteTarget(null)}
        onConfirmDelete={handleConfirmDelete}
      />
    </div>
  );
}
