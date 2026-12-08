import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  Copy,
  Loader2,
  Play,
  Plus,
  RefreshCw,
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
  externalTasks?: ScanTaskRecord[];
  onTasksChange?: React.Dispatch<React.SetStateAction<ScanTaskRecord[]>>;
  initialTab?: ScanTabType;
}

export function ScanTaskWorkspace({
  edition = 'classic',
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

  // Layout variant (defaults to clean table)
  const [layout, setLayout] = useState<ScanLayoutVariant>('table');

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

  // Create form state (strictly real fields only)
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
            ? `漏洞扫描-${nowStr.replace(' ', '-')}`
            : `${cat.label}-${nowStr.replace(' ', '-')}`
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
    const initialType: ScanTabType =
      typeFilter !== 'all' ? typeFilter : 'asset';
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
    () =>
      typeFilter === 'all' ? scanTasks : scanTasks.filter((t) => t.tab === typeFilter),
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

  const hasActiveFilter = Boolean(
    keyword.trim() ||
      statusFilter !== 'all' ||
      modeFilter !== 'all' ||
      typeFilter !== 'all'
  );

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
        categoryById(t.tab).label.toLowerCase().includes(q);
      return matchStatus && matchMode && matchKw;
    });
  }, [scopedTasks, statusFilter, modeFilter, keyword, previewEmpty, isRefined]);

  const activePageSize = isRefined && layout === 'cards' ? 9 : 10;
  const totalPages = Math.max(1, Math.ceil(filteredTasks.length / activePageSize));
  const safePage = Math.min(page, totalPages);

  const pagedTasks = useMemo(
    () => filteredTasks.slice((safePage - 1) * activePageSize, safePage * activePageSize),
    [filteredTasks, safePage, activePageSize]
  );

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

  /** 点击「启动」：为该扫描任务新增一条运行中的子任务，并实时驱动进度与状态 */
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
    setScanTasks((prev) => [created, ...prev]);
    setPreviewEmpty(false);
    setSelectedTaskId(created.id);
    setTypeFilter((prev) => (prev === 'all' || prev === createTaskType ? prev : 'all'));
    setPage(1);
    setCreateOpen(false);
    pushToast({
      tone: 'success',
      title: `已创建${createCategory.label}：${created.name}`,
      description: '当前状态为「未启动」，点击「启动」可发起首次扫描。',
    });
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
      <span className="inline-flex items-center gap-1 rounded-lg border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/70 px-2 py-0.5 text-[11.5px] text-[var(--c-text-secondary)] whitespace-nowrap">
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
            className="text-[11px] text-[var(--c-text-muted)] hover:text-[var(--c-primary-light)] font-mono tabular-nums transition-colors cursor-pointer whitespace-nowrap"
          >
            {metaText}
          </button>
        )}
      </div>
    );
  };

  const renderFilterBar = () => {
    const statusSegments: { id: 'all' | ScanTaskStatus; label: string; count: number }[] = [
      { id: 'all', label: '全部', count: statusCounts.all },
      { id: 'running', label: '进行中', count: statusCounts.running },
      { id: 'completed', label: '已完成', count: statusCounts.completed },
      { id: 'failed', label: '失败', count: statusCounts.failed },
      { id: 'idle', label: '未启动', count: statusCounts.idle },
    ];

    return (
      <div
        className={
          isRefined
            ? 'rounded-2xl bg-white/82 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 flex flex-wrap items-center justify-between gap-2.5'
            : 'flex flex-wrap items-center justify-between gap-2.5'
        }
      >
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

  const renderCleanTable = (minWidthClass = 'min-w-[860px]') => (
    <div
      className={
        isRefined
          ? 'rounded-2xl bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-sm overflow-hidden'
          : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden'
      }
    >
      <div className="overflow-x-auto">
        <table className={`w-full text-left border-collapse ${minWidthClass}`}>
          <thead>
            <tr
              className={
                isRefined
                  ? 'border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] text-[12px] font-medium text-[var(--c-text-muted)]'
                  : 'border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]'
              }
            >
              <th className="px-4 py-3 min-w-[200px]">任务名称</th>
              <th className="px-3 py-3 w-[128px] whitespace-nowrap">任务类型</th>
              <th className="px-3 py-3 w-[184px]">扫描目标</th>
              <th className="px-3 py-3 w-[96px] text-right whitespace-nowrap">目标端口</th>
              <th className="px-3 py-3 w-[88px] whitespace-nowrap">扫描模式</th>
              <th className="px-3 py-3 w-[156px] whitespace-nowrap">状态</th>
              <th className="px-3 py-3 w-[160px] whitespace-nowrap">创建时间</th>
              <th className="px-4 py-3 w-[168px] text-right whitespace-nowrap">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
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
                    className="group hover:bg-[var(--c-bg-hover)]/65 transition-colors"
                  >
                    <td className="px-4 py-3.5 align-middle max-w-[280px]">
                      <button
                        type="button"
                        title={task.name}
                        onClick={() => openDetail(task)}
                        className="inline-flex items-center gap-1 max-w-full font-medium text-left text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer"
                      >
                        <span className="truncate">{task.name}</span>
                        <ArrowUpRight className="w-3.5 h-3.5 shrink-0 opacity-0 group-hover:opacity-70 transition-opacity" />
                      </button>
                    </td>
                    <td className="px-3 py-3.5 align-middle">{renderTaskTypeBadge(task.tab)}</td>

                    <td className="px-3 py-3.5 align-middle">
                      <div className="inline-flex items-center gap-1.5 max-w-[176px]">
                        <span
                          title={copyPayload}
                          className="font-mono text-[12.5px] text-[var(--c-text-secondary)] tabular-nums truncate"
                        >
                          {displayTarget}
                        </span>
                        <button
                          type="button"
                          title="复制扫描目标"
                          onClick={(e) => handleCopyText(copyPayload, e)}
                          className="p-1 rounded-[5px] text-[var(--c-text-muted)] opacity-0 group-hover:opacity-100 hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-all cursor-pointer shrink-0"
                        >
                          {isCopied ? (
                            <Check className="w-3 h-3 text-[var(--rs-status-fixed)]" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </td>

                    <td className="px-3 py-3.5 align-middle text-right font-mono text-[12.5px] tabular-nums text-[var(--c-text-secondary)] whitespace-nowrap">
                      {task.portCount} 个
                    </td>

                    <td className="px-3 py-3.5 align-middle whitespace-nowrap">
                      <ScheduleModeText mode={task.scheduleMode} />
                    </td>

                    <td className="px-3 py-3.5 align-middle whitespace-nowrap">
                      {renderDerivedStatusCell(task)}
                    </td>

                    <td className="px-3 py-3.5 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                      {task.createdAt}
                    </td>

                    <td className="px-4 py-3.5 align-middle text-right whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1">
                        {isRefined ? (
                          <button
                            type="button"
                            disabled={isRunning}
                            title={isRunning ? '当前任务已有子任务执行中' : undefined}
                            onClick={() => handleStartTask(task)}
                            className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium border transition-colors ${
                              isRunning
                                ? 'bg-violet-500/10 text-violet-600 dark:text-violet-300 border-violet-500/20 opacity-75 cursor-not-allowed'
                                : 'bg-violet-600/[0.09] dark:bg-violet-500/15 text-violet-700 dark:text-violet-200 border-violet-500/20 hover:bg-violet-600 hover:text-white hover:border-violet-600 cursor-pointer'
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
                          className="h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                        >
                          详情
                        </button>
                        <button
                          type="button"
                          title="删除任务"
                          onClick={() => openDelete(task)}
                          className="h-7 px-2 rounded-[var(--r-sm)] text-[var(--c-text-muted)] hover:text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]/70 transition-colors cursor-pointer inline-flex items-center"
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

      <div
        className={
          isRefined
            ? 'px-4 py-2.5 border-t border-slate-200/80 dark:border-white/[0.08]'
            : 'px-4 py-2.5 border-t border-[var(--c-border)]'
        }
      >
        <AegisPagination
          total={filteredTasks.length}
          page={safePage}
          pageSize={10}
          onPageChange={setPage}
        />
      </div>
    </div>
  );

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

  const renderViewSwitcherSlot = () => (
    <div className={`flex items-center gap-2 ${isRefined ? 'pb-2' : 'pb-1.5'}`}>
      <div
        role="group"
        aria-label="切换页面布局"
        className={
          isRefined
            ? 'inline-flex items-center p-0.5 rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-100/80 dark:bg-slate-800/80'
            : 'inline-flex items-center p-0.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/60'
        }
      >
        {LAYOUT_OPTIONS.map((opt) => {
          const Icon = opt.icon;
          const active = layout === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => {
                setLayout(opt.id);
                if (isRefined) setPage(1);
              }}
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

      {!isRefined && (
        <label className="hidden xl:inline-flex items-center gap-1.5 text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)] cursor-pointer select-none whitespace-nowrap pl-1">
          <input
            type="checkbox"
            checked={previewEmpty}
            onChange={(e) => setPreviewEmpty(e.target.checked)}
            className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer"
          />
          <span>空态预览</span>
        </label>
      )}
    </div>
  );

  const renderWorkspaceHeader = () => (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0">
        <h3 className="text-[15px] font-semibold text-[var(--c-text)]">扫描任务</h3>
        <p className="mt-0.5 text-[12px] text-[var(--c-text-muted)]">
          资产 / 漏洞 / 关键漏洞 / 弱口令统一管理，可按任务类型筛选
        </p>
      </div>
      {renderViewSwitcherSlot()}
    </div>
  );

  const cardsToRender = isRefined ? pagedTasks : filteredTasks;

  return (
    <div
      className={
        isRefined
          ? 'space-y-4'
          : 'rounded-2xl bg-white/92 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-5 shadow-sm space-y-4'
      }
    >
      {/* VIEW 1 (DEFAULT): CLEAN FLAT TABLE */}
      {layout === 'table' && (
        <div className="space-y-4">
          {renderWorkspaceHeader()}
          {renderFilterBar()}
          {renderCleanTable('min-w-[980px]')}
        </div>
      )}

      {/* VIEW 2: LEFT CATEGORY SIDEBAR + RIGHT WORKSPACE */}
      {layout === 'sidebar' && (
        <div className="space-y-3">
          <div className="flex items-center justify-end">{renderViewSwitcherSlot()}</div>
          <div className="grid grid-cols-1 lg:grid-cols-[204px_1fr] gap-4 items-start">
            <aside
              className={
                isRefined
                  ? 'rounded-2xl bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-2.5 space-y-1 shadow-sm'
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-2 space-y-1'
              }
            >
              <div className="px-2.5 py-1.5 text-[11.5px] font-semibold text-[var(--c-text-muted)]">
                扫描任务类型
              </div>
              <button
                type="button"
                onClick={() => {
                  setTypeFilter('all');
                  setPage(1);
                }}
                className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-[var(--r-md)] text-[13px] transition-colors cursor-pointer ${
                  typeFilter === 'all'
                    ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-semibold'
                    : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] font-medium'
                }`}
              >
                <span className="truncate">全部类型</span>
                <span className="font-mono text-[11.5px] tabular-nums text-[var(--c-text-muted)]">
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
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-[var(--r-md)] text-[13px] transition-colors cursor-pointer ${
                      isActive
                        ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-semibold'
                        : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] font-medium'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <Icon className="w-3.5 h-3.5 shrink-0 opacity-85" />
                      <span className="truncate">{cat.label}</span>
                    </span>
                    <span className="inline-flex items-center gap-1.5 shrink-0 font-mono text-[11.5px] tabular-nums">
                      {stats.running > 0 && (
                        <Loader2 className="w-3 h-3 animate-spin text-[var(--c-primary-light)]" />
                      )}
                      <span
                        className={
                          isActive ? 'text-[var(--c-primary-light)]' : 'text-[var(--c-text-muted)]'
                        }
                      >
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
                    ? 'rounded-2xl bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/75 dark:divide-white/[0.08] shadow-sm'
                    : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[var(--c-border-light)]'
                }
              >
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-[var(--c-text-muted)]">
                    {filteredCategory?.label ?? '全部任务'}
                  </div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-[var(--c-text)]">
                    {categoryStats.totalTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-[var(--c-text-muted)]">累计子任务</div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-[var(--c-text)]">
                    {categoryStats.totalSubTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-[var(--c-text-muted)]">进行中子任务</div>
                  <div className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums text-[var(--c-primary-light)]">
                    {categoryStats.runningSubTasks}
                  </div>
                </div>
                <div className="px-4 py-3">
                  <div className="text-[11.5px] text-[var(--c-text-muted)]">已完成子任务</div>
                  <div
                    className="mt-0.5 font-mono text-[20px] font-semibold tabular-nums"
                    style={{ color: 'var(--rs-status-fixed)' }}
                  >
                    {categoryStats.completedSubTasks}
                  </div>
                </div>
              </div>

              {renderFilterBar()}
              {renderCleanTable('min-w-[840px]')}
            </div>
          </div>
        </div>
      )}

      {/* VIEW 3: MASTER-DETAIL SPLIT VIEW */}
      {layout === 'split' && (
        <div className="space-y-4">
          {renderWorkspaceHeader()}
          {renderFilterBar()}

          <div className="grid grid-cols-1 lg:grid-cols-[336px_1fr] gap-4 items-start">
            <div
              className={
                isRefined
                  ? 'rounded-2xl bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden shadow-sm'
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden'
              }
            >
              <div
                className={
                  isRefined
                    ? 'px-3.5 py-2.5 border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] flex items-center justify-between text-[12px]'
                    : 'px-3.5 py-2.5 border-b border-[var(--c-border)] bg-[var(--c-table-head)] flex items-center justify-between text-[12px]'
                }
              >
                <span className="font-medium text-[var(--c-text-muted)]">
                  {filteredCategory?.label ?? '全部'}任务清单
                </span>
                <span className="font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                  {filteredTasks.length} 条
                </span>
              </div>

              {filteredTasks.length === 0 ? (
                renderTabEmptyState('sm', 'plain')
              ) : (
                <div className="divide-y divide-[var(--c-border-light)] max-h-[600px] overflow-y-auto">
                  {filteredTasks.map((task) => {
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
                        className={`p-3.5 transition-colors cursor-pointer ${
                          isSelected ? 'bg-[var(--c-primary-bg)]/70' : 'hover:bg-[var(--c-bg-hover)]'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div
                            title={task.name}
                            className={`text-[13px] font-medium leading-snug truncate ${
                              isSelected ? 'text-[var(--c-primary-light)]' : 'text-[var(--c-text)]'
                            }`}
                          >
                            {task.name}
                          </div>
                          <SubTaskStatusIndicator
                            status={derivedStatus}
                            progress={runningSub?.progress}
                          />
                        </div>

                        <div className="mt-1.5">{renderTaskTypeBadge(task.tab)}</div>

                        <div className="mt-2 flex flex-wrap items-center gap-2 text-[11.5px] text-[var(--c-text-muted)] font-mono tabular-nums">
                          <span className="text-[var(--c-text-secondary)]">{task.target}</span>
                          <span aria-hidden="true">·</span>
                          <span>{task.portCount} 个端口</span>
                          <span aria-hidden="true">·</span>
                          <ScheduleModeText mode={task.scheduleMode} />
                        </div>

                        <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] text-[var(--c-text-muted)] font-mono tabular-nums">
                          <span>{task.createdAt}</span>
                          <span>{task.subTasks.length} 次执行</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div
              className={
                isRefined
                  ? 'rounded-2xl bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden min-h-[480px] shadow-sm'
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden min-h-[480px]'
              }
            >
              {!selectedTask ? (
                <div className="min-h-[480px] flex items-center justify-center">
                  <AegisEmptyState
                    variant={hasActiveFilter ? 'no-results' : 'no-data'}
                    size="md"
                    title="暂无可查看的扫描任务详情"
                    description={
                      hasActiveFilter
                        ? '左侧筛选结果为空，重置筛选后可查看任务的执行时间线与扫出结果。'
                        : '当前尚无扫描任务，新建后可在此查看目标资产、目标端口与执行日志。'
                    }
                  />
                </div>
              ) : (
                <div>
                  <div className="px-5 py-4 border-b border-[var(--c-border)] flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <h2 className="text-[15px] font-semibold text-[var(--c-text)] truncate">
                        {selectedTask.name}
                      </h2>
                      <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--c-text-muted)]">
                        {renderTaskTypeBadge(selectedTask.tab)}
                        <ScheduleModeText mode={selectedTask.scheduleMode} />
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
                          <AegisButton
                            variant="primary"
                            size="sm"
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
                          </AegisButton>
                        );
                      })()}
                      <AegisButton
                        variant="outline"
                        size="sm"
                        onClick={() => openDelete(selectedTask)}
                      >
                        删除
                      </AegisButton>
                    </div>
                  </div>
                  <div>{renderTaskDetailContent(selectedTask)}</div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* VIEW 4: STRUCTURED TASK CARD GRID */}
      {layout === 'cards' && (
        <div className="space-y-4">
          {renderWorkspaceHeader()}
          {renderFilterBar()}

          {filteredTasks.length === 0 ? (
            renderTabEmptyState('md', 'dashed')
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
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
                          ? 'rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] hover:border-violet-400/55 dark:hover:border-violet-400/40 p-4 flex flex-col justify-between gap-4 transition-all shadow-sm hover:shadow-md'
                          : 'rounded-[var(--r-lg)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-card)] p-4 flex flex-col justify-between gap-4 transition-colors'
                      }
                    >
                      <div className="space-y-3">
                        <div className="flex items-start justify-between gap-2.5">
                          <button
                            type="button"
                            title={task.name}
                            onClick={() => openDetail(task)}
                            className="text-[14px] font-semibold text-left text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors leading-snug truncate cursor-pointer"
                          >
                            {task.name}
                          </button>
                          <SubTaskStatusIndicator
                            status={derivedStatus}
                            progress={runningSub?.progress}
                          />
                        </div>

                        <div>{renderTaskTypeBadge(task.tab)}</div>

                        <div className="grid grid-cols-2 gap-3 pt-1 text-[12px]">
                          <div>
                            <div className="text-[11px] text-[var(--c-text-muted)]">扫描目标</div>
                            <div className="mt-0.5 font-mono font-medium text-[var(--c-text)] tabular-nums truncate">
                              {task.target}
                            </div>
                          </div>
                          <div>
                            <div className="text-[11px] text-[var(--c-text-muted)]">
                              目标端口 / 模式
                            </div>
                            <div className="mt-0.5 flex items-center gap-2">
                              <span className="font-mono text-[var(--c-text)] tabular-nums">
                                {task.portCount} 个
                              </span>
                              <span aria-hidden="true" className="text-[var(--c-border-strong)]">
                                ·
                              </span>
                              <ScheduleModeText mode={task.scheduleMode} />
                            </div>
                          </div>
                        </div>

                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between text-[11.5px] text-[var(--c-text-muted)] font-mono tabular-nums">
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

                      <div className="pt-3 border-t border-[var(--c-border-light)] flex items-center justify-between gap-2">
                        <span className="font-mono text-[11.5px] text-[var(--c-text-muted)] tabular-nums">
                          {task.createdAt}
                        </span>
                        <div className="flex items-center gap-1">
                          {isRefined ? (
                            <button
                              type="button"
                              disabled={isRunning}
                              title={isRunning ? '当前任务已有子任务执行中' : undefined}
                              onClick={() => handleStartTask(task)}
                              className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium border transition-colors ${
                                isRunning
                                  ? 'bg-violet-500/10 text-violet-600 dark:text-violet-300 border-violet-500/20 opacity-75 cursor-not-allowed'
                                  : 'bg-violet-600/[0.09] dark:bg-violet-500/15 text-violet-700 dark:text-violet-200 border-violet-500/20 hover:bg-violet-600 hover:text-white hover:border-violet-600 cursor-pointer'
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
                            className="h-7 px-2.5 rounded-[var(--r-sm)] text-[12px] font-medium text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer"
                          >
                            详情
                          </button>
                          <button
                            type="button"
                            title="删除任务"
                            onClick={() => openDelete(task)}
                            className="h-7 px-2 rounded-[var(--r-sm)] text-[var(--c-text-muted)] hover:text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]/70 transition-colors cursor-pointer inline-flex items-center"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {isRefined && (
                <div className="rounded-2xl bg-white/82 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] px-4 py-2.5">
                  <AegisPagination
                    total={filteredTasks.length}
                    page={safePage}
                    pageSize={9}
                    onPageChange={setPage}
                  />
                </div>
              )}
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
