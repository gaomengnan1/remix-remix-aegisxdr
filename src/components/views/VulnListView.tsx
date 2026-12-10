import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock3,
  Copy,
  Download,
  Flame,
  MinusCircle,
  MoreHorizontal,
  Plus,
  ScanSearch,
  Search,
  Ban,
  Bell,
  CircleCheck,
  Minus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';
import { VulnLevel } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisTextarea,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  AssetVulnEditStatus,
  useRiskDiscovery,
} from '../../context/RiskDiscoveryContext';
import {
  DeployedRuleAction,
  RiskStatus,
  VulnerabilityRecord,
} from '../../types/aegis';

type StatusFilter = 'all' | AssetVulnEditStatus;
type LevelFilter = 'all' | VulnLevel;

const STATUS_LABEL: Record<AssetVulnEditStatus, string> = {
  unfixed: '未修复',
  fixed: '已修复',
  contained: '已收敛',
  ignored: '忽略',
};

const STATUS_MENU_OPTIONS: { value: AssetVulnEditStatus; label: string }[] = [
  { value: 'unfixed', label: '未修复' },
  { value: 'contained', label: '已收敛' },
  { value: 'ignored', label: '忽略' },
  { value: 'fixed', label: '已修复' },
];

function isStatusChecked(rowStatus: RiskStatus, target: AssetVulnEditStatus): boolean {
  if (target === 'unfixed') return rowStatus === 'unfixed' || rowStatus === 'pending';
  return rowStatus === target;
}

const LEVEL_FILTER_OPTIONS: { value: LevelFilter; label: string }[] = [
  { value: 'all', label: '全部等级' },
  { value: 'key-vuln', label: '关键漏洞' },
  { value: 'urgent', label: '紧急' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
];

const ADD_LEVEL_OPTIONS: { value: VulnLevel; label: string }[] = [
  { value: 'key-vuln', label: '关键漏洞' },
  { value: 'urgent', label: '紧急' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
];

function toVulnLevel(row: VulnerabilityRecord): VulnLevel {
  if (row.severity === 'critical' && row.priority === 'urgent') return 'key-vuln';
  if (row.severity === 'critical') return 'urgent';
  return row.severity;
}

function matchesStatusFilter(status: RiskStatus, filter: StatusFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'unfixed') return status === 'unfixed' || status === 'pending';
  return status === filter;
}

function primaryPort(ports: string[]): string {
  return ports[0] || '-';
}

/**
 * 风险等级：信号强度样式
 * 5 格递增亮起，颜色随危险度递进
 */
function RiskLevelBadge({ level }: { level: VulnLevel }) {
  const map: Record<
    VulnLevel,
    {
      label: string;
      bars: number;
      text: string;
      on: string;
      off: string;
      shell: string;
    }
  > = {
    low: {
      label: '低危',
      bars: 1,
      text: 'text-slate-600 dark:text-slate-300',
      on: 'bg-slate-400 dark:bg-slate-400',
      off: 'bg-slate-200/90 dark:bg-white/[0.10]',
      shell: 'bg-slate-50/90 dark:bg-white/[0.04]',
    },
    medium: {
      label: '中危',
      bars: 2,
      text: 'text-sky-700 dark:text-sky-300',
      on: 'bg-sky-500',
      off: 'bg-sky-200/70 dark:bg-sky-500/15',
      shell: 'bg-sky-50/90 dark:bg-sky-500/[0.08]',
    },
    high: {
      label: '高危',
      bars: 3,
      text: 'text-amber-700 dark:text-amber-300',
      on: 'bg-amber-500',
      off: 'bg-amber-200/70 dark:bg-amber-500/15',
      shell: 'bg-amber-50/90 dark:bg-amber-500/[0.08]',
    },
    urgent: {
      label: '紧急',
      bars: 4,
      text: 'text-orange-700 dark:text-orange-300',
      on: 'bg-orange-500',
      off: 'bg-orange-200/70 dark:bg-orange-500/15',
      shell: 'bg-orange-50/90 dark:bg-orange-500/[0.08]',
    },
    'key-vuln': {
      label: '关键漏洞',
      bars: 5,
      text: 'text-rose-700 dark:text-rose-300',
      on: 'bg-rose-500',
      off: 'bg-rose-200/70 dark:bg-rose-500/15',
      shell: 'bg-rose-50/90 dark:bg-rose-500/[0.08]',
    },
  };
  const cfg = map[level];
  const heights = [6, 8, 10, 12, 14];

  return (
    <span
      className={`inline-flex items-center gap-1.5 h-[22px] pl-1.5 pr-2 rounded-md whitespace-nowrap ${cfg.shell}`}
      title={cfg.label}
    >
      <span className="inline-flex items-end gap-[2px] h-[14px]" aria-hidden>
        {heights.map((h, idx) => {
          const lit = idx < cfg.bars;
          return (
            <span
              key={idx}
              className={`w-[3px] rounded-[1px] transition-colors ${lit ? cfg.on : cfg.off} ${
                lit && level === 'key-vuln'
                  ? 'shadow-[0_0_5px_rgba(244,63,94,0.45)]'
                  : lit && level === 'urgent'
                    ? 'shadow-[0_0_5px_rgba(249,115,22,0.35)]'
                    : ''
              }`}
              style={{ height: h }}
            />
          );
        })}
      </span>
      <span className={`text-[11px] font-semibold tracking-tight leading-none ${cfg.text}`}>
        {cfg.label}
      </span>
    </span>
  );
}

/**
 * 风险状态：线框胶囊 + 语义图标
 * 与等级「色块」形成对比：状态偏流程、轻量可读
 */
function RiskStatusBadge({ status }: { status: RiskStatus }) {
  const map: Record<
    RiskStatus,
    {
      label: string;
      icon: React.ComponentType<{ className?: string }>;
      shell: string;
      iconCls: string;
    }
  > = {
    unfixed: {
      label: '未修复',
      icon: XCircle,
      shell:
        'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
      iconCls: 'text-rose-500 dark:text-rose-400',
    },
    pending: {
      label: '待验证',
      icon: Clock3,
      shell:
        'bg-white text-amber-700 ring-1 ring-inset ring-amber-200/90 dark:bg-transparent dark:text-amber-300 dark:ring-amber-500/35',
      iconCls: 'text-amber-500 dark:text-amber-400',
    },
    fixed: {
      label: '已修复',
      icon: CheckCircle2,
      shell:
        'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
      iconCls: 'text-emerald-500 dark:text-emerald-400',
    },
    contained: {
      label: '已收敛',
      icon: ShieldCheck,
      shell:
        'bg-white text-teal-700 ring-1 ring-inset ring-teal-200/90 dark:bg-transparent dark:text-teal-300 dark:ring-teal-500/35',
      iconCls: 'text-teal-500 dark:text-teal-400',
    },
    ignored: {
      label: '已忽略',
      icon: MinusCircle,
      shell:
        'bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15',
      iconCls: 'text-slate-400 dark:text-slate-500',
    },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-full whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className={`w-3 h-3 shrink-0 ${cfg.iconCls}`} />
      <span className="text-[11px] font-medium tracking-tight leading-none">{cfg.label}</span>
    </span>
  );
}

const DEPLOYED_RULE_ACTION_META: Record<
  DeployedRuleAction,
  {
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    shell: string;
  }
> = {
  ALERT: {
    label: '告警',
    icon: Bell,
    shell:
      'bg-[#FFF7E6] text-[#D46B08] border-[#FFD591]/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-400/25',
  },
  BLOCK: {
    label: '阻断',
    icon: Ban,
    shell:
      'bg-[#FFF1F0] text-[#CF1322] border-[#FFA39E]/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-400/25',
  },
  PASS: {
    label: '允许',
    icon: CircleCheck,
    shell:
      'bg-[#F6FFED] text-[#389E0D] border-[#B7EB8F]/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-400/25',
  },
};

/** 规则类型：空值表示未下发规则 */
function DeployedRuleActionBadge({
  action,
}: {
  action?: DeployedRuleAction | null;
}) {
  if (!action) {
    return (
      <span
        title="未下发威胁检测规则"
        className="inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap bg-slate-100/90 text-slate-500 border-slate-200/90 dark:bg-white/[0.06] dark:text-slate-400 dark:border-white/10"
      >
        <Minus className="w-3 h-3 shrink-0 opacity-70" />
        <span className="text-[12px] font-medium leading-none">未下发</span>
      </span>
    );
  }
  const cfg = DEPLOYED_RULE_ACTION_META[action];
  const Icon = cfg.icon;
  return (
    <span
      title={`规则类型：${cfg.label}`}
      className={`inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className="w-3 h-3 shrink-0" />
      <span className="text-[12px] font-medium leading-none">{cfg.label}</span>
    </span>
  );
}

function DetailField({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="px-4 py-2.5 flex items-start justify-between gap-4">
      <span className="text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap pt-0.5">
        {label}
      </span>
      <span
        className={`text-[13px] text-slate-900 dark:text-slate-100 text-right break-all ${
          mono ? 'font-mono tabular-nums' : ''
        }`}
      >
        {value}
      </span>
    </div>
  );
}

export function VulnListView() {
  const { vulnRecords, updateVulnStatus, addVulnRecord, deleteVulnRecords } = useRiskDiscovery();

  const [nameQuery, setNameQuery] = useState('');
  const [ipQuery, setIpQuery] = useState('');
  const [portQuery, setPortQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [levelFilter, setLevelFilter] = useState<LevelFilter>('all');

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectionMode, setSelectionMode] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  const [detailId, setDetailId] = useState<string | null>(null);
  const [investigateId, setInvestigateId] = useState<string | null>(null);
  const [deletingIds, setDeletingIds] = useState<string[]>([]);
  const [bulkDeleting, setBulkDeleting] = useState(false);

  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [batchStatusOpen, setBatchStatusOpen] = useState(false);
  const moreMenuRef = useRef<HTMLDivElement>(null);
  const batchStatusRef = useRef<HTMLDivElement>(null);
  const importFileRef = useRef<HTMLInputElement>(null);

  const [addOpen, setAddOpen] = useState(false);
  const [addTitle, setAddTitle] = useState('');
  const [addCve, setAddCve] = useState('');
  const [addIp, setAddIp] = useState('');
  const [addPorts, setAddPorts] = useState('');
  const [addLevel, setAddLevel] = useState<VulnLevel>('high');
  const [addSummary, setAddSummary] = useState('');
  const [addError, setAddError] = useState<string | null>(null);

  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `vuln-toast-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      {
        id,
        variant: description ? 'aurora-pill-detail' : 'aurora-pill',
        tone,
        title,
        description,
      },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  };

  useEffect(() => {
    if (!moreMenuOpen && !batchStatusOpen) return;
    const close = (e: MouseEvent) => {
      if (moreMenuRef.current?.contains(e.target as Node)) return;
      if (batchStatusRef.current?.contains(e.target as Node)) return;
      setMoreMenuOpen(false);
      setBatchStatusOpen(false);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMoreMenuOpen(false);
        setBatchStatusOpen(false);
      }
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [moreMenuOpen, batchStatusOpen]);

  const kpiStats = useMemo(() => {
    let unfixed = 0;
    let fixed = 0;
    let contained = 0;
    let ignored = 0;
    let keySignal = 0;
    let urgent = 0;
    let high = 0;

    vulnRecords.forEach((row) => {
      if (row.status === 'unfixed' || row.status === 'pending') unfixed += 1;
      else if (row.status === 'fixed') fixed += 1;
      else if (row.status === 'contained') contained += 1;
      else if (row.status === 'ignored') ignored += 1;

      const level = toVulnLevel(row);
      if (level === 'key-vuln') keySignal += 1;
      else if (level === 'urgent') urgent += 1;
      else if (level === 'high') high += 1;
    });

    return {
      total: vulnRecords.length,
      unfixed,
      fixed,
      contained,
      ignored,
      closed: fixed + contained,
      keySignal,
      urgent,
      high,
      severe: keySignal + urgent + high,
    };
  }, [vulnRecords]);

  const rows = useMemo(() => {
    const nameQ = nameQuery.trim().toLowerCase();
    const ipQ = ipQuery.trim().toLowerCase();
    const portQ = portQuery.trim().toLowerCase();

    return vulnRecords.filter((row) => {
      if (!matchesStatusFilter(row.status, statusFilter)) return false;
      if (levelFilter !== 'all' && toVulnLevel(row) !== levelFilter) return false;
      if (nameQ) {
        const blob = `${row.title} ${row.cveId}`.toLowerCase();
        if (!blob.includes(nameQ)) return false;
      }
      if (ipQ && !row.assetIp.toLowerCase().includes(ipQ)) return false;
      if (portQ && !row.ports.some((p) => p.toLowerCase().includes(portQ))) return false;
      return true;
    });
  }, [vulnRecords, nameQuery, ipQuery, portQuery, statusFilter, levelFilter]);

  const activeFilterCount =
    (nameQuery.trim() ? 1 : 0) +
    (ipQuery.trim() ? 1 : 0) +
    (portQuery.trim() ? 1 : 0) +
    (statusFilter !== 'all' ? 1 : 0) +
    (levelFilter !== 'all' ? 1 : 0);

  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedRows = rows.slice((safePage - 1) * pageSize, safePage * pageSize);

  const detailRow = useMemo(
    () => (detailId ? vulnRecords.find((r) => r.id === detailId) ?? null : null),
    [detailId, vulnRecords]
  );
  const investigateRow = useMemo(
    () => (investigateId ? vulnRecords.find((r) => r.id === investigateId) ?? null : null),
    [investigateId, vulnRecords]
  );

  const visibleIds = pagedRows.map((r) => r.id);
  const allVisibleSelected =
    visibleIds.length > 0 && visibleIds.every((id) => selectedIds.includes(id));

  const resetFilters = () => {
    setNameQuery('');
    setIpQuery('');
    setPortQuery('');
    setStatusFilter('all');
    setLevelFilter('all');
    setPage(1);
  };

  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds((prev) => prev.filter((id) => !visibleIds.includes(id)));
      return;
    }
    setSelectedIds((prev) => Array.from(new Set([...prev, ...visibleIds])));
  };

  const toggleSelectOne = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const applyStatus = (ids: string[], nextStatus: AssetVulnEditStatus) => {
    if (ids.length === 0) return;
    updateVulnStatus(ids, nextStatus);
    pushToast(
      'success',
      ids.length > 1 ? `已批量更新 ${ids.length} 条漏洞状态` : '漏洞状态已更新',
      STATUS_LABEL[nextStatus]
    );
    setSelectedIds((prev) => prev.filter((id) => !ids.includes(id)));
    setBatchStatusOpen(false);
  };

  const confirmDelete = () => {
    const ids = deletingIds.length > 0 ? deletingIds : bulkDeleting ? selectedIds : [];
    if (ids.length === 0) return;
    const removed = deleteVulnRecords(ids);
    if (detailId && ids.includes(detailId)) setDetailId(null);
    if (investigateId && ids.includes(investigateId)) setInvestigateId(null);
    setSelectedIds((prev) => prev.filter((id) => !ids.includes(id)));
    setDeletingIds([]);
    setBulkDeleting(false);
    setSelectionMode(false);
    pushToast(
      'success',
      removed > 1 ? `已删除 ${removed} 条漏洞` : '漏洞已删除',
      '选中记录已从漏洞列表移除。'
    );
  };

  const handleExport = () => {
    const payload = rows.map((r) => ({
      title: r.title,
      cveId: r.cveId,
      assetIp: r.assetIp,
      ports: r.ports,
      severity: r.severity,
      level: toVulnLevel(r),
      status: r.status,
      discoveredAt: r.discoveredAt,
      owner: r.owner,
      summary: r.summary,
    }));
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vuln-list-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
    pushToast('success', `已导出 ${rows.length} 条漏洞`, '当前筛选结果已下载为 JSON 文件。');
  };

  const handleImportFile = (file: File | null) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result ?? '[]'));
        const list = Array.isArray(parsed) ? parsed : [];
        pushToast(
          'success',
          `已读取导入文件 ${file.name}`,
          `检测到 ${list.length} 条漏洞记录（演示环境暂写入预览，未落库）。`
        );
      } catch {
        pushToast('error', '导入失败', '文件内容不是合法 JSON，请检查后重试。');
      }
    };
    reader.onerror = () => {
      pushToast('error', '导入失败', '无法读取所选文件。');
    };
    reader.readAsText(file);
  };

  const openAddModal = () => {
    setAddTitle('');
    setAddCve('');
    setAddIp('');
    setAddPorts('');
    setAddLevel('high');
    setAddSummary('');
    setAddError(null);
    setAddOpen(true);
  };

  const submitAdd = () => {
    if (!addTitle.trim()) {
      setAddError('请填写漏洞名称');
      return;
    }
    if (!addIp.trim()) {
      setAddError('请填写资产 IP');
      return;
    }
    const port = addPorts.trim().split(/[,，\s]+/).filter(Boolean)[0];
    const record = addVulnRecord({
      title: addTitle,
      cveId: addCve,
      assetIp: addIp,
      ports: port ? [port] : [],
      severity:
        addLevel === 'key-vuln' || addLevel === 'urgent'
          ? 'critical'
          : (addLevel as 'high' | 'medium' | 'low'),
      asKeyVuln: addLevel === 'key-vuln',
      summary: addSummary,
    });
    setAddOpen(false);
    setPage(1);
    pushToast('success', '已添加漏洞', `${record.title} · ${record.assetIp}`);
  };

  const copyText = async (text: string, okTitle: string) => {
    try {
      await navigator.clipboard.writeText(text);
      pushToast('success', okTitle);
    } catch {
      pushToast('error', '复制失败', '请手动选择文本复制。');
    }
  };

  const columns: AegisTableColumn<VulnerabilityRecord>[] = useMemo(
    () => [
      {
        key: 'riskInfo',
        header: '风险信息',
        // 弹性主列：占满剩余空间；其它列定宽贴合内容
        widthClass: 'w-[40%]',
        render: (row) => (
          <div className="min-w-0 pr-3">
            <p
              title={row.title}
              className="text-[13px] font-medium text-slate-900 dark:text-slate-100 leading-5 truncate"
            >
              {row.title}
            </p>
            <p
              title={row.cveId}
              className="mt-1 font-mono text-[11px] tabular-nums text-violet-600 dark:text-violet-300/90 truncate"
            >
              {row.cveId}
            </p>
          </div>
        ),
      },
      {
        key: 'asset',
        header: '影响资产',
        widthClass: 'w-[168px] whitespace-nowrap',
        render: (row) => {
          const port = primaryPort(row.ports);
          const endpoint = port === '-' ? row.assetIp : `${row.assetIp}:${port}`;
          return (
            <div className="min-w-0">
              <p
                title={endpoint}
                className="font-mono text-[12.5px] font-semibold tabular-nums tracking-tight text-slate-900 dark:text-white"
              >
                {row.assetIp}
                {port !== '-' ? (
                  <span className="text-slate-400 dark:text-slate-500 font-medium">:{port}</span>
                ) : null}
              </p>
              <p
                title={row.assetName}
                className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[152px]"
              >
                {row.assetName}
              </p>
            </div>
          );
        },
      },
      {
        key: 'level',
        header: '风险等级',
        widthClass: 'w-[102px] whitespace-nowrap',
        render: (row) => <RiskLevelBadge level={toVulnLevel(row)} />,
      },
      {
        key: 'status',
        header: '风险状态',
        widthClass: 'w-[90px] whitespace-nowrap',
        render: (row) => <RiskStatusBadge status={row.status} />,
      },
      {
        key: 'deployedRuleAction',
        header: '规则类型',
        widthClass: 'w-[96px] whitespace-nowrap',
        render: (row) => <DeployedRuleActionBadge action={row.deployedRuleAction} />,
      },
      {
        key: 'discoveredAt',
        header: '发现时间',
        widthClass: 'w-[128px] whitespace-nowrap',
        render: (row) => (
          <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400">
            {row.discoveredAt}
          </span>
        ),
      },
    ],
    []
  );

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      {/* 页头 */}
      <div className="flex shrink-0 flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            漏洞列表
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
            资产维度漏洞清单 · 风险研判、状态流转与排查闭环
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
          {selectedIds.length > 0 ? (
            <div ref={batchStatusRef} className="relative inline-flex">
              <AegisButton
                variant={batchStatusOpen ? 'primary' : 'default'}
                size="table"
                aria-expanded={batchStatusOpen}
                onClick={() => setBatchStatusOpen((prev) => !prev)}
              >
                批量更改状态 ({selectedIds.length})
              </AegisButton>
              {batchStatusOpen ? (
                <div
                  role="menu"
                  className="absolute right-0 top-[calc(100%+6px)] z-[460] w-44 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5"
                >
                  {STATUS_MENU_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      role="menuitem"
                      onClick={() => applyStatus(selectedIds, opt.value)}
                      className="w-full flex items-center px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors"
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<Plus className="w-3.5 h-3.5" />}
            onClick={openAddModal}
          >
            添加
          </AegisButton>
          <div ref={moreMenuRef} className="relative inline-flex">
            <AegisButton
              variant={moreMenuOpen || selectionMode ? 'primary' : 'default'}
              size="table"
              aria-expanded={moreMenuOpen}
              leftIcon={<MoreHorizontal className="w-3.5 h-3.5" />}
              onClick={() => setMoreMenuOpen((prev) => !prev)}
            >
              更多
            </AegisButton>
            {moreMenuOpen ? (
              <div
                role="menu"
                className="absolute right-0 top-[calc(100%+6px)] z-[460] w-52 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] dark:shadow-[0_22px_48px_-12px_rgba(0,0,0,0.8)] p-1.5"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    if (selectedIds.length > 0) {
                      setBulkDeleting(true);
                      return;
                    }
                    setSelectionMode(true);
                    pushToast(
                      'info',
                      '已开启多选删除',
                      '请勾选列表中的漏洞后，再次点击「更多 → 删除」确认。'
                    );
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.08] dark:hover:bg-rose-500/[0.14] transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    删除{selectedIds.length > 0 ? `（${selectedIds.length}）` : '（多选）'}
                  </span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    importFileRef.current?.click();
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors"
                >
                  <Upload className="w-3.5 h-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
                  <span>导入</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    handleExport();
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors"
                >
                  <Download className="w-3.5 h-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
                  <span>导出</span>
                </button>
              </div>
            ) : null}
            <input
              ref={importFileRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(e) => {
                handleImportFile(e.target.files?.[0] ?? null);
                e.target.value = '';
              }}
            />
          </div>
        </div>
      </div>

      {/* 顶部指标概览：与资产列表统一，支持收起为摘要条 */}
      {kpiCollapsed ? (
        <section
          aria-label="漏洞列表概览收起摘要"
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
              <ShieldAlert className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>漏洞总数</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.total}
              </strong>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <button
              type="button"
              onClick={() => {
                setStatusFilter((prev) => (prev === 'unfixed' ? 'all' : 'unfixed'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'unfixed'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>待处置</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.unfixed}
              </strong>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <button
              type="button"
              onClick={() => {
                setLevelFilter((prev) => (prev === 'key-vuln' ? 'all' : 'key-vuln'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                levelFilter === 'key-vuln'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>高危信号</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.severe}
              </strong>
              <span className="text-[11px] font-mono text-rose-600/90 dark:text-rose-400/90">
                (关键 {kpiStats.keySignal})
              </span>
            </button>
            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>
            <button
              type="button"
              onClick={() => {
                setStatusFilter((prev) => (prev === 'fixed' ? 'all' : 'fixed'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'fixed'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>已闭环</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpiStats.closed}
              </strong>
            </button>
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
          aria-label="漏洞全局统计概览"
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
                <ShieldAlert className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>漏洞总数</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">全量台账</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.total}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              忽略 {kpiStats.ignored} · 待验证纳入未修复
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter((prev) => (prev === 'unfixed' ? 'all' : 'unfixed'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'unfixed' ? 'all' : 'unfixed'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'unfixed'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>待处置</span>
              </span>
              <span className="text-[11px] text-rose-500/80 dark:text-rose-400/80">未修复</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-rose-600 dark:text-rose-400 tabular-nums leading-none">
                {kpiStats.unfixed}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              占全量{' '}
              {kpiStats.total > 0 ? Math.round((kpiStats.unfixed / kpiStats.total) * 100) : 0}%
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setLevelFilter((prev) => (prev === 'key-vuln' ? 'all' : 'key-vuln'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setLevelFilter((prev) => (prev === 'key-vuln' ? 'all' : 'key-vuln'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              levelFilter === 'key-vuln'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>高危信号</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">关键+紧急+高危</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.severe}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-rose-600 dark:text-rose-400 font-medium">
                关键 {kpiStats.keySignal}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span>紧急 {kpiStats.urgent}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span>高危 {kpiStats.high}</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter((prev) => (prev === 'fixed' ? 'all' : 'fixed'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'fixed' ? 'all' : 'fixed'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'fixed'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>已闭环</span>
              </span>
              <span className="text-[11px] text-emerald-600/80 dark:text-emerald-400/80">
                修复+收敛
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpiStats.closed}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>已修复 {kpiStats.fixed}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span>已收敛 {kpiStats.contained}</span>
            </div>
          </div>
        </section>
      )}

      {/* 筛选工具栏：固定合适宽度，避免筛选项被拉伸成大空白 */}
      <div className="shrink-0 rounded-2xl backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-[#161F33]/80 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] overflow-hidden">
        <div className="px-4 py-2.5 flex flex-wrap items-center gap-2.5">
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-2.5 gap-y-1 mr-auto">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              漏洞台账
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
              共 {rows.length} 条
              {selectedIds.length > 0 ? ` · 已选 ${selectedIds.length}` : ''}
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
              placeholder="风险名称 / CVE"
              value={nameQuery}
              onChange={(e) => {
                setNameQuery(e.target.value);
                setPage(1);
              }}
              onClear={() => {
                setNameQuery('');
                setPage(1);
              }}
            />
          </div>
          <div className="w-[140px] max-w-full">
            <AegisInput
              placeholder="资产 IP"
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
          <div className="w-[96px] max-w-full">
            <AegisInput
              placeholder="端口"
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
          <div className="w-[120px] max-w-full">
            <AegisSelect
              variant="standard"
              value={levelFilter}
              onChange={(v) => {
                setLevelFilter(v as LevelFilter);
                setPage(1);
              }}
              options={LEVEL_FILTER_OPTIONS}
            />
          </div>
          <div className="w-[120px] max-w-full">
            <AegisSelect
              variant="standard"
              value={statusFilter}
              onChange={(v) => {
                setStatusFilter(v as StatusFilter);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部状态' },
                { value: 'unfixed', label: '未修复' },
                { value: 'fixed', label: '已修复' },
                { value: 'contained', label: '已收敛' },
                { value: 'ignored', label: '已忽略' },
              ]}
            />
          </div>
        </div>
      </div>

      {/* 列表：占满剩余高度，窄屏横向滚动，宽屏百分比自适应 */}
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col gap-3">
        {rows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="未匹配到漏洞"
              description="可调整风险名称、资产 IP、等级、状态或端口筛选后重试。"
              actionLabel={activeFilterCount > 0 ? '重置全部筛选' : undefined}
              onAction={activeFilterCount > 0 ? resetFilters : undefined}
            />
          </div>
        ) : (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
            <AegisTable
              variant="glass"
              rowLines={2}
              compact
              fillHeight
              className="min-w-0"
              tableClassName="w-full min-w-[1080px]"
              selectable
              selectedKeys={selectedIds}
              onToggleRow={toggleSelectOne}
              onToggleAll={toggleSelectAllVisible}
              rowKey={(r) => r.id}
              data={pagedRows}
              emptyText="暂无匹配的漏洞记录"
              columns={columns}
              onRowClick={(row) => setDetailId(row.id)}
              activeRowKey={detailId}
              rowActions={[
                {
                  id: 'detail',
                  label: '详情',
                  tone: 'primary',
                  onClick: (row) => setDetailId(row.id),
                },
                {
                  id: 'investigate',
                  label: '漏洞排查',
                  onClick: (row) => setInvestigateId(row.id),
                },
                {
                  id: 'status',
                  label: '更改状态',
                  children: (row) =>
                    STATUS_MENU_OPTIONS.map((opt) => ({
                      id: opt.value,
                      label: opt.label,
                      checked: isStatusChecked(row.status, opt.value),
                      onClick: () => applyStatus([row.id], opt.value),
                    })),
                },
                {
                  id: 'delete',
                  label: '删除',
                  tone: 'danger',
                  icon: <Trash2 className="w-3.5 h-3.5" />,
                  onClick: (row) => setDeletingIds([row.id]),
                },
              ]}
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

      {/* 详情抽屉 */}
      <AegisDrawer
        open={Boolean(detailRow)}
        onClose={() => setDetailId(null)}
        size="md"
        title={detailRow?.title ?? '漏洞详情'}
        subtitle={
          detailRow
            ? `${detailRow.cveId} · ${detailRow.assetIp} · ${detailRow.discoveredAt}`
            : undefined
        }
        footerLeft={
          detailRow ? (
            <AegisButton
              variant="danger"
              size="table"
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={() => setDeletingIds([detailRow.id])}
            >
              删除
            </AegisButton>
          ) : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setDetailId(null)}>
              关闭
            </AegisButton>
            {detailRow ? (
              <AegisButton
                variant="primary"
                leftIcon={<ScanSearch className="w-3.5 h-3.5" />}
                onClick={() => {
                  setInvestigateId(detailRow.id);
                  setDetailId(null);
                }}
              >
                漏洞排查
              </AegisButton>
            ) : null}
          </>
        }
      >
        {detailRow ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <RiskLevelBadge level={toVulnLevel(detailRow)} />
              <RiskStatusBadge status={detailRow.status} />
              <DeployedRuleActionBadge action={detailRow.deployedRuleAction} />
              <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                CVSS {detailRow.cvss.toFixed(1)}
              </span>
            </div>

            <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.03] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              <DetailField label="漏洞名称" value={detailRow.title} />
              <DetailField label="CVE" value={detailRow.cveId} mono />
              <DetailField
                label="影响资产"
                value={`${detailRow.assetIp}:${primaryPort(detailRow.ports)}`}
                mono
              />
              <DetailField label="资产名称" value={detailRow.assetName} />
              <DetailField label="发现时间" value={detailRow.discoveredAt} mono />
              <DetailField
                label="规则类型"
                value={<DeployedRuleActionBadge action={detailRow.deployedRuleAction} />}
              />
              <DetailField label="影响组件" value={detailRow.affectedPackage} />
              <DetailField label="修复版本" value={detailRow.fixedVersion} />
              <DetailField label="责任人" value={detailRow.owner} />
              <DetailField label="业务单元" value={detailRow.businessUnit} />
            </div>

            <div>
              <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white mb-2">
                漏洞摘要
              </h3>
              <p className="text-[13px] leading-relaxed text-slate-600 dark:text-slate-300">
                {detailRow.summary}
              </p>
            </div>

            {detailRow.timeline.length > 0 ? (
              <div>
                <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white mb-2">
                  处置记录
                </h3>
                <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                  {detailRow.timeline.slice(0, 6).map((event) => (
                    <div key={event.id} className="px-4 py-3">
                      <div className="flex items-center justify-between gap-3">
                        <p className="text-[13px] text-slate-900 dark:text-slate-100">
                          {event.action}
                        </p>
                        <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {event.timestamp}
                        </span>
                      </div>
                      <p className="mt-1 text-[12px] text-slate-500 dark:text-slate-400">
                        {event.actor} · {event.role}
                      </p>
                      {event.detail ? (
                        <p className="mt-1 text-[12px] text-slate-600 dark:text-slate-300">
                          {event.detail}
                        </p>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </AegisDrawer>

      {/* 漏洞排查抽屉 */}
      <AegisDrawer
        open={Boolean(investigateRow)}
        onClose={() => setInvestigateId(null)}
        size="md"
        title="漏洞排查"
        subtitle={
          investigateRow
            ? `${investigateRow.cveId} · ${investigateRow.assetIp}:${investigateRow.ports[0] ?? '-'}`
            : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setInvestigateId(null)}>
              关闭
            </AegisButton>
            {investigateRow ? (
              <div className="flex flex-wrap items-center gap-1.5">
                {STATUS_MENU_OPTIONS.map((opt) => {
                  const active = isStatusChecked(investigateRow.status, opt.value);
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => applyStatus([investigateRow.id], opt.value)}
                      className={`h-8 px-2.5 rounded-lg text-[12px] font-medium transition-colors ${
                        active
                          ? 'bg-violet-600 text-white'
                          : 'bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-white/[0.06] dark:text-slate-200 dark:hover:bg-white/[0.1]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            ) : null}
          </>
        }
      >
        {investigateRow ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <RiskLevelBadge level={toVulnLevel(investigateRow)} />
              <RiskStatusBadge status={investigateRow.status} />
            </div>

            <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.03] p-4 space-y-3">
              <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white">
                排查要点
              </h3>
              <p className="text-[13px] leading-relaxed text-slate-600 dark:text-slate-300">
                {investigateRow.summary}
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-[12.5px]">
                <div>
                  <p className="text-slate-500 dark:text-slate-400 mb-1">影响组件</p>
                  <p className="font-mono text-slate-800 dark:text-slate-200">
                    {investigateRow.affectedPackage}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 dark:text-slate-400 mb-1">建议修复版本</p>
                  <p className="font-mono text-slate-800 dark:text-slate-200">
                    {investigateRow.fixedVersion}
                  </p>
                </div>
                <div>
                  <p className="text-slate-500 dark:text-slate-400 mb-1">暴露面</p>
                  <p className="text-slate-800 dark:text-slate-200">{investigateRow.exposure}</p>
                </div>
                <div>
                  <p className="text-slate-500 dark:text-slate-400 mb-1">责任人</p>
                  <p className="text-slate-800 dark:text-slate-200">{investigateRow.owner}</p>
                </div>
              </div>
            </section>

            <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03] p-4 space-y-3">
              <div className="flex items-center justify-between gap-3">
                <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white">
                  排查 / 修复指令
                </h3>
                <AegisButton
                  variant="ghost"
                  size="table"
                  leftIcon={<Copy className="w-3.5 h-3.5" />}
                  onClick={() =>
                    copyText(investigateRow.remediationCmd, '排查指令已复制')
                  }
                >
                  复制
                </AegisButton>
              </div>
              <pre className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#0F172A] px-3 py-2.5 text-[12px] font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
                {investigateRow.remediationCmd}
              </pre>
            </section>

            <section className="space-y-2">
              <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white">
                建议排查步骤
              </h3>
              <ol className="space-y-2 text-[13px] text-slate-600 dark:text-slate-300 list-decimal list-inside">
                <li>
                  确认资产 {investigateRow.assetIp}:{primaryPort(investigateRow.ports)}{' '}
                  仍对外开放。
                </li>
                <li>
                  核对组件版本是否命中 {investigateRow.affectedPackage}，对照{' '}
                  {investigateRow.cveId}。
                </li>
                <li>按修复指令完成升级或策略收敛，并复测验证。</li>
                <li>验证通过后将状态更新为「已修复」或「已收敛」。</li>
              </ol>
            </section>
          </div>
        ) : null}
      </AegisDrawer>

      {/* 添加漏洞 */}
      <AegisModal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        size="standard"
        title="添加漏洞"
        subtitle="录入风险信息与影响资产，写入漏洞台账"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setAddOpen(false)}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={submitAdd}>
              确认添加
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3.5">
          <AegisInput
            label="漏洞名称"
            required
            placeholder="例如：OpenSSH 远程代码执行"
            value={addTitle}
            onChange={(e) => {
              setAddTitle(e.target.value);
              setAddError(null);
            }}
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <AegisInput
              label="CVE 编号"
              placeholder="CVE-2026-xxxxx"
              value={addCve}
              onChange={(e) => setAddCve(e.target.value)}
            />
            <AegisSelect
              label="风险等级"
              value={addLevel}
              onChange={(v) => setAddLevel(v as VulnLevel)}
              options={ADD_LEVEL_OPTIONS}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <AegisInput
              label="资产 IP"
              required
              placeholder="10.42.12.55"
              value={addIp}
              onChange={(e) => {
                setAddIp(e.target.value);
                setAddError(null);
              }}
            />
            <AegisInput
              label="端口"
              placeholder="例如：443"
              value={addPorts}
              onChange={(e) => setAddPorts(e.target.value)}
            />
          </div>
          <AegisTextarea
            label="风险摘要"
            placeholder="简要描述利用面与影响范围（可选）"
            value={addSummary}
            onChange={(e) => setAddSummary(e.target.value)}
            rows={3}
          />
          {addError ? (
            <p className="text-[12px] text-rose-600 dark:text-rose-400">{addError}</p>
          ) : null}
        </div>
      </AegisModal>

      {/* 删除确认 */}
      <AegisModal
        open={deletingIds.length > 0 || bulkDeleting}
        onClose={() => {
          setDeletingIds([]);
          setBulkDeleting(false);
        }}
        size="standard"
        title={
          bulkDeleting || deletingIds.length > 1
            ? '确认批量删除漏洞'
            : '确认删除漏洞'
        }
        subtitle={
          bulkDeleting
            ? `将删除已选的 ${selectedIds.length} 条漏洞记录，此操作不可撤销。`
            : deletingIds.length === 1
              ? vulnRecords.find((r) => r.id === deletingIds[0])?.title
              : `将删除 ${deletingIds.length} 条漏洞记录`
        }
        footer={
          <>
            <AegisButton
              variant="default"
              onClick={() => {
                setDeletingIds([]);
                setBulkDeleting(false);
              }}
            >
              取消
            </AegisButton>
            <AegisButton
              variant="danger"
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={confirmDelete}
              disabled={bulkDeleting && selectedIds.length === 0}
            >
              确认删除
            </AegisButton>
          </>
        }
      >
        <p className="text-[13px] leading-relaxed text-slate-600 dark:text-slate-300">
          删除后将从漏洞列表与关联资产漏洞台账中移除，处置记录不再可检索。请确认已完成归档或误报核销。
        </p>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
