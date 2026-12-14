import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileImage,
  FileText,
  Flame,
  MinusCircle,
  MoreHorizontal,
  Paperclip,
  Plus,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { PageHeader, VulnLevel } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDateTimeField,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTableColumn,
  AegisTextarea,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { VulnCustomFieldType } from '../../data/vulnCustomFields';
import { VulnCustomFieldInput, VulnCustomFieldsModal } from './VulnCustomFieldsModal';
import { RiskStatus, VulnAttachment, VulnerabilityRecord } from '../../types/aegis';
import {
  ALLOWED_ATTACHMENT_ACCEPT,
  formatFileSize,
  normalizeVulnStatus,
  readVulnAttachmentFiles,
  toVulnLevel,
  VULN_PROTOCOL_OPTIONS,
  VULN_STATUS_LABEL,
  VULN_STATUS_OPTIONS,
  VULN_TYPE_PRESETS,
  VulnDetailDrawer,
  VulnLevelBadge,
  VulnStatusBadge,
  VulnStatusValue,
} from './VulnDetailDrawer';

type StatusFilter = 'all' | VulnStatusValue;
type LevelFilter = 'all' | VulnLevel;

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

const ADD_VULN_TYPE_OPTIONS = [
  { value: '', label: '请选择漏洞类型' },
  ...VULN_TYPE_PRESETS.map((t) => ({ value: t, label: t })),
];

function getCurrentLocalDateTime(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}T${pad(
    now.getHours()
  )}:${pad(now.getMinutes())}`;
}

function matchesStatusFilter(status: RiskStatus, filter: StatusFilter): boolean {
  if (filter === 'all') return true;
  return normalizeVulnStatus(status) === filter;
}

function primaryPort(ports: string[]): string {
  return ports[0] || '-';
}

export function VulnListView() {
  const {
    vulnRecords,
    intelList,
    updateVulnStatus,
    addVulnRecord,
    addVulnAttachments,
    removeVulnAttachment,
    deleteVulnRecords,
    customVulnFields,
    addCustomVulnField,
  } = useRiskDiscovery();

  const [nameQuery, setNameQuery] = useState('');
  const [ipQuery, setIpQuery] = useState('');
  const [portQuery, setPortQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [levelFilter, setLevelFilter] = useState<LevelFilter>('all');

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectionMode, setSelectionMode] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const [detailId, setDetailId] = useState<string | null>(null);
  const [investigateId, setInvestigateId] = useState<string | null>(null);
  const [deletingIds, setDeletingIds] = useState<string[]>([]);
  const [bulkDeleting, setBulkDeleting] = useState(false);

  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [batchStatusOpen, setBatchStatusOpen] = useState(false);
  const moreMenuRef = useRef<HTMLDivElement>(null);
  const batchStatusRef = useRef<HTMLDivElement>(null);
  const importFileRef = useRef<HTMLInputElement>(null);
  const addAttachmentInputRef = useRef<HTMLInputElement>(null);

  const [fieldManagerOpen, setFieldManagerOpen] = useState(false);

  // 手动添加漏洞表单状态（系统字段 + 动态自定义字段）
  const [addOpen, setAddOpen] = useState(false);
  const [addTitle, setAddTitle] = useState('');
  const [addIp, setAddIp] = useState('');
  const [addPorts, setAddPorts] = useState('');
  const [addCve, setAddCve] = useState('');
  const [addLevel, setAddLevel] = useState<VulnLevel>('high');
  const [addVulnType, setAddVulnType] = useState('');
  const [addStatus, setAddStatus] = useState<VulnStatusValue>('unfixed');
  const [addProtocol, setAddProtocol] = useState('');
  const [addDiscoveredAt, setAddDiscoveredAt] = useState('');
  const [addFixedAt, setAddFixedAt] = useState('');
  const [addSummary, setAddSummary] = useState('');
  const [addMitigation, setAddMitigation] = useState('');
  const [addAttachments, setAddAttachments] = useState<VulnAttachment[]>([]);
  const [addCustomValues, setAddCustomValues] = useState<Record<string, string>>({});
  const [addError, setAddError] = useState<string | null>(null);

  // 添加漏洞弹框内的内联快速新增自定义字段状态
  const [quickFieldOpen, setQuickFieldOpen] = useState(false);
  const [quickFieldLabel, setQuickFieldLabel] = useState('');
  const [quickFieldType, setQuickFieldType] = useState<VulnCustomFieldType>('text');
  const [quickFieldOptions, setQuickFieldOptions] = useState('');
  const [quickFieldRequired, setQuickFieldRequired] = useState(false);
  const [quickFieldError, setQuickFieldError] = useState<string | null>(null);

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
    let ignored = 0;
    let keySignal = 0;
    let urgent = 0;
    let high = 0;

    vulnRecords.forEach((row) => {
      const normalized = normalizeVulnStatus(row.status);
      if (normalized === 'unfixed') unfixed += 1;
      else if (normalized === 'fixed') fixed += 1;
      else ignored += 1;

      const level = toVulnLevel(row);
      if (level === 'key-vuln') keySignal += 1;
      else if (level === 'urgent') urgent += 1;
      else if (level === 'high') high += 1;
    });

    return {
      total: vulnRecords.length,
      unfixed,
      fixed,
      ignored,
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
        const blob = `${row.title} ${row.cveId} ${row.vulnType ?? ''}`.toLowerCase();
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

  const applyStatus = (ids: string[], nextStatus: VulnStatusValue) => {
    if (ids.length === 0) return;
    updateVulnStatus(ids, nextStatus);
    pushToast(
      'success',
      ids.length > 1 ? `已批量更新 ${ids.length} 条漏洞状态` : '漏洞状态已更新',
      VULN_STATUS_LABEL[nextStatus]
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
      protocol: r.protocol,
      vulnType: r.vulnType,
      level: toVulnLevel(r),
      status: VULN_STATUS_LABEL[normalizeVulnStatus(r.status)],
      discoveredAt: r.discoveredAt,
      fixedAt: r.fixedAt,
      tags: r.tags,
      mitigation: r.mitigation,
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
    setAddIp('');
    setAddPorts('');
    setAddCve('');
    setAddLevel('high');
    setAddVulnType('');
    setAddStatus('unfixed');
    setAddProtocol('');
    setAddDiscoveredAt(getCurrentLocalDateTime());
    setAddFixedAt('');
    setAddSummary('');
    setAddMitigation('');
    setAddAttachments([]);
    const initCustom: Record<string, string> = {};
    customVulnFields.forEach((field) => {
      initCustom[field.id] = field.defaultValue ?? '';
    });
    setAddCustomValues(initCustom);
    setQuickFieldOpen(false);
    setQuickFieldLabel('');
    setQuickFieldType('text');
    setQuickFieldOptions('');
    setQuickFieldRequired(false);
    setQuickFieldError(null);
    setAddError(null);
    setAddOpen(true);
  };

  const handleQuickCreateField = () => {
    const parsedOptions = quickFieldOptions
      .split(/[,，\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    const res = addCustomVulnField({
      label: quickFieldLabel,
      fieldType: quickFieldType,
      options:
        quickFieldType === 'select' || quickFieldType === 'tags'
          ? parsedOptions
          : undefined,
      required: quickFieldRequired,
    });
    if (!res.ok) {
      setQuickFieldError(res.error ?? '添加自定义字段失败');
      return;
    }
    const created = res.field!;
    setAddCustomValues((prev) => ({
      ...prev,
      [created.id]: created.defaultValue ?? '',
    }));
    setQuickFieldOpen(false);
    setQuickFieldLabel('');
    setQuickFieldType('text');
    setQuickFieldOptions('');
    setQuickFieldRequired(false);
    setQuickFieldError(null);
    pushToast('success', `已新增字段「${created.label}」`, '已实时追加至当前漏洞表单与漏洞详情。');
  };

  const handleAddFormFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const { accepted, rejectedNames } = await readVulnAttachmentFiles(files);
    if (accepted.length > 0) {
      setAddAttachments((prev) => [...prev, ...accepted]);
    }
    if (rejectedNames.length > 0) {
      pushToast(
        'warning',
        '部分文件格式不支持',
        `仅支持 Word(.doc/.docx)、PDF、PNG、JPG，已忽略：${rejectedNames.join('、')}`
      );
    }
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
    for (const field of customVulnFields) {
      if (field.required && !String(addCustomValues[field.id] ?? '').trim()) {
        setAddError(`请填写必填自定义字段「${field.label}」`);
        return;
      }
    }
    const parsedPorts = addPorts
      .trim()
      .split(/[,，\s]+/)
      .filter(Boolean);

    const record = addVulnRecord({
      title: addTitle,
      cveId: addCve,
      assetIp: addIp,
      ports: parsedPorts,
      severity:
        addLevel === 'key-vuln' || addLevel === 'urgent'
          ? 'critical'
          : (addLevel as 'high' | 'medium' | 'low'),
      asKeyVuln: addLevel === 'key-vuln',
      vulnType: addVulnType || undefined,
      status: addStatus,
      protocol: addProtocol || undefined,
      discoveredAt: addDiscoveredAt || undefined,
      fixedAt: addFixedAt || undefined,
      summary: addSummary,
      mitigation: addMitigation || undefined,
      attachments: addAttachments,
      customFields: addCustomValues,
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
        header: '漏洞信息',
        widthClass: 'w-[40%]',
        render: (row) => (
          <div className="min-w-0 pr-3">
            <p
              title={row.title}
              className="text-[13px] font-medium text-slate-900 dark:text-slate-100 leading-5 truncate"
            >
              {row.title}
            </p>
            <div className="mt-1 flex items-center gap-2 min-w-0">
              <span
                title={row.cveId}
                className="font-mono text-[11px] tabular-nums text-violet-600 dark:text-violet-300/90 truncate"
              >
                {row.cveId}
              </span>
              {row.vulnType ? (
                <span className="inline-flex items-center px-1.5 py-[1px] rounded text-[10.5px] font-medium bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300 shrink-0">
                  {row.vulnType}
                </span>
              ) : null}
            </div>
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
        header: '漏洞等级',
        widthClass: 'w-[102px] whitespace-nowrap',
        render: (row) => <VulnLevelBadge level={toVulnLevel(row)} />,
      },
      {
        key: 'status',
        header: '漏洞状态',
        widthClass: 'w-[96px] whitespace-nowrap',
        render: (row) => <VulnStatusBadge status={row.status} />,
      },
      {
        key: 'discoveredAt',
        header: '发现时间',
        widthClass: 'w-[136px] whitespace-nowrap',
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
      <PageHeader
        title="漏洞列表"
        count={kpiStats.total}
        subtitle="资产维度漏洞清单 · 情报研判、规则防护与修复闭环"
        actions={
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {selectedIds.length > 0 ? (
              <div ref={batchStatusRef} className="relative inline-flex">
                <AegisButton
                  variant={batchStatusOpen ? 'primary' : 'default'}
                  size="default"
                  aria-expanded={batchStatusOpen}
                  onClick={() => setBatchStatusOpen((prev) => !prev)}
                >
                  批量更改状态 ({selectedIds.length})
                </AegisButton>
                {batchStatusOpen ? (
                  <div
                    role="menu"
                    className="absolute right-0 top-[calc(100%+6px)] z-[460] w-40 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5"
                  >
                    {VULN_STATUS_OPTIONS.map((opt) => (
                      <button
                        key={opt.value}
                        type="button"
                        role="menuitem"
                        onClick={() => applyStatus(selectedIds, opt.value)}
                        className="w-full flex items-center px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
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
              size="default"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openAddModal}
            >
              添加
            </AegisButton>
            <div ref={moreMenuRef} className="relative inline-flex">
              <AegisButton
                variant={moreMenuOpen || selectionMode ? 'primary' : 'default'}
                size="default"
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
                      setFieldManagerOpen(true);
                    }}
                    className="w-full flex items-center justify-between gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2.5">
                      <SlidersHorizontal className="w-3.5 h-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
                      <span>字段管理</span>
                    </span>
                    <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
                      {customVulnFields.length}
                    </span>
                  </button>
                  <div className="my-1 border-t border-slate-200/70 dark:border-white/[0.08]" />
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
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.08] dark:hover:bg-rose-500/[0.14] transition-colors cursor-pointer"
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
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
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
                    className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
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
        }
      />

      {/* 顶部单行指标摘要条 */}
      <section
        aria-label="漏洞列表概览摘要"
        className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
          <button
            type="button"
            onClick={resetFilters}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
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
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusFilter === 'unfixed'
                ? 'text-rose-600 dark:text-rose-400 font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
            <span>未修复</span>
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
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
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
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusFilter === 'fixed'
                ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
            }`}
          >
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
            <span>已修复</span>
            <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
              {kpiStats.fixed}
            </strong>
          </button>
          <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
            |
          </span>
          <button
            type="button"
            onClick={() => {
              setStatusFilter((prev) => (prev === 'ignored' ? 'all' : 'ignored'));
              setPage(1);
            }}
            className={`inline-flex items-center gap-1.5 transition-colors cursor-pointer ${
              statusFilter === 'ignored'
                ? 'text-slate-900 dark:text-white font-semibold'
                : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            <MinusCircle className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span>忽略</span>
            <strong className="font-mono text-sm tabular-nums text-slate-700 dark:text-slate-200">
              {kpiStats.ignored}
            </strong>
          </button>
        </div>
      </section>

      {/* 筛选工具栏 */}
      <div className="shrink-0 rounded-2xl backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-[#161F33]/80 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] overflow-hidden">
        <div className="px-4 py-2.5 flex flex-wrap items-center gap-2.5">
          <div className="w-[200px] max-w-full">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="漏洞名称 / 编号"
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
                { value: 'ignored', label: '忽略' },
              ]}
            />
          </div>
          {selectedIds.length > 0 || activeFilterCount > 0 ? (
            <div className="flex items-center gap-2.5 ml-auto text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {selectedIds.length > 0 ? <span>已选 {selectedIds.length}</span> : null}
              {activeFilterCount > 0 ? (
                <>
                  <span>命中 {rows.length}/{kpiStats.total}</span>
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="font-sans text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                  >
                    重置
                  </button>
                </>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>

      {/* 列表 */}
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col gap-3">
        {rows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="未匹配到漏洞"
              description="可调整漏洞名称、资产 IP、等级、状态或端口筛选后重试。"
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
                    VULN_STATUS_OPTIONS.map((opt) => ({
                      id: opt.value,
                      label: opt.label,
                      checked: normalizeVulnStatus(row.status) === opt.value,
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

      {/* 全屏漏洞详情（对齐资产详情全屏样式） */}
      <VulnDetailDrawer
        vuln={detailRow}
        intelList={intelList}
        onClose={() => setDetailId(null)}
        onChangeStatus={(id, nextStatus) => applyStatus([id], nextStatus)}
        onInvestigate={(vuln) => {
          setInvestigateId(vuln.id);
          setDetailId(null);
        }}
        onDelete={(vuln) => setDeletingIds([vuln.id])}
        onAddAttachments={addVulnAttachments}
        onRemoveAttachment={removeVulnAttachment}
        onOpenFieldManager={() => setFieldManagerOpen(true)}
        onNotify={pushToast}
      />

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
                {VULN_STATUS_OPTIONS.map((opt) => {
                  const active = normalizeVulnStatus(investigateRow.status) === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => applyStatus([investigateRow.id], opt.value)}
                      className={`h-8 px-2.5 rounded-lg text-[12px] font-medium transition-colors cursor-pointer ${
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
              <VulnLevelBadge level={toVulnLevel(investigateRow)} />
              <VulnStatusBadge status={investigateRow.status} />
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
                  onClick={() => copyText(investigateRow.remediationCmd, '排查指令已复制')}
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
                  确认资产 {investigateRow.assetIp}:{primaryPort(investigateRow.ports)} 仍对外开放。
                </li>
                <li>
                  核对组件版本是否命中 {investigateRow.affectedPackage}，对照{' '}
                  {investigateRow.cveId}。
                </li>
                <li>按修复指令或缓解方式完成加固，并复测验证。</li>
                <li>验证通过后将漏洞状态更新为「已修复」。</li>
              </ol>
            </section>
          </div>
        ) : null}
      </AegisDrawer>

      {/* 手动添加漏洞弹窗（系统基础字段 + 动态自定义字段） */}
      <AegisModal
        open={addOpen}
        onClose={() => setAddOpen(false)}
        size="wide"
        title="添加漏洞"
        subtitle="手动录入漏洞基础属性、自定义扩展信息、缓解方式与附件材料"
        footerLeft={
          <button
            type="button"
            onClick={() => setFieldManagerOpen(true)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer"
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>字段管理（{customVulnFields.length}）</span>
          </button>
        }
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
        <div className="space-y-4">
          {/* 基本信息 */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="sm:col-span-2">
              <AegisInput
                label="漏洞名称"
                required
                placeholder="例如：OpenSSH 远程代码执行 / MySQL 弱口令风险"
                value={addTitle}
                onChange={(e) => {
                  setAddTitle(e.target.value);
                  setAddError(null);
                }}
              />
            </div>

            <AegisInput
              label="资产 IP"
              required
              placeholder="例如：10.42.12.55"
              value={addIp}
              onChange={(e) => {
                setAddIp(e.target.value);
                setAddError(null);
              }}
            />
            <div className="grid grid-cols-2 gap-2.5">
              <AegisInput
                label="端口"
                placeholder="例如：22, 443"
                value={addPorts}
                onChange={(e) => setAddPorts(e.target.value)}
              />
              <AegisSelect
                label="协议"
                value={addProtocol}
                onChange={setAddProtocol}
                options={VULN_PROTOCOL_OPTIONS}
              />
            </div>

            <AegisInput
              label="漏洞编号"
              placeholder="例如：CVE-2026-21904 / CNVD-xxxx"
              value={addCve}
              onChange={(e) => setAddCve(e.target.value)}
            />
            <AegisSelect
              label="漏洞等级"
              value={addLevel}
              onChange={(v) => setAddLevel(v as VulnLevel)}
              options={ADD_LEVEL_OPTIONS}
            />

            <AegisSelect
              label="漏洞类型"
              value={addVulnType}
              onChange={setAddVulnType}
              options={ADD_VULN_TYPE_OPTIONS}
            />
            <AegisSelect
              label="漏洞状态"
              value={addStatus}
              onChange={(v) => {
                const next = v as VulnStatusValue;
                setAddStatus(next);
                if (next === 'fixed' && !addFixedAt) {
                  setAddFixedAt(getCurrentLocalDateTime());
                } else if (next === 'unfixed') {
                  setAddFixedAt('');
                }
              }}
              options={VULN_STATUS_OPTIONS}
            />

            <AegisDateTimeField
              label="漏洞发现时间"
              value={addDiscoveredAt}
              onChange={setAddDiscoveredAt}
            />
            <AegisDateTimeField
              label="漏洞修复时间"
              value={addFixedAt}
              onChange={setAddFixedAt}
            />
          </div>

          {/* 漏洞描述 & 缓解方式 */}
          <AegisTextarea
            label="漏洞描述"
            placeholder="描述漏洞触发条件、受影响组件与潜在危害（可选）"
            value={addSummary}
            onChange={(e) => setAddSummary(e.target.value)}
            rows={3}
          />
          <AegisTextarea
            label="缓解方式"
            placeholder="填写临时缓解策略、安全组收敛或官方升级补丁方案（可选）"
            value={addMitigation}
            onChange={(e) => setAddMitigation(e.target.value)}
            rows={2}
          />

          {/* 自定义字段（与字段管理实时联动，包含漏洞标签及业务扩展字段） */}
          <section className="pt-2 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200/80 dark:border-white/[0.08]">
              <div className="flex items-baseline gap-2">
                <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                  自定义字段
                </h3>
                <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                  {customVulnFields.length} 项
                </span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setQuickFieldOpen((prev) => !prev);
                  setQuickFieldError(null);
                }}
                className="inline-flex items-center gap-1 text-xs font-medium text-violet-600 dark:text-violet-300 hover:text-violet-700 dark:hover:text-violet-200 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{quickFieldOpen ? '收起快速新增' : '快速新增字段'}</span>
              </button>
            </div>

            {quickFieldOpen && (
              <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.1] bg-slate-50/75 dark:bg-white/[0.025] p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    快速新增自定义字段（实时追加至下方表单）
                  </span>
                  <button
                    type="button"
                    onClick={() => setQuickFieldOpen(false)}
                    aria-label="关闭快速新增"
                    className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/50 dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1.4fr)_150px_132px] gap-3 items-end">
                  <AegisInput
                    label="字段名称"
                    required
                    value={quickFieldLabel}
                    onChange={(e) => {
                      setQuickFieldLabel(e.target.value);
                      setQuickFieldError(null);
                    }}
                    onClear={() => {
                      setQuickFieldLabel('');
                      setQuickFieldError(null);
                    }}
                    placeholder="例如：关联系统、误报原因"
                  />
                  <AegisSelect
                    label="字段类型"
                    variant="standard"
                    value={quickFieldType}
                    onChange={(v) => setQuickFieldType(v as VulnCustomFieldType)}
                    options={[
                      { value: 'tags', label: '多标签' },
                      { value: 'text', label: '单行文本' },
                      { value: 'textarea', label: '多行文本' },
                      { value: 'select', label: '下拉单选' },
                      { value: 'number', label: '数字' },
                      { value: 'date', label: '日期' },
                    ]}
                  />
                  <div className="space-y-1.5">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      校验规则
                    </span>
                    <div className="h-[31px] px-2.5 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 flex items-center justify-between gap-2">
                      <span className="text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                        必填
                      </span>
                      <AegisSwitch
                        size="sm"
                        checked={quickFieldRequired}
                        onChange={setQuickFieldRequired}
                      />
                    </div>
                  </div>
                </div>
                {(quickFieldType === 'select' || quickFieldType === 'tags') && (
                  <AegisInput
                    label={quickFieldType === 'tags' ? '推荐快捷标签（可选）' : '下拉可选项'}
                    required={quickFieldType === 'select'}
                    value={quickFieldOptions}
                    onChange={(e) => {
                      setQuickFieldOptions(e.target.value);
                      setQuickFieldError(null);
                    }}
                    onClear={() => {
                      setQuickFieldOptions('');
                      setQuickFieldError(null);
                    }}
                    placeholder={
                      quickFieldType === 'tags'
                        ? '多个推荐标签以逗号分隔（如：互联网暴露, 核心资产, 待复测）'
                        : '多个选项以逗号分隔（如：待复测, 复测通过, 仍存在风险）'
                    }
                  />
                )}
                {quickFieldError && (
                  <p className="text-[11.5px] text-rose-600 dark:text-rose-400">
                    {quickFieldError}
                  </p>
                )}
                <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200/75 dark:border-white/[0.08]">
                  <AegisButton
                    type="button"
                    size="table"
                    variant="default"
                    onClick={() => setQuickFieldOpen(false)}
                  >
                    取消
                  </AegisButton>
                  <AegisButton
                    type="button"
                    size="table"
                    variant="primary"
                    leftIcon={<Check className="w-3.5 h-3.5" />}
                    onClick={handleQuickCreateField}
                  >
                    添加并使用
                  </AegisButton>
                </div>
              </div>
            )}

            {customVulnFields.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.12] px-4 py-5 text-center space-y-2">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  当前暂无自定义字段
                </p>
                <button
                  type="button"
                  onClick={() => setQuickFieldOpen(true)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>新增第一个自定义字段</span>
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 items-start">
                {customVulnFields.map((field) => {
                  const val = addCustomValues[field.id] ?? '';
                  const isWide = field.fieldType === 'textarea' || field.fieldType === 'tags';
                  return (
                    <div
                      key={field.id}
                      className={`flex flex-col gap-1.5 ${isWide ? 'sm:col-span-2' : ''}`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          {field.label}
                          {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                        </span>
                        {field.description && (
                          <span
                            title={field.description}
                            className="text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[200px]"
                          >
                            {field.description}
                          </span>
                        )}
                      </div>
                      <VulnCustomFieldInput
                        field={field}
                        value={val}
                        onChange={(nextVal) => {
                          setAddCustomValues((prev) => ({ ...prev, [field.id]: nextVal }));
                          setAddError(null);
                        }}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* 上传附件（支持 Word / PDF / PNG / JPG） */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label className="block text-[12px] font-medium text-slate-700 dark:text-slate-300">
                上传附件
              </label>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                支持 Word（.doc/.docx）、PDF、PNG、JPG
              </span>
            </div>
            <div
              onClick={() => addAttachmentInputRef.current?.click()}
              className="rounded-xl border border-dashed border-slate-300/90 dark:border-white/[0.14] hover:border-violet-400 dark:hover:border-violet-400/60 bg-slate-50/70 dark:bg-white/[0.02] px-4 py-3.5 flex items-center justify-between gap-3 cursor-pointer transition-colors"
            >
              <div className="flex items-center gap-2.5 text-xs text-slate-600 dark:text-slate-300">
                <Paperclip className="w-4 h-4 text-violet-500 shrink-0" />
                <span>点击选择复现截图、扫描报告或整改证明文件</span>
              </div>
              <span className="text-[12px] font-medium text-violet-600 dark:text-violet-300 shrink-0">
                选择文件
              </span>
            </div>
            <input
              ref={addAttachmentInputRef}
              type="file"
              multiple
              accept={ALLOWED_ATTACHMENT_ACCEPT}
              className="hidden"
              onChange={(e) => {
                void handleAddFormFiles(e.target.files);
                e.target.value = '';
              }}
            />

            {addAttachments.length > 0 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-0.5">
                {addAttachments.map((att) => {
                  const isImage = ['png', 'jpg', 'jpeg'].includes(att.ext.toLowerCase());
                  return (
                    <div
                      key={att.id}
                      className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-white/[0.04] px-3 py-2 flex items-center justify-between gap-2.5"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {isImage && att.dataUrl ? (
                          <img
                            src={att.dataUrl}
                            alt={att.name}
                            className="w-7 h-7 rounded-md object-cover shrink-0 border border-slate-200 dark:border-white/10"
                          />
                        ) : isImage ? (
                          <FileImage className="w-4 h-4 text-violet-500 shrink-0" />
                        ) : (
                          <FileText className="w-4 h-4 text-violet-500 shrink-0" />
                        )}
                        <div className="min-w-0">
                          <p
                            title={att.name}
                            className="text-[12px] font-medium text-slate-800 dark:text-slate-100 truncate"
                          >
                            {att.name}
                          </p>
                          <p className="text-[10.5px] font-mono text-slate-400">
                            {att.ext.toUpperCase()} · {formatFileSize(att.size)}
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          setAddAttachments((prev) => prev.filter((item) => item.id !== att.id))
                        }
                        className="w-6 h-6 rounded-md inline-flex items-center justify-center text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-500/15 cursor-pointer shrink-0"
                        aria-label={`移除附件 ${att.name}`}
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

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

      {/* 漏洞字段管理弹窗（自定义字段可增删改，系统自带字段只读锁定） */}
      <VulnCustomFieldsModal
        open={fieldManagerOpen}
        onClose={() => setFieldManagerOpen(false)}
        vulnRecords={vulnRecords}
        onNotify={pushToast}
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
