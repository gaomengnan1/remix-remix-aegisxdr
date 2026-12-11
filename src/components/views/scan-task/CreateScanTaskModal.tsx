import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Loader2,
  Lock,
  Plus,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { useRiskDiscovery } from '../../../context/RiskDiscoveryContext';
import {
  ASSET_HOST_DISCOVERY_OPTIONS,
  ASSET_PORT_TEMPLATES,
  CRITICAL_VULN_PORT_TEMPLATES,
  enrichAssetForVulnFilter,
  isValidSubnetCidr,
  parseVulnCustomTargets,
  VULN_ASSET_LEVEL_OPTIONS,
  VULN_HOST_PROBE_METHODS,
  VULN_PARAM_TEMPLATES,
  VULN_PORT_SCAN_METHODS,
  VULN_PORT_TEMPLATES,
  VULN_SCAN_ENGINE,
  VulnAssetLevel,
  WEAKPASS_BUILTIN_DICTIONARY,
  WEAKPASS_PORT_TEMPLATES,
} from '../../../data/scanTaskPresets';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisModal } from '../../ui';
import { formatDateTime, SCAN_CATEGORIES, ScanCategoryMeta } from './scanTaskMeta';

type PeriodicCycle = 'daily' | 'weekly' | 'monthly';
type ScanTargetType = 'subnet' | 'asset' | 'custom';

const WEEKDAY_OPTIONS = [
  { value: '1', label: '每周一' },
  { value: '2', label: '每周二' },
  { value: '3', label: '每周三' },
  { value: '4', label: '每周四' },
  { value: '5', label: '每周五' },
  { value: '6', label: '每周六' },
  { value: '0', label: '每周日' },
];

function getDefaultScheduledDateTime(): string {
  const d = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T02:00:00`;
}

function buildScheduleSummary(
  mode: ScanScheduleMode,
  periodicCycle: PeriodicCycle,
  periodicWeekday: string,
  periodicMonthDay: string,
  periodicTime: string,
  scheduledAt: string
): string | undefined {
  if (mode === 'manual') return undefined;
  const timeText = periodicTime.length === 5 ? `${periodicTime}:00` : periodicTime || '02:00:00';
  if (mode === 'periodic') {
    if (periodicCycle === 'daily') return `每天 ${timeText}`;
    if (periodicCycle === 'weekly') {
      const wLabel = WEEKDAY_OPTIONS.find((w) => w.value === periodicWeekday)?.label ?? '每周一';
      return `${wLabel} ${timeText}`;
    }
    return `每月 ${periodicMonthDay} 日 ${timeText}`;
  }
  const formatted = scheduledAt ? scheduledAt.replace('T', ' ') : '未设置时间';
  return `定时 ${formatted.length === 16 ? `${formatted}:00` : formatted}`;
}

export interface CreateScanTaskModalProps {
  open: boolean;
  onClose: () => void;
  createTaskType: ScanTabType;
  onCreateTaskTypeChange: (tab: ScanTabType) => void;
  createCategory: ScanCategoryMeta;
  onSubmitCreatedTask?: (task: ScanTaskRecord, startImmediately: boolean) => void;
}

function useFloatingMenuPosition(
  open: boolean,
  triggerRef: React.RefObject<HTMLElement | null>,
  estHeight = 230
) {
  const [pos, setPos] = useState<{
    top: number;
    left: number;
    width: number;
    openUp: boolean;
  }>({ top: 0, left: 0, width: 220, openUp: false });

  useEffect(() => {
    if (!open) return;
    const update = () => {
      const el = triggerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const spaceBelow = window.innerHeight - rect.bottom;
      const openUp = spaceBelow < estHeight && rect.top > estHeight;
      setPos({
        top: openUp ? rect.top - 6 : rect.bottom + 6,
        left: Math.max(8, Math.min(rect.left, window.innerWidth - rect.width - 8)),
        width: rect.width,
        openUp,
      });
    };
    update();
    window.addEventListener('resize', update);
    window.addEventListener('scroll', update, true);
    return () => {
      window.removeEventListener('resize', update);
      window.removeEventListener('scroll', update, true);
    };
  }, [open, triggerRef, estHeight]);

  return pos;
}

/** 懒加载下拉筛选器（部门 / 负责人 / Tag） */
function LazyFilterDropdown({
  label,
  placeholder,
  value,
  options,
  onChange,
}: {
  label: string;
  placeholder: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuPos = useFloatingMenuPosition(open, triggerRef, 200);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current &&
        !triggerRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [open]);

  const handleToggle = () => {
    const nextOpen = !open;
    setOpen(nextOpen);
    if (nextOpen && !loaded) {
      setLoading(true);
      window.setTimeout(() => {
        setLoading(false);
        setLoaded(true);
      }, 160);
    }
  };

  return (
    <div className="relative">
      <button
        ref={triggerRef}
        type="button"
        onClick={handleToggle}
        className={`w-full h-9 px-2.5 rounded-xl border text-[12px] flex items-center justify-between gap-1.5 transition-colors cursor-pointer ${
          value
            ? 'border-violet-400/70 bg-violet-50/70 dark:bg-violet-500/12 text-violet-700 dark:text-violet-200'
            : 'border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-slate-600 dark:text-slate-300 hover:border-slate-300'
        }`}
      >
        <span className="truncate">{value || placeholder}</span>
        <ChevronDown
          className={`w-3.5 h-3.5 shrink-0 text-slate-400 transition-transform ${
            open ? 'rotate-180' : ''
          }`}
        />
      </button>

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={menuRef}
            style={{
              position: 'fixed',
              top: menuPos.top,
              left: menuPos.left,
              width: Math.max(menuPos.width, 168),
              transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
            }}
            className="z-[1150] rounded-xl border border-slate-200/90 dark:border-white/[0.12] bg-white dark:bg-[#172136] shadow-xl py-1 max-h-48 overflow-y-auto"
          >
            {loading ? (
              <div className="px-3 py-3 flex items-center justify-center gap-1.5 text-[11.5px] text-slate-400">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-violet-500" />
                <span>拉取{label}选项中...</span>
              </div>
            ) : options.length === 0 ? (
              <div className="px-3 py-2 text-[11.5px] text-slate-400">暂无可选{label}</div>
            ) : (
              <>
                {value && (
                  <button
                    type="button"
                    onClick={() => {
                      onChange('');
                      setOpen(false);
                    }}
                    className="w-full px-3 py-1.5 text-left text-[11.5px] text-slate-400 hover:bg-slate-50 dark:hover:bg-white/[0.05] cursor-pointer"
                  >
                    全部{label}
                  </button>
                )}
                {options.map((opt) => {
                  const active = value === opt;
                  return (
                    <button
                      key={opt}
                      type="button"
                      onClick={() => {
                        onChange(opt);
                        setOpen(false);
                      }}
                      className={`w-full px-3 py-1.5 text-left text-[12px] flex items-center justify-between hover:bg-violet-50/70 dark:hover:bg-violet-500/15 cursor-pointer ${
                        active
                          ? 'text-violet-700 dark:text-violet-300 font-semibold bg-violet-50/50 dark:bg-violet-500/10'
                          : 'text-slate-700 dark:text-slate-200'
                      }`}
                    >
                      <span className="truncate">{opt}</span>
                      {active && <Check className="w-3.5 h-3.5 shrink-0" />}
                    </button>
                  );
                })}
              </>
            )}
          </div>,
          document.body
        )}
    </div>
  );
}

interface MultiDropdownItem {
  value: string;
  label: string;
  subLabel?: string;
  badge?: string;
}

/** 紧凑下拉多选控件（Portal 渲染，避免被弹窗滚动容器裁剪） */
function CompactMultiSelectDropdown({
  placeholder,
  items,
  selectedValues,
  onChange,
  searchable = true,
  searchPlaceholder = '搜索选项...',
  emptyText = '暂无可选项',
}: {
  placeholder: string;
  items: MultiDropdownItem[];
  selectedValues: string[];
  onChange: (next: string[]) => void;
  searchable?: boolean;
  searchPlaceholder?: string;
  emptyText?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuPos = useFloatingMenuPosition(open, triggerRef, 250);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current &&
        !triggerRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, [open]);

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        (i.subLabel ?? '').toLowerCase().includes(q) ||
        (i.badge ?? '').toLowerCase().includes(q)
    );
  }, [items, query]);

  const selectedLabels = useMemo(
    () =>
      selectedValues.map(
        (val) => items.find((i) => i.value === val)?.label ?? val
      ),
    [selectedValues, items]
  );

  const allFilteredSelected =
    filteredItems.length > 0 &&
    filteredItems.every((i) => selectedValues.includes(i.value));

  return (
    <div className="relative">
      <div className="flex items-center gap-1.5">
        <button
          ref={triggerRef}
          type="button"
          onClick={() => setOpen((v) => !v)}
          className={`flex-1 h-9 px-3 rounded-xl border text-[12.5px] flex items-center justify-between gap-2 transition-colors cursor-pointer ${
            open
              ? 'border-violet-500 bg-white dark:bg-slate-950/90'
              : 'border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 hover:border-slate-300'
          }`}
        >
          <span
            className={`truncate text-left ${
              selectedValues.length > 0
                ? 'text-slate-900 dark:text-white'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            {selectedValues.length === 0
              ? placeholder
              : selectedValues.length === 1
                ? selectedLabels[0]
                : `已选 ${selectedValues.length} 项：${selectedLabels[0]} 等`}
          </span>
          <div className="flex items-center gap-1.5 shrink-0">
            {selectedValues.length > 0 && (
              <span className="px-1.5 py-0.5 rounded-md bg-violet-500/12 text-violet-700 dark:text-violet-300 font-mono text-[11px] font-semibold">
                {selectedValues.length}
              </span>
            )}
            <ChevronDown
              className={`w-3.5 h-3.5 text-slate-400 transition-transform ${
                open ? 'rotate-180' : ''
              }`}
            />
          </div>
        </button>

        {selectedValues.length > 0 && (
          <button
            type="button"
            title="清空已选项"
            onClick={() => onChange([])}
            className="h-9 w-9 shrink-0 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-white cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {open &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={menuRef}
            style={{
              position: 'fixed',
              top: menuPos.top,
              left: menuPos.left,
              width: Math.max(menuPos.width, 260),
              transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
            }}
            className="z-[1150] rounded-xl border border-slate-200/90 dark:border-white/[0.12] bg-white dark:bg-[#172136] shadow-2xl overflow-hidden"
          >
            {searchable && (
              <div className="p-2 border-b border-slate-200/75 dark:border-white/[0.08] flex items-center gap-2">
                <div className="relative flex-1">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder={searchPlaceholder}
                    className="w-full h-7 pl-7 pr-2 rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/70 dark:bg-slate-900 text-[12px] text-slate-800 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </div>
                {filteredItems.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      const filteredVals = filteredItems.map((i) => i.value);
                      if (allFilteredSelected) {
                        onChange(selectedValues.filter((v) => !filteredVals.includes(v)));
                      } else {
                        onChange(Array.from(new Set([...selectedValues, ...filteredVals])));
                      }
                    }}
                    className="px-2 py-1 rounded-lg text-[11px] font-medium text-violet-600 dark:text-violet-300 hover:bg-violet-50 dark:hover:bg-violet-500/15 whitespace-nowrap cursor-pointer"
                  >
                    {allFilteredSelected ? '取消全选' : '全选当前'}
                  </button>
                )}
              </div>
            )}

            <div className="max-h-52 overflow-y-auto divide-y divide-slate-100 dark:divide-white/[0.05]">
              {filteredItems.length === 0 ? (
                <div className="py-5 text-center text-[12px] text-slate-400">{emptyText}</div>
              ) : (
                filteredItems.map((item) => {
                  const checked = selectedValues.includes(item.value);
                  return (
                    <label
                      key={item.value}
                      className={`px-3 py-2 flex items-center justify-between gap-2 text-[12px] cursor-pointer transition-colors ${
                        checked
                          ? 'bg-violet-50/70 dark:bg-violet-500/15'
                          : 'hover:bg-slate-50 dark:hover:bg-white/[0.04]'
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            const next = e.target.checked;
                            onChange(
                              next
                                ? Array.from(new Set([...selectedValues, item.value]))
                                : selectedValues.filter((v) => v !== item.value)
                            );
                          }}
                          className="h-3.5 w-3.5 rounded accent-violet-600 shrink-0"
                        />
                        <span className="font-mono text-slate-800 dark:text-slate-100 truncate">
                          {item.label}
                        </span>
                        {item.subLabel && (
                          <span className="text-slate-400 dark:text-slate-400 truncate text-[11.5px]">
                            {item.subLabel}
                          </span>
                        )}
                      </div>
                      {item.badge && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.08] text-[10.5px] text-slate-500 dark:text-slate-300 shrink-0">
                          {item.badge}
                        </span>
                      )}
                    </label>
                  );
                })
              )}
            </div>
          </div>,
          document.body
        )}
    </div>
  );
}

export function CreateScanTaskModal({
  open,
  onClose,
  createTaskType,
  onCreateTaskTypeChange,
  createCategory,
  onSubmitCreatedTask,
}: CreateScanTaskModalProps) {
  const { assetList, exposureAssets, subnetCatalog, addSubnetCatalogItem, setScanTasks } =
    useRiskDiscovery();

  // ==================== 通用任务信息 & 调度方式 ====================
  const [taskName, setTaskName] = useState('');
  const [scheduleMode, setScheduleMode] = useState<ScanScheduleMode>('manual');
  const [periodicCycle, setPeriodicCycle] = useState<PeriodicCycle>('daily');
  const [periodicWeekday, setPeriodicWeekday] = useState('1');
  const [periodicMonthDay, setPeriodicMonthDay] = useState('1');
  const [periodicTime, setPeriodicTime] = useState('02:00:00');
  const [scheduledAt, setScheduledAt] = useState(getDefaultScheduledDateTime);

  // 默认全部折叠的只读预览控制
  const [portPreviewOpen, setPortPreviewOpen] = useState(false);
  const [dictPreviewOpen, setDictPreviewOpen] = useState(false);

  // ==================== 资产扫描专属字段 ====================
  const defaultDiscovery =
    ASSET_HOST_DISCOVERY_OPTIONS.find((o) => o.isDefault)?.id ??
    ASSET_HOST_DISCOVERY_OPTIONS[0]?.id ??
    '';
  const defaultAssetPortTpl =
    ASSET_PORT_TEMPLATES.find((p) => p.isRecommended)?.id ?? ASSET_PORT_TEMPLATES[0].id;

  const [hostDiscoveryId, setHostDiscoveryId] = useState<string>(defaultDiscovery);
  const [assetPortTemplateId, setAssetPortTemplateId] = useState<string>(defaultAssetPortTpl);
  const [selectedSubnetIds, setSelectedSubnetIds] = useState<string[]>([]);

  // 资产扫描 -> 子网列表弹窗内新建子网
  const [addSubnetOpen, setAddSubnetOpen] = useState(false);
  const [newSubnetName, setNewSubnetName] = useState('');
  const [newSubnetCidr, setNewSubnetCidr] = useState('');
  const [newSubnetZone, setNewSubnetZone] = useState('');
  const [addSubnetError, setAddSubnetError] = useState<string | null>(null);

  // ==================== 漏洞 / 关键漏洞 / 弱口令 共用目标 & 端口配置 ====================
  const defaultParamTpl =
    VULN_PARAM_TEMPLATES.find((t) => t.isDefault)?.id ?? VULN_PARAM_TEMPLATES[0].id;
  const defaultVulnPortTpl =
    VULN_PORT_TEMPLATES.find((t) => t.isRecommended)?.id ?? VULN_PORT_TEMPLATES[0].id;
  const defaultCriticalPortTpl =
    CRITICAL_VULN_PORT_TEMPLATES.find((t) => t.isRecommended)?.id ??
    CRITICAL_VULN_PORT_TEMPLATES[0].id;
  const defaultWeakpassPortTpl =
    WEAKPASS_PORT_TEMPLATES.find((t) => t.isRecommended)?.id ?? WEAKPASS_PORT_TEMPLATES[0].id;

  const [targetType, setTargetType] = useState<ScanTargetType>('subnet');
  const [selectedSubnetCidrs, setSelectedSubnetCidrs] = useState<string[]>([]);
  const [assetLevelFilter, setAssetLevelFilter] = useState<VulnAssetLevel | ''>('');
  const [assetDeptFilter, setAssetDeptFilter] = useState('');
  const [assetOwnerFilter, setAssetOwnerFilter] = useState('');
  const [assetTagFilter, setAssetTagFilter] = useState('');
  const [selectedAssetIps, setSelectedAssetIps] = useState<string[]>([]);
  const [customTargetsText, setCustomTargetsText] = useState(
    '10.10.10.0/24\n10.10.10.10-10.10.10.20'
  );

  // 漏洞扫描特有字段
  const [vulnParamTemplateId, setVulnParamTemplateId] = useState(defaultParamTpl);
  const [vulnHostProbeMethods, setVulnHostProbeMethods] = useState<string[]>([]);
  const [vulnPortScanMethod, setVulnPortScanMethod] = useState<string>('');
  const [vulnPortTemplateId, setVulnPortTemplateId] = useState(defaultVulnPortTpl);

  // 关键漏洞 / 弱口令 端口模板选择
  const [criticalPortTemplateId, setCriticalPortTemplateId] = useState(defaultCriticalPortTpl);
  const [weakpassPortTemplateId, setWeakpassPortTemplateId] = useState(defaultWeakpassPortTpl);

  // 打开弹窗或切换任务类型时初始化默认值（保持端口/字典明细默认折叠）
  useEffect(() => {
    if (!open) return;
    const nowStr = formatDateTime();
    setPortPreviewOpen(false);
    setDictPreviewOpen(false);
    setScheduleMode('manual');
    setPeriodicCycle('daily');
    setPeriodicWeekday('1');
    setPeriodicMonthDay('1');
    setPeriodicTime('02:00:00');
    setScheduledAt(getDefaultScheduledDateTime());

    setAssetLevelFilter('');
    setAssetDeptFilter('');
    setAssetOwnerFilter('');
    setAssetTagFilter('');
    setSelectedAssetIps([]);

    if (createTaskType === 'asset') {
      setTaskName(`资产扫描 - ${nowStr}`);
      setHostDiscoveryId(defaultDiscovery);
      setAssetPortTemplateId(defaultAssetPortTpl);
      setSelectedSubnetIds(subnetCatalog.map((s) => s.id));
      setAddSubnetOpen(false);
      setAddSubnetError(null);
    } else if (createTaskType === 'vuln') {
      setTaskName(`漏洞扫描-${nowStr}`);
      setTargetType('subnet');
      setSelectedSubnetCidrs(subnetCatalog.slice(0, 2).map((s) => s.cidr));
      setVulnParamTemplateId(defaultParamTpl);
      setVulnHostProbeMethods([]);
      setVulnPortScanMethod('');
      setVulnPortTemplateId(defaultVulnPortTpl);
    } else if (createTaskType === 'critical_vuln') {
      setTaskName(`关键漏洞扫描 - ${nowStr}`);
      setTargetType('asset');
      setSelectedSubnetCidrs(subnetCatalog.slice(0, 2).map((s) => s.cidr));
      setCriticalPortTemplateId(defaultCriticalPortTpl);
    } else {
      setTaskName(`弱口令扫描 - ${nowStr}`);
      setTargetType('asset');
      setSelectedSubnetCidrs(subnetCatalog.slice(0, 2).map((s) => s.cidr));
      setWeakpassPortTemplateId(defaultWeakpassPortTpl);
    }
  }, [open, createTaskType]); // eslint-disable-line react-hooks/exhaustive-deps

  const existingZones = useMemo(
    () => Array.from(new Set(subnetCatalog.map((s) => s.zone).filter(Boolean))),
    [subnetCatalog]
  );

  const selectedAssetPortTemplate = useMemo(
    () => ASSET_PORT_TEMPLATES.find((p) => p.id === assetPortTemplateId) ?? ASSET_PORT_TEMPLATES[0],
    [assetPortTemplateId]
  );

  const selectedVulnPortTemplate = useMemo(
    () => VULN_PORT_TEMPLATES.find((p) => p.id === vulnPortTemplateId) ?? VULN_PORT_TEMPLATES[0],
    [vulnPortTemplateId]
  );

  const selectedCriticalPortTemplate = useMemo(
    () =>
      CRITICAL_VULN_PORT_TEMPLATES.find((p) => p.id === criticalPortTemplateId) ??
      CRITICAL_VULN_PORT_TEMPLATES[0],
    [criticalPortTemplateId]
  );

  const selectedWeakpassPortTemplate = useMemo(
    () =>
      WEAKPASS_PORT_TEMPLATES.find((p) => p.id === weakpassPortTemplateId) ??
      WEAKPASS_PORT_TEMPLATES[0],
    [weakpassPortTemplateId]
  );

  const enrichedAssets = useMemo(
    () => assetList.map((a) => enrichAssetForVulnFilter(a, exposureAssets)),
    [assetList, exposureAssets]
  );

  const availableDepts = useMemo(
    () => Array.from(new Set(enrichedAssets.map((e) => e.department))),
    [enrichedAssets]
  );
  const availableOwners = useMemo(
    () => Array.from(new Set(enrichedAssets.map((e) => e.owner))),
    [enrichedAssets]
  );
  const availableTags = useMemo(
    () => Array.from(new Set(enrichedAssets.flatMap((e) => e.tags))),
    [enrichedAssets]
  );

  const filteredEnrichedAssets = useMemo(
    () =>
      enrichedAssets.filter((e) => {
        if (assetLevelFilter && e.level !== assetLevelFilter) return false;
        if (assetDeptFilter && e.department !== assetDeptFilter) return false;
        if (assetOwnerFilter && e.owner !== assetOwnerFilter) return false;
        if (assetTagFilter && !e.tags.includes(assetTagFilter)) return false;
        return true;
      }),
    [enrichedAssets, assetLevelFilter, assetDeptFilter, assetOwnerFilter, assetTagFilter]
  );

  const parsedCustomTargets = useMemo(
    () => parseVulnCustomTargets(customTargetsText),
    [customTargetsText]
  );

  const subnetDropdownItems: MultiDropdownItem[] = useMemo(
    () =>
      subnetCatalog.map((sn) => ({
        value: sn.cidr,
        label: `${sn.name}（${sn.cidr}）`,
        badge: sn.zone,
      })),
    [subnetCatalog]
  );

  const assetDropdownItems: MultiDropdownItem[] = useMemo(
    () =>
      filteredEnrichedAssets.map((item) => ({
        value: item.asset.ip,
        label: item.asset.ip,
        subLabel: `${item.asset.name} · ${item.department} · ${item.owner}`,
        badge: item.level,
      })),
    [filteredEnrichedAssets]
  );

  const hostProbeDropdownItems: MultiDropdownItem[] = useMemo(
    () =>
      VULN_HOST_PROBE_METHODS.map((m) => ({
        value: m,
        label: m,
      })),
    []
  );

  const allAssetSubnetsSelected =
    subnetCatalog.length > 0 && selectedSubnetIds.length === subnetCatalog.length;

  const handleToggleAllSubnets = () => {
    if (allAssetSubnetsSelected) {
      setSelectedSubnetIds([]);
    } else {
      setSelectedSubnetIds(subnetCatalog.map((s) => s.id));
    }
  };

  const handleAddInlineSubnet = () => {
    if (!newSubnetName.trim()) {
      setAddSubnetError('请填写子网名称');
      return;
    }
    if (!isValidSubnetCidr(newSubnetCidr)) {
      setAddSubnetError('子网地址格式不正确，请输入如 10.88.0.0/24');
      return;
    }
    const res = addSubnetCatalogItem({
      name: newSubnetName,
      cidr: newSubnetCidr,
      zone: newSubnetZone || existingZones[0] || '默认安全域',
    });
    if (!res.ok || !res.item) {
      setAddSubnetError(res.error ?? '添加子网失败');
      return;
    }
    const nextIds = Array.from(new Set([res.item.id, ...subnetCatalog.map((s) => s.id)]));
    setSelectedSubnetIds(nextIds);
    setNewSubnetName('');
    setNewSubnetCidr('');
    setNewSubnetZone('');
    setAddSubnetError(null);
    setAddSubnetOpen(false);
  };

  // ==================== 统一表单校验 ====================
  const validationError = useMemo(() => {
    if (taskName.trim().length < 2) return '请输入至少 2 个字符的任务名称';
    if (scheduleMode === 'scheduled' && !scheduledAt) return '请指定定时执行日期时间';
    if (scheduleMode === 'periodic' && !periodicTime) return '请指定周期执行时刻';

    if (createTaskType === 'asset') {
      if (selectedSubnetIds.length === 0) return '子网列表至少勾选一个子网才能提交';
      return null;
    }

    if (createTaskType === 'vuln' && !vulnParamTemplateId) {
      return '请选择参数模版';
    }

    if (targetType === 'subnet' && selectedSubnetCidrs.length === 0) {
      return '请至少选择一个目标子网';
    }
    if (targetType === 'asset' && selectedAssetIps.length === 0) {
      return '请至少选择一个目标资产';
    }
    if (targetType === 'custom') {
      if (parsedCustomTargets.invalid.length > 0) {
        return `存在格式有误的目标行：${parsedCustomTargets.invalid[0]}`;
      }
      if (parsedCustomTargets.valid.length === 0) {
        return '请至少输入一个合法的自定义目标（单 IP / IP 范围 / 子网）';
      }
    }
    return null;
  }, [
    taskName,
    scheduleMode,
    scheduledAt,
    periodicTime,
    createTaskType,
    selectedSubnetIds,
    vulnParamTemplateId,
    targetType,
    selectedSubnetCidrs,
    selectedAssetIps,
    parsedCustomTargets,
  ]);

  const submitTask = (startImmediately: boolean) => {
    if (validationError) return;
    const nowText = formatDateTime();
    const scheduleSummary = buildScheduleSummary(
      scheduleMode,
      periodicCycle,
      periodicWeekday,
      periodicMonthDay,
      periodicTime,
      scheduledAt
    );

    const resolvedTargets =
      targetType === 'subnet'
        ? selectedSubnetCidrs
        : targetType === 'asset'
          ? selectedAssetIps
          : parsedCustomTargets.valid;

    let created: ScanTaskRecord;

    if (createTaskType === 'asset') {
      const checkedSubnets = subnetCatalog.filter((s) => selectedSubnetIds.includes(s.id));
      const targetAssets = checkedSubnets.map((s) => s.cidr);
      const discoveryLabel = ASSET_HOST_DISCOVERY_OPTIONS.find(
        (o) => o.id === hostDiscoveryId
      )?.label;

      created = {
        id: `scan-${Date.now()}`,
        tab: 'asset',
        name: taskName.trim(),
        target: targetAssets.join(', '),
        targetAssets,
        portCount: selectedAssetPortTemplate.totalCount,
        targetPorts: selectedAssetPortTemplate.tcpPorts.slice(0, 60),
        scheduleMode,
        scheduleSummary,
        status: 'idle',
        createdAt: nowText,
        subTasks: [],
        hostDiscoveryMethod: discoveryLabel || '未指定',
        portTemplateName: selectedAssetPortTemplate.name,
      };
    } else if (createTaskType === 'vuln') {
      const paramTplName =
        VULN_PARAM_TEMPLATES.find((p) => p.id === vulnParamTemplateId)?.name ??
        VULN_PARAM_TEMPLATES[0].name;

      created = {
        id: `scan-${Date.now()}`,
        tab: 'vuln',
        name: taskName.trim(),
        target: resolvedTargets.join(', '),
        targetAssets: resolvedTargets,
        portCount: selectedVulnPortTemplate.totalCount,
        targetPorts: selectedVulnPortTemplate.tcpPorts.slice(0, 60),
        scheduleMode,
        scheduleSummary,
        status: 'idle',
        createdAt: nowText,
        subTasks: [],
        engine: VULN_SCAN_ENGINE,
        targetType,
        paramTemplate: paramTplName,
        hostProbeMethods: vulnHostProbeMethods,
        portScanMethod: vulnPortScanMethod || undefined,
        portTemplateName: selectedVulnPortTemplate.name,
      };
    } else if (createTaskType === 'critical_vuln') {
      created = {
        id: `scan-${Date.now()}`,
        tab: 'critical_vuln',
        name: taskName.trim(),
        target: resolvedTargets.join(', '),
        targetAssets: resolvedTargets,
        portCount: selectedCriticalPortTemplate.totalCount,
        targetPorts: selectedCriticalPortTemplate.tcpPorts.slice(0, 60),
        scheduleMode,
        scheduleSummary,
        status: 'idle',
        createdAt: nowText,
        subTasks: [],
        targetType,
        portTemplateName: selectedCriticalPortTemplate.name,
      };
    } else {
      created = {
        id: `scan-${Date.now()}`,
        tab: 'weakpass',
        name: taskName.trim(),
        target: resolvedTargets.join(', '),
        targetAssets: resolvedTargets,
        portCount: selectedWeakpassPortTemplate.totalCount,
        targetPorts: selectedWeakpassPortTemplate.tcpPorts.slice(0, 60),
        scheduleMode,
        scheduleSummary,
        status: 'idle',
        createdAt: nowText,
        subTasks: [],
        targetType,
        portTemplateName: selectedWeakpassPortTemplate.name,
        dictionaryMode: WEAKPASS_BUILTIN_DICTIONARY.label,
      };
    }

    if (onSubmitCreatedTask) {
      onSubmitCreatedTask(created, startImmediately);
    } else {
      setScanTasks((prev) => [created, ...prev]);
      onClose();
    }
  };

  const modalTitle =
    createTaskType === 'asset'
      ? '新增资产扫描任务'
      : createTaskType === 'vuln'
        ? '新增漏洞扫描任务'
        : createTaskType === 'critical_vuln'
          ? '新增关键漏洞扫描任务'
          : '新增弱口令扫描任务';

  const modalSubtitle =
    createTaskType === 'asset'
      ? '配置资产探测目标子网、发现策略与执行方式'
      : createTaskType === 'vuln'
        ? '配置扫描目标、参数模板、调度模式与探测策略'
        : createTaskType === 'critical_vuln'
          ? '配置关键漏洞专项扫描目标、高危端口与调度模式'
          : '配置弱口令爆破目标、认证端口、内置字典与调度模式';

  const activeAssetFilterChips = [
    assetLevelFilter
      ? { key: 'level', label: `级别: ${assetLevelFilter}`, onRemove: () => setAssetLevelFilter('') }
      : null,
    assetDeptFilter
      ? { key: 'dept', label: `部门: ${assetDeptFilter}`, onRemove: () => setAssetDeptFilter('') }
      : null,
    assetOwnerFilter
      ? { key: 'owner', label: `负责人: ${assetOwnerFilter}`, onRemove: () => setAssetOwnerFilter('') }
      : null,
    assetTagFilter
      ? { key: 'tag', label: `Tag: ${assetTagFilter}`, onRemove: () => setAssetTagFilter('') }
      : null,
  ].filter(Boolean) as { key: string; label: string; onRemove: () => void }[];

  // 复用的紧凑任务模式（执行方式）控件
  const renderScheduleModeSection = (fieldLabel: string) => (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
          {fieldLabel} <span className="text-rose-500">*</span>
        </span>
        <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.08]">
          {(
            [
              { id: 'manual', label: '手动' },
              { id: 'periodic', label: '周期' },
              { id: 'scheduled', label: '定时' },
            ] as const
          ).map((mode) => {
            const active = scheduleMode === mode.id;
            return (
              <button
                key={mode.id}
                type="button"
                onClick={() => setScheduleMode(mode.id)}
                className={`h-7 px-3.5 rounded-[9px] text-[12px] transition-all cursor-pointer ${
                  active
                    ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                    : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {mode.label}
              </button>
            );
          })}
        </div>
      </div>

      {scheduleMode === 'periodic' && (
        <div className="rounded-xl border border-violet-200/80 dark:border-violet-400/25 bg-violet-50/35 dark:bg-violet-500/[0.06] px-3 py-2.5 flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 w-28">
            <span className="text-[11px] text-slate-500">重复周期</span>
            <select
              value={periodicCycle}
              onChange={(e) => setPeriodicCycle(e.target.value as PeriodicCycle)}
              className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-900 text-[12px]"
            >
              <option value="daily">每天</option>
              <option value="weekly">每周</option>
              <option value="monthly">每月</option>
            </select>
          </label>
          {periodicCycle === 'weekly' && (
            <label className="flex flex-col gap-1 w-28">
              <span className="text-[11px] text-slate-500">星期</span>
              <select
                value={periodicWeekday}
                onChange={(e) => setPeriodicWeekday(e.target.value)}
                className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-900 text-[12px]"
              >
                {WEEKDAY_OPTIONS.map((w) => (
                  <option key={w.value} value={w.value}>
                    {w.label}
                  </option>
                ))}
              </select>
            </label>
          )}
          {periodicCycle === 'monthly' && (
            <label className="flex flex-col gap-1 w-28">
              <span className="text-[11px] text-slate-500">每月几号</span>
              <select
                value={periodicMonthDay}
                onChange={(e) => setPeriodicMonthDay(e.target.value)}
                className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-900 text-[12px]"
              >
                {Array.from({ length: 31 }, (_, i) => String(i + 1)).map((d) => (
                  <option key={d} value={d}>
                    每月 {d} 号
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="flex flex-col gap-1 w-40">
            <span className="text-[11px] text-slate-500">执行时刻（精确到秒）</span>
            <input
              type="time"
              step="1"
              value={periodicTime}
              onChange={(e) => setPeriodicTime(e.target.value)}
              className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-900 font-mono text-[12px]"
            />
          </label>
        </div>
      )}

      {scheduleMode === 'scheduled' && (
        <div className="rounded-xl border border-violet-200/80 dark:border-violet-400/25 bg-violet-50/35 dark:bg-violet-500/[0.06] px-3 py-2.5 flex flex-wrap items-center gap-3">
          <label className="flex flex-col gap-1 w-64">
            <span className="text-[11px] text-slate-500">执行日期时间（精确到秒）</span>
            <input
              type="datetime-local"
              step="1"
              value={scheduledAt}
              onChange={(e) => setScheduledAt(e.target.value)}
              className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-900 font-mono text-[12px]"
            />
          </label>
        </div>
      )}
    </div>
  );

  // 复用的紧凑目标类型选择器（子网 / 资产 / 自定义，绝不铺装占满页面）
  const renderCompactTargetSelector = () => (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
          目标类型 <span className="text-rose-500">*</span>
        </span>
        <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.08]">
          {(
            [
              { id: 'subnet', label: '子网' },
              { id: 'asset', label: '资产' },
              { id: 'custom', label: '自定义' },
            ] as const
          ).map((opt) => {
            const active = targetType === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTargetType(opt.id)}
                className={`h-7 px-3.5 rounded-[9px] text-[12px] transition-all cursor-pointer ${
                  active
                    ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                    : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* 子网：紧凑下拉多选，不铺开大片卡片 */}
      {targetType === 'subnet' && (
        <div className="space-y-1.5">
          <CompactMultiSelectDropdown
            placeholder="请选择扫描子网（支持多选）"
            items={subnetDropdownItems}
            selectedValues={selectedSubnetCidrs}
            onChange={setSelectedSubnetCidrs}
            searchPlaceholder="搜索子网名称、网段或安全域..."
            emptyText="暂无可选子网"
          />
          {selectedSubnetCidrs.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {selectedSubnetCidrs.slice(0, 4).map((cidr) => {
                const sn = subnetCatalog.find((s) => s.cidr === cidr);
                return (
                  <span
                    key={cidr}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-violet-50/85 dark:bg-violet-500/15 border border-violet-200/80 dark:border-violet-400/25 font-mono text-[11px] text-violet-700 dark:text-violet-200"
                  >
                    <span>{sn ? `${sn.name}（${sn.cidr}）` : cidr}</span>
                    <button
                      type="button"
                      onClick={() =>
                        setSelectedSubnetCidrs((prev) => prev.filter((c) => c !== cidr))
                      }
                      className="hover:text-rose-600 cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </span>
                );
              })}
              {selectedSubnetCidrs.length > 4 && (
                <span className="text-[11px] font-mono text-slate-400">
                  +{selectedSubnetCidrs.length - 4} 个子网
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {/* 资产：紧凑筛选条 + 下拉多选资产，不铺开长列表 */}
      {targetType === 'asset' && (
        <div className="space-y-2.5">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <select
              value={assetLevelFilter}
              onChange={(e) => setAssetLevelFilter(e.target.value as VulnAssetLevel | '')}
              className="h-9 px-2.5 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12px] text-slate-700 dark:text-slate-200 focus:outline-none focus:border-violet-500"
            >
              <option value="">级别：全部</option>
              {VULN_ASSET_LEVEL_OPTIONS.map((lv) => (
                <option key={lv} value={lv}>
                  级别：{lv}
                </option>
              ))}
            </select>

            <LazyFilterDropdown
              label="部门"
              placeholder="部门：全部"
              value={assetDeptFilter}
              options={availableDepts}
              onChange={setAssetDeptFilter}
            />

            <LazyFilterDropdown
              label="负责人"
              placeholder="负责人：全部"
              value={assetOwnerFilter}
              options={availableOwners}
              onChange={setAssetOwnerFilter}
            />

            <LazyFilterDropdown
              label="Tag"
              placeholder="Tag：全部"
              value={assetTagFilter}
              options={availableTags}
              onChange={setAssetTagFilter}
            />
          </div>

          {activeAssetFilterChips.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {activeAssetFilterChips.map((chip) => (
                <span
                  key={chip.key}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-violet-50 dark:bg-violet-500/15 border border-violet-200 dark:border-violet-400/30 text-[11px] text-violet-700 dark:text-violet-200"
                >
                  <span>{chip.label}</span>
                  <button
                    type="button"
                    onClick={chip.onRemove}
                    aria-label={`移除${chip.label}`}
                    className="hover:text-rose-600 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
              <button
                type="button"
                onClick={() => {
                  setAssetLevelFilter('');
                  setAssetDeptFilter('');
                  setAssetOwnerFilter('');
                  setAssetTagFilter('');
                }}
                className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-violet-600 cursor-pointer ml-1"
              >
                <RotateCcw className="w-3 h-3" />
                清空条件
              </button>
            </div>
          )}

          <div className="flex items-center gap-3 text-[11.5px] text-violet-600 dark:text-violet-300">
            <span className="h-px flex-1 bg-slate-200/80 dark:bg-white/[0.08]" />
            <span className="font-medium whitespace-nowrap">
              ↓ 筛选结果 · 当前共 {filteredEnrichedAssets.length} 个资产可选
            </span>
            <span className="h-px flex-1 bg-slate-200/80 dark:bg-white/[0.08]" />
          </div>

          <CompactMultiSelectDropdown
            placeholder="请从筛选结果中选择资产（支持多选）"
            items={assetDropdownItems}
            selectedValues={selectedAssetIps}
            onChange={setSelectedAssetIps}
            searchPlaceholder="搜索资产 IP、主机名、部门或负责人..."
            emptyText="当前筛选条件下暂无可选资产"
          />

          {selectedAssetIps.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {selectedAssetIps.slice(0, 6).map((ip) => (
                <span
                  key={ip}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-violet-50/85 dark:bg-violet-500/15 border border-violet-200/80 dark:border-violet-400/25 font-mono text-[11px] text-violet-700 dark:text-violet-200"
                >
                  <span>{ip}</span>
                  <button
                    type="button"
                    onClick={() => setSelectedAssetIps((prev) => prev.filter((item) => item !== ip))}
                    className="hover:text-rose-600 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                </span>
              ))}
              {selectedAssetIps.length > 6 && (
                <span className="text-[11px] font-mono text-slate-400">
                  +{selectedAssetIps.length - 6} 台资产
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {/* 自定义：紧凑多行输入框 */}
      {targetType === 'custom' && (
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-slate-500">
            <span>
              每行一个目标，支持单个 IP、IP 范围（
              <code className="font-mono">10.10.10.10-10.10.10.20</code>）、子网（
              <code className="font-mono">10.10.10.0/24</code>）
            </span>
            <span className="font-mono text-violet-600 dark:text-violet-300">
              有效 {parsedCustomTargets.valid.length} 条
            </span>
          </div>
          <textarea
            rows={3}
            value={customTargetsText}
            onChange={(e) => setCustomTargetsText(e.target.value)}
            placeholder={'10.10.10.5\n10.10.10.10-10.10.10.20\n10.10.10.0/24'}
            className="w-full px-3 py-2 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 font-mono text-[12px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
          />
          {parsedCustomTargets.invalid.length > 0 && (
            <p className="text-[11.5px] text-rose-600 dark:text-rose-400">
              格式不正确：{parsedCustomTargets.invalid.join('，')}
            </p>
          )}
        </div>
      )}
    </div>
  );

  // 复用的默认折叠只读端口明细区块
  const renderCollapsiblePortPreview = ({
    totalCount,
    tcpCount,
    udpCount,
    tcpSummary,
    udpSummary,
  }: {
    totalCount: number;
    tcpCount: number;
    udpCount: number;
    tcpSummary: string;
    udpSummary?: string;
  }) => (
    <div className="space-y-2">
      <button
        type="button"
        onClick={() => setPortPreviewOpen((v) => !v)}
        className="inline-flex items-center gap-1.5 text-[11.5px] font-medium text-slate-500 hover:text-violet-700 dark:text-slate-400 dark:hover:text-violet-300 transition-colors cursor-pointer"
      >
        {portPreviewOpen ? (
          <ChevronDown className="w-3.5 h-3.5 shrink-0" />
        ) : (
          <ChevronRight className="w-3.5 h-3.5 shrink-0" />
        )}
        <span>
          {portPreviewOpen ? '收起端口明细' : '展开查看只读端口明细'}（共 {totalCount} 个
          {udpCount > 0 ? `：TCP ${tcpCount} / UDP ${udpCount}` : `：TCP ${tcpCount}`}，不可在此手改）
        </span>
      </button>

      {portPreviewOpen && (
        <div
          className={`grid gap-2.5 ${
            udpSummary ? 'grid-cols-1 md:grid-cols-2' : 'grid-cols-1'
          }`}
        >
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-950/60 p-2.5">
            <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1">
              <span className="font-semibold text-slate-700 dark:text-slate-200">
                TCP 端口（只读）
              </span>
              <span className="font-mono">{tcpCount} 个</span>
            </div>
            <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed break-all select-all">
              {tcpSummary}
            </p>
          </div>
          {udpSummary && (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-950/60 p-2.5">
              <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1">
                <span className="font-semibold text-slate-700 dark:text-slate-200">
                  UDP 端口（只读）
                </span>
                <span className="font-mono">{udpCount} 个</span>
              </div>
              <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed break-all select-all">
                {udpSummary}
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="wide"
      title={modalTitle}
      subtitle={modalSubtitle}
      footerLeft={
        validationError ? (
          <span className="inline-flex items-center gap-1.5 text-[12px] text-amber-600 dark:text-amber-400">
            <AlertCircle className="w-3.5 h-3.5 shrink-0" />
            <span>{validationError}</span>
          </span>
        ) : (
          <span className="text-[11.5px] text-slate-400">
            {createTaskType === 'asset'
              ? `已选子网 ${selectedSubnetIds.length} 个 · 端口 ${selectedAssetPortTemplate.totalCount} 个`
              : createTaskType === 'vuln'
                ? `引擎 ${VULN_SCAN_ENGINE} · 端口 ${selectedVulnPortTemplate.totalCount} 个`
                : createTaskType === 'critical_vuln'
                  ? `关键漏洞专项 · 端口 ${selectedCriticalPortTemplate.totalCount} 个`
                  : `弱口令专项 · 端口 ${selectedWeakpassPortTemplate.totalCount} 个`}
          </span>
        )
      }
      footer={
        <>
          <AegisButton variant="ghost" size="sm" onClick={onClose}>
            取消
          </AegisButton>
          {scheduleMode === 'manual' ? (
            createTaskType === 'asset' ? (
              <>
                <AegisButton
                  variant="outline"
                  size="sm"
                  disabled={Boolean(validationError)}
                  onClick={() => submitTask(false)}
                >
                  保存
                </AegisButton>
                <AegisButton
                  variant="primary"
                  size="sm"
                  disabled={Boolean(validationError)}
                  onClick={() => submitTask(true)}
                >
                  立即扫描
                </AegisButton>
              </>
            ) : (
              <>
                <AegisButton
                  variant="outline"
                  size="sm"
                  disabled={Boolean(validationError)}
                  onClick={() => submitTask(false)}
                >
                  仅创建
                </AegisButton>
                <AegisButton
                  variant="primary"
                  size="sm"
                  disabled={Boolean(validationError)}
                  onClick={() => submitTask(true)}
                >
                  创建并执行
                </AegisButton>
              </>
            )
          ) : (
            <AegisButton
              variant="primary"
              size="sm"
              disabled={Boolean(validationError)}
              onClick={() => submitTask(false)}
            >
              确认
            </AegisButton>
          )}
        </>
      }
    >
      <div className="space-y-4">
        {/* 统一顶部 4 类扫描任务：贴合头部底边的简约下划线页签 */}
        <div
          role="tablist"
          aria-label="切换新增扫描任务类型"
          className="-mx-6 -mt-6 mb-5 px-6 bg-slate-50/65 dark:bg-white/[0.02] border-b border-slate-200/80 dark:border-white/[0.08] flex items-center gap-6 overflow-x-auto no-scrollbar"
        >
          {SCAN_CATEGORIES.map((cat) => {
            const Icon = cat.icon;
            const active = createTaskType === cat.id;
            return (
              <button
                key={cat.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onCreateTaskTypeChange(cat.id)}
                className={`relative inline-flex items-center gap-1.5 py-2.5 text-[12.5px] transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:text-violet-700 ${
                  active
                    ? 'text-violet-700 dark:text-violet-300 font-semibold'
                    : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 ${
                    active ? 'text-violet-600 dark:text-violet-300' : 'opacity-75'
                  }`}
                />
                <span>{cat.label}</span>
                {active && (
                  <span className="absolute inset-x-0 bottom-0 h-0.5 rounded-full bg-gradient-to-r from-violet-600 to-purple-500 dark:from-violet-400 dark:to-purple-400" />
                )}
              </button>
            );
          })}
        </div>

        {/* ==================== 1. 新增资产扫描任务 ==================== */}
        {createTaskType === 'asset' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <label className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  任务名称 <span className="text-rose-500">*</span>
                </span>
                <input
                  type="text"
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder="资产扫描 - 当前时间"
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                />
              </label>

              <div className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  主机发现方式
                </span>
                <div className="flex items-center gap-1.5">
                  <select
                    value={hostDiscoveryId}
                    onChange={(e) => setHostDiscoveryId(e.target.value)}
                    className="flex-1 h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  >
                    <option value="">不选（清空）</option>
                    {ASSET_HOST_DISCOVERY_OPTIONS.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                  {hostDiscoveryId && (
                    <button
                      type="button"
                      title="清空主机发现方式"
                      onClick={() => setHostDiscoveryId('')}
                      className="h-9 w-9 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-white cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            </div>

            {renderScheduleModeSection('执行方式')}

            {/* 目标端口（默认折叠只读端口明细） */}
            <div className="space-y-2 pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  目标端口 <span className="text-rose-500">*</span>
                </span>
                <span className="text-[11px] font-mono text-slate-500">
                  共 {selectedAssetPortTemplate.totalCount} 个端口
                </span>
              </div>
              <select
                value={assetPortTemplateId}
                onChange={(e) => setAssetPortTemplateId(e.target.value)}
                className="w-full h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              >
                {ASSET_PORT_TEMPLATES.map((tpl) => (
                  <option key={tpl.id} value={tpl.id}>
                    {tpl.name} · 共 {tpl.totalCount} 个端口
                  </option>
                ))}
              </select>
              {renderCollapsiblePortPreview({
                totalCount: selectedAssetPortTemplate.totalCount,
                tcpCount: selectedAssetPortTemplate.tcpCount,
                udpCount: selectedAssetPortTemplate.udpCount,
                tcpSummary: selectedAssetPortTemplate.tcpSummary,
                udpSummary: selectedAssetPortTemplate.udpSummary,
              })}
            </div>

            {/* 子网列表（默认全选 + 支持当场添加） */}
            <div className="space-y-2.5 pt-2 border-t border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    子网列表 <span className="text-rose-500">*</span>
                  </span>
                  <span className="text-[11.5px] font-mono text-slate-500">
                    已选 {selectedSubnetIds.length} / {subnetCatalog.length} 个（默认全选，至少选 1 个）
                  </span>
                </div>
                <AegisButton
                  type="button"
                  variant="outline"
                  size="xs"
                  leftIcon={<Plus className="w-3 h-3" />}
                  onClick={() => {
                    setAddSubnetOpen((v) => !v);
                    setAddSubnetError(null);
                  }}
                >
                  {addSubnetOpen ? '收起添加' : '添加'}
                </AegisButton>
              </div>

              {addSubnetOpen && (
                <div className="rounded-xl border border-violet-300/80 dark:border-violet-400/30 bg-violet-50/60 dark:bg-violet-500/10 p-3 space-y-2.5">
                  <div className="text-[12px] font-semibold text-slate-800 dark:text-slate-100">
                    新建子网（添加后自动刷新并重新全选）
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="text"
                      value={newSubnetName}
                      onChange={(e) => {
                        setNewSubnetName(e.target.value);
                        setAddSubnetError(null);
                      }}
                      placeholder="子网名称（如 华东业务网段）"
                      className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-950 text-[12px]"
                    />
                    <input
                      type="text"
                      value={newSubnetCidr}
                      onChange={(e) => {
                        setNewSubnetCidr(e.target.value);
                        setAddSubnetError(null);
                      }}
                      placeholder="子网地址（如 10.88.0.0/24）"
                      className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-950 font-mono text-[12px]"
                    />
                    <input
                      type="text"
                      list="scan-subnet-zone-options"
                      value={newSubnetZone}
                      onChange={(e) => setNewSubnetZone(e.target.value)}
                      placeholder="选择或输入安全域"
                      className="h-8 px-2.5 rounded-lg border border-slate-200 dark:border-white/[0.1] bg-white dark:bg-slate-950 text-[12px]"
                    />
                    <datalist id="scan-subnet-zone-options">
                      {existingZones.map((z) => (
                        <option key={z} value={z} />
                      ))}
                    </datalist>
                  </div>
                  {addSubnetError && (
                    <p className="text-[11.5px] text-rose-600 dark:text-rose-400">{addSubnetError}</p>
                  )}
                  <div className="flex items-center justify-end gap-2">
                    <AegisButton
                      type="button"
                      variant="ghost"
                      size="xs"
                      onClick={() => setAddSubnetOpen(false)}
                    >
                      取消
                    </AegisButton>
                    <AegisButton
                      type="button"
                      variant="primary"
                      size="xs"
                      onClick={handleAddInlineSubnet}
                    >
                      保存并全选
                    </AegisButton>
                  </div>
                </div>
              )}

              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden max-h-44 overflow-y-auto">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead className="sticky top-0 bg-slate-50 dark:bg-slate-800/95 border-b border-slate-200/80 dark:border-white/[0.08] text-slate-500">
                    <tr>
                      <th className="w-10 px-3 py-2">
                        <input
                          type="checkbox"
                          checked={allAssetSubnetsSelected}
                          onChange={handleToggleAllSubnets}
                          aria-label="全选子网"
                          className="h-3.5 w-3.5 rounded accent-violet-600 cursor-pointer"
                        />
                      </th>
                      <th className="px-3 py-2">子网名称</th>
                      <th className="px-3 py-2">子网网络地址</th>
                      <th className="px-3 py-2">安全域</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/65 dark:divide-white/[0.06]">
                    {subnetCatalog.map((row) => {
                      const checked = selectedSubnetIds.includes(row.id);
                      return (
                        <tr
                          key={row.id}
                          onClick={() => {
                            setSelectedSubnetIds((prev) =>
                              prev.includes(row.id)
                                ? prev.filter((id) => id !== row.id)
                                : [...prev, row.id]
                            );
                          }}
                          className={`cursor-pointer transition-colors ${
                            checked
                              ? 'bg-violet-50/45 dark:bg-violet-500/10'
                              : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.03]'
                          }`}
                        >
                          <td className="px-3 py-1.5" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                const next = e.target.checked;
                                setSelectedSubnetIds((prev) =>
                                  next
                                    ? Array.from(new Set([...prev, row.id]))
                                    : prev.filter((id) => id !== row.id)
                                );
                              }}
                              className="h-3.5 w-3.5 rounded accent-violet-600 cursor-pointer"
                            />
                          </td>
                          <td className="px-3 py-1.5 font-medium text-slate-800 dark:text-slate-100">
                            {row.name}
                          </td>
                          <td className="px-3 py-1.5 font-mono text-slate-700 dark:text-slate-200 tabular-nums">
                            {row.cidr}
                          </td>
                          <td className="px-3 py-1.5">
                            <span className="inline-flex rounded-md px-2 py-0.5 text-[11px] font-medium bg-slate-100 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300">
                              {row.zone}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* ==================== 2. 新增漏洞扫描任务 ==================== */}
        {createTaskType === 'vuln' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <label className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  任务名称 <span className="text-rose-500">*</span>
                </span>
                <input
                  type="text"
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder="漏洞扫描-当前时间"
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                />
              </label>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    参数模版 <span className="text-rose-500">*</span>
                  </span>
                  <span className="inline-flex items-center gap-1 text-[11px] text-violet-600 dark:text-violet-300 font-mono">
                    <Cpu className="w-3 h-3" />
                    <span>引擎 {VULN_SCAN_ENGINE}</span>
                    <Lock className="w-2.5 h-2.5 opacity-75" />
                  </span>
                </div>
                <select
                  value={vulnParamTemplateId}
                  onChange={(e) => setVulnParamTemplateId(e.target.value)}
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                >
                  {VULN_PARAM_TEMPLATES.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>
                      {tpl.name}
                      {tpl.isDefault ? '（默认）' : ''}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderCompactTargetSelector()}
            </div>

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderScheduleModeSection('任务模式')}
            </div>

            {/* 主机探测方式（紧凑下拉多选） + 端口扫描方式（紧凑单选） */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  主机探测方式（可多选，可空）
                </span>
                <CompactMultiSelectDropdown
                  placeholder="请选择主机探测方式"
                  items={hostProbeDropdownItems}
                  selectedValues={vulnHostProbeMethods}
                  onChange={setVulnHostProbeMethods}
                  searchable={false}
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  端口扫描方式（单选，可不选）
                </span>
                <div className="flex items-center gap-1.5">
                  <select
                    value={vulnPortScanMethod}
                    onChange={(e) => setVulnPortScanMethod(e.target.value)}
                    className="flex-1 h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  >
                    <option value="">不选（默认策略）</option>
                    {VULN_PORT_SCAN_METHODS.map((method) => (
                      <option key={method} value={method}>
                        {method}
                      </option>
                    ))}
                  </select>
                  {vulnPortScanMethod && (
                    <button
                      type="button"
                      title="清空端口扫描方式"
                      onClick={() => setVulnPortScanMethod('')}
                      className="h-9 w-9 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-white cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* 目标端口（默认折叠只读 TCP 端口明细） */}
            <div className="space-y-2 pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  目标端口 <span className="text-rose-500">*</span>
                </span>
                <span className="text-[11px] font-mono text-slate-500">
                  共 {selectedVulnPortTemplate.tcpCount} 个 TCP 端口
                </span>
              </div>
              <select
                value={vulnPortTemplateId}
                onChange={(e) => setVulnPortTemplateId(e.target.value)}
                className="w-full h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              >
                {VULN_PORT_TEMPLATES.map((tpl) => (
                  <option key={tpl.id} value={tpl.id}>
                    {tpl.name} · 共 {tpl.tcpCount} 个 TCP 端口
                  </option>
                ))}
              </select>
              {renderCollapsiblePortPreview({
                totalCount: selectedVulnPortTemplate.totalCount,
                tcpCount: selectedVulnPortTemplate.tcpCount,
                udpCount: 0,
                tcpSummary: selectedVulnPortTemplate.tcpSummary,
              })}
            </div>
          </div>
        )}

        {/* ==================== 3. 新增关键漏洞扫描任务 ==================== */}
        {createTaskType === 'critical_vuln' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <label className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  任务名称 <span className="text-rose-500">*</span>
                </span>
                <input
                  type="text"
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder="关键漏洞扫描 - 当前时间"
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                />
              </label>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    目标端口 <span className="text-rose-500">*</span>
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    共 {selectedCriticalPortTemplate.totalCount} 个端口
                  </span>
                </div>
                <select
                  value={criticalPortTemplateId}
                  onChange={(e) => setCriticalPortTemplateId(e.target.value)}
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                >
                  {CRITICAL_VULN_PORT_TEMPLATES.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>
                      {tpl.name} · 共 {tpl.totalCount} 个端口
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {renderCollapsiblePortPreview({
              totalCount: selectedCriticalPortTemplate.totalCount,
              tcpCount: selectedCriticalPortTemplate.tcpCount,
              udpCount: 0,
              tcpSummary: selectedCriticalPortTemplate.tcpSummary,
            })}

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderScheduleModeSection('任务模式')}
            </div>

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderCompactTargetSelector()}
            </div>
          </div>
        )}

        {/* ==================== 4. 新增弱口令扫描任务 ==================== */}
        {createTaskType === 'weakpass' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              <label className="flex flex-col gap-1.5">
                <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  任务名称 <span className="text-rose-500">*</span>
                </span>
                <input
                  type="text"
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder="弱口令扫描 - 当前时间"
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                />
              </label>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    目标端口 <span className="text-rose-500">*</span>
                  </span>
                  <span className="text-[11px] font-mono text-slate-500">
                    共 {selectedWeakpassPortTemplate.totalCount} 个端口
                  </span>
                </div>
                <select
                  value={weakpassPortTemplateId}
                  onChange={(e) => setWeakpassPortTemplateId(e.target.value)}
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-950/70 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                >
                  {WEAKPASS_PORT_TEMPLATES.map((tpl) => (
                    <option key={tpl.id} value={tpl.id}>
                      {tpl.name} · 共 {tpl.totalCount} 个端口
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {renderCollapsiblePortPreview({
              totalCount: selectedWeakpassPortTemplate.totalCount,
              tcpCount: selectedWeakpassPortTemplate.tcpCount,
              udpCount: 0,
              tcpSummary: selectedWeakpassPortTemplate.tcpSummary,
            })}

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderScheduleModeSection('任务模式')}
            </div>

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              {renderCompactTargetSelector()}
            </div>

            {/* 弱口令字典选项（默认折叠，点击展开查看用户/密码字典） */}
            <div className="space-y-2 pt-2 border-t border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    字典选项
                  </span>
                  <span className="inline-flex items-center px-2 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-slate-50 dark:bg-white/[0.06] text-[11px] font-medium text-slate-700 dark:text-slate-200">
                    {WEAKPASS_BUILTIN_DICTIONARY.label}
                  </span>
                  <span className="text-[11px] text-slate-400 dark:text-slate-500">
                    {WEAKPASS_BUILTIN_DICTIONARY.editHint}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setDictPreviewOpen((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11.5px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer shrink-0"
                >
                  {dictPreviewOpen ? (
                    <ChevronDown className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {dictPreviewOpen
                      ? '收起内置字典'
                      : `查看内置字典（用户 ${WEAKPASS_BUILTIN_DICTIONARY.usernames.length} / 密码 ${WEAKPASS_BUILTIN_DICTIONARY.passwords.length}）`}
                  </span>
                </button>
              </div>

              {dictPreviewOpen && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-950/60 p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-slate-500">
                      <span className="font-semibold text-slate-700 dark:text-slate-200">
                        用户名字典
                      </span>
                      <span className="font-mono">
                        {WEAKPASS_BUILTIN_DICTIONARY.usernames.length} 项
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {WEAKPASS_BUILTIN_DICTIONARY.usernames.map((u) => (
                        <span
                          key={u}
                          className="px-2 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900 font-mono text-[11px] text-slate-700 dark:text-slate-200"
                        >
                          {u}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-950/60 p-2.5 space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] text-slate-500">
                      <span className="font-semibold text-slate-700 dark:text-slate-200">
                        密码字典
                      </span>
                      <span className="font-mono">
                        {WEAKPASS_BUILTIN_DICTIONARY.passwords.length} 项
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {WEAKPASS_BUILTIN_DICTIONARY.passwords.map((p) => (
                        <span
                          key={p}
                          className="px-2 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900 font-mono text-[11px] text-slate-700 dark:text-slate-200"
                        >
                          {p}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </AegisModal>
  );
}
