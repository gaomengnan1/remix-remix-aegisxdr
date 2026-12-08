import React, { useMemo, useState } from 'react';
import {
  Copy,
  Cpu,
  Database,
  Globe,
  Hash,
  Network,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  ASSET_LIST_RECORDS,
  ASSET_OS_FAMILIES,
  ASSET_SUBNETS,
  AssetCriticality,
  AssetListRecord,
  AssetSource,
  SOURCE_LABEL,
  SOURCE_META,
} from '../../data/assetListData';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { DeployAgentModal } from './DeployAgentModal';
import { ScanTaskModals } from './scan-task/ScanTaskModals';
import { DEFAULT_PORT_LIST, formatDateTime, SCAN_CATEGORIES } from './scan-task/scanTaskMeta';

type SourceFilter = 'all' | AssetSource;
type CriticalityFilter = 'all' | AssetCriticality;
type AgentInstallFilter = 'all' | 'installed' | 'not_installed';
type TimeFilter = 'all' | '24h' | '7d' | '30d';
type SortKey =
  | 'ip'
  | 'name'
  | 'ports'
  | 'source'
  | 'subnet'
  | 'os'
  | 'osHost'
  | 'discoveredAt'
  | 'agentInstalled';

function isAgentInstalled(status: AssetListRecord['agentStatus']): boolean {
  return status === '在线' || status === '离线';
}

const TIME_FILTER_LABEL: Record<TimeFilter, string> = {
  all: '全部时间',
  '24h': '近 24 小时',
  '7d': '近 7 天',
  '30d': '近 30 天',
};

const TIME_FILTER_HOURS: Record<TimeFilter, number> = {
  all: Number.POSITIVE_INFINITY,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
};

const CRITICALITY_TEXT: Record<AssetCriticality, string> = {
  核心: 'text-rose-700 dark:text-rose-400 font-semibold',
  重要: 'text-amber-700 dark:text-amber-400 font-medium',
  一般: 'text-slate-500 dark:text-slate-400',
};

const CRITICALITY_DOT: Record<AssetCriticality, string> = {
  核心: 'bg-rose-600',
  重要: 'bg-amber-500',
  一般: 'bg-slate-400',
};

const AGENT_STATUS_TEXT: Record<AssetListRecord['agentStatus'], string> = {
  在线: 'text-emerald-700 dark:text-emerald-400',
  离线: 'text-slate-500 dark:text-slate-400',
  未部署: 'text-amber-600 dark:text-amber-400',
};

function sortValue(row: AssetListRecord, key: SortKey): string | number {
  switch (key) {
    case 'ip':
      return row.ip;
    case 'name':
      return row.name;
    case 'ports':
      return row.ports.length;
    case 'source':
      return SOURCE_LABEL[row.source];
    case 'subnet':
      return row.subnet;
    case 'os':
      return row.os;
    case 'osHost':
      return row.osHost;
    case 'discoveredAt':
      return row.discoveredHoursAgo;
    case 'agentInstalled':
      return isAgentInstalled(row.agentStatus) ? 1 : 0;
    default:
      return '';
  }
}

export function AssetListView() {
  const { setScanTasks } = useRiskDiscovery();
  const [searchQuery, setSearchQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all');
  const [criticalityFilter, setCriticalityFilter] = useState<CriticalityFilter>('all');
  const [agentInstallFilter, setAgentInstallFilter] = useState<AgentInstallFilter>('all');
  const [subnetFilter, setSubnetFilter] = useState<string>('all');
  const [osFilter, setOsFilter] = useState<string>('all');
  const [timeFilter, setTimeFilter] = useState<TimeFilter>('all');
  const [sortKey, setSortKey] = useState<SortKey>('discoveredAt');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [detailAsset, setDetailAsset] = useState<AssetListRecord | null>(null);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);
  const [deployAgentOpen, setDeployAgentOpen] = useState(false);
  const [scanCreateOpen, setScanCreateOpen] = useState(false);
  const [createTaskType, setCreateTaskType] = useState<ScanTabType>('asset');
  const [newTaskName, setNewTaskName] = useState('');
  const [newTaskTarget, setNewTaskTarget] = useState('10.60.66.0/24');
  const [newTaskPorts, setNewTaskPorts] = useState('1010');
  const [newTaskMode, setNewTaskMode] = useState<ScanScheduleMode>('manual');

  const createCategory =
    SCAN_CATEGORIES.find((c) => c.id === createTaskType) ?? SCAN_CATEGORIES[0];

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, variant: description ? 'aurora-pill-detail' : 'aurora-pill', tone, title, description },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3800);
  };

  const applyCreateTypeDefaults = (tab: ScanTabType) => {
    const cat = SCAN_CATEGORIES.find((c) => c.id === tab) ?? SCAN_CATEGORIES[0];
    const nowStr = formatDateTime();
    setNewTaskName(`${cat.label} - ${nowStr}`);
    setNewTaskPorts('1010');
  };

  const openAssetDiscovery = () => {
    setCreateTaskType('asset');
    applyCreateTypeDefaults('asset');
    setNewTaskTarget(ASSET_SUBNETS[0] ?? '10.60.66.0/24');
    setNewTaskMode('manual');
    setScanCreateOpen(true);
  };

  const handleCreateScanTask = () => {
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
      name: newTaskName.trim() || `资产扫描 - ${nowText}`,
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
    setScanCreateOpen(false);
    pushToast(
      'success',
      `已创建${createCategory.label}`,
      `${created.name} · 可在扫描任务中启动`
    );
  };

  const resetFilters = () => {
    setSearchQuery('');
    setSourceFilter('all');
    setCriticalityFilter('all');
    setAgentInstallFilter('all');
    setSubnetFilter('all');
    setOsFilter('all');
    setTimeFilter('all');
    setPage(1);
  };

  const filteredAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const maxHours = TIME_FILTER_HOURS[timeFilter];

    const list = ASSET_LIST_RECORDS.filter((row) => {
      if (sourceFilter !== 'all' && row.source !== sourceFilter) return false;
      if (criticalityFilter !== 'all' && row.criticality !== criticalityFilter) return false;
      if (subnetFilter !== 'all' && row.subnet !== subnetFilter) return false;
      if (osFilter !== 'all' && row.os !== osFilter) return false;
      if (agentInstallFilter === 'installed' && !isAgentInstalled(row.agentStatus)) return false;
      if (agentInstallFilter === 'not_installed' && isAgentInstalled(row.agentStatus)) return false;
      if (row.discoveredHoursAgo > maxHours) return false;
      if (!q) return true;
      return (
        row.ip.toLowerCase().includes(q) ||
        row.name.toLowerCase().includes(q) ||
        row.subnet.toLowerCase().includes(q) ||
        row.os.toLowerCase().includes(q) ||
        row.osHost.toLowerCase().includes(q) ||
        row.owner.toLowerCase().includes(q)
      );
    });

    const sorted = [...list].sort((a, b) => {
      const av = sortValue(a, sortKey);
      const bv = sortValue(b, sortKey);
      let cmp: number;
      if (typeof av === 'number' && typeof bv === 'number') {
        cmp = av - bv;
      } else {
        cmp = String(av).localeCompare(String(bv), 'zh-Hans-CN', { numeric: true });
      }
      return sortOrder === 'asc' ? cmp : -cmp;
    });

    return sorted;
  }, [
    searchQuery,
    sourceFilter,
    criticalityFilter,
    agentInstallFilter,
    subnetFilter,
    osFilter,
    timeFilter,
    sortKey,
    sortOrder,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAssets.length / pageSize));
  const pagedAssets = useMemo(
    () => filteredAssets.slice((page - 1) * pageSize, page * pageSize),
    [filteredAssets, page, pageSize]
  );

  const facetCounts = useMemo(() => {
    const bySource: Record<string, number> = {};
    const byCriticality: Record<string, number> = {};
    let totalPorts = 0;
    filteredAssets.forEach((row) => {
      bySource[row.source] = (bySource[row.source] || 0) + 1;
      byCriticality[row.criticality] = (byCriticality[row.criticality] || 0) + 1;
      totalPorts += row.ports.length;
    });
    return { bySource, byCriticality, totalPorts };
  }, [filteredAssets]);

  const activeFilterCount =
    (sourceFilter !== 'all' ? 1 : 0) +
    (criticalityFilter !== 'all' ? 1 : 0) +
    (agentInstallFilter !== 'all' ? 1 : 0) +
    (subnetFilter !== 'all' ? 1 : 0) +
    (osFilter !== 'all' ? 1 : 0) +
    (timeFilter !== 'all' ? 1 : 0) +
    (searchQuery.trim() ? 1 : 0);

  const handleSort = (key: string) => {
    const nextKey = key as SortKey;
    if (nextKey === sortKey) {
      setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(nextKey);
      setSortOrder('asc');
    }
  };

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      pushToast('success', `${label}已复制到剪贴板`, text);
    } catch {
      pushToast('error', '复制失败', '当前浏览器未授予剪贴板访问权限。');
    }
  };

  const columns: AegisTableColumn<AssetListRecord>[] = useMemo(
    () => [
      {
        key: 'ip',
        header: '资产 IP',
        sortable: true,
        widthClass: 'w-[150px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
              {r.ip}
            </div>
            <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500">
              {r.category} · {r.criticality}
            </p>
          </div>
        ),
      },
      {
        key: 'name',
        header: '资产名称',
        sortable: true,
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 text-xs font-medium text-slate-800 dark:text-slate-100 truncate">
              {r.name}
            </div>
            <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500 truncate">
              责任人 {r.owner}
            </p>
          </div>
        ),
      },
      {
        key: 'ports',
        header: '开放端口数',
        sortable: true,
        align: 'right',
        widthClass: 'w-[112px]',
        render: (r) => {
          const publicExposed = r.ports.filter((p) => p.exposure === '公网暴露').length;
          return (
            <div className="min-w-0 whitespace-nowrap">
              <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
                {r.ports.length}
              </span>
              <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                公网 {publicExposed}
              </p>
            </div>
          );
        },
      },
      {
        key: 'source',
        header: '来源',
        sortable: true,
        widthClass: 'w-[116px]',
        render: (r) => {
          const meta = SOURCE_META[r.source];
          return (
            <span className="inline-flex items-center gap-1.5 text-xs whitespace-nowrap">
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${meta.dotClass}`} />
              <span className={meta.textClass}>{SOURCE_LABEL[r.source]}</span>
            </span>
          );
        },
      },
      {
        key: 'subnet',
        header: '安全域（子网）',
        sortable: true,
        widthClass: 'w-[150px]',
        render: (r) => (
          <span className="font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums whitespace-nowrap">
            {r.subnet}
          </span>
        ),
      },
      {
        key: 'os',
        header: '操作系统',
        sortable: true,
        widthClass: 'w-[172px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 text-xs text-slate-800 dark:text-slate-100 truncate">
              {r.os}
            </div>
          </div>
        ),
      },
      {
        key: 'agentInstalled',
        header: '是否安装 AGENT',
        sortable: true,
        widthClass: 'w-[132px]',
        render: (r) => {
          const installed = isAgentInstalled(r.agentStatus);
          return (
            <div className="min-w-0 whitespace-nowrap">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                  installed
                    ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
                    : 'bg-slate-100 text-slate-500 dark:bg-white/10 dark:text-slate-400'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    installed
                      ? r.agentStatus === '在线'
                        ? 'bg-emerald-500'
                        : 'bg-amber-500'
                      : 'bg-slate-400'
                  }`}
                />
                {installed ? '已安装' : '未安装'}
              </span>
              {installed ? (
                <p className={`mt-0.5 leading-4 text-[11px] ${AGENT_STATUS_TEXT[r.agentStatus]}`}>
                  {r.agentStatus}
                </p>
              ) : null}
            </div>
          );
        },
      },
      {
        key: 'osHost',
        header: 'os_host',
        sortable: true,
        widthClass: 'w-[158px]',
        render: (r) => (
          <span className="font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
            {r.osHost}
          </span>
        ),
      },
      {
        key: 'discoveredAt',
        header: '发现时间',
        sortable: true,
        widthClass: 'w-[136px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 font-mono text-xs text-slate-700 dark:text-slate-200 tabular-nums">
              {r.discoveredAt}
            </div>
            <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500">
              {r.discoveredHoursAgo < 24
                ? `${r.discoveredHoursAgo} 小时前`
                : `${Math.round(r.discoveredHoursAgo / 24)} 天前`}
            </p>
          </div>
        ),
      },
    ],
    []
  );

  return (
    <div className="space-y-4">
      <PageHeader
        title="资产列表"
        subtitle="主机、容器与云工作负载统一台账 · 资产 IP / 端口 / 来源 / 安全域全景核对"
        actions={
          <div className="flex items-center gap-2">
            <AegisButton
              variant="default"
              leftIcon={<RefreshCw className="w-3.5 h-3.5 text-slate-600 dark:text-slate-300" />}
              onClick={() =>
                pushToast('success', '资产台账已刷新', `已同步最新发现记录，当前共 ${filteredAssets.length} 项资产。`)
              }
            >
              刷新台账
            </AegisButton>
            <AegisButton
              variant="default"
              leftIcon={<Cpu className="w-3.5 h-3.5" />}
              onClick={() => setDeployAgentOpen(true)}
            >
              AGENT 安装
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Network className="w-3.5 h-3.5" />}
              onClick={openAssetDiscovery}
            >
              资产发现
            </AegisButton>
          </div>
        }
      />

      {/* 顶部一体化四联 KPI 概览带（细条式，避免厚重卡片堆叠） */}
      <div
        className="rounded-2xl px-4 py-3 flex flex-wrap items-center gap-x-6 gap-y-2 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/72 dark:bg-[#161F33]/70 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
      >
        {[
          { icon: <Server className="w-3.5 h-3.5" />, label: '资产总数', value: filteredAssets.length, unit: '项' },
          { icon: <Globe className="w-3.5 h-3.5" />, label: '安全域', value: ASSET_SUBNETS.length, unit: '个' },
          { icon: <Hash className="w-3.5 h-3.5" />, label: '开放端口', value: facetCounts.totalPorts, unit: '个' },
          { icon: <ShieldCheck className="w-3.5 h-3.5" />, label: 'Agent 在线', value: filteredAssets.filter((r) => r.agentStatus === '在线').length, unit: '台' },
        ].map((stat) => (
          <div key={stat.label} className="flex items-center gap-2.5">
            <span className="w-7 h-7 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
              {stat.icon}
            </span>
            <div className="min-w-0">
              <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-4 whitespace-nowrap">
                {stat.label}
              </p>
              <p className="leading-5 font-mono text-sm font-semibold text-slate-900 dark:text-white tabular-nums whitespace-nowrap">
                {stat.value}
                <span className="ml-1 text-[11px] font-normal text-slate-400 dark:text-slate-500">
                  {stat.unit}
                </span>
              </p>
            </div>
          </div>
        ))}

        <div className="ml-auto flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
          <span className="font-mono tabular-nums">{facetCounts.byCriticality['核心'] || 0}</span>
          <span>核心资产</span>
          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
          <span className="font-mono tabular-nums">{activeFilterCount}</span>
          <span>项筛选生效</span>
        </div>
      </div>

      {/* 双排筛选控制卡 */}
      <div className="rounded-2xl backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/78 dark:bg-[#161F33]/76 shadow-[inset_0_1px_0_rgba(255,255,255,0.95)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] overflow-hidden">
        {/* 第一排：标题 + 计数 + 搜索 + 排序 */}
        <div className="px-4 py-3 flex flex-wrap items-center gap-3">
          <div className="flex items-baseline gap-2 min-w-0">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              资产台账
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
              共 {filteredAssets.length} 项 · 端口 {facetCounts.totalPorts} 个
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 ml-auto">
            <div className="w-[240px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索资产 IP、名称、安全域、os_host..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(1);
                }}
              />
            </div>
            <div className="w-[132px]">
              <AegisSelect
                variant="standard"
                value={timeFilter}
                onChange={(v) => {
                  setTimeFilter(v as TimeFilter);
                  setPage(1);
                }}
                options={[
                  { value: 'all', label: TIME_FILTER_LABEL.all },
                  { value: '24h', label: TIME_FILTER_LABEL['24h'] },
                  { value: '7d', label: TIME_FILTER_LABEL['7d'] },
                  { value: '30d', label: TIME_FILTER_LABEL['30d'] },
                ]}
              />
            </div>
          </div>
        </div>

        {/* 第二排：分段筛选器 + 属性下拉 + 重置 */}
        <div className="px-4 py-2.5 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/45 dark:bg-white/[0.015] flex flex-wrap items-center gap-2.5">
          <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]">
            {(
              [
                { id: 'all', label: '全部来源' },
                { id: 'agent', label: 'Agent' },
                { id: 'scan', label: '扫描' },
                { id: 'traffic', label: '流量' },
                { id: 'cmdb', label: 'CMDB' },
                { id: 'cloud', label: '云 API' },
              ] as { id: SourceFilter; label: string }[]
            ).map((opt) => {
              const active = sourceFilter === opt.id;
              const count =
                opt.id === 'all'
                  ? filteredAssets.length
                  : facetCounts.bySource[opt.id] || 0;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setSourceFilter(opt.id);
                    setPage(1);
                  }}
                  className={`inline-flex items-center gap-1 h-[27px] px-2.5 rounded-[9px] text-xs transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <span>{opt.label}</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-70">{count}</span>
                </button>
              );
            })}
          </div>

          <span aria-hidden="true" className="w-px h-4 bg-slate-200/80 dark:bg-white/[0.1]" />

          <div className="w-[168px]">
            <AegisSelect
              variant="standard"
              value={subnetFilter}
              onChange={(v) => {
                setSubnetFilter(v);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部安全域' },
                ...ASSET_SUBNETS.map((s) => ({ value: s, label: s })),
              ]}
            />
          </div>

          <div className="w-[186px]">
            <AegisSelect
              variant="standard"
              value={osFilter}
              onChange={(v) => {
                setOsFilter(v);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部操作系统' },
                ...ASSET_OS_FAMILIES.map((o) => ({ value: o, label: o })),
              ]}
            />
          </div>

          <div className="w-[148px]">
            <AegisSelect
              variant="standard"
              value={agentInstallFilter}
              onChange={(v) => {
                setAgentInstallFilter(v as AgentInstallFilter);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部 AGENT' },
                { value: 'installed', label: '已安装 AGENT' },
                { value: 'not_installed', label: '未安装 AGENT' },
              ]}
            />
          </div>

          <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]">
            {(
              [
                { id: 'all', label: '全部等级' },
                { id: '核心', label: '核心' },
                { id: '重要', label: '重要' },
                { id: '一般', label: '一般' },
              ] as { id: CriticalityFilter; label: string }[]
            ).map((opt) => {
              const active = criticalityFilter === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setCriticalityFilter(opt.id);
                    setPage(1);
                  }}
                  className={`inline-flex items-center gap-1 h-[27px] px-2.5 rounded-[9px] text-xs transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {opt.id !== 'all' && (
                    <span className={`w-1.5 h-1.5 rounded-full ${CRITICALITY_DOT[opt.id]}`} />
                  )}
                  <span>{opt.label}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={resetFilters}
            className="ml-auto inline-flex items-center gap-1.5 h-[27px] px-2.5 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3 h-3" />
            <span>重置筛选</span>
          </button>
        </div>
      </div>

      {/* 数据表 */}
      {filteredAssets.length === 0 ? (
        <AegisEmptyState
          variant="glass"
          title="暂无匹配的资产台账记录"
          description="当前搜索词或筛选条件未命中任何资产，可一键恢复全量台账视图。"
          actionLabel="重置全部筛选"
          onAction={resetFilters}
        />
      ) : (
        <>
          <AegisTable
            variant="glass"
            rowLines={2}
            onRowClick={(row) => setDetailAsset(row)}
            sortKey={sortKey}
            sortOrder={sortOrder}
            onSort={handleSort}
            rowKey={(r) => r.id}
            data={pagedAssets}
            emptyText="暂无匹配的资产台账记录"
            columns={columns}
            rowActions={[
              {
                id: 'copy-ip',
                label: '复制 IP',
                icon: <Copy className="w-3 h-3" />,
                onClick: (row) => handleCopy(row.ip, '资产 IP'),
              },
              {
                id: 'detail',
                label: '详情',
                tone: 'primary',
                icon: <Database className="w-3 h-3" />,
                onClick: (row) => setDetailAsset(row),
              },
            ]}
          />

          <AegisPagination
            variant="capsule-bar"
            currentPage={Math.min(page, totalPages)}
            totalPages={totalPages}
            totalItems={filteredAssets.length}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={(size) => {
              setPageSize(size);
              setPage(1);
            }}
          />
        </>
      )}

      {/* 资产详情抽屉：单层平铺 + 发丝线分区 */}
      <AegisDrawer
        open={Boolean(detailAsset)}
        onClose={() => setDetailAsset(null)}
        size="md"
        title={detailAsset?.name ?? ''}
        subtitle={
          detailAsset
            ? `${detailAsset.ip} · ${detailAsset.subnet} · 发现于 ${detailAsset.discoveredAt}`
            : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setDetailAsset(null)}>
              关闭
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Copy className="w-3.5 h-3.5" />}
              onClick={() => detailAsset && handleCopy(detailAsset.ip, '资产 IP')}
            >
              复制 IP
            </AegisButton>
          </>
        }
      >
        {detailAsset && (
          <div className="space-y-5">
            {/* 基本属性：单层平铺，发丝线分隔 */}
            <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.02] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {[
                { label: '资产 IP', value: detailAsset.ip, mono: true },
                { label: '资产名称', value: detailAsset.name, mono: false },
                { label: '安全域（子网）', value: detailAsset.subnet, mono: true },
                { label: '操作系统', value: detailAsset.os, mono: false },
                { label: 'os_host', value: detailAsset.osHost, mono: true },
                { label: '来源', value: SOURCE_LABEL[detailAsset.source], mono: false },
                { label: '发现时间', value: detailAsset.discoveredAt, mono: true },
              ].map((item) => (
                <div key={item.label} className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <span className="text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {item.label}
                  </span>
                  <span
                    className={`text-[13px] text-slate-800 dark:text-slate-100 text-right truncate ${
                      item.mono ? 'font-mono tabular-nums' : ''
                    }`}
                  >
                    {item.value}
                  </span>
                </div>
              ))}
            </div>

            {/* 归属与状态 */}
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-[11px] text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className={`w-1.5 h-1.5 rounded-full ${CRITICALITY_DOT[detailAsset.criticality]}`} />
                <span className={CRITICALITY_TEXT[detailAsset.criticality]}>{detailAsset.criticality}</span>
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>{detailAsset.category}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>责任人 {detailAsset.owner}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span className={AGENT_STATUS_TEXT[detailAsset.agentStatus]}>
                AGENT {isAgentInstalled(detailAsset.agentStatus) ? '已安装' : '未安装'}
                {isAgentInstalled(detailAsset.agentStatus) ? ` · ${detailAsset.agentStatus}` : ''}
              </span>
            </div>

            {/* 开放端口清单 */}
            <div>
              <div className="flex items-center justify-between gap-3 mb-2">
                <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  开放端口
                </h3>
                <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
                  共 {detailAsset.ports.length} 个
                </span>
              </div>
              <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.02] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                {detailAsset.ports.map((port) => (
                  <div
                    key={`${port.port}-${port.protocol}`}
                    className="px-4 py-2 flex items-center justify-between gap-3"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
                        {port.port}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                        {port.protocol}
                      </span>
                      <span className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                        {port.service}
                      </span>
                    </div>
                    <span
                      className={`text-[11px] whitespace-nowrap ${
                        port.exposure === '公网暴露'
                          ? 'text-rose-700 dark:text-rose-400 font-medium'
                          : port.exposure === '内网可达'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {port.exposure}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </AegisDrawer>

      <DeployAgentModal
        open={deployAgentOpen}
        onClose={() => setDeployAgentOpen(false)}
        onCopied={() => pushToast('success', '安装命令已复制', '请在目标主机以管理员/root 权限执行')}
      />

      <ScanTaskModals
        detailTask={null}
        onCloseDetail={() => {}}
        activeResultSubId={null}
        onBackToLogs={() => {}}
        onStartTask={() => {}}
        renderTaskDetailContent={() => null}
        createOpen={scanCreateOpen}
        onCloseCreate={() => setScanCreateOpen(false)}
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
        onCreateTask={handleCreateScanTask}
        deleteTarget={null}
        onCloseDelete={() => {}}
        onConfirmDelete={() => {}}
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
