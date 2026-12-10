import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  Boxes,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cloud,
  Copy,
  Cpu,
  Database,
  Download,
  Ghost,
  GitBranch,
  Globe,
  Hash,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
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
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  ASSET_OS_FAMILIES,
  AssetCategory,
  AssetCriticality,
  AssetListRecord,
  computeAssetRiskScore,
  getAssetRiskMeta,
  SOURCE_LABEL,
  ZombieConfig,
} from '../../data/assetListData';
import { inferSubnet24FromIp, isRfc1918Ip } from '../../data/baselineLearning';
import { useRiskDiscovery, ZombieVerifyConclusion } from '../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { AssetAttackPathDrawer } from './AssetAttackPathDrawer';
import { DeployAgentModal } from './DeployAgentModal';
import { ScanTaskModals } from './scan-task/ScanTaskModals';
import { DEFAULT_PORT_LIST, formatDateTime, SCAN_CATEGORIES } from './scan-task/scanTaskMeta';
import { LearningScopeModal } from './workbench/LearningScopeModal';
import { ZombieAssetPanel } from './ZombieAssetPanel';
import { ZombiePortProbeModal } from './ZombiePortProbeModal';
import { ZombieStatusBadge } from './ZombieStatusBadge';
import { ZombieThresholdModal } from './ZombieThresholdModal';

type CriticalityFilter = 'all' | AssetCriticality;
type AgentInstallFilter = 'all' | 'installed' | 'online' | 'offline' | 'not_installed';
type RiskLevelFilter = 'all' | 'high' | 'medium' | 'low';
type ZombieFilter = 'all' | 'yes' | 'no';
type TimeFilter = 'all' | '24h' | '7d' | '30d';
type SortKey =
  | 'ip'
  | 'name'
  | 'riskScore'
  | 'ports'
  | 'source'
  | 'subnet'
  | 'os'
  | 'agentInstalled'
  | 'discoveredAt'
  | 'updatedAt';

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

const CRITICALITY_BADGE: Record<AssetCriticality, string> = {
  核心: 'bg-rose-500/10 text-rose-600 dark:bg-rose-500/15 dark:text-rose-300 font-semibold',
  重要: 'bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300 font-medium',
  一般: 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400',
};

const CRITICALITY_TEXT: Record<AssetCriticality, string> = {
  核心: 'text-rose-600 dark:text-rose-400 font-medium',
  重要: 'text-amber-600 dark:text-amber-400 font-medium',
  一般: 'text-slate-500 dark:text-slate-400',
};

const AGENT_STATUS_SUB_TEXT: Record<AssetListRecord['agentStatus'], string> = {
  在线: 'text-emerald-600 dark:text-emerald-400',
  离线: 'text-amber-600 dark:text-amber-400',
  未部署: 'text-slate-400 dark:text-slate-500',
};

const CATEGORY_ICON: Record<AssetCategory, React.ReactNode> = {
  主机: <Server className="w-3.5 h-3.5" />,
  容器: <Boxes className="w-3.5 h-3.5" />,
  数据库: <Database className="w-3.5 h-3.5" />,
  网关: <Globe className="w-3.5 h-3.5" />,
  中间件: <Cpu className="w-3.5 h-3.5" />,
};

const SOURCE_STYLE: Record<
  AssetListRecord['source'],
  { icon: React.ReactNode; subLabel: string; colorClass: string }
> = {
  agent: {
    icon: <Cpu className="w-3 h-3 shrink-0" />,
    subLabel: '主机探针采集',
    colorClass: 'text-violet-600 dark:text-violet-300',
  },
  scan: {
    icon: <Radar className="w-3 h-3 shrink-0" />,
    subLabel: '端口主动探测',
    colorClass: 'text-emerald-600 dark:text-emerald-400',
  },
  traffic: {
    icon: <Activity className="w-3 h-3 shrink-0" />,
    subLabel: '旁路流量解析',
    colorClass: 'text-amber-600 dark:text-amber-400',
  },
  cmdb: {
    icon: <Database className="w-3 h-3 shrink-0" />,
    subLabel: '台账同步导入',
    colorClass: 'text-slate-600 dark:text-slate-300',
  },
  cloud: {
    icon: <Cloud className="w-3 h-3 shrink-0" />,
    subLabel: '云平台接口同步',
    colorClass: 'text-sky-600 dark:text-sky-400',
  },
};

function formatPortPreview(ports: AssetListRecord['ports']): string {
  if (ports.length === 0) return '暂无开放端口';
  const sorted = [...ports].sort((a, b) => {
    const rank = (exp: string) => (exp === '公网暴露' ? 0 : exp === '内网可达' ? 1 : 2);
    return rank(a.exposure) - rank(b.exposure) || a.port - b.port;
  });
  const head = sorted.slice(0, 3).map((p) => p.port).join(', ');
  return sorted.length > 3 ? `${head} +${sorted.length - 3}` : head;
}

function formatRelativeHours(hoursAgo: number): string {
  if (hoursAgo <= 0) return '刚刚';
  if (hoursAgo < 24) return `${hoursAgo} 小时前`;
  return `${Math.round(hoursAgo / 24)} 天前`;
}

function formatRelativeMinutes(minutesAgo: number): string {
  if (minutesAgo <= 1) return '刚刚';
  if (minutesAgo < 60) return `${minutesAgo} 分钟前`;
  const hours = Math.round(minutesAgo / 60);
  if (hours < 24) return `${hours} 小时前`;
  return `${Math.round(hours / 24)} 天前`;
}

function matchRiskFilter(score: number, filter: RiskLevelFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'high') return score >= 70;
  if (filter === 'medium') return score >= 40 && score < 70;
  return score < 40;
}

function sortValue(row: AssetListRecord, key: SortKey): string | number {
  switch (key) {
    case 'ip':
      return row.ip;
    case 'name':
      return row.name;
    case 'riskScore':
      return row.riskScore;
    case 'ports':
      return row.ports.length;
    case 'source':
      return SOURCE_LABEL[row.source];
    case 'subnet':
      return row.subnet;
    case 'os':
      return row.os;
    case 'agentInstalled':
      return row.agentStatus === '在线' ? 2 : row.agentStatus === '离线' ? 1 : 0;
    case 'discoveredAt':
      return row.discoveredAt;
    case 'updatedAt':
      return row.updatedAt;
    default:
      return '';
  }
}

export function AssetListView() {
  const {
    setScanTasks,
    assetList,
    assetSubnets,
    baselineRelations,
    learningPhase,
    addAssetRecord,
    updateAssetRecord,
    deleteAssetRecord,
    zombieConfig,
    zombieSyncCache,
    updateZombieConfig,
    verifyAssetZombiePorts,
    flushZombieListSync,
  } = useRiskDiscovery();

  const zombieButtonRef = useRef<HTMLSpanElement>(null);
  const tableContainerRef = useRef<HTMLDivElement>(null);
  const moreMenuRef = useRef<HTMLDivElement>(null);
  const importFileRef = useRef<HTMLInputElement>(null);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);
  const [zombiePanelOpen, setZombiePanelOpen] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [selectionMode, setSelectionMode] = useState(false);
  const [selectedAssetIds, setSelectedAssetIds] = useState<string[]>([]);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [criticalityFilter, setCriticalityFilter] = useState<CriticalityFilter>('all');
  const [riskLevelFilter, setRiskLevelFilter] = useState<RiskLevelFilter>('all');
  const [agentInstallFilter, setAgentInstallFilter] = useState<AgentInstallFilter>('all');
  const [zombieFilter, setZombieFilter] = useState<ZombieFilter>('all');
  const [subnetFilter, setSubnetFilter] = useState<string>('all');
  const [osFilter, setOsFilter] = useState<string>('all');
  const [timeFilter, setTimeFilter] = useState<TimeFilter>('all');
  const [sortKey, setSortKey] = useState<SortKey>('riskScore');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [detailAssetId, setDetailAssetId] = useState<string | null>(null);
  const [attackPathAssetId, setAttackPathAssetId] = useState<string | null>(null);
  const [zombiePortModalAssetId, setZombiePortModalAssetId] = useState<string | null>(null);
  const [zombieConfigModalOpen, setZombieConfigModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<AssetListRecord | null>(null);
  const [deletingAsset, setDeletingAsset] = useState<AssetListRecord | null>(null);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);
  const [deployAgentOpen, setDeployAgentOpen] = useState(false);
  const [scanCreateOpen, setScanCreateOpen] = useState(false);
  const [createTaskType, setCreateTaskType] = useState<ScanTabType>('asset');
  const [newTaskName, setNewTaskName] = useState('');
  const [newTaskTarget, setNewTaskTarget] = useState('10.60.66.0/24');
  const [newTaskPorts, setNewTaskPorts] = useState('1010');
  const [newTaskMode, setNewTaskMode] = useState<ScanScheduleMode>('manual');

  const [scopeModalOpen, setScopeModalOpen] = useState(false);
  const [addAssetOpen, setAddAssetOpen] = useState(false);
  const [newAssetIp, setNewAssetIp] = useState('');
  const [newAssetName, setNewAssetName] = useState('');
  const [newAssetSubnet, setNewAssetSubnet] = useState('');
  const [newAssetSubnetEdited, setNewAssetSubnetEdited] = useState(false);
  const [newAssetOs, setNewAssetOs] = useState('Linux 5.15 LTS');
  const [newAssetCategory, setNewAssetCategory] = useState<AssetCategory>('主机');
  const [newAssetCriticality, setNewAssetCriticality] = useState<AssetCriticality>('重要');
  const [newAssetOwner, setNewAssetOwner] = useState('安全运营部');
  const [addAssetError, setAddAssetError] = useState<string | null>(null);

  const [editIp, setEditIp] = useState('');
  const [editName, setEditName] = useState('');
  const [editSubnet, setEditSubnet] = useState('');
  const [editOs, setEditOs] = useState('');
  const [editOsHost, setEditOsHost] = useState('');
  const [editCategory, setEditCategory] = useState<AssetCategory>('主机');
  const [editCriticality, setEditCriticality] = useState<AssetCriticality>('重要');
  const [editOwner, setEditOwner] = useState('');
  const [editAgentStatus, setEditAgentStatus] = useState<AssetListRecord['agentStatus']>('在线');
  const [editError, setEditError] = useState<string | null>(null);

  const detailAsset = useMemo(
    () => assetList.find((a) => a.id === detailAssetId) ?? null,
    [assetList, detailAssetId]
  );

  const attackPathAsset = useMemo(
    () => assetList.find((a) => a.id === attackPathAssetId) ?? null,
    [assetList, attackPathAssetId]
  );

  const zombieAssets = useMemo(
    () => assetList.filter((a) => a.isZombie === 1),
    [assetList]
  );

  const zombiePortModalAsset = useMemo(
    () => assetList.find((a) => a.id === zombiePortModalAssetId) ?? null,
    [assetList, zombiePortModalAssetId]
  );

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
    setNewTaskTarget(assetSubnets[0] ?? '10.60.66.0/24');
    setNewTaskMode('manual');
    setScanCreateOpen(true);
  };

  const openAddAssetModal = () => {
    setNewAssetIp('');
    setNewAssetName('');
    setNewAssetSubnet('');
    setNewAssetSubnetEdited(false);
    setNewAssetOs('Linux 5.15 LTS');
    setNewAssetCategory('主机');
    setNewAssetCriticality('重要');
    setNewAssetOwner('安全运营部');
    setAddAssetError(null);
    setAddAssetOpen(true);
  };

  const handleNewIpChange = (val: string) => {
    setNewAssetIp(val);
    setAddAssetError(null);
    if (!newAssetSubnetEdited) {
      const inferred = inferSubnet24FromIp(val);
      setNewAssetSubnet(inferred);
    }
  };

  const handleAddAssetSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const res = addAssetRecord({
      ip: newAssetIp,
      name: newAssetName,
      subnet: newAssetSubnet,
      os: newAssetOs,
      category: newAssetCategory,
      criticality: newAssetCriticality,
      owner: newAssetOwner,
    });
    if (!res.ok) {
      setAddAssetError(res.error ?? '新增资产失败');
      return;
    }
    setAddAssetOpen(false);
    setPage(1);
    const asset = res.asset!;
    if (res.inRfc1918) {
      pushToast(
        'success',
        `已新增资产 ${asset.ip}`,
        '已写入资产台账，不自动产生访问关系；该 IP 属 RFC1918 私网，原本已在学习范围内。'
      );
    } else if (res.subnetAdded) {
      pushToast(
        'success',
        `已新增资产 ${asset.ip} · 子网已并入学习范围`,
        `子网 ${asset.subnet} 自保存起自动并入范围（不回溯历史流量），有实际流量且两端都在范围内才写入访问关系。`
      );
    } else {
      pushToast(
        'success',
        `已新增资产 ${asset.ip}`,
        `已写入资产台账（子网 ${asset.subnet} 已在范围内），不自动产生访问关系。`
      );
    }
  };

  const openEditAssetModal = (asset: AssetListRecord) => {
    setEditingAsset(asset);
    setEditIp(asset.ip);
    setEditName(asset.name);
    setEditSubnet(asset.subnet);
    setEditOs(asset.os);
    setEditOsHost(asset.osHost);
    setEditCategory(asset.category);
    setEditCriticality(asset.criticality);
    setEditOwner(asset.owner);
    setEditAgentStatus(asset.agentStatus);
    setEditError(null);
  };

  const handleEditAssetSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingAsset) return;
    const res = updateAssetRecord({
      id: editingAsset.id,
      ip: editIp,
      name: editName,
      subnet: editSubnet,
      os: editOs,
      osHost: editOsHost,
      category: editCategory,
      criticality: editCriticality,
      owner: editOwner,
      agentStatus: editAgentStatus,
    });
    if (!res.ok) {
      setEditError(res.error ?? '更新资产失败');
      return;
    }
    const updated = res.asset!;
    setEditingAsset(null);
    pushToast(
      'success',
      `已更新资产 ${updated.name}`,
      `${updated.ip} · ${updated.subnet} · 当前风险值 ${updated.riskScore}`
    );
  };

  useEffect(() => {
    if (!moreMenuOpen) return;
    const close = (e: MouseEvent) => {
      if (moreMenuRef.current?.contains(e.target as Node)) return;
      setMoreMenuOpen(false);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMoreMenuOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [moreMenuOpen]);

  const handleConfirmDeleteAsset = () => {
    if (!deletingAsset) return;
    const removed = deleteAssetRecord(deletingAsset.id);
    if (!removed) {
      setDeletingAsset(null);
      return;
    }
    if (detailAssetId === removed.id) setDetailAssetId(null);
    if (attackPathAssetId === removed.id) setAttackPathAssetId(null);
    setSelectedAssetIds((prev) => prev.filter((id) => id !== removed.id));
    setDeletingAsset(null);
    pushToast(
      'success',
      `已删除资产 ${removed.ip}`,
      `${removed.name}（${removed.subnet}）已从资产台账中移除。`
    );
  };

  const handleBulkDeleteAssets = () => {
    if (selectedAssetIds.length === 0) return;
    let removedCount = 0;
    selectedAssetIds.forEach((id) => {
      const removed = deleteAssetRecord(id);
      if (!removed) return;
      removedCount += 1;
      if (detailAssetId === removed.id) setDetailAssetId(null);
      if (attackPathAssetId === removed.id) setAttackPathAssetId(null);
    });
    setSelectedAssetIds([]);
    setBulkDeleting(false);
    setSelectionMode(false);
    pushToast(
      'success',
      `已批量删除 ${removedCount} 台资产`,
      '选中资产已从台账中移除。'
    );
  };

  const handleExportAssets = () => {
    const rows = filteredAssets.map((a) => ({
      ip: a.ip,
      name: a.name,
      subnet: a.subnet,
      os: a.os,
      category: a.category,
      criticality: a.criticality,
      owner: a.owner,
      riskScore: a.riskScore,
      source: a.source,
      agentStatus: a.agentStatus,
      isZombie: a.isZombie,
      noAccessZombie: a.noAccessZombie,
      inactivePortZombie: a.inactivePortZombie,
      lastAccessAt: a.lastAccessAt,
    }));
    const blob = new Blob([JSON.stringify(rows, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `asset-ledger-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
    pushToast(
      'success',
      `已导出 ${rows.length} 台资产`,
      '当前筛选结果已下载为 JSON 文件。'
    );
  };

  const handleImportAssetsFile = (file: File | null) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result ?? '[]'));
        const list = Array.isArray(parsed) ? parsed : [];
        pushToast(
          'success',
          `已读取导入文件 ${file.name}`,
          `检测到 ${list.length} 条资产记录（演示环境暂写入预览，未落库）。`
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

  const handleSubmitCreatedScanTask = (created: ScanTaskRecord, startImmediately: boolean) => {
    const nowText = formatDateTime();
    const taskToInsert: ScanTaskRecord = startImmediately
      ? {
          ...created,
          status: 'running',
          subTasks: [
            {
              id: `sub-${Date.now()}`,
              name: `${created.name}(${nowText})`,
              progress: 18,
              status: 'running',
              ...(created.tab === 'asset'
                ? { aliveHosts: 0, lastExecutedAt: nowText }
                : {
                    vulnCount: 0,
                    vulnBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                  }),
              createdAt: nowText,
            },
          ],
        }
      : created;
    setScanTasks((prev) => [taskToInsert, ...prev]);
    setScanCreateOpen(false);
    pushToast(
      startImmediately ? 'info' : 'success',
      startImmediately ? `已创建并启动${createCategory.label}` : `已创建${createCategory.label}`,
      startImmediately
        ? `${created.name} · 正在执行探测，可在「扫描任务」查看实时进度`
        : `${created.name} · 可在「扫描任务」中查看与调度`
    );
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
    handleSubmitCreatedScanTask(created, false);
  };

  const closeDetailDrawer = () => {
    const syncedCount = flushZombieListSync();
    setDetailAssetId(null);
    if (syncedCount > 0) {
      pushToast(
        'success',
        '列表与僵尸面板已同步',
        '已按本地验证缓存校正僵尸状态与原因标签（原因取交集，取消以缓存为准）。'
      );
    }
  };

  const handleRunZombieVerify = (
    asset: AssetListRecord,
    conclusion: ZombieVerifyConclusion
  ) => {
    const res = verifyAssetZombiePorts(asset.id, conclusion);
    if (!res.ok || !res.asset) return;

    if (conclusion === 'has_traffic') {
      pushToast(
        'success',
        `已立即取消僵尸标识 · ${asset.ip}`,
        '验证发现近期有效访问，已清空全部僵尸原因并恢复风险评分与攻击面，返回列表自动同步。'
      );
    } else if (conclusion === 'port_alive_only') {
      pushToast(
        res.asset.isZombie === 1 ? 'info' : 'success',
        res.asset.isZombie === 1
          ? `已清除「无活跃端口」· ${asset.ip}`
          : `已立即取消僵尸标识 · ${asset.ip}`,
        res.asset.isZombie === 1
          ? '端口已探通但近期仍无访问，已恢复风险分与攻击面，当前仅保留「无访问流量」。'
          : '端口已探通且无其他僵尸原因，已恢复正常状态。'
      );
    } else {
      pushToast(
        'info',
        `端口验证无结论 · ${asset.ip}`,
        '未观察到新增流量或端口状态变化，僵尸判定标记保持不变。'
      );
    }
  };

  const handleSaveZombieConfig = (nextConfig: ZombieConfig) => {
    const { zombieCount } = updateZombieConfig(nextConfig);
    setZombieConfigModalOpen(false);
    setPage(1);
    pushToast(
      'success',
      '僵尸判定配置已生效',
      `已用现有累计天数立即重算，当前共识别 ${zombieCount} 台僵尸资产，列表与面板均已刷新。`
    );
  };

  const resetFilters = () => {
    setSearchQuery('');
    setCriticalityFilter('all');
    setRiskLevelFilter('all');
    setAgentInstallFilter('all');
    setZombieFilter('all');
    setSubnetFilter('all');
    setOsFilter('all');
    setTimeFilter('all');
    setPage(1);
  };

  const kpiStats = useMemo(() => {
    let coreCount = 0;
    let importantCount = 0;
    let generalCount = 0;
    let highRiskCount = 0;
    let mediumRiskCount = 0;
    let lowRiskCount = 0;
    let riskSum = 0;
    let totalPorts = 0;
    let publicPorts = 0;
    let onlineAgents = 0;
    let offlineAgents = 0;
    let uninstalledAgents = 0;
    let zombieCount = 0;

    assetList.forEach((row) => {
      if (row.criticality === '核心') coreCount += 1;
      else if (row.criticality === '重要') importantCount += 1;
      else generalCount += 1;

      if (row.isZombie === 1) zombieCount += 1;

      riskSum += row.riskScore;
      if (row.riskScore >= 70) highRiskCount += 1;
      else if (row.riskScore >= 40) mediumRiskCount += 1;
      else lowRiskCount += 1;

      totalPorts += row.ports.length;
      publicPorts += row.ports.filter((p) => p.exposure === '公网暴露').length;

      if (row.agentStatus === '在线') onlineAgents += 1;
      else if (row.agentStatus === '离线') offlineAgents += 1;
      else uninstalledAgents += 1;
    });

    const total = assetList.length;
    return {
      total,
      coreCount,
      importantCount,
      generalCount,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      avgRiskScore: total > 0 ? Math.round(riskSum / total) : 0,
      totalPorts,
      publicPorts,
      onlineAgents,
      offlineAgents,
      uninstalledAgents,
      installedAgents: onlineAgents + offlineAgents,
      subnetCount: assetSubnets.length,
      zombieCount,
    };
  }, [assetList, assetSubnets.length]);

  const filteredAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const maxHours = TIME_FILTER_HOURS[timeFilter];

    const list = assetList.filter((row) => {
      if (criticalityFilter !== 'all' && row.criticality !== criticalityFilter) return false;
      if (!matchRiskFilter(row.riskScore, riskLevelFilter)) return false;
      if (zombieFilter === 'yes' && row.isZombie !== 1) return false;
      if (zombieFilter === 'no' && row.isZombie !== 0) return false;
      if (subnetFilter !== 'all' && row.subnet !== subnetFilter) return false;
      if (osFilter !== 'all' && row.os !== osFilter) return false;
      if (agentInstallFilter === 'installed' && !isAgentInstalled(row.agentStatus)) return false;
      if (agentInstallFilter === 'online' && row.agentStatus !== '在线') return false;
      if (agentInstallFilter === 'offline' && row.agentStatus !== '离线') return false;
      if (agentInstallFilter === 'not_installed' && isAgentInstalled(row.agentStatus)) return false;
      if (row.discoveredHoursAgo > maxHours) return false;
      if (!q) return true;
      return (
        row.ip.toLowerCase().includes(q) ||
        row.name.toLowerCase().includes(q) ||
        row.subnet.toLowerCase().includes(q) ||
        row.os.toLowerCase().includes(q) ||
        row.osHost.toLowerCase().includes(q) ||
        row.owner.toLowerCase().includes(q) ||
        String(row.riskScore).includes(q)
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
    assetList,
    searchQuery,
    criticalityFilter,
    riskLevelFilter,
    zombieFilter,
    agentInstallFilter,
    subnetFilter,
    osFilter,
    timeFilter,
    sortKey,
    sortOrder,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAssets.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedAssets = useMemo(
    () => filteredAssets.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filteredAssets, safePage, pageSize]
  );

  const filteredSummary = useMemo(() => {
    let totalPorts = 0;
    let highRisk = 0;
    let zombieCount = 0;
    filteredAssets.forEach((row) => {
      totalPorts += row.ports.length;
      if (row.riskScore >= 70) highRisk += 1;
      if (row.isZombie === 1) zombieCount += 1;
    });
    return { totalPorts, highRisk, zombieCount };
  }, [filteredAssets]);

  const activeFilterCount =
    (criticalityFilter !== 'all' ? 1 : 0) +
    (riskLevelFilter !== 'all' ? 1 : 0) +
    (zombieFilter !== 'all' ? 1 : 0) +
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
      setSortOrder(
        nextKey === 'riskScore' || nextKey === 'ports' || nextKey === 'updatedAt' || nextKey === 'discoveredAt'
          ? 'desc'
          : 'asc'
      );
    }
  };

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedIp(text);
      window.setTimeout(() => setCopiedIp((prev) => (prev === text ? null : prev)), 1500);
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
        widthClass: 'w-[14%] min-w-[178px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="flex items-center gap-1.5 leading-5">
              <span
                className={`font-mono text-[12.5px] font-semibold tabular-nums tracking-tight ${
                  r.isZombie === 1
                    ? 'text-slate-600 dark:text-slate-300 line-through decoration-slate-300 dark:decoration-slate-600 decoration-1'
                    : 'text-slate-900 dark:text-white'
                }`}
              >
                {r.ip}
              </span>
              {r.isZombie === 1 && <ZombieStatusBadge asset={r} size="compact" nowrap />}
              <button
                type="button"
                title="复制 IP"
                aria-label={`复制 IP ${r.ip}`}
                onClick={(e) => {
                  e.stopPropagation();
                  handleCopy(r.ip, '资产 IP');
                }}
                className="opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100 p-0.5 rounded hover:bg-violet-500/10 text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-all"
              >
                {copiedIp === r.ip ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
            </div>
            <div className="mt-1 flex items-center gap-1.5 leading-4 text-[11px]">
              <span className="text-slate-500 dark:text-slate-400">{r.category}</span>
              <span className={`inline-flex items-center rounded px-1.5 py-[1px] text-[10.5px] leading-tight ${CRITICALITY_BADGE[r.criticality]}`}>
                {r.criticality}
              </span>
            </div>
          </div>
        ),
      },
      {
        key: 'name',
        header: '资产名称',
        sortable: true,
        widthClass: 'w-[14%] min-w-[164px]',
        render: (r) => (
          <div className="flex items-center gap-2.5 min-w-0 whitespace-nowrap">
            <span className="w-7 h-7 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-100/75 dark:bg-white/[0.04] text-slate-500 dark:text-slate-300 flex items-center justify-center shrink-0">
              {CATEGORY_ICON[r.category]}
            </span>
            <div className="min-w-0 flex-1">
              <div
                title={r.name}
                className="leading-5 text-[12.5px] font-semibold text-slate-800 dark:text-slate-100 truncate"
              >
                {r.name}
              </div>
              <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500 truncate">
                责任人 · <span className="text-slate-500 dark:text-slate-400">{r.owner}</span>
              </p>
            </div>
          </div>
        ),
      },
      {
        key: 'riskScore',
        header: '风险值',
        sortable: true,
        align: 'left',
        widthClass: 'w-[8.5%] min-w-[108px]',
        render: (r) => {
          if (r.inactivePortZombie === 1) {
            return (
              <div className="min-w-0 whitespace-nowrap flex flex-col items-start">
                <div className="leading-5 flex items-center gap-1.5 tabular-nums">
                  <span className="font-mono text-[13.5px] font-bold text-slate-400 dark:text-slate-500">
                    0
                  </span>
                  <span className="inline-flex items-center rounded px-1.5 py-[1px] text-[10.5px] font-medium leading-tight bg-slate-200/75 dark:bg-white/[0.07] text-slate-500 dark:text-slate-400">
                    已清零
                  </span>
                </div>
                <p className="mt-1 leading-3 text-[10.5px] text-slate-400 dark:text-slate-500">
                  已移出攻击面
                </p>
              </div>
            );
          }

          const meta = getAssetRiskMeta(r.riskScore);
          return (
            <div className="min-w-0 whitespace-nowrap flex flex-col items-start">
              <div className="leading-5 flex items-center gap-1.5 tabular-nums">
                <span className={`font-mono text-[13.5px] font-bold ${meta.textClass}`}>
                  {r.riskScore}
                </span>
                <span className={`inline-flex items-center rounded px-1.5 py-[1px] text-[10.5px] font-medium leading-tight ${meta.subtleBgClass}`}>
                  {meta.level}
                </span>
              </div>
              <div className="mt-1.5 w-[74px] h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.09] overflow-hidden">
                <div
                  className={`h-full rounded-full ${meta.barClass}`}
                  style={{ width: `${Math.min(100, Math.max(8, r.riskScore))}%` }}
                />
              </div>
            </div>
          );
        },
      },
      {
        key: 'ports',
        header: '开放端口',
        sortable: true,
        align: 'left',
        widthClass: 'w-[9.5%] min-w-[116px]',
        render: (r) => {
          const publicExposed = r.ports.filter((p) => p.exposure === '公网暴露').length;
          return (
            <div className="min-w-0 whitespace-nowrap flex flex-col items-start">
              <div className="leading-5 flex items-baseline gap-1.5 tabular-nums">
                <span>
                  <span className="font-mono text-[12.5px] font-semibold text-slate-900 dark:text-white">
                    {r.ports.length}
                  </span>
                  <span className="ml-0.5 text-[11px] text-slate-400 dark:text-slate-500">个</span>
                </span>
                {publicExposed > 0 ? (
                  <span className="rounded px-1.5 py-[1px] bg-rose-500/10 text-rose-600 dark:text-rose-400 text-[10.5px] font-medium leading-tight">
                    公网 {publicExposed}
                  </span>
                ) : (
                  <span className="text-[10.5px] text-slate-400 dark:text-slate-500">
                    仅内网
                  </span>
                )}
              </div>
              <p
                title={r.ports.map((p) => `${p.port}/${p.protocol}(${p.service})`).join(', ')}
                className="mt-0.5 leading-4 font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums max-w-[128px] truncate"
              >
                {formatPortPreview(r.ports)}
              </p>
            </div>
          );
        },
      },
      {
        key: 'subnet',
        header: '安全域（子网）',
        sortable: true,
        widthClass: 'w-[10%] min-w-[128px]',
        render: (r) => {
          const isInternal = isRfc1918Ip(r.ip);
          return (
            <div className="min-w-0 whitespace-nowrap">
              <div className="leading-5 font-mono text-xs font-medium text-slate-700 dark:text-slate-200 tabular-nums">
                {r.subnet}
              </div>
              <p
                className={`mt-0.5 leading-4 text-[11px] ${
                  isInternal
                    ? 'text-slate-400 dark:text-slate-500'
                    : 'text-amber-600/90 dark:text-amber-400/90 font-medium'
                }`}
              >
                {isInternal ? '内网业务域' : '公网边界域'}
              </p>
            </div>
          );
        },
      },
      {
        key: 'os',
        header: '操作系统',
        sortable: true,
        widthClass: 'w-[13%] min-w-[152px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="flex items-center gap-1.5 leading-5 min-w-0">
              <Terminal className="w-3 h-3 text-slate-400 dark:text-slate-500 shrink-0" />
              <span
                title={r.os}
                className="text-xs font-medium text-slate-800 dark:text-slate-100 truncate"
              >
                {r.os}
              </span>
            </div>
            <p
              title={`系统指纹：${r.osHost}`}
              className="mt-0.5 pl-[18px] leading-4 font-mono text-[11px] text-slate-400 dark:text-slate-500 truncate"
            >
              {r.osHost}
            </p>
          </div>
        ),
      },
      {
        key: 'agentInstalled',
        header: 'Agent 状态',
        sortable: true,
        widthClass: 'w-[10%] min-w-[122px]',
        render: (r) => {
          if (r.agentStatus === '在线') {
            return (
              <span
                title="Agent 已安装并在线"
                className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-emerald-500/75 dark:border-emerald-400/55 bg-emerald-50/85 dark:bg-emerald-500/12 px-2.5 py-[3px] text-[11.5px] font-medium text-emerald-700 dark:text-emerald-300 whitespace-nowrap"
              >
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>Agent 已安装</span>
              </span>
            );
          }
          if (r.agentStatus === '离线') {
            return (
              <span
                title="Agent 已安装（当前离线）"
                className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-amber-400/80 dark:border-amber-400/50 bg-amber-50/85 dark:bg-amber-500/12 px-2.5 py-[3px] text-[11.5px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap"
              >
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                <span>Agent 离线</span>
              </span>
            );
          }
          return (
            <span
              title="未安装 Agent"
              className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-slate-300/95 dark:border-white/20 bg-slate-100/75 dark:bg-white/[0.04] px-2.5 py-[3px] text-[11.5px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
            >
              <AlertCircle className="w-3.5 h-3.5 shrink-0" />
              <span>未安装 Agent</span>
            </span>
          );
        },
      },
      {
        key: 'source',
        header: '发现方式',
        sortable: true,
        widthClass: 'w-[8%] min-w-[104px]',
        render: (r) => {
          const meta = SOURCE_STYLE[r.source];
          return (
            <div className="min-w-0 whitespace-nowrap">
              <div className={`inline-flex items-center gap-1.5 leading-5 text-xs font-medium ${meta.colorClass}`}>
                {meta.icon}
                <span>{SOURCE_LABEL[r.source]}</span>
              </div>
              <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500">
                {meta.subLabel}
              </p>
            </div>
          );
        },
      },
      {
        key: 'discoveredAt',
        header: '发现时间',
        sortable: true,
        widthClass: 'w-[9%] min-w-[122px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
              {r.discoveredAt}
            </div>
            <p className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
              {formatRelativeHours(r.discoveredHoursAgo)}
            </p>
          </div>
        ),
      },
      {
        key: 'updatedAt',
        header: '更新时间',
        sortable: true,
        widthClass: 'w-[9%] min-w-[122px]',
        render: (r) => (
          <div className="min-w-0 whitespace-nowrap">
            <div className="leading-5 font-mono text-xs font-medium text-slate-800 dark:text-slate-100 tabular-nums">
              {r.updatedAt}
            </div>
            <p
              className={`mt-0.5 leading-4 text-[11px] tabular-nums ${
                r.updatedMinutesAgo < 60
                  ? 'text-violet-600 dark:text-violet-300 font-medium'
                  : r.updatedMinutesAgo < 24 * 60
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            >
              {formatRelativeMinutes(r.updatedMinutesAgo)}
            </p>
          </div>
        ),
      },
    ],
    [copiedIp]
  );

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      {/* 极简页头：与两高一弱专项治理页保持完全一致的结构与按钮尺寸 */}
      <div className="flex shrink-0 flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            资产列表
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            主机、容器与云工作负载统一台账 · 风险评分、开放端口与安全域全景核对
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
          <span ref={zombieButtonRef} className="inline-flex">
            <AegisButton
              variant={zombiePanelOpen ? 'primary' : 'default'}
              size="table"
              aria-expanded={zombiePanelOpen}
              leftIcon={<Ghost className="w-3.5 h-3.5" />}
              onClick={() => setZombiePanelOpen((prev) => !prev)}
            >
              僵尸资产 ({zombieAssets.length})
            </AegisButton>
          </span>
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={() =>
              pushToast('success', '资产台账已刷新', `已同步最新资产快照，当前匹配 ${filteredAssets.length} 项资产。`)
            }
          >
            刷新台账
          </AegisButton>
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<Cpu className="w-3.5 h-3.5" />}
            onClick={() => setDeployAgentOpen(true)}
          >
            AGENT 安装
          </AegisButton>
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<Plus className="w-3.5 h-3.5" />}
            onClick={openAddAssetModal}
          >
            新增资产
          </AegisButton>
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<Network className="w-3.5 h-3.5" />}
            onClick={openAssetDiscovery}
          >
            资产发现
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
            {moreMenuOpen && (
              <div
                role="menu"
                className="absolute right-0 top-[calc(100%+6px)] z-[460] w-52 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] dark:shadow-[0_22px_48px_-12px_rgba(0,0,0,0.8)] p-1.5"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMoreMenuOpen(false);
                    if (selectedAssetIds.length > 0) {
                      setBulkDeleting(true);
                      return;
                    }
                    setSelectionMode(true);
                    pushToast('info', '已开启多选删除', '请勾选台账中的资产后，再次点击「更多 → 删除」确认。');
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.08] dark:hover:bg-rose-500/[0.14] transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5 shrink-0" />
                  <span>删除（多选）</span>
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
                    handleExportAssets();
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors"
                >
                  <Download className="w-3.5 h-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
                  <span>导出</span>
                </button>
              </div>
            )}
            <input
              ref={importFileRef}
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(e) => {
                handleImportAssetsFile(e.target.files?.[0] ?? null);
                e.target.value = '';
              }}
            />
          </div>
        </div>
      </div>

      {/* 顶部 4 指标概览：与两高一弱页面统一，默认收起为单行摘要条，支持一键展开 */}
      {kpiCollapsed ? (
        <section
          aria-label="资产列表概览收起摘要"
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
              <Server className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>资产总数</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.total}
              </strong>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                (核心 {kpiStats.coreCount})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setRiskLevelFilter((prev) => (prev === 'high' ? 'all' : 'high'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                riskLevelFilter === 'high'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>高风险资产</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.highRiskCount}
              </strong>
              <span className="text-[11px] font-mono text-rose-600/90 dark:text-rose-400/90">
                (均值 {kpiStats.avgRiskScore})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <Hash className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>开放端口</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.totalPorts}
              </strong>
              <span className="text-[11px] font-mono text-amber-600/90 dark:text-amber-400/90">
                (公网 {kpiStats.publicPorts})
              </span>
            </span>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setAgentInstallFilter((prev) => (prev === 'not_installed' ? 'all' : 'not_installed'));
                setPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                agentInstallFilter === 'not_installed'
                  ? 'text-amber-600 dark:text-amber-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>Agent 在线</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpiStats.onlineAgents}
              </strong>
              <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500">
                (未安装 {kpiStats.uninstalledAgents})
              </span>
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
          aria-label="资产全局统计概览"
          className="shrink-0 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          {/* 指标 1: 资产总数 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setCriticalityFilter('all');
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setCriticalityFilter('all');
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              criticalityFilter === 'all' && riskLevelFilter === 'all' && agentInstallFilter === 'all'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Server className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>资产总数</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                {kpiStats.subnetCount} 个安全域
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.total}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">项</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setCriticalityFilter((prev) => (prev === '核心' ? 'all' : '核心'));
                  setPage(1);
                }}
                className="text-rose-600 dark:text-rose-400 font-medium hover:underline underline-offset-2"
              >
                核心 {kpiStats.coreCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setCriticalityFilter((prev) => (prev === '重要' ? 'all' : '重要'));
                  setPage(1);
                }}
                className="hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
              >
                重要 {kpiStats.importantCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setCriticalityFilter((prev) => (prev === '一般' ? 'all' : '一般'));
                  setPage(1);
                }}
                className="hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                一般 {kpiStats.generalCount}
              </button>
            </div>
          </div>

          {/* 指标 2: 风险分布 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setRiskLevelFilter((prev) => (prev === 'high' ? 'all' : 'high'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setRiskLevelFilter((prev) => (prev === 'high' ? 'all' : 'high'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              riskLevelFilter === 'high'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>高风险资产</span>
              </span>
              <span className="text-[11px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
                均分 {kpiStats.avgRiskScore}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.highRiskCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">台</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setRiskLevelFilter((prev) => (prev === 'high' ? 'all' : 'high'));
                  setPage(1);
                }}
                className="text-rose-600 dark:text-rose-400 font-medium hover:underline underline-offset-2"
              >
                高风险 {kpiStats.highRiskCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setRiskLevelFilter((prev) => (prev === 'medium' ? 'all' : 'medium'));
                  setPage(1);
                }}
                className="hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
              >
                中风险 {kpiStats.mediumRiskCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setRiskLevelFilter((prev) => (prev === 'low' ? 'all' : 'low'));
                  setPage(1);
                }}
                className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors"
              >
                低风险 {kpiStats.lowRiskCount}
              </button>
            </div>
          </div>

          {/* 指标 3: 开放端口 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setSortKey('ports');
              setSortOrder('desc');
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setSortKey('ports');
                setSortOrder('desc');
                setPage(1);
              }
            }}
            className="rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15] bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Hash className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>开放端口</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">点击按端口降序</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.totalPorts}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-rose-600 dark:text-rose-400 font-medium">
                公网暴露 {kpiStats.publicPorts}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>内网端口 {Math.max(0, kpiStats.totalPorts - kpiStats.publicPorts)}</span>
            </div>
          </div>

          {/* 指标 4: Agent 纳管 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setAgentInstallFilter((prev) => (prev === 'installed' ? 'all' : 'installed'));
              setPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setAgentInstallFilter((prev) => (prev === 'installed' ? 'all' : 'installed'));
                setPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              agentInstallFilter !== 'all'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>Agent 覆盖</span>
              </span>
              <span className="text-[11px] font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpiStats.total > 0
                  ? `${Math.round((kpiStats.installedAgents / kpiStats.total) * 100)}%`
                  : '0%'}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpiStats.onlineAgents}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">台在线</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setAgentInstallFilter((prev) => (prev === 'online' ? 'all' : 'online'));
                  setPage(1);
                }}
                className="text-emerald-600 dark:text-emerald-400 font-medium hover:underline underline-offset-2"
              >
                在线 {kpiStats.onlineAgents}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setAgentInstallFilter((prev) => (prev === 'offline' ? 'all' : 'offline'));
                  setPage(1);
                }}
                className="hover:text-amber-600 dark:hover:text-amber-400 transition-colors"
              >
                离线 {kpiStats.offlineAgents}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setAgentInstallFilter((prev) =>
                    prev === 'not_installed' ? 'all' : 'not_installed'
                  );
                  setPage(1);
                }}
                className="hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                未安装 {kpiStats.uninstalledAgents}
              </button>
            </div>
          </div>
        </section>
      )}

      {learningPhase === 'learning' && (
        <div className="shrink-0 rounded-xl border border-violet-300/75 dark:border-violet-400/25 bg-violet-50/70 dark:bg-violet-500/[0.08] px-4 py-2 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-700 dark:text-slate-200">
            <span className="font-semibold text-violet-700 dark:text-violet-300 whitespace-nowrap">
              基线学习期进行中
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
            <span className="text-slate-600 dark:text-slate-300">
              新增资产自动并入对应子网学习范围，不自动生成访问关系且不回溯历史流量。
            </span>
          </div>
          <button
            type="button"
            onClick={() => setScopeModalOpen(true)}
            className="text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap cursor-pointer"
          >
            查看学习范围
          </button>
        </div>
      )}

      <ZombieAssetPanel
        open={zombiePanelOpen}
        zombieAssets={zombieAssets}
        config={zombieConfig}
        activeSearchIp={searchQuery}
        anchorRef={zombieButtonRef}
        widthAnchorRef={tableContainerRef}
        onLocateIp={(ip) => {
          setSearchQuery(ip);
          setZombieFilter('all');
          setPage(1);
          pushToast('info', `已写入搜索条件 ${ip}`, '下方资产列表已刷新并定位至该资产。');
        }}
        onOpenPorts={(asset) => setZombiePortModalAssetId(asset.id)}
        onOpenDetail={(asset) => setDetailAssetId(asset.id)}
        onOpenConfig={() => setZombieConfigModalOpen(true)}
        onShowZombieRowsOnly={() => {
          setZombieFilter('yes');
          setPage(1);
          pushToast('info', '已切换为仅看僵尸行', '下方资产台账已按僵尸资产过滤。');
        }}
        onCollapse={() => setZombiePanelOpen(false)}
      />

      <div ref={tableContainerRef} className="relative flex min-h-0 flex-1 flex-col gap-3">
      {/* 资产台账筛选工具栏（含是否僵尸资产过滤） */}
      <div className="shrink-0 rounded-2xl backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-[#161F33]/80 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] overflow-hidden">
        {/* 第一排：台账标题 + 摘要计数 + 风险分层快筛 + 搜索 */}
        <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-baseline gap-2.5 min-w-0">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              资产台账
            </h2>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
              共 {filteredAssets.length} 项 · 高风险 {filteredSummary.highRisk} 台 · 僵尸{' '}
              {filteredSummary.zombieCount} 台 · 端口 {filteredSummary.totalPorts} 个
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 ml-auto">
            <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]">
              {(
                [
                  { id: 'all', label: '全部风险' },
                  { id: 'high', label: '高风险' },
                  { id: 'medium', label: '中风险' },
                  { id: 'low', label: '低风险' },
                ] as { id: RiskLevelFilter; label: string }[]
              ).map((opt) => {
                const active = riskLevelFilter === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => {
                      setRiskLevelFilter(opt.id);
                      setPage(1);
                    }}
                    className={`inline-flex items-center h-[27px] px-2.5 rounded-[9px] text-xs transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <div className="w-[260px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索 IP、名称、安全域、系统指纹..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(1);
                }}
                onClear={() => {
                  setSearchQuery('');
                  setPage(1);
                }}
              />
            </div>
          </div>
        </div>

        {/* 第二排：重要等级 + 安全域 + 操作系统 + Agent 状态 + 发现时间 + 重置 */}
        <div className="px-4 py-2 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] flex flex-wrap items-center gap-2.5">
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
                  className={`inline-flex items-center h-[27px] px-2.5 rounded-[9px] text-xs transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          <span aria-hidden="true" className="w-px h-4 bg-slate-200/80 dark:bg-white/[0.1]" />

          <div className="w-[164px]">
            <AegisSelect
              variant="standard"
              value={subnetFilter}
              onChange={(v) => {
                setSubnetFilter(v);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部安全域' },
                ...assetSubnets.map((s) => ({ value: s, label: s })),
              ]}
            />
          </div>

          <div className="w-[184px]">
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

          <div className="w-[146px]">
            <AegisSelect
              variant="standard"
              value={agentInstallFilter}
              onChange={(v) => {
                setAgentInstallFilter(v as AgentInstallFilter);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '全部 Agent 状态' },
                { value: 'installed', label: '已安装（全部）' },
                { value: 'online', label: 'Agent 在线' },
                { value: 'offline', label: 'Agent 离线' },
                { value: 'not_installed', label: '未安装 Agent' },
              ]}
            />
          </div>

          <div className="w-[144px]">
            <AegisSelect
              variant="standard"
              value={zombieFilter}
              onChange={(v) => {
                setZombieFilter(v as ZombieFilter);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '是否僵尸：全部' },
                { value: 'yes', label: '是否僵尸：是' },
                { value: 'no', label: '是否僵尸：否' },
              ]}
            />
          </div>

          <div className="w-[126px]">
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

          <button
            type="button"
            onClick={resetFilters}
            disabled={activeFilterCount === 0}
            className="ml-auto inline-flex items-center gap-1.5 h-[27px] px-2.5 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] disabled:opacity-45 disabled:pointer-events-none transition-colors whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3 h-3" />
            <span>重置筛选{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}</span>
          </button>
        </div>
      </div>

      {selectionMode && (
        <div className="shrink-0 rounded-xl border border-violet-300/70 dark:border-violet-400/25 bg-violet-50/70 dark:bg-violet-500/[0.08] px-3.5 py-2 flex flex-wrap items-center justify-between gap-2.5">
          <span className="text-xs text-slate-700 dark:text-slate-200">
            多选删除已开启 · 已选{' '}
            <strong className="font-mono tabular-nums text-violet-700 dark:text-violet-300">
              {selectedAssetIds.length}
            </strong>{' '}
            台
          </span>
          <div className="flex items-center gap-2 shrink-0">
            <AegisButton
              variant="default"
              size="table"
              onClick={() => {
                setSelectionMode(false);
                setSelectedAssetIds([]);
              }}
            >
              取消多选
            </AegisButton>
            <AegisButton
              variant="danger"
              size="table"
              disabled={selectedAssetIds.length === 0}
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={() => setBulkDeleting(true)}
            >
              删除所选 ({selectedAssetIds.length})
            </AegisButton>
          </div>
        </div>
      )}

      {/* 数据表（自适应占满剩余视口高度，表头吸顶、表内滚动） */}
      {filteredAssets.length === 0 ? (
        <div className="flex min-h-0 flex-1 flex-col justify-center">
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的资产台账记录"
            description="当前搜索词或筛选条件未命中任何资产，可一键恢复全量台账视图。"
            actionLabel="重置全部筛选"
            onAction={resetFilters}
          />
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          <AegisTable
            variant="glass"
            rowLines={2}
            compact
            fillHeight
            tableClassName="min-w-[1180px]"
            selectable={selectionMode}
            selectedKeys={selectedAssetIds}
            onToggleRow={(key) => {
              setSelectedAssetIds((prev) =>
                prev.includes(key) ? prev.filter((id) => id !== key) : [...prev, key]
              );
            }}
            onToggleAll={() => {
              const pageIds = pagedAssets.map((r) => r.id);
              const allSelected =
                pageIds.length > 0 && pageIds.every((id) => selectedAssetIds.includes(id));
              setSelectedAssetIds((prev) =>
                allSelected
                  ? prev.filter((id) => !pageIds.includes(id))
                  : [...new Set([...prev, ...pageIds])]
              );
            }}
            rowClassName={(r) =>
              r.isZombie === 1
                ? 'bg-slate-100/75 dark:bg-slate-800/35 hover:bg-slate-200/45 dark:hover:bg-slate-800/55'
                : ''
            }
            rowActionsNeutral={(r) => r.isZombie === 1}
            onRowClick={(row) => setDetailAssetId(row.id)}
            sortKey={sortKey}
            sortOrder={sortOrder}
            onSort={handleSort}
            rowKey={(r) => r.id}
            data={pagedAssets}
            emptyText="暂无匹配的资产台账记录"
            columns={columns}
            rowActions={[
              {
                id: 'detail',
                label: '详情',
                tone: 'primary',
                icon: <Database className="w-3 h-3" />,
                onClick: (row) => setDetailAssetId(row.id),
              },
              {
                id: 'attack-path',
                label: '攻击路径',
                icon: <GitBranch className="w-3 h-3" />,
                onClick: (row) => setAttackPathAssetId(row.id),
              },
              {
                id: 'edit',
                label: '编辑',
                icon: <Pencil className="w-3 h-3" />,
                onClick: (row) => openEditAssetModal(row),
              },
              {
                id: 'delete',
                label: '删除',
                tone: 'danger',
                icon: <Trash2 className="w-3 h-3" />,
                onClick: (row) => setDeletingAsset(row),
              },
            ]}
          />

          <div className="shrink-0">
            <AegisPagination
              variant="capsule-bar"
              currentPage={safePage}
              totalPages={totalPages}
              totalItems={filteredAssets.length}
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

      {/* 资产详情抽屉：单层平铺 + 发丝线分区 + 僵尸状态与端口验证乐观同步 */}
      <AegisDrawer
        open={Boolean(detailAsset)}
        onClose={closeDetailDrawer}
        size="md"
        title={detailAsset?.name ?? ''}
        subtitle={
          detailAsset
            ? `${detailAsset.ip} · ${detailAsset.subnet} · 更新于 ${detailAsset.updatedAt}`
            : undefined
        }
        headerExtra={
          detailAsset && detailAsset.isZombie === 1 ? (
            <ZombieStatusBadge asset={detailAsset} size="header" showOutOfSurfaceNote />
          ) : undefined
        }
        footerLeft={
          detailAsset ? (
            <AegisButton
              variant="danger"
              size="table"
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={() => setDeletingAsset(detailAsset)}
            >
              删除
            </AegisButton>
          ) : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={closeDetailDrawer}>
              关闭
            </AegisButton>
            {detailAsset && (
              <>
                <AegisButton
                  variant="default"
                  leftIcon={<Pencil className="w-3.5 h-3.5" />}
                  onClick={() => openEditAssetModal(detailAsset)}
                >
                  编辑
                </AegisButton>
                <AegisButton
                  variant="primary"
                  leftIcon={<GitBranch className="w-3.5 h-3.5" />}
                  onClick={() => {
                    const id = detailAsset.id;
                    closeDetailDrawer();
                    setAttackPathAssetId(id);
                  }}
                >
                  攻击路径
                </AegisButton>
              </>
            )}
          </>
        }
      >
        {detailAsset && (() => {
          const riskMeta = getAssetRiskMeta(detailAsset.riskScore);
          const publicExposedCount = detailAsset.ports.filter(
            (p) => p.exposure === '公网暴露'
          ).length;
          const syncEntry = zombieSyncCache[detailAsset.id];

          return (
            <div className="space-y-5">
              {/* 顶部风险与纳管概要条 */}
              <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] px-4 py-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">资产综合风险值</p>
                  {detailAsset.inactivePortZombie === 1 ? (
                    <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                      <span className="font-mono text-2xl font-bold leading-none text-slate-400 dark:text-slate-500">
                        0
                      </span>
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                        无活跃端口已清零 · 已移出攻击面
                      </span>
                    </div>
                  ) : (
                    <div className="mt-1 flex items-baseline gap-2 tabular-nums">
                      <span className={`font-mono text-2xl font-bold leading-none ${riskMeta.textClass}`}>
                        {detailAsset.riskScore}
                      </span>
                      <span className={`text-xs font-medium ${riskMeta.textClass}`}>
                        {riskMeta.level}
                      </span>
                    </div>
                  )}
                </div>
                <div className="text-right text-[11px] text-slate-500 dark:text-slate-400 space-y-1 tabular-nums">
                  <div>
                    <span>开放端口 </span>
                    <strong className="font-mono text-slate-800 dark:text-slate-100">
                      {detailAsset.ports.length}
                    </strong>
                    <span>（公网 {publicExposedCount}）</span>
                  </div>
                  <div className={AGENT_STATUS_SUB_TEXT[detailAsset.agentStatus]}>
                    Agent {isAgentInstalled(detailAsset.agentStatus) ? `已安装 · ${detailAsset.agentStatus}` : '未安装'}
                  </div>
                </div>
              </div>

              {/* 端口存活与访问验证（支持乐观更新 + 返回列表交集同步） */}
              <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-white/[0.025] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Ghost className="w-4 h-4 text-slate-500 dark:text-slate-300" />
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      僵尸状态与端口存活验证
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                    是否僵尸={detailAsset.isZombie} · 无访问={detailAsset.noAccessZombie} · 无活跃端口={detailAsset.inactivePortZombie}
                  </span>
                </div>

                <div className="grid grid-cols-3 gap-2 text-[11px]">
                  <div className="rounded-xl bg-slate-50 dark:bg-white/[0.03] border border-slate-200/70 dark:border-white/[0.06] px-2.5 py-2">
                    <div className="text-slate-400 dark:text-slate-500">连续无访问</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                      {detailAsset.noAccessDays} 天
                      <span className="font-normal text-slate-400"> / {zombieConfig.noAccessThresholdDays}d</span>
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 dark:bg-white/[0.03] border border-slate-200/70 dark:border-white/[0.06] px-2.5 py-2">
                    <div className="text-slate-400 dark:text-slate-500">探活失败</div>
                    <div className="mt-0.5 font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                      {detailAsset.probeFailDays} 天
                      <span className="font-normal text-slate-400"> / {zombieConfig.inactivePortThresholdDays}d</span>
                    </div>
                  </div>
                  <div className="rounded-xl bg-slate-50 dark:bg-white/[0.03] border border-slate-200/70 dark:border-white/[0.06] px-2.5 py-2">
                    <div className="text-slate-400 dark:text-slate-500">最近访问</div>
                    <div className="mt-0.5 font-mono font-medium text-slate-700 dark:text-slate-200 truncate tabular-nums">
                      {detailAsset.lastAccessAt.slice(5)}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                    onClick={() => handleRunZombieVerify(detailAsset, 'has_traffic')}
                  >
                    验证有近期访问
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<Network className="w-3.5 h-3.5" />}
                    onClick={() => handleRunZombieVerify(detailAsset, 'port_alive_only')}
                  >
                    仅探通端口（无访问）
                  </AegisButton>
                  <AegisButton
                    variant="ghost"
                    size="table"
                    onClick={() => handleRunZombieVerify(detailAsset, 'inconclusive')}
                  >
                    验证无结论
                  </AegisButton>
                </div>

                {syncEntry && (
                  <p className="text-[11px] text-violet-700 dark:text-violet-300 leading-relaxed">
                    {syncEntry.serverSyncedAt
                      ? `服务端校对完成（${syncEntry.serverSyncedAt.slice(11)}）：已按「原因取交集、取消以本地验证为准」锁定结果，关闭详情返回列表即同步刷新。`
                      : `已按验证结论即时乐观更新本地状态（${syncEntry.verifiedAt.slice(11)}），正在后台校对并已标记列表待同步...`}
                  </p>
                )}
              </div>

              {/* 基本属性：单层平铺，发丝线分隔 */}
              <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.02] divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                {[
                  { label: '资产 IP', value: detailAsset.ip, mono: true },
                  { label: '资产名称', value: detailAsset.name, mono: false },
                  { label: '安全域（子网）', value: detailAsset.subnet, mono: true },
                  { label: '操作系统', value: detailAsset.os, mono: false },
                  { label: '系统指纹', value: detailAsset.osHost, mono: true },
                  { label: '发现方式', value: SOURCE_LABEL[detailAsset.source], mono: false },
                  { label: '发现时间', value: detailAsset.discoveredAt, mono: true },
                  { label: '更新时间', value: detailAsset.updatedAt, mono: true },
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

              {/* 归属与类别 */}
              <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[11px] text-slate-500 dark:text-slate-400 px-1">
                <span className={CRITICALITY_TEXT[detailAsset.criticality]}>
                  {detailAsset.criticality}资产
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span>{detailAsset.category}</span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span>责任人 {detailAsset.owner}</span>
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
                            ? 'text-rose-600 dark:text-rose-400 font-medium'
                            : port.exposure === '内网可达'
                            ? 'text-amber-600 dark:text-amber-400'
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
          );
        })()}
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
        onSubmitCreatedTask={handleSubmitCreatedScanTask}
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

      <AegisModal
        open={addAssetOpen}
        onClose={() => setAddAssetOpen(false)}
        size="standard"
        title="新增 IP 资产"
        subtitle="写入资产台账并自动将该资产子网并入学习范围（不可手改范围外流量的回溯）"
        footer={
          <div className="flex items-center justify-end gap-2">
            <AegisButton variant="default" onClick={() => setAddAssetOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              type="submit"
              form="add-asset-form"
              disabled={!newAssetIp.trim()}
            >
              保存资产
            </AegisButton>
          </div>
        }
      >
        <form id="add-asset-form" onSubmit={handleAddAssetSubmit} className="space-y-3.5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                资产 IP <span className="text-rose-500">*</span>
              </span>
              <input
                type="text"
                value={newAssetIp}
                onChange={(e) => handleNewIpChange(e.target.value)}
                placeholder="例如 198.51.100.88 或 10.24.99.10"
                className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                所属子网（保存后自动并入学习范围）
              </span>
              <input
                type="text"
                value={newAssetSubnet}
                onChange={(e) => {
                  setNewAssetSubnet(e.target.value);
                  setNewAssetSubnetEdited(true);
                  setAddAssetError(null);
                }}
                placeholder="自动推导 /24（如 198.51.100.0/24）"
                className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                资产名称
              </span>
              <input
                type="text"
                value={newAssetName}
                onChange={(e) => setNewAssetName(e.target.value)}
                placeholder="可选，如 partner-edge-node"
                className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                操作系统
              </span>
              <input
                type="text"
                value={newAssetOs}
                onChange={(e) => setNewAssetOs(e.target.value)}
                className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                资产类型
              </span>
              <AegisSelect
                variant="standard"
                value={newAssetCategory}
                onChange={(v) => setNewAssetCategory(v as AssetCategory)}
                options={[
                  { value: '主机', label: '主机' },
                  { value: '容器', label: '容器' },
                  { value: '数据库', label: '数据库' },
                  { value: '网关', label: '网关' },
                  { value: '中间件', label: '中间件' },
                ]}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                重要等级
              </span>
              <AegisSelect
                variant="standard"
                value={newAssetCriticality}
                onChange={(v) => setNewAssetCriticality(v as AssetCriticality)}
                options={[
                  { value: '核心', label: '核心' },
                  { value: '重要', label: '重要' },
                  { value: '一般', label: '一般' },
                ]}
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                责任人
              </span>
              <input
                type="text"
                value={newAssetOwner}
                onChange={(e) => setNewAssetOwner(e.target.value)}
                className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
              />
            </label>
          </div>

          {newAssetIp.trim() && (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-slate-900/50 px-3.5 py-2.5 text-[11.5px] text-slate-600 dark:text-slate-300 space-y-1">
              {isRfc1918Ip(newAssetIp.trim()) ? (
                <p>
                  该 IP 属于 <span className="font-semibold text-slate-900 dark:text-white">RFC1918 私网</span>，原本已在学习范围内；保存仅写入资产台账，不自动生成访问关系。
                </p>
              ) : (
                <p>
                  该 IP 在 RFC1918 之外：保存成功起，子网{' '}
                  <span className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    {newAssetSubnet || inferSubnet24FromIp(newAssetIp.trim())}
                  </span>{' '}
                  将自动并入学习范围，之后产生且两端都在范围内的真实流量才入库（不回溯历史流量）。
                </p>
              )}
            </div>
          )}

          {addAssetError && (
            <p className="text-[12px] text-rose-600 dark:text-rose-400">{addAssetError}</p>
          )}
        </form>
      </AegisModal>

      <AssetAttackPathDrawer
        asset={attackPathAsset}
        allAssets={assetList}
        baselineRelations={baselineRelations}
        onClose={() => setAttackPathAssetId(null)}
        onOpenDetail={(a) => setDetailAssetId(a.id)}
        onOpenDeployAgent={() => setDeployAgentOpen(true)}
      />

      {/* 编辑资产弹窗 */}
      <AegisModal
        open={Boolean(editingAsset)}
        onClose={() => setEditingAsset(null)}
        size="standard"
        title="编辑资产"
        subtitle={editingAsset ? `${editingAsset.name} · ${editingAsset.ip}` : undefined}
        footer={
          <div className="flex items-center justify-end gap-2">
            <AegisButton variant="default" onClick={() => setEditingAsset(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              type="submit"
              form="edit-asset-form"
              disabled={!editIp.trim()}
            >
              保存修改
            </AegisButton>
          </div>
        }
      >
        {editingAsset && (() => {
          const previewScore = computeAssetRiskScore({
            criticality: editCriticality,
            ports: editingAsset.ports,
            agentStatus: editAgentStatus,
            os: editOs,
          });
          const previewMeta = getAssetRiskMeta(previewScore);

          return (
            <form id="edit-asset-form" onSubmit={handleEditAssetSubmit} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    资产 IP <span className="text-rose-500">*</span>
                  </span>
                  <input
                    type="text"
                    value={editIp}
                    onChange={(e) => {
                      setEditIp(e.target.value);
                      setEditError(null);
                    }}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    安全域（子网）
                  </span>
                  <input
                    type="text"
                    value={editSubnet}
                    onChange={(e) => {
                      setEditSubnet(e.target.value);
                      setEditError(null);
                    }}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    资产名称
                  </span>
                  <input
                    type="text"
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    责任人
                  </span>
                  <input
                    type="text"
                    value={editOwner}
                    onChange={(e) => setEditOwner(e.target.value)}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    操作系统
                  </span>
                  <input
                    type="text"
                    value={editOs}
                    onChange={(e) => setEditOs(e.target.value)}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    系统指纹
                  </span>
                  <input
                    type="text"
                    value={editOsHost}
                    onChange={(e) => setEditOsHost(e.target.value)}
                    className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    资产类型
                  </span>
                  <AegisSelect
                    variant="standard"
                    value={editCategory}
                    onChange={(v) => setEditCategory(v as AssetCategory)}
                    options={[
                      { value: '主机', label: '主机' },
                      { value: '容器', label: '容器' },
                      { value: '数据库', label: '数据库' },
                      { value: '网关', label: '网关' },
                      { value: '中间件', label: '中间件' },
                    ]}
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    重要等级
                  </span>
                  <AegisSelect
                    variant="standard"
                    value={editCriticality}
                    onChange={(v) => setEditCriticality(v as AssetCriticality)}
                    options={[
                      { value: '核心', label: '核心' },
                      { value: '重要', label: '重要' },
                      { value: '一般', label: '一般' },
                    ]}
                  />
                </label>
                <label className="flex flex-col gap-1">
                  <span className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    Agent 状态
                  </span>
                  <AegisSelect
                    variant="standard"
                    value={editAgentStatus}
                    onChange={(v) =>
                      setEditAgentStatus(v as AssetListRecord['agentStatus'])
                    }
                    options={[
                      { value: '在线', label: 'Agent 已安装（在线）' },
                      { value: '离线', label: 'Agent 离线' },
                      { value: '未部署', label: '未安装 Agent' },
                    ]}
                  />
                </label>
              </div>

              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-slate-900/50 px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
                <span className="text-slate-500 dark:text-slate-400">
                  {editingAsset.inactivePortZombie === 1
                    ? '当前因「无活跃端口」风险分清零（以下为基础评估分，验证端口存活后恢复）'
                    : '保存后预计综合风险值（结合端口暴露与 Agent 覆盖动态重算）'}
                </span>
                <span className="inline-flex items-center gap-1.5 font-mono tabular-nums shrink-0">
                  <strong
                    className={`text-sm font-bold ${
                      editingAsset.inactivePortZombie === 1
                        ? 'text-slate-400 dark:text-slate-500'
                        : previewMeta.textClass
                    }`}
                  >
                    {editingAsset.inactivePortZombie === 1 ? 0 : previewScore}
                  </strong>
                  <span
                    className={`rounded px-1.5 py-[1px] text-[10.5px] font-medium ${
                      editingAsset.inactivePortZombie === 1
                        ? 'bg-slate-200/75 dark:bg-white/[0.07] text-slate-500 dark:text-slate-400'
                        : previewMeta.subtleBgClass
                    }`}
                  >
                    {editingAsset.inactivePortZombie === 1
                      ? `已清零（基础 ${previewScore}）`
                      : previewMeta.level}
                  </span>
                </span>
              </div>

              {editError && (
                <p className="text-[12px] text-rose-600 dark:text-rose-400">{editError}</p>
              )}
            </form>
          );
        })()}
      </AegisModal>

      {/* 删除资产确认弹窗 */}
      <AegisModal
        open={Boolean(deletingAsset)}
        onClose={() => setDeletingAsset(null)}
        variant="danger"
        size="standard"
        title="确认删除资产"
        subtitle="删除后该资产将从台账列表中移除，不可撤销"
        footer={
          <div className="flex items-center justify-end gap-2">
            <AegisButton variant="default" onClick={() => setDeletingAsset(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="danger"
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={handleConfirmDeleteAsset}
            >
              确认删除
            </AegisButton>
          </div>
        }
      >
        {deletingAsset && (
          <div className="space-y-3">
            <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
              即将从资产台账中永久移除以下资产记录：
            </p>
            <div className="rounded-2xl border border-rose-200/75 dark:border-rose-500/25 bg-rose-50/60 dark:bg-rose-500/[0.06] px-4 py-3 space-y-1.5 text-xs">
              <div className="flex items-center justify-between gap-3">
                <span className="font-semibold text-slate-900 dark:text-white">
                  {deletingAsset.name}
                </span>
                <span className={`rounded px-1.5 py-[1px] text-[10.5px] ${CRITICALITY_BADGE[deletingAsset.criticality]}`}>
                  {deletingAsset.criticality} · {deletingAsset.category}
                </span>
              </div>
              <div className="font-mono text-slate-600 dark:text-slate-300 tabular-nums">
                {deletingAsset.ip} · {deletingAsset.subnet} · 开放端口 {deletingAsset.ports.length} 个
              </div>
              <div className="text-slate-500 dark:text-slate-400">
                责任人：{deletingAsset.owner} · 操作系统：{deletingAsset.os}
              </div>
            </div>
          </div>
        )}
      </AegisModal>

      <AegisModal
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        variant="danger"
        size="standard"
        title="确认批量删除资产"
        footer={
          <div className="flex items-center justify-end gap-2">
            <AegisButton variant="default" onClick={() => setBulkDeleting(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="danger"
              leftIcon={<Trash2 className="w-3.5 h-3.5" />}
              onClick={handleBulkDeleteAssets}
            >
              确认删除 {selectedAssetIds.length} 台
            </AegisButton>
          </div>
        }
      >
        <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
          即将从资产台账中永久移除已勾选的{' '}
          <strong className="font-mono tabular-nums text-rose-600 dark:text-rose-400">
            {selectedAssetIds.length}
          </strong>{' '}
          台资产，此操作不可撤销。
        </p>
      </AegisModal>

      <LearningScopeModal
        open={scopeModalOpen}
        onClose={() => setScopeModalOpen(false)}
        onPhaseChanged={(msg) => pushToast('success', '学习期状态已更新', msg)}
      />

      <ZombiePortProbeModal
        asset={zombiePortModalAsset}
        config={zombieConfig}
        onClose={() => setZombiePortModalAssetId(null)}
        onOpenDetailForVerify={(asset) => setDetailAssetId(asset.id)}
      />

      <ZombieThresholdModal
        open={zombieConfigModalOpen}
        config={zombieConfig}
        assetList={assetList}
        onClose={() => setZombieConfigModalOpen(false)}
        onSave={handleSaveZombieConfig}
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
