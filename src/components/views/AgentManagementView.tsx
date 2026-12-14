import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Eye,
  Package,
  PackagePlus,
  RefreshCw,
  Rocket,
  RotateCcw,
  Search,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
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
  AegisTabs,
  AegisUpload,
  AegisUploadFileItem,
} from '../ui';

type AgentTab = 'packages' | 'operations';

interface AgentPackage {
  id: string;
  name: string;
  version: string;
  platform: string;
  size: string;
  sha256: string;
  uploadedAt: string;
}

interface UpgradeOperation {
  id: string;
  os: string;
  platform: string;
  version: string;
  createdAt: string;
  status: 'pending' | 'running' | 'success' | 'failed';
  targetAgentIds?: string;
  timeoutSec?: string;
}

const INITIAL_PACKAGES: AgentPackage[] = [
  {
    id: 'pkg-1',
    name: 'capture-beat',
    version: '0.1.12',
    platform: 'linux-amd64',
    size: '36.4 MB',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb924',
    uploadedAt: '2026-12-02 16:35:02',
  },
  {
    id: 'pkg-2',
    name: 'capture-beat',
    version: '0.1.12',
    platform: 'linux-arm64',
    size: '34.8 MB',
    sha256: '9f86d081884c7d659a2feaa0c55ad015',
    uploadedAt: '2026-12-02 16:34:41',
  },
  {
    id: 'pkg-3',
    name: 'firewall-beat',
    version: '0.1.34',
    platform: 'linux-amd64',
    size: '28.1 MB',
    sha256: '2c26b46b68ffc68ff99b453c1d304134',
    uploadedAt: '2026-12-01 11:08:19',
  },
  {
    id: 'pkg-4',
    name: 'firewall-beat',
    version: '0.1.34',
    platform: 'windows-amd64',
    size: '31.2 MB',
    sha256: 'fcde2b2edba56bf408601fb721fe9b5c',
    uploadedAt: '2026-12-01 11:07:55',
  },
  {
    id: 'pkg-5',
    name: 'agent-core',
    version: '1.1.34',
    platform: 'linux-amd64',
    size: '52.6 MB',
    sha256: 'a665a45920422f9d417e4867efdc4fb8',
    uploadedAt: '2026-11-28 09:22:10',
  },
  {
    id: 'pkg-6',
    name: 'agent-core',
    version: '1.1.34',
    platform: 'windows-amd64',
    size: '58.9 MB',
    sha256: '5e884898da28047151d0e56f8dc62927',
    uploadedAt: '2026-11-28 09:21:44',
  },
];

const INITIAL_OPS: UpgradeOperation[] = [
  {
    id: 'OP-20261208-01',
    os: 'Linux',
    platform: 'linux-amd64',
    version: '1.1.34',
    createdAt: '2026-12-08 10:12:08',
    status: 'success',
    targetAgentIds: '全部在线 Agent',
    timeoutSec: '300',
  },
  {
    id: 'OP-20261207-03',
    os: 'Windows',
    platform: 'windows-amd64',
    version: '1.1.34',
    createdAt: '2026-12-07 18:44:21',
    status: 'running',
    targetAgentIds: 'agt-win-01, agt-win-04',
    timeoutSec: '300',
  },
  {
    id: 'OP-20261206-02',
    os: 'Linux',
    platform: 'linux-arm64',
    version: '1.1.28',
    createdAt: '2026-12-06 14:03:55',
    status: 'failed',
    targetAgentIds: 'agt-arm-02',
    timeoutSec: '180',
  },
];

const BEAT_FIELDS = [
  'Metricbeat',
  'Filebeat',
  'Heartbeat',
  'Winlogbeat',
  'Auditbeat',
  'Packetbeat',
  'Firewall Beat',
  'Capture Beat',
] as const;

const PLATFORM_OPTIONS = [
  { value: 'all', label: '平台：全部' },
  { value: 'linux-amd64', label: 'linux-amd64' },
  { value: 'linux-arm64', label: 'linux-arm64' },
  { value: 'windows-amd64', label: 'windows-amd64' },
];

const OP_STATUS_META: Record<
  UpgradeOperation['status'],
  {
    label: string;
    textClass: string;
    icon: React.ComponentType<{ className?: string }>;
    spin?: boolean;
  }
> = {
  pending: {
    label: '待执行',
    textClass: 'text-slate-500 dark:text-slate-400',
    icon: Clock,
  },
  running: {
    label: '进行中',
    textClass: 'text-sky-600 dark:text-sky-400',
    icon: RefreshCw,
    spin: true,
  },
  success: {
    label: '成功',
    textClass: 'text-emerald-600 dark:text-emerald-400',
    icon: CheckCircle2,
  },
  failed: {
    label: '失败',
    textClass: 'text-rose-600 dark:text-rose-400',
    icon: XCircle,
  },
};

export function AgentManagementView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();

  const [tab, setTab] = useState<AgentTab>('packages');
  const [packages, setPackages] = useState(INITIAL_PACKAGES);
  const [operations, setOperations] = useState(INITIAL_OPS);
  const [nameFilter, setNameFilter] = useState('');
  const [versionFilter, setVersionFilter] = useState('');
  const [platformFilter, setPlatformFilter] = useState('all');
  const [pkgPage, setPkgPage] = useState(1);
  const [pkgPageSize, setPkgPageSize] = useState(10);

  const [opKeyword, setOpKeyword] = useState('');
  const [opStatusFilter, setOpStatusFilter] = useState<'all' | UpgradeOperation['status']>('all');
  const [opPage, setOpPage] = useState(1);
  const [opPageSize, setOpPageSize] = useState(10);

  const [refreshingService, setRefreshingService] = useState(false);

  const [uploadOpen, setUploadOpen] = useState(false);
  const [actionOpen, setActionOpen] = useState(false);
  const [activeOperation, setActiveOperation] = useState<UpgradeOperation | null>(null);
  const [uploadFiles, setUploadFiles] = useState<AegisUploadFileItem[]>([]);

  const [actionType, setActionType] = useState('upgrade');
  const [targetPlatform, setTargetPlatform] = useState('');
  const [agentVersion, setAgentVersion] = useState('');
  const [beatVersions, setBeatVersions] = useState<Record<string, string>>({});
  const [targetAgentIds, setTargetAgentIds] = useState('');
  const [inputType, setInputType] = useState('');
  const [timeoutSec, setTimeoutSec] = useState('300');
  const [startAt, setStartAt] = useState('');
  const [expireAt, setExpireAt] = useState('');

  const filteredPackages = useMemo(() => {
    const nameQ = nameFilter.trim().toLowerCase();
    const verQ = versionFilter.trim().toLowerCase();
    return packages.filter((row) => {
      if (
        nameQ &&
        !row.name.toLowerCase().includes(nameQ) &&
        !row.sha256.toLowerCase().includes(nameQ)
      ) {
        return false;
      }
      if (verQ && !row.version.toLowerCase().includes(verQ)) return false;
      if (platformFilter !== 'all' && row.platform !== platformFilter) return false;
      return true;
    });
  }, [packages, nameFilter, versionFilter, platformFilter]);

  const filteredOperations = useMemo(() => {
    const q = opKeyword.trim().toLowerCase();
    return operations.filter((row) => {
      if (opStatusFilter !== 'all' && row.status !== opStatusFilter) return false;
      if (!q) return true;
      return (
        row.id.toLowerCase().includes(q) ||
        row.platform.toLowerCase().includes(q) ||
        row.version.toLowerCase().includes(q) ||
        (row.targetAgentIds || '').toLowerCase().includes(q)
      );
    });
  }, [operations, opKeyword, opStatusFilter]);

  const pkgTotalPages = Math.max(1, Math.ceil(filteredPackages.length / pkgPageSize));
  const safePkgPage = Math.min(pkgPage, pkgTotalPages);
  const pagedPackages = useMemo(() => {
    const start = (safePkgPage - 1) * pkgPageSize;
    return filteredPackages.slice(start, start + pkgPageSize);
  }, [filteredPackages, safePkgPage, pkgPageSize]);

  const opTotalPages = Math.max(1, Math.ceil(filteredOperations.length / opPageSize));
  const safeOpPage = Math.min(opPage, opTotalPages);
  const pagedOperations = useMemo(() => {
    const start = (safeOpPage - 1) * opPageSize;
    return filteredOperations.slice(start, start + opPageSize);
  }, [filteredOperations, safeOpPage, opPageSize]);

  const versionOptions = useMemo(() => {
    const set = new Set(packages.map((p) => p.version));
    return [
      { value: '', label: '版本：全部' },
      ...Array.from(set).map((v) => ({ value: v, label: v })),
    ];
  }, [packages]);

  const hasPackageFilters =
    Boolean(nameFilter.trim()) || Boolean(versionFilter) || platformFilter !== 'all';

  const hasOperationFilters = Boolean(opKeyword.trim()) || opStatusFilter !== 'all';

  const resetPackageFilters = () => {
    setNameFilter('');
    setVersionFilter('');
    setPlatformFilter('all');
    setPkgPage(1);
  };

  const resetOperationFilters = () => {
    setOpKeyword('');
    setOpStatusFilter('all');
    setOpPage(1);
  };

  const resetActionForm = () => {
    setActionType('upgrade');
    setTargetPlatform('');
    setAgentVersion('');
    setBeatVersions({});
    setTargetAgentIds('');
    setInputType('');
    setTimeoutSec('300');
    setStartAt('');
    setExpireAt('');
  };

  const handleRefreshService = () => {
    setRefreshingService(true);
    window.setTimeout(() => {
      setRefreshingService(false);
      pushToast({
        tone: 'success',
        title: 'Agent 服务状态已刷新',
        description: '控制通道心跳正常 · 核心版本 v1.1.34',
      });
    }, 320);
  };

  const handleCreateAction = () => {
    if (!targetPlatform) {
      pushToast({ tone: 'warning', title: '请选择目标平台' });
      return;
    }
    const id = `OP-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${String(
      operations.length + 1
    ).padStart(2, '0')}`;
    const stamp = new Date().toISOString().slice(0, 19).replace('T', ' ');
    const nextOp: UpgradeOperation = {
      id,
      os: targetPlatform.startsWith('windows') ? 'Windows' : 'Linux',
      platform: targetPlatform,
      version: agentVersion || '—',
      createdAt: stamp,
      status: 'pending',
      targetAgentIds: targetAgentIds.trim() || '全部在线 Agent',
      timeoutSec: timeoutSec.trim() || '300',
    };
    setOperations((prev) => [nextOp, ...prev]);
    addLog({
      module: 'Agent 管理',
      action: '创建升级动作',
      target: `${id} (${targetPlatform})`,
      highSensitivity: true,
      detail: `编排 Agent 升级任务，目标版本 ${agentVersion || '沿用当前'}，超时 ${
        timeoutSec || '300'
      }s`,
    });
    setActionOpen(false);
    resetActionForm();
    setTab('operations');
    pushToast({ tone: 'success', title: '升级动作已创建', description: id });
  };

  const handleUploadConfirm = () => {
    if (uploadFiles.length === 0) {
      pushToast({ tone: 'warning', title: '请先选择升级包文件' });
      return;
    }
    const file = uploadFiles[0];
    const pkgName = file.name.replace(/\.(tar\.gz|zip|msi|rpm|deb)$/i, '') || 'agent-package';
    setPackages((prev) => [
      {
        id: `pkg-${Date.now()}`,
        name: pkgName,
        version: '0.1.0',
        platform: 'linux-amd64',
        size: file.size,
        sha256: Math.random().toString(16).slice(2, 34),
        uploadedAt: new Date().toISOString().slice(0, 19).replace('T', ' '),
      },
      ...prev,
    ]);
    addLog({
      module: 'Agent 管理',
      action: '上传升级包',
      target: file.name,
      highSensitivity: true,
      detail: `上传 Agent / Beat 升级包「${file.name}」(${file.size})`,
    });
    setUploadOpen(false);
    setUploadFiles([]);
    pushToast({ tone: 'success', title: '升级包已上传', description: file.name });
  };

  const packageColumns: AegisTableColumn<AgentPackage>[] = [
    {
      key: 'name',
      header: '包名',
      render: (row) => (
        <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white">
          {row.name}
        </span>
      ),
    },
    {
      key: 'version',
      header: '版本',
      render: (row) => (
        <span className="font-mono text-[12.5px] font-semibold tabular-nums text-violet-600 dark:text-violet-300">
          {row.version}
        </span>
      ),
    },
    {
      key: 'platform',
      header: '目标平台',
      render: (row) => (
        <span className="font-mono text-[12.5px] text-slate-600 dark:text-slate-300">
          {row.platform}
        </span>
      ),
    },
    {
      key: 'size',
      header: '文件大小',
      align: 'right',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-700 dark:text-slate-200">
          {row.size}
        </span>
      ),
    },
    {
      key: 'sha256',
      header: 'SHA256 摘要',
      render: (row) => (
        <span
          className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 block max-w-[260px] truncate"
          title={row.sha256}
        >
          {row.sha256}
        </span>
      ),
    },
    {
      key: 'uploadedAt',
      header: '上传时间',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {row.uploadedAt}
        </span>
      ),
    },
  ];

  const operationColumns: AegisTableColumn<UpgradeOperation>[] = [
    {
      key: 'id',
      header: '操作 ID',
      render: (row) => (
        <span className="font-mono text-[12.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
          {row.id}
        </span>
      ),
    },
    {
      key: 'os',
      header: '操作系统',
      render: (row) => (
        <span className="text-[13px] text-slate-700 dark:text-slate-200">{row.os}</span>
      ),
    },
    {
      key: 'platform',
      header: '服务平台',
      render: (row) => (
        <span className="font-mono text-[12.5px] text-slate-600 dark:text-slate-300">
          {row.platform}
        </span>
      ),
    },
    {
      key: 'version',
      header: '目标版本',
      render: (row) => (
        <span className="font-mono text-[12.5px] font-medium tabular-nums text-slate-800 dark:text-slate-200">
          {row.version}
        </span>
      ),
    },
    {
      key: 'createdAt',
      header: '创建时间',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {row.createdAt}
        </span>
      ),
    },
    {
      key: 'status',
      header: '状态',
      render: (row) => {
        const meta = OP_STATUS_META[row.status];
        const Icon = meta.icon;
        return (
          <span
            className={`inline-flex items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap ${meta.textClass}`}
          >
            <Icon className={`w-3.5 h-3.5 shrink-0 ${meta.spin ? 'animate-spin' : ''}`} />
            <span>{meta.label}</span>
          </span>
        );
      },
    },
  ];

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="Agent 管理"
        subtitle="上传、查看和管理服务及 Agent 升级包，检查控制通道运行态并编排升级动作"
        actions={
          tab === 'packages' ? (
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<PackagePlus className="w-3.5 h-3.5" />}
              onClick={() => setUploadOpen(true)}
            >
              上传升级包
            </AegisButton>
          ) : (
            <div className="flex items-center gap-2">
              <AegisButton
                variant="default"
                size="default"
                leftIcon={
                  <RefreshCw className={`w-3.5 h-3.5 ${refreshingService ? 'animate-spin' : ''}`} />
                }
                onClick={handleRefreshService}
              >
                服务刷新
              </AegisButton>
              <AegisButton
                variant="primary"
                size="default"
                leftIcon={<Rocket className="w-3.5 h-3.5" />}
                onClick={() => setActionOpen(true)}
              >
                发起升级
              </AegisButton>
            </div>
          )
        }
      />

      {/* 统一分段 Tab 与过滤工具栏（无顶部概览卡片） */}
      <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <AegisTabs
            variant="segmented"
            size="compact"
            value={tab}
            onChange={setTab}
            ariaLabel="Agent 管理切换"
            items={[
              { id: 'packages', label: '升级包管理', icon: Package, count: packages.length },
              { id: 'operations', label: '升级操作', icon: Rocket, count: operations.length },
            ]}
          />

          {tab === 'packages' ? (
            <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {hasPackageFilters
                ? `命中 ${filteredPackages.length} / ${packages.length}`
                : `共 ${filteredPackages.length} 个升级包`}
            </span>
          ) : (
            <div className="flex flex-wrap items-center gap-3 text-[12px] text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400 font-medium whitespace-nowrap">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                控制通道已连接
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700">|</span>
              <span className="font-mono tabular-nums whitespace-nowrap">
                核心 v1.1.34 · linux-amd64
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700">|</span>
              <span className="font-mono tabular-nums whitespace-nowrap">
                共 {filteredOperations.length} 条任务
              </span>
            </div>
          )}
        </div>

        <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center gap-2">
          {tab === 'packages' ? (
            <>
              <div className="flex-1 min-w-[220px] max-w-sm">
                <AegisInput
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  value={nameFilter}
                  onChange={(e) => {
                    setNameFilter(e.target.value);
                    setPkgPage(1);
                  }}
                  placeholder="搜索包名或 SHA256 摘要..."
                />
              </div>

              <div className="w-36 shrink-0">
                <AegisSelect
                  variant="standard"
                  active={Boolean(versionFilter)}
                  value={versionFilter}
                  onChange={(v) => {
                    setVersionFilter(v);
                    setPkgPage(1);
                  }}
                  options={versionOptions}
                />
              </div>

              <div className="w-40 shrink-0">
                <AegisSelect
                  variant="standard"
                  active={platformFilter !== 'all'}
                  value={platformFilter}
                  onChange={(v) => {
                    setPlatformFilter(v);
                    setPkgPage(1);
                  }}
                  options={PLATFORM_OPTIONS}
                />
              </div>

              {hasPackageFilters && (
                <button
                  type="button"
                  onClick={resetPackageFilters}
                  className="inline-flex items-center gap-1 h-[31px] px-2.5 text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>重置</span>
                </button>
              )}
            </>
          ) : (
            <>
              <div className="flex-1 min-w-[220px] max-w-sm">
                <AegisInput
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  value={opKeyword}
                  onChange={(e) => {
                    setOpKeyword(e.target.value);
                    setOpPage(1);
                  }}
                  placeholder="搜索操作 ID、平台或目标 Agent..."
                />
              </div>

              <div className="w-32 shrink-0">
                <AegisSelect
                  variant="standard"
                  active={opStatusFilter !== 'all'}
                  value={opStatusFilter}
                  onChange={(v) => {
                    setOpStatusFilter(v as 'all' | UpgradeOperation['status']);
                    setOpPage(1);
                  }}
                  options={[
                    { value: 'all', label: '状态：全部' },
                    { value: 'pending', label: '待执行' },
                    { value: 'running', label: '进行中' },
                    { value: 'success', label: '成功' },
                    { value: 'failed', label: '失败' },
                  ]}
                />
              </div>

              {hasOperationFilters && (
                <button
                  type="button"
                  onClick={resetOperationFilters}
                  className="inline-flex items-center gap-1 h-[31px] px-2.5 text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>重置</span>
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {tab === 'packages' ? (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {filteredPackages.length === 0 ? (
            <div className="flex-1 min-h-0 flex flex-col justify-center">
              <AegisEmptyState
                variant="glass"
                title="暂无匹配的升级包"
                description="当前筛选条件未命中升级包记录，可重置筛选或上传新包。"
                actionLabel={hasPackageFilters ? '重置全部筛选' : '上传升级包'}
                onAction={hasPackageFilters ? resetPackageFilters : () => setUploadOpen(true)}
              />
            </div>
          ) : (
            <>
              <div className="flex-1 min-h-0 flex flex-col">
                <AegisTable
                  variant="glass"
                  fillHeight
                  rowLines={1}
                  columns={packageColumns}
                  data={pagedPackages}
                  rowKey={(row) => row.id}
                  rowActions={(row) => [
                    {
                      id: 'delete',
                      label: '删除',
                      tone: 'danger',
                      icon: <Trash2 className="w-3 h-3" />,
                      onClick: () => {
                        setPackages((prev) => prev.filter((p) => p.id !== row.id));
                        addLog({
                          module: 'Agent 管理',
                          action: '删除升级包',
                          target: `${row.name} (${row.version})`,
                          highSensitivity: true,
                          detail: `移除 ${row.platform} 升级包「${row.name}」`,
                        });
                        pushToast({ tone: 'success', title: '已删除升级包', description: row.name });
                      },
                    },
                  ]}
                />
              </div>
              <div className="shrink-0">
                <AegisPagination
                  variant="capsule-bar"
                  currentPage={safePkgPage}
                  totalPages={pkgTotalPages}
                  totalItems={filteredPackages.length}
                  pageSize={pkgPageSize}
                  pageSizeOptions={[10, 20, 50]}
                  onPageChange={setPkgPage}
                  onPageSizeChange={(size) => {
                    setPkgPageSize(size);
                    setPkgPage(1);
                  }}
                />
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {filteredOperations.length === 0 ? (
            <div className="flex-1 min-h-0 flex flex-col justify-center">
              <AegisEmptyState
                variant="glass"
                title={hasOperationFilters ? '暂无匹配的升级操作' : '暂无升级操作'}
                description={
                  hasOperationFilters
                    ? '当前筛选条件未命中升级操作记录，可重置筛选后查看。'
                    : '点击右上角「发起升级」即可下发 Agent 或 Beat 升级动作。'
                }
                actionLabel={hasOperationFilters ? '重置全部筛选' : '发起升级'}
                onAction={hasOperationFilters ? resetOperationFilters : () => setActionOpen(true)}
              />
            </div>
          ) : (
            <>
              <div className="flex-1 min-h-0 flex flex-col">
                <AegisTable
                  variant="glass"
                  fillHeight
                  rowLines={1}
                  columns={operationColumns}
                  data={pagedOperations}
                  rowKey={(row) => row.id}
                  onRowClick={(row) => setActiveOperation(row)}
                  rowActions={[
                    {
                      id: 'detail',
                      label: '详情',
                      icon: <Eye className="w-3 h-3" />,
                      onClick: (row) => setActiveOperation(row),
                    },
                  ]}
                />
              </div>
              <div className="shrink-0">
                <AegisPagination
                  variant="capsule-bar"
                  currentPage={safeOpPage}
                  totalPages={opTotalPages}
                  totalItems={filteredOperations.length}
                  pageSize={opPageSize}
                  pageSizeOptions={[10, 20, 50]}
                  onPageChange={setOpPage}
                  onPageSizeChange={(size) => {
                    setOpPageSize(size);
                    setOpPage(1);
                  }}
                />
              </div>
            </>
          )}
        </div>
      )}

      {/* 升级任务详情抽屉 */}
      <AegisDrawer
        open={Boolean(activeOperation)}
        onClose={() => setActiveOperation(null)}
        size="md"
        title={activeOperation ? `升级任务详情 · ${activeOperation.id}` : '升级任务详情'}
        subtitle={
          activeOperation ? `${activeOperation.platform} · ${activeOperation.createdAt}` : undefined
        }
        footer={
          <AegisButton variant="default" onClick={() => setActiveOperation(null)}>
            关闭
          </AegisButton>
        }
      >
        {activeOperation && (
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06] overflow-hidden">
              {[
                ['操作 ID', activeOperation.id],
                ['操作系统', activeOperation.os],
                ['目标平台', activeOperation.platform],
                ['目标版本', activeOperation.version],
                ['下发范围', activeOperation.targetAgentIds || '全部在线 Agent'],
                ['超时时间', `${activeOperation.timeoutSec || '300'} 秒`],
                ['创建时间', activeOperation.createdAt],
                ['执行状态', OP_STATUS_META[activeOperation.status].label],
              ].map(([k, v]) => (
                <div key={k} className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <span className="text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                    {k}
                  </span>
                  <span className="font-mono text-[12.5px] text-slate-900 dark:text-white text-right break-all">
                    {v}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </AegisDrawer>

      {/* 上传升级包 */}
      <AegisModal
        open={uploadOpen}
        onClose={() => {
          setUploadOpen(false);
          setUploadFiles([]);
        }}
        size="standard"
        title="上传升级包"
        subtitle="支持 Agent 核心包与 Beat 组件包"
        footer={
          <>
            <AegisButton
              variant="default"
              onClick={() => {
                setUploadOpen(false);
                setUploadFiles([]);
              }}
            >
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleUploadConfirm}>
              确认上传
            </AegisButton>
          </>
        }
      >
        <AegisUpload
          accept=".tar.gz,.zip,.msi,.rpm,.deb"
          hint="支持 tar.gz / zip / msi / rpm / deb，单文件建议不超过 200 MB"
          files={uploadFiles}
          onAddFiles={(list) => {
            if (!list?.length) return;
            const file = list[0];
            setUploadFiles([
              {
                id: `up-${Date.now()}`,
                name: file.name,
                size: `${Math.max(1, Math.round(file.size / 1024 / 1024))} MB`,
                progress: 100,
                status: 'done',
              },
            ]);
          }}
          onRemoveFile={(id) => setUploadFiles((prev) => prev.filter((f) => f.id !== id))}
        />
      </AegisModal>

      {/* 新增升级动作 */}
      <AegisModal
        open={actionOpen}
        onClose={() => {
          setActionOpen(false);
          resetActionForm();
        }}
        size="wide"
        title="发起升级动作"
        subtitle="配置 Agent / Beat 升级目标与执行窗口"
        footer={
          <>
            <AegisButton
              variant="default"
              onClick={() => {
                setActionOpen(false);
                resetActionForm();
              }}
            >
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleCreateAction}>
              创建动作
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="sm:col-span-2">
              <AegisSelect
                label="动作类型"
                required
                variant="standard"
                value={actionType}
                onChange={setActionType}
                options={[{ value: 'upgrade', label: '升级' }]}
              />
            </div>
            <AegisSelect
              label="目标平台"
              required
              variant="standard"
              value={targetPlatform}
              onChange={setTargetPlatform}
              options={[
                { value: '', label: '请选择目标平台' },
                { value: 'linux-amd64', label: 'linux-amd64' },
                { value: 'linux-arm64', label: 'linux-arm64' },
                { value: 'windows-amd64', label: 'windows-amd64' },
              ]}
            />
            <AegisSelect
              label="Agent 版本"
              variant="standard"
              value={agentVersion}
              onChange={setAgentVersion}
              options={[
                { value: '', label: '选填，不升级 Agent 可留空' },
                { value: '1.1.34', label: '1.1.34' },
                { value: '1.1.28', label: '1.1.28' },
                { value: '1.0.19', label: '1.0.19' },
              ]}
            />
          </div>

          <div>
            <p className="text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-2">
              Beat 升级版本
              <span className="ml-1.5 font-normal text-slate-400 dark:text-slate-500">（选填）</span>
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] p-3">
              {BEAT_FIELDS.map((beat) => (
                <AegisSelect
                  key={beat}
                  label={beat}
                  variant="standard"
                  value={beatVersions[beat] ?? ''}
                  onChange={(v) => setBeatVersions((prev) => ({ ...prev, [beat]: v }))}
                  options={[
                    { value: '', label: '不升级' },
                    { value: '0.1.34', label: '0.1.34' },
                    { value: '0.1.12', label: '0.1.12' },
                  ]}
                />
              ))}
            </div>
          </div>

          <AegisInput
            label="目标 Agent ID"
            value={targetAgentIds}
            onChange={(e) => setTargetAgentIds(e.target.value)}
            placeholder="多个 ID 用英文逗号分隔，留空表示按在线 Agent 展开"
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisInput
              label="输入类型"
              value={inputType}
              onChange={(e) => setInputType(e.target.value)}
              placeholder="可选"
            />
            <AegisInput
              label="超时（秒）"
              value={timeoutSec}
              onChange={(e) => setTimeoutSec(e.target.value)}
              placeholder="300"
            />
            <label className="space-y-1.5 block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                开始时间
              </span>
              <input
                type="datetime-local"
                value={startAt}
                onChange={(e) => setStartAt(e.target.value)}
                className="w-full h-[31px] px-3 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 text-[12.5px] text-slate-900 dark:text-slate-100 focus:outline-none focus:border-violet-500 dark:focus:border-violet-400"
              />
            </label>
            <label className="space-y-1.5 block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                过期时间
              </span>
              <input
                type="datetime-local"
                value={expireAt}
                onChange={(e) => setExpireAt(e.target.value)}
                className="w-full h-[31px] px-3 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 text-[12.5px] text-slate-900 dark:text-slate-100 focus:outline-none focus:border-violet-500 dark:focus:border-violet-400"
              />
            </label>
          </div>
        </div>
      </AegisModal>
    </div>
  );
}
