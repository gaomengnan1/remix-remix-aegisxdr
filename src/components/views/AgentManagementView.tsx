import React, { useMemo, useState } from 'react';
import {
  FileText,
  Monitor,
  PackagePlus,
  RefreshCw,
  Rocket,
  Search,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';
import {
  AegisButton,
  AegisInput,
  AegisModal,
  AegisTabs,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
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
  },
  {
    id: 'OP-20261207-03',
    os: 'Windows',
    platform: 'windows-amd64',
    version: '1.1.34',
    createdAt: '2026-12-07 18:44:21',
    status: 'running',
  },
  {
    id: 'OP-20261206-02',
    os: 'Linux',
    platform: 'linux-arm64',
    version: '1.1.28',
    createdAt: '2026-12-06 14:03:55',
    status: 'failed',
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
  { value: 'all', label: '全部平台' },
  { value: 'linux-amd64', label: 'linux-amd64' },
  { value: 'linux-arm64', label: 'linux-arm64' },
  { value: 'windows-amd64', label: 'windows-amd64' },
];

const STATUS_META: Record<
  UpgradeOperation['status'],
  { label: string; className: string }
> = {
  pending: {
    label: '待执行',
    className: 'bg-slate-100 text-slate-600 dark:bg-white/10 dark:text-slate-300',
  },
  running: {
    label: '进行中',
    className: 'bg-sky-50 text-sky-700 dark:bg-sky-500/15 dark:text-sky-300',
  },
  success: {
    label: '成功',
    className: 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300',
  },
  failed: {
    label: '失败',
    className: 'bg-rose-50 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300',
  },
};

function FilterField({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <label className="flex flex-col gap-1 min-w-[140px]">
      <span className="text-[11px] text-[var(--c-text-muted)]">{label}</span>
      {children}
    </label>
  );
}

export function AgentManagementView() {
  const [tab, setTab] = useState<AgentTab>('packages');
  const [packages, setPackages] = useState(INITIAL_PACKAGES);
  const [operations, setOperations] = useState(INITIAL_OPS);
  const [nameFilter, setNameFilter] = useState('');
  const [versionFilter, setVersionFilter] = useState('');
  const [platformFilter, setPlatformFilter] = useState('all');
  const [uploadOpen, setUploadOpen] = useState(false);
  const [actionOpen, setActionOpen] = useState(false);
  const [uploadFiles, setUploadFiles] = useState<AegisUploadFileItem[]>([]);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const [actionType, setActionType] = useState('upgrade');
  const [targetPlatform, setTargetPlatform] = useState('');
  const [agentVersion, setAgentVersion] = useState('');
  const [beatVersions, setBeatVersions] = useState<Record<string, string>>({});
  const [targetAgentIds, setTargetAgentIds] = useState('');
  const [inputType, setInputType] = useState('');
  const [timeoutSec, setTimeoutSec] = useState('300');
  const [startAt, setStartAt] = useState('');
  const [expireAt, setExpireAt] = useState('');

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `agent-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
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
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 3600);
  };

  const filteredPackages = useMemo(() => {
    const nameQ = nameFilter.trim().toLowerCase();
    const verQ = versionFilter.trim().toLowerCase();
    return packages.filter((row) => {
      if (nameQ && !row.name.toLowerCase().includes(nameQ)) return false;
      if (verQ && !row.version.toLowerCase().includes(verQ)) return false;
      if (platformFilter !== 'all' && row.platform !== platformFilter) return false;
      return true;
    });
  }, [packages, nameFilter, versionFilter, platformFilter]);

  const versionOptions = useMemo(() => {
    const set = new Set(packages.map((p) => p.version));
    return [{ value: '', label: '全部版本' }, ...Array.from(set).map((v) => ({ value: v, label: v }))];
  }, [packages]);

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

  const handleCreateAction = () => {
    if (!targetPlatform) {
      pushToast('warning', '请选择目标平台');
      return;
    }
    const id = `OP-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${String(
      operations.length + 1
    ).padStart(2, '0')}`;
    const stamp = new Date().toISOString().slice(0, 19).replace('T', ' ');
    setOperations((prev) => [
      {
        id,
        os: targetPlatform.startsWith('windows') ? 'Windows' : 'Linux',
        platform: targetPlatform,
        version: agentVersion || '—',
        createdAt: stamp,
        status: 'pending',
      },
      ...prev,
    ]);
    setActionOpen(false);
    resetActionForm();
    setTab('operations');
    pushToast('success', '升级动作已创建', id);
  };

  const handleUploadConfirm = () => {
    if (uploadFiles.length === 0) {
      pushToast('warning', '请先选择升级包文件');
      return;
    }
    const file = uploadFiles[0];
    setPackages((prev) => [
      {
        id: `pkg-${Date.now()}`,
        name: file.name.replace(/\.(tar\.gz|zip|msi|rpm|deb)$/i, '') || 'agent-package',
        version: '0.1.0',
        platform: 'linux-amd64',
        size: file.size,
        sha256: Math.random().toString(16).slice(2, 34),
        uploadedAt: new Date().toISOString().slice(0, 19).replace('T', ' '),
      },
      ...prev,
    ]);
    setUploadOpen(false);
    setUploadFiles([]);
    pushToast('success', '升级包已上传', file.name);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Agent 管理"
        subtitle="上传、查看和管理服务及 Agent 升级包，编排升级动作"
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
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<Rocket className="w-3.5 h-3.5" />}
              onClick={() => setActionOpen(true)}
            >
              升级
            </AegisButton>
          )
        }
      />

      <AegisTabs
        variant="underline"
        value={tab}
        onChange={setTab}
        ariaLabel="Agent 管理切换"
        items={[
          { id: 'packages', label: '升级包管理', count: filteredPackages.length },
          { id: 'operations', label: '升级操作', count: operations.length },
        ]}
      />

      {tab === 'packages' ? (
        <div className="space-y-3">
          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3.5">
            <div className="flex flex-wrap items-end gap-2.5">
              <FilterField label="包名">
                <div className="relative w-[180px]">
                  <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    value={nameFilter}
                    onChange={(e) => setNameFilter(e.target.value)}
                    placeholder="搜索包名"
                    className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                  />
                  {nameFilter ? (
                    <button
                      type="button"
                      aria-label="清空包名"
                      onClick={() => setNameFilter('')}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)]"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  ) : null}
                </div>
              </FilterField>

              <FilterField label="版本">
                <AegisSelect
                  value={versionFilter}
                  onChange={setVersionFilter}
                  groupLabel="版本"
                  options={versionOptions}
                  className="w-[140px]"
                />
              </FilterField>

              <FilterField label="平台">
                <AegisSelect
                  value={platformFilter}
                  onChange={setPlatformFilter}
                  groupLabel="平台"
                  options={PLATFORM_OPTIONS}
                  className="w-[150px]"
                />
              </FilterField>

              <AegisButton
                variant="default"
                size="table"
                onClick={() => {
                  setNameFilter('');
                  setVersionFilter('');
                  setPlatformFilter('all');
                }}
              >
                重置
              </AegisButton>

              <p className="ml-auto text-[12px] text-[var(--c-text-muted)] pb-1.5">
                共{' '}
                <span className="font-mono tabular-nums text-[var(--c-text)]">
                  {filteredPackages.length}
                </span>{' '}
                个升级包
              </p>
            </div>
          </div>

          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[980px]">
                <thead>
                  <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                    <th className="px-4 py-3 min-w-[140px]">包名</th>
                    <th className="px-3 py-3 w-[100px]">版本</th>
                    <th className="px-3 py-3 w-[140px]">平台</th>
                    <th className="px-3 py-3 w-[100px] text-right">文件大小</th>
                    <th className="px-3 py-3 min-w-[220px]">SHA256</th>
                    <th className="px-3 py-3 w-[160px]">上传时间</th>
                    <th className="px-4 py-3 w-[88px] text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
                  {filteredPackages.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-0">
                        <AegisEmptyState
                          variant="no-results"
                          size="md"
                          title="暂无升级包"
                          description="可调整筛选条件，或上传新的升级包。"
                        />
                      </td>
                    </tr>
                  ) : (
                    filteredPackages.map((row) => (
                      <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                        <td className="px-4 py-3.5 align-middle">
                          <span className="font-mono text-[12.5px] text-[var(--c-text)]">{row.name}</span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300">
                            {row.version}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12px] text-[var(--c-text-muted)]">
                            {row.platform}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle text-right">
                          <span className="font-mono tabular-nums text-[12px] text-[var(--c-text)]">
                            {row.size}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span
                            className="font-mono text-[11px] tabular-nums text-[var(--c-text-muted)] truncate block max-w-[260px]"
                            title={row.sha256}
                          >
                            {row.sha256}
                          </span>
                        </td>
                        <td className="px-3 py-3.5 align-middle">
                          <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                            {row.uploadedAt}
                          </span>
                        </td>
                        <td className="px-4 py-3.5 align-middle text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setPackages((prev) => prev.filter((p) => p.id !== row.id));
                              pushToast('success', '已删除升级包', row.name);
                            }}
                            className="inline-flex items-center gap-1 text-[12px] text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            删除
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <section className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-4">
            <div className="flex items-center justify-between gap-3 mb-3">
              <div>
                <h3 className="text-[14px] font-semibold text-[var(--c-text)]">当前服务状态</h3>
                <p className="text-[12px] text-[var(--c-text-muted)] mt-0.5">
                  Agent 核心版本、平台与连通状态
                </p>
              </div>
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => pushToast('success', '服务状态已刷新')}
              >
                服务刷新
              </AegisButton>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="rounded-xl border border-[var(--c-border)] bg-slate-50/70 dark:bg-white/[0.03] p-3.5">
                <div className="flex items-center gap-2 text-[11px] text-[var(--c-text-muted)]">
                  <FileText className="w-3.5 h-3.5" />
                  版本信息
                </div>
                <p className="mt-2 text-[20px] font-semibold font-mono tabular-nums text-[var(--c-text)]">
                  v1.1.34
                </p>
                <p className="mt-1 text-[11px] text-[var(--c-text-muted)]">agent-core 当前生产版本</p>
              </div>
              <div className="rounded-xl border border-[var(--c-border)] bg-slate-50/70 dark:bg-white/[0.03] p-3.5">
                <div className="flex items-center gap-2 text-[11px] text-[var(--c-text-muted)]">
                  <Monitor className="w-3.5 h-3.5" />
                  平台信息
                </div>
                <p className="mt-2 text-[15px] font-semibold text-[var(--c-text)]">linux-amd64</p>
                <p className="mt-1 font-mono text-[11px] text-[var(--c-text-muted)]">
                  build · 2026.11.28
                </p>
              </div>
              <div className="rounded-xl border border-[var(--c-border)] bg-slate-50/70 dark:bg-white/[0.03] p-3.5">
                <div className="flex items-center gap-2 text-[11px] text-[var(--c-text-muted)]">
                  <Wifi className="w-3.5 h-3.5" />
                  连接状态
                </div>
                <p className="mt-2 text-[15px] font-semibold text-emerald-600 dark:text-emerald-400">
                  已连接
                </p>
                <p className="mt-1 text-[11px] text-[var(--c-text-muted)]">控制通道心跳正常</p>
              </div>
            </div>
          </section>

          <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
            <div className="px-4 py-3 border-b border-[var(--c-border)] flex items-center justify-between">
              <h3 className="text-[14px] font-semibold text-[var(--c-text)]">升级操作记录</h3>
              <span className="text-[12px] text-[var(--c-text-muted)]">
                共{' '}
                <span className="font-mono tabular-nums text-[var(--c-text)]">{operations.length}</span>{' '}
                条
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[860px]">
                <thead>
                  <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                    <th className="px-4 py-3 min-w-[140px]">操作 ID</th>
                    <th className="px-3 py-3 w-[100px]">操作系统</th>
                    <th className="px-3 py-3 w-[140px]">服务平台</th>
                    <th className="px-3 py-3 w-[100px]">版本</th>
                    <th className="px-3 py-3 w-[160px]">创建时间</th>
                    <th className="px-3 py-3 w-[96px]">状态</th>
                    <th className="px-4 py-3 w-[88px] text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
                  {operations.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-0">
                        <AegisEmptyState
                          variant="no-data"
                          size="md"
                          title="暂无升级操作"
                          description="点击右上角「升级」创建新的升级动作。"
                        />
                      </td>
                    </tr>
                  ) : (
                    operations.map((row) => {
                      const status = STATUS_META[row.status];
                      return (
                        <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                          <td className="px-4 py-3.5 align-middle">
                            <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                              {row.id}
                            </span>
                          </td>
                          <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.os}</td>
                          <td className="px-3 py-3.5 align-middle">
                            <span className="font-mono text-[12px] text-[var(--c-text-muted)]">
                              {row.platform}
                            </span>
                          </td>
                          <td className="px-3 py-3.5 align-middle">
                            <span className="font-mono tabular-nums text-[var(--c-text)]">
                              {row.version}
                            </span>
                          </td>
                          <td className="px-3 py-3.5 align-middle">
                            <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                              {row.createdAt}
                            </span>
                          </td>
                          <td className="px-3 py-3.5 align-middle">
                            <span
                              className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold ${status.className}`}
                            >
                              {status.label}
                            </span>
                          </td>
                          <td className="px-4 py-3.5 align-middle text-right">
                            <button
                              type="button"
                              onClick={() =>
                                pushToast('info', '查看升级详情', `${row.id} · ${row.platform}`)
                              }
                              className="text-[12px] text-[var(--c-primary)] hover:underline cursor-pointer"
                            >
                              详情
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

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
        title="新增动作"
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
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-[12px] font-medium text-[var(--c-text)] mb-1.5">
                动作类型 <span className="text-rose-500">*</span>
              </label>
              <AegisSelect
                value={actionType}
                onChange={setActionType}
                groupLabel="动作类型"
                options={[{ value: 'upgrade', label: '升级' }]}
                className="w-full"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[var(--c-text)] mb-1.5">
                目标平台 <span className="text-rose-500">*</span>
              </label>
              <AegisSelect
                value={targetPlatform}
                onChange={setTargetPlatform}
                groupLabel="目标平台"
                options={[
                  { value: '', label: '请选择目标平台' },
                  { value: 'linux-amd64', label: 'linux-amd64' },
                  { value: 'linux-arm64', label: 'linux-arm64' },
                  { value: 'windows-amd64', label: 'windows-amd64' },
                ]}
                className="w-full"
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[var(--c-text)] mb-1.5">
                Agent 版本
              </label>
              <AegisSelect
                value={agentVersion}
                onChange={setAgentVersion}
                groupLabel="Agent 版本"
                options={[
                  { value: '', label: '选填，不升级 Agent 可留空' },
                  { value: '1.1.34', label: '1.1.34' },
                  { value: '1.1.28', label: '1.1.28' },
                  { value: '1.0.19', label: '1.0.19' },
                ]}
                className="w-full"
              />
            </div>
          </div>

          <div>
            <p className="text-[12px] font-semibold text-[var(--c-text)] mb-2">
              Beat 升级版本
              <span className="ml-1.5 font-normal text-[var(--c-text-muted)]">（选填）</span>
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-xl border border-[var(--c-border)] bg-slate-50/60 dark:bg-white/[0.02] p-3">
              {BEAT_FIELDS.map((beat) => (
                <div key={beat}>
                  <label className="block text-[11px] text-[var(--c-text-muted)] mb-1">{beat}</label>
                  <AegisSelect
                    value={beatVersions[beat] ?? ''}
                    onChange={(v) => setBeatVersions((prev) => ({ ...prev, [beat]: v }))}
                    groupLabel={beat}
                    options={[
                      { value: '', label: '不升级' },
                      { value: '0.1.34', label: '0.1.34' },
                      { value: '0.1.12', label: '0.1.12' },
                    ]}
                    className="w-full"
                  />
                </div>
              ))}
            </div>
          </div>

          <AegisInput
            label="目标 Agent ID"
            value={targetAgentIds}
            onChange={(e) => setTargetAgentIds(e.target.value)}
            placeholder="多个 ID 用英文逗号分隔，留空表示按在线 Agent 展开"
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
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
            <label className="flex flex-col gap-1.5">
              <span className="text-[12px] font-medium text-[var(--c-text)]">开始时间</span>
              <input
                type="datetime-local"
                value={startAt}
                onChange={(e) => setStartAt(e.target.value)}
                className="h-9 px-3 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] focus:outline-none focus:border-[var(--c-primary)]"
              />
            </label>
            <label className="flex flex-col gap-1.5">
              <span className="text-[12px] font-medium text-[var(--c-text)]">过期时间</span>
              <input
                type="datetime-local"
                value={expireAt}
                onChange={(e) => setExpireAt(e.target.value)}
                className="h-9 px-3 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] focus:outline-none focus:border-[var(--c-primary)]"
              />
            </label>
          </div>
        </div>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
