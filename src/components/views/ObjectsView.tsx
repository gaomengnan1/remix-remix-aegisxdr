import React, { useMemo, useState } from 'react';
import { Link2, Lock, Pencil, Search, SlidersHorizontal, Trash2, X } from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisButton } from '../ui';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { isRfc1918Ip } from '../../data/baselineLearning';
import {
  OBJECT_CATEGORIES,
  OBJECT_DOMAINS,
  OBJECT_HIGH_RISK_PORTS,
  OBJECT_OWNERS,
  OBJECT_SUBNETS,
} from '../../data/objectCatalogData';
import { SecondaryMenuId } from '../../types/navigation';
import { DetectionRulesView } from './threat/DetectionRulesView';
import { LearningScopeModal } from './workbench/LearningScopeModal';

interface ObjectsViewProps {
  activeSubId: SecondaryMenuId;
}

function SearchInput({
  value,
  onChange,
  placeholder,
  className = 'w-[220px]',
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  className?: string;
}) {
  return (
    <div className={`relative ${className}`}>
      <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
      />
      {value ? (
        <button
          type="button"
          aria-label="清空"
          onClick={() => onChange('')}
          className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      ) : null}
    </div>
  );
}

function ActionCell() {
  return (
    <div className="inline-flex items-center gap-3">
      <button
        type="button"
        className="inline-flex items-center gap-1 text-[12px] text-[var(--c-primary)] hover:underline cursor-pointer"
      >
        <Pencil className="w-3.5 h-3.5" />
        编辑
      </button>
      <button
        type="button"
        className="inline-flex items-center gap-1 text-[12px] text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
      >
        <Trash2 className="w-3.5 h-3.5" />
        删除
      </button>
    </div>
  );
}

function TableShell({
  children,
  empty,
  colSpan,
}: {
  children: React.ReactNode;
  empty: boolean;
  colSpan: number;
}) {
  return (
    <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse min-w-[760px]">
          {children}
          {empty ? (
            <tbody>
              <tr>
                <td colSpan={colSpan} className="p-0">
                  <AegisEmptyState
                    variant="no-results"
                    size="md"
                    title="暂无匹配数据"
                    description="可调整搜索关键词后重试。"
                  />
                </td>
              </tr>
            </tbody>
          ) : null}
        </table>
      </div>
    </div>
  );
}

function AssetSubnetPage() {
  const { assetSubnets, publicAccessSources, maxPublicAccessSources } = useRiskDiscovery();
  const [nameQ, setNameQ] = useState('');
  const [zoneQ, setZoneQ] = useState('');
  const [scopeOpen, setScopeOpen] = useState(false);

  const mergedRows = useMemo(() => {
    const existingCidrs = new Set(OBJECT_SUBNETS.map((r) => r.cidr));
    const syncedRows = assetSubnets
      .filter((cidr) => !existingCidrs.has(cidr))
      .map((cidr) => {
        const isExt = !isRfc1918Ip(cidr.split('/')[0]);
        return {
          id: `auto-${cidr}`,
          name: `资产台账自动同步 (${cidr})`,
          cidr,
          zone: isExt ? '公网资产扩展段' : '内网资产安全域',
          networkType: isExt ? ('公网段' as const) : ('私网段' as const),
          autoSynced: true,
        };
      });
    return [
      ...syncedRows,
      ...OBJECT_SUBNETS.map((r) => ({ ...r, autoSynced: true })),
    ];
  }, [assetSubnets]);

  const rows = useMemo(() => {
    const n = nameQ.trim().toLowerCase();
    const z = zoneQ.trim().toLowerCase();
    return mergedRows.filter((r) => {
      if (n && !`${r.name} ${r.cidr}`.toLowerCase().includes(n)) return false;
      if (z && !r.zone.toLowerCase().includes(z)) return false;
      return true;
    });
  }, [mergedRows, nameQ, zoneQ]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="资产网段"
        subtitle="资产子网随资产台账自动同步并并入学习范围（私网与资产子网不可手改，公网访问源可编辑）"
        actions={
          <AegisButton
            variant="primary"
            leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
            onClick={() => setScopeOpen(true)}
          >
            学习范围与公网访问源 ({publicAccessSources.length}/{maxPublicAccessSources})
          </AegisButton>
        }
      />
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput value={nameQ} onChange={setNameQ} placeholder="搜索子网名称..." />
        <SearchInput value={zoneQ} onChange={setZoneQ} placeholder="搜索安全域..." />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={4}>
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 min-w-[180px]">子网名称</th>
            <th className="px-3 py-3 min-w-[160px]">子网地址</th>
            <th className="px-3 py-3 min-w-[140px]">网络区域（安全域 / VLAN）</th>
            <th className="px-4 py-3 w-[160px] text-right">学习范围同步</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                      {row.name}
                    </span>
                    <span className="inline-flex rounded-md px-1.5 py-0.5 text-[10px] font-semibold bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300">
                      {row.networkType}
                    </span>
                  </div>
                </td>
                <td className="px-3 py-3.5 align-middle">
                  <span className="inline-flex items-center gap-1.5 font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                    <Link2 className="w-3.5 h-3.5 text-[var(--c-text-muted)]" />
                    {row.cidr}
                  </span>
                </td>
                <td className="px-3 py-3.5 align-middle">
                  <span className="inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300">
                    {row.zone}
                  </span>
                </td>
                <td className="px-4 py-3.5 align-middle text-right">
                  <span className="inline-flex items-center gap-1 text-[11.5px] text-slate-500 dark:text-slate-400">
                    <Lock className="w-3 h-3" />
                    自动同步 · 不可手改
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>

      <LearningScopeModal open={scopeOpen} onClose={() => setScopeOpen(false)} />
    </div>
  );
}

function DomainResourcePage() {
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return OBJECT_DOMAINS;
    return OBJECT_DOMAINS.filter((r) =>
      `${r.domain} ${r.resolveIp} ${r.bizSystem} ${r.owner}`.toLowerCase().includes(s)
    );
  }, [q]);

  return (
    <div className="space-y-4">
      <PageHeader title="域名资源" subtitle="业务域名、解析地址与归属环境管理" />
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput value={q} onChange={setQ} placeholder="搜索域名 / IP / 系统..." className="w-[260px]" />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={6}>
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 min-w-[180px]">域名</th>
            <th className="px-3 py-3 min-w-[120px]">解析 IP</th>
            <th className="px-3 py-3 min-w-[120px]">业务系统</th>
            <th className="px-3 py-3 w-[80px]">环境</th>
            <th className="px-3 py-3 w-[100px]">负责人</th>
            <th className="px-4 py-3 w-[120px] text-right">操作</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle font-mono text-[12.5px] text-[var(--c-text)]">
                  {row.domain}
                </td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                  {row.resolveIp}
                </td>
                <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.bizSystem}</td>
                <td className="px-3 py-3.5 align-middle">
                  <span className="text-[12px] text-[var(--c-text-muted)]">{row.env}</span>
                </td>
                <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.owner}</td>
                <td className="px-4 py-3.5 align-middle text-right">
                  <ActionCell />
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>
    </div>
  );
}

function HighRiskPortPage() {
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return OBJECT_HIGH_RISK_PORTS;
    return OBJECT_HIGH_RISK_PORTS.filter((r) =>
      `${r.port} ${r.service} ${r.reason} ${r.riskLevel}`.toLowerCase().includes(s)
    );
  }, [q]);

  const levelTone: Record<string, string> = {
    紧急: 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300',
    高危: 'bg-orange-50 text-orange-700 dark:bg-orange-500/12 dark:text-orange-300',
    中危: 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300',
  };

  return (
    <div className="space-y-4">
      <PageHeader title="高风险端口配置" subtitle="高危端口清单、风险等级与启用状态" />
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput value={q} onChange={setQ} placeholder="搜索端口 / 服务 / 原因..." className="w-[260px]" />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={7}>
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 w-[88px]">端口</th>
            <th className="px-3 py-3 w-[80px]">协议</th>
            <th className="px-3 py-3 min-w-[100px]">服务</th>
            <th className="px-3 py-3 w-[88px]">风险等级</th>
            <th className="px-3 py-3 min-w-[200px]">原因</th>
            <th className="px-3 py-3 w-[80px]">状态</th>
            <th className="px-4 py-3 w-[120px] text-right">操作</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle font-mono tabular-nums text-[var(--c-text)]">
                  {row.port}
                </td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12px] text-[var(--c-text-muted)]">
                  {row.protocol}
                </td>
                <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.service}</td>
                <td className="px-3 py-3.5 align-middle">
                  <span className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold ${levelTone[row.riskLevel]}`}>
                    {row.riskLevel}
                  </span>
                </td>
                <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-muted)]">
                  {row.reason}
                </td>
                <td className="px-3 py-3.5 align-middle">
                  <span
                    className={`text-[12px] font-medium ${
                      row.enabled
                        ? 'text-emerald-700 dark:text-emerald-300'
                        : 'text-slate-400'
                    }`}
                  >
                    {row.enabled ? '启用' : '停用'}
                  </span>
                </td>
                <td className="px-4 py-3.5 align-middle text-right">
                  <ActionCell />
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>
    </div>
  );
}

function AssetCategoryPage() {
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return OBJECT_CATEGORIES;
    return OBJECT_CATEGORIES.filter(
      (r) =>
        r.field.toLowerCase().includes(s) ||
        r.values.some((v) => v.toLowerCase().includes(s))
    );
  }, [q]);

  return (
    <div className="space-y-4">
      <PageHeader title="资产分类" subtitle="资产字段字典与取值范围（资产字典）" />
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput value={q} onChange={setQ} placeholder="搜索字段 / 取值..." />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={3}>
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 w-[140px]">资产字段</th>
            <th className="px-3 py-3 min-w-[360px]">字段取值范围</th>
            <th className="px-4 py-3 w-[100px] text-right">操作</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle font-medium text-[var(--c-text)]">
                  {row.field}
                </td>
                <td className="px-3 py-3.5 align-middle">
                  <div className="flex flex-wrap gap-1.5">
                    {row.values.map((v) => (
                      <span
                        key={v}
                        className="inline-flex rounded-md px-2 py-0.5 text-[11px] font-medium bg-slate-100 text-slate-700 dark:bg-white/10 dark:text-slate-300"
                      >
                        {v}
                      </span>
                    ))}
                  </div>
                </td>
                <td className="px-4 py-3.5 align-middle text-right">
                  <button
                    type="button"
                    className="inline-flex items-center gap-1 text-[12px] text-[var(--c-primary)] hover:underline cursor-pointer"
                  >
                    <Pencil className="w-3.5 h-3.5" />
                    编辑
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>
    </div>
  );
}

function AssetOwnerPage() {
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return OBJECT_OWNERS;
    return OBJECT_OWNERS.filter((r) =>
      `${r.name} ${r.department} ${r.email}`.toLowerCase().includes(s)
    );
  }, [q]);

  return (
    <div className="space-y-4">
      <PageHeader title="资产负责人" subtitle="责任人、部门、联系方式与管辖资产数" />
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput value={q} onChange={setQ} placeholder="搜索姓名 / 部门 / 邮箱..." className="w-[260px]" />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={6}>
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 w-[100px]">姓名</th>
            <th className="px-3 py-3 min-w-[120px]">部门</th>
            <th className="px-3 py-3 min-w-[160px]">邮箱</th>
            <th className="px-3 py-3 w-[120px]">电话</th>
            <th className="px-3 py-3 w-[100px] text-right">管辖资产</th>
            <th className="px-4 py-3 w-[120px] text-right">操作</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle text-[var(--c-text)] font-medium">{row.name}</td>
                <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.department}</td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12px] text-[var(--c-text-muted)]">
                  {row.email}
                </td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12px] text-[var(--c-text-muted)]">
                  {row.phone}
                </td>
                <td className="px-3 py-3.5 align-middle text-right font-mono tabular-nums text-[var(--c-text)]">
                  {row.assetCount}
                </td>
                <td className="px-4 py-3.5 align-middle text-right">
                  <ActionCell />
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>
    </div>
  );
}

export function ObjectsView({ activeSubId }: ObjectsViewProps) {
  switch (activeSubId) {
    case 'obj-domain-resource':
      return <DomainResourcePage />;
    case 'obj-high-risk-port':
      return <HighRiskPortPage />;
    case 'obj-asset-category':
      return <AssetCategoryPage />;
    case 'obj-asset-owner':
      return <AssetOwnerPage />;
    case 'detection-rules':
      return <DetectionRulesView />;
    case 'obj-asset-subnet':
    default:
      return <AssetSubnetPage />;
  }
}
