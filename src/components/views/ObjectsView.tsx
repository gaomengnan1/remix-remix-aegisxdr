import React, { useEffect, useId, useMemo, useState } from 'react';
import { Link2, Pencil, Plus, Search, Shield, Trash2, X } from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import {
  AegisButton,
  AegisModal,
  AegisRadioGroup,
  AegisTable,
  AegisTableColumn,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import {
  OBJECT_CATEGORIES,
  OBJECT_DOMAINS,
  OBJECT_HIGH_RISK_PORTS,
  OBJECT_OWNERS,
} from '../../data/objectCatalogData';
import type { SubnetCatalogItem, SubnetNetworkType } from '../../data/scanTaskPresets';
import { SecondaryMenuId } from '../../types/navigation';
import { DetectionRulesView } from './threat/DetectionRulesView';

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

function ActionCell({
  onEdit,
  onDelete,
}: {
  onEdit?: () => void;
  onDelete?: () => void;
}) {
  return (
    <div className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap">
      <AegisButton
        variant="default"
        size="table"
        leftIcon={<Pencil className="w-3 h-3 shrink-0" />}
        onClick={onEdit}
        className="whitespace-nowrap"
      >
        编辑
      </AegisButton>
      <AegisButton
        variant="outline"
        size="table"
        leftIcon={<Trash2 className="w-3 h-3 shrink-0" />}
        onClick={onDelete}
        className="whitespace-nowrap text-rose-600 dark:text-rose-400 border-rose-200/90 dark:border-rose-500/30 hover:border-rose-300 dark:hover:border-rose-400/50 hover:bg-rose-50/80 dark:hover:bg-rose-500/10"
      >
        删除
      </AegisButton>
    </div>
  );
}

interface SubnetFormState {
  zone: string;
  name: string;
  cidr: string;
  networkType: SubnetNetworkType;
  vlan: string;
  passiveDiscovery: 'on' | 'off';
}

const EMPTY_SUBNET_FORM: SubnetFormState = {
  zone: '',
  name: '',
  cidr: '',
  networkType: '内网',
  vlan: '',
  passiveDiscovery: 'on',
};

function FieldLabel({ children, required }: { children: React.ReactNode; required?: boolean }) {
  return (
    <span className="block text-[12.5px] font-medium text-slate-700 dark:text-slate-200 mb-1.5">
      {children}
      {required ? <span className="text-rose-500 ml-0.5">*</span> : null}
    </span>
  );
}

function FormTextInput({
  value,
  onChange,
  placeholder,
  listId,
  mono,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  listId?: string;
  mono?: boolean;
}) {
  return (
    <input
      type="text"
      value={value}
      list={listId}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      className={`w-full h-10 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/80 dark:bg-slate-950/60 text-[13px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 focus:ring-2 focus:ring-violet-500/15 transition-shadow ${
        mono ? 'font-mono tabular-nums' : ''
      }`}
    />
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
    <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[0_8px_24px_-18px_rgba(15,23,42,0.35)]">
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
  const {
    managedSubnets,
    addSubnetCatalogItem,
    updateSubnetCatalogItem,
    deleteSubnetCatalogItem,
  } = useRiskDiscovery();
  const zoneListId = useId();
  const [nameQ, setNameQ] = useState('');
  const [zoneQ, setZoneQ] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<SubnetCatalogItem | null>(null);
  const [form, setForm] = useState<SubnetFormState>(EMPTY_SUBNET_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, variant: description ? 'aurora-pill-detail' : 'aurora-pill', tone, title, description },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  };

  const zoneOptions = useMemo(
    () => Array.from(new Set(managedSubnets.map((s) => s.zone).filter(Boolean))).sort(),
    [managedSubnets]
  );

  const rows = useMemo(() => {
    const n = nameQ.trim().toLowerCase();
    const z = zoneQ.trim().toLowerCase();
    return managedSubnets.filter((r) => {
      if (n && !`${r.name} ${r.cidr}`.toLowerCase().includes(n)) return false;
      if (z && !`${r.zone} ${r.vlan ?? ''}`.toLowerCase().includes(z)) return false;
      return true;
    });
  }, [managedSubnets, nameQ, zoneQ]);

  useEffect(() => {
    if (!modalOpen) return;
    if (editing) {
      setForm({
        zone: editing.zone,
        name: editing.name,
        cidr: editing.cidr,
        networkType: editing.networkType === '公网' ? '公网' : '内网',
        vlan: editing.vlan ?? '',
        passiveDiscovery: editing.passiveDiscovery === false ? 'off' : 'on',
      });
    } else {
      setForm(EMPTY_SUBNET_FORM);
    }
    setFormError(null);
  }, [modalOpen, editing]);

  const openCreate = () => {
    setEditing(null);
    setModalOpen(true);
  };

  const openEdit = (row: SubnetCatalogItem) => {
    setEditing(row);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      name: form.name,
      cidr: form.cidr,
      zone: form.zone,
      networkType: form.networkType,
      vlan: form.vlan,
      passiveDiscovery: form.passiveDiscovery === 'on',
    };
    const res = editing
      ? updateSubnetCatalogItem(editing.id, payload)
      : addSubnetCatalogItem(payload);
    if (!res.ok) {
      setFormError(res.error ?? '保存失败');
      return;
    }
    pushToast(
      'success',
      editing ? '网段已更新' : '网段已添加',
      `${payload.name} · ${res.item?.cidr ?? payload.cidr}`
    );
    closeModal();
  };

  const handleDelete = (row: SubnetCatalogItem) => {
    const ok = window.confirm(`确认删除网段「${row.name}」(${row.cidr})？`);
    if (!ok) return;
    const res = deleteSubnetCatalogItem(row.id);
    if (!res.ok) {
      pushToast('warning', '删除失败', res.error);
      return;
    }
    pushToast('success', '网段已删除', `${row.name} · ${row.cidr}`);
  };

  const columns: AegisTableColumn<SubnetCatalogItem>[] = useMemo(
    () => [
      {
        key: 'name',
        header: '子网名称',
        widthClass: 'min-w-[200px]',
        render: (row) => {
          const networkType = row.networkType === '公网' ? '公网' : '内网';
          return (
            <div className="flex items-center gap-2.5 min-w-0 whitespace-nowrap">
              <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                {row.name}
              </span>
              <span
                className={`inline-flex shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold ${
                  networkType === '内网'
                    ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
                    : 'bg-sky-50 text-sky-700 dark:bg-sky-500/12 dark:text-sky-300'
                }`}
              >
                {networkType}
              </span>
            </div>
          );
        },
      },
      {
        key: 'cidr',
        header: '子网地址',
        widthClass: 'min-w-[180px]',
        render: (row) => (
          <span className="inline-flex items-center gap-1.5 font-mono text-[12.5px] tabular-nums text-violet-600 dark:text-violet-300 whitespace-nowrap">
            <Link2 className="w-3.5 h-3.5 opacity-80 shrink-0" />
            {row.cidr}
          </span>
        ),
      },
      {
        key: 'zone',
        header: '网络区域（安全域 / VLAN）',
        widthClass: 'min-w-[180px]',
        render: (row) => (
          <div className="flex items-center gap-1.5 whitespace-nowrap">
            <span className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11.5px] font-semibold bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300">
              <Shield className="w-3 h-3 opacity-80 shrink-0" />
              {row.zone}
            </span>
            {row.vlan ? (
              <span className="inline-flex rounded-md px-1.5 py-0.5 text-[10px] font-medium text-slate-500 dark:text-slate-400 bg-slate-100/90 dark:bg-white/[0.06]">
                VLAN {row.vlan}
              </span>
            ) : null}
          </div>
        ),
      },
    ],
    []
  );

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      <div className="shrink-0">
        <PageHeader
          title="资产网段"
          subtitle="手动维护子网名称、地址、安全域与 VLAN · 支持被动发现开关"
          actions={
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openCreate}
            >
              添加子网
            </AegisButton>
          }
        />
      </div>

      <div className="shrink-0 rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3 shadow-[0_1px_0_rgba(15,23,42,0.02)]">
        <div className="flex flex-wrap items-center gap-2.5">
          <SearchInput value={nameQ} onChange={setNameQ} placeholder="搜索子网名称..." />
          <SearchInput value={zoneQ} onChange={setZoneQ} placeholder="搜索安全域..." />
          <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
            共{' '}
            <span className="font-mono tabular-nums font-semibold text-[var(--c-text)]">
              {rows.length}
            </span>{' '}
            条
          </p>
        </div>
      </div>

      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        {rows.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)]">
            <AegisEmptyState
              variant="no-results"
              size="md"
              title="暂无匹配数据"
              description="可调整搜索关键词，或点击右上角「添加子网」。"
              action={
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Plus className="w-3.5 h-3.5" />}
                  onClick={openCreate}
                >
                  添加子网
                </AegisButton>
              }
            />
          </div>
        ) : (
          <AegisTable
            variant="glass"
            rowLines={2}
            fillHeight
            className="min-w-0"
            tableClassName="w-full min-w-[760px]"
            rowKey={(r) => r.id}
            data={rows}
            columns={columns}
            emptyText="暂无匹配数据"
            rowActions={[
              {
                id: 'edit',
                label: '编辑',
                icon: <Pencil className="w-3 h-3" />,
                onClick: (row) => openEdit(row),
              },
              {
                id: 'delete',
                label: '删除',
                tone: 'danger',
                icon: <Trash2 className="w-3 h-3" />,
                onClick: (row) => handleDelete(row),
              },
            ]}
          />
        )}
      </div>

      <AegisModal
        open={modalOpen}
        onClose={closeModal}
        size="standard"
        title={editing ? '编辑子网' : '添加子网'}
        footer={
          <div className="flex items-center justify-end gap-2.5">
            <AegisButton variant="default" size="table" onClick={closeModal}>
              取消
            </AegisButton>
            <AegisButton variant="primary" size="table" form="asset-subnet-form" type="submit">
              确认
            </AegisButton>
          </div>
        }
      >
        <form id="asset-subnet-form" onSubmit={handleSubmit} className="space-y-5">
          <div>
            <FieldLabel required>安全域</FieldLabel>
            <FormTextInput
              value={form.zone}
              onChange={(v) => {
                setForm((prev) => ({ ...prev, zone: v }));
                setFormError(null);
              }}
              placeholder="请选择或输入安全域"
              listId={zoneListId}
            />
            <datalist id={zoneListId}>
              {zoneOptions.map((z) => (
                <option key={z} value={z} />
              ))}
            </datalist>
          </div>

          <div>
            <FieldLabel required>子网名称</FieldLabel>
            <FormTextInput
              value={form.name}
              onChange={(v) => {
                setForm((prev) => ({ ...prev, name: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
            />
          </div>

          <div>
            <FieldLabel required>子网地址</FieldLabel>
            <FormTextInput
              value={form.cidr}
              onChange={(v) => {
                setForm((prev) => ({ ...prev, cidr: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
              mono
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <AegisRadioGroup
              label="子网类型"
              required
              layout="horizontal"
              value={form.networkType}
              onChange={(v) => setForm((prev) => ({ ...prev, networkType: v }))}
              options={[
                { value: '内网', label: '内网' },
                { value: '公网', label: '公网' },
              ]}
            />
            <div>
              <FieldLabel>VLAN</FieldLabel>
              <FormTextInput
                value={form.vlan}
                onChange={(v) => setForm((prev) => ({ ...prev, vlan: v }))}
                placeholder="请输入内容"
              />
            </div>
          </div>

          <AegisRadioGroup
            label="是否开启被动发现"
            required
            layout="horizontal"
            value={form.passiveDiscovery}
            onChange={(v) => setForm((prev) => ({ ...prev, passiveDiscovery: v }))}
            options={[
              { value: 'on', label: '开启' },
              { value: 'off', label: '关闭' },
            ]}
          />

          {formError ? (
            <p className="text-[12px] text-rose-600 dark:text-rose-400">{formError}</p>
          ) : null}
        </form>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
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
    <div className="space-y-4 min-h-0 flex-1 overflow-y-auto workspace-scroll">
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
    <div className="space-y-4 min-h-0 flex-1 overflow-y-auto workspace-scroll">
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
    <div className="space-y-4 min-h-0 flex-1 overflow-y-auto workspace-scroll">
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
    <div className="space-y-4 min-h-0 flex-1 overflow-y-auto workspace-scroll">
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
  let page: React.ReactNode;
  switch (activeSubId) {
    case 'obj-domain-resource':
      page = <DomainResourcePage />;
      break;
    case 'obj-high-risk-port':
      page = <HighRiskPortPage />;
      break;
    case 'obj-asset-category':
      page = <AssetCategoryPage />;
      break;
    case 'obj-asset-owner':
      page = <AssetOwnerPage />;
      break;
    case 'detection-rules':
      page = (
        <div className="min-h-0 flex-1 overflow-y-auto workspace-scroll">
          <DetectionRulesView />
        </div>
      );
      break;
    case 'obj-asset-subnet':
    default:
      page = <AssetSubnetPage />;
      break;
  }

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:overflow-hidden">{page}</div>
  );
}
