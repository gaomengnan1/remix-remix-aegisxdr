import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Globe2,
  Layers,
  Lock,
  Monitor,
  Pencil,
  Plus,
  Search,
  Server,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import { PageHeader } from '../../common/SecurityPrimitives';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import {
  AegisButton,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisRadioGroup,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../../ui';
import {
  OBJECT_CATEGORIES,
  OBJECT_DOMAINS,
  OBJECT_HIGH_RISK_PORTS,
  OBJECT_OWNERS,
  type ObjectCategoryRow,
  type ObjectDomainRow,
  type ObjectHighRiskPortRow,
  type ObjectOwnerRow,
} from '../../../data/objectCatalogData';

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
  mono,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  mono?: boolean;
}) {
  return (
    <input
      type="text"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      className={`w-full h-10 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/80 dark:bg-slate-950/60 text-[13px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 focus:ring-2 focus:ring-violet-500/15 transition-shadow ${
        mono ? 'font-mono tabular-nums' : ''
      }`}
    />
  );
}

function useObjectToasts() {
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
  const viewport = (
    <AegisToastViewport
      toasts={toasts}
      onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
    />
  );
  return { pushToast, viewport };
}

function useObjectPagination<T>(items: T[], resetKey: string, defaultPageSize = 10) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultPageSize);

  useEffect(() => {
    setPage(1);
  }, [resetKey, pageSize]);

  const totalItems = items.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize) || 1);
  const safePage = Math.min(Math.max(1, page), totalPages);
  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return items.slice(start, start + pageSize);
  }, [items, safePage, pageSize]);

  return {
    page: safePage,
    pageSize,
    setPage,
    setPageSize: (size: number) => {
      setPageSize(size);
      setPage(1);
    },
    totalPages,
    totalItems,
    pagedRows,
  };
}

function ObjectPageShell({
  title,
  subtitle,
  addLabel,
  onAdd,
  searchSlot,
  count,
  empty,
  emptyTitle,
  emptyDescription,
  children,
  pagination,
}: {
  title: string;
  subtitle: string;
  addLabel?: string;
  onAdd?: () => void;
  searchSlot: React.ReactNode;
  count: number;
  empty: boolean;
  emptyTitle: string;
  emptyDescription: string;
  children: React.ReactNode;
  pagination?: React.ReactNode;
}) {
  const canAdd = Boolean(addLabel && onAdd);
  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      <div className="shrink-0">
        <PageHeader
          title={title}
          subtitle={subtitle}
          count={count}
          actions={
            canAdd ? (
              <AegisButton
                variant="primary"
                size="default"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
                onClick={onAdd}
              >
                {addLabel}
              </AegisButton>
            ) : undefined
          }
        />
      </div>

      <div className="shrink-0 rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-3 shadow-[0_1px_0_rgba(15,23,42,0.02)]">
        <div className="flex flex-wrap items-center gap-2.5">
          {searchSlot}
          <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
            共{' '}
            <span className="font-mono tabular-nums font-semibold text-[var(--c-text)]">{count}</span>{' '}
            条
          </p>
        </div>
      </div>

      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        {empty ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)]">
            <AegisEmptyState
              variant="no-results"
              size="md"
              title={emptyTitle}
              description={emptyDescription}
              action={
                canAdd ? (
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<Plus className="w-3.5 h-3.5" />}
                    onClick={onAdd}
                  >
                    {addLabel}
                  </AegisButton>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
            <div className="min-h-0 min-w-0 flex-1 flex flex-col">{children}</div>
            {pagination ? <div className="shrink-0">{pagination}</div> : null}
          </div>
        )}
      </div>
    </div>
  );
}

function ObjectPaginationBar({
  page,
  totalPages,
  totalItems,
  pageSize,
  onPageChange,
  onPageSizeChange,
}: {
  page: number;
  totalPages: number;
  totalItems: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
}) {
  return (
    <AegisPagination
      variant="capsule-bar"
      currentPage={page}
      totalPages={totalPages}
      totalItems={totalItems}
      pageSize={pageSize}
      onPageChange={onPageChange}
      onPageSizeChange={onPageSizeChange}
    />
  );
}

function ModalFooter({
  formId,
  onCancel,
}: {
  formId: string;
  onCancel: () => void;
}) {
  return (
    <div className="flex items-center justify-end gap-2.5">
      <AegisButton variant="default" size="table" onClick={onCancel}>
        取消
      </AegisButton>
      <AegisButton variant="primary" size="table" form={formId} type="submit">
        确认
      </AegisButton>
    </div>
  );
}

/* ==================== 域名资源 ==================== */

type DomainForm = {
  domain: string;
  resolveIp: string;
  bizSystem: string;
  env: ObjectDomainRow['env'];
  owner: string;
};

const EMPTY_DOMAIN: DomainForm = {
  domain: '',
  resolveIp: '',
  bizSystem: '',
  env: '生产',
  owner: '',
};

const ENV_TONE: Record<ObjectDomainRow['env'], string> = {
  生产: 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300',
  预发: 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300',
  测试: 'bg-sky-50 text-sky-700 dark:bg-sky-500/12 dark:text-sky-300',
};

export function DomainResourcePage() {
  const { pushToast, viewport } = useObjectToasts();
  const [items, setItems] = useState<ObjectDomainRow[]>(() => [...OBJECT_DOMAINS]);
  const [q, setQ] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ObjectDomainRow | null>(null);
  const [form, setForm] = useState<DomainForm>(EMPTY_DOMAIN);
  const [formError, setFormError] = useState<string | null>(null);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return items;
    return items.filter((r) =>
      `${r.domain} ${r.resolveIp} ${r.bizSystem} ${r.owner} ${r.env}`.toLowerCase().includes(s)
    );
  }, [items, q]);

  const {
    page,
    pageSize,
    setPage,
    setPageSize,
    totalPages,
    totalItems,
    pagedRows,
  } = useObjectPagination(rows, q);

  useEffect(() => {
    if (!modalOpen) return;
    if (editing) {
      setForm({
        domain: editing.domain,
        resolveIp: editing.resolveIp,
        bizSystem: editing.bizSystem,
        env: editing.env,
        owner: editing.owner,
      });
    } else {
      setForm(EMPTY_DOMAIN);
    }
    setFormError(null);
  }, [modalOpen, editing]);

  const columns: AegisTableColumn<ObjectDomainRow>[] = useMemo(
    () => [
      {
        key: 'domain',
        header: '域名',
        widthClass: 'min-w-[220px]',
        render: (row) => (
          <span className="inline-flex items-center gap-1.5 font-mono text-[12.5px] text-violet-600 dark:text-violet-300 whitespace-nowrap">
            <Globe2 className="w-3.5 h-3.5 opacity-80 shrink-0" />
            {row.domain}
          </span>
        ),
      },
      {
        key: 'resolveIp',
        header: '解析 IP',
        widthClass: 'min-w-[130px]',
        render: (row) => (
          <span className="font-mono text-[12.5px] tabular-nums text-slate-800 dark:text-slate-100 whitespace-nowrap">
            {row.resolveIp}
          </span>
        ),
      },
      {
        key: 'bizSystem',
        header: '业务系统',
        widthClass: 'min-w-[120px]',
        render: (row) => (
          <span className="text-[13px] text-slate-800 dark:text-slate-100 whitespace-nowrap">
            {row.bizSystem}
          </span>
        ),
      },
      {
        key: 'env',
        header: '环境',
        widthClass: 'w-[96px]',
        render: (row) => (
          <span
            className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${ENV_TONE[row.env]}`}
          >
            {row.env}
          </span>
        ),
      },
      {
        key: 'owner',
        header: '负责人',
        widthClass: 'w-[100px]',
        render: (row) => (
          <span className="text-[13px] text-slate-700 dark:text-slate-200 whitespace-nowrap">
            {row.owner}
          </span>
        ),
      },
    ],
    []
  );

  const openCreate = () => {
    setEditing(null);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const domain = form.domain.trim();
    const resolveIp = form.resolveIp.trim();
    const bizSystem = form.bizSystem.trim();
    const owner = form.owner.trim();
    if (!domain) return setFormError('请输入域名');
    if (!resolveIp) return setFormError('请输入解析 IP');
    if (!bizSystem) return setFormError('请输入业务系统');
    if (!owner) return setFormError('请输入负责人');
    if (items.some((r) => r.id !== editing?.id && r.domain === domain)) {
      return setFormError(`域名 ${domain} 已存在`);
    }

    const today = new Date().toISOString().slice(0, 10);
    if (editing) {
      setItems((prev) =>
        prev.map((r) =>
          r.id === editing.id
            ? { ...r, domain, resolveIp, bizSystem, env: form.env, owner, updatedAt: today }
            : r
        )
      );
      pushToast('success', '域名已更新', domain);
    } else {
      setItems((prev) => [
        {
          id: `dm-${Date.now()}`,
          domain,
          resolveIp,
          bizSystem,
          env: form.env,
          owner,
          updatedAt: today,
        },
        ...prev,
      ]);
      pushToast('success', '域名已添加', domain);
    }
    closeModal();
  };

  const handleDelete = (row: ObjectDomainRow) => {
    if (!window.confirm(`确认删除域名「${row.domain}」？`)) return;
    setItems((prev) => prev.filter((r) => r.id !== row.id));
    pushToast('success', '域名已删除', row.domain);
  };

  return (
    <>
      <ObjectPageShell
        title="域名资源"
        subtitle="业务域名、解析地址与归属环境管理"
        addLabel="添加域名"
        onAdd={openCreate}
        searchSlot={
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="搜索域名 / IP / 系统..."
            className="w-[260px]"
          />
        }
        count={rows.length}
        empty={rows.length === 0}
        emptyTitle="暂无匹配域名"
        emptyDescription="可调整搜索关键词，或点击右上角「添加域名」。"
        pagination={
          <ObjectPaginationBar
            page={page}
            totalPages={totalPages}
            totalItems={totalItems}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
          />
        }
      >
        <AegisTable
          variant="glass"
          rowLines={2}
          fillHeight
          className="min-w-0"
          tableClassName="w-full min-w-[860px]"
          rowKey={(r) => r.id}
          data={pagedRows}
          columns={columns}
          emptyText="暂无匹配数据"
          rowActions={[
            {
              id: 'edit',
              label: '编辑',
              icon: <Pencil className="w-3 h-3" />,
              onClick: (row) => {
                setEditing(row);
                setModalOpen(true);
              },
            },
            {
              id: 'delete',
              label: '删除',
              tone: 'danger',
              icon: <Trash2 className="w-3 h-3" />,
              onClick: handleDelete,
            },
          ]}
        />
      </ObjectPageShell>

      <AegisModal
        open={modalOpen}
        onClose={closeModal}
        size="standard"
        title={editing ? '编辑域名' : '添加域名'}
        footer={<ModalFooter formId="object-domain-form" onCancel={closeModal} />}
      >
        <form id="object-domain-form" onSubmit={handleSubmit} className="space-y-5">
          <div>
            <FieldLabel required>域名</FieldLabel>
            <FormTextInput
              value={form.domain}
              onChange={(v) => {
                setForm((p) => ({ ...p, domain: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
              mono
            />
          </div>
          <div>
            <FieldLabel required>解析 IP</FieldLabel>
            <FormTextInput
              value={form.resolveIp}
              onChange={(v) => {
                setForm((p) => ({ ...p, resolveIp: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
              mono
            />
          </div>
          <div>
            <FieldLabel required>业务系统</FieldLabel>
            <FormTextInput
              value={form.bizSystem}
              onChange={(v) => {
                setForm((p) => ({ ...p, bizSystem: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <FieldLabel required>环境</FieldLabel>
              <AegisSelect
                value={form.env}
                onChange={(v) => setForm((p) => ({ ...p, env: v as ObjectDomainRow['env'] }))}
                options={[
                  { value: '生产', label: '生产' },
                  { value: '预发', label: '预发' },
                  { value: '测试', label: '测试' },
                ]}
                className="w-full"
              />
            </div>
            <div>
              <FieldLabel required>负责人</FieldLabel>
              <FormTextInput
                value={form.owner}
                onChange={(v) => {
                  setForm((p) => ({ ...p, owner: v }));
                  setFormError(null);
                }}
                placeholder="请输入内容"
              />
            </div>
          </div>
          {formError ? <p className="text-[12px] text-rose-600 dark:text-rose-400">{formError}</p> : null}
        </form>
      </AegisModal>
      {viewport}
    </>
  );
}

/* ==================== 高风险端口配置 ==================== */

type PortForm = {
  port: string;
  protocol: 'TCP' | 'UDP';
  service: string;
  riskLevel: ObjectHighRiskPortRow['riskLevel'];
  reason: string;
  enabled: 'on' | 'off';
};

const EMPTY_PORT: PortForm = {
  port: '',
  protocol: 'TCP',
  service: '',
  riskLevel: '高危',
  reason: '',
  enabled: 'on',
};

const RISK_TONE: Record<ObjectHighRiskPortRow['riskLevel'], string> = {
  紧急: 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300',
  高危: 'bg-orange-50 text-orange-700 dark:bg-orange-500/12 dark:text-orange-300',
  中危: 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300',
};

export function HighRiskPortPage() {
  const { pushToast, viewport } = useObjectToasts();
  const [items, setItems] = useState<ObjectHighRiskPortRow[]>(() => [...OBJECT_HIGH_RISK_PORTS]);
  const [q, setQ] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ObjectHighRiskPortRow | null>(null);
  const [form, setForm] = useState<PortForm>(EMPTY_PORT);
  const [formError, setFormError] = useState<string | null>(null);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return items;
    return items.filter((r) =>
      `${r.port} ${r.service} ${r.reason} ${r.riskLevel} ${r.protocol}`.toLowerCase().includes(s)
    );
  }, [items, q]);

  const {
    page,
    pageSize,
    setPage,
    setPageSize,
    totalPages,
    totalItems,
    pagedRows,
  } = useObjectPagination(rows, q);

  useEffect(() => {
    if (!modalOpen) return;
    if (editing) {
      setForm({
        port: String(editing.port),
        protocol: editing.protocol,
        service: editing.service,
        riskLevel: editing.riskLevel,
        reason: editing.reason,
        enabled: editing.enabled ? 'on' : 'off',
      });
    } else {
      setForm(EMPTY_PORT);
    }
    setFormError(null);
  }, [modalOpen, editing]);

  const columns: AegisTableColumn<ObjectHighRiskPortRow>[] = useMemo(
    () => [
      {
        key: 'port',
        header: '端口',
        widthClass: 'w-[88px]',
        render: (row) => (
          <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {row.port}
          </span>
        ),
      },
      {
        key: 'protocol',
        header: '协议',
        widthClass: 'w-[80px]',
        render: (row) => (
          <span className="font-mono text-[12px] text-slate-500 dark:text-slate-400">{row.protocol}</span>
        ),
      },
      {
        key: 'service',
        header: '服务',
        widthClass: 'min-w-[110px]',
        render: (row) => (
          <span className="text-[13px] text-slate-800 dark:text-slate-100 whitespace-nowrap">
            {row.service}
          </span>
        ),
      },
      {
        key: 'riskLevel',
        header: '风险等级',
        widthClass: 'w-[96px]',
        render: (row) => (
          <span
            className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${RISK_TONE[row.riskLevel]}`}
          >
            {row.riskLevel}
          </span>
        ),
      },
      {
        key: 'reason',
        header: '原因',
        widthClass: 'min-w-[220px]',
        render: (row) => (
          <span className="text-[12px] text-slate-500 dark:text-slate-400 line-clamp-2">
            {row.reason}
          </span>
        ),
      },
      {
        key: 'enabled',
        header: '状态',
        widthClass: 'w-[88px]',
        render: (row) => (
          <span
            className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${
              row.enabled
                ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
                : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
            }`}
          >
            {row.enabled ? '启用' : '停用'}
          </span>
        ),
      },
    ],
    []
  );

  const openCreate = () => {
    setEditing(null);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const port = Number(form.port);
    const service = form.service.trim();
    const reason = form.reason.trim();
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return setFormError('请输入 1-65535 的合法端口');
    }
    if (!service) return setFormError('请输入服务名称');
    if (!reason) return setFormError('请输入风险原因');
    if (
      items.some(
        (r) => r.id !== editing?.id && r.port === port && r.protocol === form.protocol
      )
    ) {
      return setFormError(`端口 ${port}/${form.protocol} 已存在`);
    }

    const payload: Omit<ObjectHighRiskPortRow, 'id'> = {
      port,
      protocol: form.protocol,
      service,
      riskLevel: form.riskLevel,
      reason,
      enabled: form.enabled === 'on',
    };

    if (editing) {
      setItems((prev) => prev.map((r) => (r.id === editing.id ? { ...r, ...payload } : r)));
      pushToast('success', '端口配置已更新', `${port}/${form.protocol}`);
    } else {
      setItems((prev) => [{ id: `hp-${Date.now()}`, ...payload }, ...prev]);
      pushToast('success', '端口配置已添加', `${port}/${form.protocol}`);
    }
    closeModal();
  };

  const handleDelete = (row: ObjectHighRiskPortRow) => {
    if (!window.confirm(`确认删除端口配置 ${row.port}/${row.protocol}？`)) return;
    setItems((prev) => prev.filter((r) => r.id !== row.id));
    pushToast('success', '端口配置已删除', `${row.port}/${row.protocol}`);
  };

  return (
    <>
      <ObjectPageShell
        title="高风险端口配置"
        subtitle="高危端口清单、风险等级与启用状态"
        addLabel="添加端口"
        onAdd={openCreate}
        searchSlot={
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="搜索端口 / 服务 / 原因..."
            className="w-[260px]"
          />
        }
        count={rows.length}
        empty={rows.length === 0}
        emptyTitle="暂无匹配端口"
        emptyDescription="可调整搜索关键词，或点击右上角「添加端口」。"
        pagination={
          <ObjectPaginationBar
            page={page}
            totalPages={totalPages}
            totalItems={totalItems}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
          />
        }
      >
        <AegisTable
          variant="glass"
          rowLines={2}
          fillHeight
          className="min-w-0"
          tableClassName="w-full min-w-[920px]"
          rowKey={(r) => r.id}
          data={pagedRows}
          columns={columns}
          emptyText="暂无匹配数据"
          rowActions={[
            {
              id: 'edit',
              label: '编辑',
              icon: <Pencil className="w-3 h-3" />,
              onClick: (row) => {
                setEditing(row);
                setModalOpen(true);
              },
            },
            {
              id: 'delete',
              label: '删除',
              tone: 'danger',
              icon: <Trash2 className="w-3 h-3" />,
              onClick: handleDelete,
            },
          ]}
        />
      </ObjectPageShell>

      <AegisModal
        open={modalOpen}
        onClose={closeModal}
        size="standard"
        title={editing ? '编辑端口' : '添加端口'}
        footer={<ModalFooter formId="object-port-form" onCancel={closeModal} />}
      >
        <form id="object-port-form" onSubmit={handleSubmit} className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <FieldLabel required>端口</FieldLabel>
              <FormTextInput
                value={form.port}
                onChange={(v) => {
                  setForm((p) => ({ ...p, port: v }));
                  setFormError(null);
                }}
                placeholder="如 6379"
                mono
              />
            </div>
            <div>
              <FieldLabel required>协议</FieldLabel>
              <AegisSelect
                value={form.protocol}
                onChange={(v) => setForm((p) => ({ ...p, protocol: v as 'TCP' | 'UDP' }))}
                options={[
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                ]}
                className="w-full"
              />
            </div>
          </div>
          <div>
            <FieldLabel required>服务</FieldLabel>
            <FormTextInput
              value={form.service}
              onChange={(v) => {
                setForm((p) => ({ ...p, service: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
            />
          </div>
          <div>
            <FieldLabel required>风险等级</FieldLabel>
            <AegisSelect
              value={form.riskLevel}
              onChange={(v) =>
                setForm((p) => ({ ...p, riskLevel: v as ObjectHighRiskPortRow['riskLevel'] }))
              }
              options={[
                { value: '紧急', label: '紧急' },
                { value: '高危', label: '高危' },
                { value: '中危', label: '中危' },
              ]}
              className="w-full"
            />
          </div>
          <div>
            <FieldLabel required>原因</FieldLabel>
            <FormTextInput
              value={form.reason}
              onChange={(v) => {
                setForm((p) => ({ ...p, reason: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
            />
          </div>
          <AegisRadioGroup
            label="启用状态"
            required
            layout="horizontal"
            value={form.enabled}
            onChange={(v) => setForm((p) => ({ ...p, enabled: v }))}
            options={[
              { value: 'on', label: '启用' },
              { value: 'off', label: '停用' },
            ]}
          />
          {formError ? <p className="text-[12px] text-rose-600 dark:text-rose-400">{formError}</p> : null}
        </form>
      </AegisModal>
      {viewport}
    </>
  );
}

/* ==================== 资产分类 ==================== */

type DictDraftRow = {
  id: string;
  value: string;
};

const CATEGORY_ICON_MAP: Record<string, React.ComponentType<{ className?: string }>> = {
  操作系统: Monitor,
  资产级别: Shield,
  资产类型: Server,
  资产形态: Layers,
};

function createDictDraftRows(values: string[]): DictDraftRow[] {
  const rows = values.map((value, idx) => ({
    id: `dict-${idx}-${Math.random().toString(36).slice(2, 6)}`,
    value,
  }));
  return rows.length > 0 ? rows : [{ id: `dict-empty-${Date.now()}`, value: '' }];
}

function DictCheckbox({
  checked,
  onChange,
  ariaLabel,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
}) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`h-4 w-4 shrink-0 rounded-[5px] border flex items-center justify-center transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/35 ${
        checked
          ? 'bg-gradient-to-b from-violet-500 to-violet-700 border-violet-600 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_2px_6px_-1px_rgba(124,58,237,0.45)]'
          : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-600 hover:border-violet-400'
      }`}
    >
      {checked ? <Check className="w-3 h-3" strokeWidth={3} /> : null}
    </button>
  );
}

export function AssetCategoryPage() {
  const { pushToast, viewport } = useObjectToasts();
  const listRef = useRef<HTMLDivElement>(null);
  const focusRowIdRef = useRef<string | null>(null);
  const [items, setItems] = useState<ObjectCategoryRow[]>(() =>
    OBJECT_CATEGORIES.map((r) => ({ ...r, values: [...r.values] }))
  );
  const [q, setQ] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ObjectCategoryRow | null>(null);
  const [draftRows, setDraftRows] = useState<DictDraftRow[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [formError, setFormError] = useState<string | null>(null);

  const normalizedQuery = q.trim().toLowerCase();

  const rows = useMemo(() => {
    if (!normalizedQuery) return items;
    return items.filter(
      (r) =>
        r.field.toLowerCase().includes(normalizedQuery) ||
        r.values.some((v) => v.toLowerCase().includes(normalizedQuery))
    );
  }, [items, normalizedQuery]);

  const totalValues = useMemo(
    () => items.reduce((sum, item) => sum + item.values.length, 0),
    [items]
  );

  const duplicateIds = useMemo(() => {
    const seen = new Map<string, string>();
    const dups = new Set<string>();
    for (const row of draftRows) {
      const key = row.value.trim().toLowerCase();
      if (!key) continue;
      const first = seen.get(key);
      if (first) {
        dups.add(first);
        dups.add(row.id);
      } else {
        seen.set(key, row.id);
      }
    }
    return dups;
  }, [draftRows]);

  const allSelected = draftRows.length > 0 && selectedIds.length === draftRows.length;
  const partiallySelected = selectedIds.length > 0 && !allSelected;

  useEffect(() => {
    if (!modalOpen || !editing) return;
    setDraftRows(createDictDraftRows(editing.values));
    setSelectedIds([]);
    setFormError(null);
    focusRowIdRef.current = null;
  }, [modalOpen, editing]);

  useEffect(() => {
    const focusId = focusRowIdRef.current;
    if (!focusId || !modalOpen) return;
    const timer = window.setTimeout(() => {
      const input = listRef.current?.querySelector<HTMLInputElement>(
        `input[data-dict-id="${focusId}"]`
      );
      input?.focus();
      input?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      focusRowIdRef.current = null;
    }, 30);
    return () => window.clearTimeout(timer);
  }, [draftRows, modalOpen]);

  const openEdit = (row: ObjectCategoryRow) => {
    setEditing(row);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setDraftRows([]);
    setSelectedIds([]);
    setFormError(null);
  };

  const toggleSelect = (id: string, next?: boolean) => {
    setSelectedIds((prev) => {
      const checked = typeof next === 'boolean' ? next : !prev.includes(id);
      if (checked) return prev.includes(id) ? prev : [...prev, id];
      return prev.filter((x) => x !== id);
    });
  };

  const toggleSelectAll = () => {
    if (allSelected) {
      setSelectedIds([]);
      return;
    }
    setSelectedIds(draftRows.map((row) => row.id));
  };

  const handleAddDraftRow = () => {
    const id = `dict-new-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`;
    focusRowIdRef.current = id;
    setDraftRows((prev) => [...prev, { id, value: '' }]);
    setFormError(null);
  };

  const handleRemoveSingleDraftRow = (id: string) => {
    setDraftRows((prev) => {
      const next = prev.filter((row) => row.id !== id);
      if (next.length > 0) return next;
      const emptyId = `dict-empty-${Date.now()}`;
      focusRowIdRef.current = emptyId;
      return [{ id: emptyId, value: '' }];
    });
    setSelectedIds((prev) => prev.filter((x) => x !== id));
    setFormError(null);
  };

  const handleDeleteSelected = () => {
    if (selectedIds.length === 0) return;
    setDraftRows((prev) => {
      const next = prev.filter((row) => !selectedIds.includes(row.id));
      if (next.length > 0) return next;
      const emptyId = `dict-empty-${Date.now()}`;
      focusRowIdRef.current = emptyId;
      return [{ id: emptyId, value: '' }];
    });
    setSelectedIds([]);
    setFormError(null);
  };

  const updateDraftValue = (id: string, value: string) => {
    setDraftRows((prev) => prev.map((item) => (item.id === id ? { ...item, value } : item)));
    setFormError(null);
  };

  const handleRowKeyDown = (e: React.KeyboardEvent<HTMLInputElement>, rowId: string) => {
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const idx = draftRows.findIndex((row) => row.id === rowId);
    if (idx < 0) return;
    if (idx === draftRows.length - 1) {
      handleAddDraftRow();
      return;
    }
    const nextId = draftRows[idx + 1]?.id;
    if (!nextId) return;
    const input = listRef.current?.querySelector<HTMLInputElement>(
      `input[data-dict-id="${nextId}"]`
    );
    input?.focus();
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    if (duplicateIds.size > 0) {
      setFormError('存在重复取值，请修改后再确认');
      return;
    }
    const values = draftRows.map((row) => row.value.trim()).filter(Boolean);
    if (values.length === 0) {
      setFormError('请至少保留一个字典取值');
      return;
    }
    setItems((prev) =>
      prev.map((r) => (r.id === editing.id ? { ...r, values } : r))
    );
    pushToast('success', '字典已更新', `${editing.field} · ${values.length} 项`);
    closeModal();
  };

  return (
    <>
      <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
        <div className="shrink-0">
          <PageHeader
            title="资产分类"
            subtitle="资产字段字典与取值范围（仅支持编辑字典项，不支持新增/删除分类）"
          />
        </div>

        {/* 精简指标与搜索栏 */}
        <section
          aria-label="资产分类概览与搜索"
          className="shrink-0 rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.85)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.04)] px-4 py-2.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-[12.5px]">
              <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <Lock className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>系统分类</span>
                <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                  {items.length}
                </strong>
              </span>
              <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
                |
              </span>
              <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <span>字典取值</span>
                <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                  {totalValues}
                </strong>
              </span>
              {normalizedQuery ? (
                <>
                  <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
                    |
                  </span>
                  <span className="font-mono tabular-nums text-violet-600 dark:text-violet-300 font-medium">
                    命中 {rows.length} / {items.length} 类
                  </span>
                </>
              ) : null}
            </div>

            <div className="flex items-center gap-2.5 w-full sm:w-auto">
              <div className="w-full sm:w-[260px]">
                <AegisInput
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  placeholder="搜索字段 / 取值..."
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  onClear={() => setQ('')}
                />
              </div>
              {normalizedQuery ? (
                <button
                  type="button"
                  onClick={() => setQ('')}
                  className="shrink-0 text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer whitespace-nowrap"
                >
                  重置
                </button>
              ) : null}
            </div>
          </div>
        </section>

        {/* 全量分类一体化清单 */}
        <div className="flex min-h-0 flex-1 flex-col rounded-2xl border border-slate-200/90 dark:border-white/[0.08] bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.85)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.04)] overflow-hidden">
          {rows.length === 0 ? (
            <div className="flex min-h-0 flex-1 flex-col justify-center">
              <AegisEmptyState
                variant="no-results"
                size="md"
                title="暂无匹配分类"
                description="可调整搜索关键词后重试。"
                action={
                  <AegisButton variant="primary" size="table" onClick={() => setQ('')}>
                    清空搜索
                  </AegisButton>
                }
              />
            </div>
          ) : (
            <>
              <div className="hidden sm:grid shrink-0 grid-cols-[180px_minmax(0,1fr)_88px] items-center gap-4 px-5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] bg-slate-50/80 dark:bg-white/[0.025] text-[12px] font-medium text-slate-500 dark:text-slate-400">
                <span>资产字段</span>
                <span>字段取值范围</span>
                <span className="text-right">操作</span>
              </div>

              <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll divide-y divide-slate-100 dark:divide-white/[0.05]">
                {rows.map((row) => {
                  const Icon = CATEGORY_ICON_MAP[row.field] ?? Layers;
                  const fieldHit =
                    normalizedQuery.length > 0 &&
                    row.field.toLowerCase().includes(normalizedQuery);
                  return (
                    <div
                      key={row.id}
                      className="flex flex-col sm:grid sm:grid-cols-[180px_minmax(0,1fr)_88px] sm:items-start gap-3 sm:gap-4 px-5 py-4 hover:bg-slate-50/75 dark:hover:bg-white/[0.02] transition-colors"
                    >
                      {/* 资产字段名称 + 计数 */}
                      <div className="flex items-center gap-2.5 min-w-0 sm:pt-0.5">
                        <span className="w-7 h-7 rounded-lg shrink-0 flex items-center justify-center bg-slate-100/90 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
                          <Icon className="w-3.5 h-3.5" />
                        </span>
                        <div className="min-w-0">
                          <div
                            className={`text-[13.5px] font-semibold truncate ${
                              fieldHit
                                ? 'text-violet-700 dark:text-violet-300'
                                : 'text-slate-900 dark:text-white'
                            }`}
                          >
                            {row.field}
                          </div>
                          <div className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                            {row.values.length} 项
                          </div>
                        </div>
                      </div>

                      {/* 全量字典取值平铺展示 */}
                      <div className="flex flex-wrap gap-1.5 min-w-0">
                        {row.values.map((v) => {
                          const valueHit =
                            normalizedQuery.length > 0 &&
                            v.toLowerCase().includes(normalizedQuery);
                          return (
                            <span
                              key={v}
                              className={`inline-flex items-center rounded-lg px-2.5 py-1 text-[12px] font-medium border transition-colors ${
                                valueHit
                                  ? 'bg-violet-50 text-violet-700 border-violet-200/90 dark:bg-violet-500/15 dark:text-violet-200 dark:border-violet-400/35'
                                  : 'bg-slate-100/80 text-slate-700 border-slate-200/70 dark:bg-white/[0.05] dark:text-slate-200 dark:border-white/[0.08]'
                              }`}
                            >
                              {v}
                            </span>
                          );
                        })}
                      </div>

                      {/* 行操作 */}
                      <div className="flex sm:justify-end shrink-0 sm:pt-0.5">
                        <AegisButton
                          variant="outline"
                          size="table"
                          leftIcon={<Pencil className="w-3 h-3" />}
                          onClick={() => openEdit(row)}
                        >
                          编辑
                        </AegisButton>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="shrink-0 px-5 py-2.5 border-t border-slate-200/70 dark:border-white/[0.06] bg-slate-50/60 dark:bg-white/[0.02] flex items-center justify-between text-[11.5px] text-slate-500 dark:text-slate-400">
                <span>系统内置字段结构固定，仅支持编辑对应字典取值项</span>
                <span className="font-mono tabular-nums text-slate-400 dark:text-slate-500">
                  共 {rows.length} 类
                </span>
              </div>
            </>
          )}
        </div>
      </div>

      <AegisModal
        open={modalOpen}
        onClose={closeModal}
        size="standard"
        title={editing ? `管理字典 - ${editing.field}` : '管理字典'}
        footer={
          <div className="flex items-center justify-end gap-2.5">
            <AegisButton variant="default" size="table" onClick={closeModal}>
              取消
            </AegisButton>
            <AegisButton variant="primary" size="table" form="object-category-dict-form" type="submit">
              确认
            </AegisButton>
          </div>
        }
      >
        <form id="object-category-dict-form" onSubmit={handleSubmit} className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AegisButton
                type="button"
                variant="primary"
                size="table"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
                onClick={handleAddDraftRow}
              >
                添加
              </AegisButton>
              <AegisButton
                type="button"
                variant="default"
                size="table"
                leftIcon={<Trash2 className="w-3.5 h-3.5" />}
                disabled={selectedIds.length === 0}
                onClick={handleDeleteSelected}
              >
                删除{selectedIds.length > 0 ? ` (${selectedIds.length})` : ''}
              </AegisButton>
            </div>
            <button
              type="button"
              onClick={toggleSelectAll}
              className="text-[12px] text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 cursor-pointer transition-colors"
            >
              {allSelected ? '取消全选' : partiallySelected ? '全选剩余项' : '全选'}
            </button>
          </div>

          <div
            ref={listRef}
            className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-950/35 p-3 max-h-[min(52vh,440px)] overflow-y-auto workspace-scroll"
          >
            <div className="space-y-2">
              {draftRows.map((row, idx) => {
                const checked = selectedIds.includes(row.id);
                const isDup = duplicateIds.has(row.id);
                return (
                  <div
                    key={row.id}
                    className={`flex items-center gap-2.5 rounded-xl px-2.5 py-1.5 transition-colors ${
                      checked
                        ? 'bg-violet-500/[0.06] dark:bg-violet-500/10'
                        : 'bg-transparent hover:bg-white/70 dark:hover:bg-white/[0.03]'
                    }`}
                  >
                    <DictCheckbox
                      checked={checked}
                      onChange={(next) => toggleSelect(row.id, next)}
                      ariaLabel={`选择 ${row.value || '空取值'}`}
                    />
                    <span className="w-5 shrink-0 font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <input
                      type="text"
                      data-dict-id={row.id}
                      value={row.value}
                      onChange={(e) => updateDraftValue(row.id, e.target.value)}
                      onKeyDown={(e) => handleRowKeyDown(e, row.id)}
                      placeholder="请输入"
                      className={`flex-1 h-9 px-3 rounded-xl border bg-white dark:bg-slate-950/70 text-[13px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 transition-shadow ${
                        isDup
                          ? 'border-rose-300 dark:border-rose-500/50 focus:border-rose-500 focus:ring-rose-500/15'
                          : 'border-slate-200/90 dark:border-white/[0.1] focus:border-violet-500 focus:ring-violet-500/15'
                      }`}
                    />
                    <button
                      type="button"
                      aria-label={`移除第 ${idx + 1} 项`}
                      onClick={() => handleRemoveSingleDraftRow(row.id)}
                      className="h-7 w-7 shrink-0 rounded-lg flex items-center justify-center text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:text-rose-400 dark:hover:bg-rose-500/10 transition-colors cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="flex items-start justify-between gap-3">
            <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-5">
              回车可跳到下一行；在末行回车将新增一行。空值确认时会自动忽略。
            </p>
            <p className="text-[11.5px] font-mono tabular-nums text-slate-400 shrink-0">
              {draftRows.length} 行
              {selectedIds.length > 0 ? ` · 已选 ${selectedIds.length}` : ''}
            </p>
          </div>

          {formError ? (
            <p className="text-[12px] text-rose-600 dark:text-rose-400">{formError}</p>
          ) : null}
        </form>
      </AegisModal>
      {viewport}
    </>
  );
}

/* ==================== 资产负责人 ==================== */

type OwnerForm = {
  name: string;
  department: string;
  email: string;
  phone: string;
  assetCount: string;
};

const EMPTY_OWNER: OwnerForm = {
  name: '',
  department: '',
  email: '',
  phone: '',
  assetCount: '0',
};

export function AssetOwnerPage() {
  const { pushToast, viewport } = useObjectToasts();
  const [items, setItems] = useState<ObjectOwnerRow[]>(() => [...OBJECT_OWNERS]);
  const [q, setQ] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ObjectOwnerRow | null>(null);
  const [form, setForm] = useState<OwnerForm>(EMPTY_OWNER);
  const [formError, setFormError] = useState<string | null>(null);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return items;
    return items.filter((r) =>
      `${r.name} ${r.department} ${r.email} ${r.phone}`.toLowerCase().includes(s)
    );
  }, [items, q]);

  const {
    page,
    pageSize,
    setPage,
    setPageSize,
    totalPages,
    totalItems,
    pagedRows,
  } = useObjectPagination(rows, q);

  useEffect(() => {
    if (!modalOpen) return;
    if (editing) {
      setForm({
        name: editing.name,
        department: editing.department,
        email: editing.email,
        phone: editing.phone,
        assetCount: String(editing.assetCount),
      });
    } else {
      setForm(EMPTY_OWNER);
    }
    setFormError(null);
  }, [modalOpen, editing]);

  const columns: AegisTableColumn<ObjectOwnerRow>[] = useMemo(
    () => [
      {
        key: 'name',
        header: '姓名',
        widthClass: 'w-[100px]',
        render: (row) => (
          <span className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
            {row.name}
          </span>
        ),
      },
      {
        key: 'department',
        header: '部门',
        widthClass: 'min-w-[140px]',
        render: (row) => (
          <span className="inline-flex rounded-lg px-2.5 py-1 text-[11.5px] font-semibold bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300 whitespace-nowrap">
            {row.department}
          </span>
        ),
      },
      {
        key: 'email',
        header: '邮箱',
        widthClass: 'min-w-[180px]',
        render: (row) => (
          <span className="font-mono text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {row.email}
          </span>
        ),
      },
      {
        key: 'phone',
        header: '电话',
        widthClass: 'w-[130px]',
        render: (row) => (
          <span className="font-mono text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {row.phone}
          </span>
        ),
      },
      {
        key: 'assetCount',
        header: '管辖资产',
        align: 'right',
        widthClass: 'w-[100px]',
        render: (row) => (
          <span className="font-mono tabular-nums text-[13px] font-semibold text-slate-800 dark:text-slate-100">
            {row.assetCount}
          </span>
        ),
      },
    ],
    []
  );

  const openCreate = () => {
    setEditing(null);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const name = form.name.trim();
    const department = form.department.trim();
    const email = form.email.trim();
    const phone = form.phone.trim();
    const assetCount = Number(form.assetCount);
    if (!name) return setFormError('请输入姓名');
    if (!department) return setFormError('请输入部门');
    if (!email) return setFormError('请输入邮箱');
    if (!phone) return setFormError('请输入电话');
    if (!Number.isFinite(assetCount) || assetCount < 0) {
      return setFormError('管辖资产数需为非负整数');
    }
    if (items.some((r) => r.id !== editing?.id && r.email === email)) {
      return setFormError(`邮箱 ${email} 已存在`);
    }

    const payload = { name, department, email, phone, assetCount: Math.floor(assetCount) };
    if (editing) {
      setItems((prev) => prev.map((r) => (r.id === editing.id ? { ...r, ...payload } : r)));
      pushToast('success', '负责人已更新', name);
    } else {
      setItems((prev) => [{ id: `ow-${Date.now()}`, ...payload }, ...prev]);
      pushToast('success', '负责人已添加', name);
    }
    closeModal();
  };

  const handleDelete = (row: ObjectOwnerRow) => {
    if (!window.confirm(`确认删除负责人「${row.name}」？`)) return;
    setItems((prev) => prev.filter((r) => r.id !== row.id));
    pushToast('success', '负责人已删除', row.name);
  };

  return (
    <>
      <ObjectPageShell
        title="资产负责人"
        subtitle="责任人、部门、联系方式与管辖资产数"
        addLabel="添加负责人"
        onAdd={openCreate}
        searchSlot={
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="搜索姓名 / 部门 / 邮箱..."
            className="w-[260px]"
          />
        }
        count={rows.length}
        empty={rows.length === 0}
        emptyTitle="暂无匹配负责人"
        emptyDescription="可调整搜索关键词，或点击右上角「添加负责人」。"
        pagination={
          <ObjectPaginationBar
            page={page}
            totalPages={totalPages}
            totalItems={totalItems}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
          />
        }
      >
        <AegisTable
          variant="glass"
          rowLines={2}
          fillHeight
          className="min-w-0"
          tableClassName="w-full min-w-[860px]"
          rowKey={(r) => r.id}
          data={pagedRows}
          columns={columns}
          emptyText="暂无匹配数据"
          rowActions={[
            {
              id: 'edit',
              label: '编辑',
              icon: <Pencil className="w-3 h-3" />,
              onClick: (row) => {
                setEditing(row);
                setModalOpen(true);
              },
            },
            {
              id: 'delete',
              label: '删除',
              tone: 'danger',
              icon: <Trash2 className="w-3 h-3" />,
              onClick: handleDelete,
            },
          ]}
        />
      </ObjectPageShell>

      <AegisModal
        open={modalOpen}
        onClose={closeModal}
        size="standard"
        title={editing ? '编辑负责人' : '添加负责人'}
        footer={<ModalFooter formId="object-owner-form" onCancel={closeModal} />}
      >
        <form id="object-owner-form" onSubmit={handleSubmit} className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <FieldLabel required>姓名</FieldLabel>
              <FormTextInput
                value={form.name}
                onChange={(v) => {
                  setForm((p) => ({ ...p, name: v }));
                  setFormError(null);
                }}
                placeholder="请输入内容"
              />
            </div>
            <div>
              <FieldLabel required>部门</FieldLabel>
              <FormTextInput
                value={form.department}
                onChange={(v) => {
                  setForm((p) => ({ ...p, department: v }));
                  setFormError(null);
                }}
                placeholder="请输入内容"
              />
            </div>
          </div>
          <div>
            <FieldLabel required>邮箱</FieldLabel>
            <FormTextInput
              value={form.email}
              onChange={(v) => {
                setForm((p) => ({ ...p, email: v }));
                setFormError(null);
              }}
              placeholder="请输入内容"
              mono
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <FieldLabel required>电话</FieldLabel>
              <FormTextInput
                value={form.phone}
                onChange={(v) => {
                  setForm((p) => ({ ...p, phone: v }));
                  setFormError(null);
                }}
                placeholder="请输入内容"
                mono
              />
            </div>
            <div>
              <FieldLabel required>管辖资产</FieldLabel>
              <FormTextInput
                value={form.assetCount}
                onChange={(v) => {
                  setForm((p) => ({ ...p, assetCount: v }));
                  setFormError(null);
                }}
                placeholder="0"
                mono
              />
            </div>
          </div>
          {formError ? <p className="text-[12px] text-rose-600 dark:text-rose-400">{formError}</p> : null}
        </form>
      </AegisModal>
      {viewport}
    </>
  );
}
