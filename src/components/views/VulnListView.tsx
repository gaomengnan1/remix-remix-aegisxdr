import React, { useMemo, useState } from 'react';
import { Pencil, Search, X } from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisSeverityBadge, AegisStatusBadge } from '../aegis/AegisBadge';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';
import {
  AegisButton,
  AegisDrawer,
  AegisModal,
  AegisRadioGroup,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  AssetVulnEditStatus,
  useRiskDiscovery,
} from '../../context/RiskDiscoveryContext';
import { RiskStatus, SeverityLevel, VulnerabilityRecord } from '../../types/aegis';

type StatusFilter = 'all' | AssetVulnEditStatus;
type SeverityFilter = 'all' | SeverityLevel;

const EDITABLE_STATUS_OPTIONS: { value: AssetVulnEditStatus; label: string; description: string }[] =
  [
    { value: 'unfixed', label: '未修复', description: '漏洞仍存在，需持续跟进修复' },
    { value: 'fixed', label: '已修复', description: '补丁或配置已落地并通过验证' },
    { value: 'ignored', label: '已忽略', description: '经评估可接受风险或暂不处置' },
  ];

const STATUS_LABEL: Record<AssetVulnEditStatus, string> = {
  unfixed: '未修复',
  fixed: '已修复',
  ignored: '已忽略',
};

function formatPorts(ports: string[]): string {
  if (ports.length === 0) return '-';
  if (ports.length <= 2) return ports.join(', ');
  return `${ports.slice(0, 2).join(', ')} +${ports.length - 2}`;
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
      <span className="text-[11px] text-[var(--c-text-muted)] whitespace-nowrap pt-0.5">{label}</span>
      <span
        className={`text-[13px] text-[var(--c-text)] text-right break-all ${
          mono ? 'font-mono tabular-nums' : ''
        }`}
      >
        {value}
      </span>
    </div>
  );
}

export function VulnListView() {
  const { vulnRecords, updateVulnStatus } = useRiskDiscovery();

  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [editTargetIds, setEditTargetIds] = useState<string[]>([]);
  const [editStatus, setEditStatus] = useState<AssetVulnEditStatus>('unfixed');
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

  const rows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return vulnRecords.filter((row) => {
      if (statusFilter !== 'all' && row.status !== statusFilter) return false;
      if (severityFilter !== 'all' && row.severity !== severityFilter) return false;
      if (!q) return true;
      const blob =
        `${row.title} ${row.cveId} ${row.assetIp} ${row.assetName} ${row.ports.join(' ')}`.toLowerCase();
      return blob.includes(q);
    });
  }, [vulnRecords, keyword, statusFilter, severityFilter]);

  const detailRow = useMemo(
    () => (detailId ? vulnRecords.find((r) => r.id === detailId) ?? null : null),
    [detailId, vulnRecords]
  );

  const visibleIds = rows.map((r) => r.id);
  const allVisibleSelected =
    visibleIds.length > 0 && visibleIds.every((id) => selectedIds.includes(id));
  const someVisibleSelected = visibleIds.some((id) => selectedIds.includes(id));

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

  const openEditModal = (ids: string[], preset?: RiskStatus) => {
    if (ids.length === 0) return;
    const first = vulnRecords.find((r) => r.id === ids[0]);
    const next: AssetVulnEditStatus =
      preset === 'fixed' || preset === 'ignored' || preset === 'unfixed'
        ? preset
        : first?.status === 'fixed' || first?.status === 'ignored' || first?.status === 'unfixed'
          ? first.status
          : 'unfixed';
    setEditStatus(next);
    setEditTargetIds(ids);
  };

  const confirmEditStatus = () => {
    if (editTargetIds.length === 0) return;
    updateVulnStatus(editTargetIds, editStatus);
    pushToast(
      'success',
      editTargetIds.length > 1
        ? `已批量更新 ${editTargetIds.length} 条漏洞状态`
        : '漏洞状态已更新',
      STATUS_LABEL[editStatus]
    );
    setSelectedIds((prev) => prev.filter((id) => !editTargetIds.includes(id)));
    setEditTargetIds([]);
  };

  return (
    <div className="space-y-4">
      <PageHeader title="漏洞列表" subtitle="资产维度漏洞清单：查看详情并维护修复状态" />

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[260px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="搜索漏洞名称 / CVE / IP / 端口"
              className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
            />
            {keyword ? (
              <button
                type="button"
                aria-label="清空搜索"
                onClick={() => setKeyword('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            ) : null}
          </div>

          <AegisSelect
            value={statusFilter}
            onChange={(v) => setStatusFilter(v as StatusFilter)}
            groupLabel="状态"
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'unfixed', label: '未修复' },
              { value: 'fixed', label: '已修复' },
              { value: 'ignored', label: '已忽略' },
            ]}
            className="w-[120px]"
          />

          <AegisSelect
            value={severityFilter}
            onChange={(v) => setSeverityFilter(v as SeverityFilter)}
            groupLabel="级别"
            options={[
              { value: 'all', label: '全部级别' },
              { value: 'critical', label: '紧急' },
              { value: 'high', label: '高危' },
              { value: 'medium', label: '中危' },
              { value: 'low', label: '低危' },
            ]}
            className="w-[120px]"
          />

          {selectedIds.length > 0 ? (
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<Pencil className="w-3.5 h-3.5" />}
              onClick={() => openEditModal(selectedIds)}
            >
              批量编辑 ({selectedIds.length})
            </AegisButton>
          ) : null}
        </div>

        <p className="text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>

      <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[980px]">
            <thead>
              <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                <th className="px-4 py-3 w-[44px]">
                  <input
                    type="checkbox"
                    aria-label="全选当前列表"
                    checked={allVisibleSelected}
                    ref={(el) => {
                      if (el) el.indeterminate = !allVisibleSelected && someVisibleSelected;
                    }}
                    onChange={toggleSelectAllVisible}
                    className="rounded border-[var(--c-border)]"
                  />
                </th>
                <th className="px-3 py-3 min-w-[220px]">漏洞名称</th>
                <th className="px-3 py-3 min-w-[120px]">IP</th>
                <th className="px-3 py-3 w-[100px]">端口</th>
                <th className="px-3 py-3 w-[100px]">状态</th>
                <th className="px-3 py-3 w-[88px]">级别</th>
                <th className="px-3 py-3 w-[140px]">发现时间</th>
                <th className="px-4 py-3 w-[140px] text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-0">
                    <AegisEmptyState
                      variant="no-results"
                      size="md"
                      title="未匹配到漏洞"
                      description="可调整关键词、状态或级别筛选后重试。"
                    />
                  </td>
                </tr>
              ) : (
                rows.map((row: VulnerabilityRecord) => {
                  const checked = selectedIds.includes(row.id);
                  return (
                    <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                      <td className="px-4 py-3.5 align-middle">
                        <input
                          type="checkbox"
                          aria-label={`选择 ${row.title}`}
                          checked={checked}
                          onChange={() => toggleSelectOne(row.id)}
                          className="rounded border-[var(--c-border)]"
                        />
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <div className="min-w-0">
                          <p className="text-[var(--c-text)] leading-snug line-clamp-2">{row.title}</p>
                          <p className="mt-0.5 font-mono text-[11px] tabular-nums text-[var(--c-text-muted)]">
                            {row.cveId}
                          </p>
                        </div>
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                          {row.assetIp}
                        </span>
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <span className="font-mono tabular-nums text-[var(--c-text)]">
                          {formatPorts(row.ports)}
                        </span>
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <AegisStatusBadge status={row.status} showIcon={false} />
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <AegisSeverityBadge severity={row.severity} size="sm" showIcon={false} />
                      </td>
                      <td className="px-3 py-3.5 align-middle">
                        <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                          {row.discoveredAt}
                        </span>
                      </td>
                      <td className="px-4 py-3.5 align-middle text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => setDetailId(row.id)}
                            className="text-[12px] text-[var(--c-primary)] hover:underline cursor-pointer"
                          >
                            详情
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditModal([row.id], row.status)}
                            className="text-[12px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                          >
                            编辑状态
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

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
        footer={
          <>
            <AegisButton variant="default" onClick={() => setDetailId(null)}>
              关闭
            </AegisButton>
            {detailRow ? (
              <AegisButton
                variant="primary"
                leftIcon={<Pencil className="w-3.5 h-3.5" />}
                onClick={() => {
                  openEditModal([detailRow.id], detailRow.status);
                }}
              >
                编辑状态
              </AegisButton>
            ) : null}
          </>
        }
      >
        {detailRow ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <AegisSeverityBadge severity={detailRow.severity} size="sm" />
              <AegisStatusBadge status={detailRow.status} />
              <span className="text-[11px] text-[var(--c-text-muted)] font-mono tabular-nums">
                CVSS {detailRow.cvss.toFixed(1)}
              </span>
            </div>

            <div className="rounded-2xl border border-[var(--c-border)] bg-[var(--c-bg-card)] divide-y divide-[var(--c-border-light)]">
              <DetailField label="漏洞名称" value={detailRow.title} />
              <DetailField label="CVE" value={detailRow.cveId} mono />
              <DetailField label="IP" value={detailRow.assetIp} mono />
              <DetailField label="资产名称" value={detailRow.assetName} />
              <DetailField label="端口" value={detailRow.ports.join(', ') || '-'} mono />
              <DetailField label="发现时间" value={detailRow.discoveredAt} mono />
              <DetailField label="影响组件" value={detailRow.affectedPackage} />
              <DetailField label="修复版本" value={detailRow.fixedVersion} />
              <DetailField label="责任人" value={detailRow.owner} />
              <DetailField label="业务单元" value={detailRow.businessUnit} />
            </div>

            <div>
              <h3 className="text-[14px] font-semibold text-[var(--c-text)] mb-2">漏洞摘要</h3>
              <p className="text-[13px] leading-relaxed text-[var(--c-text-secondary)]">
                {detailRow.summary}
              </p>
            </div>

            {detailRow.timeline.length > 0 ? (
              <div>
                <h3 className="text-[14px] font-semibold text-[var(--c-text)] mb-2">处置记录</h3>
                <div className="rounded-2xl border border-[var(--c-border)] divide-y divide-[var(--c-border-light)]">
                  {detailRow.timeline.slice(0, 6).map((event) => (
                    <div key={event.id} className="px-4 py-3">
                      <div className="flex items-center justify-between gap-3">
                        <p className="text-[13px] text-[var(--c-text)]">{event.action}</p>
                        <span className="font-mono text-[11px] tabular-nums text-[var(--c-text-muted)] whitespace-nowrap">
                          {event.timestamp}
                        </span>
                      </div>
                      <p className="mt-1 text-[12px] text-[var(--c-text-muted)]">
                        {event.actor} · {event.role}
                      </p>
                      {event.detail ? (
                        <p className="mt-1 text-[12px] text-[var(--c-text-secondary)]">{event.detail}</p>
                      ) : null}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </AegisDrawer>

      <AegisModal
        open={editTargetIds.length > 0}
        onClose={() => setEditTargetIds([])}
        size="standard"
        title={editTargetIds.length > 1 ? '批量编辑漏洞状态' : '编辑漏洞状态'}
        subtitle={
          editTargetIds.length > 1
            ? `将更新已选的 ${editTargetIds.length} 条漏洞`
            : vulnRecords.find((r) => r.id === editTargetIds[0])?.title
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditTargetIds([])}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={confirmEditStatus}>
              确认更新
            </AegisButton>
          </>
        }
      >
        <AegisRadioGroup
          label="选择状态"
          value={editStatus}
          onChange={(val) => setEditStatus(val as AssetVulnEditStatus)}
          options={EDITABLE_STATUS_OPTIONS}
        />
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
