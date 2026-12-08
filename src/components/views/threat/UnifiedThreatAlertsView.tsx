import React, { useEffect, useMemo, useState } from 'react';
import { Ban, Eye, Search, ShieldOff, X } from 'lucide-react';
import {
  ScanDispositionStatus,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import { ExploitAlertRecord, ScanRealtimeLog } from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import { PageHeader } from '../../common/SecurityPrimitives';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { AegisPagination } from '../../aegis/AegisPagination';
import { AegisSelect } from '../../aegis/AegisSelect';

interface UnifiedThreatAlertsViewProps {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

type AlertKind = 'exploit' | 'scan';

interface UnifiedAlertRow {
  id: string;
  kind: AlertKind;
  name: string;
  hitCount: number;
  latestTime: string;
  srcIp: string;
  dstSummary: string;
  actionLabel: string;
  statusLabel: string;
  statusTone: 'pending' | 'done' | 'ignored';
  exploitAlertIds?: string[];
  scanSrcIp?: string;
}

const KIND_META: Record<AlertKind, { label: string; className: string }> = {
  exploit: {
    label: '漏洞利用',
    className: 'bg-violet-500/10 text-violet-700 dark:text-violet-300',
  },
  scan: {
    label: '扫描探测',
    className: 'bg-sky-500/10 text-sky-700 dark:text-sky-300',
  },
};

function deriveExploitStatus(records: ExploitAlertRecord[]): {
  label: string;
  tone: UnifiedAlertRow['statusTone'];
} {
  const banned = records.some((r) => r.banned);
  const isolated = records.some((r) => r.isolated);
  if (banned || isolated) return { label: banned ? '已封禁' : '已隔离', tone: 'done' };
  if (records.some((r) => r.status === 'pending')) return { label: '未处理', tone: 'pending' };
  if (records.some((r) => r.status === 'handled')) return { label: '已处置', tone: 'done' };
  return { label: '已忽略', tone: 'ignored' };
}

function deriveScanStatus(status: ScanDispositionStatus): {
  label: string;
  tone: UnifiedAlertRow['statusTone'];
} {
  if (status === 'pending') return { label: '未处理', tone: 'pending' };
  if (status === 'banned') return { label: '已封禁', tone: 'done' };
  if (status === 'whitelisted') return { label: '已加白', tone: 'done' };
  return { label: '已忽略', tone: 'ignored' };
}

export function UnifiedThreatAlertsView(_props: UnifiedThreatAlertsViewProps) {
  const {
    exploitAlerts,
    scanLogs,
    getIpScanStatus,
    ignoreExploitAlerts,
    ignoreScanBySrcIp,
    banSourceIp,
    pushToast,
  } = useThreatEngine();

  const [keyword, setKeyword] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | AlertKind>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'pending' | 'done' | 'ignored'>('all');
  const [page, setPage] = useState(1);
  const pageSize = 12;

  const unifiedRows = useMemo<UnifiedAlertRow[]>(() => {
    const exploitMap = new Map<string, ExploitAlertRecord[]>();
    exploitAlerts.forEach((alert) => {
      const key = `${alert.vulnName}::${alert.srcIp}`;
      const list = exploitMap.get(key) || [];
      list.push(alert);
      exploitMap.set(key, list);
    });

    const exploitRows: UnifiedAlertRow[] = [];
    exploitMap.forEach((list, key) => {
      const records = [...list].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latest = records[0];
      const status = deriveExploitStatus(records);
      const dstTargets = Array.from(new Set(records.map((r) => `${r.dstIp}:${r.dstPort}`)));
      exploitRows.push({
        id: `exploit-${key}`,
        kind: 'exploit',
        name: latest.vulnName,
        hitCount: records.length,
        latestTime: latest.timestamp,
        srcIp: latest.srcIp,
        dstSummary:
          dstTargets.length > 1
            ? `${dstTargets[0]} 等 ${dstTargets.length} 个`
            : dstTargets[0] ?? `${latest.dstIp}:${latest.dstPort}`,
        actionLabel: `${latest.ruleAction} / ${latest.blockResult}`,
        statusLabel: status.label,
        statusTone: status.tone,
        exploitAlertIds: records.map((r) => r.id),
      });
    });

    const scanMap = new Map<string, ScanRealtimeLog[]>();
    scanLogs.forEach((log) => {
      const list = scanMap.get(log.srcIp) || [];
      list.push(log);
      scanMap.set(log.srcIp, list);
    });

    const scanRows: UnifiedAlertRow[] = [];
    scanMap.forEach((logs, srcIp) => {
      const sorted = [...logs].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latest = sorted[0];
      const status = deriveScanStatus(getIpScanStatus(srcIp));
      const dstIps = Array.from(new Set(sorted.map((l) => l.dstIp)));
      scanRows.push({
        id: `scan-${srcIp}`,
        kind: 'scan',
        name: latest.ruleName,
        hitCount: sorted.length,
        latestTime: latest.timestamp,
        srcIp,
        dstSummary:
          dstIps.length > 1
            ? `${latest.dstIp}:${latest.dstPort} 等 ${dstIps.length} 个目标`
            : `${latest.dstIp}:${latest.dstPort}`,
        actionLabel: `${latest.action} / ${latest.blockResult}`,
        statusLabel: status.label,
        statusTone: status.tone,
        scanSrcIp: srcIp,
      });
    });

    const weight = (tone: UnifiedAlertRow['statusTone']) =>
      tone === 'pending' ? 0 : tone === 'done' ? 1 : 2;

    return [...exploitRows, ...scanRows].sort((a, b) => {
      const diff = weight(a.statusTone) - weight(b.statusTone);
      if (diff !== 0) return diff;
      return b.latestTime > a.latestTime ? 1 : -1;
    });
  }, [exploitAlerts, scanLogs, getIpScanStatus]);

  const filteredRows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return unifiedRows.filter((row) => {
      if (typeFilter !== 'all' && row.kind !== typeFilter) return false;
      if (statusFilter !== 'all' && row.statusTone !== statusFilter) return false;
      if (
        q &&
        !`${row.name} ${row.srcIp} ${row.dstSummary} ${KIND_META[row.kind].label}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [unifiedRows, keyword, typeFilter, statusFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    setPage(1);
  }, [keyword, typeFilter, statusFilter]);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredRows.slice(start, start + pageSize);
  }, [filteredRows, safePage]);

  const typeCounts = useMemo(
    () => ({
      all: unifiedRows.length,
      exploit: unifiedRows.filter((r) => r.kind === 'exploit').length,
      scan: unifiedRows.filter((r) => r.kind === 'scan').length,
    }),
    [unifiedRows],
  );

  const handleIgnore = (row: UnifiedAlertRow) => {
    if (row.kind === 'exploit' && row.exploitAlertIds?.length) {
      ignoreExploitAlerts(row.exploitAlertIds);
      pushToast('success', '已忽略漏洞利用告警', row.name);
      return;
    }
    if (row.kind === 'scan' && row.scanSrcIp) {
      ignoreScanBySrcIp(row.scanSrcIp, row.name);
      pushToast('success', '已忽略扫描探测告警', row.scanSrcIp);
    }
  };

  const handleBan = (row: UnifiedAlertRow) => {
    banSourceIp(row.srcIp);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="威胁告警"
        subtitle="漏洞利用与扫描探测合并监测，按类型区分研判与处置"
      />

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[240px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="搜索名称 / 源 IP / 目的"
              className="w-full h-8 pl-8 pr-7 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
            />
            {keyword ? (
              <button
                type="button"
                aria-label="清空"
                onClick={() => setKeyword('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            ) : null}
          </div>

          <div
            role="group"
            aria-label="按类型筛选"
            className="inline-flex items-center p-0.5 rounded-[var(--r-md)] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/60"
          >
            {(
              [
                { id: 'all' as const, label: '全部', count: typeCounts.all },
                { id: 'exploit' as const, label: '漏洞利用', count: typeCounts.exploit },
                { id: 'scan' as const, label: '扫描探测', count: typeCounts.scan },
              ] as const
            ).map((seg) => {
              const active = typeFilter === seg.id;
              return (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => setTypeFilter(seg.id)}
                  className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-[6px] text-[12px] transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] font-medium shadow-[var(--shadow-sm)]'
                      : 'text-[var(--c-text-muted)] hover:text-[var(--c-text)]'
                  }`}
                >
                  <span>{seg.label}</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-75">{seg.count}</span>
                </button>
              );
            })}
          </div>

          <AegisSelect
            value={statusFilter}
            onChange={(v) => setStatusFilter(v as typeof statusFilter)}
            groupLabel="处置状态"
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'pending', label: '未处理' },
              { value: 'done', label: '已处置' },
              { value: 'ignored', label: '已忽略' },
            ]}
            className="w-[120px]"
          />
        </div>

        <p className="text-[12px] text-[var(--c-text-muted)]">
          当前{' '}
          <span className="font-mono tabular-nums text-[var(--c-text)]">{filteredRows.length}</span> 条
        </p>
      </div>

      <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[1040px]">
            <thead>
              <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
                <th className="px-4 py-2.5 w-[100px]">类型</th>
                <th className="px-3 py-2.5 min-w-[200px]">告警名称</th>
                <th className="px-3 py-2.5 w-[88px] text-right">命中次数</th>
                <th className="px-3 py-2.5 w-[160px]">最近发生时间</th>
                <th className="px-3 py-2.5 w-[128px]">源 IP</th>
                <th className="px-3 py-2.5 min-w-[160px]">目的</th>
                <th className="px-3 py-2.5 w-[140px]">动作 / 结果</th>
                <th className="px-3 py-2.5 w-[96px]">处置状态</th>
                <th className="px-4 py-2.5 w-[168px] text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
              {pagedRows.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-0">
                    <AegisEmptyState
                      variant="no-results"
                      size="md"
                      title="暂无匹配的威胁告警"
                      description="可调整类型、状态或关键词筛选后重试。"
                    />
                  </td>
                </tr>
              ) : (
                pagedRows.map((row) => {
                  const kind = KIND_META[row.kind];
                  return (
                    <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                      <td className="px-4 py-3 align-middle">
                        <span
                          className={`inline-flex rounded-md px-2 py-0.5 text-[11.5px] font-medium ${kind.className}`}
                        >
                          {kind.label}
                        </span>
                      </td>
                      <td className="px-3 py-3 align-middle">
                        <p className="font-medium text-[var(--c-text)] truncate max-w-[280px]">
                          {row.name}
                        </p>
                      </td>
                      <td className="px-3 py-3 align-middle text-right font-mono tabular-nums text-[var(--c-text)]">
                        {row.hitCount}
                      </td>
                      <td className="px-3 py-3 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)]">
                        {row.latestTime}
                      </td>
                      <td className="px-3 py-3 align-middle font-mono tabular-nums text-[var(--c-text)]">
                        {row.srcIp}
                      </td>
                      <td className="px-3 py-3 align-middle text-[12px] text-[var(--c-text-secondary)]">
                        {row.dstSummary}
                      </td>
                      <td className="px-3 py-3 align-middle text-[12px] text-[var(--c-text-secondary)]">
                        {row.actionLabel}
                      </td>
                      <td className="px-3 py-3 align-middle">
                        <span
                          className={
                            row.statusTone === 'pending'
                              ? 'text-amber-600 dark:text-amber-400 font-medium'
                              : row.statusTone === 'done'
                                ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                : 'text-[var(--c-text-muted)]'
                          }
                        >
                          {row.statusLabel}
                        </span>
                      </td>
                      <td className="px-4 py-3 align-middle">
                        <div className="flex items-center justify-end gap-1.5">
                          <AegisButton
                            variant="ghost"
                            size="xs"
                            leftIcon={<ShieldOff className="w-3 h-3" />}
                            disabled={row.statusTone !== 'pending'}
                            onClick={() => handleIgnore(row)}
                          >
                            忽略
                          </AegisButton>
                          <AegisButton
                            variant="outline"
                            size="xs"
                            leftIcon={<Ban className="w-3 h-3" />}
                            disabled={row.statusTone === 'done' && row.statusLabel === '已封禁'}
                            onClick={() => handleBan(row)}
                          >
                            封禁
                          </AegisButton>
                          <AegisButton
                            variant="ghost"
                            size="xs"
                            leftIcon={<Eye className="w-3 h-3" />}
                            onClick={() =>
                              pushToast(
                                'info',
                                `${KIND_META[row.kind].label}详情`,
                                `${row.name} · ${row.srcIp}`,
                              )
                            }
                          >
                            详情
                          </AegisButton>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {filteredRows.length > 0 ? (
          <div className="px-4 py-2.5 border-t border-[var(--c-border-light)]">
            <AegisPagination
              total={filteredRows.length}
              page={safePage}
              pageSize={pageSize}
              onPageChange={setPage}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
