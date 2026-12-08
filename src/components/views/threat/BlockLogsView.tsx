import React, { useEffect, useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import { PageHeader } from '../../common/SecurityPrimitives';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { AegisButton, AegisTabs } from '../../ui';
import {
  INITIAL_LIVE_BLOCKS,
  LIVE_BLOCK_POOL,
  LiveBlockRecord,
  POLICY_BLOCK_LOGS,
  PolicyBlockLog,
} from '../../../data/workbenchData';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import { SecondaryMenuId } from '../../../types/navigation';
import { SourceEgressAnalyzeModal } from '../workbench/SourceEgressAnalyzeModal';

export type BlockLogsTab = 'policy' | 'ndr';

interface BlockLogsViewProps {
  activeSubId: SecondaryMenuId;
  onTabNavigate: (tab: BlockLogsTab) => void;
}

function resolveTab(activeSubId: SecondaryMenuId): BlockLogsTab {
  if (activeSubId === 'block-logs-ndr') return 'ndr';
  return 'policy';
}

const NDR_SEED: LiveBlockRecord[] = [
  ...INITIAL_LIVE_BLOCKS,
  ...LIVE_BLOCK_POOL.slice(0, 6).map((row, idx) => ({
    ...row,
    id: `ndr-seed-${idx + 1}`,
    blockedAt: `07:${String(50 - idx * 3).padStart(2, '0')}:${String(12 + idx * 7).padStart(2, '0')}`,
  })),
];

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

function TableShell({
  children,
  empty,
  colSpan,
  emptyTitle,
}: {
  children: React.ReactNode;
  empty: boolean;
  colSpan: number;
  emptyTitle: string;
}) {
  return (
    <div className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse min-w-[860px]">
          {children}
          {empty ? (
            <tbody>
              <tr>
                <td colSpan={colSpan} className="p-0">
                  <AegisEmptyState
                    variant="no-results"
                    size="md"
                    title={emptyTitle}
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

function actionTone(action: PolicyBlockLog['action']) {
  if (action === '隔离') return 'text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-500/10 border-amber-200/80 dark:border-amber-500/30';
  if (action === '告警并阻断') return 'text-rose-700 dark:text-rose-300 bg-rose-50 dark:bg-rose-500/10 border-rose-200/80 dark:border-rose-500/30';
  return 'text-violet-700 dark:text-violet-300 bg-violet-50 dark:bg-violet-500/10 border-violet-200/80 dark:border-violet-500/30';
}

function PolicyLogsTable() {
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);
  const [q, setQ] = useState('');
  const [analyzeRow, setAnalyzeRow] = useState<PolicyBlockLog | null>(null);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return POLICY_BLOCK_LOGS;
    return POLICY_BLOCK_LOGS.filter((r) =>
      `${r.policyName} ${r.action} ${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.reason} ${r.sensor}`
        .toLowerCase()
        .includes(s)
    );
  }, [q]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput
          value={q}
          onChange={setQ}
          placeholder="搜索策略 / IP / 原因..."
          className="w-[280px]"
        />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={8} emptyTitle="暂无策略阻断日志">
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 w-[160px]">时间</th>
            <th className="px-3 py-3 min-w-[180px]">策略名称</th>
            <th className="px-3 py-3 w-[110px]">动作</th>
            <th className="px-3 py-3 min-w-[120px]">源 IP</th>
            <th className="px-3 py-3 min-w-[160px]">目的</th>
            <th className="px-3 py-3 min-w-[160px]">原因</th>
            <th className="px-3 py-3 w-[72px]">探针</th>
            <th className="px-4 py-3 w-[140px] text-right">操作</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => {
              const whitelisted = whitelistSet.has(row.srcIp);
              return (
                <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                  <td className="px-4 py-3.5 align-middle font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                    {row.time}
                  </td>
                  <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.policyName}</td>
                  <td className="px-3 py-3.5 align-middle">
                    <span
                      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${actionTone(row.action)}`}
                    >
                      {row.action}
                    </span>
                  </td>
                  <td className="px-3 py-3.5 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                    {row.srcIp}
                  </td>
                  <td className="px-3 py-3.5 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                    {row.dstIp}:{row.dstPort}
                  </td>
                  <td className="px-3 py-3.5 align-middle text-[12.5px] text-[var(--c-text-muted)]">
                    {row.reason}
                  </td>
                  <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-muted)]">
                    {row.sensor}
                  </td>
                  <td className="px-4 py-3.5 align-middle text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <AegisButton
                        variant="ghost"
                        size="table"
                        onClick={() => setAnalyzeRow(row)}
                      >
                        分析
                      </AegisButton>
                      <AegisButton
                        variant={whitelisted ? 'ghost' : 'default'}
                        size="table"
                        disabled={whitelisted}
                        onClick={() =>
                          addWhitelistIp(
                            row.srcIp,
                            `策略阻断加白 · ${row.policyName}`,
                            '监控加白'
                          )
                        }
                      >
                        {whitelisted ? '已加白' : '加白'}
                      </AegisButton>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        ) : null}
      </TableShell>

      <SourceEgressAnalyzeModal
        open={Boolean(analyzeRow)}
        srcIp={analyzeRow?.srcIp ?? null}
        seed={
          analyzeRow
            ? { dstIp: analyzeRow.dstIp, dstPort: analyzeRow.dstPort }
            : null
        }
        policyName={analyzeRow?.policyName}
        onClose={() => setAnalyzeRow(null)}
      />
    </div>
  );
}

function NdrLogsTable() {
  const [q, setQ] = useState('');
  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return NDR_SEED;
    return NDR_SEED.filter((r) =>
      `${r.srcIp} ${r.srcPort} ${r.dstIp} ${r.dstPort} ${r.protocol} ${r.reason}`
        .toLowerCase()
        .includes(s)
    );
  }, [q]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchInput
          value={q}
          onChange={setQ}
          placeholder="搜索五元组 / 阻断原因..."
          className="w-[280px]"
        />
        <p className="ml-auto text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条
        </p>
      </div>
      <TableShell empty={rows.length === 0} colSpan={5} emptyTitle="暂无 NDR 阻断日志">
        <thead>
          <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[12px] font-medium text-[var(--c-text-muted)]">
            <th className="px-4 py-3 w-[100px]">阻断时间</th>
            <th className="px-3 py-3 min-w-[160px]">源</th>
            <th className="px-3 py-3 min-w-[160px]">目的</th>
            <th className="px-3 py-3 w-[80px]">协议</th>
            <th className="px-4 py-3 min-w-[180px]">原因</th>
          </tr>
        </thead>
        {rows.length > 0 ? (
          <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
            {rows.map((row) => (
              <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                <td className="px-4 py-3.5 align-middle font-mono text-[12px] tabular-nums text-rose-600 dark:text-rose-400">
                  {row.blockedAt}
                </td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                  {row.srcIp}:{row.srcPort}
                </td>
                <td className="px-3 py-3.5 align-middle font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                  {row.dstIp}:{row.dstPort}
                </td>
                <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-muted)]">
                  {row.protocol}
                </td>
                <td className="px-4 py-3.5 align-middle text-[12.5px] text-[var(--c-text-muted)]">
                  {row.reason}
                </td>
              </tr>
            ))}
          </tbody>
        ) : null}
      </TableShell>
    </div>
  );
}

export function BlockLogsView({ activeSubId, onTabNavigate }: BlockLogsViewProps) {
  const tab = resolveTab(activeSubId);
  const [localTab, setLocalTab] = useState<BlockLogsTab>(tab);

  useEffect(() => {
    setLocalTab(tab);
  }, [tab]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="阻断日志"
        subtitle="策略命中阻断与 NDR 实时五元组阻断审计，承接工作台策略/实时阻断入口"
      />
      <AegisTabs
        variant="segmented"
        ariaLabel="阻断日志类型"
        value={localTab}
        onChange={(id) => {
          setLocalTab(id);
          onTabNavigate(id);
        }}
        items={[
          { id: 'policy', label: '策略日志', count: POLICY_BLOCK_LOGS.length },
          { id: 'ndr', label: 'NDR阻断日志', count: NDR_SEED.length },
        ]}
      />
      {localTab === 'policy' ? <PolicyLogsTable /> : <NdrLogsTable />}
    </div>
  );
}
