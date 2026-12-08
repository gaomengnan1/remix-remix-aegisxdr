import React, { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import { AGENT_POLICY_ROWS, AgentPolicyAction, AgentPolicyRow } from '../../data/agentPolicyData';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';

function ActionBadge({ action }: { action: AgentPolicyAction }) {
  return (
    <span
      className={`inline-flex min-w-11 justify-center rounded-md px-2 py-0.5 text-[11px] font-semibold ${
        action === '允许'
          ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
          : 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300'
      }`}
    >
      {action}
    </span>
  );
}

export function PolicyTableView() {
  const [keyword, setKeyword] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | AgentPolicyAction>('all');

  const rows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return AGENT_POLICY_ROWS.filter((row) => {
      if (actionFilter !== 'all' && row.action !== actionFilter) return false;
      if (!q) return true;
      const blob =
        `${row.agentId} ${row.hostname} ${row.srcIp} ${row.dstIp} ${row.port} ${row.action}`.toLowerCase();
      return blob.includes(q);
    });
  }, [keyword, actionFilter]);

  return (
    <div className="space-y-4">
      <PageHeader
        title="策略列表"
        subtitle="Agent 微隔离策略：源 / 目的 / 端口动作与命中统计"
      />

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[240px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="搜索 Agent / 主机 / IP / 端口"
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
            value={actionFilter}
            onChange={(v) => setActionFilter(v as 'all' | AgentPolicyAction)}
            groupLabel="动作"
            options={[
              { value: 'all', label: '全部动作' },
              { value: '允许', label: '允许' },
              { value: '阻断', label: '阻断' },
            ]}
            className="w-[120px]"
          />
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
                <th className="px-4 py-3 w-[112px]">Agent</th>
                <th className="px-3 py-3 min-w-[150px]">主机名</th>
                <th className="px-3 py-3 min-w-[130px]">源</th>
                <th className="px-3 py-3 min-w-[120px]">目的 IP</th>
                <th className="px-3 py-3 w-[80px] text-right">端口</th>
                <th className="px-3 py-3 w-[88px]">动作</th>
                <th className="px-3 py-3 w-[96px] text-right">命中次数</th>
                <th className="px-3 py-3 w-[72px]">更新日期</th>
                <th className="px-4 py-3 w-[96px]">更新时间</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-0">
                    <AegisEmptyState
                      variant="no-results"
                      size="md"
                      title="未匹配到策略"
                      description="可调整关键词或动作筛选后重试。"
                    />
                  </td>
                </tr>
              ) : (
                rows.map((row: AgentPolicyRow) => (
                  <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                    <td className="px-4 py-3.5 align-middle">
                      <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                        {row.agentId}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.hostname}</td>
                    <td className="px-3 py-3.5 align-middle">
                      <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                        {row.srcIp}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 align-middle">
                      <span className="font-mono text-[12.5px] tabular-nums text-[var(--c-text)]">
                        {row.dstIp}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 align-middle text-right">
                      <span className="font-mono tabular-nums text-[var(--c-text)]">{row.port}</span>
                    </td>
                    <td className="px-3 py-3.5 align-middle">
                      <ActionBadge action={row.action} />
                    </td>
                    <td className="px-3 py-3.5 align-middle text-right">
                      <span className="font-mono tabular-nums text-[var(--c-text)]">{row.hitCount}</span>
                    </td>
                    <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-muted)]">
                      {row.updatedDay}
                    </td>
                    <td className="px-4 py-3.5 align-middle">
                      <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-muted)]">
                        {row.updatedTime}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
