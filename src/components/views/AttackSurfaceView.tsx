import React, { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import {
  getPortConvergeTarget,
  resolvePortConvergeId,
} from '../../data/assetAccessGraph';
import { ATTACK_SURFACE_ROWS, AttackSurfaceRow } from '../../data/workbenchData';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisButton } from '../aegis/AegisButton';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { AegisSelect } from '../aegis/AegisSelect';
import { useAegisToast } from '../aegis/AegisToast';
import { PortConvergeModal } from './workbench/PortConvergeModal';

type RiskFilter = 'all' | 'high-port' | 'exposed' | 'has-vuln' | 'has-weak';

export function AttackSurfaceView() {
  const { pushToast } = useAegisToast();
  const [keyword, setKeyword] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [convergeTargetId, setConvergeTargetId] = useState<string | null>(null);
  const [convergeOpen, setConvergeOpen] = useState(false);

  const rows = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return ATTACK_SURFACE_ROWS.filter((row) => {
      const matchKw =
        !q ||
        `${row.ip}:${row.port}`.includes(q) ||
        row.ip.toLowerCase().includes(q) ||
        row.service.toLowerCase().includes(q) ||
        row.owner.toLowerCase().includes(q) ||
        row.exposureLabel.toLowerCase().includes(q);
      const matchRisk =
        riskFilter === 'all' ||
        (riskFilter === 'high-port' && row.highRiskPort) ||
        (riskFilter === 'exposed' && row.exposed) ||
        (riskFilter === 'has-vuln' && row.vulnCount > 0) ||
        (riskFilter === 'has-weak' && row.weakPasswordCount > 0);
      return matchKw && matchRisk;
    });
  }, [keyword, riskFilter]);

  const openConverge = (row: AttackSurfaceRow) => {
    const convergeId = resolvePortConvergeId({
      id: row.id,
      ip: row.ip,
      port: row.port,
    });
    const target = getPortConvergeTarget(convergeId);
    if (!target) {
      pushToast({
        tone: 'warning',
        title: '暂无收敛分析数据',
        description: `${row.ip}:${row.port}`,
      });
      return;
    }
    setConvergeTargetId(convergeId);
    setConvergeOpen(true);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="攻击面"
        subtitle="内网 IP + 端口维度的漏洞、关键漏洞、弱口令与暴露状态，支持与高危端口一致的收敛处置"
      />

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[240px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="搜索 IP / 端口 / 服务 / 负责人"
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
            value={riskFilter}
            onChange={(v) => setRiskFilter(v as RiskFilter)}
            groupLabel="风险筛选"
            options={[
              { value: 'all', label: '全部条目' },
              { value: 'high-port', label: '高危端口' },
              { value: 'exposed', label: '已暴露' },
              { value: 'has-vuln', label: '有漏洞' },
              { value: 'has-weak', label: '有弱口令' },
            ]}
            className="w-[132px]"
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
                <th className="px-4 py-3 min-w-[160px]">IP + 端口</th>
                <th className="px-3 py-3 w-[110px]">服务</th>
                <th className="px-3 py-3 w-[88px] text-right">漏洞数量</th>
                <th className="px-3 py-3 w-[100px] text-right">关键漏洞</th>
                <th className="px-3 py-3 w-[88px] text-right">弱口令</th>
                <th className="px-3 py-3 w-[100px]">高危端口</th>
                <th className="px-3 py-3 w-[100px]">是否暴露</th>
                <th className="px-3 py-3 min-w-[100px]">暴露标签</th>
                <th className="px-4 py-3 w-[100px] text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--c-border-light)] text-[13px]">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-0">
                    <AegisEmptyState
                      variant="no-results"
                      size="md"
                      title="未匹配到攻击面条目"
                      description="可调整关键词或风险筛选条件后重试。"
                    />
                  </td>
                </tr>
              ) : (
                rows.map((row) => (
                  <tr key={row.id} className="hover:bg-[var(--c-bg-hover)]/60 transition-colors">
                    <td className="px-4 py-3.5 align-middle">
                      <div className="min-w-0">
                        <p className="font-mono tabular-nums font-medium text-[var(--c-text)]">
                          {row.ip}:{row.port}
                        </p>
                        <p className="mt-0.5 text-[11px] text-[var(--c-text-muted)]">
                          {row.protocol} · {row.owner}
                        </p>
                      </div>
                    </td>
                    <td className="px-3 py-3.5 align-middle text-[var(--c-text)]">{row.service}</td>
                    <td className="px-3 py-3.5 align-middle text-right font-mono tabular-nums text-[var(--c-text)]">
                      {row.vulnCount}
                    </td>
                    <td className="px-3 py-3.5 align-middle text-right font-mono tabular-nums">
                      <span
                        className={
                          row.keyVulnCount > 0
                            ? 'text-rose-600 dark:text-rose-400 font-medium'
                            : 'text-[var(--c-text)]'
                        }
                      >
                        {row.keyVulnCount}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 align-middle text-right font-mono tabular-nums">
                      <span
                        className={
                          row.weakPasswordCount > 0
                            ? 'text-amber-600 dark:text-amber-400 font-medium'
                            : 'text-[var(--c-text)]'
                        }
                      >
                        {row.weakPasswordCount}
                      </span>
                    </td>
                    <td className="px-3 py-3.5 align-middle">
                      {row.highRiskPort ? (
                        <span className="inline-flex rounded-md bg-rose-500/10 text-rose-700 dark:text-rose-300 px-2 py-0.5 text-[11.5px] font-medium">
                          是
                        </span>
                      ) : (
                        <span className="text-[12px] text-[var(--c-text-muted)]">否</span>
                      )}
                    </td>
                    <td className="px-3 py-3.5 align-middle">
                      {row.exposed ? (
                        <span className="inline-flex rounded-md bg-amber-500/10 text-amber-700 dark:text-amber-300 px-2 py-0.5 text-[11.5px] font-medium">
                          是
                        </span>
                      ) : (
                        <span className="text-[12px] text-[var(--c-text-muted)]">否</span>
                      )}
                    </td>
                    <td className="px-3 py-3.5 align-middle text-[12px] text-[var(--c-text-secondary)]">
                      {row.exposureLabel}
                    </td>
                    <td className="px-4 py-3.5 align-middle text-right">
                      <AegisButton variant="primary" size="xs" onClick={() => openConverge(row)}>
                        收敛
                      </AegisButton>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <PortConvergeModal
        open={convergeOpen}
        targetId={convergeTargetId}
        onClose={() => {
          setConvergeOpen(false);
          setConvergeTargetId(null);
        }}
        onDeployed={(message) => pushToast({ tone: 'success', title: message })}
        onBlocked={(message, description) =>
          pushToast({ tone: 'warning', title: message, description })
        }
      />
    </div>
  );
}
