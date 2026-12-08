import React, { useMemo, useState } from 'react';
import { Clock, Database, Fingerprint, FlaskConical, Search, Server } from 'lucide-react';
import { PendingVerifyVuln } from '../../../data/workbenchData';
import { useRiskDiscovery } from '../../../context/RiskDiscoveryContext';
import { VulnLevelText } from '../../common/SecurityPrimitives';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { useAegisToast } from '../../aegis/AegisToast';

function displayName(row: PendingVerifyVuln) {
  const title = row.title.trim();
  const cve = row.cve.trim();
  if (title && cve) return title;
  return title || cve || '未命名漏洞';
}

function ImpactScope({ fingerprint, version }: { fingerprint: string; version: string }) {
  return (
    <div className="inline-flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0 rounded-xl border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/70 px-2.5 py-1.5">
      <span className="inline-flex items-center gap-1 text-[11px] text-[var(--c-text-muted)] shrink-0">
        <Fingerprint className="w-3 h-3" />
        影响范围
      </span>
      <span className="text-[12px] font-medium text-[var(--c-text)] truncate">{fingerprint || '—'}</span>
      <span className="text-[11px] text-[var(--c-text-muted)]">·</span>
      <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)] truncate">
        {version || '—'}
      </span>
    </div>
  );
}

export function PendingVerifyVulnsTab() {
  const { pendingVerifyVulns, setPendingVerifyVulns } = useRiskDiscovery();
  const { pushToast } = useAegisToast();
  const [keyword, setKeyword] = useState('');
  const [verifyingIds, setVerifyingIds] = useState<string[]>([]);

  const rows = useMemo(() => {
    const active = pendingVerifyVulns.filter(
      (v) => v.status === '待验证' || v.status === '验证中'
    );
    const q = keyword.trim().toLowerCase();
    if (!q) return active;
    return active.filter((v) => {
      const blob =
        `${v.title} ${v.cve} ${v.assetName} ${v.assetIp} ${v.assetPort} ${v.fingerprint} ${v.version}`.toLowerCase();
      return blob.includes(q);
    });
  }, [pendingVerifyVulns, keyword]);

  const handleVerify = (row: PendingVerifyVuln) => {
    if (!row.hasPoc) {
      pushToast({
        tone: 'warning',
        title: '暂不支持验证',
        description: '当前条目无可用 POC，请直接入库或人工核实。',
      });
      return;
    }
    if (verifyingIds.includes(row.id) || row.status === '验证中') return;

    setVerifyingIds((prev) => [...prev, row.id]);
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: '验证中' } : item))
    );
    pushToast({
      tone: 'info',
      title: '已启动 POC 验证',
      description: `${displayName(row)} · ${row.assetIp}:${row.assetPort}`,
    });

    window.setTimeout(() => {
      setPendingVerifyVulns((prev) =>
        prev.map((item) => (item.id === row.id ? { ...item, status: '已确认' } : item))
      );
      setVerifyingIds((prev) => prev.filter((id) => id !== row.id));
      pushToast({
        tone: 'success',
        title: 'POC 验证完成',
        description: `${displayName(row)} 已确认存在漏洞，可继续入库。`,
      });
    }, 1600);
  };

  const handleIngest = (row: PendingVerifyVuln) => {
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: '已入库' } : item))
    );
    pushToast({
      tone: 'success',
      title: '已入库',
      description: `${displayName(row)} · ${row.assetIp}:${row.assetPort}`,
    });
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[240px] flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-[var(--c-text-muted)] pointer-events-none" />
          <input
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder="搜索名称 / CVE / IP / 指纹 / 版本"
            className="w-full h-9 pl-9 pr-3 rounded-xl border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] outline-none focus:border-[var(--c-primary)]/55"
          />
        </div>
        <p className="text-[12px] text-[var(--c-text-muted)]">
          共 <span className="font-mono tabular-nums text-[var(--c-text)]">{rows.length}</span> 条待验证
          · 影响范围 = 指纹 + 版本 · 无 POC 仅支持入库
        </p>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain pr-0.5">
        {rows.length === 0 ? (
          <div className="rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-card)]">
            <AegisEmptyState
              variant="no-results"
              size="md"
              title={keyword.trim() ? '未匹配到待验证漏洞' : '暂无待验证漏洞'}
              description={
                keyword.trim()
                  ? '可调整关键词后重试。'
                  : '指纹命中或扫描回流的待确认漏洞会出现在此处。'
              }
            />
          </div>
        ) : (
          <div className="space-y-2.5 pb-1">
            {rows.map((row) => {
              const busy = verifyingIds.includes(row.id) || row.status === '验证中';
              const cve = row.cve.trim();
              return (
                <article
                  key={row.id}
                  className="rounded-2xl border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)] px-4 py-3.5 hover:border-[var(--c-border-strong)] transition-colors"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-2.5">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        {cve ? (
                          <span className="font-mono text-[12px] text-violet-600 dark:text-violet-300 shrink-0">
                            {cve}
                          </span>
                        ) : (
                          <span className="inline-flex items-center rounded-md border border-dashed border-[var(--c-border)] px-1.5 py-0.5 text-[11px] font-mono text-[var(--c-text-muted)] shrink-0">
                            编号缺失
                          </span>
                        )}
                        <h4 className="text-[14px] font-semibold text-[var(--c-text)] truncate min-w-0">
                          {displayName(row)}
                        </h4>
                        <VulnLevelText level={row.level} showIcon={false} />
                        {row.hasPoc ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 px-2 py-0.5 text-[11px] font-medium shrink-0">
                            <FlaskConical className="w-3 h-3" />
                            有 POC
                          </span>
                        ) : (
                          <span className="inline-flex items-center rounded-full bg-[var(--c-bg-hover)] text-[var(--c-text-muted)] px-2 py-0.5 text-[11px] shrink-0">
                            无 POC
                          </span>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--c-text-secondary)]">
                        <span className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--c-bg-hover)]/80 px-2 py-1">
                          <Server className="w-3 h-3 text-[var(--c-text-muted)]" />
                          <span className="font-mono tabular-nums text-[var(--c-text)]">
                            {row.assetIp}:{row.assetPort}
                          </span>
                          <span className="text-[var(--c-text-muted)]">·</span>
                          <span className="truncate max-w-[160px]">{row.assetName}</span>
                        </span>
                        <ImpactScope fingerprint={row.fingerprint} version={row.version} />
                        <span className="inline-flex items-center gap-1 text-[11px] text-[var(--c-text-muted)] px-1">
                          <Clock className="w-3 h-3" />
                          <span className="font-mono tabular-nums">{row.discoveredAt}</span>
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0 self-center">
                      <AegisButton
                        variant="outline"
                        size="xs"
                        disabled={!row.hasPoc || busy}
                        title={row.hasPoc ? '发起 POC 验证' : '无 POC，暂不支持验证'}
                        leftIcon={<FlaskConical className="w-3 h-3" />}
                        onClick={() => handleVerify(row)}
                      >
                        {busy ? '验证中' : '验证'}
                      </AegisButton>
                      <AegisButton
                        variant="primary"
                        size="xs"
                        leftIcon={<Database className="w-3 h-3" />}
                        onClick={() => handleIngest(row)}
                      >
                        入库
                      </AegisButton>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
