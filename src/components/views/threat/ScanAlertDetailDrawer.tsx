import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Ban, Check, Search, Server, ShieldCheck, X } from 'lucide-react';
import {
  ScanDispositionStatus,
  useThreatEngine,
} from '../../../context/ThreatEngineContext';
import {
  getSourceHostAgentMeta,
  ScanBlockResult,
  ScanRealtimeLog,
} from '../../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../../types/navigation';
import { AegisButton, AegisDrawer, AegisInput, AegisModal, AegisPagination } from '../../ui';
import {
  DispositionAdviceContext,
  DispositionAdvicePanel,
} from './DispositionAdvicePanel';

interface ScanAlertDetailDrawerProps {
  srcIp: string | null;
  logs: ScanRealtimeLog[];
  onClose: () => void;
  onOpenWhitelist?: () => void;
  onOpenDisposition?: (srcIp: string) => void;
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

interface ScanDispositionModalProps {
  srcIp: string | null;
  logs: ScanRealtimeLog[];
  onClose: () => void;
}

type ScanDispositionMethod = 'agent_converge' | 'ban_src_ip' | 'whitelist_src';

const DISPOSITION_META: Record<ScanDispositionStatus, { label: string; className: string }> = {
  pending: {
    label: '未处理',
    className: 'text-amber-600 dark:text-amber-400 font-semibold',
  },
  banned: {
    label: '已封禁',
    className: 'text-rose-600 dark:text-rose-400 font-semibold',
  },
  whitelisted: {
    label: '已加白',
    className: 'text-emerald-600 dark:text-emerald-400 font-semibold',
  },
  ignored: {
    label: '已忽略',
    className: 'text-slate-500 dark:text-slate-400 font-medium',
  },
};

function resolveBlockResult(log: ScanRealtimeLog, globalBlockEnabled: boolean): ScanBlockResult {
  if (!globalBlockEnabled) return '目标未响应';
  return log.blockResult;
}

function getBlockResultClass(result: ScanBlockResult): string {
  if (result === '阻断成功') return 'text-emerald-600 dark:text-emerald-400 font-medium';
  if (result === '阻断失败') return 'text-rose-600 dark:text-rose-400 font-medium';
  return 'text-amber-600 dark:text-amber-400 font-medium';
}

export function ScanAlertDetailDrawer({
  srcIp,
  logs,
  onClose,
  onOpenWhitelist,
  onOpenDisposition,
  onNavigate,
}: ScanAlertDetailDrawerProps) {
  const {
    engineConfig,
    scanHistory,
    whitelist,
    customRules,
    convergedPorts,
    convergeAgentPorts,
    revokeConvergedPort,
    getIpScanStatus,
    banSourceIp,
    addWhitelistIp,
    removeWhitelistIp,
    ignoreScanBySrcIp,
    deleteCustomRule,
    setPendingRuleLibraryTab,
  } = useThreatEngine();

  const [drawerTab, setDrawerTab] = useState<'targets' | 'logs'>('targets');
  const [dstSearch, setDstSearch] = useState('');
  const [targetsPage, setTargetsPage] = useState(1);
  const [logsPage, setLogsPage] = useState(1);
  const [logFilterDstIp, setLogFilterDstIp] = useState<string | null>(null);

  const targetsPageSize = 5;
  const logsPageSize = 6;

  useEffect(() => {
    setDrawerTab('targets');
    setDstSearch('');
    setTargetsPage(1);
    setLogsPage(1);
    setLogFilterDstIp(null);
  }, [srcIp]);

  const sortedLogs = useMemo(() => {
    if (!srcIp) return [];
    return [...logs]
      .filter((l) => l.srcIp === srcIp)
      .sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
  }, [srcIp, logs]);

  const convergedKeySet = useMemo(
    () => new Set(convergedPorts.map((p) => `${p.ip}:${p.port}`)),
    [convergedPorts]
  );

  const srcMeta = useMemo(
    () => (srcIp ? getSourceHostAgentMeta(srcIp) : null),
    [srcIp]
  );
  const srcHasAgent = Boolean(srcMeta?.hasAgent);

  const matchedConvergedPorts = useMemo(() => {
    if (!srcIp) return [];
    return convergedPorts.filter((p) => p.ip === srcIp);
  }, [srcIp, convergedPorts]);

  const sourcePortEndpoints = useMemo(() => {
    if (!srcIp || !srcMeta?.hasAgent) return [];
    const seen = new Set<number>();
    const list: Array<{ ip: string; port: number; host: string; dstSummary: string }> = [];
    sortedLogs.forEach((l) => {
      if (seen.has(l.srcPort)) return;
      seen.add(l.srcPort);
      list.push({
        ip: srcIp,
        port: l.srcPort,
        host: srcMeta.host,
        dstSummary: `${l.dstIp}:${l.dstPort}`,
      });
    });
    return list;
  }, [srcIp, srcMeta, sortedLogs]);

  const summary = useMemo(() => {
    if (!srcIp || sortedLogs.length === 0) return null;
    const latest = sortedLogs[0];
    const dstIpSet = new Set(sortedLogs.map((l) => l.dstIp));
    const dstPortSet = new Set(sortedLogs.map((l) => `${l.dstIp}:${l.dstPort}`));
    const ruleTypes = Array.from(new Set(sortedLogs.map((l) => l.ruleType)));
    const behaviorLabel =
      ruleTypes.length > 1
        ? '水平 + 垂直扫描'
        : ruleTypes[0] === 'vertical'
        ? '垂直扫描行为'
        : '水平扫描行为';

    return {
      status: getIpScanStatus(srcIp),
      behaviorLabel,
      totalHits: sortedLogs.length,
      dstIpCount: dstIpSet.size,
      dstPortCount: dstPortSet.size,
      latestTime: latest.timestamp,
      latestBlockResult: resolveBlockResult(latest, engineConfig.globalBlockEnabled),
    };
  }, [srcIp, sortedLogs, getIpScanStatus, engineConfig.globalBlockEnabled]);

  const banRule = useMemo(() => {
    if (!srcIp) return null;
    return customRules.find((r) => r.policyType === 'ban_src_ip' && r.srcIp === srcIp) || null;
  }, [srcIp, customRules]);

  const whitelistEntry = useMemo(() => {
    if (!srcIp) return null;
    return whitelist.find((w) => w.ip === srcIp) || null;
  }, [srcIp, whitelist]);

  const historyForIp = useMemo(() => {
    if (!srcIp) return null;
    return scanHistory.find((h) => h.srcIp === srcIp) || null;
  }, [srcIp, scanHistory]);

  const targetRows = useMemo(() => {
    const map = new Map<
      string,
      {
        dstIp: string;
        hitCount: number;
        ports: Set<number>;
        latestTime: string;
      }
    >();
    sortedLogs.forEach((log) => {
      const curr = map.get(log.dstIp);
      if (!curr) {
        map.set(log.dstIp, {
          dstIp: log.dstIp,
          hitCount: 1,
          ports: new Set([log.dstPort]),
          latestTime: log.timestamp,
        });
      } else {
        curr.hitCount += 1;
        curr.ports.add(log.dstPort);
        if (log.timestamp > curr.latestTime) curr.latestTime = log.timestamp;
      }
    });

    const q = dstSearch.trim().toLowerCase();
    return Array.from(map.values())
      .map((item) => {
        const allPorts = Array.from(item.ports);
        return {
          dstIp: item.dstIp,
          hitCount: item.hitCount,
          portCount: allPorts.length,
          samplePorts: allPorts.slice(0, 6),
          latestTime: item.latestTime,
        };
      })
      .filter((row) => !q || row.dstIp.toLowerCase().includes(q))
      .sort((a, b) => (b.latestTime > a.latestTime ? 1 : -1));
  }, [sortedLogs, dstSearch]);

  const filteredLogs = useMemo(() => {
    if (!logFilterDstIp) return sortedLogs;
    return sortedLogs.filter((l) => l.dstIp === logFilterDstIp);
  }, [sortedLogs, logFilterDstIp]);

  const targetsTotalPages = Math.max(1, Math.ceil(targetRows.length / targetsPageSize));
  const safeTargetsPage = Math.min(targetsPage, targetsTotalPages);
  const paginatedTargets = useMemo(() => {
    const start = (safeTargetsPage - 1) * targetsPageSize;
    return targetRows.slice(start, start + targetsPageSize);
  }, [targetRows, safeTargetsPage]);

  const logsTotalPages = Math.max(1, Math.ceil(filteredLogs.length / logsPageSize));
  const safeLogsPage = Math.min(logsPage, logsTotalPages);
  const paginatedLogs = useMemo(() => {
    const start = (safeLogsPage - 1) * logsPageSize;
    return filteredLogs.slice(start, start + logsPageSize);
  }, [filteredLogs, safeLogsPage]);

  const allSourcePortsConverged =
    sourcePortEndpoints.length > 0 &&
    sourcePortEndpoints.every((t) => convergedKeySet.has(`${t.ip}:${t.port}`));

  return (
    <AegisDrawer
      open={Boolean(srcIp && summary)}
      onClose={onClose}
      size="lg"
      title={srcIp ? `扫描源详情 · ${srcIp}` : ''}
      subtitle={
        summary
          ? `${summary.behaviorLabel} · 共 ${summary.totalHits} 条扫描记录 · 波及 ${summary.dstIpCount} 个目的 IP`
          : undefined
      }
    >
      {srcIp && summary && (
        <div className="space-y-5 text-[13px]">
          {/* 顶部 2×2 核心摘要 */}
          <div className="grid grid-cols-2 gap-3 p-4 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08]">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">处置状态</p>
              <p className={`mt-1 text-sm ${DISPOSITION_META[summary.status].className}`}>
                {summary.status === 'pending' && matchedConvergedPorts.length > 0
                  ? '已收敛端口'
                  : DISPOSITION_META[summary.status].label}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">动作 / 执行结果</p>
              <p className="mt-1 text-sm">
                <span className="text-rose-600 dark:text-rose-400 font-medium">拒绝</span>
                <span className="mx-1.5 text-slate-300 dark:text-slate-600">/</span>
                <span className={getBlockResultClass(summary.latestBlockResult)}>
                  {summary.latestBlockResult}
                </span>
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">波及规模</p>
              <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200 tabular-nums">
                {summary.dstIpCount} 个目的 IP · {summary.dstPortCount} 个端口 · {summary.totalHits}{' '}
                条记录
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">源主机 Agent 状态</p>
              <p className="mt-1 text-xs">
                {srcHasAgent ? (
                  <span className="font-medium text-emerald-600 dark:text-emerald-400">
                    已安装 Agent · {srcMeta?.host}
                  </span>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">
                    未安装 Agent · {srcMeta?.host || '外部来源'}
                  </span>
                )}
              </p>
            </div>
            <div className="col-span-2 pt-2 border-t border-slate-200/60 dark:border-white/[0.06] flex items-center justify-between gap-2 text-xs">
              <span className="text-[11px] text-slate-400 dark:text-slate-500">最近命中时间</span>
              <span className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                {summary.latestTime}
              </span>
            </div>
          </div>

          {/* 已下发封禁规则（自定义规则）回显 */}
          {summary.status === 'banned' && banRule && (
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  已下发封禁规则（自定义规则）
                </span>
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => {
                      onClose();
                      setPendingRuleLibraryTab('custom');
                      onNavigate('objects', 'detection-rules');
                    }}
                    className="text-xs text-violet-600 dark:text-violet-400 hover:underline cursor-pointer"
                  >
                    编辑自定义规则 →
                  </button>
                )}
              </div>
              <div className="flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <p className="font-mono text-slate-800 dark:text-slate-200">
                    封禁源 IP {banRule.srcIp} · 动作：拒绝（BLOCK）
                  </p>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5 tabular-nums">
                    规则 ID：{banRule.id} · 下发于 {banRule.createdAt}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => deleteCustomRule(banRule.id)}
                  className="text-xs text-rose-600 dark:text-rose-400 hover:underline shrink-0 cursor-pointer"
                >
                  解除封禁
                </button>
              </div>
            </div>
          )}

          {/* 已下发端口收敛策略（Agent 微隔离）回显 */}
          {matchedConvergedPorts.length > 0 && (
            <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/35 dark:bg-violet-500/[0.05] p-3.5 space-y-2.5">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-violet-600 dark:text-violet-400 shrink-0" />
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  已下发端口收敛策略（Agent 微隔离）
                </span>
                <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {matchedConvergedPorts.length} 个端口
                </span>
              </div>
              <div className="divide-y divide-slate-200/60 dark:divide-white/[0.06]">
                {matchedConvergedPorts.map((item) => (
                  <div
                    key={item.id}
                    className="py-2 first:pt-0 last:pb-0 flex items-center justify-between gap-3 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="font-mono font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                        源 {item.ip}:{item.port}
                        {item.host ? (
                          <span className="font-sans font-normal text-slate-500 dark:text-slate-400 ml-1.5">
                            ({item.host})
                          </span>
                        ) : null}
                      </p>
                      <p className="text-[11px] text-slate-400 font-mono mt-0.5 tabular-nums">
                        策略 ID：{item.id}
                        {item.dstSummary ? ` · 关联目的 ${item.dstSummary}` : ''} · 收敛于{' '}
                        {item.convergedAt}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => revokeConvergedPort(item.id)}
                      className="text-xs text-rose-600 dark:text-rose-400 hover:underline shrink-0 cursor-pointer"
                    >
                      撤销收敛
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* 已加入防扫描白名单回显 */}
          {summary.status === 'whitelisted' && whitelistEntry && (
            <div className="rounded-xl border border-emerald-200/80 dark:border-emerald-500/25 bg-emerald-50/40 dark:bg-emerald-500/[0.06] p-3.5 flex items-center justify-between gap-3 text-xs">
              <div className="min-w-0">
                <p className="font-semibold text-emerald-800 dark:text-emerald-300">
                  已加入防扫描全局白名单
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  备注：{whitelistEntry.note} · 加入于{' '}
                  <span className="font-mono tabular-nums">{whitelistEntry.addedAt}</span>
                </p>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                {onOpenWhitelist && (
                  <button
                    type="button"
                    onClick={onOpenWhitelist}
                    className="text-xs text-violet-600 dark:text-violet-400 hover:underline cursor-pointer"
                  >
                    管理白名单
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => removeWhitelistIp(whitelistEntry.id)}
                  className="text-xs text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                >
                  移出白名单
                </button>
              </div>
            </div>
          )}

          {/* 双维度按需分页子列表 */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/75 dark:border-white/[0.08]">
              <div className="flex items-center gap-5">
                <button
                  type="button"
                  onClick={() => setDrawerTab('targets')}
                  className={`relative pb-2 text-xs transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
                    drawerTab === 'targets'
                      ? 'text-violet-700 dark:text-violet-300 font-semibold'
                      : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  <span>被扫目的 IP 汇总</span>
                  <span className="font-mono text-[11px]">{targetRows.length}</span>
                  {drawerTab === 'targets' && (
                    <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setDrawerTab('logs')}
                  className={`relative pb-2 text-xs transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
                    drawerTab === 'logs'
                      ? 'text-violet-700 dark:text-violet-300 font-semibold'
                      : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  <span>原始扫描日志明细</span>
                  <span className="font-mono text-[11px]">{filteredLogs.length}</span>
                  {drawerTab === 'logs' && (
                    <span className="absolute inset-x-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400" />
                  )}
                </button>
              </div>
              <span className="text-[11px] text-slate-400 pb-2">按需分页拉取</span>
            </div>

            {drawerTab === 'targets' ? (
              <div className="space-y-3">
                <AegisInput
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  placeholder="检索被扫目的 IP..."
                  value={dstSearch}
                  onChange={(e) => {
                    setDstSearch(e.target.value);
                    setTargetsPage(1);
                  }}
                />

                {paginatedTargets.length === 0 ? (
                  <p className="py-6 text-center text-xs text-slate-400">未找到匹配的目的 IP</p>
                ) : (
                  <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                    {paginatedTargets.map((row) => (
                      <div
                        key={row.dstIp}
                        className="px-3.5 py-2.5 bg-white dark:bg-transparent hover:bg-slate-50/80 dark:hover:bg-white/[0.03] flex items-center justify-between gap-3 transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-white tabular-nums">
                              {row.dstIp}
                            </span>
                            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                              命中 {row.hitCount} 次
                            </span>
                          </div>
                          <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            被扫端口：{row.samplePorts.join(', ')}
                            {row.portCount > row.samplePorts.length
                              ? ` 等 ${row.portCount} 个`
                              : ''}
                            {' · '}最近 {row.latestTime.slice(5)}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setLogFilterDstIp(row.dstIp);
                            setLogsPage(1);
                            setDrawerTab('logs');
                          }}
                          className="text-xs text-violet-600 dark:text-violet-400 hover:underline shrink-0 whitespace-nowrap cursor-pointer"
                        >
                          看明细 →
                        </button>
                      </div>
                    ))}
                  </div>
                )}

                {targetRows.length > targetsPageSize && (
                  <AegisPagination
                    variant="minimal"
                    currentPage={safeTargetsPage}
                    totalPages={targetsTotalPages}
                    totalItems={targetRows.length}
                    pageSize={targetsPageSize}
                    onPageChange={setTargetsPage}
                  />
                )}
              </div>
            ) : (
              <div className="space-y-3">
                {logFilterDstIp && (
                  <div className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-violet-50/70 dark:bg-violet-500/10 border border-violet-200/70 dark:border-violet-500/25 text-xs text-violet-800 dark:text-violet-200">
                    <span>
                      已限定目的 IP：<strong className="font-mono">{logFilterDstIp}</strong>
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setLogFilterDstIp(null);
                        setLogsPage(1);
                      }}
                      className="inline-flex items-center gap-1 hover:underline cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                      <span>查看全部</span>
                    </button>
                  </div>
                )}

                <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                  {paginatedLogs.map((log) => {
                    const result = resolveBlockResult(log, engineConfig.globalBlockEnabled);
                    return (
                      <div
                        key={log.id}
                        className="px-3.5 py-2.5 bg-white dark:bg-transparent space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                            目的 {log.dstIp}:{log.dstPort}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                            {log.timestamp}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-slate-500 dark:text-slate-400">
                            {log.ruleName} · 源端口 {log.srcPort}
                          </span>
                          <span className="whitespace-nowrap">
                            <span className="text-rose-600 dark:text-rose-400 font-medium">
                              拒绝
                            </span>
                            <span className="mx-1 text-slate-300 dark:text-slate-700">/</span>
                            <span className={getBlockResultClass(result)}>{result}</span>
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {filteredLogs.length > logsPageSize && (
                  <AegisPagination
                    variant="minimal"
                    currentPage={safeLogsPage}
                    totalPages={logsTotalPages}
                    totalItems={filteredLogs.length}
                    pageSize={logsPageSize}
                    onPageChange={setLogsPage}
                  />
                )}
              </div>
            )}
          </div>

          {/* 历史处置痕迹 */}
          {historyForIp && historyForIp.operationTags.length > 0 && (
            <div className="space-y-1.5 pt-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-500 dark:text-slate-400">历史处置痕迹</span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  首次 {historyForIp.firstHitAt.slice(5)}
                </span>
              </div>
              <div className="space-y-1">
                {historyForIp.operationTags.map((tag, idx) => (
                  <p
                    key={`${tag}-${idx}`}
                    className="text-xs text-slate-600 dark:text-slate-300 flex items-start gap-1.5"
                  >
                    <span className="text-slate-400 select-none">·</span>
                    <span>{tag}</span>
                  </p>
                ))}
              </div>
            </div>
          )}

          {/* 告警处置操作（扫描探测四项：Agent 端口收敛 / 封禁源 IP / 加白 / 忽略） */}
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">告警处置操作</p>
              {onOpenWhitelist && (
                <button
                  type="button"
                  onClick={onOpenWhitelist}
                  className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
                >
                  管理防扫描白名单 ({whitelist.length}) →
                </button>
              )}
            </div>
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07]">
              {/* 1. Agent 端口收敛（源 IP + 端口） */}
              <div className="py-2.5 first:pt-0 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                    Agent 端口收敛（源 IP + 端口）
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    {srcHasAgent && sourcePortEndpoints.length > 0
                      ? `对已安装 Agent 的源主机 ${srcIp}（${srcMeta?.host}）下发微隔离，收敛 ${sourcePortEndpoints.length} 个涉事源端口`
                      : `当前扫描源 ${srcIp}（${srcMeta?.host || '外部来源'}）未安装 Agent，无法下发源端口收敛`}
                  </p>
                </div>
                <AegisButton
                  variant="primary"
                  leftIcon={<Server className="w-3.5 h-3.5" />}
                  disabled={!srcHasAgent || sourcePortEndpoints.length === 0 || allSourcePortsConverged}
                  onClick={() => {
                    if (onOpenDisposition) {
                      onOpenDisposition(srcIp);
                    } else {
                      convergeAgentPorts({
                        targets: sourcePortEndpoints,
                        sourceKind: 'scan',
                        srcIp,
                      });
                    }
                  }}
                >
                  {!srcHasAgent
                    ? '源未装 Agent'
                    : allSourcePortsConverged
                    ? '已收敛'
                    : '端口收敛'}
                </AegisButton>
              </div>

              {/* 2. 封禁源 IP */}
              <div className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                    封禁源 IP（Drop）
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    下发自定义封禁策略阻断该扫描源流量（自动写入「自定义规则」）
                  </p>
                </div>
                <AegisButton
                  variant="danger"
                  leftIcon={<Ban className="w-3.5 h-3.5" />}
                  disabled={summary.status === 'banned' || summary.status === 'whitelisted'}
                  onClick={() => banSourceIp(srcIp)}
                >
                  {summary.status === 'banned' ? '已封禁' : '封禁源 IP'}
                </AegisButton>
              </div>

              {/* 3. 加入防扫描白名单 */}
              <div className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                    加入防扫描白名单
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    确认为内部漏扫器或可信探针，加入全局白名单停止后续扫描告警
                  </p>
                </div>
                <AegisButton
                  variant="default"
                  leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                  disabled={summary.status === 'whitelisted'}
                  onClick={() => addWhitelistIp(srcIp, '扫描详情抽屉加白', '监控加白')}
                >
                  {summary.status === 'whitelisted' ? '已加白' : '加入白名单'}
                </AegisButton>
              </div>

              {/* 4. 忽略当前告警 */}
              <div className="py-2.5 last:pb-0 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                    忽略当前告警
                  </p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    将该源 IP 当前时段扫描记录标记为已忽略，后续复发自动恢复未处理
                  </p>
                </div>
                <AegisButton
                  variant="default"
                  disabled={summary.status === 'ignored'}
                  onClick={() => ignoreScanBySrcIp(srcIp)}
                >
                  {summary.status === 'ignored' ? '已忽略' : '忽略告警'}
                </AegisButton>
              </div>
            </div>
          </div>
        </div>
      )}
    </AegisDrawer>
  );
}

export function ScanDispositionModal({ srcIp, logs, onClose }: ScanDispositionModalProps) {
  const {
    convergedPorts,
    convergeAgentPorts,
    banSourceIp,
    addWhitelistIp,
    getIpScanStatus,
  } = useThreatEngine();

  const srcLogs = useMemo(() => {
    if (!srcIp) return [];
    return logs.filter((l) => l.srcIp === srcIp);
  }, [srcIp, logs]);

  const convergedKeySet = useMemo(
    () => new Set(convergedPorts.map((p) => `${p.ip}:${p.port}`)),
    [convergedPorts]
  );

  const srcMeta = useMemo(
    () => (srcIp ? getSourceHostAgentMeta(srcIp) : null),
    [srcIp]
  );
  const srcHasAgent = Boolean(srcMeta?.hasAgent);

  const sourcePortTargets = useMemo(() => {
    if (!srcIp || !srcMeta?.hasAgent) return [];
    const seen = new Set<number>();
    const list: Array<{
      key: string;
      ip: string;
      port: number;
      host: string;
      dstSummary: string;
      converged: boolean;
    }> = [];
    srcLogs.forEach((l) => {
      if (seen.has(l.srcPort)) return;
      seen.add(l.srcPort);
      const key = `${srcIp}:${l.srcPort}`;
      list.push({
        key,
        ip: srcIp,
        port: l.srcPort,
        host: srcMeta.host,
        dstSummary: `${l.dstIp}:${l.dstPort}`,
        converged: convergedKeySet.has(key),
      });
    });
    return list;
  }, [srcIp, srcMeta, srcLogs, convergedKeySet]);

  const hasAgentTarget = srcHasAgent && sourcePortTargets.length > 0;
  const scanStatus = srcIp ? getIpScanStatus(srcIp) : 'pending';

  const adviceContext = useMemo<DispositionAdviceContext | null>(() => {
    if (!srcIp) return null;
    const dstIps = new Set(srcLogs.map((l) => l.dstIp));
    const dstPorts = new Set(srcLogs.map((l) => l.dstPort));
    const firstLog = srcLogs[0];
    return {
      scenario: 'scan',
      srcIp,
      srcPort: firstLog?.srcPort,
      srcHost: srcMeta?.host,
      srcHasAgent: hasAgentTarget,
      ruleName: firstLog?.ruleName,
      ruleAction: firstLog?.action,
      blockResult: firstLog?.blockResult,
      hitCount: srcLogs.length,
      scanMode: dstIps.size > 1 ? '水平扫描' : '垂直扫描',
      targetSummary: `${dstIps.size} 个目的 IP / ${dstPorts.size} 个端口`,
      whitelisted: scanStatus === 'whitelisted',
    };
  }, [srcIp, srcLogs, srcMeta, hasAgentTarget, scanStatus]);

  const [selectedMethod, setSelectedMethod] = useState<ScanDispositionMethod>('agent_converge');
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [wlNote, setWlNote] = useState('扫描探测告警确认可信源加白');

  useEffect(() => {
    if (!srcIp) return;
    setSelectedMethod(hasAgentTarget ? 'agent_converge' : 'ban_src_ip');
    setSelectedKeys(sourcePortTargets.filter((t) => !t.converged).map((t) => t.key));
    setWlNote('扫描探测告警确认可信源加白');
  }, [srcIp, hasAgentTarget, sourcePortTargets]);

  const toggleKey = (key: string) => {
    setSelectedKeys((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleConfirm = () => {
    if (!srcIp) return;
    if (selectedMethod === 'agent_converge') {
      const picked = sourcePortTargets.filter((t) => selectedKeys.includes(t.key));
      if (picked.length === 0) return;
      convergeAgentPorts({
        targets: picked.map((p) => ({
          ip: p.ip,
          port: p.port,
          host: p.host,
          dstSummary: p.dstSummary,
        })),
        sourceKind: 'scan',
        srcIp,
      });
      onClose();
      return;
    }
    if (selectedMethod === 'ban_src_ip') {
      banSourceIp(srcIp);
      onClose();
      return;
    }
    addWhitelistIp(srcIp, wlNote.trim() || '扫描探测告警加白', '监控加白');
    onClose();
  };

  const confirmDisabled =
    !srcIp ||
    (selectedMethod === 'agent_converge' && (!hasAgentTarget || selectedKeys.length === 0)) ||
    (selectedMethod === 'ban_src_ip' && (scanStatus === 'banned' || scanStatus === 'whitelisted')) ||
    (selectedMethod === 'whitelist_src' && scanStatus === 'whitelisted');

  return (
    <AegisModal
      open={Boolean(srcIp)}
      onClose={onClose}
      size="ultra"
      title="扫描探测联动处置"
      subtitle={
        srcIp
          ? `扫描源 ${srcIp} · 涉及 ${srcLogs.length} 条记录（可按源主机 Agent 状态选择源端口收敛、封禁源 IP 或加白）`
          : undefined
      }
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton variant="primary" disabled={confirmDisabled} onClick={handleConfirm}>
            确认执行处置
          </AegisButton>
        </>
      }
    >
      {srcIp && (
        <div className="space-y-4">
          {!hasAgentTarget && (
            <div className="px-3.5 py-2.5 rounded-xl bg-amber-50/80 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/25 flex items-center gap-2 text-xs text-amber-800 dark:text-amber-200">
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-500" />
              <span>
                扫描源主机 <strong className="font-mono">{srcIp}</strong>（{srcMeta?.host || '外部来源'}）未安装 Agent，无法使用「Agent 端口收敛」，已自动切换至封禁源 IP。
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {/* 卡片 1：Agent 端口收敛（源 IP + 端口） */}
            <button
              type="button"
              disabled={!hasAgentTarget}
              onClick={() => setSelectedMethod('agent_converge')}
              className={`text-left p-4 rounded-2xl border transition-all flex flex-col gap-2 ${
                !hasAgentTarget
                  ? 'border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-white/[0.02] opacity-60 cursor-not-allowed'
                  : selectedMethod === 'agent_converge'
                  ? 'border-violet-500 bg-violet-50/55 dark:bg-violet-500/12 ring-1 ring-violet-500/35 cursor-pointer'
                  : 'border-slate-200/85 dark:border-white/[0.08] bg-white/80 dark:bg-white/[0.02] hover:border-violet-300 dark:hover:border-violet-500/40 cursor-pointer'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Server
                    className={`w-4 h-4 shrink-0 ${
                      hasAgentTarget
                        ? 'text-violet-600 dark:text-violet-400'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  />
                  <span className="text-[13.5px] font-semibold text-slate-900 dark:text-white">
                    Agent 端口收敛
                  </span>
                </div>
                <span
                  className={`text-[11px] font-medium shrink-0 ${
                    hasAgentTarget
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {hasAgentTarget ? '源 Agent 在线' : '源未装 Agent'}
                </span>
              </div>
              <p
                className={`font-mono text-xs tabular-nums ${
                  hasAgentTarget
                    ? 'text-violet-600 dark:text-violet-300'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              >
                {hasAgentTarget
                  ? `对象：${sourcePortTargets[0].ip}:${sourcePortTargets[0].port}${
                      sourcePortTargets.length > 1 ? ` 等 ${sourcePortTargets.length} 个源端口` : ''
                    }`
                  : `对象：${srcIp}（未装 Agent）`}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                对已安装 Agent 的扫描源主机（{srcMeta?.host || srcIp}）下发微隔离策略，收敛源 IP 及关联端口的扫描外联
              </p>
            </button>

            {/* 卡片 2：封禁源 IP */}
            <button
              type="button"
              onClick={() => setSelectedMethod('ban_src_ip')}
              className={`text-left p-4 rounded-2xl border transition-all flex flex-col gap-2 cursor-pointer ${
                selectedMethod === 'ban_src_ip'
                  ? 'border-violet-500 bg-violet-50/55 dark:bg-violet-500/12 ring-1 ring-violet-500/35'
                  : 'border-slate-200/85 dark:border-white/[0.08] bg-white/80 dark:bg-white/[0.02] hover:border-violet-300 dark:hover:border-violet-500/40'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Ban className="w-4 h-4 shrink-0 text-rose-600 dark:text-rose-400" />
                  <span className="text-[13.5px] font-semibold text-slate-900 dark:text-white">
                    封禁源 IP
                  </span>
                </div>
                {scanStatus === 'banned' && (
                  <span className="text-[11px] text-rose-600 dark:text-rose-400 font-medium">
                    已封禁
                  </span>
                )}
              </div>
              <p className="font-mono text-xs text-violet-600 dark:text-violet-300 tabular-nums">
                对象：{srcIp}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                通过旁路 Drop 策略封禁该扫描源 IP，并自动写入「自定义规则」
              </p>
            </button>

            {/* 卡片 3：加入防扫描白名单 */}
            <button
              type="button"
              onClick={() => setSelectedMethod('whitelist_src')}
              className={`text-left p-4 rounded-2xl border transition-all flex flex-col gap-2 cursor-pointer ${
                selectedMethod === 'whitelist_src'
                  ? 'border-violet-500 bg-violet-50/55 dark:bg-violet-500/12 ring-1 ring-violet-500/35'
                  : 'border-slate-200/85 dark:border-white/[0.08] bg-white/80 dark:bg-white/[0.02] hover:border-violet-300 dark:hover:border-violet-500/40'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <span className="text-[13.5px] font-semibold text-slate-900 dark:text-white">
                    加入白名单
                  </span>
                </div>
                {scanStatus === 'whitelisted' && (
                  <span className="text-[11px] text-emerald-600 dark:text-emerald-400 font-medium">
                    已加白
                  </span>
                )}
              </div>
              <p className="font-mono text-xs text-violet-600 dark:text-violet-300 tabular-nums">
                对象：{srcIp}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                确认为内部漏扫器或可信探针，加入「防扫描白名单」停止后续告警
              </p>
            </button>
          </div>

          {/* 选择端口收敛时展示可勾选的源 IP 与端口清单 */}
          {selectedMethod === 'agent_converge' && hasAgentTarget && (
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-100">
                  选择需要收敛的源 IP 与端口（源主机 {srcMeta?.host} · Agent 在线）
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  已选 {selectedKeys.length} / {sourcePortTargets.length}
                </span>
              </div>
              <div className="flex flex-wrap gap-2">
                {sourcePortTargets.map((item) => {
                  const checked = selectedKeys.includes(item.key);
                  return (
                    <button
                      key={item.key}
                      type="button"
                      disabled={item.converged}
                      onClick={() => toggleKey(item.key)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono tabular-nums transition-colors ${
                        item.converged
                          ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/60 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 cursor-not-allowed'
                          : checked
                          ? 'border-violet-500 bg-violet-50/75 dark:bg-violet-500/15 text-violet-800 dark:text-violet-200 cursor-pointer'
                          : 'border-slate-200 dark:border-white/[0.10] text-slate-600 dark:text-slate-300 hover:border-violet-300 cursor-pointer'
                      }`}
                    >
                      {(checked || item.converged) && <Check className="w-3 h-3 shrink-0" />}
                      <span>
                        {item.ip}:{item.port}
                      </span>
                      <span className="font-sans text-[10.5px] opacity-70">
                        {item.converged ? '已收敛' : `→ ${item.dstSummary}`}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* 选择加白时补充备注 */}
          {selectedMethod === 'whitelist_src' && scanStatus !== 'whitelisted' && (
            <AegisInput
              label="白名单备注"
              placeholder="例如：内部漏扫节点 / 监控拨测服务器"
              value={wlNote}
              onChange={(e) => setWlNote(e.target.value)}
            />
          )}

          {adviceContext && (
            <DispositionAdvicePanel
              context={adviceContext}
              activeActionId={selectedMethod}
              adoptableActionIds={
                hasAgentTarget
                  ? ['agent_converge', 'ban_src_ip', 'whitelist_src']
                  : ['ban_src_ip', 'whitelist_src']
              }
              onAdoptAction={(actionId) => setSelectedMethod(actionId as ScanDispositionMethod)}
            />
          )}
        </div>
      )}
    </AegisModal>
  );
}
