import React, { useEffect, useMemo, useState } from 'react';
import { Ban, Search, ShieldAlert, ShieldCheck, ShieldOff, X } from 'lucide-react';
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

type ScanDispositionMethod = 'ban_src_ip' | 'whitelist_src' | 'ignore_scan';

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
    getIpScanStatus,
    removeWhitelistIp,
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

  const srcMeta = useMemo(
    () => (srcIp ? getSourceHostAgentMeta(srcIp) : null),
    [srcIp]
  );
  const srcHasAgent = Boolean(srcMeta?.hasAgent);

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
                {DISPOSITION_META[summary.status].label}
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

          {/* 告警处置操作（统一进入联动处置：封禁源 IP / 加白 / 忽略） */}
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-violet-600 dark:text-violet-400 shrink-0" />
                <p className="text-xs font-semibold text-slate-900 dark:text-white">
                  告警处置操作
                </p>
              </div>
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

            <div className="flex items-center justify-between gap-4 text-xs">
              <div className="space-y-0.5 min-w-0">
                <p className="font-medium text-slate-900 dark:text-slate-100">
                  {summary.status === 'banned' || summary.status === 'whitelisted'
                    ? '补充联动处置'
                    : '联动处置'}
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                  针对当前{summary.behaviorLabel}（按源 IP 聚合 {summary.totalHits} 条记录），统一支持旁路封禁源 IP、加入防扫描白名单或忽略告警
                </p>
              </div>
              {onOpenDisposition && (
                <button
                  type="button"
                  onClick={() => onOpenDisposition(srcIp)}
                  className="px-3 py-1.5 rounded-lg border border-violet-500/90 text-violet-700 dark:text-violet-300 hover:bg-violet-600 hover:text-white hover:border-violet-600 font-medium transition-colors shrink-0 cursor-pointer"
                >
                  {summary.status === 'banned' || summary.status === 'whitelisted'
                    ? '补充处置'
                    : '联动处置'}
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </AegisDrawer>
  );
}

export function ScanDispositionModal({ srcIp, logs, onClose }: ScanDispositionModalProps) {
  const {
    banSourceIp,
    addWhitelistIp,
    ignoreScanBySrcIp,
    getIpScanStatus,
  } = useThreatEngine();

  const srcLogs = useMemo(() => {
    if (!srcIp) return [];
    return [...logs]
      .filter((l) => l.srcIp === srcIp)
      .sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
  }, [srcIp, logs]);

  const srcMeta = useMemo(
    () => (srcIp ? getSourceHostAgentMeta(srcIp) : null),
    [srcIp]
  );
  const srcHasAgent = Boolean(srcMeta?.hasAgent);
  const scanStatus = srcIp ? getIpScanStatus(srcIp) : 'pending';

  const scanSummary = useMemo(() => {
    if (!srcIp || srcLogs.length === 0) return null;
    const dstIps = Array.from(new Set(srcLogs.map((l) => l.dstIp)));
    const dstPorts = Array.from(new Set(srcLogs.map((l) => l.dstPort)));
    const ruleTypes = Array.from(new Set(srcLogs.map((l) => l.ruleType)));
    const scanMode =
      ruleTypes.length > 1
        ? '水平 + 垂直扫描'
        : ruleTypes[0] === 'vertical'
        ? '垂直扫描'
        : '水平扫描';
    const latest = srcLogs[0];
    return {
      scanMode,
      dstIps,
      dstPorts,
      latest,
      totalHits: srcLogs.length,
    };
  }, [srcIp, srcLogs]);

  const adviceContext = useMemo<DispositionAdviceContext | null>(() => {
    if (!srcIp || !scanSummary) return null;
    return {
      scenario: 'scan',
      srcIp,
      srcPort: scanSummary.latest.srcPort,
      srcHost: srcMeta?.host,
      srcHasAgent,
      ruleName: scanSummary.latest.ruleName,
      ruleAction: scanSummary.latest.action,
      blockResult: scanSummary.latest.blockResult,
      hitCount: scanSummary.totalHits,
      scanMode: scanSummary.scanMode,
      targetSummary: `${scanSummary.dstIps.length} 个目的 IP / ${scanSummary.dstPorts.length} 个端口`,
      whitelisted: scanStatus === 'whitelisted',
    };
  }, [srcIp, scanSummary, srcMeta, srcHasAgent, scanStatus]);

  const [selectedMethod, setSelectedMethod] = useState<ScanDispositionMethod>('ban_src_ip');
  const [adviceRecs, setAdviceRecs] = useState<{
    ruleActionId?: string;
    aiActionId?: string;
  }>({});
  const [wlNote, setWlNote] = useState('扫描探测告警确认可信源加白');

  useEffect(() => {
    if (!srcIp) return;
    setAdviceRecs({});
    if (scanStatus === 'banned') {
      setSelectedMethod('whitelist_src');
    } else if (scanStatus === 'whitelisted') {
      setSelectedMethod('ignore_scan');
    } else {
      setSelectedMethod('ban_src_ip');
    }
    setWlNote('扫描探测告警确认可信源加白');
  }, [srcIp, scanStatus]);

  const handleConfirm = () => {
    if (!srcIp) return;
    if (selectedMethod === 'ban_src_ip') {
      banSourceIp(srcIp);
      onClose();
      return;
    }
    if (selectedMethod === 'whitelist_src') {
      addWhitelistIp(srcIp, wlNote.trim() || '扫描探测告警加白', '监控加白');
      onClose();
      return;
    }
    ignoreScanBySrcIp(srcIp, scanSummary?.latest.ruleName);
    onClose();
  };

  const confirmDisabled =
    !srcIp ||
    (selectedMethod === 'ban_src_ip' && (scanStatus === 'banned' || scanStatus === 'whitelisted')) ||
    (selectedMethod === 'whitelist_src' && scanStatus === 'whitelisted') ||
    (selectedMethod === 'ignore_scan' && scanStatus === 'ignored');

  const optionItems = useMemo(() => {
    if (!srcIp) return [];
    return [
      {
        id: 'ban_src_ip' as ScanDispositionMethod,
        title: '封禁源 IP',
        icon: Ban,
        iconClass: 'text-rose-600 dark:text-rose-400',
        target: `源 ${srcIp}`,
        desc: '按源 IP 维度下发旁路 Drop 策略封禁该扫描源，并自动写入「自定义规则」',
        statusText: scanStatus === 'banned' ? '已封禁' : undefined,
        statusClass: 'text-rose-600 dark:text-rose-400',
        disabled: scanStatus === 'banned' || scanStatus === 'whitelisted',
      },
      {
        id: 'whitelist_src' as ScanDispositionMethod,
        title: '加入白名单',
        icon: ShieldCheck,
        iconClass: 'text-emerald-600 dark:text-emerald-400',
        target: `源 ${srcIp}`,
        desc: '确认为内部漏扫器或可信探针，加入「防扫描白名单」停止后续扫描告警',
        statusText: scanStatus === 'whitelisted' ? '已加白' : undefined,
        statusClass: 'text-emerald-600 dark:text-emerald-400',
        disabled: scanStatus === 'whitelisted',
      },
      {
        id: 'ignore_scan' as ScanDispositionMethod,
        title: '忽略告警',
        icon: ShieldOff,
        iconClass: 'text-slate-500 dark:text-slate-400',
        target: `聚合 ${scanSummary?.totalHits ?? srcLogs.length} 条扫描记录`,
        desc: '将当前时段该扫描源记录标记为已忽略，若后续再次触发扫描将自动恢复未处理',
        statusText: scanStatus === 'ignored' ? '已忽略' : undefined,
        statusClass: 'text-slate-400 dark:text-slate-500',
        disabled: scanStatus === 'ignored',
      },
    ];
  }, [srcIp, scanStatus, scanSummary?.totalHits, srcLogs.length]);

  const confirmMeta = useMemo(() => {
    if (!srcIp) return { cta: '确认执行', summary: '' };
    if (selectedMethod === 'ban_src_ip') {
      return {
        cta: '确认封禁源 IP',
        summary: `将通过旁路 Drop 封禁扫描源 ${srcIp}，并自动写入自定义规则`,
      };
    }
    if (selectedMethod === 'whitelist_src') {
      return {
        cta: '确认加入白名单',
        summary: `将扫描源 ${srcIp} 加入防扫描全局白名单，不再触发扫描告警`,
      };
    }
    return {
      cta: '确认忽略告警',
      summary: `将忽略扫描源 ${srcIp} 当前聚合的 ${scanSummary?.totalHits ?? srcLogs.length} 条记录`,
    };
  }, [srcIp, selectedMethod, scanSummary?.totalHits, srcLogs.length]);

  return (
    <AegisModal
      open={Boolean(srcIp)}
      onClose={onClose}
      size="ultra"
      title={scanSummary ? `${scanSummary.scanMode} · 联动处置` : '扫描探测 · 联动处置'}
      subtitle={
        srcIp && scanSummary
          ? `扫描源 ${srcIp} · 按源 IP 聚合 ${scanSummary.totalHits} 条记录（波及 ${scanSummary.dstIps.length} 个目的 IP / ${scanSummary.dstPorts.length} 个端口）`
          : undefined
      }
      footerLeft={
        srcIp ? (
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {confirmMeta.summary}
          </span>
        ) : undefined
      }
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton variant="primary" disabled={confirmDisabled} onClick={handleConfirm}>
            {confirmMeta.cta}
          </AegisButton>
        </>
      }
    >
      {srcIp && scanSummary && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          {/* 左栏：先看扫描特征摘要与研判依据 */}
          <div className="lg:col-span-7 space-y-3 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900 dark:text-white">
                研判依据与建议
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                按源 IP 聚合 · 先核查扫描特征与建议
              </span>
            </div>

            {/* 扫描特征摘要条（清晰区分水平扫描 / 垂直扫描与波及范围） */}
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] px-3.5 py-2.5 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-semibold text-sky-600 dark:text-sky-400">
                  {scanSummary.scanMode}
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-400 dark:text-slate-500">扫描源</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                  {srcIp}
                </span>
                {srcMeta?.host && (
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    ({srcMeta.host})
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                <span className="font-mono tabular-nums">
                  波及 {scanSummary.dstIps.length} 个目的 IP / {scanSummary.dstPorts.length} 个端口
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span>
                  目的示例：
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {scanSummary.dstIps.slice(0, 3).join('、')}
                    {scanSummary.dstIps.length > 3 ? ' 等' : ''}
                  </span>
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span>
                  探测端口：
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    {scanSummary.dstPorts.slice(0, 5).join(', ')}
                    {scanSummary.dstPorts.length > 5 ? ' ...' : ''}
                  </span>
                </span>
              </div>
            </div>

            {adviceContext && (
              <DispositionAdvicePanel
                layout="stacked"
                context={adviceContext}
                activeActionId={selectedMethod}
                adoptableActionIds={['ban_src_ip', 'whitelist_src', 'ignore_scan']}
                onRecommendationsChange={setAdviceRecs}
                onAdoptAction={(actionId) =>
                  setSelectedMethod(actionId as ScanDispositionMethod)
                }
              />
            )}
          </div>

          {/* 右栏：垂直单列处置动作选择（封禁源 IP / 加白 / 忽略） */}
          <div className="lg:col-span-5 space-y-3 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900 dark:text-white">
                选择处置动作
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                单选 · 支持一键采纳左侧建议
              </span>
            </div>

            <div role="radiogroup" aria-label="扫描探测处置方式" className="space-y-2">
              {optionItems.map((item) => {
                const Icon = item.icon;
                const isSelected = selectedMethod === item.id;
                const isRuleRec = adviceRecs.ruleActionId === item.id;
                const isAiRec = adviceRecs.aiActionId === item.id;

                return (
                  <button
                    key={item.id}
                    type="button"
                    role="radio"
                    aria-checked={isSelected}
                    disabled={item.disabled}
                    onClick={() => setSelectedMethod(item.id)}
                    className={`w-full text-left px-3.5 py-3 rounded-xl border transition-all flex items-start gap-3 ${
                      item.disabled
                        ? 'border-slate-200/75 dark:border-white/[0.06] bg-slate-50/60 dark:bg-white/[0.015] opacity-55 cursor-not-allowed'
                        : isSelected
                        ? 'border-violet-500 bg-violet-50/55 dark:bg-violet-500/12 ring-1 ring-violet-500/30 cursor-pointer'
                        : 'border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-white/[0.02] hover:border-violet-300 dark:hover:border-violet-500/40 cursor-pointer'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`mt-0.5 w-4 h-4 rounded-full border flex items-center justify-center shrink-0 transition-colors ${
                        isSelected
                          ? 'border-violet-600 bg-violet-600'
                          : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-transparent'
                      }`}
                    >
                      {isSelected && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                    </span>

                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <Icon className={`w-3.5 h-3.5 shrink-0 ${item.iconClass}`} />
                          <span className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                            {item.title}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5 text-[11px] shrink-0">
                          {isRuleRec && !item.disabled && (
                            <span className="font-semibold text-violet-600 dark:text-violet-400">
                              规则推荐
                            </span>
                          )}
                          {isRuleRec && isAiRec && !item.disabled && (
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                          )}
                          {isAiRec && !item.disabled && (
                            <span className="font-semibold text-indigo-600 dark:text-indigo-400">
                              AI 推荐
                            </span>
                          )}
                          {!isRuleRec && !isAiRec && item.statusText && (
                            <span className={`font-medium ${item.statusClass}`}>
                              {item.statusText}
                            </span>
                          )}
                        </div>
                      </div>

                      <p className="font-mono text-[11.5px] text-slate-700 dark:text-slate-300 tabular-nums truncate">
                        {item.target}
                      </p>

                      <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
                        {item.desc}
                      </p>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* 选择加白时就地补充备注 */}
            {selectedMethod === 'whitelist_src' && scanStatus !== 'whitelisted' && (
              <div className="pt-1">
                <AegisInput
                  label="白名单备注"
                  placeholder="例如：内部漏扫节点 / 监控拨测服务器"
                  value={wlNote}
                  onChange={(e) => setWlNote(e.target.value)}
                />
              </div>
            )}
          </div>
        </div>
      )}
    </AegisModal>
  );
}
