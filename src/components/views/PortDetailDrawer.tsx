import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { VULN_LEVEL_META, VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import { AegisDrawer } from '../ui';

export interface UnifiedPortDetailVuln {
  id: string;
  cve: string;
  title: string;
  severity: VulnLevel;
  component: string;
  ruleLabel: '暂无规则' | '告警' | '阻断';
  statusLabel: string;
  statusClassName: string;
  description: string;
  remediation: string;
}

export interface UnifiedPortDetailWeakPwd {
  id: string;
  title: string;
  protocol: string;
  account: string;
  maskedSecret: string;
  rawSecret: string;
  description: string;
  remediation: string;
  status: 'open' | 'resolved';
}

export interface UnifiedPortDetailPeer {
  id: string;
  sourceIp: string;
  sourceLabel: string;
  hits24h: number;
  lastSeen: string;
}

export interface UnifiedPortDetailData {
  ip: string;
  port: number;
  service: string;
  protocol: string;
  version?: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  lastSeen?: string;
  highRiskPort?: boolean;
  exposed: boolean;
  exposureLabel?: string;
  publicEndpoints: readonly string[];
  agentInstalled: boolean;
  agentVersion?: string;
  isConverged: boolean;
  convergenceMethod?: 'agent-microseg' | 'bypass-policy';
  convergedAt?: string;
  whitelistCidrs?: readonly string[];
  deployedRuleCount?: number;
  reason: string;
  remediation: string;
  vulns: UnifiedPortDetailVuln[];
  weakPasswords?: UnifiedPortDetailWeakPwd[];
  inboundPeers: UnifiedPortDetailPeer[];
}

interface PortDetailDrawerProps {
  open: boolean;
  data: UnifiedPortDetailData | null;
  onClose: () => void;
  copiedIp: string | null;
  onCopyIp: (ip: string) => void;
  onSelectVuln?: (vuln: UnifiedPortDetailVuln) => void;
  onSelectWeakPwd?: (weak: UnifiedPortDetailWeakPwd) => void;
  footer?: React.ReactNode;
}

function sortUnifiedVulns(vulns: UnifiedPortDetailVuln[]): UnifiedPortDetailVuln[] {
  return [...vulns].sort((a, b) => {
    const levelDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (levelDiff !== 0) return levelDiff;
    return a.cve.localeCompare(b.cve);
  });
}

export function PortDetailDrawer({
  open,
  data,
  onClose,
  copiedIp,
  onCopyIp,
  onSelectVuln,
  onSelectWeakPwd,
  footer,
}: PortDetailDrawerProps) {
  const [revealedWeakIds, setRevealedWeakIds] = useState<Record<string, boolean>>({});

  if (!data || !open) {
    return (
      <AegisDrawer open={false} onClose={onClose} title="端口详情" size="lg">
        {null}
      </AegisDrawer>
    );
  }

  const sortedVulns = sortUnifiedVulns(data.vulns);
  const criticalVulns = sortedVulns.filter((v) => v.severity === 'key-vuln');
  const otherVulns = sortedVulns.filter((v) => v.severity !== 'key-vuln');
  const weakPasswords = data.weakPasswords ?? [];
  const totalRiskItemsCount = sortedVulns.length + weakPasswords.length;
  const publicEndpoints = data.publicEndpoints ?? [];
  const showPublicBadge = !data.isConverged && (data.exposed || publicEndpoints.length > 0);
  const hasDistinctVersion =
    Boolean(data.version) && data.version !== '—' && data.version !== data.service;
  const serviceDisplay = hasDistinctVersion
    ? data.version!.toLowerCase().includes(data.service.toLowerCase())
      ? data.version!
      : `${data.service} ${data.version}`
    : data.service;

  const severityCounts = sortedVulns.reduce(
    (acc, v) => {
      if (v.severity === 'key-vuln') acc.critical += 1;
      else if (v.severity === 'urgent' || v.severity === 'high') acc.high += 1;
      else if (v.severity === 'medium') acc.medium += 1;
      else acc.low += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0 }
  );

  const drawerTitle = `${data.ip}:${data.port} ${data.highRiskPort ? '高危端口详情' : '端口详情'}`;
  const drawerSubtitle = `${serviceDisplay} · ${data.protocol} · ${data.hostname}`;

  return (
    <AegisDrawer
      open={open}
      onClose={onClose}
      size="lg"
      title={drawerTitle}
      subtitle={drawerSubtitle}
      footer={footer}
    >
      <div className="space-y-6">
        {/* 1. 端口与暴露面基础信息 */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Network className="w-3.5 h-3.5 text-slate-400" />
              <span className="font-mono font-semibold text-slate-900 dark:text-white">
                {data.ip}:{data.port}
              </span>
              <button
                type="button"
                onClick={() => onCopyIp(data.ip)}
                title="复制资产 IP"
                className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
              >
                {copiedIp === data.ip ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="font-mono text-slate-500 dark:text-slate-400">{data.protocol}</span>
              {data.highRiskPort && (
                <>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="text-rose-600 dark:text-rose-400 font-medium">高危端口</span>
                </>
              )}
            </div>

            {data.isConverged ? (
              <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                已收敛（{data.convergenceMethod === 'bypass-policy' ? '旁路策略' : 'Agent 微隔离'}）
              </span>
            ) : showPublicBadge ? (
              <span className="text-xs font-semibold text-rose-600 dark:text-rose-400">
                互联网暴露
              </span>
            ) : null}
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">服务 / 协议 / 版本</dt>
              <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
                {serviceDisplay} · {data.protocol}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">Agent 状态</dt>
              <dd className="mt-0.5">
                <span
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium whitespace-nowrap ${
                    data.agentInstalled
                      ? 'bg-emerald-500/[0.07] border-emerald-200/80 dark:border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
                      : 'bg-slate-100/90 dark:bg-white/[0.05] border-slate-200/90 dark:border-white/[0.1] text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {data.agentInstalled ? (
                    <ShieldCheck className="w-3 h-3 shrink-0" />
                  ) : (
                    <span className="w-1.5 h-1.5 rounded-full bg-slate-400 dark:bg-slate-500 shrink-0" />
                  )}
                  <span>
                    {data.agentInstalled
                      ? `已安装 Agent${data.agentVersion ? `（${data.agentVersion}）` : ''}`
                      : '未安装 Agent'}
                  </span>
                </span>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">主机名 / 业务域</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {data.hostname} · {data.businessUnit}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                {data.lastSeen ? '负责人 / 最近观测' : '负责人'}
              </dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {data.owner}
                {data.lastSeen && (
                  <>
                    {' '}
                    · <span className="font-mono text-[11px] text-slate-500">{data.lastSeen}</span>
                  </>
                )}
              </dd>
            </div>
          </dl>

          {/* 公网暴露入口明细 */}
          {!data.isConverged && publicEndpoints.length > 0 && (
            <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] p-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-600 dark:text-rose-400">
                  <Globe className="w-3.5 h-3.5 shrink-0" />
                  <span>公网映射入口（{publicEndpoints.length} 条）</span>
                </span>
                {data.exposureLabel && (
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    {data.exposureLabel}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11.5px] text-slate-700 dark:text-slate-200">
                {publicEndpoints.map((ep) => (
                  <span key={ep} className="tabular-nums">
                    {ep} → {data.ip}:{data.port}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* 已收敛策略摘要 */}
          {data.isConverged && (
            <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] p-3 text-xs space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    {data.convergenceMethod === 'bypass-policy'
                      ? '旁路阻断与收敛策略已生效'
                      : '微隔离白名单策略已生效'}
                  </span>
                </span>
                {data.convergedAt && (
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                    收敛于 {data.convergedAt}
                  </span>
                )}
              </div>
              <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                放行源：
                {data.whitelistCidrs?.length ? data.whitelistCidrs.join('、') : '仅放行基线业务源'}
                {data.deployedRuleCount ? `（共生效 ${data.deployedRuleCount} 条入站规则）` : ''}；其余来源默认拦截。
              </p>
            </div>
          )}
        </section>

        {/* 2. 该端口下全部关联漏洞（含弱口令，弱口令紧跟关键漏洞之后展示） */}
        <section className="space-y-3 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white inline-flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />
              <span>该端口下全部关联漏洞（{totalRiskItemsCount}）</span>
            </h3>
            {totalRiskItemsCount > 0 && (
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                关键 <strong className="text-slate-800 dark:text-slate-100">{severityCounts.critical}</strong>
                {weakPasswords.length > 0 && (
                  <>
                    {' '}· 弱口令{' '}
                    <strong className="text-amber-600 dark:text-amber-400">{weakPasswords.length}</strong>
                  </>
                )}{' '}
                · 高 <strong className="text-slate-800 dark:text-slate-100">{severityCounts.high}</strong> · 中{' '}
                <strong className="text-slate-800 dark:text-slate-100">{severityCounts.medium}</strong> · 低{' '}
                <strong className="text-slate-800 dark:text-slate-100">{severityCounts.low}</strong>
              </span>
            )}
          </div>

          {totalRiskItemsCount === 0 ? (
            <p className="text-xs text-slate-400 dark:text-slate-500 py-2">
              该端口暂未检测到关联漏洞，建议按最小权限原则收敛访问暴露面。
            </p>
          ) : (
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.08] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
              {/* 1) 关键漏洞 */}
              {criticalVulns.map((itemVuln) => (
                <div
                  key={itemVuln.id}
                  role={onSelectVuln ? 'button' : undefined}
                  tabIndex={onSelectVuln ? 0 : undefined}
                  onClick={() => onSelectVuln?.(itemVuln)}
                  onKeyDown={(e) => {
                    if (onSelectVuln && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault();
                      onSelectVuln(itemVuln);
                    }
                  }}
                  className={`p-3.5 bg-white/70 dark:bg-white/[0.02] space-y-1.5 ${
                    onSelectVuln
                      ? 'hover:bg-slate-50/90 dark:hover:bg-white/[0.05] transition-colors cursor-pointer'
                      : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <VulnLevelText level={itemVuln.severity} />
                        <span className="font-semibold text-slate-900 dark:text-white leading-snug">
                          {itemVuln.title}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        <span>{itemVuln.cve}</span>
                        <span>·</span>
                        <span>规则：{itemVuln.ruleLabel}</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <span className={`text-[11px] font-medium ${itemVuln.statusClassName}`}>
                        {itemVuln.statusLabel}
                      </span>
                      {onSelectVuln && <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}
                    </div>
                  </div>
                  <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-2">
                    {itemVuln.description}
                  </p>
                </div>
              ))}

              {/* 2) 弱口令（紧跟关键漏洞之后展示，不再单独拆分区块） */}
              {weakPasswords.map((weak) => {
                const revealed = Boolean(revealedWeakIds[weak.id]);
                const isWeakResolved = weak.status === 'resolved';
                return (
                  <div
                    key={weak.id}
                    role={onSelectWeakPwd ? 'button' : undefined}
                    tabIndex={onSelectWeakPwd ? 0 : undefined}
                    onClick={() => onSelectWeakPwd?.(weak)}
                    onKeyDown={(e) => {
                      if (onSelectWeakPwd && (e.key === 'Enter' || e.key === ' ')) {
                        e.preventDefault();
                        onSelectWeakPwd(weak);
                      }
                    }}
                    className={`p-3.5 bg-white/70 dark:bg-white/[0.02] space-y-1.5 ${
                      onSelectWeakPwd
                        ? 'hover:bg-slate-50/90 dark:hover:bg-white/[0.05] transition-colors cursor-pointer'
                        : ''
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="inline-flex items-center gap-1 font-semibold text-amber-600 dark:text-amber-400 whitespace-nowrap">
                            <KeyRound className="w-3.5 h-3.5 shrink-0" />
                            <span>弱口令</span>
                          </span>
                          <span className="font-semibold text-slate-900 dark:text-white leading-snug">
                            {weak.title}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          <span>{weak.protocol}</span>
                          <span>·</span>
                          <span>
                            账号 <strong className="text-slate-700 dark:text-slate-200">{weak.account}</strong>
                          </span>
                          <span
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-50 dark:bg-white/[0.06] border border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <span>{revealed ? weak.rawSecret : weak.maskedSecret}</span>
                            <button
                              type="button"
                              onClick={() =>
                                setRevealedWeakIds((prev) => ({ ...prev, [weak.id]: !prev[weak.id] }))
                              }
                              aria-label={revealed ? '隐藏口令明文' : '查看口令明文'}
                              className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                            >
                              {revealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                            </button>
                          </span>
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <span
                          className={`text-[11px] font-medium ${
                            isWeakResolved
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-rose-600 dark:text-rose-400'
                          }`}
                        >
                          {isWeakResolved ? '已验证关闭' : '未处置'}
                        </span>
                        {onSelectWeakPwd && <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}
                      </div>
                    </div>
                    {weak.description && (
                      <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-2">
                        {weak.description}
                      </p>
                    )}
                  </div>
                );
              })}

              {/* 3) 其余等级漏洞（紧急 / 高危 / 中危 / 低危） */}
              {otherVulns.map((itemVuln) => (
                <div
                  key={itemVuln.id}
                  role={onSelectVuln ? 'button' : undefined}
                  tabIndex={onSelectVuln ? 0 : undefined}
                  onClick={() => onSelectVuln?.(itemVuln)}
                  onKeyDown={(e) => {
                    if (onSelectVuln && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault();
                      onSelectVuln(itemVuln);
                    }
                  }}
                  className={`p-3.5 bg-white/70 dark:bg-white/[0.02] space-y-1.5 ${
                    onSelectVuln
                      ? 'hover:bg-slate-50/90 dark:hover:bg-white/[0.05] transition-colors cursor-pointer'
                      : ''
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <VulnLevelText level={itemVuln.severity} />
                        <span className="font-semibold text-slate-900 dark:text-white leading-snug">
                          {itemVuln.title}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                        <span>{itemVuln.cve}</span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <span className={`text-[11px] font-medium ${itemVuln.statusClassName}`}>
                        {itemVuln.statusLabel}
                      </span>
                      {onSelectVuln && <ChevronRight className="w-3.5 h-3.5 text-slate-400" />}
                    </div>
                  </div>
                  <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-2">
                    {itemVuln.description}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* 4. 观测到的入向访问源（仅展示观测事实） */}
        {data.inboundPeers.length > 0 && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
              观测到的入向访问源（{data.inboundPeers.length}）
            </h3>
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07] rounded-xl border border-slate-200/75 dark:border-white/[0.08] overflow-hidden">
              {data.inboundPeers.map((peer) => (
                <div
                  key={peer.id}
                  className="px-3 py-2.5 flex items-center justify-between gap-3 text-xs bg-slate-50/50 dark:bg-white/[0.015]"
                >
                  <div className="min-w-0">
                    <p className="font-mono font-medium text-slate-800 dark:text-slate-100 truncate">
                      {peer.sourceIp}{' '}
                      <span className="font-sans text-slate-500 dark:text-slate-400 font-normal">
                        · {peer.sourceLabel}
                      </span>
                    </p>
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 shrink-0 tabular-nums">
                    近24h {peer.hits24h.toLocaleString()} 次 · {peer.lastSeen}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* 5. 暴露原因与收敛建议 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">暴露原因与收敛建议</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">{data.reason}</p>
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            建议：{data.remediation}
          </p>
        </section>
      </div>
    </AegisDrawer>
  );
}
