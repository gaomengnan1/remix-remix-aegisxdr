import React from 'react';
import {
  BellRing,
  Check,
  Copy,
  Eye,
  EyeOff,
  Flame,
  Globe,
  KeyRound,
  Network,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Undo2,
} from 'lucide-react';
import { VULN_LEVEL_META, VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import { AegisButton, AegisDrawer } from '../ui';
import type { Neo4jInboundPeer } from './MicroSegmentationDrawer';
import type { PortTypeOption, VulnRuleLabel } from './TwoHighOneWeakListSection';

export type TwoHighOneWeakDetailTarget =
  | { kind: 'vuln'; assetId: string; vulnId: string }
  | { kind: 'port'; assetId: string; portId: string }
  | { kind: 'weak-pwd'; assetId: string; weakId: string };

export interface DetailDrawerVuln {
  id: string;
  cve: string;
  title: string;
  severity: VulnLevel;
  cvss: number;
  hasExp: boolean;
  component: string;
  linkedPort?: number;
  description: string;
  remediation: string;
  ruleAction?: 'alert' | 'block';
  ruleType?: VulnRuleLabel;
  lifecycleState: string;
  lastVerifyResult?: 'still-exists' | 'fixed';
  lastVerifyAt?: string;
  status: 'open' | 'mitigated' | 'converged' | 'resolved' | 'ignored';
}

export interface DetailDrawerPort {
  id: string;
  port: number;
  service?: string;
  protocol: string;
  version?: string;
  portType: PortTypeOption;
  exposureLabel: '公网直连' | '公网映射' | '边缘暴露';
  publicEndpoints?: readonly string[];
  reason: string;
  remediation: string;
  linkedVulnIds: string[];
  inboundTrafficPeers: Neo4jInboundPeer[];
  convergenceMethod?: 'agent-microseg' | 'bypass-policy';
  whitelistCidrs?: string[];
  status: 'exposed' | 'converged';
}

export interface DetailDrawerWeakPwd {
  id: string;
  title: string;
  protocol: string;
  account: string;
  maskedSecret: string;
  rawSecret: string;
  description: string;
  remediation: string;
  notified: boolean;
  status: 'open' | 'resolved';
}

export interface DetailDrawerAsset {
  id: string;
  ip: string;
  hostname: string;
  businessUnit: string;
  component: string;
  protocol: string;
  owner: string;
  discoveredAt: string;
  agentInstalled: boolean;
  agentVersion?: string;
  ports: DetailDrawerPort[];
  vulns: DetailDrawerVuln[];
  weakPasswords: DetailDrawerWeakPwd[];
  logs: Array<{
    id: string;
    time: string;
    operator: string;
    action: string;
  }>;
}

interface TwoHighOneWeakDetailDrawerProps {
  target: TwoHighOneWeakDetailTarget | null;
  asset: DetailDrawerAsset | undefined;
  onClose: () => void;
  onSelectTarget: (next: TwoHighOneWeakDetailTarget) => void;
  copiedIp: string | null;
  onCopyIp: (ip: string) => void;
  revealedSecretIds: Record<string, boolean>;
  onToggleRevealSecret: (weakId: string) => void;
  onDispatchVulnRule: (assetId: string, vulnId: string, mode: 'block' | 'alert') => void;
  onUndoVulnAction: (assetId: string, vulnId: string) => void;
  onOpenVerifyModal: (
    assetId: string,
    riskId: string,
    kind?: 'vuln' | 'weak-password'
  ) => void;
  onOpenMicroSegForSinglePort: (assetId: string, portId: string) => void;
  onOpenMicroSegPolicies: (assetId: string) => void;
  onReopenPort: (assetId: string, portId: string) => void;
  onCreateRiskTicket: (target: TwoHighOneWeakDetailTarget) => void;
  onCreateAssetTicket: (assetId: string) => void;
  onNotifyWeakPwd: (assetId: string, weakId: string) => void;
  onUndoWeakPwd: (assetId: string, weakId: string) => void;
}

function getVulnRuleLabel(vuln: DetailDrawerVuln): VulnRuleLabel {
  if (vuln.ruleType) return vuln.ruleType;
  if (vuln.ruleAction === 'block') return '阻断';
  if (vuln.ruleAction === 'alert') return '告警';
  return '暂无规则';
}

function getPortMeta(port: DetailDrawerPort, asset: DetailDrawerAsset) {
  const compTokens = asset.component.split(' ');
  const hasTrailingVer =
    compTokens.length > 1 && /\d/.test(compTokens[compTokens.length - 1]);
  return {
    service:
      port.service ||
      (hasTrailingVer ? compTokens.slice(0, -1).join(' ') : asset.component) ||
      port.portType,
    protocol: port.protocol,
    version: port.version || (hasTrailingVer ? compTokens[compTokens.length - 1] : '—'),
  };
}

function sortVulns(vulns: DetailDrawerVuln[]): DetailDrawerVuln[] {
  const statusRank: Record<DetailDrawerVuln['status'], number> = {
    open: 4,
    mitigated: 3,
    converged: 2,
    ignored: 1,
    resolved: 0,
  };
  return [...vulns].sort((a, b) => {
    const rankDiff = statusRank[b.status] - statusRank[a.status];
    if (rankDiff !== 0) return rankDiff;
    const expDiff = (b.hasExp ? 1 : 0) - (a.hasExp ? 1 : 0);
    if (expDiff !== 0) return expDiff;
    const levelDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (levelDiff !== 0) return levelDiff;
    return b.cvss - a.cvss;
  });
}

function getVulnStatusLabel(status: DetailDrawerVuln['status']) {
  switch (status) {
    case 'converged':
      return {
        label: '暴露面已收敛',
        className: 'text-violet-700 dark:text-violet-300',
      };
    case 'resolved':
      return {
        label: '已修复',
        className: 'text-emerald-700 dark:text-emerald-300',
      };
    case 'mitigated':
      return {
        label: '已下发规则',
        className: 'text-sky-700 dark:text-sky-300',
      };
    case 'ignored':
      return {
        label: '已忽略',
        className: 'text-slate-500 dark:text-slate-400',
      };
    default:
      return {
        label: '未处置',
        className: 'text-rose-600 dark:text-rose-400',
      };
  }
}

export function TwoHighOneWeakDetailDrawer({
  target,
  asset,
  onClose,
  onSelectTarget,
  copiedIp,
  onCopyIp,
  revealedSecretIds,
  onToggleRevealSecret,
  onDispatchVulnRule,
  onUndoVulnAction,
  onOpenVerifyModal,
  onOpenMicroSegForSinglePort,
  onOpenMicroSegPolicies,
  onReopenPort,
  onCreateRiskTicket,
  onCreateAssetTicket,
  onNotifyWeakPwd,
  onUndoWeakPwd,
}: TwoHighOneWeakDetailDrawerProps) {
  const vuln =
    target?.kind === 'vuln'
      ? asset?.vulns.find((v) => v.id === target.vulnId)
      : undefined;
  const port =
    target?.kind === 'port'
      ? asset?.ports.find((p) => p.id === target.portId)
      : undefined;
  const weak =
    target?.kind === 'weak-pwd'
      ? asset?.weakPasswords.find((w) => w.id === target.weakId)
      : undefined;

  const isOpen = Boolean(target && asset && (vuln || port || weak));

  let drawerTitle = '风险详情';
  let drawerSubtitle = '';
  let drawerFooter: React.ReactNode = null;
  let drawerBody: React.ReactNode = null;

  if (asset && vuln && target?.kind === 'vuln') {
    const ruleType = getVulnRuleLabel(vuln);
    const isResolved = vuln.status === 'resolved';
    const matchedPort = vuln.linkedPort
      ? asset.ports.find((p) => p.port === vuln.linkedPort)
      : undefined;

    drawerTitle = vuln.title;
    drawerSubtitle = `${vuln.cve} · ${asset.ip}${vuln.linkedPort ? `:${vuln.linkedPort}` : ''} · ${asset.hostname}`;

    drawerBody = (
      <div className="space-y-6">
        {/* 核心风险与防护状态 */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex flex-wrap items-center gap-2.5 text-xs">
              <VulnLevelText level={vuln.severity} />
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                CVSS {vuln.cvss.toFixed(1)}
              </span>
              {vuln.hasExp && (
                <>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="inline-flex items-center gap-1 font-medium text-rose-600 dark:text-rose-400">
                    <Flame className="w-3.5 h-3.5" />
                    存在公开 EXP
                  </span>
                </>
              )}
            </div>
            <span
              className={`text-xs font-semibold ${getVulnStatusLabel(vuln.status).className}`}
            >
              {vuln.lifecycleState}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">CVE 编号</dt>
              <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white">
                {vuln.cve}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">防护规则状态</dt>
              <dd
                className={`mt-0.5 font-medium ${
                  ruleType === '阻断'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : ruleType === '告警'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {ruleType}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">所属资产 IP</dt>
              <dd className="mt-0.5 flex items-center gap-1.5 font-mono font-medium text-slate-900 dark:text-white">
                <span>
                  {asset.ip}
                  {vuln.linkedPort ? `:${vuln.linkedPort}` : ''}
                </span>
                <button
                  type="button"
                  onClick={() => onCopyIp(asset.ip)}
                  title="复制 IP"
                  className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
                >
                  {copiedIp === asset.ip ? (
                    <Check className="w-3 h-3 text-emerald-500" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                </button>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">受影响组件</dt>
              <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200">
                {vuln.component}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">主机名 / 业务域</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {asset.hostname} · {asset.businessUnit}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">资产责任人 / 发现时间</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {asset.owner} · <span className="font-mono text-[11px] text-slate-500">{asset.discoveredAt}</span>
              </dd>
            </div>
          </dl>

          {vuln.lastVerifyResult && (
            <div
              className={`rounded-xl border px-3 py-2 text-xs ${
                vuln.lastVerifyResult === 'fixed'
                  ? 'bg-emerald-500/[0.07] border-emerald-200/80 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                  : 'bg-amber-500/[0.07] border-amber-200/80 dark:border-amber-500/30 text-amber-700 dark:text-amber-300'
              }`}
            >
              最近复测（{vuln.lastVerifyAt ?? '刚刚'}）：
              {vuln.lastVerifyResult === 'fixed'
                ? '未检测到漏洞，已标记为已修复。'
                : '漏洞仍然存在，继续保留待治理状态。'}
            </div>
          )}
        </section>

        {/* 漏洞详情描述 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">漏洞详情与成因</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {vuln.description}
          </p>
        </section>

        {/* 修复建议 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">处置与修复建议</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {vuln.remediation}
          </p>
        </section>

        {/* 关联端口上下文 */}
        {matchedPort && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                关联高危端口
              </h3>
              <button
                type="button"
                onClick={() =>
                  onSelectTarget({ kind: 'port', assetId: asset.id, portId: matchedPort.id })
                }
                className="text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline underline-offset-2"
              >
                查看端口详情
              </button>
            </div>
            <div className="rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08] p-3 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-900 dark:text-white">
                  {asset.ip}:{matchedPort.port} · {matchedPort.portType}
                </span>
                <span
                  className={`text-[11px] font-medium ${
                    matchedPort.status === 'converged'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : matchedPort.publicEndpoints?.length
                      ? 'text-rose-600 dark:text-rose-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {matchedPort.status === 'converged'
                    ? '已收敛'
                    : matchedPort.publicEndpoints?.length
                    ? `互联网暴露（${matchedPort.publicEndpoints.length} 个公网入口）`
                    : '无公网 · 横向风险'}
                </span>
              </div>
              {matchedPort.publicEndpoints && matchedPort.publicEndpoints.length > 0 && (
                <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  公网入口：{matchedPort.publicEndpoints.slice(0, 3).join('、')}
                  {matchedPort.publicEndpoints.length > 3
                    ? ` 等 ${matchedPort.publicEndpoints.length} 处`
                    : ''}
                </p>
              )}
            </div>
          </section>
        )}

        {/* 最近审计日志 */}
        {asset.logs.length > 0 && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">最近处置记录</h3>
            <ul className="space-y-2">
              {asset.logs.slice(0, 5).map((log) => (
                <li
                  key={log.id}
                  className="flex items-start gap-2.5 text-[11.5px] text-slate-600 dark:text-slate-300"
                >
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 shrink-0 tabular-nums">
                    {log.time}
                  </span>
                  <span className="leading-relaxed">
                    <strong className="font-medium text-slate-800 dark:text-slate-100">
                      {log.operator}
                    </strong>{' '}
                    {log.action}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    );

    drawerFooter = !isResolved ? (
      <div className="flex flex-wrap items-center justify-end gap-2">
        <AegisButton
          variant={ruleType === '阻断' ? 'primary' : 'outline'}
          size="table"
          leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
          onClick={() => onDispatchVulnRule(asset.id, vuln.id, 'block')}
        >
          {ruleType === '阻断' ? '已启用阻断规则' : '下发阻断规则'}
        </AegisButton>
        <AegisButton
          variant={ruleType === '告警' ? 'primary' : 'outline'}
          size="table"
          leftIcon={<BellRing className="w-3.5 h-3.5" />}
          onClick={() => onDispatchVulnRule(asset.id, vuln.id, 'alert')}
        >
          {ruleType === '告警' ? '已启用告警规则' : '下发告警规则'}
        </AegisButton>
        <AegisButton
          variant="primary"
          size="table"
          leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
          onClick={() => onOpenVerifyModal(asset.id, vuln.id, 'vuln')}
        >
          验证
        </AegisButton>
      </div>
    ) : (
      <div className="flex items-center justify-end gap-2">
        <AegisButton
          variant="outline"
          size="table"
          leftIcon={<Undo2 className="w-3.5 h-3.5" />}
          onClick={() => onUndoVulnAction(asset.id, vuln.id)}
        >
          撤回处置状态
        </AegisButton>
        <AegisButton variant="default" size="table" onClick={onClose}>
          关闭
        </AegisButton>
      </div>
    );
  } else if (asset && port && target?.kind === 'port') {
    const portInfo = getPortMeta(port, asset);
    const isConverged = port.status === 'converged';
    const linkedSet = new Set(port.linkedVulnIds);
    const portVulns = sortVulns(asset.vulns.filter((v) => linkedSet.has(v.id)));
    const publicEndpoints = port.publicEndpoints ?? [];

    const severityCounts = portVulns.reduce(
      (acc, v) => {
        if (v.severity === 'key-vuln') acc.critical += 1;
        else if (v.severity === 'urgent' || v.severity === 'high') acc.high += 1;
        else if (v.severity === 'medium') acc.medium += 1;
        else acc.low += 1;
        return acc;
      },
      { critical: 0, high: 0, medium: 0, low: 0 }
    );

    drawerTitle = `${asset.ip}:${port.port} 高危端口详情`;
    drawerSubtitle = `${portInfo.service} · ${portInfo.protocol} · ${port.portType} · ${asset.hostname}`;

    drawerBody = (
      <div className="space-y-6">
        {/* 端口与暴露面基础信息 */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Network className="w-3.5 h-3.5 text-violet-500" />
              <span className="font-mono font-semibold text-slate-900 dark:text-white">
                {asset.ip}:{port.port}
              </span>
              <button
                type="button"
                onClick={() => onCopyIp(asset.ip)}
                title="复制资产 IP"
                className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
              >
                {copiedIp === asset.ip ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="text-slate-600 dark:text-slate-300">{port.portType}</span>
            </div>
            <span
              className={`text-xs font-semibold ${
                isConverged
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : publicEndpoints.length > 0
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {isConverged
                ? `已收敛（${port.convergenceMethod === 'agent-microseg' ? 'Agent 微隔离' : '旁路策略'}）`
                : publicEndpoints.length > 0
                ? '互联网暴露'
                : '无公网 · 横向风险'}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">服务 / 协议 / 版本</dt>
              <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
                {portInfo.service} · {portInfo.protocol}
                {portInfo.version && portInfo.version !== '—' ? ` · ${portInfo.version}` : ''}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">Agent 状态</dt>
              <dd
                className={`mt-0.5 font-medium ${
                  asset.agentInstalled
                    ? 'text-teal-700 dark:text-teal-300'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {asset.agentInstalled ? `已在线（${asset.agentVersion ?? 'AegisAgent'}）` : '未安装 Agent'}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">主机名 / 业务域</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {asset.hostname} · {asset.businessUnit}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">资产责任人</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">{asset.owner}</dd>
            </div>
          </dl>

          {/* 公网暴露入口明细 */}
          {publicEndpoints.length > 0 && (
            <div className="rounded-xl bg-rose-500/[0.05] dark:bg-rose-500/[0.08] border border-rose-200/80 dark:border-rose-500/25 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-700 dark:text-rose-300">
                  <Globe className="w-3.5 h-3.5 shrink-0" />
                  <span>公网映射入口（{publicEndpoints.length} 条）</span>
                </span>
                <span className="text-[11px] text-rose-600/80 dark:text-rose-300/80">
                  {port.exposureLabel}
                </span>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11.5px] text-slate-800 dark:text-slate-200">
                {publicEndpoints.map((ep) => (
                  <span key={ep} className="tabular-nums">
                    {ep} → {asset.ip}:{port.port}
                  </span>
                ))}
              </div>
            </div>
          )}

          {isConverged && (
            <div className="rounded-xl bg-emerald-500/[0.06] border border-emerald-200/80 dark:border-emerald-500/30 p-3 text-xs text-emerald-800 dark:text-emerald-200 space-y-1">
              <p className="font-semibold">微隔离白名单策略已生效</p>
              <p className="font-mono text-[11px] opacity-90">
                放行源：{port.whitelistCidrs?.length ? port.whitelistCidrs.join('、') : '仅放行基线业务源'}；其余来源默认拦截。
              </p>
            </div>
          )}
        </section>

        {/* 端口下所有关联漏洞详情 */}
        <section className="space-y-3 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white inline-flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
              <span>该端口下全部关联漏洞（{portVulns.length}）</span>
            </h3>
            {portVulns.length > 0 && (
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                关键 <strong className="text-rose-600 dark:text-rose-400">{severityCounts.critical}</strong> · 高{' '}
                <strong className="text-amber-600 dark:text-amber-400">{severityCounts.high}</strong> · 中{' '}
                <strong className="text-violet-600 dark:text-violet-300">{severityCounts.medium}</strong> · 低{' '}
                <strong>{severityCounts.low}</strong>
              </span>
            )}
          </div>

          {portVulns.length === 0 ? (
            <p className="text-xs text-slate-400 dark:text-slate-500 py-3">
              该端口暂未检测到关联漏洞，建议按最小权限原则收敛访问暴露面。
            </p>
          ) : (
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.08] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
              {portVulns.map((itemVuln) => {
                const vRule = getVulnRuleLabel(itemVuln);
                const vStatus = getVulnStatusLabel(itemVuln.status);
                return (
                  <div
                    key={itemVuln.id}
                    role="button"
                    tabIndex={0}
                    onClick={() =>
                      onSelectTarget({
                        kind: 'vuln',
                        assetId: asset.id,
                        vulnId: itemVuln.id,
                      })
                    }
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectTarget({
                          kind: 'vuln',
                          assetId: asset.id,
                          vulnId: itemVuln.id,
                        });
                      }
                    }}
                    className="p-3.5 bg-white/70 dark:bg-white/[0.02] hover:bg-slate-50/90 dark:hover:bg-white/[0.05] transition-colors cursor-pointer space-y-1.5"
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
                          <span className="text-rose-600 dark:text-rose-400 font-semibold">
                            CVSS {itemVuln.cvss.toFixed(1)}
                          </span>
                          {itemVuln.hasExp && (
                            <>
                              <span>·</span>
                              <span className="text-rose-600 dark:text-rose-400 font-semibold">
                                含 EXP
                              </span>
                            </>
                          )}
                          <span>·</span>
                          <span>规则：{vRule}</span>
                        </div>
                      </div>
                      <span className={`text-[11px] font-medium shrink-0 ${vStatus.className}`}>
                        {vStatus.label}
                      </span>
                    </div>
                    <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-2">
                      {itemVuln.description}
                    </p>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Neo4j 入向访问基线 */}
        {port.inboundTrafficPeers.length > 0 && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
              观测到的入向访问源（{port.inboundTrafficPeers.length}）
            </h3>
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07] rounded-xl border border-slate-200/75 dark:border-white/[0.08] overflow-hidden">
              {port.inboundTrafficPeers.map((peer) => (
                <div
                  key={peer.id}
                  className="px-3 py-2.5 flex items-center justify-between gap-2 text-xs bg-slate-50/50 dark:bg-white/[0.015]"
                >
                  <div className="min-w-0">
                    <p className="font-mono font-medium text-slate-800 dark:text-slate-100 truncate">
                      {peer.sourceIp}{' '}
                      <span className="font-sans text-slate-500 dark:text-slate-400 font-normal">
                        · {peer.sourceLabel}
                      </span>
                    </p>
                    <p className="text-[11px] text-slate-400 dark:text-slate-500">
                      近24小时 {peer.hits24h.toLocaleString()} 次 · 最近活跃 {peer.lastSeen}
                    </p>
                  </div>
                  <span
                    className={`text-[11px] font-medium shrink-0 ${
                      peer.recommendedAllow
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {peer.recommendedAllow ? '建议放行白名单' : '建议阻断'}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* 风险说明与收敛建议 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">暴露原因与收敛建议</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {port.reason}
          </p>
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            建议：{port.remediation}
          </p>
        </section>
      </div>
    );

    drawerFooter = (
      <div className="flex flex-wrap items-center justify-end gap-2">
        {asset.agentInstalled && (
          <AegisButton
            variant="outline"
            size="table"
            onClick={() => {
              onClose();
              onOpenMicroSegPolicies(asset.id);
            }}
          >
            策略台账
          </AegisButton>
        )}
        {!isConverged ? (
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
            onClick={() => {
              onClose();
              onOpenMicroSegForSinglePort(asset.id, port.id);
            }}
          >
            微隔离收敛
          </AegisButton>
        ) : (
          <AegisButton
            variant="outline"
            size="table"
            leftIcon={<Undo2 className="w-3.5 h-3.5" />}
            onClick={() => onReopenPort(asset.id, port.id)}
          >
            撤销收敛
          </AegisButton>
        )}
      </div>
    );
  } else if (asset && weak && target?.kind === 'weak-pwd') {
    const isResolved = weak.status === 'resolved';
    const isRevealed = Boolean(revealedSecretIds[weak.id]);

    drawerTitle = weak.title;
    drawerSubtitle = `${asset.ip} · 账号 ${weak.account} (${weak.protocol}) · ${asset.hostname}`;

    drawerBody = (
      <div className="space-y-6">
        {/* 凭证与资产基础信息 */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-600 dark:text-amber-400">
              <KeyRound className="w-3.5 h-3.5" />
              <span>弱口令风险 · {weak.protocol}</span>
            </div>
            <span
              className={`text-xs font-semibold ${
                isResolved
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : weak.notified
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-rose-600 dark:text-rose-400'
              }`}
            >
              {isResolved ? '已验证关闭' : weak.notified ? '已通知改密' : '待通知改密'}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">所属资产 IP</dt>
              <dd className="mt-0.5 flex items-center gap-1.5 font-mono font-medium text-slate-900 dark:text-white">
                <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span>{asset.ip}</span>
                <button
                  type="button"
                  onClick={() => onCopyIp(asset.ip)}
                  title="复制资产 IP"
                  className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
                >
                  {copiedIp === asset.ip ? (
                    <Check className="w-3 h-3 text-emerald-500" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                </button>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">认证协议</dt>
              <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">{weak.protocol}</dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">风险账号</dt>
              <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white">
                {weak.account}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">命中口令</dt>
              <dd className="mt-0.5 inline-flex items-center gap-1.5 font-mono text-slate-900 dark:text-white">
                <span>{isRevealed ? weak.rawSecret : weak.maskedSecret}</span>
                <button
                  type="button"
                  onClick={() => onToggleRevealSecret(weak.id)}
                  aria-label={isRevealed ? '隐藏口令明文' : '查看口令明文'}
                  className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">主机名 / 业务域</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {asset.hostname} · {asset.businessUnit}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">责任人 / 发现时间</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {asset.owner} · <span className="font-mono text-[11px] text-slate-500">{asset.discoveredAt}</span>
              </dd>
            </div>
          </dl>
        </section>

        {/* 风险说明 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">风险说明</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {weak.description}
          </p>
        </section>

        {/* 整改建议 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">整改与加固建议</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {weak.remediation}
          </p>
        </section>

        {/* 最近审计日志 */}
        {asset.logs.length > 0 && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">最近处置记录</h3>
            <ul className="space-y-2">
              {asset.logs.slice(0, 5).map((log) => (
                <li
                  key={log.id}
                  className="flex items-start gap-2.5 text-[11.5px] text-slate-600 dark:text-slate-300"
                >
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 shrink-0 tabular-nums">
                    {log.time}
                  </span>
                  <span className="leading-relaxed">
                    <strong className="font-medium text-slate-800 dark:text-slate-100">
                      {log.operator}
                    </strong>{' '}
                    {log.action}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    );

    drawerFooter = !isResolved ? (
      <div className="flex items-center justify-end gap-2">
        <AegisButton
          variant={weak.notified ? 'outline' : 'primary'}
          size="table"
          leftIcon={<BellRing className="w-3.5 h-3.5" />}
          onClick={() => onNotifyWeakPwd(asset.id, weak.id)}
        >
          {weak.notified ? '再次提醒' : '通知改密'}
        </AegisButton>
        <AegisButton
          variant="primary"
          size="table"
          leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
          onClick={() => onOpenVerifyModal(asset.id, weak.id, 'weak-password')}
        >
          验证
        </AegisButton>
      </div>
    ) : (
      <div className="flex items-center justify-end gap-2">
        <AegisButton
          variant="outline"
          size="table"
          leftIcon={<Undo2 className="w-3.5 h-3.5" />}
          onClick={() => onUndoWeakPwd(asset.id, weak.id)}
        >
          撤回关闭状态
        </AegisButton>
        <AegisButton variant="default" size="table" onClick={onClose}>
          关闭
        </AegisButton>
      </div>
    );
  }

  return (
    <AegisDrawer
      open={isOpen}
      onClose={onClose}
      size="lg"
      title={drawerTitle}
      subtitle={drawerSubtitle}
      footer={
        target && asset && isOpen ? (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-2">
              <AegisButton variant="outline" size="table" onClick={() => onCreateAssetTicket(asset.id)}>
                生成整机工单
              </AegisButton>
              {(!vuln || vuln.severity === 'key-vuln') && (
                <AegisButton variant="outline" size="table" onClick={() => onCreateRiskTicket(target)}>
                  生成单项工单
                </AegisButton>
              )}
            </div>
            {drawerFooter}
          </div>
        ) : drawerFooter
      }
    >
      {drawerBody}
    </AegisDrawer>
  );
}
