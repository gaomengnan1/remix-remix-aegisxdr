import React, { useMemo } from 'react';
import {
  ArrowLeft,
  BellRing,
  Eye,
  EyeOff,
  FileDown,
  KeyRound,
  MessageSquarePlus,
  ShieldBan,
  ShieldCheck,
  Undo2,
} from 'lucide-react';
import { VULN_LEVEL_META, VulnLevel } from '../common/SecurityPrimitives';
import { AegisButton } from '../ui';
import { VulnIntelRecord } from '../../data/vulnIntel';
import {
  DeployedRuleAction,
  PriorityLevel,
  RiskStatus,
  SeverityLevel,
  TimelineEvent,
  VulnAttachment,
  VulnerabilityRecord,
} from '../../types/aegis';
import type { Neo4jInboundPeer } from './MicroSegmentationDrawer';
import type { PortTypeOption, VulnRuleLabel } from './TwoHighOneWeakListSection';
import { PortDetailDrawer, type UnifiedPortDetailData } from './PortDetailDrawer';
import { VulnDetailDrawer } from './VulnDetailDrawer';

export type TwoHighOneWeakDetailTarget =
  | { kind: 'vuln'; assetId: string; vulnId: string; fromPortId?: string }
  | { kind: 'port'; assetId: string; portId: string }
  | { kind: 'weak-pwd'; assetId: string; weakId: string };

export interface DetailDrawerVuln {
  id: string;
  cve: string;
  title: string;
  severity: VulnLevel;
  component: string;
  linkedPort?: number;
  description: string;
  remediation: string;
  pocId?: string;
  hasRuleCapability?: boolean;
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
  intelList: VulnIntelRecord[];
  vulnRecords: VulnerabilityRecord[];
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
  feedbackSubmittedCves: Set<string>;
  onOpenVendorFeedback: (assetId: string, vulnId: string) => void;
  onOpenMicroSegForSinglePort: (assetId: string, portId: string) => void;
  onCreateRiskTicket: (target: TwoHighOneWeakDetailTarget) => void;
  onCreateAssetTicket: (assetId: string) => void;
  onExportWeakPwd: (assetId: string, weakId: string) => void;
  onUndoWeakPwd: (assetId: string, weakId: string) => void;
  onNotify: (tone: 'success' | 'error' | 'info' | 'warning', title: string, description?: string) => void;
  localAttachmentsById?: Record<string, VulnAttachment[]>;
  onAddAttachments?: (recordId: string, attachments: VulnAttachment[]) => void;
  onRemoveAttachment?: (recordId: string, attachmentId: string) => void;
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
    const levelDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (levelDiff !== 0) return levelDiff;
    return a.cve.localeCompare(b.cve);
  });
}

function getVulnStatusLabel(status: DetailDrawerVuln['status']) {
  switch (status) {
    case 'converged':
      return {
        label: '暴露面已收敛',
        className: 'text-slate-600 dark:text-slate-300',
      };
    case 'resolved':
      return {
        label: '已修复',
        className: 'text-emerald-600 dark:text-emerald-400',
      };
    case 'mitigated':
      return {
        label: '已下发规则',
        className: 'text-slate-600 dark:text-slate-300',
      };
    case 'ignored':
      return {
        label: '已忽略',
        className: 'text-slate-400 dark:text-slate-500',
      };
    default:
      return {
        label: '未处置',
        className: 'text-rose-600 dark:text-rose-400',
      };
  }
}

function mapVulnLevelToSeverityAndPriority(level: VulnLevel): {
  severity: SeverityLevel;
  priority: PriorityLevel;
  defaultCvss: number;
} {
  switch (level) {
    case 'key-vuln':
      return { severity: 'critical', priority: 'urgent', defaultCvss: 9.4 };
    case 'urgent':
      return { severity: 'critical', priority: 'high', defaultCvss: 9.1 };
    case 'high':
      return { severity: 'high', priority: 'high', defaultCvss: 7.8 };
    case 'medium':
      return { severity: 'medium', priority: 'track', defaultCvss: 5.6 };
    default:
      return { severity: 'low', priority: 'track', defaultCvss: 3.7 };
  }
}

function mapTwoHighVulnStatus(status: DetailDrawerVuln['status']): RiskStatus {
  if (status === 'resolved') return 'fixed';
  if (status === 'ignored') return 'ignored';
  return 'unfixed';
}

function mapAssetLogsToTimeline(asset: DetailDrawerAsset): TimelineEvent[] {
  return asset.logs.map((log) => ({
    id: log.id,
    timestamp: log.time,
    actor: log.operator,
    role: '风险治理',
    action: log.action,
    detail: '',
    tone: 'neutral',
  }));
}

function inferPortForWeakPwd(asset: DetailDrawerAsset, weak: DetailDrawerWeakPwd): string[] {
  const protoUpper = weak.protocol.toUpperCase();
  const matchedPort = asset.ports.find(
    (p) =>
      p.protocol.toUpperCase().includes(protoUpper) ||
      (p.service && p.service.toUpperCase().includes(protoUpper))
  );
  if (matchedPort) return [String(matchedPort.port)];

  const wellKnown: Record<string, string> = {
    SSH: '22',
    FTP: '21',
    TELNET: '23',
    HTTP: '80',
    HTTPS: '443',
    SMB: '445',
    MYSQL: '3306',
    RDP: '3389',
    POSTGRES: '5432',
    POSTGRESQL: '5432',
    REDIS: '6379',
    SENTINEL: '26379',
    MONGODB: '27017',
    ELASTICSEARCH: '9200',
    TOMCAT: '8080',
  };
  for (const [key, port] of Object.entries(wellKnown)) {
    if (protoUpper.includes(key)) return [port];
  }
  return asset.ports[0] ? [String(asset.ports[0].port)] : [];
}

function buildVulnRecordFromTwoHigh(
  asset: DetailDrawerAsset,
  vuln: DetailDrawerVuln,
  originPort: DetailDrawerPort | undefined,
  vulnRecords: VulnerabilityRecord[],
  intelList: VulnIntelRecord[],
  localAttachmentsById?: Record<string, VulnAttachment[]>
): VulnerabilityRecord {
  const targetCve = vuln.cve.trim().toUpperCase();
  const exactRecord = vulnRecords.find(
    (r) => r.assetIp === asset.ip && r.cveId.trim().toUpperCase() === targetCve
  );
  const templateRecord =
    exactRecord ?? vulnRecords.find((r) => r.cveId.trim().toUpperCase() === targetCve);
  const matchedIntel = intelList.find((item) => item.cveId.trim().toUpperCase() === targetCve);

  const matchedPort =
    (vuln.linkedPort ? asset.ports.find((p) => p.port === vuln.linkedPort) : undefined) ??
    originPort;

  const { severity, priority, defaultCvss } = mapVulnLevelToSeverityAndPriority(vuln.severity);
  const deployedRuleAction: DeployedRuleAction | null =
    vuln.ruleAction === 'block'
      ? 'BLOCK'
      : vuln.ruleAction === 'alert'
        ? 'ALERT'
        : null;

  const recordId = exactRecord ? exactRecord.id : `thow-vuln-${asset.id}-${vuln.id}`;
  const mergedAttachments = exactRecord
    ? exactRecord.attachments ?? []
    : localAttachmentsById?.[recordId] ?? [];

  const ports = vuln.linkedPort
    ? [String(vuln.linkedPort)]
    : matchedPort
      ? [String(matchedPort.port)]
      : exactRecord?.ports ?? [];

  const exposure: VulnerabilityRecord['exposure'] = matchedPort?.publicEndpoints?.length
    ? '公网暴露'
    : matchedPort
      ? '边界网关'
      : exactRecord?.exposure ?? '内网核心';

  const assetTimeline = mapAssetLogsToTimeline(asset);
  const timeline =
    assetTimeline.length > 0 ? assetTimeline : exactRecord?.timeline ?? templateRecord?.timeline ?? [];

  const tags = Array.from(
    new Set([
      ...(exactRecord?.tags ?? templateRecord?.tags ?? []),
      ...(vuln.pocId ? [`POC: ${vuln.pocId}`] : []),
    ])
  );

  return {
    id: recordId,
    cveId: vuln.cve,
    cnvdId: exactRecord?.cnvdId ?? templateRecord?.cnvdId,
    cnnvdId: exactRecord?.cnnvdId ?? templateRecord?.cnnvdId,
    title: vuln.title,
    severity,
    cvss: exactRecord?.cvss ?? templateRecord?.cvss ?? defaultCvss,
    cvssVector: exactRecord?.cvssVector ?? templateRecord?.cvssVector ?? '',
    status: mapTwoHighVulnStatus(vuln.status),
    priority,
    assetName: asset.hostname,
    assetIp: asset.ip,
    os: exactRecord?.os ?? 'Linux',
    ports,
    protocol: matchedPort?.protocol || exactRecord?.protocol || asset.protocol,
    vulnType: exactRecord?.vulnType ?? templateRecord?.vulnType,
    tags: tags.length > 0 ? tags : undefined,
    managed: asset.agentInstalled,
    businessUnit: asset.businessUnit,
    exposure,
    owner: asset.owner,
    slaRemainingHours: exactRecord?.slaRemainingHours ?? 24,
    discoveredAt: exactRecord?.discoveredAt ?? asset.discoveredAt,
    fixedAt:
      vuln.status === 'resolved'
        ? vuln.lastVerifyAt ?? exactRecord?.fixedAt ?? '已修复'
        : exactRecord?.fixedAt,
    cwe: exactRecord?.cwe ?? templateRecord?.cwe ?? 'CWE-000',
    affectedPackage: vuln.component || exactRecord?.affectedPackage || asset.component,
    fixedVersion: exactRecord?.fixedVersion ?? templateRecord?.fixedVersion ?? '建议升级至官方安全版本',
    remediationCmd: exactRecord?.remediationCmd ?? templateRecord?.remediationCmd ?? '',
    mitigation: vuln.remediation || exactRecord?.mitigation || matchedIntel?.remediation,
    summary: vuln.description || exactRecord?.summary || matchedIntel?.description || '',
    attachments: mergedAttachments,
    timeline,
    deployedRuleAction,
    ruleId:
      exactRecord?.ruleId ??
      (deployedRuleAction
        ? `KV-SIG-${vuln.cve.replace(/[^0-9A-Za-z]/g, '').slice(-8)}`
        : undefined),
    ruleName:
      exactRecord?.ruleName ??
      matchedIntel?.detectionRule ??
      (deployedRuleAction ? `${vuln.cve} 关键漏洞虚拟补丁检测规则` : undefined),
    ruleEngine: exactRecord?.ruleEngine ?? 'Aegis 流量深度检测 / 虚拟补丁引擎',
    verified: vuln.lastVerifyResult === 'fixed',
    exploitInWild: exactRecord?.exploitInWild ?? (vuln.severity === 'key-vuln'),
    hasPublicPoc: Boolean(vuln.pocId),
    sourceType: exactRecord?.sourceType ?? 'scan',
    sourceLabel: exactRecord?.sourceLabel ?? '两高一弱专项治理 · 资产扫描',
    sourceIntelId: exactRecord?.sourceIntelId ?? matchedIntel?.id,
  };
}

function buildWeakPwdRecordFromTwoHigh(
  asset: DetailDrawerAsset,
  weak: DetailDrawerWeakPwd,
  localAttachmentsById?: Record<string, VulnAttachment[]>
): VulnerabilityRecord {
  const recordId = `thow-weak-${asset.id}-${weak.id}`;
  const protoSlug = weak.protocol.toUpperCase().replace(/[^A-Z0-9]/g, '') || 'AUTH';
  const suffix = weak.id.replace(/[^0-9A-Za-z]/g, '').slice(-4).toUpperCase() || '0001';
  const ports = inferPortForWeakPwd(asset, weak);
  const hasPublicExposure = asset.ports.some(
    (p) => p.status !== 'converged' && (p.publicEndpoints?.length ?? 0) > 0
  );

  return {
    id: recordId,
    cveId: `WEAK-${protoSlug}-${suffix}`,
    title: weak.title,
    severity: 'high',
    cvss: 7.5,
    cvssVector: '',
    status: weak.status === 'resolved' ? 'fixed' : 'unfixed',
    priority: 'high',
    assetName: asset.hostname,
    assetIp: asset.ip,
    os: 'Linux',
    ports,
    protocol: weak.protocol,
    vulnType: '弱口令',
    tags: [weak.protocol, '弱口令治理'],
    managed: asset.agentInstalled,
    businessUnit: asset.businessUnit,
    exposure: hasPublicExposure ? '公网暴露' : '内网核心',
    owner: asset.owner,
    slaRemainingHours: 48,
    discoveredAt: asset.discoveredAt,
    fixedAt: weak.status === 'resolved' ? '已验证关闭' : undefined,
    cwe: 'CWE-521',
    affectedPackage: `${asset.component} · 账号 ${weak.account}`,
    fixedVersion: '强口令策略（≥12位含大小写/数字/符号）',
    remediationCmd: '',
    mitigation: weak.remediation,
    summary: weak.description,
    attachments: localAttachmentsById?.[recordId] ?? [],
    timeline: mapAssetLogsToTimeline(asset),
    deployedRuleAction: null,
    exploitInWild: false,
    hasPublicPoc: false,
    sourceType: 'scan',
    sourceLabel: '弱口令专项巡检',
  };
}

export function TwoHighOneWeakDetailDrawer({
  target,
  asset,
  intelList,
  vulnRecords,
  onClose,
  onSelectTarget,
  copiedIp,
  onCopyIp,
  revealedSecretIds,
  onToggleRevealSecret,
  onDispatchVulnRule,
  onUndoVulnAction,
  onOpenVerifyModal,
  feedbackSubmittedCves,
  onOpenVendorFeedback,
  onOpenMicroSegForSinglePort,
  onCreateRiskTicket,
  onCreateAssetTicket,
  onExportWeakPwd,
  onUndoWeakPwd,
  onNotify,
  localAttachmentsById,
  onAddAttachments,
  onRemoveAttachment,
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

  const isVulnFromPort = Boolean(target?.kind === 'vuln' && target.fromPortId);
  const originPort =
    target?.kind === 'vuln' && target.fromPortId
      ? asset?.ports.find((p) => p.id === target.fromPortId)
      : undefined;

  // 统一适配为 VulnDetailDrawer 使用的 VulnerabilityRecord（覆盖关键漏洞、端口关联漏洞、弱口令）
  const unifiedVulnRecord = useMemo<VulnerabilityRecord | null>(() => {
    if (!target || !asset) return null;
    if (target.kind === 'vuln' && vuln) {
      return buildVulnRecordFromTwoHigh(
        asset,
        vuln,
        originPort,
        vulnRecords,
        intelList,
        localAttachmentsById
      );
    }
    if (target.kind === 'weak-pwd' && weak) {
      return buildWeakPwdRecordFromTwoHigh(asset, weak, localAttachmentsById);
    }
    return null;
  }, [target, asset, vuln, weak, originPort, vulnRecords, intelList, localAttachmentsById]);

  // 1) 关键漏洞 / 端口关联漏洞 / 弱口令：统一复用 VulnDetailDrawer 的顶部、补充区块与底部操作栏
  let unifiedTopBanner: React.ReactNode = undefined;
  let unifiedExtraSection: React.ReactNode = undefined;
  let unifiedCustomFooter: React.ReactNode = undefined;
  let unifiedNoRuleReason: { tag: string; detail: string } | undefined = undefined;

  if (asset && vuln && target?.kind === 'vuln') {
    const ruleType = getVulnRuleLabel(vuln);
    const isResolved = vuln.status === 'resolved';
    const hasPoc = Boolean(vuln.pocId);
    const hasRuleCap = vuln.hasRuleCapability !== false;
    const canDispatchRule = hasPoc && hasRuleCap;
    const isFeedbackSubmitted = feedbackSubmittedCves.has(vuln.cve);
    const matchedPort = vuln.linkedPort
      ? asset.ports.find((p) => p.port === vuln.linkedPort)
      : originPort;

    if (ruleType === '暂无规则') {
      unifiedNoRuleReason = !hasPoc
        ? {
            tag: '暂无可用 POC',
            detail:
              '当前漏洞缺少验证 POC，暂不支持自动下发检测/阻断规则或在线验证，可通过「厂商反馈」提交并在漏洞情报中跟踪补充进度。',
          }
        : !hasRuleCap
        ? {
            tag: '规则库暂无匹配规则',
            detail:
              '当前漏洞已具备 POC，但规则库暂未收录对应的防护规则，可通过「厂商反馈」申请规则补充。',
          }
        : {
            tag: '待下发',
            detail:
              '当前漏洞已具备 POC 与规则库覆盖能力但尚未启用，可直接在下方或列表中下发「阻断」或「告警」规则进行虚拟补丁防护。',
          };
    }

    if (isVulnFromPort && originPort) {
      unifiedTopBanner = (
        <div className="flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={() =>
              onSelectTarget({ kind: 'port', assetId: asset.id, portId: originPort.id })
            }
            className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-600 dark:text-violet-400 hover:text-violet-700 dark:hover:text-violet-300 transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5 shrink-0" />
            <span>
              返回 {asset.ip}:{originPort.port} 端口详情
            </span>
          </button>
          <span className="text-[11px] text-slate-400 dark:text-slate-500">
            端口关联漏洞详情
          </span>
        </div>
      );
    }

    if (vuln.lastVerifyResult || matchedPort) {
      unifiedExtraSection = (
        <div className="space-y-3">
          {vuln.lastVerifyResult && (
            <div
              className={`rounded-xl border px-3.5 py-2.5 text-xs ${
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

          {matchedPort && (
            <section className="rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] px-4 py-3 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500">
                    关联高危端口
                  </span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">
                    {asset.ip}:{matchedPort.port} · {matchedPort.protocol}
                  </span>
                  {(matchedPort.status === 'converged' || Boolean(matchedPort.publicEndpoints?.length)) && (
                    <span
                      className={`text-[11px] font-medium ${
                        matchedPort.status === 'converged'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      ·{' '}
                      {matchedPort.status === 'converged'
                        ? '已收敛'
                        : `互联网暴露（${matchedPort.publicEndpoints?.length ?? 0} 个公网入口）`}
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onSelectTarget({ kind: 'port', assetId: asset.id, portId: matchedPort.id })
                  }
                  className="text-[11.5px] font-medium text-violet-600 dark:text-violet-400 hover:underline underline-offset-2 shrink-0 cursor-pointer"
                >
                  {isVulnFromPort ? '返回端口详情' : '查看端口详情'}
                </button>
              </div>
              {matchedPort.publicEndpoints && matchedPort.publicEndpoints.length > 0 && (
                <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  公网入口：{matchedPort.publicEndpoints.slice(0, 3).join('、')}
                  {matchedPort.publicEndpoints.length > 3
                    ? ` 等 ${matchedPort.publicEndpoints.length} 处`
                    : ''}
                </p>
              )}
            </section>
          )}
        </div>
      );
    }

    unifiedCustomFooter =
      isVulnFromPort && originPort ? (
        <div className="flex items-center justify-between gap-2 w-full">
          <AegisButton
            variant="outline"
            size="table"
            leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
            onClick={() =>
              onSelectTarget({ kind: 'port', assetId: asset.id, portId: originPort.id })
            }
          >
            返回端口详情
          </AegisButton>
          <AegisButton variant="default" size="table" onClick={onClose}>
            关闭
          </AegisButton>
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-between gap-2 w-full">
          <div className="flex flex-wrap gap-2">
            <AegisButton variant="outline" size="table" onClick={() => onCreateAssetTicket(asset.id)}>
              生成整机工单
            </AegisButton>
            {vuln.severity === 'key-vuln' && (
              <AegisButton variant="outline" size="table" onClick={() => onCreateRiskTicket(target)}>
                生成单项工单
              </AegisButton>
            )}
          </div>

          {!isResolved ? (
            <div className="flex flex-wrap items-center justify-end gap-2 ml-auto">
              {canDispatchRule ? (
                <>
                  <AegisButton
                    variant="outline"
                    size="table"
                    leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                    onClick={() => onDispatchVulnRule(asset.id, vuln.id, 'block')}
                  >
                    {ruleType === '阻断' ? '已启用阻断规则' : '下发阻断规则'}
                  </AegisButton>
                  <AegisButton
                    variant="outline"
                    size="table"
                    leftIcon={<BellRing className="w-3.5 h-3.5" />}
                    onClick={() => onDispatchVulnRule(asset.id, vuln.id, 'alert')}
                  >
                    {ruleType === '告警' ? '已启用告警规则' : '下发告警规则'}
                  </AegisButton>
                </>
              ) : (
                <AegisButton
                  variant={hasPoc ? 'outline' : 'primary'}
                  size="table"
                  leftIcon={<MessageSquarePlus className="w-3.5 h-3.5" />}
                  onClick={() => onOpenVendorFeedback(asset.id, vuln.id)}
                >
                  {isFeedbackSubmitted ? '已提交厂商反馈' : '厂商反馈'}
                </AegisButton>
              )}
              {hasPoc ? (
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={() => onOpenVerifyModal(asset.id, vuln.id, 'vuln')}
                >
                  验证
                </AegisButton>
              ) : (
                <span title="暂无可用 POC，暂不支持验证" className="inline-flex cursor-not-allowed">
                  <AegisButton
                    variant="outline"
                    size="table"
                    disabled
                    leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                  >
                    验证
                  </AegisButton>
                </span>
              )}
            </div>
          ) : (
            <div className="flex items-center justify-end gap-2 ml-auto">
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
          )}
        </div>
      );
  } else if (asset && weak && target?.kind === 'weak-pwd') {
    const isResolved = weak.status === 'resolved';
    const isRevealed = Boolean(revealedSecretIds[weak.id]);

    unifiedExtraSection = (
      <section className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03] px-4 py-3.5 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-slate-900 dark:text-white font-display">
            <KeyRound className="w-4 h-4 text-violet-600 dark:text-violet-400" />
            <span>命中弱口令凭证</span>
          </div>
          {isResolved && (
            <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
              已验证关闭
            </span>
          )}
        </div>

        <dl className="grid grid-cols-1 sm:grid-cols-3 gap-x-5 gap-y-2 text-xs pt-2 border-t border-slate-200/75 dark:border-white/[0.07]">
          <div className="min-w-0">
            <dt className="text-[11px] text-slate-400 dark:text-slate-500">认证协议</dt>
            <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white truncate">
              {weak.protocol}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[11px] text-slate-400 dark:text-slate-500">风险账号</dt>
            <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white truncate">
              {weak.account}
            </dd>
          </div>
          <div className="min-w-0">
            <dt className="text-[11px] text-slate-400 dark:text-slate-500">命中口令</dt>
            <dd className="mt-0.5 inline-flex items-center gap-1.5 font-mono text-slate-900 dark:text-white">
              <span>{isRevealed ? weak.rawSecret : weak.maskedSecret}</span>
              <button
                type="button"
                onClick={() => onToggleRevealSecret(weak.id)}
                aria-label={isRevealed ? '隐藏口令明文' : '查看口令明文'}
                className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              >
                {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </dd>
          </div>
        </dl>
      </section>
    );

    unifiedCustomFooter = (
      <div className="flex flex-wrap items-center justify-between gap-2 w-full">
        <div className="flex flex-wrap gap-2">
          <AegisButton variant="outline" size="table" onClick={() => onCreateAssetTicket(asset.id)}>
            生成整机工单
          </AegisButton>
          <AegisButton variant="outline" size="table" onClick={() => onCreateRiskTicket(target)}>
            生成单项工单
          </AegisButton>
        </div>

        {!isResolved ? (
          <div className="flex items-center justify-end gap-2 ml-auto">
            <AegisButton
              variant="outline"
              size="table"
              leftIcon={<FileDown className="w-3.5 h-3.5" />}
              onClick={() => onExportWeakPwd(asset.id, weak.id)}
            >
              导出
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
          <div className="flex items-center justify-end gap-2 ml-auto">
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
        )}
      </div>
    );
  }

  // 2) 高危端口详情抽屉：与攻击面共用同一个 PortDetailDrawer 组件，仅底部操作栏差异化
  const isPortDrawerOpen = Boolean(target?.kind === 'port' && asset && port);
  let unifiedPortData: UnifiedPortDetailData | null = null;
  let portDrawerFooter: React.ReactNode = null;

  if (asset && port && target?.kind === 'port') {
    const portInfo = getPortMeta(port, asset);
    const isConverged = port.status === 'converged';
    const linkedSet = new Set(port.linkedVulnIds);
    const portVulns = sortVulns(asset.vulns.filter((v) => linkedSet.has(v.id)));
    const publicEndpoints = port.publicEndpoints ?? [];

    unifiedPortData = {
      ip: asset.ip,
      port: port.port,
      service: portInfo.service,
      protocol: portInfo.protocol,
      version: portInfo.version,
      hostname: asset.hostname,
      businessUnit: asset.businessUnit,
      owner: asset.owner,
      highRiskPort: true,
      exposed: publicEndpoints.length > 0,
      exposureLabel: port.exposureLabel,
      publicEndpoints,
      agentInstalled: asset.agentInstalled,
      agentVersion: asset.agentVersion,
      isConverged,
      convergenceMethod: port.convergenceMethod,
      whitelistCidrs: port.whitelistCidrs,
      reason: port.reason,
      remediation: port.remediation,
      vulns: portVulns.map((itemVuln) => {
        const vStatus = getVulnStatusLabel(itemVuln.status);
        return {
          id: itemVuln.id,
          cve: itemVuln.cve,
          title: itemVuln.title,
          severity: itemVuln.severity,
          component: itemVuln.component,
          ruleLabel: getVulnRuleLabel(itemVuln),
          statusLabel: vStatus.label,
          statusClassName: vStatus.className,
          description: itemVuln.description,
          remediation: itemVuln.remediation,
        };
      }),
      inboundPeers: port.inboundTrafficPeers.map((peer) => ({
        id: peer.id,
        sourceIp: peer.sourceIp,
        sourceLabel: peer.sourceLabel,
        hits24h: peer.hits24h,
        lastSeen: peer.lastSeen,
      })),
    };

    portDrawerFooter = (
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-2">
          <AegisButton variant="outline" size="table" onClick={() => onCreateAssetTicket(asset.id)}>
            生成整机工单
          </AegisButton>
          <AegisButton variant="outline" size="table" onClick={() => onCreateRiskTicket(target)}>
            生成单项工单
          </AegisButton>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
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
              收敛
            </AegisButton>
          ) : (
            <AegisButton variant="default" size="table" onClick={onClose}>
              关闭
            </AegisButton>
          )}
        </div>
      </div>
    );
  }

  return (
    <>
      {/* 统一漏洞 / 弱口令详情抽屉（与漏洞列表复用同一组件，仅底部操作按场景差异化） */}
      <VulnDetailDrawer
        vuln={unifiedVulnRecord}
        intelList={intelList}
        onClose={onClose}
        onNotify={onNotify}
        onAddAttachments={onAddAttachments}
        onRemoveAttachment={onRemoveAttachment}
        topBanner={unifiedTopBanner}
        extraSection={unifiedExtraSection}
        customFooter={unifiedCustomFooter}
        noRuleReason={unifiedNoRuleReason}
      />

      {/* 统一 IP+端口详情抽屉（与攻击面复用同一 PortDetailDrawer 组件） */}
      <PortDetailDrawer
        open={isPortDrawerOpen}
        data={unifiedPortData}
        onClose={onClose}
        copiedIp={copiedIp}
        onCopyIp={onCopyIp}
        onSelectVuln={
          asset && port
            ? (selectedVuln) =>
                onSelectTarget({
                  kind: 'vuln',
                  assetId: asset.id,
                  vulnId: selectedVuln.id,
                  fromPortId: port.id,
                })
            : undefined
        }
        footer={portDrawerFooter}
      />
    </>
  );
}
