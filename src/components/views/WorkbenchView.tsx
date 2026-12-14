import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity,
  AlertTriangle,
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardPlus,
  Crosshair,
  Clock,
  Copy,
  Cpu,
  Database,
  Eye,
  FileDown,
  Globe,
  KeyRound,
  Layers,
  ListChecks,
  MessageSquarePlus,
  Monitor,
  Play,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Undo2,
  X,
  Square,
  Telescope,
  UserCheck,
  Zap,
} from 'lucide-react';
import type { BaselineAccessRelation } from '../../data/baselineLearning';
import {
  getAccessGraph,
  type AccessAnalyzeGraph,
} from '../../data/assetAccessGraph';
import {
  ATTACK_SURFACE_ROWS,
  AttackSurfaceRow,
  getVulnLinkedRule,
  HIGH_RISK_PORTS,
  HIGH_RISK_VULNS,
  HighRiskPortRow,
  HighRiskVulnRow,
  NEW_ASSETS,
  NEW_SERVICES,
  NewAssetItem,
  NewServiceItem,
  OVERVIEW_STATS,
  POLICY_BLOCK_LOGS,
  PolicyBlockLog,
  WEAK_PASSWORDS,
  WeakPasswordRow,
} from '../../data/workbenchData';
import {
  ExploitAlertRecord,
  getSourceHostAgentMeta,
  ScanRealtimeLog,
  SourceHostAgentMeta,
} from '../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { requestThreatAlertFromBlock } from '../../utils/threatAlertIntent';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { VulnLevel } from '../common/SecurityPrimitives';
import { VulnDetailDrawer, VulnStatusBadge } from './VulnDetailDrawer';
import type { VulnerabilityRecord } from '../../types/aegis';
import {
  AegisButton,
  AegisDrawer,
  AegisPagination,
  AegisSelect,
  AegisSplitButton,
  AegisSwitch,
  AegisTable,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
  type AegisTableColumn,
  type AegisTableRowAction,
} from '../ui';
import type { IngestTarget } from '../../data/assetIngestData';
import { AccessAnalyzeModal } from './workbench/AccessAnalyzeModal';
import { AssetIngestModal } from './workbench/AssetIngestModal';
import { LearningScopeModal } from './workbench/LearningScopeModal';
import {
  MicroSegmentationDrawer,
  type ConvergenceMethod,
  type ConvergenceOutcomeStats,
  type MicroSegTargetAsset,
} from './MicroSegmentationDrawer';
import {
  microSegPolicyKey,
  normalizePolicySource,
  type MicroSegDispatch,
  type MicroSegPolicy,
  type MicroSegPolicyInput,
} from './microSegPolicies';
import {
  buildInitialWorkbenchMicroSegPolicies,
  buildWorkbenchMicroSegTarget,
  resolveWorkbenchConvergeId,
} from '../../utils/workbenchMicroSegHelpers';
import {
  AttackSurfaceDetailDrawer,
  type AttackSurfaceItem,
  buildInitialAttackSurfaceItems,
} from './AttackSurfaceDetailDrawer';
import { PortDetailDrawer, type UnifiedPortDetailData } from './PortDetailDrawer';
import {
  TwoHighOneWeakDetailDrawer,
  type DetailDrawerAsset,
  type DetailDrawerPort,
  type DetailDrawerVuln,
  type TwoHighOneWeakDetailTarget,
} from './TwoHighOneWeakDetailDrawer';
import type { PortTypeOption } from './TwoHighOneWeakListSection';
import { getPortConvergeTarget } from '../../data/assetAccessGraph';
import { SourceEgressAnalyzeModal } from './workbench/SourceEgressAnalyzeModal';
import { VulnRuleDeployModal } from './workbench/VulnRuleDeployModal';
import {
  AgentStatusCell,
  AssetEndpointCell,
  CveCodeCell,
  DiscoveryKindCell,
  ExposureBoundaryCell,
} from './workbench/WorkbenchTableCells';
import { ScanDispositionStatus, useThreatEngine } from '../../context/ThreatEngineContext';
import { useIncident, type CreateAttackSurfacePayload } from '../../context/IncidentContext';
import { resolveIncidentAsset } from '../../data/incidentAssets';
import {
  ExploitAlertDetailDrawer,
  type ExploitAlertGroup,
  ExploitLinkageModal,
} from './threat/ExploitAlertDetailDrawer';
import { ScanAlertDetailDrawer, ScanDispositionModal } from './threat/ScanAlertDetailDrawer';
import { ScanWhitelistDrawer } from './threat/ScanWhitelistDrawer';
import { ScanTaskModals } from './scan-task/ScanTaskModals';
import { DEFAULT_PORT_LIST, formatDateTime, SCAN_CATEGORIES } from './scan-task/scanTaskMeta';

function weakPasswordAdvice(row: WeakPasswordRow): { summary: string; steps: string[] } {
  const steps = [
    `立即停用或重置账号 ${row.account}，禁止继续使用当前口令登录 ${row.service}。`,
    '更换为不少于 16 位、包含大小写字母与数字的随机口令，且不得与历史口令复用。',
    `收紧 ${row.protocol} 访问源，仅保留必要管理网段，并关闭默认账户与匿名登录。`,
    '改密完成后复测该账号，确认弱口令不再命中后再关闭工单。',
  ];
  return { summary: steps[0], steps };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function downloadWeakPasswordNotice(row: WeakPasswordRow) {
  const advice = weakPasswordAdvice(row);
  const issuedAt = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const stamp = `${issuedAt.getFullYear()}-${pad(issuedAt.getMonth() + 1)}-${pad(issuedAt.getDate())} ${pad(issuedAt.getHours())}:${pad(issuedAt.getMinutes())}`;
  const docNo = `WP-${issuedAt.getFullYear()}${pad(issuedAt.getMonth() + 1)}${pad(issuedAt.getDate())}-${row.id.toUpperCase()}`;
  const credential = `${row.account}：${row.maskedSecret}`;
  const steps = advice.steps
    .map(
      (step, index) =>
        `<li><span class="idx">${index + 1}</span><span>${escapeHtml(step)}</span></li>`,
    )
    .join('');
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(docNo)} 弱口令整改通知单</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: #eef2f7;
      color: #0f172a;
      font-family: "PingFang SC", "Noto Sans SC", "Segoe UI", sans-serif;
    }
    .sheet {
      width: 820px;
      margin: 28px auto;
      background: #fff;
      border: 1px solid #e2e8f0;
      border-radius: 18px;
      overflow: hidden;
      box-shadow: 0 18px 40px -24px rgba(15, 23, 42, 0.35);
    }
    .mast {
      padding: 28px 36px 22px;
      background: linear-gradient(135deg, #4c1d95 0%, #6d28d9 58%, #7c3aed 100%);
      color: #fff;
    }
    .eyebrow {
      font-size: 12px;
      letter-spacing: 0.16em;
      text-transform: uppercase;
      opacity: 0.78;
    }
    h1 { margin: 8px 0 0; font-size: 26px; font-weight: 650; letter-spacing: -0.02em; }
    .mast-meta {
      margin-top: 16px;
      display: flex;
      gap: 18px;
      font-size: 12px;
      opacity: 0.9;
    }
    .body { padding: 28px 36px 32px; }
    .title {
      margin: 0 0 18px;
      font-size: 20px;
      line-height: 1.4;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      border: 1px solid #e2e8f0;
      border-radius: 14px;
      overflow: hidden;
    }
    .cell { padding: 14px 16px; border-bottom: 1px solid #e2e8f0; }
    .cell:nth-child(odd) { border-right: 1px solid #e2e8f0; }
    .cell:nth-last-child(-n + 2) { border-bottom: 0; }
    .k { display: block; font-size: 12px; color: #64748b; margin-bottom: 4px; }
    .v { font-size: 15px; font-weight: 600; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; letter-spacing: 0.01em; }
    .advice {
      margin-top: 18px;
      padding: 16px 18px 8px;
      border-radius: 14px;
      background: #f5f3ff;
      border: 1px solid #ddd6fe;
    }
    .advice h2 { margin: 0 0 10px; font-size: 14px; color: #5b21b6; }
    ol { list-style: none; margin: 0; padding: 0; }
    li { display: flex; gap: 10px; align-items: flex-start; margin: 0 0 10px; font-size: 13.5px; line-height: 1.55; }
    .idx {
      flex: 0 0 20px;
      height: 20px;
      border-radius: 999px;
      background: #6d28d9;
      color: #fff;
      font-size: 11px;
      font-weight: 700;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .sign {
      margin-top: 22px;
      display: grid;
      grid-template-columns: 1fr 1fr 1fr;
      gap: 12px;
    }
    .sign div {
      min-height: 72px;
      border: 1px dashed #cbd5e1;
      border-radius: 12px;
      padding: 10px 12px;
      font-size: 12px;
      color: #64748b;
    }
    footer {
      margin-top: 18px;
      font-size: 11px;
      color: #94a3b8;
      line-height: 1.6;
    }
    @media print {
      body { background: #fff; }
      .sheet { margin: 0; width: auto; border: 0; box-shadow: none; border-radius: 0; }
    }
  </style>
</head>
<body>
  <article class="sheet">
    <header class="mast">
      <div class="eyebrow">AegisXDR · Weak Credential Notice</div>
      <h1>弱口令整改通知单</h1>
      <div class="mast-meta">
        <span>单据 ${escapeHtml(docNo)}</span>
        <span>出具 ${escapeHtml(stamp)}</span>
        <span>负责人 ${escapeHtml(row.owner)}</span>
      </div>
    </header>
    <div class="body">
      <h2 class="title">${escapeHtml(row.title)}</h2>
      <div class="grid">
        <div class="cell"><span class="k">风险名称</span><span class="v">${escapeHtml(row.title)}</span></div>
        <div class="cell"><span class="k">IP</span><span class="v mono">${escapeHtml(row.assetIp)}</span></div>
        <div class="cell"><span class="k">账号：密码</span><span class="v mono">${escapeHtml(credential)}</span></div>
        <div class="cell"><span class="k">负责人</span><span class="v">${escapeHtml(row.owner)}</span></div>
        <div class="cell"><span class="k">主机 / 服务</span><span class="v">${escapeHtml(row.hostname)} · ${escapeHtml(row.service)}</span></div>
        <div class="cell"><span class="k">协议</span><span class="v">${escapeHtml(row.protocol)}</span></div>
      </div>
      <section class="advice">
        <h2>修复建议</h2>
        <ol>${steps}</ol>
      </section>
      <div class="sign">
        <div>责任人签收<br />${escapeHtml(row.owner)}</div>
        <div>整改时限<br />出具后 3 个工作日</div>
        <div>复核结论<br />改密后复测</div>
      </div>
      <footer>
        口令已脱敏展示，完整凭证仅在受控环境核验。本单由工作台弱口令列表导出，请勿通过即时通讯明文转发。
      </footer>
    </div>
  </article>
</body>
</html>`;
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${docNo}-弱口令整改通知单.html`;
  link.click();
  URL.revokeObjectURL(url);
}

type QueueId =
  | 'threat-alerts'
  | 'policy-blocks'
  | 'new-discovery'
  | 'high-risk-vulns'
  | 'high-risk-ports'
  | 'weak-passwords'
  | 'attack-surface';

type DiscoveryEntry =
  | { kind: 'asset'; id: string; raw: NewAssetItem; searchText: string }
  | { kind: 'service'; id: string; raw: NewServiceItem; searchText: string }
  | { kind: 'relation'; id: string; raw: BaselineAccessRelation; searchText: string };

type RiskTierFilter = 'all' | 'high-tier' | 'mid-tier' | 'low-tier';

interface SpotlightSpecRow {
  label: string;
  value: string;
  subValue?: string;
  mono?: boolean;
  toneClass?: string;
  icon?: React.ReactNode;
}

interface SpotlightAction {
  label: string;
  icon?: React.ReactNode;
  disabled?: boolean;
  variant?: 'primary' | 'default' | 'ghost' | 'outline' | 'subtle' | 'danger';
  className?: string;
  onClick: (event?: React.MouseEvent<HTMLButtonElement>) => void;
}

interface SpotlightModel {
  id: string;
  kicker: string;
  title: string;
  titleMuted?: boolean;
  summary: string;
  severityNode: React.ReactNode;
  statusBadge?: React.ReactNode;
  noticeBanner?: React.ReactNode;
  actionsOrder?: 'primary-first' | 'secondary-first';
  specs: SpotlightSpecRow[];
  adviceTitle?: string;
  adviceSteps: [string, string, string];
  primaryAction?: SpotlightAction;
  secondaryAction?: SpotlightAction;
  /** 覆盖默认主/次按钮，按给定顺序渲染（关键漏洞与两高一弱操作对齐） */
  footerActions?: SpotlightAction[];
}

function getInitialTablePageSize(): number {
  if (typeof window !== 'undefined' && window.innerHeight >= 980) {
    return 6;
  }
  return 4;
}

function parseDateTimeSafe(dateStr: string): number {
  const normalized = dateStr.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? Date.now() : ts;
}

function calcDaysSince(dateStr: string): number {
  const diffMs = Math.max(0, Date.now() - parseDateTimeSafe(dateStr));
  return Math.floor(diffMs / 86_400_000);
}

const OVERVIEW_SHELL =
  'relative overflow-hidden rounded-2xl bg-white/88 dark:bg-[#151C2C]/90 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_6px_24px_-12px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_12px_28px_-12px_rgba(0,0,0,0.55)]';

const FOCUS_TODO_SHELL =
  'relative overflow-hidden rounded-2xl bg-gradient-to-br from-white via-white to-violet-50/35 dark:from-[#161F33] dark:via-[#151C2C] dark:to-[#181E34] backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04),0_12px_32px_-16px_rgba(15,23,42,0.1)] dark:shadow-[0_14px_34px_-16px_rgba(0,0,0,0.58)]';

const VIZ_CARD_SHELL =
  'relative overflow-hidden rounded-2xl bg-gradient-to-b from-white via-white to-slate-50/65 dark:from-[#161F33] dark:via-[#151C2C] dark:to-[#121827] backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04),0_10px_28px_-16px_rgba(15,23,42,0.09)] dark:shadow-[0_12px_30px_-16px_rgba(0,0,0,0.54)]';

const QUEUE_PANEL_SHELL =
  'relative overflow-hidden rounded-2xl bg-white/86 dark:bg-[#141A26]/88 backdrop-blur-xl border border-slate-200/80 dark:border-white/[0.08] shadow-[0_4px_18px_-8px_rgba(15,23,42,0.06)] dark:shadow-none';

type ThreatStatusTone = 'pending' | 'done' | 'ignored';

interface WorkbenchThreatAlertRow {
  id: string;
  kind: 'exploit' | 'scan';
  name: string;
  subMeta: string;
  hitCount: number;
  latestTime: string;
  srcIp: string;
  srcPort: number;
  srcMeta: SourceHostAgentMeta;
  primaryDst: string;
  dstSubtext: string;
  dstSearchText: string;
  ruleAction: 'BLOCK' | 'ALERT' | 'PASS';
  actionText: string;
  blockResult: string;
  statusLabel: string;
  statusTone: ThreatStatusTone;
  exploitGroupKey?: string;
  exploitAlertIds?: string[];
  latestExploitAlert?: ExploitAlertRecord;
  scanSrcIp?: string;
}

const THREAT_ACTION_CN: Record<'BLOCK' | 'ALERT' | 'PASS', string> = {
  BLOCK: '拒绝',
  ALERT: '告警',
  PASS: '允许',
};

function deriveWorkbenchExploitStatus(
  records: ExploitAlertRecord[],
  hasConvergedPort: boolean,
): { label: string; tone: ThreatStatusTone } {
  const banned = records.some((r) => r.banned);
  const isolated = records.some((r) => r.isolated);
  if (banned && isolated) {
    return { label: hasConvergedPort ? '已封禁 / 已收敛' : '已封禁 / 已隔离', tone: 'done' };
  }
  if (banned && hasConvergedPort) return { label: '已封禁 / 已收敛', tone: 'done' };
  if (banned) return { label: '已封禁', tone: 'done' };
  if (hasConvergedPort) return { label: '已收敛', tone: 'done' };
  if (isolated) return { label: '已隔离', tone: 'done' };
  if (records.some((r) => r.status === 'pending')) return { label: '未处置', tone: 'pending' };
  if (records.some((r) => r.status === 'handled')) return { label: '已处置', tone: 'done' };
  return { label: '已忽略', tone: 'ignored' };
}

function deriveWorkbenchScanStatus(status: ScanDispositionStatus): {
  label: string;
  tone: ThreatStatusTone;
} {
  if (status === 'banned') return { label: '已封禁', tone: 'done' };
  if (status === 'whitelisted') return { label: '已加白', tone: 'done' };
  if (status === 'pending') return { label: '未处置', tone: 'pending' };
  return { label: '已忽略', tone: 'ignored' };
}

const RISK_FILTER_OPTIONS = [
  { value: 'all', label: '全部优先级' },
  { value: 'high-tier', label: '关键 / 极高' },
  { value: 'mid-tier', label: '高危 / 重要' },
  { value: 'low-tier', label: '常规 / 其他' },
];

const THREAT_FILTER_OPTIONS = [
  { value: 'all', label: '全部分类' },
  { value: 'high-tier', label: '漏洞利用' },
  { value: 'mid-tier', label: '扫描探测' },
];

const QUEUE_MODULE_LINK: Partial<
  Record<QueueId, { label: string; primary: PrimaryMenuId; secondary: SecondaryMenuId }>
> = {
  'threat-alerts': {
    label: '进入威胁告警',
    primary: 'risk-governance',
    secondary: 'alert-logs',
  },
  'policy-blocks': {
    label: '进入阻断日志',
    primary: 'risk-governance',
    secondary: 'block-logs',
  },
  'high-risk-vulns': {
    label: '进入两高一弱',
    primary: 'risk-governance',
    secondary: 'two-high-one-weak',
  },
  'high-risk-ports': {
    label: '进入两高一弱',
    primary: 'risk-governance',
    secondary: 'two-high-one-weak',
  },
  'weak-passwords': {
    label: '进入两高一弱',
    primary: 'risk-governance',
    secondary: 'two-high-one-weak',
  },
  'attack-surface': {
    label: '进入攻击面',
    primary: 'risk-governance',
    secondary: 'attack-surface',
  },
};

function submitAttackSurfaceTicket(
  row: AttackSurfaceRow,
  createAttackSurfaceIncident: (payload: CreateAttackSurfacePayload) => {
    ticket: { id: string };
    isNew: boolean;
  },
) {
  const asset = resolveIncidentAsset(row.ip);
  return createAttackSurfaceIncident({
    assetIp: row.ip,
    hostname: asset?.hostname || row.hostname,
    businessUnit: asset?.businessUnit || '攻击面治理',
    owner: asset?.owner || row.owner,
    sourceModule: '攻击面',
    priority: row.keyVulnCount > 0 || row.exposed ? 'critical' : 'high',
    port: {
      id: row.id,
      port: row.port,
      protocol: row.protocol,
      service: row.service,
      portType: row.highRiskPort ? '高危端口' : '常规端口',
      exposureLabel: row.exposed ? '公网暴露' : row.exposureLabel,
      liveness: 'unknown',
      linkedVulnCves: [],
      reason: `${row.service} ${row.ip}:${row.port}，漏洞 ${row.vulnCount}，关键 ${row.keyVulnCount}，弱口令 ${row.weakPasswordCount}`,
      remediation: '核查暴露必要性，收敛访问源，并处理关联漏洞与弱口令。',
      status: 'open',
    },
  });
}

const WORKBENCH_PORT_TYPES = new Set<PortTypeOption>([
  '缓存中间件',
  '数据库',
  '远程管理',
  '容器编排',
  'Web服务',
]);

function asWorkbenchPortType(value?: string): PortTypeOption {
  return value && WORKBENCH_PORT_TYPES.has(value as PortTypeOption)
    ? (value as PortTypeOption)
    : 'Web服务';
}

function toWorkbenchDrawerVuln(row: HighRiskVulnRow): DetailDrawerVuln {
  const ruleAction =
    row.ruleAction === '阻断' ? 'block' : row.ruleAction === '告警' ? 'alert' : undefined;
  return {
    id: row.id,
    cve: row.cve?.trim() || '未编号',
    title: row.title?.trim() || '未命名漏洞',
    severity: row.level,
    component: row.component,
    linkedPort: row.assetPort,
    description: `${row.assetName} ${row.assetIp}:${row.assetPort} 存在${row.title?.trim() || row.cve || '未命名漏洞'}，影响组件 ${row.component}。`,
    remediation: '评估影响范围，优先下发虚拟补丁，并推动版本升级后复测。',
    pocId: row.hasExp ? `POC-${(row.cve || row.id).replace(/[^0-9A-Za-z]/g, '')}` : undefined,
    hasRuleCapability: Boolean(getVulnLinkedRule(row.linkedRuleId)),
    ruleAction,
    ruleType: row.ruleAction,
    lifecycleState: row.lifecycleState,
    status:
      row.status === '已修复' ? 'resolved' : row.status === '已忽略' ? 'ignored' : 'open',
  };
}

function buildWorkbenchKeyVulnAsset(
  anchor: HighRiskVulnRow,
  catalog: HighRiskVulnRow[],
): DetailDrawerAsset {
  const related = catalog.filter((item) => item.assetIp === anchor.assetIp);
  const vulns = (related.some((item) => item.id === anchor.id) ? related : [anchor, ...related]).map(
    (item) => toWorkbenchDrawerVuln(item.id === anchor.id ? anchor : item),
  );
  const portRows = HIGH_RISK_PORTS.filter((port) => port.ip === anchor.assetIp);
  const ports: DetailDrawerPort[] = (
    portRows.some((port) => port.port === anchor.assetPort)
      ? portRows
      : [
          {
            id: `wb-port-${anchor.assetIp}-${anchor.assetPort}`,
            ip: anchor.assetIp,
            hostname: anchor.assetName,
            port: anchor.assetPort,
            protocol: 'TCP' as const,
            service: anchor.component,
            version: '—',
            portType: 'Web服务',
            exposure: anchor.exposure === '公网暴露' ? ('公网暴露' as const) : ('内网可达' as const),
            agentInstalled: false,
            linkedVulns: 1,
            businessUnit: anchor.businessUnit,
            owner: anchor.owner,
            reason: `${anchor.assetIp}:${anchor.assetPort} 暴露 ${anchor.component}`,
            status: '暴露中' as const,
          },
          ...portRows,
        ]
  ).map((port) => ({
    id: port.id,
    port: port.port,
    service: port.service,
    protocol: port.protocol,
    version: port.version,
    portType: asWorkbenchPortType(port.portType),
    exposureLabel: port.exposure === '公网暴露' ? '公网直连' : '边缘暴露',
    publicEndpoints: port.exposure === '公网暴露' ? [`${port.ip}:${port.port}`] : [],
    reason: port.reason,
    remediation: '核查端口必要性，收敛访问源，并处理关联漏洞。',
    linkedVulnIds: vulns.filter((vuln) => vuln.linkedPort === port.port).map((vuln) => vuln.id),
    inboundTrafficPeers: [],
    status: port.status === '已收敛' ? 'converged' : 'exposed',
  }));

  return {
    id: `wb-asset-${anchor.assetIp}`,
    ip: anchor.assetIp,
    hostname: anchor.assetName,
    businessUnit: anchor.businessUnit,
    component: anchor.component,
    protocol: ports[0]?.protocol || 'TCP',
    owner: anchor.owner,
    discoveredAt: anchor.firstSeen,
    agentInstalled: portRows.some((port) => port.agentInstalled),
    ports,
    vulns,
    weakPasswords: WEAK_PASSWORDS.filter((weak) => weak.assetIp === anchor.assetIp).map((weak) => ({
      id: weak.id,
      title: weak.title,
      protocol: weak.protocol,
      account: weak.account,
      maskedSecret: weak.maskedSecret,
      rawSecret: weak.maskedSecret,
      description: `${weak.service} 账号 ${weak.account} 存在${weak.strength}口令`,
      remediation: '立即修改为强口令，并限制该服务的访问来源。',
      notified: weak.notified,
      status: weak.status === '已整改' ? 'resolved' : 'open',
    })),
    logs: [],
  };
}

function buildWorkbenchWeakRecord(row: WeakPasswordRow): VulnerabilityRecord {
  const advice = weakPasswordAdvice(row);
  const protoSlug = row.protocol.toUpperCase().replace(/[^A-Z0-9]/g, '') || 'AUTH';
  const suffix = row.id.replace(/[^0-9A-Za-z]/g, '').slice(-4).toUpperCase() || '0001';
  return {
    id: `wb-weak-${row.id}`,
    cveId: `WEAK-${protoSlug}-${suffix}`,
    title: row.title,
    severity: 'high',
    cvss: 7.5,
    cvssVector: '',
    status: 'unfixed',
    priority: row.strength === '极弱' ? 'urgent' : 'high',
    assetName: row.hostname,
    assetIp: row.assetIp,
    os: 'Linux',
    ports: [],
    protocol: row.protocol,
    vulnType: '弱口令',
    tags: [row.protocol, '弱口令治理'],
    managed: false,
    businessUnit: row.businessUnit,
    exposure: '内网核心',
    owner: row.owner,
    slaRemainingHours: 48,
    discoveredAt: row.lastProbe,
    cwe: 'CWE-521',
    affectedPackage: `${row.service} · 账号 ${row.account}`,
    fixedVersion: '强口令策略（≥12位含大小写/数字/符号）',
    remediationCmd: '',
    mitigation: advice.steps.join(''),
    summary: advice.summary,
    attachments: [],
    timeline: [],
    deployedRuleAction: null,
    exploitInWild: false,
    hasPublicPoc: false,
    sourceType: 'scan',
    sourceLabel: '弱口令专项巡检',
  };
}

function buildWorkbenchPortDetail(
  row: HighRiskPortRow,
  converged: boolean,
): UnifiedPortDetailData {
  const target = getPortConvergeTarget(resolveWorkbenchConvergeId(row));
  const exposed = row.exposure === '公网暴露';
  const vulns = HIGH_RISK_VULNS.filter(
    (vuln) => vuln.assetIp === row.ip && vuln.assetPort === row.port,
  ).map((vuln) => {
    const statusLabel =
      vuln.status === '已修复' ? '已修复' : vuln.status === '已忽略' ? '已忽略' : '未修复';
    return {
      id: vuln.id,
      cve: vuln.cve?.trim() || '未编号',
      title: vuln.title?.trim() || '未命名漏洞',
      severity: vuln.level,
      component: vuln.component,
      ruleLabel: vuln.ruleAction,
      statusLabel,
      statusClassName:
        statusLabel === '已修复'
          ? 'text-emerald-600 dark:text-emerald-400'
          : statusLabel === '已忽略'
            ? 'text-slate-500 dark:text-slate-400'
            : 'text-rose-600 dark:text-rose-400',
      description: `${row.hostname} ${row.ip}:${row.port} · ${vuln.component}`,
      remediation: '评估影响范围，优先收敛端口暴露面，并推动版本升级后复测。',
    };
  });
  const weakPasswords = WEAK_PASSWORDS.filter((weak) => weak.assetIp === row.ip).map((weak) => ({
    id: weak.id,
    title: weak.title,
    protocol: weak.protocol,
    account: weak.account,
    maskedSecret: weak.maskedSecret,
    rawSecret: weak.maskedSecret,
    description: `${weak.service} 账号 ${weak.account} 存在${weak.strength}口令`,
    remediation: '立即修改为强口令，并限制该服务的访问来源。',
    status: weak.status === '已整改' ? ('resolved' as const) : ('open' as const),
  }));

  return {
    ip: row.ip,
    port: row.port,
    service: row.service,
    protocol: row.protocol,
    version: row.version,
    hostname: row.hostname,
    businessUnit: row.businessUnit,
    owner: row.owner,
    highRiskPort: true,
    exposed,
    exposureLabel: exposed ? '公网暴露' : row.exposure,
    publicEndpoints: exposed ? [`${row.ip}:${row.port}`] : [],
    agentInstalled: row.agentInstalled,
    agentVersion: target?.agentVersion,
    isConverged: converged,
    convergenceMethod: row.agentInstalled ? 'agent-microseg' : 'bypass-policy',
    reason: row.reason,
    remediation: '核查端口必要性，收敛访问源，并处理关联漏洞。',
    vulns,
    weakPasswords,
    inboundPeers: (target?.visitors ?? []).map((visitor, index) => ({
      id: `${row.id}-peer-${index}`,
      sourceIp: visitor.ip,
      sourceLabel: visitor.host || '访问源',
      hits24h: 0,
      lastSeen: visitor.lastSeen?.slice(5, 16) || '—',
    })),
  };
}

export function WorkbenchView({
  onNavigate,
}: {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
} = {}) {
  const {
    setScanTasks,
    learningPhase,
    assetSubnets,
    publicAccessSources,
    maxPublicAccessSources,
    baselineRelations,
    startLearning,
    confirmBaselineRelation,
  } = useRiskDiscovery();
  const {
    exploitAlerts,
    scanLogs,
    convergedPorts,
    getIpScanStatus,
    addWhitelistIp,
    whitelist,
    submitVendorFeedback,
  } = useThreatEngine();
  const { createSingleRiskIncident, createOrUpdateIpIncident, createAttackSurfaceIncident, setSelectedTicketId } = useIncident();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const [activeQueue, setActiveQueue] = useState<QueueId>('threat-alerts');
  const [queueSearch, setQueueSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskTierFilter>('all');
  const [quickFilterOnly, setQuickFilterOnly] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);
  const [tablePageSize] = useState<number>(getInitialTablePageSize);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [copiedBlockIpKey, setCopiedBlockIpKey] = useState<string | null>(null);

  const [handledWeak, setHandledWeak] = useState<string[]>([]);
  const [weakDetailRow, setWeakDetailRow] = useState<WeakPasswordRow | null>(null);
  const [keyVulnDetail, setKeyVulnDetail] = useState<TwoHighOneWeakDetailTarget | null>(null);
  const [weakVerify, setWeakVerify] = useState<{
    id: string;
    result: 'pending' | 'exists' | 'not-exists';
  } | null>(null);
  const [deployedVulnRules, setDeployedVulnRules] = useState<
    Record<string, 'alert' | 'reject' | 'none'>
  >({});
  const [verifiedFixedVulnIds, setVerifiedFixedVulnIds] = useState<string[]>([]);
  const [feedbackSubmittedVulnIds, setFeedbackSubmittedVulnIds] = useState<string[]>([]);
  const [vulnRulePicker, setVulnRulePicker] = useState<{
    vulnId: string;
    top: number;
    left: number;
    placement: 'top' | 'bottom';
  } | null>(null);
  const [vulnVerify, setVulnVerify] = useState<{
    vulnId: string;
    result: 'pending' | 'exists' | 'not-exists';
  } | null>(null);
  const [vendorFeedback, setVendorFeedback] = useState<{
    vulnId: string;
    description: string;
  } | null>(null);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  // 实时阻断状态 & 详情抽屉
  const [blockEnabled, setBlockEnabled] = useState(true);
  const [hiddenBlockIds, setHiddenBlockIds] = useState<string[]>([]);
  const [liveBlockDrawerOpen, setLiveBlockDrawerOpen] = useState(false);
  const [liveBlockSearch, setLiveBlockSearch] = useState('');

  // 最近扫描时间
  const [lastScanAt, setLastScanAt] = useState<string>(() =>
    formatDateTime(new Date(Date.now() - 12 * 86_400_000)).slice(0, 16),
  );
  const daysSinceLastScan = useMemo(() => calcDaysSince(lastScanAt), [lastScanAt]);
  const isScanOverdue = daysSinceLastScan > 10;

  // 业务弹窗状态
  const [analyzeGraph, setAnalyzeGraph] = useState<AccessAnalyzeGraph | null>(null);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [convergeTargetId, setConvergeTargetId] = useState<string | null>(null);
  const [portDetailRow, setPortDetailRow] = useState<HighRiskPortRow | null>(null);
  const [surfaceDetail, setSurfaceDetail] = useState<AttackSurfaceItem | null>(null);
  const attackSurfaceCatalog = useMemo(() => buildInitialAttackSurfaceItems(), []);
  const [copiedPortIp, setCopiedPortIp] = useState<string | null>(null);
  const [convergeOpen, setConvergeOpen] = useState(false);
  const [simulatedAgentIds, setSimulatedAgentIds] = useState<string[]>([]);
  const [convergedTargetIds, setConvergedTargetIds] = useState<string[]>([]);
  const [microSegPolicies, setMicroSegPolicies] = useState<MicroSegPolicy[]>(
    buildInitialWorkbenchMicroSegPolicies,
  );
  const microSegPoliciesRef = useRef<MicroSegPolicy[]>(microSegPolicies);
  const [sourceEgressRow, setSourceEgressRow] = useState<PolicyBlockLog | null>(null);
  const [ingestTarget, setIngestTarget] = useState<IngestTarget | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ruleDeployVuln, setRuleDeployVuln] = useState<HighRiskVulnRow | null>(null);
  const [ruleDeployOpen, setRuleDeployOpen] = useState(false);
  const [learningModalOpen, setLearningModalOpen] = useState(false);
  const [learningConfirmEnd, setLearningConfirmEnd] = useState(false);
  // 威胁告警详情抽屉 & 联动处置弹窗状态
  const [inspectExploitGroupKey, setInspectExploitGroupKey] = useState<string | null>(null);
  const [inspectScanSrcIp, setInspectScanSrcIp] = useState<string | null>(null);
  const [linkageTarget, setLinkageTarget] = useState<{
    alertId: string;
    alertIds: string[];
  } | null>(null);
  const [scanDispositionSrcIp, setScanDispositionSrcIp] = useState<string | null>(null);
  const [whitelistDrawerOpen, setWhitelistDrawerOpen] = useState(false);

  const openLearningModal = (confirmEnd = false) => {
    setLearningConfirmEnd(confirmEnd);
    setLearningModalOpen(true);
  };

  useEffect(() => {
    if (learningPhase !== 'ended' && activeQueue === 'new-discovery') {
      setActiveQueue('threat-alerts');
      setFocusId(null);
      setCurrentPage(1);
    }
  }, [learningPhase, activeQueue]);

  const [scanCreateOpen, setScanCreateOpen] = useState(false);
  const [createTaskType, setCreateTaskType] = useState<ScanTabType>('vuln');
  const [newTaskName, setNewTaskName] = useState('');
  const [newTaskTarget, setNewTaskTarget] = useState('10.60.66.0/24');
  const [newTaskPorts, setNewTaskPorts] = useState('1002');
  const [newTaskMode, setNewTaskMode] = useState<ScanScheduleMode>('manual');

  const createCategory = useMemo(
    () => SCAN_CATEGORIES.find((c) => c.id === createTaskType) ?? SCAN_CATEGORIES[1],
    [createTaskType],
  );

  const applyCreateTypeDefaults = (tab: ScanTabType) => {
    const cat = SCAN_CATEGORIES.find((c) => c.id === tab) ?? SCAN_CATEGORIES[0];
    const nowStr = formatDateTime();
    setNewTaskName(
      tab === 'asset'
        ? `资产扫描 - ${nowStr}`
        : tab === 'vuln'
          ? `漏洞扫描-${nowStr.replace(' ', '-')}`
          : `${cat.label}-${nowStr.replace(' ', '-')}`,
    );
    setNewTaskPorts(tab === 'vuln' ? '1002' : '1010');
  };

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, variant: description ? 'aurora-pill-detail' : 'aurora-pill', tone, title, description },
    ]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 3200);
  };

  const simulatedAgentSet = useMemo(() => new Set(simulatedAgentIds), [simulatedAgentIds]);
  const convergedTargetSet = useMemo(() => new Set(convergedTargetIds), [convergedTargetIds]);

  const microSegTargets = useMemo<MicroSegTargetAsset[]>(() => {
    if (!convergeOpen || !convergeTargetId) return [];
    const target = buildWorkbenchMicroSegTarget(
      convergeTargetId,
      simulatedAgentSet,
      convergedTargetSet,
    );
    return target ? [target] : [];
  }, [convergeOpen, convergeTargetId, simulatedAgentSet, convergedTargetSet]);

  const scopedMicroSegPolicies = useMemo(() => {
    const idSet = new Set(microSegTargets.map((t) => t.assetId));
    return microSegPolicies.filter((policy) => idSet.has(policy.assetId));
  }, [microSegTargets, microSegPolicies]);

  const openAnalyze = (kind: 'asset' | 'service', id: string, fallbackName: string) => {
    const graph = getAccessGraph(kind, id);
    if (!graph) {
      pushToast('warning', '暂无分析数据', fallbackName);
      return;
    }
    setAnalyzeGraph(graph);
    setAnalyzeOpen(true);
  };

  const openConverge = (
    input: string | { id: string; ip: string; port: number },
    fallbackName: string,
  ) => {
    const convergeId = resolveWorkbenchConvergeId(input);
    const target = buildWorkbenchMicroSegTarget(
      convergeId,
      simulatedAgentSet,
      convergedTargetSet,
    );
    if (!target) {
      pushToast('warning', '暂无收敛分析数据', fallbackName);
      return;
    }
    setConvergeTargetId(convergeId);
    setConvergeOpen(true);
  };

  const copyPortDetailIp = (ip: string) => {
    void navigator.clipboard?.writeText(ip);
    setCopiedPortIp(ip);
    window.setTimeout(() => setCopiedPortIp((prev) => (prev === ip ? null : prev)), 1600);
  };

  const isPortConverged = (row: { id: string; ip: string; port: number }) =>
    convergedTargetSet.has(resolveWorkbenchConvergeId(row));

  const openSurfaceDetail = (row: AttackSurfaceRow) => {
    const found =
      attackSurfaceCatalog.find((item) => item.id === row.id) ??
      attackSurfaceCatalog.find((item) => item.ip === row.ip && item.port === row.port);
    if (!found) {
      pushToast('warning', '暂无端口详情', `${row.ip}:${row.port}`);
      return;
    }
    const convergeId = resolveWorkbenchConvergeId(row);
    const converged = convergedTargetSet.has(convergeId);
    const agentOnline = simulatedAgentSet.has(convergeId) || row.agentStatus === '在线';
    setSurfaceDetail({
      ...found,
      status: converged ? 'converged' : 'pending',
      convergenceMethod: converged
        ? agentOnline
          ? 'agent-microseg'
          : 'bypass-policy'
        : found.convergenceMethod,
      agentStatus: agentOnline ? '在线' : row.agentStatus === '离线' ? '离线' : found.agentStatus,
    });
  };

  const openWeakVerify = (row: WeakPasswordRow) => {
    setWeakVerify({ id: row.id, result: 'pending' });
  };

  const applyWeakVerify = (row: WeakPasswordRow, outcome: 'fixed' | 'still-exists') => {
    if (outcome === 'fixed') {
      setHandledWeak((prev) => (prev.includes(row.id) ? prev : [...prev, row.id]));
      setWeakDetailRow((current) => (current?.id === row.id ? null : current));
      setWeakVerify({ id: row.id, result: 'not-exists' });
      pushToast(
        'success',
        '不存在弱口令',
        `${row.assetIp} · ${row.account} 已验证关闭弱口令风险。`,
      );
      return;
    }
    setWeakVerify({ id: row.id, result: 'exists' });
    pushToast(
      'warning',
      '存在弱口令',
      `${row.assetIp} · ${row.account} 仍有弱口令风险，继续保留在待治理列表中。`,
    );
  };

  const handleSimulateInstallAgent = (assetIds: string[]) => {
    setSimulatedAgentIds((prev) => Array.from(new Set([...prev, ...assetIds])));
    pushToast(
      'success',
      '检测到 Agent 已上线',
      '已自动为您切换为推荐的「Agent 微隔离收敛」执行方案。',
    );
  };

  const issueMicroSegPoliciesBatch = (
    inputs: MicroSegPolicyInput[],
    method: ConvergenceMethod,
  ) => {
    const next = new Map(microSegPoliciesRef.current.map((p) => [p.id, p]));
    let issued = 0;
    for (const input of inputs) {
      const sourceIp = normalizePolicySource(input.sourceIp);
      if (!sourceIp) continue;
      const policy = { ...input, sourceIp };
      const id = `${method}:${microSegPolicyKey(policy)}`;
      if (next.has(id)) continue;
      next.set(id, { ...policy, id, method });
      issued += 1;
    }
    if (issued > 0) {
      microSegPoliciesRef.current = Array.from(next.values());
      setMicroSegPolicies(microSegPoliciesRef.current);
    }
    return issued;
  };

  const handleIssueMicroSegPolicies = (inputs: MicroSegPolicyInput[]) => {
    const agentInputs: MicroSegPolicyInput[] = [];
    const bypassInputs: MicroSegPolicyInput[] = [];
    for (const input of inputs) {
      const target = microSegTargets.find((t) => t.assetId === input.assetId);
      const port = target?.ports.find((p) => p.id === input.portId);
      if (!target || !port || port.port !== input.destinationPort || port.protocol !== input.protocol) {
        continue;
      }
      (target.agentInstalled ? agentInputs : bypassInputs).push(input);
    }
    return (
      issueMicroSegPoliciesBatch(agentInputs, 'agent-microseg') +
      issueMicroSegPoliciesBatch(bypassInputs, 'bypass-policy')
    );
  };

  const handleDeleteMicroSegPolicy = (id: string) => {
    const policy = microSegPoliciesRef.current.find((rule) => rule.id === id);
    if (
      !policy ||
      (policy.action === 'deny' && (policy.sourceIp === 'all' || policy.sourceIp === '0.0.0.0/0'))
    ) {
      return;
    }
    const next = microSegPoliciesRef.current.filter((rule) => rule.id !== id);
    microSegPoliciesRef.current = next;
    setMicroSegPolicies(next);
  };

  const handleExecuteMicroSegConvergence = (
    payload: MicroSegDispatch,
  ): ConvergenceOutcomeStats => {
    let riskScoreBefore = 0;
    let riskScoreAfter = 0;
    let convergedPortsCount = 0;
    const convergedPortLabels: string[] = [];
    const convergedVulnUnique = new Map<string, VulnLevel>();
    const issuedPolicies: MicroSegPolicyInput[] = [];
    const syncedScopeKeys = new Set<string>();
    const newlyConvergedAssetIds: string[] = [];
    const approvedPolicies = new Set(payload.policies.map(microSegPolicyKey));

    for (const target of microSegTargets) {
      if (payload.method === 'agent-microseg' && !target.agentInstalled) {
        riskScoreBefore += target.currentRiskScore;
        riskScoreAfter += target.currentRiskScore;
        continue;
      }
      riskScoreBefore += target.currentRiskScore;
      let targetChanged = false;
      let targetVulnsConverged = 0;

      for (const port of target.ports) {
        if (!port.convergenceEligible && !Object.prototype.hasOwnProperty.call(payload.selectedPeerIdsByPort, port.id)) {
          continue;
        }
        const peerIps = (payload.selectedPeerIdsByPort[port.id] || [])
          .map((pid) => port.peers.find((peer) => peer.id === pid)?.sourceIp)
          .filter((x): x is string => Boolean(x));
        const whitelistSources = Array.from(new Set([...peerIps, ...payload.customCidrs]));
        const portPolicies: MicroSegPolicyInput[] = [
          ...whitelistSources.map((sourceIp) => ({
            assetId: target.assetId,
            portId: port.id,
            sourceIp,
            destinationPort: port.port,
            protocol: port.protocol,
            action: 'allow' as const,
            direction: 'inbound' as const,
          })),
          {
            assetId: target.assetId,
            portId: port.id,
            sourceIp: 'all',
            destinationPort: port.port,
            protocol: port.protocol,
            action: 'deny' as const,
            direction: 'inbound' as const,
          },
        ];
        if (portPolicies.some((policy) => !approvedPolicies.has(microSegPolicyKey(policy)))) {
          continue;
        }
        issuedPolicies.push(...portPolicies);
        syncedScopeKeys.add(`${target.assetId}:${port.id}`);
        convergedPortsCount += 1;
        targetChanged = true;
        convergedPortLabels.push(`${target.ip}:${port.port}`);

        for (const v of port.linkedVulns) {
          if (v.status === 'open' || v.status === 'mitigated') {
            convergedVulnUnique.set(`${target.assetId}::${v.id}`, v.severity);
            targetVulnsConverged += 1;
          }
        }
      }

      if (targetChanged) {
        newlyConvergedAssetIds.push(target.assetId);
        riskScoreAfter += Math.max(
          16,
          target.currentRiskScore - targetVulnsConverged * 12 - 18,
        );
      } else {
        riskScoreAfter += target.currentRiskScore;
      }
    }

    if (syncedScopeKeys.size > 0) {
      const nextPoliciesMap = new Map<string, MicroSegPolicy>();
      for (const existing of microSegPoliciesRef.current) {
        const scopeKey = `${existing.assetId}:${existing.portId}`;
        const existingMethod = existing.method ?? 'agent-microseg';
        if (
          syncedScopeKeys.has(scopeKey) &&
          existingMethod === payload.method &&
          existing.action === 'allow'
        ) {
          continue;
        }
        nextPoliciesMap.set(existing.id, existing);
      }
      for (const input of issuedPolicies) {
        const sourceIp = normalizePolicySource(input.sourceIp);
        if (!sourceIp) continue;
        const policy = { ...input, sourceIp };
        const id = `${payload.method}:${microSegPolicyKey(policy)}`;
        nextPoliciesMap.set(id, { ...policy, id, method: payload.method });
      }
      microSegPoliciesRef.current = Array.from(nextPoliciesMap.values());
      setMicroSegPolicies(microSegPoliciesRef.current);
    }

    if (newlyConvergedAssetIds.length > 0) {
      setConvergedTargetIds((prev) =>
        Array.from(new Set([...prev, ...newlyConvergedAssetIds])),
      );
    }

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    convergedVulnUnique.forEach((sev) => {
      if (sev === 'key-vuln') critical += 1;
      else if (sev === 'urgent' || sev === 'high') high += 1;
      else if (sev === 'medium') medium += 1;
      else low += 1;
    });

    const outcomeStats: ConvergenceOutcomeStats = {
      convergedPortsCount,
      totalLinkedVulnsConverged: convergedVulnUnique.size,
      byLevel: { critical, high, medium, low },
      method: payload.method,
      whitelistCount: payload.whitelistSummary.length,
      riskScoreBefore,
      riskScoreAfter,
      convergedPortLabels,
      issuedPolicyCount: issuedPolicies.length,
    };

    if (convergedPortsCount > 0) {
      pushToast(
        'success',
        '策略已下发 · 暴露面已收敛',
        `已生效 ${convergedPortsCount} 个端口策略（共 ${issuedPolicies.length} 条入站规则），隔绝 ${convergedVulnUnique.size} 项关联漏洞暴露面。`,
      );
    }

    return outcomeStats;
  };

  const openIngestAsset = (row: NewAssetItem) => {
    setIngestTarget({
      kind: 'asset',
      id: row.id,
      title: row.name,
      ip: row.ip,
      hostname: row.name,
      os: row.os,
      source: row.source,
    });
    setIngestOpen(true);
  };

  const openIngestService = (row: NewServiceItem) => {
    setIngestTarget({
      kind: 'service',
      id: row.id,
      title: `${row.service} :${row.port}`,
      ip: row.ip,
      hostname: row.hostname,
      port: row.port,
      protocol: row.protocol,
      service: row.service,
    });
    setIngestOpen(true);
  };

  const weakAll = useMemo(
    () => WEAK_PASSWORDS.filter((w) => w.status !== '已整改' && !handledWeak.includes(w.id)),
    [handledWeak],
  );
  const openVulnAll = useMemo(
    () =>
      HIGH_RISK_VULNS.filter(
        (v) =>
          (v.status === '未处置' || v.status === '修复中') &&
          !verifiedFixedVulnIds.includes(v.id),
      )
        .map((v) => {
          const deployed = deployedVulnRules[v.id];
          if (!deployed) return v;
          if (deployed === 'none') {
            return {
              ...v,
              ruleAction: '暂无规则' as const,
              lifecycleState: '未处置' as const,
            };
          }
          return {
            ...v,
            ruleAction: (deployed === 'reject' ? '阻断' : '告警') as HighRiskVulnRow['ruleAction'],
            lifecycleState: '已下发规则' as const,
          };
        })
        .sort((a, b) => {
          const rank = (v: HighRiskVulnRow) => (!v.cve?.trim() || !v.title?.trim() ? 1 : 0);
          return rank(a) - rank(b);
        }),
    [deployedVulnRules, verifiedFixedVulnIds],
  );
  const openPortAll = useMemo(
    () =>
      HIGH_RISK_PORTS.filter((p) => p.status === '暴露中').map((p) => {
        const cid = resolveWorkbenchConvergeId({ id: p.id, ip: p.ip, port: p.port });
        return simulatedAgentSet.has(cid) || simulatedAgentSet.has(p.id)
          ? { ...p, agentInstalled: true }
          : p;
      }),
    [simulatedAgentSet],
  );
  const surfaceAll = useMemo(
    () =>
      ATTACK_SURFACE_ROWS.filter((r) => r.exposed || r.highRiskPort || r.keyVulnCount > 0).map(
        (r) => {
          const cid = resolveWorkbenchConvergeId({ id: r.id, ip: r.ip, port: r.port });
          return simulatedAgentSet.has(cid) || simulatedAgentSet.has(r.id)
            ? { ...r, agentStatus: '在线' as const }
            : r;
        },
      ),
    [simulatedAgentSet],
  );

  const confirmedBaselineCount = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'confirmed').length,
    [baselineRelations],
  );
  const unconfirmedRelations = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'unconfirmed'),
    [baselineRelations],
  );

  const discoveryItems: DiscoveryEntry[] = useMemo(() => {
    if (learningPhase !== 'ended') return [];
    const relations: DiscoveryEntry[] = unconfirmedRelations.map((r) => ({
      kind: 'relation',
      id: r.id,
      raw: r,
      searchText: `${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.protocol} ${r.scopeHint} 基线异常 未确认`.toLowerCase(),
    }));
    const assets: DiscoveryEntry[] = NEW_ASSETS.map((a) => ({
      kind: 'asset',
      id: a.id,
      raw: a,
      searchText: `${a.name} ${a.ip} ${a.source} ${a.os} ${a.osHost} ${a.subnet} ${a.owner} ${a.agentStatus}`.toLowerCase(),
    }));
    const services: DiscoveryEntry[] = NEW_SERVICES.filter(
      (s) => s.highRiskPort || s.exposure === '公网暴露',
    ).map((s) => ({
      kind: 'service',
      id: s.id,
      raw: s,
      searchText: `${s.ip} ${s.port} ${s.service} ${s.hostname} ${s.exposure} ${s.subnet} ${s.agentStatus}`.toLowerCase(),
    }));
    return [...relations, ...assets, ...services];
  }, [learningPhase, unconfirmedRelations]);

  const startScan = (tab: ScanTabType = 'vuln') => {
    setCreateTaskType(tab);
    applyCreateTypeDefaults(tab);
    setNewTaskTarget('10.60.66.0/24');
    setNewTaskMode('manual');
    setScanCreateOpen(true);
  };

  const handleSubmitCreatedScanTask = (created: ScanTaskRecord, startImmediately: boolean) => {
    const nowText = formatDateTime();
    const taskToInsert: ScanTaskRecord = startImmediately
      ? {
          ...created,
          status: 'running',
          subTasks: [
            {
              id: `sub-${Date.now()}`,
              name: `${created.name}(${nowText})`,
              progress: 18,
              status: 'running',
              ...(created.tab === 'asset'
                ? { aliveHosts: 0, lastExecutedAt: nowText }
                : {
                    vulnCount: 0,
                    vulnBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                  }),
              createdAt: nowText,
            },
          ],
        }
      : created;
    setScanTasks((prev) => [taskToInsert, ...prev]);
    setLastScanAt(nowText.slice(0, 16));
    setScanCreateOpen(false);
    pushToast(
      startImmediately ? 'info' : 'success',
      startImmediately ? `已创建并启动${createCategory.label}` : `已创建${createCategory.label}`,
      startImmediately
        ? `${created.name} · 已启动扫描并更新最近扫描时间`
        : `${created.name} · 最近扫描时间已更新`
    );
  };

  const handleCreateScanTask = () => {
    const parsedPorts = Math.max(1, Number(newTaskPorts) || 1010);
    const parsedAssets = newTaskTarget
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const targetAssets = parsedAssets.length > 0 ? parsedAssets : ['10.60.66.0/24'];
    const nowText = formatDateTime();
    const created: ScanTaskRecord = {
      id: `scan-${Date.now()}`,
      tab: createTaskType,
      name: newTaskName.trim(),
      target: targetAssets.join(', '),
      targetAssets,
      portCount: parsedPorts,
      targetPorts: DEFAULT_PORT_LIST.slice(0, Math.min(parsedPorts, DEFAULT_PORT_LIST.length)),
      scheduleMode: newTaskMode,
      status: 'idle',
      createdAt: nowText,
      subTasks: [],
    };
    handleSubmitCreatedScanTask(created, false);
  };

  const convergedPortKeySet = useMemo(
    () => new Set(convergedPorts.map((p) => `${p.ip}:${p.port}`)),
    [convergedPorts],
  );

  const exploitGroupMap = useMemo(() => {
    const map = new Map<string, ExploitAlertGroup>();
    const grouped = new Map<string, ExploitAlertRecord[]>();
    exploitAlerts.forEach((alert) => {
      const key = `${alert.vulnName}::${alert.srcIp}`;
      const list = grouped.get(key) || [];
      list.push(alert);
      grouped.set(key, list);
    });

    grouped.forEach((list, groupKey) => {
      const records = [...list].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latestAlert = records[0];
      const dstTargets = Array.from(new Set(records.map((r) => `${r.dstIp}:${r.dstPort}`)));
      const banned = records.some((r) => r.banned);
      const isolated = records.some((r) => r.isolated);
      const status: ExploitAlertRecord['status'] =
        banned || isolated
          ? 'handled'
          : records.some((r) => r.status === 'pending')
            ? 'pending'
            : records.some((r) => r.status === 'handled')
              ? 'handled'
              : 'ignored';

      map.set(groupKey, {
        groupKey,
        vulnName: latestAlert.vulnName,
        srcIp: latestAlert.srcIp,
        records,
        latestAlert,
        hitCount: records.length,
        alertIds: records.map((r) => r.id),
        dstTargets,
        status,
        banned,
        isolated,
      });
    });

    return map;
  }, [exploitAlerts]);

  const threatUnifiedRows = useMemo<WorkbenchThreatAlertRow[]>(() => {
    const exploitRows: WorkbenchThreatAlertRow[] = [];
    exploitGroupMap.forEach((group) => {
      const latest = group.latestAlert;
      const hasConverged = group.records.some((r) =>
        convergedPortKeySet.has(`${r.srcIp}:${r.srcPort}`),
      );
      const status = deriveWorkbenchExploitStatus(group.records, hasConverged);
      const srcMeta = getSourceHostAgentMeta(latest.srcIp);
      const primaryDst = group.dstTargets[0] ?? `${latest.dstIp}:${latest.dstPort}`;
      const dstSubtext =
        group.dstTargets.length > 1
          ? `波及 ${group.dstTargets.length} 个目标`
          : latest.dstHost;

      exploitRows.push({
        id: `exploit-${group.groupKey}`,
        kind: 'exploit',
        name: latest.vulnName,
        subMeta: latest.cve || latest.ruleId,
        hitCount: group.hitCount,
        latestTime: latest.timestamp,
        srcIp: latest.srcIp,
        srcPort: latest.srcPort,
        srcMeta,
        primaryDst,
        dstSubtext,
        dstSearchText: `${group.dstTargets.join(' ')} ${latest.dstHost}`,
        ruleAction: latest.ruleAction,
        actionText: THREAT_ACTION_CN[latest.ruleAction],
        blockResult: latest.blockResult,
        statusLabel: status.label,
        statusTone: status.tone,
        exploitGroupKey: group.groupKey,
        exploitAlertIds: group.alertIds,
        latestExploitAlert: latest,
      });
    });

    const scanMap = new Map<string, ScanRealtimeLog[]>();
    scanLogs.forEach((log) => {
      const list = scanMap.get(log.srcIp) || [];
      list.push(log);
      scanMap.set(log.srcIp, list);
    });

    const scanRows: WorkbenchThreatAlertRow[] = [];
    scanMap.forEach((logs, srcIp) => {
      const sorted = [...logs].sort((a, b) => (b.timestamp > a.timestamp ? 1 : -1));
      const latest = sorted[0];
      const status = deriveWorkbenchScanStatus(getIpScanStatus(srcIp));
      const srcMeta = getSourceHostAgentMeta(srcIp);
      const dstIps = Array.from(new Set(sorted.map((l) => l.dstIp)));
      const dstPorts = Array.from(new Set(sorted.map((l) => l.dstPort)));
      const primaryDst = `${latest.dstIp}:${latest.dstPort}`;
      const dstSubtext =
        dstIps.length > 1
          ? `波及 ${dstIps.length} 主机 · ${dstPorts.length} 端口`
          : `探测 ${dstPorts.length} 端口`;

      scanRows.push({
        id: `scan-${srcIp}`,
        kind: 'scan',
        name: latest.ruleName,
        subMeta: `${dstIps.length > 1 ? '水平探测' : '垂直探测'} · ${dstPorts.length} 端口`,
        hitCount: sorted.length,
        latestTime: latest.timestamp,
        srcIp,
        srcPort: latest.srcPort,
        srcMeta,
        primaryDst,
        dstSubtext,
        dstSearchText: `${dstIps.join(' ')} ${dstPorts.join(' ')}`,
        ruleAction: latest.action,
        actionText: THREAT_ACTION_CN[latest.action],
        blockResult: latest.blockResult,
        statusLabel: status.label,
        statusTone: status.tone,
        scanSrcIp: srcIp,
      });
    });

    const weight = (tone: ThreatStatusTone) => (tone === 'pending' ? 0 : tone === 'done' ? 1 : 2);
    return [...exploitRows, ...scanRows].sort((a, b) => {
      const diff = weight(a.statusTone) - weight(b.statusTone);
      if (diff !== 0) return diff;
      return b.latestTime > a.latestTime ? 1 : -1;
    });
  }, [exploitGroupMap, scanLogs, getIpScanStatus, convergedPortKeySet]);

  // 实时阻断记录就是已阻断的威胁告警原日志，行 id 与威胁告警表格一致
  const liveBlocks = useMemo(() => {
    const hidden = new Set(hiddenBlockIds);
    const todayKey = new Date().toISOString().slice(0, 10);
    return threatUnifiedRows
      .filter(
        (row) =>
          row.ruleAction === 'BLOCK' &&
          !hidden.has(row.id) &&
          (row.latestTime.startsWith('2026-11-26') || row.latestTime.startsWith(todayKey)),
      )
      .map((row) => {
        const colon = row.primaryDst.lastIndexOf(':');
        const dstIp = colon >= 0 ? row.primaryDst.slice(0, colon) : row.primaryDst;
        const dstPort = colon >= 0 ? Number(row.primaryDst.slice(colon + 1)) : 0;
        return {
          id: row.id,
          alertRowId: row.id,
          srcIp: row.srcIp,
          srcPort: row.srcPort,
          dstIp,
          dstPort: Number.isFinite(dstPort) ? dstPort : 0,
          protocol: 'TCP' as const,
          blockedAt: row.latestTime,
          reason: row.name,
        };
      })
      .sort((a, b) => (a.blockedAt < b.blockedAt ? 1 : -1));
  }, [threatUnifiedRows, hiddenBlockIds]);

  const threatStats = useMemo(() => {
    const exploitRows = threatUnifiedRows.filter((r) => r.kind === 'exploit');
    const scanRows = threatUnifiedRows.filter((r) => r.kind === 'scan');
    const pendingRows = threatUnifiedRows.filter((r) => r.statusTone === 'pending');
    const doneRows = threatUnifiedRows.filter((r) => r.statusTone === 'done');
    const ignoredRows = threatUnifiedRows.filter((r) => r.statusTone === 'ignored');
    const convergeablePending = pendingRows.filter(
      (r) => r.kind === 'exploit' && r.srcMeta.hasAgent,
    ).length;
    const totalHits = threatUnifiedRows.reduce((sum, r) => sum + r.hitCount, 0);
    return {
      total: threatUnifiedRows.length,
      exploitTotal: exploitRows.length,
      exploitPending: exploitRows.filter((r) => r.statusTone === 'pending').length,
      scanTotal: scanRows.length,
      scanPending: scanRows.filter((r) => r.statusTone === 'pending').length,
      pendingTotal: pendingRows.length,
      doneTotal: doneRows.length,
      ignoredTotal: ignoredRows.length,
      convergeablePending,
      totalHits,
    };
  }, [threatUnifiedRows]);

  const inspectedExploitGroup = useMemo(() => {
    if (!inspectExploitGroupKey) return null;
    return exploitGroupMap.get(inspectExploitGroupKey) || null;
  }, [inspectExploitGroupKey, exploitGroupMap]);

  const liveLinkageAlert = useMemo(() => {
    if (!linkageTarget) return null;
    return exploitAlerts.find((a) => a.id === linkageTarget.alertId) || null;
  }, [linkageTarget, exploitAlerts]);

  const moduleTiles: {
    id: QueueId;
    label: string;
    hint: string;
    searchPlaceholder: string;
    count: number;
    icon: React.ComponentType<{ className?: string }>;
    quickFilterLabel: string;
  }[] = useMemo(() => {
    const blockLogsOnly = POLICY_BLOCK_LOGS.filter((r) => r.action === '阻断');
    const pendingVulns = openVulnAll;

    const tiles: {
      id: QueueId;
      label: string;
      hint: string;
      searchPlaceholder: string;
      count: number;
      icon: React.ComponentType<{ className?: string }>;
      quickFilterLabel: string;
    }[] = [
      {
        id: 'threat-alerts',
        label: '威胁告警',
        hint: '聚合漏洞利用与扫描探测，核查源 Agent 在线状态并执行端口收敛、封禁或加白闭环',
        searchPlaceholder: '搜索告警 / CVE / 源目的 IP / 主机...',
        count: threatStats.pendingTotal,
        icon: Zap,
        quickFilterLabel: '仅看未处理',
      },
      {
        id: 'policy-blocks',
        label: '策略阻断日志',
        hint: '策略名称、阻断原因、攻击源 IP、受访目的、执行动作与触发时间',
        searchPlaceholder: '搜索策略 / IP / 原因...',
        count: blockLogsOnly.length,
        icon: BellRing,
        quickFilterLabel: '仅看未加白',
      },
      ...(learningPhase === 'ended'
        ? [
            {
              id: 'new-discovery' as const,
              label: '新资产 / 新服务',
              hint: '学习期已结束：核对新发现主机/服务与未确认基线访问关系并确认入库',
              searchPlaceholder: '搜索名称 / IP / 安全域 / 源目的...',
              count: discoveryItems.length,
              icon: Server,
              quickFilterLabel: '仅看公网/核心',
            },
          ]
        : []),
      {
        id: 'high-risk-vulns',
        label: '关键漏洞',
        hint: '漏洞名称、CVE、漏洞状态、所属资产与规则类型',
        searchPlaceholder: '搜索 CVE / 漏洞 / 组件 / IP...',
        count: pendingVulns.length,
        icon: ShieldAlert,
        quickFilterLabel: '仅看未处置',
      },
      {
        id: 'high-risk-ports',
        label: '高危端口',
        hint: '端口、IP、服务、协议、版本、关联漏洞、责任人与 Agent 状态',
        searchPlaceholder: '搜索 IP:端口 / 服务 / 负责人...',
        count: openPortAll.length,
        icon: ShieldBan,
        quickFilterLabel: '仅看公网暴露',
      },
      {
        id: 'weak-passwords',
        label: '弱口令',
        hint: '风险名称、IP、账号：密码、修复建议与负责人',
        searchPlaceholder: '搜索主机 / IP / 账号 / 协议...',
        count: weakAll.length,
        icon: KeyRound,
        quickFilterLabel: '仅看未通知',
      },
      {
        id: 'attack-surface',
        label: '攻击面治理',
        hint: '端口、IP、服务与主机、Agent 状态、风险数量与责任人',
        searchPlaceholder: '搜索 IP:端口 / 服务 / 负责人...',
        count: surfaceAll.length,
        icon: Globe,
        quickFilterLabel: '仅看公网暴露',
      },
    ];
    return tiles;
  }, [
    learningPhase,
    threatStats.pendingTotal,
    discoveryItems.length,
    openVulnAll,
    openPortAll.length,
    weakAll.length,
    surfaceAll.length,
  ]);

  const activeMeta = useMemo(
    () => moduleTiles.find((m) => m.id === activeQueue) ?? moduleTiles[0],
    [moduleTiles, activeQueue],
  );

  const handleSelectTile = (id: QueueId) => {
    setActiveQueue(id);
    setQueueSearch('');
    setRiskFilter('all');
    setQuickFilterOnly(false);
    setCurrentPage(1);
    setFocusId(null);
  };

  const searchLower = queueSearch.trim().toLowerCase();

  const matchesRiskTier = (tier: 'high-tier' | 'mid-tier' | 'low-tier') =>
    riskFilter === 'all' || riskFilter === tier;

  const filteredThreatAlerts = useMemo(
    () =>
      threatUnifiedRows.filter((r) => {
        // 工作台威胁告警队列仅保留未处置，已处置统一跳转至「风险治理 → 威胁告警」查看
        if (r.statusTone !== 'pending') return false;
        if (riskFilter === 'high-tier' && r.kind !== 'exploit') return false;
        if (riskFilter === 'mid-tier' && r.kind !== 'scan') return false;
        if (!searchLower) return true;
        return `${r.name} ${r.subMeta} ${r.srcIp}:${r.srcPort} ${r.srcMeta.host} ${r.dstSearchText} ${r.statusLabel} ${r.actionText} ${r.blockResult}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [threatUnifiedRows, riskFilter, searchLower],
  );

  const filteredPolicyBlocks = useMemo(
    () =>
      POLICY_BLOCK_LOGS.filter((r) => {
        if (r.action !== '阻断') return false;
        if (quickFilterOnly && whitelistSet.has(r.srcIp)) return false;
        if (!searchLower) return true;
        return `${r.policyName} ${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.reason}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [quickFilterOnly, searchLower, whitelistSet],
  );

  const filteredDiscovery = useMemo(
    () =>
      discoveryItems.filter((item) => {
        if (quickFilterOnly) {
          if (item.kind === 'asset' && item.raw.criticality !== '核心') return false;
          if (item.kind === 'service' && !item.raw.highRiskPort && item.raw.exposure !== '公网暴露')
            return false;
        }
        if (!searchLower) return true;
        return item.searchText.includes(searchLower);
      }),
    [discoveryItems, quickFilterOnly, searchLower],
  );

  const filteredHighVulns = useMemo(
    () =>
      openVulnAll.filter((r) => {
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.level === 'key-vuln' || r.level === 'urgent'
            ? 'high-tier'
            : r.level === 'high'
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.assetIp} ${r.component} ${r.owner} ${r.businessUnit}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openVulnAll, riskFilter, searchLower],
  );

  const filteredHighPorts = useMemo(
    () =>
      openPortAll.filter((r) => {
        if (quickFilterOnly && r.exposure !== '公网暴露') return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.service} ${r.portType} ${r.hostname} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openPortAll, quickFilterOnly, searchLower],
  );

  const filteredWeak = useMemo(
    () =>
      weakAll.filter((r) => {
        if (!searchLower) return true;
        return `${r.title} ${r.hostname} ${r.assetIp} ${r.protocol} ${r.service} ${r.account} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [weakAll, searchLower],
  );

  const filteredSurface = useMemo(
    () =>
      surfaceAll.filter((r) => {
        if (quickFilterOnly && !r.exposed) return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.hostname} ${r.service} ${r.owner} ${r.exposureLabel}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [surfaceAll, quickFilterOnly, searchLower],
  );

  const activeItemsList = useMemo(() => {
    switch (activeQueue) {
      case 'threat-alerts':
        return filteredThreatAlerts;
      case 'policy-blocks':
        return filteredPolicyBlocks;
      case 'new-discovery':
        return filteredDiscovery;
      case 'high-risk-vulns':
        return filteredHighVulns;
      case 'high-risk-ports':
        return filteredHighPorts;
      case 'weak-passwords':
        return filteredWeak;
      case 'attack-surface':
        return filteredSurface;
    }
  }, [
    activeQueue,
    filteredThreatAlerts,
    filteredPolicyBlocks,
    filteredDiscovery,
    filteredHighVulns,
    filteredHighPorts,
    filteredWeak,
    filteredSurface,
  ]);

  // 聚焦卡固定展示筛选结果的第一条，列表与分页不再重复这条
  const spotlightItemCount = activeItemsList.length > 0 ? 1 : 0;
  const totalFilteredCount = Math.max(0, activeItemsList.length - spotlightItemCount);
  const totalPages = Math.max(1, Math.ceil(totalFilteredCount / tablePageSize));
  const safePage = Math.min(currentPage, totalPages);
  const pageStart = (safePage - 1) * tablePageSize;

  const focusedIndex = activeItemsList.length === 0 ? -1 : 0;

  useEffect(() => {
    if (!vulnRulePicker) return;
    const onDown = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.closest('[data-rule-picker="true"]')) return;
      setVulnRulePicker(null);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setVulnRulePicker(null);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [vulnRulePicker]);

  const openVulnRulePicker = (event: React.MouseEvent<HTMLButtonElement>, vulnId: string) => {
    event.stopPropagation();
    if (vulnRulePicker?.vulnId === vulnId) {
      setVulnRulePicker(null);
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const menuWidth = 220;
    const openUp = window.innerHeight - rect.bottom < 176 && rect.top > 176;
    const left = Math.max(12, Math.min(window.innerWidth - menuWidth - 12, rect.right - menuWidth));
    setVulnRulePicker({
      vulnId,
      top: openUp ? rect.top - 6 : rect.bottom + 6,
      left,
      placement: openUp ? 'top' : 'bottom',
    });
  };

  const dispatchWorkbenchVulnRule = (vuln: HighRiskVulnRow, mode: 'block' | 'alert') => {
    if (!vuln.hasExp || !getVulnLinkedRule(vuln.linkedRuleId)) return;
    setDeployedVulnRules((prev) => ({
      ...prev,
      [vuln.id]: mode === 'block' ? 'reject' : 'alert',
    }));
    setVulnRulePicker(null);
    pushToast(
      mode === 'block' ? 'success' : 'warning',
      mode === 'block' ? '已下发联动阻断规则' : '已下发流量告警规则',
      `${vuln.assetIp}:${vuln.assetPort} · ${vuln.cve?.trim() || '未编号'} 规则已生效；漏洞仍保留在列表，修复后请点击「验证」。`,
    );
  };

  const undoWorkbenchVulnRule = (vuln: HighRiskVulnRow) => {
    setDeployedVulnRules((prev) => ({ ...prev, [vuln.id]: 'none' }));
    setVulnRulePicker(null);
    pushToast('info', `已撤回 ${vuln.cve?.trim() || vuln.title || '该漏洞'} 的规则`);
  };

  const openWorkbenchVulnVerify = (vuln: HighRiskVulnRow) => {
    if (!vuln.hasExp) {
      pushToast(
        'warning',
        '暂无可用 POC',
        `${vuln.cve?.trim() || '该漏洞'} 尚未匹配 POC，无法发起验证，可通过「厂商反馈」申请补充。`,
      );
      return;
    }
    setVulnRulePicker(null);
    setVulnVerify({ vulnId: vuln.id, result: 'pending' });
  };

  const applyWorkbenchVulnVerify = (vuln: HighRiskVulnRow, outcome: 'fixed' | 'still-exists') => {
    if (outcome === 'fixed') {
      setVerifiedFixedVulnIds((prev) => (prev.includes(vuln.id) ? prev : [...prev, vuln.id]));
      setVulnVerify({ vulnId: vuln.id, result: 'not-exists' });
      pushToast(
        'success',
        '不存在漏洞',
        `${vuln.cve?.trim() || vuln.title || '该漏洞'} 已经修复，系统已自动将漏洞状态标记为已修复。`,
      );
      return;
    }
    setVulnVerify({ vulnId: vuln.id, result: 'exists' });
    pushToast(
      'warning',
      '存在漏洞',
      `${vuln.cve?.trim() || vuln.title || '该漏洞'} 仍存在漏洞，继续保留在列表中且原漏洞状态与规则类型保持不变。`,
    );
  };

  const openWorkbenchVendorFeedback = (vuln: HighRiskVulnRow) => {
    const missingLabel = !vuln.hasExp ? '可用 POC 及防护规则' : '检测/阻断防护规则';
    setVulnRulePicker(null);
    setVendorFeedback({
      vulnId: vuln.id,
      description: `在工作台关键漏洞中发现 ${vuln.assetIp}:${vuln.assetPort}（${vuln.component}）存在 ${vuln.cve?.trim() || vuln.title || '未命名漏洞'}，当前缺少${missingLabel}，申请厂商尽快补充支持。`,
    });
  };

  const openKeyVulnDetail = (vuln: HighRiskVulnRow) => {
    setKeyVulnDetail({
      kind: 'vuln',
      assetId: `wb-asset-${vuln.assetIp}`,
      vulnId: vuln.id,
    });
  };

  const findWorkbenchVuln = (vulnId: string) =>
    openVulnAll.find((item) => item.id === vulnId) ??
    HIGH_RISK_VULNS.find((item) => item.id === vulnId);

  const submitWorkbenchKeyVulnTicket = (vuln: HighRiskVulnRow) => {
    const vulnItem = {
      id: vuln.id,
      cve: vuln.cve?.trim() || '未编号',
      title: vuln.title?.trim() || '未命名漏洞',
      severity: vuln.level,
      cvss: vuln.cvss,
      hasExp: vuln.hasExp,
      component: vuln.component,
      linkedPort: vuln.assetPort,
      description: `${vuln.assetName} ${vuln.assetIp}:${vuln.assetPort}`,
      remediation: '评估影响范围，优先下发虚拟补丁，并推动版本升级后复测。',
      ruleAction:
        vuln.ruleAction === '阻断'
          ? ('block' as const)
          : vuln.ruleAction === '告警'
            ? ('alert' as const)
            : ('none' as const),
      status: vuln.status === '已修复' ? ('resolved' as const) : ('open' as const),
    };
    const meta = {
      assetIp: vuln.assetIp,
      hostname: vuln.assetName,
      businessUnit: vuln.businessUnit,
      owner: vuln.owner,
      sourceModule: '两高一弱' as const,
      priority:
        vuln.level === 'key-vuln' || vuln.level === 'urgent'
          ? ('critical' as const)
          : ('high' as const),
    };
    const result =
      vuln.level === 'key-vuln'
        ? createSingleRiskIncident({
            ...meta,
            riskItem: { ...vulnItem, dimension: 'vuln' },
          })
        : createOrUpdateIpIncident({
            ...meta,
            vulns: [vulnItem],
            ports: [],
            weakPasswords: [],
          });
    setSelectedTicketId(result.ticket.id);
    pushToast(
      'success',
      result.isNew ? '已生成漏洞工单' : '该风险已有未完成工单',
      `${result.ticket.id} · ${vulnItem.cve}`,
    );
  };

  const keyVulnDetailRow = useMemo(() => {
    if (!keyVulnDetail) return null;
    if (keyVulnDetail.kind === 'vuln') return findWorkbenchVuln(keyVulnDetail.vulnId) ?? null;
    const ip = keyVulnDetail.assetId.replace(/^wb-asset-/, '');
    return (
      openVulnAll.find((item) => item.assetIp === ip) ??
      HIGH_RISK_VULNS.find((item) => item.assetIp === ip) ??
      null
    );
  }, [keyVulnDetail, openVulnAll]);

  const keyVulnDetailAsset = useMemo(
    () => (keyVulnDetailRow ? buildWorkbenchKeyVulnAsset(keyVulnDetailRow, openVulnAll) : undefined),
    [keyVulnDetailRow, openVulnAll],
  );

  // 构建当前焦点待办卡片的数据模型（字段严格对齐各所属页面）
  const spotlightModel: SpotlightModel | null = useMemo(() => {
    if (focusedIndex < 0 || !activeItemsList[focusedIndex]) return null;
    switch (activeQueue) {
      case 'threat-alerts': {
        const row = filteredThreatAlerts[focusedIndex];
        if (!row) return null;
        const isExploit = row.kind === 'exploit';
        const actionToneCls =
          row.blockResult === '阻断失败'
            ? 'text-rose-600 dark:text-rose-400'
            : row.blockResult === '阻断成功'
              ? 'text-emerald-600 dark:text-emerald-400'
              : 'text-amber-600 dark:text-amber-400';

        const summaryText = isExploit
          ? row.srcMeta.hasAgent
            ? `源主机 ${row.srcMeta.host} 在线纳管 Agent，建议优先评估并执行源主机端口收敛，同步核查目的侧影响范围。`
            : `攻击源未安装 Agent，建议通过旁路联动封禁源 IP ${row.srcIp}，或对受影响主机 ${row.primaryDst} 实施微隔离。`
          : `探测源 ${row.srcIp}${row.srcMeta.hasAgent ? `（${row.srcMeta.host} · Agent 在线）` : '（未装 Agent）'} 触发${row.subMeta}，请核实白名单或直接封禁源 IP。`;

        return {
          id: row.id,
          kicker: `${row.subMeta} · 命中 ${row.hitCount} 次`,
          title: row.name,
          summary: summaryText,
          severityNode: (
            <span className="inline-flex items-center gap-1.5 text-xs">
              <span
                className={
                  isExploit
                    ? 'font-semibold text-violet-700 dark:text-violet-300'
                    : 'font-semibold text-sky-600 dark:text-sky-400'
                }
              >
                {isExploit ? '漏洞利用' : '扫描探测'}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span
                className={`font-semibold ${
                  row.statusTone === 'pending'
                    ? 'text-amber-600 dark:text-amber-400'
                    : row.statusTone === 'done'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {row.statusLabel}
              </span>
            </span>
          ),
          specs: [
            {
              label: '攻击源 IP',
              value: `${row.srcIp}:${row.srcPort}`,
              subValue: row.srcMeta.hasAgent
                ? `Agent 在线 · ${row.srcMeta.host}`
                : '未安装 Agent（建议旁路封禁）',
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '受害目的',
              value: row.primaryDst,
              subValue: row.dstSubtext,
              mono: true,
              icon: <Globe className="w-3.5 h-3.5 text-sky-500" />,
            },
            {
              label: '动作 / 结果',
              value: `${row.actionText} · ${row.blockResult}`,
              subValue: `累计命中 ${row.hitCount} 次`,
              toneClass: actionToneCls,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-amber-500" />,
            },
            {
              label: '最近发生',
              value: row.latestTime.slice(5),
              subValue: `处置状态：${row.statusLabel}`,
              mono: true,
              icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: isExploit
            ? [
                '核对攻击载荷上下文与命中检测规则明细',
                row.srcMeta.hasAgent
                  ? '源主机支持 Agent 端口收敛优先处置'
                  : '无 Agent 源优先旁路封禁或隔离目的主机',
                '完成联动处置后持续观察后续回连日志',
              ]
            : [
                '核实探测目的主机与涉及端口明细清单',
                '确认为合法压测或运维探测可一键加白放行',
                '确认为恶意横向扫描则下发源 IP 封禁拦截',
              ],
          primaryAction: {
            label: row.statusTone === 'done' ? '补充处置' : '联动处置',
            icon: <ShieldAlert className="w-3.5 h-3.5" />,
            onClick: () => {
              if (isExploit && row.latestExploitAlert) {
                setInspectExploitGroupKey(null);
                setInspectScanSrcIp(null);
                setLinkageTarget({
                  alertId: row.latestExploitAlert.id,
                  alertIds: row.exploitAlertIds?.length
                    ? row.exploitAlertIds
                    : [row.latestExploitAlert.id],
                });
              } else if (row.scanSrcIp) {
                setInspectExploitGroupKey(null);
                setInspectScanSrcIp(null);
                setScanDispositionSrcIp(row.scanSrcIp);
              }
            },
          },
          secondaryAction: {
            label: '告警详情',
            icon: <Eye className="w-3.5 h-3.5" />,
            onClick: () => {
              if (isExploit && row.exploitGroupKey) {
                setInspectScanSrcIp(null);
                setInspectExploitGroupKey(row.exploitGroupKey);
              } else if (row.scanSrcIp) {
                setInspectExploitGroupKey(null);
                setInspectScanSrcIp(row.scanSrcIp);
              }
            },
          },
        };
      }
      case 'policy-blocks': {
        const row = filteredPolicyBlocks[focusedIndex];
        if (!row) return null;
        const whitelisted = whitelistSet.has(row.srcIp);
        const [blockDate, blockTime] = row.time.trim().split(/\s+/);
        return {
          id: row.id,
          kicker: blockTime ? blockTime.slice(0, 5) : row.time.slice(5, 16),
          title: row.policyName,
          summary: row.reason,
          severityNode: (
            <span className="inline-flex items-center gap-1 text-xs font-semibold text-violet-700 dark:text-violet-300">
              <ShieldBan className="w-3.5 h-3.5 shrink-0" />
              阻断
            </span>
          ),
          statusBadge: whitelisted ? (
            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 text-[11px] font-medium">
              <CheckCircle2 className="w-3 h-3" />
              <span>已加入白名单</span>
            </span>
          ) : undefined,
          specs: [
            {
              label: '攻击源 IP',
              value: row.srcIp,
              subValue: whitelisted ? '已加入白名单' : '策略命中源',
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '受访目的',
              value: `${row.dstIp}:${row.dstPort}`,
              subValue: `目的端口 ${row.dstPort}`,
              mono: true,
              icon: <Globe className="w-3.5 h-3.5 text-sky-500" />,
            },
            {
              label: '执行动作',
              value: '阻断',
              toneClass: 'text-violet-700 dark:text-violet-300',
              icon: <ShieldBan className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '触发时间',
              value: blockTime || row.time,
              subValue: blockDate,
              mono: true,
              icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            `策略「${row.policyName}」已对这次访问执行阻断`,
            whitelisted
              ? `攻击源 ${row.srcIp} 已加入白名单`
              : `攻击源 ${row.srcIp} 当前为策略命中源`,
            `受访目的 ${row.dstIp}:${row.dstPort}，可打开分析处置继续核查`,
          ],
          primaryAction: {
            label: '分析处置',
            icon: <Telescope className="w-3.5 h-3.5" />,
            variant: 'primary',
            onClick: () => setSourceEgressRow(row),
          },
        };
      }
      case 'new-discovery': {
        const entry = filteredDiscovery[focusedIndex];
        if (!entry) return null;
        if (entry.kind === 'relation') {
          const rel = entry.raw;
          return {
            id: entry.id,
            kicker: `基线异常 · ${rel.scopeHint}`,
            title: `${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`,
            summary: '学习期结束后在学习范围内新出现的访问关系，当前标为未确认，需人工确认是否纳入正常基线。',
            severityNode: (
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-amber-500/12 border border-amber-500/25 text-amber-700 dark:text-amber-300 text-[11px] font-semibold">
                <AlertTriangle className="w-3 h-3 shrink-0" />
                <span>未确认访问</span>
              </span>
            ),
            specs: [
              {
                label: '源 IP',
                value: rel.srcIp,
                mono: true,
                icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
              },
              {
                label: '目的地址',
                value: `${rel.dstIp}:${rel.dstPort}`,
                subValue: `${rel.protocol}${rel.appProtocol ? ` · ${rel.appProtocol}` : ''}`,
                mono: true,
                icon: <Globe className="w-3.5 h-3.5 text-sky-500" />,
              },
              {
                label: '范围命中',
                value: rel.scopeHint,
                icon: <Layers className="w-3.5 h-3.5 text-amber-500" />,
              },
              {
                label: '首次发现',
                value: rel.firstSeenAt.slice(5),
                subValue: `累计 ${rel.hitCount} 次`,
                mono: true,
                icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
              },
            ],
            adviceSteps: [
              '核对源 IP 与目的端口业务合理性',
              '确认正常则点「确认基线」不再告警',
              '若属异常外联请前往策略或流量页阻断',
            ],
            primaryAction: {
              label: '确认基线',
              icon: <CheckCircle2 className="w-3.5 h-3.5" />,
              onClick: () => {
                confirmBaselineRelation(rel.id);
                pushToast('success', '已确认为正常基线', `${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`);
              },
            },
            secondaryAction: {
              label: '管理学习范围',
              icon: <SlidersHorizontal className="w-3.5 h-3.5" />,
              onClick: () => openLearningModal(false),
            },
          };
        }
        if (entry.kind === 'asset') {
          const row = entry.raw;
          return {
            id: entry.id,
            kicker: `新主机 · ${row.source}`,
            title: row.name,
            summary: '自动测绘发现新主机，建议分析访问关系后确认入库纳管并补齐 Agent 覆盖。',
            severityNode: (
              <span
                className={`inline-flex items-center px-1.5 py-0.5 rounded-md text-[11px] font-semibold ${
                  row.criticality === '核心'
                    ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border border-rose-500/25'
                    : 'bg-violet-500/10 text-violet-700 dark:text-violet-300 border border-violet-500/20'
                }`}
              >
                {row.criticality}资产
              </span>
            ),
            specs: [
              {
                label: '资产 IP',
                value: row.ip,
                subValue: `开放 ${row.openPorts} 端口 · ${row.owner}`,
                mono: true,
                icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
              },
              {
                label: '安全域（子网）',
                value: row.subnet,
                mono: true,
                icon: <Globe className="w-3.5 h-3.5 text-sky-500" />,
              },
              {
                label: '系统 / os_host',
                value: row.os,
                subValue: row.osHost,
                icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '发现时间',
                value: row.discoveredAt.slice(5),
                mono: true,
                icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
              },
            ],
            adviceSteps: [
              '分析上下游访问关系与开放端口',
              '核对安全域归属与资产责任人',
              '入库纳管并部署 Agent 基线监控',
            ],
            primaryAction: {
              label: '访问关系分析',
              icon: <Globe className="w-3.5 h-3.5" />,
              onClick: () => openAnalyze('asset', row.id, row.name),
            },
            secondaryAction: {
              label: '确认入库',
              icon: <Database className="w-3.5 h-3.5" />,
              onClick: () => openIngestAsset(row),
            },
          };
        }
        const svc = entry.raw;
        return {
          id: entry.id,
          kicker: `新服务 · ${svc.ip}:${svc.port}`,
          title: `${svc.service} (${svc.protocol})`,
          summary:
            svc.exposure === '公网暴露'
              ? '新增公网暴露服务端口，请立即评估访问边界与组件版本风险并收敛。'
              : '新增内网高危端口服务，建议核查授权访问源并纳入资产服务台账。',
          severityNode: (
            <ExposureBoundaryCell
              isPublic={svc.exposure === '公网暴露'}
              label={svc.exposure}
            />
          ),
          specs: [
            {
              label: '主机与子网',
              value: svc.hostname,
              subValue: svc.subnet,
              icon: <Monitor className="w-3.5 h-3.5 text-sky-500" />,
            },
            {
              label: '端口与协议',
              value: `${svc.port} / ${svc.protocol}`,
              mono: true,
              icon: <Globe className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '识别版本',
              value: svc.version,
              icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '发现时间',
              value: svc.discoveredAt.slice(5),
              mono: true,
              icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '分析服务入向来源与横向调用链',
            '非必需公网端口及时收紧安全组',
            '完成服务入库登记与指纹关联',
          ],
          primaryAction: {
            label: '访问关系分析',
            icon: <Globe className="w-3.5 h-3.5" />,
            onClick: () => openAnalyze('service', svc.id, `${svc.service} :${svc.port}`),
          },
          secondaryAction: {
            label: '服务入库',
            icon: <Database className="w-3.5 h-3.5" />,
            onClick: () => openIngestService(svc),
          },
        };
      }
      case 'high-risk-vulns': {
        const row = filteredHighVulns[focusedIndex];
        if (!row) return null;
        const linkedRule = getVulnLinkedRule(row.linkedRuleId);
        const vulnTitle = row.title?.trim() || '未命名漏洞';
        const vulnCve = row.cve?.trim() || '编号缺失';
        const hasPoc = row.hasExp;
        const canDispatchRule = hasPoc && Boolean(linkedRule);
        const hasRule = row.ruleAction !== '暂无规则';
        const feedbackSubmitted = feedbackSubmittedVulnIds.includes(row.id);
        return {
          id: row.id,
          kicker: vulnCve,
          title: vulnTitle,
          titleMuted: !row.title?.trim(),
          summary: `${row.assetName} · ${row.assetIp}:${row.assetPort}`,
          severityNode: <VulnStatusBadge status="unfixed" />,
          specs: [
            {
              label: '所属资产',
              value: `${row.assetIp}:${row.assetPort}`,
              subValue: row.assetName,
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '漏洞状态',
              value: '未修复',
              toneClass: 'text-rose-600 dark:text-rose-400',
              icon: <Activity className="w-3.5 h-3.5 text-rose-500" />,
            },
            {
              label: '规则类型',
              value: row.ruleAction === '暂无规则' ? '无规则' : row.ruleAction,
              toneClass:
                row.ruleAction === '阻断'
                  ? 'text-rose-600 dark:text-rose-400'
                  : row.ruleAction === '告警'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-500 dark:text-slate-400',
              icon: <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />,
            },
            {
              label: '责任人',
              value: row.owner,
              subValue: row.businessUnit,
              icon: <UserCheck className="w-3.5 h-3.5 text-sky-500" />,
            },
          ],
          adviceSteps: [
            '漏洞状态为未修复，修复完成后点击「验证」',
            canDispatchRule
              ? hasRule
                ? `当前规则为${row.ruleAction}，可调整为阻断或告警`
                : '已具备 POC 与规则，可下发阻断或告警'
              : hasPoc
                ? '规则库暂无匹配规则，可通过厂商反馈申请补充'
                : '缺少验证 POC，暂不支持下发规则与在线验证',
            `所属资产 ${row.assetName} ${row.assetIp}:${row.assetPort}`,
          ],
          footerActions: [
            canDispatchRule
              ? {
                  label: hasRule ? '调整规则' : '下发规则',
                  icon: hasRule ? (
                    <SlidersHorizontal className="w-3.5 h-3.5" />
                  ) : (
                    <ShieldAlert className="w-3.5 h-3.5" />
                  ),
                  variant: hasRule ? 'outline' : 'primary',
                  onClick: (event) => {
                    if (event) openVulnRulePicker(event, row.id);
                  },
                }
              : {
                  label: feedbackSubmitted ? '已反馈' : '厂商反馈',
                  icon: <MessageSquarePlus className="w-3.5 h-3.5" />,
                  variant: 'outline',
                  onClick: () => openWorkbenchVendorFeedback(row),
                },
            {
              label: '验证',
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
              variant: 'outline',
              disabled: !hasPoc,
              onClick: () => openWorkbenchVulnVerify(row),
            },
            {
              label: '生成工单',
              icon: <ClipboardPlus className="w-3.5 h-3.5" />,
              variant: 'outline',
              onClick: () => submitWorkbenchKeyVulnTicket(row),
            },
            {
              label: '详情',
              icon: <ChevronRight className="w-3.5 h-3.5" />,
              variant: 'ghost',
              onClick: () => openKeyVulnDetail(row),
            },
          ],
        };
      }
      case 'high-risk-ports': {
        const row = filteredHighPorts[focusedIndex];
        if (!row) return null;
        const exposed = row.exposure === '公网暴露';
        const createPortTicket = () => {
          const { ticket, isNew } = createSingleRiskIncident({
            assetIp: row.ip,
            hostname: row.hostname,
            businessUnit: row.businessUnit,
            owner: row.owner,
            sourceModule: '暴露面',
            priority: exposed ? 'critical' : 'high',
            riskItem: {
              id: row.id,
              dimension: 'port',
              port: row.port,
              protocol: row.protocol,
              service: row.service,
              version: row.version,
              portType: '高危端口',
              exposureLabel: exposed ? '公网暴露' : '未暴露',
              liveness: 'unknown',
              linkedVulnCves: [],
              reason: row.reason,
              remediation: '核查端口必要性，收敛访问源，并处理关联漏洞。',
              status: 'open',
            },
          });
          setSelectedTicketId(ticket.id);
          pushToast(
            'success',
            isNew ? '已生成高危端口工单' : '该端口已有未完成工单',
            `${ticket.id} · ${row.ip}:${row.port}`,
          );
        };
        return {
          id: row.id,
          kicker: row.ip,
          title: row.service,
          summary: row.version,
          severityNode: (
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
              <span
                className={`font-mono tabular-nums text-[13px] ${
                  exposed ? 'text-rose-600 dark:text-rose-400' : 'text-slate-800 dark:text-white'
                }`}
              >
                {row.port}
              </span>
              <Globe
                className={`w-3.5 h-3.5 ${
                  exposed ? 'text-rose-500 dark:text-rose-400' : 'text-slate-400 dark:text-slate-500'
                }`}
              />
            </span>
          ),
          specs: [
            {
              label: '协议',
              value: row.protocol,
              mono: true,
              icon: <Layers className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '版本',
              value: row.version,
              mono: true,
              icon: <Cpu className="w-3.5 h-3.5 text-sky-500" />,
            },
            {
              label: '关联漏洞',
              value: String(row.linkedVulns),
              mono: true,
              toneClass: row.linkedVulns > 0 ? 'text-rose-600 dark:text-rose-400' : undefined,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />,
            },
            {
              label: '责任人',
              value: row.owner,
              subValue: row.agentInstalled ? 'Agent 已安装' : '未安装 Agent',
              icon: <UserCheck className="w-3.5 h-3.5 text-emerald-500" />,
            },
          ],
          adviceSteps: [
            `${exposed ? '公网暴露' : '未暴露'}端口 ${row.port}，服务 ${row.service}`,
            `${row.protocol} · ${row.version}，关联漏洞 ${row.linkedVulns}`,
            `责任人 ${row.owner}，${row.agentInstalled ? 'Agent 已安装' : '未安装 Agent'}`,
          ],
          footerActions: [
            isPortConverged(row)
              ? {
                  label: '已收敛',
                  icon: <CheckCircle2 className="w-3.5 h-3.5" />,
                  variant: 'ghost',
                  disabled: true,
                  onClick: () => {},
                }
              : {
                  label: '收敛',
                  icon: <ShieldBan className="w-3.5 h-3.5" />,
                  variant: 'subtle',
                  onClick: () => openConverge(row, `${row.ip}:${row.port}`),
                },
            {
              label: '生成工单',
              icon: <ClipboardPlus className="w-3.5 h-3.5" />,
              variant: 'outline',
              onClick: createPortTicket,
            },
            {
              label: '详情',
              icon: <ChevronRight className="w-3.5 h-3.5" />,
              variant: 'ghost',
              onClick: () => setPortDetailRow(row),
            },
          ],
        };
      }
      case 'weak-passwords': {
        const row = filteredWeak[focusedIndex];
        if (!row) return null;
        const advice = weakPasswordAdvice(row);
        const createWeakTicket = () => {
          const { ticket, isNew } = createSingleRiskIncident({
            assetIp: row.assetIp,
            hostname: row.hostname,
            businessUnit: row.businessUnit,
            owner: row.owner,
            sourceModule: '两高一弱',
            priority: row.strength === '极弱' ? 'critical' : 'high',
            extraNote: advice.steps.join(''),
            riskItem: {
              id: row.id,
              dimension: 'weak-password',
              title: row.title,
              account: row.account,
              protocol: row.protocol,
              service: row.service,
              maskedSecret: row.maskedSecret,
              description: `${row.account}：${row.maskedSecret}`,
              remediation: advice.steps.join(''),
              notified: row.notified,
              status: row.status === '已整改' ? 'resolved' : 'open',
            },
          });
          setSelectedTicketId(ticket.id);
          pushToast(
            'success',
            isNew ? '已生成弱口令工单' : '该风险已有未完成工单',
            `${ticket.id} · ${row.assetIp} · ${row.account}`,
          );
        };
        return {
          id: row.id,
          kicker: row.assetIp,
          title: row.title,
          summary: advice.summary,
          adviceTitle: '修复建议',
          severityNode: (
            <span className="text-xs font-semibold text-violet-700 dark:text-violet-300">
              {row.account}
              <span className="text-slate-400 dark:text-slate-500 font-normal">：</span>
              <span className="font-mono">{row.maskedSecret}</span>
            </span>
          ),
          specs: [
            {
              label: 'IP',
              value: row.assetIp,
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: '账号：密码',
              value: `${row.account}：${row.maskedSecret}`,
              mono: true,
              icon: <KeyRound className="w-3.5 h-3.5 text-amber-500" />,
            },
            {
              label: '服务 / 协议',
              value: `${row.service} · ${row.protocol}`,
              subValue: `${row.strength}口令 · ${row.notified ? '已通知整改' : '待通知整改'}`,
              toneClass: row.strength === '极弱' ? 'text-rose-600 dark:text-rose-400' : undefined,
              icon: <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />,
            },
            {
              label: '负责人',
              value: row.owner,
              icon: <UserCheck className="w-3.5 h-3.5 text-sky-500" />,
            },
          ],
          adviceSteps: [advice.steps[0], advice.steps[1], advice.steps[2]],
          footerActions: [
            {
              label: '生成工单',
              icon: <ClipboardPlus className="w-3.5 h-3.5" />,
              variant: 'subtle',
              onClick: createWeakTicket,
            },
            {
              label: '导出',
              icon: <FileDown className="w-3.5 h-3.5" />,
              variant: 'outline',
              onClick: () => {
                downloadWeakPasswordNotice(row);
                pushToast('success', '已导出整改通知单', `${row.title} · ${row.assetIp}`);
              },
            },
            {
              label: '验证',
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
              variant: 'outline',
              onClick: () => openWeakVerify(row),
            },
            {
              label: '详情',
              icon: <ChevronRight className="w-3.5 h-3.5" />,
              variant: 'ghost',
              onClick: () => setWeakDetailRow(row),
            },
          ],
        };
      }
      case 'attack-surface': {
        const row = filteredSurface[focusedIndex];
        if (!row) return null;
        const agentLabel =
          row.agentStatus === '在线'
            ? 'Agent 已安装'
            : row.agentStatus === '离线'
              ? 'Agent 离线'
              : '未安装 Agent';
        const createSurfaceTicket = () => {
          const result = submitAttackSurfaceTicket(row, createAttackSurfaceIncident);
          setSelectedTicketId(result.ticket.id);
          pushToast(
            'success',
            result.isNew ? '已生成攻击面工单' : '该端口已有未完成攻击面工单',
            `${result.ticket.id} · ${row.ip}:${row.port}`,
          );
        };
        return {
          id: row.id,
          kicker: row.ip,
          title: row.service,
          summary: row.hostname,
          severityNode: (
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold">
              <span
                className={`font-mono tabular-nums text-[13px] ${
                  row.exposed ? 'text-rose-600 dark:text-rose-400' : 'text-slate-800 dark:text-white'
                }`}
              >
                {row.port}
              </span>
              <Globe
                className={`w-3.5 h-3.5 ${
                  row.exposed
                    ? 'text-rose-500 dark:text-rose-400'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              />
            </span>
          ),
          specs: [
            {
              label: '服务 · 主机',
              value: row.service,
              subValue: row.hostname,
              icon: <Monitor className="w-3.5 h-3.5 text-violet-500" />,
            },
            {
              label: 'Agent 状态',
              value: agentLabel,
              toneClass:
                row.agentStatus === '在线'
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : row.agentStatus === '离线'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-500 dark:text-slate-400',
              icon: <Cpu className="w-3.5 h-3.5 text-emerald-500" />,
            },
            {
              label: '风险数量',
              value: `${row.highRiskPort ? '高危端口' : '非高危端口'} · ${row.vulnCount} 个漏洞`,
              subValue: `关键漏洞 ${row.keyVulnCount} · 弱口令 ${row.weakPasswordCount}`,
              mono: true,
              toneClass: row.keyVulnCount > 0 ? 'text-rose-600 dark:text-rose-400' : undefined,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />,
            },
            {
              label: '责任人',
              value: row.owner,
              icon: <UserCheck className="w-3.5 h-3.5 text-sky-500" />,
            },
          ],
          adviceSteps: [
            `${row.exposed ? '公网暴露' : '未暴露'}端口 ${row.port}，${row.service} · ${row.hostname}`,
            `${row.highRiskPort ? '高危端口' : '非高危端口'}，漏洞 ${row.vulnCount}，关键漏洞 ${row.keyVulnCount}，弱口令 ${row.weakPasswordCount}`,
            `${agentLabel}，责任人 ${row.owner}`,
          ],
          footerActions: [
            ...(isPortConverged(row)
              ? []
              : [
                  {
                    label: '收敛',
                    icon: <ShieldBan className="w-3.5 h-3.5" />,
                    variant: 'subtle' as const,
                    onClick: () =>
                      openConverge({ id: row.id, ip: row.ip, port: row.port }, `${row.ip}:${row.port}`),
                  },
                ]),
            {
              label: '生成工单',
              icon: <ClipboardPlus className="w-3.5 h-3.5" />,
              variant: 'outline',
              onClick: createSurfaceTicket,
            },
            {
              label: '详情',
              icon: <ChevronRight className="w-3.5 h-3.5" />,
              variant: 'ghost',
              onClick: () => openSurfaceDetail(row),
            },
          ],
        };
      }
    }
  }, [
    focusedIndex,
    activeItemsList,
    activeQueue,
    filteredThreatAlerts,
    filteredPolicyBlocks,
    filteredDiscovery,
    filteredHighVulns,
    filteredHighPorts,
    filteredWeak,
    filteredSurface,
    whitelistSet,
    feedbackSubmittedVulnIds,
    convergedTargetIds,
  ]);

  // 每个队列左侧独立卡片的语义指标可视化（放大图形与关键指标占比，精简冗余脚注）
  const renderQueueSemanticViz = () => {
    const ringRadius = 27;
    const ringCircumference = 2 * Math.PI * ringRadius;

    switch (activeQueue) {
      case 'threat-alerts': {
        const total = Math.max(1, threatStats.pendingTotal);
        const exploitPct = Math.round((threatStats.exploitPending / total) * 100);
        const dashOffset = ringCircumference * (1 - threatStats.exploitPending / total);
        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldAlert className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  待处置向量
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-violet-600 dark:text-violet-300 font-semibold shrink-0">
                利用 {exploitPct}%
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3.5">
              <div className="flex-1 flex items-center gap-5 min-h-[104px]">
                <div className="relative w-[104px] h-[104px] shrink-0 flex items-center justify-center">
                  <svg className="w-[104px] h-[104px] -rotate-90" viewBox="0 0 68 68" aria-hidden="true">
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-sky-500/25 dark:stroke-sky-400/20"
                      strokeWidth="5.75"
                    />
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-violet-600 dark:stroke-violet-400 transition-all duration-300"
                      strokeWidth="5.75"
                      strokeLinecap="round"
                      strokeDasharray={ringCircumference}
                      strokeDashoffset={dashOffset}
                    />
                  </svg>
                  <span className="absolute font-mono tabular-nums text-[18px] font-bold text-slate-800 dark:text-slate-100">
                    {exploitPct}%
                  </span>
                </div>
                <div className="min-w-0 flex flex-col gap-1">
                  <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                    {threatStats.pendingTotal}
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    项待处置告警
                  </span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-gradient-to-b from-violet-500 to-indigo-600 shrink-0" />
                    漏洞利用
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-violet-700 dark:text-violet-300">
                    {threatStats.exploitPending} 项
                  </span>
                </div>
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-sky-500 shrink-0" />
                    扫描探测
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-sky-600 dark:text-sky-400">
                    {threatStats.scanPending} 项
                  </span>
                </div>
              </div>
            </div>
          </div>
        );
      }

      case 'policy-blocks': {
        const logs = POLICY_BLOCK_LOGS.filter((r) => r.action === '阻断');
        const total = Math.max(1, logs.length);
        const unwhitelisted = logs.filter((r) => !whitelistSet.has(r.srcIp)).length;
        const whitelisted = logs.length - unwhitelisted;
        const unwhitelistedPct = Math.round((unwhitelisted / total) * 100);
        const dashOffset = ringCircumference * (1 - unwhitelisted / total);

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldBan className="w-4 h-4 text-rose-600 dark:text-rose-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  阻断源核查
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-semibold shrink-0">
                100% 拦截
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3.5">
              <div className="flex-1 flex items-center gap-5 min-h-[104px]">
                <div className="relative w-[104px] h-[104px] shrink-0 flex items-center justify-center">
                  <svg className="w-[104px] h-[104px] -rotate-90" viewBox="0 0 68 68" aria-hidden="true">
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-emerald-500/28 dark:stroke-emerald-400/25"
                      strokeWidth="5.75"
                    />
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-rose-500 dark:stroke-rose-400 transition-all duration-300"
                      strokeWidth="5.75"
                      strokeLinecap="round"
                      strokeDasharray={ringCircumference}
                      strokeDashoffset={dashOffset}
                    />
                  </svg>
                  <span className="absolute font-mono tabular-nums text-[18px] font-bold text-slate-800 dark:text-slate-100">
                    {unwhitelistedPct}%
                  </span>
                </div>
                <div className="min-w-0 flex flex-col gap-1">
                  <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                    {logs.length}
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    条策略阻断
                  </span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-rose-500 shrink-0" />
                    未加白源
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-rose-600 dark:text-rose-400">
                    {unwhitelisted} 项
                  </span>
                </div>
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-emerald-500 shrink-0" />
                    已加白源
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-emerald-600 dark:text-emerald-400">
                    {whitelisted} 项
                  </span>
                </div>
              </div>
            </div>
          </div>
        );
      }

      case 'new-discovery': {
        const relCount = unconfirmedRelations.length;
        const assetCount = discoveryItems.filter((i) => i.kind === 'asset').length;
        const svcCount = discoveryItems.filter((i) => i.kind === 'service').length;
        const maxPart = Math.max(1, relCount, assetCount, svcCount);
        const rows = [
          { label: '基线异常', count: relCount, bar: 'from-amber-500 to-orange-400', text: 'text-amber-600 dark:text-amber-400' },
          { label: '新主机', count: assetCount, bar: 'from-violet-600 to-indigo-500', text: 'text-violet-700 dark:text-violet-300' },
          { label: '高危新服务', count: svcCount, bar: 'from-sky-500 to-cyan-400', text: 'text-sky-600 dark:text-sky-400' },
        ];

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <Telescope className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  新发现构成
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-semibold shrink-0">
                基线 {confirmedBaselineCount}
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3">
              <div className="flex-1 flex items-center gap-2.5 min-h-[88px]">
                <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                  {discoveryItems.length}
                </span>
                <span className="text-[13px] font-medium text-slate-500 dark:text-slate-400">
                  项待确认发现
                </span>
              </div>

              <div className="space-y-2">
                {rows.map((item) => (
                  <div key={item.label} className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2 space-y-1.5">
                    <div className="flex items-center justify-between text-[12.5px]">
                      <span className="text-slate-700 dark:text-slate-200 font-medium">{item.label}</span>
                      <span className={`font-mono tabular-nums text-[13px] font-bold ${item.text}`}>
                        {item.count} 项
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-200/75 dark:bg-white/[0.08] overflow-hidden">
                      <div
                        className={`h-full rounded-full bg-gradient-to-r ${item.bar} transition-all duration-300`}
                        style={{ width: `${Math.max(item.count > 0 ? 12 : 0, Math.round((item.count / maxPart) * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        );
      }

      case 'high-risk-vulns': {
        const pending = openVulnAll;
        const total = Math.max(1, pending.length);
        const unissuedCount = pending.filter((v) => v.ruleAction === '暂无规则').length;
        const alertRuleCount = pending.filter((v) => v.ruleAction === '告警').length;
        const blockRuleCount = pending.filter((v) => v.ruleAction === '阻断').length;
        const issuedCount = alertRuleCount + blockRuleCount;
        const rulePct = Math.round((issuedCount / total) * 100);
        const tiers = [
          { label: '未下发规则', count: unissuedCount, bar: 'from-slate-400 to-slate-300', text: 'text-slate-600 dark:text-slate-300' },
          { label: '告警规则', count: alertRuleCount, bar: 'from-amber-500 to-orange-400', text: 'text-amber-600 dark:text-amber-400' },
          { label: '阻断规则', count: blockRuleCount, bar: 'from-rose-500 to-rose-400', text: 'text-rose-600 dark:text-rose-400' },
        ];

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <Activity className="w-4 h-4 text-rose-600 dark:text-rose-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  规则覆盖
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-semibold shrink-0">
                已下发 {rulePct}%
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3">
              <div className="flex-1 flex items-center gap-2.5 min-h-[72px]">
                <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                  {pending.length}
                </span>
                <span className="text-[13px] font-medium text-slate-500 dark:text-slate-400">
                  项未修复漏洞
                </span>
              </div>

              <div className="space-y-1.5">
                {tiers.map((t) => (
                  <div key={t.label} className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-1.5 space-y-1">
                    <div className="flex items-center justify-between text-[12.5px]">
                      <span className="text-slate-700 dark:text-slate-200 font-medium">{t.label}</span>
                      <span className={`font-mono tabular-nums text-[13px] font-bold ${t.text}`}>
                        {t.count} 项
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-200/75 dark:bg-white/[0.08] overflow-hidden">
                      <div
                        className={`h-full rounded-full bg-gradient-to-r ${t.bar} transition-all duration-300`}
                        style={{ width: `${Math.max(t.count > 0 ? 12 : 0, Math.round((t.count / total) * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        );
      }

      case 'high-risk-ports': {
        const total = Math.max(1, openPortAll.length);
        const installedCount = openPortAll.filter((p) => p.agentInstalled).length;
        const missingCount = Math.max(0, openPortAll.length - installedCount);
        const installedPct = Math.round((installedCount / total) * 100);
        const dashOffset = ringCircumference * (1 - installedCount / total);

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  Agent 安装
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-semibold shrink-0">
                已装 {installedPct}%
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3.5">
              <div className="flex-1 flex items-center gap-5 min-h-[104px]">
                <div className="relative w-[104px] h-[104px] shrink-0 flex items-center justify-center">
                  <svg className="w-[104px] h-[104px] -rotate-90" viewBox="0 0 68 68" aria-hidden="true">
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-slate-300/60 dark:stroke-white/15"
                      strokeWidth="5.75"
                    />
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-emerald-500 dark:stroke-emerald-400 transition-all duration-300"
                      strokeWidth="5.75"
                      strokeLinecap="round"
                      strokeDasharray={ringCircumference}
                      strokeDashoffset={dashOffset}
                    />
                  </svg>
                  <span className="absolute font-mono tabular-nums text-[18px] font-bold text-slate-800 dark:text-slate-100">
                    {installedPct}%
                  </span>
                </div>
                <div className="min-w-0 flex flex-col gap-1">
                  <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                    {openPortAll.length}
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    个高危端口
                  </span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-emerald-500 shrink-0" />
                    已安装 Agent
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-emerald-600 dark:text-emerald-400">
                    {installedCount} 个
                  </span>
                </div>
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-slate-400 shrink-0" />
                    未安装 Agent
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-slate-700 dark:text-slate-200">
                    {missingCount} 个
                  </span>
                </div>
              </div>
            </div>
          </div>
        );
      }

      case 'weak-passwords': {
        const unfixedCount = weakAll.length;
        const verifiedCount = WEAK_PASSWORDS.filter(
          (w) => w.status === '已整改' || handledWeak.includes(w.id),
        ).length;
        const total = Math.max(1, unfixedCount + verifiedCount);
        const verifiedPct = Math.round((verifiedCount / total) * 100);
        const dashOffset = ringCircumference * (1 - verifiedCount / total);

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <KeyRound className="w-4 h-4 text-amber-600 dark:text-amber-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  修复验证
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-semibold shrink-0">
                已修复 {verifiedPct}%
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3.5">
              <div className="flex-1 flex items-center gap-5 min-h-[104px]">
                <div className="relative w-[104px] h-[104px] shrink-0 flex items-center justify-center">
                  <svg className="w-[104px] h-[104px] -rotate-90" viewBox="0 0 68 68" aria-hidden="true">
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-amber-500/22 dark:stroke-amber-400/20"
                      strokeWidth="5.75"
                    />
                    <circle
                      cx="34"
                      cy="34"
                      r={ringRadius}
                      fill="none"
                      className="stroke-emerald-500 dark:stroke-emerald-400 transition-all duration-300"
                      strokeWidth="5.75"
                      strokeLinecap="round"
                      strokeDasharray={ringCircumference}
                      strokeDashoffset={dashOffset}
                    />
                  </svg>
                  <span className="absolute font-mono tabular-nums text-[18px] font-bold text-slate-800 dark:text-slate-100">
                    {verifiedPct}%
                  </span>
                </div>
                <div className="min-w-0 flex flex-col gap-1">
                  <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                    {unfixedCount}
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    项未修复弱口令
                  </span>
                </div>
              </div>

              <div className="space-y-2">
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-200 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-amber-500 shrink-0" />
                    未修复
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-amber-600 dark:text-amber-400">
                    {unfixedCount} 项
                  </span>
                </div>
                <div className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-2.5 flex items-center justify-between text-[12.5px]">
                  <span className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 font-medium">
                    <span className="w-2.5 h-2.5 rounded-[3px] bg-emerald-500 shrink-0" />
                    验证已修复
                  </span>
                  <span className="font-mono tabular-nums text-[13.5px] font-bold text-emerald-600 dark:text-emerald-400">
                    {verifiedCount} 项
                  </span>
                </div>
              </div>
            </div>
          </div>
        );
      }

      case 'attack-surface': {
        const total = Math.max(1, surfaceAll.length);
        const publicCount = surfaceAll.filter((s) => s.exposed).length;
        const highPortCount = surfaceAll.filter((s) => s.highRiskPort).length;
        const keyVulnFaceCount = surfaceAll.filter((s) => s.keyVulnCount > 0).length;
        const totalLinkedRisks = surfaceAll.reduce(
          (sum, s) => sum + s.vulnCount + s.weakPasswordCount,
          0,
        );
        const bars = [
          {
            label: '公网暴露',
            count: publicCount,
            pct: Math.round((publicCount / total) * 100),
            bar: 'from-rose-500 to-rose-400',
            text: 'text-rose-600 dark:text-rose-400',
          },
          {
            label: '高危端口',
            count: highPortCount,
            pct: Math.round((highPortCount / total) * 100),
            bar: 'from-violet-500 to-violet-400',
            text: 'text-violet-600 dark:text-violet-400',
          },
          {
            label: '含关键漏洞',
            count: keyVulnFaceCount,
            pct: Math.round((keyVulnFaceCount / total) * 100),
            bar: 'from-amber-500 to-orange-400',
            text: 'text-amber-600 dark:text-amber-400',
          },
        ];

        return (
          <div className="h-full flex flex-col justify-between">
            <div className="mx-4 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <Crosshair className="w-4 h-4 text-rose-600 dark:text-rose-300 shrink-0" />
                <span className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display truncate">
                  攻击面聚合
                </span>
              </div>
              <span className="text-[11.5px] font-mono tabular-nums text-rose-600 dark:text-rose-300 font-semibold shrink-0">
                {totalLinkedRisks} 项隐患
              </span>
            </div>

            <div className="px-4 pt-3 pb-4 flex-1 flex flex-col justify-between gap-3.5">
              <div className="flex-1 flex items-center gap-2.5 min-h-[88px]">
                <span className="font-display font-mono tabular-nums text-[42px] font-bold tracking-tight text-slate-900 dark:text-white leading-none">
                  {surfaceAll.length}
                </span>
                <span className="text-[13px] font-medium text-slate-500 dark:text-slate-400">
                  处暴露风险面
                </span>
              </div>

              <div className="space-y-1.5">
                {bars.map((item) => (
                  <div key={item.label} className="rounded-xl bg-slate-50/95 dark:bg-white/[0.035] px-3.5 py-1.5 space-y-1">
                    <div className="flex items-center justify-between text-[12.5px]">
                      <span className="text-slate-700 dark:text-slate-200 font-medium">{item.label}</span>
                      <span className={`font-mono tabular-nums text-[13.5px] font-bold ${item.text}`}>
                        {item.count} 处
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-200/75 dark:bg-white/[0.08] overflow-hidden">
                      <div
                        className={`h-full rounded-full bg-gradient-to-r ${item.bar} transition-all duration-300`}
                        style={{ width: `${Math.max(item.count > 0 ? 12 : 0, item.pct)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        );
      }
    }
  };

  // 当前队列对应的 AegisTable 列与操作（字段对齐各所属页面，按列语义区分样式）
  const renderQueueTable = () => {
    const emptyText =
      activeItemsList.length > 0
        ? '其余条目已在上方重点待办中展示'
        : '当前筛选条件下暂无待处理条目';
    const currentFocusKey = focusId;

    switch (activeQueue) {
      case 'threat-alerts': {
        const pageRows = filteredThreatAlerts
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const openThreatDetail = (r: WorkbenchThreatAlertRow) => {
          if (r.kind === 'exploit' && r.exploitGroupKey) {
            setInspectScanSrcIp(null);
            setInspectExploitGroupKey(r.exploitGroupKey);
            return;
          }
          if (r.scanSrcIp) {
            setInspectExploitGroupKey(null);
            setInspectScanSrcIp(r.scanSrcIp);
          }
        };

        const openThreatDisposition = (r: WorkbenchThreatAlertRow) => {
          if (r.kind === 'exploit' && r.latestExploitAlert) {
            setLinkageTarget({
              alertId: r.latestExploitAlert.id,
              alertIds: r.exploitAlertIds?.length
                ? r.exploitAlertIds
                : [r.latestExploitAlert.id],
            });
            return;
          }
          if (r.scanSrcIp) {
            setScanDispositionSrcIp(r.scanSrcIp);
          }
        };

        const columns: AegisTableColumn<WorkbenchThreatAlertRow>[] = [
          {
            key: 'name',
            header: '告警名称 / 分类',
            widthClass: 'w-full max-w-0',
            render: (row) => {
              const kindLabel = row.kind === 'exploit' ? '漏洞利用' : '扫描探测';
              const kindClass =
                row.kind === 'exploit'
                  ? 'text-violet-600 dark:text-violet-400'
                  : 'text-sky-600 dark:text-sky-400';
              return (
                <div className="min-w-0">
                  <p
                    title={row.name}
                    className="text-[13px] font-semibold text-slate-900 dark:text-white truncate leading-5"
                  >
                    {row.name}
                  </p>
                  <div className="mt-0.5 flex items-center gap-1.5 min-w-0 text-[11px] leading-4">
                    <span className={`shrink-0 font-medium ${kindClass}`}>{kindLabel}</span>
                    <span className="shrink-0 text-slate-300 dark:text-slate-600">·</span>
                    <span className="min-w-0 font-mono text-slate-400 dark:text-slate-500 truncate">
                      {row.subMeta}
                    </span>
                  </div>
                </div>
              );
            },
          },
          {
            key: 'srcIp',
            header: '攻击源 IP',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => {
              const copyId = `threat-src-${row.id}`;
              const isCopied = copiedBlockIpKey === copyId;
              return (
                <div className="min-w-0 whitespace-nowrap group/ip">
                  <div className="flex items-center gap-1.5 leading-5">
                    <span className="font-mono text-[12.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                      {row.srcIp}
                    </span>
                    <button
                      type="button"
                      aria-label={`复制源 IP ${row.srcIp}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (typeof navigator !== 'undefined' && navigator.clipboard) {
                          navigator.clipboard.writeText(row.srcIp).catch(() => {});
                        }
                        setCopiedBlockIpKey(copyId);
                        window.setTimeout(() => {
                          setCopiedBlockIpKey((prev) => (prev === copyId ? null : prev));
                        }, 1500);
                      }}
                      className={`p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-opacity ${
                        isCopied
                          ? 'opacity-100 text-emerald-600 dark:text-emerald-400'
                          : 'opacity-0 group-hover/ip:opacity-100 focus-visible:opacity-100'
                      }`}
                    >
                      {isCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </div>
                  <div className="mt-0.5 flex items-center gap-1.5 text-[11px] leading-4">
                    <span
                      className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                        row.srcMeta.hasAgent
                          ? 'bg-emerald-500'
                          : 'bg-slate-300 dark:bg-slate-600'
                      }`}
                    />
                    <span
                      className={
                        row.srcMeta.hasAgent
                          ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                          : 'text-slate-400 dark:text-slate-500'
                      }
                    >
                      {row.srcMeta.hasAgent ? 'Agent 在线' : '未装 Agent'}
                    </span>
                    <span className="font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                      :{row.srcPort}
                    </span>
                  </div>
                </div>
              );
            },
          },
          {
            key: 'dst',
            header: '受害目的',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => (
              <div className="min-w-0 max-w-[240px]">
                <div className="font-mono text-[12px] font-medium text-slate-800 dark:text-slate-200 tabular-nums leading-5 truncate">
                  {row.primaryDst}
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 truncate leading-4">
                  {row.dstSubtext}
                </div>
              </div>
            ),
          },
          {
            key: 'hitCount',
            header: '命中',
            align: 'right',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => (
              <div className="whitespace-nowrap">
                <div className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums leading-5">
                  {row.hitCount}
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                  次
                </div>
              </div>
            ),
          },
          {
            key: 'latestTime',
            header: '最近发生',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => {
              const parts = row.latestTime.trim().split(/\s+/);
              const date = parts.length >= 2 ? parts[0] : '';
              const time = parts.length >= 2 ? parts[1] : row.latestTime;
              return (
                <div className="whitespace-nowrap font-mono tabular-nums">
                  <div className="text-[12px] font-medium text-slate-800 dark:text-slate-200 leading-5">
                    {time}
                  </div>
                  {date && (
                    <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                      {date}
                    </div>
                  )}
                </div>
              );
            },
          },
          {
            key: 'action',
            header: '动作 / 结果',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => {
              const actionColor =
                row.ruleAction === 'BLOCK'
                  ? 'text-rose-600 dark:text-rose-400'
                  : row.ruleAction === 'ALERT'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-600 dark:text-slate-300';
              return (
                <div className="whitespace-nowrap">
                  <div className={`text-[12px] font-semibold leading-5 ${actionColor}`}>
                    {row.actionText}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                    {row.blockResult}
                  </div>
                </div>
              );
            },
          },
          {
            key: 'status',
            header: '处置状态',
            widthClass: 'w-[1%] whitespace-nowrap',
            render: (row) => {
              const bucket =
                row.statusTone === 'pending'
                  ? '待处置'
                  : row.statusTone === 'done'
                    ? '已处置'
                    : '已忽略';
              const badgeClass =
                row.statusTone === 'pending'
                  ? 'bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-500/15 dark:text-amber-200 dark:border-amber-500/40'
                  : row.statusTone === 'done'
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/12 dark:text-emerald-300 dark:border-emerald-500/35'
                    : 'bg-slate-100 text-slate-500 border-slate-200 dark:bg-white/[0.04] dark:text-slate-400 dark:border-white/[0.08]';
              return (
                <span
                  className={`inline-flex items-center h-[20px] px-1.5 rounded-md border text-[11px] font-semibold leading-none whitespace-nowrap ${badgeClass}`}
                >
                  {bucket}
                </span>
              );
            },
          },
        ];

        const rowActions: AegisTableRowAction<WorkbenchThreatAlertRow>[] = [
          {
            id: 'linkage',
            label: '联动处置',
            tone: 'primary',
            icon: <ShieldAlert className="w-3 h-3" />,
            onClick: openThreatDisposition,
          },
          {
            id: 'detail',
            label: '详情',
            tone: 'default',
            icon: <Eye className="w-3 h-3" />,
            onClick: openThreatDetail,
          },
        ];

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={2}
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={openThreatDetail}
            rowActions={rowActions}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07] [&_th]:px-3 [&_td]:px-3 [&_th:first-child]:pl-4 [&_td:first-child]:pl-4 [&_th:last-child]:pr-4 [&_td:last-child]:pr-4"
          />
        );
      }

      case 'policy-blocks': {
        const pageRows = filteredPolicyBlocks
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<PolicyBlockLog>[] = [
          {
            key: 'policyName',
            header: '策略名称 / 阻断原因',
            render: (row) => (
              <div className="min-w-0">
                <p
                  title={row.policyName}
                  className="text-[13px] font-semibold text-slate-900 dark:text-white truncate max-w-[220px] xl:max-w-[280px] leading-5"
                >
                  {row.policyName}
                </p>
                <p
                  title={row.reason}
                  className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[240px] xl:max-w-[300px] leading-4"
                >
                  {row.reason}
                </p>
              </div>
            ),
          },
          {
            key: 'srcIp',
            header: '攻击源 IP',
            render: (row) => {
              const whitelisted = whitelistSet.has(row.srcIp);
              const copyId = `policy-src-${row.id}`;
              const isCopied = copiedBlockIpKey === copyId;
              return (
                <div className="min-w-0 whitespace-nowrap group/ip">
                  <div className="flex items-center gap-1.5 leading-5">
                    <span className="font-mono text-[12.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                      {row.srcIp}
                    </span>
                    <button
                      type="button"
                      aria-label={`复制源 IP ${row.srcIp}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (typeof navigator !== 'undefined' && navigator.clipboard) {
                          navigator.clipboard.writeText(row.srcIp).catch(() => {});
                        }
                        setCopiedBlockIpKey(copyId);
                        window.setTimeout(() => {
                          setCopiedBlockIpKey((prev) => (prev === copyId ? null : prev));
                        }, 1500);
                      }}
                      className={`p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-opacity ${
                        isCopied
                          ? 'opacity-100 text-emerald-600 dark:text-emerald-400'
                          : 'opacity-0 group-hover/ip:opacity-100 focus-visible:opacity-100'
                      }`}
                    >
                      {isCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </div>
                  <div className="mt-0.5 text-[11px] leading-4">
                    {whitelisted ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                        <span>已加入白名单</span>
                      </span>
                    ) : (
                      <span className="text-slate-400 dark:text-slate-500">策略命中源</span>
                    )}
                  </div>
                </div>
              );
            },
          },
          {
            key: 'dst',
            header: '受访目的',
            render: (row) => (
              <div className="min-w-0 whitespace-nowrap font-mono tabular-nums">
                <div className="text-[12.5px] font-medium text-slate-800 dark:text-slate-200 leading-5">
                  {row.dstIp}:{row.dstPort}
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                  目的端口 {row.dstPort}
                </div>
              </div>
            ),
          },
          {
            key: 'action',
            header: '执行动作',
            render: () => (
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-rose-500/25 dark:border-rose-400/30 bg-rose-500/10 text-[11px] font-semibold whitespace-nowrap leading-4 text-rose-700 dark:text-rose-300">
                <ShieldBan className="w-3 h-3 shrink-0" />
                <span>阻断</span>
              </span>
            ),
          },
          {
            key: 'time',
            header: '触发时间',
            render: (row) => {
              const [date, time] = row.time.trim().split(/\s+/);
              return (
                <div className="whitespace-nowrap font-mono tabular-nums">
                  <div className="text-[12px] font-medium text-slate-700 dark:text-slate-200 leading-5">
                    {time || row.time}
                  </div>
                  {date && time && (
                    <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 leading-4">
                      {date}
                    </div>
                  )}
                </div>
              );
            },
          },
        ];

        const rowActions: AegisTableRowAction<PolicyBlockLog>[] = [
          {
            id: 'analyze',
            label: '分析处置',
            tone: 'primary',
            icon: <Telescope className="w-3 h-3" />,
            onClick: (r) => setSourceEgressRow(r),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={2}
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={rowActions}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }

      case 'new-discovery': {
        const pageRows = filteredDiscovery
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<DiscoveryEntry>[] = [
          {
            key: 'kind',
            header: '类型',
            render: (item) => <DiscoveryKindCell kind={item.kind} />,
          },
          {
            key: 'target',
            header: '资产名称 / 服务',
            render: (item) => {
              const titleText =
                item.kind === 'relation'
                  ? `${item.raw.srcIp} → ${item.raw.dstIp}:${item.raw.dstPort}`
                  : item.kind === 'asset'
                    ? item.raw.name
                    : `${item.raw.service} :${item.raw.port}`;
              return (
                <span
                  title={titleText}
                  className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[180px] xl:max-w-[220px]"
                >
                  {item.kind === 'relation' ? (
                    <span className="font-mono text-[12px]">{titleText}</span>
                  ) : item.kind === 'asset' ? (
                    item.raw.name
                  ) : (
                    <>
                      {item.raw.service}
                      <span className="ml-1 font-mono tabular-nums text-[12px] text-slate-400 dark:text-slate-400">
                        :{item.raw.port}
                      </span>
                    </>
                  )}
                </span>
              );
            },
          },
          {
            key: 'ip',
            header: '资产 IP',
            render: (item) => (
              <AssetEndpointCell
                ip={item.kind === 'relation' ? item.raw.dstIp : item.raw.ip}
                port={item.kind === 'relation' ? item.raw.dstPort : undefined}
              />
            ),
          },
          {
            key: 'subnet',
            header: '安全域 / 暴露',
            render: (item) =>
              item.kind === 'relation' ? (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded-md bg-amber-500/12 border border-amber-500/25 text-[11px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap leading-4">
                  {item.raw.scopeHint}
                </span>
              ) : item.kind === 'asset' ? (
                <span
                  title={item.raw.subnet}
                  className="inline-flex items-center px-1.5 py-0.5 rounded-md bg-slate-100/85 dark:bg-white/[0.06] font-mono tabular-nums text-[11.5px] font-medium text-slate-600 dark:text-slate-300 whitespace-nowrap leading-4"
                >
                  {item.raw.subnet}
                </span>
              ) : (
                <ExposureBoundaryCell
                  isPublic={item.raw.exposure === '公网暴露'}
                  label={item.raw.exposure}
                />
              ),
          },
          {
            key: 'os',
            header: '系统 / 版本',
            render: (item) => {
              const info =
                item.kind === 'relation'
                  ? `${item.raw.protocol} · 命中 ${item.raw.hitCount} 次`
                  : item.kind === 'asset'
                    ? item.raw.os
                    : item.raw.version;
              return (
                <span
                  title={info}
                  className="text-[12px] text-slate-600 dark:text-slate-300 truncate block max-w-[140px] xl:max-w-[175px]"
                >
                  {info}
                </span>
              );
            },
          },
          {
            key: 'discoveredAt',
            header: '发现时间',
            columnClassName: 'hidden 2xl:table-cell',
            render: (item) => (
              <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {item.kind === 'relation'
                  ? item.raw.firstSeenAt.slice(5, 16)
                  : item.raw.discoveredAt.slice(5)}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={1}
            columns={columns}
            data={pageRows}
            rowKey={(item) => item.id}
            activeRowKey={currentFocusKey}
            onRowClick={(item) => setFocusId(item.id)}
            rowActions={[
              {
                id: 'analyze',
                label: '分析',
                tone: 'primary',
                hidden: (item) => item.kind === 'relation',
                onClick: (item) => {
                  if (item.kind === 'asset') {
                    openAnalyze('asset', item.raw.id, item.raw.name);
                  } else if (item.kind === 'service') {
                    openAnalyze('service', item.raw.id, `${item.raw.service} :${item.raw.port}`);
                  }
                },
              },
              {
                id: 'ingest',
                label: '入库',
                tone: 'default',
                hidden: (item) => item.kind === 'relation',
                onClick: (item) => {
                  if (item.kind === 'asset') {
                    openIngestAsset(item.raw);
                  } else if (item.kind === 'service') {
                    openIngestService(item.raw);
                  }
                },
              },
              {
                id: 'confirm-rel',
                label: '确认基线',
                tone: 'primary',
                hidden: (item) => item.kind !== 'relation',
                onClick: (item) => {
                  if (item.kind === 'relation') {
                    confirmBaselineRelation(item.raw.id);
                    pushToast(
                      'success',
                      '已确认为正常基线',
                      `${item.raw.srcIp} → ${item.raw.dstIp}:${item.raw.dstPort}`,
                    );
                  }
                },
              },
            ]}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }

      case 'high-risk-vulns': {
        const pageRows = filteredHighVulns
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<HighRiskVulnRow>[] = [
          {
            key: 'title',
            header: '漏洞名称',
            render: (r) => (
              <span
                title={r.title?.trim() || '未命名漏洞'}
                className={`text-[13px] truncate block max-w-[200px] xl:max-w-[260px] ${
                  r.title?.trim()
                    ? 'font-medium text-slate-900 dark:text-slate-100'
                    : 'text-slate-400 dark:text-slate-500 italic font-normal'
                }`}
              >
                {r.title?.trim() || '未命名漏洞'}
              </span>
            ),
          },
          {
            key: 'cve',
            header: 'CVE 编号',
            render: (r) => <CveCodeCell cve={r.cve} missingText="编号缺失" />,
          },
          {
            key: 'status',
            header: '漏洞状态',
            render: () => <VulnStatusBadge status="unfixed" />,
          },
          {
            key: 'asset',
            header: '所属资产',
            render: (r) => <AssetEndpointCell ip={r.assetIp} port={r.assetPort} />,
          },
          {
            key: 'ruleAction',
            header: '规则类型',
            render: (r) => {
              const hasPoc = r.hasExp;
              const hasRuleCap = Boolean(getVulnLinkedRule(r.linkedRuleId));
              const noRuleReasonTitle = !hasPoc
                ? '暂无可用 POC'
                : !hasRuleCap
                  ? '规则库暂无匹配规则'
                  : '待手动下发规则';
              const noRuleReasonDetail = !hasPoc
                ? '当前漏洞缺少验证 POC，暂不支持自动下发规则与在线验证，可通过「厂商反馈」提交跟进。'
                : !hasRuleCap
                  ? '已具备 POC，但当前规则库暂未收录该漏洞防护规则，可通过「厂商反馈」申请补充。'
                  : '已具备 POC 与规则库能力，可点击右侧「下发规则」启用阻断或告警防护。';
              if (r.ruleAction === '阻断') {
                return (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-rose-500/25 dark:border-rose-400/30 bg-rose-500/10 text-[11px] font-semibold leading-4 text-rose-700 dark:text-rose-300 whitespace-nowrap">
                    <ShieldBan className="w-3 h-3 shrink-0" />
                    <span>阻断</span>
                  </span>
                );
              }
              if (r.ruleAction === '告警') {
                return (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-amber-500/25 dark:border-amber-400/30 bg-amber-500/10 text-[11px] font-semibold leading-4 text-amber-700 dark:text-amber-300 whitespace-nowrap">
                    <BellRing className="w-3 h-3 shrink-0" />
                    <span>告警</span>
                  </span>
                );
              }
              return (
                <span className="relative inline-flex items-center group/norule">
                  <span
                    title={`${noRuleReasonTitle}：${noRuleReasonDetail}`}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-slate-100/85 dark:bg-white/[0.05] text-[11px] font-medium leading-4 text-slate-500 dark:text-slate-400 whitespace-nowrap cursor-help"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-slate-400 dark:bg-slate-500 shrink-0" />
                    <span>无规则</span>
                  </span>
                </span>
              );
            },
          },
          {
            key: 'deploy',
            header: '操作',
            align: 'right',
            render: (r) => {
              const hasPoc = r.hasExp;
              const hasRuleCap = Boolean(getVulnLinkedRule(r.linkedRuleId));
              const canDispatchRule = hasPoc && hasRuleCap;
              const hasRule = r.ruleAction !== '暂无规则';
              const feedbackSubmitted = feedbackSubmittedVulnIds.includes(r.id);
              const ruleButtonStyle = hasRule
                ? 'bg-transparent border-slate-200/90 dark:border-slate-700/80 text-slate-700 dark:text-slate-200 hover:border-violet-400/70 dark:hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.04]'
                : 'bg-violet-500/10 dark:bg-violet-500/20 hover:bg-violet-500/16 dark:hover:bg-violet-500/28 border-violet-500/20 dark:border-violet-400/25 text-violet-700 dark:text-violet-200';
              return (
                <span className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap">
                  {canDispatchRule ? (
                    <button
                      type="button"
                      data-rule-picker="true"
                      onClick={(e) => openVulnRulePicker(e, r.id)}
                      className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${ruleButtonStyle}`}
                    >
                      {hasRule ? (
                        <SlidersHorizontal className="w-3 h-3 shrink-0" />
                      ) : (
                        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{hasRule ? '调整规则' : '下发规则'}</span>
                      <ChevronDown className="w-3 h-3 shrink-0" />
                    </button>
                  ) : (
                    <button
                      type="button"
                      title={
                        !hasPoc
                          ? '当前漏洞缺少 POC 与防护规则，可提交厂商反馈并在漏洞情报中跟踪进度'
                          : '当前规则库暂无匹配规则，可提交厂商反馈并在漏洞情报中跟踪进度'
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        openWorkbenchVendorFeedback(r);
                      }}
                      className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.10] bg-white/80 dark:bg-white/[0.04] text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-white/[0.09] transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <MessageSquarePlus className="w-3 h-3 shrink-0" />
                      <span>{feedbackSubmitted ? '已反馈' : '厂商反馈'}</span>
                    </button>
                  )}
                  {hasPoc ? (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        openWorkbenchVulnVerify(r);
                      }}
                      className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.10] bg-white/80 dark:bg-white/[0.04] text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-white/[0.09] transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <ShieldCheck className="w-3 h-3 shrink-0" />
                      <span>验证</span>
                    </button>
                  ) : (
                    <span title="暂无可用 POC，暂不支持验证" className="inline-flex cursor-not-allowed">
                      <button
                        type="button"
                        disabled
                        className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-slate-200/70 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.02] text-xs font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap cursor-not-allowed"
                      >
                        <ShieldCheck className="w-3 h-3 shrink-0" />
                        <span>验证</span>
                      </button>
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      submitWorkbenchKeyVulnTicket(r);
                    }}
                    className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.10] bg-white/80 dark:bg-white/[0.04] text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-white/[0.09] hover:border-slate-300 dark:hover:border-white/20 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <ClipboardPlus className="w-3 h-3 shrink-0" />
                    <span>生成工单</span>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      openKeyVulnDetail(r);
                    }}
                    className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <span>详情</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </span>
              );
            },
          },
        ];

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={1}
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={openKeyVulnDetail}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }

      case 'high-risk-ports': {
        const pageRows = filteredHighPorts
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<HighRiskPortRow>[] = [
          {
            key: 'endpoint',
            header: '端口 / IP',
            render: (r) => {
              const exposed = r.exposure === '公网暴露';
              return (
                <span
                  title={exposed ? `${r.ip}:${r.port} · 公网暴露` : `${r.ip}:${r.port} · 未暴露`}
                  className="inline-flex items-center gap-2 whitespace-nowrap"
                >
                  <span
                    className={`font-mono tabular-nums text-[14.5px] font-semibold tracking-tight leading-none ${
                      exposed
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-slate-900 dark:text-white'
                    }`}
                  >
                    {r.port}
                  </span>
                  <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 leading-none">
                    {r.ip}
                  </span>
                  <Globe
                    className={`w-3.5 h-3.5 shrink-0 ${
                      exposed
                        ? 'text-rose-500 dark:text-rose-400'
                        : 'text-slate-300 dark:text-slate-600'
                    }`}
                  />
                </span>
              );
            },
          },
          {
            key: 'service',
            header: '服务',
            render: (r) => (
              <span
                title={r.service}
                className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[140px] xl:max-w-[180px]"
              >
                {r.service}
              </span>
            ),
          },
          {
            key: 'protocol',
            header: '协议',
            render: (r) => (
              <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100/85 dark:bg-white/[0.06] font-mono text-[11px] font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap leading-4">
                {r.protocol}
              </span>
            ),
          },
          {
            key: 'version',
            header: '版本',
            render: (r) => (
              <span
                title={r.version}
                className="font-mono text-[12px] text-slate-600 dark:text-slate-300 truncate block max-w-[120px] xl:max-w-[160px]"
              >
                {r.version}
              </span>
            ),
          },
          {
            key: 'linkedVulns',
            header: '关联漏洞',
            align: 'right',
            render: (r) => (
              <span
                className={`font-mono tabular-nums text-[12px] font-semibold whitespace-nowrap ${
                  r.linkedVulns > 0
                    ? 'text-rose-600 dark:text-rose-300'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              >
                {r.linkedVulns}
              </span>
            ),
          },
          {
            key: 'owner',
            header: '责任人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-700 dark:text-slate-200 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
          {
            key: 'agent',
            header: 'Agent 状态',
            render: (r) => (
              <AgentStatusCell
                state={r.agentInstalled ? 'online' : 'none'}
                text={r.agentInstalled ? 'Agent 已安装' : '未安装 Agent'}
              />
            ),
          },
          {
            key: 'actions',
            header: '操作',
            align: 'right',
            render: (r) => {
              const converged = isPortConverged(r);
              const createPortTicket = () => {
                const { ticket, isNew } = createSingleRiskIncident({
                  assetIp: r.ip,
                  hostname: r.hostname,
                  businessUnit: r.businessUnit,
                  owner: r.owner,
                  sourceModule: '两高一弱',
                  priority: r.exposure === '公网暴露' ? 'critical' : 'high',
                  riskItem: {
                    id: r.id,
                    dimension: 'port',
                    port: r.port,
                    protocol: r.protocol,
                    service: r.service,
                    version: r.version,
                    portType: '高危端口',
                    exposureLabel: r.exposure === '公网暴露' ? '公网暴露' : '未暴露',
                    liveness: 'unknown',
                    linkedVulnCves: [],
                    reason: r.reason,
                    remediation: '核查端口必要性，收敛访问源，并处理关联漏洞。',
                    status: 'open',
                  },
                });
                setSelectedTicketId(ticket.id);
                pushToast(
                  'success',
                  isNew ? '已生成高危端口工单' : '该端口已有未完成工单',
                  `${ticket.id} · ${r.ip}:${r.port}`,
                );
              };
              return (
                <span
                  className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap"
                  onClick={(e) => e.stopPropagation()}
                >
                  {converged ? (
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 text-xs font-medium whitespace-nowrap">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>已收敛</span>
                    </span>
                  ) : (
                    <AegisButton
                      variant="subtle"
                      size="table"
                      leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                      onClick={() => openConverge(r, `${r.ip}:${r.port}`)}
                    >
                      收敛
                    </AegisButton>
                  )}
                  <AegisButton
                    variant="outline"
                    size="table"
                    leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                    onClick={createPortTicket}
                  >
                    生成工单
                  </AegisButton>
                  <button
                    type="button"
                    onClick={() => setPortDetailRow(r)}
                    className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <span>详情</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </span>
              );
            },
          },
        ];

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={1}
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setPortDetailRow(r)}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }

      case 'weak-passwords': {
        const pageRows = filteredWeak
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<WeakPasswordRow>[] = [
          {
            key: 'title',
            header: '风险名称',
            render: (r) => (
              <span
                title={r.title}
                className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[200px] xl:max-w-[260px]"
              >
                {r.title}
              </span>
            ),
          },
          {
            key: 'ip',
            header: 'IP',
            render: (r) => <AssetEndpointCell ip={r.assetIp} highlight />,
          },
          {
            key: 'credential',
            header: '账号：密码',
            render: (r) => (
              <span
                title={`${r.account}：${r.maskedSecret}`}
                className="font-mono text-[12.5px] text-slate-800 dark:text-slate-100 whitespace-nowrap"
              >
                <span className="font-semibold">{r.account}</span>
                <span className="text-slate-400 dark:text-slate-500">：</span>
                <span>{r.maskedSecret}</span>
              </span>
            ),
          },
          {
            key: 'advice',
            header: '修复建议',
            render: (r) => {
              const advice = weakPasswordAdvice(r);
              return (
                <span
                  title={advice.steps.join(' ')}
                  className="text-[12.5px] text-slate-600 dark:text-slate-300 truncate block max-w-[240px] xl:max-w-[320px]"
                >
                  {advice.summary}
                </span>
              );
            },
          },
          {
            key: 'owner',
            header: '负责人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-700 dark:text-slate-200 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
          {
            key: 'actions',
            header: '操作',
            align: 'right',
            render: (r) => (
              <span
                className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap"
                onClick={(e) => e.stopPropagation()}
              >
                <AegisButton
                  variant="subtle"
                  size="table"
                  leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                  onClick={() => createWeakTicket(r)}
                >
                  生成工单
                </AegisButton>
                <AegisButton
                  variant="outline"
                  size="table"
                  leftIcon={<FileDown className="w-3.5 h-3.5" />}
                  onClick={() => {
                    downloadWeakPasswordNotice(r);
                    pushToast('success', '已导出整改通知单', `${r.title} · ${r.assetIp}`);
                  }}
                >
                  导出
                </AegisButton>
                <AegisButton
                  variant="outline"
                  size="table"
                  leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                  onClick={() => openWeakVerify(r)}
                >
                  验证
                </AegisButton>
                <button
                  type="button"
                  onClick={() => setWeakDetailRow(r)}
                  className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap cursor-pointer"
                >
                  <span>详情</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </span>
            ),
          },
        ];

        const createWeakTicket = (r: WeakPasswordRow) => {
          const advice = weakPasswordAdvice(r);
          const { ticket, isNew } = createSingleRiskIncident({
            assetIp: r.assetIp,
            hostname: r.hostname,
            businessUnit: r.businessUnit,
            owner: r.owner,
            sourceModule: '两高一弱',
            priority: r.strength === '极弱' ? 'critical' : 'high',
            extraNote: advice.steps.join(''),
            riskItem: {
              id: r.id,
              dimension: 'weak-password',
              title: r.title,
              account: r.account,
              protocol: r.protocol,
              service: r.service,
              maskedSecret: r.maskedSecret,
              description: `${r.account}：${r.maskedSecret}`,
              remediation: advice.steps.join(''),
              notified: r.notified,
              status: r.status === '已整改' ? 'resolved' : 'open',
            },
          });
          setSelectedTicketId(ticket.id);
          pushToast(
            'success',
            isNew ? '已生成弱口令工单' : '该风险已有未完成工单',
            `${ticket.id} · ${r.assetIp} · ${r.account}`,
          );
        };

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={1}
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setWeakDetailRow(r)}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }

      case 'attack-surface': {
        const pageRows = filteredSurface
          .slice(spotlightItemCount)
          .slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<AttackSurfaceRow>[] = [
          {
            key: 'endpoint',
            header: '端口 / IP',
            render: (r) => {
              const exposed = r.exposed;
              return (
                <span
                  title={exposed ? `${r.ip}:${r.port} · 公网暴露` : `${r.ip}:${r.port} · 未暴露`}
                  className="inline-flex items-center gap-2 whitespace-nowrap"
                >
                  <span
                    className={`font-mono tabular-nums text-[14.5px] font-semibold tracking-tight leading-none ${
                      exposed
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-slate-900 dark:text-white'
                    }`}
                  >
                    {r.port}
                  </span>
                  <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 leading-none">
                    {r.ip}
                  </span>
                  <Globe
                    className={`w-3.5 h-3.5 shrink-0 ${
                      exposed
                        ? 'text-rose-500 dark:text-rose-400'
                        : 'text-slate-300 dark:text-slate-600'
                    }`}
                  />
                </span>
              );
            },
          },
          {
            key: 'service',
            header: '服务 · 主机',
            render: (r) => (
              <span
                title={`${r.service} · ${r.hostname}`}
                className="text-[13px] truncate block max-w-[185px] xl:max-w-[230px]"
              >
                <span className="font-medium text-slate-900 dark:text-slate-100">{r.service}</span>
                <span className="text-slate-300 dark:text-slate-600 mx-1.5">·</span>
                <span className="font-mono text-[11.5px] text-slate-500 dark:text-slate-400">
                  {r.hostname}
                </span>
              </span>
            ),
          },
          {
            key: 'agentStatus',
            header: 'Agent 状态',
            render: (r) => (
              <AgentStatusCell
                state={
                  r.agentStatus === '在线'
                    ? 'online'
                    : r.agentStatus === '离线'
                      ? 'offline'
                      : 'none'
                }
                text={
                  r.agentStatus === '在线'
                    ? 'Agent 已安装'
                    : r.agentStatus === '离线'
                      ? 'Agent 离线'
                      : '未安装 Agent'
                }
              />
            ),
          },
          {
            key: 'counts',
            header: '风险数量',
            render: (r) => (
              <div className="min-w-0 space-y-1">
                <span
                  className={`inline-flex items-center gap-1 px-1.5 py-[1px] rounded text-[11px] font-medium whitespace-nowrap ${
                    r.highRiskPort
                      ? 'bg-amber-500/[0.08] dark:bg-amber-400/[0.1] text-amber-700 dark:text-amber-300'
                      : 'bg-slate-100/90 dark:bg-white/[0.05] text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <span
                    className={`w-1 h-1 rounded-full shrink-0 ${
                      r.highRiskPort ? 'bg-amber-500' : 'bg-slate-400 dark:bg-slate-500'
                    }`}
                  />
                  <span>{r.highRiskPort ? '高危端口' : '非高危端口'}</span>
                </span>
                <span className="flex items-center gap-1 text-[12px] tabular-nums whitespace-nowrap">
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-500/85 shrink-0" />
                  <span className="font-medium text-slate-700 dark:text-slate-200">
                    {r.vulnCount} 个漏洞
                  </span>
                  <span className="text-[11.5px] text-slate-400 dark:text-slate-500">
                    （
                    <span
                      className={
                        r.keyVulnCount > 0
                          ? 'text-rose-600 dark:text-rose-400 font-medium'
                          : undefined
                      }
                    >
                      关键漏洞 {r.keyVulnCount}
                    </span>
                    <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                    <span
                      className={
                        r.weakPasswordCount > 0
                          ? 'text-amber-600 dark:text-amber-400 font-medium'
                          : undefined
                      }
                    >
                      弱口令 {r.weakPasswordCount}
                    </span>
                    ）
                  </span>
                </span>
              </div>
            ),
          },
          {
            key: 'owner',
            header: '责任人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-700 dark:text-slate-200 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
        ];

        const createSurfaceTicket = (r: AttackSurfaceRow) => {
          const result = submitAttackSurfaceTicket(r, createAttackSurfaceIncident);
          setSelectedTicketId(result.ticket.id);
          pushToast(
            'success',
            result.isNew ? '已生成攻击面工单' : '该端口已有未完成攻击面工单',
            `${result.ticket.id} · ${r.ip}:${r.port}`,
          );
        };

        return (
          <AegisTable
            variant="glass"
            fillHeight
            rowLines={2}
            columns={[
              ...columns,
              {
                key: 'actions',
                header: '操作',
                align: 'right' as const,
                render: (r: AttackSurfaceRow) => {
                  const converged = isPortConverged(r);
                  return (
                    <span
                      className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {!converged && (
                        <AegisButton
                          variant="subtle"
                          size="table"
                          leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                          onClick={() =>
                            openConverge({ id: r.id, ip: r.ip, port: r.port }, `${r.ip}:${r.port}`)
                          }
                        >
                          收敛
                        </AegisButton>
                      )}
                      <AegisButton
                        variant="outline"
                        size="table"
                        leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                        onClick={() => createSurfaceTicket(r)}
                      >
                        生成工单
                      </AegisButton>
                      <button
                        type="button"
                        onClick={() => openSurfaceDetail(r)}
                        className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        <span>详情</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </span>
                  );
                },
              },
            ]}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => openSurfaceDetail(r)}
            emptyText={emptyText}
            className="!bg-white/60 dark:!bg-white/[0.02] !shadow-none !border-slate-200/70 dark:!border-white/[0.07]"
          />
        );
      }
    }
  };

  const agentOnlinePct = Math.round(
    (OVERVIEW_STATS.agentOnline / OVERVIEW_STATS.agentInstalled) * 100,
  );

  const ActiveIcon = activeMeta.icon;

  return (
    <div className="flex-1 min-h-0 lg:overflow-hidden flex flex-col gap-2.5">
      {/* ===== 1. 顶部融合控制台卡：标题控制条 + 四段式遥测条 + 底部一体式队列 Tab 切换坞 ===== */}
      <section className={`${OVERVIEW_SHELL} shrink-0`}>
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-10 top-0 h-px bg-gradient-to-r from-transparent via-violet-400/40 to-transparent dark:via-violet-400/25"
        />

        <div className="relative z-10 px-5 pt-2.5 pb-1.5 space-y-1.5">
          {/* 1A. 顶栏标题与右上状态控制 */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
              <h1 className="text-[16.5px] xl:text-[17.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight">
                安全运营工作台
              </h1>
              <span aria-hidden="true" className="hidden sm:inline text-slate-300 dark:text-slate-700">
                /
              </span>
              <p className="text-[12px] text-slate-500 dark:text-slate-400 tabular-nums truncate">
                待处置威胁 <span className="font-semibold text-slate-700 dark:text-slate-200">{threatStats.pendingTotal}</span>
                {' · '}闭环漏洞 <span className="font-semibold text-slate-700 dark:text-slate-200">{openVulnAll.length}</span>
                {' · '}收敛端口 <span className="font-semibold text-slate-700 dark:text-slate-200">{openPortAll.length}</span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {/* 实时阻断状态条 */}
              <div
                role="button"
                tabIndex={0}
                title="查看实时阻断记录"
                onClick={() => setLiveBlockDrawerOpen(true)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setLiveBlockDrawerOpen(true);
                  }
                }}
                className={`h-8 flex items-center gap-2 px-3 rounded-xl border transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                  blockEnabled
                    ? 'bg-rose-50/55 hover:bg-rose-50/85 dark:bg-rose-500/[0.08] dark:hover:bg-rose-500/[0.14] border-rose-200/80 dark:border-rose-500/25'
                    : 'bg-slate-50/90 hover:bg-slate-100/90 dark:bg-white/[0.04] dark:hover:bg-white/[0.07] border-slate-200/85 dark:border-white/[0.09]'
                }`}
              >
                <ShieldBan
                  className={`w-3.5 h-3.5 shrink-0 ${
                    blockEnabled
                      ? 'text-rose-600 dark:text-rose-400'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                />
                <div className="flex items-center gap-1.5 text-xs whitespace-nowrap">
                  <span className="font-medium text-slate-700 dark:text-slate-200">实时阻断</span>
                  {!blockEnabled ? (
                    <span className="text-slate-400 dark:text-slate-500">已关闭</span>
                  ) : (
                    <span className="font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                      {liveBlocks.length} 条
                    </span>
                  )}
                </div>
                <div
                  className="flex items-center shrink-0 pl-0.5"
                  onClick={(e) => e.stopPropagation()}
                  onKeyDown={(e) => e.stopPropagation()}
                >
                  <AegisSwitch
                    size="sm"
                    checked={blockEnabled}
                    onChange={(checked) => {
                      setBlockEnabled(checked);
                    }}
                  />
                </div>
              </div>

              {/* 最近扫描状态条 */}
              <div
                className={`h-8 flex items-center gap-1.5 px-3 rounded-xl border text-xs whitespace-nowrap ${
                  isScanOverdue
                    ? 'bg-amber-50/55 dark:bg-amber-500/[0.08] border-amber-200/85 dark:border-amber-500/25'
                    : 'bg-slate-50/90 dark:bg-white/[0.04] border-slate-200/85 dark:border-white/[0.09]'
                }`}
              >
                {isScanOverdue ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                )}
                <span className="text-slate-500 dark:text-slate-400">最近扫描</span>
                <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-200">
                  {lastScanAt}
                </span>
                {isScanOverdue && (
                  <span className="hidden md:inline text-[11px] font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
                    超 {daysSinceLastScan} 天
                  </span>
                )}
              </div>

              {/* 独立主 CTA：开始扫描 */}
              <AegisSplitButton
                variant="primary"
                primaryLabel="开始扫描"
                primaryIcon={<ScanSearch className="w-3.5 h-3.5" />}
                onPrimaryClick={() => startScan('vuln')}
                menuHeader="选择快速扫描类型"
                menuItems={[
                  {
                    id: 'scan-vuln',
                    label: '漏洞专项扫描',
                    description: '自动匹配指纹与最新高危 CVE POC',
                    icon: <ShieldAlert className="w-3.5 h-3.5" />,
                    onClick: () => startScan('vuln'),
                  },
                  {
                    id: 'scan-asset',
                    label: '资产测绘发现',
                    description: '探测新主机、开放端口与服务指纹',
                    icon: <Server className="w-3.5 h-3.5" />,
                    onClick: () => startScan('asset'),
                  },
                  {
                    id: 'scan-weak',
                    label: '弱口令核查',
                    description: '排查数据库、SSH 与远程桌面弱凭证',
                    icon: <KeyRound className="w-3.5 h-3.5" />,
                    onClick: () => startScan('weakpass'),
                  },
                ]}
              />

              {learningPhase === 'ended' && (
                <AegisButton
                  variant="default"
                  size="default"
                  leftIcon={<SlidersHorizontal className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />}
                  onClick={() => openLearningModal(false)}
                  title="管理基线学习范围与公网访问源列表"
                >
                  <span>学习范围</span>
                  <span className="ml-1 font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                    {publicAccessSources.length}/{maxPublicAccessSources}
                  </span>
                </AegisButton>
              )}
            </div>
          </div>

          {/* 学习期状态提示条 */}
          {learningPhase !== 'ended' && (
            <div className="rounded-xl bg-gradient-to-r from-violet-50/75 via-slate-50/80 to-indigo-50/60 dark:from-violet-500/[0.10] dark:via-violet-500/[0.06] dark:to-indigo-500/[0.08] border border-violet-200/75 dark:border-violet-400/20 px-3.5 py-1.5 flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-violet-600/12 dark:bg-violet-400/20 text-[11px] font-semibold text-violet-700 dark:text-violet-300 shrink-0">
                  <span
                    className={`w-1.5 h-1.5 rounded-full bg-violet-600 dark:bg-violet-400 ${
                      learningPhase === 'learning' ? 'animate-pulse' : ''
                    }`}
                  />
                  <span>{learningPhase === 'learning' ? '基线学习中' : '未开始学习'}</span>
                </span>
                <span className="text-[12px] text-slate-700 dark:text-slate-200 truncate">
                  {learningPhase === 'learning'
                    ? '新访问将记为正常基线（手动结束前不产生新资产/端口/基线异常待办）'
                    : '尚未开启基线学习期，点击开始后将自动收敛范围内正常基线'}
                </span>
                <span className="hidden xl:inline-block text-[11px] text-slate-400 dark:text-slate-400 font-mono tabular-nums">
                  · {assetSubnets.length} 子网 · {publicAccessSources.length}/{maxPublicAccessSources} 公网源 · 已确认 {confirmedBaselineCount}
                </span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<SlidersHorizontal className="w-3 h-3" />}
                  onClick={() => openLearningModal(false)}
                >
                  学习范围与公网源
                </AegisButton>
                {learningPhase === 'learning' ? (
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<Square className="w-3 h-3" />}
                    onClick={() => openLearningModal(true)}
                  >
                    结束学习
                  </AegisButton>
                ) : (
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<Play className="w-3 h-3" />}
                    onClick={() => {
                      startLearning();
                      pushToast('info', '已开启学习期', '新的访问会记为正常基线，需手动结束。');
                    }}
                  >
                    开始学习
                  </AegisButton>
                )}
              </div>
            </div>
          )}

          {/* 1B. 单行四列指标：无色块，靠分隔线区分 */}
          <div className="h-9 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 lg:divide-x divide-slate-200/75 dark:divide-white/[0.08]">
            <div className="px-3 first:pl-0.5 last:pr-0.5 flex items-center gap-1.5 min-w-0">
              <ShieldAlert className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">风险评级资产</span>
              <span className="text-[14px] font-bold font-mono tabular-nums tracking-tight text-slate-900 dark:text-white leading-none shrink-0">
                {OVERVIEW_STATS.riskRatedAssets.total.toLocaleString()}
              </span>
              <span className="ml-auto hidden xl:flex items-center gap-1 font-mono tabular-nums text-[10.5px] whitespace-nowrap shrink-0">
                <span
                  title={`风险值 ${OVERVIEW_STATS.riskRatedAssets.byRating[0].scoreRange}`}
                  className="text-[var(--c-danger)] font-semibold"
                >
                  {OVERVIEW_STATS.riskRatedAssets.byRating[0].rating}{' '}
                  {OVERVIEW_STATS.riskRatedAssets.byRating[0].count}
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span
                  title={`风险值 ${OVERVIEW_STATS.riskRatedAssets.byRating[1].scoreRange}`}
                  className="text-[var(--c-warn)] font-medium"
                >
                  {OVERVIEW_STATS.riskRatedAssets.byRating[1].rating}{' '}
                  {OVERVIEW_STATS.riskRatedAssets.byRating[1].count}
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span
                  title={`风险值 ${OVERVIEW_STATS.riskRatedAssets.byRating[2].scoreRange}`}
                  className="text-[var(--c-success)] font-medium"
                >
                  {OVERVIEW_STATS.riskRatedAssets.byRating[2].rating}{' '}
                  {OVERVIEW_STATS.riskRatedAssets.byRating[2].count}
                </span>
              </span>
            </div>

            <div className="px-3 flex items-center gap-1.5 min-w-0">
              <Activity className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">漏洞总数</span>
              <span className="text-[14px] font-bold font-mono tabular-nums tracking-tight text-slate-900 dark:text-white leading-none shrink-0">
                {OVERVIEW_STATS.vulnTotal.toLocaleString()}
              </span>
              <span className="ml-auto hidden xl:flex items-center gap-1 font-mono tabular-nums text-[10.5px] whitespace-nowrap shrink-0">
                <span className="text-rose-600 dark:text-rose-400 font-semibold">
                  关键 {OVERVIEW_STATS.vulnByLevel[0].count}
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  紧急 {OVERVIEW_STATS.vulnByLevel[1].count}
                </span>
              </span>
            </div>

            <div className="px-3 flex items-center gap-1.5 min-w-0">
              <Cpu className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">已装 Agent</span>
              <span className="text-[14px] font-bold font-mono tabular-nums tracking-tight text-slate-900 dark:text-white leading-none shrink-0">
                {OVERVIEW_STATS.agentInstalled.toLocaleString()}
              </span>
              <span className="ml-auto hidden xl:flex items-center gap-1 font-mono tabular-nums text-[10.5px] whitespace-nowrap shrink-0">
                <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                  在线 {agentOnlinePct}%
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  覆盖 {OVERVIEW_STATS.agentCoverage}%
                </span>
              </span>
            </div>

            <div className="px-3 last:pr-0.5 flex items-center gap-1.5 min-w-0">
              <Globe className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">暴露服务</span>
              <span className="text-[14px] font-bold font-mono tabular-nums tracking-tight text-slate-900 dark:text-white leading-none shrink-0">
                {OVERVIEW_STATS.exposedServices.toLocaleString()}
              </span>
              <span className="ml-auto hidden xl:flex items-center gap-1 font-mono tabular-nums text-[10.5px] whitespace-nowrap shrink-0">
                <span className="text-sky-600 dark:text-sky-400 font-semibold">
                  公网 {OVERVIEW_STATS.exposedPublic}
                </span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  高危 {OVERVIEW_STATS.exposedHighRiskPorts}
                </span>
              </span>
            </div>
          </div>
        </div>

        {/* 1C. 一体式队列切换 Tab 坞（融合在顶栏底部，无上下边框聚焦线） */}
        <nav
          role="tablist"
          aria-label="待办队列切换"
          className="relative z-10 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-100/70 dark:bg-[#0D1322]/75 px-3 py-1.5 flex flex-wrap lg:flex-nowrap items-center gap-1.5"
        >
          {moduleTiles.map((tile) => {
            const Icon = tile.icon;
            const active = activeQueue === tile.id;
            return (
              <button
                key={tile.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => handleSelectTile(tile.id)}
                className={`group relative h-7 lg:flex-1 min-w-0 px-3 rounded-lg flex items-center justify-center gap-1.5 text-[12px] whitespace-nowrap transition-all duration-150 cursor-pointer select-none focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                  active
                    ? 'bg-white dark:bg-[#1E273B] text-slate-900 dark:text-white font-semibold shadow-[0_1px_3px_rgba(15,23,42,0.08),0_3px_10px_-3px_rgba(15,23,42,0.07)] dark:shadow-[0_2px_8px_-2px_rgba(0,0,0,0.45)]'
                    : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/65 dark:hover:bg-white/[0.06]'
                }`}
              >
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 transition-colors ${
                    active
                      ? 'text-violet-600 dark:text-violet-300'
                      : 'text-slate-400 dark:text-slate-500 group-hover:text-slate-600 dark:group-hover:text-slate-300'
                  }`}
                />
                <span className="truncate">{tile.label}</span>
                <span
                  className={`inline-flex items-center justify-center min-w-[18px] h-4 px-1.5 rounded font-mono tabular-nums text-[10.5px] font-semibold leading-none shrink-0 transition-colors ${
                    active
                      ? 'bg-gradient-to-b from-violet-600 to-indigo-600 text-white shadow-[0_1px_3px_rgba(124,58,237,0.32)]'
                      : 'bg-slate-200/80 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300 group-hover:bg-slate-300/85 dark:group-hover:bg-white/[0.12]'
                  }`}
                >
                  {tile.count}
                </span>
              </button>
            );
          })}
        </nav>
      </section>

      {/* ===== 3. 全宽主内容流：独立指标可视化卡 + 重点待办卡 + 自适应队列详情列表 ===== */}
      <div className="flex-1 min-h-0 flex flex-col gap-2.5">
        {/* 3A. 左侧独立可视化卡片 + 右侧独立重点待办卡片 */}
        <div className="flex flex-col lg:flex-row gap-3 items-stretch shrink-0">
          {/* 左侧独立卡片：当前 Tab 队列指标可视化 */}
          <aside
            aria-label={`${activeMeta.label}指标概览`}
            className={`${VIZ_CARD_SHELL} lg:w-[276px] xl:w-[304px] shrink-0`}
          >
            {renderQueueSemanticViz()}
          </aside>

          {/* 右侧独立卡片：重点待办焦点与处置闭环 */}
          <section className={`${FOCUS_TODO_SHELL} flex-1 min-w-0 flex flex-col`}>
            <div className="mx-4 sm:mx-5 pt-3 pb-2 border-b border-slate-100/90 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <ActiveIcon className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <h2 className="text-[13.5px] font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight truncate">
                  {activeMeta.label} · 重点待办
                </h2>
              </div>
            </div>

            {spotlightModel ? (
              <div className="flex-1 min-w-0 p-3.5 sm:px-5 sm:pb-4 sm:pt-3 grid grid-cols-1 xl:grid-cols-12 gap-3.5 items-stretch">
                {/* 左主区：焦点横幅 + 精简无图标属性区 + 底部操作栏 */}
                <div className="xl:col-span-8 min-w-0 flex flex-col justify-between gap-2.5">
                  {/* 焦点横幅：渐变徽标 + 级别标签 + 标题摘要 */}
                  <div className="relative overflow-hidden rounded-xl bg-gradient-to-r from-violet-50/85 via-indigo-50/45 to-slate-50/40 dark:from-[#221D40]/85 dark:via-[#1B2138]/80 dark:to-[#171E32]/65 border border-violet-200/55 dark:border-violet-400/20 px-3.5 py-2.5 flex items-center gap-3">
                    <span
                      aria-hidden="true"
                      className="pointer-events-none absolute inset-y-0 right-0 w-36 aegis-dot-grid opacity-35"
                    />
                    <div
                      aria-hidden="true"
                      className="relative z-10 w-9 h-9 rounded-xl bg-gradient-to-b from-violet-600 to-indigo-700 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_5px_14px_-4px_rgba(124,58,237,0.4)] flex items-center justify-center shrink-0"
                    >
                      <ActiveIcon className="w-4 h-4" />
                    </div>

                    <div className="relative z-10 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        {spotlightModel.severityNode}
                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                          ·
                        </span>
                        <span className="font-mono tabular-nums font-medium text-slate-500 dark:text-slate-400 truncate">
                          {spotlightModel.kicker}
                        </span>
                        {spotlightModel.statusBadge && (
                          <>
                            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                              ·
                            </span>
                            {spotlightModel.statusBadge}
                          </>
                        )}
                      </div>

                      <h3
                        title={spotlightModel.title}
                        className={`mt-0.5 text-[15.5px] font-semibold font-display leading-snug tracking-tight truncate ${
                          spotlightModel.titleMuted
                            ? 'text-slate-400 dark:text-slate-500 italic font-normal'
                            : 'text-slate-900 dark:text-white'
                        }`}
                      >
                        {spotlightModel.title}
                      </h3>

                      {spotlightModel.noticeBanner ? (
                        <div className="mt-1">{spotlightModel.noticeBanner}</div>
                      ) : (
                        <p
                          title={spotlightModel.summary}
                          className="mt-0.5 text-[12px] text-slate-600 dark:text-slate-300 leading-snug line-clamp-1 max-w-3xl"
                        >
                          {spotlightModel.summary}
                        </p>
                      )}
                    </div>
                  </div>

                  {/* 精简 2x2 结构化属性矩阵（去除图标，弱化视觉占位） */}
                  <dl className="rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 divide-slate-200/60 dark:divide-white/[0.06] overflow-hidden">
                    {spotlightModel.specs.map((spec, specIdx) => (
                      <div
                        key={spec.label}
                        className={`px-3 py-2 min-w-0 flex flex-col justify-center ${
                          specIdx < 2 ? 'sm:border-b border-slate-200/60 dark:border-white/[0.06]' : ''
                        } ${
                          specIdx % 2 === 0 ? 'sm:border-r border-slate-200/60 dark:border-white/[0.06]' : ''
                        }`}
                      >
                        <dt className="text-[10.5px] font-medium text-slate-400 dark:text-slate-500 leading-none">
                          {spec.label}
                        </dt>
                        <dd className="mt-1 flex items-baseline gap-1.5 min-w-0 leading-tight">
                          <span
                            title={spec.value}
                            className={`text-[12.5px] font-semibold truncate ${
                              spec.mono ? 'font-mono tabular-nums' : ''
                            } ${spec.toneClass || 'text-slate-800 dark:text-slate-100'}`}
                          >
                            {spec.value}
                          </span>
                          {spec.subValue && (
                            <span
                              title={spec.subValue}
                              className="text-[11px] font-normal text-slate-400 dark:text-slate-500 truncate min-w-0"
                            >
                              · {spec.subValue}
                            </span>
                          )}
                        </dd>
                      </div>
                    ))}
                  </dl>

                  {/* 底部操作条 */}
                  <div className="pt-1.5 border-t border-slate-100 dark:border-white/[0.07] flex flex-wrap items-center justify-end gap-2.5">
                    {spotlightModel.footerActions ? (
                      spotlightModel.footerActions.map((action) => (
                        <AegisButton
                          key={action.label}
                          variant={action.variant ?? 'outline'}
                          size="default"
                          className={`${action.className ?? ''} !h-[30px] !px-3.5 !text-[12px]`}
                          leftIcon={action.icon}
                          disabled={action.disabled}
                          onClick={(event) => action.onClick(event)}
                        >
                          {action.label}
                        </AegisButton>
                      ))
                    ) : spotlightModel.actionsOrder === 'secondary-first' ? (
                      <>
                        {spotlightModel.secondaryAction && (
                          <AegisButton
                            variant={spotlightModel.secondaryAction.variant ?? 'default'}
                            size="default"
                            className={`${spotlightModel.secondaryAction.className ?? ''} !h-[30px] !px-3.5 !text-[12px]`}
                            leftIcon={spotlightModel.secondaryAction.icon}
                            disabled={spotlightModel.secondaryAction.disabled}
                            onClick={spotlightModel.secondaryAction.onClick}
                          >
                            {spotlightModel.secondaryAction.label}
                          </AegisButton>
                        )}
                        {spotlightModel.primaryAction && (
                          <AegisButton
                            variant={spotlightModel.primaryAction.variant ?? 'primary'}
                            size="default"
                            className={`${spotlightModel.primaryAction.className ?? ''} !h-[30px] !px-3.5 !text-[12px]`}
                            leftIcon={spotlightModel.primaryAction.icon}
                            disabled={spotlightModel.primaryAction.disabled}
                            onClick={spotlightModel.primaryAction.onClick}
                          >
                            {spotlightModel.primaryAction.label}
                          </AegisButton>
                        )}
                      </>
                    ) : (
                      <>
                        {spotlightModel.primaryAction && (
                          <AegisButton
                            variant={spotlightModel.primaryAction.variant ?? 'primary'}
                            size="default"
                            className={`${spotlightModel.primaryAction.className ?? ''} !h-[30px] !px-3.5 !text-[12px]`}
                            leftIcon={spotlightModel.primaryAction.icon}
                            disabled={spotlightModel.primaryAction.disabled}
                            onClick={spotlightModel.primaryAction.onClick}
                          >
                            {spotlightModel.primaryAction.label}
                          </AegisButton>
                        )}
                        {spotlightModel.secondaryAction && (
                          <AegisButton
                            variant={spotlightModel.secondaryAction.variant ?? 'default'}
                            size="default"
                            className={`${spotlightModel.secondaryAction.className ?? ''} !h-[30px] !px-3.5 !text-[12px]`}
                            leftIcon={spotlightModel.secondaryAction.icon}
                            disabled={spotlightModel.secondaryAction.disabled}
                            onClick={spotlightModel.secondaryAction.onClick}
                          >
                            {spotlightModel.secondaryAction.label}
                          </AegisButton>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {/* 右区：独立带边框与渐变底色的处置建议卡片 */}
                <div className="xl:col-span-4 min-w-0 rounded-xl border border-violet-200/80 dark:border-violet-400/20 bg-gradient-to-br from-violet-50/85 via-slate-50/90 to-indigo-50/70 dark:from-violet-500/[0.11] dark:via-[#182136]/92 dark:to-indigo-500/[0.07] shadow-[inset_0_1px_0_rgba(255,255,255,0.85)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.05)] p-3.5 flex flex-col justify-between gap-2.5">
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2 pb-2 border-b border-violet-200/50 dark:border-white/[0.07]">
                      <div className="flex items-center gap-2 text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                        <span className="w-5 h-5 rounded-md bg-violet-500/15 dark:bg-violet-400/20 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                          <ListChecks className="w-3.5 h-3.5" />
                        </span>
                        <span>{spotlightModel.adviceTitle ?? '处置建议'}</span>
                      </div>
                      <span className="px-2 py-0.5 rounded-md bg-white/85 dark:bg-white/[0.08] border border-violet-200/60 dark:border-violet-400/20 text-violet-700 dark:text-violet-300 text-[11px] font-mono tabular-nums font-semibold">
                        3 步闭环
                      </span>
                    </div>

                    <ol className="relative space-y-2.5">
                      <span
                        aria-hidden="true"
                        className="pointer-events-none absolute left-[10px] top-3 bottom-3 w-px bg-gradient-to-b from-violet-300/90 via-violet-200/70 to-transparent dark:from-violet-500/45 dark:via-white/10 dark:to-transparent"
                      />
                      {spotlightModel.adviceSteps.map((stepText, idx) => (
                        <li
                          key={idx}
                          className="relative z-10 flex items-start gap-2.5 text-[12px] text-slate-700 dark:text-slate-200 leading-relaxed"
                        >
                          <span className="w-5 h-5 rounded-full border border-violet-200/90 dark:border-violet-400/35 bg-white dark:bg-[#192235] text-violet-600 dark:text-violet-300 font-mono tabular-nums text-[10.5px] font-bold flex items-center justify-center shrink-0 shadow-[0_1px_2px_rgba(124,58,237,0.12)] mt-0.5">
                            {idx + 1}
                          </span>
                          <span className="min-w-0 break-words">{stepText}</span>
                        </li>
                      ))}
                    </ol>
                  </div>
                </div>
              </div>
            ) : (
              <div className="m-4 flex-1 py-7 flex flex-col items-center justify-center text-center rounded-xl border border-dashed border-slate-200/80 dark:border-white/[0.08]">
                <ShieldCheck className="w-6 h-6 text-slate-300 dark:text-slate-600 mb-2" />
                <p className="text-[12.5px] text-slate-500 dark:text-slate-400">
                  当前筛选条件下暂无焦点待办
                </p>
                {(queueSearch || quickFilterOnly || riskFilter !== 'all') && (
                  <button
                    type="button"
                    onClick={() => {
                      setQueueSearch('');
                      setRiskFilter('all');
                      setQuickFilterOnly(false);
                      setCurrentPage(1);
                    }}
                    className="mt-2 text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                  >
                    重置筛选条件
                  </button>
                )}
              </div>
            )}
          </section>
        </div>

        {/* 3B. 队列详情列表（单屏高度自适应：遵循规范行高 48px/64px，剩余空间由表内滚动承接） */}
        <section className={`${QUEUE_PANEL_SHELL} p-3 flex-1 min-h-0 flex flex-col justify-between gap-2`}>
          <div className="flex-1 min-h-0 flex flex-col gap-2 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2.5 shrink-0">
              <div className="flex items-center gap-2 min-w-0">
                <span className="inline-flex h-5 w-5 items-center justify-center rounded-md bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300 shrink-0">
                  <ActiveIcon className="w-3 h-3" />
                </span>
                <h2 className="text-[13.5px] font-semibold tracking-tight text-slate-800 dark:text-slate-100 font-display">
                  {activeMeta.label}列表
                </h2>
                <span className="font-mono tabular-nums text-[11.5px] text-slate-400 dark:text-slate-500">
                  其余 {totalFilteredCount} 项
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                <div className="relative flex-1 sm:flex-none min-w-[180px]">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={queueSearch}
                    onChange={(e) => {
                      setQueueSearch(e.target.value);
                      setCurrentPage(1);
                    }}
                    placeholder={activeMeta.searchPlaceholder}
                    className="h-8 w-full sm:w-60 xl:w-64 pl-8 pr-3 rounded-xl bg-white/85 dark:bg-[#0E131D] border border-slate-200/85 dark:border-white/[0.10] text-[12.5px] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-violet-500 dark:focus:border-violet-400"
                  />
                </div>

                {(activeQueue === 'threat-alerts' || activeQueue === 'high-risk-vulns') && (
                  <div className="w-[120px] xl:w-[126px] shrink-0">
                    <AegisSelect
                      value={riskFilter}
                      onChange={(val) => {
                        setRiskFilter(val as RiskTierFilter);
                        setCurrentPage(1);
                      }}
                      options={
                        activeQueue === 'threat-alerts'
                          ? THREAT_FILTER_OPTIONS
                          : RISK_FILTER_OPTIONS
                      }
                      active={riskFilter !== 'all'}
                    />
                  </div>
                )}

                {(activeQueue === 'policy-blocks' ||
                  activeQueue === 'new-discovery' ||
                  activeQueue === 'high-risk-ports' ||
                  activeQueue === 'attack-surface') && (
                  <button
                    type="button"
                    onClick={() => {
                      setQuickFilterOnly((v) => !v);
                      setCurrentPage(1);
                    }}
                    className={`h-8 px-3 rounded-xl text-xs font-medium whitespace-nowrap shrink-0 transition-colors border cursor-pointer ${
                      quickFilterOnly
                        ? 'border-violet-600 bg-violet-600 text-white shadow-xs'
                        : 'border-slate-200/85 dark:border-white/[0.10] bg-white/85 dark:bg-[#0E131D] text-slate-600 dark:text-slate-300 hover:bg-white dark:hover:bg-white/[0.06] hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {activeMeta.quickFilterLabel}
                  </button>
                )}

                {(() => {
                  const moduleLink = QUEUE_MODULE_LINK[activeQueue];
                  if (!moduleLink) return null;
                  return (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigate?.(moduleLink.primary, moduleLink.secondary)
                      }
                      className="inline-flex items-center gap-0.5 pl-1 text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:text-violet-700 dark:hover:text-violet-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <span>{moduleLink.label}</span>
                      <ChevronRight className="w-3.5 h-3.5 shrink-0" />
                    </button>
                  );
                })()}
              </div>
            </div>

            <div className="flex-1 min-h-0 flex flex-col min-w-0">
              {renderQueueTable()}
            </div>
          </div>

          {totalFilteredCount > 0 && (
            <div className="shrink-0">
              <AegisPagination
                variant="minimal"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={totalFilteredCount}
                onPageChange={(p) => setCurrentPage(p)}
              />
            </div>
          )}
        </section>
      </div>

      {/* 实时阻断详情抽屉 */}
      <AegisDrawer
        open={liveBlockDrawerOpen}
        onClose={() => setLiveBlockDrawerOpen(false)}
        size="md"
        title="实时阻断记录"
        subtitle={
          blockEnabled
            ? `实时拦截监听运行中 · 当前共 ${liveBlocks.length} 条记录，点击一条查看对应威胁告警`
            : '实时拦截开关已关闭 · 以下为历史保留记录'
        }
        footerLeft={
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500 dark:text-slate-400">阻断开关</span>
            <AegisSwitch
              size="sm"
              checked={blockEnabled}
              onChange={(checked) => {
                setBlockEnabled(checked);
              }}
            />
          </div>
        }
        footer={
          <>
            <AegisButton
              variant="ghost"
              onClick={() =>
                setHiddenBlockIds((prev) => [
                  ...new Set([...prev, ...liveBlocks.map((row) => row.id)]),
                ])
              }
              disabled={liveBlocks.length === 0}
            >
              清空列表
            </AegisButton>
            <AegisButton variant="primary" onClick={() => setLiveBlockDrawerOpen(false)}>
              关闭
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={liveBlockSearch}
              onChange={(e) => setLiveBlockSearch(e.target.value)}
              placeholder="按源/目的 IP、端口或阻断原因筛选..."
              className="w-full h-9 pl-9 pr-3 rounded-xl bg-slate-100/80 dark:bg-slate-900/60 text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-violet-500/30"
            />
          </div>

          {liveBlocks.filter((b) =>
            !liveBlockSearch.trim()
              ? true
              : `${b.srcIp}:${b.srcPort} ${b.dstIp}:${b.dstPort} ${b.protocol} ${b.reason}`
                  .toLowerCase()
                  .includes(liveBlockSearch.trim().toLowerCase()),
          ).length === 0 ? (
            <div className="py-12 text-center text-[13px] text-slate-400">
              {blockEnabled ? '暂无匹配的阻断记录' : '实时阻断已关闭，暂无阻断记录'}
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2">
              {liveBlocks
                .filter((b) =>
                  !liveBlockSearch.trim()
                    ? true
                    : `${b.srcIp}:${b.srcPort} ${b.dstIp}:${b.dstPort} ${b.protocol} ${b.reason}`
                        .toLowerCase()
                        .includes(liveBlockSearch.trim().toLowerCase()),
                )
                .map((row) => (
                  <button
                    key={row.id}
                    type="button"
                    onClick={() => {
                      requestThreatAlertFromBlock({
                        alertRowId: row.alertRowId,
                        srcIp: row.srcIp,
                        dstIp: row.dstIp,
                        dstPort: row.dstPort,
                      });
                      setLiveBlockDrawerOpen(false);
                      onNavigate?.('risk-governance', 'alert-logs');
                    }}
                    className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-slate-50/80 hover:bg-white dark:bg-slate-900/50 dark:hover:bg-slate-800/80 ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06] text-left cursor-pointer transition-colors"
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-mono tabular-nums text-slate-800 dark:text-slate-100 truncate">
                        {row.srcIp}:{row.srcPort}
                        <span className="text-slate-400 mx-1.5">→</span>
                        {row.dstIp}:{row.dstPort}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {row.protocol} · {row.reason}
                      </p>
                    </div>
                    <span className="shrink-0 inline-flex items-center gap-1 text-[11px] font-mono tabular-nums text-rose-600 dark:text-rose-400">
                      {row.blockedAt}
                      <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                    </span>
                  </button>
                ))}
            </div>
          )}
        </div>
      </AegisDrawer>

      <AccessAnalyzeModal
        open={analyzeOpen}
        graph={analyzeGraph}
        onClose={() => {
          setAnalyzeOpen(false);
          setAnalyzeGraph(null);
        }}
      />

      <TwoHighOneWeakDetailDrawer
        target={keyVulnDetailAsset ? keyVulnDetail : null}
        asset={keyVulnDetailAsset}
        intelList={[]}
        vulnRecords={[]}
        onClose={() => setKeyVulnDetail(null)}
        onSelectTarget={setKeyVulnDetail}
        copiedIp={copiedPortIp}
        onCopyIp={copyPortDetailIp}
        revealedSecretIds={{}}
        onToggleRevealSecret={() => undefined}
        onDispatchVulnRule={(_assetId, vulnId, mode) => {
          const vuln = findWorkbenchVuln(vulnId);
          if (vuln) dispatchWorkbenchVulnRule(vuln, mode);
        }}
        onUndoVulnAction={(_assetId, vulnId) => {
          const vuln = findWorkbenchVuln(vulnId);
          if (vuln) undoWorkbenchVulnRule(vuln);
        }}
        onOpenVerifyModal={(_assetId, riskId) => {
          const vuln = findWorkbenchVuln(riskId);
          if (vuln) openWorkbenchVulnVerify(vuln);
        }}
        feedbackSubmittedCves={
          new Set(
            HIGH_RISK_VULNS.filter((item) => feedbackSubmittedVulnIds.includes(item.id)).map(
              (item) => item.cve,
            ),
          )
        }
        onOpenVendorFeedback={(_assetId, vulnId) => {
          const vuln = findWorkbenchVuln(vulnId);
          if (vuln) openWorkbenchVendorFeedback(vuln);
        }}
        onOpenMicroSegForSinglePort={(_assetId, portId) => {
          const port = keyVulnDetailAsset?.ports.find((item) => item.id === portId);
          const ip = keyVulnDetailAsset?.ip;
          setKeyVulnDetail(null);
          if (!ip || !port) return;
          openConverge({ id: port.id, ip, port: port.port }, `${ip}:${port.port}`);
        }}
        onCreateRiskTicket={(target) => {
          if (target.kind !== 'vuln') return;
          const vuln = findWorkbenchVuln(target.vulnId);
          if (vuln) submitWorkbenchKeyVulnTicket(vuln);
        }}
        onCreateAssetTicket={() => {
          if (!keyVulnDetailAsset) return;
          const rows = openVulnAll.filter((item) => item.assetIp === keyVulnDetailAsset.ip);
          const source = rows.length > 0 ? rows : keyVulnDetailRow ? [keyVulnDetailRow] : [];
          if (source.length === 0) return;
          const result = createOrUpdateIpIncident({
            assetIp: keyVulnDetailAsset.ip,
            hostname: keyVulnDetailAsset.hostname,
            businessUnit: keyVulnDetailAsset.businessUnit,
            owner: keyVulnDetailAsset.owner,
            sourceModule: '两高一弱',
            priority: 'critical',
            vulns: source.map((vuln) => ({
              id: vuln.id,
              cve: vuln.cve?.trim() || '未编号',
              title: vuln.title?.trim() || '未命名漏洞',
              severity: vuln.level,
              cvss: vuln.cvss,
              hasExp: vuln.hasExp,
              component: vuln.component,
              linkedPort: vuln.assetPort,
              description: `${vuln.assetName} ${vuln.assetIp}:${vuln.assetPort}`,
              remediation: '评估影响范围，优先下发虚拟补丁，并推动版本升级后复测。',
              ruleAction:
                vuln.ruleAction === '阻断' ? 'block' : vuln.ruleAction === '告警' ? 'alert' : 'none',
              status: 'open' as const,
            })),
            ports: [],
            weakPasswords: [],
          });
          setSelectedTicketId(result.ticket.id);
          pushToast(
            'success',
            result.isNew ? '已生成整机工单' : '该资产已有未完成工单',
            `${result.ticket.id} · ${keyVulnDetailAsset.ip}`,
          );
        }}
        onExportWeakPwd={() => undefined}
        onUndoWeakPwd={() => undefined}
        onNotify={pushToast}
      />

      <VulnDetailDrawer
        vuln={weakDetailRow ? buildWorkbenchWeakRecord(weakDetailRow) : null}
        intelList={[]}
        onClose={() => setWeakDetailRow(null)}
        onNotify={pushToast}
        extraSection={
          weakDetailRow ? (
            <section className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03] px-4 py-3.5 space-y-2.5">
              <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                <KeyRound className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <span>命中弱口令凭证</span>
              </div>
              <dl className="grid grid-cols-1 sm:grid-cols-3 gap-x-5 gap-y-2 text-xs pt-2 border-t border-slate-200/75 dark:border-white/[0.07]">
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">认证协议</dt>
                  <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white truncate">
                    {weakDetailRow.protocol}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">风险账号</dt>
                  <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white truncate">
                    {weakDetailRow.account}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">命中口令</dt>
                  <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
                    {weakDetailRow.maskedSecret}
                  </dd>
                </div>
              </dl>
            </section>
          ) : undefined
        }
        customFooter={
          weakDetailRow ? (
            <div className="flex flex-wrap items-center justify-end gap-2 w-full">
              <AegisButton
                variant="outline"
                size="table"
                leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                onClick={() => {
                  const row = weakDetailRow;
                  const advice = weakPasswordAdvice(row);
                  const { ticket, isNew } = createSingleRiskIncident({
                    assetIp: row.assetIp,
                    hostname: row.hostname,
                    businessUnit: row.businessUnit,
                    owner: row.owner,
                    sourceModule: '两高一弱',
                    priority: row.strength === '极弱' ? 'critical' : 'high',
                    extraNote: advice.steps.join(''),
                    riskItem: {
                      id: row.id,
                      dimension: 'weak-password',
                      title: row.title,
                      account: row.account,
                      protocol: row.protocol,
                      service: row.service,
                      maskedSecret: row.maskedSecret,
                      description: `${row.account}：${row.maskedSecret}`,
                      remediation: advice.steps.join(''),
                      notified: row.notified,
                      status: 'open',
                    },
                  });
                  setSelectedTicketId(ticket.id);
                  pushToast(
                    'success',
                    isNew ? '已生成弱口令工单' : '该风险已有未完成工单',
                    `${ticket.id} · ${row.assetIp} · ${row.account}`,
                  );
                }}
              >
                生成工单
              </AegisButton>
              <AegisButton
                variant="outline"
                size="table"
                leftIcon={<FileDown className="w-3.5 h-3.5" />}
                onClick={() => {
                  downloadWeakPasswordNotice(weakDetailRow);
                  pushToast('success', '已导出整改通知单', `${weakDetailRow.title} · ${weakDetailRow.assetIp}`);
                }}
              >
                导出
              </AegisButton>
              <AegisButton
                variant="subtle"
                size="table"
                leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                onClick={() => openWeakVerify(weakDetailRow)}
              >
                验证
              </AegisButton>
            </div>
          ) : undefined
        }
      />

      <AttackSurfaceDetailDrawer
        item={surfaceDetail}
        onClose={() => setSurfaceDetail(null)}
        copiedIp={copiedPortIp}
        onCopyIp={copyPortDetailIp}
        onOpenMicroSeg={(item) => {
          setSurfaceDetail(null);
          openConverge({ id: item.id, ip: item.ip, port: item.port }, `${item.ip}:${item.port}`);
        }}
        onCreateTicket={(item) => {
          const row = ATTACK_SURFACE_ROWS.find((entry) => entry.id === item.id);
          if (!row) return;
          const result = submitAttackSurfaceTicket(row, createAttackSurfaceIncident);
          setSelectedTicketId(result.ticket.id);
          pushToast(
            'success',
            result.isNew ? '已生成攻击面工单' : '该端口已有未完成攻击面工单',
            `${result.ticket.id} · ${row.ip}:${row.port}`,
          );
        }}
      />

      <PortDetailDrawer
        open={Boolean(portDetailRow)}
        data={
          portDetailRow
            ? buildWorkbenchPortDetail(portDetailRow, isPortConverged(portDetailRow))
            : null
        }
        onClose={() => setPortDetailRow(null)}
        copiedIp={copiedPortIp}
        onCopyIp={copyPortDetailIp}
        footer={
          portDetailRow ? (
            <div className="flex flex-wrap items-center justify-end gap-2">
              <AegisButton
                variant="outline"
                size="table"
                leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                onClick={() => {
                  const row = portDetailRow;
                  const { ticket, isNew } = createSingleRiskIncident({
                    assetIp: row.ip,
                    hostname: row.hostname,
                    businessUnit: row.businessUnit,
                    owner: row.owner,
                    sourceModule: '两高一弱',
                    priority: row.exposure === '公网暴露' ? 'critical' : 'high',
                    riskItem: {
                      id: row.id,
                      dimension: 'port',
                      port: row.port,
                      protocol: row.protocol,
                      service: row.service,
                      version: row.version,
                      portType: '高危端口',
                      exposureLabel: row.exposure === '公网暴露' ? '公网暴露' : '未暴露',
                      liveness: 'unknown',
                      linkedVulnCves: [],
                      reason: row.reason,
                      remediation: '核查端口必要性，收敛访问源，并处理关联漏洞。',
                      status: 'open',
                    },
                  });
                  setSelectedTicketId(ticket.id);
                  pushToast(
                    'success',
                    isNew ? '已生成高危端口工单' : '该端口已有未完成工单',
                    `${ticket.id} · ${row.ip}:${row.port}`,
                  );
                }}
              >
                生成工单
              </AegisButton>
              {isPortConverged(portDetailRow) ? (
                <AegisButton variant="default" size="table" onClick={() => setPortDetailRow(null)}>
                  关闭
                </AegisButton>
              ) : (
                <AegisButton
                  variant="subtle"
                  size="table"
                  leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                  onClick={() => {
                    const row = portDetailRow;
                    setPortDetailRow(null);
                    openConverge(row, `${row.ip}:${row.port}`);
                  }}
                >
                  收敛
                </AegisButton>
              )}
            </div>
          ) : null
        }
      />

      <MicroSegmentationDrawer
        open={convergeOpen}
        mode="single-port"
        targets={microSegTargets}
        policies={scopedMicroSegPolicies}
        onIssuePolicies={handleIssueMicroSegPolicies}
        onDeletePolicy={handleDeleteMicroSegPolicy}
        onClose={() => {
          setConvergeOpen(false);
          setConvergeTargetId(null);
        }}
        onSimulateInstallAgent={handleSimulateInstallAgent}
        onExecuteConvergence={handleExecuteMicroSegConvergence}
      />

      <SourceEgressAnalyzeModal
        open={Boolean(sourceEgressRow)}
        srcIp={sourceEgressRow?.srcIp ?? null}
        seed={
          sourceEgressRow
            ? { dstIp: sourceEgressRow.dstIp, dstPort: sourceEgressRow.dstPort }
            : null
        }
        policyName={sourceEgressRow?.policyName}
        blockContext={
          sourceEgressRow
            ? {
                action: sourceEgressRow.action,
                reason: sourceEgressRow.reason,
                sensor: sourceEgressRow.sensor,
                time: sourceEgressRow.time,
                whitelisted: whitelistSet.has(sourceEgressRow.srcIp),
                onWhitelist: () =>
                  addWhitelistIp(
                    sourceEgressRow.srcIp,
                    `策略阻断加白 · ${sourceEgressRow.policyName}`,
                    '监控加白',
                  ),
              }
            : null
        }
        onClose={() => setSourceEgressRow(null)}
      />

      <AssetIngestModal
        open={ingestOpen}
        target={ingestTarget}
        onClose={() => {
          setIngestOpen(false);
          setIngestTarget(null);
        }}
        onFinished={(message) => pushToast('success', message)}
      />

      <ScanTaskModals
        detailTask={null}
        onCloseDetail={() => {}}
        activeResultSubId={null}
        onBackToLogs={() => {}}
        onStartTask={() => {}}
        renderTaskDetailContent={() => null}
        createOpen={scanCreateOpen}
        onCloseCreate={() => setScanCreateOpen(false)}
        createTaskType={createTaskType}
        onCreateTaskTypeChange={(tab) => {
          setCreateTaskType(tab);
          applyCreateTypeDefaults(tab);
        }}
        createCategory={createCategory}
        onSubmitCreatedTask={handleSubmitCreatedScanTask}
        newTaskName={newTaskName}
        setNewTaskName={setNewTaskName}
        newTaskTarget={newTaskTarget}
        setNewTaskTarget={setNewTaskTarget}
        newTaskPorts={newTaskPorts}
        setNewTaskPorts={setNewTaskPorts}
        newTaskMode={newTaskMode}
        setNewTaskMode={setNewTaskMode}
        onCreateTask={handleCreateScanTask}
        deleteTarget={null}
        onCloseDelete={() => {}}
        onConfirmDelete={() => {}}
      />

      <VulnRuleDeployModal
        open={ruleDeployOpen}
        vuln={ruleDeployVuln}
        onClose={() => {
          setRuleDeployOpen(false);
          setRuleDeployVuln(null);
        }}
        onDeploy={({ vuln, ruleName, action }) => {
          setDeployedVulnRules((prev) => ({ ...prev, [vuln.id]: action }));
          pushToast(
            'success',
            `已下发规则（${action === 'reject' ? '阻断' : '告警'}）`,
            ruleName,
          );
        }}
      />

      <LearningScopeModal
        open={learningModalOpen}
        onClose={() => setLearningModalOpen(false)}
        initialConfirmEnd={learningConfirmEnd}
        onPhaseChanged={(msg) => pushToast('success', '学习期状态已更新', msg)}
      />

      <ExploitAlertDetailDrawer
        group={inspectedExploitGroup}
        onClose={() => setInspectExploitGroupKey(null)}
        onOpenLinkage={(alert, ids) =>
          setLinkageTarget({
            alertId: alert.id,
            alertIds: ids && ids.length > 0 ? ids : [alert.id],
          })
        }
        onNavigate={onNavigate}
      />

      <ExploitLinkageModal
        alert={liveLinkageAlert}
        alertIds={linkageTarget?.alertIds}
        onClose={() => setLinkageTarget(null)}
        onNavigate={onNavigate}
      />

      <ScanAlertDetailDrawer
        srcIp={inspectScanSrcIp}
        logs={scanLogs}
        onClose={() => setInspectScanSrcIp(null)}
        onOpenWhitelist={() => setWhitelistDrawerOpen(true)}
        onOpenDisposition={(ip) => setScanDispositionSrcIp(ip)}
        onNavigate={onNavigate}
      />

      <ScanDispositionModal
        srcIp={scanDispositionSrcIp}
        logs={scanLogs}
        onClose={() => setScanDispositionSrcIp(null)}
      />

      <ScanWhitelistDrawer
        open={whitelistDrawerOpen}
        onClose={() => setWhitelistDrawerOpen(false)}
      />

      {vulnRulePicker &&
        typeof document !== 'undefined' &&
        (() => {
          const pickerVuln = openVulnAll.find((item) => item.id === vulnRulePicker.vulnId);
          if (!pickerVuln) return null;
          const currentMode =
            pickerVuln.ruleAction === '阻断' ? 'block' : pickerVuln.ruleAction === '告警' ? 'alert' : null;
          return createPortal(
            <div
              data-rule-picker="true"
              role="menu"
              style={{
                top: vulnRulePicker.top,
                left: vulnRulePicker.left,
                transform: vulnRulePicker.placement === 'top' ? 'translateY(-100%)' : undefined,
              }}
              className="fixed z-[1050] w-[220px] rounded-xl bg-white/98 dark:bg-[#131C31]/98 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.1] shadow-[0_14px_34px_-10px_rgba(15,23,42,0.22)] p-1.5 space-y-0.5"
            >
              <div className="px-2.5 py-1 text-[10.5px] font-medium text-slate-400 dark:text-slate-500">
                {currentMode ? '调整规则动作' : '选择规则下发动作'}
              </div>
              <button
                type="button"
                role="menuitem"
                onClick={() => dispatchWorkbenchVulnRule(pickerVuln, 'block')}
                className={`w-full flex items-start justify-between gap-2 px-2.5 py-2 rounded-lg text-left transition-colors cursor-pointer ${
                  currentMode === 'block'
                    ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    : 'hover:bg-slate-100/85 dark:hover:bg-white/[0.06] text-slate-700 dark:text-slate-200'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold">
                    <ShieldBan className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400" />
                    <span>阻断</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">拦截漏洞利用流量</p>
                </div>
                {currentMode === 'block' && (
                  <Check className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
                )}
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={() => dispatchWorkbenchVulnRule(pickerVuln, 'alert')}
                className={`w-full flex items-start justify-between gap-2 px-2.5 py-2 rounded-lg text-left transition-colors cursor-pointer ${
                  currentMode === 'alert'
                    ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                    : 'hover:bg-slate-100/85 dark:hover:bg-white/[0.06] text-slate-700 dark:text-slate-200'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold">
                    <BellRing className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                    <span>告警</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">放行业务并触发告警</p>
                </div>
                {currentMode === 'alert' && (
                  <Check className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                )}
              </button>
              {currentMode && (
                <>
                  <div className="my-1 border-t border-slate-200/75 dark:border-white/[0.08]" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => undoWorkbenchVulnRule(pickerVuln)}
                    className="w-full flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:bg-slate-100/85 dark:hover:bg-white/[0.06] hover:text-slate-800 dark:hover:text-slate-200 transition-colors cursor-pointer"
                  >
                    <Undo2 className="w-3 h-3" />
                    <span>撤回规则</span>
                  </button>
                </>
              )}
            </div>,
            document.body,
          );
        })()}

      {weakVerify &&
        typeof document !== 'undefined' &&
        (() => {
          const verifyWeak = WEAK_PASSWORDS.find((item) => item.id === weakVerify.id);
          if (!verifyWeak) return null;
          const closed = weakVerify.result === 'not-exists';
          return createPortal(
            <div
              role="dialog"
              aria-modal="true"
              aria-label={`${verifyWeak.account} 验证结果`}
              className="fixed inset-0 z-[1000] flex items-center justify-center p-4 bg-slate-950/35 backdrop-blur-xs"
              onClick={() => setWeakVerify(null)}
            >
              <div
                onClick={(e) => e.stopPropagation()}
                className="w-full max-w-[400px] rounded-2xl bg-white dark:bg-[#131C31] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_24px_60px_-15px_rgba(15,23,42,0.28)] p-5 space-y-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {verifyWeak.account}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      {verifyWeak.assetIp}
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                    {verifyWeak.title}
                  </h3>
                </div>
                {weakVerify.result === 'pending' ? (
                  <div className="grid grid-cols-2 gap-2.5 pt-1">
                    <button
                      type="button"
                      onClick={() => applyWeakVerify(verifyWeak, 'still-exists')}
                      className="py-3 px-3 rounded-xl border border-amber-200/90 dark:border-amber-500/30 bg-amber-500/[0.06] hover:bg-amber-500/[0.12] text-amber-700 dark:text-amber-300 text-xs font-semibold transition-colors cursor-pointer"
                    >
                      存在弱口令
                    </button>
                    <button
                      type="button"
                      onClick={() => applyWeakVerify(verifyWeak, 'fixed')}
                      className="py-3 px-3 rounded-xl border border-emerald-200/90 dark:border-emerald-500/30 bg-emerald-500/[0.07] hover:bg-emerald-500/[0.14] text-emerald-700 dark:text-emerald-300 text-xs font-semibold transition-colors cursor-pointer"
                    >
                      不存在弱口令
                    </button>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div
                      className={`rounded-xl border p-3.5 space-y-1 text-xs ${
                        closed
                          ? 'bg-emerald-500/[0.08] border-emerald-200/80 text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300'
                          : 'bg-amber-500/[0.08] border-amber-200/80 text-amber-700 dark:border-amber-500/30 dark:text-amber-300'
                      }`}
                    >
                      <p className="font-semibold">验证结果：{closed ? '不存在弱口令' : '存在弱口令'}</p>
                      <p className="leading-relaxed opacity-90">
                        {closed
                          ? '该账号的弱口令风险已关闭。'
                          : '该账号仍有弱口令风险，继续保留在待治理列表中。'}
                      </p>
                    </div>
                    <div className="flex justify-end">
                      <AegisButton variant="outline" size="table" onClick={() => setWeakVerify(null)}>
                        知道了
                      </AegisButton>
                    </div>
                  </div>
                )}
              </div>
            </div>,
            document.body,
          );
        })()}

      {vulnVerify &&
        typeof document !== 'undefined' &&
        (() => {
          const verifyVuln = HIGH_RISK_VULNS.find((item) => item.id === vulnVerify.vulnId);
          if (!verifyVuln) return null;
          const closed = vulnVerify.result === 'not-exists';
          const identifier = verifyVuln.cve?.trim() || '未编号';
          return createPortal(
            <div
              role="dialog"
              aria-modal="true"
              aria-label={`${identifier} 验证结果`}
              className="fixed inset-0 z-[1000] flex items-center justify-center p-4 bg-slate-950/35 backdrop-blur-xs"
              onClick={() => setVulnVerify(null)}
            >
              <div
                onClick={(e) => e.stopPropagation()}
                className="w-full max-w-[400px] rounded-2xl bg-white dark:bg-[#131C31] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_24px_60px_-15px_rgba(15,23,42,0.28)] p-5 space-y-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {identifier}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      {verifyVuln.assetIp}:{verifyVuln.assetPort}
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                    {verifyVuln.title?.trim() || '未命名漏洞'}
                  </h3>
                </div>
                {vulnVerify.result === 'pending' ? (
                  <div className="grid grid-cols-2 gap-2.5 pt-1">
                    <button
                      type="button"
                      onClick={() => applyWorkbenchVulnVerify(verifyVuln, 'still-exists')}
                      className="py-3 px-3 rounded-xl border border-amber-200/90 dark:border-amber-500/30 bg-amber-500/[0.06] hover:bg-amber-500/[0.12] text-amber-700 dark:text-amber-300 text-xs font-semibold transition-colors cursor-pointer"
                    >
                      存在漏洞
                    </button>
                    <button
                      type="button"
                      onClick={() => applyWorkbenchVulnVerify(verifyVuln, 'fixed')}
                      className="py-3 px-3 rounded-xl border border-emerald-200/90 dark:border-emerald-500/30 bg-emerald-500/[0.07] hover:bg-emerald-500/[0.14] text-emerald-700 dark:text-emerald-300 text-xs font-semibold transition-colors cursor-pointer"
                    >
                      不存在漏洞
                    </button>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div
                      className={`rounded-xl border p-3.5 space-y-1 text-xs ${
                        closed
                          ? 'bg-emerald-500/[0.08] border-emerald-200/80 text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300'
                          : 'bg-amber-500/[0.08] border-amber-200/80 text-amber-700 dark:border-amber-500/30 dark:text-amber-300'
                      }`}
                    >
                      <p className="font-semibold">验证结果：{closed ? '不存在漏洞' : '存在漏洞'}</p>
                      <p className="leading-relaxed opacity-90">
                        {closed
                          ? '该漏洞已经修复，系统已自动将漏洞状态标记为已修复。'
                          : '漏洞仍存在，继续保留在列表中且原漏洞状态与规则类型保持不变。'}
                      </p>
                    </div>
                    <div className="flex justify-end">
                      <AegisButton variant="outline" size="table" onClick={() => setVulnVerify(null)}>
                        知道了
                      </AegisButton>
                    </div>
                  </div>
                )}
              </div>
            </div>,
            document.body,
          );
        })()}

      {vendorFeedback &&
        typeof document !== 'undefined' &&
        (() => {
          const feedbackVuln = openVulnAll.find((item) => item.id === vendorFeedback.vulnId);
          if (!feedbackVuln) return null;
          const missingPoc = !feedbackVuln.hasExp;
          return createPortal(
            <div
              role="dialog"
              aria-modal="true"
              aria-label={`提交 ${feedbackVuln.cve || '漏洞'} 厂商反馈`}
              className="fixed inset-0 z-[1000] flex items-center justify-center p-4 bg-slate-950/35 backdrop-blur-xs"
              onClick={() => setVendorFeedback(null)}
            >
              <div
                onClick={(e) => e.stopPropagation()}
                className="w-full max-w-[460px] rounded-2xl bg-white dark:bg-[#131C31] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_24px_60px_-15px_rgba(15,23,42,0.28)] overflow-hidden"
              >
                <div className="px-5 py-4 border-b border-slate-200/80 dark:border-white/[0.08] flex items-start justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <MessageSquarePlus className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
                      <span className="font-mono font-medium">{feedbackVuln.cve?.trim() || '未编号'}</span>
                      <span>·</span>
                      <span>{missingPoc ? '缺少 POC 与防护规则' : '缺少防护规则'}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                      {feedbackVuln.title?.trim() || '未命名漏洞'}
                    </h3>
                  </div>
                  <button
                    type="button"
                    aria-label="关闭厂商反馈弹框"
                    onClick={() => setVendorFeedback(null)}
                    className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors shrink-0 cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
                <div className="p-5 space-y-4">
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08] px-3.5 py-2.5 text-xs text-slate-600 dark:text-slate-300 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400 dark:text-slate-500">影响资产</span>
                      <span className="font-mono text-slate-800 dark:text-slate-100">
                        {feedbackVuln.assetIp}:{feedbackVuln.assetPort}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400 dark:text-slate-500">当前能力</span>
                      <span>{missingPoc ? '暂无 POC · 暂无规则' : '已有 POC · 规则库暂无规则'}</span>
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    <label
                      htmlFor="workbench-vendor-feedback-desc"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-200"
                    >
                      反馈说明
                    </label>
                    <textarea
                      id="workbench-vendor-feedback-desc"
                      rows={4}
                      value={vendorFeedback.description}
                      onChange={(e) =>
                        setVendorFeedback((prev) =>
                          prev ? { ...prev, description: e.target.value } : null,
                        )
                      }
                      className="w-full rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900/70 px-3 py-2.5 text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 resize-none leading-relaxed"
                    />
                  </div>
                  <div className="flex items-center justify-end gap-2 pt-1">
                    <AegisButton variant="outline" size="table" onClick={() => setVendorFeedback(null)}>
                      取消
                    </AegisButton>
                    <AegisButton
                      variant="subtle"
                      size="table"
                      disabled={!vendorFeedback.description.trim()}
                      onClick={() => {
                        const desc = vendorFeedback.description.trim();
                        if (!desc) return;
                        submitVendorFeedback({
                          type: 'missing_rule',
                          vulnName: feedbackVuln.title?.trim() || '未命名漏洞',
                          cve: feedbackVuln.cve?.trim() || '未编号',
                          scope: `${feedbackVuln.assetIp}:${feedbackVuln.assetPort}`,
                          description: desc,
                        });
                        setFeedbackSubmittedVulnIds((prev) =>
                          prev.includes(feedbackVuln.id) ? prev : [...prev, feedbackVuln.id],
                        );
                        setVendorFeedback(null);
                        pushToast(
                          'success',
                          `已提交 ${feedbackVuln.cve?.trim() || '漏洞'} 厂商反馈`,
                          '反馈记录已同步至「风险发现 → 漏洞情报 → 厂商反馈」。',
                        );
                      }}
                    >
                      提交厂商反馈
                    </AegisButton>
                  </div>
                </div>
              </div>
            </div>,
            document.body,
          );
        })()}

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
