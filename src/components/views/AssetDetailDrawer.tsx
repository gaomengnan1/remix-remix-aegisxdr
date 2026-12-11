import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  Ban,
  Boxes,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleCheck,
  Clock3,
  Copy,
  CornerDownRight,
  Cpu,
  Database,
  Globe,
  Layers,
  MinusCircle,
  Plus,
  Radar,
  Search,
  Send,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Terminal,
  X,
  XCircle,
} from 'lucide-react';
import {
  AssetPortDetailItem,
  AssetPortPolicy,
  buildAssetDetailBundle,
  PortConvergenceStatus,
  PortVulnRiskStatus,
} from '../../data/assetDetailData';
import type {
  AgentPolicyAction,
  AgentPolicyDirection,
  AgentPolicyProtocol,
} from '../../data/agentPolicyData';
import type {
  DiscoverySource,
  ExposureAssetRecord,
  ExposureVulnDetail,
} from '../../data/exposureAssets';
import {
  AssetCategory,
  AssetCustomFieldDef,
  AssetImportanceLevel,
  AssetListRecord,
  getAssetRiskMeta,
  SOURCE_LABEL,
  ZombieConfig,
} from '../../data/assetListData';
import type { ZombieSyncCacheEntry, ZombieVerifyConclusion } from '../../context/RiskDiscoveryContext';
import type { VulnerabilityRecord } from '../../types/aegis';
import type { AssetVulnRecord } from '../../types/navigation';
import type { VulnLevel } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisCheckbox,
  AegisInput,
  AegisModal,
  AegisPagination,
} from '../ui';
import { normalizePolicySource } from './microSegPolicies';
import { ZombieStatusBadge } from './ZombieStatusBadge';

type PortFilterKey = 'all' | 'has_vuln' | 'exposed' | 'unconverged';
type DetailModuleKey = 'vulns' | 'exposures' | 'policies';

interface ManualPolicyDraft {
  assetId: string;
  port: number;
  protocol: AssetPortPolicy['protocol'];
  sourceIp: string;
  action: 'allow' | 'deny';
}

const MANUAL_POLICY_TYPES = [
  { value: 'allow', label: '白名单（允许）' },
  { value: 'deny', label: '黑名单（拒绝）' },
] as const;

interface AssetDetailDrawerProps {
  asset: AssetListRecord | null;
  customAssetFields: AssetCustomFieldDef[];
  vulnRecords: VulnerabilityRecord[];
  assetVulns: AssetVulnRecord[];
  exposureAssets?: ExposureAssetRecord[];
  zombieConfig?: ZombieConfig;
  zombieSyncCache: Record<string, ZombieSyncCacheEntry>;
  onClose: () => void;
  onOpenFieldManager: () => void;
  onRunZombieVerify: (asset: AssetListRecord, conclusion: ZombieVerifyConclusion) => void;
  onCopyIp: (ip: string) => void;
  onOpenDeployAgent?: () => void;
  onAddExposure?: (record: ExposureAssetRecord) => void;
}

const CATEGORY_ICON_MAP: Record<AssetCategory, React.ReactNode> = {
  主机: <Server className="w-4 h-4" />,
  容器: <Boxes className="w-4 h-4" />,
  数据库: <Database className="w-4 h-4" />,
  网关: <Globe className="w-4 h-4" />,
  中间件: <Cpu className="w-4 h-4" />,
};

const IMPORTANCE_BADGE_CLASS: Record<AssetImportanceLevel, string> = {
  重点: 'bg-rose-500/10 text-rose-600 dark:bg-rose-500/15 dark:text-rose-300 font-semibold',
  一级: 'bg-violet-500/10 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300 font-semibold',
  二级: 'bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300 font-medium',
  三级: 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300',
};

const CONVERGENCE_META: Record<
  PortConvergenceStatus,
  { textClass: string; dotClass: string; badgeClass: string }
> = {
  已收敛: {
    textClass: 'text-teal-700 dark:text-teal-300 font-medium',
    dotClass: 'bg-teal-500',
    badgeClass:
      'bg-teal-500/10 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300 font-medium',
  },
  未收敛: {
    textClass: 'text-rose-600 dark:text-rose-400 font-medium',
    dotClass: 'bg-rose-500',
    badgeClass:
      'bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300 font-medium',
  },
};

const EXPOSURE_SOURCE_META: Record<
  DiscoverySource,
  { label: string; badgeClass: string }
> = {
  passive: {
    label: '被动流量',
    badgeClass:
      'bg-slate-100 text-slate-700 dark:bg-white/[0.07] dark:text-slate-300',
  },
  easm: {
    label: 'EASM 扫描',
    badgeClass:
      'bg-violet-500/10 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300',
  },
  merged: {
    label: '被动 + EASM',
    badgeClass:
      'bg-sky-500/10 text-sky-700 dark:bg-sky-500/15 dark:text-sky-300',
  },
  manual: {
    label: '手动新增',
    badgeClass:
      'bg-indigo-500/10 text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-300',
  },
};

const HIGH_RISK_EXPOSURE_PORTS = new Set([
  21, 22, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 8080, 9000, 9200, 27017,
]);

const VULN_LEVEL_RANK: Record<VulnLevel, number> = {
  'key-vuln': 5,
  urgent: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function isValidIpv4Address(raw: string): boolean {
  const ipv4Regex =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  return ipv4Regex.test(raw.trim());
}

function VulnLevelSignalBadge({ level }: { level: VulnLevel }) {
  const map: Record<
    VulnLevel,
    {
      label: string;
      bars: number;
      text: string;
      on: string;
      off: string;
      shell: string;
    }
  > = {
    low: {
      label: '低危',
      bars: 1,
      text: 'text-slate-600 dark:text-slate-300',
      on: 'bg-slate-400 dark:bg-slate-400',
      off: 'bg-slate-200/90 dark:bg-white/[0.10]',
      shell: 'bg-slate-50/90 dark:bg-white/[0.04]',
    },
    medium: {
      label: '中危',
      bars: 2,
      text: 'text-sky-700 dark:text-sky-300',
      on: 'bg-sky-500',
      off: 'bg-sky-200/70 dark:bg-sky-500/15',
      shell: 'bg-sky-50/90 dark:bg-sky-500/[0.08]',
    },
    high: {
      label: '高危',
      bars: 3,
      text: 'text-amber-700 dark:text-amber-300',
      on: 'bg-amber-500',
      off: 'bg-amber-200/70 dark:bg-amber-500/15',
      shell: 'bg-amber-50/90 dark:bg-amber-500/[0.08]',
    },
    urgent: {
      label: '紧急',
      bars: 4,
      text: 'text-orange-700 dark:text-orange-300',
      on: 'bg-orange-500',
      off: 'bg-orange-200/70 dark:bg-orange-500/15',
      shell: 'bg-orange-50/90 dark:bg-orange-500/[0.08]',
    },
    'key-vuln': {
      label: '关键漏洞',
      bars: 5,
      text: 'text-rose-700 dark:text-rose-300',
      on: 'bg-rose-500',
      off: 'bg-rose-200/70 dark:bg-rose-500/15',
      shell: 'bg-rose-50/90 dark:bg-rose-500/[0.08]',
    },
  };
  const cfg = map[level];
  const heights = [6, 8, 10, 12, 14];

  return (
    <span
      className={`inline-flex items-center gap-1.5 h-[22px] pl-1.5 pr-2 rounded-md whitespace-nowrap ${cfg.shell}`}
      title={cfg.label}
    >
      <span className="inline-flex items-end gap-[2px] h-[14px]" aria-hidden="true">
        {heights.map((h, idx) => {
          const lit = idx < cfg.bars;
          return (
            <span
              key={idx}
              className={`w-[3px] rounded-md transition-colors ${lit ? cfg.on : cfg.off} ${
                lit && level === 'key-vuln'
                  ? 'shadow-[0_0_5px_rgba(244,63,94,0.45)]'
                  : lit && level === 'urgent'
                  ? 'shadow-[0_0_5px_rgba(249,115,22,0.35)]'
                  : ''
              }`}
              style={{ height: h }}
            />
          );
        })}
      </span>
      <span className={`text-[11px] font-semibold tracking-tight leading-none ${cfg.text}`}>
        {cfg.label}
      </span>
    </span>
  );
}

function VulnRiskStatusBadge({ status }: { status: PortVulnRiskStatus }) {
  const map: Record<
    PortVulnRiskStatus,
    {
      icon: React.ComponentType<{ className?: string }>;
      shell: string;
      iconCls: string;
    }
  > = {
    未修复: {
      icon: XCircle,
      shell: 'bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300',
      iconCls: 'text-rose-500 dark:text-rose-400',
    },
    修复中: {
      icon: Clock3,
      shell: 'bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300',
      iconCls: 'text-amber-500 dark:text-amber-400',
    },
    已收敛: {
      icon: ShieldCheck,
      shell: 'bg-teal-500/10 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300',
      iconCls: 'text-teal-500 dark:text-teal-400',
    },
    已修复: {
      icon: CheckCircle2,
      shell: 'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300',
      iconCls: 'text-emerald-500 dark:text-emerald-400',
    },
    已忽略: {
      icon: MinusCircle,
      shell: 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300',
      iconCls: 'text-slate-400 dark:text-slate-500',
    },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-2 rounded-md whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className={`w-3 h-3 shrink-0 ${cfg.iconCls}`} />
      <span className="text-[11px] font-medium tracking-tight leading-none">{status}</span>
    </span>
  );
}

function ProtocolBadge({ protocol }: { protocol: AgentPolicyProtocol }) {
  return (
    <span className="inline-flex items-center h-[22px] px-2 rounded-md whitespace-nowrap font-mono text-[11px] font-semibold tabular-nums tracking-tight bg-slate-100 text-slate-700 dark:bg-white/[0.07] dark:text-slate-200">
      {protocol}
    </span>
  );
}

function DirectionBadge({ direction }: { direction: AgentPolicyDirection }) {
  const inbound = direction === '入站';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-2 rounded-md whitespace-nowrap ${
        inbound
          ? 'bg-sky-500/10 text-sky-700 dark:bg-sky-500/15 dark:text-sky-300'
          : 'bg-violet-500/10 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300'
      }`}
    >
      {inbound ? (
        <ArrowDownToLine className="w-3 h-3 shrink-0" />
      ) : (
        <ArrowUpFromLine className="w-3 h-3 shrink-0" />
      )}
      <span className="text-[11px] font-medium tracking-tight leading-none">{direction}</span>
    </span>
  );
}

function PolicyActionBadge({ action }: { action: AgentPolicyAction }) {
  const allow = action === '允许';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-2 rounded-md whitespace-nowrap ${
        allow
          ? 'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
          : 'bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300'
      }`}
    >
      {allow ? (
        <CheckCircle2 className="w-3 h-3 shrink-0 text-emerald-500 dark:text-emerald-400" />
      ) : (
        <Ban className="w-3 h-3 shrink-0 text-rose-500 dark:text-rose-400" />
      )}
      <span className="text-[11px] font-medium tracking-tight leading-none">{action}</span>
    </span>
  );
}

function CopyIconBtn({
  value,
  copiedKey,
  activeCopiedKey,
  onCopy,
}: {
  value: string;
  copiedKey: string;
  activeCopiedKey: string | null;
  onCopy: (key: string, text: string) => void;
}) {
  const isCopied = activeCopiedKey === copiedKey;
  return (
    <button
      type="button"
      onClick={() => onCopy(copiedKey, value)}
      aria-label={isCopied ? '已复制' : '复制'}
      title={isCopied ? '已复制' : '复制'}
      className="inline-flex items-center justify-center w-6 h-6 rounded-md text-slate-400 hover:text-violet-600 hover:bg-violet-50 dark:text-slate-500 dark:hover:text-violet-300 dark:hover:bg-violet-500/15 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50"
    >
      {isCopied ? (
        <Check className="w-3.5 h-3.5 text-emerald-500" />
      ) : (
        <Copy className="w-3.5 h-3.5" />
      )}
    </button>
  );
}

const DETAIL_TABLE_PAGE_SIZE = 5;

function ExposureRecordsTable({
  exposures,
  unmappedIds,
  resetKey,
}: {
  exposures: ExposureAssetRecord[];
  unmappedIds?: Set<string>;
  resetKey?: string;
}) {
  const [page, setPage] = useState(1);

  useEffect(() => {
    setPage(1);
  }, [resetKey, exposures.length]);

  const totalPages = Math.max(1, Math.ceil(exposures.length / DETAIL_TABLE_PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pagedExposures = useMemo(
    () =>
      exposures.slice(
        (safePage - 1) * DETAIL_TABLE_PAGE_SIZE,
        safePage * DETAIL_TABLE_PAGE_SIZE
      ),
    [exposures, safePage]
  );

  return (
    <div className="min-h-full flex flex-col justify-between">
      <div className="overflow-x-auto aegis-scroll">
        <table className="w-full text-left border-collapse">
          <thead className="sticky top-0 z-10 bg-slate-50/95 dark:bg-[#181B2C]/95 backdrop-blur-sm">
            <tr className="border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-medium text-slate-500 dark:text-slate-400">
              <th className="py-2.5 px-5 whitespace-nowrap">暴露映射</th>
              <th className="py-2.5 px-4 whitespace-nowrap">来源</th>
              <th className="py-2.5 px-4 whitespace-nowrap">组件 / 协议</th>
              <th className="py-2.5 px-4 whitespace-nowrap">风险命中</th>
              <th className="py-2.5 px-5 whitespace-nowrap text-right">发现时间</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.06] text-[13px]">
            {pagedExposures.map((exp) => {
              const hasPublic =
                exp.source !== 'passive' &&
                Boolean(exp.externalIp) &&
                typeof exp.externalPort === 'number';
              const sourceMeta = EXPOSURE_SOURCE_META[exp.source];
              const isUnmapped = Boolean(unmappedIds?.has(exp.id));

              const hits: Array<{ label: string; cls: string }> = [];
              if (exp.isHighRiskPort) {
                hits.push({ label: '高危端口', cls: 'text-orange-600 dark:text-orange-400 font-medium' });
              }
              if (exp.vulns.some((v) => v.severity === 'key-vuln')) {
                hits.push({ label: '关键漏洞', cls: 'text-rose-600 dark:text-rose-400 font-semibold' });
              }
              if (exp.hasWeakPassword) {
                hits.push({ label: '弱口令', cls: 'text-amber-600 dark:text-amber-400 font-medium' });
              }

              return (
                <tr
                  key={exp.id}
                  className="hover:bg-slate-50/80 dark:hover:bg-white/[0.025] transition-colors"
                >
                  <td className="py-3 px-5 whitespace-nowrap">
                    {hasPublic ? (
                      <div>
                        <div className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums">
                          {exp.externalIp}:{exp.externalPort}
                          {exp.natBypass && (
                            <span className="ml-1.5 text-[11px] font-sans font-medium text-violet-600 dark:text-violet-300">
                              NAT
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 flex items-center gap-1 font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                          <CornerDownRight className="w-3 h-3 text-slate-400 shrink-0" />
                          <span>{exp.internalIp}</span>
                          <span>:</span>
                          <span className="font-semibold text-violet-600 dark:text-violet-400">
                            {exp.internalPort}
                          </span>
                          {isUnmapped && (
                            <span className="ml-1.5 font-sans text-[11px] text-slate-400 dark:text-slate-500">
                              · 资产关联
                            </span>
                          )}
                        </div>
                      </div>
                    ) : (
                      <div>
                        <div className="font-mono text-[13px] font-semibold tabular-nums">
                          <span className="text-slate-900 dark:text-white">{exp.internalIp}</span>
                          <span className="text-slate-400">:</span>
                          <span className="text-violet-600 dark:text-violet-400">
                            {exp.internalPort}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500">
                          内网侧暴露 · 无公网入口{isUnmapped ? ' · 资产关联' : ''}
                        </div>
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <span
                      className={`inline-flex items-center h-[22px] px-2 rounded-md text-[11px] font-medium whitespace-nowrap ${sourceMeta.badgeClass}`}
                    >
                      {sourceMeta.label}
                    </span>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    <div className="text-[13px] font-medium text-slate-800 dark:text-slate-100">
                      {exp.component}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      {exp.protocol}
                    </div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap text-xs">
                    {hits.length > 0 ? (
                      hits.map((h, i) => (
                        <React.Fragment key={h.label}>
                          {i > 0 && <span className="mx-1 text-slate-300 dark:text-slate-600">/</span>}
                          <span className={h.cls}>{h.label}</span>
                        </React.Fragment>
                      ))
                    ) : (
                      <span className="text-slate-400 dark:text-slate-500">未命中</span>
                    )}
                  </td>
                  <td className="py-3 px-5 whitespace-nowrap font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums text-right">
                    {exp.discoveredAt}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="shrink-0 px-5 py-1.5 border-t border-slate-100 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015]">
        <AegisPagination
          variant="minimal"
          currentPage={safePage}
          totalPages={totalPages}
          totalItems={exposures.length}
          pageSize={DETAIL_TABLE_PAGE_SIZE}
          onPageChange={setPage}
        />
      </div>
    </div>
  );
}

export function AssetDetailDrawer({
  asset,
  customAssetFields,
  vulnRecords,
  assetVulns,
  exposureAssets = [],
  zombieSyncCache,
  onClose,
  onOpenFieldManager,
  onRunZombieVerify,
  onCopyIp,
  onOpenDeployAgent,
  onAddExposure,
}: AssetDetailDrawerProps) {
  const prefersReducedMotion = useReducedMotion();
  const moduleBodyRef = useRef<HTMLDivElement>(null);
  const manualSourceInputRef = useRef<HTMLDivElement>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [basicInfoExpanded, setBasicInfoExpanded] = useState(false);
  const [portQuery, setPortQuery] = useState('');
  const [portFilter, setPortFilter] = useState<PortFilterKey>('all');
  const [selectedPortKey, setSelectedPortKey] = useState<string | null>(null);
  const [activeModule, setActiveModule] = useState<DetailModuleKey>('vulns');
  const [vulnPage, setVulnPage] = useState(1);
  const [policyPage, setPolicyPage] = useState(1);

  const [customPoliciesByPortKey, setCustomPoliciesByPortKey] = useState<
    Record<string, AssetPortPolicy[]>
  >({});
  const [highlightedManualPolicyIds, setHighlightedManualPolicyIds] = useState<Record<string, boolean>>({});
  const [policyFormOpen, setPolicyFormOpen] = useState(false);
  const [agentGuardOpen, setAgentGuardOpen] = useState(false);
  const [manualSource, setManualSource] = useState('');
  const [manualAction, setManualAction] = useState<'allow' | 'deny'>('allow');
  const [manualSourceError, setManualSourceError] = useState('');
  const [pendingManualPolicy, setPendingManualPolicy] = useState<ManualPolicyDraft | null>(null);
  const [policyNotice, setPolicyNotice] = useState<{ text: string; success: boolean } | null>(null);

  const [localAddedExposures, setLocalAddedExposures] = useState<ExposureAssetRecord[]>([]);
  const [manualExposureModalOpen, setManualExposureModalOpen] = useState(false);
  const [manualExtIp, setManualExtIp] = useState('');
  const [manualExtPort, setManualExtPort] = useState('');
  const [manualNatBypass, setManualNatBypass] = useState(false);
  const [manualProtocol, setManualProtocol] = useState('');
  const [manualComponent, setManualComponent] = useState('');
  const [manualHasWeakPwd, setManualHasWeakPwd] = useState(false);
  const [manualWeakPwdNote, setManualWeakPwdNote] = useState('');
  const [manualExposureError, setManualExposureError] = useState<string | null>(null);
  const [exposureNotice, setExposureNotice] = useState<string | null>(null);

  const effectiveExposureAssets = useMemo(
    () =>
      localAddedExposures.length > 0
        ? [...localAddedExposures, ...exposureAssets]
        : exposureAssets,
    [localAddedExposures, exposureAssets]
  );

  const baseBundle = useMemo(() => {
    if (!asset) return null;
    return buildAssetDetailBundle(asset, vulnRecords, assetVulns, effectiveExposureAssets);
  }, [asset, vulnRecords, assetVulns, effectiveExposureAssets]);

  const bundle = useMemo(() => {
    if (!asset || !baseBundle) return null;
    const ports = baseBundle.ports.map((p) => {
      const storageKey = `${asset.id}:${p.port}-${p.protocol}`;
      const extra = customPoliciesByPortKey[storageKey];
      if (!extra || extra.length === 0) return p;
      const mergedPolicies = [...extra, ...p.policies];
      return {
        ...p,
        policies: mergedPolicies,
        hasPolicy: mergedPolicies.length > 0,
        convergenceStatus: '已收敛' as PortConvergenceStatus,
      };
    });
    return {
      ...baseBundle,
      ports,
      policyCoveredPorts: ports.filter((p) => p.hasPolicy).length,
      totalPolicies: ports.reduce((acc, p) => acc + p.policies.length, 0),
      convergedPorts: ports.filter((p) => p.convergenceStatus === '已收敛').length,
    };
  }, [asset, baseBundle, customPoliciesByPortKey]);

  const filteredPorts = useMemo(() => {
    if (!bundle) return [];
    const q = portQuery.trim().toLowerCase();
    return bundle.ports.filter((item) => {
      if (portFilter === 'has_vuln' && item.vulnerabilities.length === 0) return false;
      if (portFilter === 'exposed' && item.exposures.length === 0) return false;
      if (portFilter === 'unconverged' && item.convergenceStatus !== '未收敛') return false;

      if (!q) return true;
      return (
        String(item.port).includes(q) ||
        item.service.toLowerCase().includes(q) ||
        item.version.toLowerCase().includes(q) ||
        item.fingerprint.toLowerCase().includes(q) ||
        item.serviceType.toLowerCase().includes(q) ||
        item.exposures.some(
          (e) =>
            (e.externalIp ?? '').toLowerCase().includes(q) ||
            String(e.externalPort ?? '').includes(q) ||
            e.component.toLowerCase().includes(q) ||
            e.protocol.toLowerCase().includes(q)
        ) ||
        item.vulnerabilities.some(
          (v) =>
            v.cveId.toLowerCase().includes(q) ||
            v.title.toLowerCase().includes(q) ||
            v.vulnType.toLowerCase().includes(q)
        ) ||
        item.policies.some(
          (p) => p.ruleId.toLowerCase().includes(q) || p.ip.toLowerCase().includes(q)
        )
      );
    });
  }, [bundle, portFilter, portQuery]);

  useEffect(() => {
    if (!asset) {
      setBasicInfoExpanded(false);
      setPortQuery('');
      setPortFilter('all');
      setSelectedPortKey(null);
      setActiveModule('vulns');
      setVulnPage(1);
      setPolicyPage(1);
      setPolicyFormOpen(false);
      setAgentGuardOpen(false);
      setPendingManualPolicy(null);
      setManualSource('');
      setManualAction('allow');
      setManualSourceError('');
      setPolicyNotice(null);
      setManualExposureModalOpen(false);
      setManualExposureError(null);
      setExposureNotice(null);
      return;
    }
    setBasicInfoExpanded(false);
    setPortQuery('');
    setPortFilter('all');
    setActiveModule('vulns');
    setVulnPage(1);
    setPolicyPage(1);
    setPolicyFormOpen(false);
    setAgentGuardOpen(false);
    setPendingManualPolicy(null);
    setManualSource('');
    setManualAction('allow');
    setManualSourceError('');
    setPolicyNotice(null);
    setManualExposureModalOpen(false);
    setManualExposureError(null);
    setExposureNotice(null);
  }, [asset?.id]);

  useEffect(() => {
    setVulnPage(1);
    setPolicyPage(1);
    setPolicyFormOpen(false);
    setAgentGuardOpen(false);
    setPendingManualPolicy(null);
    setManualSource('');
    setManualAction('allow');
    setManualSourceError('');
    setPolicyNotice(null);
    setManualExposureModalOpen(false);
    setManualExposureError(null);
    setExposureNotice(null);
  }, [selectedPortKey]);

  useEffect(() => {
    if (policyFormOpen && !pendingManualPolicy) {
      manualSourceInputRef.current?.querySelector('input')?.focus();
    }
  }, [policyFormOpen, pendingManualPolicy]);

  useEffect(() => {
    if (filteredPorts.length === 0) {
      setSelectedPortKey(null);
      return;
    }
    const stillExists =
      selectedPortKey &&
      filteredPorts.some((p) => `${p.port}-${p.protocol}` === selectedPortKey);
    if (!stillExists) {
      const first = filteredPorts[0];
      setSelectedPortKey(`${first.port}-${first.protocol}`);
    }
  }, [filteredPorts, selectedPortKey]);

  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!asset?.id) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:drawer-opening'));
    }
  }, [asset?.id]);

  useEffect(() => {
    if (!asset) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      const openDialogs = document.querySelectorAll('[role="dialog"]');
      if (openDialogs.length > 1) return;
      onCloseRef.current();
    };
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('keydown', handleEsc);
    };
  }, [Boolean(asset)]);

  const activePort: AssetPortDetailItem | null = useMemo(() => {
    if (filteredPorts.length === 0) return null;
    return (
      filteredPorts.find((p) => `${p.port}-${p.protocol}` === selectedPortKey) ??
      filteredPorts[0]
    );
  }, [filteredPorts, selectedPortKey]);

  const handleCopyValue = (key: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    if (key === 'header-ip') {
      onCopyIp(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  };

  const handleSelectPort = (key: string) => {
    setSelectedPortKey(key);
    if (moduleBodyRef.current) {
      moduleBodyRef.current.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const isAgentInstalled = asset ? asset.agentStatus === '在线' || asset.agentStatus === '离线' : false;

  const handleToggleManualPolicy = () => {
    setPolicyNotice(null);
    if (!isAgentInstalled) {
      setPolicyFormOpen(false);
      setPendingManualPolicy(null);
      setManualSourceError('');
      setAgentGuardOpen((prev) => !prev);
      return;
    }
    setAgentGuardOpen(false);
    if (policyFormOpen || pendingManualPolicy) {
      setPolicyFormOpen(false);
      setPendingManualPolicy(null);
      setManualSourceError('');
    } else {
      setPolicyFormOpen(true);
    }
  };

  const handleReviewManualPolicy = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!asset || !activePort) return;
    if (!isAgentInstalled) {
      setPolicyFormOpen(false);
      setAgentGuardOpen(true);
      return;
    }
    const normalized = normalizePolicySource(manualSource);
    if (!normalized) {
      setManualSourceError('请输入有效的单个 IP（如 10.24.8.15）、CIDR（如 10.24.0.0/24）或 all');
      return;
    }
    const targetActionLabel = manualAction === 'allow' ? '允许' : '拒绝';
    const canonicalSource = normalized === 'all' ? '0.0.0.0/0' : normalized;
    const duplicateExists = activePort.policies.some((existing) => {
      if (existing.direction !== '入站' || existing.action !== targetActionLabel) return false;
      const existingNorm = normalizePolicySource(existing.ip) ?? existing.ip.trim().toLowerCase();
      const existingCanonical = existingNorm === 'all' ? '0.0.0.0/0' : existingNorm;
      return existingCanonical === canonicalSource;
    });
    if (duplicateExists) {
      setManualSourceError('此端口已存在相同入站策略');
      return;
    }
    setManualSourceError('');
    setPendingManualPolicy({
      assetId: asset.id,
      port: activePort.port,
      protocol: activePort.protocol,
      sourceIp: normalized,
      action: manualAction,
    });
  };

  const handleConfirmManualPolicyDispatch = () => {
    if (!asset || !activePort || !pendingManualPolicy) return;
    const storageKey = `${asset.id}:${pendingManualPolicy.port}-${pendingManualPolicy.protocol}`;
    const existingCount = (customPoliciesByPortKey[storageKey]?.length ?? 0) + activePort.policies.length;
    const ruleNum = 30001 + (asset.id.split('').reduce((acc, ch) => acc + ch.charCodeAt(0), 0) % 8900) + existingCount;
    const newId = `manual-${asset.id}-${pendingManualPolicy.port}-${Date.now()}`;
    const newPolicy: AssetPortPolicy = {
      id: newId,
      ip: pendingManualPolicy.sourceIp,
      port: pendingManualPolicy.port,
      ruleId: `RULE-${ruleNum}`,
      protocol: pendingManualPolicy.protocol,
      direction: '入站',
      action: pendingManualPolicy.action === 'allow' ? '允许' : '拒绝',
      hitCount: 0,
      updatedAt: '刚刚',
    };
    setCustomPoliciesByPortKey((prev) => ({
      ...prev,
      [storageKey]: [newPolicy, ...(prev[storageKey] ?? [])],
    }));
    setHighlightedManualPolicyIds((prev) => ({ ...prev, [newId]: true }));
    setPendingManualPolicy(null);
    setPolicyFormOpen(false);
    setManualSource('');
    setManualSourceError('');
    setPolicyPage(1);
    setPolicyNotice({
      text:
        asset.agentStatus === '离线'
          ? '已下发 1 条入站策略，将在 Agent 上线后同步生效'
          : '已手动下发 1 条入站策略',
      success: true,
    });
  };

  const handleOpenManualExposureModal = () => {
    if (!activePort) return;
    setManualExtIp('');
    setManualExtPort('');
    setManualNatBypass(false);
    setManualProtocol(`${activePort.protocol} / ${activePort.service.toUpperCase()}`);
    setManualComponent(activePort.version);
    setManualHasWeakPwd(false);
    setManualWeakPwdNote('');
    setManualExposureError(null);
    setManualExposureModalOpen(true);
  };

  const handleSubmitManualExposure = (event?: React.FormEvent) => {
    if (event) event.preventDefault();
    if (!asset || !activePort || !bundle) return;
    setManualExposureError(null);

    const extIp = manualExtIp.trim();
    const extPortRaw = manualExtPort.trim();
    const hasExtIp = Boolean(extIp);
    const hasExtPort = Boolean(extPortRaw);

    if (hasExtIp !== hasExtPort) {
      setManualExposureError('公网 IP 与公网端口需同时填写，或均留空仅录入内网端口暴露');
      return;
    }
    if (hasExtIp && !isValidIpv4Address(extIp)) {
      setManualExposureError('公网 IP 格式无效，请输入合法的 IPv4 地址');
      return;
    }

    let parsedExtPort: number | undefined;
    if (hasExtPort) {
      const n = Number(extPortRaw);
      if (!/^\d+$/.test(extPortRaw) || n < 1 || n > 65535) {
        setManualExposureError('公网端口需为 1–65535 之间的整数');
        return;
      }
      parsedExtPort = n;
    }

    const duplicate = bundle.exposures.some((row) => {
      if (row.internalIp !== asset.ip || row.internalPort !== activePort.port) {
        return false;
      }
      const rowHasPublic =
        row.source !== 'passive' &&
        Boolean(row.externalIp) &&
        typeof row.externalPort === 'number';
      if (!hasExtIp && !rowHasPublic) return true;
      return row.externalIp === extIp && row.externalPort === parsedExtPort;
    });

    if (duplicate) {
      setManualExposureError('当前端口的该暴露映射已存在，请勿重复添加');
      return;
    }

    const componentText = manualComponent.trim() || activePort.version;
    const protocolText =
      manualProtocol.trim() ||
      `${activePort.protocol} / ${activePort.service.toUpperCase()}`;

    const mappedVulns: ExposureVulnDetail[] = activePort.vulnerabilities.map((v) => ({
      cve: v.cveId,
      title: v.title,
      cvss:
        v.cvss ??
        (v.level === 'key-vuln'
          ? 9.2
          : v.level === 'urgent'
          ? 8.3
          : v.level === 'high'
          ? 7.4
          : 5.5),
      severity: v.level,
      component: componentText,
      fixAdvice: `收敛 :${activePort.port} 外部访问面并修复 ${v.cveId}`,
    }));

    const isHighRiskPort =
      HIGH_RISK_EXPOSURE_PORTS.has(activePort.port) ||
      activePort.vulnerabilities.some(
        (v) => v.level === 'key-vuln' || v.level === 'urgent'
      );

    const topVuln =
      mappedVulns.length > 0
        ? [...mappedVulns].sort(
            (a, b) =>
              VULN_LEVEL_RANK[b.severity] - VULN_LEVEL_RANK[a.severity] || b.cvss - a.cvss
          )[0]
        : null;
    const derivedSeverity: VulnLevel = topVuln
      ? topVuln.severity
      : isHighRiskPort
      ? 'high'
      : 'low';

    const newRecord: ExposureAssetRecord = {
      id: `EXP-M-${Date.now().toString().slice(-5)}`,
      ...(hasExtIp && parsedExtPort
        ? {
            externalIp: extIp,
            externalPort: parsedExtPort,
            natBypass: manualNatBypass || parsedExtPort !== activePort.port,
          }
        : {}),
      internalIp: asset.ip,
      internalPort: activePort.port,
      assetName: asset.name,
      protocol: protocolText,
      component: componentText,
      isHighRiskPort,
      highRiskPortReason: isHighRiskPort
        ? `手动登记高危服务端口 :${activePort.port}（${activePort.service}）暴露风险`
        : undefined,
      isHighRiskComponent: mappedVulns.some(
        (v) =>
          v.severity === 'key-vuln' || v.severity === 'urgent' || v.severity === 'high'
      ),
      hasWeakPassword: manualHasWeakPwd,
      weakPasswordVulnName: manualHasWeakPwd
        ? `${activePort.service} 人工排查弱口令风险`
        : undefined,
      weakPasswordNote: manualHasWeakPwd
        ? manualWeakPwdNote.trim() ||
          '手动新增暴露面时同步标记存在弱口令风险，建议立即改密并收敛。'
        : undefined,
      source: 'manual',
      discoveredAt: '刚刚',
      discoveredHoursAgo: 0,
      severity: derivedSeverity,
      priorityBoosted: derivedSeverity === 'key-vuln' || derivedSeverity === 'urgent',
      remediationStatus: 'pending',
      pentestStatus: 'idle',
      vulns: mappedVulns,
      dispatchLogs: [],
    };

    if (onAddExposure) {
      onAddExposure(newRecord);
    } else {
      setLocalAddedExposures((prev) => [newRecord, ...prev]);
    }
    setManualExposureModalOpen(false);
    setExposureNotice(
      hasExtIp && parsedExtPort
        ? `已手动添加暴露面：${extIp}:${parsedExtPort} → ${asset.ip}:${activePort.port}`
        : `已手动添加内网暴露面：${asset.ip}:${activePort.port}`
    );
  };

  const drawerContent = (
    <AnimatePresence>
      {asset && bundle && (
        <div
          className="fixed inset-0 z-[800] p-2 sm:p-3 flex flex-col"
          role="dialog"
          aria-modal="true"
          aria-label={`资产详情 - ${asset.name}`}
        >
          {/* 全屏背景遮罩 */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/55 dark:bg-[#05070e]/82 backdrop-blur-[3px]"
          />

          {/* 全屏悬浮圆角抽屉 */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, y: 16, scale: 0.994 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, y: 12, scale: 0.994 }}
            transition={{ type: 'spring', stiffness: 420, damping: 38 }}
            className="relative z-10 w-full h-full flex flex-col rounded-[22px] overflow-hidden bg-[#F4F7FB] dark:bg-[#0E1019] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_28px_80px_-20px_rgba(15,23,42,0.38)] dark:shadow-[0_32px_90px_-16px_rgba(0,0,0,0.9)]"
          >
            {/* 顶部统一资产概览区（身份栏 + 精简环境条 + 可展开完整基础信息） */}
            <header className="shrink-0 bg-white dark:bg-[#141624] border-b border-slate-200/85 dark:border-white/[0.08]">
              {/* 主身份与核心指标行 */}
              <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-4">
                <div className="min-w-0 flex items-center gap-3.5">
                  <div className="w-10 h-10 rounded-xl bg-gradient-to-b from-violet-500/[0.13] to-violet-500/[0.04] ring-1 ring-inset ring-violet-500/20 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                    {CATEGORY_ICON_MAP[asset.category]}
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h2 className="text-[15px] font-semibold tracking-tight text-slate-800 dark:text-slate-100 font-display truncate">
                        {asset.name}
                      </h2>
                      <button
                        type="button"
                        onClick={() => handleCopyValue('header-ip', asset.ip)}
                        title={copiedKey === 'header-ip' ? '已复制 IP' : '复制 IP'}
                        className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-lg font-mono text-base font-bold tracking-tight tabular-nums bg-violet-600/[0.09] hover:bg-violet-600/[0.15] text-violet-700 ring-1 ring-inset ring-violet-500/25 dark:bg-violet-500/20 dark:hover:bg-violet-500/30 dark:text-violet-200 dark:ring-violet-400/35 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50"
                      >
                        <span>{asset.ip}</span>
                        {copiedKey === 'header-ip' ? (
                          <Check className="w-3.5 h-3.5 text-emerald-500" />
                        ) : (
                          <Copy className="w-3.5 h-3.5 opacity-65" />
                        )}
                      </button>
                      <span
                        className={`inline-flex items-center rounded-md px-1.5 py-0.5 text-[11px] leading-none shrink-0 ${
                          IMPORTANCE_BADGE_CLASS[asset.importanceLevel]
                        }`}
                      >
                        {asset.importanceLevel}
                      </span>
                      {asset.isZombie === 1 && (
                        <ZombieStatusBadge asset={asset} size="header" showOutOfSurfaceNote />
                      )}
                    </div>

                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-medium text-slate-700 dark:text-slate-300 truncate max-w-[240px]">
                        {asset.systemName || '未归属业务系统'}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                        ·
                      </span>
                      <span className="font-mono tabular-nums">
                        {asset.securityZone
                          ? `${asset.securityZone} (${asset.subnet})`
                          : asset.subnet}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                        ·
                      </span>
                      <span>
                        {asset.category} / {asset.criticality}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                        ·
                      </span>
                      <span>负责人 {asset.owner}</span>
                    </div>
                  </div>
                </div>

                {/* 右侧核心安全数值与关闭 */}
                <div className="flex flex-wrap items-center gap-4 shrink-0">
                  {(() => {
                    const riskMeta = getAssetRiskMeta(asset.riskScore);
                    const displayScore = asset.inactivePortZombie === 1 ? 0 : asset.riskScore;
                    return (
                      <div className="hidden md:flex items-center divide-x divide-slate-200/80 dark:divide-white/[0.08]">
                        {/* 风险评分 */}
                        <div className="pr-5">
                          <div className="text-[11px] text-slate-400 dark:text-slate-500 leading-none">
                            风险值
                          </div>
                          <div className="mt-1.5 flex items-center gap-2">
                            <span
                              className={`font-mono text-[15px] font-bold tabular-nums leading-none ${
                                asset.inactivePortZombie === 1
                                  ? 'text-slate-400 dark:text-slate-500'
                                  : riskMeta.textClass
                              }`}
                            >
                              {displayScore}
                            </span>
                            <div className="w-16 h-1.5 rounded-full bg-slate-100 dark:bg-white/[0.08] overflow-hidden">
                              <div
                                className={`h-full rounded-full ${
                                  asset.inactivePortZombie === 1 ? 'bg-slate-300' : riskMeta.barClass
                                }`}
                                style={{ width: `${Math.min(100, Math.max(0, displayScore))}%` }}
                              />
                            </div>
                          </div>
                        </div>

                        {/* 资产安全统计 */}
                        <div className="px-5">
                          <div className="text-[11px] text-slate-400 dark:text-slate-500 leading-none">
                            端口 / 漏洞 / 暴露
                          </div>
                          <div className="mt-1.5 flex items-baseline gap-1.5 font-mono text-[15px] font-semibold tabular-nums leading-none">
                            <span className="text-slate-800 dark:text-slate-100">
                              {bundle.ports.length}
                            </span>
                            <span className="text-slate-300 dark:text-slate-600 text-xs font-normal">/</span>
                            <span
                              className={
                                bundle.totalVulns > 0
                                  ? 'text-rose-600 dark:text-rose-400'
                                  : 'text-slate-500 dark:text-slate-400'
                              }
                            >
                              {bundle.totalVulns}
                            </span>
                            <span className="text-slate-300 dark:text-slate-600 text-xs font-normal">/</span>
                            <span
                              className={
                                bundle.exposedPortsCount > 0
                                  ? 'text-violet-600 dark:text-violet-300'
                                  : 'text-slate-500 dark:text-slate-400'
                              }
                            >
                              {bundle.exposedPortsCount}
                            </span>
                          </div>
                        </div>

                        {/* Agent 状态（与资产列表样式保持一致） */}
                        <div className="pl-5">
                          <div className="text-[11px] text-slate-400 dark:text-slate-500 leading-none">
                            Agent 状态
                          </div>
                          <div className="mt-1">
                            {asset.agentStatus === '在线' ? (
                              <span
                                title="Agent 已安装并在线"
                                className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-emerald-500/75 dark:border-emerald-400/55 bg-emerald-50/85 dark:bg-emerald-500/12 px-2.5 py-[3px] text-[11.5px] font-medium text-emerald-700 dark:text-emerald-300 whitespace-nowrap"
                              >
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                <span>Agent 已安装</span>
                              </span>
                            ) : asset.agentStatus === '离线' ? (
                              <span
                                title="Agent 已安装（当前离线）"
                                className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-amber-400/80 dark:border-amber-400/50 bg-amber-50/85 dark:bg-amber-500/12 px-2.5 py-[3px] text-[11.5px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap"
                              >
                                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                                <span>Agent 离线</span>
                              </span>
                            ) : (
                              <span
                                title="未安装 Agent"
                                className="inline-flex items-center gap-1.5 rounded-full border border-dashed border-slate-300/95 dark:border-white/20 bg-slate-100/75 dark:bg-white/[0.04] px-2.5 py-[3px] text-[11.5px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap"
                              >
                                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                                <span>未安装 Agent</span>
                              </span>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })()}

                  <button
                    type="button"
                    onClick={onClose}
                    aria-label="关闭"
                    className="w-8 h-8 rounded-lg inline-flex items-center justify-center text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-white dark:hover:bg-white/[0.08] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>

              {/* 精简环境速览带 + 展开/收起触发器 */}
              <div className="px-6 py-2.5 border-t border-slate-100 dark:border-white/[0.06] bg-slate-50/75 dark:bg-white/[0.02] flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                  <div className="inline-flex items-center gap-1.5 min-w-0">
                    <span className="text-slate-400 dark:text-slate-500">操作系统</span>
                    <span
                      title={asset.os}
                      className="font-medium text-slate-700 dark:text-slate-200 truncate max-w-[200px]"
                    >
                      {asset.os}
                    </span>
                  </div>
                  <span aria-hidden="true" className="hidden sm:inline-block h-3 w-px bg-slate-200 dark:bg-white/[0.08]" />
                  <div className="inline-flex items-center gap-1.5 min-w-0">
                    <span className="text-slate-400 dark:text-slate-500">系统指纹</span>
                    <span
                      title={asset.osHost}
                      className="font-mono text-slate-700 dark:text-slate-200 truncate max-w-[200px]"
                    >
                      {asset.osHost}
                    </span>
                  </div>
                  <span aria-hidden="true" className="hidden sm:inline-block h-3 w-px bg-slate-200 dark:bg-white/[0.08]" />
                  <div className="inline-flex items-center gap-1.5">
                    <span className="text-slate-400 dark:text-slate-500">发现方式</span>
                    <span className="font-medium text-slate-700 dark:text-slate-200">
                      {SOURCE_LABEL[asset.source]}
                    </span>
                  </div>
                  <span aria-hidden="true" className="hidden sm:inline-block h-3 w-px bg-slate-200 dark:bg-white/[0.08]" />
                  <div className="inline-flex items-center gap-1.5">
                    <span className="text-slate-400 dark:text-slate-500">最近更新</span>
                    <span className="font-mono text-slate-600 dark:text-slate-300 tabular-nums">
                      {asset.updatedAt}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setBasicInfoExpanded((prev) => !prev)}
                  aria-expanded={basicInfoExpanded}
                  className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-lg text-xs font-medium border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-white/[0.04] text-slate-700 hover:text-violet-700 hover:border-violet-300/80 dark:text-slate-200 dark:hover:text-violet-300 dark:hover:border-violet-500/35 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50"
                >
                  <span>
                    {basicInfoExpanded
                      ? '收起基础信息'
                      : `展开全部属性${customAssetFields.length > 0 ? ` (${10 + customAssetFields.length})` : ''}`}
                  </span>
                  <ChevronDown
                    className={`w-3.5 h-3.5 transition-transform duration-200 ${
                      basicInfoExpanded ? 'rotate-180' : ''
                    }`}
                  />
                </button>
              </div>

              {/* 展开后的完整资产基础信息（仅系统属性 + 自定义字段） */}
              {basicInfoExpanded && (
                <div className="border-t border-slate-200/80 dark:border-white/[0.08] max-h-[34vh] overflow-y-auto aegis-scroll px-6 py-4 bg-slate-50/55 dark:bg-[#11131F]">
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                    {/* 左侧：系统基础属性 */}
                    <div className="lg:col-span-7 space-y-3">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                        系统基础属性
                      </h3>
                      <dl className="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-3.5">
                        {[
                          { label: '系统名称', value: asset.systemName || '-', mono: false },
                          {
                            label: '安全域 / 子网',
                            value: asset.securityZone
                              ? `${asset.securityZone} · ${asset.subnet}`
                              : asset.subnet,
                            mono: true,
                          },
                          {
                            label: '资产分类与分级',
                            value: `${asset.category} · ${asset.criticality}`,
                            mono: false,
                          },
                          { label: '重要等级', value: asset.importanceLevel, isImportance: true },
                          { label: '负责人', value: asset.owner, mono: false },
                          { label: '操作系统', value: asset.os, mono: false },
                          { label: '系统指纹', value: asset.osHost, mono: true, copyKey: 'basic-oshost' },
                          { label: '发现方式', value: SOURCE_LABEL[asset.source], mono: false },
                          { label: '首次发现时间', value: asset.discoveredAt, mono: true },
                          { label: '最近更新时间', value: asset.updatedAt, mono: true },
                        ].map((row) => (
                          <div key={row.label} className="min-w-0 group/attr">
                            <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                              {row.label}
                            </dt>
                            {row.isImportance ? (
                              <dd className="mt-1">
                                <span
                                  className={`inline-flex items-center rounded-md px-1.5 py-[1px] text-[11px] leading-tight ${
                                    IMPORTANCE_BADGE_CLASS[asset.importanceLevel]
                                  }`}
                                >
                                  {row.value}
                                </span>
                              </dd>
                            ) : row.copyKey ? (
                              <dd className="mt-1 flex items-center gap-1 min-w-0">
                                <span
                                  title={row.value}
                                  className="text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate font-mono tabular-nums"
                                >
                                  {row.value}
                                </span>
                                <span className="opacity-0 group-hover/attr:opacity-100 focus-within:opacity-100 transition-opacity">
                                  <CopyIconBtn
                                    value={row.value}
                                    copiedKey={row.copyKey}
                                    activeCopiedKey={copiedKey}
                                    onCopy={handleCopyValue}
                                  />
                                </span>
                              </dd>
                            ) : (
                              <dd
                                title={row.value}
                                className={`mt-1 text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate ${
                                  row.mono ? 'font-mono tabular-nums' : ''
                                }`}
                              >
                                {row.value}
                              </dd>
                            )}
                          </div>
                        ))}
                      </dl>
                    </div>

                    {/* 右侧：自定义扩展字段 */}
                    <div className="lg:col-span-5 lg:border-l lg:border-slate-200/80 dark:lg:border-white/[0.07] lg:pl-6 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-baseline gap-1.5">
                          <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                            自定义字段
                          </h3>
                          <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                            {customAssetFields.length}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={onOpenFieldManager}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50 rounded"
                        >
                          <SlidersHorizontal className="w-3 h-3" />
                          <span>字段管理</span>
                        </button>
                      </div>

                      {customAssetFields.length === 0 ? (
                        <div className="rounded-xl border border-dashed border-slate-200/90 dark:border-white/[0.1] bg-white/70 dark:bg-white/[0.02] px-4 py-3 flex items-center justify-between text-xs text-slate-400 dark:text-slate-500">
                          <span>暂无自定义字段</span>
                          <button
                            type="button"
                            onClick={onOpenFieldManager}
                            className="text-violet-600 dark:text-violet-300 font-medium hover:underline"
                          >
                            立即配置
                          </button>
                        </div>
                      ) : (
                        <dl className="grid grid-cols-2 gap-x-6 gap-y-3.5">
                          {customAssetFields.map((field) => {
                            const rawVal = asset.customFields?.[field.id];
                            const hasValue = Boolean(rawVal && rawVal.trim());
                            return (
                              <div key={field.id} className="min-w-0">
                                <dt className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                                  {field.label}
                                  {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                                </dt>
                                <dd
                                  className={`mt-1 text-[13px] break-words leading-snug ${
                                    hasValue
                                      ? 'font-medium text-slate-800 dark:text-slate-100'
                                      : 'text-slate-300 dark:text-slate-600'
                                  } ${
                                    field.fieldType === 'number' || field.fieldType === 'date'
                                      ? 'font-mono tabular-nums'
                                      : ''
                                  }`}
                                  title={hasValue ? rawVal : '-'}
                                >
                                  {hasValue ? rawVal : '-'}
                                </dd>
                              </div>
                            );
                          })}
                        </dl>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </header>

            {/* 下半部分：左右双卡结构（左侧加宽端口卡片 + 右侧分模块切换显示） */}
            <div className="flex-1 min-h-0 p-4 sm:p-5 flex flex-col lg:flex-row gap-4 overflow-hidden">
              {/* 左侧卡片：开放端口列表 */}
              <aside className="w-full lg:w-[356px] xl:w-[396px] shrink-0 max-h-[280px] lg:max-h-none rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] shadow-[0_1px_2px_rgba(15,23,42,0.03)] dark:shadow-none flex flex-col overflow-hidden">
                <div className="shrink-0 p-4 border-b border-slate-100 dark:border-white/[0.06] space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-baseline gap-2">
                      <h3 className="text-[15px] font-semibold text-slate-950 dark:text-white font-display">
                        开放端口
                      </h3>
                      <span className="font-mono text-xs font-semibold text-slate-400 dark:text-slate-500 tabular-nums">
                        {filteredPorts.length}/{bundle.ports.length}
                      </span>
                    </div>
                    <span className="text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                      {bundle.alivePorts} 存活 · {bundle.convergedPorts} 已收敛
                    </span>
                  </div>

                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={portQuery}
                      onChange={(e) => setPortQuery(e.target.value)}
                      placeholder="搜索端口 / 服务 / CVE / 规则ID"
                      className="w-full h-8 pl-8 pr-8 rounded-lg text-xs bg-slate-50 dark:bg-white/[0.04] border border-slate-200/90 dark:border-white/[0.1] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 focus:bg-white dark:focus:bg-white/[0.06] transition-colors"
                    />
                    {portQuery && (
                      <button
                        type="button"
                        onClick={() => setPortQuery('')}
                        aria-label="清空搜索"
                        className="absolute right-2 top-1/2 -translate-y-1/2 w-5 h-5 rounded-md inline-flex items-center justify-center text-slate-400 hover:text-slate-700 hover:bg-slate-200/70 dark:hover:text-slate-200 dark:hover:bg-white/[0.08] transition-colors"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>

                  <div className="grid grid-cols-4 gap-1 p-1 rounded-xl bg-slate-100/85 dark:bg-white/[0.04]">
                    {(
                      [
                        { key: 'all', label: '全部', count: bundle.ports.length },
                        {
                          key: 'has_vuln',
                          label: '含漏洞',
                          count: bundle.ports.filter((p) => p.vulnerabilities.length > 0).length,
                        },
                        { key: 'exposed', label: '已暴露', count: bundle.exposedPortsCount },
                        {
                          key: 'unconverged',
                          label: '未收敛',
                          count: bundle.ports.length - bundle.convergedPorts,
                        },
                      ] as Array<{ key: PortFilterKey; label: string; count: number }>
                    ).map((chip) => {
                      const active = portFilter === chip.key;
                      return (
                        <button
                          key={chip.key}
                          type="button"
                          onClick={() => setPortFilter(chip.key)}
                          className={`inline-flex items-center justify-center gap-1 h-7 px-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50 ${
                            active
                              ? 'bg-white text-slate-950 shadow-[0_1px_2px_rgba(15,23,42,0.08)] dark:bg-[#1E2235] dark:text-white dark:shadow-none'
                              : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                          }`}
                        >
                          <span>{chip.label}</span>
                          <span
                            className={`font-mono text-[11px] tabular-nums ${
                              active ? 'text-violet-600 dark:text-violet-300 font-semibold' : 'text-slate-400 dark:text-slate-500'
                            }`}
                          >
                            {chip.count}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {filteredPorts.length === 0 ? (
                  <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
                    <div className="w-10 h-10 rounded-xl bg-slate-100 dark:bg-white/[0.04] flex items-center justify-center mb-3">
                      <Layers className="w-5 h-5 text-slate-400 dark:text-slate-500" />
                    </div>
                    <p className="text-[13px] font-medium text-slate-700 dark:text-slate-200">
                      {bundle.ports.length === 0 ? '暂无开放端口' : '无匹配端口'}
                    </p>
                    {bundle.ports.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setPortQuery('');
                          setPortFilter('all');
                        }}
                        className="mt-1.5 text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline"
                      >
                        重置筛选条件
                      </button>
                    )}
                  </div>
                ) : (
                  <div className="flex-1 min-h-0 overflow-y-auto aegis-scroll p-2 space-y-1">
                    {filteredPorts.map((item) => {
                      const key = `${item.port}-${item.protocol}`;
                      const isSelected =
                        activePort && `${activePort.port}-${activePort.protocol}` === key;
                      const convMeta = CONVERGENCE_META[item.convergenceStatus];

                      return (
                        <button
                          key={key}
                          type="button"
                          onClick={() => handleSelectPort(key)}
                          className={`w-full text-left px-3 py-2.5 rounded-xl transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50 ${
                            isSelected
                              ? 'bg-violet-50/90 ring-1 ring-inset ring-violet-500/25 dark:bg-violet-500/[0.13] dark:ring-violet-400/25'
                              : 'hover:bg-slate-50 dark:hover:bg-white/[0.035]'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span
                                className={`font-mono text-sm font-bold tabular-nums ${
                                  isSelected
                                    ? 'text-violet-700 dark:text-violet-300'
                                    : 'text-slate-950 dark:text-white'
                                }`}
                              >
                                {item.port}
                              </span>
                              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                                /{item.protocol}
                              </span>
                              <span className="text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
                                {item.service}
                              </span>
                              {item.exposures.length > 0 && (
                                <span className="inline-flex items-center h-[18px] px-1.5 rounded-md text-[11px] font-semibold bg-rose-500/10 text-rose-600 dark:bg-rose-500/20 dark:text-rose-300 shrink-0">
                                  已暴露
                                </span>
                              )}
                            </div>

                            <span
                              className={`inline-flex items-center gap-1 text-[11px] shrink-0 ${
                                item.isAlive
                                  ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                  : 'text-slate-400 dark:text-slate-500'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  item.isAlive
                                    ? 'bg-emerald-500'
                                    : 'bg-slate-300 dark:bg-slate-600'
                                }`}
                              />
                              {item.isAlive ? '存活' : '失活'}
                            </span>
                          </div>

                          <div
                            title={`${item.version} · ${item.serviceType}`}
                            className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate"
                          >
                            <span className="font-mono">{item.version}</span>
                            <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                            <span>{item.serviceType}</span>
                          </div>

                          <div className="mt-2 flex items-center justify-between gap-2 text-[11px] tabular-nums">
                            <span className={convMeta.textClass}>{item.convergenceStatus}</span>
                            <div className="flex items-center gap-1.5">
                              <span
                                className={
                                  item.vulnerabilities.length > 0
                                    ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                    : 'text-slate-400 dark:text-slate-500'
                                }
                              >
                                {item.vulnerabilities.length} 漏洞
                              </span>
                              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                ·
                              </span>
                              <span
                                className={
                                  item.exposures.length > 0
                                    ? 'text-violet-600 dark:text-violet-300 font-semibold'
                                    : 'text-slate-400 dark:text-slate-500'
                                }
                              >
                                {item.exposures.length} 暴露
                              </span>
                              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                ·
                              </span>
                              <span
                                className={
                                  item.hasPolicy
                                    ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                    : 'text-slate-400 dark:text-slate-500'
                                }
                              >
                                {item.hasPolicy ? `${item.policies.length} 策略` : '无策略'}
                              </span>
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </aside>

              {/* 右侧上下结构：上方紧凑端口信息小卡片 + 下方三模块 Tab 卡片 */}
              <div className="flex-1 min-w-0 flex flex-col gap-4 overflow-hidden">
                {/* 右上小卡片：端口信息 + 单一验证按钮 */}
                {activePort && (
                  <section className="shrink-0 rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] shadow-[0_1px_2px_rgba(15,23,42,0.03)] dark:shadow-none px-5 py-4 space-y-3.5">
                    {/* 卡片头部：端口标题、时间与验证按钮 */}
                    <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-100 dark:border-white/[0.06]">
                      <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                        <span className="font-mono text-base font-bold tracking-tight text-slate-950 dark:text-white tabular-nums">
                          {activePort.port}
                          <span className="ml-0.5 text-xs font-medium text-slate-400 dark:text-slate-500">
                            /{activePort.protocol}
                          </span>
                        </span>
                        <span className="h-3.5 w-px bg-slate-200 dark:bg-white/[0.1]" aria-hidden="true" />
                        <span className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                          {activePort.service}
                        </span>
                        {activePort.exposures.length > 0 && (
                          <span className="inline-flex items-center h-[20px] px-1.5 rounded-md text-[11px] font-semibold bg-rose-500/10 text-rose-600 dark:bg-rose-500/15 dark:text-rose-300">
                            已暴露
                          </span>
                        )}
                        <span className="hidden sm:inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                          <span className="h-3 w-px bg-slate-200 dark:bg-white/[0.08] mr-1" aria-hidden="true" />
                          <span>最近访问 {activePort.lastAccessAt.slice(5)}</span>
                          <span>·</span>
                          <span>探活 {activePort.lastProbeAt.slice(5)}</span>
                        </span>
                      </div>

                      <div className="flex items-center gap-2.5 shrink-0">
                        {zombieSyncCache[asset.id] && (
                          <span className="text-[11px] font-medium text-violet-600 dark:text-violet-300">
                            {zombieSyncCache[asset.id].serverSyncedAt
                              ? `已校对 ${zombieSyncCache[asset.id].serverSyncedAt!.slice(11)}`
                              : `已更新 ${zombieSyncCache[asset.id].verifiedAt.slice(11)}`}
                          </span>
                        )}
                        <AegisButton
                          variant="primary"
                          size="table"
                          leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                          onClick={() => onRunZombieVerify(asset, 'has_traffic')}
                        >
                          验证是否存活
                        </AegisButton>
                      </div>
                    </div>

                    {/* 核心字段开放网格 */}
                    <dl className="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-3">
                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          端口号 / 协议
                        </dt>
                        <dd className="mt-1 font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums">
                          {activePort.port} / {activePort.protocol}
                        </dd>
                      </div>

                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          服务名称
                        </dt>
                        <dd className="mt-1 text-[13px] font-medium text-slate-900 dark:text-white truncate">
                          {activePort.service}
                        </dd>
                      </div>

                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          组件版本
                        </dt>
                        <dd
                          title={activePort.version}
                          className="mt-1 font-mono text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate tabular-nums"
                        >
                          {activePort.version}
                        </dd>
                      </div>

                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          服务类型
                        </dt>
                        <dd
                          title={activePort.serviceType}
                          className="mt-1 text-[13px] text-slate-800 dark:text-slate-100 truncate"
                        >
                          {activePort.serviceType}
                        </dd>
                      </div>

                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          收敛状态
                        </dt>
                        <dd className="mt-1">
                          <span
                            className={`inline-flex items-center gap-1.5 h-[22px] px-2 rounded-md text-[11px] whitespace-nowrap ${
                              CONVERGENCE_META[activePort.convergenceStatus].badgeClass
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                CONVERGENCE_META[activePort.convergenceStatus].dotClass
                              }`}
                            />
                            {activePort.convergenceStatus}
                          </span>
                        </dd>
                      </div>

                      <div className="min-w-0">
                        <dt className="text-[11px] text-slate-400 dark:text-slate-500">
                          探活状态
                        </dt>
                        <dd className="mt-1">
                          <span
                            className={`inline-flex items-center gap-1.5 h-[22px] px-2 rounded-md text-[11px] font-medium whitespace-nowrap ${
                              activePort.isAlive
                                ? 'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
                                : 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-400'
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                activePort.isAlive ? 'bg-emerald-500' : 'bg-slate-400'
                              }`}
                            />
                            {activePort.isAlive
                              ? '存活'
                              : `失活 (${activePort.probeFailDays}d)`}
                          </span>
                        </dd>
                      </div>
                    </dl>

                    {/* 组件指纹条 */}
                    <div className="rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-slate-50/75 dark:bg-white/[0.025] px-3.5 py-2 flex items-center justify-between gap-3">
                      <div className="flex items-start gap-3 min-w-0">
                        <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0 pt-0.5">
                          组件指纹
                        </span>
                        <span className="font-mono text-xs text-slate-700 dark:text-slate-200 break-all leading-relaxed">
                          {activePort.fingerprint}
                        </span>
                      </div>
                      <CopyIconBtn
                        value={activePort.fingerprint}
                        copiedKey={`fp-${activePort.port}-${activePort.protocol}`}
                        activeCopiedKey={copiedKey}
                        onCopy={handleCopyValue}
                      />
                    </div>
                  </section>
                )}

                {/* 右下主卡片：漏洞 / 暴露面 / 策略 三个 Tab 模块 */}
                <main className="flex-1 min-h-0 rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] shadow-[0_1px_2px_rgba(15,23,42,0.03)] dark:shadow-none flex flex-col overflow-hidden">
                  <div className="shrink-0 px-5 flex items-center justify-between gap-4 border-b border-slate-200/80 dark:border-white/[0.08]">
                    <nav
                      role="tablist"
                      aria-label="端口详情模块切换"
                      className="flex items-center gap-6 overflow-x-auto no-scrollbar"
                      onKeyDown={(e) => {
                        const order: DetailModuleKey[] = ['vulns', 'exposures', 'policies'];
                        const idx = order.indexOf(activeModule);
                        if (e.key === 'ArrowRight') {
                          e.preventDefault();
                          setActiveModule(order[(idx + 1) % order.length]);
                        } else if (e.key === 'ArrowLeft') {
                          e.preventDefault();
                          setActiveModule(order[(idx - 1 + order.length) % order.length]);
                        }
                      }}
                    >
                      {(
                        [
                          {
                            key: 'vulns',
                            label: '漏洞',
                            icon: ShieldAlert,
                            count: activePort ? activePort.vulnerabilities.length : 0,
                          },
                          {
                            key: 'exposures',
                            label: '暴露面',
                            icon: Radar,
                            count: activePort
                              ? activePort.exposures.length + bundle.unmappedExposures.length
                              : bundle.exposures.length,
                          },
                          {
                            key: 'policies',
                            label: '策略',
                            icon: ShieldCheck,
                            count: activePort ? activePort.policies.length : 0,
                          },
                        ] as Array<{
                          key: DetailModuleKey;
                          label: string;
                          icon: React.ComponentType<{ className?: string }>;
                          count: number;
                        }>
                      ).map((tab) => {
                        const active = activeModule === tab.key;
                        const Icon = tab.icon;
                        return (
                          <button
                            key={tab.key}
                            type="button"
                            role="tab"
                            aria-selected={active}
                            onClick={() => setActiveModule(tab.key)}
                            className={`relative py-3 text-sm font-medium whitespace-nowrap shrink-0 transition-colors inline-flex items-center gap-2 focus-visible:outline-none focus-visible:text-violet-700 dark:focus-visible:text-violet-300 ${
                              active
                                ? 'text-violet-700 dark:text-violet-300 font-semibold'
                                : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                            }`}
                          >
                            <Icon className="w-3.5 h-3.5 shrink-0" />
                            <span>{tab.label}</span>
                            <span
                              className={`inline-flex items-center justify-center min-w-[20px] h-[18px] px-1.5 rounded-md font-mono text-[11px] tabular-nums ${
                                active
                                  ? 'bg-violet-500/12 text-violet-700 dark:bg-violet-500/20 dark:text-violet-200'
                                  : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
                              }`}
                            >
                              {tab.count}
                            </span>
                            {active && (
                              <span
                                aria-hidden="true"
                                className="absolute left-0 right-0 bottom-0 h-0.5 rounded-full bg-violet-600 dark:bg-violet-400"
                              />
                            )}
                          </button>
                        );
                      })}
                    </nav>

                    {activePort && (
                      <div className="hidden sm:flex items-center gap-1.5 text-xs text-slate-400 dark:text-slate-500 shrink-0">
                        <span>当前端口</span>
                        <span className="font-mono font-semibold text-slate-700 dark:text-slate-200 tabular-nums">
                          {activePort.port}/{activePort.protocol}
                        </span>
                      </div>
                    )}
                  </div>

                  <div
                    ref={moduleBodyRef}
                    className="flex-1 min-h-0 overflow-y-auto aegis-scroll"
                  >
                    {!activePort &&
                      !(activeModule === 'exposures' && bundle.unmappedExposures.length > 0) && (
                        <div className="h-full flex flex-col items-center justify-center py-14 px-6 text-center">
                          <div className="w-11 h-11 rounded-2xl bg-slate-100 dark:bg-white/[0.04] flex items-center justify-center mb-3">
                            <Layers className="w-5 h-5 text-slate-400 dark:text-slate-500" />
                          </div>
                          <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
                            请先在左侧选择要查看的端口
                          </p>
                          <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">
                            {bundle.ports.length === 0
                              ? '当前资产暂未发现开放端口'
                              : '可调整左侧搜索或筛选条件后查看'}
                          </p>
                        </div>
                      )}

                    {/* 模块 1：漏洞 */}
                    {activePort && activeModule === 'vulns' && (() => {
                      const totalVulns = activePort.vulnerabilities.length;
                      const vulnTotalPages = Math.max(1, Math.ceil(totalVulns / DETAIL_TABLE_PAGE_SIZE));
                      const vulnSafePage = Math.min(vulnPage, vulnTotalPages);
                      const pagedVulns = activePort.vulnerabilities.slice(
                        (vulnSafePage - 1) * DETAIL_TABLE_PAGE_SIZE,
                        vulnSafePage * DETAIL_TABLE_PAGE_SIZE
                      );
                      return totalVulns === 0 ? (
                        <div className="py-14 px-6 flex flex-col items-center justify-center text-center">
                          <div className="w-10 h-10 rounded-xl bg-emerald-500/10 flex items-center justify-center mb-2.5">
                            <CheckCircle2 className="w-5 h-5 text-emerald-500" />
                          </div>
                          <p className="text-[13px] font-medium text-slate-700 dark:text-slate-200">
                            该端口暂无关联漏洞
                          </p>
                          <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">
                            当前服务组件未检出已匹配的风险漏洞记录
                          </p>
                        </div>
                      ) : (
                        <div className="min-h-full flex flex-col justify-between">
                          <div className="overflow-x-auto aegis-scroll">
                            <table className="w-full text-left border-collapse">
                              <thead className="sticky top-0 z-10 bg-slate-50/95 dark:bg-[#181B2C]/95 backdrop-blur-sm">
                                <tr className="border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-medium text-slate-500 dark:text-slate-400">
                                  <th className="py-2.5 px-5 whitespace-nowrap">漏洞编号</th>
                                  <th className="py-2.5 px-4 min-w-[200px]">漏洞名称</th>
                                  <th className="py-2.5 px-4 whitespace-nowrap">漏洞等级</th>
                                  <th className="py-2.5 px-4 whitespace-nowrap">漏洞类型</th>
                                  <th className="py-2.5 px-5 whitespace-nowrap text-right">风险状态</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.06] text-[13px]">
                                {pagedVulns.map((vuln) => (
                                  <tr
                                    key={vuln.id}
                                    className="group/vrow hover:bg-slate-50/80 dark:hover:bg-white/[0.025] transition-colors"
                                  >
                                    <td className="py-3 px-5 whitespace-nowrap">
                                      <div className="inline-flex items-center gap-1">
                                        <span className="font-mono text-[13px] font-semibold text-violet-700 dark:text-violet-300 tabular-nums">
                                          {vuln.cveId}
                                        </span>
                                        <span className="opacity-0 group-hover/vrow:opacity-100 focus-within:opacity-100 transition-opacity">
                                          <CopyIconBtn
                                            value={vuln.cveId}
                                            copiedKey={`cve-${vuln.id}`}
                                            activeCopiedKey={copiedKey}
                                            onCopy={handleCopyValue}
                                          />
                                        </span>
                                      </div>
                                    </td>
                                    <td className="py-3 px-4 text-slate-900 dark:text-slate-100 font-medium">
                                      {vuln.title}
                                    </td>
                                    <td className="py-3 px-4 whitespace-nowrap">
                                      <VulnLevelSignalBadge level={vuln.level} />
                                    </td>
                                    <td className="py-3 px-4 whitespace-nowrap">
                                      <span className="inline-flex items-center h-[22px] px-2 rounded-md text-[11px] font-medium bg-slate-100 text-slate-700 dark:bg-white/[0.06] dark:text-slate-300">
                                        {vuln.vulnType}
                                      </span>
                                    </td>
                                    <td className="py-3 px-5 whitespace-nowrap text-right">
                                      <VulnRiskStatusBadge status={vuln.riskStatus} />
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                          <div className="shrink-0 px-5 py-1.5 border-t border-slate-100 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015]">
                            <AegisPagination
                              variant="minimal"
                              currentPage={vulnSafePage}
                              totalPages={vulnTotalPages}
                              totalItems={totalVulns}
                              pageSize={DETAIL_TABLE_PAGE_SIZE}
                              onPageChange={setVulnPage}
                            />
                          </div>
                        </div>
                      );
                    })()}

                    {/* 模块 2：暴露面 */}
                    {activeModule === 'exposures' && (() => {
                      const exposureRows = activePort
                        ? [...activePort.exposures, ...bundle.unmappedExposures]
                        : bundle.exposures;
                      const unmappedIdSet = new Set(bundle.unmappedExposures.map((e) => e.id));
                      return (
                        <div className="min-h-full flex flex-col justify-between">
                          <div className="flex-1 min-h-0 flex flex-col">
                            {/* 暴露面列表操作栏 */}
                            <div className="shrink-0 px-5 py-2.5 border-b border-slate-100 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015] flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                                  暴露面列表
                                </span>
                                <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                                  {exposureRows.length} 条记录
                                </span>
                                <span aria-hidden="true" className="text-[11px] text-slate-300 dark:text-slate-600">
                                  ·
                                </span>
                                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                  {activePort
                                    ? `默认关联当前 ${asset.ip}:${activePort.port}`
                                    : '请先在左侧选择开放端口'}
                                </span>
                              </div>
                              <AegisButton
                                variant="primary"
                                size="table"
                                disabled={!activePort}
                                leftIcon={<Plus className="size-3.5" />}
                                onClick={handleOpenManualExposureModal}
                              >
                                手动添加暴露面
                              </AegisButton>
                            </div>

                            {exposureNotice && (
                              <div className="shrink-0 px-5 py-3 border-b border-slate-100 dark:border-white/[0.06] bg-slate-50/35 dark:bg-white/[0.01]">
                                <p
                                  role="status"
                                  className="flex items-center gap-1.5 rounded-xl border border-emerald-200/80 bg-emerald-50/70 px-3 py-2 text-xs font-medium text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300"
                                >
                                  <CircleCheck className="size-3.5 shrink-0" aria-hidden="true" />
                                  <span>{exposureNotice}</span>
                                </p>
                              </div>
                            )}

                            {exposureRows.length === 0 ? (
                              <div className="py-14 px-6 flex flex-col items-center justify-center text-center">
                                <div className="w-10 h-10 rounded-xl bg-slate-100 dark:bg-white/[0.04] flex items-center justify-center mb-2.5">
                                  <Radar className="w-5 h-5 text-slate-400" />
                                </div>
                                <p className="text-[13px] font-medium text-slate-700 dark:text-slate-200">
                                  未命中互联网暴露面记录
                                </p>
                                <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">
                                  {activePort
                                    ? '可点击右上角「手动添加暴露面」登记该端口的外部映射或内网暴露'
                                    : '该端口暂未发现外部映射入口或被动流量暴露'}
                                </p>
                              </div>
                            ) : (
                              <div className="flex-1 min-h-0 flex flex-col">
                                <ExposureRecordsTable
                                  exposures={exposureRows}
                                  unmappedIds={unmappedIdSet}
                                  resetKey={`${asset.id}-${activePort ? `${activePort.port}-${activePort.protocol}` : 'none'}`}
                                />
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })()}

                    {/* 模块 3：策略 */}
                    {activePort && activeModule === 'policies' && (() => {
                      const totalPolicies = activePort.policies.length;
                      const policyTotalPages = Math.max(1, Math.ceil(totalPolicies / DETAIL_TABLE_PAGE_SIZE));
                      const policySafePage = Math.min(policyPage, policyTotalPages);
                      const pagedPolicies = activePort.policies.slice(
                        (policySafePage - 1) * DETAIL_TABLE_PAGE_SIZE,
                        policySafePage * DETAIL_TABLE_PAGE_SIZE
                      );
                      const isExpanded = policyFormOpen || agentGuardOpen || Boolean(pendingManualPolicy);
                      return (
                        <div className="min-h-full flex flex-col justify-between">
                          <div>
                            {/* 策略列表操作栏（参考微隔离收敛抽屉手动下发样式） */}
                            <div className="px-5 py-2.5 border-b border-slate-100 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015] flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                                  策略列表
                                </span>
                                <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                                  {totalPolicies} 条规则
                                </span>
                                <span aria-hidden="true" className="text-[11px] text-slate-300 dark:text-slate-600">
                                  ·
                                </span>
                                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                  默认仅控制入站方向，不控制出站流量
                                </span>
                              </div>
                              <AegisButton
                                variant={isExpanded ? 'outline' : 'primary'}
                                size="table"
                                leftIcon={<Plus className="size-3.5" />}
                                onClick={handleToggleManualPolicy}
                              >
                                {isExpanded ? '收起手动下发' : '手动下发策略'}
                              </AegisButton>
                            </div>

                            {/* 通知提示 / 未安装 Agent 拦截提示 / 手动下发表单 / 策略终端预览 */}
                            {(policyNotice || agentGuardOpen || policyFormOpen || pendingManualPolicy) && (
                              <div className="px-5 py-3.5 border-b border-slate-100 dark:border-white/[0.06] bg-slate-50/35 dark:bg-white/[0.01] space-y-3">
                                {policyNotice && (
                                  <p
                                    role="status"
                                    className={`flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium ${
                                      policyNotice.success
                                        ? 'border-emerald-200/80 bg-emerald-50/70 text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300'
                                        : 'border-slate-200 bg-slate-50 text-slate-600 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300'
                                    }`}
                                  >
                                    {policyNotice.success && (
                                      <CircleCheck className="size-3.5 shrink-0" aria-hidden="true" />
                                    )}
                                    <span>{policyNotice.text}</span>
                                  </p>
                                )}

                                {/* Agent 未安装拦截提示与部署入口 */}
                                {agentGuardOpen && !isAgentInstalled && (
                                  <motion.div
                                    role="alert"
                                    initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
                                    animate={{ opacity: 1, y: 0 }}
                                    transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
                                    className="rounded-2xl border border-amber-200/90 bg-amber-50/70 dark:border-amber-400/25 dark:bg-amber-500/[0.08] p-4 flex flex-wrap items-center justify-between gap-4"
                                  >
                                    <div className="flex items-start gap-3 min-w-0 flex-1">
                                      <div className="w-8 h-8 rounded-xl bg-amber-500/15 dark:bg-amber-400/15 text-amber-600 dark:text-amber-300 flex items-center justify-center shrink-0 mt-0.5">
                                        <AlertCircle className="w-4 h-4" />
                                      </div>
                                      <div className="min-w-0 space-y-1">
                                        <p className="text-xs font-semibold text-amber-950 dark:text-amber-100">
                                          当前资产未安装 Agent，暂不支持手动下发策略
                                        </p>
                                        <p className="text-[11px] leading-relaxed text-amber-800/85 dark:text-amber-200/80">
                                          资产{' '}
                                          <span className="font-mono font-semibold">{asset.ip}</span>
                                          （{asset.name}）当前处于「未部署」状态。请先完成 AegisAgent 部署，再针对端口{' '}
                                          <span className="font-mono font-semibold">
                                            {activePort.port}/{activePort.protocol}
                                          </span>{' '}
                                          下发微隔离入站策略。
                                        </p>
                                      </div>
                                    </div>
                                    <div className="flex items-center gap-2 shrink-0 ml-auto">
                                      <AegisButton
                                        variant="outline"
                                        size="table"
                                        onClick={() => setAgentGuardOpen(false)}
                                      >
                                        取消
                                      </AegisButton>
                                      <AegisButton
                                        variant="primary"
                                        size="table"
                                        leftIcon={<Cpu className="size-3.5" />}
                                        onClick={() => {
                                          onOpenDeployAgent?.();
                                        }}
                                      >
                                        部署 Agent
                                      </AegisButton>
                                    </div>
                                  </motion.div>
                                )}

                                {/* 手动下发表单（样式与两高一弱微隔离收敛抽屉保持一致） */}
                                {isAgentInstalled && policyFormOpen && !pendingManualPolicy && (
                                  <motion.form
                                    aria-label="手动下发策略"
                                    initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
                                    animate={{ opacity: 1, y: 0 }}
                                    transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
                                    onSubmit={handleReviewManualPolicy}
                                    className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white/95 shadow-xs dark:border-white/12 dark:bg-slate-900/75"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/75 bg-slate-50/80 px-4 py-2.5 dark:border-white/[0.08] dark:bg-white/[0.03]">
                                      <span className="text-xs font-semibold text-slate-900 dark:text-white">
                                        新增入站策略
                                      </span>
                                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                                        <span className="font-mono font-medium tabular-nums text-slate-700 dark:text-slate-200">
                                          {asset.ip}:{activePort.port}
                                        </span>
                                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                          ·
                                        </span>
                                        <span>
                                          {activePort.protocol} / {activePort.service}
                                        </span>
                                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                          ·
                                        </span>
                                        <span>入站（Agent 微隔离）</span>
                                        {asset.agentStatus === '离线' && (
                                          <>
                                            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                                              ·
                                            </span>
                                            <span className="text-amber-600 dark:text-amber-400 font-medium">
                                              Agent 离线，上线后同步生效
                                            </span>
                                          </>
                                        )}
                                      </div>
                                    </div>

                                    <div className="space-y-4 p-4">
                                      <div ref={manualSourceInputRef}>
                                        <AegisInput
                                          label="源 IP（单个 IP / CIDR / all）"
                                          placeholder="例如 10.24.8.15、10.24.0.0/24 或 all"
                                          value={manualSource}
                                          autoComplete="off"
                                          spellCheck={false}
                                          className="font-mono"
                                          onChange={(event) => {
                                            setManualSource(event.target.value);
                                            setManualSourceError('');
                                          }}
                                          onClear={() => {
                                            setManualSource('');
                                            setManualSourceError('');
                                          }}
                                          status={manualSourceError ? 'error' : 'default'}
                                          helperText={manualSourceError || undefined}
                                        />
                                        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                                          <span className="shrink-0">快捷填充：</span>
                                          {['all', '10.24.0.0/16', '172.16.0.0/24'].map((preset) => {
                                            const isActive = manualSource.trim().toLowerCase() === preset;
                                            return (
                                              <button
                                                key={preset}
                                                type="button"
                                                onClick={() => {
                                                  setManualSource(preset);
                                                  setManualSourceError('');
                                                }}
                                                className={`rounded-md border px-2 py-0.5 font-mono text-[10.5px] transition-colors whitespace-nowrap ${
                                                  isActive
                                                    ? 'border-violet-400 bg-violet-50 text-violet-700 dark:border-violet-400/60 dark:bg-violet-500/15 dark:text-violet-300'
                                                    : 'border-slate-200/90 bg-slate-50 text-slate-600 hover:border-violet-400 hover:bg-white hover:text-violet-700 dark:border-white/12 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:border-violet-400/50'
                                                }`}
                                              >
                                                {preset}
                                              </button>
                                            );
                                          })}
                                        </div>
                                      </div>

                                      <div className="space-y-1.5">
                                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                                          策略类型
                                        </span>
                                        <div role="radiogroup" aria-label="策略类型" className="grid grid-cols-2 gap-2.5">
                                          {MANUAL_POLICY_TYPES.map((option) => {
                                            const selected = manualAction === option.value;
                                            const isAllow = option.value === 'allow';
                                            return (
                                              <button
                                                key={option.value}
                                                type="button"
                                                role="radio"
                                                aria-checked={selected}
                                                onClick={() => {
                                                  setManualAction(option.value);
                                                  setManualSourceError('');
                                                }}
                                                className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition-all focus-visible:outline-2 focus-visible:outline-violet-500 ${
                                                  selected
                                                    ? isAllow
                                                      ? 'border-emerald-500/75 bg-emerald-50/75 text-emerald-900 ring-1 ring-emerald-500/20 dark:border-emerald-400/60 dark:bg-emerald-500/12 dark:text-emerald-100'
                                                      : 'border-rose-500/75 bg-rose-50/75 text-rose-900 ring-1 ring-rose-500/20 dark:border-rose-400/60 dark:bg-rose-500/12 dark:text-rose-100'
                                                    : 'border-slate-200/90 bg-slate-50/60 text-slate-700 hover:border-slate-300 hover:bg-white dark:border-white/10 dark:bg-white/[0.025] dark:text-slate-300 dark:hover:border-white/20'
                                                }`}
                                              >
                                                <div className="flex min-w-0 items-center gap-2">
                                                  <span
                                                    aria-hidden="true"
                                                    className={`flex size-3.5 shrink-0 items-center justify-center rounded-full border transition-colors ${
                                                      selected
                                                        ? isAllow
                                                          ? 'border-emerald-600 bg-emerald-600 dark:border-emerald-400 dark:bg-emerald-500'
                                                          : 'border-rose-600 bg-rose-600 dark:border-rose-400 dark:bg-rose-500'
                                                        : 'border-slate-300 bg-white dark:border-white/25 dark:bg-slate-800'
                                                    }`}
                                                  >
                                                    {selected && <span className="size-1.5 rounded-full bg-white" />}
                                                  </span>
                                                  <span className="truncate text-xs font-medium">{option.label}</span>
                                                </div>
                                                <span
                                                  className={`shrink-0 font-mono text-[10px] font-semibold ${
                                                    selected
                                                      ? isAllow
                                                        ? 'text-emerald-700 dark:text-emerald-300'
                                                        : 'text-rose-700 dark:text-rose-300'
                                                      : 'text-slate-400 dark:text-slate-500'
                                                  }`}
                                                >
                                                  {isAllow ? 'ALLOW' : 'DENY'}
                                                </span>
                                              </button>
                                            );
                                          })}
                                        </div>
                                      </div>
                                    </div>

                                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/75 bg-slate-50/60 px-4 py-2.5 dark:border-white/[0.08] dark:bg-white/[0.02]">
                                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                        默认仅控制入站方向，不限制出站流量
                                      </span>
                                      <div className="ml-auto flex items-center gap-2 shrink-0">
                                        <AegisButton
                                          variant="outline"
                                          size="table"
                                          onClick={() => {
                                            setPolicyFormOpen(false);
                                            setManualSourceError('');
                                          }}
                                        >
                                          取消
                                        </AegisButton>
                                        <AegisButton type="submit" size="table">
                                          生成策略预览
                                        </AegisButton>
                                      </div>
                                    </div>
                                  </motion.form>
                                )}

                                {/* 手动下发终端预览确认 */}
                                {pendingManualPolicy && (
                                  <div
                                    aria-label="确认手动下发"
                                    className="space-y-3 rounded-2xl border border-violet-200 bg-violet-50/45 p-4 dark:border-violet-400/25 dark:bg-violet-500/[0.06]"
                                  >
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <h4 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                                        <ShieldCheck className="size-4 text-violet-600 dark:text-violet-400" aria-hidden="true" />
                                        确认手动下发入站策略
                                      </h4>
                                      <PolicyActionBadge
                                        action={pendingManualPolicy.action === 'allow' ? '允许' : '拒绝'}
                                      />
                                    </div>

                                    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950 text-slate-100">
                                      <div className="flex items-center justify-between border-b border-white/10 px-3 py-1.5 text-[11px] text-slate-400">
                                        <span className="flex items-center gap-1.5">
                                          <Terminal className="size-3.5 text-violet-400" aria-hidden="true" />
                                          策略预览
                                        </span>
                                        <span className="font-mono">入站 · Agent 微隔离</span>
                                      </div>
                                      <div className="px-3.5 py-2.5 font-mono text-xs leading-relaxed">
                                        <div className="flex flex-wrap items-baseline gap-x-2.5 text-slate-200">
                                          <span
                                            className={`font-semibold ${
                                              pendingManualPolicy.action === 'allow'
                                                ? 'text-emerald-300'
                                                : 'text-rose-300'
                                            }`}
                                          >
                                            {pendingManualPolicy.action === 'allow' ? 'ALLOW' : 'DENY'}
                                          </span>
                                          <span>
                                            {pendingManualPolicy.sourceIp} → {asset.ip}:{pendingManualPolicy.port}
                                          </span>
                                          <span className="text-slate-400">
                                            {pendingManualPolicy.protocol} INBOUND
                                          </span>
                                        </div>
                                      </div>
                                    </div>

                                    <div className="flex flex-wrap items-center justify-end gap-2">
                                      <AegisButton
                                        variant="outline"
                                        size="table"
                                        onClick={() => setPendingManualPolicy(null)}
                                      >
                                        返回修改
                                      </AegisButton>
                                      <AegisButton
                                        size="table"
                                        leftIcon={<Send className="size-3" />}
                                        onClick={handleConfirmManualPolicyDispatch}
                                      >
                                        确认下发
                                      </AegisButton>
                                    </div>
                                  </div>
                                )}
                              </div>
                            )}

                            {/* 策略空状态或规则表 */}
                            {!activePort.hasPolicy ? (
                              <div className="py-12 px-6 flex flex-col items-center justify-center text-center">
                                <div className="w-10 h-10 rounded-xl bg-slate-100 dark:bg-white/[0.04] flex items-center justify-center mb-2.5">
                                  <ShieldOff className="w-5 h-5 text-slate-400" />
                                </div>
                                <p className="text-[13px] font-medium text-slate-700 dark:text-slate-200">
                                  该端口暂未下发策略
                                </p>
                                <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">
                                  {isAgentInstalled
                                    ? '可点击右上角「手动下发策略」针对该端口配置入站控制规则'
                                    : '当前资产未安装 Agent，部署并上线 Agent 后可手动下发入站控制规则'}
                                </p>
                              </div>
                            ) : (
                              <div className="overflow-x-auto aegis-scroll">
                                <table className="w-full text-left border-collapse">
                                  <thead className="sticky top-0 z-10 bg-slate-50/95 dark:bg-[#181B2C]/95 backdrop-blur-sm">
                                    <tr className="border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-medium text-slate-500 dark:text-slate-400">
                                      <th className="py-2.5 px-5 whitespace-nowrap">规则 ID</th>
                                      <th className="py-2.5 px-4 whitespace-nowrap">IP</th>
                                      <th className="py-2.5 px-4 whitespace-nowrap">端口</th>
                                      <th className="py-2.5 px-4 whitespace-nowrap">协议</th>
                                      <th className="py-2.5 px-4 whitespace-nowrap">方向</th>
                                      <th className="py-2.5 px-5 whitespace-nowrap text-right">动作</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.06] text-[13px]">
                                    {pagedPolicies.map((pol) => {
                                      const isNewlyIssued = Boolean(highlightedManualPolicyIds[pol.id]);
                                      return (
                                        <tr
                                          key={pol.id}
                                          className={`group/prow transition-colors ${
                                            isNewlyIssued
                                              ? 'bg-emerald-50/65 dark:bg-emerald-500/[0.08]'
                                              : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.025]'
                                          }`}
                                        >
                                          <td className="py-3 px-5 whitespace-nowrap">
                                            <div className="inline-flex items-center gap-1.5">
                                              <span className="font-mono text-[13px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
                                                {pol.ruleId}
                                              </span>
                                              {isNewlyIssued && (
                                                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                                                  新下发
                                                </span>
                                              )}
                                              <span className="opacity-0 group-hover/prow:opacity-100 focus-within:opacity-100 transition-opacity">
                                                <CopyIconBtn
                                                  value={pol.ruleId}
                                                  copiedKey={`rule-${pol.id}`}
                                                  activeCopiedKey={copiedKey}
                                                  onCopy={handleCopyValue}
                                                />
                                              </span>
                                            </div>
                                          </td>
                                          <td className="py-3 px-4 whitespace-nowrap">
                                            <div className="inline-flex items-center gap-1">
                                              <span className="font-mono text-[13px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
                                                {pol.ip}
                                              </span>
                                              <span className="opacity-0 group-hover/prow:opacity-100 focus-within:opacity-100 transition-opacity">
                                                <CopyIconBtn
                                                  value={pol.ip}
                                                  copiedKey={`polip-${pol.id}`}
                                                  activeCopiedKey={copiedKey}
                                                  onCopy={handleCopyValue}
                                                />
                                              </span>
                                            </div>
                                          </td>
                                          <td className="py-3 px-4 whitespace-nowrap font-mono text-[13px] font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                                            {pol.port > 0 ? pol.port : '-'}
                                          </td>
                                          <td className="py-3 px-4 whitespace-nowrap">
                                            <ProtocolBadge protocol={pol.protocol} />
                                          </td>
                                          <td className="py-3 px-4 whitespace-nowrap">
                                            <DirectionBadge direction={pol.direction} />
                                          </td>
                                          <td className="py-3 px-5 whitespace-nowrap text-right">
                                            <PolicyActionBadge action={pol.action} />
                                          </td>
                                        </tr>
                                      );
                                    })}
                                  </tbody>
                                </table>
                              </div>
                            )}
                          </div>

                          {activePort.hasPolicy && (
                            <div className="shrink-0 px-5 py-1.5 border-t border-slate-100 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015]">
                              <AegisPagination
                                variant="minimal"
                                currentPage={policySafePage}
                                totalPages={policyTotalPages}
                                totalItems={totalPolicies}
                                pageSize={DETAIL_TABLE_PAGE_SIZE}
                                onPageChange={setPolicyPage}
                              />
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                </main>
              </div>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document === 'undefined') return null;

  return (
    <>
      {createPortal(drawerContent, document.body)}

      <AegisModal
        open={manualExposureModalOpen && Boolean(asset && activePort)}
        onClose={() => setManualExposureModalOpen(false)}
        size="wide"
        title="手动添加暴露面"
        subtitle="内网 IP 与端口已默认锁定为当前资产与选中端口，不支持修改"
        icon={<Plus className="w-4 h-4 text-violet-600 dark:text-violet-300" />}
        footerLeft={
          <span className="text-[11px] text-slate-400 dark:text-slate-500">
            来源将标记为「手动新增」
          </span>
        }
        footer={
          <>
            <AegisButton
              variant="default"
              onClick={() => setManualExposureModalOpen(false)}
            >
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              disabled={!asset || !activePort}
              onClick={() => handleSubmitManualExposure()}
            >
              确认添加
            </AegisButton>
          </>
        }
      >
        {asset && activePort && (
          <form onSubmit={handleSubmitManualExposure} className="space-y-4">
            {manualExposureError && (
              <div className="rounded-xl border border-rose-200/90 dark:border-rose-500/30 bg-rose-50/85 dark:bg-rose-500/10 px-3.5 py-2.5 flex items-center gap-2 text-xs text-rose-700 dark:text-rose-300">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>{manualExposureError}</span>
              </div>
            )}

            {/* 默认锁定当前内网 IP 与端口，不允许修改 */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <AegisInput
                required
                label="内网 IP"
                value={asset.ip}
                disabled
                clearable={false}
                className="font-mono"
                helperText="默认当前资产 IP，不允许修改"
              />
              <AegisInput
                required
                label="内网端口"
                value={`${activePort.port} (${activePort.protocol} · ${activePort.service})`}
                disabled
                clearable={false}
                className="font-mono"
                helperText="默认当前选中端口，不允许修改"
              />
            </div>

            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                  {asset.ip}:{activePort.port}
                </span>
                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-slate-600 dark:text-slate-300 truncate">
                  {asset.name}
                </span>
                {activePort.exposures.length > 0 && (
                  <>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-rose-600 dark:text-rose-400 font-medium">
                      已有 {activePort.exposures.length} 条暴露记录
                    </span>
                  </>
                )}
              </div>
              <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums shrink-0">
                <span
                  className={
                    activePort.vulnerabilities.length > 0
                      ? 'text-rose-600 dark:text-rose-400 font-medium'
                      : 'text-slate-400'
                  }
                >
                  自动带入 {activePort.vulnerabilities.length} 个漏洞
                </span>
              </div>
            </div>

            {/* 选填：公网映射入口 */}
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] p-3.5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                  公网映射入口（选填）
                </span>
                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  留空则仅登记内网侧暴露
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <AegisInput
                  label="公网 IP"
                  placeholder="例如 203.0.113.88"
                  value={manualExtIp}
                  className="font-mono"
                  onChange={(e) => {
                    setManualExtIp(e.target.value);
                    setManualExposureError(null);
                  }}
                />
                <AegisInput
                  label="公网端口"
                  placeholder="1–65535，例如 443"
                  value={manualExtPort}
                  className="font-mono"
                  onChange={(e) => {
                    setManualExtPort(e.target.value.replace(/[^\d]/g, ''));
                    setManualExposureError(null);
                  }}
                />
              </div>

              {(manualExtIp.trim() || manualExtPort.trim()) && (
                <AegisCheckbox
                  checked={manualNatBypass}
                  onChange={setManualNatBypass}
                  label="存在双向 NAT / 端口转发映射"
                />
              )}
            </div>

            {/* 协议与组件信息 */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <AegisInput
                label="通信协议"
                placeholder="例如 TCP / HTTPS"
                value={manualProtocol}
                onChange={(e) => setManualProtocol(e.target.value)}
              />
              <AegisInput
                label="服务组件 / 版本"
                placeholder="例如 nginx 1.24.0"
                value={manualComponent}
                onChange={(e) => setManualComponent(e.target.value)}
              />
            </div>

            {/* 弱口令人工标记（可选） */}
            <div className="space-y-2">
              <AegisCheckbox
                checked={manualHasWeakPwd}
                onChange={setManualHasWeakPwd}
                label="同时标记存在弱口令风险"
              />
              {manualHasWeakPwd && (
                <AegisInput
                  placeholder="弱口令说明（可选），如：默认管理口令未修改"
                  value={manualWeakPwdNote}
                  onChange={(e) => setManualWeakPwdNote(e.target.value)}
                />
              )}
            </div>
          </form>
        )}
      </AegisModal>
    </>
  );
}
