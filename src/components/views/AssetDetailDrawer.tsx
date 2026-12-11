import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Ban,
  Boxes,
  Check,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Copy,
  CornerDownRight,
  Cpu,
  Database,
  Ghost,
  GitBranch,
  Globe,
  Layers,
  LayoutList,
  MinusCircle,
  Network,
  PanelLeft,
  Pencil,
  Radar,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import {
  AssetPortDetailItem,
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
  RemediationStatus,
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
import { AegisButton } from '../ui';
import { ZombieStatusBadge } from './ZombieStatusBadge';

type PortFilterKey = 'all' | 'has_vuln' | 'exposed' | 'converged' | 'unconverged';
type PortViewMode = 'focus' | 'all';

interface AssetDetailDrawerProps {
  asset: AssetListRecord | null;
  customAssetFields: AssetCustomFieldDef[];
  vulnRecords: VulnerabilityRecord[];
  assetVulns: AssetVulnRecord[];
  exposureAssets?: ExposureAssetRecord[];
  zombieConfig: ZombieConfig;
  zombieSyncCache: Record<string, ZombieSyncCacheEntry>;
  onClose: () => void;
  onEdit: (asset: AssetListRecord) => void;
  onDelete: (asset: AssetListRecord) => void;
  onOpenAttackPath: (asset: AssetListRecord) => void;
  onOpenFieldManager: () => void;
  onRunZombieVerify: (asset: AssetListRecord, conclusion: ZombieVerifyConclusion) => void;
  onCopyIp: (ip: string) => void;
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
      'bg-white text-teal-700 ring-1 ring-inset ring-teal-200/90 dark:bg-transparent dark:text-teal-300 dark:ring-teal-500/35',
  },
  未收敛: {
    textClass: 'text-rose-700 dark:text-rose-300 font-medium',
    dotClass: 'bg-rose-500',
    badgeClass:
      'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
  },
};

const EXPOSURE_SOURCE_META: Record<
  DiscoverySource,
  { label: string; badgeClass: string }
> = {
  passive: {
    label: '被动流量',
    badgeClass:
      'bg-slate-100 text-slate-700 ring-1 ring-inset ring-slate-200/90 dark:bg-white/[0.06] dark:text-slate-300 dark:ring-white/[0.1]',
  },
  easm: {
    label: 'EASM 扫描',
    badgeClass:
      'bg-violet-50 text-violet-700 ring-1 ring-inset ring-violet-200/90 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/30',
  },
  merged: {
    label: '被动 + EASM',
    badgeClass:
      'bg-sky-50 text-sky-700 ring-1 ring-inset ring-sky-200/90 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30',
  },
  manual: {
    label: '手动新增',
    badgeClass:
      'bg-indigo-50 text-indigo-700 ring-1 ring-inset ring-indigo-200/90 dark:bg-indigo-500/10 dark:text-indigo-300 dark:ring-indigo-500/30',
  },
};

const EXPOSURE_REMEDIATION_META: Record<
  RemediationStatus,
  { label: string; badgeClass: string; dotClass: string }
> = {
  pending: {
    label: '待处置',
    dotClass: 'bg-amber-500',
    badgeClass:
      'bg-white text-amber-700 ring-1 ring-inset ring-amber-200/90 dark:bg-transparent dark:text-amber-300 dark:ring-amber-500/35',
  },
  'vuln-ticket': {
    label: '已转工单',
    dotClass: 'bg-sky-500',
    badgeClass:
      'bg-white text-sky-700 ring-1 ring-inset ring-sky-200/90 dark:bg-transparent dark:text-sky-300 dark:ring-sky-500/35',
  },
  'monitor-dispatched': {
    label: '监控中',
    dotClass: 'bg-violet-500',
    badgeClass:
      'bg-white text-violet-700 ring-1 ring-inset ring-violet-200/90 dark:bg-transparent dark:text-violet-300 dark:ring-violet-500/35',
  },
  'block-enforced': {
    label: '已阻断',
    dotClass: 'bg-emerald-500',
    badgeClass:
      'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
  },
  'pentest-verified': {
    label: '已验证',
    dotClass: 'bg-teal-500',
    badgeClass:
      'bg-white text-teal-700 ring-1 ring-inset ring-teal-200/90 dark:bg-transparent dark:text-teal-300 dark:ring-teal-500/35',
  },
};

/** 漏洞等级：与 VulnListView 保持一致的 5 格信号强度样式 */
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
              className={`w-[3px] rounded-[1px] transition-colors ${lit ? cfg.on : cfg.off} ${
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

/** 漏洞风险状态：与 VulnListView 保持一致的线框胶囊 + 语义图标 */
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
      shell:
        'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
      iconCls: 'text-rose-500 dark:text-rose-400',
    },
    修复中: {
      icon: Clock3,
      shell:
        'bg-white text-amber-700 ring-1 ring-inset ring-amber-200/90 dark:bg-transparent dark:text-amber-300 dark:ring-amber-500/35',
      iconCls: 'text-amber-500 dark:text-amber-400',
    },
    已收敛: {
      icon: ShieldCheck,
      shell:
        'bg-white text-teal-700 ring-1 ring-inset ring-teal-200/90 dark:bg-transparent dark:text-teal-300 dark:ring-teal-500/35',
      iconCls: 'text-teal-500 dark:text-teal-400',
    },
    已修复: {
      icon: CheckCircle2,
      shell:
        'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
      iconCls: 'text-emerald-500 dark:text-emerald-400',
    },
    已忽略: {
      icon: MinusCircle,
      shell:
        'bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15',
      iconCls: 'text-slate-400 dark:text-slate-500',
    },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-full whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className={`w-3 h-3 shrink-0 ${cfg.iconCls}`} />
      <span className="text-[11px] font-medium tracking-tight leading-none">{status}</span>
    </span>
  );
}

/** 策略协议标签：与 PolicyTableView 一致 */
function ProtocolBadge({ protocol }: { protocol: AgentPolicyProtocol }) {
  return (
    <span className="inline-flex items-center h-[22px] px-1.5 rounded-md whitespace-nowrap font-mono text-[11px] font-semibold tabular-nums tracking-tight bg-slate-100 text-slate-700 ring-1 ring-inset ring-slate-200/90 dark:bg-white/[0.06] dark:text-slate-200 dark:ring-white/[0.1]">
      {protocol}
    </span>
  );
}

/** 策略方向标签：与 PolicyTableView 一致 */
function DirectionBadge({ direction }: { direction: AgentPolicyDirection }) {
  const inbound = direction === '入站';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-md whitespace-nowrap ring-1 ring-inset ${
        inbound
          ? 'bg-sky-50 text-sky-700 ring-sky-200/90 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-500/30'
          : 'bg-violet-50 text-violet-700 ring-violet-200/90 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/30'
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

/** 策略动作标签：与 PolicyTableView 一致 */
function PolicyActionBadge({ action }: { action: AgentPolicyAction }) {
  const allow = action === '允许';
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-full whitespace-nowrap ring-1 ring-inset ${
        allow
          ? 'bg-white text-emerald-700 ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35'
          : 'bg-white text-rose-700 ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35'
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
      aria-label="复制"
      className="inline-flex items-center justify-center w-5 h-5 rounded text-slate-400 hover:text-violet-600 hover:bg-violet-50 dark:text-slate-500 dark:hover:text-violet-300 dark:hover:bg-violet-500/15 transition-colors shrink-0"
    >
      {isCopied ? (
        <Check className="w-3 h-3 text-emerald-500" />
      ) : (
        <Copy className="w-3 h-3" />
      )}
    </button>
  );
}

function ExposureRecordsTable({ exposures }: { exposures: ExposureAssetRecord[] }) {
  return (
    <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] overflow-hidden">
      <div className="overflow-x-auto aegis-scroll">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.025] text-[11px] font-medium text-slate-500 dark:text-slate-400">
              <th className="py-2.5 px-3 whitespace-nowrap">暴露映射</th>
              <th className="py-2.5 px-3 whitespace-nowrap">来源</th>
              <th className="py-2.5 px-3 whitespace-nowrap">组件 / 协议</th>
              <th className="py-2.5 px-3 whitespace-nowrap">风险命中</th>
              <th className="py-2.5 px-3 whitespace-nowrap">发现时间</th>
              <th className="py-2.5 px-3 whitespace-nowrap text-right">闭环状态</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12.5px]">
            {exposures.map((exp) => {
              const hasPublic =
                exp.source !== 'passive' &&
                Boolean(exp.externalIp) &&
                typeof exp.externalPort === 'number';
              const sourceMeta = EXPOSURE_SOURCE_META[exp.source];
              const remMeta = EXPOSURE_REMEDIATION_META[exp.remediationStatus];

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
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    {hasPublic ? (
                      <div>
                        <div className="font-mono text-[12.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                          {exp.externalIp}:{exp.externalPort}
                          {exp.natBypass && (
                            <span className="ml-1.5 text-[10.5px] font-sans font-medium text-violet-600 dark:text-violet-300">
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
                        </div>
                      </div>
                    ) : (
                      <div>
                        <div className="font-mono text-[12.5px] font-semibold tabular-nums">
                          <span className="text-slate-900 dark:text-white">{exp.internalIp}</span>
                          <span className="text-slate-400">:</span>
                          <span className="text-violet-600 dark:text-violet-400">
                            {exp.internalPort}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500">
                          内网侧暴露 · 无公网入口
                        </div>
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span
                      className={`inline-flex items-center h-[22px] px-2 rounded-md text-[11px] font-medium whitespace-nowrap ${sourceMeta.badgeClass}`}
                    >
                      {sourceMeta.label}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <div className="text-[12.5px] font-medium text-slate-800 dark:text-slate-100">
                      {exp.component}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      {exp.protocol}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap text-xs">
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
                  <td className="py-2.5 px-3 whitespace-nowrap font-mono text-[11.5px] text-slate-500 dark:text-slate-400 tabular-nums">
                    {exp.discoveredAt}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap text-right">
                    <span
                      className={`inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[11px] font-medium whitespace-nowrap ${remMeta.badgeClass}`}
                    >
                      <span className={`w-1.5 h-1.5 rounded-full ${remMeta.dotClass}`} />
                      {remMeta.label}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PortSectionDetail({
  portItem,
  copiedKey,
  onCopyValue,
}: {
  portItem: AssetPortDetailItem;
  copiedKey: string | null;
  onCopyValue: (key: string, text: string) => void;
}) {
  const convMeta = CONVERGENCE_META[portItem.convergenceStatus];

  return (
    <div className="space-y-6">
      {/* 端口头部摘要 */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-white/[0.08]">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <span className="font-mono text-lg font-bold tracking-tight text-slate-950 dark:text-white tabular-nums">
            {portItem.port}
            <span className="ml-1 text-xs font-medium text-slate-400 dark:text-slate-500">
              /{portItem.protocol}
            </span>
          </span>
          <span className="h-3.5 w-px bg-slate-200 dark:bg-white/[0.1]" aria-hidden="true" />
          <span className="text-sm font-semibold text-slate-800 dark:text-slate-100">
            {portItem.service}
          </span>
          <span
            className={`inline-flex items-center h-[20px] px-1.5 rounded text-[11px] font-medium ${
              portItem.exposure === '公网暴露'
                ? 'bg-rose-500/10 text-rose-600 dark:bg-rose-500/15 dark:text-rose-300'
                : portItem.exposure === '内网可达'
                ? 'bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300'
                : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
            }`}
          >
            {portItem.exposure}
          </span>
        </div>

        <div className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
          最近访问 {portItem.lastAccessAt.slice(5)} · 探活 {portItem.lastProbeAt.slice(5)}
        </div>
      </div>

      {/* 1. 端口基础信息：上行 6 项字段平铺 + 下行完整组件指纹 */}
      <section>
        <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display mb-2.5">
          端口信息
        </h4>

        <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] overflow-hidden">
          <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-6 gap-px bg-slate-200/75 dark:bg-white/[0.07]">
            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">端口号</div>
              <div className="mt-1 font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums">
                {portItem.port} / {portItem.protocol}
              </div>
            </div>

            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">服务</div>
              <div className="mt-1 text-[13px] font-medium text-slate-900 dark:text-white truncate">
                {portItem.service}
              </div>
            </div>

            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">版本</div>
              <div
                title={portItem.version}
                className="mt-1 font-mono text-[12.5px] font-medium text-slate-800 dark:text-slate-100 truncate tabular-nums"
              >
                {portItem.version}
              </div>
            </div>

            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">服务类型</div>
              <div
                title={portItem.serviceType}
                className="mt-1 text-[13px] text-slate-800 dark:text-slate-100 truncate"
              >
                {portItem.serviceType}
              </div>
            </div>

            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">收敛状态</div>
              <div className="mt-1">
                <span
                  className={`inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[11px] whitespace-nowrap ${convMeta.badgeClass}`}
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${convMeta.dotClass}`} />
                  {portItem.convergenceStatus}
                </span>
              </div>
            </div>

            <div className="bg-white dark:bg-[#141624] px-3.5 py-2.5">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">是否存活</div>
              <div className="mt-1">
                <span
                  className={`inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[11px] font-medium whitespace-nowrap ring-1 ring-inset ${
                    portItem.isAlive
                      ? 'bg-white text-emerald-700 ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35'
                      : 'bg-white text-slate-600 ring-slate-200/90 dark:bg-transparent dark:text-slate-400 dark:ring-white/15'
                  }`}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      portItem.isAlive ? 'bg-emerald-500' : 'bg-slate-400'
                    }`}
                  />
                  {portItem.isAlive ? '存活' : `失活 (${portItem.probeFailDays}d)`}
                </span>
              </div>
            </div>
          </div>

          <div className="px-3.5 py-2 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] flex items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0 pt-0.5">
                指纹
              </span>
              <span className="font-mono text-[12px] text-slate-700 dark:text-slate-200 break-all leading-relaxed">
                {portItem.fingerprint}
              </span>
            </div>
            <CopyIconBtn
              value={portItem.fingerprint}
              copiedKey={`fp-${portItem.port}-${portItem.protocol}`}
              activeCopiedKey={copiedKey}
              onCopy={onCopyValue}
            />
          </div>
        </div>
      </section>

      {/* 2. 暴露面信息：匹配该端口的互联网暴露映射、来源与处置状态 */}
      <section>
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <div className="flex items-center gap-2">
            <Radar
              className={`w-3.5 h-3.5 ${
                portItem.exposures.length > 0
                  ? 'text-violet-600 dark:text-violet-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            />
            <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
              暴露面信息
            </h4>
            <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
              {portItem.exposures.length}
            </span>
          </div>
        </div>

        {portItem.exposures.length === 0 ? (
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#141624] px-4 py-3 flex items-center gap-2 text-xs text-slate-400 dark:text-slate-500">
            <Radar className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span>未命中互联网暴露面记录</span>
          </div>
        ) : (
          <ExposureRecordsTable exposures={portItem.exposures} />
        )}
      </section>

      {/* 3. 端口漏洞：对齐 VulnListView 的信号等级与胶囊状态样式 */}
      <section>
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert
              className={`w-3.5 h-3.5 ${
                portItem.vulnerabilities.length > 0
                  ? 'text-rose-500 dark:text-rose-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            />
            <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
              端口漏洞
            </h4>
            <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
              {portItem.vulnerabilities.length}
            </span>
          </div>
        </div>

        {portItem.vulnerabilities.length === 0 ? (
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#141624] px-4 py-3 flex items-center gap-2 text-xs text-slate-400 dark:text-slate-500">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
            <span>暂无关联漏洞</span>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] overflow-hidden">
            <div className="overflow-x-auto aegis-scroll">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.025] text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-3 whitespace-nowrap">漏洞编号</th>
                    <th className="py-2.5 px-3 min-w-[170px]">漏洞名称</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">漏洞等级</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">漏洞类型</th>
                    <th className="py-2.5 px-3 whitespace-nowrap text-right">风险状态</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12.5px]">
                  {portItem.vulnerabilities.map((vuln) => (
                    <tr
                      key={vuln.id}
                      className="group/vrow hover:bg-slate-50/80 dark:hover:bg-white/[0.025] transition-colors"
                    >
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <span className="font-mono text-[12.5px] font-semibold text-violet-700 dark:text-violet-300 tabular-nums">
                            {vuln.cveId}
                          </span>
                          <span className="opacity-0 group-hover/vrow:opacity-100 focus-within:opacity-100 transition-opacity">
                            <CopyIconBtn
                              value={vuln.cveId}
                              copiedKey={`cve-${vuln.id}`}
                              activeCopiedKey={copiedKey}
                              onCopy={onCopyValue}
                            />
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-900 dark:text-slate-100 font-medium">
                        {vuln.title}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <VulnLevelSignalBadge level={vuln.level} />
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="inline-flex items-center h-[22px] px-2 rounded-md text-[11px] font-medium bg-slate-100/85 text-slate-700 ring-1 ring-inset ring-slate-200/75 dark:bg-white/[0.06] dark:text-slate-300 dark:ring-white/[0.08]">
                          {vuln.vulnType}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-right">
                        <VulnRiskStatusBadge status={vuln.riskStatus} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* 3. 下发策略：对齐 PolicyTableView 的规则 ID、协议、方向、动作标签样式 */}
      <section>
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <div className="flex items-center gap-2">
            {portItem.hasPolicy ? (
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 dark:text-emerald-400" />
            ) : (
              <ShieldOff className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
            )}
            <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
              下发策略
            </h4>
            <span
              className={`font-mono text-xs font-semibold tabular-nums ${
                portItem.hasPolicy
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            >
              {portItem.hasPolicy ? `${portItem.policies.length}` : '0'}
            </span>
          </div>
        </div>

        {!portItem.hasPolicy ? (
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#141624] px-4 py-3 flex items-center gap-2 text-xs text-slate-400 dark:text-slate-500">
            <ShieldOff className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <span>未下发策略</span>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] overflow-hidden">
            <div className="overflow-x-auto aegis-scroll">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.025] text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-3.5 whitespace-nowrap">规则 ID</th>
                    <th className="py-2.5 px-3.5 whitespace-nowrap">IP</th>
                    <th className="py-2.5 px-3.5 whitespace-nowrap">端口</th>
                    <th className="py-2.5 px-3.5 whitespace-nowrap">协议</th>
                    <th className="py-2.5 px-3.5 whitespace-nowrap">方向</th>
                    <th className="py-2.5 px-3.5 whitespace-nowrap text-right">动作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12.5px]">
                  {portItem.policies.map((pol) => (
                    <tr
                      key={pol.id}
                      className="group/prow hover:bg-slate-50/80 dark:hover:bg-white/[0.025] transition-colors"
                    >
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <span className="font-mono text-[12.5px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
                            {pol.ruleId}
                          </span>
                          <span className="opacity-0 group-hover/prow:opacity-100 focus-within:opacity-100 transition-opacity">
                            <CopyIconBtn
                              value={pol.ruleId}
                              copiedKey={`rule-${pol.id}`}
                              activeCopiedKey={copiedKey}
                              onCopy={onCopyValue}
                            />
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <span className="font-mono text-[12.5px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums">
                            {pol.ip}
                          </span>
                          <span className="opacity-0 group-hover/prow:opacity-100 focus-within:opacity-100 transition-opacity">
                            <CopyIconBtn
                              value={pol.ip}
                              copiedKey={`polip-${pol.id}`}
                              activeCopiedKey={copiedKey}
                              onCopy={onCopyValue}
                            />
                          </span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap font-mono text-[12.5px] font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                        {pol.port > 0 ? pol.port : '-'}
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <ProtocolBadge protocol={pol.protocol} />
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap">
                        <DirectionBadge direction={pol.direction} />
                      </td>
                      <td className="py-2.5 px-3.5 whitespace-nowrap text-right">
                        <PolicyActionBadge action={pol.action} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

export function AssetDetailDrawer({
  asset,
  customAssetFields,
  vulnRecords,
  assetVulns,
  exposureAssets = [],
  zombieConfig,
  zombieSyncCache,
  onClose,
  onEdit,
  onDelete,
  onOpenAttackPath,
  onOpenFieldManager,
  onRunZombieVerify,
  onCopyIp,
}: AssetDetailDrawerProps) {
  const prefersReducedMotion = useReducedMotion();
  const portCanvasRef = useRef<HTMLDivElement>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [portQuery, setPortQuery] = useState('');
  const [portFilter, setPortFilter] = useState<PortFilterKey>('all');
  const [viewMode, setViewMode] = useState<PortViewMode>('focus');
  const [selectedPortKey, setSelectedPortKey] = useState<string | null>(null);
  const [zombiePanelExpanded, setZombiePanelExpanded] = useState(false);

  const bundle = useMemo(() => {
    if (!asset) return null;
    return buildAssetDetailBundle(asset, vulnRecords, assetVulns, exposureAssets);
  }, [asset, vulnRecords, assetVulns, exposureAssets]);

  const filteredPorts = useMemo(() => {
    if (!bundle) return [];
    const q = portQuery.trim().toLowerCase();
    return bundle.ports.filter((item) => {
      if (portFilter === 'has_vuln' && item.vulnerabilities.length === 0) return false;
      if (portFilter === 'exposed' && item.exposures.length === 0) return false;
      if (portFilter === 'converged' && item.convergenceStatus !== '已收敛') return false;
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
      setPortQuery('');
      setPortFilter('all');
      setSelectedPortKey(null);
      setZombiePanelExpanded(false);
      return;
    }
    setPortQuery('');
    setPortFilter('all');
    setZombiePanelExpanded(asset.isZombie === 1);
  }, [asset?.id, asset?.isZombie]);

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

  useEffect(() => {
    if (!asset) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:drawer-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      const openDialogs = document.querySelectorAll('[role="dialog"]');
      if (openDialogs.length > 1) return;
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('keydown', handleEsc);
    };
  }, [asset, onClose]);

  const activePort = useMemo(() => {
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
    if (portCanvasRef.current) {
      portCanvasRef.current.scrollTo({ top: 0, behavior: 'smooth' });
    }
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

          {/* 全屏抽屉主体 */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, y: 16, scale: 0.994 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, y: 12, scale: 0.994 }}
            transition={{ type: 'spring', stiffness: 420, damping: 38 }}
            className="relative z-10 w-full h-full flex flex-col rounded-[16px] overflow-hidden bg-[#F8FAFC] dark:bg-[#0E1019] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_28px_80px_-20px_rgba(15,23,42,0.38)] dark:shadow-[0_32px_90px_-16px_rgba(0,0,0,0.9)]"
          >
            {/* 1. 顶部栏 */}
            <header className="shrink-0 px-5 sm:px-6 py-3 border-b border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0 flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                  {CATEGORY_ICON_MAP[asset.category]}
                </div>
                <div className="min-w-0 flex flex-wrap items-center gap-2.5">
                  <h2 className="text-[16px] font-bold tracking-tight text-slate-950 dark:text-white font-display truncate">
                    {asset.name}
                  </h2>
                  <button
                    type="button"
                    onClick={() => handleCopyValue('header-ip', asset.ip)}
                    title="复制 IP"
                    className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md font-mono text-xs font-semibold tabular-nums bg-slate-100 hover:bg-violet-50 text-slate-800 hover:text-violet-700 dark:bg-white/[0.07] dark:hover:bg-violet-500/20 dark:text-slate-100 dark:hover:text-violet-200 transition-colors"
                  >
                    <span>{asset.ip}</span>
                    {copiedKey === 'header-ip' ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3 opacity-55" />
                    )}
                  </button>
                  {asset.isZombie === 1 && (
                    <ZombieStatusBadge asset={asset} size="header" showOutOfSurfaceNote />
                  )}
                  {bundle.exposures.length > 0 && (
                    <span className="inline-flex items-center gap-1 h-[22px] px-2 rounded-full text-[11px] font-medium bg-violet-50 text-violet-700 ring-1 ring-inset ring-violet-200/90 dark:bg-violet-500/12 dark:text-violet-300 dark:ring-violet-500/35 whitespace-nowrap">
                      <Radar className="w-3 h-3 shrink-0" />
                      <span>暴露面 {bundle.exposures.length}</span>
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 shrink-0">
                {(() => {
                  const riskMeta = getAssetRiskMeta(asset.riskScore);
                  const displayScore = asset.inactivePortZombie === 1 ? 0 : asset.riskScore;
                  return (
                    <div className="hidden md:flex items-center gap-4 pr-3 mr-1 border-r border-slate-200 dark:border-white/[0.08]">
                      <div className="flex items-center gap-2">
                        <span className="text-[11px] text-slate-400 dark:text-slate-500">风险值</span>
                        <span
                          className={`font-mono text-sm font-bold tabular-nums ${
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

                      {/* Agent 状态：对齐 AssetListView 虚线胶囊标签 */}
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full border border-dashed px-2.5 py-[2px] text-[11.5px] font-medium whitespace-nowrap ${
                          asset.agentStatus === '在线'
                            ? 'border-emerald-500/75 dark:border-emerald-400/55 bg-emerald-50/85 dark:bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                            : asset.agentStatus === '离线'
                            ? 'border-amber-400/80 dark:border-amber-400/50 bg-amber-50/85 dark:bg-amber-500/12 text-amber-700 dark:text-amber-300'
                            : 'border-slate-300/95 dark:border-white/20 bg-slate-100/75 dark:bg-white/[0.04] text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            asset.agentStatus === '在线'
                              ? 'bg-emerald-500'
                              : asset.agentStatus === '离线'
                              ? 'bg-amber-500'
                              : 'bg-slate-400'
                          }`}
                        />
                        Agent {asset.agentStatus}
                      </span>
                    </div>
                  );
                })()}

                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Pencil className="w-3.5 h-3.5" />}
                  onClick={() => onEdit(asset)}
                >
                  编辑
                </AegisButton>
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<GitBranch className="w-3.5 h-3.5" />}
                  onClick={() => onOpenAttackPath(asset)}
                >
                  攻击路径
                </AegisButton>
                <AegisButton
                  variant="danger"
                  size="table"
                  leftIcon={<Trash2 className="w-3.5 h-3.5" />}
                  onClick={() => onDelete(asset)}
                >
                  删除
                </AegisButton>
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="关闭"
                  className="ml-0.5 w-8 h-8 rounded-lg inline-flex items-center justify-center text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-white dark:hover:bg-white/[0.08] transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </header>

            {/* 2. 主体两栏：左侧台账字段 | 右侧端口分栏工作区 */}
            <div className="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden">
              {/* 左侧基础信息：无嵌套框，发丝线清晰分隔 */}
              <aside className="w-full lg:w-[276px] xl:w-[300px] shrink-0 max-h-[34vh] lg:max-h-none overflow-y-auto aegis-scroll border-b lg:border-b-0 lg:border-r border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#121420] divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                {/* 系统字段 */}
                <section className="px-5 py-4 space-y-2.5">
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                    系统字段
                  </h3>
                  <dl className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                    {[
                      { label: '系统名称', value: asset.systemName || '-', mono: false },
                      {
                        label: '安全域',
                        value: asset.securityZone
                          ? `${asset.securityZone} · ${asset.subnet}`
                          : asset.subnet,
                        mono: true,
                      },
                      {
                        label: '资产分类',
                        value: `${asset.category} · ${asset.criticality}`,
                        mono: false,
                      },
                      {
                        label: '重要等级',
                        value: asset.importanceLevel,
                        isImportance: true,
                      },
                      { label: '负责人', value: asset.owner, mono: false },
                      { label: '操作系统', value: asset.os, mono: false },
                      { label: '系统指纹', value: asset.osHost, mono: true },
                      { label: '发现方式', value: SOURCE_LABEL[asset.source], mono: false },
                      { label: '发现时间', value: asset.discoveredAt, mono: true },
                      { label: '更新时间', value: asset.updatedAt, mono: true },
                    ].map((row) => (
                      <div
                        key={row.label}
                        className="py-2 flex items-center justify-between gap-3"
                      >
                        <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                          {row.label}
                        </dt>
                        {row.isImportance ? (
                          <dd>
                            <span
                              className={`inline-flex items-center rounded px-1.5 py-[1px] text-[11px] leading-tight ${
                                IMPORTANCE_BADGE_CLASS[asset.importanceLevel]
                              }`}
                            >
                              {row.value}
                            </span>
                          </dd>
                        ) : (
                          <dd
                            title={row.value}
                            className={`text-[12.5px] text-right truncate text-slate-800 dark:text-slate-100 ${
                              row.mono ? 'font-mono tabular-nums' : ''
                            }`}
                          >
                            {row.value}
                          </dd>
                        )}
                      </div>
                    ))}
                  </dl>
                </section>

                {/* 自定义字段 */}
                <section className="px-5 py-4 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-baseline gap-1.5">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                        自定义字段
                      </h3>
                      <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                        {customAssetFields.length}
                      </span>
                    </div>
                    <div className="flex items-center gap-2.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => onEdit(asset)}
                        title="编辑字段值"
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-300 hover:underline"
                      >
                        <Pencil className="w-3 h-3" />
                        <span>编辑</span>
                      </button>
                      <button
                        type="button"
                        onClick={onOpenFieldManager}
                        title="字段管理"
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:underline"
                      >
                        <SlidersHorizontal className="w-3 h-3" />
                        <span>管理</span>
                      </button>
                    </div>
                  </div>

                  {customAssetFields.length === 0 ? (
                    <div className="py-2 flex items-center justify-between text-xs text-slate-400 dark:text-slate-500">
                      <span>暂无自定义字段</span>
                      <button
                        type="button"
                        onClick={onOpenFieldManager}
                        className="text-violet-600 dark:text-violet-300 font-medium hover:underline"
                      >
                        配置
                      </button>
                    </div>
                  ) : (
                    <dl className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                      {customAssetFields.map((field) => {
                        const rawVal = asset.customFields?.[field.id];
                        const hasValue = Boolean(rawVal && rawVal.trim());
                        return (
                          <div
                            key={field.id}
                            className="py-2 flex items-start justify-between gap-3"
                          >
                            <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0 pt-0.5">
                              {field.label}
                              {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                            </dt>
                            <dd
                              className={`text-[12.5px] text-right break-words max-w-[62%] leading-relaxed ${
                                hasValue
                                  ? 'text-slate-800 dark:text-slate-100'
                                  : 'text-slate-300 dark:text-slate-600'
                              } ${
                                field.fieldType === 'number' || field.fieldType === 'date'
                                  ? 'font-mono tabular-nums'
                                  : ''
                              }`}
                            >
                              {hasValue ? rawVal : '-'}
                            </dd>
                          </div>
                        );
                      })}
                    </dl>
                  )}
                </section>

                {/* 探活验证（折叠） */}
                <section className="px-5 py-3.5">
                  <button
                    type="button"
                    onClick={() => setZombiePanelExpanded((prev) => !prev)}
                    className="w-full flex items-center justify-between gap-2 text-left"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <Ghost className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                      <span className="text-xs font-semibold text-slate-800 dark:text-slate-100 font-display">
                        端口探活验证
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span
                        className={`text-[11px] font-medium ${
                          asset.isZombie === 1
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        {asset.isZombie === 1 ? '僵尸态' : '正常'}
                      </span>
                      <ChevronDown
                        className={`w-3.5 h-3.5 text-slate-400 transition-transform ${
                          zombiePanelExpanded ? 'rotate-180' : ''
                        }`}
                      />
                    </div>
                  </button>

                  {zombiePanelExpanded && (
                    <div className="mt-3 space-y-2.5">
                      <div className="grid grid-cols-3 gap-2 text-[11px]">
                        <div className="py-1.5 px-2 rounded-lg bg-slate-50 dark:bg-white/[0.03]">
                          <div className="text-slate-400">无访问</div>
                          <div className="font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                            {asset.noAccessDays}/{zombieConfig.noAccessThresholdDays}d
                          </div>
                        </div>
                        <div className="py-1.5 px-2 rounded-lg bg-slate-50 dark:bg-white/[0.03]">
                          <div className="text-slate-400">探活失败</div>
                          <div className="font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                            {asset.probeFailDays}/{zombieConfig.inactivePortThresholdDays}d
                          </div>
                        </div>
                        <div className="py-1.5 px-2 rounded-lg bg-slate-50 dark:bg-white/[0.03]">
                          <div className="text-slate-400">最近访问</div>
                          <div className="font-mono text-slate-700 dark:text-slate-200 truncate tabular-nums">
                            {asset.lastAccessAt.slice(5)}
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <AegisButton
                          variant="primary"
                          size="table"
                          leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                          onClick={() => onRunZombieVerify(asset, 'has_traffic')}
                        >
                          验证有访问
                        </AegisButton>
                        <AegisButton
                          variant="default"
                          size="table"
                          leftIcon={<Network className="w-3.5 h-3.5" />}
                          onClick={() => onRunZombieVerify(asset, 'port_alive_only')}
                        >
                          仅探通端口
                        </AegisButton>
                        <AegisButton
                          variant="ghost"
                          size="table"
                          onClick={() => onRunZombieVerify(asset, 'inconclusive')}
                        >
                          无结论
                        </AegisButton>
                      </div>

                      {zombieSyncCache[asset.id] && (
                        <p className="text-[11px] text-violet-600 dark:text-violet-300 leading-relaxed">
                          {zombieSyncCache[asset.id].serverSyncedAt
                            ? `校对完成 (${zombieSyncCache[asset.id].serverSyncedAt!.slice(11)})`
                            : `已更新本地状态 (${zombieSyncCache[asset.id].verifiedAt.slice(11)})`}
                        </p>
                      )}
                    </div>
                  )}
                </section>
              </aside>

              {/* 右侧主区：顶部下划线筛选 + 左侧端口栏 + 右侧端口详情 */}
              <main className="flex-1 min-w-0 flex flex-col overflow-hidden bg-[#F8FAFC] dark:bg-[#0E1019]">
                <div className="shrink-0 px-5 lg:px-6 border-b border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-5 overflow-x-auto no-scrollbar">
                    {(
                      [
                        { key: 'all', label: '全部端口', count: bundle.ports.length },
                        {
                          key: 'has_vuln',
                          label: '含漏洞',
                          count: bundle.ports.filter((p) => p.vulnerabilities.length > 0).length,
                        },
                        {
                          key: 'exposed',
                          label: '暴露面',
                          count: bundle.exposedPortsCount,
                        },
                        {
                          key: 'converged',
                          label: '已收敛',
                          count: bundle.convergedPorts,
                        },
                        {
                          key: 'unconverged',
                          label: '未收敛',
                          count: bundle.ports.length - bundle.convergedPorts,
                        },
                      ] as Array<{ key: PortFilterKey; label: string; count: number }>
                    ).map((tab) => {
                      const active = portFilter === tab.key;
                      return (
                        <button
                          key={tab.key}
                          type="button"
                          onClick={() => setPortFilter(tab.key)}
                          className={`relative py-3 text-xs font-medium whitespace-nowrap transition-colors inline-flex items-center gap-1.5 ${
                            active
                              ? 'text-violet-700 dark:text-violet-300 font-semibold'
                              : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                          }`}
                        >
                          <span>{tab.label}</span>
                          <span
                            className={`font-mono text-[11px] tabular-nums ${
                              active
                                ? 'text-violet-600 dark:text-violet-300'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                          >
                            {tab.count}
                          </span>
                          {active && (
                            <span
                              aria-hidden="true"
                              className="absolute left-0 right-0 bottom-0 h-[2px] rounded-full bg-violet-600 dark:bg-violet-400"
                            />
                          )}
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex items-center gap-2 py-2 shrink-0">
                    <div className="relative w-52 sm:w-60">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={portQuery}
                        onChange={(e) => setPortQuery(e.target.value)}
                        placeholder="搜索端口 / 服务 / CVE / 规则ID"
                        className="w-full h-8 pl-8 pr-3 rounded-lg text-xs bg-slate-50 dark:bg-white/[0.04] border border-slate-200/90 dark:border-white/[0.1] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500"
                      />
                    </div>

                    <div
                      className="inline-flex items-center rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-100/75 dark:bg-white/[0.04] p-0.5"
                      role="group"
                      aria-label="端口展示模式"
                    >
                      <button
                        type="button"
                        onClick={() => setViewMode('focus')}
                        title="左右分栏"
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded-md text-xs font-medium transition-colors ${
                          viewMode === 'focus'
                            ? 'bg-white dark:bg-[#1F2235] text-slate-900 dark:text-white shadow-xs'
                            : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        <PanelLeft className="w-3.5 h-3.5" />
                        <span className="hidden xl:inline">分栏</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setViewMode('all')}
                        title="全部端口平铺"
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded-md text-xs font-medium transition-colors ${
                          viewMode === 'all'
                            ? 'bg-white dark:bg-[#1F2235] text-slate-900 dark:text-white shadow-xs'
                            : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        <LayoutList className="w-3.5 h-3.5" />
                        <span className="hidden xl:inline">平铺</span>
                      </button>
                    </div>
                  </div>
                </div>

                {/* 端口内容区 */}
                {filteredPorts.length === 0 ? (
                  <div className="flex-1 flex flex-col items-center justify-center p-10 text-center">
                    <Layers className="w-7 h-7 text-slate-300 dark:text-slate-600 mb-2.5" />
                    <p className="text-sm font-medium text-slate-700 dark:text-slate-200">
                      {bundle.ports.length === 0 ? '暂无开放端口' : '无匹配端口'}
                    </p>
                    {bundle.ports.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setPortQuery('');
                          setPortFilter('all');
                        }}
                        className="mt-2 text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline"
                      >
                        重置筛选
                      </button>
                    )}
                  </div>
                ) : viewMode === 'focus' ? (
                  <div className="flex-1 min-h-0 flex flex-col md:flex-row overflow-hidden">
                    {/* 左侧端口列表栏：紧凑双行结构，左右对齐 */}
                    <div className="w-full md:w-[224px] xl:w-[244px] shrink-0 max-h-[190px] md:max-h-none overflow-y-auto aegis-scroll border-b md:border-b-0 md:border-r border-slate-200/80 dark:border-white/[0.08] bg-white/80 dark:bg-[#11131F] divide-y divide-slate-100 dark:divide-white/[0.05]">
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
                            className={`relative w-full text-left px-3.5 py-3 transition-colors ${
                              isSelected
                                ? 'bg-violet-50/90 dark:bg-violet-500/[0.12]'
                                : 'hover:bg-slate-50 dark:hover:bg-white/[0.03]'
                            }`}
                          >
                            {isSelected && (
                              <span
                                aria-hidden="true"
                                className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r bg-violet-600 dark:bg-violet-400"
                              />
                            )}
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-baseline gap-1.5 min-w-0">
                                <span
                                  className={`font-mono text-[13.5px] font-bold tabular-nums ${
                                    isSelected
                                      ? 'text-violet-700 dark:text-violet-300'
                                      : 'text-slate-900 dark:text-white'
                                  }`}
                                >
                                  {item.port}
                                </span>
                                <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500">
                                  /{item.protocol}
                                </span>
                                <span className="text-xs font-medium text-slate-700 dark:text-slate-200 truncate">
                                  {item.service}
                                </span>
                                {item.exposures.length > 0 && (
                                  <span className="inline-flex items-center h-[16px] px-1 rounded text-[10px] font-medium bg-violet-500/10 text-violet-700 dark:bg-violet-500/20 dark:text-violet-300 shrink-0">
                                    暴露
                                  </span>
                                )}
                              </div>
                              <span
                                className={`inline-flex items-center gap-1 text-[10.5px] shrink-0 ${
                                  item.isAlive
                                    ? 'text-emerald-600 dark:text-emerald-400'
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

                            <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px] tabular-nums">
                              <span className={convMeta.textClass}>{item.convergenceStatus}</span>
                              <div className="flex items-center gap-1.5">
                                <span
                                  className={
                                    item.vulnerabilities.length > 0
                                      ? 'text-rose-600 dark:text-rose-400 font-medium'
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
                                    item.hasPolicy
                                      ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                                      : 'text-slate-400 dark:text-slate-500'
                                  }
                                >
                                  {item.hasPolicy ? `${item.policies.length} 策略` : '未下发'}
                                </span>
                              </div>
                            </div>
                          </button>
                        );
                      })}
                    </div>

                    {/* 右侧端口详情画布 */}
                    <div
                      ref={portCanvasRef}
                      className="flex-1 min-w-0 overflow-y-auto aegis-scroll p-5 lg:p-6 space-y-7"
                    >
                      {activePort && (
                        <PortSectionDetail
                          portItem={activePort}
                          copiedKey={copiedKey}
                          onCopyValue={handleCopyValue}
                        />
                      )}

                      {bundle.unmappedExposures.length > 0 && (
                        <section className="pt-5 border-t border-slate-200/80 dark:border-white/[0.08]">
                          <div className="flex items-center gap-2 mb-2.5">
                            <Radar className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                            <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                              资产关联暴露面记录（未对应上述端口列表）
                            </h4>
                            <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
                              {bundle.unmappedExposures.length}
                            </span>
                          </div>
                          <ExposureRecordsTable exposures={bundle.unmappedExposures} />
                        </section>
                      )}
                    </div>
                  </div>
                ) : (
                  <div
                    ref={portCanvasRef}
                    className="flex-1 min-h-0 overflow-y-auto aegis-scroll divide-y divide-slate-200/85 dark:divide-white/[0.08]"
                  >
                    {filteredPorts.map((item) => (
                      <section key={`${item.port}-${item.protocol}`} className="p-5 lg:p-6">
                        <PortSectionDetail
                          portItem={item}
                          copiedKey={copiedKey}
                          onCopyValue={handleCopyValue}
                        />
                      </section>
                    ))}
                    {bundle.unmappedExposures.length > 0 && (
                      <section className="p-5 lg:p-6">
                        <div className="flex items-center gap-2 mb-2.5">
                          <Radar className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
                          <h4 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                            资产关联暴露面记录（未对应上述端口列表）
                          </h4>
                          <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400 tabular-nums">
                            {bundle.unmappedExposures.length}
                          </span>
                        </div>
                        <ExposureRecordsTable exposures={bundle.unmappedExposures} />
                      </section>
                    )}
                  </div>
                )}
              </main>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document === 'undefined') return null;
  return createPortal(drawerContent, document.body);
}
