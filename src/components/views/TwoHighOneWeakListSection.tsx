import React, { useEffect, useRef } from 'react';
import {
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Eye,
  EyeOff,
  Flame,
  Globe,
  KeyRound,
  ListFilter,
  Network,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Undo2,
} from 'lucide-react';
import { VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
} from '../ui';
import type { SubnetId } from './AttackPath3DTopology';
import type { TwoHighOneWeakDetailTarget } from './TwoHighOneWeakDetailDrawer';

export type RiskOverviewTab = 'key-vuln' | 'high-port' | 'weak-pwd';
export type VulnRuleFilter = 'all' | 'no-rule' | 'has-rule' | 'block' | 'alert';
export type PortTypeOption = '缓存中间件' | '数据库' | '远程管理' | '容器编排' | 'Web服务';
export type VulnRuleLabel = '暂无规则' | '告警' | '阻断';

export interface OverviewAssetSummary {
  id: string;
  ip: string;
  subnet: SubnetId;
  hostname: string;
  businessUnit: string;
  component: string;
  protocol: string;
  owner: string;
  agentInstalled: boolean;
  agentVersion?: string;
}

export interface OverviewKeyVulnItem {
  asset: OverviewAssetSummary;
  vuln: {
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
    lifecycleState: string;
    lastVerifyResult?: 'still-exists' | 'fixed';
    lastVerifyAt?: string;
    status: 'open' | 'mitigated' | 'converged' | 'resolved' | 'ignored';
  };
  ruleType: VulnRuleLabel;
}

export interface OverviewHighPortItem {
  asset: OverviewAssetSummary;
  port: {
    id: string;
    port: number;
    protocol: string;
    portType: PortTypeOption;
    exposureLabel: '公网直连' | '公网映射' | '边缘暴露';
    publicEndpoints?: readonly string[];
    reason: string;
    remediation: string;
    convergenceMethod?: 'agent-microseg' | 'bypass-policy';
    whitelistCidrs?: string[];
    status: 'exposed' | 'converged';
  };
  portInfo: {
    service: string;
    protocol: string;
    version: string;
  };
  portVulns: Array<{ id: string }>;
  publicEndpointCount: number;
}

export interface OverviewWeakPwdItem {
  asset: OverviewAssetSummary;
  weak: {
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
  };
}

interface TwoHighOneWeakListSectionProps {
  activeTab: RiskOverviewTab;
  onChangeTab: (tab: RiskOverviewTab) => void;
  tabCounts: {
    keyVuln: number;
    highPort: number;
    weakPwd: number;
  };
  search: string;
  onSearchChange: (val: string) => void;
  dispositionFilter: 'pending' | 'resolved';
  onDispositionFilterChange: (val: 'pending' | 'resolved') => void;
  hasFilters: boolean;
  activeFilterCount: number;
  onResetFilters: () => void;
  currentTabTotal: number;
  safePage: number;
  totalPages: number;
  pageSize: number;
  onPageChange: (nextPage: number) => void;
  onPageSizeChange: (nextSize: number) => void;

  // 关键漏洞
  vulnRuleFilter: VulnRuleFilter;
  onVulnRuleFilterChange: (filter: VulnRuleFilter) => void;
  vulnRuleFilterCounts: {
    all: number;
    noRule: number;
    hasRule: number;
    block: number;
    alert: number;
  };
  vulnExpOnly: boolean;
  onToggleVulnExpOnly: () => void;
  vulnSortBy: 'cvss' | 'no-rule-first' | 'has-rule-first' | 'ip';
  onVulnSortByChange: (val: 'cvss' | 'no-rule-first' | 'has-rule-first' | 'ip') => void;
  paginatedKeyVulns: OverviewKeyVulnItem[];
  rulePickerMenu: { assetId: string; vulnId: string } | null;
  onToggleRulePicker: (
    e: React.MouseEvent<HTMLButtonElement>,
    assetId: string,
    vulnId: string
  ) => void;
  onOpenVerifyModal: (
    assetId: string,
    riskId: string,
    kind?: 'vuln' | 'weak-password'
  ) => void;
  onUndoVulnAction: (assetId: string, vulnId: string) => void;

  // 高危端口
  portTypeFilter: 'all' | PortTypeOption;
  onPortTypeFilterChange: (val: 'all' | PortTypeOption) => void;
  portExposureFilter: 'all' | 'public' | 'lateral';
  onPortExposureFilterChange: (val: 'all' | 'public' | 'lateral') => void;
  agentFilter: 'all' | 'installed' | 'uninstalled';
  onAgentFilterChange: (val: 'all' | 'installed' | 'uninstalled') => void;
  portSortBy: 'linked-vulns' | 'public-first' | 'port';
  onPortSortByChange: (val: 'linked-vulns' | 'public-first' | 'port') => void;
  paginatedHighPorts: OverviewHighPortItem[];
  portExposurePopover: { assetId: string; portId: string } | null;
  portVulnPopover: { assetId: string; portId: string } | null;
  onTogglePortExposurePopover: (
    trigger: HTMLButtonElement,
    assetId: string,
    portId: string
  ) => void;
  onTogglePortVulnPopover: (
    e: React.MouseEvent<HTMLButtonElement>,
    assetId: string,
    portId: string
  ) => void;
  onOpenMicroSegForSinglePort: (assetId: string, portId: string) => void;
  onOpenMicroSegPolicies: (assetId: string) => void;
  onReopenPort: (assetId: string, portId: string) => void;

  // 弱口令
  weakNotifyFilter: 'all' | 'unnotified' | 'notified';
  onWeakNotifyFilterChange: (val: 'all' | 'unnotified' | 'notified') => void;
  weakSortBy: 'unnotified-first' | 'ip';
  onWeakSortByChange: (val: 'unnotified-first' | 'ip') => void;
  paginatedWeakPwds: OverviewWeakPwdItem[];
  revealedSecretIds: Record<string, boolean>;
  onToggleRevealSecret: (weakId: string) => void;
  onNotifyWeakPwd: (assetId: string, weakId: string) => void;
  onUndoWeakPwd: (assetId: string, weakId: string) => void;

  // 通用辅助
  copiedIp: string | null;
  onCopyIp: (ip: string) => void;
  onOpenDetail: (target: TwoHighOneWeakDetailTarget) => void;
}

const PORT_TYPE_SELECT_OPTIONS: Array<{ value: 'all' | PortTypeOption; label: string }> = [
  { value: 'all', label: '全部端口类型' },
  { value: '缓存中间件', label: '缓存中间件' },
  { value: '数据库', label: '数据库' },
  { value: '远程管理', label: '远程管理' },
  { value: '容器编排', label: '容器编排' },
  { value: 'Web服务', label: 'Web服务' },
];

const VULN_SORT_OPTIONS = [
  { value: 'cvss', label: '按风险等级与 CVSS' },
  { value: 'no-rule-first', label: '暂无规则优先' },
  { value: 'has-rule-first', label: '已有规则优先' },
  { value: 'ip', label: '按资产 IP 排序' },
];

const PORT_SORT_OPTIONS = [
  { value: 'linked-vulns', label: '按关联漏洞最多' },
  { value: 'public-first', label: '互联网暴露优先' },
  { value: 'port', label: '按端口号升序' },
];

const WEAK_SORT_OPTIONS = [
  { value: 'unnotified-first', label: '待通知改密优先' },
  { value: 'ip', label: '按资产 IP 排序' },
];

export function TwoHighOneWeakListSection({
  activeTab,
  onChangeTab,
  tabCounts,
  search,
  onSearchChange,
  dispositionFilter,
  onDispositionFilterChange,
  hasFilters,
  activeFilterCount,
  onResetFilters,
  currentTabTotal,
  safePage,
  totalPages,
  pageSize,
  onPageChange,
  onPageSizeChange,
  vulnRuleFilter,
  onVulnRuleFilterChange,
  vulnRuleFilterCounts,
  vulnExpOnly,
  onToggleVulnExpOnly,
  vulnSortBy,
  onVulnSortByChange,
  paginatedKeyVulns,
  rulePickerMenu,
  onToggleRulePicker,
  onOpenVerifyModal,
  onUndoVulnAction,
  portTypeFilter,
  onPortTypeFilterChange,
  portExposureFilter,
  onPortExposureFilterChange,
  agentFilter,
  onAgentFilterChange,
  portSortBy,
  onPortSortByChange,
  paginatedHighPorts,
  portExposurePopover,
  portVulnPopover,
  onTogglePortExposurePopover,
  onTogglePortVulnPopover,
  onOpenMicroSegForSinglePort,
  onOpenMicroSegPolicies,
  onReopenPort,
  weakNotifyFilter,
  onWeakNotifyFilterChange,
  weakSortBy,
  onWeakSortByChange,
  paginatedWeakPwds,
  revealedSecretIds,
  onToggleRevealSecret,
  onNotifyWeakPwd,
  onUndoWeakPwd,
  copiedIp,
  onCopyIp,
  onOpenDetail,
}: TwoHighOneWeakListSectionProps) {
  const searchPlaceholder =
    activeTab === 'key-vuln'
      ? '搜索 CVE、漏洞名称、IP、端口、组件或责任人...'
      : activeTab === 'high-port'
      ? '搜索 IP、端口、公网入口、服务、协议或责任人...'
      : '搜索 IP、弱口令描述、账号、协议或责任人...';

  const tabMetaList: Array<{
    id: RiskOverviewTab;
    label: string;
    count: number;
    icon: React.ReactNode;
    activeAccent: string;
    badgeActive: string;
  }> = [
    {
      id: 'key-vuln',
      label: '关键漏洞',
      count: tabCounts.keyVuln,
      icon: <ShieldAlert className="w-3.5 h-3.5 shrink-0" />,
      activeAccent:
        'bg-white dark:bg-[#1E293B] text-rose-600 dark:text-rose-300 shadow-xs border border-rose-200/80 dark:border-rose-500/35',
      badgeActive: 'bg-rose-500/12 text-rose-600 dark:text-rose-300',
    },
    {
      id: 'high-port',
      label: '高危端口',
      count: tabCounts.highPort,
      icon: <Network className="w-3.5 h-3.5 shrink-0" />,
      activeAccent:
        'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 shadow-xs border border-violet-200/80 dark:border-violet-500/35',
      badgeActive: 'bg-violet-500/12 text-violet-700 dark:text-violet-300',
    },
    {
      id: 'weak-pwd',
      label: '弱口令',
      count: tabCounts.weakPwd,
      icon: <KeyRound className="w-3.5 h-3.5 shrink-0" />,
      activeAccent:
        'bg-white dark:bg-[#1E293B] text-amber-700 dark:text-amber-300 shadow-xs border border-amber-200/80 dark:border-amber-500/35',
      badgeActive: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
    },
  ];

  const listScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    listScrollRef.current?.scrollTo({ top: 0, behavior: 'auto' });
  }, [safePage, pageSize, activeTab, dispositionFilter]);

  return (
    <section
      id="asset-governance-stage"
      aria-label="风险资产总览独立单条治理列表"
      className="flex min-h-0 flex-1 flex-col gap-3"
    >
      {/* 顶部主控制栏：标题 + 3 维度独立 Tab + 搜索排序 + Tab 专属筛选条 */}
      <div className="shrink-0 relative z-20 rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08]">
        {/* 第一排：标题 + 3 个独立风险维度 Tab + 搜索与排序 */}
        <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white tracking-tight shrink-0">
              风险资产总览
            </h2>

            {/* 三个独立风险维度 Tab（默认关键漏洞） */}
            <div
              role="tablist"
              aria-label="两高一弱独立风险维度切换"
              className="inline-flex items-center gap-1 p-1 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.06]"
            >
              {tabMetaList.map((tab) => {
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => onChangeTab(tab.id)}
                    className={`inline-flex items-center gap-1.5 h-[30px] px-2.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap ${
                      isActive
                        ? tab.activeAccent
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {tab.icon}
                    <span>{tab.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums px-1.5 py-0 rounded-md ${
                        isActive
                          ? tab.badgeActive
                          : 'bg-slate-200/70 dark:bg-white/[0.06] text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {tab.count}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 flex-1 sm:flex-initial justify-end">
            <AegisInput
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              onClear={() => onSearchChange('')}
              placeholder={searchPlaceholder}
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              containerClassName="w-full sm:w-[260px] lg:w-[290px]"
            />

            {activeTab === 'key-vuln' && (
              <AegisSelect
                value={vulnSortBy}
                onChange={(val) =>
                  onVulnSortByChange(val as 'cvss' | 'no-rule-first' | 'has-rule-first' | 'ip')
                }
                options={VULN_SORT_OPTIONS}
                className="w-[168px] shrink-0"
              />
            )}

            {activeTab === 'high-port' && (
              <AegisSelect
                value={portSortBy}
                onChange={(val) =>
                  onPortSortByChange(val as 'linked-vulns' | 'public-first' | 'port')
                }
                options={PORT_SORT_OPTIONS}
                className="w-[160px] shrink-0"
              />
            )}

            {activeTab === 'weak-pwd' && (
              <AegisSelect
                value={weakSortBy}
                onChange={(val) => onWeakSortByChange(val as 'unnotified-first' | 'ip')}
                options={WEAK_SORT_OPTIONS}
                className="w-[160px] shrink-0"
              />
            )}
          </div>
        </div>

        {/* 第二排：各 Tab 专属筛选条 + 待处置/已处置切换 + 计数与重置 */}
        <div className="px-4 py-2.5 border-t border-slate-200/75 dark:border-white/[0.06] bg-slate-50/55 dark:bg-white/[0.015] rounded-b-2xl flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-400 dark:text-slate-500 shrink-0 mr-0.5">
              <ListFilter className="w-3.5 h-3.5" />
              <span>筛选</span>
            </span>

            {/* 关键漏洞专属筛选：规则下发状态 + 含 EXP */}
            {activeTab === 'key-vuln' && (
              <>
                <div
                  role="group"
                  aria-label="按防护规则状态筛选关键漏洞"
                  className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                >
                  {(
                    [
                      { id: 'all', label: '全部规则', count: vulnRuleFilterCounts.all },
                      { id: 'no-rule', label: '暂无规则', count: vulnRuleFilterCounts.noRule },
                      { id: 'has-rule', label: '已有规则', count: vulnRuleFilterCounts.hasRule },
                      { id: 'block', label: '阻断', count: vulnRuleFilterCounts.block },
                      { id: 'alert', label: '告警', count: vulnRuleFilterCounts.alert },
                    ] as const
                  ).map((opt) => {
                    const active = vulnRuleFilter === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onVulnRuleFilterChange(opt.id)}
                        className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                          active
                            ? opt.id === 'block'
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : opt.id === 'alert'
                              ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              : opt.id === 'no-rule'
                              ? 'bg-rose-500/12 text-rose-700 dark:text-rose-300'
                              : 'bg-violet-500/12 text-violet-700 dark:text-violet-300'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.05]'
                        }`}
                      >
                        <span>{opt.label}</span>
                        <span className="font-mono text-[10.5px] opacity-80 tabular-nums">
                          {opt.count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <button
                  type="button"
                  onClick={onToggleVulnExpOnly}
                  className={`inline-flex items-center gap-1 h-[30px] px-2.5 rounded-xl border text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                    vulnExpOnly
                      ? 'bg-rose-500/10 border-rose-300/80 dark:border-rose-500/40 text-rose-700 dark:text-rose-300'
                      : 'bg-white dark:bg-slate-900/75 border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <Flame className="w-3.5 h-3.5 shrink-0" />
                  <span>仅看含 EXP</span>
                </button>
              </>
            )}

            {/* 高危端口专属筛选：端口类型 + 暴露状态 + Agent 状态 */}
            {activeTab === 'high-port' && (
              <>
                <AegisSelect
                  value={portTypeFilter}
                  onChange={(val) => onPortTypeFilterChange(val as 'all' | PortTypeOption)}
                  options={PORT_TYPE_SELECT_OPTIONS}
                  active={portTypeFilter !== 'all'}
                  className="w-[136px] shrink-0"
                />

                <div
                  role="group"
                  aria-label="按暴露状态筛选高危端口"
                  className="inline-flex items-center gap-1 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                >
                  {(
                    [
                      { id: 'all', label: '全部暴露' },
                      { id: 'public', label: '互联网暴露' },
                      { id: 'lateral', label: '横向风险' },
                    ] as const
                  ).map((opt) => {
                    const active = portExposureFilter === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onPortExposureFilterChange(opt.id)}
                        className={`h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-violet-500/12 text-violet-700 dark:text-violet-300'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.05]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>

                <div
                  role="group"
                  aria-label="按 Agent 状态筛选高危端口"
                  className="inline-flex items-center gap-1 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                >
                  {(
                    [
                      { id: 'all', label: '全部 Agent' },
                      { id: 'installed', label: '已装 Agent' },
                      { id: 'uninstalled', label: '未装 Agent' },
                    ] as const
                  ).map((opt) => {
                    const active = agentFilter === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onAgentFilterChange(opt.id)}
                        className={`h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-violet-500/12 text-violet-700 dark:text-violet-300'
                            : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.05]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </>
            )}

            {/* 弱口令专属筛选：仅待处置视图展示通知状态筛选 */}
            {activeTab === 'weak-pwd' && dispositionFilter === 'pending' && (
              <div
                role="group"
                aria-label="按改密通知状态筛选弱口令"
                className="inline-flex items-center gap-1 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
              >
                {(
                  [
                    { id: 'all', label: '全部状态' },
                    { id: 'unnotified', label: '未通知' },
                    { id: 'notified', label: '已通知' },
                  ] as const
                ).map((opt) => {
                  const active = weakNotifyFilter === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => onWeakNotifyFilterChange(opt.id)}
                      className={`h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                          : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.05]'
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            )}

            {activeTab === 'weak-pwd' && dispositionFilter === 'resolved' && (
              <span className="text-[11.5px] text-emerald-700 dark:text-emerald-300">
                已通过验证（不存在弱口令）的闭环记录
              </span>
            )}
          </div>

          {/* 右侧：统计 + 待处置/已处置切换 + 重置 */}
          <div className="flex items-center gap-2.5 text-xs">
            <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
              共 <strong className="text-slate-800 dark:text-slate-100">{currentTabTotal}</strong> 条
            </span>

            <div
              role="group"
              aria-label="处置状态筛选"
              className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
            >
              <button
                type="button"
                onClick={() => onDispositionFilterChange('pending')}
                className={`h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                  dispositionFilter === 'pending'
                    ? 'bg-slate-900 dark:bg-white text-white dark:text-slate-900 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                待处置
              </button>
              <button
                type="button"
                onClick={() => onDispositionFilterChange('resolved')}
                className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                  dispositionFilter === 'resolved'
                    ? 'bg-emerald-600 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <CheckCircle2 className="w-3 h-3 shrink-0" />
                <span>已处置</span>
              </button>
            </div>

            {hasFilters && (
              <button
                type="button"
                onClick={onResetFilters}
                className="inline-flex items-center gap-1 h-[28px] px-2 rounded-lg text-[11.5px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
              >
                <RotateCcw className="w-3 h-3 shrink-0" />
                <span>重置 ({activeFilterCount})</span>
              </button>
            )}
          </div>
        </div>
      </div>

      {/* 独立单条列表主体 + 底部常驻分页（参考暴露面 fillHeight 样式） */}
      {currentTabTotal === 0 ? (
        <div className="flex min-h-0 flex-1 flex-col justify-center">
          <AegisEmptyState
            variant="glass"
            title={dispositionFilter === 'resolved' ? '暂无已处置记录' : '暂无符合条件的待处置风险'}
            description={
              hasFilters
                ? '当前筛选条件下没有匹配的记录，可以尝试放宽筛选或切回待处置视图。'
                : dispositionFilter === 'resolved'
                ? '当前维度下暂未产生已处置闭环记录。'
                : '当前维度下的待处置风险均已完成治理闭环，可切换至「已处置」查看闭环记录。'
            }
            actionLabel={
              hasFilters
                ? '重置筛选条件'
                : dispositionFilter === 'resolved'
                ? '返回待处置列表'
                : '查看已处置记录'
            }
            onAction={
              hasFilters
                ? onResetFilters
                : () =>
                    onDispositionFilterChange(
                      dispositionFilter === 'resolved' ? 'pending' : 'resolved'
                    )
            }
          />
        </div>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          <div className="flex min-h-0 flex-1 flex-col rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] overflow-hidden">
            <div
              ref={listScrollRef}
              className="min-h-0 flex-1 overflow-y-auto workspace-scroll"
            >
              <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07] border-b border-slate-200/70 dark:border-white/[0.06]">
          {/* Tab 1: 关键漏洞独立单条列表 */}
          {activeTab === 'key-vuln' &&
            paginatedKeyVulns.map(({ asset, vuln, ruleType }) => {
              const isResolved = vuln.status === 'resolved';
              const isConverged = vuln.status === 'converged';
              const isRulePickerOpen =
                rulePickerMenu?.assetId === asset.id && rulePickerMenu?.vulnId === vuln.id;

              const ruleButtonStyle =
                ruleType === '阻断'
                  ? 'bg-emerald-500/10 border-emerald-300/80 dark:border-emerald-500/35 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/15'
                  : ruleType === '告警'
                  ? 'bg-amber-500/10 border-amber-300/80 dark:border-amber-500/35 text-amber-700 dark:text-amber-300 hover:bg-amber-500/15'
                  : 'bg-violet-600 hover:bg-violet-700 border-violet-600 text-white shadow-xs';

              const ruleBadgeStyle =
                ruleType === '阻断'
                  ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-200/80 dark:border-emerald-500/30'
                  : ruleType === '告警'
                  ? 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-200/80 dark:border-amber-500/30'
                  : 'bg-slate-100 dark:bg-white/[0.06] text-slate-500 dark:text-slate-400 border-slate-200/80 dark:border-white/[0.08]';

              return (
                <div
                  key={`${asset.id}::${vuln.id}`}
                  role="button"
                  tabIndex={0}
                  onClick={() =>
                    onOpenDetail({ kind: 'vuln', assetId: asset.id, vulnId: vuln.id })
                  }
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onOpenDetail({ kind: 'vuln', assetId: asset.id, vulnId: vuln.id });
                    }
                  }}
                  className={`px-4 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 transition-colors cursor-pointer hover:bg-slate-50/90 dark:hover:bg-white/[0.03] focus-visible:outline-none focus-visible:bg-violet-50/40 dark:focus-visible:bg-violet-500/[0.06] ${
                    isResolved ? 'opacity-85 bg-slate-50/40 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左侧主信息 */}
                  <div className="min-w-0 flex-1 space-y-1.5">
                    {/* 第一行：漏洞名称 + CVE + CVSS + EXP + 规则类型标签 */}
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <VulnLevelText level={vuln.severity} />
                      <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                        {vuln.title}
                      </h3>
                      <span className="font-mono text-[11px] font-medium px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.07] text-slate-700 dark:text-slate-200 tabular-nums">
                        {vuln.cve}
                      </span>
                      <span className="font-mono text-[11px] font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                        CVSS {vuln.cvss.toFixed(1)}
                      </span>
                      {vuln.hasExp && (
                        <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-rose-500/10 border border-rose-200/80 dark:border-rose-500/30 text-[10px] font-semibold text-rose-700 dark:text-rose-300">
                          <Flame className="w-2.5 h-2.5" />
                          EXP
                        </span>
                      )}
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[11px] font-medium ${ruleBadgeStyle}`}
                      >
                        {ruleType === '阻断' ? (
                          <ShieldBan className="w-3 h-3 shrink-0" />
                        ) : ruleType === '告警' ? (
                          <BellRing className="w-3 h-3 shrink-0" />
                        ) : null}
                        <span>规则：{ruleType}</span>
                      </span>
                      <span
                        className={`inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium ${
                          isResolved
                            ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                            : isConverged
                            ? 'bg-violet-500/10 text-violet-700 dark:text-violet-300'
                            : vuln.status === 'mitigated'
                            ? 'bg-sky-500/10 text-sky-700 dark:text-sky-300'
                            : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {vuln.lifecycleState}
                      </span>
                    </div>

                    {/* 第二行：所属独立资产 IP、端口、组件、业务域、责任人、追踪路径 */}
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                      <span className="inline-flex items-center gap-1 font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                        <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        <span>
                          {asset.ip}
                          {vuln.linkedPort ? `:${vuln.linkedPort}` : ''}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onCopyIp(asset.ip);
                          }}
                          title="复制资产 IP"
                          className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                        >
                          {copiedIp === asset.ip ? (
                            <Check className="w-3 h-3 text-emerald-500" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="truncate max-w-[200px]" title={asset.hostname}>
                        {asset.hostname}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        组件 {vuln.component}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        {asset.businessUnit} · 责任人 {asset.owner}
                      </span>
                    </div>

                    {/* 第三行：说明 / 修复建议 + 最近验证痕迹 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11.5px] text-slate-500 dark:text-slate-400">
                      <span className="leading-relaxed">
                        {vuln.remediation}
                      </span>
                      {vuln.lastVerifyResult === 'still-exists' && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-700 dark:text-amber-300 font-mono text-[10.5px] shrink-0">
                          {vuln.lastVerifyAt ? `${vuln.lastVerifyAt} 验证：仍存在` : '最近验证：仍存在'}
                        </span>
                      )}
                      {vuln.lastVerifyResult === 'fixed' && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-mono text-[10.5px] shrink-0">
                          {vuln.lastVerifyAt ? `${vuln.lastVerifyAt} 验证：已修复` : '最近验证：已修复'}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* 右侧操作区（下发规则 + 验证 / 已处置撤回） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {!isResolved ? (
                      <>
                        <button
                          type="button"
                          data-rule-picker="true"
                          aria-haspopup="menu"
                          aria-expanded={isRulePickerOpen}
                          onClick={(e) => onToggleRulePicker(e, asset.id, vuln.id)}
                          className={`inline-flex items-center gap-1.5 h-[30px] px-3 rounded-xl border text-xs font-medium transition-colors whitespace-nowrap ${ruleButtonStyle}`}
                        >
                          {ruleType === '阻断' ? (
                            <ShieldBan className="w-3.5 h-3.5 shrink-0" />
                          ) : ruleType === '告警' ? (
                            <BellRing className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>
                            {ruleType === '暂无规则' ? '下发规则' : `规则：${ruleType}`}
                          </span>
                          <ChevronDown
                            className={`w-3.5 h-3.5 shrink-0 transition-transform ${
                              isRulePickerOpen ? 'rotate-180' : ''
                            }`}
                          />
                        </button>

                        <AegisButton
                          variant="outline"
                          size="table"
                          leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                          onClick={() => onOpenVerifyModal(asset.id, vuln.id, 'vuln')}
                        >
                          验证
                        </AegisButton>
                      </>
                    ) : (
                      <>
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-medium whitespace-nowrap">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>已修复</span>
                        </span>
                        <AegisButton
                          variant="ghost"
                          size="table"
                          leftIcon={<Undo2 className="w-3.5 h-3.5" />}
                          onClick={() => onUndoVulnAction(asset.id, vuln.id)}
                        >
                          撤回
                        </AegisButton>
                      </>
                    )}
                  </div>
                </div>
              );
            })}

          {/* Tab 2: 高危端口独立单条列表 */}
          {activeTab === 'high-port' &&
            paginatedHighPorts.map(({ asset, port, portInfo, portVulns, publicEndpointCount }) => {
              const isConverged = port.status === 'converged';
              const isExposureOpen =
                portExposurePopover?.assetId === asset.id &&
                portExposurePopover?.portId === port.id;
              const isPortVulnOpen =
                portVulnPopover?.assetId === asset.id && portVulnPopover?.portId === port.id;

              return (
                <div
                  key={`${asset.id}::${port.id}`}
                  role="button"
                  tabIndex={0}
                  onClick={() =>
                    onOpenDetail({ kind: 'port', assetId: asset.id, portId: port.id })
                  }
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onOpenDetail({ kind: 'port', assetId: asset.id, portId: port.id });
                    }
                  }}
                  className={`px-4 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 transition-colors cursor-pointer hover:bg-slate-50/90 dark:hover:bg-white/[0.03] focus-visible:outline-none focus-visible:bg-violet-50/40 dark:focus-visible:bg-violet-500/[0.06] ${
                    isConverged ? 'opacity-80 bg-slate-50/40 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左侧独立端口信息 */}
                  <div className="min-w-0 flex-1 space-y-1.5">
                    {/* 第一行：IP:Port + 暴露面状态 + 端口类型 + Agent 状态 */}
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="inline-flex items-center gap-1 font-mono text-[13.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                        <span>
                          {asset.ip}:{port.port}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onCopyIp(asset.ip);
                          }}
                          title="复制资产 IP"
                          className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                        >
                          {copiedIp === asset.ip ? (
                            <Check className="w-3 h-3 text-emerald-500" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </span>

                      {isConverged ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-emerald-500/12 border border-emerald-200/80 dark:border-emerald-500/30 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="w-3 h-3 shrink-0" />
                          <span>
                            已收敛（
                            {port.convergenceMethod === 'agent-microseg' ? 'Agent 微隔离' : '旁路策略'}）
                          </span>
                        </span>
                      ) : publicEndpointCount > 0 ? (
                        <button
                          type="button"
                          data-port-exposure-popover="true"
                          aria-expanded={isExposureOpen}
                          onClick={(e) => {
                            e.stopPropagation();
                            onTogglePortExposurePopover(e.currentTarget, asset.id, port.id);
                          }}
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                            isExposureOpen
                              ? 'bg-rose-600 border-rose-600 text-white'
                              : 'bg-rose-500/10 border-rose-200/90 dark:border-rose-500/35 text-rose-700 dark:text-rose-300 hover:bg-rose-500/15'
                          }`}
                        >
                          <Globe className="w-3 h-3 shrink-0" />
                          <span>互联网暴露</span>
                          {publicEndpointCount > 1 && (
                            <span className="font-mono text-[10px] opacity-85">
                              ×{publicEndpointCount}
                            </span>
                          )}
                        </button>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/30 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                          无公网 · 横向风险
                        </span>
                      )}

                      <span className="inline-flex items-center px-2 py-0.5 rounded-lg bg-slate-100 dark:bg-white/[0.07] text-[11px] font-medium text-slate-600 dark:text-slate-300">
                        {port.portType}
                      </span>

                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded-lg text-[11px] font-medium ${
                          asset.agentInstalled
                            ? 'bg-teal-500/10 text-teal-700 dark:text-teal-300'
                            : 'bg-slate-100 dark:bg-white/[0.06] text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {asset.agentInstalled ? 'Agent 已在线' : '未安装 Agent'}
                      </span>
                    </div>

                    {/* 第二行：服务 / 协议 / 版本 + 主机名 / 业务域 / 责任人 / 追踪路径 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                      <span className="font-mono text-[11.5px] font-medium text-slate-700 dark:text-slate-200">
                        {portInfo.service} · {portInfo.protocol}
                        {portInfo.version && portInfo.version !== '—' ? ` · ${portInfo.version}` : ''}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="truncate max-w-[200px]" title={asset.hostname}>
                        {asset.hostname}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        {asset.businessUnit} · 责任人 {asset.owner}
                      </span>
                    </div>

                    {/* 第三行：暴露原因 / 收敛白名单摘要 */}
                    <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      {isConverged
                        ? `已生效最小权限白名单（${
                            port.whitelistCidrs?.length
                              ? port.whitelistCidrs.slice(0, 3).join('、') +
                                (port.whitelistCidrs.length > 3
                                  ? ` 等 ${port.whitelistCidrs.length} 项`
                                  : '')
                              : '仅放行基线业务源'
                          }），其余入站连接默认阻断。`
                        : `${port.reason} · ${port.remediation}`}
                    </p>
                  </div>

                  {/* 右侧操作区（关联漏洞详情 + 微隔离收敛 / 撤销收敛 + 策略台账） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex flex-wrap items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {portVulns.length > 0 && (
                      <button
                        type="button"
                        data-port-vuln-popover="true"
                        aria-expanded={isPortVulnOpen}
                        onClick={(e) => onTogglePortVulnPopover(e, asset.id, port.id)}
                        className={`inline-flex items-center gap-1 h-[30px] px-2.5 rounded-xl border text-xs font-medium transition-colors whitespace-nowrap ${
                          isPortVulnOpen
                            ? 'bg-violet-500/15 border-violet-400/60 text-violet-700 dark:text-violet-200'
                            : 'bg-white dark:bg-slate-900/70 border-slate-200/90 dark:border-white/[0.1] text-slate-700 dark:text-slate-200 hover:border-violet-300 dark:hover:border-violet-500/40 hover:text-violet-700 dark:hover:text-violet-300'
                        }`}
                      >
                        <span className="font-mono tabular-nums">{portVulns.length} 个漏洞</span>
                        <ChevronDown
                          className={`w-3.5 h-3.5 transition-transform ${
                            isPortVulnOpen ? 'rotate-180' : ''
                          }`}
                        />
                      </button>
                    )}

                    {!isConverged ? (
                      <AegisButton
                        variant="primary"
                        size="table"
                        leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                        onClick={() => onOpenMicroSegForSinglePort(asset.id, port.id)}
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

                    {asset.agentInstalled && (
                      <AegisButton
                        variant="outline"
                        size="table"
                        onClick={() => onOpenMicroSegPolicies(asset.id)}
                      >
                        策略台账
                      </AegisButton>
                    )}
                  </div>
                </div>
              );
            })}

          {/* Tab 3: 弱口令独立单条列表 */}
          {activeTab === 'weak-pwd' &&
            paginatedWeakPwds.map(({ asset, weak }) => {
              const isResolved = weak.status === 'resolved';
              const isRevealed = Boolean(revealedSecretIds[weak.id]);

              return (
                <div
                  key={`${asset.id}::${weak.id}`}
                  role="button"
                  tabIndex={0}
                  onClick={() =>
                    onOpenDetail({ kind: 'weak-pwd', assetId: asset.id, weakId: weak.id })
                  }
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onOpenDetail({ kind: 'weak-pwd', assetId: asset.id, weakId: weak.id });
                    }
                  }}
                  className={`px-4 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 transition-colors cursor-pointer hover:bg-slate-50/90 dark:hover:bg-white/[0.03] focus-visible:outline-none focus-visible:bg-violet-50/40 dark:focus-visible:bg-violet-500/[0.06] ${
                    isResolved ? 'opacity-80 bg-slate-50/40 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左侧独立弱口令信息 */}
                  <div className="min-w-0 flex-1 space-y-1.5">
                    {/* 第一行：弱口令标题 + 协议 + 状态 */}
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-amber-600 dark:text-amber-400 shrink-0">
                        <KeyRound className="w-3.5 h-3.5" />
                        <span>弱口令</span>
                      </span>
                      <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                        {weak.title}
                      </h3>
                      <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.07] text-slate-600 dark:text-slate-300">
                        {weak.protocol}
                      </span>
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium ${
                          isResolved
                            ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                            : weak.notified
                            ? 'bg-amber-500/12 text-amber-700 dark:text-amber-300'
                            : 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                        }`}
                      >
                        {isResolved ? '已验证关闭' : weak.notified ? '已通知改密' : '待通知改密'}
                      </span>
                    </div>

                    {/* 第二行：资产 IP + 账号 + 口令密文/明文切换 + 主机名/责任人 + 追踪路径 */}
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                      <span className="inline-flex items-center gap-1 font-mono font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                        <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                        <span>{asset.ip}</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onCopyIp(asset.ip);
                          }}
                          title="复制资产 IP"
                          className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                        >
                          {copiedIp === asset.ip ? (
                            <Check className="w-3 h-3 text-emerald-500" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-[11.5px] text-slate-700 dark:text-slate-200">
                        账号 <strong className="font-semibold">{weak.account}</strong>
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-[11.5px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-slate-200">
                        <span>{isRevealed ? weak.rawSecret : weak.maskedSecret}</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onToggleRevealSecret(weak.id);
                          }}
                          aria-label={isRevealed ? '隐藏口令明文' : '查看口令明文'}
                          title={isRevealed ? '隐藏口令明文' : '查看口令明文'}
                          className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                        >
                          {isRevealed ? (
                            <EyeOff className="w-3 h-3" />
                          ) : (
                            <Eye className="w-3 h-3" />
                          )}
                        </button>
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        {asset.hostname} · {asset.businessUnit} · 责任人 {asset.owner}
                      </span>
                    </div>

                    {/* 第三行：整改建议 */}
                    <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      {weak.description} · {weak.remediation}
                    </p>
                  </div>

                  {/* 右侧操作区（通知改密 + 验证 / 已验证关闭撤回） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {!isResolved ? (
                      <>
                        <AegisButton
                          variant={weak.notified ? 'outline' : 'primary'}
                          size="table"
                          leftIcon={<BellRing className="w-3.5 h-3.5" />}
                          onClick={() => onNotifyWeakPwd(asset.id, weak.id)}
                        >
                          {weak.notified ? '再次提醒' : '通知改密'}
                        </AegisButton>
                        <AegisButton
                          variant="outline"
                          size="table"
                          leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                          onClick={() => onOpenVerifyModal(asset.id, weak.id, 'weak-password')}
                        >
                          验证
                        </AegisButton>
                      </>
                    ) : (
                      <>
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-xl bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-medium whitespace-nowrap">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>已验证关闭</span>
                        </span>
                        <AegisButton
                          variant="ghost"
                          size="table"
                          leftIcon={<Undo2 className="w-3.5 h-3.5" />}
                          onClick={() => onUndoWeakPwd(asset.id, weak.id)}
                        >
                          撤回
                        </AegisButton>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
              </div>
            </div>
          </div>

          {/* 底部常驻分页条 */}
          <div className="shrink-0">
            <AegisPagination
              variant="capsule-bar"
              currentPage={safePage}
              totalPages={totalPages}
              totalItems={currentTabTotal}
              pageSize={pageSize}
              pageSizeOptions={[10, 20, 50, 100]}
              onPageChange={onPageChange}
              onPageSizeChange={onPageSizeChange}
            />
          </div>
        </div>
      )}
    </section>
  );
}
