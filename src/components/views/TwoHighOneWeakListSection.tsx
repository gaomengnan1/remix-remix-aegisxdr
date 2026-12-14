import React, { useEffect, useRef } from 'react';
import {
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardPlus,
  Copy,
  Eye,
  EyeOff,
  FileDown,
  Globe,
  KeyRound,
  ListFilter,
  MessageSquarePlus,
  Network,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Undo2,
} from 'lucide-react';
import { VulnLevel } from '../common/SecurityPrimitives';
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
    component: string;
    linkedPort?: number;
    description: string;
    remediation: string;
    pocId?: string;
    hasRuleCapability?: boolean;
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
  portVulns: Array<{ id: string; severity: VulnLevel }>;
  weakCount?: number;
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
  vulnSortBy: 'severity' | 'no-rule-first' | 'has-rule-first' | 'ip';
  onVulnSortByChange: (val: 'severity' | 'no-rule-first' | 'has-rule-first' | 'ip') => void;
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
  feedbackSubmittedCves: Set<string>;
  onOpenVendorFeedback: (assetId: string, vulnId: string) => void;
  onCreateVulnTicket: (assetId: string, vulnId: string) => void;

  // 高危端口
  portTypeFilter: 'all' | PortTypeOption;
  onPortTypeFilterChange: (val: 'all' | PortTypeOption) => void;
  portExposureFilter: 'all' | 'public';
  onPortExposureFilterChange: (val: 'all' | 'public') => void;
  agentFilter: 'all' | 'installed' | 'uninstalled';
  onAgentFilterChange: (val: 'all' | 'installed' | 'uninstalled') => void;
  portSortBy: 'linked-vulns' | 'public-first' | 'port';
  onPortSortByChange: (val: 'linked-vulns' | 'public-first' | 'port') => void;
  paginatedHighPorts: OverviewHighPortItem[];
  portExposurePopover: { assetId: string; portId: string } | null;
  onTogglePortExposurePopover: (
    trigger: HTMLButtonElement,
    assetId: string,
    portId: string
  ) => void;
  onOpenMicroSegForSinglePort: (assetId: string, portId: string) => void;
  onCreatePortTicket: (assetId: string, portId: string) => void;

  // 弱口令
  weakNotifyFilter: 'all' | 'unnotified' | 'notified';
  onWeakNotifyFilterChange: (val: 'all' | 'unnotified' | 'notified') => void;
  weakSortBy: 'unnotified-first' | 'ip';
  onWeakSortByChange: (val: 'unnotified-first' | 'ip') => void;
  paginatedWeakPwds: OverviewWeakPwdItem[];
  revealedSecretIds: Record<string, boolean>;
  onToggleRevealSecret: (weakId: string) => void;
  onCreateWeakPwdTicket: (assetId: string, weakId: string) => void;
  onExportWeakPwd: (assetId: string, weakId: string) => void;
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
  { value: 'severity', label: '按风险等级排序' },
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
  { value: 'unnotified-first', label: '默认风险排序' },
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
  vulnSortBy,
  onVulnSortByChange,
  paginatedKeyVulns,
  rulePickerMenu,
  onToggleRulePicker,
  onOpenVerifyModal,
  onUndoVulnAction,
  feedbackSubmittedCves,
  onOpenVendorFeedback,
  onCreateVulnTicket,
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
  onTogglePortExposurePopover,
  onOpenMicroSegForSinglePort,
  onCreatePortTicket,
  weakNotifyFilter,
  onWeakNotifyFilterChange,
  weakSortBy,
  onWeakSortByChange,
  paginatedWeakPwds,
  revealedSecretIds,
  onToggleRevealSecret,
  onCreateWeakPwdTicket,
  onExportWeakPwd,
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
  }> = [
    {
      id: 'key-vuln',
      label: '关键漏洞',
      count: tabCounts.keyVuln,
      icon: <ShieldAlert className="w-3.5 h-3.5 shrink-0" />,
    },
    {
      id: 'high-port',
      label: '高危端口',
      count: tabCounts.highPort,
      icon: <Network className="w-3.5 h-3.5 shrink-0" />,
    },
    {
      id: 'weak-pwd',
      label: '弱口令',
      count: tabCounts.weakPwd,
      icon: <KeyRound className="w-3.5 h-3.5 shrink-0" />,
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
        {/* 第一排：3 个独立风险维度 Tab + 搜索与排序 */}
        <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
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
                    className={`inline-flex items-center gap-1.5 h-[30px] px-3 rounded-lg text-xs transition-all whitespace-nowrap ${
                      isActive
                        ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white font-semibold shadow-xs border border-slate-200/80 dark:border-white/[0.1]'
                        : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    <span className={isActive ? 'text-slate-700 dark:text-slate-200' : 'text-slate-400 dark:text-slate-500'}>
                      {tab.icon}
                    </span>
                    <span>{tab.label}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        isActive
                          ? 'text-slate-500 dark:text-slate-300'
                          : 'text-slate-400 dark:text-slate-500'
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
                  onVulnSortByChange(val as 'severity' | 'no-rule-first' | 'has-rule-first' | 'ip')
                }
                options={VULN_SORT_OPTIONS}
                className="w-[152px] shrink-0"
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

            {/* 关键漏洞专属筛选：先按有无规则，再在已有规则下细分阻断 / 告警 */}
            {activeTab === 'key-vuln' && (() => {
              const isHasRuleScope =
                vulnRuleFilter === 'has-rule' ||
                vulnRuleFilter === 'block' ||
                vulnRuleFilter === 'alert';

              return (
                <div className="inline-flex flex-wrap items-center gap-2">
                  <div
                    role="group"
                    aria-label="按防护规则状态筛选关键漏洞"
                    className="inline-flex flex-wrap items-center gap-0.5 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                  >
                    {(
                      [
                        {
                          id: 'all',
                          label: '全部',
                          count: vulnRuleFilterCounts.all,
                          active: vulnRuleFilter === 'all',
                        },
                        {
                          id: 'no-rule',
                          label: '暂无规则',
                          count: vulnRuleFilterCounts.noRule,
                          active: vulnRuleFilter === 'no-rule',
                        },
                        {
                          id: 'has-rule',
                          label: '已有规则',
                          count: vulnRuleFilterCounts.hasRule,
                          active: isHasRuleScope,
                        },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onVulnRuleFilterChange(opt.id)}
                        className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-[11.5px] transition-colors whitespace-nowrap ${
                          opt.active
                            ? 'bg-slate-100 dark:bg-white/[0.1] text-slate-900 dark:text-white font-semibold'
                            : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.04]'
                        }`}
                      >
                        <span>{opt.label}</span>
                        <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                          {opt.count}
                        </span>
                      </button>
                    ))}
                  </div>

                  {isHasRuleScope && (
                    <div
                      role="group"
                      aria-label="按规则执行动作细分筛选"
                      className="inline-flex flex-wrap items-center gap-0.5 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                    >
                      {(
                        [
                          {
                            id: 'has-rule',
                            label: '全部动作',
                            count: vulnRuleFilterCounts.hasRule,
                            icon: null,
                          },
                          {
                            id: 'block',
                            label: '阻断',
                            count: vulnRuleFilterCounts.block,
                            icon: <ShieldBan className="w-3 h-3 text-rose-500 dark:text-rose-400 shrink-0" />,
                          },
                          {
                            id: 'alert',
                            label: '告警',
                            count: vulnRuleFilterCounts.alert,
                            icon: <BellRing className="w-3 h-3 text-amber-500 dark:text-amber-400 shrink-0" />,
                          },
                        ] as const
                      ).map((sub) => {
                        const active = vulnRuleFilter === sub.id;
                        return (
                          <button
                            key={sub.id}
                            type="button"
                            onClick={() => onVulnRuleFilterChange(sub.id)}
                            className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-[11.5px] transition-colors whitespace-nowrap ${
                              active
                                ? 'bg-slate-100 dark:bg-white/[0.1] text-slate-900 dark:text-white font-semibold'
                                : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.04]'
                            }`}
                          >
                            {sub.icon}
                            <span>{sub.label}</span>
                            <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                              {sub.count}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })()}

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
                  className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
                >
                  {(
                    [
                      { id: 'all', label: '全部暴露' },
                      { id: 'public', label: '互联网暴露' },
                    ] as const
                  ).map((opt) => {
                    const active = portExposureFilter === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => onPortExposureFilterChange(opt.id)}
                        className={`h-[26px] px-2.5 rounded-lg text-[11.5px] transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-slate-100 dark:bg-white/[0.1] text-slate-900 dark:text-white font-semibold'
                            : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.04]'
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
                  className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-white dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08]"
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
                        className={`h-[26px] px-2.5 rounded-lg text-[11.5px] transition-colors whitespace-nowrap ${
                          active
                            ? 'bg-slate-100 dark:bg-white/[0.1] text-slate-900 dark:text-white font-semibold'
                            : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.04]'
                        }`}
                      >
                        {opt.label}
                      </button>
                    );
                  })}
                </div>
              </>
            )}

            {/* 弱口令待处置提示 */}
            {activeTab === 'weak-pwd' && dispositionFilter === 'pending' && (
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400">
                支持生成工单、导出整改通知单或发起复测验证
              </span>
            )}

            {activeTab === 'weak-pwd' && dispositionFilter === 'resolved' && (
              <span className="text-[11.5px] text-slate-500 dark:text-slate-400">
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
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                待处置
              </button>
              <button
                type="button"
                onClick={() => onDispositionFilterChange('resolved')}
                className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-[11.5px] font-medium transition-colors whitespace-nowrap ${
                  dispositionFilter === 'resolved'
                    ? 'bg-slate-900 dark:bg-white text-white dark:text-slate-900 shadow-xs'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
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
                className="inline-flex items-center gap-1 h-[28px] px-2 rounded-lg text-[11.5px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors whitespace-nowrap"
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
              const isRulePickerOpen =
                rulePickerMenu?.assetId === asset.id && rulePickerMenu?.vulnId === vuln.id;

              const hasPoc = Boolean(vuln.pocId);
              const hasRuleCap = vuln.hasRuleCapability !== false;
              const canDispatchRule = hasPoc && hasRuleCap;
              const hasRule = ruleType !== '暂无规则';
              const isFeedbackSubmitted = feedbackSubmittedCves.has(vuln.cve);

              const ruleButtonStyle = hasRule
                ? 'bg-transparent border-slate-200/90 dark:border-slate-700/80 text-slate-700 dark:text-slate-200 hover:border-violet-400/70 dark:hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.04]'
                : 'bg-violet-500/10 dark:bg-violet-500/20 hover:bg-violet-500/16 dark:hover:bg-violet-500/28 border-violet-500/20 dark:border-violet-400/25 text-violet-700 dark:text-violet-200';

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
                    isResolved ? 'opacity-80 bg-slate-50/40 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左侧主信息 */}
                  <div className="min-w-0 flex-1 space-y-1.5">
                    {/* 第一行：漏洞名称 + 规则状态（阻断 / 告警 / 无规则悬停说明） */}
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                      <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white leading-snug">
                        {vuln.title}
                      </h3>
                      {isResolved ? (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-emerald-500/25 dark:border-emerald-400/30 bg-emerald-500/10 text-[11px] font-semibold leading-4 text-emerald-700 dark:text-emerald-300 whitespace-nowrap">
                          <CheckCircle2 className="w-3 h-3 shrink-0" />
                          <span>已修复</span>
                        </span>
                      ) : ruleType === '阻断' ? (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-rose-500/25 dark:border-rose-400/30 bg-rose-500/10 text-[11px] font-semibold leading-4 text-rose-700 dark:text-rose-300 whitespace-nowrap">
                          <ShieldBan className="w-3 h-3 shrink-0" />
                          <span>阻断</span>
                        </span>
                      ) : ruleType === '告警' ? (
                        <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-amber-500/25 dark:border-amber-400/30 bg-amber-500/10 text-[11px] font-semibold leading-4 text-amber-700 dark:text-amber-300 whitespace-nowrap">
                          <BellRing className="w-3 h-3 shrink-0" />
                          <span>告警</span>
                        </span>
                      ) : (
                        <span
                          className="relative inline-flex items-center group/norule"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <span
                            aria-label={`${noRuleReasonTitle}：${noRuleReasonDetail}`}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-slate-100/85 dark:bg-white/[0.05] text-[11px] font-medium leading-4 text-slate-500 dark:text-slate-400 whitespace-nowrap cursor-help"
                          >
                            <span className="w-1.5 h-1.5 rounded-full bg-slate-400 dark:bg-slate-500 shrink-0" />
                            <span>无规则</span>
                          </span>
                          <span
                            role="tooltip"
                            className="pointer-events-none opacity-0 group-hover/norule:opacity-100 transition-opacity duration-150 absolute left-0 top-full mt-1.5 z-30 w-64 rounded-xl bg-slate-900/95 dark:bg-slate-800/98 text-white px-3 py-2 shadow-lg border border-white/10 text-left"
                          >
                            <span className="block text-[11px] font-semibold text-white">
                              无规则原因：{noRuleReasonTitle}
                            </span>
                            <span className="mt-0.5 block text-[11px] leading-relaxed text-slate-300 font-normal">
                              {noRuleReasonDetail}
                            </span>
                          </span>
                        </span>
                      )}
                      {!isResolved && !canDispatchRule && isFeedbackSubmitted && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="text-[11.5px] font-medium text-violet-600 dark:text-violet-400">
                            已提交厂商反馈
                          </span>
                        </>
                      )}
                    </div>

                    {/* 第二行：资产 IP:端口 · CVE 编号 · 指纹组件 · 负责人 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1 font-mono font-medium text-slate-700 dark:text-slate-200 tabular-nums">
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
                      <span className="font-mono text-[11.5px] tabular-nums">
                        {vuln.cve}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-[11.5px]">
                        指纹：{vuln.component}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span>负责人：{asset.owner}</span>
                      {vuln.lastVerifyResult === 'still-exists' && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="font-mono text-[11px] text-amber-600 dark:text-amber-400 shrink-0">
                            {vuln.lastVerifyAt ? `${vuln.lastVerifyAt} 复测仍存在` : '最近复测仍存在'}
                          </span>
                        </>
                      )}
                      {vuln.lastVerifyResult === 'fixed' && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400 shrink-0">
                            {vuln.lastVerifyAt ? `${vuln.lastVerifyAt} 复测已修复` : '最近复测已修复'}
                          </span>
                        </>
                      )}
                    </div>
                  </div>

                  {/* 右侧操作区（有 POC 且有规则 -> 下发/切换规则；缺失 POC 或规则 -> 厂商反馈；验证受 POC 门槛控制 + 生成工单） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex flex-wrap items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {!isResolved ? (
                      <>
                        {canDispatchRule ? (
                          <button
                            type="button"
                            data-rule-picker="true"
                            aria-haspopup="menu"
                            aria-expanded={isRulePickerOpen}
                            onClick={(e) => onToggleRulePicker(e, asset.id, vuln.id)}
                            className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap ${ruleButtonStyle}`}
                          >
                            {hasRule ? (
                              <SlidersHorizontal className="w-3 h-3 shrink-0" />
                            ) : (
                              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                            )}
                            <span>{hasRule ? '调整规则' : '下发规则'}</span>
                            <ChevronDown
                              className={`w-3 h-3 shrink-0 transition-transform ${
                                isRulePickerOpen ? 'rotate-180' : ''
                              }`}
                            />
                          </button>
                        ) : (
                          <AegisButton
                            variant="outline"
                            size="table"
                            leftIcon={<MessageSquarePlus className="w-3.5 h-3.5" />}
                            onClick={() => onOpenVendorFeedback(asset.id, vuln.id)}
                            title={
                              !hasPoc
                                ? '当前漏洞缺少 POC 与防护规则，可提交厂商反馈并在漏洞情报中跟踪进度'
                                : '当前规则库暂无匹配规则，可提交厂商反馈并在漏洞情报中跟踪进度'
                            }
                          >
                            {isFeedbackSubmitted ? '已反馈' : '厂商反馈'}
                          </AegisButton>
                        )}

                        {hasPoc ? (
                          <AegisButton
                            variant="outline"
                            size="table"
                            leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                            onClick={() => onOpenVerifyModal(asset.id, vuln.id, 'vuln')}
                          >
                            验证
                          </AegisButton>
                        ) : (
                          <span
                            title="暂无可用 POC，暂不支持验证"
                            className="inline-flex cursor-not-allowed"
                          >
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

                        <AegisButton
                          variant="outline"
                          size="table"
                          leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                          onClick={() => onCreateVulnTicket(asset.id, vuln.id)}
                        >
                          生成工单
                        </AegisButton>
                      </>
                    ) : (
                      <>
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 text-xs font-medium whitespace-nowrap">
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

                    <button
                      type="button"
                      onClick={() =>
                        onOpenDetail({ kind: 'vuln', assetId: asset.id, vulnId: vuln.id })
                      }
                      className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
                    >
                      <span>详情</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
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
                    {/* 第一行：IP:Port + 是否暴露 + 是否安装 Agent */}
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                      <span className="inline-flex items-center gap-1 font-mono text-[14px] font-semibold text-slate-900 dark:text-white tabular-nums">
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
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              已收敛（
                              {port.convergenceMethod === 'agent-microseg' ? 'Agent 微隔离' : '旁路策略'}）
                            </span>
                          </span>
                        </>
                      ) : publicEndpointCount > 0 ? (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <button
                            type="button"
                            data-port-exposure-popover="true"
                            aria-expanded={isExposureOpen}
                            onClick={(e) => {
                              e.stopPropagation();
                              onTogglePortExposurePopover(e.currentTarget, asset.id, port.id);
                            }}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium transition-colors whitespace-nowrap ${
                              isExposureOpen
                                ? 'bg-slate-900 dark:bg-white border-slate-900 dark:border-white text-white dark:text-slate-900'
                                : 'bg-white dark:bg-slate-900/70 border-slate-200/90 dark:border-white/[0.1] text-rose-600 dark:text-rose-400 hover:border-rose-300 dark:hover:border-rose-500/40'
                            }`}
                          >
                            <Globe className="w-3 h-3 shrink-0" />
                            <span>互联网暴露</span>
                            {publicEndpointCount > 1 && (
                              <span className="font-mono text-[10px] opacity-80">
                                ×{publicEndpointCount}
                              </span>
                            )}
                          </button>
                        </>
                      ) : null}

                      {!isConverged && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>

                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium whitespace-nowrap ${
                              asset.agentInstalled
                                ? 'bg-emerald-500/[0.07] border-emerald-200/80 dark:border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
                                : 'bg-slate-100/90 dark:bg-white/[0.05] border-slate-200/90 dark:border-white/[0.1] text-slate-600 dark:text-slate-300'
                            }`}
                          >
                            {asset.agentInstalled ? (
                              <ShieldCheck className="w-3 h-3 shrink-0" />
                            ) : (
                              <span className="w-1.5 h-1.5 rounded-full bg-slate-400 dark:bg-slate-500 shrink-0" />
                            )}
                            <span>{asset.agentInstalled ? '已安装 Agent' : '未安装 Agent'}</span>
                          </span>
                        </>
                      )}
                    </div>

                    {/* 第二行：服务/版本 · 协议 · 关联漏洞数 · 负责人 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-medium text-slate-700 dark:text-slate-200">
                        {portInfo.service}
                        {portInfo.version && portInfo.version !== '—' ? ` ${portInfo.version}` : ''}
                      </span>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-[11.5px]">协议：{portInfo.protocol}</span>
                      {portVulns.length > 0 && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200 tabular-nums whitespace-nowrap">
                            <ShieldAlert className="w-3.5 h-3.5 text-rose-500/85 shrink-0" />
                            <span>关联 {portVulns.length} 个漏洞</span>
                          </span>
                        </>
                      )}
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span>负责人：{asset.owner}</span>
                    </div>
                  </div>

                  {/* 右侧操作区（收敛 + 生成工单 + 详情） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex flex-wrap items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {!isConverged ? (
                      <AegisButton
                        variant="subtle"
                        size="table"
                        leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                        onClick={() => onOpenMicroSegForSinglePort(asset.id, port.id)}
                      >
                        收敛
                      </AegisButton>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 text-xs font-medium whitespace-nowrap">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        <span>已收敛</span>
                      </span>
                    )}

                    <AegisButton
                      variant="outline"
                      size="table"
                      leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                      onClick={() => onCreatePortTicket(asset.id, port.id)}
                    >
                      生成工单
                    </AegisButton>

                    <button
                      type="button"
                      onClick={() =>
                        onOpenDetail({ kind: 'port', assetId: asset.id, portId: port.id })
                      }
                      className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
                    >
                      <span>详情</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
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
                    {/* 第一行：弱口令标题 + 协议（已闭环时显示已验证关闭） */}
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                      <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white leading-snug">
                        {weak.title}
                      </h3>
                      <span className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {weak.protocol}
                      </span>
                      {isResolved && (
                        <>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">
                            已验证关闭
                          </span>
                        </>
                      )}
                    </div>

                    {/* 第二行：资产 IP + 账号 + 口令密文/明文切换 + 负责人 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1 font-mono font-medium text-slate-700 dark:text-slate-200 tabular-nums">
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
                      <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-slate-600 dark:text-slate-300">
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
                      <span>负责人：{asset.owner}</span>
                    </div>
                  </div>

                  {/* 右侧操作区（生成工单 + 导出 + 验证 / 已验证关闭撤回） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex flex-wrap items-center gap-2 shrink-0 self-start lg:self-center"
                  >
                    {!isResolved ? (
                      <>
                        <AegisButton
                          variant="subtle"
                          size="table"
                          leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
                          onClick={() => onCreateWeakPwdTicket(asset.id, weak.id)}
                        >
                          生成工单
                        </AegisButton>
                        <AegisButton
                          variant="outline"
                          size="table"
                          leftIcon={<FileDown className="w-3.5 h-3.5" />}
                          onClick={() => onExportWeakPwd(asset.id, weak.id)}
                        >
                          导出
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
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 text-xs font-medium whitespace-nowrap">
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

                    <button
                      type="button"
                      onClick={() =>
                        onOpenDetail({ kind: 'weak-pwd', assetId: asset.id, weakId: weak.id })
                      }
                      className="inline-flex items-center gap-0.5 h-[26px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
                    >
                      <span>详情</span>
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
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
