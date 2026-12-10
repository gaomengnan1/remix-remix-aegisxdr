import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  Bell,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Columns2,
  Copy,
  FileCode2,
  History,
  Layers,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Table2,
  Trash2,
  XCircle,
} from 'lucide-react';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import {
  CustomPolicyRule,
  CustomPolicyType,
  CustomRuleFeature,
  CustomRuleProtocol,
  DetectionRuleRecord,
  RuleAction,
  RuleAuditRecord,
  RuleVerifyStatus,
} from '../../../data/threatModuleData';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisRadioGroup,
  AegisSelect,
  AegisTabs,
  AegisTextarea,
  AegisTimeline,
  AegisTimelineNode,
} from '../../ui';

type RuleDisplayStyle = 'table' | 'split';

const ACTION_META: Record<
  RuleAction,
  {
    label: string;
    chipClass: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  BLOCK: {
    label: '拒绝',
    chipClass:
      'bg-rose-500/12 text-rose-700 dark:bg-rose-500/18 dark:text-rose-300',
    icon: Ban,
  },
  ALERT: {
    label: '告警',
    chipClass:
      'bg-amber-500/12 text-amber-700 dark:bg-amber-500/18 dark:text-amber-300',
    icon: Bell,
  },
  PASS: {
    label: '允许',
    chipClass:
      'bg-emerald-500/12 text-emerald-700 dark:bg-emerald-500/18 dark:text-emerald-300',
    icon: ShieldCheck,
  },
};

function ActionBadge({ action, size = 'sm' }: { action: RuleAction; size?: 'sm' | 'md' }) {
  const meta = ACTION_META[action];
  const Icon = meta.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md font-semibold tracking-tight whitespace-nowrap ${meta.chipClass} ${
        size === 'md' ? 'h-6 px-2 text-[12px]' : 'h-[22px] px-1.5 text-[11px]'
      }`}
    >
      <Icon className={`shrink-0 opacity-90 ${size === 'md' ? 'w-3.5 h-3.5' : 'w-3 h-3'}`} />
      {meta.label}
    </span>
  );
}

function StatusIndicator({
  enabled,
  size = 'sm',
}: {
  enabled: boolean;
  size?: 'sm' | 'md';
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 font-medium whitespace-nowrap ${
        enabled
          ? 'text-emerald-600 dark:text-emerald-400'
          : 'text-slate-400 dark:text-slate-500'
      } ${size === 'md' ? 'text-[12.5px]' : 'text-[11px]'}`}
    >
      <span
        className={`rounded-full shrink-0 ${
          enabled
            ? 'bg-emerald-500 shadow-[0_0_0_3px_rgba(16,185,129,0.16)]'
            : 'bg-slate-300 dark:bg-slate-600'
        } ${size === 'md' ? 'w-1.5 h-1.5' : 'w-1.5 h-1.5'}`}
      />
      {size === 'md' ? (enabled ? '启用中' : '已停用') : enabled ? '启用' : '停用'}
    </span>
  );
}

const VERIFY_META: Record<
  RuleVerifyStatus,
  {
    label: string;
    chipClass: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  passed: {
    label: '验证成功',
    chipClass:
      'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
    icon: CheckCircle2,
  },
  failed: {
    label: '验证失败',
    chipClass:
      'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
    icon: XCircle,
  },
  unverified: {
    label: '未验证',
    chipClass:
      'bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15',
    icon: Clock,
  },
};

function VerifyIndicator({
  status,
  verifying = false,
  size = 'sm',
}: {
  status: RuleVerifyStatus;
  verifying?: boolean;
  size?: 'sm' | 'md';
}) {
  const meta = VERIFY_META[status];
  const Icon = verifying ? Loader2 : meta.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full whitespace-nowrap ${
        verifying
          ? 'bg-white text-violet-700 ring-1 ring-inset ring-violet-200/90 dark:bg-transparent dark:text-violet-300 dark:ring-violet-500/35'
          : meta.chipClass
      } ${size === 'md' ? 'h-6 px-2 text-[12px]' : 'h-[22px] px-1.5 text-[11px]'}`}
    >
      <Icon className={`shrink-0 ${verifying ? 'animate-spin' : ''} ${size === 'md' ? 'w-3.5 h-3.5' : 'w-3 h-3'}`} />
      <span className="font-medium tracking-tight leading-none">
        {verifying ? '验证中' : meta.label}
      </span>
    </span>
  );
}

const CUSTOM_POLICY_TYPE_META: Record<CustomPolicyType, { label: string; chipClass: string }> = {
  ban_src_ip: {
    label: '封禁源IP',
    chipClass:
      'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
  },
  isolate_dst_host: {
    label: '隔离受害主机',
    chipClass:
      'bg-white text-orange-700 ring-1 ring-inset ring-orange-200/90 dark:bg-transparent dark:text-orange-300 dark:ring-orange-500/35',
  },
  custom: {
    label: '自定义特征',
    chipClass:
      'bg-white text-violet-700 ring-1 ring-inset ring-violet-200/90 dark:bg-transparent dark:text-violet-300 dark:ring-violet-500/35',
  },
};

function PolicyTypeBadge({
  type,
  size = 'sm',
}: {
  type: CustomPolicyType;
  size?: 'sm' | 'md';
}) {
  const meta = CUSTOM_POLICY_TYPE_META[type];
  return (
    <span
      className={`inline-flex items-center justify-center rounded-full font-medium tracking-tight whitespace-nowrap ${meta.chipClass} ${
        size === 'md' ? 'h-6 px-2 text-[12px]' : 'h-[22px] px-1.5 text-[11px]'
      }`}
    >
      {meta.label}
    </span>
  );
}

function ProtocolBadge({
  protocol,
  size = 'sm',
}: {
  protocol: string;
  size?: 'sm' | 'md';
}) {
  return (
    <span
      className={`inline-flex items-center justify-center rounded-full font-medium uppercase tracking-tight whitespace-nowrap bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15 ${
        size === 'md' ? 'h-6 px-2 text-[12px]' : 'h-[22px] px-1.5 text-[11px]'
      }`}
    >
      {protocol}
    </span>
  );
}

function CveChip({ cve }: { cve: string }) {
  return (
    <span className="inline-flex items-center h-[22px] px-1.5 rounded-md font-mono text-[11px] font-semibold tabular-nums tracking-tight bg-violet-50 text-violet-700 ring-1 ring-inset ring-violet-200/80 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-500/30">
      {cve}
    </span>
  );
}

const DISPLAY_STYLE_OPTIONS: {
  id: RuleDisplayStyle;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'split', label: '分栏研判', icon: Columns2 },
  { id: 'table', label: '标准表格', icon: Table2 },
];

function formatActionDelta(audit: RuleAuditRecord): string {
  if (audit.beforeAction && audit.beforeAction !== audit.afterAction) {
    return `${ACTION_META[audit.beforeAction].label} → ${ACTION_META[audit.afterAction].label}`;
  }
  return ACTION_META[audit.afterAction].label;
}

function auditTone(audit: RuleAuditRecord): NonNullable<AegisTimelineNode['tone']> {
  if (audit.operation === '停用规则' || audit.operation === '删除自定义规则') {
    return 'danger';
  }
  if (
    audit.operation === '生成规则' ||
    audit.operation === '新增自定义规则' ||
    audit.operation === '重新启用'
  ) {
    return 'violet';
  }
  if (
    audit.operation === '变更动作' ||
    audit.operation === '编辑规则' ||
    audit.operation === '编辑自定义规则'
  ) {
    return 'neutral';
  }
  return 'success';
}

function toAuditTimelineNode(audit: RuleAuditRecord): AegisTimelineNode {
  const kindLabel = audit.ruleKind === 'custom' ? '自定义规则' : '检测规则';
  const actionDelta = formatActionDelta(audit);
  const metaBits = [kindLabel, audit.cve, audit.vulnName].filter(Boolean);
  const detailBits = [
    metaBits.join(' · '),
    `动作 ${actionDelta}`,
    audit.detail,
    `结果：${audit.result}`,
  ].filter(Boolean);

  return {
    id: audit.id,
    time: audit.timestamp,
    title: `${audit.operation} · ${audit.ruleName}`,
    actor: audit.operator,
    detail: detailBits.join(' · '),
    tone: auditTone(audit),
  };
}

function buildDetectionTimeline(
  rule: DetectionRuleRecord | null,
  ruleAudits: RuleAuditRecord[]
): AegisTimelineNode[] {
  if (!rule) return [];
  const related = ruleAudits.filter((a) => a.ruleId === rule.id);
  if (related.length === 0) {
    return [
      {
        id: `init-${rule.id}`,
        time: rule.createdAt,
        title: `规则生成 · 动作 ${ACTION_META[rule.action].label}`,
        actor: '林致远',
        detail: `关联关键漏洞 ${rule.cve}（${rule.vulnName}）`,
        tone: 'violet',
      },
    ];
  }
  return related.map(toAuditTimelineNode);
}

function buildCustomTimeline(
  rule: CustomPolicyRule | null,
  ruleAudits: RuleAuditRecord[]
): AegisTimelineNode[] {
  if (!rule) return [];
  const related = ruleAudits.filter((a) => a.ruleId === rule.id);
  if (related.length === 0) {
    return [
      {
        id: `init-${rule.id}`,
        time: rule.createdAt,
        title: `新增自定义规则（${ACTION_META[rule.action].label}）`,
        actor: '林致远',
        detail: `${rule.source} · ${rule.srcIp} → ${rule.dstIp}:${rule.dstPort}`,
        tone: 'violet',
      },
    ];
  }
  return related.map(toAuditTimelineNode);
}

export function DetectionRulesView() {
  const {
    rules,
    customRules,
    pendingRuleLibraryTab,
    setPendingRuleLibraryTab,
    addCustomRule,
    updateCustomRule,
    deleteCustomRule,
    ruleAudits,
    verifyRules,
    updateDetectionRule,
    batchUpdateRuleAction,
    toggleRuleStatus,
  } = useThreatEngine();

  const [activeTab, setActiveTab] = useState<'rules' | 'custom'>('rules');
  const [displayStyle, setDisplayStyle] = useState<RuleDisplayStyle>('split');
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  useEffect(() => {
    if (!pendingRuleLibraryTab) return;
    if (pendingRuleLibraryTab === 'rules' || pendingRuleLibraryTab === 'custom') {
      setActiveTab(pendingRuleLibraryTab);
    }
    setPendingRuleLibraryTab(null);
  }, [pendingRuleLibraryTab, setPendingRuleLibraryTab]);

  // Custom rules filters, pagination & modal state
  const [customSearch, setCustomSearch] = useState('');
  const [customTypeFilter, setCustomTypeFilter] = useState<'all' | CustomPolicyType>('all');
  const [customPage, setCustomPage] = useState(1);
  const [customPageSize, setCustomPageSize] = useState(5);
  const [splitCustomId, setSplitCustomId] = useState<string | null>(null);
  const [customModalOpen, setCustomModalOpen] = useState(false);
  const [editingCustomRule, setEditingCustomRule] = useState<CustomPolicyRule | null>(null);
  const [deleteCustomTarget, setDeleteCustomTarget] = useState<CustomPolicyRule | null>(null);
  const [crName, setCrName] = useState('');
  const [crPolicyType, setCrPolicyType] = useState<CustomPolicyType>('ban_src_ip');
  const [crAction, setCrAction] = useState<RuleAction>('BLOCK');
  const [crProtocol, setCrProtocol] = useState<CustomRuleProtocol>('tcp');
  const [crSrcIp, setCrSrcIp] = useState('any');
  const [crDstIp, setCrDstIp] = useState('any');
  const [crDstPort, setCrDstPort] = useState('any');
  const [crFeatures, setCrFeatures] = useState<CustomRuleFeature[]>([]);

  // Rules tab filters, pagination & selection
  const [ruleSearch, setRuleSearch] = useState('');
  const [actionFilter, setActionFilter] = useState<'all' | RuleAction>('all');
  const [verifyFilter, setVerifyFilter] = useState<'all' | 'need_verify' | RuleVerifyStatus>('all');
  const [rulePage, setRulePage] = useState(1);
  const [rulePageSize, setRulePageSize] = useState(5);
  const [splitRuleId, setSplitRuleId] = useState<string | null>(null);
  const [selectedRuleIds, setSelectedRuleIds] = useState<string[]>([]);
  const [verifyingIds, setVerifyingIds] = useState<string[]>([]);
  const [inspectRule, setInspectRule] = useState<DetectionRuleRecord | null>(null);
  const [inspectCustomRule, setInspectCustomRule] = useState<CustomPolicyRule | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Edit detection rule modal (name, CVE, and vulnName locked; other fields editable)
  const [editingRule, setEditingRule] = useState<DetectionRuleRecord | null>(null);
  const [erSrcIp, setErSrcIp] = useState('');
  const [erDstIp, setErDstIp] = useState('');
  const [erDstPort, setErDstPort] = useState('');
  const [erAction, setErAction] = useState<RuleAction>('ALERT');
  const [erStatus, setErStatus] = useState<'enabled' | 'disabled'>('enabled');
  const [erRuleContent, setErRuleContent] = useState('');

  // Batch action modal
  const [batchActionOpen, setBatchActionOpen] = useState(false);
  const [batchTargetAction, setBatchTargetAction] = useState<RuleAction>('ALERT');

  // Stop rule confirmation modal
  const [stopConfirmRule, setStopConfirmRule] = useState<DetectionRuleRecord | null>(null);

  // Global changelog drawer & filters
  const [auditDrawerOpen, setAuditDrawerOpen] = useState(false);
  const [auditCategory, setAuditCategory] = useState<'all' | 'generate' | 'change'>('all');
  const [auditRuleKind, setAuditRuleKind] = useState<'all' | 'detection' | 'custom'>('all');
  const [auditSearch, setAuditSearch] = useState('');

  const ruleStats = useMemo(() => {
    const enabledCount = rules.filter((r) => r.status === 'enabled').length;
    const blockCount = rules.filter((r) => r.action === 'BLOCK').length;
    const alertCount = rules.filter((r) => r.action === 'ALERT').length;
    const passCount = rules.filter((r) => r.action === 'PASS').length;
    const needVerifyCount = rules.filter((r) => r.verifyStatus !== 'passed').length;
    const totalTriggered = rules.reduce((acc, r) => acc + r.triggeredCount, 0);
    return { enabledCount, blockCount, alertCount, passCount, needVerifyCount, totalTriggered };
  }, [rules]);

  const customStats = useMemo(() => {
    const banCount = customRules.filter((r) => r.policyType === 'ban_src_ip').length;
    const isolateCount = customRules.filter((r) => r.policyType === 'isolate_dst_host').length;
    const featureCount = customRules.filter((r) => r.policyType === 'custom').length;
    return { banCount, isolateCount, featureCount };
  }, [customRules]);

  const filteredCustomRules = useMemo(() => {
    const q = customSearch.trim().toLowerCase();
    return customRules.filter((r) => {
      if (customTypeFilter !== 'all' && r.policyType !== customTypeFilter) return false;
      if (q) {
        const hit =
          r.name.toLowerCase().includes(q) ||
          r.srcIp.toLowerCase().includes(q) ||
          r.dstIp.toLowerCase().includes(q) ||
          r.dstPort.toLowerCase().includes(q) ||
          r.protocol.toLowerCase().includes(q);
        if (!hit) return false;
      }
      return true;
    });
  }, [customRules, customSearch, customTypeFilter]);

  const customTotalPages = Math.max(1, Math.ceil(filteredCustomRules.length / customPageSize));
  const safeCustomPage = Math.min(customPage, customTotalPages);

  useEffect(() => {
    setCustomPage(1);
  }, [customSearch, customTypeFilter, customPageSize]);

  const paginatedCustomRules = useMemo(() => {
    const start = (safeCustomPage - 1) * customPageSize;
    return filteredCustomRules.slice(start, start + customPageSize);
  }, [filteredCustomRules, safeCustomPage, customPageSize]);

  const activeSplitCustomRule = useMemo(() => {
    if (paginatedCustomRules.length === 0) return null;
    if (splitCustomId) {
      const matched = paginatedCustomRules.find((r) => r.id === splitCustomId);
      if (matched) return matched;
    }
    return paginatedCustomRules[0];
  }, [paginatedCustomRules, splitCustomId]);

  const openCreateCustomModal = () => {
    setEditingCustomRule(null);
    setCrName('');
    setCrPolicyType('custom');
    setCrAction('BLOCK');
    setCrProtocol('tcp');
    setCrSrcIp('any');
    setCrDstIp('any');
    setCrDstPort('any');
    setCrFeatures([]);
    setCustomModalOpen(true);
  };

  const openEditCustomModal = (rule: CustomPolicyRule) => {
    setEditingCustomRule(rule);
    setCrName(rule.name);
    setCrPolicyType(rule.policyType);
    setCrAction(rule.action);
    setCrProtocol(rule.protocol);
    setCrSrcIp(rule.srcIp);
    setCrDstIp(rule.dstIp);
    setCrDstPort(rule.dstPort);
    setCrFeatures(rule.features.map((f) => ({ ...f })));
    setCustomModalOpen(true);
  };

  const handleSaveCustomRule = () => {
    if (!crName.trim() || !crSrcIp.trim() || !crDstIp.trim() || !crDstPort.trim()) return;
    const cleanedFeatures = crFeatures.filter((f) => f.pattern.trim().length > 0);
    if (editingCustomRule) {
      updateCustomRule(editingCustomRule.id, {
        name: crName.trim(),
        policyType: crPolicyType,
        action: crAction,
        protocol: crProtocol,
        srcIp: crSrcIp.trim(),
        dstIp: crDstIp.trim(),
        dstPort: crDstPort.trim(),
        features: cleanedFeatures,
        linkedAlertId: editingCustomRule.linkedAlertId,
      });
    } else {
      addCustomRule({
        name: crName.trim(),
        policyType: crPolicyType,
        action: crAction,
        protocol: crProtocol,
        srcIp: crSrcIp.trim(),
        dstIp: crDstIp.trim(),
        dstPort: crDstPort.trim(),
        features: cleanedFeatures,
        source: '手动创建',
      });
    }
    setCustomModalOpen(false);
  };

  const openEditDetectionModal = (rule: DetectionRuleRecord) => {
    setEditingRule(rule);
    setErSrcIp(rule.srcIp);
    setErDstIp(rule.dstIp);
    setErDstPort(rule.dstPort);
    setErAction(rule.action);
    setErStatus(rule.status);
    setErRuleContent(rule.ruleContent);
  };

  const handleSaveDetectionRule = () => {
    if (
      !editingRule ||
      !erSrcIp.trim() ||
      !erDstIp.trim() ||
      !erDstPort.trim() ||
      !erRuleContent.trim()
    ) {
      return;
    }
    updateDetectionRule(editingRule.id, {
      srcIp: erSrcIp.trim(),
      dstIp: erDstIp.trim(),
      dstPort: erDstPort.trim(),
      action: erAction,
      status: erStatus,
      ruleContent: erRuleContent.trim(),
    });
    setEditingRule(null);
  };

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return rules.filter((r) => {
      if (actionFilter !== 'all' && r.action !== actionFilter) return false;
      if (verifyFilter === 'need_verify' && r.verifyStatus === 'passed') return false;
      if (
        verifyFilter !== 'all' &&
        verifyFilter !== 'need_verify' &&
        r.verifyStatus !== verifyFilter
      ) {
        return false;
      }
      if (q) {
        const hit =
          r.name.toLowerCase().includes(q) ||
          r.vulnName.toLowerCase().includes(q) ||
          r.cve.toLowerCase().includes(q) ||
          r.id.toLowerCase().includes(q) ||
          r.srcIp.toLowerCase().includes(q) ||
          r.dstIp.toLowerCase().includes(q) ||
          r.dstPort.toLowerCase().includes(q);
        if (!hit) return false;
      }
      return true;
    });
  }, [rules, ruleSearch, actionFilter, verifyFilter]);

  const ruleTotalPages = Math.max(1, Math.ceil(filteredRules.length / rulePageSize));
  const safeRulePage = Math.min(rulePage, ruleTotalPages);

  useEffect(() => {
    setRulePage(1);
  }, [ruleSearch, actionFilter, verifyFilter, rulePageSize]);

  const paginatedRules = useMemo(() => {
    const start = (safeRulePage - 1) * rulePageSize;
    return filteredRules.slice(start, start + rulePageSize);
  }, [filteredRules, safeRulePage, rulePageSize]);

  const activeSplitRule = useMemo(() => {
    if (paginatedRules.length === 0) return null;
    if (splitRuleId) {
      const matched = paginatedRules.find((r) => r.id === splitRuleId);
      if (matched) return matched;
    }
    return paginatedRules[0];
  }, [paginatedRules, splitRuleId]);

  const hasRuleFilters =
    ruleSearch.trim().length > 0 || actionFilter !== 'all' || verifyFilter !== 'all';
  const hasCustomFilters =
    customSearch.trim().length > 0 || customTypeFilter !== 'all';

  const allPageRulesSelected =
    paginatedRules.length > 0 && paginatedRules.every((r) => selectedRuleIds.includes(r.id));
  const somePageRulesSelected =
    paginatedRules.some((r) => selectedRuleIds.includes(r.id)) && !allPageRulesSelected;

  const togglePageRuleSelection = () => {
    const pageIds = paginatedRules.map((r) => r.id);
    if (allPageRulesSelected) {
      setSelectedRuleIds((prev) => prev.filter((id) => !pageIds.includes(id)));
    } else {
      setSelectedRuleIds((prev) => Array.from(new Set([...prev, ...pageIds])));
    }
  };

  const filteredAudits = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return ruleAudits.filter((a) => {
      const kind = a.ruleKind || 'detection';
      if (auditRuleKind !== 'all' && kind !== auditRuleKind) return false;
      if (auditCategory !== 'all' && a.category !== auditCategory) return false;
      if (q) {
        return (
          a.ruleName.toLowerCase().includes(q) ||
          a.vulnName.toLowerCase().includes(q) ||
          a.cve.toLowerCase().includes(q) ||
          a.operator.toLowerCase().includes(q) ||
          a.operation.toLowerCase().includes(q) ||
          (a.detail && a.detail.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [ruleAudits, auditRuleKind, auditCategory, auditSearch]);

  const auditTimelineItems = useMemo(
    () => filteredAudits.map(toAuditTimelineNode),
    [filteredAudits]
  );

  const liveInspectRule = useMemo(() => {
    if (!inspectRule) return null;
    return rules.find((r) => r.id === inspectRule.id) || inspectRule;
  }, [inspectRule, rules]);

  const liveInspectCustomRule = useMemo(() => {
    if (!inspectCustomRule) return null;
    return customRules.find((r) => r.id === inspectCustomRule.id) || null;
  }, [inspectCustomRule, customRules]);

  const inspectRuleTimeline = useMemo(
    () => buildDetectionTimeline(liveInspectRule, ruleAudits),
    [liveInspectRule, ruleAudits]
  );

  const splitRuleTimeline = useMemo(
    () => buildDetectionTimeline(activeSplitRule, ruleAudits),
    [activeSplitRule, ruleAudits]
  );

  const inspectCustomTimeline = useMemo(
    () => buildCustomTimeline(liveInspectCustomRule, ruleAudits),
    [liveInspectCustomRule, ruleAudits]
  );

  const splitCustomTimeline = useMemo(
    () => buildCustomTimeline(activeSplitCustomRule, ruleAudits),
    [activeSplitCustomRule, ruleAudits]
  );

  const handleRunVerify = (ids: string[]) => {
    if (ids.length === 0 || verifyingIds.length > 0) return;
    setVerifyingIds(ids);
    setTimeout(() => {
      verifyRules(ids);
      setVerifyingIds([]);
    }, 650);
  };

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const renderDisplayStyleSwitcher = () => (
    <div
      role="group"
      aria-label="展示方式切换"
      className="inline-flex items-center gap-0.5 p-0.5 rounded-[11px] bg-slate-100/90 dark:bg-white/[0.05] border border-slate-200/75 dark:border-white/[0.08] shrink-0"
    >
      {DISPLAY_STYLE_OPTIONS.map(({ id, label, icon: Icon }) => {
        const active = displayStyle === id;
        return (
          <button
            key={id}
            type="button"
            onClick={() => setDisplayStyle(id)}
            title={label}
            className={`inline-flex items-center gap-1.5 h-8 px-2.5 sm:px-3 rounded-[9px] text-[12px] font-medium transition-all whitespace-nowrap shrink-0 ${
              active
                ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/20 dark:ring-violet-400/30'
                : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            <Icon className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden sm:inline">{label}</span>
          </button>
        );
      })}
    </div>
  );

  const renderRulesFilterControls = () => (
    <div className="flex flex-wrap items-center gap-2 sm:gap-2.5 flex-1 min-w-0">
      <div className="w-full sm:flex-1 sm:min-w-[220px] sm:max-w-sm">
        <AegisInput
          prefixIcon={<Search className="w-3.5 h-3.5" />}
          placeholder="搜索策略名称、CVE、IP 或端口..."
          value={ruleSearch}
          onChange={(e) => setRuleSearch(e.target.value)}
        />
      </div>

      {/* 分段式处置动作筛选 */}
      <div
        role="group"
        aria-label="按处置动作筛选"
        className="inline-flex items-center p-0.5 rounded-[11px] bg-white/90 dark:bg-slate-900/55 border border-slate-200/80 dark:border-white/[0.08] overflow-x-auto max-w-full"
      >
        {(
          [
            { id: 'all', label: '全部动作' },
            { id: 'BLOCK', label: '拒绝' },
            { id: 'ALERT', label: '告警' },
            { id: 'PASS', label: '允许' },
          ] as const
        ).map((item) => {
          const active = actionFilter === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActionFilter(item.id)}
              className={`h-8 px-2.5 rounded-[9px] text-[12px] font-medium transition-all whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-white dark:bg-slate-700 text-violet-700 dark:text-violet-300 shadow-xs ring-1 ring-violet-500/20 dark:ring-violet-400/30'
                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      <div className="w-full sm:w-40 shrink-0 min-w-[9.5rem]">
        <AegisSelect
          variant="standard"
          value={verifyFilter}
          onChange={(v) => setVerifyFilter(v as 'all' | 'need_verify' | RuleVerifyStatus)}
          options={[
            { value: 'all', label: '全部验证态' },
            { value: 'need_verify', label: '待验证/异常' },
            { value: 'passed', label: '验证成功' },
            { value: 'failed', label: '验证失败' },
            { value: 'unverified', label: '未验证' },
          ]}
        />
      </div>

      {hasRuleFilters && (
        <button
          type="button"
          onClick={() => {
            setRuleSearch('');
            setActionFilter('all');
            setVerifyFilter('all');
          }}
          className="inline-flex items-center gap-1 h-8 px-2.5 rounded-[9px] text-[12px] text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/[0.06] transition-colors whitespace-nowrap shrink-0"
        >
          <RotateCcw className="w-3 h-3" />
          <span>重置</span>
        </button>
      )}
    </div>
  );

  const renderRulesBatchBar = (roundedStandalone = false) =>
    selectedRuleIds.length > 0 ? (
      <div
        className={`px-3.5 sm:px-5 py-2.5 bg-violet-50/80 dark:bg-violet-500/[0.1] flex flex-wrap items-center justify-between gap-2 ${
          roundedStandalone
            ? 'rounded-xl border border-violet-200/80 dark:border-violet-500/25'
            : 'border-b border-violet-200/70 dark:border-violet-500/25'
        }`}
      >
        <span className="text-xs font-mono text-violet-800 dark:text-violet-200 font-medium tabular-nums">
          已勾选 {selectedRuleIds.length} 条威胁检测规则
        </span>
        <div className="flex items-center gap-2">
          <AegisButton
            variant="primary"
            size="table"
            loading={verifyingIds.length > 0}
            leftIcon={<Play className="w-3 h-3" />}
            onClick={() => handleRunVerify(selectedRuleIds)}
          >
            批量模拟验证
          </AegisButton>
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<SlidersHorizontal className="w-3 h-3" />}
            onClick={() => {
              setBatchTargetAction('ALERT');
              setBatchActionOpen(true);
            }}
          >
            批量改动作
          </AegisButton>
          <button
            type="button"
            onClick={() => setSelectedRuleIds([])}
            className="px-2 py-1 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white transition-colors"
          >
            取消选择
          </button>
        </div>
      </div>
    ) : null;

  const renderCustomFilterControls = () => (
    <div className="flex flex-wrap items-center gap-2 sm:gap-2.5 flex-1 min-w-0">
      <div className="w-full sm:flex-1 sm:min-w-[220px] sm:max-w-sm">
        <AegisInput
          prefixIcon={<Search className="w-3.5 h-3.5" />}
          placeholder="搜索策略名称、源 IP、目标 IP 或端口..."
          value={customSearch}
          onChange={(e) => setCustomSearch(e.target.value)}
        />
      </div>

      {/* 分段式策略类型筛选 */}
      <div
        role="group"
        aria-label="按策略类型筛选"
        className="inline-flex items-center p-0.5 rounded-[11px] bg-white/90 dark:bg-slate-900/55 border border-slate-200/80 dark:border-white/[0.08] overflow-x-auto max-w-full"
      >
        {(
          [
            { id: 'all', label: '全部类型' },
            { id: 'ban_src_ip', label: '封禁源IP' },
            { id: 'isolate_dst_host', label: '隔离受害主机' },
            { id: 'custom', label: '自定义特征' },
          ] as const
        ).map((item) => {
          const active = customTypeFilter === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setCustomTypeFilter(item.id)}
              className={`h-8 px-2.5 rounded-[9px] text-[12px] font-medium transition-all whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-white dark:bg-slate-700 text-violet-700 dark:text-violet-300 shadow-xs ring-1 ring-violet-500/20 dark:ring-violet-400/30'
                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      {hasCustomFilters && (
        <button
          type="button"
          onClick={() => {
            setCustomSearch('');
            setCustomTypeFilter('all');
          }}
          className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/[0.06] transition-colors whitespace-nowrap shrink-0"
        >
          <RotateCcw className="w-3 h-3" />
          <span>重置</span>
        </button>
      )}
    </div>
  );

  const renderRulesMainBody = (standalone = false) => {
    const surfaceClass = standalone
      ? 'rounded-[20px] bg-white/90 dark:bg-[#172136]/86 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_12px_32px_-18px_rgba(15,23,42,0.12)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_14px_36px_-18px_rgba(0,0,0,0.7)] overflow-hidden'
      : '';

    if (filteredRules.length === 0) {
      return (
        <div className={`${surfaceClass} ${standalone ? '' : 'flex-1 min-h-0'} py-12 px-6 flex items-center justify-center`}>
          <AegisEmptyState
            variant="inline"
            title="未找到匹配的威胁检测规则"
            description="请调整动作、验证状态或关键词筛选条件。"
            actionLabel="清空筛选"
            onAction={() => {
              setRuleSearch('');
              setActionFilter('all');
              setVerifyFilter('all');
            }}
          />
        </div>
      );
    }

    const paginationBar = (
      <div
        className={
          false
            ? 'rounded-xl bg-white/88 dark:bg-[#172136]/82 border border-slate-200/85 dark:border-white/[0.09] px-5 py-3'
            : 'shrink-0 px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07]'
        }
      >
        <AegisPagination
          variant="capsule-bar"
          currentPage={safeRulePage}
          totalPages={ruleTotalPages}
          totalItems={filteredRules.length}
          pageSize={rulePageSize}
          pageSizeOptions={[5, 10, 20, 50]}
          onPageChange={setRulePage}
          onPageSizeChange={(size) => {
            setRulePageSize(size);
            setRulePage(1);
          }}
        />
      </div>
    );

    const innerContent = (
      <div className="flex flex-col flex-1 min-h-0">
        {/* 展示方式 1：标准表格 */}
        {displayStyle === 'table' && (
                  <div className="flex-1 min-h-0 overflow-auto workspace-scroll">
                    <table className="w-full text-left border-collapse min-w-[980px]">
                      <thead>
                        <tr className="h-10 border-b border-slate-200/80 dark:border-white/[0.07] bg-slate-50/75 dark:bg-white/[0.025] text-xs font-medium tracking-[0.01em] text-slate-500 dark:text-slate-400 select-none">
                          <th className="w-11 pl-5 pr-2 align-middle">
                            <button
                              type="button"
                              aria-label={allPageRulesSelected ? '取消全选当前页' : '全选当前页'}
                              onClick={togglePageRuleSelection}
                              className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 ${
                                allPageRulesSelected || somePageRulesSelected
                                  ? 'bg-violet-600 border-violet-600 text-white'
                                  : 'border-slate-300 dark:border-slate-600/90 bg-white dark:bg-[#0F1729] hover:border-slate-400 dark:hover:border-slate-500'
                              }`}
                            >
                              {allPageRulesSelected ? (
                                <Check className="w-2.5 h-2.5" />
                              ) : somePageRulesSelected ? (
                                <span className="w-2 h-0.5 rounded-full bg-white" />
                              ) : null}
                            </button>
                          </th>
                          <th className="px-3 align-middle">策略名称与关联漏洞</th>
                          <th className="px-3 align-middle whitespace-nowrap">源 IP</th>
                          <th className="px-3 align-middle whitespace-nowrap">目标 IP</th>
                          <th className="px-3 align-middle whitespace-nowrap">目标端口</th>
                          <th className="px-3 align-middle whitespace-nowrap">处置动作</th>
                          <th className="px-3 align-middle whitespace-nowrap">运行状态</th>
                          <th className="px-3 align-middle text-right whitespace-nowrap">更新时间</th>
                          <th className="pl-3 pr-5 align-middle text-right whitespace-nowrap">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.055] text-[13px]">
                        {paginatedRules.map((r) => {
                          const isSelected = selectedRuleIds.includes(r.id);
                          const isVerifying = verifyingIds.includes(r.id);
                          const isDisabled = r.status === 'disabled';

                          return (
                            <tr
                              key={r.id}
                              tabIndex={0}
                              onClick={() => setInspectRule(r)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  setInspectRule(r);
                                }
                              }}
                              className={`group h-16 cursor-pointer transition-colors duration-150 focus-visible:outline-none ${
                                isSelected
                                  ? 'bg-violet-500/[0.075] dark:bg-violet-500/[0.12] hover:bg-violet-500/[0.11] dark:hover:bg-violet-500/[0.16]'
                                  : 'hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.035] focus-visible:bg-slate-900/[0.035]'
                              } ${isDisabled ? 'opacity-65 hover:opacity-100' : ''}`}
                            >
                              <td
                                className="pl-5 pr-2 align-middle"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <button
                                  type="button"
                                  aria-label={`选择规则 ${r.name}`}
                                  onClick={() =>
                                    setSelectedRuleIds((prev) =>
                                      prev.includes(r.id)
                                        ? prev.filter((k) => k !== r.id)
                                        : [...prev, r.id]
                                    )
                                  }
                                  className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 ${
                                    isSelected
                                      ? 'bg-violet-600 border-violet-600 text-white'
                                      : 'border-slate-300 dark:border-slate-600/85 bg-white dark:bg-[#0F1729] group-hover:border-slate-400 dark:group-hover:border-slate-500'
                                  }`}
                                >
                                  {isSelected && <Check className="w-2.5 h-2.5" />}
                                </button>
                              </td>

                              <td className="px-3 align-middle max-w-[290px]">
                                <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100 group-hover:text-violet-700 dark:group-hover:text-violet-300 transition-colors truncate">
                                  {r.name}
                                </p>
                                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                  <span className="font-mono text-violet-600 dark:text-violet-400">
                                    {r.cve}
                                  </span>
                                  <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                  <span>{r.vulnName}</span>
                                </p>
                              </td>

                              <td className="px-3 align-middle whitespace-nowrap">
                                <span
                                  className={`font-mono text-xs tabular-nums ${
                                    r.srcIp === 'any'
                                      ? 'text-slate-400 dark:text-slate-500'
                                      : 'text-slate-800 dark:text-slate-200 font-medium'
                                  }`}
                                >
                                  {r.srcIp}
                                </span>
                              </td>

                              <td className="px-3 align-middle whitespace-nowrap">
                                <span className="font-mono text-xs text-slate-800 dark:text-slate-200 tabular-nums">
                                  {r.dstIp}
                                </span>
                              </td>

                              <td className="px-3 align-middle whitespace-nowrap">
                                <span className="font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                                  {r.dstPort}
                                </span>
                              </td>

                              <td className="px-3 align-middle whitespace-nowrap">
                                <ActionBadge action={r.action} />
                              </td>

                              <td className="px-3 align-middle whitespace-nowrap">
                                <div className="min-w-0 space-y-1">
                                  <StatusIndicator enabled={r.status === 'enabled'} />
                                  <VerifyIndicator
                                    status={r.verifyStatus}
                                    verifying={isVerifying}
                                  />
                                </div>
                              </td>

                              <td className="px-3 align-middle text-right whitespace-nowrap">
                                <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                                  {r.updatedAt.slice(5)}
                                </span>
                              </td>

                              <td
                                className="pl-3 pr-5 align-middle text-right whitespace-nowrap"
                                onClick={(e) => e.stopPropagation()}
                                onKeyDown={(e) => e.stopPropagation()}
                              >
                                <div className="inline-flex items-center justify-end gap-2 text-xs">
                                  <button
                                    type="button"
                                    onClick={() => setInspectRule(r)}
                                    className="inline-flex items-center h-[26px] px-2.5 rounded-lg border border-violet-300/80 dark:border-violet-500/40 bg-violet-500/[0.06] text-violet-700 dark:text-violet-300 font-medium hover:bg-violet-600 hover:text-white hover:border-violet-600 transition-colors"
                                  >
                                    配置指引
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => openEditDetectionModal(r)}
                                    className="px-1.5 py-1 rounded-md text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 font-medium transition-colors"
                                  >
                                    编辑
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isVerifying}
                                    onClick={() => handleRunVerify([r.id])}
                                    className="px-1.5 py-1 rounded-md text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 font-medium transition-colors disabled:opacity-45 disabled:pointer-events-none"
                                  >
                                    {isVerifying ? '验证中' : '验证'}
                                  </button>
                                  <span
                                    aria-hidden="true"
                                    className="h-3 w-px bg-slate-200 dark:bg-white/[0.10]"
                                  />
                                  <button
                                    type="button"
                                    onClick={() => {
                                      if (r.status === 'enabled') {
                                        setStopConfirmRule(r);
                                      } else {
                                        toggleRuleStatus(r.id);
                                      }
                                    }}
                                    className={`px-1 py-1 rounded-md font-medium transition-colors ${
                                      r.status === 'enabled'
                                        ? 'text-slate-400 dark:text-slate-500 hover:text-rose-600 dark:hover:text-rose-400'
                                        : 'text-emerald-600 dark:text-emerald-400 hover:text-emerald-700 dark:hover:text-emerald-300'
                                    }`}
                                  >
                                    {r.status === 'enabled' ? '停用' : '启用'}
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* 展示方式 2：独立卡片 */}
                {false && (
                  <div
                    className={
                      standalone
                        ? 'grid grid-cols-1 xl:grid-cols-2 gap-4'
                        : 'p-5 grid grid-cols-1 xl:grid-cols-2 gap-4 bg-slate-50/45 dark:bg-white/[0.01]'
                    }
                  >
                    {paginatedRules.map((r) => {
                      const isSelected = selectedRuleIds.includes(r.id);
                      const isVerifying = verifyingIds.includes(r.id);
                      const isDisabled = r.status === 'disabled';

                      return (
                        <div
                          key={r.id}
                          className={`rounded-xl bg-white dark:bg-[#1a253c] border transition-colors flex flex-col justify-between ${
                            isSelected
                              ? 'border-violet-400 dark:border-violet-500/70'
                              : 'border-slate-200/90 dark:border-white/[0.09] hover:border-slate-300 dark:hover:border-white/[0.18]'
                          } ${isDisabled ? 'opacity-65 hover:opacity-100' : ''}`}
                        >
                          <div className="p-4 space-y-3">
                            {/* 卡片头 */}
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex items-start gap-2.5 min-w-0">
                                <button
                                  type="button"
                                  aria-label={`选择规则 ${r.name}`}
                                  onClick={() =>
                                    setSelectedRuleIds((prev) =>
                                      prev.includes(r.id)
                                        ? prev.filter((k) => k !== r.id)
                                        : [...prev, r.id]
                                    )
                                  }
                                  className={`mt-0.5 w-4 h-4 rounded-[5px] border flex items-center justify-center shrink-0 transition-colors ${
                                    isSelected
                                      ? 'bg-violet-600 border-violet-600 text-white'
                                      : 'border-slate-300 dark:border-slate-600 hover:border-violet-400'
                                  }`}
                                >
                                  {isSelected && <Check className="w-2.5 h-2.5" />}
                                </button>
                                <div className="min-w-0 space-y-1">
                                  <button
                                    type="button"
                                    onClick={() => setInspectRule(r)}
                                    className="text-left text-[14px] font-semibold text-slate-900 dark:text-white leading-snug hover:text-violet-600 dark:hover:text-violet-400 transition-colors line-clamp-1"
                                  >
                                    {r.name}
                                  </button>
                                  <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                                    <span className="font-mono text-violet-600 dark:text-violet-400">
                                      {r.cve}
                                    </span>
                                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                    <span>{r.vulnName}</span>
                                  </p>
                                </div>
                              </div>

                              <div className="flex flex-col items-end gap-1 shrink-0">
                                <StatusIndicator enabled={r.status === 'enabled'} />
                                <VerifyIndicator
                                  status={r.verifyStatus}
                                  verifying={isVerifying}
                                />
                              </div>
                            </div>

                            {/* 规则路径与动作摘要 */}
                            <div className="pl-6.5 pt-2.5 border-t border-slate-100 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2 text-xs">
                              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono tabular-nums">
                                <span className="font-sans text-[11px] text-slate-400">源</span>
                                <span
                                  className={
                                    r.srcIp === 'any'
                                      ? 'text-slate-400 dark:text-slate-500'
                                      : 'text-slate-900 dark:text-slate-100 font-semibold'
                                  }
                                >
                                  {r.srcIp}
                                </span>
                                <ArrowRight className="w-3.5 h-3.5 text-slate-300 dark:text-slate-600 shrink-0" />
                                <span className="font-sans text-[11px] text-slate-400">目的</span>
                                <span className="text-slate-800 dark:text-slate-200 font-medium">
                                  {r.dstIp}
                                  <span className="text-slate-400 dark:text-slate-500">:{r.dstPort}</span>
                                </span>
                              </div>

                              <div className="flex items-center gap-2 shrink-0">
                                <ActionBadge action={r.action} />
                                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                                  命中 {r.triggeredCount} 次
                                </span>
                              </div>
                            </div>
                          </div>

                          {/* 卡片底栏 */}
                          <div className="px-4 py-2.5 border-t border-slate-100 dark:border-white/[0.07] flex items-center justify-between gap-2 text-xs">
                            <div className="flex items-center gap-2.5 min-w-0">
                              <button
                                type="button"
                                onClick={() => setInspectRule(r)}
                                className="inline-flex items-center gap-1 font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
                              >
                                <span>配置指引</span>
                                <ArrowRight className="w-3.5 h-3.5" />
                              </button>
                              <span className="text-slate-300 dark:text-slate-700">·</span>
                              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums truncate">
                                更新 {r.updatedAt.slice(5)}
                              </span>
                            </div>

                            <div className="flex items-center gap-1.5 whitespace-nowrap shrink-0">
                              <button
                                type="button"
                                onClick={() => {
                                  if (r.status === 'enabled') {
                                    setStopConfirmRule(r);
                                  } else {
                                    toggleRuleStatus(r.id);
                                  }
                                }}
                                className={`px-2 py-1 rounded-md transition-colors ${
                                  r.status === 'enabled'
                                    ? 'text-slate-400 dark:text-slate-500 hover:text-rose-600 dark:hover:text-rose-400'
                                    : 'text-emerald-600 dark:text-emerald-400 hover:bg-emerald-50/70 dark:hover:bg-emerald-500/10'
                                }`}
                              >
                                {r.status === 'enabled' ? '停用' : '启用'}
                              </button>
                              <button
                                type="button"
                                onClick={() => openEditDetectionModal(r)}
                                className="px-2.5 py-1 rounded-md border border-slate-200 dark:border-white/[0.12] text-slate-700 dark:text-slate-200 hover:border-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
                              >
                                编辑
                              </button>
                              <button
                                type="button"
                                disabled={isVerifying}
                                onClick={() => handleRunVerify([r.id])}
                                className="px-2.5 py-1 rounded-md border border-violet-400/80 dark:border-violet-500/50 text-violet-700 dark:text-violet-300 font-medium hover:bg-violet-600 hover:text-white hover:border-violet-600 disabled:opacity-45 transition-colors"
                              >
                                {isVerifying ? '验证中...' : '模拟验证'}
                              </button>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* 展示方式 3：分栏研判 */}
                {displayStyle === 'split' && (
                  <div className="flex-1 min-h-0 grid grid-cols-1 xl:grid-cols-[minmax(420px,520px)_minmax(0,1fr)] divide-y xl:divide-y-0 xl:divide-x divide-slate-200/80 dark:divide-white/[0.08]">
                    {/* 左侧规则队列 */}
                    <div className="flex flex-col min-h-0 min-w-0 bg-slate-50/35 dark:bg-white/[0.015]">
                      <div className="shrink-0 px-4 py-2.5 border-b border-slate-100 dark:border-white/[0.06] bg-white/70 dark:bg-white/[0.03] flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                        <button
                          type="button"
                          onClick={togglePageRuleSelection}
                          className="inline-flex items-center gap-2 hover:text-slate-800 dark:hover:text-slate-200 transition-colors"
                        >
                          <span
                            className={`w-4 h-4 rounded-[5px] border flex items-center justify-center transition-colors ${
                              allPageRulesSelected || somePageRulesSelected
                                ? 'bg-violet-600 border-violet-600 text-white'
                                : 'border-slate-300 dark:border-slate-600'
                            }`}
                          >
                            {allPageRulesSelected ? (
                              <Check className="w-2.5 h-2.5" />
                            ) : somePageRulesSelected ? (
                              <span className="w-2 h-0.5 rounded-full bg-white" />
                            ) : null}
                          </span>
                          <span>全选本页</span>
                        </button>
                        <span className="hidden sm:inline truncate">点选规则查看右侧指引</span>
                      </div>

                      <div className="flex-1 min-h-0 divide-y divide-slate-100/90 dark:divide-white/[0.055] overflow-y-auto workspace-scroll">
                        {paginatedRules.map((r) => {
                          const isActive = activeSplitRule?.id === r.id;
                          const isSelected = selectedRuleIds.includes(r.id);
                          const isVerifying = verifyingIds.includes(r.id);
                          const verifyMeta = VERIFY_META[r.verifyStatus];
                          const isDisabled = r.status === 'disabled';

                          return (
                            <div
                              key={r.id}
                              onClick={() => setSplitRuleId(r.id)}
                              className={`relative px-4 py-3.5 cursor-pointer transition-all space-y-2 ${
                                isActive
                                  ? 'bg-violet-50/90 dark:bg-violet-500/[0.12]'
                                  : 'hover:bg-white/80 dark:hover:bg-white/[0.035]'
                              } ${isDisabled && !isActive ? 'opacity-60' : ''}`}
                            >
                              <div className="flex items-start justify-between gap-2">
                                <div className="flex items-start gap-2.5 min-w-0">
                                  <button
                                    type="button"
                                    aria-label={`勾选 ${r.name}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedRuleIds((prev) =>
                                        prev.includes(r.id)
                                          ? prev.filter((k) => k !== r.id)
                                          : [...prev, r.id]
                                      );
                                    }}
                                    className={`mt-0.5 w-4 h-4 rounded-[5px] border flex items-center justify-center shrink-0 transition-colors ${
                                      isSelected
                                        ? 'bg-violet-600 border-violet-600 text-white'
                                        : 'border-slate-300 dark:border-slate-600 hover:border-violet-400'
                                    }`}
                                  >
                                    {isSelected && <Check className="w-2.5 h-2.5" />}
                                  </button>
                                  <div className="min-w-0 space-y-1.5">
                                    <h3
                                      className={`text-[13px] font-semibold leading-snug line-clamp-2 ${
                                        isActive
                                          ? 'text-violet-700 dark:text-violet-300'
                                          : 'text-slate-900 dark:text-white'
                                      }`}
                                    >
                                      {r.name}
                                    </h3>
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <CveChip cve={r.cve} />
                                      <ActionBadge action={r.action} />
                                      <VerifyIndicator
                                        status={r.verifyStatus}
                                        verifying={isVerifying}
                                      />
                                    </div>
                                    <div className="font-mono text-[11.5px] tabular-nums text-slate-600 dark:text-slate-300 truncate">
                                      <span>{r.srcIp}</span>
                                      <span className="mx-1.5 text-slate-300 dark:text-slate-600">→</span>
                                      <span className="text-slate-900 dark:text-slate-100">
                                        {r.dstIp}:{r.dstPort}
                                      </span>
                                    </div>
                                  </div>
                                </div>
                                <StatusIndicator enabled={r.status === 'enabled'} />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* 右侧实时详情、配置指引与验证工作台 */}
                    {activeSplitRule && (
                      <div className="min-h-0 min-w-0 xl:h-full overflow-y-auto workspace-scroll p-4 sm:p-5 lg:p-6 space-y-5 bg-gradient-to-b from-white via-white to-slate-50/40 dark:from-transparent dark:via-transparent dark:to-white/[0.015]">
                        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200/80 dark:border-white/[0.08]">
                          <div className="space-y-1.5 min-w-0">
                            <h3 className="text-[16px] sm:text-[17px] font-semibold tracking-tight text-slate-900 dark:text-white font-display">
                              {activeSplitRule.name}
                            </h3>
                            <p className="text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-1.5 gap-y-1">
                              <span className="font-mono">{activeSplitRule.id}</span>
                              <span className="text-slate-300 dark:text-slate-600">·</span>
                              <span className="font-mono text-violet-600 dark:text-violet-400">
                                {activeSplitRule.cve}
                              </span>
                              <span className="text-slate-300 dark:text-slate-600">·</span>
                              <span>{activeSplitRule.vulnName}</span>
                            </p>
                          </div>

                          <div className="flex flex-wrap items-center gap-2 shrink-0">
                            <AegisButton
                              variant="primary"
                              size="table"
                              loading={verifyingIds.includes(activeSplitRule.id)}
                              leftIcon={<Play className="w-3 h-3" />}
                              onClick={() => handleRunVerify([activeSplitRule.id])}
                            >
                              模拟验证
                            </AegisButton>
                            <AegisButton
                              variant="default"
                              size="table"
                              onClick={() => openEditDetectionModal(activeSplitRule)}
                            >
                              编辑规则
                            </AegisButton>
                            <AegisButton
                              variant="default"
                              size="table"
                              onClick={() => {
                                if (activeSplitRule.status === 'enabled') {
                                  setStopConfirmRule(activeSplitRule);
                                } else {
                                  toggleRuleStatus(activeSplitRule.id);
                                }
                              }}
                            >
                              {activeSplitRule.status === 'enabled' ? '停用' : '启用'}
                            </AegisButton>
                          </div>
                        </div>

                        <div className="grid grid-cols-2 xl:grid-cols-4 gap-x-4 gap-y-3 pb-4 border-b border-slate-100 dark:border-white/[0.06]">
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">处置动作</div>
                            <ActionBadge action={activeSplitRule.action} size="md" />
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">运行状态</div>
                            <StatusIndicator
                              enabled={activeSplitRule.status === 'enabled'}
                              size="md"
                            />
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">验证结果</div>
                            <VerifyIndicator status={activeSplitRule.verifyStatus} size="md" />
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">源 → 目标</div>
                            <p className="font-mono text-[12px] leading-6 text-slate-800 dark:text-slate-100 tabular-nums break-all">
                              {activeSplitRule.srcIp}
                              <span className="mx-1 text-slate-300 dark:text-slate-600">→</span>
                              {activeSplitRule.dstIp}:{activeSplitRule.dstPort}
                            </p>
                          </div>
                        </div>

                        <div className="space-y-2">
                          <div className="flex items-center justify-between">
                            <span className="text-xs font-semibold text-slate-700 dark:text-slate-200 flex items-center gap-1.5">
                              <FileCode2 className="w-3.5 h-3.5 text-violet-500" />
                              规则特征内容
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopy('split-rule', activeSplitRule.ruleContent)}
                              className="inline-flex items-center gap-1 text-xs text-violet-600 dark:text-violet-400 hover:underline font-medium"
                            >
                              {copiedKey === 'split-rule' ? (
                                <Check className="w-3.5 h-3.5" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              <span>{copiedKey === 'split-rule' ? '已复制' : '复制特征'}</span>
                            </button>
                          </div>
                          <pre className="p-3.5 rounded-xl bg-slate-950 text-violet-200 font-mono text-xs overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                            {activeSplitRule.ruleContent}
                          </pre>
                        </div>

                        <div className="space-y-2.5 pt-2 border-t border-slate-100 dark:border-white/[0.06]">
                          <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                            WAF / IPS 人工配置指引（{activeSplitRule.wafIpsGuide.deviceType}）
                          </h4>
                          <ol className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300 list-decimal pl-4 leading-relaxed">
                            {activeSplitRule.wafIpsGuide.steps.map((step, i) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ol>
                        </div>

                        <div className="space-y-2.5 pt-2 border-t border-slate-100 dark:border-white/[0.06]">
                          <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                            规则生成与变更轨迹
                          </h4>
                          <AegisTimeline variant="compact" items={splitRuleTimeline} />
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {paginationBar}
              </div>
    );

    if (false) {
      return <div className="space-y-4">{innerContent}</div>;
    }
    return (
      <div className={`${surfaceClass} ${standalone ? '' : 'flex flex-col flex-1 min-h-0'}`.trim()}>
        {innerContent}
      </div>
    );
  };

  const renderCustomMainBody = (standalone = false) => {
    const surfaceClass = standalone
      ? 'rounded-[20px] bg-white/90 dark:bg-[#172136]/86 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_12px_32px_-18px_rgba(15,23,42,0.12)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_14px_36px_-18px_rgba(0,0,0,0.7)] overflow-hidden'
      : '';

    if (filteredCustomRules.length === 0) {
      return (
        <div className={`${surfaceClass} ${standalone ? '' : 'flex-1 min-h-0'} py-12 px-6 flex items-center justify-center`}>
          <AegisEmptyState
            variant="inline"
            title="暂无匹配的自定义处置规则"
            description="当在漏洞利用或扫描探测中执行封禁源 IP / 隔离受害主机后会自动同步至此，您也可以手动新增自定义规则。"
            actionLabel={hasCustomFilters ? '清空筛选' : '新增自定义规则'}
            onAction={() => {
              if (hasCustomFilters) {
                setCustomSearch('');
                setCustomTypeFilter('all');
              } else {
                openCreateCustomModal();
              }
            }}
          />
        </div>
      );
    }

    const paginationBar = (
      <div
        className={
          false
            ? 'rounded-xl bg-white/88 dark:bg-[#172136]/82 border border-slate-200/85 dark:border-white/[0.09] px-5 py-3'
            : 'shrink-0 px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07]'
        }
      >
        <AegisPagination
          variant="capsule-bar"
          currentPage={safeCustomPage}
          totalPages={customTotalPages}
          totalItems={filteredCustomRules.length}
          pageSize={customPageSize}
          pageSizeOptions={[5, 10, 20, 50]}
          onPageChange={setCustomPage}
          onPageSizeChange={(size) => {
            setCustomPageSize(size);
            setCustomPage(1);
          }}
        />
      </div>
    );

    const innerContent = (
      <div className="flex flex-col flex-1 min-h-0">
        {/* 展示方式 1：标准表格 */}
        {displayStyle === 'table' && (
                  <div className="flex-1 min-h-0 overflow-auto workspace-scroll">
                    <table className="w-full text-left border-collapse min-w-[920px]">
                      <thead>
                        <tr className="h-10 border-b border-slate-200/80 dark:border-white/[0.07] bg-slate-50/75 dark:bg-white/[0.025] text-xs font-medium tracking-[0.01em] text-slate-500 dark:text-slate-400 select-none">
                          <th className="pl-5 pr-3 align-middle">策略名称</th>
                          <th className="px-3 align-middle whitespace-nowrap">源 IP</th>
                          <th className="px-3 align-middle whitespace-nowrap">目标 IP</th>
                          <th className="px-3 align-middle whitespace-nowrap">目标端口</th>
                          <th className="px-3 align-middle whitespace-nowrap">策略类型</th>
                          <th className="px-3 align-middle whitespace-nowrap">协议 / 动作</th>
                          <th className="px-3 align-middle text-right whitespace-nowrap">更新时间</th>
                          <th className="pl-3 pr-5 align-middle text-right whitespace-nowrap">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.055] text-[13px]">
                        {paginatedCustomRules.map((r) => (
                          <tr
                            key={r.id}
                            tabIndex={0}
                            onClick={() => setInspectCustomRule(r)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                setInspectCustomRule(r);
                              }
                            }}
                            className="group h-16 cursor-pointer transition-colors duration-150 hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.035] focus-visible:outline-none focus-visible:bg-slate-900/[0.035]"
                          >
                            <td className="pl-5 pr-3 align-middle max-w-[260px]">
                              <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100 group-hover:text-violet-700 dark:group-hover:text-violet-300 transition-colors truncate">
                                {r.name}
                              </p>
                              <p className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 truncate">
                                <span>{r.source}</span>
                                {r.features.length > 0 && (
                                  <>
                                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                    <span>{r.features.length} 条特征</span>
                                  </>
                                )}
                              </p>
                            </td>

                            <td className="px-3 align-middle whitespace-nowrap">
                              <span
                                className={`font-mono text-xs tabular-nums ${
                                  r.srcIp !== 'any'
                                    ? 'text-rose-600 dark:text-rose-400 font-medium'
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                {r.srcIp}
                              </span>
                            </td>

                            <td className="px-3 align-middle whitespace-nowrap">
                              <span
                                className={`font-mono text-xs tabular-nums ${
                                  r.dstIp !== 'any'
                                    ? 'text-slate-900 dark:text-slate-100 font-medium'
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                {r.dstIp}
                              </span>
                            </td>

                            <td className="px-3 align-middle whitespace-nowrap">
                              <span className="font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                                {r.dstPort}
                              </span>
                            </td>

                            <td className="px-3 align-middle whitespace-nowrap">
                              <PolicyTypeBadge type={r.policyType} />
                            </td>

                            <td className="px-3 align-middle whitespace-nowrap">
                              <div className="inline-flex items-center gap-1.5">
                                <ProtocolBadge protocol={r.protocol} />
                                <ActionBadge action={r.action} />
                              </div>
                            </td>

                            <td className="px-3 align-middle text-right whitespace-nowrap">
                              <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                                {r.updatedAt.slice(5)}
                              </span>
                            </td>

                            <td
                              className="pl-3 pr-5 align-middle text-right whitespace-nowrap"
                              onClick={(e) => e.stopPropagation()}
                              onKeyDown={(e) => e.stopPropagation()}
                            >
                              <div className="inline-flex items-center justify-end gap-2 text-xs">
                                <button
                                  type="button"
                                  onClick={() => openEditCustomModal(r)}
                                  className="inline-flex items-center h-[26px] px-2.5 rounded-lg border border-violet-300/80 dark:border-violet-500/40 bg-violet-500/[0.06] text-violet-700 dark:text-violet-300 font-medium hover:bg-violet-600 hover:text-white hover:border-violet-600 transition-colors"
                                >
                                  编辑
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setInspectCustomRule(r)}
                                  className="px-1.5 py-1 rounded-md text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 font-medium transition-colors"
                                >
                                  详情
                                </button>
                                <span
                                  aria-hidden="true"
                                  className="h-3 w-px bg-slate-200 dark:bg-white/[0.10]"
                                />
                                <button
                                  type="button"
                                  onClick={() => setDeleteCustomTarget(r)}
                                  className="px-1 py-1 rounded-md text-slate-400 dark:text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 font-medium transition-colors"
                                >
                                  删除
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* 展示方式 2：独立卡片 */}
                {false && (
                  <div
                    className={
                      standalone
                        ? 'grid grid-cols-1 xl:grid-cols-2 gap-4'
                        : 'p-5 grid grid-cols-1 xl:grid-cols-2 gap-4 bg-slate-50/45 dark:bg-white/[0.01]'
                    }
                  >
                    {paginatedCustomRules.map((r) => (
                      <div
                        key={r.id}
                        className="rounded-xl bg-white dark:bg-[#1a253c] border border-slate-200/90 dark:border-white/[0.09] hover:border-slate-300 dark:hover:border-white/[0.18] transition-colors flex flex-col justify-between"
                      >
                        <div className="p-4 space-y-3">
                          <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0 space-y-1">
                              <button
                                type="button"
                                onClick={() => setInspectCustomRule(r)}
                                className="text-left text-[14px] font-semibold text-slate-900 dark:text-white leading-snug hover:text-violet-600 dark:hover:text-violet-400 transition-colors line-clamp-1"
                              >
                                {r.name}
                              </button>
                              <p className="text-xs text-slate-400 dark:text-slate-500 truncate">
                                <span className="font-mono">{r.id}</span>
                                <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                <span>{r.source}</span>
                                {r.features.length > 0 && (
                                  <>
                                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                    <span>{r.features.length} 条特征</span>
                                  </>
                                )}
                              </p>
                            </div>

                            <PolicyTypeBadge type={r.policyType} />
                          </div>

                          <div className="pt-2.5 border-t border-slate-100 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2 text-xs">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono tabular-nums">
                              <span className="font-sans text-[11px] text-slate-400">源</span>
                              <span
                                className={
                                  r.srcIp !== 'any'
                                    ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                    : 'text-slate-400 dark:text-slate-500'
                                }
                              >
                                {r.srcIp}
                              </span>
                              <ArrowRight className="w-3.5 h-3.5 text-slate-300 dark:text-slate-600 shrink-0" />
                              <span className="font-sans text-[11px] text-slate-400">目的</span>
                              <span
                                className={
                                  r.dstIp !== 'any'
                                    ? 'text-slate-900 dark:text-slate-100 font-medium'
                                    : 'text-slate-400 dark:text-slate-500'
                                }
                              >
                                {r.dstIp}:{r.dstPort}
                              </span>
                            </div>

                            <div className="inline-flex items-center gap-1.5 shrink-0">
                              <ProtocolBadge protocol={r.protocol} />
                              <ActionBadge action={r.action} />
                            </div>
                          </div>
                        </div>

                        <div className="px-4 py-2.5 border-t border-slate-100 dark:border-white/[0.07] flex items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2.5 min-w-0">
                            <button
                              type="button"
                              onClick={() => setInspectCustomRule(r)}
                              className="inline-flex items-center gap-1 font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
                            >
                              <span>详情与轨迹</span>
                              <ArrowRight className="w-3.5 h-3.5" />
                            </button>
                            <span className="text-slate-300 dark:text-slate-700">·</span>
                            <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums truncate">
                              更新 {r.updatedAt.slice(5)}
                            </span>
                          </div>

                          <div className="flex items-center gap-1.5 whitespace-nowrap shrink-0">
                            <button
                              type="button"
                              onClick={() => setDeleteCustomTarget(r)}
                              className="px-2 py-1 rounded-md text-slate-400 dark:text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
                            >
                              删除
                            </button>
                            <button
                              type="button"
                              onClick={() => openEditCustomModal(r)}
                              className="px-2.5 py-1 rounded-md border border-violet-400/80 dark:border-violet-500/50 text-violet-700 dark:text-violet-300 font-medium hover:bg-violet-600 hover:text-white hover:border-violet-600 transition-colors"
                            >
                              编辑规则
                            </button>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {/* 展示方式 3：分栏研判 */}
                {displayStyle === 'split' && (
                  <div className="flex-1 min-h-0 grid grid-cols-1 xl:grid-cols-[minmax(420px,500px)_minmax(0,1fr)] divide-y xl:divide-y-0 xl:divide-x divide-slate-200/80 dark:divide-white/[0.08]">
                    {/* 左侧策略队列 */}
                    <div className="flex flex-col min-h-0 min-w-0 bg-slate-50/35 dark:bg-white/[0.015]">
                      <div className="shrink-0 px-4 py-2.5 border-b border-slate-100 dark:border-white/[0.06] bg-white/70 dark:bg-white/[0.03] flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                        <span>本页 {paginatedCustomRules.length} 条</span>
                        <span className="hidden sm:inline truncate">点选查看详情与轨迹</span>
                      </div>

                      <div className="flex-1 min-h-0 divide-y divide-slate-100/90 dark:divide-white/[0.055] overflow-y-auto workspace-scroll">
                        {paginatedCustomRules.map((r) => {
                          const isActive = activeSplitCustomRule?.id === r.id;
                          return (
                            <div
                              key={r.id}
                              onClick={() => setSplitCustomId(r.id)}
                              className={`relative px-4 py-3.5 cursor-pointer transition-all space-y-2 ${
                                isActive
                                  ? 'bg-violet-50/90 dark:bg-violet-500/[0.12]'
                                  : 'hover:bg-white/80 dark:hover:bg-white/[0.035]'
                              }`}
                            >
                              <div className="flex items-start justify-between gap-2">
                                <div className="min-w-0 space-y-1.5">
                                  <h3
                                    className={`text-[13px] font-semibold leading-snug line-clamp-2 ${
                                      isActive
                                        ? 'text-violet-700 dark:text-violet-300'
                                        : 'text-slate-900 dark:text-white'
                                    }`}
                                  >
                                    {r.name}
                                  </h3>
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <span className="text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[10rem]">
                                      {r.source}
                                    </span>
                                    <ProtocolBadge protocol={r.protocol} />
                                    <ActionBadge action={r.action} />
                                  </div>
                                  <div className="font-mono text-[11.5px] tabular-nums text-slate-600 dark:text-slate-300 truncate">
                                    <span>{r.srcIp}</span>
                                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">→</span>
                                    <span>
                                      {r.dstIp}:{r.dstPort}
                                    </span>
                                  </div>
                                </div>
                                <PolicyTypeBadge type={r.policyType} />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>

                    {/* 右侧实时详情与轨迹 */}
                    {activeSplitCustomRule && (
                      <div className="min-h-0 min-w-0 xl:h-full overflow-y-auto workspace-scroll p-4 sm:p-5 lg:p-6 space-y-5 bg-gradient-to-b from-white via-white to-slate-50/40 dark:from-transparent dark:via-transparent dark:to-white/[0.015]">
                        <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200/80 dark:border-white/[0.08]">
                          <div className="space-y-1 min-w-0">
                            <h3 className="text-[16px] font-semibold text-slate-900 dark:text-white">
                              {activeSplitCustomRule.name}
                            </h3>
                            <p className="text-xs text-slate-500 dark:text-slate-400">
                              <span className="font-mono">{activeSplitCustomRule.id}</span>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              <span>{activeSplitCustomRule.source}</span>
                              {activeSplitCustomRule.linkedAlertId && (
                                <>
                                  <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                                  <span className="font-mono">
                                    关联告警 {activeSplitCustomRule.linkedAlertId}
                                  </span>
                                </>
                              )}
                            </p>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <AegisButton
                              variant="primary"
                              size="table"
                              onClick={() => openEditCustomModal(activeSplitCustomRule)}
                            >
                              编辑规则
                            </AegisButton>
                            <AegisButton
                              variant="danger"
                              size="table"
                              onClick={() => setDeleteCustomTarget(activeSplitCustomRule)}
                            >
                              删除规则
                            </AegisButton>
                          </div>
                        </div>

                        <div className="grid grid-cols-2 xl:grid-cols-4 gap-x-4 gap-y-3 pb-4 border-b border-slate-100 dark:border-white/[0.06]">
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">策略类型</div>
                            <PolicyTypeBadge type={activeSplitCustomRule.policyType} size="md" />
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">协议 / 动作</div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <ProtocolBadge protocol={activeSplitCustomRule.protocol} size="md" />
                              <ActionBadge action={activeSplitCustomRule.action} size="md" />
                            </div>
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">源 → 目标</div>
                            <p className="font-mono text-[12px] leading-6 text-slate-800 dark:text-slate-100 tabular-nums break-all">
                              {activeSplitCustomRule.srcIp} → {activeSplitCustomRule.dstIp}:
                              {activeSplitCustomRule.dstPort}
                            </p>
                          </div>
                          <div className="min-w-0 space-y-1.5">
                            <div className="h-4 text-[11px] leading-4 text-slate-400">更新时间</div>
                            <p className="font-mono text-[12px] leading-6 text-slate-700 dark:text-slate-200 tabular-nums">
                              {activeSplitCustomRule.updatedAt}
                            </p>
                          </div>
                        </div>

                        <div className="space-y-2">
                          <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                            匹配特征（{activeSplitCustomRule.features.length}）
                          </h4>
                          {activeSplitCustomRule.features.length === 0 ? (
                            <p className="text-xs text-slate-400 dark:text-slate-500">
                              未附加负载特征，仅按网络五元组与策略类型执行旁路阻断/隔离。
                            </p>
                          ) : (
                            <div className="space-y-1.5">
                              {activeSplitCustomRule.features.map((feat) => (
                                <div
                                  key={feat.id}
                                  className="flex items-center gap-2 rounded-xl bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-violet-200"
                                >
                                  <span className="text-violet-400 uppercase shrink-0">
                                    {feat.field}:
                                  </span>
                                  <span className="break-all">{feat.pattern}</span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>

                        <div className="space-y-2.5 pt-2 border-t border-slate-100 dark:border-white/[0.06]">
                          <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                            规则生成与变更轨迹
                          </h4>
                          <AegisTimeline variant="compact" items={splitCustomTimeline} />
                        </div>
                      </div>
                    )}
                  </div>
                )}

        {paginationBar}
      </div>
    );

    if (false) {
      return <div className="space-y-4">{innerContent}</div>;
    }
    return (
      <div className={`${surfaceClass} ${standalone ? '' : 'flex flex-col flex-1 min-h-0'}`.trim()}>
        {innerContent}
      </div>
    );
  };

  return (
    <div className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      {/* 极简页头：与资产列表等页面保持一致 */}
      <div className="flex shrink-0 flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            检测规则库
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            威胁检测规则、联动封禁/隔离策略与模拟流量验证闭环
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <AegisButton
            variant="ghost"
            size="table"
            leftIcon={
              kpiCollapsed ? (
                <ChevronDown className="w-3.5 h-3.5" />
              ) : (
                <ChevronUp className="w-3.5 h-3.5" />
              )
            }
            onClick={() => setKpiCollapsed((prev) => !prev)}
          >
            {kpiCollapsed ? '展开概览' : '收起概览'}
          </AegisButton>
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<History className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />}
            onClick={() => setAuditDrawerOpen(true)}
          >
            变更日志 · {ruleAudits.length}
          </AegisButton>
        </div>
      </div>

      {/* 顶部 4 指标概览：与资产列表等页面统一，默认收起为单行摘要条 */}
      {kpiCollapsed ? (
        <section
          aria-label="检测规则概览收起摘要"
          className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setActiveTab('rules');
                setActionFilter('all');
                setVerifyFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                activeTab === 'rules' && actionFilter === 'all' && verifyFilter === 'all'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Shield className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>威胁检测规则</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {rules.length}
              </strong>
              <span className="text-[11px] font-mono text-emerald-600 dark:text-emerald-400">
                (启用 {ruleStats.enabledCount})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setActiveTab('rules');
                setActionFilter((prev) => (prev === 'BLOCK' ? 'all' : 'BLOCK'));
                setVerifyFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                activeTab === 'rules' && actionFilter === 'BLOCK'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Ban className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>拒绝处置</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {ruleStats.blockCount}
              </strong>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                (命中 {ruleStats.totalTriggered})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setActiveTab('rules');
                setActionFilter('all');
                setVerifyFilter((prev) => (prev === 'need_verify' ? 'all' : 'need_verify'));
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                activeTab === 'rules' && verifyFilter === 'need_verify'
                  ? 'text-amber-600 dark:text-amber-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>待验证 / 异常</span>
              <strong
                className={`font-mono text-sm tabular-nums ${
                  ruleStats.needVerifyCount > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {ruleStats.needVerifyCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setActiveTab('custom');
                setCustomTypeFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                activeTab === 'custom'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Layers className="w-3.5 h-3.5 text-sky-500 shrink-0" />
              <span>自定义规则</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {customRules.length}
              </strong>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                (封禁 {customStats.banCount} · 隔离 {customStats.isolateCount})
              </span>
            </button>
          </div>

          <button
            type="button"
            onClick={() => setKpiCollapsed(false)}
            className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors shrink-0"
          >
            <span>展开指标卡</span>
            <ChevronDown className="w-3.5 h-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="检测规则全局统计概览"
          className="shrink-0 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActiveTab('rules');
              setActionFilter('all');
              setVerifyFilter('all');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActiveTab('rules');
                setActionFilter('all');
                setVerifyFilter('all');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              activeTab === 'rules' && actionFilter === 'all' && verifyFilter === 'all'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Shield className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>威胁检测规则</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">库内规则</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {rules.length}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              启用 {ruleStats.enabledCount} · 停用 {rules.length - ruleStats.enabledCount}
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActiveTab('rules');
              setActionFilter((prev) => (prev === 'BLOCK' ? 'all' : 'BLOCK'));
              setVerifyFilter('all');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActiveTab('rules');
                setActionFilter((prev) => (prev === 'BLOCK' ? 'all' : 'BLOCK'));
                setVerifyFilter('all');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-500/50 ${
              activeTab === 'rules' && actionFilter === 'BLOCK'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Ban className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>强制拒绝</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">处置动作</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-rose-600 dark:text-rose-400 tabular-nums leading-none">
                {ruleStats.blockCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              累计命中 {ruleStats.totalTriggered} 次
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActiveTab('rules');
              setActionFilter('all');
              setVerifyFilter((prev) => (prev === 'need_verify' ? 'all' : 'need_verify'));
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActiveTab('rules');
                setActionFilter('all');
                setVerifyFilter((prev) => (prev === 'need_verify' ? 'all' : 'need_verify'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500/50 ${
              activeTab === 'rules' && verifyFilter === 'need_verify'
                ? 'border-amber-300/90 dark:border-amber-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>待验证 / 异常</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">验证闭环</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong
                className={`font-mono text-2xl font-semibold tabular-nums leading-none ${
                  ruleStats.needVerifyCount > 0
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {ruleStats.needVerifyCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] text-slate-500 dark:text-slate-400">
              点击快速筛选待测项
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setActiveTab('custom');
              setCustomTypeFilter('all');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setActiveTab('custom');
                setCustomTypeFilter('all');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/50 ${
              activeTab === 'custom'
                ? 'border-sky-300/90 dark:border-sky-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Layers className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                <span>自定义防护规则</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">联动策略</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {customRules.length}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">条</span>
            </div>
            <div className="mt-2.5 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              封禁 {customStats.banCount} · 隔离 {customStats.isolateCount}
            </div>
          </div>
        </section>
      )}

      {/* 统一主工作区 */}
      <div className="min-h-0 flex-1 flex flex-col overflow-hidden rounded-[22px] border border-slate-200/85 dark:border-white/[0.09] bg-white/90 dark:bg-[#172136]/86 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_14px_36px_-18px_rgba(15,23,42,0.12)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_16px_40px_-18px_rgba(0,0,0,0.72)]">
        <div className="shrink-0 px-3.5 sm:px-4 py-3 border-b border-slate-200/75 dark:border-white/[0.07] bg-gradient-to-b from-slate-50/80 to-transparent dark:from-white/[0.03] dark:to-transparent flex flex-wrap items-center justify-between gap-3">
          <div
            role="tablist"
            aria-label="规则类别切换"
            className="inline-flex items-center p-1 rounded-[12px] bg-slate-200/65 dark:bg-white/[0.06] border border-slate-200/80 dark:border-white/[0.08]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'rules'}
              onClick={() => setActiveTab('rules')}
              className={`px-3 sm:px-3.5 py-1.5 rounded-[9px] text-[12px] font-semibold transition-all whitespace-nowrap shrink-0 ${
                activeTab === 'rules'
                  ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/15 dark:ring-violet-400/25'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              威胁检测规则 · <span className="font-mono tabular-nums">{rules.length}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'custom'}
              onClick={() => setActiveTab('custom')}
              className={`px-3 sm:px-3.5 py-1.5 rounded-[9px] text-[12px] font-semibold transition-all whitespace-nowrap shrink-0 ${
                activeTab === 'custom'
                  ? 'bg-white dark:bg-[#1E293B] text-slate-900 dark:text-white shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/15 dark:ring-violet-400/25'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              自定义规则 · <span className="font-mono tabular-nums">{customRules.length}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:gap-2.5">
            {activeTab === 'custom' && (
              <AegisButton
                variant="primary"
                size="table"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
                onClick={openCreateCustomModal}
              >
                新增自定义规则
              </AegisButton>
            )}
            {renderDisplayStyleSwitcher()}
          </div>
        </div>

        <div className="shrink-0 px-3.5 sm:px-4 py-3 border-b border-slate-200/70 dark:border-white/[0.06] bg-slate-50/40 dark:bg-white/[0.015]">
          {activeTab === 'rules' ? renderRulesFilterControls() : renderCustomFilterControls()}
        </div>

        {activeTab === 'rules' && renderRulesBatchBar(false)}

        {activeTab === 'rules' ? renderRulesMainBody(false) : renderCustomMainBody(false)}
      </div>

      {/* 全局变更日志抽屉（汇聚威胁检测规则 + 自定义规则，含已删除策略追溯） */}
      <AegisDrawer
        open={auditDrawerOpen}
        onClose={() => setAuditDrawerOpen(false)}
        size="xl"
        title="规则变更日志"
        subtitle={`共 ${ruleAudits.length} 条记录 · 涵盖威胁检测规则与自定义规则的生成、变更、停用及删除审计`}
      >
        <div className="space-y-5">
          <div className="rounded-2xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.03] p-3.5 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <AegisTabs
                variant="segmented"
                value={auditCategory}
                onChange={setAuditCategory}
                ariaLabel="审计记录分类"
                items={[
                  { id: 'all', label: '全部记录', count: ruleAudits.length },
                  {
                    id: 'generate',
                    label: '生成记录',
                    count: ruleAudits.filter((a) => a.category === 'generate').length,
                  },
                  {
                    id: 'change',
                    label: '变更/删除',
                    count: ruleAudits.filter((a) => a.category === 'change').length,
                  },
                ]}
              />
              <div className="w-36 shrink-0">
                <AegisSelect
                  variant="standard"
                  value={auditRuleKind}
                  onChange={(v) => setAuditRuleKind(v as 'all' | 'detection' | 'custom')}
                  options={[
                    { value: 'all', label: '全部规则类型' },
                    { value: 'detection', label: '威胁检测规则' },
                    { value: 'custom', label: '自定义规则' },
                  ]}
                />
              </div>
              <div className="w-full sm:flex-1 sm:min-w-[200px] sm:max-w-xs sm:ml-auto">
                <AegisInput
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  placeholder="搜索规则名、操作、操作人..."
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                />
              </div>
            </div>
            <div className="flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-400">
              <span>
                当前展示{' '}
                <strong className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                  {filteredAudits.length}
                </strong>{' '}
                条时间线事件
              </span>
              <span className="inline-flex items-center gap-3">
                <span className="inline-flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-violet-500" />
                  生成/启用
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-slate-400" />
                  编辑变更
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />
                  停用/删除
                </span>
              </span>
            </div>
          </div>

          {filteredAudits.length === 0 ? (
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的变更日志"
              description="请尝试调整规则类型、记录分类或关键词筛选条件。"
              actionLabel="清空筛选"
              onAction={() => {
                setAuditCategory('all');
                setAuditRuleKind('all');
                setAuditSearch('');
              }}
            />
          ) : (
            <AegisTimeline variant="audit" items={auditTimelineItems} />
          )}
        </div>
      </AegisDrawer>

      {/* 自定义规则详情 + 生成与变更轨迹抽屉 */}
      <AegisDrawer
        open={Boolean(liveInspectCustomRule)}
        onClose={() => setInspectCustomRule(null)}
        size="md"
        title={liveInspectCustomRule?.name || ''}
        subtitle={
          liveInspectCustomRule
            ? `${liveInspectCustomRule.id} · ${liveInspectCustomRule.source} · 更新于 ${liveInspectCustomRule.updatedAt}`
            : undefined
        }
        footer={
          liveInspectCustomRule && (
            <div className="flex items-center gap-2">
              <AegisButton
                variant="danger"
                onClick={() => {
                  const target = liveInspectCustomRule;
                  setInspectCustomRule(null);
                  setDeleteCustomTarget(target);
                }}
              >
                删除规则
              </AegisButton>
              <AegisButton
                variant="primary"
                onClick={() => {
                  const target = liveInspectCustomRule;
                  setInspectCustomRule(null);
                  openEditCustomModal(target);
                }}
              >
                编辑规则
              </AegisButton>
            </div>
          )
        }
      >
        {liveInspectCustomRule && (
          <div className="space-y-6 text-[13px]">
            <div className="grid grid-cols-3 gap-4 py-3 border-y border-slate-200/80 dark:border-white/[0.08] text-xs">
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">策略类型</div>
                <PolicyTypeBadge type={liveInspectCustomRule.policyType} size="md" />
              </div>
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">规则动作</div>
                <ActionBadge action={liveInspectCustomRule.action} size="md" />
              </div>
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">匹配协议</div>
                <ProtocolBadge protocol={liveInspectCustomRule.protocol} size="md" />
              </div>
            </div>

            <div className="space-y-2.5">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                网络五元组与来源信息
              </h3>
              <div className="grid grid-cols-2 gap-x-4 gap-y-3 py-3 border-y border-slate-200/80 dark:border-white/[0.08] text-xs">
                <div>
                  <span className="text-[11px] text-slate-400">源 IP</span>
                  <p className="mt-0.5 font-mono text-slate-800 dark:text-slate-100">
                    {liveInspectCustomRule.srcIp}
                  </p>
                </div>
                <div>
                  <span className="text-[11px] text-slate-400">目标 IP / 端口</span>
                  <p className="mt-0.5 font-mono text-slate-800 dark:text-slate-100">
                    {liveInspectCustomRule.dstIp}:{liveInspectCustomRule.dstPort}
                  </p>
                </div>
                <div>
                  <span className="text-[11px] text-slate-400">规则来源</span>
                  <p className="mt-0.5 text-slate-700 dark:text-slate-200">
                    {liveInspectCustomRule.source}
                    {liveInspectCustomRule.linkedAlertId
                      ? `（关联告警 ${liveInspectCustomRule.linkedAlertId}）`
                      : ''}
                  </p>
                </div>
                <div>
                  <span className="text-[11px] text-slate-400">创建时间</span>
                  <p className="mt-0.5 font-mono text-slate-700 dark:text-slate-200 tabular-nums">
                    {liveInspectCustomRule.createdAt}
                  </p>
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                匹配特征（{liveInspectCustomRule.features.length}）
              </h3>
              {liveInspectCustomRule.features.length === 0 ? (
                <p className="text-xs text-slate-400 dark:text-slate-500">
                  未附加负载特征，仅按网络五元组与策略类型执行旁路阻断/隔离。
                </p>
              ) : (
                <div className="space-y-1.5">
                  {liveInspectCustomRule.features.map((feat) => (
                    <div
                      key={feat.id}
                      className="flex items-center gap-2 rounded-xl bg-slate-950 px-3.5 py-2.5 font-mono text-xs text-violet-200"
                    >
                      <span className="text-violet-400 uppercase shrink-0">{feat.field}:</span>
                      <span className="break-all">{feat.pattern}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-2.5 pt-2 border-t border-slate-200/80 dark:border-white/[0.08]">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                规则生成与变更轨迹
              </h3>
              <AegisTimeline variant="compact" items={inspectCustomTimeline} />
            </div>
          </div>
        )}
      </AegisDrawer>

      {/* 规则详情 + WAF/IPS 人工配置指引 + 生命周期时间轴抽屉 */}
      <AegisDrawer
        open={Boolean(liveInspectRule)}
        onClose={() => setInspectRule(null)}
        size="md"
        title={liveInspectRule?.name || ''}
        subtitle={
          liveInspectRule
            ? `${liveInspectRule.id} · ${liveInspectRule.cve} · 生成于 ${liveInspectRule.createdAt}`
            : undefined
        }
        footer={
          liveInspectRule && (
            <div className="flex items-center gap-2">
              <AegisButton
                variant="default"
                onClick={() => {
                  const target = liveInspectRule;
                  setInspectRule(null);
                  openEditDetectionModal(target);
                }}
              >
                编辑规则
              </AegisButton>
              <AegisButton
                variant="default"
                onClick={() => {
                  setSelectedRuleIds([liveInspectRule.id]);
                  setBatchTargetAction(liveInspectRule.action);
                  setBatchActionOpen(true);
                }}
              >
                修改规则动作
              </AegisButton>
              <AegisButton
                variant="primary"
                loading={verifyingIds.includes(liveInspectRule.id)}
                leftIcon={<Play className="w-3.5 h-3.5" />}
                onClick={() => handleRunVerify([liveInspectRule.id])}
              >
                模拟流量验证
              </AegisButton>
            </div>
          )
        }
      >
        {liveInspectRule && (
          <div className="space-y-6 text-[13px]">
            <div className="grid grid-cols-3 gap-x-4 gap-y-3 py-3 border-y border-slate-200/80 dark:border-white/[0.08]">
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">处置动作</div>
                <ActionBadge action={liveInspectRule.action} size="md" />
              </div>
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">运行状态</div>
                <StatusIndicator
                  enabled={liveInspectRule.status === 'enabled'}
                  size="md"
                />
              </div>
              <div className="min-w-0 space-y-1.5">
                <div className="h-4 text-[11px] leading-4 text-slate-400">验证结果</div>
                <VerifyIndicator status={liveInspectRule.verifyStatus} size="md" />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-x-4 gap-y-3 pb-4 border-b border-slate-200/80 dark:border-white/[0.08] text-xs">
              <div className="col-span-2">
                <span className="text-[11px] text-slate-400">关联漏洞</span>
                <p className="mt-0.5 text-slate-800 dark:text-slate-100 font-medium">
                  <span className="font-mono text-violet-600 dark:text-violet-400 mr-1.5">
                    {liveInspectRule.cve}
                  </span>
                  {liveInspectRule.vulnName}
                </p>
              </div>
              <div>
                <span className="text-[11px] text-slate-400">源 IP</span>
                <p className="mt-0.5 font-mono text-slate-800 dark:text-slate-100">
                  {liveInspectRule.srcIp}
                </p>
              </div>
              <div>
                <span className="text-[11px] text-slate-400">目标 IP / 端口</span>
                <p className="mt-0.5 font-mono text-slate-800 dark:text-slate-100">
                  {liveInspectRule.dstIp}:{liveInspectRule.dstPort}
                </p>
              </div>
              <div>
                <span className="text-[11px] text-slate-400">生成时间</span>
                <p className="mt-0.5 font-mono text-slate-700 dark:text-slate-200 tabular-nums">
                  {liveInspectRule.createdAt}
                </p>
              </div>
              <div>
                <span className="text-[11px] text-slate-400">更新时间</span>
                <p className="mt-0.5 font-mono text-slate-700 dark:text-slate-200 tabular-nums">
                  {liveInspectRule.updatedAt}
                </p>
              </div>
            </div>

            {/* 规则特征 */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700 dark:text-slate-200 flex items-center gap-1.5">
                  <FileCode2 className="w-3.5 h-3.5 text-violet-500" />
                  规则特征内容
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy('rule', liveInspectRule.ruleContent)}
                  className="inline-flex items-center gap-1 text-xs text-violet-600 dark:text-violet-400 hover:underline font-medium"
                >
                  {copiedKey === 'rule' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey === 'rule' ? '已复制' : '复制特征'}</span>
                </button>
              </div>
              <pre className="p-3.5 rounded-xl bg-slate-950 text-violet-200 font-mono text-xs overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                {liveInspectRule.ruleContent}
              </pre>
            </div>

            {/* WAF/IPS 人工配置指引 */}
            <div className="space-y-3 pt-2 border-t border-slate-200/80 dark:border-white/[0.08]">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                WAF / IPS 人工配置指引（{liveInspectRule.wafIpsGuide.deviceType}）
              </h3>
              <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50/80 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/25 rounded-xl px-3.5 py-2.5 leading-relaxed">
                说明：本系统仅提供规则内容及人工配置指引，不自动向 WAF/IPS 设备下发、修改或撤回规则。请在设备端配置完成后点击「模拟流量验证」。
              </p>
              <ol className="space-y-2 text-xs text-slate-600 dark:text-slate-300 list-decimal pl-4 leading-relaxed">
                {liveInspectRule.wafIpsGuide.steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    参考设备 CLI / 策略片段
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy('cli', liveInspectRule.wafIpsGuide.cliSnippet)}
                    className="inline-flex items-center gap-1 text-xs text-violet-600 dark:text-violet-400 hover:underline font-medium"
                  >
                    {copiedKey === 'cli' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'cli' ? '已复制' : '复制指引命令'}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-xl bg-slate-100 dark:bg-slate-800/80 border border-slate-200 dark:border-white/[0.08] font-mono text-xs text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap">
                  {liveInspectRule.wafIpsGuide.cliSnippet}
                </pre>
              </div>
            </div>

            {/* 规则生命周期时间轴 */}
            <div className="space-y-2.5 pt-2 border-t border-slate-200/80 dark:border-white/[0.08]">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                规则生成与变更轨迹
              </h3>
              <AegisTimeline variant="compact" items={inspectRuleTimeline} />
            </div>
          </div>
        )}
      </AegisDrawer>

      {/* 编辑威胁检测规则弹窗（策略名称、关联漏洞编号与名称不可修改，其余字段均可编辑） */}
      <AegisModal
        open={Boolean(editingRule)}
        onClose={() => setEditingRule(null)}
        size="wide"
        title="编辑威胁检测规则"
        subtitle={editingRule ? `${editingRule.id} · 生成于 ${editingRule.createdAt}` : undefined}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditingRule(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              disabled={
                !erSrcIp.trim() ||
                !erDstIp.trim() ||
                !erDstPort.trim() ||
                !erRuleContent.trim()
              }
              onClick={handleSaveDetectionRule}
            >
              保存修改
            </AegisButton>
          </>
        }
      >
        {editingRule && (
          <div className="space-y-3.5">
            <AegisInput
              label="策略名称"
              required
              disabled
              clearable={false}
              helperText="威胁检测规则名称由规则库固定，不可修改"
              value={editingRule.name}
              onChange={() => {}}
            />

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <AegisInput
                label="漏洞编号（CVE）"
                required
                disabled
                clearable={false}
                helperText="关联漏洞编号由规则库固定，不可修改"
                value={editingRule.cve}
                onChange={() => {}}
              />
              <div className="sm:col-span-2">
                <AegisInput
                  label="关联漏洞名称"
                  required
                  disabled
                  clearable={false}
                  helperText="关联漏洞名称由规则库固定，不可修改"
                  value={editingRule.vulnName}
                  onChange={() => {}}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <AegisInput
                label="源 IP"
                required
                placeholder="例如：any 或 185.220.101.44"
                value={erSrcIp}
                onChange={(e) => setErSrcIp(e.target.value)}
              />
              <AegisInput
                label="目标 IP"
                required
                placeholder="例如：10.10.2.15（单个目标 IP）"
                value={erDstIp}
                onChange={(e) => setErDstIp(e.target.value)}
              />
              <AegisInput
                label="目标端口"
                required
                placeholder="例如：443（单个端口）"
                value={erDstPort}
                onChange={(e) => setErDstPort(e.target.value)}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  处置动作 <span className="text-rose-500">*</span>
                </label>
                <AegisSelect
                  variant="standard"
                  value={erAction}
                  onChange={(v) => setErAction(v as RuleAction)}
                  options={[
                    { value: 'BLOCK', label: '拒绝' },
                    { value: 'ALERT', label: '告警' },
                    { value: 'PASS', label: '允许' },
                  ]}
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  运行状态 <span className="text-rose-500">*</span>
                </label>
                <AegisSelect
                  variant="standard"
                  value={erStatus}
                  onChange={(v) => setErStatus(v as 'enabled' | 'disabled')}
                  options={[
                    { value: 'enabled', label: '启用中' },
                    { value: 'disabled', label: '已停用' },
                  ]}
                />
              </div>
            </div>

            <AegisTextarea
              label="规则特征内容"
              required
              rows={3}
              className="font-mono text-xs"
              placeholder="请输入规则检测特征表达式..."
              value={erRuleContent}
              onChange={(e) => setErRuleContent(e.target.value)}
            />

            <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50/80 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/25 rounded-xl px-3.5 py-2">
              若修改了处置动作、IP/端口范围或特征内容，验证状态将自动重置为「未验证」，请在设备端同步配置后重新发起模拟验证。
            </p>
          </div>
        )}
      </AegisModal>

      {/* 批量/单条变更规则动作弹窗 */}
      <AegisModal
        open={batchActionOpen}
        onClose={() => setBatchActionOpen(false)}
        size="standard"
        title="修改规则动作（覆盖更新原规则）"
        subtitle={`将更新已选的 ${selectedRuleIds.length} 条检测规则`}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setBatchActionOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                batchUpdateRuleAction(selectedRuleIds, batchTargetAction);
                setBatchActionOpen(false);
                setSelectedRuleIds([]);
              }}
            >
              确认覆盖更新
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisRadioGroup
            label="选择新的规则动作"
            value={batchTargetAction}
            onChange={(val) => setBatchTargetAction(val as RuleAction)}
            options={[
              { value: 'ALERT', label: '告警', description: '匹配后仅产生告警，不主动阻断流量' },
              { value: 'BLOCK', label: '拒绝', description: '匹配后直接拒绝并拦截恶意请求' },
              { value: 'PASS', label: '允许', description: '匹配后放行流量（适用于观察/白名单放行）' },
            ]}
          />
          <p className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50/80 dark:bg-amber-500/10 border border-amber-200/80 dark:border-amber-500/25 rounded-xl px-3.5 py-2.5">
            变更后将覆盖原规则且验证状态自动重置为「未验证」，请按配置指引在 WAF/IPS 同步修改后重新发起模拟验证。
          </p>
        </div>
      </AegisModal>

      {/* 停用规则确认弹窗 */}
      <AegisModal
        open={Boolean(stopConfirmRule)}
        onClose={() => setStopConfirmRule(null)}
        variant="danger"
        size="standard"
        title="确认停用威胁检测规则？"
        subtitle={stopConfirmRule?.name}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setStopConfirmRule(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="danger"
              onClick={() => {
                if (stopConfirmRule) toggleRuleStatus(stopConfirmRule.id);
                setStopConfirmRule(null);
              }}
            >
              确认停用
            </AegisButton>
          </>
        }
      >
        <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
          停用后系统内部将不再使用该规则处理告警。请注意：系统不自动向 WAF/IPS 设备下发撤回指令，请手动前往对应设备删除或禁用该规则。
        </p>
      </AegisModal>

      {/* 新增 / 编辑自定义规则弹窗 */}
      <AegisModal
        open={customModalOpen}
        onClose={() => setCustomModalOpen(false)}
        size="standard"
        title={editingCustomRule ? '编辑规则' : '新增自定义规则'}
        subtitle={editingCustomRule ? `${editingCustomRule.id} · ${editingCustomRule.source}` : undefined}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setCustomModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              disabled={!crName.trim() || !crSrcIp.trim() || !crDstIp.trim() || !crDstPort.trim()}
              onClick={handleSaveCustomRule}
            >
              确认
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3.5">
          <AegisInput
            label="名称"
            required
            placeholder="例如：水平扫描行为 或 自定义阻断规则名称"
            value={crName}
            onChange={(e) => setCrName(e.target.value)}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                动作 <span className="text-rose-500">*</span>
              </label>
              <AegisSelect
                variant="standard"
                value={crAction}
                onChange={(v) => setCrAction(v as RuleAction)}
                options={[
                  { value: 'BLOCK', label: '拒绝' },
                  { value: 'ALERT', label: '告警' },
                  { value: 'PASS', label: '允许' },
                ]}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                协议 <span className="text-rose-500">*</span>
              </label>
              <AegisSelect
                variant="standard"
                value={crProtocol}
                onChange={(v) => setCrProtocol(v as CustomRuleProtocol)}
                options={[
                  { value: 'tcp', label: 'tcp' },
                  { value: 'udp', label: 'udp' },
                  { value: 'http', label: 'http' },
                  { value: 'icmp', label: 'icmp' },
                  { value: 'any', label: 'any' },
                ]}
              />
            </div>
          </div>

          <AegisInput
            label="源地址"
            required
            disabled={Boolean(editingCustomRule) && crPolicyType === 'ban_src_ip'}
            clearable={!(Boolean(editingCustomRule) && crPolicyType === 'ban_src_ip')}
            helperText={
              Boolean(editingCustomRule) && crPolicyType === 'ban_src_ip'
                ? '「封禁源IP」策略已锁定源地址不可修改，如需调整封禁对象请删除后重新生成'
                : undefined
            }
            placeholder="例如：10.10.10.50 或 any"
            value={crSrcIp}
            onChange={(e) => setCrSrcIp(e.target.value)}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <AegisInput
              label="目标地址"
              required
              disabled={Boolean(editingCustomRule) && crPolicyType === 'isolate_dst_host'}
              clearable={!(Boolean(editingCustomRule) && crPolicyType === 'isolate_dst_host')}
              helperText={
                Boolean(editingCustomRule) && crPolicyType === 'isolate_dst_host'
                  ? '「隔离受害主机」策略已锁定目标地址不可修改，如需调整隔离对象请删除后重新生成'
                  : undefined
              }
              placeholder="例如：10.254.239.50 或 any"
              value={crDstIp}
              onChange={(e) => setCrDstIp(e.target.value)}
            />
            <AegisInput
              label="目标端口"
              required
              placeholder="例如：443 或 any"
              value={crDstPort}
              onChange={(e) => setCrDstPort(e.target.value)}
            />
          </div>

          <div className="pt-1 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">特征</span>
              <button
                type="button"
                onClick={() =>
                  setCrFeatures((prev) => [
                    ...prev,
                    { id: `ft-${Date.now()}`, field: 'payload', pattern: '' },
                  ])
                }
                className="text-xs font-medium text-violet-600 dark:text-violet-400 hover:underline"
              >
                增加特征
              </button>
            </div>

            {crFeatures.length === 0 ? (
              <p className="text-xs text-slate-400 dark:text-slate-500 py-1">
                点击右上角「增加特征」添加匹配特征
              </p>
            ) : (
              <div className="space-y-2">
                {crFeatures.map((feat, idx) => (
                  <div key={feat.id} className="flex items-center gap-2">
                    <div className="w-28 shrink-0">
                      <AegisSelect
                        variant="standard"
                        value={feat.field}
                        onChange={(v) =>
                          setCrFeatures((prev) =>
                            prev.map((item, i) =>
                              i === idx
                                ? { ...item, field: v as CustomRuleFeature['field'] }
                                : item
                            )
                          )
                        }
                        options={[
                          { value: 'payload', label: 'payload' },
                          { value: 'content', label: 'content' },
                          { value: 'uri', label: 'uri' },
                          { value: 'header', label: 'header' },
                        ]}
                      />
                    </div>
                    <div className="flex-1 min-w-0">
                      <AegisInput
                        placeholder="输入特征匹配字符串..."
                        value={feat.pattern}
                        onChange={(e) =>
                          setCrFeatures((prev) =>
                            prev.map((item, i) =>
                              i === idx ? { ...item, pattern: e.target.value } : item
                            )
                          )
                        }
                      />
                    </div>
                    <button
                      type="button"
                      aria-label="删除特征"
                      onClick={() =>
                        setCrFeatures((prev) => prev.filter((_, i) => i !== idx))
                      }
                      className="p-2 text-slate-400 hover:text-rose-500 transition-colors shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </AegisModal>

      {/* 删除自定义规则确认弹窗 */}
      <AegisModal
        open={Boolean(deleteCustomTarget)}
        onClose={() => setDeleteCustomTarget(null)}
        variant="danger"
        size="standard"
        title="确认删除该自定义规则？"
        subtitle={
          deleteCustomTarget
            ? `${deleteCustomTarget.name}（${CUSTOM_POLICY_TYPE_META[deleteCustomTarget.policyType].label}）`
            : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setDeleteCustomTarget(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="danger"
              onClick={() => {
                if (deleteCustomTarget) {
                  deleteCustomRule(deleteCustomTarget.id);
                }
                setDeleteCustomTarget(null);
              }}
            >
              确认删除
            </AegisButton>
          </>
        }
      >
        <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
          {deleteCustomTarget?.policyType === 'ban_src_ip'
            ? `删除后将立即解除对源 IP ${deleteCustomTarget.srcIp} 的旁路封禁策略，并同步更新关联告警状态。`
            : deleteCustomTarget?.policyType === 'isolate_dst_host'
            ? `删除后将立即解除对目标主机 ${deleteCustomTarget.dstIp} 的旁路隔离策略，并同步更新关联告警状态。`
            : '删除后该自定义匹配规则将从 NDR 引擎下线并停止生效。'}
        </p>
      </AegisModal>
    </div>
  );
}
