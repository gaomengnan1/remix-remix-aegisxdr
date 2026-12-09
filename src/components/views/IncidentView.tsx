import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardList,
  Copy,
  Eye,
  EyeOff,
  ExternalLink,
  Flame,
  History,
  KeyRound,
  Mail,
  Network,
  Plus,
  Radar,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react';
import {
  PageHeader,
  VULN_LEVEL_META,
  VulnLevelText,
} from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisCheckbox,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisTabs,
  AegisTextarea,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  computeTicketProgress,
  IncidentActivityCategory,
  IncidentPortRisk,
  IncidentRiskItem,
  IncidentScope,
  IncidentSourceModule,
  IncidentStatus,
  IncidentTicket,
  IncidentVulnRisk,
  IncidentWeakPwdRisk,
  useIncident,
} from '../../context/IncidentContext';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';

interface IncidentViewProps {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

const STATUS_META: Record<
  IncidentStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  pending: {
    label: '待处理',
    dotClass: 'bg-amber-500',
    textClass: 'text-amber-700 dark:text-amber-300',
  },
  'in-progress': {
    label: '处置中',
    dotClass: 'bg-violet-500',
    textClass: 'text-violet-700 dark:text-violet-300',
  },
  notified: {
    label: '已通知待修',
    dotClass: 'bg-sky-500',
    textClass: 'text-sky-700 dark:text-sky-300',
  },
  completed: {
    label: '已完成',
    dotClass: 'bg-emerald-500',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
};

const SCOPE_META: Record<IncidentScope, string> = {
  'ip-comprehensive': '整机综合（两高一弱）',
  'single-vuln': '单漏洞专项',
  'exposure-risk': '暴露面专项',
};

const ACTIVITY_META: Record<
  IncidentActivityCategory,
  { label: string; dotClass: string; textClass: string }
> = {
  created: {
    label: '建单同步',
    dotClass: 'bg-slate-400 dark:bg-slate-500',
    textClass: 'text-slate-700 dark:text-slate-200',
  },
  rule: {
    label: '下发规则',
    dotClass: 'bg-rose-500',
    textClass: 'text-rose-700 dark:text-rose-300',
  },
  converge: {
    label: '端口收敛',
    dotClass: 'bg-violet-500',
    textClass: 'text-violet-700 dark:text-violet-300',
  },
  verify: {
    label: '复测验证',
    dotClass: 'bg-sky-500',
    textClass: 'text-sky-700 dark:text-sky-300',
  },
  notify: {
    label: '整改催办',
    dotClass: 'bg-amber-500',
    textClass: 'text-amber-700 dark:text-amber-300',
  },
  note: {
    label: '协同备注',
    dotClass: 'bg-indigo-500',
    textClass: 'text-indigo-700 dark:text-indigo-300',
  },
  complete: {
    label: '归档闭环',
    dotClass: 'bg-emerald-500',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
};

const PRESET_IP_TEMPLATES: {
  ip: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  summary: string;
}[] = [
  {
    ip: '10.24.65.83',
    hostname: 'app-gateway-prod-04',
    businessUnit: '互联网业务域 / API 网关',
    owner: '刘洋',
    summary: '存在 Fastjson 反序列化关键漏洞、:9001/:8080 暴露端口与管理后台弱口令。',
  },
  {
    ip: '10.30.18.142',
    hostname: 'k8s-worker-edge-09',
    businessUnit: '容器云平台 / 边缘调度节点',
    owner: '周琳',
    summary: '存在 Kubelet 未授权访问、:10250/:2375 端口暴露及节点 SSH 弱口令。',
  },
];

export function IncidentView({ onNavigate }: IncidentViewProps = {}) {
  const {
    tickets,
    selectedTicketId,
    setSelectedTicketId,
    createOrUpdateIpIncident,
    deployVulnRule,
    verifyRiskItem,
    convergePortItem,
    probePortLiveness,
    notifyWeakPwdItem,
    batchUpdateRisks,
    sendTicketNotification,
    addTicketActivityNote,
    completeTicket,
    reopenTicket,
  } = useIncident();

  // Toast
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);
  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      {
        id,
        variant: description ? 'aurora-pill-detail' : 'aurora-pill',
        tone,
        title,
        description,
      },
    ]);
  };

  // List view filters
  const [searchQuery, setSearchQuery] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'all' | IncidentScope>('all');
  const [sourceFilter, setSourceFilter] = useState<'all' | IncidentSourceModule>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [listPage, setListPage] = useState(1);
  const [listPageSize, setListPageSize] = useState(10);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  // Detail workbench state
  const [dimensionTab, setDimensionTab] = useState<
    'all' | 'vuln' | 'port' | 'weak-password' | 'closed'
  >('all');
  const [detailSearch, setDetailSearch] = useState('');
  const [detailOnlyOpen, setDetailOnlyOpen] = useState(false);
  const [selectedRiskIds, setSelectedRiskIds] = useState<string[]>([]);
  const [revealedWeakIds, setRevealedWeakIds] = useState<Record<string, boolean>>({});
  const [noteInput, setNoteInput] = useState('');
  const [ruleDropdownId, setRuleDropdownId] = useState<string | null>(null);

  // Modals
  const [verifyModal, setVerifyModal] = useState<{
    ticketId: string;
    item: IncidentRiskItem;
  } | null>(null);
  const [convergeModal, setConvergeModal] = useState<{
    ticketId: string;
    portItem: IncidentPortRisk;
    mode: string;
  } | null>(null);
  const [detailItemModal, setDetailItemModal] = useState<IncidentRiskItem | null>(null);
  const [notifyModalOpen, setNotifyModalOpen] = useState(false);
  const [notifyChannel, setNotifyChannel] = useState('企业微信 + 邮件');
  const [notifyRecipient, setNotifyRecipient] = useState('');
  const [notifySla, setNotifySla] = useState('2026-12-06 18:00:00');
  const [notifyNote, setNotifyNote] = useState('');
  const [completeModalOpen, setCompleteModalOpen] = useState(false);
  const [closingSummary, setClosingSummary] = useState('');
  const [autoCloseRemaining, setAutoCloseRemaining] = useState(true);

  // New whole-IP ticket modal
  const [createIpModalOpen, setCreateIpModalOpen] = useState(false);
  const [newIpValue, setNewIpValue] = useState(PRESET_IP_TEMPLATES[0].ip);
  const [newIpHostname, setNewIpHostname] = useState(PRESET_IP_TEMPLATES[0].hostname);
  const [newIpOwner, setNewIpOwner] = useState(PRESET_IP_TEMPLATES[0].owner);
  const [newIpUnit, setNewIpUnit] = useState(PRESET_IP_TEMPLATES[0].businessUnit);

  const selectedTicket = useMemo(
    () => tickets.find((t) => t.id === selectedTicketId) ?? null,
    [tickets, selectedTicketId]
  );

  // KPI metrics
  const kpi = useMemo(() => {
    const pendingCount = tickets.filter((t) => t.status === 'pending').length;
    const inProgressCount = tickets.filter((t) => t.status === 'in-progress').length;
    const notifiedCount = tickets.filter((t) => t.status === 'notified').length;
    const activeCount = inProgressCount + notifiedCount;
    const completedCount = tickets.filter((t) => t.status === 'completed').length;
    const ipComprehensiveCount = tickets.filter(
      (t) => t.ticketScope === 'ip-comprehensive'
    ).length;
    const singleVulnCount = tickets.filter((t) => t.ticketScope === 'single-vuln').length;
    const exposureCount = tickets.filter((t) => t.ticketScope === 'exposure-risk').length;

    let totalItems = 0;
    let closedItems = 0;
    let vulnOpen = 0;
    let portOpen = 0;
    let weakOpen = 0;
    tickets.forEach((t) => {
      const p = computeTicketProgress(t);
      totalItems += p.totalCount;
      closedItems += p.closedCount;
      vulnOpen += p.vulnOpen;
      portOpen += p.portOpen;
      weakOpen += p.weakOpen;
    });
    const openItems = totalItems - closedItems;
    const closureRate = totalItems > 0 ? Math.round((closedItems / totalItems) * 100) : 0;

    return {
      pendingCount,
      inProgressCount,
      notifiedCount,
      activeCount,
      completedCount,
      ipComprehensiveCount,
      singleVulnCount,
      exposureCount,
      openItems,
      closureRate,
      totalItems,
      closedItems,
      vulnOpen,
      portOpen,
      weakOpen,
      totalTickets: tickets.length,
    };
  }, [tickets]);

  // Filtered tickets
  const filteredTickets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return tickets.filter((t) => {
      if (scopeFilter !== 'all' && t.ticketScope !== scopeFilter) return false;
      if (sourceFilter !== 'all' && t.sourceModule !== sourceFilter) return false;
      if (statusFilter !== 'all' && t.status !== statusFilter) return false;
      if (!q) return true;
      return (
        t.assetIp.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        t.hostname.toLowerCase().includes(q) ||
        t.owner.toLowerCase().includes(q) ||
        t.riskItems.some((r) =>
          r.dimension === 'vuln'
            ? r.cve.toLowerCase().includes(q) || r.title.toLowerCase().includes(q)
            : r.dimension === 'port'
            ? String(r.port).includes(q) || r.protocol.toLowerCase().includes(q)
            : r.account.toLowerCase().includes(q)
        )
      );
    });
  }, [tickets, searchQuery, scopeFilter, sourceFilter, statusFilter]);

  const listTotalPages = Math.max(1, Math.ceil(filteredTickets.length / listPageSize));
  const safeListPage = Math.min(listPage, listTotalPages);
  const pagedTickets = useMemo(() => {
    const start = (safeListPage - 1) * listPageSize;
    return filteredTickets.slice(start, start + listPageSize);
  }, [filteredTickets, safeListPage, listPageSize]);

  // Detail workbench computed items
  const ticketProgress = useMemo(
    () => (selectedTicket ? computeTicketProgress(selectedTicket) : null),
    [selectedTicket]
  );

  const visibleRiskItems = useMemo(() => {
    if (!selectedTicket) return [];
    const q = detailSearch.trim().toLowerCase();
    return selectedTicket.riskItems.filter((item) => {
      const isClosed = item.status === 'resolved' || item.status === 'converged';
      if (dimensionTab === 'closed') {
        if (!isClosed) return false;
      } else if (dimensionTab !== 'all' && item.dimension !== dimensionTab) {
        return false;
      }
      if (detailOnlyOpen && isClosed) return false;
      if (!q) return true;
      if (item.dimension === 'vuln') {
        return (
          item.cve.toLowerCase().includes(q) ||
          item.title.toLowerCase().includes(q) ||
          item.component.toLowerCase().includes(q)
        );
      }
      if (item.dimension === 'port') {
        return (
          String(item.port).includes(q) ||
          item.protocol.toLowerCase().includes(q) ||
          item.service.toLowerCase().includes(q)
        );
      }
      return (
        item.account.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.protocol.toLowerCase().includes(q)
      );
    });
  }, [selectedTicket, dimensionTab, detailSearch, detailOnlyOpen]);

  const handleCopyIp = (ip: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ip).catch(() => {});
    }
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp(null), 1400);
  };

  const handleOpenTicket = (ticket: IncidentTicket) => {
    setSelectedTicketId(ticket.id);
    setDimensionTab('all');
    setDetailSearch('');
    setDetailOnlyOpen(false);
    setSelectedRiskIds([]);
    setRuleDropdownId(null);
  };

  const handleToggleSelectRisk = (id: string) => {
    setSelectedRiskIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleToggleAllVisibleRisks = () => {
    const visibleIds = visibleRiskItems.map((i) => i.id);
    const allSelected =
      visibleIds.length > 0 && visibleIds.every((id) => selectedRiskIds.includes(id));
    if (allSelected) {
      setSelectedRiskIds((prev) => prev.filter((id) => !visibleIds.includes(id)));
    } else {
      setSelectedRiskIds((prev) => Array.from(new Set([...prev, ...visibleIds])));
    }
  };

  const handleSubmitNote = () => {
    if (!selectedTicket || !noteInput.trim()) return;
    addTicketActivityNote(selectedTicket.id, noteInput);
    setNoteInput('');
    pushToast('success', '已记录处置进展', '操作记录已同步写入活动时间线与运营日志。');
  };

  const handleCreateCustomIpTicket = () => {
    const ip = newIpValue.trim();
    if (!ip) {
      pushToast('warning', '请输入有效的资产 IP');
      return;
    }
    const result = createOrUpdateIpIncident({
      assetIp: ip,
      hostname: newIpHostname.trim() || `host-${ip.replace(/\./g, '-')}`,
      businessUnit: newIpUnit.trim() || '生产业务域 / 未分类节点',
      owner: newIpOwner.trim() || '陈明哲',
      sourceModule: '主动协同',
      vulns: [
        {
          id: `custom-v1-${Date.now()}`,
          cve: 'CVE-2024-23897',
          title: '核心应用组件远程代码执行高危漏洞',
          severity: 'key-vuln',
          cvss: 9.8,
          hasExp: true,
          component: 'Gateway / Middleware',
          linkedPort: 8080,
          description: `针对 ${ip} 拉取的全量漏洞基线命中关键远程代码执行风险。`,
          remediation: '下发边界阻断规则并在维护窗口完成组件补丁升级。',
          ruleAction: 'none',
          status: 'open',
        },
        {
          id: `custom-v2-${Date.now()}`,
          cve: 'CVE-2023-44487',
          title: 'HTTP/2 Rapid Reset 拒绝服务漏洞',
          severity: 'high',
          cvss: 7.5,
          component: 'Nginx / HTTP2',
          linkedPort: 8080,
          description: '恶意构造连续 RST_STREAM 帧可导致服务线程资源耗尽。',
          remediation: '升级网关版本并配置单连接并发流限速。',
          ruleAction: 'none',
          status: 'open',
        },
      ],
      ports: [
        {
          id: `custom-p1-${Date.now()}`,
          port: 8080,
          protocol: 'TCP / HTTP',
          service: 'Admin Gateway',
          portType: '高危端口',
          exposureLabel: '公网映射',
          liveness: 'alive',
          linkedVulnCves: ['CVE-2024-23897', 'CVE-2023-44487'],
          reason: '管理与业务接口复用端口暴露边界域，关联 2 项未修复漏洞。',
          remediation: '通过微隔离收敛仅放行堡垒机及核心网关白名单。',
          status: 'open',
        },
      ],
      weakPasswords: [
        {
          id: `custom-w1-${Date.now()}`,
          title: '控制台管理员账号弱口令风险',
          account: 'admin',
          protocol: 'HTTP / 8080',
          maskedSecret: 'ad•••••88',
          rawSecret: 'admin@88',
          remediation: '立即强制轮换高强度口令并开启登录失败锁定。',
          notified: false,
          status: 'open',
        },
      ],
    });
    setCreateIpModalOpen(false);
    setSelectedTicketId(result.ticket.id);
    pushToast(
      'success',
      result.isNew ? `已生成整机工单 ${result.ticket.id}` : `已同步整机工单 ${result.ticket.id}`,
      `已汇总 ${ip} 下漏洞、高危端口与弱口令风险并进入处置工作台。`
    );
  };

  // =========================================================================
  // RENDER: DETAIL WORKBENCH
  // =========================================================================
  if (selectedTicket && ticketProgress) {
    const statusMeta = STATUS_META[selectedTicket.status];
    const selectedItems = selectedTicket.riskItems.filter((i) =>
      selectedRiskIds.includes(i.id)
    );
    const selectedOpenVulns = selectedItems.filter(
      (i) => i.dimension === 'vuln' && i.status !== 'resolved' && i.status !== 'converged'
    );
    const selectedOpenPorts = selectedItems.filter(
      (i) => i.dimension === 'port' && i.status === 'open'
    );
    const selectedOpenAny = selectedItems.filter(
      (i) => i.status !== 'resolved' && i.status !== 'converged'
    );

    const renderRiskStatusLabel = (item: IncidentRiskItem) => {
      if (item.dimension === 'vuln') {
        if (item.status === 'resolved') {
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>已修复</span>
            </span>
          );
        }
        if (item.status === 'converged') {
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
              <ShieldBan className="w-3.5 h-3.5 shrink-0" />
              <span>暴露面已收敛</span>
            </span>
          );
        }
        if (item.ruleAction === 'block') {
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-700 dark:text-violet-300">
              <span className="w-1.5 h-1.5 rounded-full bg-violet-500 shrink-0" />
              <span>已下发阻断（待复测）</span>
            </span>
          );
        }
        if (item.ruleAction === 'alert') {
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-500 shrink-0" />
              <span>已下发告警</span>
            </span>
          );
        }
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-600 dark:text-rose-400">
            <span className="w-1.5 h-1.5 rounded-full bg-rose-500 shrink-0" />
            <span>未修复</span>
          </span>
        );
      }

      if (item.dimension === 'port') {
        if (item.status === 'converged' || item.status === 'resolved') {
          return (
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>{item.status === 'converged' ? '已收敛' : '已关闭'}</span>
            </span>
          );
        }
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-500 shrink-0" />
            <span>未收敛</span>
          </span>
        );
      }

      if (item.status === 'resolved') {
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            <span>已改密关闭</span>
          </span>
        );
      }
      return (
        <span
          className={`inline-flex items-center gap-1.5 text-xs font-medium ${
            item.notified
              ? 'text-sky-700 dark:text-sky-300'
              : 'text-amber-700 dark:text-amber-300'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full shrink-0 ${
              item.notified ? 'bg-sky-500' : 'bg-amber-500'
            }`}
          />
          <span>{item.notified ? '已催办改密' : '待整改'}</span>
        </span>
      );
    };

    return (
      <div className="space-y-5">
        <PageHeader
          title="事件管理"
          subtitle="多维风险协同处置工作台 · 串联规则阻断、端口收敛、改密催办与复测归档闭环"
          actions={
            onNavigate ? (
              <div className="flex items-center gap-2">
                <AegisButton
                  variant="outline"
                  leftIcon={<ExternalLink className="w-3.5 h-3.5" />}
                  onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}
                >
                  前往两高一弱
                </AegisButton>
                <AegisButton
                  variant="outline"
                  leftIcon={<ExternalLink className="w-3.5 h-3.5" />}
                  onClick={() => onNavigate('risk-governance', 'exposure')}
                >
                  前往暴露面
                </AegisButton>
              </div>
            ) : undefined
          }
        />

        {/* 工单顶部命令栏 */}
        <section className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] px-5 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2.5">
              <AegisButton
                variant="outline"
                size="table"
                leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
                onClick={() => setSelectedTicketId(null)}
              >
                返回列表
              </AegisButton>

              <h2 className="text-base font-semibold text-slate-900 dark:text-white font-display tracking-tight flex items-center gap-2">
                <span>工单详情</span>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="font-mono tabular-nums">{selectedTicket.assetIp}</span>
              </h2>

              <span
                className={`inline-flex items-center gap-1.5 text-xs font-semibold ${statusMeta.textClass}`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${statusMeta.dotClass}`} />
                <span>{statusMeta.label}</span>
              </span>

              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="text-xs font-medium text-violet-700 dark:text-violet-300">
                {SCOPE_META[selectedTicket.ticketScope]}
              </span>
            </div>

            <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-mono text-slate-700 dark:text-slate-200">
                {selectedTicket.id}
              </span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span>{selectedTicket.hostname}</span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span>责任人 {selectedTicket.owner}</span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span>来源 {selectedTicket.sourceModule}</span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span>SLA 截止 {selectedTicket.slaDeadline}</span>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="pr-3 border-r border-slate-200/80 dark:border-white/[0.08] space-y-1">
              <div className="flex items-center justify-between gap-3 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                <span>处置闭环进度</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-white">
                  {ticketProgress.closedCount}/{ticketProgress.totalCount} ({ticketProgress.pct}%)
                </span>
              </div>
              <div className="w-32 h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.08] overflow-hidden">
                <div
                  style={{ width: `${ticketProgress.pct}%` }}
                  className={`h-full rounded-full transition-all duration-300 ${
                    ticketProgress.pct === 100 ? 'bg-emerald-500' : 'bg-violet-600'
                  }`}
                />
              </div>
            </div>

            <AegisButton
              variant="primary"
              leftIcon={<Mail className="w-3.5 h-3.5" />}
              onClick={() => {
                setNotifyRecipient(selectedTicket.owner);
                setNotifySla(selectedTicket.slaDeadline);
                setNotifyNote(
                  `资产 ${selectedTicket.assetIp}（${selectedTicket.hostname}）存在待闭环两高一弱风险（待治 ${ticketProgress.openCount} 项），请及时协同处理。`
                );
                setNotifyModalOpen(true);
              }}
            >
              通知责任人
            </AegisButton>

            {selectedTicket.status === 'completed' ? (
              <AegisButton
                variant="outline"
                leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={() => {
                  reopenTicket(selectedTicket.id);
                  pushToast('info', '已重新打开工单', `${selectedTicket.id} 已恢复处置状态`);
                }}
              >
                重开工单
              </AegisButton>
            ) : (
              <AegisButton
                variant={ticketProgress.openCount === 0 ? 'primary' : 'default'}
                leftIcon={<CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />}
                onClick={() => {
                  setClosingSummary('');
                  setAutoCloseRemaining(true);
                  setCompleteModalOpen(true);
                }}
              >
                完成工单
              </AegisButton>
            )}
          </div>
        </section>

        {/* 主体双栏：左 2/3 多维风险处置台 + 右 1/3 活动时间线 */}
        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_352px] gap-4 items-start">
          {/* 左侧：按两高一弱维度分组与过滤的交互工作台 */}
          <section className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] overflow-hidden">
            {/* 维度切换 + 搜索筛选 */}
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
              <AegisTabs
                variant="segmented"
                value={dimensionTab}
                onChange={(v) => {
                  setDimensionTab(v);
                  setSelectedRiskIds([]);
                }}
                ariaLabel="按两高一弱风险维度筛选"
                items={[
                  {
                    id: 'all',
                    label: '全部风险项',
                    count: ticketProgress.totalCount,
                  },
                  {
                    id: 'vuln',
                    label: '漏洞风险',
                    count: ticketProgress.vulnTotal,
                  },
                  {
                    id: 'port',
                    label: '暴露端口',
                    count: ticketProgress.portTotal,
                  },
                  {
                    id: 'weak-password',
                    label: '弱口令',
                    count: ticketProgress.weakTotal,
                  },
                  {
                    id: 'closed',
                    label: '已闭环',
                    count: ticketProgress.closedCount,
                  },
                ]}
              />

              <div className="flex items-center gap-2">
                <AegisInput
                  value={detailSearch}
                  onChange={(e) => setDetailSearch(e.target.value)}
                  placeholder="搜索 CVE、端口或账号"
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  onClear={() => setDetailSearch('')}
                  containerClassName="w-52"
                />

                <button
                  type="button"
                  aria-pressed={detailOnlyOpen}
                  onClick={() => setDetailOnlyOpen((v) => !v)}
                  className={`h-8 px-2.5 rounded-xl border text-xs font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 ${
                    detailOnlyOpen
                      ? 'bg-violet-50/85 dark:bg-violet-500/15 border-violet-400/70 text-violet-700 dark:text-violet-300'
                      : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-600 dark:text-slate-300 hover:border-slate-300'
                  }`}
                >
                  {detailOnlyOpen && <Check className="w-3 h-3 shrink-0" />}
                  <span>仅待治 ({ticketProgress.openCount})</span>
                </button>
              </div>
            </div>

            {/* 批量操作条 */}
            {selectedRiskIds.length > 0 && (
              <div className="px-5 py-2.5 border-b border-violet-200/80 dark:border-violet-500/25 bg-violet-50/70 dark:bg-violet-500/[0.08] flex flex-wrap items-center justify-between gap-3">
                <span className="text-xs font-medium text-slate-800 dark:text-slate-100 tabular-nums">
                  已选 <strong className="font-mono">{selectedRiskIds.length}</strong> 项风险
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  {selectedOpenVulns.length > 0 && (
                    <AegisButton
                      variant="danger"
                      size="table"
                      leftIcon={<ShieldBan className="w-3 h-3" />}
                      onClick={() => {
                        const n = batchUpdateRisks(
                          selectedTicket.id,
                          selectedRiskIds,
                          'block-vulns'
                        );
                        setSelectedRiskIds([]);
                        pushToast('success', `已批量下发阻断规则`, `覆盖 ${n} 项未闭环漏洞`);
                      }}
                    >
                      批量阻断漏洞 ({selectedOpenVulns.length})
                    </AegisButton>
                  )}
                  {selectedOpenPorts.length > 0 && (
                    <AegisButton
                      variant="primary"
                      size="table"
                      leftIcon={<Network className="w-3 h-3" />}
                      onClick={() => {
                        const n = batchUpdateRisks(
                          selectedTicket.id,
                          selectedRiskIds,
                          'converge-ports'
                        );
                        setSelectedRiskIds([]);
                        pushToast(
                          'success',
                          `已批量收敛端口`,
                          `完成 ${n} 个端口收敛并同步关联漏洞状态`
                        );
                      }}
                    >
                      批量收敛端口 ({selectedOpenPorts.length})
                    </AegisButton>
                  )}
                  {selectedOpenAny.length > 0 && (
                    <AegisButton
                      variant="outline"
                      size="table"
                      leftIcon={<CheckCircle2 className="w-3 h-3" />}
                      onClick={() => {
                        const n = batchUpdateRisks(
                          selectedTicket.id,
                          selectedRiskIds,
                          'verify-fixed'
                        );
                        setSelectedRiskIds([]);
                        pushToast('success', `已批量验证闭环`, `共闭环 ${n} 项风险`);
                      }}
                    >
                      批量验证通过 ({selectedOpenAny.length})
                    </AegisButton>
                  )}
                  <AegisButton
                    variant="text"
                    size="table"
                    onClick={() => setSelectedRiskIds([])}
                  >
                    取消选择
                  </AegisButton>
                </div>
              </div>
            )}

            {/* 风险明细列表 */}
            {visibleRiskItems.length === 0 ? (
              <div className="p-10">
                <AegisEmptyState
                  variant="inline"
                  title="当前维度下暂无匹配风险项"
                  description="可切换上方维度标签或取消「仅待治」筛选查看全部工单明细。"
                  actionLabel="查看全部风险项"
                  onAction={() => {
                    setDimensionTab('all');
                    setDetailSearch('');
                    setDetailOnlyOpen(false);
                  }}
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200/75 dark:border-white/[0.07] bg-slate-50/70 dark:bg-white/[0.02] text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 pl-4 pr-2 w-9">
                        <AegisCheckbox
                          checked={
                            visibleRiskItems.length > 0 &&
                            visibleRiskItems.every((i) => selectedRiskIds.includes(i.id))
                          }
                          onChange={handleToggleAllVisibleRisks}
                          label=""
                        />
                      </th>
                      <th className="py-2.5 px-3 whitespace-nowrap">风险维度</th>
                      <th className="py-2.5 px-3">风险项与关键上下文</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">关联 / 特征</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">处置状态</th>
                      <th className="py-2.5 pl-3 pr-5 text-right whitespace-nowrap">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.06] text-xs">
                    {visibleRiskItems.map((item) => {
                      const isChecked = selectedRiskIds.includes(item.id);
                      const isClosed =
                        item.status === 'resolved' || item.status === 'converged';

                      return (
                        <tr
                          key={item.id}
                          className={`transition-colors ${
                            isClosed
                              ? 'bg-slate-50/40 dark:bg-white/[0.01] opacity-85'
                              : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.02]'
                          }`}
                        >
                          <td className="py-3.5 pl-4 pr-2 align-top">
                            <AegisCheckbox
                              checked={isChecked}
                              onChange={() => handleToggleSelectRisk(item.id)}
                              label=""
                            />
                          </td>

                          {/* 维度列 */}
                          <td className="py-3.5 px-3 align-top whitespace-nowrap">
                            {item.dimension === 'vuln' && (
                              <div className="space-y-1">
                                <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-100">
                                  <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                                  <span>{VULN_LEVEL_META[item.severity].label}</span>
                                </span>
                                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                                  CVSS {item.cvss.toFixed(1)}
                                </div>
                              </div>
                            )}

                            {item.dimension === 'port' && (
                              <div className="space-y-1">
                                <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-100">
                                  <Network
                                    className={`w-3.5 h-3.5 shrink-0 ${
                                      item.portType === '高危端口'
                                        ? 'text-amber-500'
                                        : 'text-slate-400'
                                    }`}
                                  />
                                  <span>{item.portType}</span>
                                </span>
                                <div
                                  className={`text-[11px] font-medium ${
                                    item.liveness === 'alive'
                                      ? 'text-rose-600 dark:text-rose-400'
                                      : 'text-slate-400 dark:text-slate-500'
                                  }`}
                                >
                                  {item.liveness === 'alive' ? '探针存活' : '不存活'}
                                </div>
                              </div>
                            )}

                            {item.dimension === 'weak-password' && (
                              <div className="space-y-1">
                                <span className="inline-flex items-center gap-1.5 font-medium text-slate-800 dark:text-slate-100">
                                  <KeyRound className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                                  <span>弱口令</span>
                                </span>
                                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                                  凭据风险
                                </div>
                              </div>
                            )}
                          </td>

                          {/* 主体描述列 */}
                          <td className="py-3.5 px-3 align-top min-w-[240px]">
                            {item.dimension === 'vuln' && (
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                                  <span className="font-semibold text-slate-900 dark:text-white leading-snug">
                                    {item.title}
                                  </span>
                                  {item.hasExp && (
                                    <span className="text-[10.5px] font-mono font-semibold text-rose-600 dark:text-rose-400">
                                      含 EXP
                                    </span>
                                  )}
                                </div>
                                <p className="text-[11.5px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-2">
                                  <span className="font-mono text-slate-700 dark:text-slate-300">
                                    {item.cve}
                                  </span>
                                  <span className="text-slate-300 dark:text-slate-600">·</span>
                                  <span>{item.component}</span>
                                </p>
                              </div>
                            )}

                            {item.dimension === 'port' && (
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono text-[13.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                                    :{item.port}
                                  </span>
                                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                    {item.protocol}
                                  </span>
                                  <span className="text-slate-300 dark:text-slate-600">·</span>
                                  <span className="text-slate-600 dark:text-slate-300">
                                    {item.service}
                                  </span>
                                </div>
                                <p className="text-[11.5px] text-slate-500 dark:text-slate-400 line-clamp-1">
                                  {item.convergenceMode
                                    ? `收敛策略：${item.convergenceMode}`
                                    : item.reason}
                                </p>
                              </div>
                            )}

                            {item.dimension === 'weak-password' && (
                              <div className="space-y-1">
                                <div className="font-semibold text-slate-900 dark:text-white leading-snug">
                                  {item.title}
                                </div>
                                <div className="flex flex-wrap items-center gap-2 text-[11.5px] font-mono text-slate-500 dark:text-slate-400">
                                  <span>账号: {item.account}</span>
                                  <span className="text-slate-300 dark:text-slate-600">·</span>
                                  <span>{item.protocol}</span>
                                  <span className="text-slate-300 dark:text-slate-600">·</span>
                                  <span className="inline-flex items-center gap-1">
                                    口令:{' '}
                                    {revealedWeakIds[item.id]
                                      ? item.rawSecret || item.maskedSecret
                                      : item.maskedSecret}
                                    <button
                                      type="button"
                                      aria-label={
                                        revealedWeakIds[item.id] ? '隐藏弱口令' : '查看弱口令'
                                      }
                                      onClick={() =>
                                        setRevealedWeakIds((prev) => ({
                                          ...prev,
                                          [item.id]: !prev[item.id],
                                        }))
                                      }
                                      className="text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
                                    >
                                      {revealedWeakIds[item.id] ? (
                                        <EyeOff className="w-3 h-3" />
                                      ) : (
                                        <Eye className="w-3 h-3" />
                                      )}
                                    </button>
                                  </span>
                                </div>
                              </div>
                            )}
                          </td>

                          {/* 关联 / 特征列 */}
                          <td className="py-3.5 px-3 align-top whitespace-nowrap tabular-nums">
                            {item.dimension === 'vuln' && (
                              <span className="font-mono text-[11.5px] text-slate-600 dark:text-slate-300">
                                {item.linkedPort ? `端口 :${item.linkedPort}` : '通用组件'}
                              </span>
                            )}
                            {item.dimension === 'port' && (
                              <button
                                type="button"
                                onClick={() => setDetailItemModal(item)}
                                className="text-[11.5px] font-medium text-violet-700 dark:text-violet-300 hover:underline"
                              >
                                关联 {item.linkedVulnCves.length} 项漏洞
                              </button>
                            )}
                            {item.dimension === 'weak-password' && (
                              <span className="text-[11.5px] text-slate-500 dark:text-slate-400">
                                {item.notified ? '已派发催办' : '未发送提醒'}
                              </span>
                            )}
                          </td>

                          {/* 状态列 */}
                          <td className="py-3.5 px-3 align-top whitespace-nowrap">
                            {renderRiskStatusLabel(item)}
                          </td>

                          {/* 动作列：严格控制数量与宽度，杜绝右侧裁剪溢出 */}
                          <td className="py-3.5 pl-3 pr-5 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {item.dimension === 'vuln' && (
                                <>
                                  {!isClosed && (
                                    <div className="relative">
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setRuleDropdownId((prev) =>
                                            prev === item.id ? null : item.id
                                          )
                                        }
                                        className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                                          item.ruleAction === 'block'
                                            ? 'border-violet-300/80 dark:border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300'
                                            : item.ruleAction === 'alert'
                                            ? 'border-amber-300/80 dark:border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                                            : 'border-violet-600/80 bg-violet-600 hover:bg-violet-700 text-white'
                                        }`}
                                      >
                                        <span>
                                          {item.ruleAction === 'block'
                                            ? '规则：阻断'
                                            : item.ruleAction === 'alert'
                                            ? '规则：告警'
                                            : '下发规则'}
                                        </span>
                                        <ChevronDown className="w-3 h-3" />
                                      </button>

                                      {ruleDropdownId === item.id && (
                                        <div className="absolute right-0 mt-1 w-32 rounded-xl border border-slate-200 dark:border-white/10 bg-white dark:bg-[#192236] shadow-xl z-30 py-1 text-left">
                                          <button
                                            type="button"
                                            onClick={() => {
                                              deployVulnRule(
                                                selectedTicket.id,
                                                item.id,
                                                'block'
                                              );
                                              setRuleDropdownId(null);
                                              pushToast(
                                                'success',
                                                '已下发阻断规则',
                                                `${item.cve} 入向防护已启用`
                                              );
                                            }}
                                            className="w-full px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-violet-50 dark:hover:bg-white/[0.06] flex items-center justify-between"
                                          >
                                            <span>下发阻断</span>
                                            {item.ruleAction === 'block' && (
                                              <Check className="w-3 h-3 text-violet-600" />
                                            )}
                                          </button>
                                          <button
                                            type="button"
                                            onClick={() => {
                                              deployVulnRule(
                                                selectedTicket.id,
                                                item.id,
                                                'alert'
                                              );
                                              setRuleDropdownId(null);
                                              pushToast(
                                                'warning',
                                                '已下发告警规则',
                                                `${item.cve} 监测规则已启用`
                                              );
                                            }}
                                            className="w-full px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-violet-50 dark:hover:bg-white/[0.06] flex items-center justify-between"
                                          >
                                            <span>下发告警</span>
                                            {item.ruleAction === 'alert' && (
                                              <Check className="w-3 h-3 text-amber-500" />
                                            )}
                                          </button>
                                        </div>
                                      )}
                                    </div>
                                  )}

                                  {!isClosed && (
                                    <AegisButton
                                      variant="outline"
                                      size="table"
                                      onClick={() =>
                                        setVerifyModal({
                                          ticketId: selectedTicket.id,
                                          item,
                                        })
                                      }
                                    >
                                      验证
                                    </AegisButton>
                                  )}

                                  <AegisButton
                                    variant="text"
                                    size="table"
                                    onClick={() => setDetailItemModal(item)}
                                  >
                                    详情
                                  </AegisButton>
                                </>
                              )}

                              {item.dimension === 'port' && (
                                <>
                                  {item.status === 'open' && (
                                    <AegisButton
                                      variant="primary"
                                      size="table"
                                      onClick={() =>
                                        setConvergeModal({
                                          ticketId: selectedTicket.id,
                                          portItem: item,
                                          mode: 'Agent 微隔离（白名单+ALL黑名单）',
                                        })
                                      }
                                    >
                                      收敛
                                    </AegisButton>
                                  )}

                                  <AegisButton
                                    variant="outline"
                                    size="table"
                                    onClick={() => {
                                      const nextLive =
                                        item.liveness === 'alive' ? 'dead' : 'alive';
                                      probePortLiveness(
                                        selectedTicket.id,
                                        item.id,
                                        nextLive
                                      );
                                      pushToast(
                                        nextLive === 'dead' ? 'success' : 'warning',
                                        `端口 :${item.port} 探测完成`,
                                        nextLive === 'dead'
                                          ? '当前外部探测不可达（不存活）'
                                          : '端口仍处于外部可连接状态'
                                      );
                                    }}
                                  >
                                    探测存活
                                  </AegisButton>

                                  <AegisButton
                                    variant="text"
                                    size="table"
                                    onClick={() => setDetailItemModal(item)}
                                  >
                                    详情
                                  </AegisButton>
                                </>
                              )}

                              {item.dimension === 'weak-password' && (
                                <>
                                  {!isClosed && (
                                    <AegisButton
                                      variant={item.notified ? 'subtle' : 'default'}
                                      size="table"
                                      onClick={() => {
                                        notifyWeakPwdItem(selectedTicket.id, item.id);
                                        pushToast(
                                          'info',
                                          '已催办弱口令改密',
                                          `已通知责任人尽快更换账号 ${item.account} 口令`
                                        );
                                      }}
                                    >
                                      {item.notified ? '再次催办' : '通知改密'}
                                    </AegisButton>
                                  )}

                                  {!isClosed && (
                                    <AegisButton
                                      variant="outline"
                                      size="table"
                                      onClick={() =>
                                        setVerifyModal({
                                          ticketId: selectedTicket.id,
                                          item,
                                        })
                                      }
                                    >
                                      验证
                                    </AegisButton>
                                  )}

                                  <AegisButton
                                    variant="text"
                                    size="table"
                                    onClick={() => setDetailItemModal(item)}
                                  >
                                    详情
                                  </AegisButton>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* 右侧：活动记录时间线 + 协同备注输入 */}
          <aside className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-col overflow-hidden">
            <header className="px-4 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  活动记录
                </h3>
              </div>
              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                共 {selectedTicket.activities.length} 条
              </span>
            </header>

            <div className="px-4 py-4 max-h-[440px] overflow-y-auto workspace-scroll space-y-4">
              {selectedTicket.activities.map((act, index) => {
                const meta = ACTIVITY_META[act.category];
                const isLast = index === selectedTicket.activities.length - 1;
                return (
                  <div key={act.id} className="relative pl-5">
                    {!isLast && (
                      <span
                        aria-hidden="true"
                        className="absolute left-[5px] top-3 bottom-[-18px] w-px bg-slate-200/85 dark:bg-white/[0.08]"
                      />
                    )}
                    <span
                      aria-hidden="true"
                      className={`absolute left-0 top-1.5 w-2.5 h-2.5 rounded-full ring-2 ring-white dark:ring-[#161F33] ${meta.dotClass}`}
                    />
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-[11px] tabular-nums">
                        <span className={`font-semibold ${meta.textClass}`}>
                          {meta.label}
                        </span>
                        <span className="font-mono text-slate-400 dark:text-slate-500">
                          {act.time}
                        </span>
                      </div>
                      <p className="text-xs font-medium text-slate-800 dark:text-slate-100 leading-snug">
                        <span className="text-violet-700 dark:text-violet-300 mr-1">
                          {act.actor}
                        </span>
                        {act.summary}
                      </p>
                      {act.detail && (
                        <p className="rounded-lg bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/60 dark:border-white/[0.05] px-2.5 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
                          {act.detail}
                        </p>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="p-3.5 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/60 dark:bg-white/[0.015] space-y-2.5">
              <AegisTextarea
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                    e.preventDefault();
                    handleSubmitNote();
                  }
                }}
                rows={3}
                placeholder="输入排查结论、临时缓解措施或变更单号... (Ctrl/Cmd + Enter 发送)"
              />
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  同步记入工单活动记录
                </span>
                <AegisButton
                  variant="primary"
                  size="table"
                  disabled={!noteInput.trim()}
                  leftIcon={<Send className="w-3 h-3" />}
                  onClick={handleSubmitNote}
                >
                  提交记录
                </AegisButton>
              </div>
            </div>
          </aside>
        </div>

        {/* MODAL: 单项风险复测验证 */}
        <AegisModal
          open={Boolean(verifyModal)}
          onClose={() => setVerifyModal(null)}
          size="standard"
          title="执行风险复测验证"
          subtitle="确认业务整改或规则拦截后的实际可达性结果"
          footer={
            <AegisButton variant="default" onClick={() => setVerifyModal(null)}>
              取消
            </AegisButton>
          }
        >
          {verifyModal && (
            <div className="space-y-4">
              <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] p-3.5 space-y-1">
                <p className="text-xs font-semibold text-slate-900 dark:text-white">
                  {verifyModal.item.dimension === 'vuln'
                    ? `${verifyModal.item.cve} · ${verifyModal.item.title}`
                    : verifyModal.item.dimension === 'port'
                    ? `端口 :${verifyModal.item.port} (${verifyModal.item.protocol})`
                    : `${verifyModal.item.title} (${verifyModal.item.account})`}
                </p>
                <p className="text-[11.5px] text-slate-500 dark:text-slate-400">
                  {verifyModal.item.remediation}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <AegisButton
                  variant="primary"
                  leftIcon={<CheckCircle2 className="w-4 h-4" />}
                  onClick={() => {
                    verifyRiskItem(verifyModal.ticketId, verifyModal.item.id, 'fixed');
                    setVerifyModal(null);
                    pushToast('success', '复测验证通过', '该风险项已标记为闭环状态');
                  }}
                >
                  已修复 / 风险消除
                </AegisButton>
                <AegisButton
                  variant="danger"
                  leftIcon={<ShieldAlert className="w-4 h-4" />}
                  onClick={() => {
                    verifyRiskItem(
                      verifyModal.ticketId,
                      verifyModal.item.id,
                      'still-exists'
                    );
                    setVerifyModal(null);
                    pushToast('warning', '复测仍检出风险', '已记录复测异常，请继续推动整改');
                  }}
                >
                  仍存在风险
                </AegisButton>
              </div>
            </div>
          )}
        </AegisModal>

        {/* MODAL: 端口收敛策略确认 */}
        <AegisModal
          open={Boolean(convergeModal)}
          onClose={() => setConvergeModal(null)}
          size="standard"
          title={
            convergeModal
              ? `收敛暴露端口 :${convergeModal.portItem.port}`
              : '端口收敛'
          }
          subtitle="收敛端口入向访问后，关联该端口的漏洞暴露面将同步标记为「暴露面已收敛」"
          footer={
            convergeModal && (
              <>
                <AegisButton variant="default" onClick={() => setConvergeModal(null)}>
                  取消
                </AegisButton>
                <AegisButton
                  variant="primary"
                  leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                  onClick={() => {
                    convergePortItem(
                      convergeModal.ticketId,
                      convergeModal.portItem.id,
                      convergeModal.mode
                    );
                    pushToast(
                      'success',
                      `端口 :${convergeModal.portItem.port} 收敛成功`,
                      `已采用「${convergeModal.mode}」收敛，并联动更新关联漏洞暴露面状态`
                    );
                    setConvergeModal(null);
                  }}
                >
                  确认下发收敛
                </AegisButton>
              </>
            )
          }
        >
          {convergeModal && (
            <div className="space-y-4 text-xs">
              <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] p-3.5 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">
                    {selectedTicket.assetIp}:{convergeModal.portItem.port}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {convergeModal.portItem.protocol} · 关联{' '}
                    {convergeModal.portItem.linkedVulnCves.length} 项漏洞
                  </span>
                </div>
                <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                  {convergeModal.portItem.reason}
                </p>
              </div>

              <div className="space-y-2">
                <label className="text-xs font-medium text-slate-700 dark:text-slate-200 block">
                  选择收敛执行策略
                </label>
                {[
                  'Agent 微隔离（白名单+ALL黑名单）',
                  '边界安全组 / 防火墙入向封禁',
                  '业务网关 NAT 映射下线',
                ].map((opt) => (
                  <button
                    key={opt}
                    type="button"
                    onClick={() =>
                      setConvergeModal((prev) => (prev ? { ...prev, mode: opt } : null))
                    }
                    className={`w-full text-left px-3.5 py-2.5 rounded-xl border transition-colors flex items-center justify-between ${
                      convergeModal.mode === opt
                        ? 'border-violet-500/70 bg-violet-50/70 dark:bg-violet-500/15 text-violet-800 dark:text-violet-200 font-medium'
                        : 'border-slate-200/85 dark:border-white/[0.08] text-slate-700 dark:text-slate-300 hover:border-slate-300'
                    }`}
                  >
                    <span>{opt}</span>
                    {convergeModal.mode === opt && (
                      <Check className="w-3.5 h-3.5 text-violet-600 shrink-0" />
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}
        </AegisModal>

        {/* MODAL: 风险项详细信息 */}
        <AegisModal
          open={Boolean(detailItemModal)}
          onClose={() => setDetailItemModal(null)}
          size="standard"
          title="风险明细与整改指引"
          footer={
            <AegisButton variant="primary" onClick={() => setDetailItemModal(null)}>
              知道了
            </AegisButton>
          }
        >
          {detailItemModal && (
            <div className="space-y-3 text-xs leading-relaxed">
              {detailItemModal.dimension === 'vuln' && (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <VulnLevelText level={detailItemModal.severity} />
                    <span className="font-mono font-semibold text-slate-900 dark:text-white">
                      {detailItemModal.cve}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-300">
                      CVSS {detailItemModal.cvss.toFixed(1)}
                    </span>
                  </div>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white">
                    {detailItemModal.title}
                  </p>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] p-3.5 space-y-2">
                    <div>
                      <span className="text-slate-400 block text-[11px]">影响组件与端口</span>
                      <span className="font-mono text-slate-700 dark:text-slate-200">
                        {detailItemModal.component}
                        {detailItemModal.linkedPort
                          ? ` · :${detailItemModal.linkedPort}`
                          : ''}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[11px]">漏洞原理</span>
                      <p className="text-slate-700 dark:text-slate-200">
                        {detailItemModal.description}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[11px]">修复建议</span>
                      <p className="text-slate-700 dark:text-slate-200">
                        {detailItemModal.remediation}
                      </p>
                    </div>
                  </div>
                </>
              )}

              {detailItemModal.dimension === 'port' && (
                <>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white font-mono">
                    :{detailItemModal.port} ({detailItemModal.protocol}) ·{' '}
                    {detailItemModal.service}
                  </p>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] p-3.5 space-y-2">
                    <div>
                      <span className="text-slate-400 block text-[11px]">风险说明</span>
                      <p className="text-slate-700 dark:text-slate-200">
                        {detailItemModal.reason}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[11px]">关联漏洞 CVE</span>
                      <p className="font-mono text-slate-700 dark:text-slate-200">
                        {detailItemModal.linkedVulnCves.length > 0
                          ? detailItemModal.linkedVulnCves.join(' · ')
                          : '无直接关联 CVE'}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[11px]">收敛建议</span>
                      <p className="text-slate-700 dark:text-slate-200">
                        {detailItemModal.remediation}
                      </p>
                    </div>
                  </div>
                </>
              )}

              {detailItemModal.dimension === 'weak-password' && (
                <>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white">
                    {detailItemModal.title}
                  </p>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] p-3.5 space-y-2">
                    <div>
                      <span className="text-slate-400 block text-[11px]">受影响凭据</span>
                      <p className="font-mono text-slate-700 dark:text-slate-200">
                        {detailItemModal.account} · {detailItemModal.protocol}
                      </p>
                    </div>
                    <div>
                      <span className="text-slate-400 block text-[11px]">整改指引</span>
                      <p className="text-slate-700 dark:text-slate-200">
                        {detailItemModal.remediation}
                      </p>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}
        </AegisModal>

        {/* MODAL: 通知责任人 */}
        <AegisModal
          open={notifyModalOpen}
          onClose={() => setNotifyModalOpen(false)}
          size="standard"
          title="发送工单限期整改通知"
          subtitle={`工单 ${selectedTicket.id} · 资产 ${selectedTicket.assetIp}`}
          footer={
            <>
              <AegisButton variant="default" onClick={() => setNotifyModalOpen(false)}>
                取消
              </AegisButton>
              <AegisButton
                variant="primary"
                leftIcon={<Send className="w-3.5 h-3.5" />}
                onClick={() => {
                  sendTicketNotification(
                    selectedTicket.id,
                    notifyChannel,
                    notifyRecipient.trim() || selectedTicket.owner,
                    notifySla,
                    notifyNote
                  );
                  setNotifyModalOpen(false);
                  pushToast(
                    'success',
                    '整改通知发送成功',
                    `已通过「${notifyChannel}」触达 ${notifyRecipient || selectedTicket.owner}`
                  );
                }}
              >
                发送通知
              </AegisButton>
            </>
          }
        >
          <div className="space-y-3.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="font-medium text-slate-700 dark:text-slate-200 block">
                  触达渠道
                </label>
                <AegisSelect
                  value={notifyChannel}
                  onChange={setNotifyChannel}
                  variant="standard"
                  options={[
                    { value: '企业微信 + 邮件', label: '企业微信 + 邮件' },
                    { value: '邮件通知', label: '邮件通知' },
                    { value: '钉钉机器人', label: '钉钉机器人' },
                    { value: '飞书协同', label: '飞书协同' },
                  ]}
                />
              </div>
              <div className="space-y-1.5">
                <label className="font-medium text-slate-700 dark:text-slate-200 block">
                  接收责任人
                </label>
                <AegisInput
                  value={notifyRecipient}
                  onChange={(e) => setNotifyRecipient(e.target.value)}
                  placeholder="输入责任人姓名或邮箱"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                要求闭环 SLA 截止时间
              </label>
              <AegisInput
                value={notifySla}
                onChange={(e) => setNotifySla(e.target.value)}
              />
            </div>

            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                整改附言
              </label>
              <AegisTextarea
                value={notifyNote}
                onChange={(e) => setNotifyNote(e.target.value)}
                rows={3}
              />
            </div>
          </div>
        </AegisModal>

        {/* MODAL: 完成并归档工单 */}
        <AegisModal
          open={completeModalOpen}
          onClose={() => setCompleteModalOpen(false)}
          size="standard"
          title="确认完成并归档工单"
          subtitle={`${selectedTicket.id} · ${selectedTicket.assetIp}`}
          footer={
            <>
              <AegisButton variant="default" onClick={() => setCompleteModalOpen(false)}>
                取消
              </AegisButton>
              <AegisButton
                variant="primary"
                leftIcon={<CheckCircle2 className="w-3.5 h-3.5" />}
                onClick={() => {
                  completeTicket(
                    selectedTicket.id,
                    ticketProgress.openCount > 0 ? autoCloseRemaining : false,
                    closingSummary
                  );
                  setCompleteModalOpen(false);
                  pushToast(
                    'success',
                    `工单 ${selectedTicket.id} 已完成归档`,
                    '闭环记录已同步写入工单活动时间线。'
                  );
                }}
              >
                确认完成工单
              </AegisButton>
            </>
          }
        >
          <div className="space-y-3.5 text-xs">
            {ticketProgress.openCount > 0 ? (
              <div className="rounded-xl border border-amber-200/80 dark:border-amber-500/30 bg-amber-50/75 dark:bg-amber-500/10 p-3.5 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-amber-800 dark:text-amber-300">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>
                    当前尚有 {ticketProgress.openCount} 项未标记闭环（漏洞{' '}
                    {ticketProgress.vulnOpen} · 端口 {ticketProgress.portOpen} · 弱口令{' '}
                    {ticketProgress.weakOpen}）
                  </span>
                </div>
                <div className="pt-1">
                  <AegisCheckbox
                    checked={autoCloseRemaining}
                    onChange={(checked) => setAutoCloseRemaining(checked)}
                    label="人工已核验完成，归档时同步将剩余待治项标记为已关闭 / 已收敛"
                  />
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-emerald-200/80 dark:border-emerald-500/30 bg-emerald-50/75 dark:bg-emerald-500/10 p-3.5 flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>工单内全部 {ticketProgress.totalCount} 项风险均已完成闭环，可安全归档。</span>
              </div>
            )}

            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                结单总结与复测说明（可选）
              </label>
              <AegisTextarea
                value={closingSummary}
                onChange={(e) => setClosingSummary(e.target.value)}
                rows={3}
                placeholder="例如：已完成补丁升级、微隔离策略白名单收敛与弱口令重置，经复扫未再检出高危暴露。"
              />
            </div>
          </div>
        </AegisModal>

        <AegisToastViewport
          toasts={toasts}
          onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
        />
      </div>
    );
  }

  // =========================================================================
  // RENDER: MASTER LIST
  // =========================================================================
  return (
    <div className="space-y-4">
      {/* 极简页头：与两高一弱 / 攻击面统一 */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            事件管理
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            统一承接「两高一弱」与「暴露面」派发工单 · 跟踪处置进度、催办通知与闭环归档
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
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
          {onNavigate && (
            <AegisButton
              variant="default"
              size="table"
              leftIcon={<ExternalLink className="w-3.5 h-3.5" />}
              onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}
            >
              去两高一弱选机派单
            </AegisButton>
          )}
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<Plus className="w-3.5 h-3.5" />}
            onClick={() => setCreateIpModalOpen(true)}
          >
            新建整机工单
          </AegisButton>
        </div>
      </div>

      {/* 顶部 4 指标概览：默认收起为单行摘要条，可展开为四张独立指标卡 */}
      {kpiCollapsed ? (
        <section
          aria-label="事件管理概览收起摘要"
          className="rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setStatusFilter('pending');
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'pending'
                  ? 'text-amber-600 dark:text-amber-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ClipboardList className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>待处理</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpi.pendingCount}
              </strong>
              <span className="text-[11px] font-mono text-amber-600/90 dark:text-amber-400/90">
                (整机 {kpi.ipComprehensiveCount})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter('in-progress');
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'in-progress'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>处置中</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpi.inProgressCount}
              </strong>
              <span className="text-[11px] font-mono text-sky-600/90 dark:text-sky-400/90">
                (已通知 {kpi.notifiedCount})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter('completed');
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'completed'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>已闭环</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpi.completedCount}
              </strong>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                (闭环率 {kpi.closureRate}%)
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">
              |
            </span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter('all');
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'all'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>风险项待治</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpi.openItems}
              </strong>
              <span className="text-[11px] font-mono text-rose-600/90 dark:text-rose-400/90">
                (漏洞 {kpi.vulnOpen})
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
          aria-label="事件管理工单与风险项概览"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter('pending');
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter('pending');
                setListPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'pending'
                ? 'border-amber-300/90 dark:border-amber-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ClipboardList className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>待处理工单</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">需优先研判</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpi.pendingCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">单</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-amber-600 dark:text-amber-400 font-medium">
                整机综合 {kpi.ipComprehensiveCount}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span>单漏洞 {kpi.singleVulnCount}</span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter('in-progress');
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter('in-progress');
                setListPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'in-progress' || statusFilter === 'notified'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>处置与催办中</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">进行中</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpi.activeCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">单</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setStatusFilter('in-progress');
                  setListPage(1);
                }}
                className="text-violet-600 dark:text-violet-400 font-medium hover:underline underline-offset-2"
              >
                处置中 {kpi.inProgressCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setStatusFilter('notified');
                  setListPage(1);
                }}
                className="text-sky-600 dark:text-sky-400 font-medium hover:underline underline-offset-2"
              >
                已通知 {kpi.notifiedCount}
              </button>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter('completed');
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter('completed');
                setListPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'completed'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>已闭环归档</span>
              </span>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                {statusFilter === 'completed' ? '正在查看已完成' : '点击查看已完成'}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpi.completedCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">单</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>风险项闭环率 {kpi.closureRate}%</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span>
                {kpi.closedItems}/{kpi.totalItems}
              </span>
            </div>
          </div>

          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter('all');
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter('all');
                setListPage(1);
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              statusFilter === 'all'
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>风险项待治</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">跨工单汇总</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpi.openItems}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">项</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-rose-600 dark:text-rose-400 font-medium">
                漏洞 {kpi.vulnOpen}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span className="text-amber-600 dark:text-amber-400 font-medium">
                端口 {kpi.portOpen}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span className="text-violet-600 dark:text-violet-400 font-medium">
                弱口令 {kpi.weakOpen}
              </span>
            </div>
          </div>
        </section>
      )}

      {/* 事件跟踪台账（全宽） */}
      <section className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] overflow-hidden flex flex-col">
          {/* 顶部过滤栏 */}
          <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ClipboardList className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  事件跟踪
                </h2>
                <span className="font-mono text-xs text-slate-400 dark:text-slate-500 tabular-nums">
                  共 {filteredTickets.length} 单
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <AegisInput
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setListPage(1);
                  }}
                  placeholder="搜索资产 IP、工单号、CVE 或责任人"
                  prefixIcon={<Search className="w-3.5 h-3.5" />}
                  onClear={() => setSearchQuery('')}
                  containerClassName="w-60 sm:w-64"
                />

                <AegisSelect
                  value={scopeFilter}
                  active={scopeFilter !== 'all'}
                  onChange={(v) => {
                    setScopeFilter(v as 'all' | IncidentScope);
                    setListPage(1);
                  }}
                  variant="standard"
                  options={[
                    { value: 'all', label: '事件类型' },
                    { value: 'ip-comprehensive', label: '整机综合' },
                    { value: 'single-vuln', label: '单漏洞专项' },
                    { value: 'exposure-risk', label: '暴露面专项' },
                  ]}
                  className="w-[120px]"
                />

                <AegisSelect
                  value={sourceFilter}
                  active={sourceFilter !== 'all'}
                  onChange={(v) => {
                    setSourceFilter(v as 'all' | IncidentSourceModule);
                    setListPage(1);
                  }}
                  variant="standard"
                  options={[
                    { value: 'all', label: '全部来源' },
                    { value: '两高一弱', label: '两高一弱' },
                    { value: '暴露面', label: '暴露面' },
                    { value: '主动协同', label: '主动协同' },
                  ]}
                  className="w-[112px]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <AegisTabs
                variant="segmented"
                value={statusFilter}
                onChange={(v) => {
                  setStatusFilter(v);
                  setListPage(1);
                }}
                ariaLabel="按工单状态筛选"
                items={[
                  { id: 'all', label: '全部工单', count: tickets.length },
                  {
                    id: 'pending',
                    label: '待处理',
                    count: tickets.filter((t) => t.status === 'pending').length,
                  },
                  {
                    id: 'in-progress',
                    label: '处置中',
                    count: tickets.filter((t) => t.status === 'in-progress').length,
                  },
                  {
                    id: 'notified',
                    label: '已通知待修',
                    count: tickets.filter((t) => t.status === 'notified').length,
                  },
                  {
                    id: 'completed',
                    label: '已完成',
                    count: tickets.filter((t) => t.status === 'completed').length,
                  },
                ]}
              />

              {(searchQuery ||
                scopeFilter !== 'all' ||
                sourceFilter !== 'all' ||
                statusFilter !== 'all') && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setScopeFilter('all');
                    setSourceFilter('all');
                    setStatusFilter('all');
                    setListPage(1);
                  }}
                  className="text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline whitespace-nowrap"
                >
                  重置筛选
                </button>
              )}
            </div>
          </div>

          {/* 表格区 */}
          {pagedTickets.length === 0 ? (
            <div className="p-12">
              <AegisEmptyState
                variant="inline"
                title="暂无符合条件的事件工单"
                description="可重置筛选条件，或前往「两高一弱」「暴露面」为单漏洞或整机 IP 生成新工单。"
                actionLabel="恢复全量工单"
                onAction={() => {
                  setSearchQuery('');
                  setScopeFilter('all');
                  setSourceFilter('all');
                  setStatusFilter('all');
                }}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200/75 dark:border-white/[0.07] bg-slate-50/70 dark:bg-white/[0.02] text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 pl-5 pr-3 whitespace-nowrap">资产 IP / 归属</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">类型与两高一弱构成</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">闭环进度</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">状态</th>
                    <th className="py-2.5 px-3 whitespace-nowrap">更新时间</th>
                    <th className="py-2.5 pl-3 pr-5 text-right whitespace-nowrap">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.06] text-xs">
                  {pagedTickets.map((ticket) => {
                    const prog = computeTicketProgress(ticket);
                    const sMeta = STATUS_META[ticket.status];
                    return (
                      <tr
                        key={ticket.id}
                        onClick={() => handleOpenTicket(ticket)}
                        className="cursor-pointer transition-colors hover:bg-slate-50/85 dark:hover:bg-white/[0.025]"
                      >
                        {/* IP 与归属 */}
                        <td className="py-3.5 pl-5 pr-3 align-top">
                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-[13.5px] font-semibold text-slate-900 dark:text-white tabular-nums">
                                {ticket.assetIp}
                              </span>
                              <button
                                type="button"
                                aria-label={`复制 ${ticket.assetIp}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleCopyIp(ticket.assetIp);
                                }}
                                className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
                              >
                                {copiedIp === ticket.assetIp ? (
                                  <Check className="w-3 h-3 text-emerald-500" />
                                ) : (
                                  <Copy className="w-3 h-3" />
                                )}
                              </button>
                            </div>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[230px]">
                              <span className="font-mono text-slate-600 dark:text-slate-300">
                                {ticket.id}
                              </span>
                              <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                              <span>{ticket.hostname}</span>
                              <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                              <span>{ticket.owner}</span>
                            </p>
                          </div>
                        </td>

                        {/* 类型与构成 */}
                        <td className="py-3.5 px-3 align-top">
                          <div className="space-y-1">
                            <div className="flex items-center gap-1.5 whitespace-nowrap">
                              <span className="font-medium text-slate-800 dark:text-slate-100">
                                {SCOPE_META[ticket.ticketScope]}
                              </span>
                              <span className="text-slate-300 dark:text-slate-600">·</span>
                              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                                {ticket.sourceModule}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                              漏洞{' '}
                              <strong
                                className={`font-mono ${
                                  prog.vulnOpen > 0
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : 'text-slate-700 dark:text-slate-200'
                                }`}
                              >
                                {prog.vulnTotal}
                              </strong>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              端口{' '}
                              <strong
                                className={`font-mono ${
                                  prog.portOpen > 0
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-slate-700 dark:text-slate-200'
                                }`}
                              >
                                {prog.portTotal}
                              </strong>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              弱口令{' '}
                              <strong
                                className={`font-mono ${
                                  prog.weakOpen > 0
                                    ? 'text-violet-700 dark:text-violet-300'
                                    : 'text-slate-700 dark:text-slate-200'
                                }`}
                              >
                                {prog.weakTotal}
                              </strong>
                            </p>
                          </div>
                        </td>

                        {/* 闭环进度 */}
                        <td className="py-3.5 px-3 align-top whitespace-nowrap">
                          <div className="w-28 space-y-1.5 pt-0.5">
                            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                              <span className="text-slate-600 dark:text-slate-300">
                                {prog.closedCount}/{prog.totalCount}
                              </span>
                              <span className="text-slate-400 dark:text-slate-500">
                                {prog.pct}%
                              </span>
                            </div>
                            <div className="h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.08] overflow-hidden">
                              <div
                                style={{ width: `${prog.pct}%` }}
                                className={`h-full rounded-full transition-all duration-300 ${
                                  prog.pct === 100 ? 'bg-emerald-500' : 'bg-violet-600'
                                }`}
                              />
                            </div>
                          </div>
                        </td>

                        {/* 状态 */}
                        <td className="py-3.5 px-3 align-top whitespace-nowrap">
                          <div className="space-y-0.5">
                            <span
                              className={`inline-flex items-center gap-1.5 font-medium ${sMeta.textClass}`}
                            >
                              <span className={`w-1.5 h-1.5 rounded-full ${sMeta.dotClass}`} />
                              <span>{sMeta.label}</span>
                            </span>
                            {ticket.completedAt ? (
                              <span className="block font-mono text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                                {ticket.completedAt}
                              </span>
                            ) : (
                              <span className="block text-[10.5px] text-slate-400 dark:text-slate-500">
                                待治 {prog.openCount} 项
                              </span>
                            )}
                          </div>
                        </td>

                        {/* 更新时间 */}
                        <td className="py-3.5 px-3 align-top whitespace-nowrap font-mono text-[11.5px] text-slate-500 dark:text-slate-400 tabular-nums">
                          {ticket.updatedAt}
                        </td>

                        {/* 操作 */}
                        <td
                          className="py-3.5 pl-3 pr-5 align-top text-right whitespace-nowrap"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <AegisButton
                            variant={ticket.status === 'completed' ? 'outline' : 'primary'}
                            size="table"
                            onClick={() => handleOpenTicket(ticket)}
                          >
                            {ticket.status === 'completed' ? '查看归档' : '进入处置'}
                          </AegisButton>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* 底部分页 */}
          {filteredTickets.length > 0 && (
            <div className="px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07]">
              <AegisPagination
                variant="compact"
                currentPage={safeListPage}
                totalPages={listTotalPages}
                totalItems={filteredTickets.length}
                pageSize={listPageSize}
                pageSizeOptions={[10, 20, 50]}
                onPageChange={setListPage}
                onPageSizeChange={(s) => {
                  setListPageSize(s);
                  setListPage(1);
                }}
              />
            </div>
          )}
        </section>

      {/* MODAL: 新建整机两高一弱综合工单 */}
      <AegisModal
        open={createIpModalOpen}
        onClose={() => setCreateIpModalOpen(false)}
        size="standard"
        title="按整机 IP 生成两高一弱综合工单"
        subtitle="自动聚合该 IP 下全量漏洞、高危端口与弱口令风险，进入事件管理闭环处置"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setCreateIpModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<ClipboardList className="w-3.5 h-3.5" />}
              onClick={handleCreateCustomIpTicket}
            >
              生成并进入处置
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4 text-xs">
          <div className="space-y-1.5">
            <span className="font-medium text-slate-700 dark:text-slate-200 block">
              快速选择待治理资产节点
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {PRESET_IP_TEMPLATES.map((tpl) => {
                const selected = newIpValue === tpl.ip;
                return (
                  <button
                    key={tpl.ip}
                    type="button"
                    onClick={() => {
                      setNewIpValue(tpl.ip);
                      setNewIpHostname(tpl.hostname);
                      setNewIpOwner(tpl.owner);
                      setNewIpUnit(tpl.businessUnit);
                    }}
                    className={`p-3 rounded-xl border text-left transition-colors space-y-1 ${
                      selected
                        ? 'border-violet-500/75 bg-violet-50/75 dark:bg-violet-500/15'
                        : 'border-slate-200/85 dark:border-white/[0.08] hover:border-slate-300'
                    }`}
                  >
                    <div className="font-mono font-semibold text-slate-900 dark:text-white">
                      {tpl.ip}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {tpl.hostname} · 责任人 {tpl.owner}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                目标资产 IP
              </label>
              <AegisInput
                value={newIpValue}
                onChange={(e) => setNewIpValue(e.target.value)}
                placeholder="例如 10.24.65.83"
              />
            </div>
            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                主机名
              </label>
              <AegisInput
                value={newIpHostname}
                onChange={(e) => setNewIpHostname(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                责任人
              </label>
              <AegisInput
                value={newIpOwner}
                onChange={(e) => setNewIpOwner(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <label className="font-medium text-slate-700 dark:text-slate-200 block">
                业务归属
              </label>
              <AegisInput
                value={newIpUnit}
                onChange={(e) => setNewIpUnit(e.target.value)}
              />
            </div>
          </div>
        </div>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}

