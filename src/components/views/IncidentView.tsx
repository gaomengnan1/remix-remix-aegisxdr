import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardList,
  Copy,
  Flame,
  History,
  KeyRound,
  Layers3,
  Mail,
  MessageSquarePlus,
  Network,
  Plus,
  PlusCircle,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisCheckbox,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisTextarea,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  computeTicketProgress,
  INCIDENT_SCOPE_LABELS,
  IncidentActivityCategory,
  IncidentPortRisk,
  IncidentRiskItem,
  IncidentScope,
  IncidentSourceModule,
  IncidentStatus,
  IncidentTicket,
  IncidentVulnRisk,
  useIncident,
} from '../../context/IncidentContext';
import { IncidentCreateModal, getIncidentRiskTitle, INCIDENT_SCOPE_ICONS } from './IncidentCreateModal';
import { SingleIncidentRiskPanel } from './SingleIncidentRiskPanel';

const PANEL_SHELL =
  'overflow-hidden rounded-2xl border border-slate-200/90 bg-white/92 shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_10px_28px_-14px_rgba(15,23,42,0.08)] backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88 dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_14px_32px_-14px_rgba(0,0,0,0.65)]';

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

const RISK_GROUPS = [
  { id: 'key-vuln', label: '关键漏洞', icon: ShieldAlert, color: 'text-rose-600 dark:text-rose-400' },
  { id: 'other-vuln', label: '其他漏洞', icon: ShieldAlert, color: 'text-slate-500 dark:text-slate-400' },
  { id: 'weak-password', label: '弱口令', icon: KeyRound, color: 'text-violet-600 dark:text-violet-400' },
  { id: 'high-port', label: '高危端口', icon: Network, color: 'text-amber-700 dark:text-amber-400' },
  { id: 'regular-port', label: '常规端口', icon: Network, color: 'text-sky-700 dark:text-sky-400' },
] as const;

type RiskGroup = (typeof RISK_GROUPS)[number]['id'];
type TicketStatusFilter = 'all' | 'active' | IncidentStatus;

function getRiskGroup(item: IncidentRiskItem): RiskGroup {
  if (item.dimension === 'vuln') {
    return item.severity === 'key-vuln' ? 'key-vuln' : 'other-vuln';
  }
  if (item.dimension === 'port') {
    return item.portType === '高危端口' ? 'high-port' : 'regular-port';
  }
  return 'weak-password';
}

function isClosedRisk(item: IncidentRiskItem) {
  return item.status === 'resolved' || item.status === 'converged';
}

function inferVulnRiskType(title: string, description = '') {
  const text = `${title} ${description}`;
  if (/远程代码执行|RCE|任意命令|沙箱逃逸|JNDI/i.test(text)) return '远程代码执行';
  if (/权限提升|提权|越权/i.test(text)) return '权限提升';
  if (/拒绝服务|DoS|耗尽/i.test(text)) return '拒绝服务';
  if (/信息泄露|未授权|凭证中继/i.test(text)) return '信息泄露';
  if (/缓冲区溢出|栈溢出|堆溢出|整数溢出|内存越界/i.test(text)) return '内存破坏';
  if (/弱口令|默认凭据/i.test(text)) return '弱口令认证';
  return '安全缺陷';
}

function resolvePortLinkedVulns(ticket: IncidentTicket, port: IncidentPortRisk): IncidentVulnRisk[] {
  const cveSet = new Set(port.linkedVulnCves.map((cve) => cve.toUpperCase()));
  const matched = ticket.riskItems.filter((item): item is IncidentVulnRisk => {
    if (item.dimension !== 'vuln') return false;
    if (item.linkedPort === port.port) return true;
    return cveSet.has(item.cve.toUpperCase());
  });
  const seen = new Set<string>();
  return matched.filter((item) => {
    const key = item.cve.toUpperCase() || item.id;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function formatAssetHost(assetIp: string) {
  return assetIp.includes(':') ? `[${assetIp}]` : assetIp;
}

function vulnStatusLabel(item: IncidentVulnRisk) {
  if (item.status === 'ruled' && item.ruleAction === 'block') return '已阻断 · 待复测';
  if (item.status === 'ruled' && item.ruleAction === 'alert') return '已下发告警';
  return { open: '未修复', ruled: '已下发规则', converged: '暴露面已收敛', resolved: '已修复' }[item.status];
}

const SCOPE_STYLES: Record<IncidentScope, string> = {
  'ip-comprehensive': 'bg-indigo-50 text-indigo-700 dark:bg-indigo-400/12 dark:text-indigo-300',
  'single-vuln': 'bg-rose-50 text-rose-700 dark:bg-rose-400/12 dark:text-rose-300',
  'single-port': 'bg-amber-50 text-amber-800 dark:bg-amber-400/12 dark:text-amber-300',
  'single-weak-password': 'bg-violet-50 text-violet-700 dark:bg-violet-400/12 dark:text-violet-300',
};

function IncidentScopeBadge({ scope }: { scope: IncidentScope }) {
  const Icon = INCIDENT_SCOPE_ICONS[scope];
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md px-1.5 py-0.5 text-[11px] font-semibold ${SCOPE_STYLES[scope]}`}>
      <Icon aria-hidden="true" className="size-3" />
      {INCIDENT_SCOPE_LABELS[scope]}
    </span>
  );
}

const ACTIVITY_META: Record<
  IncidentActivityCategory,
  {
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    nodeClass: string;
    textClass: string;
  }
> = {
  created: {
    label: '建单同步',
    icon: PlusCircle,
    nodeClass: 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-white/[0.08] dark:text-slate-300 dark:border-white/10',
    textClass: 'text-slate-700 dark:text-slate-200',
  },
  rule: {
    label: '下发规则',
    icon: ShieldBan,
    nodeClass: 'bg-rose-50 text-rose-600 border-rose-200/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
    textClass: 'text-rose-700 dark:text-rose-300',
  },
  converge: {
    label: '端口收敛',
    icon: Network,
    nodeClass: 'bg-violet-50 text-violet-600 border-violet-200/80 dark:bg-violet-500/15 dark:text-violet-300 dark:border-violet-500/30',
    textClass: 'text-violet-700 dark:text-violet-300',
  },
  verify: {
    label: '复测验证',
    icon: ShieldCheck,
    nodeClass: 'bg-sky-50 text-sky-600 border-sky-200/80 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/30',
    textClass: 'text-sky-700 dark:text-sky-300',
  },
  notify: {
    label: '整改催办',
    icon: BellRing,
    nodeClass: 'bg-amber-50 text-amber-600 border-amber-200/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
    textClass: 'text-amber-700 dark:text-amber-300',
  },
  note: {
    label: '协同备注',
    icon: MessageSquarePlus,
    nodeClass: 'bg-indigo-50 text-indigo-600 border-indigo-200/80 dark:bg-indigo-500/15 dark:text-indigo-300 dark:border-indigo-500/30',
    textClass: 'text-indigo-700 dark:text-indigo-300',
  },
  complete: {
    label: '归档闭环',
    icon: CheckCircle2,
    nodeClass: 'bg-emerald-50 text-emerald-600 border-emerald-200/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
};

export function IncidentView() {
  const {
    tickets,
    selectedTicketId,
    setSelectedTicketId,
    deployVulnRule,
    verifyRiskItem,
    convergePortItem,
    notifyWeakPwdItem,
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
  const [statusFilter, setStatusFilter] = useState<TicketStatusFilter>('all');
  const [listPage, setListPage] = useState(1);
  const [listPageSize, setListPageSize] = useState(10);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

  // Detail workbench state
  const [riskGroup, setRiskGroup] = useState<'all' | RiskGroup>('all');
  const [detailSearch, setDetailSearch] = useState('');
  const [detailOnlyOpen, setDetailOnlyOpen] = useState(false);
  const [noteInput, setNoteInput] = useState('');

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
  const [expandedRiskId, setExpandedRiskId] = useState<string | null>(null);
  const [ruleMenuItemId, setRuleMenuItemId] = useState<string | null>(null);
  const [notifyModalOpen, setNotifyModalOpen] = useState(false);
  const [notifyChannel, setNotifyChannel] = useState('企业微信 + 邮件');
  const [notifyRecipient, setNotifyRecipient] = useState('');
  const [notifyNote, setNotifyNote] = useState('');
  const [completeModalOpen, setCompleteModalOpen] = useState(false);
  const [closingSummary, setClosingSummary] = useState('');
  const [autoCloseRemaining, setAutoCloseRemaining] = useState(false);

  const [createModalOpen, setCreateModalOpen] = useState(false);

  const selectedTicket = useMemo(
    () => tickets.find((t) => t.id === selectedTicketId) ?? null,
    [tickets, selectedTicketId]
  );

  useEffect(() => {
    setRiskGroup('all');
    setDetailSearch('');
    setDetailOnlyOpen(false);
    setNoteInput('');
    setVerifyModal(null);
    setConvergeModal(null);
    setExpandedRiskId(null);
    setRuleMenuItemId(null);
    setNotifyModalOpen(false);
    setCompleteModalOpen(false);
  }, [selectedTicketId]);

  useEffect(() => {
    if (!ruleMenuItemId) return;
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (target?.closest('[data-rule-menu-root="true"]')) return;
      setRuleMenuItemId(null);
    };
    document.addEventListener('mousedown', onPointerDown);
    return () => document.removeEventListener('mousedown', onPointerDown);
  }, [ruleMenuItemId]);

  // Filtered tickets
  const matchingTickets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return tickets.filter((t) => {
      if (scopeFilter !== 'all' && t.ticketScope !== scopeFilter) return false;
      if (sourceFilter !== 'all' && t.sourceModule !== sourceFilter) return false;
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
            : r.account.toLowerCase().includes(q) || r.title.toLowerCase().includes(q)
        )
      );
    });
  }, [tickets, searchQuery, scopeFilter, sourceFilter]);

  const filteredTickets = useMemo(() => {
    if (statusFilter === 'all') return matchingTickets;
    if (statusFilter === 'active') {
      return matchingTickets.filter(
        (ticket) => ticket.status === 'in-progress' || ticket.status === 'notified'
      );
    }
    return matchingTickets.filter((ticket) => ticket.status === statusFilter);
  }, [matchingTickets, statusFilter]);

  const listTotalPages = Math.max(1, Math.ceil(filteredTickets.length / listPageSize));
  const safeListPage = Math.min(listPage, listTotalPages);
  const pagedTickets = useMemo(() => {
    const start = (safeListPage - 1) * listPageSize;
    return filteredTickets.slice(start, start + listPageSize);
  }, [filteredTickets, safeListPage, listPageSize]);

  const listKpi = useMemo(() => {
    const pendingCount = tickets.filter((t) => t.status === 'pending').length;
    const inProgressCount = tickets.filter((t) => t.status === 'in-progress').length;
    const notifiedCount = tickets.filter((t) => t.status === 'notified').length;
    const completedCount = tickets.filter((t) => t.status === 'completed').length;
    let openItems = 0;
    let openVulns = 0;
    let openPorts = 0;
    let openWeak = 0;
    tickets.forEach((t) => {
      const p = computeTicketProgress(t);
      openItems += p.openCount;
      openVulns += p.vulnOpen;
      openPorts += p.portOpen;
      openWeak += p.weakOpen;
    });
    return {
      pendingCount,
      inProgressCount,
      notifiedCount,
      completedCount,
      activeCount: inProgressCount + notifiedCount,
      openItems,
      openVulns,
      openPorts,
      openWeak,
    };
  }, [tickets]);

  // Detail workbench computed items
  const ticketProgress = useMemo(
    () => (selectedTicket ? computeTicketProgress(selectedTicket) : null),
    [selectedTicket]
  );

  const visibleRiskItems = useMemo(() => {
    if (!selectedTicket) return [];
    const q = detailSearch.trim().toLowerCase();
    return selectedTicket.riskItems.filter((item) => {
      if (riskGroup !== 'all' && getRiskGroup(item) !== riskGroup) return false;
      if (detailOnlyOpen && isClosedRisk(item)) return false;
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
  }, [selectedTicket, riskGroup, detailSearch, detailOnlyOpen]);

  const handleCopyIp = (ip: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ip).catch(() => {});
    }
    setCopiedIp(ip);
    setTimeout(() => setCopiedIp(null), 1400);
  };

  const handleOpenTicket = (ticket: IncidentTicket) => {
    setSelectedTicketId(ticket.id);
  };

  const handleSubmitNote = () => {
    if (!selectedTicket || !noteInput.trim()) return;
    addTicketActivityNote(selectedTicket.id, noteInput);
    setNoteInput('');
    pushToast('success', '已记录处置进展', '操作记录已同步写入活动时间线。');
  };

  if (selectedTicket && ticketProgress) {
    const statusMeta = STATUS_META[selectedTicket.status];
    const ScopeIcon = INCIDENT_SCOPE_ICONS[selectedTicket.ticketScope];
    const isWholeAsset = selectedTicket.ticketScope === 'ip-comprehensive';
    const singleItem = isWholeAsset ? undefined : selectedTicket.riskItems[0];
    const readOnly = selectedTicket.status === 'completed';

    const openVerify = (item: IncidentRiskItem) =>
      setVerifyModal({ ticketId: selectedTicket.id, item });
    const openConverge = (item: IncidentPortRisk) =>
      setConvergeModal({
        ticketId: selectedTicket.id,
        portItem: item,
        mode: 'Agent 微隔离（白名单+ALL黑名单）',
      });
    const openNotification = () => {
      setNotifyRecipient(selectedTicket.owner);
      setNotifyNote(
        singleItem
          ? `请处理资产 ${selectedTicket.assetIp} 的${INCIDENT_SCOPE_LABELS[selectedTicket.ticketScope]}：${getIncidentRiskTitle(singleItem)}。`
          : `请处理资产 ${selectedTicket.assetIp}（${selectedTicket.hostname}）的 ${ticketProgress.openCount} 项待闭环风险。`
      );
      setNotifyModalOpen(true);
    };

    const renderRiskStatusLabel = (item: IncidentRiskItem) => {
      let label: string;
      let tone: 'closed' | 'pending' | 'attention' | 'active' | 'notified';

      if (item.dimension === 'vuln') {
        label = vulnStatusLabel(item);
        tone = ({ open: 'attention', ruled: 'active', converged: 'closed', resolved: 'closed' } as const)[
          item.status
        ];
      } else if (item.dimension === 'port') {
        label = { open: '未收敛', converged: '已收敛', resolved: '已关闭' }[item.status];
        tone = item.status === 'open' ? 'pending' : 'closed';
      } else {
        label = item.status === 'resolved' ? '已改密关闭' : item.notified ? '已催办改密' : '待整改';
        tone = item.status === 'resolved' ? 'closed' : item.notified ? 'notified' : 'pending';
      }

      const tones = {
        closed: 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300',
        pending: 'bg-amber-50 text-amber-800 dark:bg-amber-500/12 dark:text-amber-300',
        attention: 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300',
        active: 'bg-violet-50 text-violet-700 dark:bg-violet-500/12 dark:text-violet-300',
        notified: 'bg-sky-50 text-sky-700 dark:bg-sky-500/12 dark:text-sky-300',
      };

      const dotTones = {
        closed: 'bg-emerald-500',
        pending: 'bg-amber-500',
        attention: 'bg-rose-500',
        active: 'bg-violet-500',
        notified: 'bg-sky-500',
      };

      return (
        <span className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-[11px] font-semibold ${tones[tone]}`}>
          {tone === 'closed' ? (
            <CheckCircle2 aria-hidden="true" className="size-3 shrink-0" />
          ) : (
            <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${dotTones[tone]}`} />
          )}
          {label}
        </span>
      );
    };

    const toggleRiskExpand = (itemId: string) => {
      setExpandedRiskId((prev) => (prev === itemId ? null : itemId));
      setRuleMenuItemId(null);
    };

    const renderPortLinkedVulnList = (port: IncidentPortRisk) => {
      const linkedVulns = resolvePortLinkedVulns(selectedTicket, port);
      const target = `${formatAssetHost(selectedTicket.assetIp)}:${port.port}`;

      if (linkedVulns.length === 0) {
        return (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            当前端口暂无关联漏洞明细。
          </p>
        );
      }

      return (
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-slate-600 dark:text-slate-300">
            <span>端口关联漏洞明细</span>
            <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
              {linkedVulns.length} 项
            </span>
          </div>
          <ul className="divide-y divide-slate-200/70 rounded-xl border border-slate-200/75 bg-white/80 dark:divide-white/[0.06] dark:border-white/[0.06] dark:bg-white/[0.02]">
            {linkedVulns.map((vuln) => (
              <li key={vuln.id} className="p-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <VulnLevelText level={vuln.severity} />
                      <p className="min-w-0 text-[13px] font-semibold leading-5 text-slate-900 dark:text-white">
                        {vuln.title}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                      {vuln.cve && (
                        <>
                          <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                            {vuln.cve}
                          </span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                        </>
                      )}
                      <span>{inferVulnRiskType(vuln.title, vuln.description)}</span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono tabular-nums">{target}</span>
                    </div>
                  </div>
                  <span className="shrink-0 text-[11.5px] font-medium text-slate-600 dark:text-slate-300">
                    {vulnStatusLabel(vuln)}
                  </span>
                </div>
                <div className="mt-2.5 grid grid-cols-1 gap-2.5 border-t border-slate-200/60 pt-2.5 text-[12px] leading-relaxed dark:border-white/[0.05] md:grid-cols-2">
                  <div>
                    <span className="font-medium text-slate-400 dark:text-slate-500">漏洞描述：</span>
                    <span className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                      {vuln.description || '暂无漏洞描述'}
                    </span>
                  </div>
                  <div>
                    <span className="font-medium text-slate-400 dark:text-slate-500">修复建议：</span>
                    <span className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                      {vuln.remediation || '暂无修复建议'}
                    </span>
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </div>
      );
    };

    const renderRiskDetailPanel = (item: IncidentRiskItem) => {
      if (item.dimension === 'vuln') {
        return (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
              <span>
                受影响组件：<strong className="font-medium text-slate-700 dark:text-slate-200">{item.component || '—'}</strong>
              </span>
              <span>
                CVSS 评分：<strong className="font-mono tabular-nums text-slate-800 dark:text-slate-100">{item.cvss.toFixed(1)}</strong>
              </span>
              <span>
                风险类型：<strong className="font-medium text-slate-700 dark:text-slate-200">{inferVulnRiskType(item.title, item.description)}</strong>
              </span>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
                <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">漏洞描述</p>
                <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                  {item.description || '暂无漏洞描述'}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
                <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">修复建议</p>
                <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                  {item.remediation || '暂无修复建议'}
                </p>
              </div>
            </div>
          </div>
        );
      }
      if (item.dimension === 'port') {
        return (
          <div className="space-y-3.5">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
                <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">暴露成因</p>
                <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                  {item.reason}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
                <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">收敛建议</p>
                <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                  {item.remediation}
                </p>
              </div>
            </div>
            {renderPortLinkedVulnList(item)}
          </div>
        );
      }
      return (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
            <span>
              风险账号：<strong className="font-mono font-medium text-slate-800 dark:text-slate-100">{item.account}</strong>
            </span>
            <span>
              脱敏口令：<strong className="font-mono text-slate-800 dark:text-slate-100">{item.maskedSecret}</strong>
            </span>
            <span>
              暴露协议：<strong className="font-medium text-slate-700 dark:text-slate-200">{item.protocol}</strong>
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">风险描述</p>
              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.description || '口令强度不足或复用默认凭据，存在未授权接入风险。'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/75 bg-white/80 p-3 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <p className="text-[11px] font-semibold text-slate-400 dark:text-slate-500">整改建议</p>
              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.remediation}
              </p>
            </div>
          </div>
        </div>
      );
    };

    const renderVulnRuleButton = (item: Extract<IncidentRiskItem, { dimension: 'vuln' }>) => {
      const isOpen = ruleMenuItemId === item.id;
      const ruleType = item.ruleAction === 'block' ? '阻断' : item.ruleAction === 'alert' ? '告警' : '暂无规则';
      const buttonClass =
        ruleType === '阻断'
          ? 'border-emerald-300/80 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:border-emerald-500/35 dark:text-emerald-300'
          : ruleType === '告警'
            ? 'border-amber-300/80 bg-amber-500/10 text-amber-700 hover:bg-amber-500/15 dark:border-amber-500/35 dark:text-amber-300'
            : 'border-violet-500/40 bg-violet-600 text-white hover:bg-violet-700';

      return (
        <div className="relative" data-rule-menu-root="true">
          <button
            type="button"
            aria-haspopup="menu"
            aria-expanded={isOpen}
            onClick={(e) => {
              e.stopPropagation();
              setRuleMenuItemId(isOpen ? null : item.id);
            }}
            className={`inline-flex h-[26px] items-center gap-1 whitespace-nowrap rounded-lg border px-2.5 text-xs font-medium transition-colors ${buttonClass}`}
          >
            {ruleType === '阻断' ? (
              <ShieldBan className="size-3 shrink-0" aria-hidden="true" />
            ) : ruleType === '告警' ? (
              <BellRing className="size-3 shrink-0" aria-hidden="true" />
            ) : (
              <ShieldAlert className="size-3 shrink-0" aria-hidden="true" />
            )}
            <span>{ruleType === '暂无规则' ? '下发规则' : `规则：${ruleType}`}</span>
            <ChevronDown className={`size-3 shrink-0 transition-transform ${isOpen ? 'rotate-180' : ''}`} aria-hidden="true" />
          </button>
          {isOpen && (
            <div
              role="menu"
              className="absolute right-0 z-20 mt-1 w-36 overflow-hidden rounded-xl border border-slate-200/90 bg-white py-1 shadow-lg dark:border-white/10 dark:bg-[#1A2438]"
            >
              {([
                { value: 'block' as const, label: '下发阻断', Icon: ShieldBan },
                { value: 'alert' as const, label: '下发告警', Icon: BellRing },
              ]).map(({ value, label, Icon }) => (
                <button
                  key={value}
                  type="button"
                  role="menuitem"
                  disabled={item.ruleAction === value}
                  onClick={(e) => {
                    e.stopPropagation();
                    deployVulnRule(selectedTicket.id, item.id, value);
                    setRuleMenuItemId(null);
                    pushToast('success', value === 'block' ? '已下发阻断规则' : '已下发告警规则', item.cve);
                  }}
                  className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:text-slate-200 dark:hover:bg-white/[0.06]"
                >
                  <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                  {label}
                </button>
              ))}
            </div>
          )}
        </div>
      );
    };

    return (
      <div className="flex min-h-0 flex-1 flex-col gap-3.5 lg:overflow-hidden">
        {/* 顶部处置命令栏（无事件编号 / 无 SLA / 无闭环进度） */}
        <header className={`${PANEL_SHELL} shrink-0 px-4 py-3.5 sm:px-5`}>
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/70 pb-2.5 dark:border-white/[0.06]">
            <button
              type="button"
              onClick={() => setSelectedTicketId(null)}
              className="-ml-2 inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100/90 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-white/[0.06] dark:hover:text-white"
            >
              <ArrowLeft className="size-3.5" aria-hidden="true" />
              返回工单列表
            </button>

            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>来源 · {selectedTicket.sourceModule}</span>
              {selectedTicket.lastNotifiedAt && (
                <>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="font-mono text-[11px] tabular-nums">
                    最近催办 {selectedTicket.lastNotifiedAt}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-3">
              <span className={`grid size-10 shrink-0 place-items-center rounded-xl ${SCOPE_STYLES[selectedTicket.ticketScope]}`}>
                <ScopeIcon aria-hidden="true" className="size-4.5" />
              </span>
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h1 className="font-display text-lg font-semibold tracking-tight text-slate-950 dark:text-white sm:text-xl">
                    处置 <span className="font-mono tabular-nums">{selectedTicket.assetIp}</span>
                  </h1>
                  <button
                    type="button"
                    aria-label={`复制 ${selectedTicket.assetIp}`}
                    onClick={() => handleCopyIp(selectedTicket.assetIp)}
                    className="grid size-6 shrink-0 place-items-center rounded-md text-slate-400 transition-colors hover:bg-slate-100 hover:text-violet-700 dark:hover:bg-white/[0.08] dark:hover:text-violet-300"
                  >
                    {copiedIp === selectedTicket.assetIp ? (
                      <Check className="size-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="size-3.5" />
                    )}
                  </button>
                  <IncidentScopeBadge scope={selectedTicket.ticketScope} />
                  <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${statusMeta.textClass}`}>
                    <span className={`size-1.5 rounded-full ${statusMeta.dotClass}`} />
                    {statusMeta.label}
                  </span>
                </div>
                <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-medium text-slate-700 dark:text-slate-200">{selectedTicket.hostname}</span>
                  <span aria-hidden="true" className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                  <span>{selectedTicket.businessUnit}</span>
                  <span aria-hidden="true" className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                  <span>责任人 {selectedTicket.owner}</span>
                </p>
              </div>
            </div>

            <div className="flex shrink-0 flex-wrap items-center gap-2">
              {!readOnly && singleItem?.dimension !== 'weak-password' && (
                <AegisButton
                  variant="outline"
                  size="default"
                  leftIcon={<Mail className="size-3.5" />}
                  onClick={openNotification}
                >
                  通知责任人
                </AegisButton>
              )}
              {readOnly ? (
                <AegisButton
                  variant="outline"
                  size="default"
                  leftIcon={<RotateCcw className="size-3.5" />}
                  onClick={() => {
                    reopenTicket(selectedTicket.id);
                    pushToast('info', '已重新打开工单');
                  }}
                >
                  重开工单
                </AegisButton>
              ) : (
                <AegisButton
                  variant={ticketProgress.openCount === 0 ? 'primary' : 'default'}
                  size="default"
                  leftIcon={<CheckCircle2 className="size-3.5" />}
                  onClick={() => {
                    setClosingSummary('');
                    setAutoCloseRemaining(false);
                    setCompleteModalOpen(true);
                  }}
                >
                  完成工单
                </AegisButton>
              )}
            </div>
          </div>
        </header>

        {/* 双栏处置工作台 */}
        <div className="grid grid-cols-1 items-stretch gap-3.5 lg:min-h-0 lg:flex-1 lg:grid-cols-[minmax(0,1fr)_350px] lg:overflow-hidden xl:grid-cols-[minmax(0,1fr)_376px]">
          {singleItem ? (
            <SingleIncidentRiskPanel
              item={singleItem}
              assetIp={selectedTicket.assetIp}
              relatedVulns={
                singleItem.dimension === 'port'
                  ? resolvePortLinkedVulns(selectedTicket, singleItem)
                  : undefined
              }
              readOnly={readOnly}
              onVerify={() => openVerify(singleItem)}
              onDeployRule={(mode) => {
                deployVulnRule(selectedTicket.id, singleItem.id, mode);
                pushToast('success', mode === 'block' ? '已记录阻断策略' : '已记录告警策略');
              }}
              onConverge={() => {
                if (singleItem.dimension === 'port') openConverge(singleItem);
              }}
              onNotify={openNotification}
            />
          ) : isWholeAsset ? (
            <section className={`${PANEL_SHELL} flex min-h-0 min-w-0 flex-col`}>
              <header className="shrink-0 space-y-3 border-b border-slate-200/75 px-4 py-3.5 dark:border-white/[0.07] sm:px-5">
                <div className="flex flex-wrap items-center justify-between gap-2.5">
                  <div className="flex items-center gap-2">
                    <span className="grid size-6 place-items-center rounded-lg bg-violet-500/10 text-violet-600 dark:bg-violet-500/15 dark:text-violet-300">
                      <Layers3 className="size-3.5" aria-hidden="true" />
                    </span>
                    <h2 className="text-sm font-semibold tracking-tight text-slate-900 dark:text-white">
                      整机风险清单
                    </h2>
                    <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
                      {visibleRiskItems.length} 项
                    </span>
                  </div>

                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <AegisInput
                      value={detailSearch}
                      onChange={(e) => setDetailSearch(e.target.value)}
                      placeholder="搜索 CVE、端口或账号"
                      prefixIcon={<Search className="size-3.5" />}
                      onClear={() => setDetailSearch('')}
                      containerClassName="w-full sm:w-52"
                    />
                    <button
                      type="button"
                      aria-pressed={detailOnlyOpen}
                      onClick={() => setDetailOnlyOpen((v) => !v)}
                      className={`inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xl border px-3 text-xs font-medium transition-colors ${
                        detailOnlyOpen
                          ? 'border-violet-400/70 bg-violet-50/90 text-violet-700 dark:border-violet-400/50 dark:bg-violet-500/15 dark:text-violet-300'
                          : 'border-slate-200/90 bg-white text-slate-600 hover:border-slate-300 dark:border-slate-700/80 dark:bg-slate-900/80 dark:text-slate-300'
                      }`}
                    >
                      {detailOnlyOpen && <Check className="size-3 shrink-0" />}
                      仅待处置
                      <span className="font-mono tabular-nums">{ticketProgress.openCount}</span>
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-1.5" aria-label="整机风险类别" role="group">
                  {[
                    { id: 'all', label: '全部', icon: Layers3, color: 'text-violet-600 dark:text-violet-400' },
                    ...RISK_GROUPS,
                  ].map(({ id, label, icon: Icon, color }) => {
                    const group = id as 'all' | RiskGroup;
                    const active = riskGroup === group;
                    const count =
                      group === 'all'
                        ? ticketProgress.totalCount
                        : selectedTicket.riskItems.filter((item) => getRiskGroup(item) === group).length;
                    return (
                      <button
                        key={id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setRiskGroup(group)}
                        className={`inline-flex h-7 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-violet-500 ${
                          active
                            ? 'border-violet-300/90 bg-violet-50 text-violet-900 dark:border-violet-400/45 dark:bg-violet-500/15 dark:text-violet-200'
                            : 'border-transparent bg-slate-100/75 text-slate-600 hover:bg-slate-100 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:bg-white/[0.07]'
                        }`}
                      >
                        <Icon className={`size-3.5 ${color}`} aria-hidden="true" />
                        {label}
                        <span className="font-mono text-[11px] tabular-nums opacity-75">{count}</span>
                      </button>
                    );
                  })}
                </div>
              </header>

              {visibleRiskItems.length === 0 ? (
                <div className="flex flex-1 items-center justify-center p-10">
                  <AegisEmptyState
                    variant="inline"
                    title="当前维度下暂无匹配风险项"
                    description="可切换上方维度标签或取消「仅待处置」筛选查看全部明细。"
                    actionLabel="查看全部风险项"
                    onAction={() => {
                      setRiskGroup('all');
                      setDetailSearch('');
                      setDetailOnlyOpen(false);
                    }}
                  />
                </div>
              ) : (
                <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 workspace-scroll sm:p-5" role="region" aria-label="整机风险明细">
                  {RISK_GROUPS.map(({ id, label, icon: Icon, color }) => {
                    const groupItems = visibleRiskItems.filter((item) => getRiskGroup(item) === id);
                    if (!groupItems.length) return null;

                    return (
                      <div key={id} className="space-y-2">
                        <div className="flex items-center justify-between px-1">
                          <div className="flex items-center gap-2">
                            <Icon className={`size-3.5 ${color}`} aria-hidden="true" />
                            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                              {label}
                            </h3>
                          </div>
                          <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                            {groupItems.length} 项
                          </span>
                        </div>

                        <ul className="divide-y divide-slate-200/70 overflow-hidden rounded-xl border border-slate-200/80 bg-white/75 dark:divide-white/[0.06] dark:border-white/[0.07] dark:bg-white/[0.02]">
                          {groupItems.map((item) => {
                            const canDispose = !readOnly && !isClosedRisk(item);
                            const showVerify = canDispose && item.dimension !== 'port';
                            const isExpanded = expandedRiskId === item.id;
                            const affectedHost = formatAssetHost(selectedTicket.assetIp);
                            const metaSep = (
                              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                            );

                            return (
                              <li
                                key={item.id}
                                className={isExpanded ? 'bg-slate-50/70 dark:bg-white/[0.025]' : undefined}
                              >
                                <div
                                  role="button"
                                  tabIndex={0}
                                  aria-expanded={isExpanded}
                                  onClick={() => toggleRiskExpand(item.id)}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter' || e.key === ' ') {
                                      e.preventDefault();
                                      toggleRiskExpand(item.id);
                                    }
                                  }}
                                  className="flex cursor-pointer flex-col gap-2.5 px-4 py-3.5 transition-colors hover:bg-slate-50/90 focus-visible:bg-violet-50/40 focus-visible:outline-none dark:hover:bg-white/[0.03] dark:focus-visible:bg-violet-500/[0.06] sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                                >
                                  <div className="min-w-0 flex-1 space-y-1.5">
                                    {item.dimension === 'vuln' && (
                                      <>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                                          <p
                                            className="min-w-0 truncate text-[13.5px] font-semibold leading-5 text-slate-900 dark:text-white"
                                            title={item.title}
                                          >
                                            {item.title}
                                          </p>
                                          {renderRiskStatusLabel(item)}
                                        </div>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                                          <VulnLevelText level={item.severity} />
                                          {item.cve && (
                                            <>
                                              {metaSep}
                                              <span className="font-mono font-medium tabular-nums text-slate-700 dark:text-slate-200">
                                                {item.cve}
                                              </span>
                                            </>
                                          )}
                                          {metaSep}
                                          <span>
                                            目标{' '}
                                            <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                                              {affectedHost}
                                              {item.linkedPort != null ? `:${item.linkedPort}` : ''}
                                            </span>
                                          </span>
                                          {metaSep}
                                          <span>{item.component}</span>
                                        </div>
                                      </>
                                    )}

                                    {item.dimension === 'port' && (
                                      <>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                                          <span className="font-mono text-[13.5px] font-bold tabular-nums text-slate-950 dark:text-white">
                                            :{item.port}
                                          </span>
                                          <p className="min-w-0 truncate text-[13.5px] font-semibold leading-5 text-slate-900 dark:text-white">
                                            {item.service}
                                          </p>
                                          {renderRiskStatusLabel(item)}
                                        </div>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                                          <span
                                            className={`font-medium ${
                                              item.liveness === 'alive'
                                                ? 'text-rose-600 dark:text-rose-400'
                                                : item.liveness === 'dead'
                                                  ? 'text-slate-500 dark:text-slate-400'
                                                  : 'text-amber-600 dark:text-amber-300'
                                            }`}
                                          >
                                            {{ alive: '存活', dead: '不可达', unknown: '待核验' }[item.liveness]}
                                          </span>
                                          {metaSep}
                                          <span>{item.protocol}</span>
                                          {metaSep}
                                          <span>
                                            版本{' '}
                                            <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                                              {item.version || '未知'}
                                            </span>
                                          </span>
                                          {metaSep}
                                          <span>
                                            关联漏洞{' '}
                                            <span className="font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-200">
                                              {resolvePortLinkedVulns(selectedTicket, item).length ||
                                                item.linkedVulnCves.length}
                                            </span>{' '}
                                            项
                                          </span>
                                        </div>
                                      </>
                                    )}

                                    {item.dimension === 'weak-password' && (
                                      <>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                                          <p
                                            className="min-w-0 truncate text-[13.5px] font-semibold leading-5 text-slate-900 dark:text-white"
                                            title={item.title}
                                          >
                                            {item.title}
                                          </p>
                                          {renderRiskStatusLabel(item)}
                                        </div>
                                        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                                          <span>
                                            账号{' '}
                                            <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                                              {item.account}
                                            </span>
                                          </span>
                                          {metaSep}
                                          <span>
                                            口令{' '}
                                            <span className="font-mono text-slate-700 dark:text-slate-200">
                                              {item.maskedSecret}
                                            </span>
                                          </span>
                                          {metaSep}
                                          <span>{item.protocol}</span>
                                        </div>
                                      </>
                                    )}
                                  </div>

                                  <div
                                    className="flex shrink-0 flex-wrap items-center gap-1.5 sm:flex-nowrap sm:justify-end"
                                    onClick={(e) => e.stopPropagation()}
                                    onKeyDown={(e) => e.stopPropagation()}
                                  >
                                    {canDispose && item.dimension === 'vuln' && renderVulnRuleButton(item)}

                                    {!readOnly && item.dimension === 'port' && item.status === 'open' && (
                                      <AegisButton
                                        variant="subtle"
                                        size="table"
                                        onClick={() => openConverge(item)}
                                      >
                                        收敛
                                      </AegisButton>
                                    )}

                                    {canDispose && item.dimension === 'weak-password' && (
                                      <AegisButton
                                        variant="outline"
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

                                    {showVerify && (
                                      <AegisButton
                                        variant="outline"
                                        size="table"
                                        leftIcon={<ShieldCheck className="size-3.5" />}
                                        onClick={() => openVerify(item)}
                                      >
                                        复测
                                      </AegisButton>
                                    )}

                                    <AegisButton
                                      variant="ghost"
                                      size="table"
                                      rightIcon={
                                        <ChevronDown
                                          className={`size-3.5 transition-transform ${
                                            isExpanded ? 'rotate-180' : ''
                                          }`}
                                        />
                                      }
                                      onClick={() => toggleRiskExpand(item.id)}
                                    >
                                      {isExpanded ? '收起' : '详情'}
                                    </AegisButton>
                                  </div>
                                </div>

                                {isExpanded && (
                                  <div className="border-t border-slate-200/70 bg-slate-50/75 px-4 py-3.5 dark:border-white/[0.06] dark:bg-white/[0.02]">
                                    {renderRiskDetailPanel(item)}
                                  </div>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          ) : (
            <AegisEmptyState
              variant="inline"
              title="工单缺少风险记录"
              description="请返回来源页面查看该资产的风险记录。"
            />
          )}

          {/* 右侧活动记录栏 */}
          <aside className={`${PANEL_SHELL} flex min-h-[380px] min-w-0 flex-col lg:min-h-0`}>
            <header className="flex shrink-0 items-center justify-between gap-2 border-b border-slate-200/75 px-4 py-3.5 dark:border-white/[0.07]">
              <div className="flex items-center gap-2">
                <span className="grid size-7 place-items-center rounded-lg bg-violet-500/10 text-violet-600 dark:bg-violet-500/15 dark:text-violet-300">
                  <History className="size-3.5" />
                </span>
                <div>
                  <h2 className="text-sm font-semibold tracking-tight text-slate-900 dark:text-white">
                    活动记录
                  </h2>
                </div>
              </div>
              <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-slate-500 dark:bg-white/[0.06] dark:text-slate-400">
                {selectedTicket.activities.length} 条
              </span>
            </header>

            <ol className="min-h-0 flex-1 space-y-0 overflow-y-auto px-4 py-4 workspace-scroll">
              {selectedTicket.activities.map((act, index) => {
                const meta = ACTIVITY_META[act.category];
                const NodeIcon = meta.icon;
                const isLast = index === selectedTicket.activities.length - 1;
                return (
                  <li key={act.id} className="relative flex gap-3 pb-4 last:pb-1">
                    <div className="relative flex w-6 shrink-0 flex-col items-center">
                      <span
                        aria-hidden="true"
                        className={`grid size-6 shrink-0 place-items-center rounded-full border shadow-xs ${meta.nodeClass}`}
                      >
                        <NodeIcon className="size-3" />
                      </span>
                      {!isLast && (
                        <span
                          aria-hidden="true"
                          className="mt-1.5 w-px flex-1 bg-gradient-to-b from-slate-300/90 via-slate-200/80 to-transparent dark:from-white/15 dark:via-white/[0.07]"
                        />
                      )}
                    </div>

                    <div className="min-w-0 flex-1 pt-0.5">
                      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
                        <div className="flex items-center gap-1.5 text-xs">
                          <span className={`font-semibold ${meta.textClass}`}>{meta.label}</span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="font-medium text-slate-700 dark:text-slate-200">
                            {act.actor}
                          </span>
                        </div>
                        <time
                          dateTime={act.time.replace(' ', 'T')}
                          className="font-mono text-[10.5px] tabular-nums text-slate-400 dark:text-slate-500"
                        >
                          {act.time}
                        </time>
                      </div>

                      <div className="mt-1.5 rounded-xl border border-slate-200/70 bg-slate-50/75 px-3 py-2.5 dark:border-white/[0.06] dark:bg-white/[0.025]">
                        <p className="break-words text-[12.5px] font-medium leading-5 text-slate-800 dark:text-slate-100">
                          {act.summary}
                        </p>
                        {act.detail && (
                          <p className="mt-1.5 border-t border-slate-200/60 pt-1.5 break-words text-[11.5px] leading-relaxed text-slate-500 dark:border-white/[0.05] dark:text-slate-400">
                            {act.detail}
                          </p>
                        )}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ol>

            <div className="shrink-0 space-y-2 border-t border-slate-200/75 bg-slate-50/65 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.02]">
              <AegisTextarea
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                    e.preventDefault();
                    handleSubmitNote();
                  }
                }}
                rows={2}
                placeholder="记录排查结论、处置措施或变更单号"
                aria-label="添加处置记录"
              />
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  Ctrl / ⌘ + Enter 提交
                </span>
                <AegisButton
                  variant="primary"
                  size="default"
                  disabled={!noteInput.trim()}
                  leftIcon={<Send className="size-3.5" />}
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
          title="记录风险复测结果"
          footer={
            <AegisButton variant="default" onClick={() => setVerifyModal(null)}>
              取消
            </AegisButton>
          }
        >
          {verifyModal && (
            <div className="space-y-4">
              <div className="space-y-1 rounded-xl border border-slate-200/80 bg-slate-50/85 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.03]">
                <p className="text-xs font-semibold text-slate-900 dark:text-white">
                  {verifyModal.item.dimension === 'vuln'
                    ? `${verifyModal.item.cve} · ${verifyModal.item.title}`
                    : verifyModal.item.dimension === 'port'
                      ? `端口 :${verifyModal.item.port} (${verifyModal.item.protocol})`
                      : `${verifyModal.item.title} (${verifyModal.item.account})`}
                </p>
                <p className="text-[11.5px] leading-relaxed text-slate-500 dark:text-slate-400">
                  {verifyModal.item.remediation}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <AegisButton
                  variant="primary"
                  leftIcon={<CheckCircle2 className="size-4" />}
                  onClick={() => {
                    verifyRiskItem(verifyModal.ticketId, verifyModal.item.id, 'fixed');
                    pushToast('success', '复测验证通过', '该风险项已标记为闭环状态');
                    setVerifyModal(null);
                  }}
                >
                  已修复 / 风险消除
                </AegisButton>
                <AegisButton
                  variant="danger"
                  leftIcon={<ShieldAlert className="size-4" />}
                  onClick={() => {
                    verifyRiskItem(verifyModal.ticketId, verifyModal.item.id, 'still-exists');
                    pushToast('warning', '复测仍检出风险', '已记录复测异常，请继续推动整改');
                    setVerifyModal(null);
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
            convergeModal ? `收敛暴露端口 :${convergeModal.portItem.port}` : '端口收敛'
          }
          subtitle={
            isWholeAsset
              ? '同时更新关联漏洞的暴露面状态'
              : '收敛所选端口的入向访问'
          }
          footer={
            convergeModal && (
              <>
                <AegisButton variant="default" onClick={() => setConvergeModal(null)}>
                  取消
                </AegisButton>
                <AegisButton
                  variant="primary"
                  leftIcon={<ShieldBan className="size-3.5" />}
                  onClick={() => {
                    convergePortItem(
                      convergeModal.ticketId,
                      convergeModal.portItem.id,
                      convergeModal.mode
                    );
                    pushToast(
                      'success',
                      `端口 :${convergeModal.portItem.port} 收敛成功`,
                      `收敛策略 ${convergeModal.mode}`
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
              <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/85 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.03]">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                    {selectedTicket.assetIp}:{convergeModal.portItem.port}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {convergeModal.portItem.protocol}
                    {isWholeAsset &&
                      ` · 关联 ${convergeModal.portItem.linkedVulnCves.length} 项漏洞`}
                  </span>
                </div>
                <p className="leading-relaxed text-slate-600 dark:text-slate-300">
                  {convergeModal.portItem.reason}
                </p>
              </div>

              <div className="space-y-2">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-200">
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
                    className={`flex w-full items-center justify-between rounded-xl border px-3.5 py-2.5 text-left transition-colors ${
                      convergeModal.mode === opt
                        ? 'border-violet-500/70 bg-violet-50/70 font-medium text-violet-800 dark:bg-violet-500/15 dark:text-violet-200'
                        : 'border-slate-200/85 text-slate-700 hover:border-slate-300 dark:border-white/[0.08] dark:text-slate-300'
                    }`}
                  >
                    <span>{opt}</span>
                    {convergeModal.mode === opt && (
                      <Check className="size-3.5 shrink-0 text-violet-600 dark:text-violet-300" />
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}
        </AegisModal>

        {/* MODAL: 通知责任人 */}
        <AegisModal
          open={notifyModalOpen}
          onClose={() => setNotifyModalOpen(false)}
          size="standard"
          title="发送限期整改通知"
          subtitle={`资产 ${selectedTicket.assetIp} · ${selectedTicket.hostname}`}
          footer={
            <>
              <AegisButton variant="default" onClick={() => setNotifyModalOpen(false)}>
                取消
              </AegisButton>
              <AegisButton
                variant="primary"
                leftIcon={<Send className="size-3.5" />}
                onClick={() => {
                  sendTicketNotification(
                    selectedTicket.id,
                    notifyChannel,
                    notifyRecipient.trim() || selectedTicket.owner,
                    selectedTicket.slaDeadline,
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
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="block font-medium text-slate-700 dark:text-slate-200">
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
                <label className="block font-medium text-slate-700 dark:text-slate-200">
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
              <label className="block font-medium text-slate-700 dark:text-slate-200">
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
          title="确认完成并归档"
          subtitle={`资产 ${selectedTicket.assetIp} · ${selectedTicket.hostname}`}
          footer={
            <>
              <AegisButton variant="default" onClick={() => setCompleteModalOpen(false)}>
                取消
              </AegisButton>
              <AegisButton
                variant="primary"
                leftIcon={<CheckCircle2 className="size-3.5" />}
                disabled={ticketProgress.openCount > 0 && !autoCloseRemaining}
                onClick={() => {
                  completeTicket(
                    selectedTicket.id,
                    ticketProgress.openCount > 0 ? autoCloseRemaining : false,
                    closingSummary
                  );
                  setCompleteModalOpen(false);
                  pushToast(
                    'success',
                    '工单已完成归档',
                    '归档记录已同步写入活动时间线。'
                  );
                }}
              >
                确认完成
              </AegisButton>
            </>
          }
        >
          <div className="space-y-3.5 text-xs">
            {ticketProgress.openCount > 0 ? (
              <div className="space-y-2 rounded-xl border border-amber-200/80 bg-amber-50/75 p-3.5 dark:border-amber-500/30 dark:bg-amber-500/10">
                <div className="flex items-center gap-2 font-semibold text-amber-800 dark:text-amber-300">
                  <AlertTriangle className="size-4 shrink-0" />
                  <span>
                    {isWholeAsset
                      ? `尚有 ${ticketProgress.openCount} 项待处置`
                      : '此风险尚未处置完成'}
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
              <div className="flex items-center gap-2 rounded-xl border border-emerald-200/80 bg-emerald-50/75 p-3.5 font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
                <CheckCircle2 className="size-4 shrink-0" />
                <span>
                  全部 {ticketProgress.totalCount} 项风险均已完成处置，可安全归档。
                </span>
              </div>
            )}

            <div className="space-y-1.5">
              <label className="block font-medium text-slate-700 dark:text-slate-200">
                结单总结与复测说明（可选）
              </label>
              <AegisTextarea
                value={closingSummary}
                onChange={(e) => setClosingSummary(e.target.value)}
                rows={3}
                placeholder="记录本次整改措施与复测结论"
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
  const hasActiveFilters =
    Boolean(searchQuery) ||
    scopeFilter !== 'all' ||
    sourceFilter !== 'all' ||
    statusFilter !== 'all';

  return (
    <div className="flex min-w-0 flex-col gap-4 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      {/* 极简页头（与两高一弱 / 暴露面页面统一） */}
      <div className="flex shrink-0 flex-wrap items-end justify-between gap-3 border-b border-slate-200/80 pb-3 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="font-display text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
            事件管理
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            关键漏洞规则与复测 · 高危端口微隔离收敛 · 弱口令限期改密跟踪
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <AegisButton
            variant="ghost"
            size="table"
            leftIcon={
              kpiCollapsed ? (
                <ChevronDown className="size-3.5" />
              ) : (
                <ChevronUp className="size-3.5" />
              )
            }
            onClick={() => setKpiCollapsed((prev) => !prev)}
          >
            {kpiCollapsed ? '展开概览' : '收起概览'}
          </AegisButton>
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<Plus className="size-3.5" />}
            onClick={() => setCreateModalOpen(true)}
          >
            生成工单
          </AegisButton>
        </div>
      </div>

      {/* 顶部 4 指标概览（参考两高一弱页面样式，支持收起为单行摘要条） */}
      {kpiCollapsed ? (
        <section
          aria-label="事件管理概览收起摘要"
          className="flex shrink-0 flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-slate-200/90 bg-white/92 px-4 py-2.5 backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'));
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'pending'
                  ? 'font-semibold text-amber-600 dark:text-amber-400'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
              }`}
            >
              <ClipboardList className="size-3.5 shrink-0 text-amber-500" />
              <span>待处理</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {listKpi.pendingCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter((prev) => (prev === 'active' ? 'all' : 'active'));
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'active' ||
                statusFilter === 'in-progress' ||
                statusFilter === 'notified'
                  ? 'font-semibold text-violet-600 dark:text-violet-400'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
              }`}
            >
              <ShieldAlert className="size-3.5 shrink-0 text-violet-500" />
              <span>处置与催办</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {listKpi.activeCount}
              </strong>
              <span className="font-mono text-[11px] text-sky-600/90 dark:text-sky-400/90">
                (已通知 {listKpi.notifiedCount})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter((prev) => (prev === 'completed' ? 'all' : 'completed'));
                setListPage(1);
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                statusFilter === 'completed'
                  ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-600 hover:text-emerald-600 dark:text-slate-300 dark:hover:text-emerald-400'
              }`}
            >
              <CheckCircle2 className="size-3.5 shrink-0 text-emerald-500" />
              <span>已归档</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {listKpi.completedCount}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setStatusFilter('all');
                setListPage(1);
              }}
              className="inline-flex items-center gap-1.5 text-slate-600 transition-colors hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
            >
              <Flame className="size-3.5 shrink-0 text-rose-500" />
              <span>待治风险</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {listKpi.openItems}
              </strong>
              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                (漏洞 {listKpi.openVulns} · 端口 {listKpi.openPorts} · 弱口令 {listKpi.openWeak})
              </span>
            </button>
          </div>

          <button
            type="button"
            onClick={() => setKpiCollapsed(false)}
            className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-slate-500 transition-colors hover:text-violet-600 dark:text-slate-400 dark:hover:text-violet-300"
          >
            <span>展开指标卡</span>
            <ChevronDown className="size-3.5" />
          </button>
        </section>
      ) : (
        <section
          aria-label="事件管理工单概览"
          className="grid shrink-0 grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4"
        >
          {/* 指标 1: 待处理工单 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'));
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'pending' ? 'all' : 'pending'));
                setListPage(1);
              }
            }}
            className={`cursor-pointer rounded-2xl border bg-white/92 px-4 py-3.5 text-left backdrop-blur-xl transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 dark:bg-[#161F33]/88 ${
              statusFilter === 'pending'
                ? 'border-amber-300/90 shadow-sm dark:border-amber-500/45'
                : 'border-slate-200/90 hover:border-slate-300 dark:border-white/[0.08] dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ClipboardList className="size-3.5 shrink-0 text-amber-500" />
                <span>待处理工单</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">需优先研判</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold tabular-nums leading-none text-slate-900 dark:text-white">
                {listKpi.pendingCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">单</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>待治风险 {listKpi.openItems} 项</span>
            </div>
          </div>

          {/* 指标 2: 处置与催办中 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter((prev) => (prev === 'active' ? 'all' : 'active'));
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'active' ? 'all' : 'active'));
                setListPage(1);
              }
            }}
            className={`cursor-pointer rounded-2xl border bg-white/92 px-4 py-3.5 text-left backdrop-blur-xl transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 dark:bg-[#161F33]/88 ${
              statusFilter === 'active' ||
              statusFilter === 'in-progress' ||
              statusFilter === 'notified'
                ? 'border-violet-300/90 shadow-sm dark:border-violet-500/45'
                : 'border-slate-200/90 hover:border-slate-300 dark:border-white/[0.08] dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="size-3.5 shrink-0 text-violet-500" />
                <span>处置与催办中</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">进行中</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold tabular-nums leading-none text-slate-900 dark:text-white">
                {listKpi.activeCount}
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
                className="font-medium text-violet-600 hover:underline underline-offset-2 dark:text-violet-400"
              >
                处置中 {listKpi.inProgressCount}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setStatusFilter('notified');
                  setListPage(1);
                }}
                className="transition-colors hover:text-sky-600 dark:hover:text-sky-400"
              >
                已通知 {listKpi.notifiedCount}
              </button>
            </div>
          </div>

          {/* 指标 3: 风险项待治 */}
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
            className={`cursor-pointer rounded-2xl border bg-white/92 px-4 py-3.5 text-left backdrop-blur-xl transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 dark:bg-[#161F33]/88 ${
              statusFilter === 'all'
                ? 'border-rose-300/90 shadow-sm dark:border-rose-500/45'
                : 'border-slate-200/90 hover:border-slate-300 dark:border-white/[0.08] dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Flame className="size-3.5 shrink-0 text-rose-500" />
                <span>待治风险项</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">跨工单汇总</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold tabular-nums leading-none text-slate-900 dark:text-white">
                {listKpi.openItems}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">项</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>漏洞 {listKpi.openVulns}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>端口 {listKpi.openPorts}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>弱口令 {listKpi.openWeak}</span>
            </div>
          </div>

          {/* 指标 4: 累计已归档 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setStatusFilter((prev) => (prev === 'completed' ? 'all' : 'completed'));
              setListPage(1);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setStatusFilter((prev) => (prev === 'completed' ? 'all' : 'completed'));
                setListPage(1);
              }
            }}
            className={`cursor-pointer rounded-2xl border bg-white/92 px-4 py-3.5 text-left backdrop-blur-xl transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 dark:bg-[#161F33]/88 ${
              statusFilter === 'completed'
                ? 'border-emerald-300/90 shadow-sm dark:border-emerald-500/45'
                : 'border-slate-200/90 hover:border-slate-300 dark:border-white/[0.08] dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="size-3.5 shrink-0 text-emerald-500" />
                <span>已归档工单</span>
              </span>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400">点击查看</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold tabular-nums leading-none text-emerald-600 dark:text-emerald-400">
                {listKpi.completedCount}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">单</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>全部工单 {tickets.length} 单</span>
            </div>
          </div>
        </section>
      )}

      {/* 表格区：自适应撑满剩余视口高度，内容超出时区域内滚动 */}
      <section className="flex min-w-0 flex-col gap-3 lg:min-h-0 lg:flex-1">
        <div className={`${PANEL_SHELL} flex flex-col lg:min-h-0 lg:flex-1`}>
          <div className="shrink-0 border-b border-slate-200/75 px-4 py-2.5 dark:border-white/[0.07] sm:px-5">
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
              <div className="flex shrink-0 items-center gap-2">
                <h2 className="text-sm font-semibold tracking-tight text-slate-900 dark:text-white">
                  事件跟踪
                </h2>
                <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
                  {filteredTickets.length}
                </span>
              </div>

              <div className="flex min-w-0 flex-wrap items-center justify-end gap-2">
                <AegisSelect
                  value={statusFilter}
                  active={statusFilter !== 'all'}
                  onChange={(v) => {
                    setStatusFilter(v as TicketStatusFilter);
                    setListPage(1);
                  }}
                  variant="standard"
                  options={[
                    { value: 'all', label: '全部状态' },
                    { value: 'pending', label: '待处理' },
                    { value: 'active', label: '处置与催办中' },
                    { value: 'in-progress', label: '处置中' },
                    { value: 'notified', label: '已通知待修' },
                    { value: 'completed', label: '已完成' },
                  ]}
                  className="w-[124px] shrink-0"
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
                    { value: 'all', label: '全部类型' },
                    ...Object.entries(INCIDENT_SCOPE_LABELS).map(([value, label]) => ({
                      value,
                      label,
                    })),
                  ]}
                  className="w-[116px] shrink-0"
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
                  className="w-[112px] shrink-0"
                />

                <AegisInput
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setListPage(1);
                  }}
                  placeholder="搜索 IP / 主机 / CVE"
                  prefixIcon={<Search className="size-3.5" />}
                  aria-label="搜索工单"
                  onClear={() => {
                    setSearchQuery('');
                    setListPage(1);
                  }}
                  containerClassName="w-full sm:w-56"
                />

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={() => {
                      setSearchQuery('');
                      setScopeFilter('all');
                      setSourceFilter('all');
                      setStatusFilter('all');
                      setListPage(1);
                    }}
                    className="shrink-0 whitespace-nowrap px-1.5 text-xs font-medium text-violet-700 hover:underline dark:text-violet-300"
                  >
                    重置
                  </button>
                )}
              </div>
            </div>
          </div>

          {pagedTickets.length === 0 ? (
            <div className="flex min-h-56 flex-1 items-center justify-center px-5 py-10">
              <AegisEmptyState
                variant="inline"
                title="暂无符合条件的事件工单"
                description="试试调整事件类型、状态或搜索条件。"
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
            <div className="workspace-scroll lg:min-h-0 lg:flex-1 lg:overflow-auto">
              <table
                role="table"
                aria-label="事件工单列表"
                className="block w-full border-collapse text-left lg:table lg:min-w-[900px]"
              >
                <thead
                  role="rowgroup"
                  className="sr-only lg:not-sr-only lg:sticky lg:top-0 lg:z-10"
                >
                  <tr
                    role="row"
                    className="h-10 border-b border-slate-200/80 bg-slate-100/75 text-xs font-medium tracking-[0.015em] text-slate-500 backdrop-blur-md dark:border-white/[0.07] dark:bg-[#1a2438]/92 dark:text-slate-400"
                  >
                    <th scope="col" className="w-[24%] py-0 pl-5 pr-3 align-middle">
                      资产 IP / 归属
                    </th>
                    <th scope="col" className="w-[29%] px-3 py-0 align-middle">
                      事件类型 / 处置对象
                    </th>
                    <th scope="col" className="w-[11%] px-3 py-0 align-middle">
                      状态
                    </th>
                    <th scope="col" className="w-[13%] whitespace-nowrap px-3 py-0 align-middle">
                      创建时间
                    </th>
                    <th scope="col" className="w-[13%] whitespace-nowrap px-3 py-0 align-middle">
                      更新时间
                    </th>
                    <th scope="col" className="w-[10%] py-0 pl-2 pr-5 text-right align-middle">
                      操作
                    </th>
                  </tr>
                </thead>
                <tbody
                  role="rowgroup"
                  className="block divide-y divide-slate-200/75 dark:divide-white/[0.06] lg:table-row-group"
                >
                  {pagedTickets.map((ticket) => {
                    const prog = computeTicketProgress(ticket);
                    const sMeta = STATUS_META[ticket.status];
                    const isWholeAsset = ticket.ticketScope === 'ip-comprehensive';
                    const item = isWholeAsset ? undefined : ticket.riskItems[0];
                    const highPorts = ticket.riskItems.filter(
                      (risk) => getRiskGroup(risk) === 'high-port'
                    ).length;
                    const riskCounts = [
                      { label: '漏洞', count: prog.vulnTotal },
                      { label: '弱口令', count: prog.weakTotal },
                      { label: '高危端口', count: highPorts },
                      { label: '常规端口', count: prog.portTotal - highPorts },
                    ].filter((entry) => entry.count > 0);
                    const summary = item ? getIncidentRiskTitle(item) : '风险记录缺失';

                    return (
                      <tr
                        role="row"
                        key={ticket.id}
                        onClick={() => handleOpenTicket(ticket)}
                        className="group/row grid h-auto cursor-pointer grid-cols-2 items-center gap-x-3 gap-y-2 px-4 py-2.5 text-xs transition-colors hover:bg-slate-900/[0.025] focus-within:bg-violet-500/[0.055] dark:hover:bg-white/[0.04] dark:focus-within:bg-violet-500/[0.10] lg:table-row lg:h-16"
                      >
                        <td
                          role="cell"
                          className="col-span-2 block min-w-0 sm:col-span-1 lg:table-cell lg:py-0 lg:pl-5 lg:pr-3 lg:align-middle"
                        >
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span className="truncate font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                              {ticket.assetIp}
                            </span>
                            <button
                              type="button"
                              aria-label={`复制 ${ticket.assetIp}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleCopyIp(ticket.assetIp);
                              }}
                              className="grid size-5 shrink-0 place-items-center rounded text-slate-400 opacity-70 transition-all hover:bg-violet-50 hover:text-violet-700 group-hover/row:opacity-100 focus-visible:opacity-100 focus-visible:outline-2 focus-visible:outline-violet-500 dark:hover:bg-violet-500/15 dark:hover:text-violet-300"
                            >
                              {copiedIp === ticket.assetIp ? (
                                <Check className="size-3 text-emerald-500" />
                              ) : (
                                <Copy className="size-3" />
                              )}
                            </button>
                          </div>
                          <p className="mt-0.5 truncate text-[11px] leading-4 text-slate-500 dark:text-slate-400">
                            <span>{ticket.hostname}</span>
                            <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                            <span>{ticket.businessUnit}</span>
                            <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                            <span>{ticket.owner}</span>
                          </p>
                        </td>

                        <td
                          role="cell"
                          className="col-span-2 block min-w-0 sm:col-span-1 lg:table-cell lg:px-3 lg:py-0 lg:align-middle"
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                            <IncidentScopeBadge scope={ticket.ticketScope} />
                            <span className="text-[11px] text-slate-500 dark:text-slate-400">
                              {ticket.sourceModule}
                            </span>
                          </div>
                          {isWholeAsset ? (
                            <p className="mt-0.5 truncate text-[11.5px] leading-4 text-slate-600 dark:text-slate-300">
                              {riskCounts.map(({ label, count }, idx) => (
                                <span key={label}>
                                  {idx > 0 && (
                                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">
                                      ·
                                    </span>
                                  )}
                                  {label}{' '}
                                  <span className="font-mono font-semibold tabular-nums text-slate-800 dark:text-slate-100">
                                    {count}
                                  </span>
                                </span>
                              ))}
                            </p>
                          ) : (
                            <p className="mt-0.5 truncate text-[12px] font-medium leading-4 text-slate-800 dark:text-slate-100">
                              {summary}
                            </p>
                          )}
                        </td>

                        <td
                          role="cell"
                          className="block lg:table-cell lg:px-3 lg:py-0 lg:align-middle"
                        >
                          <span className="mb-0.5 block text-[11px] text-slate-500 dark:text-slate-400 lg:hidden">
                            状态
                          </span>
                          <span
                            className={`inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-semibold ${sMeta.textClass}`}
                          >
                            <span className={`size-1.5 rounded-full ${sMeta.dotClass}`} />
                            {sMeta.label}
                          </span>
                        </td>

                        <td
                          role="cell"
                          className="block self-center text-slate-600 dark:text-slate-400 lg:table-cell lg:px-3 lg:py-0 lg:align-middle"
                        >
                          <span className="mb-0.5 block text-[11px] text-slate-500 dark:text-slate-400 lg:hidden">
                            创建时间
                          </span>
                          <time
                            dateTime={ticket.createdAt.replace(' ', 'T')}
                            className="font-mono text-[11px] tabular-nums leading-4"
                          >
                            {ticket.createdAt}
                          </time>
                        </td>

                        <td
                          role="cell"
                          className="block self-center text-slate-600 dark:text-slate-400 lg:table-cell lg:px-3 lg:py-0 lg:align-middle"
                        >
                          <span className="mb-0.5 block text-[11px] text-slate-500 dark:text-slate-400 lg:hidden">
                            更新时间
                          </span>
                          <time
                            dateTime={ticket.updatedAt.replace(' ', 'T')}
                            className="font-mono text-[11px] tabular-nums leading-4"
                          >
                            {ticket.updatedAt}
                          </time>
                        </td>

                        <td
                          role="cell"
                          className="block self-center text-right lg:table-cell lg:py-0 lg:pl-2 lg:pr-5 lg:align-middle"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <AegisButton
                            variant={ticket.status === 'completed' ? 'outline' : 'subtle'}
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
        </div>

        {filteredTickets.length > 0 && (
          <div className="shrink-0">
            <AegisPagination
              variant="capsule-bar"
              currentPage={safeListPage}
              totalPages={listTotalPages}
              totalItems={filteredTickets.length}
              pageSize={listPageSize}
              pageSizeOptions={[10, 20, 50, 100]}
              onPageChange={setListPage}
              onPageSizeChange={(s) => {
                setListPageSize(s);
                setListPage(1);
              }}
            />
          </div>
        )}
      </section>

      {createModalOpen && (
        <IncidentCreateModal
          onClose={() => setCreateModalOpen(false)}
          onCreated={(ticket, isNew) => {
            setCreateModalOpen(false);
            setSearchQuery('');
            setScopeFilter('all');
            setSourceFilter('all');
            setStatusFilter('all');
            setListPage(1);
            handleOpenTicket(ticket);
            pushToast(
              isNew ? 'success' : 'info',
              isNew ? '已生成事件工单' : '已打开现有工单',
              ticket.assetIp
            );
          }}
        />
      )}

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
