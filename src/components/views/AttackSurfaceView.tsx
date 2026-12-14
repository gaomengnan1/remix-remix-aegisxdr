import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronRight,
  ClipboardPlus,
  Copy,
  Globe,
  Network,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useIncident } from '../../context/IncidentContext';
import { isAgentInstalled } from '../../data/assetAccessGraph';
import { AegisButton, AegisInput, AegisPagination, AegisSelect } from '../ui';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisEmptyState } from '../aegis/AegisEmptyState';
import { useAegisToast } from '../aegis/AegisToast';
import {
  ConvergenceMethod,
  ConvergenceOutcomeStats,
  MicroSegmentationDrawer,
  MicroSegTargetAsset,
} from './MicroSegmentationDrawer';
import {
  microSegPolicyKey,
  normalizePolicySource,
  type MicroSegDispatch,
  type MicroSegPolicy,
  type MicroSegPolicyInput,
} from './microSegPolicies';
import {
  AttackSurfaceDetailDrawer,
  AttackSurfaceItem,
  buildInitialAttackSurfaceItems,
} from './AttackSurfaceDetailDrawer';

type SurfaceFocusFilter = 'all' | 'exposed' | 'high-port' | 'key-vuln' | 'weak-pwd';
type DispositionTab = 'pending' | 'converged';
type AgentFilter = 'all' | 'installed' | 'uninstalled';
type SortOption = 'vuln-count' | 'key-vuln' | 'exposed' | 'port';

const SORT_OPTIONS = [
  { value: 'vuln-count', label: '按漏洞数量优先' },
  { value: 'key-vuln', label: '按关键漏洞优先' },
  { value: 'exposed', label: '按互联网暴露优先' },
  { value: 'port', label: '按端口号升序' },
];

const AGENT_FILTER_OPTIONS = [
  { value: 'all', label: '全部 Agent' },
  { value: 'installed', label: '已装 Agent' },
  { value: 'uninstalled', label: '未装 Agent' },
];

const FOCUS_FILTER_LABEL: Record<Exclude<SurfaceFocusFilter, 'all'>, string> = {
  exposed: '仅看互联网暴露',
  'high-port': '仅看高危端口',
  'key-vuln': '仅看含关键漏洞',
  'weak-pwd': '仅看含弱口令',
};

function nowStamp() {
  const d = new Date();
  return (
    [
      d.getFullYear(),
      String(d.getMonth() + 1).padStart(2, '0'),
      String(d.getDate()).padStart(2, '0'),
    ].join('-') +
    ' ' +
    [d.getHours(), d.getMinutes()].map((n) => String(n).padStart(2, '0')).join(':')
  );
}

function getKeyVulnCount(item: AttackSurfaceItem) {
  return item.vulns.filter((v) => v.severity === 'key-vuln').length;
}

function computeItemRiskScore(item: AttackSurfaceItem) {
  if (item.status === 'converged') {
    return Math.max(8, item.weakPasswords.length * 10);
  }
  return (
    (item.exposed ? 45 : 18) +
    (item.highRiskPort ? 25 : 0) +
    getKeyVulnCount(item) * 28 +
    item.vulns.length * 8 +
    item.weakPasswords.length * 18
  );
}

function getPortPolicyInputs(
  item: AttackSurfaceItem,
  whitelist: readonly string[]
): MicroSegPolicyInput[] {
  const scope = {
    assetId: item.id,
    portId: item.id,
    destinationPort: item.port,
    protocol: item.protocol,
    direction: 'inbound' as const,
  };
  return [
    ...Array.from(new Set(whitelist), (sourceIp) => ({
      ...scope,
      sourceIp,
      action: 'allow' as const,
    })),
    { ...scope, sourceIp: 'all', action: 'deny' },
  ];
}

function isDefaultDeny(policy: MicroSegPolicyInput) {
  return policy.action === 'deny' && (policy.sourceIp === 'all' || policy.sourceIp === '0.0.0.0/0');
}

function buildSeedPolicies(items: AttackSurfaceItem[]): MicroSegPolicy[] {
  return items
    .flatMap((item) => {
      if (item.status === 'converged' && item.whitelistCidrs?.length) {
        const method: ConvergenceMethod = item.convergenceMethod ?? 'agent-microseg';
        return getPortPolicyInputs(item, item.whitelistCidrs).map((policy) => ({
          ...policy,
          sourceIp: normalizePolicySource(policy.sourceIp) ?? policy.sourceIp,
          id: `${method}:${microSegPolicyKey(policy)}`,
          method,
        }));
      }
      return [];
    });
}

export function AttackSurfaceView() {
  const { pushToast } = useAegisToast();
  const { createAttackSurfaceIncident, setSelectedTicketId } = useIncident();
  const [items, setItems] = useState<AttackSurfaceItem[]>(() => buildInitialAttackSurfaceItems());
  const [policies, setPolicies] = useState<MicroSegPolicy[]>(() =>
    buildSeedPolicies(buildInitialAttackSurfaceItems())
  );
  const policiesRef = useRef(policies);

  // 处置状态、快捷维度联动筛选、Agent 筛选、搜索与排序（默认漏洞数最高在前，同数按关键漏洞数排序）
  const [focusFilter, setFocusFilter] = useState<SurfaceFocusFilter>('all');
  const [disposition, setDisposition] = useState<DispositionTab>('pending');
  const [agentFilter, setAgentFilter] = useState<AgentFilter>('all');
  const [keyword, setKeyword] = useState('');
  const [sortBy, setSortBy] = useState<SortOption>('vuln-count');

  // 详情抽屉 & 微隔离收敛抽屉（与两高一弱完全一致）
  const [detailItemId, setDetailItemId] = useState<string | null>(null);
  const [microSegState, setMicroSegState] = useState<{
    open: boolean;
    itemId: string | null;
    startView?: 'policies';
  }>({
    open: false,
    itemId: null,
  });
  const [copiedIp, setCopiedIp] = useState<string | null>(null);

  const detailItem = useMemo(
    () => (detailItemId ? items.find((item) => item.id === detailItemId) ?? null : null),
    [detailItemId, items]
  );

  // 映射到 MicroSegmentationDrawer 所需的 MicroSegTargetAsset[]（已安装/未安装 Agent 统一走同一微隔离抽屉）
  const microSegTargets = useMemo<MicroSegTargetAsset[]>(() => {
    if (!microSegState.open || !microSegState.itemId) return [];
    const targetItem = items.find((i) => i.id === microSegState.itemId);
    if (!targetItem) return [];
    const installed = isAgentInstalled(targetItem.agentStatus);

    return [
      {
        assetId: targetItem.id,
        ip: targetItem.ip,
        hostname: targetItem.hostname,
        agentInstalled: installed,
        agentVersion: targetItem.agentVersion,
        currentRiskScore: computeItemRiskScore(targetItem),
        ports: [
          {
            id: targetItem.id,
            port: targetItem.port,
            protocol: targetItem.protocol,
            portType: targetItem.portType,
            externalEndpoint: targetItem.publicEndpoints[0] ?? '未记录',
            isPublicExposed: targetItem.exposed,
            convergenceEligible: true,
            linkedVulns: targetItem.vulns.map((v) => ({
              id: v.id,
              cve: v.cve,
              title: v.title,
              severity: v.severity,
              status:
                targetItem.status === 'converged'
                  ? 'converged'
                  : v.lifecycleState === '已修复'
                  ? 'resolved'
                  : v.lifecycleState === '已下发规则'
                  ? 'mitigated'
                  : 'open',
            })),
            peers: targetItem.inboundPeers,
          },
        ],
      },
    ];
  }, [microSegState, items]);

  const scopedPolicies = useMemo(() => {
    if (!microSegState.itemId) return [];
    return policies.filter((policy) => policy.assetId === microSegState.itemId);
  }, [microSegState.itemId, policies]);

  // 顶部 4 指标概览统计
  const kpiStats = useMemo(() => {
    const pending = items.filter((i) => i.status === 'pending');
    const converged = items.filter((i) => i.status === 'converged');

    const pendingExposed = pending.filter((i) => i.exposed).length;
    const pendingInternal = pending.length - pendingExposed;
    const pendingHighPort = pending.filter((i) => i.highRiskPort).length;
    const pendingHighPortPublic = pending.filter((i) => i.highRiskPort && i.exposed).length;
    const pendingWithKeyVuln = pending.filter((i) => getKeyVulnCount(i) > 0).length;
    const pendingWithWeakPwd = pending.filter((i) => i.weakPasswords.length > 0).length;
    const pendingWithVulnOrWeak = pending.filter(
      (i) => i.vulns.length > 0 || i.weakPasswords.length > 0
    ).length;

    const convergedAgent = converged.filter((i) => i.convergenceMethod !== 'bypass-policy').length;
    const convergedBypass = converged.filter((i) => i.convergenceMethod === 'bypass-policy').length;

    return {
      pendingTotal: pending.length,
      pendingExposed,
      pendingInternal,
      pendingHighPort,
      pendingHighPortPublic,
      pendingWithKeyVuln,
      pendingWithWeakPwd,
      pendingWithVulnOrWeak,
      convergedTotal: converged.length,
      convergedAgent,
      convergedBypass,
    };
  }, [items]);

  const filteredItems = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const matched = items.filter((item) => {
      if (item.status !== disposition) return false;

      if (focusFilter === 'exposed' && !item.exposed) return false;
      if (focusFilter === 'high-port' && !item.highRiskPort) return false;
      if (focusFilter === 'key-vuln' && getKeyVulnCount(item) === 0) return false;
      if (focusFilter === 'weak-pwd' && item.weakPasswords.length === 0) return false;

      const installed = isAgentInstalled(item.agentStatus);
      if (agentFilter === 'installed' && !installed) return false;
      if (agentFilter === 'uninstalled' && installed) return false;

      if (q) {
        const hay = [
          `${item.ip}:${item.port}`,
          item.ip,
          String(item.port),
          item.service,
          item.hostname,
          item.businessUnit,
          item.owner,
          item.exposureLabel,
          item.portType,
          ...item.vulns.map((v) => `${v.cve} ${v.title}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }

      return true;
    });

    return [...matched].sort((a, b) => {
      const aTotal = a.vulns.length + a.weakPasswords.length;
      const bTotal = b.vulns.length + b.weakPasswords.length;
      const aKey = getKeyVulnCount(a);
      const bKey = getKeyVulnCount(b);

      if (sortBy === 'key-vuln') {
        if (bKey !== aKey) return bKey - aKey;
        if (bTotal !== aTotal) return bTotal - aTotal;
        return b.weakPasswords.length - a.weakPasswords.length;
      }
      if (sortBy === 'exposed') {
        const expDiff = (b.exposed ? 1 : 0) - (a.exposed ? 1 : 0);
        if (expDiff !== 0) return expDiff;
        if (bTotal !== aTotal) return bTotal - aTotal;
        return bKey - aKey;
      }
      if (sortBy === 'port') {
        return a.port - b.port;
      }
      // 默认排序：漏洞总数最多在前，相同则关键漏洞数量多的在前
      if (bTotal !== aTotal) return bTotal - aTotal;
      if (bKey !== aKey) return bKey - aKey;
      if (b.weakPasswords.length !== a.weakPasswords.length) {
        return b.weakPasswords.length - a.weakPasswords.length;
      }
      return (b.exposed ? 1 : 0) - (a.exposed ? 1 : 0);
    });
  }, [items, disposition, focusFilter, agentFilter, keyword, sortBy]);

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const listScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setPage(1);
  }, [disposition, focusFilter, agentFilter, keyword, sortBy, pageSize]);

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / pageSize));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    listScrollRef.current?.scrollTo({ top: 0, behavior: 'auto' });
  }, [safePage, pageSize, disposition]);

  const pagedItems = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredItems.slice(start, start + pageSize);
  }, [filteredItems, safePage, pageSize]);

  const activeFilterCount =
    (focusFilter !== 'all' ? 1 : 0) +
    (agentFilter !== 'all' ? 1 : 0) +
    (keyword.trim() ? 1 : 0);

  const handleResetFilters = () => {
    setFocusFilter('all');
    setAgentFilter('all');
    setKeyword('');
    setSortBy('vuln-count');
  };

  const handleCopyIp = (ip: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ip).catch(() => {});
    }
    setCopiedIp(ip);
    window.setTimeout(() => {
      setCopiedIp((prev) => (prev === ip ? null : prev));
    }, 1500);
  };

  // --- 微隔离收敛（与两高一弱专项治理保持完全一致） ---
  const openMicroSegForItem = (item: AttackSurfaceItem) => {
    setMicroSegState({
      open: true,
      itemId: item.id,
    });
  };

  const issuePolicies = (inputs: MicroSegPolicyInput[], method: ConvergenceMethod) => {
    const next = new Map(policiesRef.current.map((policy) => [policy.id, policy]));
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
    if (issued) {
      policiesRef.current = Array.from(next.values());
      setPolicies(policiesRef.current);
    }
    return issued;
  };

  const handleIssuePolicies = (inputs: MicroSegPolicyInput[]) => {
    if (!microSegState.itemId) return 0;
    const targetItem = items.find((i) => i.id === microSegState.itemId);
    if (!targetItem) return 0;
    const method: ConvergenceMethod = isAgentInstalled(targetItem.agentStatus)
      ? 'agent-microseg'
      : 'bypass-policy';
    const valid = inputs.filter(
      (input) =>
        input.assetId === targetItem.id &&
        input.destinationPort === targetItem.port &&
        input.protocol === targetItem.protocol
    );
    return issuePolicies(valid, method);
  };

  const handleDeletePolicy = (id: string) => {
    const policy = policiesRef.current.find(
      (rule) => rule.id === id && rule.assetId === microSegState.itemId
    );
    if (!policy || isDefaultDeny(policy)) return;
    const next = policiesRef.current.filter((rule) => rule.id !== id);
    policiesRef.current = next;
    setPolicies(next);
  };

  const handleSimulateInstallAgent = (assetIds: string[]) => {
    const idSet = new Set(assetIds);
    setItems((prev) =>
      prev.map((item) =>
        idSet.has(item.id)
          ? {
              ...item,
              agentStatus: '在线',
              agentVersion: 'AegisAgent v3.4.2',
            }
          : item
      )
    );
    pushToast({
      tone: 'success',
      title: '检测到 Agent 已上线',
      description: '已自动为您切换为推荐的「Agent 微隔离收敛」执行方案。',
    });
  };

  const handleExecuteMicroSegConvergence = (
    payload: MicroSegDispatch
  ): ConvergenceOutcomeStats => {
    const targetItem = items.find((i) => i.id === microSegState.itemId);
    if (!targetItem) {
      return {
        convergedPortsCount: 0,
        totalLinkedVulnsConverged: 0,
        byLevel: { critical: 0, high: 0, medium: 0, low: 0 },
        method: payload.method,
        whitelistCount: 0,
        riskScoreBefore: 0,
        riskScoreAfter: 0,
        convergedPortLabels: [],
        issuedPolicyCount: 0,
      };
    }

    const riskScoreBefore = computeItemRiskScore(targetItem);
    const peerIps = (payload.selectedPeerIdsByPort[targetItem.id] || [])
      .map((pid) => targetItem.inboundPeers.find((peer) => peer.id === pid)?.sourceIp)
      .filter((x): x is string => Boolean(x));
    const whitelist = Array.from(new Set([...peerIps, ...payload.customCidrs]));
    const portPolicies = getPortPolicyInputs(targetItem, whitelist);

    // 同步该端口的微隔离策略台账
    const nextPolicies = policiesRef.current.filter(
      (rule) => !(rule.assetId === targetItem.id && rule.method === payload.method)
    );
    const issuedMap = new Map(nextPolicies.map((rule) => [rule.id, rule]));
    let issuedPolicyCount = 0;
    for (const input of portPolicies) {
      const sourceIp = normalizePolicySource(input.sourceIp);
      if (!sourceIp) continue;
      const normalized = { ...input, sourceIp };
      const id = `${payload.method}:${microSegPolicyKey(normalized)}`;
      if (!issuedMap.has(id)) {
        issuedMap.set(id, { ...normalized, id, method: payload.method });
        issuedPolicyCount += 1;
      }
    }
    policiesRef.current = Array.from(issuedMap.values());
    setPolicies(policiesRef.current);

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    targetItem.vulns.forEach((v) => {
      if (v.severity === 'key-vuln') critical += 1;
      else if (v.severity === 'urgent' || v.severity === 'high') high += 1;
      else if (v.severity === 'medium') medium += 1;
      else low += 1;
    });

    const convergedItem: AttackSurfaceItem = {
      ...targetItem,
      status: 'converged',
      convergenceMethod: payload.method,
      convergedAt: nowStamp(),
      whitelistCidrs: whitelist,
      deployedRuleCount: portPolicies.length,
      vulns: targetItem.vulns.map((v) =>
        v.lifecycleState === '已修复' ? v : { ...v, lifecycleState: '暴露面已收敛' }
      ),
    };
    const riskScoreAfter = computeItemRiskScore(convergedItem);

    setItems((prev) => prev.map((item) => (item.id === targetItem.id ? convergedItem : item)));

    pushToast({
      tone: 'success',
      title: `已完成 ${targetItem.ip}:${targetItem.port} 收敛`,
      description: `已通过${
        payload.method === 'agent-microseg' ? 'Agent 微隔离' : '旁路策略'
      }收敛端口并同步 ${portPolicies.length} 条入站规则，隔绝 ${targetItem.vulns.length} 项关联漏洞暴露面。`,
    });

    return {
      convergedPortsCount: 1,
      totalLinkedVulnsConverged: targetItem.vulns.length,
      byLevel: { critical, high, medium, low },
      method: payload.method,
      whitelistCount: whitelist.length,
      riskScoreBefore,
      riskScoreAfter,
      convergedPortLabels: [`${targetItem.ip}:${targetItem.port}`],
      issuedPolicyCount,
    };
  };

  const handleCreateTicket = (item: AttackSurfaceItem) => {
    const { ticket, isNew, addedItems } = createAttackSurfaceIncident({
      assetIp: item.ip,
      hostname: item.hostname,
      businessUnit: item.businessUnit,
      owner: item.owner,
      sourceModule: '攻击面',
      priority: item.exposed || getKeyVulnCount(item) > 0 ? 'critical' : 'high',
      port: {
        id: item.id,
        port: item.port,
        protocol: item.protocol,
        service: item.service,
        version: item.version !== '—' ? item.version : undefined,
        fingerprint: item.service,
        portType: item.highRiskPort ? '高危端口' : '常规端口',
        exposureLabel: item.exposed ? item.exposureLabel : '',
        liveness: 'unknown',
        linkedVulnCves: item.vulns.map((v) => v.cve),
        reason: item.reason,
        remediation: item.remediation,
        status: item.status === 'converged' ? 'converged' : 'open',
      },
    });
    setSelectedTicketId(ticket.id);
    pushToast({
      tone: 'success',
      title: isNew
        ? '已生成攻击面工单'
        : addedItems > 0
        ? `已同步补录 ${addedItems} 项关联风险`
        : '该端口已有未完成工单',
      description: `${ticket.id} · ${item.ip}:${item.port}（负责人：${item.owner}）`,
    });
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3.5">
      <PageHeader
        title="攻击面"
        count={kpiStats.pendingTotal}
        subtitle="按 IP + 端口聚合漏洞、关键漏洞、弱口令与暴露状态 · 点击任意端口查看详情并执行微隔离收敛"
      />

      {/* 顶部单行指标摘要条 */}
      <section
        aria-label="攻击面概览摘要"
        className="shrink-0 rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setDisposition('pending');
                setFocusFilter('all');
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                disposition === 'pending' && focusFilter === 'all'
                  ? 'text-slate-900 dark:text-white font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Globe className="w-3.5 h-3.5 text-rose-500 shrink-0" />
              <span>待收敛</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.pendingTotal}
              </strong>
              <span className="text-[11px] font-mono text-rose-600/90 dark:text-rose-400/90">
                (公网 {kpiStats.pendingExposed})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setDisposition('pending');
                setFocusFilter((prev) => (prev === 'high-port' ? 'all' : 'high-port'));
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                disposition === 'pending' && focusFilter === 'high-port'
                  ? 'text-violet-600 dark:text-violet-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Network className="w-3.5 h-3.5 text-violet-500 shrink-0" />
              <span>高危端口</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.pendingHighPort}
              </strong>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => {
                setDisposition('pending');
                setFocusFilter((prev) => (prev === 'key-vuln' ? 'all' : 'key-vuln'));
              }}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                disposition === 'pending' && focusFilter === 'key-vuln'
                  ? 'text-rose-600 dark:text-rose-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
              <span>含关键漏洞</span>
              <strong className="font-mono text-sm tabular-nums text-slate-900 dark:text-white">
                {kpiStats.pendingWithKeyVuln}
              </strong>
              <span className="text-[11px] font-mono text-amber-600/90 dark:text-amber-400/90">
                (弱口令 {kpiStats.pendingWithWeakPwd})
              </span>
            </button>

            <span aria-hidden="true" className="text-slate-200 dark:text-slate-700">|</span>

            <button
              type="button"
              onClick={() => setDisposition((prev) => (prev === 'converged' ? 'pending' : 'converged'))}
              className={`inline-flex items-center gap-1.5 transition-colors ${
                disposition === 'converged'
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:text-emerald-600 dark:hover:text-emerald-400'
              }`}
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>已收敛</span>
              <strong className="font-mono text-sm tabular-nums text-emerald-600 dark:text-emerald-400">
                {kpiStats.convergedTotal}
              </strong>
            </button>
        </div>
      </section>

      {/* 主列表区：单排精简工具栏 + 主次分明的 IP:端口聚合列表 */}
      <section aria-label="攻击面 IP 端口聚合治理列表" className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="shrink-0 relative z-20 rounded-2xl px-4 py-3 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            {/* 待收敛 / 已收敛 */}
            <div
              role="group"
              aria-label="收敛状态切换"
              className="inline-flex items-center gap-0.5 p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.06]"
            >
              <button
                type="button"
                onClick={() => setDisposition('pending')}
                className={`h-[28px] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  disposition === 'pending'
                    ? 'bg-slate-900 dark:bg-white text-white dark:text-slate-900 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                待收敛
                <span className="ml-1 font-mono text-[11px] opacity-80 tabular-nums">
                  {kpiStats.pendingTotal}
                </span>
              </button>
              <button
                type="button"
                onClick={() => setDisposition('converged')}
                className={`inline-flex items-center gap-1 h-[28px] px-3 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  disposition === 'converged'
                    ? 'bg-emerald-600 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>已收敛</span>
                <span className="font-mono text-[11px] opacity-85 tabular-nums">
                  {kpiStats.convergedTotal}
                </span>
              </button>
            </div>

            {focusFilter !== 'all' && (
              <button
                type="button"
                onClick={() => setFocusFilter('all')}
                className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg bg-violet-500/10 text-violet-700 dark:text-violet-300 text-xs font-medium hover:bg-violet-500/15 transition-colors"
              >
                <span>{FOCUS_FILTER_LABEL[focusFilter]}</span>
                <X className="w-3 h-3 shrink-0" />
              </button>
            )}

            <span className="text-xs font-mono text-slate-400 dark:text-slate-500 tabular-nums whitespace-nowrap">
              共 <strong className="text-slate-700 dark:text-slate-200">{filteredItems.length}</strong> 条
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2 flex-1 sm:flex-initial justify-end">
            <AegisInput
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onClear={() => setKeyword('')}
              placeholder="搜索 IP:端口、服务、CVE、负责人"
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              containerClassName="w-full sm:w-[230px] lg:w-[260px]"
            />

            <AegisSelect
              value={agentFilter}
              onChange={(val) => setAgentFilter(val as AgentFilter)}
              options={AGENT_FILTER_OPTIONS}
              active={agentFilter !== 'all'}
              className="w-[126px] shrink-0"
            />

            <AegisSelect
              value={sortBy}
              onChange={(val) => setSortBy(val as SortOption)}
              options={SORT_OPTIONS}
              className="w-[156px] shrink-0"
            />

            {activeFilterCount > 0 && (
              <button
                type="button"
                onClick={handleResetFilters}
                className="inline-flex items-center gap-1 h-[32px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                <span>重置</span>
              </button>
            )}
          </div>
        </div>

        {/* IP + 端口聚合列表主体 + 底部常驻分页 */}
        {filteredItems.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
            <div className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 border border-slate-200/90 dark:border-white/[0.08] p-4">
              <AegisEmptyState
                variant="no-results"
                size="md"
                title={disposition === 'converged' ? '暂无已收敛攻击面' : '未匹配到待收敛攻击面'}
                description={
                  activeFilterCount > 0
                    ? '当前筛选条件下没有匹配的 IP:端口记录，可重置筛选或切换收敛状态查看。'
                    : disposition === 'converged'
                    ? '暂无已收敛闭环的端口记录。'
                    : '当前待收敛攻击面均已完成闭环，可切换至「已收敛」查看策略台账。'
                }
                action={
                  <AegisButton
                    variant="outline"
                    size="table"
                    onClick={
                      activeFilterCount > 0
                        ? handleResetFilters
                        : () => setDisposition(disposition === 'converged' ? 'pending' : 'converged')
                    }
                  >
                    {activeFilterCount > 0
                      ? '重置筛选条件'
                      : disposition === 'converged'
                      ? '返回待收敛列表'
                      : '查看已收敛记录'}
                  </AegisButton>
                }
              />
            </div>
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="flex min-h-0 flex-1 flex-col rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] overflow-hidden">
              <div
                ref={listScrollRef}
                className="min-h-0 flex-1 overflow-y-auto workspace-scroll"
              >
                <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07] border-b border-slate-200/70 dark:border-white/[0.06]">
                  {pagedItems.map((item) => {
              const isConverged = item.status === 'converged';
              const vulnCount = item.vulns.length;
              const keyVulnCount = getKeyVulnCount(item);
              const weakCount = item.weakPasswords.length;
              const totalCount = vulnCount + weakCount;
              const installed = isAgentInstalled(item.agentStatus);

              return (
                <div
                  key={item.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => setDetailItemId(item.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setDetailItemId(item.id);
                    }
                  }}
                  className={`group px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-6 xl:gap-10 transition-colors cursor-pointer hover:bg-slate-50/90 dark:hover:bg-white/[0.03] focus-visible:outline-none focus-visible:bg-violet-50/40 dark:focus-visible:bg-violet-500/[0.06] ${
                    isConverged ? 'bg-slate-50/35 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左区：统一 2 行结构（已收敛不展示 Agent 与白名单第三行） */}
                  <div className="min-w-0 flex-1 space-y-2">
                    {/* 第一行：IP:Port + 互联网暴露 / 已收敛 + Agent 状态（未收敛时展示） */}
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 min-w-0">
                      <span className="inline-flex items-center gap-1 font-mono text-[14px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums group-hover:text-violet-700 dark:group-hover:text-violet-300 transition-colors">
                        <span>
                          {item.ip}:{item.port}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCopyIp(item.ip);
                          }}
                          title="复制资产 IP"
                          className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                        >
                          {copiedIp === item.ip ? (
                            <Check className="w-3 h-3 text-emerald-500" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </span>

                      {isConverged ? (
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>
                            已收敛（
                            {item.convergenceMethod === 'bypass-policy' ? '旁路策略' : 'Agent 微隔离'}）
                          </span>
                        </span>
                      ) : (
                        <>
                          {item.exposed && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900/70 text-[11px] font-medium text-rose-600 dark:text-rose-400 whitespace-nowrap">
                              <Globe className="w-3 h-3 shrink-0" />
                              <span>互联网暴露</span>
                              {item.publicEndpoints.length > 1 && (
                                <span className="font-mono text-[10px] opacity-80">
                                  ×{item.publicEndpoints.length}
                                </span>
                              )}
                            </span>
                          )}

                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium whitespace-nowrap ${
                              installed
                                ? 'bg-emerald-500/[0.07] border-emerald-200/80 dark:border-emerald-500/25 text-emerald-700 dark:text-emerald-300'
                                : 'bg-slate-100/90 dark:bg-white/[0.05] border-slate-200/90 dark:border-white/[0.1] text-slate-600 dark:text-slate-300'
                            }`}
                          >
                            {installed && <ShieldCheck className="w-3 h-3 shrink-0" />}
                            <span>{installed ? '已安装 Agent' : '未安装 Agent'}</span>
                          </span>
                        </>
                      )}
                    </div>

                    {/* 第二行：服务/版本 · [高危端口] · 协议 · 负责人 */}
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-medium text-slate-700 dark:text-slate-200">
                        {item.version && item.version !== '—' && item.version !== item.service
                          ? item.version.toLowerCase().includes(item.service.toLowerCase())
                            ? item.version
                            : `${item.service} ${item.version}`
                          : item.service}
                      </span>
                      {item.highRiskPort && (
                        <span className="inline-flex items-center gap-1 px-1.5 py-[1px] rounded bg-amber-500/[0.08] dark:bg-amber-400/[0.1] text-amber-700 dark:text-amber-300 text-[11px] font-medium whitespace-nowrap">
                          <span className="w-1 h-1 rounded-full bg-amber-500 shrink-0" />
                          <span>高危端口</span>
                        </span>
                      )}
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="font-mono text-[11.5px]">协议：{item.protocol}</span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span>负责人：{item.owner}</span>
                    </div>
                  </div>

                  {/* 中区：3 列只读风险指标卡（柔和内嵌底色，与右侧实体按钮视觉区分） */}
                  <div
                    aria-label={`共 ${totalCount} 个漏洞，其中关键漏洞 ${keyVulnCount} 个，弱口令 ${weakCount} 个`}
                    className="grid grid-cols-3 divide-x divide-slate-200/75 dark:divide-white/[0.07] rounded-xl bg-slate-100/60 dark:bg-white/[0.025] py-1.5 shrink-0 w-full sm:w-[256px] lg:mr-8 xl:mr-12 select-none"
                  >
                    <div className="px-3.5 text-center">
                      <div
                        className={`font-mono tabular-nums text-[15px] font-semibold leading-tight ${
                          totalCount > 0
                            ? 'text-slate-900 dark:text-white'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {totalCount}
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        漏洞
                      </div>
                    </div>

                    <div className="px-3.5 text-center">
                      <div
                        className={`font-mono tabular-nums text-[15px] font-semibold leading-tight ${
                          keyVulnCount > 0
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {keyVulnCount}
                      </div>
                      <div
                        className={`mt-1 text-[11px] ${
                          keyVulnCount > 0
                            ? 'text-rose-600/85 dark:text-rose-400/90 font-medium'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        关键漏洞
                      </div>
                    </div>

                    <div className="px-3.5 text-center">
                      <div
                        className={`font-mono tabular-nums text-[15px] font-semibold leading-tight ${
                          weakCount > 0
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {weakCount}
                      </div>
                      <div
                        className={`mt-1 text-[11px] ${
                          weakCount > 0
                            ? 'text-amber-600/90 dark:text-amber-400/90 font-medium'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        弱口令
                      </div>
                    </div>
                  </div>

                  {/* 右区：待收敛（收敛 + 生成工单 + 详情）；已收敛（生成工单 + 详情） */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center gap-2.5 shrink-0 self-start lg:self-center"
                  >
                    {!isConverged && (
                      <button
                        type="button"
                        onClick={() => openMicroSegForItem(item)}
                        className="inline-flex items-center gap-1.5 h-[30px] px-3 rounded-xl border text-xs font-medium transition-colors whitespace-nowrap bg-violet-500/10 dark:bg-violet-500/20 hover:bg-violet-500/16 dark:hover:bg-violet-500/28 text-violet-700 dark:text-violet-200 border-violet-500/25 dark:border-violet-400/25 active:scale-[0.98]"
                      >
                        <ShieldBan className="w-3.5 h-3.5 shrink-0" />
                        <span>收敛</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => handleCreateTicket(item)}
                      className="inline-flex items-center gap-1.5 h-[30px] px-3 rounded-xl border text-xs font-medium transition-colors whitespace-nowrap bg-white dark:bg-slate-900/75 border-slate-200/95 dark:border-slate-700/80 text-slate-700 dark:text-slate-200 shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:border-violet-400/70 dark:hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.04] active:scale-[0.98]"
                    >
                      <ClipboardPlus className="w-3.5 h-3.5 shrink-0" />
                      <span>生成工单</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setDetailItemId(item.id)}
                      className="inline-flex items-center gap-0.5 h-[30px] px-2.5 rounded-xl text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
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

            <div className="shrink-0">
              <AegisPagination
                variant="capsule-bar"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={filteredItems.length}
                pageSize={pageSize}
                pageSizeOptions={[10, 20, 50]}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </div>
          </div>
        )}
      </section>

      {/* 攻击面端口详情抽屉 */}
      <AttackSurfaceDetailDrawer
        item={detailItem}
        onClose={() => setDetailItemId(null)}
        copiedIp={copiedIp}
        onCopyIp={handleCopyIp}
        onOpenMicroSeg={(item) => openMicroSegForItem(item)}
        onCreateTicket={handleCreateTicket}
      />

      {/* 与两高一弱专项治理完全一致的微隔离收敛抽屉（同时支持已装 Agent 与未装 Agent 安装引导/旁路收敛） */}
      <MicroSegmentationDrawer
        open={microSegState.open}
        mode="single-port"
        startView={microSegState.startView}
        targets={microSegTargets}
        policies={scopedPolicies}
        onIssuePolicies={handleIssuePolicies}
        onDeletePolicy={handleDeletePolicy}
        onClose={() => setMicroSegState({ open: false, itemId: null })}
        onSimulateInstallAgent={handleSimulateInstallAgent}
        onExecuteConvergence={handleExecuteMicroSegConvergence}
      />
    </div>
  );
}
