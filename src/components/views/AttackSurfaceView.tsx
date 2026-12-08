import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Copy,
  Globe,
  Network,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldBan,
  Undo2,
  X,
} from 'lucide-react';
import { isAgentInstalled } from '../../data/assetAccessGraph';
import { AegisButton, AegisInput, AegisSelect } from '../ui';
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
  { value: 'exposed', label: '按公网暴露优先' },
  { value: 'port', label: '按端口号升序' },
];

const AGENT_FILTER_OPTIONS = [
  { value: 'all', label: '全部 Agent' },
  { value: 'installed', label: '已装 Agent' },
  { value: 'uninstalled', label: '未装 Agent' },
];

const FOCUS_FILTER_LABEL: Record<Exclude<SurfaceFocusFilter, 'all'>, string> = {
  exposed: '仅看公网暴露',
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
  const [items, setItems] = useState<AttackSurfaceItem[]>(() => buildInitialAttackSurfaceItems());
  const [policies, setPolicies] = useState<MicroSegPolicy[]>(() =>
    buildSeedPolicies(buildInitialAttackSurfaceItems())
  );
  const policiesRef = useRef(policies);

  // 默认收起顶部 4 指标概览，保持首屏列表主次清晰
  const [kpiCollapsed, setKpiCollapsed] = useState(true);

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
      const aVulns = a.vulns.length;
      const bVulns = b.vulns.length;
      const aKey = getKeyVulnCount(a);
      const bKey = getKeyVulnCount(b);

      if (sortBy === 'key-vuln') {
        if (bKey !== aKey) return bKey - aKey;
        if (bVulns !== aVulns) return bVulns - aVulns;
        return b.weakPasswords.length - a.weakPasswords.length;
      }
      if (sortBy === 'exposed') {
        const expDiff = (b.exposed ? 1 : 0) - (a.exposed ? 1 : 0);
        if (expDiff !== 0) return expDiff;
        if (bVulns !== aVulns) return bVulns - aVulns;
        return bKey - aKey;
      }
      if (sortBy === 'port') {
        return a.port - b.port;
      }
      // 默认排序：漏洞数量最多在前，漏洞数量相同则关键漏洞数量多的在前
      if (bVulns !== aVulns) return bVulns - aVulns;
      if (bKey !== aKey) return bKey - aKey;
      if (b.weakPasswords.length !== a.weakPasswords.length) {
        return b.weakPasswords.length - a.weakPasswords.length;
      }
      return (b.exposed ? 1 : 0) - (a.exposed ? 1 : 0);
    });
  }, [items, disposition, focusFilter, agentFilter, keyword, sortBy]);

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

  // --- 微隔离收敛与策略台账（与两高一弱专项治理保持完全一致） ---
  const openMicroSegForItem = (item: AttackSurfaceItem) => {
    setMicroSegState({
      open: true,
      itemId: item.id,
    });
  };

  const openMicroSegPoliciesForItem = (item: AttackSurfaceItem) => {
    if (!isAgentInstalled(item.agentStatus)) {
      pushToast({
        tone: 'warning',
        title: '未安装 Agent 暂不支持查看策略台账',
        description: '可先通过「微隔离收敛」引导安装 Agent，或使用旁路策略进行收敛。',
      });
      return;
    }
    setMicroSegState({
      open: true,
      itemId: item.id,
      startView: 'policies',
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

  const handleReopenConverge = (targetItem: AttackSurfaceItem) => {
    setItems((prev) =>
      prev.map((item) =>
        item.id === targetItem.id
          ? {
              ...item,
              status: 'pending',
              convergenceMethod: undefined,
              convergedAt: undefined,
              whitelistCidrs: undefined,
              deployedRuleCount: undefined,
              vulns: item.vulns.map((v) =>
                v.lifecycleState === '暴露面已收敛'
                  ? { ...v, lifecycleState: v.ruleLabel === '暂无规则' ? '未处置' : '已下发规则' }
                  : v
              ),
            }
          : item
      )
    );
    pushToast({
      tone: 'info',
      title: `已撤销 ${targetItem.ip}:${targetItem.port} 收敛状态`,
      description: '该攻击面端口已恢复至「待收敛」列表继续监控。',
    });
  };

  return (
    <div className="space-y-4">
      {/* 顶部页头 */}
      <div className="flex flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            攻击面
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            按 IP + 端口聚合漏洞、关键漏洞、弱口令与暴露状态 · 点击任意端口查看详情并执行微隔离收敛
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
        </div>
      </div>

      {/* 顶部 4 指标概览：默认收起为单行摘要条，可一键展开四张独立指标卡 */}
      {kpiCollapsed ? (
        <section
          aria-label="攻击面概览收起摘要"
          className="rounded-2xl px-4 py-2.5 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2.5"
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
          aria-label="攻击面聚合与收敛概览"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          {/* 指标 1：待收敛攻击面 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setDisposition('pending');
              setFocusFilter('all');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setDisposition('pending');
                setFocusFilter('all');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              disposition === 'pending' && (focusFilter === 'all' || focusFilter === 'exposed')
                ? 'border-rose-300/90 dark:border-rose-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Globe className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                <span>待收敛攻击面</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">IP:端口聚合</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.pendingTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个端口</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setDisposition('pending');
                  setFocusFilter('exposed');
                }}
                className="text-rose-600 dark:text-rose-400 font-medium hover:underline underline-offset-2"
              >
                公网暴露 {kpiStats.pendingExposed}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>内网可达 {kpiStats.pendingInternal}</span>
            </div>
          </div>

          {/* 指标 2：高危端口 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setDisposition('pending');
              setFocusFilter('high-port');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setDisposition('pending');
                setFocusFilter('high-port');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              disposition === 'pending' && focusFilter === 'high-port'
                ? 'border-violet-300/90 dark:border-violet-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <Network className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span>高危端口</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">待收敛</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.pendingHighPort}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span className="text-rose-600 dark:text-rose-400 font-medium">
                公网高危 {kpiStats.pendingHighPortPublic}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>横向高危 {kpiStats.pendingHighPort - kpiStats.pendingHighPortPublic}</span>
            </div>
          </div>

          {/* 指标 3：含漏洞 / 弱口令 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() => {
              setDisposition('pending');
              setFocusFilter('key-vuln');
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setDisposition('pending');
                setFocusFilter('key-vuln');
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              disposition === 'pending' && (focusFilter === 'key-vuln' || focusFilter === 'weak-pwd')
                ? 'border-amber-300/90 dark:border-amber-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>含漏洞 / 弱口令</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">端口关联风险</span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-slate-900 dark:text-white tabular-nums leading-none">
                {kpiStats.pendingWithVulnOrWeak}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个端口</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setDisposition('pending');
                  setFocusFilter('key-vuln');
                }}
                className="text-rose-600 dark:text-rose-400 font-medium hover:underline underline-offset-2"
              >
                关键漏洞 {kpiStats.pendingWithKeyVuln}
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setDisposition('pending');
                  setFocusFilter('weak-pwd');
                }}
                className="text-amber-600 dark:text-amber-400 font-medium hover:underline underline-offset-2"
              >
                弱口令 {kpiStats.pendingWithWeakPwd}
              </button>
            </div>
          </div>

          {/* 指标 4：累计已收敛 */}
          <div
            role="button"
            tabIndex={0}
            onClick={() =>
              setDisposition((prev) => (prev === 'converged' ? 'pending' : 'converged'))
            }
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                setDisposition((prev) => (prev === 'converged' ? 'pending' : 'converged'));
              }
            }}
            className={`rounded-2xl px-4 py-3.5 text-left transition-all cursor-pointer border bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
              disposition === 'converged'
                ? 'border-emerald-300/90 dark:border-emerald-500/45 shadow-sm'
                : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 dark:hover:border-white/[0.15]'
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                <span>累计已收敛</span>
              </span>
              <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                {disposition === 'converged' ? '正在查看已收敛' : '点击查看已收敛'}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <strong className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums leading-none">
                {kpiStats.convergedTotal}
              </strong>
              <span className="text-xs text-slate-400 dark:text-slate-500">个端口闭环</span>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center gap-x-2 text-[11px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
              <span>Agent 微隔离 {kpiStats.convergedAgent}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>旁路策略 {kpiStats.convergedBypass}</span>
            </div>
          </div>
        </section>
      )}

      {/* 主列表区：单排精简工具栏 + 主次分明的 IP:端口聚合列表 */}
      <section aria-label="攻击面 IP 端口聚合治理列表" className="space-y-3">
        <div className="relative z-20 rounded-2xl px-4 py-3 bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white tracking-tight shrink-0">
              攻击面总览
            </h2>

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

        {/* IP + 端口聚合列表主体：三段式清晰层级 */}
        {filteredItems.length === 0 ? (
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
        ) : (
          <div className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.07] overflow-hidden">
            {filteredItems.map((item) => {
              const isConverged = item.status === 'converged';
              const keyVulnCount = getKeyVulnCount(item);
              const vulnCount = item.vulns.length;
              const weakCount = item.weakPasswords.length;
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
                  className={`group px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 transition-colors cursor-pointer hover:bg-slate-50/90 dark:hover:bg-white/[0.03] focus-visible:outline-none focus-visible:bg-violet-50/40 dark:focus-visible:bg-violet-500/[0.06] ${
                    isConverged ? 'bg-slate-50/35 dark:bg-white/[0.01]' : ''
                  }`}
                >
                  {/* 左区：核心标识 IP:Port + 单一主状态 + 干净无框元数据 */}
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                      <span className="inline-flex items-center gap-1 font-mono text-[15px] font-semibold tracking-tight text-slate-900 dark:text-white tabular-nums group-hover:text-violet-700 dark:group-hover:text-violet-300 transition-colors">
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
                            <Check className="w-3.5 h-3.5 text-emerald-500" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </span>

                      {isConverged ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-emerald-500/12 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="w-3 h-3 shrink-0" />
                          <span>
                            已收敛 · {item.convergenceMethod === 'bypass-policy' ? '旁路策略' : 'Agent 微隔离'}
                          </span>
                        </span>
                      ) : item.exposed ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-500/10 text-[11px] font-medium text-rose-700 dark:text-rose-300">
                          <Globe className="w-3 h-3 shrink-0" />
                          <span>{item.exposureLabel}</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-slate-100 dark:bg-white/[0.07] text-[11px] font-medium text-slate-600 dark:text-slate-300">
                          {item.exposureLabel}
                        </span>
                      )}

                      {item.highRiskPort && (
                        <span className="text-[11.5px] font-medium text-rose-600 dark:text-rose-400">
                          高危端口
                        </span>
                      )}
                    </div>

                    {/* 次级信息：纯文本 · 分隔 */}
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                        {item.service}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="truncate max-w-[170px]" title={item.hostname}>
                        {item.hostname}
                      </span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span>{item.owner}</span>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            item.agentStatus === '在线'
                              ? 'bg-emerald-500'
                              : item.agentStatus === '离线'
                              ? 'bg-amber-500'
                              : 'bg-slate-300 dark:bg-slate-600'
                          }`}
                        />
                        <span>
                          {item.agentStatus === '在线'
                            ? 'Agent 在线'
                            : item.agentStatus === '离线'
                            ? 'Agent 离线'
                            : '未装 Agent'}
                        </span>
                      </span>
                    </div>

                    {isConverged && (
                      <p className="text-[11.5px] text-emerald-700/90 dark:text-emerald-300/85 truncate">
                        放行白名单：
                        {item.whitelistCidrs?.length
                          ? item.whitelistCidrs.slice(0, 3).join('、')
                          : '仅基线业务源'}
                        {item.convergedAt ? ` · 收敛于 ${item.convergedAt}` : ''}
                      </p>
                    )}
                  </div>

                  {/* 中区：突出对齐的核心风险指标（漏洞 / 关键漏洞 / 弱口令） */}
                  <div className="grid grid-cols-3 divide-x divide-slate-200/80 dark:divide-white/[0.08] rounded-xl bg-slate-50/80 dark:bg-white/[0.025] border border-slate-200/70 dark:border-white/[0.06] py-1.5 shrink-0 w-full sm:w-[276px]">
                    <div className="px-3 text-center">
                      <div
                        className={`font-mono text-base font-semibold leading-tight tabular-nums ${
                          vulnCount > 0
                            ? 'text-slate-900 dark:text-white'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {vulnCount}
                      </div>
                      <div className="mt-0.5 text-[10.5px] text-slate-500 dark:text-slate-400">
                        漏洞
                      </div>
                    </div>

                    <div className="px-3 text-center">
                      <div
                        className={`font-mono text-base font-semibold leading-tight tabular-nums ${
                          keyVulnCount > 0
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {keyVulnCount}
                      </div>
                      <div
                        className={`mt-0.5 text-[10.5px] ${
                          keyVulnCount > 0
                            ? 'text-rose-600/85 dark:text-rose-400/85 font-medium'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        关键漏洞
                      </div>
                    </div>

                    <div className="px-3 text-center">
                      <div
                        className={`font-mono text-base font-semibold leading-tight tabular-nums ${
                          weakCount > 0
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      >
                        {weakCount}
                      </div>
                      <div
                        className={`mt-0.5 text-[10.5px] ${
                          weakCount > 0
                            ? 'text-amber-600/90 dark:text-amber-400/90 font-medium'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        弱口令
                      </div>
                    </div>
                  </div>

                  {/* 右区：与两高一弱完全一致的微隔离收敛操作 */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    className="flex items-center justify-end gap-2 shrink-0 lg:w-[216px]"
                  >
                    {!isConverged ? (
                      <>
                        <AegisButton
                          variant="primary"
                          size="table"
                          leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                          onClick={() => openMicroSegForItem(item)}
                        >
                          微隔离收敛
                        </AegisButton>
                        <button
                          type="button"
                          onClick={() => setDetailItemId(item.id)}
                          className="inline-flex items-center gap-0.5 h-[30px] px-2 rounded-lg text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/8 transition-colors whitespace-nowrap"
                        >
                          <span>详情</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </button>
                      </>
                    ) : (
                      <>
                        <AegisButton
                          variant="outline"
                          size="table"
                          onClick={() =>
                            installed
                              ? openMicroSegPoliciesForItem(item)
                              : openMicroSegForItem(item)
                          }
                        >
                          {installed ? '策略台账' : '调整策略'}
                        </AegisButton>
                        <AegisButton
                          variant="ghost"
                          size="table"
                          leftIcon={<Undo2 className="w-3.5 h-3.5" />}
                          onClick={() => handleReopenConverge(item)}
                        >
                          撤销
                        </AegisButton>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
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
        onOpenMicroSegPolicies={(item) => openMicroSegPoliciesForItem(item)}
        onReopenConverge={(item) => handleReopenConverge(item)}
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
