import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  ArrowRight,
  Box,
  CheckCircle2,
  ChevronDown,
  Cpu,
  ListFilter,
  Network,
  Send,
  Server,
  ShieldCheck,
  Table2,
  TrendingDown,
  X,
} from 'lucide-react';
import type { VulnLevel } from '../common/SecurityPrimitives';
import { AegisButton, AegisSelect } from '../ui';
import { MicroSegAccessRelationships } from './MicroSegAccessRelationships';
import { MicroSegAgentInstall } from './MicroSegAgentInstall';
import { MicroSegPolicyList } from './MicroSegPolicyList';
import { microSegPolicyKey } from './microSegPolicies';
import type { MicroSegDispatch, MicroSegPolicy, MicroSegPolicyInput } from './microSegPolicies';

export interface Neo4jInboundPeer {
  id: string;
  sourceIp: string;
  sourceLabel: string;
  hits24h: number;
  stability: 'high' | 'medium' | 'anomalous';
  lastSeen: string;
  recommendedAllow: boolean;
}

export type ConvergenceMethod = 'agent-microseg' | 'bypass-policy';

export interface MicroSegPortItem {
  id: string;
  port: number;
  protocol: string;
  portType: string;
  externalEndpoint: string;
  isPublicExposed?: boolean;
  convergenceEligible?: boolean;
  linkedVulns: Array<{
    id: string;
    cve: string;
    title: string;
    severity: VulnLevel;
    status: 'open' | 'mitigated' | 'converged' | 'resolved' | 'ignored';
  }>;
  peers: Neo4jInboundPeer[];
}

export interface MicroSegTargetAsset {
  assetId: string;
  ip: string;
  hostname: string;
  agentInstalled: boolean;
  agentVersion?: string;
  currentRiskScore: number;
  ports: MicroSegPortItem[];
}

export interface ConvergenceOutcomeStats {
  convergedPortsCount: number;
  totalLinkedVulnsConverged: number;
  byLevel: { critical: number; high: number; medium: number; low: number };
  method: ConvergenceMethod;
  whitelistCount: number;
  riskScoreBefore: number;
  riskScoreAfter: number;
  convergedPortLabels: string[];
  issuedPolicyCount?: number;
}

interface MicroSegmentationDrawerProps {
  open: boolean;
  mode: 'single-port' | 'asset-ports' | 'batch-assets';
  targets: MicroSegTargetAsset[];
  policies: MicroSegPolicy[];
  startView?: 'policies';
  onClose: () => void;
  onSimulateInstallAgent: (assetIds: string[]) => void;
  onExecuteConvergence: (payload: MicroSegDispatch) => ConvergenceOutcomeStats;
  onIssuePolicies: (policies: MicroSegPolicyInput[]) => number;
  onDeletePolicy: (id: string) => void;
}

const METHOD_LABEL = {
  'agent-microseg': 'Agent 微隔离',
  'bypass-policy': '旁路策略',
} as const;

const GLASS_PANEL_CLASS =
  'flex flex-col rounded-[22px] overflow-hidden bg-white/94 dark:bg-[#111827]/96 backdrop-blur-2xl border border-white/85 dark:border-white/12 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_20px_56px_-12px_rgba(15,23,42,0.24)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_24px_64px_-10px_rgba(0,0,0,0.88)]';

/** 本次操作治理成果量化展示 */
function ConvergenceOutcome({ outcome }: { outcome: ConvergenceOutcomeStats }) {
  const riskDelta = Math.max(0, outcome.riskScoreBefore - outcome.riskScoreAfter);
  const riskDropPct =
    outcome.riskScoreBefore > 0 ? Math.round((riskDelta / outcome.riskScoreBefore) * 100) : 0;
  const remainingPct =
    outcome.riskScoreBefore > 0 ? Math.round((outcome.riskScoreAfter / outcome.riskScoreBefore) * 100) : 0;

  const kpis = [
    ['收敛端口', outcome.convergedPortsCount, '个暴露端口'],
    ['隔绝关联漏洞', outcome.totalLinkedVulnsConverged, '项已收敛'],
    ['新增或更新策略', outcome.issuedPolicyCount ?? 0, '条入站规则'],
    ['白名单来源', outcome.whitelistCount, '个可信源'],
  ] as const;

  const severities = [
    ['关键', outcome.byLevel.critical, 'text-rose-700 dark:text-rose-300 bg-rose-500/10'],
    ['高危 / 紧急', outcome.byLevel.high, 'text-amber-700 dark:text-amber-300 bg-amber-500/10'],
    ['中危', outcome.byLevel.medium, 'text-violet-700 dark:text-violet-300 bg-violet-500/10'],
    ['低危', outcome.byLevel.low, 'text-slate-700 dark:text-slate-300 bg-slate-500/10'],
  ] as const;

  return (
    <section
      aria-label="本次操作治理成果"
      className="rounded-2xl border border-emerald-200/90 bg-gradient-to-br from-emerald-50/85 via-white to-teal-50/55 p-4 dark:border-emerald-500/25 dark:from-emerald-500/[0.08] dark:via-slate-900/60 dark:to-teal-500/[0.05]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
          <CheckCircle2 className="size-4 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          本次操作治理成果
        </h3>
        <span className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
          {METHOD_LABEL[outcome.method]} · 入站收敛完成
        </span>
      </div>

      {/* 风险值量化压降横条 */}
      <div className="mt-3 rounded-xl border border-emerald-200/75 bg-white/85 px-3.5 py-2.5 dark:border-emerald-500/20 dark:bg-slate-950/50">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-200">
            <TrendingDown className="size-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            暴露面风险分量化压降
          </span>
          <div className="flex items-center gap-2 font-mono tabular-nums">
            <span className="text-slate-500 line-through dark:text-slate-400">{outcome.riskScoreBefore}</span>
            <ArrowRight className="size-3.5 text-emerald-600" aria-label="降至" />
            <strong className="text-base font-semibold text-emerald-700 dark:text-emerald-300">
              {outcome.riskScoreAfter}
            </strong>
            {riskDelta > 0 && (
              <span className="rounded-md bg-emerald-500/12 px-1.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                -{riskDelta} ({riskDropPct}%)
              </span>
            )}
          </div>
        </div>
        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200/80 dark:bg-white/10" aria-hidden="true">
          <div
            className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-teal-400 transition-all duration-500"
            style={{ width: `${Math.max(4, 100 - remainingPct)}%` }}
          />
        </div>
      </div>

      {/* 4 项量化指标 */}
      <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {kpis.map(([label, value, unit]) => (
          <div
            key={label}
            className="rounded-xl border border-emerald-200/60 bg-white/75 px-3 py-2 dark:border-white/[0.08] dark:bg-white/[0.03]"
          >
            <dt className="text-[11px] text-slate-500 dark:text-slate-400">{label}</dt>
            <dd className="mt-0.5 flex items-baseline gap-1 font-mono tabular-nums">
              <strong className="text-lg font-semibold text-slate-900 dark:text-white">{value}</strong>
              <span className="text-[10px] text-slate-500 dark:text-slate-400">{unit}</span>
            </dd>
          </div>
        ))}
      </dl>

      {/* 关联漏洞等级量化分解 + 端点清单 */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-emerald-200/70 pt-2.5 text-xs dark:border-emerald-500/20">
        <div className="flex flex-wrap items-center gap-1.5">
          {severities.map(([label, count, tone]) => (
            <span
              key={label}
              className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium tabular-nums ${tone}`}
            >
              <span>{label}</span>
              <strong className="font-mono">{count}</strong>
            </span>
          ))}
        </div>

        {outcome.convergedPortLabels.length > 0 && (
          <details className="text-[11px] text-slate-600 dark:text-slate-300">
            <summary className="cursor-pointer font-medium hover:text-slate-900 dark:hover:text-white">
              已收敛端点 ({outcome.convergedPortLabels.length})
            </summary>
            <ul className="mt-1.5 flex flex-wrap gap-1.5 font-mono">
              {outcome.convergedPortLabels.map((endpoint) => (
                <li
                  key={endpoint}
                  className="rounded-md border border-emerald-200/80 bg-white/80 px-1.5 py-0.5 text-[11px] dark:border-white/10 dark:bg-slate-900"
                >
                  {endpoint}
                </li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </section>
  );
}

function useMediaQuery(query: string) {
  const [matches, setMatches] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia(query).matches : true
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mql = window.matchMedia(query);
    const onChange = () => setMatches(mql.matches);
    onChange();
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, [query]);

  return matches;
}

export function MicroSegmentationDrawer(props: MicroSegmentationDrawerProps) {
  const prefersReducedMotion = useReducedMotion();

  const portalContent = (
    <AnimatePresence>
      {props.open && (
        <ConvergenceWorkflow {...props} prefersReducedMotion={Boolean(prefersReducedMotion)} />
      )}
    </AnimatePresence>
  );

  if (typeof document !== 'undefined') {
    return createPortal(portalContent, document.body);
  }
  return portalContent;
}

function ConvergenceWorkflow({
  open,
  mode,
  targets,
  policies,
  startView,
  onClose,
  onSimulateInstallAgent,
  onExecuteConvergence,
  onIssuePolicies,
  onDeletePolicy,
  prefersReducedMotion,
}: MicroSegmentationDrawerProps & { prefersReducedMotion: boolean }) {
  const sessionPortKeysRef = useRef<Set<string> | null>(null);
  if (sessionPortKeysRef.current === null) {
    const initialKeys = new Set<string>();
    for (const asset of targets) {
      for (const port of asset.ports) {
        if (port.convergenceEligible !== false) {
          initialKeys.add(`${asset.assetId}:${port.id}`);
        }
      }
    }
    sessionPortKeysRef.current = initialKeys;
  }

  const convergenceTargets = useMemo(
    () =>
      targets.filter((asset) =>
        asset.ports.some(
          (port) =>
            sessionPortKeysRef.current?.has(`${asset.assetId}:${port.id}`) ??
            port.convergenceEligible !== false
        )
      ),
    [targets]
  );
  const missingAgents = useMemo(
    () => convergenceTargets.filter((asset) => !asset.agentInstalled),
    [convergenceTargets]
  );
  const agentAvailable = convergenceTargets.length > 0 && missingAgents.length === 0;

  const ports = useMemo(
    () =>
      convergenceTargets.flatMap((asset) =>
        asset.ports
          .filter(
            (port) =>
              sessionPortKeysRef.current?.has(`${asset.assetId}:${port.id}`) ??
              port.convergenceEligible !== false
          )
          .map((port) => ({ asset, port }))
      ),
    [convergenceTargets]
  );

  // 是否展示左侧收敛工作台（直接打开策略台账或无待收敛端口时仅展示右侧策略抽屉，可随时一键展开）
  const [showWorkbench, setShowWorkbench] = useState(
    () => startView !== 'policies' && ports.length > 0
  );
  // 窄屏（< lg）下的主视图切换
  const [mobilePane, setMobilePane] = useState<'left' | 'right'>(
    startView === 'policies' || ports.length === 0 ? 'right' : 'left'
  );

  const [selectedMethod, setSelectedMethod] = useState<ConvergenceMethod | null>(null);
  const method: ConvergenceMethod | null =
    selectedMethod === 'bypass-policy'
      ? 'bypass-policy'
      : agentAvailable
      ? 'agent-microseg'
      : selectedMethod;

  const [showInstall, setShowInstall] = useState(!agentAvailable);
  const [installAssetId, setInstallAssetId] = useState('');
  const installTarget =
    missingAgents.find((asset) => asset.assetId === installAssetId) ?? missingAgents[0];

  const [lastDispatchedKeys, setLastDispatchedKeys] = useState<Set<string>>(() => new Set());
  const [transferTick, setTransferTick] = useState(0);
  const [transferFlight, setTransferFlight] = useState<{
    id: number;
    items: Array<{ id: string; label: string; action: 'allow' | 'deny' }>;
    totalCount: number;
  } | null>(null);

  const [selectedByPort, setSelectedByPort] = useState<Record<string, string[]>>(() =>
    Object.fromEntries(
      ports.map(({ asset, port }) => {
        const existingAllowIps = new Set(
          policies
            .filter(
              (rule) =>
                rule.assetId === asset.assetId &&
                rule.portId === port.id &&
                rule.action === 'allow'
            )
            .map((rule) => rule.sourceIp)
        );
        return [
          port.id,
          port.peers
            .filter(
              (peer) =>
                (peer.stability === 'high' && peer.recommendedAllow) ||
                existingAllowIps.has(peer.sourceIp)
            )
            .map((peer) => peer.id),
        ];
      })
    )
  );

  const [agentJustInstalled, setAgentJustInstalled] = useState(false);
  const agentNoticeTimerRef = useRef<number | null>(null);
  const transferTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (agentNoticeTimerRef.current !== null) {
        window.clearTimeout(agentNoticeTimerRef.current);
      }
      if (transferTimerRef.current !== null) {
        window.clearTimeout(transferTimerRef.current);
      }
    };
  }, []);

  // Auto-switch to recommended Agent microseg when missing agents come online
  const prevAgentAvailable = useRef(agentAvailable);
  useEffect(() => {
    if (!prevAgentAvailable.current && agentAvailable) {
      setSelectedMethod('agent-microseg');
      setShowInstall(false);
      setAgentJustInstalled(true);
      if (agentNoticeTimerRef.current !== null) {
        window.clearTimeout(agentNoticeTimerRef.current);
      }
      agentNoticeTimerRef.current = window.setTimeout(() => {
        setAgentJustInstalled(false);
      }, 3800);
    }
    prevAgentAvailable.current = agentAvailable;
  }, [agentAvailable]);

  // 模态互斥与 Escape 生命周期
  useEffect(() => {
    if (!open) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:drawer-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    const handleModalOpening = () => {
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('aegis:modal-opening', handleModalOpening);
    return () => {
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('aegis:modal-opening', handleModalOpening);
    };
  }, [open, onClose]);

  const [accessViewMode, setAccessViewMode] = useState<'3d' | 'table'>('3d');
  const [focusedPortId, setFocusedPortId] = useState(() => ports[0]?.port.id ?? '');
  const safeFocusedPortId = ports.some(({ port }) => port.id === focusedPortId)
    ? focusedPortId
    : ports[0]?.port.id ?? '';
  const [collapsedPortIds, setCollapsedPortIds] = useState<Record<string, boolean>>({});
  const portRegionRefs = useRef<Record<string, HTMLElement | null>>({});
  const rightBodyRef = useRef<HTMLDivElement>(null);

  function focusPortRegion(portId: string) {
    setFocusedPortId(portId);
    setCollapsedPortIds((prev) => (prev[portId] ? { ...prev, [portId]: false } : prev));
    requestAnimationFrame(() => {
      portRegionRefs.current[portId]?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }

  const selectedCount = ports.reduce(
    (count, { port }) => count + (selectedByPort[port.id]?.length ?? 0),
    0
  );
  const totalPeersCount = ports.reduce((count, { port }) => count + port.peers.length, 0);
  const totalRecommendedCount = ports.reduce(
    (count, { port }) =>
      count + port.peers.filter((peer) => peer.stability === 'high' && peer.recommendedAllow).length,
    0
  );

  function handleSelectAllRecommended() {
    setSelectedByPort((previous) => {
      const next = { ...previous };
      for (const { port } of ports) {
        next[port.id] = port.peers
          .filter((peer) => peer.stability === 'high' && peer.recommendedAllow)
          .map((peer) => peer.id);
      }
      return next;
    });
  }

  const [originalScope] = useState(() =>
    mode === 'batch-assets'
      ? `${targets.length} 台资产`
      : mode === 'single-port' && ports[0]
      ? `${ports[0].asset.ip}:${ports[0].port.port}`
      : targets[0]?.ip
  );
  const [outcome, setOutcome] = useState<ConvergenceOutcomeStats | null>(null);
  const [error, setError] = useState('');
  const dispatching = useRef(false);

  const preparedPolicies = useMemo(() => {
    if (!method) return [];
    return ports.flatMap(({ asset, port }) => {
      const selected = selectedByPort[port.id] ?? [];
      const sources = new Set(
        port.peers.filter((peer) => selected.includes(peer.id)).map((peer) => peer.sourceIp)
      );
      const common = {
        assetId: asset.assetId,
        portId: port.id,
        destinationPort: port.port,
        protocol: port.protocol,
        direction: 'inbound' as const,
      };
      return [
        ...Array.from(sources, (sourceIp) => ({ ...common, sourceIp, action: 'allow' as const })),
        { ...common, sourceIp: 'all', action: 'deny' as const },
      ];
    });
  }, [method, ports, selectedByPort]);

  function handleDispatch() {
    if (
      !method ||
      preparedPolicies.length === 0 ||
      dispatching.current ||
      (method === 'agent-microseg' && !agentAvailable)
    ) {
      return;
    }
    dispatching.current = true;
    setError('');
    try {
      const whitelistSummary = [
        ...new Set(preparedPolicies.filter((rule) => rule.action === 'allow').map((rule) => rule.sourceIp)),
      ];
      const stats = onExecuteConvergence({
        method,
        selectedPeerIdsByPort: selectedByPort,
        customCidrs: [],
        whitelistSummary,
        policies: preparedPolicies,
      });
      if (stats.convergedPortsCount === 0) {
        setError('目标端口状态已变化，请重新选择收敛范围。');
        return;
      }

      const allowSamples = preparedPolicies.filter((rule) => rule.action === 'allow').slice(0, 3);
      const denySample = preparedPolicies.find((rule) => rule.action === 'deny');
      const flightRules = [...allowSamples, ...(denySample ? [denySample] : [])].map((rule, index) => ({
        id: `${rule.assetId}:${rule.portId}:${rule.sourceIp}:${rule.action}:${index}`,
        label: `${rule.sourceIp} → :${rule.destinationPort}`,
        action: rule.action,
      }));

      setOutcome(stats);
      setLastDispatchedKeys(new Set(preparedPolicies.map(microSegPolicyKey)));
      setTransferTick((tick) => tick + 1);
      setTransferFlight({
        id: Date.now(),
        items: flightRules,
        totalCount: preparedPolicies.length,
      });
      if (transferTimerRef.current !== null) {
        window.clearTimeout(transferTimerRef.current);
      }
      transferTimerRef.current = window.setTimeout(() => {
        setTransferFlight(null);
      }, 920);
      setMobilePane('right');
      requestAnimationFrame(() => {
        rightBodyRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
      });
    } catch {
      setError('下发失败，请重试。');
    } finally {
      dispatching.current = false;
    }
  }

  const isDesktop = useMediaQuery('(min-width: 1024px)');

  const dualLayoutActive = showWorkbench && ports.length > 0;
  // 未安装 Agent 且未切换旁路模式时：全屏专注安装指引，隐藏访问关系与右侧策略台账
  const isAgentOnboarding =
    dualLayoutActive && !agentAvailable && method !== 'bypass-policy';
  const canDispatch = Boolean(method) && ports.length > 0 && !isAgentOnboarding;
  const centerTargetWidth = isAgentOnboarding ? 0 : 76;

  return (
    <div
      className="fixed inset-0 z-[800] flex flex-col p-3.5"
      role="dialog"
      aria-modal="true"
      aria-label={dualLayoutActive ? '微隔离收敛双抽屉工作台' : '微隔离策略台账'}
    >
      {/* 全局磨砂遮罩 */}
      <motion.div
        initial={prefersReducedMotion ? false : { opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={prefersReducedMotion ? undefined : { opacity: 0 }}
        transition={{ duration: 0.2 }}
        onClick={onClose}
        aria-hidden="true"
        className="fixed inset-0 bg-slate-950/42 dark:bg-[#060911]/76 backdrop-blur-[3px]"
      />

      {/* 移动端/平板端（< lg）双视图切换栏 */}
      {dualLayoutActive && !isAgentOnboarding && (
        <div className="relative z-20 mb-2 flex w-full items-center justify-between gap-2 lg:hidden">
          <div className="inline-flex items-center gap-1 rounded-xl border border-white/60 bg-white/90 p-1 shadow-md backdrop-blur-xl dark:border-white/15 dark:bg-slate-900/90">
            <button
              type="button"
              onClick={() => setMobilePane('left')}
              aria-pressed={mobilePane === 'left'}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mobilePane === 'left'
                  ? 'bg-violet-600 text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-300'
              }`}
            >
              <ShieldCheck className="size-3.5" aria-hidden="true" />
              收敛配置
            </button>
            <button
              type="button"
              onClick={() => setMobilePane('right')}
              aria-pressed={mobilePane === 'right'}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                mobilePane === 'right'
                  ? 'bg-violet-600 text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-300'
              }`}
            >
              <ListFilter className="size-3.5" aria-hidden="true" />
              策略列表 ({policies.length})
            </button>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭微隔离工作台"
            className="inline-flex size-8 items-center justify-center rounded-xl border border-white/60 bg-white/90 text-slate-600 shadow-md backdrop-blur-xl dark:border-white/15 dark:bg-slate-900/90 dark:text-slate-300"
          >
            <X className="size-4" />
          </button>
        </div>
      )}

      {/* 占满视口（留出外圈悬浮边距）：左抽屉 50% + 中间箭头 + 右抽屉 50% */}
      <div
        className={`relative z-10 flex min-h-0 w-full flex-1 items-stretch ${
          dualLayoutActive ? 'justify-start' : 'justify-end'
        }`}
      >
        {/* ================= 左侧抽屉（始终保持展开，便于持续微调并重新下发） ================= */}
        {dualLayoutActive && (
          <motion.aside
            initial={prefersReducedMotion ? false : { x: -32, opacity: 0 }}
            animate={
              isDesktop
                ? {
                    x: 0,
                    opacity: 1,
                    flexGrow: 1,
                    marginRight: isAgentOnboarding ? 0 : 12,
                  }
                : { x: 0, opacity: 1 }
            }
            exit={prefersReducedMotion ? undefined : { x: -32, opacity: 0 }}
            style={isDesktop ? { flexBasis: 0, minWidth: 0 } : undefined}
            transition={{
              duration: prefersReducedMotion ? 0 : 0.46,
              ease: [0.22, 1, 0.36, 1],
            }}
            aria-label="微隔离收敛配置"
            className={`${GLASS_PANEL_CLASS} h-full ${
              mobilePane === 'left' || isAgentOnboarding ? 'flex w-full lg:w-auto' : 'hidden'
            } lg:flex`}
          >
            <div className="flex h-full w-full flex-col">
              {/* 左侧抽屉页眉 */}
            <header className="shrink-0 flex items-center justify-between gap-3 border-b border-slate-200/75 bg-gradient-to-b from-violet-500/[0.06] to-transparent px-5 py-3.5 dark:border-white/[0.08] dark:from-violet-500/[0.09]">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-[15px] font-semibold leading-snug text-slate-900 dark:text-white whitespace-nowrap">
                    {isAgentOnboarding ? '部署 Agent 以启用微隔离收敛' : '微隔离收敛配置'}
                  </h2>
                  {originalScope && (
                    <span className="rounded-md border border-slate-200/90 bg-white/85 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:border-white/12 dark:bg-white/[0.06] dark:text-slate-200">
                      {originalScope}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                  {isAgentOnboarding
                    ? '当前资产尚未安装 Agent，请按下方指引完成部署并检测上线，或切换为旁路策略模式'
                    : '选择收敛模式、核查或部署 Agent，并勾选需放行的源 IP 白名单'}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap ${
                    agentAvailable
                      ? 'border-emerald-200/80 bg-emerald-50/85 text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300'
                      : 'border-amber-200/80 bg-amber-50/85 text-amber-700 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-300'
                  }`}
                >
                  {agentAvailable ? (
                    <ShieldCheck className="size-3.5" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="size-3.5" aria-hidden="true" />
                  )}
                  {agentAvailable ? 'Agent 在线' : '暂未安装 Agent'}
                </span>
                {isAgentOnboarding && (
                  <button
                    type="button"
                    onClick={onClose}
                    aria-label="关闭抽屉"
                    className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100/80 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200"
                  >
                    <X className="size-4" />
                  </button>
                )}
              </div>
            </header>

            {/* 左侧抽屉内容区 */}
            <div
              className={`flex-1 min-h-0 flex flex-col p-4 text-[13px] ${
                isAgentOnboarding || showInstall
                  ? 'overflow-y-auto overscroll-contain workspace-scroll'
                  : 'overflow-hidden'
              }`}
            >
              <div
                className={
                  isAgentOnboarding
                    ? 'mx-auto w-full max-w-[960px] space-y-4'
                    : showInstall
                    ? 'space-y-3.5'
                    : 'flex flex-1 min-h-0 flex-col gap-3'
                }
              >
              {/* 1. Agent 状态检测与收敛模式选择 */}
              <section
                aria-label="Agent 状态与收敛方式"
                className="shrink-0 space-y-2.5 rounded-2xl border border-slate-200/90 bg-slate-50/70 p-3 dark:border-white/10 dark:bg-white/[0.025]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`inline-flex size-7 shrink-0 items-center justify-center rounded-xl ${
                        agentAvailable
                          ? 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-400'
                          : 'bg-amber-500/12 text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      {agentAvailable ? (
                        <ShieldCheck className="size-4" aria-hidden="true" />
                      ) : (
                        <AlertTriangle className="size-4" aria-hidden="true" />
                      )}
                    </span>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {agentAvailable ? 'Agent 已安装在线' : '暂未安装 Agent'}
                      </span>
                      {agentAvailable && convergenceTargets[0]?.agentVersion && (
                        <span className="font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
                          {convergenceTargets[0].agentVersion}
                        </span>
                      )}
                      <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                        |
                      </span>
                      <span className="inline-flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {convergenceTargets.slice(0, 2).map((asset) => (
                          <span key={asset.assetId} className="inline-flex items-center gap-1">
                            <Server className="size-3" aria-hidden="true" />
                            {asset.ip} ({asset.hostname})
                          </span>
                        ))}
                        {convergenceTargets.length > 2 && (
                          <span>等 {convergenceTargets.length} 台</span>
                        )}
                      </span>
                    </div>
                  </div>

                  {!agentAvailable && installTarget && (
                    <button
                      type="button"
                      onClick={() => setShowInstall((prev) => !prev)}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-violet-200 bg-violet-50/90 px-2.5 py-1 text-xs font-medium text-violet-700 transition-colors hover:bg-violet-100 dark:border-violet-400/30 dark:bg-violet-500/10 dark:text-violet-300 whitespace-nowrap"
                    >
                      <Cpu className="size-3.5" aria-hidden="true" />
                      {showInstall ? '收起安装指引' : '展开 Agent 安装指引'}
                    </button>
                  )}
                </div>

                {/* 双栏收敛模式选择框 */}
                <div role="radiogroup" aria-label="选择收敛模式" className="grid gap-2.5 sm:grid-cols-2">
                  {/* Agent 微隔离 */}
                  <button
                    type="button"
                    role="radio"
                    aria-checked={method === 'agent-microseg'}
                    onClick={() => {
                      if (agentAvailable) {
                        setSelectedMethod('agent-microseg');
                        setShowInstall(false);
                      } else {
                        setSelectedMethod(null);
                        setShowInstall(true);
                      }
                    }}
                    className={`group flex items-start gap-2.5 rounded-xl border p-2.5 text-left transition-all ${
                      method === 'agent-microseg'
                        ? 'border-violet-500 bg-white ring-1 ring-violet-500/30 shadow-xs dark:border-violet-400 dark:bg-slate-900/95'
                        : agentAvailable
                        ? 'border-slate-200/90 bg-white/75 hover:border-violet-300 dark:border-white/10 dark:bg-white/[0.03] dark:hover:border-white/25'
                        : 'border-amber-200/90 bg-amber-50/45 hover:border-amber-300 dark:border-amber-400/25 dark:bg-amber-500/[0.05]'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                        method === 'agent-microseg'
                          ? 'border-violet-600 bg-violet-600'
                          : 'border-slate-300 bg-white dark:border-white/25 dark:bg-slate-800'
                      }`}
                    >
                      {method === 'agent-microseg' && <span className="size-1.5 rounded-full bg-white" />}
                    </span>
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                          <ShieldCheck
                            className={`size-3.5 ${
                              method === 'agent-microseg'
                                ? 'text-violet-600 dark:text-violet-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }`}
                            aria-hidden="true"
                          />
                          Agent 微隔离模式
                        </span>
                        {agentAvailable ? (
                          <span className="rounded-md bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                            首要推荐
                          </span>
                        ) : (
                          <span className="rounded-md bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                            需先安装 Agent
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                        {agentAvailable
                          ? '基于主机内核驱动实时阻断非白名单入站，支持策略精细增删。'
                          : '展开下方安装指引并部署 Agent 后即可启用主机级微隔离收敛。'}
                      </p>
                    </div>
                  </button>

                  {/* 旁路策略 */}
                  <button
                    type="button"
                    role="radio"
                    aria-checked={method === 'bypass-policy'}
                    onClick={() => {
                      setSelectedMethod('bypass-policy');
                      setShowInstall(false);
                    }}
                    className={`group flex items-start gap-2.5 rounded-xl border p-2.5 text-left transition-all ${
                      method === 'bypass-policy'
                        ? 'border-violet-500 bg-white ring-1 ring-violet-500/30 shadow-xs dark:border-violet-400 dark:bg-slate-900/95'
                        : 'border-slate-200/90 bg-white/75 hover:border-violet-300 dark:border-white/10 dark:bg-white/[0.03] dark:hover:border-white/25'
                    }`}
                  >
                    <span
                      aria-hidden="true"
                      className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border transition-colors ${
                        method === 'bypass-policy'
                          ? 'border-violet-600 bg-violet-600'
                          : 'border-slate-300 bg-white dark:border-white/25 dark:bg-slate-800'
                      }`}
                    >
                      {method === 'bypass-policy' && <span className="size-1.5 rounded-full bg-white" />}
                    </span>
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                          <Network
                            className={`size-3.5 ${
                              method === 'bypass-policy'
                                ? 'text-violet-600 dark:text-violet-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }`}
                            aria-hidden="true"
                          />
                          旁路策略模式
                        </span>
                        <span className="rounded-md bg-slate-200/70 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-white/10 dark:text-slate-300">
                          免装 Agent
                        </span>
                      </div>
                      <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                        联动边界网关下发入站 ACL 白名单，适合暂不便部署 Agent 的资产。
                      </p>
                    </div>
                  </button>
                </div>
              </section>

              {/* 2. Agent 安装指引（未安装 Agent 时优先全屏展示） */}
              <AnimatePresence initial={false}>
                {showInstall && installTarget && (
                  <motion.div
                    key="agent-install-guide"
                    initial={prefersReducedMotion ? false : { opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={prefersReducedMotion ? undefined : { opacity: 0, y: -8 }}
                    transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
                    className="space-y-2.5"
                  >
                    {missingAgents.length > 1 && (
                      <label className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-200">
                        选择待安装资产
                        <select
                          value={installTarget.assetId}
                          onChange={(event) => setInstallAssetId(event.target.value)}
                          className="min-w-0 flex-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs dark:border-white/15 dark:bg-slate-900"
                        >
                          {missingAgents.map((asset) => (
                            <option key={asset.assetId} value={asset.assetId}>
                              {asset.ip} · {asset.hostname}
                            </option>
                          ))}
                        </select>
                      </label>
                    )}
                    <MicroSegAgentInstall
                      key={installTarget.assetId}
                      targets={[installTarget]}
                      onCheck={(assetIds) => {
                        onSimulateInstallAgent(assetIds);
                        if (missingAgents.length <= assetIds.length) {
                          setSelectedMethod('agent-microseg');
                          setShowInstall(false);
                        }
                      }}
                    />
                  </motion.div>
                )}
              </AnimatePresence>

              {/* Agent 刚安装上线提示条 */}
              <AnimatePresence>
                {agentJustInstalled && !isAgentOnboarding && (
                  <motion.div
                    initial={prefersReducedMotion ? false : { opacity: 0, y: -8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={prefersReducedMotion ? undefined : { opacity: 0, y: -6 }}
                    transition={{ duration: 0.26 }}
                    role="status"
                    className="flex items-center gap-2 rounded-xl border border-emerald-200/90 bg-emerald-50/90 px-3.5 py-2 text-xs font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/12 dark:text-emerald-300"
                  >
                    <CheckCircle2 className="size-4 shrink-0" aria-hidden="true" />
                    <span>Agent 已成功注册上线，已自动展开访问关系与右侧策略台账。</span>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* 3. 访问关系区（仅在 Agent 已安装或已切换旁路策略后显示，自适应撑满剩余抽屉高度） */}
              {!isAgentOnboarding && (
              <motion.section
                initial={prefersReducedMotion ? false : { opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{
                  duration: prefersReducedMotion ? 0 : 0.36,
                  delay: prefersReducedMotion ? 0 : 0.14,
                  ease: [0.22, 1, 0.36, 1],
                }}
                className={showInstall ? 'space-y-3' : 'flex flex-1 min-h-0 flex-col gap-2.5'}
              >
                <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">访问关系</h3>
                    <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      {ports.length} 个端口 · {totalPeersCount} 个源 IP · 已选 {selectedCount} 项放行
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div
                      role="group"
                      aria-label="访问关系展示视图"
                      className="inline-flex items-center rounded-xl border border-slate-200/90 bg-slate-100/80 p-0.5 dark:border-white/10 dark:bg-white/[0.04]"
                    >
                      <button
                        type="button"
                        onClick={() => setAccessViewMode('3d')}
                        aria-pressed={accessViewMode === '3d'}
                        className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-all whitespace-nowrap ${
                          accessViewMode === '3d'
                            ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                        }`}
                      >
                        <Box className="size-3.5" aria-hidden="true" />
                        2.5D 立体视图
                      </button>
                      <button
                        type="button"
                        onClick={() => setAccessViewMode('table')}
                        aria-pressed={accessViewMode === 'table'}
                        className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-all whitespace-nowrap ${
                          accessViewMode === 'table'
                            ? 'bg-white text-violet-700 shadow-xs dark:bg-slate-800 dark:text-violet-300'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                        }`}
                      >
                        <Table2 className="size-3.5" aria-hidden="true" />
                        表格视图
                      </button>
                    </div>

                    {ports.length > 1 && totalRecommendedCount > 0 && (
                      <button
                        type="button"
                        onClick={handleSelectAllRecommended}
                        className="rounded-lg border border-emerald-200/90 bg-emerald-50/90 px-2.5 py-1 text-[11px] font-medium text-emerald-700 transition-colors hover:bg-emerald-100 dark:border-emerald-500/30 dark:bg-emerald-500/12 dark:text-emerald-300 whitespace-nowrap"
                      >
                        全部仅选高频稳定 ({totalRecommendedCount})
                      </button>
                    )}
                  </div>
                </div>

                {/* 多端口快速聚焦导航 */}
                {ports.length > 1 && (
                  <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2 dark:border-white/10 dark:bg-white/[0.02]">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="mr-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        端口聚焦：
                      </span>
                      {ports.length <= 8 ? (
                        ports.map(({ asset, port }) => {
                          const isFocused = safeFocusedPortId === port.id;
                          const portAllowCount = selectedByPort[port.id]?.length ?? 0;
                          return (
                            <button
                              key={port.id}
                              type="button"
                              onClick={() => focusPortRegion(port.id)}
                              aria-current={isFocused ? 'true' : undefined}
                              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] font-medium tabular-nums transition-all whitespace-nowrap ${
                                isFocused
                                  ? 'border-violet-500 bg-violet-50 text-violet-700 shadow-xs dark:border-violet-400/60 dark:bg-violet-500/15 dark:text-violet-200'
                                  : 'border-slate-200/90 bg-white text-slate-600 hover:border-violet-300 hover:text-slate-900 dark:border-white/10 dark:bg-white/[0.03] dark:text-slate-300 dark:hover:border-white/25'
                              }`}
                            >
                              <span>
                                {convergenceTargets.length > 1 ? `${asset.ip}:${port.port}` : `:${port.port}`}
                              </span>
                              <span className="text-[10px] opacity-75">
                                {port.protocol} · {portAllowCount}/{port.peers.length}
                              </span>
                            </button>
                          );
                        })
                      ) : (
                        <div className="w-64">
                          <AegisSelect
                            variant="searchable"
                            value={safeFocusedPortId}
                            onChange={focusPortRegion}
                            options={ports.map(({ asset, port }) => ({
                              value: port.id,
                              label: `${asset.ip}:${port.port} · ${port.protocol} · 已选 ${
                                selectedByPort[port.id]?.length ?? 0
                              }/${port.peers.length}`,
                            }))}
                          />
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* 全量端口分区列表 */}
                <div
                  className={
                    showInstall
                      ? 'space-y-4'
                      : ports.length === 1
                      ? 'flex flex-1 min-h-0 flex-col'
                      : 'flex-1 min-h-0 overflow-y-auto overscroll-contain workspace-scroll space-y-3 pr-0.5'
                  }
                >
                  {ports.map(({ asset, port }) => {
                    const isFocused = safeFocusedPortId === port.id;
                    const isCollapsed = Boolean(collapsedPortIds[port.id]);
                    const portSelectedIds = selectedByPort[port.id] ?? [];
                    const portRecommendedIds = port.peers
                      .filter((peer) => peer.stability === 'high' && peer.recommendedAllow)
                      .map((peer) => peer.id);
                    const portExistingCount = policies.filter(
                      (rule) => rule.assetId === asset.assetId && rule.portId === port.id
                    ).length;
                    const blockedInPort = Math.max(0, port.peers.length - portSelectedIds.length);
                    const fillSinglePort = !showInstall && ports.length === 1 && !isCollapsed;

                    return (
                      <section
                        key={port.id}
                        ref={(el) => {
                          portRegionRefs.current[port.id] = el;
                        }}
                        onClick={() => setFocusedPortId(port.id)}
                        aria-label={`${asset.ip}:${port.port} 端口访问关系区域`}
                        className={`scroll-mt-3 rounded-2xl border transition-all duration-200 ${
                          fillSinglePort ? 'flex flex-1 min-h-0 flex-col overflow-hidden' : ''
                        } ${
                          isFocused && ports.length > 1
                            ? 'border-violet-400/90 bg-white shadow-[0_10px_28px_-14px_rgba(124,58,237,0.3)] ring-1 ring-violet-500/20 dark:border-violet-400/60 dark:bg-slate-900/90'
                            : 'border-slate-200/90 bg-white/85 dark:border-white/10 dark:bg-white/[0.02]'
                        }`}
                      >
                        {/* 端口分区页眉 */}
                        <div
                          className={`shrink-0 flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 ${
                            isCollapsed ? '' : 'border-b border-slate-200/80 dark:border-white/[0.08]'
                          } ${
                            isFocused && ports.length > 1
                              ? 'rounded-t-2xl bg-violet-50/60 dark:bg-violet-500/[0.08]'
                              : 'rounded-t-2xl bg-slate-50/75 dark:bg-white/[0.025]'
                          }`}
                        >
                          <div className="flex min-w-0 flex-wrap items-center gap-2">
                            <span
                              className={`inline-flex items-center rounded-lg px-2 py-0.5 font-mono text-xs font-semibold tabular-nums ${
                                isFocused && ports.length > 1
                                  ? 'bg-violet-600 text-white dark:bg-violet-500'
                                  : 'bg-slate-900 text-white dark:bg-slate-700'
                              }`}
                            >
                              {convergenceTargets.length > 1 ? `${asset.ip}:${port.port}` : `:${port.port}`}
                            </span>
                            <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                              {port.protocol} · {port.portType}
                            </span>
                            <span
                              className={`text-[11px] font-medium ${
                                port.isPublicExposed
                                  ? 'text-rose-600 dark:text-rose-400'
                                  : 'text-slate-500 dark:text-slate-400'
                              }`}
                            >
                              {port.isPublicExposed ? '互联网暴露' : '无公网暴露'}
                            </span>
                            <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                              |
                            </span>
                            <span className="text-[11px] tabular-nums text-slate-600 dark:text-slate-300">
                              源 IP <strong className="font-mono text-slate-900 dark:text-white">{port.peers.length}</strong>
                              {' · '}
                              <span className="text-emerald-700 dark:text-emerald-300">放行 {portSelectedIds.length}</span>
                              {' / '}
                              <span className="text-rose-600 dark:text-rose-400">拦截 {blockedInPort}</span>
                            </span>
                            {portExistingCount > 0 && (
                              <span className="rounded-md bg-violet-500/10 px-1.5 py-0.5 text-[10.5px] font-medium text-violet-700 dark:text-violet-300">
                                已有 {portExistingCount} 条策略
                              </span>
                            )}
                          </div>

                          <div
                            className="flex flex-wrap items-center gap-1.5"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button
                              type="button"
                              onClick={() =>
                                setSelectedByPort((previous) => ({
                                  ...previous,
                                  [port.id]: portRecommendedIds,
                                }))
                              }
                              className="rounded-lg border border-emerald-200/80 bg-emerald-50/85 px-2 py-0.5 text-[11px] font-medium text-emerald-700 transition-colors hover:bg-emerald-100 dark:border-emerald-500/30 dark:bg-emerald-500/12 dark:text-emerald-300 whitespace-nowrap"
                            >
                              仅选高频稳定 ({portRecommendedIds.length})
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setSelectedByPort((previous) => ({
                                  ...previous,
                                  [port.id]: port.peers.map((peer) => peer.id),
                                }))
                              }
                              className="rounded-lg border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-600 transition-colors hover:border-slate-300 hover:text-slate-900 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 whitespace-nowrap"
                            >
                              全选
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                setSelectedByPort((previous) => ({
                                  ...previous,
                                  [port.id]: [],
                                }))
                              }
                              className="rounded-lg border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-600 transition-colors hover:border-slate-300 hover:text-slate-900 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 whitespace-nowrap"
                            >
                              全不选
                            </button>
                            {ports.length > 1 && (
                              <button
                                type="button"
                                aria-expanded={!isCollapsed}
                                aria-label={
                                  isCollapsed ? `展开 :${port.port} 端口访问关系` : `收起 :${port.port} 端口访问关系`
                                }
                                onClick={() =>
                                  setCollapsedPortIds((prev) => ({
                                    ...prev,
                                    [port.id]: !prev[port.id],
                                  }))
                                }
                                className="inline-flex size-6 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-500 transition-colors hover:text-slate-900 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-400"
                              >
                                <ChevronDown
                                  className={`size-3.5 transition-transform ${isCollapsed ? '-rotate-90' : ''}`}
                                  aria-hidden="true"
                                />
                              </button>
                            )}
                          </div>
                        </div>

                        {!isCollapsed && (
                          <div className={fillSinglePort ? 'flex flex-1 min-h-0 flex-col p-3' : 'p-3'}>
                            <MicroSegAccessRelationships
                              peers={port.peers}
                              destination={`${asset.ip}:${port.port}`}
                              protocol={port.protocol}
                              existingPolicyCount={portExistingCount}
                              selectedIds={portSelectedIds}
                              viewMode={accessViewMode}
                              onViewModeChange={setAccessViewMode}
                              showHeaderToolbar={false}
                              fillHeight={fillSinglePort}
                              onToggle={(peerId, checked) =>
                                setSelectedByPort((previous) => {
                                  const ids = previous[port.id] ?? [];
                                  return {
                                    ...previous,
                                    [port.id]: checked
                                      ? [...new Set([...ids, peerId])]
                                      : ids.filter((id) => id !== peerId),
                                  };
                                })
                              }
                              onBatchSelect={(peerIds) =>
                                setSelectedByPort((previous) => ({
                                  ...previous,
                                  [port.id]: peerIds,
                                }))
                              }
                            />
                          </div>
                        )}
                      </section>
                    );
                  })}
                </div>

                {/* 未选择执行方式提示 */}
                {!method && (
                  <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-200/80 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-900 dark:border-amber-400/25 dark:bg-amber-500/10 dark:text-amber-200">
                    <span>请先完成上方 Agent 安装上线，或选择「旁路策略」以激活白名单下发。</span>
                    <AegisButton
                      variant="outline"
                      size="table"
                      onClick={() => {
                        setSelectedMethod('bypass-policy');
                        setShowInstall(false);
                      }}
                    >
                      切换旁路策略
                    </AegisButton>
                  </div>
                )}
              </motion.section>
              )}
              </div>
            </div>

            {/* 左侧抽屉底部操作栏 */}
            <footer className="shrink-0 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 bg-slate-50/80 px-5 py-3.5 dark:border-white/[0.08] dark:bg-white/[0.025]">
              {isAgentOnboarding ? (
                <>
                  <span aria-live="polite" className="text-xs text-slate-500 dark:text-slate-400">
                    完成 Agent 安装并检测上线后，将自动收缩至左侧并展开访问关系与策略台账
                  </span>
                  <div className="ml-auto flex items-center gap-2 shrink-0">
                    <AegisButton variant="outline" onClick={onClose}>
                      关闭
                    </AegisButton>
                  </div>
                </>
              ) : (
                <>
                  <div className="min-w-0 flex flex-col gap-0.5">
                    <span aria-live="polite" className="text-xs tabular-nums text-slate-600 dark:text-slate-300">
                      {ports.length} 个目标端口 · 已选 {selectedCount} 个白名单 + 默认 all 黑名单
                      {method && ` · ${METHOD_LABEL[method]}`}
                    </span>
                    {error && (
                      <span role="alert" className="text-[11px] font-medium text-rose-600 dark:text-rose-400">
                        {error}
                      </span>
                    )}
                  </div>
                  <div className="ml-auto flex items-center gap-2 shrink-0">
                    <AegisButton variant="outline" onClick={onClose}>
                      取消
                    </AegisButton>
                    <AegisButton
                      disabled={!canDispatch}
                      leftIcon={<Send className="size-3.5" />}
                      rightIcon={<ArrowRight className="size-3.5" />}
                      onClick={handleDispatch}
                    >
                      确认下发
                    </AegisButton>
                  </div>
                </>
              )}
            </footer>
            </div>
          </motion.aside>
        )}

        {/* ================= 中间流向通道（保留指向箭头 + 左向右侧传递策略飞入动效） ================= */}
        {dualLayoutActive && (
          <motion.div
            aria-hidden={isAgentOnboarding || undefined}
            animate={{
              width: centerTargetWidth,
              marginRight: isAgentOnboarding ? 0 : 12,
              opacity: isAgentOnboarding ? 0 : 1,
            }}
            transition={{
              duration: prefersReducedMotion ? 0 : 0.42,
              ease: [0.22, 1, 0.36, 1],
            }}
            style={{ overflow: 'visible' }}
            className={`hidden lg:flex h-full shrink-0 flex-col items-center justify-center relative z-30 ${
              isAgentOnboarding ? 'pointer-events-none' : ''
            }`}
          >
            <div className="relative flex w-full flex-col items-center justify-center select-none">
              {/* 横向引导连线 + 传递光束 */}
              <div className="pointer-events-none absolute inset-x-0 top-1/2 -translate-y-1/2 flex items-center overflow-hidden">
                <div
                  className={`h-[2px] w-full transition-colors duration-300 ${
                    transferFlight
                      ? 'bg-gradient-to-r from-emerald-400/50 via-emerald-500 to-emerald-400/50'
                      : canDispatch
                      ? 'bg-gradient-to-r from-violet-400/25 via-violet-400/75 to-violet-400/25'
                      : 'bg-gradient-to-r from-slate-300/20 via-slate-300/50 to-slate-300/20 dark:from-white/10 dark:via-white/25 dark:to-white/10'
                  }`}
                />
                {transferFlight && !prefersReducedMotion && (
                  <motion.div
                    key={`beam-${transferFlight.id}`}
                    initial={{ x: '-120%', opacity: 0 }}
                    animate={{ x: '160%', opacity: [0, 1, 1, 0] }}
                    transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
                    className="absolute inset-y-0 w-10 rounded-full bg-gradient-to-r from-transparent via-emerald-400 to-transparent shadow-[0_0_12px_rgba(16,185,129,0.8)]"
                  />
                )}
              </div>

              {/* 策略规则胶囊从左侧飞越中线进入右侧策略台账 */}
              <AnimatePresence>
                {transferFlight && !prefersReducedMotion && (
                  <div
                    key={transferFlight.id}
                    aria-hidden="true"
                    className="pointer-events-none fixed inset-0 z-40 flex items-center justify-center"
                  >
                    <div className="relative flex flex-col items-center gap-2">
                      {transferFlight.items.map((item, idx) => (
                        <motion.div
                          key={item.id}
                          initial={{ x: -200, opacity: 0, scale: 0.9 }}
                          animate={{
                            x: [-200, 0, 210],
                            opacity: [0, 1, 1, 0],
                            scale: [0.9, 1.03, 0.95],
                          }}
                          transition={{
                            duration: 0.68,
                            delay: idx * 0.08,
                            times: [0, 0.45, 1],
                            ease: [0.22, 1, 0.36, 1],
                          }}
                          className={`flex items-center gap-2 rounded-xl border px-3 py-1.5 font-mono text-[11px] font-semibold shadow-lg backdrop-blur-md whitespace-nowrap ${
                            item.action === 'allow'
                              ? 'border-emerald-300 bg-emerald-50/95 text-emerald-700 shadow-emerald-500/20 dark:border-emerald-400/50 dark:bg-emerald-950/90 dark:text-emerald-200'
                              : 'border-rose-300 bg-rose-50/95 text-rose-700 shadow-rose-500/20 dark:border-rose-400/50 dark:bg-rose-950/90 dark:text-rose-200'
                          }`}
                        >
                          <span
                            className={`rounded px-1.5 py-0.5 text-[9.5px] font-bold ${
                              item.action === 'allow'
                                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                : 'bg-rose-500/15 text-rose-700 dark:text-rose-300'
                            }`}
                          >
                            {item.action === 'allow' ? 'ALLOW' : 'DENY'}
                          </span>
                          <span>{item.label}</span>
                          <ArrowRight className="size-3 opacity-75" />
                        </motion.div>
                      ))}
                    </div>
                  </div>
                )}
              </AnimatePresence>

              {/* 中心流向箭头触发器（点击即刻下发策略到右侧） */}
              <div className="relative z-10 flex flex-col items-center gap-2">
                <button
                  type="button"
                  disabled={!canDispatch}
                  onClick={handleDispatch}
                  title={canDispatch ? '点击直接下发访问关系规则到右侧策略列表' : '请先安装 Agent 或选择旁路策略'}
                  className={`group flex size-11 items-center justify-center rounded-full border backdrop-blur-xl transition-all duration-250 ${
                    transferFlight
                      ? 'scale-110 border-emerald-400 bg-emerald-500 text-white shadow-[0_0_24px_rgba(16,185,129,0.5)]'
                      : canDispatch
                      ? 'border-violet-300/90 bg-white/95 text-violet-700 shadow-[0_8px_24px_-6px_rgba(124,58,237,0.35)] hover:scale-105 hover:border-violet-500 hover:bg-violet-600 hover:text-white dark:border-violet-400/45 dark:bg-slate-900/95 dark:text-violet-300 dark:hover:bg-violet-600 dark:hover:text-white'
                      : 'cursor-not-allowed border-white/45 bg-white/75 text-slate-400 shadow-sm dark:border-white/12 dark:bg-slate-900/75 dark:text-slate-500'
                  }`}
                >
                  <ArrowRight
                    className={`size-5 transition-transform ${
                      transferFlight ? 'translate-x-0.5' : 'group-hover:translate-x-0.5'
                    }`}
                    aria-hidden="true"
                  />
                </button>

                <span
                  className={`rounded-lg border px-2 py-0.5 text-center font-mono text-[10.5px] font-medium tabular-nums backdrop-blur-md whitespace-nowrap shadow-xs transition-colors ${
                    transferFlight
                      ? 'border-emerald-300 bg-emerald-50/95 text-emerald-700 dark:border-emerald-400/40 dark:bg-emerald-950/90 dark:text-emerald-300'
                      : canDispatch
                      ? 'border-white/70 bg-white/90 text-slate-700 dark:border-white/15 dark:bg-slate-900/90 dark:text-slate-200'
                      : 'border-white/40 bg-white/65 text-slate-500 dark:border-white/10 dark:bg-slate-900/65 dark:text-slate-400'
                  }`}
                >
                  {transferFlight
                    ? `已下发 ${transferFlight.totalCount} 条`
                    : canDispatch
                    ? `${preparedPolicies.length} 条待下发`
                    : '待选模式'}
                </span>
              </div>
            </div>
          </motion.div>
        )}

        {/* ================= 右侧抽屉（50% 对半分，下发后保持双栏展示便于继续勾选调整） ================= */}
        <motion.aside
          initial={prefersReducedMotion ? false : { x: 32, opacity: 0 }}
          animate={
            dualLayoutActive && isDesktop
              ? {
                  x: isAgentOnboarding ? 28 : 0,
                  opacity: isAgentOnboarding ? 0 : 1,
                  flexGrow: isAgentOnboarding ? 0 : 1,
                }
              : { x: 0, opacity: 1 }
          }
          exit={prefersReducedMotion ? undefined : { x: 32, opacity: 0 }}
          style={dualLayoutActive && isDesktop ? { flexBasis: 0, minWidth: 0 } : undefined}
          transition={{
            duration: prefersReducedMotion ? 0 : 0.46,
            ease: [0.22, 1, 0.36, 1],
            opacity: {
              duration: prefersReducedMotion ? 0 : isAgentOnboarding ? 0.18 : 0.32,
              delay: prefersReducedMotion || isAgentOnboarding ? 0 : 0.08,
            },
          }}
          aria-hidden={isAgentOnboarding || undefined}
          aria-label="微隔离策略台账"
          className={`${GLASS_PANEL_CLASS} h-full transition-[box-shadow,border-color] duration-300 ${
            transferFlight
              ? 'border-emerald-400/75 ring-2 ring-emerald-400/35 dark:border-emerald-400/50 dark:ring-emerald-400/25'
              : ''
          } ${
            dualLayoutActive
              ? isAgentOnboarding
                ? 'hidden lg:flex border-0 pointer-events-none'
                : `${mobilePane === 'right' ? 'flex w-full lg:w-auto' : 'hidden'} lg:flex`
              : 'flex w-full max-w-[680px]'
          }`}
        >
          <div
            className={`flex h-full w-full flex-col ${
              isAgentOnboarding ? 'min-w-[440px]' : ''
            }`}
          >
            {/* 右侧抽屉页眉 */}
            <header className="shrink-0 flex items-start justify-between gap-3 border-b border-slate-200/75 bg-gradient-to-b from-violet-500/[0.06] to-transparent px-5 py-3.5 dark:border-white/[0.08] dark:from-violet-500/[0.09]">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-[15px] font-semibold leading-snug text-slate-900 dark:text-white">
                    微隔离策略台账
                  </h2>
                  {!dualLayoutActive && originalScope && (
                    <span className="rounded-md border border-slate-200/90 bg-white/85 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:border-white/12 dark:bg-white/[0.06] dark:text-slate-200">
                      {originalScope}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                  共 {policies.length} 条生效入站策略（默认仅控制入站方向 · 不控制出站）
                </p>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="关闭抽屉"
                  className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100/80 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200"
                >
                  <X className="size-4" />
                </button>
              </div>
            </header>

            {/* 右侧抽屉内容区 */}
            <div
              ref={rightBodyRef}
              className="flex-1 min-h-0 overflow-y-auto overscroll-contain workspace-scroll p-5 space-y-4 text-[13px]"
            >
              {outcome && (
                <motion.div
                  key={`outcome-${transferTick}`}
                  initial={prefersReducedMotion ? false : { opacity: 0, x: -18 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.36, ease: [0.22, 1, 0.36, 1] }}
                >
                  <ConvergenceOutcome outcome={outcome} />
                </motion.div>
              )}

              <MicroSegPolicyList
                mode={mode}
                scopedPortIds={ports.map((item) => item.port.id)}
                targets={targets}
                policies={policies}
                highlightedPolicyKeys={lastDispatchedKeys}
                transferTick={transferTick}
                onIssuePolicies={onIssuePolicies}
                onDeletePolicy={onDeletePolicy}
              />
            </div>

            {/* 右侧抽屉底部栏 */}
            <footer className="shrink-0 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 bg-slate-50/80 px-5 py-3.5 dark:border-white/[0.08] dark:bg-white/[0.025]">
              <span aria-live="polite" className="text-xs text-slate-500 dark:text-slate-400">
                {outcome
                  ? '新下发策略已同步至台账，可在左侧继续增减白名单后再次下发，或在此精细管理'
                  : dualLayoutActive
                  ? '在左侧点击确认下发后，规则将直接传递至右侧台账生效'
                  : '支持直接手动新增或删除入站白名单/黑名单策略'}
              </span>
              <AegisButton onClick={onClose}>完成</AegisButton>
            </footer>
          </div>
        </motion.aside>
      </div>
    </div>
  );
}
