import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookmarkPlus,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  Edit3,
  Eye,
  Filter,
  Play,
  Plus,
  Search,
  Send,
  Shield,
  Terminal,
  Trash2,
  UserCheck,
  X,
} from 'lucide-react';
import { NetworkAsset, NetworkSubnet, NetworkZone } from '../types/topology';
import {
  DefaultAccessAction,
  EnrichedRealRelation,
  ExposureAnomalyPort,
  ExposureQueryResult,
  ExposureRuleKind,
  FirewallImportRule,
  HiddenRelationItem,
  PendingAgentGovernanceIntent,
  PolicySimulationDelta,
  RelationDecision,
  UnifiedPolicyRule,
  V2RelationSearchQuery,
  ViewKey,
} from '../types/threeView';
import { View1ComputedModel, getCriticalVulns } from '../engine/threeViewEngine';

interface ThreeViewLeftDrawerProps {
  open: boolean;
  onToggleOpen: () => void;
  activeView: ViewKey;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  activeZoneId: string | null;
  activeSubnetId: string | null;
  activeIpId: string | null;
  activePortId: string | null;
  // View 1
  view1Model: View1ComputedModel;
  firewallRules: FirewallImportRule[];
  onFocusView1Ip: (assetId: string | null) => void;
  onAddFirewallRule: (rule: Omit<FirewallImportRule, 'id' | 'createdAt'>) => void;
  onRemoveFirewallRule: (id: string) => void;
  onSaveView1Snapshot: (name: string) => void;
  // View 2
  view2VisibleRelations: EnrichedRealRelation[];
  view2MatchedRelations: EnrichedRealRelation[];
  view2HiddenRelations: HiddenRelationItem[];
  relationDecisions: Record<string, RelationDecision>;
  v2RelationQuery: V2RelationSearchQuery;
  onChangeV2RelationQuery: (next: V2RelationSearchQuery) => void;
  onClearV2RelationQuery: () => void;
  showIdleIpsInView2?: boolean;
  onToggleShowIdleIpsInView2?: () => void;
  view2ActiveIpCount?: number;
  view2IdleIpCount?: number;
  exposureQuery: ExposureQueryResult | null;
  onRunExposureQuery: (kind: ExposureRuleKind, threshold: number) => void;
  onClearExposureQuery: () => void;
  onSelectRelation: (relId: string) => void;
  onDrillIp: (assetId: string) => void;
  onDrillPort: (assetId: string, portId: string) => void;
  onHandoffExposureReject: (payload: {
    anomaly: ExposureAnomalyPort;
    rejectedSrcIps: string[];
    includeAllBlacklist: boolean;
  }) => void;
  pendingIntents: PendingAgentGovernanceIntent[];
  onInstallAgentAndReuseIntent: (intentId: string) => void;
  onOpenHistory: () => void;
  // View 3
  defaultAction: DefaultAccessAction;
  onChangeDefaultAction: (action: DefaultAccessAction) => void;
  policies: UnifiedPolicyRule[];
  isReadOnlySnapshot: boolean;
  isSimulatingDrafts: boolean;
  onToggleSimulateDrafts: () => void;
  simulationDelta: PolicySimulationDelta;
  onOpenCreatePolicy: () => void;
  onOpenEditPolicy: (policy: UnifiedPolicyRule) => void;
  onRequestDeletePolicy: (policy: UnifiedPolicyRule) => void;
  onDiscardDrafts: () => void;
  onOpenDeployConfirm: () => void;
  onFocusPolicyTarget: (policy: UnifiedPolicyRule) => void;
}

export const ThreeViewLeftDrawer: React.FC<ThreeViewLeftDrawerProps> = (props) => {
  const { open, onToggleOpen, activeView, zones, subnets, assets } = props;

  // View 1 local form state
  const [fwFormOpen, setFwFormOpen] = useState(false);
  const [fwSrcZone, setFwSrcZone] = useState(zones[0]?.id ?? '');
  const [fwDstZone, setFwDstZone] = useState(zones[1]?.id ?? zones[0]?.id ?? '');
  const [fwBidir, setFwBidir] = useState(true);
  const [snapName, setSnapName] = useState('');

  // View 2 local state
  const [v2Tab, setV2Tab] = useState<'relations' | 'exposure' | 'intents'>('exposure');
  const [v2Filter, setV2Filter] = useState<'all' | 'pending' | 'allowed'>('all');
  const [ruleKind, setRuleKind] = useState<ExposureRuleKind>('ops_port');
  const [opsThreshold, setOpsThreshold] = useState(3);
  const [dbThreshold, setDbThreshold] = useState(5);
  const [expandedAnomalyId, setExpandedAnomalyId] = useState<string | null>(null);
  const [checkedSources, setCheckedSources] = useState<Record<string, boolean>>({});
  const [includeAllDraft, setIncludeAllDraft] = useState(false);

  // View 3 local state
  const [v3Filter, setV3Filter] = useState<'all' | 'whitelist' | 'single_blacklist' | 'all_blacklist' | 'drafts'>('all');
  const [v3ScopeMode, setV3ScopeMode] = useState<'current' | 'global'>('current');

  const activeIpAsset = useMemo(
    () => (props.activeIpId ? assets.find((a) => a.id === props.activeIpId) ?? null : null),
    [props.activeIpId, assets]
  );
  const activePortObj = useMemo(
    () =>
      activeIpAsset && props.activePortId
        ? activeIpAsset.ports.find((p) => p.id === props.activePortId) ?? null
        : null,
    [activeIpAsset, props.activePortId]
  );
  const hasScopedTarget = Boolean(props.activePortId || props.activeIpId);

  useEffect(() => {
    if (props.activePortId || props.activeIpId) {
      setV3ScopeMode('current');
    }
  }, [props.activePortId, props.activeIpId]);

  const hasV2RelationQuery = Boolean(
    props.v2RelationQuery.srcIp.trim() ||
      props.v2RelationQuery.dstIp.trim() ||
      props.v2RelationQuery.dstPort.trim()
  );

  useEffect(() => {
    if (hasV2RelationQuery) {
      setV2Tab('relations');
    }
  }, [
    hasV2RelationQuery,
    props.v2RelationQuery.srcIp,
    props.v2RelationQuery.dstIp,
    props.v2RelationQuery.dstPort,
  ]);

  const currentThreshold = ruleKind === 'ops_port' ? opsThreshold : dbThreshold;

  const filteredV2Relations = useMemo(() => {
    const base = hasV2RelationQuery
      ? props.view2MatchedRelations
      : props.view2VisibleRelations;
    return base.filter((r) => {
      const dec = props.relationDecisions[r.id] ?? r.initialDecision;
      if (v2Filter === 'pending') return dec === 'pending';
      if (v2Filter === 'allowed') return dec === 'allowed';
      return true;
    });
  }, [
    hasV2RelationQuery,
    props.view2MatchedRelations,
    props.view2VisibleRelations,
    props.relationDecisions,
    v2Filter,
  ]);

  const scopedV3Policies = useMemo(() => {
    if (!hasScopedTarget || v3ScopeMode === 'global') return props.policies;
    if (activePortObj && activeIpAsset) {
      return props.policies.filter(
        (p) =>
          p.dstPortId === activePortObj.id ||
          (p.dstIp === activeIpAsset.ip && p.dstPort === activePortObj.port)
      );
    }
    if (activeIpAsset) {
      return props.policies.filter(
        (p) => p.dstIp === activeIpAsset.ip || p.srcScopeId === activeIpAsset.ip
      );
    }
    return props.policies;
  }, [props.policies, hasScopedTarget, v3ScopeMode, activePortObj, activeIpAsset]);

  const currentScopePolicyCount = useMemo(() => {
    if (activePortObj && activeIpAsset) {
      return props.policies.filter(
        (p) =>
          p.dstPortId === activePortObj.id ||
          (p.dstIp === activeIpAsset.ip && p.dstPort === activePortObj.port)
      ).length;
    }
    if (activeIpAsset) {
      return props.policies.filter(
        (p) => p.dstIp === activeIpAsset.ip || p.srcScopeId === activeIpAsset.ip
      ).length;
    }
    return props.policies.length;
  }, [props.policies, activePortObj, activeIpAsset]);

  const filteredV3Policies = useMemo(() => {
    return scopedV3Policies.filter((p) => {
      if (v3Filter === 'all') return true;
      if (v3Filter === 'drafts') return p.status !== 'enforced';
      return p.kind === v3Filter;
    });
  }, [scopedV3Policies, v3Filter]);

  const pendingDraftCount =
    props.simulationDelta.draftAddCount +
    props.simulationDelta.draftEditCount +
    props.simulationDelta.draftDeleteCount;

  const waitingIntents = props.pendingIntents.filter((i) => i.status === 'waiting_agent');

  if (!open) {
    return (
      <button
        type="button"
        onClick={onToggleOpen}
        className="aegis-panel fixed left-3 top-24 z-20 flex items-center gap-1 rounded-xl px-2.5 py-2 text-[11px] font-medium text-slate-200 hover:border-indigo-400/50 cursor-pointer"
      >
        <ChevronRight className="h-3.5 w-3.5 text-indigo-300" />
        <span>工作台</span>
      </button>
    );
  }

  return (
    <aside className="aegis-panel fixed bottom-4 left-3 top-[92px] z-20 flex w-[328px] flex-col overflow-hidden rounded-2xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-700/50 px-3.5 py-2.5">
        <div>
          <div className="text-[12.5px] font-semibold text-slate-100">
            {activeView === 'view1'
              ? '全网可达 · 理论沙盘'
              : activeView === 'view2'
              ? '真实访问与暴露面治理'
              : '实际策略可达与下发'}
          </div>
          <div className="text-[10.5px] text-slate-400">
            {activeView === 'view1'
              ? '仅计算关键漏洞 IP · 无向潜在关联'
              : activeView === 'view2'
              ? '旁路+Agent 去重 · 人工勾选治理'
              : '微隔离+防火墙 · 草稿模拟与双确认'}
          </div>
        </div>
        <button
          type="button"
          onClick={onToggleOpen}
          className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
        >
          <ChevronLeft className="h-4 w-4" />
        </button>
      </div>

      {/* ================================================================= */}
      {/* VIEW 1: 全网可达视图（全局风险态势） */}
      {/* ================================================================= */}
      {activeView === 'view1' && (
        <div className="aegis-scroll flex-1 space-y-3 overflow-y-auto p-3">
          {/* 4 Required Risk Metrics */}
          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-xl border border-amber-500/25 bg-gradient-to-br from-amber-950/30 to-slate-900/70 p-2.5">
              <div className="text-[10px] text-amber-200/80">高危漏洞主机</div>
              <div className="mt-0.5 flex items-baseline gap-1">
                <span className="font-mono text-lg font-bold text-amber-300">
                  {props.view1Model.stats.critAssetCount}
                </span>
                <span className="text-[10px] text-slate-400">台</span>
              </div>
            </div>
            <div className="rounded-xl border border-rose-500/25 bg-gradient-to-br from-rose-950/25 to-slate-900/70 p-2.5">
              <div className="text-[10px] text-rose-200/80">关键漏洞总数</div>
              <div className="mt-0.5 flex items-baseline gap-1">
                <span className="font-mono text-lg font-bold text-rose-300">
                  {props.view1Model.stats.totalCritVulnCount}
                </span>
                <span className="text-[10px] text-slate-400">个</span>
              </div>
            </div>
            <div className="rounded-xl border border-indigo-500/25 bg-slate-900/60 p-2.5">
              <div className="text-[10px] text-slate-400">波及关联主机</div>
              <div className="mt-0.5 flex items-baseline gap-1">
                <span className="font-mono text-lg font-bold text-indigo-300">
                  {props.view1Model.stats.connectedIpCount}
                </span>
                <span className="text-[10px] text-slate-500">台</span>
              </div>
            </div>
            <div className="rounded-xl border border-slate-700/55 bg-slate-900/60 p-2.5">
              <div className="text-[10px] text-slate-400">潜在可达路径</div>
              <div className="mt-0.5 flex items-baseline gap-1">
                <span className="font-mono text-lg font-bold text-slate-100">
                  {props.view1Model.stats.potentialPairCount.toLocaleString()}
                </span>
                <span className="text-[10px] text-slate-500">对</span>
              </div>
            </div>
          </div>

          {/* Zone Risk Heat Strip */}
          {zones.length > 0 && (
            <div className="rounded-xl border border-slate-700/50 bg-slate-900/50 p-2.5 space-y-1.5">
              <div className="flex items-center justify-between text-[10.5px]">
                <span className="font-semibold text-slate-200">各安全区高危分布</span>
                <span className="text-[9.5px] text-slate-500">按严重漏洞主机统计</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {zones.map((z) => {
                  const zCrit = props.view1Model.critAssets.filter((a) => a.zoneId === z.id).length;
                  return (
                    <div
                      key={z.id}
                      className="flex items-center gap-1.5 rounded-lg border border-slate-700/60 bg-slate-950/60 px-2 py-1 text-[10px]"
                    >
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: z.color }}
                      />
                      <span className="text-slate-200">{z.name}</span>
                      <span
                        className={`font-mono font-semibold ${
                          zCrit > 0 ? 'text-amber-300' : 'text-slate-500'
                        }`}
                      >
                        {zCrit}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          <div className="rounded-xl border border-indigo-500/25 bg-indigo-950/25 px-2.5 py-2 text-[10.5px] leading-relaxed text-slate-300">
            点选下方任意<span className="font-medium text-amber-300">高危主机</span>，即可在 3D 星图中聚焦并展开它的理论可达风险面。
          </div>

          {/* Focus Critical-Vuln IP List */}
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-200">
                优先排查高危主机（{props.view1Model.critAssets.length}）
              </span>
              {props.view1Model.focusAsset && (
                <button
                  type="button"
                  onClick={() => props.onFocusView1Ip(null)}
                  className="text-[10px] text-indigo-300 hover:underline cursor-pointer"
                >
                  取消聚焦
                </button>
              )}
            </div>
            <div className="max-h-56 space-y-1.5 overflow-y-auto pr-0.5 aegis-scroll">
              {[...props.view1Model.critAssets]
                .sort((x, y) => (y.rawRiskScore ?? 0) - (x.rawRiskScore ?? 0))
                .slice(0, 60)
                .map((a) => {
                  const cCount = getCriticalVulns(a).length;
                  const isFocus = props.view1Model.focusAsset?.id === a.id;
                  const zName = zones.find((z) => z.id === a.zoneId)?.name ?? '';
                  return (
                    <button
                      key={a.id}
                      type="button"
                      onClick={() => props.onFocusView1Ip(isFocus ? null : a.id)}
                      className={`flex w-full items-center justify-between gap-2 rounded-xl border px-2.5 py-2 text-left transition-colors cursor-pointer ${
                        isFocus
                          ? 'border-amber-400/65 bg-amber-500/15 text-white shadow-[0_0_16px_rgba(245,158,11,0.18)]'
                          : 'border-slate-700/50 bg-slate-900/45 text-slate-200 hover:border-indigo-400/45 hover:bg-slate-800/55'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-mono text-[11.5px] font-semibold">
                          <span className="h-2 w-2 shrink-0 rounded-full bg-amber-400" />
                          <span>{a.ip}</span>
                          {a.rawRiskScore !== null && (
                            <span className="rounded bg-slate-800/90 px-1 py-0.2 text-[9.5px] font-normal text-amber-200/90">
                              {a.rawRiskScore}分
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 truncate text-[10px] text-slate-400">
                          {a.hostname} · {zName}
                        </div>
                      </div>
                      <span className="shrink-0 rounded-md bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-200">
                        {cCount} 漏洞
                      </span>
                    </button>
                  );
                })}
            </div>
          </div>

          {/* Optional Firewall Rule Simulation */}
          <div className="rounded-xl border border-slate-700/50 bg-slate-900/45 p-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-slate-200">
                导入防火墙规则修正（{props.firewallRules.length}）
              </span>
              <button
                type="button"
                onClick={() => setFwFormOpen((v) => !v)}
                className="flex items-center gap-0.5 rounded-lg bg-indigo-500/20 px-2 py-0.5 text-[10px] text-indigo-300 hover:bg-indigo-500/35 cursor-pointer"
              >
                <Plus className="h-3 w-3" />
                模拟导入
              </button>
            </div>
            {props.view1Model.stats.blockedByFwPairCount > 0 && (
              <div className="mt-1 text-[10px] text-teal-300">
                已双向阻断 {props.view1Model.stats.blockedByFwPairCount.toLocaleString()} 对潜在关联
              </div>
            )}

            {fwFormOpen && zones.length > 0 && (
              <div className="mt-2 space-y-2 border-t border-slate-700/50 pt-2 text-[10.5px]">
                <div className="grid grid-cols-2 gap-1.5">
                  <div>
                    <div className="mb-0.5 text-slate-400">源区域</div>
                    <select
                      value={fwSrcZone || zones[0].id}
                      onChange={(e) => setFwSrcZone(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-1.5 py-1 text-slate-100"
                    >
                      {zones.map((z) => (
                        <option key={z.id} value={z.id}>
                          {z.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <div className="mb-0.5 text-slate-400">目的区域</div>
                    <select
                      value={fwDstZone || zones[0].id}
                      onChange={(e) => setFwDstZone(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-1.5 py-1 text-slate-100"
                    >
                      {zones.map((z) => (
                        <option key={z.id} value={z.id}>
                          {z.name}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={fwBidir}
                    onChange={(e) => setFwBidir(e.target.checked)}
                    className="accent-indigo-500"
                  />
                  双向隔离（仅单向阻断时无向关联仍保留）
                </label>
                <button
                  type="button"
                  onClick={() => {
                    const sId = fwSrcZone || zones[0].id;
                    const dId = fwDstZone || zones[0].id;
                    const sZ = zones.find((z) => z.id === sId);
                    const dZ = zones.find((z) => z.id === dId);
                    if (!sZ || !dZ) return;
                    props.onAddFirewallRule({
                      name: `${sZ.name} ${fwBidir ? '↔' : '→'} ${dZ.name} DENY`,
                      srcScopeType: 'zone',
                      srcScopeId: sZ.id,
                      srcLabel: sZ.name,
                      dstScopeType: 'zone',
                      dstScopeId: dZ.id,
                      dstLabel: dZ.name,
                      action: 'DENY',
                      bidirectional: fwBidir,
                    });
                    setFwFormOpen(false);
                  }}
                  className="aegis-btn-primary w-full rounded-lg py-1.5 text-[11px] font-medium cursor-pointer"
                >
                  应用防火墙修正
                </button>
              </div>
            )}

            {props.firewallRules.length > 0 && (
              <div className="mt-2 space-y-1">
                {props.firewallRules.map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center justify-between rounded-lg bg-slate-950/60 px-2 py-1 text-[10.5px]"
                  >
                    <span className="truncate text-slate-200">{r.name}</span>
                    <button
                      type="button"
                      onClick={() => props.onRemoveFirewallRule(r.id)}
                      className="text-slate-500 hover:text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Save Snapshot */}
          <div className="flex gap-1.5">
            <input
              type="text"
              value={snapName}
              onChange={(e) => setSnapName(e.target.value)}
              placeholder="输入快照备注（可选）"
              className="min-w-0 flex-1 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2.5 py-1.5 text-[11px] text-slate-100 placeholder-slate-500 outline-none"
            />
            <button
              type="button"
              onClick={() => {
                props.onSaveView1Snapshot(snapName.trim() || `沙盘快照 ${props.firewallRules.length} 规则`);
                setSnapName('');
              }}
              className="flex shrink-0 items-center gap-1 rounded-xl bg-indigo-500/25 px-2.5 py-1.5 text-[11px] font-medium text-indigo-200 ring-1 ring-indigo-400/40 hover:bg-indigo-500/40 cursor-pointer"
            >
              <BookmarkPlus className="h-3.5 w-3.5" />
              存快照
            </button>
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* VIEW 2: 真实访问关系与暴露面规范治理 */}
      {/* ================================================================= */}
      {activeView === 'view2' && (
        <>
          {props.onToggleShowIdleIpsInView2 && (
            <div className="flex items-center justify-between gap-2 border-b border-slate-700/40 bg-slate-900/40 px-2.5 py-1.5 text-[10.5px]">
              <div className="flex items-center gap-1 text-slate-300 min-w-0">
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                <span className="truncate">
                  有访问{' '}
                  <span className="font-mono font-semibold text-white">
                    {props.view2ActiveIpCount ?? assets.length}
                  </span>
                  <span className="text-slate-500">/{assets.length}</span>
                </span>
                {!props.showIdleIpsInView2 && (props.view2IdleIpCount ?? 0) > 0 && (
                  <span className="shrink-0 text-[9.5px] text-slate-500">
                    · 隐 {props.view2IdleIpCount}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={props.onToggleShowIdleIpsInView2}
                title="切换是否在画布中显示没有任何真实访问关系的静默 IP"
                className={`flex shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-medium transition cursor-pointer ${
                  props.showIdleIpsInView2
                    ? 'border-indigo-400/60 bg-indigo-500/20 text-indigo-200'
                    : 'border-slate-700/70 bg-slate-950/60 text-slate-400 hover:border-slate-600 hover:text-slate-200'
                }`}
              >
                <Eye className="h-3 w-3" />
                {props.showIdleIpsInView2 ? '已显无访问 IP' : '显示无访问 IP'}
              </button>
            </div>
          )}
          {/* Structured Search Entry: 源 IP / 目的 IP / 目的端口 */}
          <div className="border-b border-slate-700/45 bg-slate-950/45 px-2.5 py-2 space-y-1.5">
            <div className="flex items-center justify-between text-[10px]">
              <span className="flex items-center gap-1 font-semibold text-slate-300">
                <Search className="h-3 w-3 text-indigo-300" />
                按源 IP / 目的 IP / 目的端口检索
              </span>
              {hasV2RelationQuery ? (
                <button
                  type="button"
                  onClick={props.onClearV2RelationQuery}
                  className="flex items-center gap-0.5 rounded bg-indigo-500/20 px-1.5 py-0.5 text-[9.5px] text-indigo-200 hover:bg-indigo-500/35 cursor-pointer"
                >
                  <X className="h-2.5 w-2.5" />
                  清空 ({props.view2MatchedRelations.length})
                </button>
              ) : (
                <span className="text-[9.5px] text-slate-500">点击 IP=查谁访问了它</span>
              )}
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              <div className="flex items-center gap-1 rounded-lg border border-slate-700/60 bg-slate-900/75 px-2 py-1 focus-within:border-indigo-400/60">
                <span className="shrink-0 text-[9.5px] text-slate-500">源</span>
                <input
                  type="text"
                  value={props.v2RelationQuery.srcIp}
                  onChange={(e) => {
                    props.onChangeV2RelationQuery({
                      ...props.v2RelationQuery,
                      srcIp: e.target.value,
                    });
                    setV2Tab('relations');
                  }}
                  placeholder="源 IP / 主机"
                  className="w-full min-w-0 bg-transparent font-mono text-[10.5px] text-slate-100 placeholder-slate-500 outline-none"
                />
              </div>
              <div className="flex items-center gap-1 rounded-lg border border-slate-700/60 bg-slate-900/75 px-2 py-1 focus-within:border-indigo-400/60">
                <span className="shrink-0 text-[9.5px] text-slate-500">目</span>
                <input
                  type="text"
                  value={props.v2RelationQuery.dstIp}
                  onChange={(e) => {
                    props.onChangeV2RelationQuery({
                      ...props.v2RelationQuery,
                      dstIp: e.target.value,
                    });
                    setV2Tab('relations');
                  }}
                  placeholder="目的 IP / 主机"
                  className="w-full min-w-0 bg-transparent font-mono text-[10.5px] text-slate-100 placeholder-slate-500 outline-none"
                />
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="flex flex-1 items-center gap-1 rounded-lg border border-slate-700/60 bg-slate-900/75 px-2 py-1 focus-within:border-teal-400/60">
                <span className="shrink-0 text-[9.5px] text-slate-500">端口</span>
                <input
                  type="text"
                  value={props.v2RelationQuery.dstPort}
                  onChange={(e) => {
                    props.onChangeV2RelationQuery({
                      ...props.v2RelationQuery,
                      dstPort: e.target.value,
                    });
                    setV2Tab('relations');
                  }}
                  placeholder="目的端口或服务（如 22 / 3306 / SSH）"
                  className="w-full min-w-0 bg-transparent font-mono text-[10.5px] text-slate-100 placeholder-slate-500 outline-none"
                />
              </div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-1 border-b border-slate-700/50 p-2 text-[10.5px]">
            <button
              type="button"
              onClick={() => setV2Tab('exposure')}
              className={`rounded-lg py-1.5 font-medium cursor-pointer ${
                v2Tab === 'exposure'
                  ? 'bg-amber-500/20 text-amber-200 ring-1 ring-amber-400/40'
                  : 'text-slate-400 hover:bg-slate-800/60'
              }`}
            >
              暴露面规范
            </button>
            <button
              type="button"
              onClick={() => setV2Tab('relations')}
              className={`rounded-lg py-1.5 font-medium cursor-pointer ${
                v2Tab === 'relations'
                  ? 'bg-indigo-500/25 text-white ring-1 ring-indigo-400/40'
                  : 'text-slate-400 hover:bg-slate-800/60'
              }`}
            >
              {hasV2RelationQuery
                ? `访问(${props.view2MatchedRelations.length}/${props.view2VisibleRelations.length})`
                : `访问(${props.view2VisibleRelations.length})`}
            </button>
            <button
              type="button"
              onClick={() => setV2Tab('intents')}
              className={`rounded-lg py-1.5 font-medium cursor-pointer ${
                v2Tab === 'intents'
                  ? 'bg-teal-500/20 text-teal-200 ring-1 ring-teal-400/40'
                  : 'text-slate-400 hover:bg-slate-800/60'
              }`}
            >
              待装({waitingIntents.length})
            </button>
          </div>

          <div className="aegis-scroll flex-1 space-y-2.5 overflow-y-auto p-3">
            {v2Tab === 'exposure' && (
              <>
                <div className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 space-y-2">
                  <div className="text-[11px] font-semibold text-slate-200">
                    内置暴露面规范（仅 2 类）
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      onClick={() => setRuleKind('ops_port')}
                      className={`flex items-center gap-1.5 rounded-xl border px-2 py-2 text-left text-[11px] cursor-pointer ${
                        ruleKind === 'ops_port'
                          ? 'border-amber-400/60 bg-amber-500/15 text-amber-100'
                          : 'border-slate-700/60 bg-slate-950/50 text-slate-400'
                      }`}
                    >
                      <Terminal className="h-3.5 w-3.5 shrink-0" />
                      <div>
                        <div className="font-medium">运维端口</div>
                        <div className="text-[9.5px] opacity-75">按源 IP 去重</div>
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => setRuleKind('db_port')}
                      className={`flex items-center gap-1.5 rounded-xl border px-2 py-2 text-left text-[11px] cursor-pointer ${
                        ruleKind === 'db_port'
                          ? 'border-amber-400/60 bg-amber-500/15 text-amber-100'
                          : 'border-slate-700/60 bg-slate-950/50 text-slate-400'
                      }`}
                    >
                      <Database className="h-3.5 w-3.5 shrink-0" />
                      <div>
                        <div className="font-medium">数据库端口</div>
                        <div className="text-[9.5px] opacity-75">按业务应用去重</div>
                      </div>
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-slate-300">
                      {ruleKind === 'ops_port' ? '源 IP 上限阈值' : '业务应用上限阈值'}
                    </span>
                    <input
                      type="number"
                      min={1}
                      max={99}
                      value={currentThreshold}
                      onChange={(e) => {
                        const val = Math.max(1, Number(e.target.value) || 1);
                        if (ruleKind === 'ops_port') setOpsThreshold(val);
                        else setDbThreshold(val);
                      }}
                      className="w-16 rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-center font-mono text-amber-300 outline-none"
                    />
                  </div>

                  <div className="flex gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        props.onRunExposureQuery(ruleKind, currentThreshold);
                        setExpandedAnomalyId(null);
                        setCheckedSources({});
                      }}
                      className="aegis-btn-primary flex flex-1 items-center justify-center gap-1 rounded-xl py-1.5 text-[11px] font-medium cursor-pointer"
                    >
                      <Play className="h-3.5 w-3.5" />
                      执行全局查询
                    </button>
                    {props.exposureQuery && (
                      <button
                        type="button"
                        onClick={props.onClearExposureQuery}
                        className="rounded-xl border border-slate-700 px-2.5 text-[11px] text-slate-300 hover:bg-slate-800 cursor-pointer"
                      >
                        清除
                      </button>
                    )}
                  </div>
                </div>

                {props.exposureQuery && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-semibold text-amber-300">
                        异常端口（{props.exposureQuery.anomalyPorts.length}）
                      </span>
                      <span className="text-[10px] text-slate-400">
                        需人工勾选拒绝源（不自动拒绝）
                      </span>
                    </div>

                    {props.exposureQuery.anomalyPorts.length === 0 ? (
                      <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/25 p-3 text-center text-[11px] text-emerald-300">
                        <CheckCircle2 className="mx-auto mb-1 h-4 w-4" />
                        当前阈值下未发现超标暴露端口
                      </div>
                    ) : (
                      props.exposureQuery.anomalyPorts.map((ap) => {
                        const isExp = expandedAnomalyId === ap.portId;
                        const selectedIps = ap.sourceIps.filter((ip) => checkedSources[`${ap.portId}:${ip}`]);
                        return (
                          <div
                            key={ap.portId}
                            className="rounded-xl border border-amber-400/35 bg-slate-900/65 p-2.5"
                          >
                            <button
                              type="button"
                              onClick={() => {
                                setExpandedAnomalyId(isExp ? null : ap.portId);
                                props.onDrillPort(ap.assetId, ap.portId);
                              }}
                              className="flex w-full items-center justify-between text-left cursor-pointer"
                            >
                              <div className="min-w-0">
                                <div className="font-mono text-[11.5px] font-semibold text-slate-100">
                                  {ap.ip}:{ap.port.port}
                                </div>
                                <div className="truncate text-[10px] text-slate-400">
                                  {ap.port.service} · {ap.zoneName}
                                </div>
                              </div>
                              <span className="shrink-0 rounded-md bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                                {ap.metricCount} / {ap.threshold}
                              </span>
                            </button>

                            {!ap.hasAgent && (
                              <div className="mt-1.5 flex items-center gap-1 rounded-lg bg-slate-800/80 px-2 py-1 text-[10px] text-amber-200">
                                <AlertTriangle className="h-3 w-3 shrink-0 text-amber-400" />
                                未安装 Agent，提交后将保存治理意图待复用
                              </div>
                            )}

                            {isExp && (
                              <div className="mt-2 space-y-1.5 border-t border-slate-700/50 pt-2">
                                <div className="text-[10px] text-slate-400">
                                  人工勾选需拒绝的访问源（已选 {selectedIps.length}）：
                                </div>
                                <div className="max-h-36 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                                  {ap.ruleKind === 'db_port'
                                    ? ap.appGroups.map((ag) => {
                                        const allChecked = ag.sourceIps.every(
                                          (ip) => checkedSources[`${ap.portId}:${ip}`]
                                        );
                                        return (
                                          <label
                                            key={ag.appName}
                                            className="flex items-start gap-1.5 rounded-lg bg-slate-950/60 px-2 py-1 text-[10.5px] cursor-pointer hover:bg-slate-800/70"
                                          >
                                            <input
                                              type="checkbox"
                                              checked={allChecked}
                                              onChange={(e) => {
                                                const next = { ...checkedSources };
                                                ag.sourceIps.forEach((ip) => {
                                                  next[`${ap.portId}:${ip}`] = e.target.checked;
                                                });
                                                setCheckedSources(next);
                                              }}
                                              className="mt-0.5 accent-amber-400"
                                            />
                                            <div className="min-w-0 flex-1">
                                              <div className="truncate text-slate-200 font-medium">
                                                {ag.appName}
                                              </div>
                                              <div className="truncate font-mono text-[9.5px] text-slate-400">
                                                {ag.sourceIps.join(', ')}
                                              </div>
                                            </div>
                                          </label>
                                        );
                                      })
                                    : ap.sourceIps.map((ip) => (
                                        <label
                                          key={ip}
                                          className="flex items-center justify-between rounded-lg bg-slate-950/60 px-2 py-1 text-[10.5px] cursor-pointer hover:bg-slate-800/70"
                                        >
                                          <span className="flex items-center gap-1.5 font-mono text-slate-200">
                                            <input
                                              type="checkbox"
                                              checked={Boolean(checkedSources[`${ap.portId}:${ip}`])}
                                              onChange={(e) =>
                                                setCheckedSources((prev) => ({
                                                  ...prev,
                                                  [`${ap.portId}:${ip}`]: e.target.checked,
                                                }))
                                              }
                                              className="accent-amber-400"
                                            />
                                            {ip}
                                          </span>
                                          <span className="text-[9.5px] text-slate-500">
                                            {assets.find((x) => x.ip === ip)?.hostname ?? '外部源'}
                                          </span>
                                        </label>
                                      ))}
                                </div>

                                <label className="flex items-center gap-1.5 text-[10px] text-slate-300 cursor-pointer">
                                  <input
                                    type="checkbox"
                                    checked={includeAllDraft}
                                    onChange={(e) => setIncludeAllDraft(e.target.checked)}
                                    className="accent-teal-400"
                                  />
                                  同时生成 ALL 兜底黑名单（下发后于图三显示护罩）
                                </label>

                                <button
                                  type="button"
                                  disabled={selectedIps.length === 0 && !includeAllDraft}
                                  onClick={() => {
                                    props.onHandoffExposureReject({
                                      anomaly: ap,
                                      rejectedSrcIps: selectedIps,
                                      includeAllBlacklist: includeAllDraft,
                                    });
                                    setCheckedSources({});
                                    setIncludeAllDraft(false);
                                  }}
                                  className="w-full rounded-lg bg-amber-500/25 py-1.5 text-[10.5px] font-medium text-amber-100 ring-1 ring-amber-400/50 hover:bg-amber-500/35 disabled:opacity-40 cursor-pointer"
                                >
                                  {ap.hasAgent
                                    ? '二次确认并直接下发'
                                    : '保存待装 Agent 治理意图'}
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                )}
              </>
            )}

            {v2Tab === 'relations' && (
              <>
                <div className="flex items-center justify-between gap-1">
                  {(['all', 'pending', 'allowed'] as const).map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setV2Filter(f)}
                      className={`flex-1 rounded-lg py-1 text-[10.5px] cursor-pointer ${
                        v2Filter === f
                          ? 'bg-slate-700/80 text-white'
                          : 'bg-slate-900/50 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {f === 'all' ? '全部可见' : f === 'pending' ? '待确认' : '已允许'}
                    </button>
                  ))}
                </div>

                {props.view2HiddenRelations.length > 0 && (
                  <button
                    type="button"
                    onClick={props.onOpenHistory}
                    className="flex w-full items-center justify-between rounded-xl border border-slate-700/60 bg-slate-900/45 px-2.5 py-1.5 text-[10.5px] text-slate-300 hover:border-indigo-400/50 cursor-pointer"
                  >
                    <span>已隐藏拒绝 / ALL 拦截关系</span>
                    <span className="font-mono text-indigo-300">
                      {props.view2HiddenRelations.length} 条 → 查看历史
                    </span>
                  </button>
                )}

                <div className="space-y-1.5">
                  {filteredV2Relations.length === 0 ? (
                    <div className="rounded-xl border border-slate-800/80 bg-slate-950/45 px-3 py-5 text-center text-[11px] text-slate-500">
                      {hasV2RelationQuery
                        ? '当前源 IP / 目的 IP / 目的端口条件下无匹配真实访问关系'
                        : '当前筛选下无可见访问关系'}
                    </div>
                  ) : (
                    filteredV2Relations.slice(0, 80).map((r) => {
                      const dec = props.relationDecisions[r.id] ?? r.initialDecision;
                      return (
                        <button
                          key={r.id}
                          type="button"
                          onClick={() => props.onSelectRelation(r.id)}
                          className="flex w-full items-center justify-between rounded-xl border border-slate-700/50 bg-slate-900/50 px-2.5 py-2 text-left hover:border-indigo-400/60 cursor-pointer"
                        >
                          <div className="min-w-0">
                            <div className="truncate font-mono text-[11px] text-slate-100">
                              {r.srcIp} → {r.dstIp}:<span className="text-teal-300">{r.dstPort}</span>
                            </div>
                            <div className="mt-0.5 flex items-center gap-1.5 text-[9.5px] text-slate-400">
                              <span>{r.service}</span>
                              <span>·</span>
                              <span>
                                {r.sources.map((s) => (s === 'bypass' ? '旁路' : 'Agent')).join('+')}
                              </span>
                              <span>·</span>
                              <span>{r.accessCount}次</span>
                            </div>
                          </div>
                          <span
                            className={`shrink-0 rounded-md px-1.5 py-0.5 text-[9.5px] font-medium ${
                              dec === 'allowed'
                                ? 'bg-emerald-500/20 text-emerald-300'
                                : 'bg-slate-700/70 text-slate-300'
                            }`}
                          >
                            {dec === 'allowed' ? '已允许' : '待确认'}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </>
            )}

            {v2Tab === 'intents' && (
              <div className="space-y-2">
                <div className="rounded-xl border border-teal-500/25 bg-teal-950/25 p-2.5 text-[10.5px] text-slate-300">
                  对未安装 Agent 的资产完成人工勾选后，治理结果会持久保留。后续安装 Agent 后可直接一键复用，无需重复查询和勾选。
                </div>
                {props.pendingIntents.length === 0 ? (
                  <div className="py-6 text-center text-[11px] text-slate-500">
                    暂无待装 Agent 治理意图
                  </div>
                ) : (
                  props.pendingIntents.map((intent) => (
                    <div
                      key={intent.id}
                      className="rounded-xl border border-slate-700/60 bg-slate-900/60 p-2.5 text-[11px]"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-slate-100">
                          {intent.dstIp}:{intent.dstPort}
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[9.5px] ${
                            intent.status === 'reused'
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-amber-500/20 text-amber-300'
                          }`}
                        >
                          {intent.status === 'reused' ? '已复用' : '等待 Agent'}
                        </span>
                      </div>
                      <div className="mt-1 text-[10px] text-slate-400">
                        已选拒绝源 {intent.rejectedSrcIps.length} 个
                        {intent.includeAllBlacklist ? ' + ALL 兜底黑名单' : ''}
                      </div>
                      {intent.status === 'waiting_agent' && (
                        <button
                          type="button"
                          onClick={() => props.onInstallAgentAndReuseIntent(intent.id)}
                          className="mt-2 flex w-full items-center justify-center gap-1 rounded-lg bg-teal-500/20 py-1.5 text-[10.5px] font-medium text-teal-200 ring-1 ring-teal-400/40 hover:bg-teal-500/35 cursor-pointer"
                        >
                          <UserCheck className="h-3.5 w-3.5" />
                          模拟安装 Agent 并直接确认下发
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </>
      )}

      {/* ================================================================= */}
      {/* VIEW 3: 实际策略可达视图 */}
      {/* ================================================================= */}
      {activeView === 'view3' && (
        <>
          <div className="space-y-2 border-b border-slate-700/50 p-2.5">
            {/* Real Default Access Rule */}
            <div className="flex items-center justify-between rounded-xl border border-slate-700/60 bg-slate-950/60 px-2.5 py-1.5 text-[11px]">
              <span className="text-slate-300">默认访问规则</span>
              <div className="flex rounded-lg bg-slate-900 p-0.5 text-[10px]">
                <button
                  type="button"
                  disabled={props.isReadOnlySnapshot}
                  onClick={() => props.onChangeDefaultAction('deny')}
                  className={`rounded-md px-2 py-0.5 cursor-pointer ${
                    props.defaultAction === 'deny'
                      ? 'bg-indigo-500/35 text-white'
                      : 'text-slate-400'
                  }`}
                >
                  默认拒绝
                </button>
                <button
                  type="button"
                  disabled={props.isReadOnlySnapshot}
                  onClick={() => props.onChangeDefaultAction('allow')}
                  className={`rounded-md px-2 py-0.5 cursor-pointer ${
                    props.defaultAction === 'allow'
                      ? 'bg-cyan-500/30 text-cyan-100'
                      : 'text-slate-400'
                  }`}
                >
                  默认允许
                </button>
              </div>
            </div>

            {/* Scope Toggle when drilled into an IP or Port */}
            {hasScopedTarget && activeIpAsset && (
              <div className="grid grid-cols-2 gap-1 rounded-xl bg-slate-950/70 p-1 text-[10px]">
                <button
                  type="button"
                  onClick={() => setV3ScopeMode('current')}
                  className={`truncate rounded-lg px-2 py-1 font-medium cursor-pointer ${
                    v3ScopeMode === 'current'
                      ? 'bg-teal-500/25 text-teal-100 ring-1 ring-teal-400/45'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {activePortObj
                    ? `:${activePortObj.port} 策略 (${currentScopePolicyCount})`
                    : `${activeIpAsset.ip} (${currentScopePolicyCount})`}
                </button>
                <button
                  type="button"
                  onClick={() => setV3ScopeMode('global')}
                  className={`rounded-lg px-2 py-1 font-medium cursor-pointer ${
                    v3ScopeMode === 'global'
                      ? 'bg-indigo-500/30 text-white ring-1 ring-indigo-400/45'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  全网策略 ({props.policies.length})
                </button>
              </div>
            )}

            <div className="flex items-center justify-between gap-1.5">
              <div className="flex items-center gap-1 text-[10px] text-slate-400">
                <Filter className="h-3 w-3" />
                <select
                  value={v3Filter}
                  onChange={(e) => setV3Filter(e.target.value as typeof v3Filter)}
                  className="rounded-lg border border-slate-700/60 bg-slate-950 px-1.5 py-1 text-[10.5px] text-slate-200 outline-none"
                >
                  <option value="all">
                    {hasScopedTarget && v3ScopeMode === 'current'
                      ? `当前全部 (${scopedV3Policies.length})`
                      : `全部策略 (${props.policies.length})`}
                  </option>
                  <option value="whitelist">白名单</option>
                  <option value="single_blacklist">单条黑名单</option>
                  <option value="all_blacklist">ALL 兜底黑名单</option>
                  <option value="drafts">草稿 / 失败</option>
                </select>
              </div>
              {!props.isReadOnlySnapshot && (
                <button
                  type="button"
                  onClick={props.onOpenCreatePolicy}
                  className="aegis-btn-primary flex items-center gap-1 rounded-lg px-2.5 py-1 text-[10.5px] font-medium cursor-pointer"
                >
                  <Plus className="h-3 w-3" />
                  新增策略
                </button>
              )}
            </div>
          </div>

          <div className="aegis-scroll flex-1 space-y-1.5 overflow-y-auto p-2.5">
            {filteredV3Policies.length === 0 ? (
              <div className="py-8 text-center text-[11px] text-slate-500">当前筛选下无策略</div>
            ) : (
              filteredV3Policies.map((pol) => {
                const kindMeta =
                  pol.kind === 'whitelist'
                    ? { label: '白名单', cls: 'bg-emerald-500/20 text-emerald-300' }
                    : pol.kind === 'all_blacklist'
                    ? { label: 'ALL 兜底', cls: 'bg-teal-500/20 text-teal-200' }
                    : { label: '单条黑名单', cls: 'bg-slate-700/80 text-slate-200' };
                const statusMeta =
                  pol.status === 'enforced'
                    ? null
                    : pol.status === 'draft_add'
                    ? { label: '草稿·新增', cls: 'text-cyan-300' }
                    : pol.status === 'draft_edit'
                    ? { label: '草稿·修改', cls: 'text-amber-300' }
                    : pol.status === 'draft_delete'
                    ? { label: '草稿·待删', cls: 'text-rose-300' }
                    : { label: '下发失败', cls: 'text-rose-400' };

                return (
                  <div
                    key={pol.id}
                    onClick={() => props.onFocusPolicyTarget(pol)}
                    className={`rounded-xl border p-2.5 text-[11px] transition-colors cursor-pointer hover:border-teal-400/50 ${
                      pol.status === 'draft_delete'
                        ? 'border-rose-500/40 bg-rose-950/20 opacity-75'
                        : pol.status === 'failed'
                        ? 'border-rose-500/50 bg-rose-950/30'
                        : pol.status !== 'enforced'
                        ? 'border-cyan-400/45 bg-cyan-950/20'
                        : 'border-slate-700/50 bg-slate-900/55'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <div className="flex items-center gap-1.5">
                        <span className={`rounded px-1.5 py-0.5 text-[9.5px] font-medium ${kindMeta.cls}`}>
                          {pol.kind === 'all_blacklist' && (
                            <Shield className="mr-0.5 inline h-2.5 w-2.5" />
                          )}
                          {kindMeta.label}
                        </span>
                        <span className="text-[9.5px] text-slate-500">
                          {pol.engine === 'microseg' ? '微隔离' : '防火墙'}
                        </span>
                      </div>
                      {statusMeta && (
                        <span className={`text-[9.5px] font-semibold ${statusMeta.cls}`}>
                          {statusMeta.label}
                        </span>
                      )}
                    </div>

                    <div className="mt-1.5 truncate font-mono text-[10.5px] text-slate-100">
                      {pol.srcLabel} → {pol.dstLabel}
                    </div>
                    {pol.note && (
                      <div className="mt-0.5 truncate text-[10px] text-slate-400">{pol.note}</div>
                    )}
                    {pol.failureReason && (
                      <div className="mt-1 rounded bg-rose-500/15 px-1.5 py-0.5 text-[9.5px] text-rose-300">
                        {pol.failureReason}
                      </div>
                    )}

                    {!props.isReadOnlySnapshot && pol.status !== 'draft_delete' && (
                      <div
                        className="mt-1.5 flex justify-end gap-1.5 border-t border-slate-800/80 pt-1.5 text-[10px]"
                        onClick={(ev) => ev.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => props.onOpenEditPolicy(pol)}
                          className="flex items-center gap-0.5 rounded px-1.5 py-0.5 text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer"
                        >
                          <Edit3 className="h-3 w-3" />
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => props.onRequestDeletePolicy(pol)}
                          className="flex items-center gap-0.5 rounded px-1.5 py-0.5 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300 cursor-pointer"
                        >
                          <Trash2 className="h-3 w-3" />
                          {pol.kind === 'all_blacklist' ? '删除 ALL' : '删除'}
                        </button>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>

          {/* Sticky Draft Simulation & Deploy Bar */}
          {!props.isReadOnlySnapshot && pendingDraftCount > 0 && (
            <div className="space-y-2 border-t border-cyan-500/35 bg-slate-950/90 p-2.5">
              <div className="flex items-center justify-between text-[10.5px]">
                <span className="font-semibold text-cyan-200">
                  待下发草稿：{pendingDraftCount} 项
                </span>
                <button
                  type="button"
                  onClick={props.onDiscardDrafts}
                  className="text-slate-400 hover:text-rose-300 cursor-pointer"
                >
                  放弃草稿
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5 text-[10px] text-slate-300">
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-emerald-300">
                  +{props.simulationDelta.addedReachableCount} 可达
                </span>
                <span className="rounded bg-slate-700/70 px-1.5 py-0.5 text-slate-200">
                  -{props.simulationDelta.removedReachableCount} 可达
                </span>
                {props.simulationDelta.addedShieldPortIds.length > 0 && (
                  <span className="rounded bg-teal-500/15 px-1.5 py-0.5 text-teal-300">
                    +{props.simulationDelta.addedShieldPortIds.length} 护罩
                  </span>
                )}
                {props.simulationDelta.removedShieldPortIds.length > 0 && (
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-300">
                    -{props.simulationDelta.removedShieldPortIds.length} 护罩
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={props.onToggleSimulateDrafts}
                  className={`flex items-center justify-center gap-1 rounded-xl border py-1.5 text-[11px] font-medium cursor-pointer ${
                    props.isSimulatingDrafts
                      ? 'border-cyan-400/70 bg-cyan-500/25 text-white'
                      : 'border-slate-600 bg-slate-900 text-slate-200 hover:border-cyan-400/50'
                  }`}
                >
                  <Eye className="h-3.5 w-3.5" />
                  {props.isSimulatingDrafts ? '预览中' : '模拟预览'}
                </button>
                <button
                  type="button"
                  onClick={props.onOpenDeployConfirm}
                  className="aegis-btn-primary flex items-center justify-center gap-1 rounded-xl py-1.5 text-[11px] font-medium cursor-pointer"
                >
                  <Send className="h-3.5 w-3.5" />
                  确认下发
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </aside>
  );
};
