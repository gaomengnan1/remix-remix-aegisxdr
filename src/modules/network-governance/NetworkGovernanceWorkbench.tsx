import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AgentStatus,
  AssetPort,
  DrillLevel,
  NetworkAsset,
} from './types/topology';
import {
  CameraGoal,
  DefaultAccessAction,
  DeleteAllImpactPreview,
  EnrichedRealRelation,
  ExposureAnomalyPort,
  ExposureQueryResult,
  ExposureRuleKind,
  FirewallImportRule,
  IndirectAccessHopEdge,
  IndirectAccessPath,
  IndirectDirectionFilter,
  IndirectLayoutStyle,
  IpTrafficDirectionFilter,
  PendingAgentGovernanceIntent,
  PolicyDeployItemResult,
  PolicyKind,
  RelationDecision,
  ThreeViewSelectedEntity,
  UnifiedPolicyRule,
  V2RelationSearchQuery,
  View1Snapshot,
  View2HistoryLog,
  View2VersionSnapshot,
  View3VersionSnapshot,
  ViewKey,
} from './types/threeView';
import {
  ScalePreset,
  SubnetCountPreset,
  ZoneCountPreset,
  generateScaleScenario,
} from './data/scaleGenerator';
import {
  buildEnrichedRealRelations,
  buildInitialUnifiedPolicies,
  buildRestoreDraftsFromSnapshot,
  buildView3Snapshot,
  computeDeleteAllImpactPreview,
  computeIndirectAccessPaths,
  computeView1Model,
  evaluateView3PolicyState,
  executePolicyDraftDeployment,
  nowDateTimeStr,
  partitionView2Relations,
  runExposureRuleQuery,
} from './engine/threeViewEngine';
import { AggregationMode } from './engine/clusterLayoutEngine';
import { ThreeViewCanvas3D } from './components/ThreeViewCanvas3D';
import { ThreeViewTopBar } from './components/ThreeViewTopBar';
import { ThreeViewLeftDrawer } from './components/ThreeViewLeftDrawer';
import { ThreeViewRightDrawer } from './components/ThreeViewRightDrawer';
import {
  DeleteAllWarningModal,
  DeployConfirmModal,
  HistoryDrawerModal,
  PolicyEditorModal,
} from './components/ThreeViewModals';
import { CosmicGuideAssistant } from './components/CosmicGuideAssistant';

const OPERATOR_NAME = '安全治理员';

export interface NetworkGovernanceWorkbenchProps {
  /** 返回主平台控制台 */
  onExit?: () => void;
}

export function NetworkGovernanceWorkbench({ onExit }: NetworkGovernanceWorkbenchProps) {
  // Active view (strictly 3 views per PRD V1.0)
  const [activeView, setActiveView] = useState<ViewKey>('view1');
  const [leftOpen, setLeftOpen] = useState(true);
  const [aggregationMode, setAggregationMode] = useState<AggregationMode>('auto');
  const [guideReplayNonce, setGuideReplayNonce] = useState(0);

  // Scale, Zone & Subnet presets (14 / 500 / 1000 / 2000 / 3000 IP; 1 / 2 / 4 / 6 / 8 zones; auto / 1..8 / mixed subnets)
  const [scalePreset, setScalePreset] = useState<ScalePreset>(14);
  const [zoneCountPreset, setZoneCountPreset] = useState<ZoneCountPreset>(4);
  const [subnetCountPreset, setSubnetCountPreset] = useState<SubnetCountPreset>('auto');

  const scenario = useMemo(
    () => generateScaleScenario(scalePreset, zoneCountPreset, subnetCountPreset),
    [scalePreset, zoneCountPreset, subnetCountPreset]
  );

  // Live mutable Agent status overrides (lets user test PRD 7.6 honest execution failure & intent reuse)
  const [agentOverrides, setAgentOverrides] = useState<Record<string, AgentStatus>>({});
  const assets: NetworkAsset[] = useMemo(() => {
    if (Object.keys(agentOverrides).length === 0) return scenario.assets;
    return scenario.assets.map((a) => {
      const ov = agentOverrides[a.id];
      if (!ov) return a;
      return {
        ...a,
        agent: {
          ...a.agent,
          status: ov,
          capabilities: {
            inboundDeny: ov === 'online_capable',
            outboundDeny: ov === 'online_capable',
          },
          statusDetail:
            ov === 'online_capable'
              ? 'Agent 在线且具备策略执行能力'
              : ov === 'offline'
              ? 'Agent 心跳离线'
              : ov === 'abnormal'
              ? 'Agent 策略引擎异常'
              : '未安装主机 Agent',
        },
      };
    });
  }, [scenario.assets, agentOverrides]);

  const assetByIp = useMemo(() => new Map(assets.map((a) => [a.ip, a])), [assets]);

  // Shared 4-level drill state: 区域 → 网段 → IP → 端口
  const [drillLevel, setDrillLevel] = useState<DrillLevel>('global');
  const [activeZoneId, setActiveZoneId] = useState<string | null>(null);
  const [activeSubnetId, setActiveSubnetId] = useState<string | null>(null);
  const [activeIpId, setActiveIpId] = useState<string | null>(null);
  const [activePortId, setActivePortId] = useState<string | null>(null);
  const [selectedEntity, setSelectedEntity] = useState<ThreeViewSelectedEntity>(null);
  const [cameraGoal, setCameraGoal] = useState<CameraGoal | null>(null);
  // Plan B (View 2): hide IPs with zero active real access relations by default
  const [showIdleIpsInView2, setShowIdleIpsInView2] = useState(false);
  // L4 IP Spotlight traffic direction filter ('inbound' | 'outbound' | 'both' | 'indirect')
  const [ipTrafficFilter, setIpTrafficFilter] = useState<IpTrafficDirectionFilter>('inbound');
  const [indirectDirectionFilter, setIndirectDirectionFilter] =
    useState<IndirectDirectionFilter>('all');
  const [indirectLayoutStyle, setIndirectLayoutStyle] =
    useState<IndirectLayoutStyle>('radial_clean');
  const [selectedIndirectPathId, setSelectedIndirectPathId] = useState<string | null>(null);

  const moveCamera = useCallback(
    (position: [number, number, number], target: [number, number, number]) => {
      setCameraGoal({ position, target, nonce: Date.now() + Math.random() });
    },
    []
  );

  // Toast feedback
  const [toast, setToast] = useState<string | null>(null);
  const showToast = useCallback((msg: string) => {
    setToast(msg);
  }, []);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(t);
  }, [toast]);

  // =========================================================================
  // VIEW 1 STATE: 全网可达视图
  // =========================================================================
  const [view1FocusAssetId, setView1FocusAssetId] = useState<string | null>(null);
  const [firewallRules, setFirewallRules] = useState<FirewallImportRule[]>([]);
  const [view1Snapshots, setView1Snapshots] = useState<View1Snapshot[]>([]);

  // =========================================================================
  // VIEW 2 STATE: 真实访问关系与暴露面规范治理视图
  // =========================================================================
  const enrichedRelations = useMemo(
    () => buildEnrichedRealRelations(scenario.realRelations, scenario.assets),
    [scenario.realRelations, scenario.assets]
  );
  const [relationDecisions, setRelationDecisions] = useState<Record<string, RelationDecision>>({});
  const [exposureQueryParams, setExposureQueryParams] = useState<{
    kind: ExposureRuleKind;
    threshold: number;
  } | null>(null);
  const [v2RelationQuery, setV2RelationQuery] = useState<V2RelationSearchQuery>({
    srcIp: '',
    dstIp: '',
    dstPort: '',
  });
  const [pendingIntents, setPendingIntents] = useState<PendingAgentGovernanceIntent[]>([]);
  const [view2Logs, setView2Logs] = useState<View2HistoryLog[]>([]);
  const [view2Snapshots, setView2Snapshots] = useState<View2VersionSnapshot[]>([]);

  // =========================================================================
  // VIEW 3 STATE: 实际策略可达视图
  // =========================================================================
  const [defaultAction, setDefaultAction] = useState<DefaultAccessAction>('deny');
  const [policies, setPolicies] = useState<UnifiedPolicyRule[]>([]);
  const [isSimulatingDrafts, setIsSimulatingDrafts] = useState(false);
  const [view3Snapshots, setView3Snapshots] = useState<View3VersionSnapshot[]>([]);
  const [previewSnapshot, setPreviewSnapshot] = useState<View3VersionSnapshot | null>(null);

  // Modals & Port context menu
  const [historyOpen, setHistoryOpen] = useState(false);
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<UnifiedPolicyRule | null>(null);
  const [presetPolicyTarget, setPresetPolicyTarget] = useState<{
    asset: NetworkAsset;
    port: AssetPort;
    kind: PolicyKind;
  } | null>(null);
  const [deleteAllImpact, setDeleteAllImpact] = useState<DeleteAllImpactPreview | null>(null);
  const [deployModalOpen, setDeployModalOpen] = useState(false);
  const [directDeployBatch, setDirectDeployBatch] = useState<UnifiedPolicyRule[] | null>(null);
  const [deployResults, setDeployResults] = useState<PolicyDeployItemResult[] | null>(null);
  const [portMenu, setPortMenu] = useState<{
    x: number;
    y: number;
    asset: NetworkAsset;
    port: AssetPort;
  } | null>(null);

  const getSubnetCameraGoal = useCallback(
    (
      subnet: { center: [number, number, number] },
      subCount: number
    ): { pos: [number, number, number]; target: [number, number, number] } => {
      if (subCount > 10) {
        const dist = Math.min(135, Math.max(34, 24 + Math.sqrt(subCount) * 2.15));
        return {
          pos: [subnet.center[0], subnet.center[1] + dist * 0.78, subnet.center[2] + dist * 0.96],
          target: subnet.center,
        };
      }
      const dist = 20;
      return {
        pos: [subnet.center[0], subnet.center[1] + dist * 0.68, subnet.center[2] + dist * 0.96],
        target: subnet.center,
      };
    },
    []
  );

  // Re-initialize baseline states cleanly whenever scale/zone/subnet scenario switches
  useEffect(() => {
    const isSingleZoneSingleSub =
      scenario.zones.length === 1 && scenario.subnets.length === 1;
    setAgentOverrides({});
    setDrillLevel(isSingleZoneSingleSub ? 'subnet' : 'global');
    setActiveZoneId(scenario.zones.length === 1 ? scenario.zones[0].id : null);
    setActiveSubnetId(isSingleZoneSingleSub ? scenario.subnets[0].id : null);
    setActiveIpId(null);
    setActivePortId(null);
    setSelectedEntity(null);
    setIpTrafficFilter('inbound');
    setIndirectDirectionFilter('all');
    setSelectedIndirectPathId(null);
    setFirewallRules([]);

    const initV1 = computeView1Model(scenario.assets, [], null);
    const topCrit = [...initV1.critAssets].sort(
      (a, b) =>
        b.vulnerabilities.filter((v) => v.severity === 'critical').length -
        a.vulnerabilities.filter((v) => v.severity === 'critical').length
    )[0];
    setView1FocusAssetId(topCrit?.id ?? null);
    setView1Snapshots([
      {
        id: `v1-base-${Date.now()}`,
        version: 'SIM-v1.0',
        name: '初始无策略基线',
        createdAt: nowDateTimeStr(),
        operator: OPERATOR_NAME,
        note: '全网默认潜在可达理论基线',
        firewallRules: [],
        stats: initV1.stats,
      },
    ]);

    const decs: Record<string, RelationDecision> = {};
    enrichedRelations.forEach((r) => {
      decs[r.id] = r.initialDecision;
    });
    setRelationDecisions(decs);
    setExposureQueryParams(null);
    setV2RelationQuery({ srcIp: '', dstIp: '', dstPort: '' });
    setPendingIntents([]);
    setView2Logs([
      {
        id: `log-init-${Date.now()}`,
        timestamp: nowDateTimeStr(),
        operator: '系统初始化',
        actionType: 'exposure_query',
        summary: `已完成旁路流量与 Agent 上报去重聚合（${enrichedRelations.length} 条）`,
      },
    ]);

    const initPols = buildInitialUnifiedPolicies(
      scenario.initialPolicies,
      scenario.assets,
      enrichedRelations
    );
    setPolicies(initPols);
    setIsSimulatingDrafts(false);
    setPreviewSnapshot(null);
    setView3Snapshots([
      buildView3Snapshot(0, initPols, 'deny', OPERATOR_NAME, '初始生效策略基线', [
        '初始化微隔离白名单、单条黑名单、ALL 兜底黑名单及纯防火墙策略',
      ]),
    ]);

    const initAssetByIp = new Map(scenario.assets.map((a) => [a.ip, a]));
    const initPart = partitionView2Relations(enrichedRelations, decs, initPols, initAssetByIp);
    const initHiddenReasons: Record<string, 'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending'> = {};
    initPart.hidden.forEach((h) => {
      initHiddenReasons[h.relation.id] = h.reason;
    });
    setView2Snapshots([
      {
        id: `v2-snap-base-${Date.now()}`,
        version: 'REL-v1.0',
        createdAt: nowDateTimeStr(),
        operator: '系统初始化',
        summary: '初始真实访问基线',
        visibleRelationIds: initPart.visible.map((r) => r.id),
        decisions: { ...decs },
        hiddenReasons: initHiddenReasons,
      },
    ]);

    const zoneCount = scenario.zones.length;
    const isSingleSubOnly = zoneCount <= 1 && scenario.subnets.length <= 1;
    if (isSingleSubOnly && scenario.subnets[0]) {
      const subCam = getSubnetCameraGoal(scenario.subnets[0], scenario.assets.length);
      moveCamera(subCam.pos, subCam.target);
    } else if (!isSingleSubOnly) {
      const cnt = zoneCount > 1 ? zoneCount : scenario.subnets.length;
      const baseR = cnt <= 2 ? 12 : cnt <= 4 ? 17.5 : cnt <= 6 ? 21.5 : 25.0;
      const span = baseR + 6.5;
      moveCamera(
        [0, Math.max(20, span * 0.92), Math.max(32, span * 1.48)],
        [0, 0, 0]
      );
    } else {
      moveCamera(scenario.defaultCamera, scenario.defaultTarget);
    }
  }, [scenario, enrichedRelations, moveCamera, getSubnetCameraGoal]);

  // Auto-collapse left drawer when drilling into a specific IP or Port; restore if auto-collapsed upon stepping back up
  const prevDrillLevelRef = useRef<DrillLevel>(drillLevel);
  const autoCollapsedLeftRef = useRef(false);
  useEffect(() => {
    const prev = prevDrillLevelRef.current;
    prevDrillLevelRef.current = drillLevel;
    const enteringIp =
      (drillLevel === 'ip' || drillLevel === 'port') &&
      prev !== 'ip' &&
      prev !== 'port';
    const leavingIp =
      drillLevel !== 'ip' &&
      drillLevel !== 'port' &&
      (prev === 'ip' || prev === 'port');

    if (enteringIp) {
      setLeftOpen((wasOpen) => {
        if (wasOpen) autoCollapsedLeftRef.current = true;
        return false;
      });
    } else if (leavingIp && autoCollapsedLeftRef.current) {
      autoCollapsedLeftRef.current = false;
      setLeftOpen(true);
    }
  }, [drillLevel]);

  // Esc key closes menus/selection
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setPortMenu(null);
        setSelectedEntity(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  // =========================================================================
  // COMPUTED MODELS FOR ALL 3 VIEWS
  // =========================================================================
  const view1Model = useMemo(
    () => computeView1Model(assets, firewallRules, view1FocusAssetId),
    [assets, firewallRules, view1FocusAssetId]
  );

  const effectivePoliciesForView = previewSnapshot ? previewSnapshot.policies : policies;
  const effectiveDefaultAction = previewSnapshot ? previewSnapshot.defaultAction : defaultAction;

  const { visible: view2VisibleRelations, hidden: view2HiddenRelations } = useMemo(
    () => partitionView2Relations(enrichedRelations, relationDecisions, policies, assetByIp),
    [enrichedRelations, relationDecisions, policies, assetByIp]
  );

  const hasV2RelationQuery = Boolean(
    v2RelationQuery.srcIp.trim() ||
      v2RelationQuery.dstIp.trim() ||
      v2RelationQuery.dstPort.trim()
  );

  const v2QueryMatchedRelations = useMemo(() => {
    const sq = v2RelationQuery.srcIp.trim().toLowerCase();
    const dq = v2RelationQuery.dstIp.trim().toLowerCase();
    const pq = v2RelationQuery.dstPort.trim().toLowerCase();
    if (!sq && !dq && !pq) return view2VisibleRelations;
    return view2VisibleRelations.filter((r) => {
      if (
        sq &&
        !r.srcIp.toLowerCase().includes(sq) &&
        !r.srcHostname.toLowerCase().includes(sq)
      ) {
        return false;
      }
      if (
        dq &&
        !r.dstIp.toLowerCase().includes(dq) &&
        !r.dstHostname.toLowerCase().includes(dq)
      ) {
        return false;
      }
      if (
        pq &&
        !String(r.dstPort).includes(pq) &&
        !r.service.toLowerCase().includes(pq) &&
        !`${r.protocol}/${r.dstPort}`.toLowerCase().includes(pq)
      ) {
        return false;
      }
      return true;
    });
  }, [view2VisibleRelations, v2RelationQuery]);

  // Active IPs in View 2: at least 1 non-denied inbound or outbound real access relation
  const view2ActiveIpSet = useMemo(() => {
    const set = new Set<string>();
    for (const r of view2VisibleRelations) {
      const dec = relationDecisions[r.id] ?? r.initialDecision;
      if (dec === 'denied') continue;
      set.add(r.srcIp);
      set.add(r.dstIp);
    }
    return set;
  }, [view2VisibleRelations, relationDecisions]);

  const view2ActiveIpCount = useMemo(
    () => assets.reduce((acc, a) => acc + (view2ActiveIpSet.has(a.ip) ? 1 : 0), 0),
    [assets, view2ActiveIpSet]
  );
  const view2IdleIpCount = Math.max(0, assets.length - view2ActiveIpCount);

  // Canvas entities: in View 2 with showIdleIpsInView2 === false, hide idle IPs & empty subnets/zones
  // while keeping any explicitly searched/focused IP or currently drilled subnet/zone visible.
  const { canvasZones, canvasSubnets, canvasAssets } = useMemo(() => {
    if (activeView !== 'view2' || showIdleIpsInView2) {
      return {
        canvasZones: scenario.zones,
        canvasSubnets: scenario.subnets,
        canvasAssets: assets,
      };
    }
    const pinnedIpId =
      activeIpId ??
      (selectedEntity?.type === 'ip'
        ? selectedEntity.id
        : selectedEntity?.type === 'port'
        ? selectedEntity.assetId
        : null);
    const keptAssets = assets.filter(
      (a) => view2ActiveIpSet.has(a.ip) || (pinnedIpId !== null && a.id === pinnedIpId)
    );
    const keptSubnetIds = new Set(keptAssets.map((a) => a.subnetId));
    if (activeSubnetId) keptSubnetIds.add(activeSubnetId);
    const keptSubnets = scenario.subnets.filter((s) => keptSubnetIds.has(s.id));
    const keptZoneIds = new Set(keptSubnets.map((s) => s.zoneId));
    if (activeZoneId) keptZoneIds.add(activeZoneId);
    const keptZones = scenario.zones.filter((z) => keptZoneIds.has(z.id));
    return {
      canvasZones: keptZones,
      canvasSubnets: keptSubnets,
      canvasAssets: keptAssets,
    };
  }, [
    activeView,
    showIdleIpsInView2,
    scenario.zones,
    scenario.subnets,
    assets,
    view2ActiveIpSet,
    activeIpId,
    activeSubnetId,
    activeZoneId,
    selectedEntity,
  ]);

  // Live-recompute exposure query so deploying rejections / ALL blacklists updates counts immediately
  const exposureQuery: ExposureQueryResult | null = useMemo(() => {
    if (!exposureQueryParams) return null;
    return runExposureRuleQuery(
      exposureQueryParams.kind,
      exposureQueryParams.threshold,
      view2VisibleRelations,
      assets,
      scenario.zones,
      scenario.subnets
    );
  }, [exposureQueryParams, view2VisibleRelations, assets, scenario.zones, scenario.subnets]);

  const view3Eval = useMemo(
    () =>
      evaluateView3PolicyState(
        effectivePoliciesForView,
        assets,
        enrichedRelations,
        effectiveDefaultAction,
        activeIpId ?? (selectedEntity?.type === 'ip' ? selectedEntity.id : null),
        !previewSnapshot && isSimulatingDrafts
      ),
    [
      effectivePoliciesForView,
      assets,
      enrichedRelations,
      effectiveDefaultAction,
      activeIpId,
      selectedEntity,
      previewSnapshot,
      isSimulatingDrafts,
    ]
  );

  const pendingDraftCount =
    view3Eval.delta.draftAddCount +
    view3Eval.delta.draftEditCount +
    view3Eval.delta.draftDeleteCount;

  // Focused IP indirect access paths (2~3 hop transitive chains) + direction counts
  const focusedIpAssetForTraffic = useMemo(() => {
    const id =
      activeIpId ??
      (selectedEntity?.type === 'ip'
        ? selectedEntity.id
        : selectedEntity?.type === 'port'
        ? selectedEntity.assetId
        : null);
    return id ? assets.find((a) => a.id === id) ?? null : null;
  }, [activeIpId, selectedEntity, assets]);

  const focusedIpIndirectPaths: IndirectAccessPath[] = useMemo(() => {
    if (!focusedIpAssetForTraffic) return [];
    if (activeView === 'view2') {
      const edges: IndirectAccessHopEdge[] = view2VisibleRelations
        .filter((r) => (relationDecisions[r.id] ?? r.initialDecision) !== 'denied')
        .map((r) => ({
          id: r.id,
          srcIp: r.srcIp,
          dstIp: r.dstIp,
          dstPortId: r.dstPortId,
          dstPort: r.dstPort,
          protocol: r.protocol,
          service: r.service,
          decision: relationDecisions[r.id] ?? r.initialDecision,
        }));
      return computeIndirectAccessPaths(focusedIpAssetForTraffic.ip, edges, 3, 18);
    }
    if (activeView === 'view3') {
      const edges: IndirectAccessHopEdge[] = view3Eval.edges.map((e) => ({
        id: e.id,
        srcIp: e.srcIp,
        dstIp: e.dstIp,
        dstPortId: e.dstPortId,
        dstPort: e.dstPort,
        protocol: e.protocol,
      }));
      return computeIndirectAccessPaths(focusedIpAssetForTraffic.ip, edges, 3, 18);
    }
    return [];
  }, [
    focusedIpAssetForTraffic,
    activeView,
    view2VisibleRelations,
    relationDecisions,
    view3Eval.edges,
  ]);

  const focusedIpTrafficCounts = useMemo(() => {
    if (!focusedIpAssetForTraffic) return { inbound: 0, outbound: 0, indirect: 0 };
    const ip = focusedIpAssetForTraffic.ip;
    if (activeView === 'view2') {
      let inbound = 0;
      let outbound = 0;
      for (const r of view2VisibleRelations) {
        if ((relationDecisions[r.id] ?? r.initialDecision) === 'denied') continue;
        if (r.dstIp === ip) inbound++;
        if (r.srcIp === ip) outbound++;
      }
      return { inbound, outbound, indirect: focusedIpIndirectPaths.length };
    }
    if (activeView === 'view3') {
      let inbound = 0;
      let outbound = 0;
      for (const e of view3Eval.edges) {
        if (e.dstIp === ip) inbound++;
        if (e.srcIp === ip) outbound++;
      }
      return { inbound, outbound, indirect: focusedIpIndirectPaths.length };
    }
    return { inbound: 0, outbound: 0, indirect: 0 };
  }, [
    focusedIpAssetForTraffic,
    activeView,
    view2VisibleRelations,
    relationDecisions,
    view3Eval.edges,
    focusedIpIndirectPaths.length,
  ]);

  // =========================================================================
  // 4-LEVEL DRILL NAVIGATION
  // =========================================================================
  const getClusterOverviewCamera = useCallback(
    (
      level: 'global' | 'zone',
      zoneId: string | null,
      modeOverride?: AggregationMode
    ): { pos: [number, number, number]; target: [number, number, number] } | null => {
      const m = modeOverride ?? aggregationMode;
      if (m !== 'auto') return null;
      if (level === 'global' && canvasZones.length > 1) {
        const cnt = canvasZones.length;
        const baseR = cnt <= 2 ? 12 : cnt <= 4 ? 17.5 : cnt <= 6 ? 21.5 : 25.0;
        const span = baseR + 6.5;
        return {
          pos: [0, Math.max(20, span * 0.92), Math.max(32, span * 1.48)],
          target: [0, 0, 0],
        };
      }
      const targetZoneId = zoneId ?? canvasZones[0]?.id ?? null;
      if (!targetZoneId) return null;
      const zSubs = canvasSubnets.filter((s) => s.zoneId === targetZoneId);
      if (zSubs.length <= 1) return null; // single-subnet zone auto-penetrates to real IPs
      const cnt = zSubs.length;
      const baseR = cnt <= 2 ? 12 : cnt <= 4 ? 17.5 : cnt <= 6 ? 21.5 : 25.0;
      const hasExternalZones = canvasZones.length > 1;
      const span = hasExternalZones ? baseR + 17.5 : baseR + 6.5;
      return {
        pos: [0, Math.max(22, span * 0.9), Math.max(34, span * 1.42)],
        target: [0, 0, 0],
      };
    },
    [aggregationMode, canvasZones, canvasSubnets]
  );

  const handleResetGlobal = useCallback(() => {
    const effZones = canvasZones.length > 0 ? canvasZones : scenario.zones;
    const effSubnets = canvasSubnets.length > 0 ? canvasSubnets : scenario.subnets;
    if (effZones.length === 1) {
      const soleZone = effZones[0];
      const zSubs = effSubnets.filter((s) => s.zoneId === soleZone.id);
      if (zSubs.length === 1) {
        const soleSub = zSubs[0];
        setDrillLevel('subnet');
        setActiveZoneId(soleZone.id);
        setActiveSubnetId(soleSub.id);
        setActiveIpId(null);
        setActivePortId(null);
        setSelectedEntity(null);
        const subCount = canvasAssets.filter((a) => a.subnetId === soleSub.id).length;
        const subCam = getSubnetCameraGoal(soleSub, subCount);
        moveCamera(subCam.pos, subCam.target);
        return;
      }
    }
    setDrillLevel('global');
    const singleZId = effZones.length === 1 ? effZones[0].id : null;
    setActiveZoneId(singleZId);
    setActiveSubnetId(null);
    setActiveIpId(null);
    setActivePortId(null);
    setSelectedEntity(null);
    const clCam = getClusterOverviewCamera('global', singleZId);
    if (clCam) moveCamera(clCam.pos, clCam.target);
    else moveCamera(scenario.defaultCamera, scenario.defaultTarget);
  }, [
    canvasZones,
    canvasSubnets,
    canvasAssets,
    scenario,
    getClusterOverviewCamera,
    getSubnetCameraGoal,
    moveCamera,
  ]);

  const handleDrillSubnet = useCallback(
    (subnetId: string) => {
      const s = scenario.subnets.find((x) => x.id === subnetId);
      if (!s) return;
      setDrillLevel('subnet');
      setActiveZoneId(s.zoneId);
      setActiveSubnetId(s.id);
      setActiveIpId(null);
      setActivePortId(null);
      setSelectedEntity({ type: 'subnet', id: s.id });
      const subCount = canvasAssets.filter((a) => a.subnetId === s.id).length;
      const subCam = getSubnetCameraGoal(s, subCount);
      moveCamera(subCam.pos, subCam.target);
    },
    [scenario.subnets, canvasAssets, getSubnetCameraGoal, moveCamera]
  );

  const handleDrillZone = useCallback(
    (zoneId: string) => {
      const z = scenario.zones.find((x) => x.id === zoneId);
      if (!z) return;
      // Single-subnet zone: auto-expand directly into that subnet's IP view (skip redundant L2 shell)
      const zCanvasSubs = canvasSubnets.filter((s) => s.zoneId === z.id);
      const zSubs =
        zCanvasSubs.length > 0
          ? zCanvasSubs
          : scenario.subnets.filter((s) => s.zoneId === z.id);
      if (zSubs.length === 1) {
        handleDrillSubnet(zSubs[0].id);
        return;
      }
      setDrillLevel('zone');
      setActiveZoneId(z.id);
      setActiveSubnetId(null);
      setActiveIpId(null);
      setActivePortId(null);
      setSelectedEntity({ type: 'zone', id: z.id });
      const clCam = getClusterOverviewCamera('zone', z.id);
      if (clCam) {
        moveCamera(clCam.pos, clCam.target);
      } else {
        const dist = assets.length > 60 ? 34 : 20;
        moveCamera(
          [z.center[0], z.center[1] + dist * 0.65, z.center[2] + dist],
          z.center
        );
      }
    },
    [
      scenario.zones,
      scenario.subnets,
      canvasSubnets,
      assets.length,
      handleDrillSubnet,
      getClusterOverviewCamera,
      moveCamera,
    ]
  );

  // Reactive auto-expand: if view filtering (e.g. View 2 hiding idle IPs) leaves the currently
  // open zone (or a single-zone global view) with only 1 visible subnet, expand directly to its IPs.
  useEffect(() => {
    if (drillLevel === 'zone' && activeZoneId) {
      const zSubs = canvasSubnets.filter((s) => s.zoneId === activeZoneId);
      if (zSubs.length === 1) {
        const soleSub = zSubs[0];
        setDrillLevel('subnet');
        setActiveSubnetId(soleSub.id);
        const subCount = canvasAssets.filter((a) => a.subnetId === soleSub.id).length;
        const subCam = getSubnetCameraGoal(soleSub, subCount);
        moveCamera(subCam.pos, subCam.target);
      }
    } else if (drillLevel === 'global' && canvasZones.length === 1) {
      const soleZone = canvasZones[0];
      const zSubs = canvasSubnets.filter((s) => s.zoneId === soleZone.id);
      if (zSubs.length === 1) {
        const soleSub = zSubs[0];
        setDrillLevel('subnet');
        setActiveZoneId(soleZone.id);
        setActiveSubnetId(soleSub.id);
        const subCount = canvasAssets.filter((a) => a.subnetId === soleSub.id).length;
        const subCam = getSubnetCameraGoal(soleSub, subCount);
        moveCamera(subCam.pos, subCam.target);
      }
    }
  }, [
    drillLevel,
    activeZoneId,
    canvasZones,
    canvasSubnets,
    canvasAssets,
    getSubnetCameraGoal,
    moveCamera,
  ]);

  const handleChangeAggregationMode = useCallback(
    (nextMode: AggregationMode) => {
      setAggregationMode(nextMode);
      if (drillLevel === 'global') {
        const clCam = getClusterOverviewCamera(
          'global',
          scenario.zones.length === 1 ? scenario.zones[0].id : null,
          nextMode
        );
        if (clCam) moveCamera(clCam.pos, clCam.target);
        else moveCamera(scenario.defaultCamera, scenario.defaultTarget);
      } else if (drillLevel === 'zone' && activeZoneId) {
        const clCam = getClusterOverviewCamera('zone', activeZoneId, nextMode);
        if (clCam) {
          moveCamera(clCam.pos, clCam.target);
        } else {
          const z = scenario.zones.find((x) => x.id === activeZoneId);
          if (z) {
            const dist = assets.length > 60 ? 34 : 20;
            moveCamera(
              [z.center[0], z.center[1] + dist * 0.65, z.center[2] + dist],
              z.center
            );
          }
        }
      }
    },
    [drillLevel, activeZoneId, scenario, assets.length, getClusterOverviewCamera, moveCamera]
  );

  const computeSpotlightCamera = useCallback(
    (
      dst: NetworkAsset,
      peers: NetworkAsset[],
      minDist: number
    ): { pos: [number, number, number]; target: [number, number, number] } => {
      const [cx, cy, cz] = dst.position;
      const peerCount = peers.length;
      if (peerCount === 0) {
        return {
          pos: [cx + minDist * 0.16, cy + minDist * 0.72, cz + minDist * 0.68],
          target: [cx, cy, cz],
        };
      }
      // Match compact ego-graph peer orbit radius used in ThreeViewCanvas3D,
      // with steeper pitch & slight +Z target offset so +Z (bottom) peers stay clear of bottom bars.
      const rOuter =
        peerCount === 1
          ? 10.2
          : peerCount <= 12
          ? Math.max(12.2, Math.min(18.2, 10.6 + peerCount * 0.68))
          : 20.6;
      const dist = Math.max(minDist, rOuter * (peerCount === 1 ? 2.65 : 3.12));
      const zShift = rOuter * 0.14;

      return {
        pos: [cx, cy + dist * 0.76, cz + zShift + dist * 0.65],
        target: [cx, cy, cz + zShift],
      };
    },
    []
  );

  const getPeersForIpFilter = useCallback(
    (a: NetworkAsset, filter: IpTrafficDirectionFilter): NetworkAsset[] => {
      const peerMap = new Map<string, NetworkAsset>();
      if (activeView === 'view2') {
        if (filter === 'indirect') {
          const edges: IndirectAccessHopEdge[] = view2VisibleRelations
            .filter((r) => (relationDecisions[r.id] ?? r.initialDecision) !== 'denied')
            .map((r) => ({
              id: r.id,
              srcIp: r.srcIp,
              dstIp: r.dstIp,
              dstPort: r.dstPort,
              protocol: r.protocol,
              service: r.service,
            }));
          const paths = computeIndirectAccessPaths(a.ip, edges, 3, 18);
          for (const p of paths.slice(0, 12)) {
            for (const nip of p.nodeIps) {
              if (nip === a.ip) continue;
              const na = assetByIp.get(nip);
              if (na) peerMap.set(na.id, na);
            }
          }
        } else {
          for (const r of view2VisibleRelations) {
            const dec = relationDecisions[r.id] ?? r.initialDecision;
            if (dec === 'denied') continue;
            if ((filter === 'inbound' || filter === 'both') && r.dstIp === a.ip) {
              const sa = assetByIp.get(r.srcIp);
              if (sa && sa.id !== a.id) peerMap.set(sa.id, sa);
            }
            if ((filter === 'outbound' || filter === 'both') && r.srcIp === a.ip) {
              const da = assetByIp.get(r.dstIp);
              if (da && da.id !== a.id) peerMap.set(da.id, da);
            }
          }
        }
      } else if (activeView === 'view3') {
        if (filter === 'indirect') {
          const edges: IndirectAccessHopEdge[] = view3Eval.edges.map((e) => ({
            id: e.id,
            srcIp: e.srcIp,
            dstIp: e.dstIp,
            dstPort: e.dstPort,
            protocol: e.protocol,
          }));
          const paths = computeIndirectAccessPaths(a.ip, edges, 3, 18);
          for (const p of paths.slice(0, 12)) {
            for (const nip of p.nodeIps) {
              if (nip === a.ip) continue;
              const na = assetByIp.get(nip);
              if (na) peerMap.set(na.id, na);
            }
          }
        } else {
          for (const e of view3Eval.edges) {
            if ((filter === 'inbound' || filter === 'both') && e.dstIp === a.ip) {
              const sa = assetByIp.get(e.srcIp);
              if (sa && sa.id !== a.id) peerMap.set(sa.id, sa);
            }
            if ((filter === 'outbound' || filter === 'both') && e.srcIp === a.ip) {
              const da = assetByIp.get(e.dstIp);
              if (da && da.id !== a.id) peerMap.set(da.id, da);
            }
          }
        }
      } else if (activeView === 'view1') {
        const nextV1 = computeView1Model(assets, firewallRules, a.id);
        for (const pr of nextV1.focusPairs.slice(0, 36)) {
          const peer = pr.assetA.id === a.id ? pr.assetB : pr.assetA;
          peerMap.set(peer.id, peer);
        }
      }
      return Array.from(peerMap.values());
    },
    [activeView, view2VisibleRelations, relationDecisions, view3Eval.edges, assets, firewallRules, assetByIp]
  );

  const handleDrillIp = useCallback(
    (assetId: string) => {
      const a = assets.find((x) => x.id === assetId);
      if (!a) return;
      setDrillLevel('ip');
      setActiveZoneId(a.zoneId);
      setActiveSubnetId(a.subnetId);
      setActiveIpId(a.id);
      setActivePortId(null);
      setSelectedEntity({ type: 'ip', id: a.id });
      setSelectedIndirectPathId(null);
      setIndirectDirectionFilter('all');
      if (activeView === 'view1') setView1FocusAssetId(a.id);

      const peers = getPeersForIpFilter(a, ipTrafficFilter);
      const baseDist = ipTrafficFilter === 'indirect' ? 19.5 : 14.5;
      const fit = computeSpotlightCamera(a, peers, baseDist);
      moveCamera(fit.pos, fit.target);
      if (activeView === 'view2' && !showIdleIpsInView2 && !view2ActiveIpSet.has(a.ip)) {
        showToast(`${a.ip} 当前无有效真实访问关系（已单独定位展示）`);
      }
    },
    [
      assets,
      activeView,
      ipTrafficFilter,
      getPeersForIpFilter,
      computeSpotlightCamera,
      moveCamera,
      showIdleIpsInView2,
      view2ActiveIpSet,
      showToast,
    ]
  );

  const handleChangeIpTrafficFilter = useCallback(
    (nextFilter: IpTrafficDirectionFilter) => {
      setIpTrafficFilter(nextFilter);
      setIndirectDirectionFilter('all');
      setSelectedIndirectPathId(null);
      if (drillLevel === 'ip' && activeIpId) {
        const a = assets.find((x) => x.id === activeIpId);
        if (a) {
          const peers = getPeersForIpFilter(a, nextFilter);
          const fit = computeSpotlightCamera(
            a,
            peers,
            nextFilter === 'indirect' ? 20.5 : 14.5
          );
          moveCamera(fit.pos, fit.target);
        }
      }
    },
    [drillLevel, activeIpId, assets, getPeersForIpFilter, computeSpotlightCamera, moveCamera]
  );

  const handleDrillPort = useCallback(
    (assetId: string, portId: string) => {
      const a = assets.find((x) => x.id === assetId);
      if (!a) return;
      setDrillLevel('port');
      setActiveZoneId(a.zoneId);
      setActiveSubnetId(a.subnetId);
      setActiveIpId(a.id);
      setActivePortId(portId);
      setSelectedEntity({ type: 'port', id: portId, assetId: a.id });

      const peerMap = new Map<string, NetworkAsset>();
      if (activeView === 'view2') {
        for (const r of view2VisibleRelations) {
          if (r.dstPortId !== portId) continue;
          const sa = assetByIp.get(r.srcIp);
          if (sa && sa.id !== a.id) peerMap.set(sa.id, sa);
        }
      } else if (activeView === 'view3') {
        for (const e of view3Eval.edges) {
          if (e.dstPortId !== portId) continue;
          const sa = assetByIp.get(e.srcIp);
          if (sa && sa.id !== a.id) peerMap.set(sa.id, sa);
        }
      }

      const fit = computeSpotlightCamera(a, Array.from(peerMap.values()), 9.8);
      moveCamera(fit.pos, fit.target);
    },
    [
      assets,
      activeView,
      view2VisibleRelations,
      view3Eval.edges,
      assetByIp,
      computeSpotlightCamera,
      moveCamera,
    ]
  );

  const handleSelectV2Relation = useCallback(
    (relId: string) => {
      const rel = view2VisibleRelations.find((r) => r.id === relId);
      if (rel) {
        const dstA = assetByIp.get(rel.dstIp);
        const srcA = assetByIp.get(rel.srcIp);
        if (dstA) {
          setDrillLevel('ip');
          setActiveZoneId(dstA.zoneId);
          setActiveSubnetId(dstA.subnetId);
          setActiveIpId(dstA.id);
          setActivePortId(null);
          const fit = computeSpotlightCamera(
            dstA,
            srcA && srcA.id !== dstA.id ? [srcA] : [],
            12.5
          );
          moveCamera(fit.pos, fit.target);
        }
      }
      setSelectedEntity({ type: 'v2_relation', id: relId });
    },
    [view2VisibleRelations, assetByIp, computeSpotlightCamera, moveCamera]
  );

  const handleSearchV2BySrcIp = useCallback(
    (ip: string) => {
      setV2RelationQuery({ srcIp: ip, dstIp: '', dstPort: '' });
      setLeftOpen(true);
      if (drillLevel === 'ip' || drillLevel === 'port') {
        if (activeSubnetId) {
          handleDrillSubnet(activeSubnetId);
        } else {
          handleResetGlobal();
        }
      }
      showToast(`已按源 IP ${ip} 检索其发起的真实访问关系`);
    },
    [drillLevel, activeSubnetId, handleDrillSubnet, handleResetGlobal, showToast]
  );

  const handleStepUp = useCallback(() => {
    if (drillLevel === 'port' && activeIpId) {
      handleDrillIp(activeIpId);
    } else if (drillLevel === 'ip' && activeSubnetId) {
      handleDrillSubnet(activeSubnetId);
    } else if (drillLevel === 'subnet' && activeZoneId) {
      const zCanvasSubs = canvasSubnets.filter((s) => s.zoneId === activeZoneId);
      const effectiveSubCount =
        zCanvasSubs.length > 0
          ? zCanvasSubs.length
          : scenario.subnets.filter((s) => s.zoneId === activeZoneId).length;
      const effectiveZoneCount = canvasZones.length > 0 ? canvasZones.length : scenario.zones.length;
      if (effectiveZoneCount <= 1 || effectiveSubCount <= 1) {
        handleResetGlobal();
      } else {
        handleDrillZone(activeZoneId);
      }
    } else {
      handleResetGlobal();
    }
  }, [
    drillLevel,
    activeIpId,
    activeSubnetId,
    activeZoneId,
    canvasZones.length,
    canvasSubnets,
    scenario.zones.length,
    scenario.subnets,
    handleDrillIp,
    handleDrillSubnet,
    handleDrillZone,
    handleResetGlobal,
  ]);

  // =========================================================================
  // VIEW 2 HANDLERS
  // =========================================================================
  const handleRunExposureQuery = useCallback(
    (kind: ExposureRuleKind, threshold: number) => {
      const res = runExposureRuleQuery(
        kind,
        threshold,
        view2VisibleRelations,
        assets,
        scenario.zones,
        scenario.subnets
      );
      setExposureQueryParams({ kind, threshold });
      setView2Logs((prev) => [
        {
          id: `log-eq-${Date.now()}`,
          timestamp: nowDateTimeStr(),
          operator: OPERATOR_NAME,
          actionType: 'exposure_query',
          summary: `执行${kind === 'ops_port' ? '运维端口' : '数据库端口'}规范查询（阈值 ${threshold}）`,
          detail: `检查 ${res.checkedPortCount} 个端口，发现 ${res.anomalyPorts.length} 个异常超标端口`,
        },
        ...prev,
      ]);
      showToast(
        `规范查询完成：发现 ${res.anomalyPorts.length} 个超标${kind === 'ops_port' ? '运维' : '数据库'}端口`
      );
    },
    [view2VisibleRelations, assets, scenario.zones, scenario.subnets, showToast]
  );

  const createDraftPoliciesFromSources = useCallback(
    (payload: {
      dstAsset: NetworkAsset;
      dstPort: AssetPort;
      rejectedSrcIps: string[];
      includeAllBlacklist: boolean;
      reason: string;
    }) => {
      const ts = nowDateTimeStr();
      const newDrafts: UnifiedPolicyRule[] = [];
      const rejectedSet = new Set(payload.rejectedSrcIps);

      const activePortPols = policies.filter(
        (p) =>
          p.dstPortId === payload.dstPort.id &&
          p.status !== 'draft_delete' &&
          p.status !== 'failed'
      );
      const existingWlIps = new Set(
        activePortPols
          .filter((p) => p.kind === 'whitelist' && p.srcScopeType === 'ip')
          .map((p) => p.srcScopeId)
      );
      const existingBlIps = new Set(
        activePortPols
          .filter((p) => p.kind === 'single_blacklist' && p.srcScopeType === 'ip')
          .map((p) => p.srcScopeId)
      );
      const hasAll = activePortPols.some((p) => p.kind === 'all_blacklist');

      payload.rejectedSrcIps.forEach((srcIp) => {
        if (existingBlIps.has(srcIp)) return;
        newDrafts.push({
          id: `pol-draft-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          kind: 'single_blacklist',
          engine: 'microseg',
          srcScopeType: 'ip',
          srcScopeId: srcIp,
          srcLabel: srcIp,
          dstScopeType: 'port',
          dstScopeId: payload.dstPort.id,
          dstIp: payload.dstAsset.ip,
          dstPortId: payload.dstPort.id,
          dstPort: payload.dstPort.port,
          protocol: payload.dstPort.protocol,
          dstLabel: `${payload.dstAsset.ip}:${payload.dstPort.port}/${payload.dstPort.protocol}`,
          status: 'draft_add',
          note: payload.reason,
          operator: OPERATOR_NAME,
          updatedAt: ts,
        });
      });

      if (payload.includeAllBlacklist) {
        // Auto-preserve every already-confirmed ALLOWED (green) source IP on this port as a whitelist exception
        // so enforcing ALL blacklist does NOT wipe out legitimate allowed connections in View 2 & View 3!
        const allowedSrcIps = Array.from(
          new Set(
            enrichedRelations
              .filter(
                (r) =>
                  r.dstPortId === payload.dstPort.id &&
                  !rejectedSet.has(r.srcIp) &&
                  (relationDecisions[r.id] ?? r.initialDecision) === 'allowed'
              )
              .map((r) => r.srcIp)
          )
        );
        allowedSrcIps.forEach((srcIp) => {
          if (existingWlIps.has(srcIp)) return;
          const srcA = assetByIp.get(srcIp);
          newDrafts.push({
            id: `pol-wl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            kind: 'whitelist',
            engine: 'microseg',
            srcScopeType: 'ip',
            srcScopeId: srcIp,
            srcLabel: srcA ? `${srcIp} (${srcA.hostname})` : srcIp,
            dstScopeType: 'port',
            dstScopeId: payload.dstPort.id,
            dstIp: payload.dstAsset.ip,
            dstPortId: payload.dstPort.id,
            dstPort: payload.dstPort.port,
            protocol: payload.dstPort.protocol,
            dstLabel: `${payload.dstAsset.ip}:${payload.dstPort.port}/${payload.dstPort.protocol}`,
            status: 'draft_add',
            note: '图二已确认允许 → 自动生成白名单例外（优先于 ALL 兜底）',
            operator: OPERATOR_NAME,
            updatedAt: ts,
          });
        });

        if (!hasAll) {
          newDrafts.push({
            id: `pol-all-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            kind: 'all_blacklist',
            engine: 'microseg',
            srcScopeType: 'all',
            srcScopeId: 'ALL',
            srcLabel: 'ALL (0.0.0.0/0)',
            dstScopeType: 'port',
            dstScopeId: payload.dstPort.id,
            dstIp: payload.dstAsset.ip,
            dstPortId: payload.dstPort.id,
            dstPort: payload.dstPort.port,
            protocol: payload.dstPort.protocol,
            dstLabel: `${payload.dstAsset.ip}:${payload.dstPort.port}/${payload.dstPort.protocol}`,
            status: 'draft_add',
            note: `${payload.reason}（ALL 兜底防护）`,
            operator: OPERATOR_NAME,
            updatedAt: ts,
          });
        }
      }

      return newDrafts;
    },
    [policies, enrichedRelations, relationDecisions, assetByIp]
  );

  const handleHandoffExposureReject = useCallback(
    (payload: {
      anomaly: ExposureAnomalyPort;
      rejectedSrcIps: string[];
      includeAllBlacklist: boolean;
    }) => {
      const { anomaly, rejectedSrcIps, includeAllBlacklist } = payload;
      const dstAsset = assets.find((a) => a.id === anomaly.assetId);
      if (!dstAsset) return;

      const matchedRelIds = anomaly.relations
        .filter((r) => rejectedSrcIps.includes(r.srcIp))
        .map((r) => r.id);

      // Persist governance intent if target IP has no Agent installed!
      if (dstAsset.agent.status === 'not_installed') {
        const intent: PendingAgentGovernanceIntent = {
          id: `intent-${Date.now()}`,
          createdAt: nowDateTimeStr(),
          dstAssetId: dstAsset.id,
          dstIp: dstAsset.ip,
          dstPortId: anomaly.portId,
          dstPort: anomaly.port.port,
          protocol: anomaly.port.protocol,
          service: anomaly.port.service,
          ruleKind: anomaly.ruleKind,
          rejectedSrcIps,
          rejectedRelationIds: matchedRelIds,
          includeAllBlacklist,
          status: 'waiting_agent',
        };
        setPendingIntents((prev) => [intent, ...prev]);
        setView2Logs((prev) => [
          {
            id: `log-int-${Date.now()}`,
            timestamp: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            actionType: 'save_intent',
            summary: `已保存未装 Agent 治理意图：${dstAsset.ip}:${anomaly.port.port}`,
            detail: `保留 ${rejectedSrcIps.length} 个拒绝源${includeAllBlacklist ? ' + ALL 兜底' : ''}`,
          },
          ...prev,
        ]);
        showToast(`目标主机未安装 Agent，已保留治理意图（可在“待装”页签一键复用）`);
        return;
      }

      const batch = createDraftPoliciesFromSources({
        dstAsset,
        dstPort: anomaly.port,
        rejectedSrcIps,
        includeAllBlacklist,
        reason: `暴露面规范人工勾选拒绝（${anomaly.ruleKind === 'ops_port' ? '运维端口' : '数据库端口'}）`,
      });
      if (batch.length === 0) {
        showToast('所选策略均已存在，无需重复下发');
        return;
      }
      setDirectDeployBatch(batch);
      setDeployResults(null);
      setDeployModalOpen(true);
      showToast(`已检测到 Agent，请二次确认本次 ${batch.length} 条策略（取消不残留）`);
    },
    [assets, createDraftPoliciesFromSources, showToast]
  );

  const handleInstallAgentAndReuseIntent = useCallback(
    (intentId: string) => {
      const intent = pendingIntents.find((i) => i.id === intentId);
      if (!intent) return;
      const dstAsset = assets.find((a) => a.id === intent.dstAssetId);
      const dstPort = dstAsset?.ports.find((p) => p.id === intent.dstPortId);
      if (!dstAsset || !dstPort) return;

      setAgentOverrides((prev) => ({ ...prev, [dstAsset.id]: 'online_capable' }));
      setPendingIntents((prev) =>
        prev.map((i) =>
          i.id === intentId ? { ...i, status: 'reused', reusedAt: nowDateTimeStr() } : i
        )
      );
      const batch = createDraftPoliciesFromSources({
        dstAsset,
        dstPort,
        rejectedSrcIps: intent.rejectedSrcIps,
        includeAllBlacklist: intent.includeAllBlacklist,
        reason: '复用未装 Agent 前的治理意图',
      });
      if (batch.length === 0) {
        showToast('Agent 已上线，历史意图中的策略均已生效');
        return;
      }
      setView2Logs((prev) => [
        {
          id: `log-ru-${Date.now()}`,
          timestamp: nowDateTimeStr(),
          operator: OPERATOR_NAME,
          actionType: 'reuse_intent',
          summary: `安装 Agent 并复用治理意图：${dstAsset.ip}:${dstPort.port}`,
          detail: `本次待下发 ${batch.length} 条策略`,
        },
        ...prev,
      ]);
      setDirectDeployBatch(batch);
      setDeployResults(null);
      setDeployModalOpen(true);
      showToast(`Agent 已上线并复用历史选择，请二次确认本次 ${batch.length} 条策略`);
    },
    [pendingIntents, assets, createDraftPoliciesFromSources, showToast]
  );

  const handleDecideRelation = useCallback(
    (rel: EnrichedRealRelation, decision: RelationDecision) => {
      if (decision === 'allowed') {
        const nextDecisions = { ...relationDecisions, [rel.id]: 'allowed' as const };
        setRelationDecisions(nextDecisions);
        const hiddenMap: Record<
          string,
          'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending'
        > = {};
        view2HiddenRelations.forEach((h) => {
          hiddenMap[h.relation.id] = h.reason;
        });
        setView2Snapshots((prev) => [
          {
            id: `v2-snap-${Date.now()}`,
            version: `REL-v1.${prev.length}`,
            createdAt: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            summary: `确认允许 ${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`,
            visibleRelationIds: view2VisibleRelations.map((r) => r.id),
            decisions: nextDecisions,
            hiddenReasons: hiddenMap,
          },
          ...prev,
        ]);
        setView2Logs((prev) => [
          {
            id: `log-al-${Date.now()}`,
            timestamp: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            actionType: 'confirm_allow',
            summary: `确认允许：${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`,
          },
          ...prev,
        ]);
        showToast('已标记为允许访问（绿色连线）');
      } else if (decision === 'denied') {
        const dstAsset = assetByIp.get(rel.dstIp);
        const dstPort = dstAsset?.ports.find((p) => p.id === rel.dstPortId);
        if (dstAsset && dstPort) {
          if (dstAsset.agent.status === 'not_installed') {
            const intent: PendingAgentGovernanceIntent = {
              id: `intent-${Date.now()}`,
              createdAt: nowDateTimeStr(),
              dstAssetId: dstAsset.id,
              dstIp: dstAsset.ip,
              dstPortId: dstPort.id,
              dstPort: dstPort.port,
              protocol: dstPort.protocol,
              service: dstPort.service,
              rejectedSrcIps: [rel.srcIp],
              rejectedRelationIds: [rel.id],
              includeAllBlacklist: false,
              status: 'waiting_agent',
            };
            setPendingIntents((prev) => [intent, ...prev]);
            setView2Logs((prev) => [
              {
                id: `log-int-${Date.now()}`,
                timestamp: nowDateTimeStr(),
                operator: OPERATOR_NAME,
                actionType: 'save_intent',
                summary: `未装 Agent，保存单条拒绝意图：${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`,
              },
              ...prev,
            ]);
            showToast('目标主机未安装 Agent，已保存治理意图至“待装”页签');
            return;
          }
          const batch = createDraftPoliciesFromSources({
            dstAsset,
            dstPort,
            rejectedSrcIps: [rel.srcIp],
            includeAllBlacklist: false,
            reason: '图二单条关系确认拒绝',
          });
          if (batch.length === 0) {
            showToast('该拒绝策略已存在，无需重复下发');
            return;
          }
          setDirectDeployBatch(batch);
          setDeployResults(null);
          setDeployModalOpen(true);
        }
      }
    },
    [
      assetByIp,
      createDraftPoliciesFromSources,
      relationDecisions,
      view2HiddenRelations,
      view2VisibleRelations,
      showToast,
    ]
  );

  // View 2 right-click port: directly package confirmed green (allowed) sources as whitelist exceptions + ALL blacklist,
  // check Agent status, and open double-confirm deployment modal directly in View 2 (no manual draft jumping to View 3).
  const handleView2ConfigureAllBlacklist = useCallback(
    (dstAsset: NetworkAsset, dstPort: AssetPort) => {
      const portRels = enrichedRelations.filter((r) => r.dstPortId === dstPort.id);
      const allowedSrcIps = Array.from(
        new Set(
          portRels
            .filter((r) => (relationDecisions[r.id] ?? r.initialDecision) === 'allowed')
            .map((r) => r.srcIp)
        )
      );
      const deniedSrcIps = Array.from(
        new Set(
          portRels
            .filter((r) => (relationDecisions[r.id] ?? r.initialDecision) === 'denied')
            .map((r) => r.srcIp)
        )
      );

      if (dstAsset.agent.status === 'not_installed') {
        const intent: PendingAgentGovernanceIntent = {
          id: `intent-${Date.now()}`,
          createdAt: nowDateTimeStr(),
          dstAssetId: dstAsset.id,
          dstIp: dstAsset.ip,
          dstPortId: dstPort.id,
          dstPort: dstPort.port,
          protocol: dstPort.protocol,
          service: dstPort.service,
          rejectedSrcIps: deniedSrcIps,
          rejectedRelationIds: portRels
            .filter((r) => deniedSrcIps.includes(r.srcIp))
            .map((r) => r.id),
          includeAllBlacklist: true,
          status: 'waiting_agent',
        };
        setPendingIntents((prev) => [intent, ...prev]);
        setView2Logs((prev) => [
          {
            id: `log-int-all-${Date.now()}`,
            timestamp: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            actionType: 'save_intent',
            summary: `未装 Agent，保存 ALL 兜底意图：${dstAsset.ip}:${dstPort.port}`,
            detail: `含 ${allowedSrcIps.length} 个已确认允许源 + ALL 兜底黑名单`,
          },
          ...prev,
        ]);
        showToast('目标主机未安装 Agent，已保存 ALL 兜底治理意图至“待装”页签');
        return;
      }

      const activePortPols = policies.filter(
        (p) =>
          p.dstPortId === dstPort.id &&
          p.status !== 'draft_delete' &&
          p.status !== 'failed'
      );
      const existingWlIps = new Set(
        activePortPols
          .filter((p) => p.kind === 'whitelist' && p.srcScopeType === 'ip')
          .map((p) => p.srcScopeId)
      );
      const hasAll = activePortPols.some((p) => p.kind === 'all_blacklist');

      const ts = nowDateTimeStr();
      const newDrafts: UnifiedPolicyRule[] = [];

      allowedSrcIps.forEach((srcIp) => {
        if (existingWlIps.has(srcIp)) return;
        const srcAsset = assetByIp.get(srcIp);
        newDrafts.push({
          id: `pol-wl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          kind: 'whitelist',
          engine: 'microseg',
          srcScopeType: 'ip',
          srcScopeId: srcIp,
          srcLabel: srcAsset ? `${srcIp} (${srcAsset.hostname})` : srcIp,
          dstScopeType: 'port',
          dstScopeId: dstPort.id,
          dstIp: dstAsset.ip,
          dstPortId: dstPort.id,
          dstPort: dstPort.port,
          protocol: dstPort.protocol,
          dstLabel: `${dstAsset.ip}:${dstPort.port}/${dstPort.protocol}`,
          status: 'draft_add',
          note: '图二已确认允许 → 自动同步白名单例外（优先于 ALL 兜底）',
          operator: OPERATOR_NAME,
          updatedAt: ts,
        });
      });

      if (!hasAll) {
        newDrafts.push({
          id: `pol-all-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          kind: 'all_blacklist',
          engine: 'microseg',
          srcScopeType: 'all',
          srcScopeId: 'ALL',
          srcLabel: 'ALL (0.0.0.0/0)',
          dstScopeType: 'port',
          dstScopeId: dstPort.id,
          dstIp: dstAsset.ip,
          dstPortId: dstPort.id,
          dstPort: dstPort.port,
          protocol: dstPort.protocol,
          dstLabel: `${dstAsset.ip}:${dstPort.port}/${dstPort.protocol}`,
          status: 'draft_add',
          note: '图二右键配置 ALL 兜底黑名单（下发后同步至图三并开启护罩）',
          operator: OPERATOR_NAME,
          updatedAt: ts,
        });
      }

      if (newDrafts.length === 0) {
        showToast('该端口已配置 ALL 兜底黑名单，且全部已允许源均已同步白名单');
        return;
      }

      setDirectDeployBatch(newDrafts);
      setDeployResults(null);
      setDeployModalOpen(true);
      showToast(
        `本次打包 ${newDrafts.length} 条策略（含已确认允许源白名单），取消不残留`
      );
    },
    [enrichedRelations, relationDecisions, policies, assetByIp, showToast]
  );

  // =========================================================================
  // VIEW 3 HANDLERS (8-step workflow)
  // =========================================================================
  const handleRequestDeletePolicy = useCallback(
    (policy: UnifiedPolicyRule) => {
      if (policy.status === 'draft_add' || policy.status === 'failed') {
        setPolicies((prev) => prev.filter((p) => p.id !== policy.id));
        showToast('已移除草稿/失败策略');
        return;
      }
      if (policy.kind === 'all_blacklist') {
        const impact = computeDeleteAllImpactPreview(policy, policies, assets, defaultAction);
        setDeleteAllImpact(impact);
        return;
      }
      setPolicies((prev) =>
        prev.map((p) =>
          p.id === policy.id ? { ...p, status: 'draft_delete', updatedAt: nowDateTimeStr() } : p
        )
      );
      setIsSimulatingDrafts(true);
      showToast('已标记为待删除草稿，请模拟预览并确认下发');
    },
    [policies, assets, defaultAction, showToast]
  );

  const handleDiscardDrafts = useCallback(() => {
    setPolicies((prev) => {
      const next: UnifiedPolicyRule[] = [];
      for (const p of prev) {
        if (p.status === 'draft_add') continue;
        if (p.status === 'draft_delete') {
          next.push({ ...p, status: 'enforced' });
        } else if (p.status === 'draft_edit' && p.previousEnforced) {
          next.push({ ...p.previousEnforced, status: 'enforced' });
        } else {
          next.push(p);
        }
      }
      return next;
    });
    setIsSimulatingDrafts(false);
    showToast('已放弃全部未下发草稿');
  }, [showToast]);

  const handleExecuteDeploy = useCallback(() => {
    // Isolated View 2 single-item / single-port batch: does NOT touch unrelated View 3 drafts!
    if (directDeployBatch && directDeployBatch.length > 0) {
      const out = executePolicyDraftDeployment(directDeployBatch, assetByIp, OPERATOR_NAME);
      const mergedPolicies = [...out.nextPolicies, ...policies];
      setPolicies(mergedPolicies);
      setDeployResults(out.results);
      setPreviewSnapshot(null);

      if (out.succeededCount > 0) {
        const enforcedDenyKeys = new Set(
          out.nextPolicies
            .filter((p) => p.status === 'enforced' && p.kind === 'single_blacklist' && p.dstPortId)
            .map((p) => `${p.srcScopeId}->${p.dstPortId}`)
        );
        const nextDecisions = { ...relationDecisions };
        for (const r of enrichedRelations) {
          if (enforcedDenyKeys.has(`${r.srcIp}->${r.dstPortId}`)) {
            nextDecisions[r.id] = 'denied';
          }
        }
        setRelationDecisions(nextDecisions);

        const partAfter = partitionView2Relations(
          enrichedRelations,
          nextDecisions,
          mergedPolicies,
          assetByIp
        );
        const hiddenReasonsAfter: Record<
          string,
          'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending'
        > = {};
        partAfter.hidden.forEach((h) => {
          hiddenReasonsAfter[h.relation.id] = h.reason;
        });
        setView2Snapshots((prev) => [
          {
            id: `v2-snap-${Date.now()}`,
            version: `REL-v1.${prev.length}`,
            createdAt: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            summary: `下发 ${out.succeededCount} 项策略后自动快照`,
            visibleRelationIds: partAfter.visible.map((r) => r.id),
            decisions: nextDecisions,
            hiddenReasons: hiddenReasonsAfter,
          },
          ...prev,
        ]);

        setView2Logs((prev) => [
          {
            id: `log-dep-${Date.now()}`,
            timestamp: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            actionType: 'confirm_deny',
            summary: `直接下发成功 ${out.succeededCount} 项${out.failedCount > 0 ? `，失败 ${out.failedCount} 项` : ''}`,
            detail: out.changeDetails.slice(0, 3).join('；'),
          },
          ...prev,
        ]);

        const nextNum = view3Snapshots.length;
        const snap = buildView3Snapshot(
          nextNum,
          mergedPolicies,
          defaultAction,
          OPERATOR_NAME,
          `图二直接下发 ${out.succeededCount} 项${out.failedCount > 0 ? `，失败 ${out.failedCount} 项` : ''}`,
          out.changeDetails
        );
        setView3Snapshots((prev) => [snap, ...prev]);
      }
      showToast(
        `本次下发完成：成功 ${out.succeededCount} 项${out.failedCount > 0 ? `，失败 ${out.failedCount} 项` : ''}`
      );
      return;
    }

    // View 3 draft workbench bulk deploy
    const out = executePolicyDraftDeployment(policies, assetByIp, OPERATOR_NAME);
    setPolicies(out.nextPolicies);
    setDeployResults(out.results);
    setIsSimulatingDrafts(false);

    if (out.succeededCount > 0) {
      const enforcedDenyKeys = new Set(
        out.nextPolicies
          .filter((p) => p.status === 'enforced' && p.kind === 'single_blacklist' && p.dstPortId)
          .map((p) => `${p.srcScopeId}->${p.dstPortId}`)
      );
      const nextDecisions = { ...relationDecisions };
      for (const r of enrichedRelations) {
        if (enforcedDenyKeys.has(`${r.srcIp}->${r.dstPortId}`)) {
          nextDecisions[r.id] = 'denied';
        }
      }
      setRelationDecisions(nextDecisions);

      const partAfter = partitionView2Relations(
        enrichedRelations,
        nextDecisions,
        out.nextPolicies,
        assetByIp
      );
      const hiddenReasonsAfter: Record<
        string,
        'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending'
      > = {};
      partAfter.hidden.forEach((h) => {
        hiddenReasonsAfter[h.relation.id] = h.reason;
      });
      setView2Snapshots((prev) => [
        {
          id: `v2-snap-${Date.now()}`,
          version: `REL-v1.${prev.length}`,
          createdAt: nowDateTimeStr(),
          operator: OPERATOR_NAME,
          summary: `策略变更下发 ${out.succeededCount} 项`,
          visibleRelationIds: partAfter.visible.map((r) => r.id),
          decisions: nextDecisions,
          hiddenReasons: hiddenReasonsAfter,
        },
        ...prev,
      ]);

      const nextNum = view3Snapshots.length;
      const snap = buildView3Snapshot(
        nextNum,
        out.nextPolicies,
        defaultAction,
        OPERATOR_NAME,
        `下发成功 ${out.succeededCount} 项${out.failedCount > 0 ? `，失败 ${out.failedCount} 项` : ''}`,
        out.changeDetails
      );
      setView3Snapshots((prev) => [snap, ...prev]);
    }
    showToast(
      `下发完成：成功 ${out.succeededCount} 项${out.failedCount > 0 ? `，失败 ${out.failedCount} 项（已保留失败原因）` : ''}`
    );
  }, [directDeployBatch, policies, assetByIp, enrichedRelations, relationDecisions, view3Snapshots.length, defaultAction, showToast]);

  const handleRestoreView3Snapshot = useCallback(
    (snap: View3VersionSnapshot) => {
      const res = buildRestoreDraftsFromSnapshot(snap, policies, OPERATOR_NAME);
      if (res.added === 0 && res.deleted === 0) {
        showToast(`当前生效策略与 ${snap.version} 一致，无需生成恢复草稿`);
        return;
      }
      setPolicies(res.nextPolicies);
      setPreviewSnapshot(null);
      setIsSimulatingDrafts(true);
      showToast(
        `已基于 ${snap.version} 生成恢复草稿（+${res.added} / -${res.deleted}），请模拟预览后二次确认下发`
      );
    },
    [policies, showToast]
  );

  return (
    <div
      className="relative h-screen w-screen overflow-hidden bg-[#070614] text-slate-100 select-none"
      onClick={() => portMenu && setPortMenu(null)}
    >
      {/* Unified 3D Particle Topology Canvas */}
      <ThreeViewCanvas3D
        activeView={activeView}
        zones={canvasZones}
        subnets={canvasSubnets}
        assets={canvasAssets}
        worldRadius={scenario.worldRadius}
        drillLevel={drillLevel}
        activeZoneId={activeZoneId}
        activeSubnetId={activeSubnetId}
        activeIpId={activeIpId}
        activePortId={activePortId}
        selectedEntity={selectedEntity}
        cameraGoal={cameraGoal}
        view1Model={view1Model}
        view2VisibleRelations={
          hasV2RelationQuery ? v2QueryMatchedRelations : view2VisibleRelations
        }
        relationDecisions={relationDecisions}
        exposureQuery={exposureQuery}
        view3Edges={view3Eval.edges}
        shieldMap={view3Eval.shieldMap}
        isSimulatingDrafts={!previewSnapshot && isSimulatingDrafts}
        aggregationMode={aggregationMode}
        ipTrafficFilter={ipTrafficFilter}
        onChangeIpTrafficFilter={handleChangeIpTrafficFilter}
        indirectDirectionFilter={indirectDirectionFilter}
        onChangeIndirectDirectionFilter={(f) => {
          setIndirectDirectionFilter(f);
          setSelectedIndirectPathId(null);
        }}
        indirectLayoutStyle={indirectLayoutStyle}
        indirectPaths={focusedIpIndirectPaths}
        selectedIndirectPathId={selectedIndirectPathId}
        onSelectIndirectPath={setSelectedIndirectPathId}
        ipTrafficCounts={focusedIpTrafficCounts}
        onSelectEntity={setSelectedEntity}
        onDrillZone={handleDrillZone}
        onDrillSubnet={handleDrillSubnet}
        onDrillIp={handleDrillIp}
        onDrillPort={handleDrillPort}
        onFocusView1Ip={(id) => {
          setView1FocusAssetId(id);
          if (id) setSelectedEntity({ type: 'ip', id });
        }}
        onPortContextMenu={(payload) => setPortMenu(payload)}
        onBackgroundClick={() => {
          setSelectedEntity(null);
          setPortMenu(null);
        }}
      />

      {/* Slim Minimal Top Bar + Breadcrumb + Mode Banners */}
      <ThreeViewTopBar
        onExitPlatform={onExit}
        activeView={activeView}
        onChangeView={(v) => {
          setActiveView(v);
          if (drillLevel === 'port' && activeIpId && activePortId) {
            setSelectedEntity({ type: 'port', id: activePortId, assetId: activeIpId });
          } else if (drillLevel === 'ip' && activeIpId) {
            setSelectedEntity({ type: 'ip', id: activeIpId });
          } else {
            setSelectedEntity(null);
          }
        }}
        scalePreset={scalePreset}
        onChangeScale={setScalePreset}
        zoneCountPreset={zoneCountPreset}
        onChangeZoneCount={setZoneCountPreset}
        subnetCountPreset={subnetCountPreset}
        onChangeSubnetCount={setSubnetCountPreset}
        zones={scenario.zones}
        subnets={scenario.subnets}
        visibleZones={canvasZones}
        visibleSubnets={canvasSubnets}
        assets={assets}
        drillLevel={drillLevel}
        activeZoneId={activeZoneId}
        activeSubnetId={activeSubnetId}
        activeIpId={activeIpId}
        activePortId={activePortId}
        ipTrafficFilter={ipTrafficFilter}
        indirectLayoutStyle={indirectLayoutStyle}
        onChangeIndirectLayoutStyle={setIndirectLayoutStyle}
        onResetGlobal={handleResetGlobal}
        onStepUp={handleStepUp}
        onDrillZone={handleDrillZone}
        onDrillSubnet={handleDrillSubnet}
        onDrillIp={handleDrillIp}
        onDrillPort={handleDrillPort}
        onOpenHistory={() => setHistoryOpen(true)}
        onReplayGuide={() => setGuideReplayNonce((n) => n + 1)}
        onResetCamera={() => {
          if (drillLevel === 'subnet' && activeSubnetId) {
            const subObj = scenario.subnets.find((s) => s.id === activeSubnetId);
            if (subObj) {
              const subCount = canvasAssets.filter((a) => a.subnetId === subObj.id).length;
              const subCam = getSubnetCameraGoal(subObj, subCount);
              moveCamera(subCam.pos, subCam.target);
              return;
            }
          }
          if (drillLevel === 'global' || drillLevel === 'zone') {
            const clCam = getClusterOverviewCamera(drillLevel, activeZoneId);
            if (clCam) {
              moveCamera(clCam.pos, clCam.target);
              return;
            }
          }
          moveCamera(scenario.defaultCamera, scenario.defaultTarget);
        }}
        aggregationMode={aggregationMode}
        onChangeAggregationMode={handleChangeAggregationMode}
        exposureQuery={exposureQuery}
        onClearExposureQuery={() => setExposureQueryParams(null)}
        v2RelationQuery={v2RelationQuery}
        v2RelationMatchCount={v2QueryMatchedRelations.length}
        onClearV2RelationQuery={() =>
          setV2RelationQuery({ srcIp: '', dstIp: '', dstPort: '' })
        }
        isSimulatingDrafts={isSimulatingDrafts}
        pendingDraftCount={pendingDraftCount}
        onStopSimulation={() => setIsSimulatingDrafts(false)}
        previewSnapshot={previewSnapshot}
        onExitPreviewSnapshot={() => setPreviewSnapshot(null)}
        onRestoreFromPreview={handleRestoreView3Snapshot}
      />

      {/* Collapsible Left Workbench Drawer */}
      <ThreeViewLeftDrawer
        open={leftOpen}
        onToggleOpen={() => setLeftOpen((v) => !v)}
        activeView={activeView}
        zones={scenario.zones}
        subnets={scenario.subnets}
        assets={assets}
        activeZoneId={activeZoneId}
        activeSubnetId={activeSubnetId}
        activeIpId={activeIpId}
        activePortId={activePortId}
        view1Model={view1Model}
        firewallRules={firewallRules}
        onFocusView1Ip={(id) => {
          if (id) {
            handleDrillIp(id);
          } else {
            setView1FocusAssetId(null);
            if (drillLevel === 'ip' || drillLevel === 'port') {
              handleResetGlobal();
            } else {
              setSelectedEntity(null);
            }
          }
        }}
        onAddFirewallRule={(r) => {
          setFirewallRules((prev) => [
            ...prev,
            { ...r, id: `fw-${Date.now()}`, createdAt: nowDateTimeStr() },
          ]);
          showToast(`已导入防火墙模拟规则：${r.name}`);
        }}
        onRemoveFirewallRule={(id) =>
          setFirewallRules((prev) => prev.filter((x) => x.id !== id))
        }
        onSaveView1Snapshot={(name) => {
          const snap: View1Snapshot = {
            id: `v1-snap-${Date.now()}`,
            version: `SIM-v1.${view1Snapshots.length}`,
            name,
            createdAt: nowDateTimeStr(),
            operator: OPERATOR_NAME,
            note: '',
            firewallRules: [...firewallRules],
            stats: { ...view1Model.stats },
          };
          setView1Snapshots((prev) => [snap, ...prev]);
          showToast(`已保存模拟快照 ${snap.version}`);
        }}
        view2VisibleRelations={view2VisibleRelations}
        view2MatchedRelations={v2QueryMatchedRelations}
        view2HiddenRelations={view2HiddenRelations}
        relationDecisions={relationDecisions}
        v2RelationQuery={v2RelationQuery}
        onChangeV2RelationQuery={setV2RelationQuery}
        onClearV2RelationQuery={() =>
          setV2RelationQuery({ srcIp: '', dstIp: '', dstPort: '' })
        }
        showIdleIpsInView2={showIdleIpsInView2}
        onToggleShowIdleIpsInView2={() => setShowIdleIpsInView2((v) => !v)}
        view2ActiveIpCount={view2ActiveIpCount}
        view2IdleIpCount={view2IdleIpCount}
        exposureQuery={exposureQuery}
        onRunExposureQuery={handleRunExposureQuery}
        onClearExposureQuery={() => setExposureQueryParams(null)}
        onSelectRelation={handleSelectV2Relation}
        onDrillIp={handleDrillIp}
        onDrillPort={handleDrillPort}
        onHandoffExposureReject={handleHandoffExposureReject}
        pendingIntents={pendingIntents}
        onInstallAgentAndReuseIntent={handleInstallAgentAndReuseIntent}
        onOpenHistory={() => setHistoryOpen(true)}
        defaultAction={effectiveDefaultAction}
        onChangeDefaultAction={(a) => {
          setDefaultAction(a);
          showToast(`默认访问规则已切换为：${a === 'allow' ? '默认允许' : '默认拒绝'}`);
        }}
        policies={effectivePoliciesForView}
        isReadOnlySnapshot={Boolean(previewSnapshot)}
        isSimulatingDrafts={isSimulatingDrafts}
        onToggleSimulateDrafts={() => setIsSimulatingDrafts((v) => !v)}
        simulationDelta={view3Eval.delta}
        onOpenCreatePolicy={() => {
          setEditingPolicy(null);
          setPresetPolicyTarget(null);
          setPolicyModalOpen(true);
        }}
        onOpenEditPolicy={(pol) => {
          setEditingPolicy(pol);
          setPresetPolicyTarget(null);
          setPolicyModalOpen(true);
        }}
        onRequestDeletePolicy={handleRequestDeletePolicy}
        onDiscardDrafts={handleDiscardDrafts}
        onOpenDeployConfirm={() => {
          setDeployResults(null);
          setDeployModalOpen(true);
        }}
        onFocusPolicyTarget={(pol) => {
          const dstA = pol.dstIp ? assetByIp.get(pol.dstIp) : undefined;
          if (!dstA) return;
          const pt = pol.dstPortId
            ? dstA.ports.find((p) => p.id === pol.dstPortId)
            : pol.dstPort
            ? dstA.ports.find((p) => p.port === pol.dstPort)
            : undefined;
          if (pt) {
            handleDrillPort(dstA.id, pt.id);
          } else {
            handleDrillIp(dstA.id);
          }
        }}
      />

      {/* Right Slide-in Detail Inspector */}
      <ThreeViewRightDrawer
        activeView={activeView}
        selectedEntity={selectedEntity}
        onClose={() => setSelectedEntity(null)}
        zones={scenario.zones}
        subnets={scenario.subnets}
        assets={assets}
        visibleAssets={canvasAssets}
        view1FocusPairs={view1Model.focusPairs}
        view2Relations={view2VisibleRelations}
        view2HiddenRelations={view2HiddenRelations}
        relationDecisions={relationDecisions}
        onDecideRelation={handleDecideRelation}
        onSearchBySrcIp={handleSearchV2BySrcIp}
        ipTrafficFilter={ipTrafficFilter}
        onChangeIpTrafficFilter={handleChangeIpTrafficFilter}
        indirectDirectionFilter={indirectDirectionFilter}
        onChangeIndirectDirectionFilter={(f) => {
          setIndirectDirectionFilter(f);
          setSelectedIndirectPathId(null);
        }}
        indirectPaths={focusedIpIndirectPaths}
        selectedIndirectPathId={selectedIndirectPathId}
        onSelectIndirectPath={setSelectedIndirectPathId}
        onOpenHistory={() => setHistoryOpen(true)}
        view3Edges={view3Eval.edges}
        policies={effectivePoliciesForView}
        shieldMap={view3Eval.shieldMap}
        activeZoneId={activeZoneId}
        activeSubnetId={activeSubnetId}
        activeIpId={activeIpId}
        isReadOnlySnapshot={Boolean(previewSnapshot)}
        onDrillZone={handleDrillZone}
        onDrillSubnet={handleDrillSubnet}
        onDrillIp={handleDrillIp}
        onDrillPort={handleDrillPort}
        onChangeAgentStatus={(assetId, status) => {
          setAgentOverrides((prev) => ({ ...prev, [assetId]: status }));
          showToast(`已切换模拟 Agent 状态为：${status}`);
        }}
        onQuickAddPortPolicy={(asset, port, kind) => {
          setEditingPolicy(null);
          setPresetPolicyTarget({ asset, port, kind });
          setPolicyModalOpen(true);
        }}
        onOpenEditPolicy={(pol) => {
          setEditingPolicy(pol);
          setPresetPolicyTarget(null);
          setPolicyModalOpen(true);
        }}
        onRequestDeletePolicy={handleRequestDeletePolicy}
      />

      {/* Subtle Bottom-Center Semantic Legend (ZERO red line legend per PRD 5.2!) */}
      <div className="pointer-events-none fixed inset-x-0 bottom-3 z-10 flex justify-center px-4">
        <div className="aegis-capsule flex flex-wrap items-center gap-3 rounded-full px-3.5 py-1.5 text-[10.5px] text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-rose-400" />
            严重风险 IP
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            高危风险 IP
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-violet-400" />
            普通资产 IP
          </span>
          <span className="text-slate-700">|</span>
          {activeView === 'view1' && (
            <span className="flex items-center gap-1.5">
              <span className="h-0.5 w-4 bg-indigo-300" />
              无向潜在关联（点击焦点切换）
            </span>
          )}
          {activeView === 'view2' && (
            <>
              <span className="flex items-center gap-1.5">
                <span className="h-0.5 w-4 bg-slate-400" />
                待确认
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-0.5 w-4 bg-emerald-400" />
                已允许
              </span>
              <span className="text-slate-500">已拒绝不在主图显示</span>
            </>
          )}
          {activeView === 'view3' && (
            <>
              <span className="flex items-center gap-1.5">
                <span className="h-0.5 w-4 bg-emerald-400" />
                白名单可达
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-0.5 w-4 border-t border-dashed border-cyan-400" />
                纯策略 / 默认允许
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full border border-teal-300 bg-teal-400/15" />
                ALL 防护罩
              </span>
            </>
          )}
          {drillLevel === 'ip' &&
            (activeView === 'view2' || activeView === 'view3') &&
            (ipTrafficFilter === 'outbound' || ipTrafficFilter === 'both') && (
              <>
                <span className="text-slate-700">|</span>
                <span className="flex items-center gap-1.5 text-sky-200">
                  <span className="h-0.5 w-4 bg-sky-400" />
                  直连出站
                </span>
              </>
            )}
          {drillLevel === 'ip' &&
            (activeView === 'view2' || activeView === 'view3') &&
            ipTrafficFilter === 'indirect' && (
              <>
                <span className="text-slate-700">|</span>
                {indirectDirectionFilter !== 'inbound_indirect' && (
                  <span className="flex items-center gap-1.5 text-sky-200">
                    <span className="h-0.5 w-4 bg-sky-400" />
                    直连出站(1跳)
                  </span>
                )}
                {indirectDirectionFilter !== 'outbound_indirect' && (
                  <span className="flex items-center gap-1.5 text-amber-200">
                    <span className="h-0.5 w-4 border-t-2 border-dashed border-amber-400" />
                    间接入站(2~3跳)
                  </span>
                )}
                {indirectDirectionFilter !== 'inbound_indirect' && (
                  <span className="flex items-center gap-1.5 text-violet-200">
                    <span className="h-0.5 w-4 border-t-2 border-dashed border-violet-400" />
                    间接出站(2~3跳)
                  </span>
                )}
              </>
            )}
        </div>
      </div>

      {/* Right-Click Port Context Menu */}
      {portMenu && activeView !== 'view1' && (
        <div
          style={{ left: portMenu.x, top: portMenu.y }}
          className="aegis-panel fixed z-50 w-56 rounded-xl p-1 text-[11px] shadow-2xl"
          onClick={(e) => e.stopPropagation()}
        >
          <div className="border-b border-slate-700/60 px-2.5 py-1.5 font-mono text-[10.5px] text-slate-300">
            {portMenu.asset.ip}:{portMenu.port.port} · {portMenu.port.service}
          </div>
          {activeView === 'view2' ? (
            (() => {
              const allowedCount = enrichedRelations.filter(
                (r) =>
                  r.dstPortId === portMenu.port.id &&
                  (relationDecisions[r.id] ?? r.initialDecision) === 'allowed'
              ).length;
              return (
                <button
                  type="button"
                  onClick={() => {
                    handleView2ConfigureAllBlacklist(portMenu.asset, portMenu.port);
                    setPortMenu(null);
                  }}
                  className="w-full rounded-lg px-2.5 py-2 text-left hover:bg-slate-800 cursor-pointer"
                >
                  <div className="font-medium text-teal-300">🛡 配置 ALL 兜底黑名单并下发</div>
                  <div className="mt-0.5 text-[9.5px] leading-snug text-slate-400">
                    自动保留 {allowedCount} 条已允许源为白名单，检测 Agent 后直接下发同步至图三
                  </div>
                </button>
              );
            })()
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setEditingPolicy(null);
                  setPresetPolicyTarget({ asset: portMenu.asset, port: portMenu.port, kind: 'whitelist' });
                  setPolicyModalOpen(true);
                  setPortMenu(null);
                }}
                className="w-full rounded-lg px-2.5 py-1.5 text-left text-emerald-300 hover:bg-slate-800 cursor-pointer"
              >
                + 新增白名单草稿
              </button>
              <button
                type="button"
                onClick={() => {
                  setEditingPolicy(null);
                  setPresetPolicyTarget({
                    asset: portMenu.asset,
                    port: portMenu.port,
                    kind: 'single_blacklist',
                  });
                  setPolicyModalOpen(true);
                  setPortMenu(null);
                }}
                className="w-full rounded-lg px-2.5 py-1.5 text-left text-slate-200 hover:bg-slate-800 cursor-pointer"
              >
                + 新增单条黑名单草稿
              </button>
              <button
                type="button"
                onClick={() => {
                  setEditingPolicy(null);
                  setPresetPolicyTarget({
                    asset: portMenu.asset,
                    port: portMenu.port,
                    kind: 'all_blacklist',
                  });
                  setPolicyModalOpen(true);
                  setPortMenu(null);
                }}
                className="w-full rounded-lg px-2.5 py-1.5 text-left text-teal-300 hover:bg-slate-800 cursor-pointer"
              >
                🛡 配置 ALL 兜底黑名单
              </button>
            </>
          )}
        </div>
      )}

      {/* Modals */}
      <PolicyEditorModal
        key={editingPolicy?.id ?? presetPolicyTarget?.port.id ?? (policyModalOpen ? 'new' : 'closed')}
        open={policyModalOpen}
        initialPolicy={editingPolicy}
        presetTarget={presetPolicyTarget}
        zones={scenario.zones}
        subnets={scenario.subnets}
        assets={assets}
        onClose={() => setPolicyModalOpen(false)}
        onSaveDraft={(d) => {
          const ts = nowDateTimeStr();
          if (d.id) {
            setPolicies((prev) =>
              prev.map((p) => {
                if (p.id !== d.id) return p;
                const prevEnf =
                  p.status === 'enforced' ? { ...p, previousEnforced: undefined } : p.previousEnforced;
                return {
                  ...p,
                  kind: d.kind,
                  engine: d.engine,
                  srcScopeType: d.srcScopeType,
                  srcScopeId: d.srcScopeId,
                  srcLabel: d.srcLabel,
                  dstScopeType: 'port',
                  dstScopeId: d.dstPort.id,
                  dstIp: d.dstAsset.ip,
                  dstPortId: d.dstPort.id,
                  dstPort: d.dstPort.port,
                  protocol: d.dstPort.protocol,
                  dstLabel: `${d.dstAsset.ip}:${d.dstPort.port}/${d.dstPort.protocol}`,
                  status: p.status === 'draft_add' ? 'draft_add' : 'draft_edit',
                  note: d.note,
                  operator: OPERATOR_NAME,
                  updatedAt: ts,
                  previousEnforced: prevEnf,
                };
              })
            );
            showToast('已生成策略修改草稿');
          } else {
            const newRule: UnifiedPolicyRule = {
              id: `pol-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
              kind: d.kind,
              engine: d.engine,
              srcScopeType: d.srcScopeType,
              srcScopeId: d.srcScopeId,
              srcLabel: d.srcLabel,
              dstScopeType: 'port',
              dstScopeId: d.dstPort.id,
              dstIp: d.dstAsset.ip,
              dstPortId: d.dstPort.id,
              dstPort: d.dstPort.port,
              protocol: d.dstPort.protocol,
              dstLabel: `${d.dstAsset.ip}:${d.dstPort.port}/${d.dstPort.protocol}`,
              status: 'draft_add',
              note: d.note,
              operator: OPERATOR_NAME,
              updatedAt: ts,
            };
            setPolicies((prev) => [newRule, ...prev]);
            showToast('已新增策略草稿，可点击“模拟预览”查看拓扑变化');
          }
          setIsSimulatingDrafts(true);
        }}
      />

      <DeleteAllWarningModal
        impact={deleteAllImpact}
        onCancel={() => setDeleteAllImpact(null)}
        onConfirmDraftDelete={(policyId) => {
          setPolicies((prev) =>
            prev.map((p) =>
              p.id === policyId
                ? { ...p, status: 'draft_delete', updatedAt: nowDateTimeStr() }
                : p
            )
          );
          setDeleteAllImpact(null);
          setIsSimulatingDrafts(true);
          showToast('ALL 黑名单已加入待删除草稿，当前正在模拟预览移除护罩效果');
        }}
      />

      <DeployConfirmModal
        open={deployModalOpen}
        policies={directDeployBatch ?? policies}
        isIsolatedBatch={Boolean(directDeployBatch)}
        delta={
          directDeployBatch
            ? {
                draftAddCount: directDeployBatch.length,
                draftEditCount: 0,
                draftDeleteCount: 0,
                addedReachableCount: directDeployBatch.filter((d) => d.kind === 'whitelist').length,
                removedReachableCount: directDeployBatch.filter(
                  (d) => d.kind === 'single_blacklist' || d.kind === 'all_blacklist'
                ).length,
                addedShieldPortIds: directDeployBatch
                  .filter((d) => d.kind === 'all_blacklist' && d.dstPortId)
                  .map((d) => d.dstPortId!),
                removedShieldPortIds: [],
                deleteAllWarnings: [],
              }
            : view3Eval.delta
        }
        results={deployResults}
        onClose={() => {
          setDeployModalOpen(false);
          setDirectDeployBatch(null);
          setDeployResults(null);
        }}
        onExecuteDeploy={handleExecuteDeploy}
      />

      <HistoryDrawerModal
        open={historyOpen}
        activeView={activeView}
        onClose={() => setHistoryOpen(false)}
        scopedAsset={activeIpId ? assets.find((x) => x.id === activeIpId) ?? null : null}
        scopedPort={
          activeIpId && activePortId
            ? assets.find((x) => x.id === activeIpId)?.ports.find((p) => p.id === activePortId) ??
              null
            : null
        }
        view1Snapshots={view1Snapshots}
        onRestoreView1Snapshot={(snap) => {
          setFirewallRules([...snap.firewallRules]);
          showToast(`已加载沙盘快照 ${snap.version}`);
        }}
        view2AllRelations={enrichedRelations}
        view2VisibleRelations={view2VisibleRelations}
        view2HiddenRelations={view2HiddenRelations}
        view2CurrentDecisions={relationDecisions}
        view2Logs={view2Logs}
        view2Snapshots={view2Snapshots}
        onSaveView2Snapshot={(note) => {
          const hiddenMap: Record<
            string,
            'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending'
          > = {};
          view2HiddenRelations.forEach((h) => {
            hiddenMap[h.relation.id] = h.reason;
          });
          const nextVer = `REL-v1.${view2Snapshots.length}`;
          setView2Snapshots((prev) => [
            {
              id: `v2-snap-${Date.now()}`,
              version: nextVer,
              createdAt: nowDateTimeStr(),
              operator: OPERATOR_NAME,
              summary: note,
              visibleRelationIds: view2VisibleRelations.map((r) => r.id),
              decisions: { ...relationDecisions },
              hiddenReasons: hiddenMap,
            },
            ...prev,
          ]);
          showToast(`已保存图二访问关系快照 ${nextVer}`);
        }}
        view3Snapshots={view3Snapshots}
        onPreviewView3Snapshot={(snap) => {
          setPreviewSnapshot(snap);
          setIsSimulatingDrafts(false);
          showToast(`已进入只读预览：${snap.version}`);
        }}
        onRestoreView3Snapshot={handleRestoreView3Snapshot}
      />

      {/* Animated LanXiaoHu 3D Risk Guide & Interactive Onboarding */}
      <CosmicGuideAssistant
        leftDrawerOpen={leftOpen}
        activeView={activeView}
        drillLevel={drillLevel}
        zones={scenario.zones}
        assets={assets}
        highRiskCount={view1Model.stats.critAssetCount}
        replayNonce={guideReplayNonce}
        onDrillZone={handleDrillZone}
        onDrillIp={handleDrillIp}
        onChangeView={(v) => setActiveView(v)}
        onResetGlobal={handleResetGlobal}
      />

      {/* Toast */}
      {toast && (
        <div className="aegis-capsule pointer-events-none fixed bottom-20 left-1/2 z-50 -translate-x-1/2 rounded-full border border-indigo-400/45 bg-slate-900/92 px-4 py-1.5 text-[11.5px] text-slate-100 shadow-2xl">
          {toast}
        </div>
      )}
    </div>
  );
}

export default NetworkGovernanceWorkbench;
