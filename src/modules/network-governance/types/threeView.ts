import {
  AssetPort,
  DrillLevel,
  NetworkAsset,
  NetworkSubnet,
  NetworkZone,
  Vulnerability,
} from './topology';

export type ViewKey = 'view1' | 'view2' | 'view3';

export type TrafficSourceTag = 'bypass' | 'agent';

export type RelationDecision = 'pending' | 'allowed' | 'denied';

export type ExposureRuleKind = 'ops_port' | 'db_port';

export type PolicyKind = 'whitelist' | 'single_blacklist' | 'all_blacklist';

export type PolicyEngineKind = 'microseg' | 'firewall';

export type PolicyScopeType = 'all' | 'zone' | 'subnet' | 'ip';

export type DefaultAccessAction = 'allow' | 'deny';

export type UnifiedPolicyStatus =
  | 'enforced'
  | 'draft_add'
  | 'draft_edit'
  | 'draft_delete'
  | 'failed';

export type PortShieldVisualMode = 'enforced' | 'simulated' | 'removing';

// =========================================================================
// VIEW 1: 全网可达视图（理论潜在可达沙盘）
// =========================================================================
export interface FirewallImportRule {
  id: string;
  name: string;
  srcScopeType: 'zone' | 'subnet' | 'ip';
  srcScopeId: string;
  srcLabel: string;
  dstScopeType: 'zone' | 'subnet' | 'ip';
  dstScopeId: string;
  dstLabel: string;
  action: 'DENY';
  bidirectional: boolean;
  createdAt: string;
}

export interface View1UndirectedPair {
  pairKey: string; // sorted `${idA}::${idB}`
  assetA: NetworkAsset;
  assetB: NetworkAsset;
  critVulnsA: Vulnerability[];
  critVulnsB: Vulnerability[];
  totalCritVulns: number;
  portSummaryA: string;
  portSummaryB: string;
  oneWayRestricted: boolean; // true if only one direction blocked (still undirected reachable)
}

export interface View1Stats {
  critAssetCount: number;
  connectedIpCount: number;
  totalCritVulnCount: number;
  potentialPairCount: number;
  blockedByFwPairCount: number;
}

export interface View1Snapshot {
  id: string;
  version: string;
  name: string;
  createdAt: string;
  operator: string;
  note: string;
  firewallRules: FirewallImportRule[];
  stats: View1Stats;
}

// =========================================================================
// VIEW 2: 真实访问关系与暴露面规范治理
// =========================================================================
export interface EnrichedRealRelation {
  id: string;
  dedupeKey: string; // `${srcIp}->${dstIp}:${protocol}:${dstPort}`
  srcIp: string;
  srcHostname: string;
  srcAppName: string; // 业务应用身份（数据库端口规范去重口径）
  dstIp: string;
  dstHostname: string;
  dstPortId: string;
  protocol: 'TCP' | 'UDP';
  dstPort: number;
  service: string;
  sources: TrafficSourceTag[]; // 去重后保留所有采集来源（旁路/Agent）
  rawRecordCount: number; // 去重前原始采集条数
  accessCount: number;
  firstSeen: string;
  lastSeen: string;
  initialDecision: RelationDecision;
  note?: string;
}

export interface HiddenRelationItem {
  relation: EnrichedRealRelation;
  reason: 'denied_enforced' | 'blocked_by_all_blacklist' | 'denied_draft_pending';
  policyId?: string;
}

export interface ExposureAppGroup {
  appName: string;
  sourceIps: string[];
  relationIds: string[];
  totalAccessCount: number;
}

export interface ExposureAnomalyPort {
  portId: string;
  assetId: string;
  ip: string;
  hostname: string;
  zoneName: string;
  subnetCidr: string;
  port: AssetPort;
  ruleKind: ExposureRuleKind;
  metricLabel: string;
  metricCount: number;
  threshold: number;
  excessCount: number;
  sourceIps: string[];
  appGroups: ExposureAppGroup[];
  relations: EnrichedRealRelation[];
  hasAgent: boolean;
  agentStatus: NetworkAsset['agent']['status'];
}

export interface ExposureQueryResult {
  ruleKind: ExposureRuleKind;
  threshold: number;
  executedAt: string;
  checkedPortCount: number;
  anomalyPorts: ExposureAnomalyPort[];
  totalExcessRelations: number;
}

/** 未安装 Agent 资产的治理意图持久化记录（后续安装 Agent 后可直接复用） */
export interface PendingAgentGovernanceIntent {
  id: string;
  createdAt: string;
  dstAssetId: string;
  dstIp: string;
  dstPortId: string;
  dstPort: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  ruleKind?: ExposureRuleKind;
  rejectedSrcIps: string[];
  rejectedRelationIds: string[];
  includeAllBlacklist: boolean;
  status: 'waiting_agent' | 'reused';
  reusedAt?: string;
}

export interface View2HistoryLog {
  id: string;
  timestamp: string;
  operator: string;
  actionType:
    | 'confirm_allow'
    | 'confirm_deny'
    | 'reset_pending'
    | 'exposure_query'
    | 'handoff_draft'
    | 'save_intent'
    | 'reuse_intent';
  summary: string;
  detail?: string;
}

export interface View2VersionSnapshot {
  id: string;
  version: string;
  createdAt: string;
  operator: string;
  summary: string;
  visibleRelationIds: string[];
  decisions: Record<string, RelationDecision>;
  hiddenReasons: Record<string, HiddenRelationItem['reason']>;
}

export interface V2RelationSearchQuery {
  srcIp: string;
  dstIp: string;
  dstPort: string;
}

export type IpTrafficDirectionFilter = 'inbound' | 'outbound' | 'both' | 'indirect';
export type IndirectDirectionFilter = 'all' | 'inbound_indirect' | 'outbound_indirect';
export type IndirectLayoutStyle = 'radial_clean' | 'split_lr';

export interface IndirectAccessHopEdge {
  id: string;
  srcIp: string;
  dstIp: string;
  dstPortId?: string;
  dstPort?: number;
  protocol?: 'TCP' | 'UDP';
  service?: string;
  decision?: RelationDecision;
}

export interface IndirectAccessPath {
  id: string;
  direction: 'inbound_indirect' | 'outbound_indirect';
  hops: number;
  nodeIps: string[];
  edges: IndirectAccessHopEdge[];
}

// =========================================================================
// VIEW 3: 实际策略可达视图
// =========================================================================
export interface UnifiedPolicyRule {
  id: string;
  kind: PolicyKind;
  engine: PolicyEngineKind;
  srcScopeType: PolicyScopeType;
  srcScopeId: string;
  srcLabel: string;
  dstScopeType: 'zone' | 'subnet' | 'ip' | 'port';
  dstScopeId: string;
  dstIp: string;
  dstPortId?: string;
  dstPort?: number;
  protocol?: 'TCP' | 'UDP';
  dstLabel: string;
  status: UnifiedPolicyStatus;
  sourceRelationIds?: string[];
  note: string;
  operator: string;
  updatedAt: string;
  failureReason?: string;
  /** 保存编辑前的生效版本以便取消草稿回滚 */
  previousEnforced?: Omit<UnifiedPolicyRule, 'previousEnforced'>;
}

export interface PortShieldVisualState {
  portId: string;
  dstIp: string;
  dstPort: number;
  protocol: 'TCP' | 'UDP';
  mode: PortShieldVisualMode;
  health: 'healthy' | 'agent_offline' | 'agent_abnormal';
  policyId: string;
  note: string;
}

export interface PolicyReachableEdge {
  id: string;
  srcIp: string;
  dstIp: string;
  dstPortId?: string;
  dstPort?: number;
  protocol?: 'TCP' | 'UDP';
  reason: 'whitelist' | 'default_allow';
  matchedPolicyId?: string;
  hasRealTraffic: boolean;
  deltaTag?: 'unchanged' | 'added' | 'removed';
}

export interface DeleteAllImpactPreview {
  policy: UnifiedPolicyRule;
  keptWhitelistCount: number;
  keptSingleBlacklistCount: number;
  defaultAction: DefaultAccessAction;
  estimatedRestoredSources: number;
  sampleRestoredIps: string[];
}

export interface PolicySimulationDelta {
  draftAddCount: number;
  draftEditCount: number;
  draftDeleteCount: number;
  addedReachableCount: number;
  removedReachableCount: number;
  addedShieldPortIds: string[];
  removedShieldPortIds: string[];
  deleteAllWarnings: DeleteAllImpactPreview[];
}

export interface PolicyDeployItemResult {
  policyId: string;
  operation: 'add' | 'edit' | 'delete';
  label: string;
  engine: PolicyEngineKind;
  success: boolean;
  reason: string;
}

export interface View3VersionSnapshot {
  id: string;
  version: string;
  createdAt: string;
  operator: string;
  summary: string;
  changeDetails: string[];
  defaultAction: DefaultAccessAction;
  policies: UnifiedPolicyRule[];
  stats: {
    totalEnforced: number;
    whitelistCount: number;
    singleBlacklistCount: number;
    allBlacklistCount: number;
    shieldedPortCount: number;
  };
}

// =========================================================================
// UNIFIED SELECTION & TOPOLOGY STATE
// =========================================================================
export type ThreeViewSelectedEntity =
  | { type: 'zone'; id: string }
  | { type: 'subnet'; id: string }
  | { type: 'ip'; id: string }
  | { type: 'port'; id: string; assetId: string }
  | { type: 'v1_pair'; id: string }
  | { type: 'v2_relation'; id: string }
  | { type: 'v3_edge'; id: string }
  | null;

export interface CameraGoal {
  position: [number, number, number];
  target: [number, number, number];
  nonce: number;
}

export interface SharedTopologyData {
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  worldRadius: number;
  defaultCamera: [number, number, number];
  defaultTarget: [number, number, number];
  drillLevel: DrillLevel;
}
