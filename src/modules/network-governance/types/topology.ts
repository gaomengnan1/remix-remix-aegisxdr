export type PageKey = 'page1' | 'page2';

export type Page1Workspace = 'assets' | 'risks' | 'blocking' | 'effectiveness';
export type Page2Workspace = 'assets' | 'risks' | 'relations' | 'policies' | 'effectiveness';

export type DrillLevel = 'global' | 'zone' | 'subnet' | 'ip' | 'port';

export type DataIntegrityStatus =
  | 'detected_risk'
  | 'detected_clean'
  | 'undetected'
  | 'expired'
  | 'error';

export type RiskCategoryKey =
  | 'all'
  | 'critical_vuln'
  | 'weak_pwd'
  | 'high_risk_port'
  | 'exposure_surface';

export interface Vulnerability {
  id: string;
  cve: string;
  name: string;
  severity: 'critical' | 'high' | 'medium';
  portId?: string; // undefined when vulnerability has no explicit port evidence
  serviceName?: string;
  detectedAt: string;
  summary: string;
}

export interface WeakPasswordEntry {
  id: string;
  account: string;
  service: string;
  portId?: string;
  detectedAt: string;
}

export interface AssetPort {
  id: string; // e.g. "10.10.1.15:TCP:3306"
  assetId: string;
  ip: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  state: 'open';
  isHighRisk: boolean;
  highRiskReason?: string;
}

export type AgentStatus =
  | 'online_capable'
  | 'online_no_policy'
  | 'offline'
  | 'not_installed'
  | 'abnormal';

export interface AgentCapabilities {
  inboundDeny: boolean;
  outboundDeny: boolean;
}

export interface AgentInfo {
  status: AgentStatus;
  version?: string;
  lastHeartbeat?: string;
  capabilities: AgentCapabilities;
  statusDetail: string;
}

export interface NetworkZone {
  id: string;
  name: string;
  code: string;
  description: string;
  center: [number, number, number];
  color: string;
}

export interface NetworkSubnet {
  id: string;
  zoneId: string;
  cidr: string;
  name: string;
  center: [number, number, number];
}

export interface NetworkAsset {
  id: string;
  ip: string;
  hostname: string;
  role: string;
  zoneId: string;
  subnetId: string;
  position: [number, number, number];
  isExposureSource?: boolean; // e.g., internet-facing / untrusted lateral entry
  exposureTags: string[];
  ports: AssetPort[];
  vulnerabilities: Vulnerability[];
  weakPasswords: WeakPasswordEntry[];
  rawRiskScore: number | null; // null if undetected/error
  integrity: {
    criticalVuln: DataIntegrityStatus;
    weakPwd: DataIntegrityStatus;
    highRiskPort: DataIntegrityStatus;
    riskScore: DataIntegrityStatus;
  };
  agent: AgentInfo;
}

export interface PriorityAssetRow {
  asset: NetworkAsset;
  rank: number; // shared rank on exact 4-tuple ties
  isTied: boolean;
  criticalVulnCount: number | null;
  weakPwdCount: number | null;
  highRiskPortCount: number | null;
  rawRiskScore: number | null;
  cappedRiskScore: number | null; // min(raw, 1000)
  hasIncompleteData: boolean;
  incompleteFields: string[];
}

// ==========================================
// Page 1: Simulation Blocking Types
// ==========================================

export type BlockingGranularity = 'zone' | 'subnet' | 'ip' | 'port';

export interface PotentialEdge {
  id: string;
  srcIp: string;
  dstIp: string;
  protocol: 'TCP' | 'UDP';
  dstPort: number;
  dstPortId: string;
  reason: string;
}

export interface BlockingRule {
  id: string;
  granularity: BlockingGranularity;
  srcScopeType: 'zone' | 'subnet' | 'ip';
  srcScopeId: string;
  srcLabel: string;
  dstScopeType: 'zone' | 'subnet' | 'ip' | 'port';
  dstScopeId: string;
  dstLabel: string;
  protocol?: 'TCP' | 'UDP';
  dstPort?: number;
  action: 'DENY';
  origin: 'recommended' | 'manual';
  targetAssetIds: string[];
  rationale: string;
  /** Assumed business whitelist exceptions (edge IDs explicitly allowed to pass through this simulated gate) */
  whitelistEdgeIds?: string[];
}

export type ConvergenceStatus =
  | 'fully_protected'
  | 'partially_converged'
  | 'not_converged';

export interface BypassPath {
  id: string;
  targetAssetId: string;
  targetIp: string;
  targetPort?: number;
  hops: string[]; // sequence of IPs
  edgeIds: string[];
}

export interface AssetSimulationOutcome {
  assetId: string;
  ip: string;
  rank: number;
  status: ConvergenceStatus;
  baselineInboundCount: number;
  blockedInboundCount: number;
  remainingInboundCount: number;
  remainingPaths: BypassPath[];
  hitRuleIds: string[];
  hitPorts: string[];
  vulnCountUnchanged: number;
}

export interface RuleOverlapDiagnostic {
  ruleId: string;
  isRedundant: boolean;
  redundantReason?: string;
  overlapsWithRuleIds: string[];
  blockedEdgeCount: number;
  uniqueProtectedAssetIds: string[];
}

export interface SimulationEvaluation {
  rules: BlockingRule[];
  baselineEdgeCount: number;
  blockedEdgeIds: string[];
  whitelistedEdgeIds?: string[];
  remainingEdgeIds: string[];
  fullyProtectedAssetIds: string[];
  partiallyConvergedAssetIds: string[];
  notConvergedAssetIds: string[];
  assetOutcomes: Record<string, AssetSimulationOutcome>;
  remainingHighRiskPaths: BypassPath[];
  collateralBlockedEdgeCount: number;
  exposedCriticalVulnAssetsBefore: number;
  exposedCriticalVulnAssetsAfter: number;
  exposedWeakPwdAssetsBefore: number;
  exposedWeakPwdAssetsAfter: number;
  exposedHighRiskPortAssetsBefore: number;
  exposedHighRiskPortAssetsAfter: number;
  ruleDiagnostics: Record<string, RuleOverlapDiagnostic>;
  redundantRuleIds: string[];
  overlappingRulePairs: Array<[string, string]>;
}

export interface BlockingScheme {
  id: string;
  name: string;
  priorityGroup: '高优精准防护' | '边界聚合收敛' | '全域深度收敛' | '自定义组合';
  description: string;
  rules: BlockingRule[];
  evaluation: SimulationEvaluation;
}

export interface Page1Snapshot {
  id: string;
  version: string;
  name: string;
  note: string;
  createdAt: string;
  operator: string;
  activeSchemeName: string;
  rules: BlockingRule[];
  evaluation: SimulationEvaluation;
  priorityOrderSummary: Array<{
    ip: string;
    rank: number;
    criticalVulnCount: number | null;
    weakPwdCount: number | null;
    highRiskPortCount: number | null;
    cappedRiskScore: number | null;
  }>;
}

// ==========================================
// Page 2: Real Governance & Active Defense Types
// ==========================================

export type RelationConfirmStatus = 'pending' | 'allowed' | 'denied';

export interface RealAccessRelation {
  id: string;
  srcIp: string;
  dstIp: string;
  protocol: 'TCP' | 'UDP';
  dstPort: number;
  dstPortId: string;
  hitCount: number;
  firstSeen: string;
  lastSeen: string;
  dataSource: '旁路流量探针' | '主机 Agent 上报';
  status: RelationConfirmStatus;
}

export type PolicyExecutionStatus =
  | 'draft_ready'
  | 'draft_offline'
  | 'unexecutable'
  | 'deploying'
  | 'enforced'
  | 'failed'
  | 'revoking'
  | 'revoked';

export type PolicyExecutorSide = 'target' | 'source_fallback' | 'none';

export interface PolicyRule {
  id: string;
  dedupeKey: string;
  sourceRelationIds: string[];
  srcIps: string[]; // ['ALL (0.0.0.0/0)'] when scopeMode === 'all_blacklist'
  scopeMode: 'specific_src' | 'all_blacklist';
  dstIp: string;
  protocol: 'TCP' | 'UDP';
  dstPort: number;
  dstPortId: string;
  action: 'DENY';
  executorSide: PolicyExecutorSide;
  executorIp: string | null;
  executorNote: string;
  status: PolicyExecutionStatus;
  lastError?: string;
  updatedAt: string;
  pendingChangeType?: 'deploy' | 'revoke' | 'restore_deploy' | 'restore_revoke';
}

export interface PortShieldState {
  portId: string;
  dstIp: string;
  protocol: 'TCP' | 'UDP';
  dstPort: number;
  enforcedPolicyIds: string[];
  health: 'healthy' | 'agent_offline' | 'agent_abnormal';
  healthNote: string;
  hasSourceFallbackOnly: boolean;
  hasAllBlacklist: boolean;
}

export interface AuxiliaryAttackPath {
  id: string;
  targetIp: string;
  title: string;
  severity: 'critical' | 'high';
  hops: Array<{ ip: string; technique: string; port?: string }>;
  edgePairs: Array<[string, string]>;
  note: string;
}

export interface Page2Snapshot {
  id: string;
  version: string;
  name: string;
  note: string;
  createdAt: string;
  operator: string;
  relationStatuses: Record<string, RelationConfirmStatus>;
  policies: PolicyRule[];
  summary: {
    pendingCount: number;
    allowedCount: number;
    deniedCount: number;
    enforcedPolicyCount: number;
    shieldedPortCount: number;
  };
}

// ==========================================
// Selection & Interaction Types
// ==========================================

export type SelectedEntity =
  | { type: 'zone'; id: string }
  | { type: 'subnet'; id: string }
  | { type: 'ip'; id: string }
  | { type: 'port'; id: string; assetId: string }
  | { type: 'gate'; id: string }
  | { type: 'relation'; id: string }
  | null;
