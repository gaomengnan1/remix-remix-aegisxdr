import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import {
  INITIAL_SYNC_CURSOR,
  INITIAL_SYNC_LOGS,
  INITIAL_TRIAGE_QUEUE,
  INITIAL_VULN_INTEL,
  IntelSyncLog,
  TriageQueueTask,
  VulnIntelRecord,
} from '../data/vulnIntel';
import { INITIAL_SCAN_TASKS, INITIAL_VULNERABILITIES } from '../data/vulnerabilities';
import {
  hydrateSeedVulnCustomFields,
  INITIAL_VULN_CUSTOM_FIELDS,
  parseTagFieldValue,
  serializeTagFieldValue,
  VULN_BIZ_UNIT_FIELD_ID,
  VULN_OWNER_FIELD_ID,
  VULN_TAGS_FIELD_ID,
  VulnCustomFieldDef,
  VulnCustomFieldType,
} from '../data/vulnCustomFields';
import { ASSET_VULNS } from '../data/mockSecurityData';
import { ExposureAssetRecord, INITIAL_EXPOSURE_ASSETS } from '../data/exposureAssets';
import {
  ASSET_LIST_RECORDS,
  AssetCategory,
  AssetCriticality,
  AssetCustomFieldDef,
  AssetCustomFieldType,
  AssetImportanceLevel,
  AssetListRecord,
  AssetSource,
  computeAssetRiskScore,
  DEFAULT_CUSTOM_FIELD_CATEGORIES,
  DEFAULT_ZOMBIE_CONFIG,
  evaluateZombieFields,
  INITIAL_ASSET_CUSTOM_FIELDS,
  mapCriticalityToImportance,
  mapImportanceToCriticality,
  matchAssetExposures,
  matchPortExposures,
  ZombieConfig,
} from '../data/assetListData';
import { OBJECT_SUBNETS } from '../data/objectCatalogData';
import { SubnetCatalogItem, SubnetNetworkType } from '../data/scanTaskPresets';
import {
  BaselineAccessRelation,
  formatBaselineTime,
  inferSubnet24FromIp,
  INITIAL_BASELINE_RELATIONS,
  INITIAL_LEARNING_EVENTS,
  INITIAL_PUBLIC_ACCESS_SOURCES,
  isRfc1918Ip,
  LearningPhase,
  LearningScopeEvent,
  matchIpInLearningScope,
  MAX_PUBLIC_ACCESS_SOURCES,
  parseCidrOrIp,
  PublicAccessSource,
} from '../data/baselineLearning';
import { PENDING_VERIFY_VULNS, PendingVerifyVuln } from '../data/workbenchData';
import {
  RiskStatus,
  ScanTabType,
  ScanTaskRecord,
  VulnAttachment,
  VulnerabilityRecord,
} from '../types/aegis';
import { AssetVulnRecord } from '../types/navigation';

export type RiskUiEdition = 'classic' | 'refined';
export type VulnIntelTargetTab = 'intel-db' | 'triage-queue';
/** 资产漏洞列表可编辑状态 */
export type AssetVulnEditStatus = Extract<
  RiskStatus,
  'unfixed' | 'fixed' | 'contained' | 'ignored'
>;

export interface IngestVulnsResult {
  addedCount: number;
  skippedCount: number;
  upgradedCount: number;
}

export interface AddAssetInput {
  ip: string;
  name?: string;
  systemName: string;
  securityZone?: string;
  subnet?: string;
  os?: string;
  osHost?: string;
  category?: AssetCategory;
  criticality?: AssetCriticality;
  importanceLevel: AssetImportanceLevel;
  owner: string;
  source?: AssetSource;
  agentStatus?: AssetListRecord['agentStatus'];
  customFields?: Record<string, string>;
}

export interface AddVulnInput {
  title: string;
  cveId: string;
  assetIp: string;
  assetName?: string;
  ports: string[];
  severity: VulnerabilityRecord['severity'];
  /** 关键漏洞对应 priority=urgent + severity=critical */
  asKeyVuln?: boolean;
  vulnType?: string;
  status?: AssetVulnEditStatus;
  summary?: string;
  mitigation?: string;
  protocol?: string;
  tags?: string[];
  discoveredAt?: string;
  fixedAt?: string;
  attachments?: VulnAttachment[];
  customFields?: Record<string, string>;
}

export interface AddAssetResult {
  ok: boolean;
  error?: string;
  asset?: AssetListRecord;
  inRfc1918?: boolean;
  subnetAdded?: boolean;
}

export interface UpdateAssetInput {
  id: string;
  ip: string;
  name?: string;
  systemName: string;
  securityZone?: string;
  subnet: string;
  os?: string;
  osHost?: string;
  category?: AssetCategory;
  criticality?: AssetCriticality;
  importanceLevel: AssetImportanceLevel;
  owner: string;
  agentStatus: AssetListRecord['agentStatus'];
  customFields?: Record<string, string>;
}

export interface UpdateAssetResult {
  ok: boolean;
  error?: string;
  asset?: AssetListRecord;
}

export interface SaveCustomFieldInput {
  label: string;
  category?: string;
  fieldType: AssetCustomFieldType;
  options?: string[];
  required: boolean;
  placeholder?: string;
  defaultValue?: string;
  description?: string;
}

export interface CustomFieldMutationResult {
  ok: boolean;
  error?: string;
  field?: AssetCustomFieldDef;
}

export interface SaveVulnCustomFieldInput {
  label: string;
  fieldType: VulnCustomFieldType;
  options?: string[];
  required: boolean;
  placeholder?: string;
  defaultValue?: string;
  description?: string;
}

export interface VulnCustomFieldMutationResult {
  ok: boolean;
  error?: string;
  field?: VulnCustomFieldDef;
}

export interface PublicSourceMutationResult {
  ok: boolean;
  error?: string;
}

export interface ObserveFlowInput {
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  appProtocol?: string;
}

export interface ObserveFlowResult {
  outcome: 'learned_confirmed' | 'baseline_hit' | 'anomaly_unconfirmed' | 'out_of_scope' | 'not_started';
  message: string;
  relation?: BaselineAccessRelation;
}

export type ZombieVerifyConclusion = 'has_traffic' | 'port_alive_only' | 'inconclusive';

export interface ZombieSyncCacheEntry {
  assetId: string;
  isZombie: 0 | 1;
  noAccessZombie: 0 | 1;
  inactivePortZombie: 0 | 1;
  needsListSync: boolean;
  verifiedAt: string;
  serverSyncedAt?: string;
  conclusion: ZombieVerifyConclusion;
}

export interface VerifyZombiePortsResult {
  ok: boolean;
  conclusion: ZombieVerifyConclusion;
  asset?: AssetListRecord;
}

interface RiskDiscoveryContextValue {
  riskUiEdition: RiskUiEdition;
  setRiskUiEdition: React.Dispatch<React.SetStateAction<RiskUiEdition>>;
  intelList: VulnIntelRecord[];
  setIntelList: React.Dispatch<React.SetStateAction<VulnIntelRecord[]>>;
  queueTasks: TriageQueueTask[];
  setQueueTasks: React.Dispatch<React.SetStateAction<TriageQueueTask[]>>;
  syncLogs: IntelSyncLog[];
  setSyncLogs: React.Dispatch<React.SetStateAction<IntelSyncLog[]>>;
  syncCursor: string;
  setSyncCursor: React.Dispatch<React.SetStateAction<string>>;
  lastSuccessSyncAt: string;
  setLastSuccessSyncAt: React.Dispatch<React.SetStateAction<string>>;
  consecutiveFailures: number;
  setConsecutiveFailures: React.Dispatch<React.SetStateAction<number>>;
  cloudPoolIndex: number;
  setCloudPoolIndex: React.Dispatch<React.SetStateAction<number>>;
  autoTriageEnabled: boolean;
  setAutoTriageEnabled: React.Dispatch<React.SetStateAction<boolean>>;
  localIngestedKeys: string[];
  setLocalIngestedKeys: React.Dispatch<React.SetStateAction<string[]>>;

  scanTasks: ScanTaskRecord[];
  setScanTasks: React.Dispatch<React.SetStateAction<ScanTaskRecord[]>>;
  upsertScanTask: (task: ScanTaskRecord) => void;
  scanTargetTab: ScanTabType | undefined;
  setScanTargetTab: React.Dispatch<React.SetStateAction<ScanTabType | undefined>>;
  vulnIntelTargetTab: VulnIntelTargetTab | undefined;
  setVulnIntelTargetTab: React.Dispatch<React.SetStateAction<VulnIntelTargetTab | undefined>>;

  pendingVerifyVulns: PendingVerifyVuln[];
  setPendingVerifyVulns: React.Dispatch<React.SetStateAction<PendingVerifyVuln[]>>;

  vulnRecords: VulnerabilityRecord[];
  assetVulns: AssetVulnRecord[];
  exposureAssets: ExposureAssetRecord[];
  setExposureAssets: React.Dispatch<React.SetStateAction<ExposureAssetRecord[]>>;
  ingestVulnsFromIntel: (records: VulnerabilityRecord[]) => IngestVulnsResult;
  updateAssetVulnPatchStatus: (id: string, nextStatus: AssetVulnRecord['patchStatus']) => void;
  updateVulnStatus: (ids: string[], nextStatus: AssetVulnEditStatus) => void;
  addVulnRecord: (input: AddVulnInput) => VulnerabilityRecord;
  addVulnAttachments: (vulnId: string, attachments: VulnAttachment[]) => void;
  removeVulnAttachment: (vulnId: string, attachmentId: string) => void;
  deleteVulnRecords: (ids: string[]) => number;
  // 漏洞自定义字段管理（仅用户自定义字段可增删改，系统自带字段只读）
  customVulnFields: VulnCustomFieldDef[];
  addCustomVulnField: (input: SaveVulnCustomFieldInput) => VulnCustomFieldMutationResult;
  updateCustomVulnField: (
    id: string,
    input: SaveVulnCustomFieldInput
  ) => VulnCustomFieldMutationResult;
  deleteCustomVulnField: (id: string) => VulnCustomFieldDef | null;
  updateVulnCustomFields: (vulnId: string, customFields: Record<string, string>) => void;

  // 资产台账与基线学习期（手动开始、手动结束，不设到期日）
  assetList: AssetListRecord[];
  assetSubnets: string[];
  /** 手动维护的资产网段台账（不含资产自动推导段） */
  managedSubnets: SubnetCatalogItem[];
  subnetCatalog: SubnetCatalogItem[];
  addSubnetCatalogItem: (input: {
    name: string;
    cidr: string;
    zone: string;
    networkType?: SubnetNetworkType;
    vlan?: string;
    passiveDiscovery?: boolean;
  }) => {
    ok: boolean;
    error?: string;
    item?: SubnetCatalogItem;
  };
  updateSubnetCatalogItem: (
    id: string,
    input: {
      name: string;
      cidr: string;
      zone: string;
      networkType?: SubnetNetworkType;
      vlan?: string;
      passiveDiscovery?: boolean;
    }
  ) => {
    ok: boolean;
    error?: string;
    item?: SubnetCatalogItem;
  };
  deleteSubnetCatalogItem: (id: string) => { ok: boolean; error?: string };
  learningPhase: LearningPhase;
  learningStartedAt: string | null;
  learningEndedAt: string | null;
  publicAccessSources: PublicAccessSource[];
  maxPublicAccessSources: number;
  baselineRelations: BaselineAccessRelation[];
  learningEvents: LearningScopeEvent[];
  startLearning: () => void;
  endLearning: () => void;
  addAssetRecord: (input: AddAssetInput) => AddAssetResult;
  updateAssetRecord: (input: UpdateAssetInput) => UpdateAssetResult;
  deleteAssetRecord: (id: string) => AssetListRecord | null;
  // 资产自定义字段管理（仅用户自定义字段可增删改，系统自带字段只读）
  customAssetFields: AssetCustomFieldDef[];
  customFieldCategories: string[];
  addCustomAssetField: (input: SaveCustomFieldInput) => CustomFieldMutationResult;
  updateCustomAssetField: (id: string, input: SaveCustomFieldInput) => CustomFieldMutationResult;
  deleteCustomAssetField: (id: string) => AssetCustomFieldDef | null;
  // 僵尸资产配置与详情乐观验证同步
  zombieConfig: ZombieConfig;
  zombieSyncCache: Record<string, ZombieSyncCacheEntry>;
  updateZombieConfig: (nextConfig: ZombieConfig) => { zombieCount: number };
  verifyAssetZombiePorts: (
    assetId: string,
    conclusion: ZombieVerifyConclusion
  ) => VerifyZombiePortsResult;
  flushZombieListSync: () => number;
  addPublicAccessSource: (value: string, label?: string) => PublicSourceMutationResult;
  updatePublicAccessSource: (id: string, value: string, label?: string) => PublicSourceMutationResult;
  removePublicAccessSource: (id: string) => void;
  observeTrafficFlow: (input: ObserveFlowInput) => ObserveFlowResult;
  confirmBaselineRelation: (id: string) => void;
  confirmAllBaselineRelations: () => number;
}

const RiskDiscoveryContext = createContext<RiskDiscoveryContextValue | null>(null);

function buildDedupKey(cveId: string, ip: string, port: string): string {
  return `${cveId.toUpperCase()}::${ip}::${port}`;
}

export function RiskDiscoveryProvider({ children }: { children: React.ReactNode }) {
  const [riskUiEdition, setRiskUiEdition] = useState<RiskUiEdition>('refined');
  const [intelList, setIntelList] = useState<VulnIntelRecord[]>(INITIAL_VULN_INTEL);
  const [queueTasks, setQueueTasks] = useState<TriageQueueTask[]>(INITIAL_TRIAGE_QUEUE);
  const [syncLogs, setSyncLogs] = useState<IntelSyncLog[]>(INITIAL_SYNC_LOGS);
  const [syncCursor, setSyncCursor] = useState<string>(INITIAL_SYNC_CURSOR);
  const [lastSuccessSyncAt, setLastSuccessSyncAt] = useState<string>('2026-11-30 00:02:15');
  const [consecutiveFailures, setConsecutiveFailures] = useState<number>(0);
  const [cloudPoolIndex, setCloudPoolIndex] = useState<number>(0);
  const [autoTriageEnabled, setAutoTriageEnabled] = useState<boolean>(false);
  const [localIngestedKeys, setLocalIngestedKeys] = useState<string[]>([]);

  const [scanTasks, setScanTasks] = useState<ScanTaskRecord[]>(INITIAL_SCAN_TASKS);
  const [scanTargetTab, setScanTargetTab] = useState<ScanTabType | undefined>(undefined);
  const [vulnIntelTargetTab, setVulnIntelTargetTab] = useState<VulnIntelTargetTab | undefined>(
    undefined
  );
  const [pendingVerifyVulns, setPendingVerifyVulns] =
    useState<PendingVerifyVuln[]>(PENDING_VERIFY_VULNS);

  const [vulnRecords, setVulnRecords] = useState<VulnerabilityRecord[]>(() =>
    hydrateSeedVulnCustomFields(INITIAL_VULNERABILITIES)
  );
  const [assetVulns, setAssetVulns] = useState<AssetVulnRecord[]>(ASSET_VULNS);
  const [exposureAssets, setExposureAssets] =
    useState<ExposureAssetRecord[]>(INITIAL_EXPOSURE_ASSETS);

  // 学习期与自动范围状态（初始即进入学习期，只有手动结束才结束，不设到期日）
  const [assetList, setAssetList] = useState<AssetListRecord[]>(ASSET_LIST_RECORDS);
  const [customSubnets, setCustomSubnets] = useState<SubnetCatalogItem[]>(() =>
    OBJECT_SUBNETS.map((s) => ({
      id: s.id,
      name: s.name,
      cidr: s.cidr,
      zone: s.zone,
      networkType: s.networkType,
      vlan: s.vlan,
      passiveDiscovery: s.passiveDiscovery,
    }))
  );
  const [learningPhase, setLearningPhase] = useState<LearningPhase>('learning');
  const [learningStartedAt, setLearningStartedAt] = useState<string | null>('2026-12-08 09:00:00');
  const [learningEndedAt, setLearningEndedAt] = useState<string | null>(null);
  const [publicAccessSources, setPublicAccessSources] = useState<PublicAccessSource[]>(
    INITIAL_PUBLIC_ACCESS_SOURCES
  );
  const [baselineRelations, setBaselineRelations] = useState<BaselineAccessRelation[]>(
    INITIAL_BASELINE_RELATIONS
  );
  const [learningEvents, setLearningEvents] = useState<LearningScopeEvent[]>(
    INITIAL_LEARNING_EVENTS
  );
  const [zombieConfig, setZombieConfig] = useState<ZombieConfig>(DEFAULT_ZOMBIE_CONFIG);
  const [zombieSyncCache, setZombieSyncCache] = useState<Record<string, ZombieSyncCacheEntry>>(
    {}
  );
  const [customAssetFields, setCustomAssetFields] = useState<AssetCustomFieldDef[]>(
    INITIAL_ASSET_CUSTOM_FIELDS
  );
  const [customVulnFields, setCustomVulnFields] = useState<VulnCustomFieldDef[]>(
    INITIAL_VULN_CUSTOM_FIELDS
  );

  // 资产子网始终由资产列表自动同步，不可手动编辑
  const assetSubnets = useMemo(
    () =>
      Array.from(new Set(assetList.map((r) => r.subnet).filter(Boolean))).sort((a, b) =>
        a.localeCompare(b, undefined, { numeric: true })
      ),
    [assetList]
  );

  const subnetCatalog = useMemo<SubnetCatalogItem[]>(() => {
    const map = new Map<string, SubnetCatalogItem>();
    customSubnets.forEach((s) => {
      map.set(s.cidr, s);
    });
    assetSubnets.forEach((cidr, idx) => {
      if (!map.has(cidr)) {
        const isExt = !isRfc1918Ip(cidr.split('/')[0]);
        map.set(cidr, {
          id: `asset-sn-${idx}-${cidr}`,
          name: isExt ? `公网业务段 (${cidr})` : `资产子网 (${cidr})`,
          cidr,
          zone: isExt ? '公网DMZ区' : '内网业务区',
        });
      }
    });
    return Array.from(map.values());
  }, [customSubnets, assetSubnets]);

  const addSubnetCatalogItem = useCallback(
    (input: {
      name: string;
      cidr: string;
      zone: string;
      networkType?: SubnetNetworkType;
      vlan?: string;
      passiveDiscovery?: boolean;
    }) => {
      const name = input.name.trim();
      const rawCidr = input.cidr.trim();
      const zone = input.zone.trim();
      const vlan = input.vlan?.trim() || undefined;
      const networkType: SubnetNetworkType = input.networkType === '公网' ? '公网' : '内网';
      const passiveDiscovery = input.passiveDiscovery ?? true;
      if (!zone) {
        return { ok: false, error: '请选择或输入安全域' };
      }
      if (!name) {
        return { ok: false, error: '请输入子网名称' };
      }
      const parsed = parseCidrOrIp(rawCidr);
      if (!parsed || !rawCidr.includes('/') || parsed.prefix < 8 || parsed.prefix > 32) {
        return { ok: false, error: '请输入合法网段格式（如 10.88.0.0/24）' };
      }
      const normalizedCidr = parsed.normalized;
      if (customSubnets.some((s) => s.cidr === normalizedCidr)) {
        return { ok: false, error: `子网地址 ${normalizedCidr} 已存在` };
      }
      const item: SubnetCatalogItem = {
        id: `sn-custom-${Date.now()}`,
        name,
        cidr: normalizedCidr,
        zone,
        networkType,
        vlan,
        passiveDiscovery,
      };
      setCustomSubnets((prev) => [item, ...prev]);
      return { ok: true, item };
    },
    [customSubnets]
  );

  const updateSubnetCatalogItem = useCallback(
    (
      id: string,
      input: {
        name: string;
        cidr: string;
        zone: string;
        networkType?: SubnetNetworkType;
        vlan?: string;
        passiveDiscovery?: boolean;
      }
    ) => {
      const target = customSubnets.find((s) => s.id === id);
      if (!target) {
        return { ok: false, error: '网段不存在或不可编辑' };
      }
      const name = input.name.trim();
      const rawCidr = input.cidr.trim();
      const zone = input.zone.trim();
      const vlan = input.vlan?.trim() || undefined;
      const networkType: SubnetNetworkType = input.networkType === '公网' ? '公网' : '内网';
      const passiveDiscovery = input.passiveDiscovery ?? true;
      if (!zone) {
        return { ok: false, error: '请选择或输入安全域' };
      }
      if (!name) {
        return { ok: false, error: '请输入子网名称' };
      }
      const parsed = parseCidrOrIp(rawCidr);
      if (!parsed || !rawCidr.includes('/') || parsed.prefix < 8 || parsed.prefix > 32) {
        return { ok: false, error: '请输入合法网段格式（如 10.88.0.0/24）' };
      }
      const normalizedCidr = parsed.normalized;
      if (customSubnets.some((s) => s.id !== id && s.cidr === normalizedCidr)) {
        return { ok: false, error: `子网地址 ${normalizedCidr} 已存在` };
      }
      const item: SubnetCatalogItem = {
        ...target,
        name,
        cidr: normalizedCidr,
        zone,
        networkType,
        vlan,
        passiveDiscovery,
      };
      setCustomSubnets((prev) => prev.map((s) => (s.id === id ? item : s)));
      return { ok: true, item };
    },
    [customSubnets]
  );

  const deleteSubnetCatalogItem = useCallback(
    (id: string) => {
      if (!customSubnets.some((s) => s.id === id)) {
        return { ok: false, error: '网段不存在或不可删除' };
      }
      setCustomSubnets((prev) => prev.filter((s) => s.id !== id));
      return { ok: true };
    },
    [customSubnets]
  );

  const appendLearningEvent = useCallback(
    (type: LearningScopeEvent['type'], summary: string, detail: string) => {
      const evt: LearningScopeEvent = {
        id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: formatBaselineTime(),
        type,
        summary,
        detail,
      };
      setLearningEvents((prev) => [evt, ...prev].slice(0, 30));
    },
    []
  );

  const startLearning = useCallback(() => {
    const now = formatBaselineTime();
    setLearningPhase('learning');
    setLearningStartedAt(now);
    setLearningEndedAt(null);
    appendLearningEvent(
      'phase_change',
      '已手动开始基线学习期',
      '不设到期日，手动结束前范围内新访问将自动记为正常基线，且不产生新资产 / 新端口 / 新源通知。'
    );
  }, [appendLearningEvent]);

  const endLearning = useCallback(() => {
    const now = formatBaselineTime();
    setLearningPhase('ended');
    setLearningEndedAt(now);
    appendLearningEvent(
      'phase_change',
      '已手动结束基线学习期',
      '已确认访问保持为基线；此后范围内新出现的访问将标为未确认并进入基线异常，工作台已启用新发现待确认视图。'
    );
  }, [appendLearningEvent]);

  const addAssetRecord = useCallback(
    (input: AddAssetInput): AddAssetResult => {
      const parsedIp = parseCidrOrIp(input.ip);
      if (!parsedIp || parsedIp.prefix !== 32) {
        return { ok: false, error: '请输入合法的 IPv4 地址（例如 198.51.100.88）' };
      }
      const cleanIp = input.ip.trim();
      const rawSubnet = input.subnet?.trim() || inferSubnet24FromIp(cleanIp);
      const parsedSubnet = parseCidrOrIp(rawSubnet);
      if (!parsedSubnet) {
        return { ok: false, error: '安全域（子网）格式不正确，请输入如 198.51.100.0/24' };
      }
      const normalizedSubnet = parsedSubnet.normalized.includes('/')
        ? parsedSubnet.normalized
        : `${parsedSubnet.normalized}/24`;

      const matchedCatalog = subnetCatalog.find((s) => s.cidr === normalizedSubnet);
      const cleanZone =
        input.securityZone?.trim() ||
        matchedCatalog?.zone ||
        (isRfc1918Ip(cleanIp) ? '内网业务区' : 'DMZ 接入区');
      const cleanSystemName = input.systemName.trim();
      if (!cleanSystemName) {
        return { ok: false, error: '请输入所属系统名称' };
      }
      const cleanOwner = input.owner.trim();
      if (!cleanOwner) {
        return { ok: false, error: '请输入资产负责人' };
      }

      const importanceLevel: AssetImportanceLevel =
        input.importanceLevel ||
        (input.criticality ? mapCriticalityToImportance(input.criticality) : '二级');
      const resolvedCriticality =
        input.criticality ?? mapImportanceToCriticality(importanceLevel);

      const inRfc1918 = isRfc1918Ip(cleanIp);
      const subnetAlreadyExists = assetSubnets.includes(normalizedSubnet);

      const nowShort = formatBaselineTime().slice(0, 16);
      const initialPorts: AssetListRecord['ports'] = [
        {
          port: 22,
          protocol: 'TCP',
          service: 'ssh',
          probeStatus: '存活',
          noAccessDays: 0,
          probeFailDays: 0,
          lastAccessAt: nowShort,
          lastProbeAt: nowShort,
        },
      ];
      const baseCriticalityScore =
        resolvedCriticality === '核心' ? 26 : resolvedCriticality === '重要' ? 16 : 8;
      const agentStatusVal = input.agentStatus ?? '未部署';
      const agentPenalty = agentStatusVal === '未部署' ? 22 : agentStatusVal === '离线' ? 14 : 0;
      const initialRiskScore = Math.min(96, Math.max(8, baseCriticalityScore + agentPenalty + 4));

      const cleanCustomFields: Record<string, string> = {};
      Object.entries(input.customFields ?? {}).forEach(([fieldId, val]) => {
        const trimmed = String(val ?? '').trim();
        if (trimmed) cleanCustomFields[fieldId] = trimmed;
      });

      const newAsset: AssetListRecord = {
        id: `AST-${Date.now().toString().slice(-4)}`,
        ip: cleanIp,
        name: input.name?.trim() || `host-${cleanIp.replace(/\./g, '-')}`,
        systemName: cleanSystemName,
        securityZone: cleanZone,
        subnet: normalizedSubnet,
        os: input.os?.trim() || 'Linux 5.15 LTS',
        osHost: input.osHost?.trim() || 'linux-custom',
        source: input.source ?? 'manual',
        baseRiskScore: initialRiskScore,
        riskScore: initialRiskScore,
        discoveredAt: nowShort,
        discoveredHoursAgo: 0,
        updatedAt: nowShort,
        updatedMinutesAgo: 0,
        category: input.category ?? '主机',
        criticality: resolvedCriticality,
        importanceLevel,
        owner: cleanOwner,
        agentStatus: agentStatusVal,
        ports: initialPorts,
        customFields: cleanCustomFields,
        isZombie: 0,
        noAccessZombie: 0,
        inactivePortZombie: 0,
        noAccessDays: 0,
        probeFailDays: 0,
        lastAccessAt: nowShort,
      };

      // 仅写入资产表，不自动产生访问关系，也不触发历史流量回溯补学
      setAssetList((prev) => [newAsset, ...prev]);

      if (inRfc1918) {
        appendLearningEvent(
          'asset_added',
          `新增资产 ${newAsset.ip}（属 RFC1918 私网）`,
          `已写入资产台账，不自动生成访问关系；因该 IP 属 RFC1918 私网，原本已在学习范围内。`
        );
      } else if (!subnetAlreadyExists) {
        appendLearningEvent(
          'asset_added',
          `新增资产 ${newAsset.ip}，子网 ${normalizedSubnet} 并入范围`,
          `自保存成功起 ${normalizedSubnet} 已并入学习范围；加入前的历史流量不回溯补学，之后命中的访问将按当前阶段处理。`
        );
      } else {
        appendLearningEvent(
          'asset_added',
          `新增资产 ${newAsset.ip}（子网 ${normalizedSubnet} 已在范围内）`,
          `已写入资产台账，不自动生成访问关系，后续真实流量命中后按当前阶段入库。`
        );
      }

      return {
        ok: true,
        asset: newAsset,
        inRfc1918,
        subnetAdded: !inRfc1918 && !subnetAlreadyExists,
      };
    },
    [assetSubnets, subnetCatalog, appendLearningEvent]
  );

  const updateAssetRecord = useCallback(
    (input: UpdateAssetInput): UpdateAssetResult => {
      const existing = assetList.find((a) => a.id === input.id);
      if (!existing) {
        return { ok: false, error: '未找到要编辑的资产记录' };
      }
      const parsedIp = parseCidrOrIp(input.ip);
      if (!parsedIp || parsedIp.prefix !== 32) {
        return { ok: false, error: '请输入合法的 IPv4 地址（例如 10.24.18.14）' };
      }
      const cleanIp = input.ip.trim();
      const rawSubnet = input.subnet.trim() || inferSubnet24FromIp(cleanIp);
      const parsedSubnet = parseCidrOrIp(rawSubnet);
      if (!parsedSubnet) {
        return { ok: false, error: '安全域（子网）格式不正确，请输入如 10.24.18.0/24' };
      }
      const normalizedSubnet = parsedSubnet.normalized.includes('/')
        ? parsedSubnet.normalized
        : `${parsedSubnet.normalized}/24`;
      const matchedCatalog = subnetCatalog.find((s) => s.cidr === normalizedSubnet);
      const cleanZone =
        input.securityZone?.trim() ||
        matchedCatalog?.zone ||
        existing.securityZone;
      const cleanSystemName = input.systemName.trim() || existing.systemName;
      const cleanName = input.name?.trim() || existing.name;
      const cleanOs = input.os?.trim() || existing.os;
      const cleanOsHost = input.osHost?.trim() || existing.osHost;
      const cleanOwner = input.owner.trim() || existing.owner;
      const importanceLevel = input.importanceLevel || existing.importanceLevel;
      const resolvedCriticality =
        input.criticality ?? mapImportanceToCriticality(importanceLevel);
      const nowShort = formatBaselineTime().slice(0, 16);

      const matchedAssetExposures = matchAssetExposures(
        { ip: cleanIp, name: cleanName },
        exposureAssets
      );
      const exposedPortCount = existing.ports.filter(
        (p) => matchPortExposures(p.port, matchedAssetExposures).length > 0
      ).length;

      const nextBaseRiskScore = computeAssetRiskScore({
        criticality: resolvedCriticality,
        ports: existing.ports,
        exposedPortCount,
        agentStatus: input.agentStatus,
        os: cleanOs,
      });

      const nextCustomFields: Record<string, string> = {};
      Object.entries(input.customFields ?? existing.customFields).forEach(([fieldId, val]) => {
        const trimmed = String(val ?? '').trim();
        if (trimmed) nextCustomFields[fieldId] = trimmed;
      });

      const updatedAsset: AssetListRecord = {
        ...existing,
        ip: cleanIp,
        name: cleanName,
        systemName: cleanSystemName,
        securityZone: cleanZone,
        subnet: normalizedSubnet,
        os: cleanOs,
        osHost: cleanOsHost,
        category: input.category ?? existing.category,
        criticality: resolvedCriticality,
        importanceLevel,
        owner: cleanOwner,
        agentStatus: input.agentStatus,
        customFields: nextCustomFields,
        baseRiskScore: nextBaseRiskScore,
        riskScore: existing.inactivePortZombie === 1 ? 0 : nextBaseRiskScore,
        updatedAt: nowShort,
        updatedMinutesAgo: 0,
      };

      setAssetList((prev) => prev.map((a) => (a.id === input.id ? updatedAsset : a)));

      return { ok: true, asset: updatedAsset };
    },
    [assetList, subnetCatalog]
  );

  const deleteAssetRecord = useCallback(
    (id: string): AssetListRecord | null => {
      const target = assetList.find((a) => a.id === id) ?? null;
      if (!target) return null;
      setAssetList((prev) => prev.filter((a) => a.id !== id));
      setZombieSyncCache((prev) => {
        if (!prev[id]) return prev;
        const copy = { ...prev };
        delete copy[id];
        return copy;
      });
      return target;
    },
    [assetList]
  );

  const customFieldCategories = useMemo(() => {
    const set = new Set<string>(DEFAULT_CUSTOM_FIELD_CATEGORIES);
    customAssetFields.forEach((f) => {
      if (f.category.trim()) set.add(f.category.trim());
    });
    return Array.from(set);
  }, [customAssetFields]);

  const addCustomAssetField = useCallback(
    (input: SaveCustomFieldInput): CustomFieldMutationResult => {
      const cleanLabel = input.label.trim();
      if (!cleanLabel) {
        return { ok: false, error: '请输入字段名称' };
      }
      if (
        customAssetFields.some(
          (f) => f.label.trim().toLowerCase() === cleanLabel.toLowerCase()
        )
      ) {
        return { ok: false, error: `自定义字段「${cleanLabel}」已存在，请更换名称` };
      }
      const cleanCategory = input.category?.trim() || '自定义扩展';
      const cleanedOptions =
        input.fieldType === 'select'
          ? (input.options ?? []).map((o) => o.trim()).filter(Boolean)
          : undefined;
      if (input.fieldType === 'select' && (!cleanedOptions || cleanedOptions.length === 0)) {
        return { ok: false, error: '下拉选项类型至少需要配置 1 个可选值' };
      }

      const nowShort = formatBaselineTime().slice(0, 16);
      const newField: AssetCustomFieldDef = {
        id: `cf-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        key: `custom_${Date.now().toString(36)}`,
        label: cleanLabel,
        category: cleanCategory,
        fieldType: input.fieldType,
        options: cleanedOptions,
        required: Boolean(input.required),
        placeholder: input.placeholder?.trim() || undefined,
        defaultValue: input.defaultValue?.trim() || undefined,
        description: input.description?.trim() || undefined,
        createdAt: nowShort,
        updatedAt: nowShort,
      };
      setCustomAssetFields((prev) => [...prev, newField]);
      return { ok: true, field: newField };
    },
    [customAssetFields]
  );

  const updateCustomAssetField = useCallback(
    (id: string, input: SaveCustomFieldInput): CustomFieldMutationResult => {
      const existing = customAssetFields.find((f) => f.id === id);
      if (!existing) {
        return { ok: false, error: '未找到要编辑的自定义字段' };
      }
      const cleanLabel = input.label.trim();
      if (!cleanLabel) {
        return { ok: false, error: '请输入字段名称' };
      }
      if (
        customAssetFields.some(
          (f) => f.id !== id && f.label.trim().toLowerCase() === cleanLabel.toLowerCase()
        )
      ) {
        return { ok: false, error: `自定义字段「${cleanLabel}」已存在，请更换名称` };
      }
      const cleanCategory = input.category?.trim() || existing.category || '自定义扩展';
      const cleanedOptions =
        input.fieldType === 'select'
          ? (input.options ?? []).map((o) => o.trim()).filter(Boolean)
          : undefined;
      if (input.fieldType === 'select' && (!cleanedOptions || cleanedOptions.length === 0)) {
        return { ok: false, error: '下拉选项类型至少需要配置 1 个可选值' };
      }

      const nowShort = formatBaselineTime().slice(0, 16);
      const updated: AssetCustomFieldDef = {
        ...existing,
        label: cleanLabel,
        category: cleanCategory,
        fieldType: input.fieldType,
        options: cleanedOptions,
        required: Boolean(input.required),
        placeholder: input.placeholder?.trim() || undefined,
        defaultValue: input.defaultValue?.trim() || undefined,
        description: input.description?.trim() || undefined,
        updatedAt: nowShort,
      };
      setCustomAssetFields((prev) => prev.map((f) => (f.id === id ? updated : f)));
      return { ok: true, field: updated };
    },
    [customAssetFields]
  );

  const deleteCustomAssetField = useCallback(
    (id: string): AssetCustomFieldDef | null => {
      const target = customAssetFields.find((f) => f.id === id) ?? null;
      if (!target) return null;
      setCustomAssetFields((prev) => prev.filter((f) => f.id !== id));
      setAssetList((prev) =>
        prev.map((asset) => {
          if (!asset.customFields || !(id in asset.customFields)) return asset;
          const nextCustom = { ...asset.customFields };
          delete nextCustom[id];
          return { ...asset, customFields: nextCustom };
        })
      );
      return target;
    },
    [customAssetFields]
  );

  const addCustomVulnField = useCallback(
    (input: SaveVulnCustomFieldInput): VulnCustomFieldMutationResult => {
      const cleanLabel = input.label.trim();
      if (!cleanLabel) {
        return { ok: false, error: '请输入字段名称' };
      }
      if (
        customVulnFields.some(
          (f) => f.label.trim().toLowerCase() === cleanLabel.toLowerCase()
        )
      ) {
        return { ok: false, error: `自定义字段「${cleanLabel}」已存在，请更换名称` };
      }
      const cleanedOptions =
        input.fieldType === 'select' || input.fieldType === 'tags'
          ? (input.options ?? []).map((o) => o.trim()).filter(Boolean)
          : undefined;
      if (input.fieldType === 'select' && (!cleanedOptions || cleanedOptions.length === 0)) {
        return { ok: false, error: '下拉单选类型至少需要配置 1 个可选值' };
      }

      const nowShort = formatBaselineTime().slice(0, 16);
      const newField: VulnCustomFieldDef = {
        id: `vcf-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        key: `vuln_custom_${Date.now().toString(36)}`,
        label: cleanLabel,
        fieldType: input.fieldType,
        options: cleanedOptions,
        required: Boolean(input.required),
        placeholder: input.placeholder?.trim() || undefined,
        defaultValue: input.defaultValue?.trim() || undefined,
        description: input.description?.trim() || undefined,
        createdAt: nowShort,
        updatedAt: nowShort,
      };
      setCustomVulnFields((prev) => [...prev, newField]);
      return { ok: true, field: newField };
    },
    [customVulnFields]
  );

  const updateCustomVulnField = useCallback(
    (id: string, input: SaveVulnCustomFieldInput): VulnCustomFieldMutationResult => {
      const existing = customVulnFields.find((f) => f.id === id);
      if (!existing) {
        return { ok: false, error: '未找到要编辑的自定义字段' };
      }
      const cleanLabel = input.label.trim();
      if (!cleanLabel) {
        return { ok: false, error: '请输入字段名称' };
      }
      if (
        customVulnFields.some(
          (f) => f.id !== id && f.label.trim().toLowerCase() === cleanLabel.toLowerCase()
        )
      ) {
        return { ok: false, error: `自定义字段「${cleanLabel}」已存在，请更换名称` };
      }
      const cleanedOptions =
        input.fieldType === 'select' || input.fieldType === 'tags'
          ? (input.options ?? []).map((o) => o.trim()).filter(Boolean)
          : undefined;
      if (input.fieldType === 'select' && (!cleanedOptions || cleanedOptions.length === 0)) {
        return { ok: false, error: '下拉单选类型至少需要配置 1 个可选值' };
      }

      const nowShort = formatBaselineTime().slice(0, 16);
      const updated: VulnCustomFieldDef = {
        ...existing,
        label: cleanLabel,
        fieldType: input.fieldType,
        options: cleanedOptions,
        required: Boolean(input.required),
        placeholder: input.placeholder?.trim() || undefined,
        defaultValue: input.defaultValue?.trim() || undefined,
        description: input.description?.trim() || undefined,
        updatedAt: nowShort,
      };
      setCustomVulnFields((prev) => prev.map((f) => (f.id === id ? updated : f)));
      return { ok: true, field: updated };
    },
    [customVulnFields]
  );

  const deleteCustomVulnField = useCallback(
    (id: string): VulnCustomFieldDef | null => {
      const target = customVulnFields.find((f) => f.id === id) ?? null;
      if (!target) return null;
      setCustomVulnFields((prev) => prev.filter((f) => f.id !== id));
      setVulnRecords((prev) =>
        prev.map((rec) => {
          if (!rec.customFields || !(id in rec.customFields)) return rec;
          const nextCustom = { ...rec.customFields };
          delete nextCustom[id];
          return {
            ...rec,
            tags: id === VULN_TAGS_FIELD_ID ? [] : rec.tags,
            customFields: nextCustom,
          };
        })
      );
      return target;
    },
    [customVulnFields]
  );

  const updateVulnCustomFields = useCallback(
    (vulnId: string, nextFields: Record<string, string>) => {
      const cleaned: Record<string, string> = {};
      Object.entries(nextFields).forEach(([k, v]) => {
        const trimmed = String(v ?? '').trim();
        if (trimmed) cleaned[k] = trimmed;
      });
      setVulnRecords((prev) =>
        prev.map((rec) => {
          if (rec.id !== vulnId) return rec;
          const syncedTags =
            VULN_TAGS_FIELD_ID in cleaned
              ? parseTagFieldValue(cleaned[VULN_TAGS_FIELD_ID])
              : customVulnFields.some((f) => f.id === VULN_TAGS_FIELD_ID)
                ? []
                : rec.tags;
          const syncedBiz = cleaned[VULN_BIZ_UNIT_FIELD_ID] || rec.businessUnit;
          const syncedOwner = cleaned[VULN_OWNER_FIELD_ID] || rec.owner;
          return {
            ...rec,
            tags: syncedTags,
            businessUnit: syncedBiz,
            owner: syncedOwner,
            customFields: cleaned,
          };
        })
      );
    },
    [customVulnFields]
  );

  /**
   * 管理员保存僵尸判定配置后：
   * - 立刻按新阈值重算当前僵尸标记
   * - 不清零已有累计天数
   * - 不重新扫流量，仅用现有累计天数与新阈值比对
   */
  const updateZombieConfig = useCallback(
    (nextConfig: ZombieConfig) => {
      const sanitized: ZombieConfig = {
        noAccessThresholdDays: Math.max(1, Math.round(nextConfig.noAccessThresholdDays)),
        inactivePortThresholdDays: Math.max(3, Math.round(nextConfig.inactivePortThresholdDays)),
        probeEnabled: nextConfig.probeEnabled,
      };
      setZombieConfig(sanitized);

      let zombieCount = 0;
      setAssetList((prev) =>
        prev.map((asset) => {
          const evaluated = evaluateZombieFields(
            {
              noAccessDays: asset.noAccessDays,
              probeFailDays: asset.probeFailDays,
              baseRiskScore: asset.baseRiskScore,
            },
            sanitized
          );
          if (evaluated.isZombie === 1) zombieCount += 1;
          return {
            ...asset,
            isZombie: evaluated.isZombie,
            noAccessZombie: evaluated.noAccessZombie,
            inactivePortZombie: evaluated.inactivePortZombie,
            riskScore: evaluated.riskScore,
          };
        })
      );

      // 同步清理或更新已有缓存，保证新阈值与本地结果一致
      setZombieSyncCache({});
      return { zombieCount };
    },
    []
  );

  /**
   * 详情页端口验证 / 存活验证（乐观更新 + 本地缓存 + 延迟服务端校对）
   * - has_traffic: 发现近期有访问 -> 三个字段全部清 0，恢复风险分与攻击面
   * - port_alive_only: 仅探通端口但无近期访问 -> 仅清 inactivePortZombie=0，isZombie 按 noAccessZombie 决定
   * - inconclusive: 验证无结论 -> 三个字段保持不动
   */
  const verifyAssetZombiePorts = useCallback(
    (assetId: string, conclusion: ZombieVerifyConclusion): VerifyZombiePortsResult => {
      const target = assetList.find((a) => a.id === assetId);
      if (!target) {
        return { ok: false, conclusion };
      }

      const nowFull = formatBaselineTime();
      const nowShort = nowFull.slice(0, 16);

      const nextNoAccessZombie: 0 | 1 =
        conclusion === 'has_traffic' ? 0 : target.noAccessZombie;
      const nextInactivePortZombie: 0 | 1 =
        conclusion === 'has_traffic' || conclusion === 'port_alive_only'
          ? 0
          : target.inactivePortZombie;
      const nextIsZombie: 0 | 1 =
        nextNoAccessZombie === 1 || nextInactivePortZombie === 1 ? 1 : 0;

      const nextNoAccessDays = conclusion === 'has_traffic' ? 0 : target.noAccessDays;
      const nextProbeFailDays =
        conclusion === 'has_traffic' || conclusion === 'port_alive_only'
          ? 0
          : target.probeFailDays;
      const nextRiskScore = nextInactivePortZombie === 1 ? 0 : target.baseRiskScore;

      const nextPorts = target.ports.map((p) => ({
        ...p,
        probeStatus:
          conclusion === 'has_traffic' || conclusion === 'port_alive_only'
            ? p.probeStatus === '已收敛'
              ? ('已收敛' as const)
              : ('存活' as const)
            : p.probeStatus,
        noAccessDays: conclusion === 'has_traffic' ? 0 : p.noAccessDays,
        probeFailDays:
          conclusion === 'has_traffic' || conclusion === 'port_alive_only'
            ? 0
            : p.probeFailDays,
        lastAccessAt: conclusion === 'has_traffic' ? nowShort : p.lastAccessAt,
        lastProbeAt: nowShort,
      }));

      const optimisticAsset: AssetListRecord = {
        ...target,
        isZombie: nextIsZombie,
        noAccessZombie: nextNoAccessZombie,
        inactivePortZombie: nextInactivePortZombie,
        noAccessDays: nextNoAccessDays,
        probeFailDays: nextProbeFailDays,
        lastAccessAt: conclusion === 'has_traffic' ? nowShort : target.lastAccessAt,
        riskScore: nextRiskScore,
        updatedAt: nowShort,
        updatedMinutesAgo: 0,
        ports: nextPorts,
      };

      // 1. 立刻乐观更新本地资产状态
      setAssetList((prev) => prev.map((a) => (a.id === assetId ? optimisticAsset : a)));

      // 2. 写入本地缓存，并打上「列表需要同步」标记
      const cacheEntry: ZombieSyncCacheEntry = {
        assetId,
        isZombie: nextIsZombie,
        noAccessZombie: nextNoAccessZombie,
        inactivePortZombie: nextInactivePortZombie,
        needsListSync: true,
        verifiedAt: nowFull,
        conclusion,
      };
      setZombieSyncCache((prev) => ({
        ...prev,
        [assetId]: cacheEntry,
      }));

      // 3. 模拟短暂延迟后的服务端拉取校对：本地已证明的「有访问 / 已存活」优先（原因取交集，取消以缓存为准）
      window.setTimeout(() => {
        const syncedAt = formatBaselineTime();
        setZombieSyncCache((prev) => {
          const currentCache = prev[assetId];
          if (!currentCache) return prev;
          return {
            ...prev,
            [assetId]: {
              ...currentCache,
              serverSyncedAt: syncedAt,
            },
          };
        });

        setAssetList((prev) =>
          prev.map((asset) => {
            if (asset.id !== assetId) return asset;
            // 模拟接口短暂返回延迟前的旧值（由 target 代表旧服务端快照）
            const serverSnapshot = target;
            if (cacheEntry.isZombie === 0) {
              return {
                ...asset,
                isZombie: 0,
                noAccessZombie: 0,
                inactivePortZombie: 0,
                riskScore: asset.baseRiskScore,
              };
            }
            const mergedNoAccess: 0 | 1 =
              serverSnapshot.noAccessZombie === 1 && cacheEntry.noAccessZombie === 1 ? 1 : 0;
            const mergedInactivePort: 0 | 1 =
              serverSnapshot.inactivePortZombie === 1 && cacheEntry.inactivePortZombie === 1
                ? 1
                : 0;
            const mergedIsZombie: 0 | 1 =
              mergedNoAccess === 1 || mergedInactivePort === 1 ? 1 : 0;
            return {
              ...asset,
              isZombie: mergedIsZombie,
              noAccessZombie: mergedNoAccess,
              inactivePortZombie: mergedInactivePort,
              riskScore: mergedInactivePort === 1 ? 0 : asset.baseRiskScore,
            };
          })
        );
      }, 360);

      return { ok: true, conclusion, asset: optimisticAsset };
    },
    [assetList]
  );

  /**
   * 返回列表时用本地缓存校正主列表与僵尸面板（原因取交集，取消以缓存为准），并清除 needsListSync 标记
   */
  const flushZombieListSync = useCallback((): number => {
    const pendingEntries = Object.values(zombieSyncCache).filter((entry) => entry.needsListSync);
    if (pendingEntries.length === 0) return 0;

    const entryMap = new Map(pendingEntries.map((e) => [e.assetId, e]));
    setAssetList((prev) =>
      prev.map((asset) => {
        const cache = entryMap.get(asset.id);
        if (!cache) return asset;
        if (cache.isZombie === 0) {
          return {
            ...asset,
            isZombie: 0,
            noAccessZombie: 0,
            inactivePortZombie: 0,
            riskScore: asset.baseRiskScore,
          };
        }
        const mergedNoAccess: 0 | 1 =
          asset.noAccessZombie === 1 && cache.noAccessZombie === 1 ? 1 : 0;
        const mergedInactivePort: 0 | 1 =
          asset.inactivePortZombie === 1 && cache.inactivePortZombie === 1 ? 1 : 0;
        const mergedIsZombie: 0 | 1 =
          mergedNoAccess === 1 || mergedInactivePort === 1 ? 1 : 0;
        return {
          ...asset,
          isZombie: mergedIsZombie,
          noAccessZombie: mergedNoAccess,
          inactivePortZombie: mergedInactivePort,
          riskScore: mergedInactivePort === 1 ? 0 : asset.baseRiskScore,
        };
      })
    );

    setZombieSyncCache((prev) => {
      const next = { ...prev };
      pendingEntries.forEach((entry) => {
        next[entry.assetId] = {
          ...entry,
          needsListSync: false,
        };
      });
      return next;
    });

    return pendingEntries.length;
  }, [zombieSyncCache]);

  const addPublicAccessSource = useCallback(
    (value: string, label = ''): PublicSourceMutationResult => {
      if (publicAccessSources.length >= MAX_PUBLIC_ACCESS_SOURCES) {
        return {
          ok: false,
          error: `公网访问源最多只能存储 ${MAX_PUBLIC_ACCESS_SOURCES} 个，请先删除或编辑已有条目`,
        };
      }
      const parsed = parseCidrOrIp(value);
      if (!parsed) {
        return { ok: false, error: '请输入合法的公网 IPv4 或 CIDR（如 203.0.113.5 或 198.51.100.0/24）' };
      }
      if (isRfc1918Ip(value.split('/')[0])) {
        return { ok: false, error: 'RFC1918 私网段已内置在学习范围内，无需添加到公网访问源列表' };
      }
      const normalized = parsed.normalized;
      if (publicAccessSources.some((s) => s.value === normalized)) {
        return { ok: false, error: `公网访问源 ${normalized} 已存在于列表中` };
      }
      const now = formatBaselineTime();
      const entry: PublicAccessSource = {
        id: `pub-src-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        value: normalized,
        label: label.trim() || '自定义公网访问源',
        updatedAt: now,
      };
      setPublicAccessSources((prev) => [...prev, entry]);
      appendLearningEvent(
        'public_source_changed',
        `新增公网访问源 ${normalized}`,
        `备注：${entry.label}（当前 ${publicAccessSources.length + 1} / ${MAX_PUBLIC_ACCESS_SOURCES}）`
      );
      return { ok: true };
    },
    [publicAccessSources, appendLearningEvent]
  );

  const updatePublicAccessSource = useCallback(
    (id: string, value: string, label = ''): PublicSourceMutationResult => {
      const parsed = parseCidrOrIp(value);
      if (!parsed) {
        return { ok: false, error: '请输入合法的公网 IPv4 或 CIDR（如 203.0.113.5 或 198.51.100.0/24）' };
      }
      if (isRfc1918Ip(value.split('/')[0])) {
        return { ok: false, error: 'RFC1918 私网段已内置覆盖，公网访问源仅填写公网 IP/网段' };
      }
      const normalized = parsed.normalized;
      if (publicAccessSources.some((s) => s.id !== id && s.value === normalized)) {
        return { ok: false, error: `公网访问源 ${normalized} 已存在于列表中` };
      }
      const now = formatBaselineTime();
      setPublicAccessSources((prev) =>
        prev.map((s) =>
          s.id === id
            ? { ...s, value: normalized, label: label.trim() || s.label, updatedAt: now }
            : s
        )
      );
      appendLearningEvent(
        'public_source_changed',
        `编辑公网访问源 ${normalized}`,
        `备注已更新为：${label.trim() || '自定义公网访问源'}`
      );
      return { ok: true };
    },
    [publicAccessSources, appendLearningEvent]
  );

  const removePublicAccessSource = useCallback(
    (id: string) => {
      const target = publicAccessSources.find((s) => s.id === id);
      setPublicAccessSources((prev) => prev.filter((s) => s.id !== id));
      if (target) {
        appendLearningEvent(
          'public_source_changed',
          `移除公网访问源 ${target.value}`,
          `已从公网访问源白名单中移出（剩余 ${Math.max(0, publicAccessSources.length - 1)} / ${MAX_PUBLIC_ACCESS_SOURCES}）`
        );
      }
    },
    [publicAccessSources, appendLearningEvent]
  );

  const observeTrafficFlow = useCallback(
    (input: ObserveFlowInput): ObserveFlowResult => {
      const srcParsed = parseCidrOrIp(input.srcIp);
      const dstParsed = parseCidrOrIp(input.dstIp);
      if (!srcParsed || srcParsed.prefix !== 32 || !dstParsed || dstParsed.prefix !== 32) {
        return {
          outcome: 'out_of_scope',
          message: '请输入合法的源 IPv4 与目的 IPv4 地址。',
        };
      }
      const srcIp = input.srcIp.trim();
      const dstIp = input.dstIp.trim();
      const port = Number(input.dstPort) || 0;

      const srcMatch = matchIpInLearningScope(srcIp, assetSubnets, publicAccessSources);
      const dstMatch = matchIpInLearningScope(dstIp, assetSubnets, publicAccessSources);

      if (!srcMatch.matched || !dstMatch.matched) {
        const missingSide = !srcMatch.matched && !dstMatch.matched
          ? `源 IP（${srcIp}）与目的 IP（${dstIp}）`
          : !srcMatch.matched
            ? `源 IP（${srcIp}）`
            : `目的 IP（${dstIp}）`;
        appendLearningEvent(
          'flow_ignored',
          `未写入访问关系：${srcIp} → ${dstIp}:${port}`,
          `${missingSide}不在学习范围（标准私网 / 资产子网 / 公网访问源）内，按规则不写入。`
        );
        return {
          outcome: 'out_of_scope',
          message: `${missingSide}不在学习范围内，任一端不在范围内的访问不写入访问关系。`,
        };
      }

      if (learningPhase === 'not_started') {
        return {
          outcome: 'not_started',
          message: '当前尚未开启学习期，请先点击「开始学习」以建立访问基线。',
        };
      }

      const now = formatBaselineTime();
      const scopeHint = `${srcMatch.sourceType} → ${dstMatch.sourceType}`;
      const existing = baselineRelations.find(
        (r) =>
          r.srcIp === srcIp &&
          r.dstIp === dstIp &&
          r.dstPort === port &&
          r.protocol === input.protocol
      );

      if (learningPhase === 'learning') {
        if (existing) {
          const updated: BaselineAccessRelation = {
            ...existing,
            confirmStatus: 'confirmed',
            lastSeenAt: now,
            hitCount: existing.hitCount + 1,
            scopeHint,
          };
          setBaselineRelations((prev) => prev.map((r) => (r.id === existing.id ? updated : r)));
          appendLearningEvent(
            'flow_learned',
            `学习期命中基线：${srcIp} → ${dstIp}:${port}`,
            `两端均在范围内（${scopeHint}），保持为已确认正常基线，不产生异常或新发现通知。`
          );
          return {
            outcome: 'learned_confirmed',
            message: `学习期内两端均在范围内（${scopeHint}），已自动记录为已确认（正常基线），不产生异常通知。`,
            relation: updated,
          };
        }

        const created: BaselineAccessRelation = {
          id: `br-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          srcIp,
          dstIp,
          dstPort: port,
          protocol: input.protocol,
          appProtocol: input.appProtocol?.trim() || undefined,
          confirmStatus: 'confirmed',
          scopeHint,
          firstSeenAt: now,
          lastSeenAt: now,
          hitCount: 1,
          createdPhase: 'learning',
        };
        setBaselineRelations((prev) => [created, ...prev]);
        appendLearningEvent(
          'flow_learned',
          `学习期自动收敛基线：${srcIp} → ${dstIp}:${port}`,
          `已写入访问关系并直接标为「已确认（正常基线）」（${scopeHint}），不进基线异常。`
        );
        return {
          outcome: 'learned_confirmed',
          message: `学习期内两端均在范围内（${scopeHint}），已写入访问关系并直接标为已确认（正常基线）。`,
          relation: created,
        };
      }

      // learningPhase === 'ended'
      if (existing && existing.confirmStatus === 'confirmed') {
        const updated: BaselineAccessRelation = {
          ...existing,
          lastSeenAt: now,
          hitCount: existing.hitCount + 1,
        };
        setBaselineRelations((prev) => prev.map((r) => (r.id === existing.id ? updated : r)));
        return {
          outcome: 'baseline_hit',
          message: `命中已确认基线（${srcIp} → ${dstIp}:${port}），正常放行且无需重新确认。`,
          relation: updated,
        };
      }

      if (existing && existing.confirmStatus === 'unconfirmed') {
        const updated: BaselineAccessRelation = {
          ...existing,
          lastSeenAt: now,
          hitCount: existing.hitCount + 1,
        };
        setBaselineRelations((prev) => prev.map((r) => (r.id === existing.id ? updated : r)));
        return {
          outcome: 'anomaly_unconfirmed',
          message: `该访问仍处于「未确认（基线异常）」状态，请人工确认后纳入基线。`,
          relation: updated,
        };
      }

      const anomaly: BaselineAccessRelation = {
        id: `br-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
        srcIp,
        dstIp,
        dstPort: port,
        protocol: input.protocol,
        appProtocol: input.appProtocol?.trim() || undefined,
        confirmStatus: 'unconfirmed',
        scopeHint,
        firstSeenAt: now,
        lastSeenAt: now,
        hitCount: 1,
        createdPhase: 'ended',
      };
      setBaselineRelations((prev) => [anomaly, ...prev]);
      appendLearningEvent(
        'flow_anomaly',
        `学习期后新增未确认访问：${srcIp} → ${dstIp}:${port}`,
        `两端均在当前范围（${scopeHint}），已入库并标为「未确认」，进入基线异常等待人工确认。`
      );
      return {
        outcome: 'anomaly_unconfirmed',
        message: `学习已结束：新访问落在范围内（${scopeHint}），已入库并标为「未确认」，进入基线异常与工作台待确认。`,
        relation: anomaly,
      };
    },
    [assetSubnets, publicAccessSources, learningPhase, baselineRelations, appendLearningEvent]
  );

  const confirmBaselineRelation = useCallback(
    (id: string) => {
      const target = baselineRelations.find((r) => r.id === id);
      setBaselineRelations((prev) =>
        prev.map((r) => (r.id === id ? { ...r, confirmStatus: 'confirmed' } : r))
      );
      if (target) {
        appendLearningEvent(
          'flow_learned',
          `人工确认基线：${target.srcIp} → ${target.dstIp}:${target.dstPort}`,
          `已从基线异常确认为正常基线。`
        );
      }
    },
    [baselineRelations, appendLearningEvent]
  );

  const confirmAllBaselineRelations = useCallback(() => {
    const unconfirmedCount = baselineRelations.filter((r) => r.confirmStatus === 'unconfirmed').length;
    if (unconfirmedCount === 0) return 0;
    setBaselineRelations((prev) =>
      prev.map((r) =>
        r.confirmStatus === 'unconfirmed' ? { ...r, confirmStatus: 'confirmed' } : r
      )
    );
    appendLearningEvent(
      'flow_learned',
      `批量确认 ${unconfirmedCount} 条基线异常`,
      `已全部标为已确认正常基线。`
    );
    return unconfirmedCount;
  }, [baselineRelations, appendLearningEvent]);

  const upsertScanTask = useCallback((task: ScanTaskRecord) => {
    setScanTasks((prev) => {
      const exists = prev.some((t) => t.id === task.id);
      if (exists) {
        return prev.map((t) => (t.id === task.id ? task : t));
      }
      return [task, ...prev];
    });
  }, []);

  const ingestVulnsFromIntel = useCallback(
    (incoming: VulnerabilityRecord[]): IngestVulnsResult => {
      let addedCount = 0;
      let skippedCount = 0;
      let upgradedCount = 0;
      const newlyAddedRecords: VulnerabilityRecord[] = [];

      setVulnRecords((prev) => {
        const next = [...prev];
        for (const rec of incoming) {
          const port = rec.ports[0] ?? '';
          const key = buildDedupKey(rec.cveId, rec.assetIp, port);
          const idx = next.findIndex(
            (existing) =>
              buildDedupKey(existing.cveId, existing.assetIp, existing.ports[0] ?? '') === key
          );
          if (idx !== -1) {
            if (next[idx].status === 'pending' && rec.status === 'unfixed') {
              next[idx] = {
                ...next[idx],
                status: 'unfixed',
                cwe: rec.cwe,
                sourceLabel: rec.sourceLabel,
                verificationHint: rec.verificationHint,
                summary: rec.summary,
                timeline: [...rec.timeline, ...next[idx].timeline],
              };
              upgradedCount += 1;
            } else {
              skippedCount += 1;
            }
          } else {
            next.unshift(rec);
            newlyAddedRecords.push(rec);
            addedCount += 1;
          }
        }
        return next;
      });

      if (newlyAddedRecords.length > 0) {
        setAssetVulns((prev) => {
          const next = [...prev];
          for (const rec of newlyAddedRecords) {
            const existsInAsset = next.some(
              (a) =>
                a.cve.toUpperCase() === rec.cveId.toUpperCase() && a.ip === rec.assetIp
            );
            if (!existsInAsset) {
              next.unshift({
                id: rec.id,
                cve: rec.cveId,
                assetName: rec.assetName,
                ip: rec.assetIp,
                package: rec.affectedPackage,
                severity: rec.severity,
                cvss: rec.cvss,
                slaRemaining: `${rec.slaRemainingHours} 小时`,
                patchStatus: '待修复',
              });
            }
          }
          return next;
        });
      }

      return { addedCount, skippedCount, upgradedCount };
    },
    []
  );

  const updateAssetVulnPatchStatus = useCallback(
    (id: string, nextStatus: AssetVulnRecord['patchStatus']) => {
      setAssetVulns((prev) =>
        prev.map((item) => (item.id === id ? { ...item, patchStatus: nextStatus } : item))
      );
    },
    []
  );

  const updateVulnStatus = useCallback((ids: string[], nextStatus: AssetVulnEditStatus) => {
    if (ids.length === 0) return;
    const idSet = new Set(ids);
    const nowLabel =
      nextStatus === 'fixed'
        ? '已修复'
        : nextStatus === 'contained'
          ? '已收敛'
          : nextStatus === 'ignored'
            ? '已忽略'
            : '未修复';
    const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');

    setVulnRecords((prev) =>
      prev.map((item) => {
        if (!idSet.has(item.id) || item.status === nextStatus) return item;
        return {
          ...item,
          status: nextStatus,
          timeline: [
            {
              id: `status-${item.id}-${Date.now()}`,
              timestamp: stamp,
              actor: '安全运营',
              role: '状态变更',
              action: `将漏洞状态更新为「${nowLabel}」`,
              detail: `人工调整状态：${item.status} → ${nextStatus}`,
              tone:
                nextStatus === 'fixed' || nextStatus === 'contained'
                  ? 'success'
                  : nextStatus === 'ignored'
                    ? 'neutral'
                    : 'warning',
            },
            ...item.timeline,
          ],
        };
      })
    );

    const assetPatch: AssetVulnRecord['patchStatus'] =
      nextStatus === 'fixed' || nextStatus === 'contained'
        ? '已下发补丁'
        : nextStatus === 'ignored'
          ? '已忽略'
          : '待修复';
    setAssetVulns((prev) =>
      prev.map((item) => (idSet.has(item.id) ? { ...item, patchStatus: assetPatch } : item))
    );
  }, []);

  const addVulnRecord = useCallback((input: AddVulnInput) => {
    const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
    const severity = input.asKeyVuln || input.severity === 'critical' ? 'critical' : input.severity;
    // key-vuln → critical + urgent；紧急 → critical + high；其余按 severity
    const priority = input.asKeyVuln
      ? 'urgent'
      : severity === 'critical' || severity === 'high'
        ? 'high'
        : 'track';
    const cleanStatus = input.status ?? 'unfixed';
    const cleanDiscoveredAt = input.discoveredAt?.trim()
      ? input.discoveredAt.trim().replace('T', ' ')
      : stamp;
    const cleanFixedAt = input.fixedAt?.trim()
      ? input.fixedAt.trim().replace('T', ' ')
      : cleanStatus === 'fixed'
        ? stamp
        : undefined;
    const cleanedCustomFields: Record<string, string> = {};
    Object.entries(input.customFields ?? {}).forEach(([k, v]) => {
      const trimmed = String(v ?? '').trim();
      if (trimmed) cleanedCustomFields[k] = trimmed;
    });
    const tagsFromCustom = parseTagFieldValue(cleanedCustomFields[VULN_TAGS_FIELD_ID]);
    const explicitTags = (input.tags ?? []).map((tag) => tag.trim()).filter(Boolean);
    const cleanTags = tagsFromCustom.length > 0 ? tagsFromCustom : explicitTags;
    if (cleanTags.length > 0 && !cleanedCustomFields[VULN_TAGS_FIELD_ID]) {
      cleanedCustomFields[VULN_TAGS_FIELD_ID] = serializeTagFieldValue(cleanTags);
    }
    const cleanBizUnit = cleanedCustomFields[VULN_BIZ_UNIT_FIELD_ID] || '未分组';
    const cleanOwner = cleanedCustomFields[VULN_OWNER_FIELD_ID] || '安全运营';
    const cleanVulnType = input.vulnType?.trim() || undefined;
    const cleanProtocol = input.protocol?.trim() || undefined;
    const cleanMitigation = input.mitigation?.trim() || undefined;
    const record: VulnerabilityRecord = {
      id: `vul-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      cveId: input.cveId.trim() || '未标注编号',
      title: input.title.trim(),
      severity,
      cvss: input.asKeyVuln
        ? 9.6
        : severity === 'critical'
          ? 9.0
          : severity === 'high'
            ? 7.5
            : severity === 'medium'
              ? 5.5
              : 3.0,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      status: cleanStatus,
      priority,
      assetName: input.assetName?.trim() || input.assetIp.trim(),
      assetIp: input.assetIp.trim(),
      os: '未知',
      ports: input.ports.filter(Boolean),
      protocol: cleanProtocol,
      vulnType: cleanVulnType,
      tags: cleanTags,
      customFields: cleanedCustomFields,
      managed: true,
      businessUnit: cleanBizUnit,
      exposure: '内网核心',
      owner: cleanOwner,
      slaRemainingHours: severity === 'critical' ? 24 : 72,
      discoveredAt: cleanDiscoveredAt,
      fixedAt: cleanFixedAt,
      cwe: cleanVulnType === '弱口令' ? 'CWE-521' : 'CWE-000',
      affectedPackage: '待确认',
      fixedVersion: '待确认',
      remediationCmd: cleanMitigation || `核查 ${input.assetIp.trim()} 并按厂商公告完成加固`,
      mitigation: cleanMitigation,
      summary: input.summary?.trim() || '人工录入的漏洞风险记录，待补充研判细节。',
      attachments: input.attachments ?? [],
      timeline: [
        {
          id: `t-add-${Date.now()}`,
          timestamp: stamp,
          actor: '安全运营',
          role: '人工录入',
          action: '手动添加漏洞记录',
          detail: `录入 ${input.cveId.trim() || '未标注编号'} 至资产 ${input.assetIp.trim()}${
            input.ports[0] ? `:${input.ports[0]}` : ''
          }`,
          tone: 'neutral',
        },
      ],
      sourceType: 'manual',
      sourceLabel: '人工添加',
    };

    setVulnRecords((prev) => [record, ...prev]);
    return record;
  }, []);

  const addVulnAttachments = useCallback((vulnId: string, attachments: VulnAttachment[]) => {
    if (attachments.length === 0) return;
    setVulnRecords((prev) =>
      prev.map((item) =>
        item.id === vulnId
          ? { ...item, attachments: [...(item.attachments ?? []), ...attachments] }
          : item
      )
    );
  }, []);

  const removeVulnAttachment = useCallback((vulnId: string, attachmentId: string) => {
    setVulnRecords((prev) =>
      prev.map((item) =>
        item.id === vulnId
          ? {
              ...item,
              attachments: (item.attachments ?? []).filter((item) => item.id !== attachmentId),
            }
          : item
      )
    );
  }, []);

  const deleteVulnRecords = useCallback((ids: string[]) => {
    if (ids.length === 0) return 0;
    const idSet = new Set(ids);
    setVulnRecords((prev) => prev.filter((item) => !idSet.has(item.id)));
    setAssetVulns((prev) => prev.filter((item) => !idSet.has(item.id)));
    return ids.length;
  }, []);

  return (
    <RiskDiscoveryContext.Provider
      value={{
        riskUiEdition,
        setRiskUiEdition,
        intelList,
        setIntelList,
        queueTasks,
        setQueueTasks,
        syncLogs,
        setSyncLogs,
        syncCursor,
        setSyncCursor,
        lastSuccessSyncAt,
        setLastSuccessSyncAt,
        consecutiveFailures,
        setConsecutiveFailures,
        cloudPoolIndex,
        setCloudPoolIndex,
        autoTriageEnabled,
        setAutoTriageEnabled,
        localIngestedKeys,
        setLocalIngestedKeys,
        scanTasks,
        setScanTasks,
        upsertScanTask,
        scanTargetTab,
        setScanTargetTab,
        vulnIntelTargetTab,
        setVulnIntelTargetTab,
        pendingVerifyVulns,
        setPendingVerifyVulns,
        vulnRecords,
        assetVulns,
        exposureAssets,
        setExposureAssets,
        ingestVulnsFromIntel,
        updateAssetVulnPatchStatus,
        updateVulnStatus,
        addVulnRecord,
        addVulnAttachments,
        removeVulnAttachment,
        deleteVulnRecords,
        customVulnFields,
        addCustomVulnField,
        updateCustomVulnField,
        deleteCustomVulnField,
        updateVulnCustomFields,
        assetList,
        assetSubnets,
        managedSubnets: customSubnets,
        subnetCatalog,
        addSubnetCatalogItem,
        updateSubnetCatalogItem,
        deleteSubnetCatalogItem,
        learningPhase,
        learningStartedAt,
        learningEndedAt,
        publicAccessSources,
        maxPublicAccessSources: MAX_PUBLIC_ACCESS_SOURCES,
        baselineRelations,
        learningEvents,
        startLearning,
        endLearning,
        addAssetRecord,
        updateAssetRecord,
        deleteAssetRecord,
        customAssetFields,
        customFieldCategories,
        addCustomAssetField,
        updateCustomAssetField,
        deleteCustomAssetField,
        zombieConfig,
        zombieSyncCache,
        updateZombieConfig,
        verifyAssetZombiePorts,
        flushZombieListSync,
        addPublicAccessSource,
        updatePublicAccessSource,
        removePublicAccessSource,
        observeTrafficFlow,
        confirmBaselineRelation,
        confirmAllBaselineRelations,
      }}
    >
      {children}
    </RiskDiscoveryContext.Provider>
  );
}

export function useOptionalRiskDiscovery(): RiskDiscoveryContextValue | null {
  return useContext(RiskDiscoveryContext);
}

export function useRiskDiscovery(): RiskDiscoveryContextValue {
  const ctx = useContext(RiskDiscoveryContext);
  if (!ctx) {
    throw new Error('useRiskDiscovery must be used within RiskDiscoveryProvider');
  }
  return ctx;
}
