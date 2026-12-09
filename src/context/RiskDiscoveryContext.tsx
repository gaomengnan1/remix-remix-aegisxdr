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
import { ASSET_VULNS } from '../data/mockSecurityData';
import { ASSET_LIST_RECORDS, AssetCategory, AssetCriticality, AssetListRecord, AssetSource } from '../data/assetListData';
import { OBJECT_SUBNETS } from '../data/objectCatalogData';
import { SubnetCatalogItem } from '../data/scanTaskPresets';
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
import { RiskStatus, ScanTabType, ScanTaskRecord, VulnerabilityRecord } from '../types/aegis';
import { AssetVulnRecord } from '../types/navigation';

export type RiskUiEdition = 'classic' | 'refined';
export type VulnIntelLayoutMode = 'legacy' | 'split';
export type VulnIntelTargetTab = 'intel-db' | 'triage-queue';
/** 资产漏洞列表可编辑状态 */
export type AssetVulnEditStatus = Extract<RiskStatus, 'unfixed' | 'fixed' | 'ignored'>;

export interface IngestVulnsResult {
  addedCount: number;
  skippedCount: number;
  upgradedCount: number;
}

export interface AddAssetInput {
  ip: string;
  name: string;
  subnet?: string;
  os: string;
  osHost?: string;
  category: AssetCategory;
  criticality: AssetCriticality;
  owner: string;
  source?: AssetSource;
  agentStatus?: AssetListRecord['agentStatus'];
}

export interface AddAssetResult {
  ok: boolean;
  error?: string;
  asset?: AssetListRecord;
  inRfc1918?: boolean;
  subnetAdded?: boolean;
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

interface RiskDiscoveryContextValue {
  riskUiEdition: RiskUiEdition;
  setRiskUiEdition: React.Dispatch<React.SetStateAction<RiskUiEdition>>;
  vulnIntelLayoutMode: VulnIntelLayoutMode;
  setVulnIntelLayoutMode: React.Dispatch<React.SetStateAction<VulnIntelLayoutMode>>;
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
  ingestVulnsFromIntel: (records: VulnerabilityRecord[]) => IngestVulnsResult;
  updateAssetVulnPatchStatus: (id: string, nextStatus: AssetVulnRecord['patchStatus']) => void;
  updateVulnStatus: (ids: string[], nextStatus: AssetVulnEditStatus) => void;

  // 资产台账与基线学习期（手动开始、手动结束，不设到期日）
  assetList: AssetListRecord[];
  assetSubnets: string[];
  subnetCatalog: SubnetCatalogItem[];
  addSubnetCatalogItem: (input: { name: string; cidr: string; zone: string }) => {
    ok: boolean;
    error?: string;
    item?: SubnetCatalogItem;
  };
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
  const [vulnIntelLayoutMode, setVulnIntelLayoutMode] = useState<VulnIntelLayoutMode>('split');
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

  const [vulnRecords, setVulnRecords] = useState<VulnerabilityRecord[]>(INITIAL_VULNERABILITIES);
  const [assetVulns, setAssetVulns] = useState<AssetVulnRecord[]>(ASSET_VULNS);

  // 学习期与自动范围状态（初始即进入学习期，只有手动结束才结束，不设到期日）
  const [assetList, setAssetList] = useState<AssetListRecord[]>(ASSET_LIST_RECORDS);
  const [customSubnets, setCustomSubnets] = useState<SubnetCatalogItem[]>(() =>
    OBJECT_SUBNETS.map((s) => ({
      id: s.id,
      name: s.zone ? `${s.zone}网段` : s.name,
      cidr: s.cidr,
      zone: s.zone,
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
    (input: { name: string; cidr: string; zone: string }) => {
      const name = input.name.trim();
      const rawCidr = input.cidr.trim();
      const zone = input.zone.trim() || '默认安全域';
      if (!name) {
        return { ok: false, error: '请输入子网名称' };
      }
      const parsed = parseCidrOrIp(rawCidr);
      if (!parsed || !rawCidr.includes('/') || parsed.prefix < 8 || parsed.prefix > 32) {
        return { ok: false, error: '请输入合法网段格式（如 10.88.0.0/24）' };
      }
      const normalizedCidr = parsed.normalized;
      if (subnetCatalog.some((s) => s.cidr === normalizedCidr)) {
        return { ok: false, error: `子网地址 ${normalizedCidr} 已存在` };
      }
      const item: SubnetCatalogItem = {
        id: `sn-custom-${Date.now()}`,
        name,
        cidr: normalizedCidr,
        zone,
      };
      setCustomSubnets((prev) => [item, ...prev]);
      return { ok: true, item };
    },
    [subnetCatalog]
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
        return { ok: false, error: '子网格式不正确，请输入如 198.51.100.0/24' };
      }
      const normalizedSubnet = parsedSubnet.normalized.includes('/')
        ? parsedSubnet.normalized
        : `${parsedSubnet.normalized}/24`;

      const inRfc1918 = isRfc1918Ip(cleanIp);
      const subnetAlreadyExists = assetSubnets.includes(normalizedSubnet);

      const nowShort = formatBaselineTime().slice(0, 16);
      const newAsset: AssetListRecord = {
        id: `AST-${Date.now().toString().slice(-4)}`,
        ip: cleanIp,
        name: input.name.trim() || `host-${cleanIp.replace(/\./g, '-')}`,
        subnet: normalizedSubnet,
        os: input.os.trim() || 'Linux 5.15 LTS',
        osHost: input.osHost?.trim() || 'linux-custom',
        source: input.source ?? 'cmdb',
        discoveredAt: nowShort,
        discoveredHoursAgo: 0,
        category: input.category,
        criticality: input.criticality,
        owner: input.owner.trim() || '安全运营部',
        agentStatus: input.agentStatus ?? '未部署',
        ports: [{ port: 22, protocol: 'TCP', service: 'ssh', exposure: '内网可达' }],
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
    [assetSubnets, appendLearningEvent]
  );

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
      nextStatus === 'fixed' ? '已修复' : nextStatus === 'ignored' ? '已忽略' : '未修复';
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
                nextStatus === 'fixed'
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
      nextStatus === 'fixed' ? '已下发补丁' : nextStatus === 'ignored' ? '已忽略' : '待修复';
    setAssetVulns((prev) =>
      prev.map((item) => (idSet.has(item.id) ? { ...item, patchStatus: assetPatch } : item))
    );
  }, []);

  return (
    <RiskDiscoveryContext.Provider
      value={{
        riskUiEdition,
        setRiskUiEdition,
        vulnIntelLayoutMode,
        setVulnIntelLayoutMode,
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
        ingestVulnsFromIntel,
        updateAssetVulnPatchStatus,
        updateVulnStatus,
        assetList,
        assetSubnets,
        subnetCatalog,
        addSubnetCatalogItem,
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
