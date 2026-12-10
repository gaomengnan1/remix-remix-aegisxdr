import { DrillLevel, NetworkAsset, NetworkSubnet, NetworkZone } from '../types/topology';
import {
  EnrichedRealRelation,
  ExposureQueryResult,
  PolicyReachableEdge,
  PortShieldVisualState,
  RelationDecision,
  ViewKey,
} from '../types/threeView';
import { View1ComputedModel, getCriticalVulns } from './threeViewEngine';

export type AggregationMode = 'auto' | 'expanded';

export interface ClusterNodeData {
  id: string;
  entityType: 'zone' | 'subnet';
  entityId: string;
  name: string;
  cidr?: string;
  subnetCount?: number;
  parentZoneName?: string;
  subTitle: string;
  severityLabel: string;
  colorHex: string;
  position: [number, number, number];
  radius: number;
  opacity: number;
  ipCount: number;
  critVulnCount: number;
  totalVulnCount: number;
  crossCount: number;
  internalCount: number;
  pendingCount: number;
  allowedCount: number;
  anomalyPortCount: number;
  shieldedPortCount: number;
  highRiskPortCount: number;
  importanceScore: number;
  isCoreCenter: boolean;
  isQuiet: boolean;
  isExternalAnchor: boolean;
  /** Adaptive single-node rule: when a cluster has only 1 IP, render that real IP particle node directly */
  singleAsset: NetworkAsset | null;
}

export interface ClusterTrunkData {
  id: string;
  fromClusterId: string;
  toClusterId: string;
  fromLabel: string;
  toLabel: string;
  totalCount: number;
  forwardCount: number;
  reverseCount: number;
  pendingCount: number;
  allowedCount: number;
  anomalyCount: number;
  whitelistCount: number;
  defaultAllowCount: number;
  oneWayRestricted: boolean;
  directed: boolean;
  dashed: boolean;
  colorHex: string;
  summaryText: string;
}

export interface ClusterScenePlan {
  active: boolean;
  mode: 'zone_clusters' | 'subnet_clusters' | 'expanded';
  /** When single-zone auto-penetrates into subnet clusters, draw a subtle outer zone boundary ring */
  wrapperZone: NetworkZone | null;
  wrapperRadius: number;
  nodes: ClusterNodeData[];
  trunks: ClusterTrunkData[];
  recommendedCamera: [number, number, number];
  recommendedTarget: [number, number, number];
}

export interface ComputeClusterPlanInput {
  aggregationMode: AggregationMode;
  activeView: ViewKey;
  drillLevel: DrillLevel;
  activeZoneId: string | null;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  view1Model: View1ComputedModel;
  view2VisibleRelations: EnrichedRealRelation[];
  relationDecisions: Record<string, RelationDecision>;
  exposureQuery: ExposureQueryResult | null;
  view3Edges: PolicyReachableEdge[];
  shieldMap: Map<string, PortShieldVisualState>;
}

const INACTIVE_PLAN: ClusterScenePlan = {
  active: false,
  mode: 'expanded',
  wrapperZone: null,
  wrapperRadius: 24,
  nodes: [],
  trunks: [],
  recommendedCamera: [0, 28, 42],
  recommendedTarget: [0, 0, 0],
};

function countAllVulns(assets: NetworkAsset[]): { crit: number; total: number } {
  let crit = 0;
  let total = 0;
  for (const a of assets) {
    crit += getCriticalVulns(a).length;
    total += a.vulnerabilities.length;
  }
  return { crit, total };
}

function getClusterSemantics(
  activeView: ViewKey,
  stats: {
    ipCount: number;
    critVulnCount: number;
    totalVulnCount: number;
    crossCount: number;
    internalCount: number;
    pendingCount: number;
    allowedCount: number;
    anomalyPortCount: number;
    shieldedPortCount: number;
    highRiskPortCount: number;
  },
  isExternalAnchor: boolean
): { colorHex: string; severityLabel: string; subTitle: string; isQuiet: boolean } {
  const totalTraffic = stats.crossCount + stats.internalCount;

  if (isExternalAnchor) {
    const colorHex =
      activeView === 'view2' && stats.anomalyPortCount > 0
        ? '#FB923C'
        : activeView === 'view2' && stats.pendingCount > 0
        ? '#FACC15'
        : activeView === 'view3'
        ? '#38BDF8'
        : '#818CF8';
    return {
      colorHex,
      severityLabel: '外部区域',
      subTitle: `外部关联 · ${stats.crossCount} 条 · ${stats.ipCount} IP`,
      isQuiet: false,
    };
  }

  if (activeView === 'view1') {
    const isQuiet = stats.critVulnCount === 0 && totalTraffic === 0;
    let colorHex = '#818CF8';
    let severityLabel = '正常';
    if (stats.critVulnCount >= 12 || (stats.ipCount <= 20 && stats.critVulnCount >= 4)) {
      colorHex = '#FB7185';
      severityLabel = '严重';
    } else if (stats.critVulnCount >= 5 || (stats.ipCount <= 20 && stats.critVulnCount >= 2)) {
      colorHex = '#FB923C';
      severityLabel = '高危';
    } else if (stats.critVulnCount >= 1) {
      colorHex = '#FACC15';
      severityLabel = '中危';
    }
    const subTitle = `${severityLabel} · ${stats.critVulnCount} 关键漏洞 · ${stats.ipCount} IP`;
    return { colorHex, severityLabel, subTitle, isQuiet };
  }

  if (activeView === 'view2') {
    const isQuiet = totalTraffic === 0 && stats.anomalyPortCount === 0;
    let colorHex = '#818CF8';
    let severityLabel = '静默';
    if (stats.anomalyPortCount >= 2) {
      colorHex = '#FB7185';
      severityLabel = `超标 ${stats.anomalyPortCount}`;
    } else if (stats.anomalyPortCount === 1) {
      colorHex = '#FB923C';
      severityLabel = '超标 1';
    } else if (stats.pendingCount > 0) {
      colorHex = stats.pendingCount >= 6 ? '#FB923C' : '#FACC15';
      severityLabel = `待确认 ${stats.pendingCount}`;
    } else if (totalTraffic > 0) {
      colorHex = '#34D399';
      severityLabel = '已规范';
    }

    const flowPart =
      stats.internalCount > 0
        ? `跨 ${stats.crossCount} · 内 ${stats.internalCount}`
        : `访问 ${stats.crossCount}`;
    const subTitle = isQuiet
      ? `无真实访问 · ${stats.ipCount} IP`
      : `${severityLabel} · ${flowPart} · ${stats.ipCount} IP`;
    return { colorHex, severityLabel, subTitle, isQuiet };
  }

  // View 3: actual policy reachability
  const isQuiet = totalTraffic === 0 && stats.shieldedPortCount === 0;
  const denom = Math.max(1, stats.highRiskPortCount);
  const ratio = stats.shieldedPortCount / denom;
  let colorHex = '#818CF8';
  let severityLabel = '默认';
  if (stats.shieldedPortCount > 0 && ratio >= 0.5) {
    colorHex = '#2DD4BF';
    severityLabel = `护罩 ${stats.shieldedPortCount}`;
  } else if (stats.shieldedPortCount > 0) {
    colorHex = '#FACC15';
    severityLabel = `部分护罩 ${stats.shieldedPortCount}`;
  } else if (totalTraffic > 0) {
    colorHex = '#FB923C';
    severityLabel = '未加护罩';
  }
  const flowPart =
    stats.internalCount > 0
      ? `跨 ${stats.crossCount} · 内 ${stats.internalCount}`
      : `可达 ${stats.crossCount}`;
  const subTitle = isQuiet
    ? `无可达策略 · ${stats.ipCount} IP`
    : `${severityLabel} · ${flowPart} · ${stats.ipCount} IP`;
  return { colorHex, severityLabel, subTitle, isQuiet };
}

export function computeClusterScenePlan(input: ComputeClusterPlanInput): ClusterScenePlan {
  const {
    aggregationMode,
    activeView,
    drillLevel,
    activeZoneId,
    zones,
    subnets,
    assets,
    view1Model,
    view2VisibleRelations,
    relationDecisions,
    exposureQuery,
    view3Edges,
    shieldMap,
  } = input;

  // Never alter L3 subnet IP expansion or L4 IP/Port Spotlight Focus!
  if (aggregationMode !== 'auto') return INACTIVE_PLAN;
  if (drillLevel === 'subnet' || drillLevel === 'ip' || drillLevel === 'port') {
    return INACTIVE_PLAN;
  }

  // Decide adaptive level: auto-penetrate single-child containers so we never wrap 1 item in a redundant shell
  let mode: 'zone_clusters' | 'subnet_clusters' = 'zone_clusters';
  let focusZone: NetworkZone | null = null;
  let wrapperZone: NetworkZone | null = null;

  if (drillLevel === 'global') {
    if (zones.length <= 1) {
      focusZone = zones[0] ?? null;
      wrapperZone = focusZone;
      mode = 'subnet_clusters';
    } else {
      mode = 'zone_clusters';
    }
  } else if (drillLevel === 'zone') {
    focusZone = zones.find((z) => z.id === activeZoneId) ?? zones[0] ?? null;
    wrapperZone = focusZone;
    mode = 'subnet_clusters';
  }

  if (mode === 'subnet_clusters') {
    if (!focusZone) return INACTIVE_PLAN;
    const zSubs = subnets.filter((s) => s.zoneId === focusZone!.id);
    // Single-subnet zone: auto-penetrate directly into real IP particle cloud
    if (zSubs.length <= 1) return INACTIVE_PLAN;
  }

  // Fast asset lookup
  const assetById = new Map<string, NetworkAsset>();
  const assetByIp = new Map<string, NetworkAsset>();
  for (const a of assets) {
    assetById.set(a.id, a);
    assetByIp.set(a.ip, a);
  }

  // Anomaly ports from View 2 exposure query
  const anomalyPortSet = new Set<string>();
  const anomalyZoneCount = new Map<string, number>();
  const anomalySubnetCount = new Map<string, number>();
  if (activeView === 'view2' && exposureQuery) {
    for (const ap of exposureQuery.anomalyPorts) {
      anomalyPortSet.add(ap.portId);
      const host = assetById.get(ap.assetId);
      if (host) {
        anomalyZoneCount.set(host.zoneId, (anomalyZoneCount.get(host.zoneId) ?? 0) + 1);
        anomalySubnetCount.set(host.subnetId, (anomalySubnetCount.get(host.subnetId) ?? 0) + 1);
      }
    }
  }

  // Build mutable stat buckets
  interface Bucket {
    id: string;
    entityType: 'zone' | 'subnet';
    entityId: string;
    name: string;
    cidr?: string;
    subnetCount?: number;
    parentZoneName?: string;
    assets: NetworkAsset[];
    isExternalAnchor: boolean;
    crossCount: number;
    internalCount: number;
    pendingCount: number;
    allowedCount: number;
    anomalyPortCount: number;
  }

  const buckets = new Map<string, Bucket>();
  const primaryIds: string[] = [];
  const externalIds: string[] = [];

  if (mode === 'zone_clusters') {
    for (const z of zones) {
      const zAssets = assets.filter((a) => a.zoneId === z.id);
      const zSubCount = subnets.filter((s) => s.zoneId === z.id).length;
      const id = `zone:${z.id}`;
      buckets.set(id, {
        id,
        entityType: 'zone',
        entityId: z.id,
        name: z.name,
        subnetCount: zSubCount,
        assets: zAssets,
        isExternalAnchor: false,
        crossCount: 0,
        internalCount: 0,
        pendingCount: 0,
        allowedCount: 0,
        anomalyPortCount: anomalyZoneCount.get(z.id) ?? 0,
      });
      primaryIds.push(id);
    }
  } else {
    const zSubs = subnets.filter((s) => s.zoneId === focusZone!.id);
    for (const s of zSubs) {
      const sAssets = assets.filter((a) => a.subnetId === s.id);
      const id = `subnet:${s.id}`;
      buckets.set(id, {
        id,
        entityType: 'subnet',
        entityId: s.id,
        name: s.name || s.cidr,
        cidr: s.cidr,
        parentZoneName: focusZone?.name,
        assets: sAssets,
        isExternalAnchor: false,
        crossCount: 0,
        internalCount: 0,
        pendingCount: 0,
        allowedCount: 0,
        anomalyPortCount: anomalySubnetCount.get(s.id) ?? 0,
      });
      primaryIds.push(id);
    }
  }

  const ensureExternalZoneBucket = (zoneId: string): Bucket | null => {
    if (focusZone && zoneId === focusZone.id) return null;
    const id = `ext-zone:${zoneId}`;
    let b = buckets.get(id);
    if (!b) {
      const z = zones.find((x) => x.id === zoneId);
      if (!z) return null;
      b = {
        id,
        entityType: 'zone',
        entityId: z.id,
        name: z.name,
        assets: assets.filter((a) => a.zoneId === z.id),
        isExternalAnchor: true,
        crossCount: 0,
        internalCount: 0,
        pendingCount: 0,
        allowedCount: 0,
        anomalyPortCount: anomalyZoneCount.get(z.id) ?? 0,
      };
      buckets.set(id, b);
      externalIds.push(id);
    }
    return b;
  };

  const resolveBucketId = (asset: NetworkAsset): string | null => {
    if (mode === 'zone_clusters') {
      return `zone:${asset.zoneId}`;
    }
    if (asset.zoneId === focusZone!.id) {
      return `subnet:${asset.subnetId}`;
    }
    return `ext-zone:${asset.zoneId}`;
  };

  // Accumulate bundled trunks (undirected key so parallel directions share 1 clean trunk)
  interface TrunkAcc {
    key: string;
    aId: string;
    bId: string;
    aToB: number;
    bToA: number;
    pending: number;
    allowed: number;
    anomaly: number;
    whitelist: number;
    defaultAllow: number;
    oneWayRestricted: boolean;
  }
  const trunkMap = new Map<string, TrunkAcc>();

  const recordEdge = (
    srcAsset: NetworkAsset,
    dstAsset: NetworkAsset,
    meta: {
      pending?: boolean;
      allowed?: boolean;
      anomaly?: boolean;
      whitelist?: boolean;
      defaultAllow?: boolean;
      oneWayRestricted?: boolean;
    }
  ) => {
    const sId = resolveBucketId(srcAsset);
    const dId = resolveBucketId(dstAsset);
    if (!sId || !dId) return;

    // In L2 subnet cluster view, ignore edges strictly between two external zones
    if (mode === 'subnet_clusters') {
      const sExt = sId.startsWith('ext-zone:');
      const dExt = dId.startsWith('ext-zone:');
      if (sExt && dExt) return;
      if (sExt) ensureExternalZoneBucket(srcAsset.zoneId);
      if (dExt) ensureExternalZoneBucket(dstAsset.zoneId);
    }

    const sb = buckets.get(sId);
    const db = buckets.get(dId);
    if (!sb || !db) return;

    if (sId === dId) {
      sb.internalCount++;
      if (meta.pending) sb.pendingCount++;
      if (meta.allowed) sb.allowedCount++;
      return;
    }

    sb.crossCount++;
    db.crossCount++;
    if (meta.pending) {
      db.pendingCount++;
    }
    if (meta.allowed) {
      db.allowedCount++;
    }

    const aId = sId < dId ? sId : dId;
    const bId = sId < dId ? dId : sId;
    const key = `${aId}|${bId}`;
    let acc = trunkMap.get(key);
    if (!acc) {
      acc = {
        key,
        aId,
        bId,
        aToB: 0,
        bToA: 0,
        pending: 0,
        allowed: 0,
        anomaly: 0,
        whitelist: 0,
        defaultAllow: 0,
        oneWayRestricted: false,
      };
      trunkMap.set(key, acc);
    }
    if (sId === aId) acc.aToB++;
    else acc.bToA++;
    if (meta.pending) acc.pending++;
    if (meta.allowed) acc.allowed++;
    if (meta.anomaly) acc.anomaly++;
    if (meta.whitelist) acc.whitelist++;
    if (meta.defaultAllow) acc.defaultAllow++;
    if (meta.oneWayRestricted) acc.oneWayRestricted = true;
  };

  if (activeView === 'view1') {
    // O(clusters^2) theoretical pair aggregation among critical-vuln assets
    const critByBucket = new Map<string, number>();
    for (const ca of view1Model.critAssets) {
      const bid = resolveBucketId(ca);
      if (!bid) continue;
      if (mode === 'subnet_clusters' && bid.startsWith('ext-zone:')) {
        ensureExternalZoneBucket(ca.zoneId);
      }
      critByBucket.set(bid, (critByBucket.get(bid) ?? 0) + 1);
    }
    const bKeys = Array.from(critByBucket.keys());
    for (let i = 0; i < bKeys.length; i++) {
      const kA = bKeys[i];
      const cA = critByBucket.get(kA) ?? 0;
      const bA = buckets.get(kA);
      if (!bA || cA === 0) continue;
      if (cA > 1 && !bA.isExternalAnchor) {
        bA.internalCount += (cA * (cA - 1)) / 2;
      }
      for (let j = i + 1; j < bKeys.length; j++) {
        const kB = bKeys[j];
        const cB = critByBucket.get(kB) ?? 0;
        const bB = buckets.get(kB);
        if (!bB || cB === 0) continue;
        if (bA.isExternalAnchor && bB.isExternalAnchor) continue;
        const pairTotal = cA * cB;
        bA.crossCount += pairTotal;
        bB.crossCount += pairTotal;
        const aId = kA < kB ? kA : kB;
        const bId = kA < kB ? kB : kA;
        const key = `${aId}|${bId}`;
        trunkMap.set(key, {
          key,
          aId,
          bId,
          aToB: pairTotal,
          bToA: 0,
          pending: 0,
          allowed: 0,
          anomaly: 0,
          whitelist: 0,
          defaultAllow: 0,
          oneWayRestricted: false,
        });
      }
    }
  } else if (activeView === 'view2') {
    const hasAnomFilter = Boolean(exposureQuery && exposureQuery.anomalyPorts.length > 0);
    for (const rel of view2VisibleRelations) {
      const dec = relationDecisions[rel.id] ?? rel.initialDecision;
      if (dec === 'denied') continue;
      const isAnom = anomalyPortSet.has(rel.dstPortId);
      if (hasAnomFilter && !isAnom) continue;
      const sa = assetByIp.get(rel.srcIp);
      const da = assetByIp.get(rel.dstIp);
      if (!sa || !da) continue;
      recordEdge(sa, da, {
        pending: dec === 'pending',
        allowed: dec === 'allowed',
        anomaly: isAnom,
      });
    }
  } else {
    for (const edge of view3Edges) {
      if (edge.deltaTag === 'removed') continue;
      const sa = assetByIp.get(edge.srcIp);
      const da = assetByIp.get(edge.dstIp);
      if (!sa || !da) continue;
      recordEdge(sa, da, {
        whitelist: edge.reason === 'whitelist',
        defaultAllow: edge.reason === 'default_allow',
      });
    }
  }

  // Score primary buckets for Optimization #1 (Core-Centered Layout + Quiet Island Demotion)
  const primaryComputed = primaryIds.map((id) => {
    const b = buckets.get(id)!;
    const vulns = countAllVulns(b.assets);
    let shielded = 0;
    let highRisk = 0;
    for (const a of b.assets) {
      for (const pt of a.ports) {
        if (pt.isHighRisk) highRisk++;
        if (shieldMap.get(pt.id)?.mode === 'enforced') shielded++;
      }
    }
    const sem = getClusterSemantics(
      activeView,
      {
        ipCount: b.assets.length,
        critVulnCount: vulns.crit,
        totalVulnCount: vulns.total,
        crossCount: b.crossCount,
        internalCount: b.internalCount,
        pendingCount: b.pendingCount,
        allowedCount: b.allowedCount,
        anomalyPortCount: b.anomalyPortCount,
        shieldedPortCount: shielded,
        highRiskPortCount: highRisk,
      },
      false
    );

    const importanceScore =
      activeView === 'view1'
        ? vulns.crit * 15 + b.crossCount * 3 + b.internalCount + b.assets.length * 0.05
        : activeView === 'view2'
        ? b.anomalyPortCount * 120 +
          b.pendingCount * 14 +
          b.crossCount * 4 +
          b.internalCount * 2 +
          vulns.crit * 1.5
        : b.crossCount * 6 +
          Math.max(0, highRisk - shielded) * 5 +
          shielded * 2 +
          b.assets.length * 0.05;

    return {
      bucket: b,
      vulns,
      shielded,
      highRisk,
      sem,
      importanceScore,
    };
  });

  // Sort descending so highest-priority cluster becomes the core center
  primaryComputed.sort((x, y) => y.importanceScore - x.importanceScore);

  const maxIps = Math.max(1, ...primaryComputed.map((c) => c.bucket.assets.length));
  const minIps = Math.min(...primaryComputed.map((c) => c.bucket.assets.length));
  const ipSpan = Math.max(1, maxIps - minIps);

  const count = primaryComputed.length;
  const baseRingR =
    count <= 2 ? 12 : count <= 4 ? 17.5 : count <= 6 ? 21.5 : 25.0;

  const nodes: ClusterNodeData[] = [];
  const hasCenter = count >= 3;

  primaryComputed.forEach((item, idx) => {
    const b = item.bucket;
    const normSize = (b.assets.length - minIps) / ipSpan;
    const isCoreCenter = hasCenter && idx === 0 && !item.sem.isQuiet;
    let radius = 3.1 + normSize * 1.15;
    if (isCoreCenter) radius *= 1.12;
    if (item.sem.isQuiet) radius *= 0.82;

    let pos: [number, number, number] = [0, 0, 0];
    if (count === 2) {
      pos = [idx === 0 ? -baseRingR : baseRingR, idx === 0 ? 0.5 : -0.4, 0];
    } else if (isCoreCenter) {
      pos = [0, 0.2, 0];
    } else {
      const outerIdx = hasCenter && !primaryComputed[0].sem.isQuiet ? idx - 1 : idx;
      const outerTotal =
        hasCenter && !primaryComputed[0].sem.isQuiet ? count - 1 : count;
      // Offset starting angle so labels never stack vertically with center sphere
      const ang = (outerIdx / Math.max(1, outerTotal)) * Math.PI * 2 - Math.PI * 0.35;
      const r = item.sem.isQuiet ? baseRingR * 1.22 : baseRingR;
      const yWave = Math.sin(outerIdx * 2.1 + 0.6) * 1.9;
      pos = [Math.cos(ang) * r, yWave, Math.sin(ang) * r * 0.86];
    }

    const isSingleIp = b.assets.length === 1;
    nodes.push({
      id: b.id,
      entityType: b.entityType,
      entityId: b.entityId,
      name: b.name,
      cidr: b.cidr,
      subnetCount: b.subnetCount,
      parentZoneName: b.parentZoneName,
      subTitle: isSingleIp ? `${b.name} · 单 IP 直展` : item.sem.subTitle,
      severityLabel: item.sem.severityLabel,
      colorHex: item.sem.colorHex,
      position: pos,
      radius,
      opacity: item.sem.isQuiet ? 0.56 : 1.0,
      ipCount: b.assets.length,
      critVulnCount: item.vulns.crit,
      totalVulnCount: item.vulns.total,
      crossCount: b.crossCount,
      internalCount: b.internalCount,
      pendingCount: b.pendingCount,
      allowedCount: b.allowedCount,
      anomalyPortCount: b.anomalyPortCount,
      shieldedPortCount: item.shielded,
      highRiskPortCount: item.highRisk,
      importanceScore: item.importanceScore,
      isCoreCenter,
      isQuiet: item.sem.isQuiet,
      isExternalAnchor: false,
      singleAsset: isSingleIp ? b.assets[0] : null,
    });
  });

  // Optimization #2: Place external cross-zone anchor spheres on an outer perimeter ring
  const wrapperRadius = baseRingR + 6.2;
  const extRingR = wrapperRadius + 8.5;
  externalIds.forEach((id, eIdx) => {
    const b = buckets.get(id)!;
    const vulns = countAllVulns(b.assets);
    const sem = getClusterSemantics(
      activeView,
      {
        ipCount: b.assets.length,
        critVulnCount: vulns.crit,
        totalVulnCount: vulns.total,
        crossCount: b.crossCount,
        internalCount: 0,
        pendingCount: b.pendingCount,
        allowedCount: b.allowedCount,
        anomalyPortCount: b.anomalyPortCount,
        shieldedPortCount: 0,
        highRiskPortCount: 0,
      },
      true
    );
    const ang = (eIdx / Math.max(1, externalIds.length)) * Math.PI * 2 + Math.PI * 0.18;
    const pos: [number, number, number] = [
      Math.cos(ang) * extRingR,
      2.2 + (eIdx % 2 === 0 ? 0.8 : -0.6),
      Math.sin(ang) * extRingR * 0.82,
    ];
    nodes.push({
      id: b.id,
      entityType: 'zone',
      entityId: b.entityId,
      name: b.name,
      subTitle: sem.subTitle,
      severityLabel: sem.severityLabel,
      colorHex: sem.colorHex,
      position: pos,
      radius: 2.15,
      opacity: 0.78,
      ipCount: b.assets.length,
      critVulnCount: vulns.crit,
      totalVulnCount: vulns.total,
      crossCount: b.crossCount,
      internalCount: 0,
      pendingCount: b.pendingCount,
      allowedCount: b.allowedCount,
      anomalyPortCount: b.anomalyPortCount,
      shieldedPortCount: 0,
      highRiskPortCount: 0,
      importanceScore: b.crossCount,
      isCoreCenter: false,
      isQuiet: false,
      isExternalAnchor: true,
      singleAsset: null,
    });
  });

  // Finalize bundled trunks with semantic priority colors (ZERO red lines!)
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const trunks: ClusterTrunkData[] = [];
  trunkMap.forEach((acc) => {
    const aIsMainSrc = acc.aToB >= acc.bToA;
    const fromId = aIsMainSrc ? acc.aId : acc.bId;
    const toId = aIsMainSrc ? acc.bId : acc.aId;
    const fwd = aIsMainSrc ? acc.aToB : acc.bToA;
    const rev = aIsMainSrc ? acc.bToA : acc.aToB;
    const total = fwd + rev;
    const fromNode = nodeById.get(fromId);
    const toNode = nodeById.get(toId);
    if (!fromNode || !toNode) return;

    let colorHex = '#94A3B8';
    let dashed = false;
    let directed = true;
    let summaryText = `${total} 条`;

    if (activeView === 'view1') {
      colorHex = acc.oneWayRestricted ? '#C4B5FD' : '#A5B4FC';
      dashed = acc.oneWayRestricted;
      directed = false;
      summaryText = `可达 ${total} 对${acc.oneWayRestricted ? ' · 单向受限' : ''}`;
    } else if (activeView === 'view2') {
      if (acc.anomaly > 0) {
        colorHex = '#F59E0B';
        summaryText = `${total} 条 · 超标 ${acc.anomaly}`;
      } else if (acc.pending > 0) {
        colorHex = '#FB923C';
        summaryText = `${total} 条 · 待确认 ${acc.pending}`;
      } else {
        colorHex = '#10B981';
        summaryText = `${total} 条 · 已允许`;
      }
    } else {
      if (acc.whitelist > 0) {
        colorHex = '#10B981';
        summaryText = `白名单 ${acc.whitelist}${acc.defaultAllow > 0 ? ` · 默认 ${acc.defaultAllow}` : ''}`;
      } else {
        colorHex = '#38BDF8';
        dashed = true;
        summaryText = `默认允许 ${acc.defaultAllow}`;
      }
    }

    trunks.push({
      id: `trunk:${acc.key}`,
      fromClusterId: fromId,
      toClusterId: toId,
      fromLabel: fromNode.name,
      toLabel: toNode.name,
      totalCount: total,
      forwardCount: fwd,
      reverseCount: rev,
      pendingCount: acc.pending,
      allowedCount: acc.allowed,
      anomalyCount: acc.anomaly,
      whitelistCount: acc.whitelist,
      defaultAllowCount: acc.defaultAllow,
      oneWayRestricted: acc.oneWayRestricted,
      directed,
      dashed,
      colorHex,
      summaryText,
    });
  });

  // Fit overview camera cleanly to the cluster layout
  const maxSpan = externalIds.length > 0 ? extRingR + 4 : baseRingR + 6;
  const camY = Math.max(20, maxSpan * 0.92);
  const camZ = Math.max(32, maxSpan * 1.48);

  return {
    active: true,
    mode,
    wrapperZone,
    wrapperRadius,
    nodes,
    trunks,
    recommendedCamera: [0, camY, camZ],
    recommendedTarget: [0, 0, 0],
  };
}
