import {
  NetworkAsset,
  NetworkSubnet,
  NetworkZone,
  PolicyRule,
  RealAccessRelation,
} from '../types/topology';
import {
  DefaultAccessAction,
  DeleteAllImpactPreview,
  EnrichedRealRelation,
  ExposureAnomalyPort,
  ExposureAppGroup,
  ExposureQueryResult,
  ExposureRuleKind,
  FirewallImportRule,
  HiddenRelationItem,
  IndirectAccessHopEdge,
  IndirectAccessPath,
  PolicyDeployItemResult,
  PolicyReachableEdge,
  PolicySimulationDelta,
  PortShieldVisualState,
  RelationDecision,
  TrafficSourceTag,
  UnifiedPolicyRule,
  View1Stats,
  View1UndirectedPair,
  View3VersionSnapshot,
} from '../types/threeView';

// =========================================================================
// CONSTANTS: ONLY TWO BUILT-IN EXPOSURE RULES (PRD 3.4)
// =========================================================================
export const OPS_PORTS = new Set([22, 3389, 5900, 23, 5985, 2222]);
export const DB_PORTS = new Set([3306, 5432, 6379, 27017, 1433, 1521, 9200, 9042]);

export function nowTimeStr(): string {
  const d = new Date();
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}

export function nowDateTimeStr(): string {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day} ${d.toLocaleTimeString('zh-CN', { hour12: false })}`;
}

// =========================================================================
// VIEW 1 ENGINE: 全网可达视图（仅关键漏洞 IP，无向关联，按焦点展开）
// =========================================================================
function matchesFwScope(
  asset: NetworkAsset,
  scopeType: FirewallImportRule['srcScopeType'],
  scopeId: string
): boolean {
  if (scopeType === 'zone') return asset.zoneId === scopeId;
  if (scopeType === 'subnet') return asset.subnetId === scopeId;
  return asset.ip === scopeId || asset.id === scopeId;
}

function isDirectionBlockedByFw(
  src: NetworkAsset,
  dst: NetworkAsset,
  fwRules: FirewallImportRule[]
): boolean {
  for (const r of fwRules) {
    if (
      matchesFwScope(src, r.srcScopeType, r.srcScopeId) &&
      matchesFwScope(dst, r.dstScopeType, r.dstScopeId)
    ) {
      return true;
    }
    if (
      r.bidirectional &&
      matchesFwScope(dst, r.srcScopeType, r.srcScopeId) &&
      matchesFwScope(src, r.dstScopeType, r.dstScopeId)
    ) {
      return true;
    }
  }
  return false;
}

export function getCriticalVulns(asset: NetworkAsset) {
  return asset.vulnerabilities.filter((v) => v.severity === 'critical');
}

/**
 * 计算聚焦 IP 的间接访问路径（2~3 跳传递可达）：
 * - inbound_indirect: 上游源 IP 经由 1~2 个跳板节点间接访问本 IP（A → B → 本机 / A → B → C → 本机）
 * - outbound_indirect: 本 IP 经由 1~2 个跳板节点间接访问下游目标（本机 → B → C / 本机 → B → C → D）
 */
export function computeIndirectAccessPaths(
  focusIp: string,
  edges: IndirectAccessHopEdge[],
  maxHops = 3,
  maxPerDirection = 20
): IndirectAccessPath[] {
  if (!focusIp || edges.length === 0) return [];

  // Deduplicate parallel port edges per (srcIp -> dstIp) keeping the first representative edge
  // so BFS explores distinct host hop chains without exploding on multi-port pairs
  const outAdj = new Map<string, IndirectAccessHopEdge[]>();
  const inAdj = new Map<string, IndirectAccessHopEdge[]>();
  const seenPair = new Set<string>();

  for (const e of edges) {
    if (!e.srcIp || !e.dstIp || e.srcIp === e.dstIp) continue;
    const pk = `${e.srcIp}->${e.dstIp}`;
    if (seenPair.has(pk)) continue;
    seenPair.add(pk);
    const outList = outAdj.get(e.srcIp);
    if (outList) outList.push(e);
    else outAdj.set(e.srcIp, [e]);
    const inList = inAdj.get(e.dstIp);
    if (inList) inList.push(e);
    else inAdj.set(e.dstIp, [e]);
  }

  const results: IndirectAccessPath[] = [];

  // 1. Reverse BFS for inbound_indirect: origin -> ... -> pivot -> focusIp
  interface RevState {
    currIp: string;
    nodeIps: string[]; // reverse order: [focusIp, hop1, ...]
    edges: IndirectAccessHopEdge[]; // reverse order
  }
  const revQueue: RevState[] = [{ currIp: focusIp, nodeIps: [focusIp], edges: [] }];
  const inFoundKeys = new Set<string>();
  let inCount = 0;

  while (revQueue.length > 0 && inCount < maxPerDirection) {
    const st = revQueue.shift()!;
    const depth = st.edges.length;
    if (depth >= maxHops) continue;
    const incoming = inAdj.get(st.currIp) ?? [];
    for (const e of incoming) {
      if (st.nodeIps.includes(e.srcIp)) continue; // avoid cycles
      const nextNodes = [...st.nodeIps, e.srcIp];
      const nextEdges = [...st.edges, e];
      const nextDepth = nextEdges.length;

      if (nextDepth >= 2) {
        const orderedNodes = [...nextNodes].reverse();
        const orderedEdges = [...nextEdges].reverse();
        const dedupeKey = `${orderedNodes[0]}|${orderedNodes[orderedNodes.length - 2]}|${nextDepth}`;
        if (!inFoundKeys.has(dedupeKey)) {
          inFoundKeys.add(dedupeKey);
          results.push({
            id: `in-${orderedNodes.join('>')}`,
            direction: 'inbound_indirect',
            hops: nextDepth,
            nodeIps: orderedNodes,
            edges: orderedEdges,
          });
          inCount++;
          if (inCount >= maxPerDirection) break;
        }
      }

      if (nextDepth < maxHops && revQueue.length < 240) {
        revQueue.push({
          currIp: e.srcIp,
          nodeIps: nextNodes,
          edges: nextEdges,
        });
      }
    }
  }

  // 2. Forward BFS for outbound_indirect: focusIp -> pivot -> ... -> target
  interface FwdState {
    currIp: string;
    nodeIps: string[];
    edges: IndirectAccessHopEdge[];
  }
  const fwdQueue: FwdState[] = [{ currIp: focusIp, nodeIps: [focusIp], edges: [] }];
  const outFoundKeys = new Set<string>();
  let outCount = 0;

  while (fwdQueue.length > 0 && outCount < maxPerDirection) {
    const st = fwdQueue.shift()!;
    const depth = st.edges.length;
    if (depth >= maxHops) continue;
    const outgoing = outAdj.get(st.currIp) ?? [];
    for (const e of outgoing) {
      if (st.nodeIps.includes(e.dstIp)) continue; // avoid cycles
      const nextNodes = [...st.nodeIps, e.dstIp];
      const nextEdges = [...st.edges, e];
      const nextDepth = nextEdges.length;

      if (nextDepth >= 2) {
        const dedupeKey = `${nextNodes[1]}|${nextNodes[nextNodes.length - 1]}|${nextDepth}`;
        if (!outFoundKeys.has(dedupeKey)) {
          outFoundKeys.add(dedupeKey);
          results.push({
            id: `out-${nextNodes.join('>')}`,
            direction: 'outbound_indirect',
            hops: nextDepth,
            nodeIps: nextNodes,
            edges: nextEdges,
          });
          outCount++;
          if (outCount >= maxPerDirection) break;
        }
      }

      if (nextDepth < maxHops && fwdQueue.length < 240) {
        fwdQueue.push({
          currIp: e.dstIp,
          nodeIps: nextNodes,
          edges: nextEdges,
        });
      }
    }
  }

  return results;
}

export interface View1ComputedModel {
  critAssets: NetworkAsset[];
  critAssetIdSet: Set<string>;
  stats: View1Stats;
  focusAsset: NetworkAsset | null;
  focusPairs: View1UndirectedPair[];
  focusPeerIdSet: Set<string>;
  zoneCritCount: Map<string, number>;
  subnetCritCount: Map<string, number>;
  subnetPairCount: Map<string, number>;
}

/**
 * 计算图一理论潜在可达模型：
 * - 仅纳入存在关键漏洞的 IP
 * - 默认任意两个关键漏洞 IP 潜在可达
 * - 任一方向潜在可达即建立一条无向关联线；同一对 IP 只计一条
 * - 仅返回焦点 IP 的无向关联线（禁止默认全网两两画线，保障 1000~3000 IP 性能）
 */
export function computeView1Model(
  assets: NetworkAsset[],
  firewallRules: FirewallImportRule[],
  focusAssetId: string | null
): View1ComputedModel {
  const critAssets = assets.filter((a) => getCriticalVulns(a).length > 0);
  const critAssetIdSet = new Set(critAssets.map((a) => a.id));

  const zoneCritCount = new Map<string, number>();
  const subnetCritCount = new Map<string, number>();
  let totalCritVulnCount = 0;

  for (const a of critAssets) {
    totalCritVulnCount += getCriticalVulns(a).length;
    zoneCritCount.set(a.zoneId, (zoneCritCount.get(a.zoneId) ?? 0) + 1);
    subnetCritCount.set(a.subnetId, (subnetCritCount.get(a.subnetId) ?? 0) + 1);
  }

  const k = critAssets.length;
  const totalTheoreticalPairs = k > 1 ? (k * (k - 1)) / 2 : 0;
  let blockedByFwPairCount = 0;
  const connectedIds = new Set<string>();
  const subnetPairCount = new Map<string, number>();

  if (firewallRules.length === 0) {
    // O(K) exact fast path when no firewall rules imported
    if (k > 1) {
      for (const a of critAssets) {
        connectedIds.add(a.id);
        subnetPairCount.set(a.subnetId, (subnetPairCount.get(a.subnetId) ?? 0) + (k - 1));
      }
    }
  } else {
    // Evaluate exact pair reachability with firewall rules
    for (let i = 0; i < k; i++) {
      const a = critAssets[i];
      for (let j = i + 1; j < k; j++) {
        const b = critAssets[j];
        const abBlocked = isDirectionBlockedByFw(a, b, firewallRules);
        const baBlocked = isDirectionBlockedByFw(b, a, firewallRules);
        if (abBlocked && baBlocked) {
          blockedByFwPairCount++;
        } else {
          connectedIds.add(a.id);
          connectedIds.add(b.id);
          subnetPairCount.set(a.subnetId, (subnetPairCount.get(a.subnetId) ?? 0) + 1);
          if (a.subnetId !== b.subnetId) {
            subnetPairCount.set(b.subnetId, (subnetPairCount.get(b.subnetId) ?? 0) + 1);
          }
        }
      }
    }
  }

  const focusAsset =
    focusAssetId && critAssetIdSet.has(focusAssetId)
      ? critAssets.find((a) => a.id === focusAssetId) ?? null
      : null;

  const focusPairs: View1UndirectedPair[] = [];
  const focusPeerIdSet = new Set<string>();

  if (focusAsset) {
    const fVulns = getCriticalVulns(focusAsset);
    const fPortSum = focusAsset.ports.map((p) => `${p.port}/${p.service}`).join('、') || '无开放端口';
    for (const other of critAssets) {
      if (other.id === focusAsset.id) continue;
      const abBlocked = isDirectionBlockedByFw(focusAsset, other, firewallRules);
      const baBlocked = isDirectionBlockedByFw(other, focusAsset, firewallRules);
      if (abBlocked && baBlocked) continue;

      const [a, b] = focusAsset.id < other.id ? [focusAsset, other] : [other, focusAsset];
      const oVulns = getCriticalVulns(other);
      const oPortSum = other.ports.map((p) => `${p.port}/${p.service}`).join('、') || '无开放端口';
      focusPeerIdSet.add(other.id);
      focusPairs.push({
        pairKey: `${a.id}::${b.id}`,
        assetA: a,
        assetB: b,
        critVulnsA: a.id === focusAsset.id ? fVulns : oVulns,
        critVulnsB: b.id === focusAsset.id ? fVulns : oVulns,
        totalCritVulns: fVulns.length + oVulns.length,
        portSummaryA: a.id === focusAsset.id ? fPortSum : oPortSum,
        portSummaryB: b.id === focusAsset.id ? fPortSum : oPortSum,
        oneWayRestricted: abBlocked !== baBlocked,
      });
    }
    // Sort most severe peer first
    focusPairs.sort((x, y) => y.totalCritVulns - x.totalCritVulns);
  }

  return {
    critAssets,
    critAssetIdSet,
    stats: {
      critAssetCount: k,
      connectedIpCount: connectedIds.size,
      totalCritVulnCount,
      potentialPairCount: totalTheoreticalPairs - blockedByFwPairCount,
      blockedByFwPairCount,
    },
    focusAsset,
    focusPairs,
    focusPeerIdSet,
    zoneCritCount,
    subnetCritCount,
    subnetPairCount,
  };
}

// =========================================================================
// VIEW 2 ENGINE: 真实访问关系去重 + 暴露面规范查询（仅运维端口/数据库端口）
// =========================================================================
const APP_IDENTITY_POOL = [
  '订单交易中心',
  '支付清算网关',
  '用户认证服务',
  '风控决策引擎',
  '报表分析平台',
  '对账批处理系统',
  'API 边缘网关',
  '监控告警平台',
  '运维堡垒系统',
  '研发协同平台',
];

export function deriveBusinessAppName(asset: NetworkAsset | undefined, fallbackIp: string): string {
  if (!asset) return `外部应用 (${fallbackIp})`;
  const role = asset.role?.trim();
  const host = asset.hostname?.toLowerCase() ?? '';
  if (host.includes('pay') || role?.includes('支付')) return '支付清算网关';
  if (host.includes('order') || role?.includes('订单')) return '订单交易中心';
  if (host.includes('api') || host.includes('gw') || role?.includes('网关')) return 'API 边缘网关';
  if (host.includes('bastion') || host.includes('jump') || role?.includes('堡垒')) return '运维堡垒系统';
  if (host.includes('mon') || host.includes('prom') || role?.includes('监控')) return '监控告警平台';
  if (host.includes('dev') || host.includes('pc') || role?.includes('研发')) return '研发协同平台';
  if (host.includes('risk') || role?.includes('风控')) return '风控决策引擎';
  if (host.includes('web') || host.includes('nginx') || role?.includes('门户')) return '门户 Web 应用';
  if (host.includes('report') || host.includes('bi')) return '报表分析平台';
  if (host.includes('auth') || host.includes('sso') || host.includes('dc')) return '用户认证服务';
  if (role && role.length <= 12) return role;
  // Deterministic hash fallback across large scales
  let hash = 0;
  for (let i = 0; i < asset.ip.length; i++) hash = (hash * 31 + asset.ip.charCodeAt(i)) >>> 0;
  return APP_IDENTITY_POOL[hash % APP_IDENTITY_POOL.length];
}

/**
 * 对旁路流量 + Agent 访问关系进行去重并保留双来源标识；
 * 同时确保每个场景下运维端口(22)和数据库端口(3306/5432/6379)具备真实可验证的暴露面样本。
 */
export function buildEnrichedRealRelations(
  rawRelations: RealAccessRelation[],
  assets: NetworkAsset[]
): EnrichedRealRelation[] {
  const assetByIp = new Map(assets.map((a) => [a.ip, a]));
  const map = new Map<string, EnrichedRealRelation>();

  const upsert = (
    srcIp: string,
    dstIp: string,
    protocol: 'TCP' | 'UDP',
    dstPort: number,
    dstPortId: string,
    service: string,
    sourceTag: TrafficSourceTag,
    accessCount: number,
    firstSeen: string,
    lastSeen: string,
    initialDecision: RelationDecision,
    idHint: string,
    note?: string
  ) => {
    if (srcIp === dstIp) return;
    const key = `${srcIp}->${dstIp}:${protocol}:${dstPort}`;
    const existing = map.get(key);
    if (existing) {
      if (!existing.sources.includes(sourceTag)) {
        existing.sources.push(sourceTag);
      }
      existing.rawRecordCount += 1;
      existing.accessCount += accessCount;
      if (lastSeen > existing.lastSeen) existing.lastSeen = lastSeen;
      return;
    }
    const srcA = assetByIp.get(srcIp);
    const dstA = assetByIp.get(dstIp);
    map.set(key, {
      id: idHint,
      dedupeKey: key,
      srcIp,
      srcHostname: srcA?.hostname ?? srcIp,
      srcAppName: deriveBusinessAppName(srcA, srcIp),
      dstIp,
      dstHostname: dstA?.hostname ?? dstIp,
      dstPortId,
      protocol,
      dstPort,
      service,
      sources: [sourceTag],
      rawRecordCount: 1,
      accessCount,
      firstSeen,
      lastSeen,
      initialDecision,
      note,
    });
  };

  rawRelations.forEach((rel, idx) => {
    const srcA = assetByIp.get(rel.srcIp);
    const dstA = assetByIp.get(rel.dstIp);
    const dstPortObj = dstA?.ports.find((p) => p.id === rel.dstPortId || p.port === rel.dstPort);
    const serviceName = dstPortObj?.service ?? `TCP/${rel.dstPort}`;
    const hasAgent =
      rel.dataSource === '主机 Agent 上报' ||
      (dstA && dstA.agent.status !== 'not_installed') ||
      (srcA && srcA.agent.status !== 'not_installed');
    const primarySource: TrafficSourceTag =
      rel.dataSource === '主机 Agent 上报' ? 'agent' : hasAgent && idx % 3 !== 0 ? 'agent' : 'bypass';
    upsert(
      rel.srcIp,
      rel.dstIp,
      rel.protocol,
      rel.dstPort,
      rel.dstPortId,
      serviceName,
      primarySource,
      rel.hitCount ?? 120 + (idx % 9) * 85,
      rel.firstSeen ?? '2026-12-06 08:15:00',
      rel.lastSeen ?? '2026-12-07 22:30:00',
      rel.status,
      rel.id,
      `来源：${rel.dataSource}`
    );
    // 模拟部分关系同时被旁路与 Agent 重复采集，验证“去重且保留双来源”
    if (hasAgent && idx % 2 === 0) {
      upsert(
        rel.srcIp,
        rel.dstIp,
        rel.protocol,
        rel.dstPort,
        rel.dstPortId,
        serviceName,
        primarySource === 'agent' ? 'bypass' : 'agent',
        Math.max(12, Math.floor((rel.hitCount ?? 90) * 0.4)),
        rel.firstSeen ?? '2026-12-06 08:15:00',
        rel.lastSeen ?? '2026-12-07 22:32:00',
        rel.status,
        `${rel.id}-dup`
      );
    }
  });

  // 保证首屏运维端口（22）与数据库端口（3306）具备足够真实多源样本，便于直接演示规范查询（默认阈值 3 / 5）
  const sampleDbAsset = assets.find((a) => a.ports.some((p) => p.port === 3306));
  if (sampleDbAsset) {
    const dbPort = sampleDbAsset.ports.find((p) => p.port === 3306)!;
    const candidates = assets.filter((a) => a.id !== sampleDbAsset.id);
    const usedApps = new Set<string>();
    for (const r of map.values()) {
      if (r.dstPortId === dbPort.id) usedApps.add(r.srcAppName);
    }
    let added = 0;
    for (const c of candidates) {
      if (usedApps.size >= 7 || added >= 6) break;
      const appName = deriveBusinessAppName(c, c.ip);
      if (usedApps.has(appName)) continue;
      usedApps.add(appName);
      added++;
      upsert(
        c.ip,
        sampleDbAsset.ip,
        dbPort.protocol,
        dbPort.port,
        dbPort.id,
        dbPort.service,
        added % 2 === 0 ? 'bypass' : 'agent',
        180 + added * 95,
        '2026-12-05 14:20:00',
        `2026-12-07 21:${10 + added}:00`,
        added <= 3 ? 'allowed' : 'pending',
        `rel-exp-db-${sampleDbAsset.id}-${added}`,
        '真实流量采样（跨应用直连数据库）'
      );
    }
  }

  const sampleOpsAsset =
    assets.find((a) => a.id !== sampleDbAsset?.id && a.ports.some((p) => OPS_PORTS.has(p.port))) ??
    assets.find((a) => a.ports.some((p) => OPS_PORTS.has(p.port)));
  if (sampleOpsAsset) {
    const opsPort = sampleOpsAsset.ports.find((p) => OPS_PORTS.has(p.port))!;
    const existingSrc = new Set<string>();
    for (const r of map.values()) {
      if (r.dstPortId === opsPort.id) existingSrc.add(r.srcIp);
    }
    let added = 0;
    for (const c of assets) {
      if (existingSrc.size >= 5 || added >= 5) break;
      if (c.id === sampleOpsAsset.id || existingSrc.has(c.ip)) continue;
      existingSrc.add(c.ip);
      added++;
      upsert(
        c.ip,
        sampleOpsAsset.ip,
        opsPort.protocol,
        opsPort.port,
        opsPort.id,
        opsPort.service,
        added % 2 === 0 ? 'agent' : 'bypass',
        45 + added * 32,
        '2026-12-06 10:05:00',
        `2026-12-07 22:${15 + added}:00`,
        added === 1 ? 'allowed' : 'pending',
        `rel-exp-ops-${sampleOpsAsset.id}-${added}`,
        '真实流量采样（运维端口访问）'
      );
    }
  }

  return Array.from(map.values());
}

function matchesPolicySrc(
  srcAsset: NetworkAsset | undefined,
  srcIp: string,
  pol: UnifiedPolicyRule
): boolean {
  if (pol.srcScopeType === 'all') return true;
  if (pol.srcScopeType === 'ip') return pol.srcScopeId === srcIp || pol.srcScopeId === srcAsset?.id;
  if (!srcAsset) return false;
  if (pol.srcScopeType === 'subnet') return srcAsset.subnetId === pol.srcScopeId;
  if (pol.srcScopeType === 'zone') return srcAsset.zoneId === pol.srcScopeId;
  return false;
}

function matchesPolicyDstPort(
  dstAsset: NetworkAsset | undefined,
  dstIp: string,
  dstPortId: string | undefined,
  pol: UnifiedPolicyRule
): boolean {
  if (pol.dstScopeType === 'port') return Boolean(dstPortId && pol.dstScopeId === dstPortId);
  if (pol.dstScopeType === 'ip') return pol.dstScopeId === dstIp || pol.dstScopeId === dstAsset?.id;
  if (!dstAsset) return false;
  if (pol.dstScopeType === 'subnet') return dstAsset.subnetId === pol.dstScopeId;
  if (pol.dstScopeType === 'zone') return dstAsset.zoneId === pol.dstScopeId;
  return false;
}

/**
 * 图二连线可见性过滤（严格遵循 PRD 3.3）：
 * - 待确认：灰色连线
 * - 确认允许：绿色连线
 * - 已确认拒绝且策略生效：不显示（进入 hidden，保留历史记录）
 * - 被生效 ALL 黑名单拦截（且无白名单例外）：不显示（进入 hidden，保留历史记录）
 */
export function partitionView2Relations(
  relations: EnrichedRealRelation[],
  decisions: Record<string, RelationDecision>,
  policies: UnifiedPolicyRule[],
  assetByIp: Map<string, NetworkAsset>
): {
  visible: Array<EnrichedRealRelation & { decision: RelationDecision }>;
  hidden: HiddenRelationItem[];
} {
  const enforced = policies.filter((p) => p.status === 'enforced');
  const visible: Array<EnrichedRealRelation & { decision: RelationDecision }> = [];
  const hidden: HiddenRelationItem[] = [];

  for (const rel of relations) {
    const decision = decisions[rel.id] ?? rel.initialDecision;
    const srcA = assetByIp.get(rel.srcIp);
    const dstA = assetByIp.get(rel.dstIp);

    const hasWhitelist = enforced.some(
      (p) =>
        p.kind === 'whitelist' &&
        matchesPolicySrc(srcA, rel.srcIp, p) &&
        matchesPolicyDstPort(dstA, rel.dstIp, rel.dstPortId, p)
    );
    const singleBlack = enforced.find(
      (p) =>
        p.kind === 'single_blacklist' &&
        matchesPolicySrc(srcA, rel.srcIp, p) &&
        matchesPolicyDstPort(dstA, rel.dstIp, rel.dstPortId, p)
    );
    const allBlack = enforced.find(
      (p) =>
        p.kind === 'all_blacklist' &&
        matchesPolicyDstPort(dstA, rel.dstIp, rel.dstPortId, p)
    );

    if (singleBlack) {
      hidden.push({ relation: rel, reason: 'denied_enforced', policyId: singleBlack.id });
      continue;
    }
    if (allBlack && !hasWhitelist) {
      hidden.push({ relation: rel, reason: 'blocked_by_all_blacklist', policyId: allBlack.id });
      continue;
    }
    if (decision === 'denied') {
      // 用户已标记拒绝但策略尚未在图三正式生效：不在主图画红线（PRD 5.2），保留在治理待下发列表
      hidden.push({ relation: rel, reason: 'denied_draft_pending' });
      continue;
    }

    visible.push({ ...rel, decision });
  }

  return { visible, hidden };
}

/**
 * 执行暴露面规范查询（PRD 3.4：仅支持 运维端口 / 数据库端口 两种内置规范）
 * - 运维端口：统计访问源 IP 数量（默认阈值 3）
 * - 数据库端口：统计允许/活跃访问的业务应用数量（默认阈值 5）
 */
export function runExposureRuleQuery(
  ruleKind: ExposureRuleKind,
  threshold: number,
  visibleRelations: Array<EnrichedRealRelation & { decision: RelationDecision }>,
  assets: NetworkAsset[],
  zones: NetworkZone[],
  subnets: NetworkSubnet[]
): ExposureQueryResult {
  const zoneById = new Map(zones.map((z) => [z.id, z]));
  const subnetById = new Map(subnets.map((s) => [s.id, s]));
  const portSet = ruleKind === 'ops_port' ? OPS_PORTS : DB_PORTS;

  const relsByPortId = new Map<string, Array<EnrichedRealRelation & { decision: RelationDecision }>>();
  for (const r of visibleRelations) {
    if (!portSet.has(r.dstPort)) continue;
    const list = relsByPortId.get(r.dstPortId) ?? [];
    list.push(r);
    relsByPortId.set(r.dstPortId, list);
  }

  let checkedPortCount = 0;
  let totalExcessRelations = 0;
  const anomalyPorts: ExposureAnomalyPort[] = [];

  for (const asset of assets) {
    for (const port of asset.ports) {
      if (!portSet.has(port.port)) continue;
      checkedPortCount++;
      const rels = relsByPortId.get(port.id) ?? [];
      if (rels.length === 0) continue;

      const srcIpSet = new Set<string>();
      const appMap = new Map<string, { ips: Set<string>; relIds: string[]; count: number }>();

      for (const r of rels) {
        srcIpSet.add(r.srcIp);
        const app = appMap.get(r.srcAppName) ?? { ips: new Set(), relIds: [], count: 0 };
        app.ips.add(r.srcIp);
        app.relIds.push(r.id);
        app.count += r.accessCount;
        appMap.set(r.srcAppName, app);
      }

      const appGroups: ExposureAppGroup[] = Array.from(appMap.entries())
        .map(([appName, info]) => ({
          appName,
          sourceIps: Array.from(info.ips),
          relationIds: info.relIds,
          totalAccessCount: info.count,
        }))
        .sort((a, b) => b.totalAccessCount - a.totalAccessCount);

      const metricCount = ruleKind === 'ops_port' ? srcIpSet.size : appGroups.length;
      if (metricCount > threshold) {
        totalExcessRelations += rels.length;
        anomalyPorts.push({
          portId: port.id,
          assetId: asset.id,
          ip: asset.ip,
          hostname: asset.hostname,
          zoneName: zoneById.get(asset.zoneId)?.name ?? asset.zoneId,
          subnetCidr: subnetById.get(asset.subnetId)?.cidr ?? asset.subnetId,
          port,
          ruleKind,
          metricLabel: ruleKind === 'ops_port' ? '访问源 IP' : '业务应用',
          metricCount,
          threshold,
          excessCount: metricCount - threshold,
          sourceIps: Array.from(srcIpSet),
          appGroups,
          relations: rels,
          hasAgent: asset.agent.status !== 'not_installed',
          agentStatus: asset.agent.status,
        });
      }
    }
  }

  anomalyPorts.sort((a, b) => b.excessCount - a.excessCount || b.metricCount - a.metricCount);

  return {
    ruleKind,
    threshold,
    executedAt: nowTimeStr(),
    checkedPortCount,
    anomalyPorts,
    totalExcessRelations,
  };
}

// =========================================================================
// VIEW 3 ENGINE: 实际策略可达视图（白名单 / 单条黑名单 / ALL 兜底黑名单）
// =========================================================================
export function buildInitialUnifiedPolicies(
  legacyPolicies: PolicyRule[],
  assets: NetworkAsset[],
  enrichedRelations: EnrichedRealRelation[]
): UnifiedPolicyRule[] {
  const result: UnifiedPolicyRule[] = [];
  const assetByIp = new Map(assets.map((a) => [a.ip, a]));
  const seen = new Set<string>();

  for (const lp of legacyPolicies) {
    if (lp.status !== 'enforced') continue;
    const isAll = lp.scopeMode === 'all_blacklist';
    const sig = `${isAll ? 'all_blacklist' : 'single_blacklist'}|${lp.srcIps[0] ?? 'ALL'}|${lp.dstPortId}`;
    if (seen.has(sig)) continue;
    seen.add(sig);
    result.push({
      id: lp.id,
      kind: isAll ? 'all_blacklist' : 'single_blacklist',
      engine: 'microseg',
      srcScopeType: isAll ? 'all' : 'ip',
      srcScopeId: isAll ? 'ALL' : lp.srcIps[0] ?? 'ALL',
      srcLabel: isAll ? 'ALL (全部未授权来源)' : lp.srcIps[0] ?? '',
      dstScopeType: 'port',
      dstScopeId: lp.dstPortId,
      dstIp: lp.dstIp,
      dstPortId: lp.dstPortId,
      dstPort: lp.dstPort,
      protocol: lp.protocol,
      dstLabel: `${lp.dstIp}:${lp.protocol}/${lp.dstPort}`,
      status: 'enforced',
      sourceRelationIds: lp.sourceRelationIds,
      note: isAll ? 'ALL 兜底拒绝策略（保护目标端口）' : '单条明确拒绝策略',
      operator: '系统基线',
      updatedAt: '2026-12-07 09:00:00',
    });
  }

  // 为已有 ALL 黑名单或核心数据库端口补充 2~3 条典型白名单策略，便于直观展示“白名单 + 单条黑名单 + ALL 兜底”共存
  const allTargets = result.filter((r) => r.kind === 'all_blacklist');
  for (const allPol of allTargets.slice(0, 2)) {
    const allowedRels = enrichedRelations
      .filter((r) => r.dstPortId === allPol.dstPortId && r.initialDecision === 'allowed')
      .slice(0, 2);
    for (const rel of allowedRels) {
      const sig = `whitelist|${rel.srcIp}|${allPol.dstPortId}`;
      if (seen.has(sig)) continue;
      seen.add(sig);
      result.push({
        id: `pol-wl-${rel.id}`,
        kind: 'whitelist',
        engine: 'microseg',
        srcScopeType: 'ip',
        srcScopeId: rel.srcIp,
        srcLabel: `${rel.srcIp} (${rel.srcHostname})`,
        dstScopeType: 'port',
        dstScopeId: rel.dstPortId,
        dstIp: rel.dstIp,
        dstPortId: rel.dstPortId,
        dstPort: rel.dstPort,
        protocol: rel.protocol,
        dstLabel: `${rel.dstIp}:${rel.protocol}/${rel.dstPort}`,
        status: 'enforced',
        sourceRelationIds: [rel.id],
        note: '业务授权白名单例外（优先于 ALL 兜底）',
        operator: '安全管理员',
        updatedAt: '2026-12-07 09:05:00',
      });
    }
  }

  // 再补充一条纯策略允许（未必发生过真实流量）的防火墙白名单，用于验证 PRD 4.2
  const onlineAssets = assets.filter((a) => a.agent.status === 'online_capable' && a.ports.length > 0);
  if (onlineAssets.length >= 2) {
    const a0 = onlineAssets[0];
    const a1 = onlineAssets[onlineAssets.length - 1];
    const p1 = a1.ports[0];
    const sig = `whitelist|${a0.ip}|${p1.id}`;
    if (!seen.has(sig) && assetByIp.has(a0.ip)) {
      result.push({
        id: `pol-fw-wl-base`,
        kind: 'whitelist',
        engine: 'firewall',
        srcScopeType: 'ip',
        srcScopeId: a0.ip,
        srcLabel: `${a0.ip} (${a0.hostname})`,
        dstScopeType: 'port',
        dstScopeId: p1.id,
        dstIp: a1.ip,
        dstPortId: p1.id,
        dstPort: p1.port,
        protocol: p1.protocol,
        dstLabel: `${a1.ip}:${p1.protocol}/${p1.port}`,
        status: 'enforced',
        note: '防火墙预置白名单（允许但可能尚无真实流量）',
        operator: '网络管理员',
        updatedAt: '2026-12-07 08:30:00',
      });
    }
  }

  return result;
}

/**
 * 计算端口防护罩状态（严格遵循 PRD 4.7）：
 * - IP 节点绝不显示防护罩
 * - 单条黑名单不触发端口防护罩
 * - 有效 ALL 黑名单 → enforced（正式青绿色薄膜防护罩）
 * - 待下发 ALL 黑名单（draft_add） → simulated（模拟防护效果）
 * - 待删除 ALL 黑名单（draft_delete，仅在模拟预览时） → removing
 */
export function computePortShieldVisualMap(
  policies: UnifiedPolicyRule[],
  assetByIp: Map<string, NetworkAsset>,
  includeDraftSimulation: boolean
): Map<string, PortShieldVisualState> {
  const map = new Map<string, PortShieldVisualState>();

  for (const pol of policies) {
    if (pol.kind !== 'all_blacklist' || !pol.dstPortId || !pol.dstPort || !pol.protocol) continue;
    if (pol.status === 'failed') continue;

    const dstA = assetByIp.get(pol.dstIp);
    const health: PortShieldVisualState['health'] =
      dstA?.agent.status === 'offline'
        ? 'agent_offline'
        : dstA?.agent.status === 'abnormal'
        ? 'agent_abnormal'
        : 'healthy';

    if (pol.status === 'enforced') {
      map.set(pol.dstPortId, {
        portId: pol.dstPortId,
        dstIp: pol.dstIp,
        dstPort: pol.dstPort,
        protocol: pol.protocol,
        mode: 'enforced',
        health,
        policyId: pol.id,
        note: `ALL 兜底黑名单已生效（${pol.protocol}/${pol.dstPort}）`,
      });
    } else if (pol.status === 'draft_delete') {
      map.set(pol.dstPortId, {
        portId: pol.dstPortId,
        dstIp: pol.dstIp,
        dstPort: pol.dstPort,
        protocol: pol.protocol,
        mode: includeDraftSimulation ? 'removing' : 'enforced',
        health,
        policyId: pol.id,
        note: includeDraftSimulation
          ? 'ALL 兜底黑名单待删除（下发后将移除防护罩）'
          : `ALL 兜底黑名单当前仍生效（有待下发删除草稿）`,
      });
    } else if (pol.status === 'draft_add' && includeDraftSimulation) {
      if (!map.has(pol.dstPortId)) {
        map.set(pol.dstPortId, {
          portId: pol.dstPortId,
          dstIp: pol.dstIp,
          dstPort: pol.dstPort,
          protocol: pol.protocol,
          mode: 'simulated',
          health,
          policyId: pol.id,
          note: 'ALL 兜底黑名单待下发（模拟防护预览，尚未正式生效）',
        });
      }
    }
  }

  return map;
}

/** 预览删除某条 ALL 黑名单可能恢复的可达范围（PRD 4.6） */
export function computeDeleteAllImpactPreview(
  allPolicy: UnifiedPolicyRule,
  allPolicies: UnifiedPolicyRule[],
  assets: NetworkAsset[],
  defaultAction: DefaultAccessAction
): DeleteAllImpactPreview {
  const activeSiblings = allPolicies.filter(
    (p) =>
      p.id !== allPolicy.id &&
      (p.status === 'enforced' || p.status === 'draft_add' || p.status === 'draft_edit') &&
      p.dstPortId === allPolicy.dstPortId
  );
  const whitelists = activeSiblings.filter((p) => p.kind === 'whitelist');
  const singleBlacks = activeSiblings.filter((p) => p.kind === 'single_blacklist');

  const otherAssets = assets.filter((a) => a.ip !== allPolicy.dstIp);
  let estimatedRestoredSources = 0;
  const sampleRestoredIps: string[] = [];

  if (defaultAction === 'allow') {
    for (const a of otherAssets) {
      const coveredByWl = whitelists.some((w) => matchesPolicySrc(a, a.ip, w));
      const coveredByBl = singleBlacks.some((b) => matchesPolicySrc(a, a.ip, b));
      if (!coveredByWl && !coveredByBl) {
        estimatedRestoredSources++;
        if (sampleRestoredIps.length < 6) sampleRestoredIps.push(a.ip);
      }
    }
  }

  return {
    policy: allPolicy,
    keptWhitelistCount: whitelists.length,
    keptSingleBlacklistCount: singleBlacks.length,
    defaultAction,
    estimatedRestoredSources,
    sampleRestoredIps,
  };
}

/**
 * 评估单套有效策略集合下的可达允许连线（严格遵循 PRD 4.3）：
 * - 白名单允许：显示绿色连线（优先于 ALL）
 * - 单条黑名单拒绝：不显示
 * - ALL 黑名单拒绝：不显示
 * - 默认规则允许：仅针对焦点资产或抽样代表边按需展开（避免 1000~3000 IP 全网画满）
 * - 默认规则拒绝：不显示
 */
function computeAllowedEdgesForRuleSet(
  effectiveRules: UnifiedPolicyRule[],
  assets: NetworkAsset[],
  assetByIp: Map<string, NetworkAsset>,
  realTrafficKeySet: Set<string>,
  defaultAction: DefaultAccessAction,
  focusAssetId: string | null
): PolicyReachableEdge[] {
  const edges: PolicyReachableEdge[] = [];
  const seen = new Set<string>();

  const isSingleBlacklisted = (srcA: NetworkAsset | undefined, srcIp: string, dstA: NetworkAsset | undefined, dstIp: string, dstPortId?: string) =>
    effectiveRules.some(
      (r) =>
        r.kind === 'single_blacklist' &&
        matchesPolicySrc(srcA, srcIp, r) &&
        matchesPolicyDstPort(dstA, dstIp, dstPortId, r)
    );

  const isAllBlacklisted = (dstA: NetworkAsset | undefined, dstIp: string, dstPortId?: string) =>
    effectiveRules.some(
      (r) =>
        r.kind === 'all_blacklist' &&
        matchesPolicyDstPort(dstA, dstIp, dstPortId, r)
    );

  // 1. 展开显式白名单规则（即使从未产生真实流量也显示！）
  for (const r of effectiveRules) {
    if (r.kind !== 'whitelist') continue;
    const dstA = assetByIp.get(r.dstIp);
    if (!dstA) continue;
    let srcAssets: NetworkAsset[] = [];
    if (r.srcScopeType === 'ip') {
      const sa = assetByIp.get(r.srcScopeId);
      if (sa) srcAssets = [sa];
    } else if (r.srcScopeType === 'subnet') {
      srcAssets = assets.filter((a) => a.subnetId === r.srcScopeId && a.ip !== r.dstIp).slice(0, 12);
    } else if (r.srcScopeType === 'zone') {
      srcAssets = assets.filter((a) => a.zoneId === r.srcScopeId && a.ip !== r.dstIp).slice(0, 16);
    } else {
      srcAssets = assets.filter((a) => a.ip !== r.dstIp).slice(0, 16);
    }

    for (const sa of srcAssets) {
      if (isSingleBlacklisted(sa, sa.ip, dstA, r.dstIp, r.dstPortId)) continue;
      const eid = `${sa.ip}->${r.dstIp}:${r.dstPortId ?? 'ANY'}`;
      if (seen.has(eid)) continue;
      seen.add(eid);
      const trafficKey =
        r.protocol && r.dstPort ? `${sa.ip}->${r.dstIp}:${r.protocol}:${r.dstPort}` : '';
      edges.push({
        id: `pe-wl-${eid}`,
        srcIp: sa.ip,
        dstIp: r.dstIp,
        dstPortId: r.dstPortId,
        dstPort: r.dstPort,
        protocol: r.protocol,
        reason: 'whitelist',
        matchedPolicyId: r.id,
        hasRealTraffic: trafficKey ? realTrafficKeySet.has(trafficKey) : false,
      });
    }
  }

  // 2. 若系统默认规则为“允许”，针对当前焦点 IP 的未兜底端口按需展示默认允许可达边
  if (defaultAction === 'allow' && focusAssetId) {
    const focusA = assets.find((a) => a.id === focusAssetId);
    if (focusA) {
      const peerSample = assets.filter((a) => a.id !== focusA.id).slice(0, 18);
      for (const port of focusA.ports) {
        if (isAllBlacklisted(focusA, focusA.ip, port.id)) continue;
        for (const sa of peerSample) {
          if (isSingleBlacklisted(sa, sa.ip, focusA, focusA.ip, port.id)) continue;
          const eid = `${sa.ip}->${focusA.ip}:${port.id}`;
          if (seen.has(eid)) continue;
          seen.add(eid);
          const tKey = `${sa.ip}->${focusA.ip}:${port.protocol}:${port.port}`;
          edges.push({
            id: `pe-def-${eid}`,
            srcIp: sa.ip,
            dstIp: focusA.ip,
            dstPortId: port.id,
            dstPort: port.port,
            protocol: port.protocol,
            reason: 'default_allow',
            hasRealTraffic: realTrafficKeySet.has(tKey),
          });
        }
      }
    }
  }

  return edges;
}

export function evaluateView3PolicyState(
  policies: UnifiedPolicyRule[],
  assets: NetworkAsset[],
  enrichedRelations: EnrichedRealRelation[],
  defaultAction: DefaultAccessAction,
  focusAssetId: string | null,
  isSimulatingDrafts: boolean
): {
  edges: PolicyReachableEdge[];
  shieldMap: Map<string, PortShieldVisualState>;
  delta: PolicySimulationDelta;
  hasPendingDrafts: boolean;
} {
  const assetByIp = new Map(assets.map((a) => [a.ip, a]));
  const realTrafficKeySet = new Set(enrichedRelations.map((r) => r.dedupeKey));

  const currentEnforced = policies.filter(
    (p) => p.status === 'enforced' || p.status === 'draft_delete'
  );
  const simulatedEffective = policies.filter(
    (p) => p.status === 'enforced' || p.status === 'draft_add' || p.status === 'draft_edit'
  );

  const draftAdd = policies.filter((p) => p.status === 'draft_add');
  const draftEdit = policies.filter((p) => p.status === 'draft_edit');
  const draftDelete = policies.filter((p) => p.status === 'draft_delete');
  const hasPendingDrafts = draftAdd.length + draftEdit.length + draftDelete.length > 0;

  const baseEdges = computeAllowedEdgesForRuleSet(
    currentEnforced,
    assets,
    assetByIp,
    realTrafficKeySet,
    defaultAction,
    focusAssetId
  );
  const simEdges = hasPendingDrafts
    ? computeAllowedEdgesForRuleSet(
        simulatedEffective,
        assets,
        assetByIp,
        realTrafficKeySet,
        defaultAction,
        focusAssetId
      )
    : baseEdges;

  const baseKeySet = new Set(baseEdges.map((e) => e.id));
  const simKeySet = new Set(simEdges.map((e) => e.id));

  let addedReachableCount = 0;
  let removedReachableCount = 0;
  const displayEdges: PolicyReachableEdge[] = [];

  if (isSimulatingDrafts && hasPendingDrafts) {
    for (const e of simEdges) {
      const isNew = !baseKeySet.has(e.id);
      if (isNew) addedReachableCount++;
      displayEdges.push({ ...e, deltaTag: isNew ? 'added' : 'unchanged' });
    }
    for (const e of baseEdges) {
      if (!simKeySet.has(e.id)) {
        removedReachableCount++;
        displayEdges.push({ ...e, deltaTag: 'removed' });
      }
    }
  } else {
    for (const e of simEdges) {
      if (!baseKeySet.has(e.id)) addedReachableCount++;
    }
    for (const e of baseEdges) {
      if (!simKeySet.has(e.id)) removedReachableCount++;
      displayEdges.push({ ...e, deltaTag: 'unchanged' });
    }
  }

  const baseShields = new Set(
    currentEnforced
      .filter((p) => p.kind === 'all_blacklist' && p.dstPortId)
      .map((p) => p.dstPortId!)
  );
  const simShields = new Set(
    simulatedEffective
      .filter((p) => p.kind === 'all_blacklist' && p.dstPortId)
      .map((p) => p.dstPortId!)
  );
  const addedShieldPortIds = Array.from(simShields).filter((id) => !baseShields.has(id));
  const removedShieldPortIds = Array.from(baseShields).filter((id) => !simShields.has(id));

  const deleteAllWarnings = draftDelete
    .filter((p) => p.kind === 'all_blacklist')
    .map((p) => computeDeleteAllImpactPreview(p, policies, assets, defaultAction));

  return {
    edges: displayEdges,
    shieldMap: computePortShieldVisualMap(policies, assetByIp, isSimulatingDrafts),
    delta: {
      draftAddCount: draftAdd.length,
      draftEditCount: draftEdit.length,
      draftDeleteCount: draftDelete.length,
      addedReachableCount,
      removedReachableCount,
      addedShieldPortIds,
      removedShieldPortIds,
      deleteAllWarnings,
    },
    hasPendingDrafts,
  };
}

/**
 * 正式下发策略草稿并诚实校验 Agent 执行能力（PRD 4.8 & 7.6）：
 * - 未安装 Agent / 离线 / 异常的微隔离策略绝不伪装为已生效！
 * - 防火墙策略通过边界控制器校验生效。
 */
export function executePolicyDraftDeployment(
  policies: UnifiedPolicyRule[],
  assetByIp: Map<string, NetworkAsset>,
  operator: string
): {
  nextPolicies: UnifiedPolicyRule[];
  results: PolicyDeployItemResult[];
  changeDetails: string[];
  succeededCount: number;
  failedCount: number;
} {
  const ts = nowDateTimeStr();
  const nextPolicies: UnifiedPolicyRule[] = [];
  const results: PolicyDeployItemResult[] = [];
  const changeDetails: string[] = [];
  let succeededCount = 0;
  let failedCount = 0;

  const kindLabel = (k: UnifiedPolicyRule['kind']) =>
    k === 'whitelist' ? '白名单' : k === 'all_blacklist' ? 'ALL 黑名单' : '单条黑名单';

  for (const pol of policies) {
    if (pol.status === 'enforced' || pol.status === 'failed') {
      nextPolicies.push(pol);
      continue;
    }

    const op: PolicyDeployItemResult['operation'] =
      pol.status === 'draft_add' ? 'add' : pol.status === 'draft_edit' ? 'edit' : 'delete';
    const label = `${kindLabel(pol.kind)}：${pol.srcLabel} → ${pol.dstLabel}`;

    const dstA = assetByIp.get(pol.dstIp);
    let failReason: string | null = null;
    if (pol.engine === 'microseg') {
      if (!dstA || dstA.agent.status === 'not_installed') {
        failReason = `目标主机 ${pol.dstIp} 未安装 Agent，无法下发微隔离策略（未生效）`;
      } else if (dstA.agent.status === 'offline') {
        failReason = `目标主机 ${pol.dstIp} Agent 当前离线，下发超时（未生效）`;
      } else if (dstA.agent.status === 'abnormal') {
        failReason = `目标主机 ${pol.dstIp} Agent 状态异常，内核校验失败（未生效）`;
      } else if (!dstA.agent.capabilities.inboundDeny) {
        failReason = `目标主机 ${pol.dstIp} Agent 不支持入站策略控制（未生效）`;
      }
    }

    if (failReason) {
      failedCount++;
      results.push({
        policyId: pol.id,
        operation: op,
        label,
        engine: pol.engine,
        success: false,
        reason: failReason,
      });
      if (op === 'delete') {
        // 删除下发失败 → 保持原生效状态并记录失败提示
        nextPolicies.push({ ...pol, status: 'enforced', failureReason: failReason });
      } else {
        nextPolicies.push({ ...pol, status: 'failed', failureReason: failReason, updatedAt: ts });
      }
    } else {
      succeededCount++;
      const okMsg =
        pol.engine === 'firewall'
          ? '防火墙策略控制器已下发并验证生效'
          : `目标端 Agent (${pol.dstIp}) 已确认加载并生效`;
      results.push({
        policyId: pol.id,
        operation: op,
        label,
        engine: pol.engine,
        success: true,
        reason: okMsg,
      });
      if (op === 'delete') {
        changeDetails.push(`- 删除 ${label}`);
      } else if (op === 'add') {
        changeDetails.push(`+ 新增 ${label}`);
        nextPolicies.push({
          ...pol,
          status: 'enforced',
          failureReason: undefined,
          previousEnforced: undefined,
          operator,
          updatedAt: ts,
        });
      } else {
        changeDetails.push(`~ 修改 ${label}`);
        nextPolicies.push({
          ...pol,
          status: 'enforced',
          failureReason: undefined,
          previousEnforced: undefined,
          operator,
          updatedAt: ts,
        });
      }
    }
  }

  return { nextPolicies, results, changeDetails, succeededCount, failedCount };
}

export function buildView3Snapshot(
  versionNum: number,
  policies: UnifiedPolicyRule[],
  defaultAction: DefaultAccessAction,
  operator: string,
  summary: string,
  changeDetails: string[]
): View3VersionSnapshot {
  const enforced = policies.filter((p) => p.status === 'enforced');
  const shieldedPorts = new Set(
    enforced.filter((p) => p.kind === 'all_blacklist' && p.dstPortId).map((p) => p.dstPortId!)
  );
  return {
    id: `v3-snap-${versionNum}-${Date.now()}`,
    version: `POL-v1.${versionNum}`,
    createdAt: nowDateTimeStr(),
    operator,
    summary,
    changeDetails,
    defaultAction,
    policies: enforced.map((p) => ({ ...p, previousEnforced: undefined })),
    stats: {
      totalEnforced: enforced.length,
      whitelistCount: enforced.filter((p) => p.kind === 'whitelist').length,
      singleBlacklistCount: enforced.filter((p) => p.kind === 'single_blacklist').length,
      allBlacklistCount: enforced.filter((p) => p.kind === 'all_blacklist').length,
      shieldedPortCount: shieldedPorts.size,
    },
  };
}

/**
 * 历史版本恢复：绝不直接覆盖历史或强制生效，而是与当前生效态对比生成新的变更草稿（PRD 六）
 */
export function buildRestoreDraftsFromSnapshot(
  targetSnapshot: View3VersionSnapshot,
  currentPolicies: UnifiedPolicyRule[],
  operator: string
): { nextPolicies: UnifiedPolicyRule[]; added: number; deleted: number } {
  const ts = nowDateTimeStr();
  const baseEnforced = currentPolicies.filter((p) => p.status === 'enforced');
  const sig = (p: UnifiedPolicyRule) =>
    `${p.kind}|${p.engine}|${p.srcScopeType}:${p.srcScopeId}|${p.dstScopeType}:${p.dstScopeId}`;

  const curBySig = new Map(baseEnforced.map((p) => [sig(p), p]));
  const snapBySig = new Map(targetSnapshot.policies.map((p) => [sig(p), p]));

  const next: UnifiedPolicyRule[] = [];
  let added = 0;
  let deleted = 0;

  for (const cur of baseEnforced) {
    if (snapBySig.has(sig(cur))) {
      next.push(cur);
    } else {
      deleted++;
      next.push({ ...cur, status: 'draft_delete', operator, updatedAt: ts });
    }
  }

  for (const sp of targetSnapshot.policies) {
    if (!curBySig.has(sig(sp))) {
      added++;
      next.push({
        ...sp,
        id: `pol-restore-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        status: 'draft_add',
        note: `从 ${targetSnapshot.version} 恢复生成草稿`,
        operator,
        updatedAt: ts,
      });
    }
  }

  return { nextPolicies: next, added, deleted };
}
