import {
  ASSET_LIST_RECORDS,
  AssetListRecord,
  DEFAULT_ZOMBIE_CONFIG,
  evaluateZombieFields,
  matchAssetExposures,
  matchPortExposures,
} from '../data/assetListData';
import {
  BaselineAccessRelation,
  INITIAL_BASELINE_RELATIONS,
  isRfc1918Ip,
} from '../data/baselineLearning';
import { INITIAL_EXPOSURE_ASSETS } from '../data/exposureAssets';
import { INITIAL_VULNERABILITIES } from '../data/vulnerabilities';
import type { VulnerabilityRecord } from '../types/aegis';

export type KnownAttackPathNodeType =
  | '攻击者'
  | '互联网'
  | '边界防火墙'
  | '区域'
  | 'IP'
  | '端口'
  | '漏洞';

export interface AttackPathRawNode {
  id: string;
  name: string;
  type?: string;
}

export interface AttackPathRawLink {
  source: string;
  target: string;
  action?: string;
}

export interface AttackPathApiData {
  nodes: AttackPathRawNode[];
  links: AttackPathRawLink[];
}

export type SanitizedEdgeKind = 'rejected' | 'lateral_ip' | 'normal';

export interface SanitizedAttackNode {
  id: string;
  name: string;
  rawType: string;
  nodeType: KnownAttackPathNodeType | '未知类型';
  isTargetIp?: boolean;
}

export interface SanitizedAttackLink {
  id: string;
  source: string;
  target: string;
  action?: string;
  kind: SanitizedEdgeKind;
}

export interface SanitizedAttackGraph {
  nodes: SanitizedAttackNode[];
  links: SanitizedAttackLink[];
  droppedNodes: number;
  droppedLinks: number;
}

const KNOWN_TYPES = new Set<KnownAttackPathNodeType>([
  '攻击者',
  '互联网',
  '边界防火墙',
  '区域',
  'IP',
  '端口',
  '漏洞',
]);

export function normalizeNodeType(rawType?: string): KnownAttackPathNodeType | '未知类型' {
  const trimmed = (rawType ?? '').trim();
  if (KNOWN_TYPES.has(trimmed as KnownAttackPathNodeType)) {
    return trimmed as KnownAttackPathNodeType;
  }
  return '未知类型';
}

/**
 * 数据清洗：
 * 1. 节点必须有 id 和 name，否则丢弃并按 id 去重
 * 2. 边必须有 source 和 target，且两端点必须在有效节点集中，否则丢弃
 * 3. 边规则严格按优先级：
 *    - action === '拒绝' -> rejected（红色虚线 + ✕，覆盖其余规则）
 *    - 源、目标节点类型均为 'IP' -> lateral_ip（路径分析）
 *    - 其他 -> normal（浅灰实线折线）
 */
export function sanitizeAttackPathData(
  raw: {
    nodes?: Array<Partial<AttackPathRawNode> | null | undefined>;
    links?: Array<Partial<AttackPathRawLink> | null | undefined>;
  } | null | undefined,
  dstip?: string
): SanitizedAttackGraph {
  const rawNodes = Array.isArray(raw?.nodes) ? raw.nodes : [];
  const rawLinks = Array.isArray(raw?.links) ? raw.links : [];

  const nodeMap = new Map<string, SanitizedAttackNode>();
  let droppedNodes = 0;

  for (const item of rawNodes) {
    const id = typeof item?.id === 'string' ? item.id.trim() : '';
    const name = typeof item?.name === 'string' ? item.name.trim() : '';
    if (!id || !name) {
      droppedNodes += 1;
      continue;
    }
    if (nodeMap.has(id)) continue;
    const rawType = typeof item?.type === 'string' ? item.type.trim() : '';
    const nodeType = normalizeNodeType(rawType);
    const isTargetIp = Boolean(
      dstip && nodeType === 'IP' && (name === dstip || name.startsWith(`${dstip}:`))
    );
    nodeMap.set(id, {
      id,
      name,
      rawType,
      nodeType,
      isTargetIp,
    });
  }

  const links: SanitizedAttackLink[] = [];
  const seenEdgeKeys = new Set<string>();
  let droppedLinks = 0;

  rawLinks.forEach((item, index) => {
    const source = typeof item?.source === 'string' ? item.source.trim() : '';
    const target = typeof item?.target === 'string' ? item.target.trim() : '';
    if (!source || !target || source === target) {
      droppedLinks += 1;
      return;
    }
    const sourceNode = nodeMap.get(source);
    const targetNode = nodeMap.get(target);
    if (!sourceNode || !targetNode) {
      droppedLinks += 1;
      return;
    }
    const action = typeof item?.action === 'string' ? item.action.trim() : undefined;
    const edgeKey = `${source}->${target}:${action ?? ''}`;
    if (seenEdgeKeys.has(edgeKey)) return;
    seenEdgeKeys.add(edgeKey);

    let kind: SanitizedEdgeKind = 'normal';
    if (action === '拒绝') {
      kind = 'rejected';
    } else if (sourceNode.nodeType === 'IP' && targetNode.nodeType === 'IP') {
      kind = 'lateral_ip';
    }

    links.push({
      id: `edge-${index}-${source}-${target}`,
      source,
      target,
      action,
      kind,
    });
  });

  return {
    nodes: Array.from(nodeMap.values()),
    links,
    droppedNodes,
    droppedLinks,
  };
}

export interface BuildAttackPathOptions {
  asset?: AssetListRecord | null;
  allAssets?: AssetListRecord[];
  baselineRelations?: BaselineAccessRelation[];
  vulnerabilities?: VulnerabilityRecord[];
}

function inferCveForPort(port: number, os: string, index: number): { name: string; critical: boolean } {
  if (port === 22) return { name: 'CVE-2025-26465 OpenSSH 竞态漏洞', critical: true };
  if (port === 6379) return { name: 'CVE-2026-18432 Redis 未授权/逃逸', critical: true };
  if (port === 80 || port === 443 || port === 8080) {
    return /Windows/i.test(os)
      ? { name: 'CVE-2025-30112 IIS HTTP.sys RCE', critical: true }
      : { name: 'CVE-2026-21409 Ingress/Web 注入', critical: true };
  }
  if (port === 3306 || port === 5432 || port === 1521 || port === 27017) {
    return { name: 'CVE-2025-49102 数据库提权风险', critical: false };
  }
  if (port === 21 || port === 23) {
    return { name: '弱口令 / 明文协议凭证泄露', critical: true };
  }
  if (port === 3389 || port === 445) {
    return { name: 'CVE-2025-29840 SMB/RDP 远程利用', critical: true };
  }
  if (port === 9200 || port === 9090) {
    return { name: '未授权管理端点暴露风险', critical: false };
  }
  return index % 2 === 0
    ? { name: 'CVE-2026-19042 服务组件溢出漏洞', critical: false }
    : { name: '基线弱配置可利用风险', critical: false };
}

/**
 * 按后端接口 `/api/attackGovern/queryAttackPathByIp?dstip=<ip>` 契约构造攻击路径图。
 * 结合真实资产台账、端口暴露、基线访问关系与漏洞情报生成：
 * 攻击者 → 互联网 → 边界防火墙 → 区域 → IP（含横向 IP→IP 路径分析） → 端口 → 漏洞
 */
export function buildAttackPathByIp(
  dstip: string,
  options: BuildAttackPathOptions = {}
): AttackPathApiData {
  const ip = dstip.trim();
  if (!ip) {
    return { nodes: [], links: [] };
  }

  const assetsPool = options.allAssets?.length ? options.allAssets : ASSET_LIST_RECORDS;
  const relationsPool = options.baselineRelations?.length
    ? options.baselineRelations
    : INITIAL_BASELINE_RELATIONS;
  const vulnPool = options.vulnerabilities?.length
    ? options.vulnerabilities
    : INITIAL_VULNERABILITIES;

  const targetAsset =
    options.asset && options.asset.ip === ip
      ? options.asset
      : assetsPool.find((a) => a.ip === ip) ?? null;

  const nodes: AttackPathRawNode[] = [];
  const links: AttackPathRawLink[] = [];
  const nodeIds = new Set<string>();

  const pushNode = (node: AttackPathRawNode) => {
    if (nodeIds.has(node.id)) return;
    nodeIds.add(node.id);
    nodes.push(node);
  };

  const pushLink = (link: AttackPathRawLink) => {
    links.push(link);
  };

  const isInternal = isRfc1918Ip(ip);
  const effectiveZombie = targetAsset
    ? evaluateZombieFields(
        {
          noAccessDays: targetAsset.noAccessDays,
          probeFailDays: targetAsset.probeFailDays,
          baseRiskScore: targetAsset.baseRiskScore,
        },
        DEFAULT_ZOMBIE_CONFIG
      )
    : null;
  const inactiveZombie =
    targetAsset?.inactivePortZombie === 1 || effectiveZombie?.inactivePortZombie === 1;

  const targetMatchedExposures = targetAsset
    ? matchAssetExposures(targetAsset, INITIAL_EXPOSURE_ASSETS)
    : [];
  const exposedPorts = (targetAsset?.ports ?? []).filter(
    (p) => matchPortExposures(p.port, targetMatchedExposures).length > 0
  );
  const candidatePorts =
    exposedPorts.length > 0
      ? exposedPorts.slice(0, 3)
      : (targetAsset?.ports ?? []).slice(0, 2);

  const inboundRelations = relationsPool.filter((r) => r.dstIp === ip);
  const outboundRelations = relationsPool.filter((r) => r.srcIp === ip);

  // 起点：攻击者 -> 互联网 -> 边界防火墙 -> 区域
  pushNode({ id: 'attacker-ext', name: '外部攻击者', type: '攻击者' });
  pushNode({ id: 'internet-gw', name: '互联网 (0.0.0.0/0)', type: '互联网' });
  pushNode({
    id: 'edge-fw',
    name: isInternal ? '边界防火墙 FW-01' : '公网边界防火墙',
    type: '边界防火墙',
  });

  const targetZoneName = targetAsset
    ? `${targetAsset.securityZone} (${targetAsset.subnet})`
    : isInternal
    ? '生产核心区'
    : 'DMZ 接入区';

  pushNode({ id: 'zone-target', name: targetZoneName, type: '区域' });
  pushNode({
    id: 'ip-target',
    name: ip,
    type: 'IP',
  });

  pushLink({ source: 'attacker-ext', target: 'internet-gw' });
  pushLink({ source: 'internet-gw', target: 'edge-fw' });

  const canReachFromInternet = !isInternal || exposedPorts.length > 0;
  if (canReachFromInternet && !inactiveZombie) {
    pushLink({ source: 'edge-fw', target: 'zone-target' });
    pushLink({ source: 'zone-target', target: 'ip-target' });
  } else {
    // 策略阻断公网直连：边界防火墙 -> 目标区域 标记 action: '拒绝'
    pushLink({ source: 'edge-fw', target: 'zone-target', action: '拒绝' });
    pushLink({ source: 'zone-target', target: 'ip-target' });
  }

  // 查找/构造可作为横向跳板的关联 IP 节点（触发 IP -> IP「路径分析」边，以及部分「拒绝」微隔离边）
  const inboundSourceIps: string[] = [];
  for (const rel of inboundRelations) {
    if (rel.srcIp !== ip && !inboundSourceIps.includes(rel.srcIp)) {
      inboundSourceIps.push(rel.srcIp);
    }
  }

  if (inboundSourceIps.length === 0) {
    const gatewayOrJump = assetsPool.find(
      (a) =>
        a.ip !== ip &&
        (a.category === '网关' ||
          a.name.includes('jumpbox') ||
          (() => {
            const m = matchAssetExposures(a, INITIAL_EXPOSURE_ASSETS);
            return a.ports.some((p) => matchPortExposures(p.port, m).length > 0);
          })())
    );
    if (gatewayOrJump) {
      inboundSourceIps.push(gatewayOrJump.ip);
    }
    const sameSubnetPeer = assetsPool.find(
      (a) => a.ip !== ip && targetAsset && a.subnet === targetAsset.subnet
    );
    if (sameSubnetPeer && !inboundSourceIps.includes(sameSubnetPeer.ip)) {
      inboundSourceIps.push(sameSubnetPeer.ip);
    }
  }

  // 最多展示 2 条上游横向跳板 IP，清晰体现 DMZ / 边界跳板横向打到目的 IP
  const lateralSources = inboundSourceIps.slice(0, 2);
  if (lateralSources.length > 0) {
    pushNode({
      id: 'zone-dmz',
      name: 'DMZ / 跳板接入区',
      type: '区域',
    });
    pushLink({ source: 'edge-fw', target: 'zone-dmz' });

    lateralSources.forEach((srcIp, idx) => {
      const srcNodeId = `ip-src-${idx}`;
      pushNode({
        id: srcNodeId,
        name: srcIp,
        type: 'IP',
      });
      pushLink({ source: 'zone-dmz', target: srcNodeId });

      // 若目标节点已安装在线 Agent 且为第二条非核心旁路跳板，或目标为无活跃端口僵尸，演示微隔离策略「拒绝」覆盖 IP->IP
      const agentProtected = targetAsset?.agentStatus === '在线';
      const blockedByMicroseg = inactiveZombie || (agentProtected && idx === 1);
      pushLink({
        source: srcNodeId,
        target: 'ip-target',
        ...(blockedByMicroseg ? { action: '拒绝' } : {}),
      });
    });
  }

  // 下游受威胁 IP（展示 IP -> IP「路径分析」横向扩散）
  if (outboundRelations.length > 0 && !inactiveZombie) {
    const downIp = outboundRelations[0].dstIp;
    if (downIp && downIp !== ip) {
      pushNode({ id: 'ip-downstream', name: downIp, type: 'IP' });
      pushLink({ source: 'ip-target', target: 'ip-downstream' });
    }
  }

  // 端口节点 & 漏洞节点
  const matchingVulns = vulnPool.filter(
    (v) => v.assetIp === ip || (targetAsset && v.assetName === targetAsset.name)
  );

  if (candidatePorts.length === 0) {
    const fallbackPort = '443/TCP';
    pushNode({ id: 'port-default', name: fallbackPort, type: '端口' });
    pushLink({
      source: 'ip-target',
      target: 'port-default',
      ...(inactiveZombie ? { action: '拒绝' } : {}),
    });
    pushNode({
      id: 'vuln-default',
      name: matchingVulns[0]
        ? `${matchingVulns[0].cveId} ${matchingVulns[0].title.slice(0, 14)}`
        : '基线弱口令/服务指纹风险',
      type: '漏洞',
    });
    pushLink({
      source: 'port-default',
      target: 'vuln-default',
      ...(inactiveZombie ? { action: '拒绝' } : {}),
    });
  } else {
    candidatePorts.forEach((p, idx) => {
      const portId = `port-${p.port}-${p.protocol}`;
      pushNode({
        id: portId,
        name: `${p.port}/${p.protocol} (${p.service})`,
        type: '端口',
      });

      const isPortBlocked =
        inactiveZombie ||
        p.probeStatus === '失活' ||
        p.probeStatus === '已收敛';

      pushLink({
        source: 'ip-target',
        target: portId,
        ...(isPortBlocked ? { action: '拒绝' } : {}),
      });

      const matchedVuln =
        matchingVulns.find((v) => v.ports.includes(String(p.port))) ??
        (idx === 0 ? matchingVulns[0] : undefined);
      const inferred = inferCveForPort(p.port, targetAsset?.os ?? 'Linux', idx);
      const vulnLabel = matchedVuln
        ? `${matchedVuln.cveId} (${matchedVuln.cvss})`
        : inferred.name;

      // 仅对关键/高风险或首个端口挂载漏洞节点，避免图谱过度拥挤
      if (matchedVuln || inferred.critical || idx === 0) {
        const vulnId = `vuln-${p.port}`;
        pushNode({
          id: vulnId,
          name: vulnLabel,
          type: '漏洞',
        });
        pushLink({
          source: portId,
          target: vulnId,
          ...(isPortBlocked ? { action: '拒绝' } : {}),
        });
      }
    });
  }

  return { nodes, links };
}
