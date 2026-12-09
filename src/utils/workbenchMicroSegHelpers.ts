import type { VulnLevel } from '../components/common/SecurityPrimitives';
import type {
  MicroSegPortItem,
  MicroSegTargetAsset,
  Neo4jInboundPeer,
} from '../components/views/MicroSegmentationDrawer';
import {
  microSegPolicyKey,
  normalizePolicySource,
  type MicroSegPolicy,
} from '../components/views/microSegPolicies';
import {
  getPortConvergeTarget,
  PORT_CONVERGE_TARGETS,
  resolvePortConvergeId,
  type PortConvergeTarget,
} from '../data/assetAccessGraph';
import {
  ATTACK_SURFACE_ROWS,
  HIGH_RISK_PORTS,
  HIGH_RISK_VULNS,
} from '../data/workbenchData';

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    ip.startsWith('127.')
  );
}

function hashText(input: string): number {
  let h = 0;
  for (let i = 0; i < input.length; i += 1) {
    h = (h * 31 + input.charCodeAt(i)) >>> 0;
  }
  return h;
}

export function resolveWorkbenchConvergeId(
  input: string | { id: string; ip: string; port: number },
): string {
  return typeof input === 'string'
    ? resolvePortConvergeId({ id: input, ip: '', port: 0 })
    : resolvePortConvergeId(input);
}

export function buildWorkbenchMicroSegPortId(targetId: string, port: number): string {
  return `wb-port-${targetId}-${port}`;
}

function buildInboundPeers(target: PortConvergeTarget): Neo4jInboundPeer[] {
  const existingAllowSet = new Set(
    target.existingRules
      .filter((rule) => rule.action === 'ALLOW')
      .map((rule) => rule.src),
  );

  return target.visitors.map((visitor, index) => {
    const privateNet = isPrivateIp(visitor.ip);
    const hostText = (visitor.host || '').toLowerCase();
    const suspicious = /ext|internet|scan|probe|unknown/i.test(hostText);
    const allowedInExisting = existingAllowSet.has(visitor.ip);
    const h = hashText(`${target.id}:${visitor.ip}`);

    let stability: Neo4jInboundPeer['stability'];
    let recommendedAllow: boolean;
    let hits24h: number;

    if (allowedInExisting || (privateNet && !suspicious)) {
      stability = 'high';
      recommendedAllow = true;
      hits24h = 8400 + (h % 9800);
    } else if (privateNet) {
      stability = 'medium';
      recommendedAllow = false;
      hits24h = 680 + (h % 720);
    } else {
      stability = 'anomalous';
      recommendedAllow = false;
      hits24h = 180 + (h % 420);
    }

    return {
      id: `wb-peer-${target.id}-${index}`,
      sourceIp: visitor.ip,
      sourceLabel:
        visitor.host ||
        (privateNet ? '内网业务调用节点' : '公网异常扫描探测源'),
      hits24h,
      stability,
      lastSeen: visitor.lastSeen.slice(5, 16),
      recommendedAllow,
    };
  });
}

function buildLinkedVulns(
  target: PortConvergeTarget,
  convergedTargetIds: ReadonlySet<string>,
): MicroSegPortItem['linkedVulns'] {
  const matched = HIGH_RISK_VULNS.filter(
    (vuln) =>
      vuln.assetIp === target.ip &&
      (vuln.assetPort === target.port || (target.port === 445 && vuln.assetPort === 445)),
  ).map((vuln) => ({
    id: vuln.id,
    cve: vuln.cve?.trim() || 'CVE-待补全',
    title: vuln.title?.trim() || '未命名组件漏洞',
    severity: vuln.level as VulnLevel,
    status: (convergedTargetIds.has(target.id)
      ? 'converged'
      : vuln.status === '已修复'
        ? 'resolved'
        : vuln.status === '已忽略'
          ? 'ignored'
          : 'open') as MicroSegPortItem['linkedVulns'][number]['status'],
  }));

  if (matched.length > 0) return matched;

  const portRow = HIGH_RISK_PORTS.find(
    (p) => p.id === target.id || (p.ip === target.ip && p.port === target.port),
  );
  const surfaceRow = ATTACK_SURFACE_ROWS.find(
    (r) => r.ip === target.ip && r.port === target.port,
  );
  const expectedCount = portRow?.linkedVulns ?? surfaceRow?.vulnCount ?? 0;
  if (expectedCount <= 0) return [];

  const synthetic: MicroSegPortItem['linkedVulns'] = [
    {
      id: `syn-vuln-${target.id}-1`,
      cve: target.port === 445 ? 'CVE-2017-0144' : `CVE-2025-${1200 + target.port}`,
      title: `${target.service} 暴露面高危利用风险`,
      severity:
        target.exposure === '公网暴露' || target.port === 445 ? 'key-vuln' : 'high',
      status: convergedTargetIds.has(target.id) ? 'converged' : 'open',
    },
  ];
  if (expectedCount > 1) {
    synthetic.push({
      id: `syn-vuln-${target.id}-2`,
      cve: target.port === 445 ? 'CVE-2020-0796' : `CVE-2024-${2100 + target.port}`,
      title: `${target.service} 边界未授权访问隐患`,
      severity: 'urgent',
      status: convergedTargetIds.has(target.id) ? 'converged' : 'open',
    });
  }
  return synthetic;
}

export function buildWorkbenchMicroSegTarget(
  convergeId: string,
  simulatedAgentIds: ReadonlySet<string>,
  convergedTargetIds: ReadonlySet<string>,
): MicroSegTargetAsset | null {
  const target = getPortConvergeTarget(convergeId);
  if (!target) return null;

  const portRow = HIGH_RISK_PORTS.find(
    (p) => p.id === target.id || (p.ip === target.ip && p.port === target.port),
  );
  const surfaceRow = ATTACK_SURFACE_ROWS.find(
    (r) => r.ip === target.ip && r.port === target.port,
  );

  const agentInstalled =
    simulatedAgentIds.has(target.id) ||
    (portRow ? portRow.agentInstalled : target.agentStatus === '在线');
  const agentVersion = simulatedAgentIds.has(target.id)
    ? 'AegisAgent v3.4.2'
    : target.agentVersion;

  const isPublicExposed =
    target.exposure === '公网暴露' || target.exposure === '公网映射';
  const linkedVulns = buildLinkedVulns(target, convergedTargetIds);
  const activeVulnsCount = linkedVulns.filter(
    (v) => v.status === 'open' || v.status === 'mitigated',
  ).length;
  const currentRiskScore = convergedTargetIds.has(target.id)
    ? Math.max(16, 26 + activeVulnsCount * 6)
    : Math.min(96, 42 + (isPublicExposed ? 22 : 10) + linkedVulns.length * 12);

  const portItem: MicroSegPortItem = {
    id: buildWorkbenchMicroSegPortId(target.id, target.port),
    port: target.port,
    protocol: target.protocol,
    portType: portRow?.portType ?? surfaceRow?.service ?? target.service,
    externalEndpoint: isPublicExposed ? `${target.ip}:${target.port}` : '未记录',
    isPublicExposed,
    convergenceEligible: true,
    linkedVulns,
    peers: buildInboundPeers(target),
  };

  return {
    assetId: target.id,
    ip: target.ip,
    hostname: target.hostname,
    agentInstalled,
    agentVersion,
    currentRiskScore,
    ports: [portItem],
  };
}

export function buildInitialWorkbenchMicroSegPolicies(): MicroSegPolicy[] {
  const map = new Map<string, MicroSegPolicy>();

  for (const target of Object.values(PORT_CONVERGE_TARGETS)) {
    const portId = buildWorkbenchMicroSegPortId(target.id, target.port);
    const method =
      target.agentStatus === '在线' ? 'agent-microseg' : 'bypass-policy';

    for (const rule of target.existingRules) {
      const normalizedSource = normalizePolicySource(
        rule.src === '0.0.0.0/0' ? 'all' : rule.src,
      );
      if (!normalizedSource) continue;
      const input = {
        assetId: target.id,
        portId,
        sourceIp: normalizedSource,
        destinationPort: target.port,
        protocol: target.protocol,
        action: (rule.action === 'ALLOW' ? 'allow' : 'deny') as 'allow' | 'deny',
        direction: 'inbound' as const,
      };
      const id = `${method}:${microSegPolicyKey(input)}`;
      if (!map.has(id)) {
        map.set(id, { ...input, id, method });
      }
    }
  }

  return Array.from(map.values());
}
