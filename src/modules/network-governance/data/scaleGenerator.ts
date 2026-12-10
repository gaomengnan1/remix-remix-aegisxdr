import {
  AgentStatus,
  AssetPort,
  AuxiliaryAttackPath,
  NetworkAsset,
  NetworkSubnet,
  NetworkZone,
  PolicyRule,
  PotentialEdge,
  RealAccessRelation,
  Vulnerability,
  WeakPasswordEntry,
} from '../types/topology';
import {
  AUXILIARY_ATTACK_PATHS,
  INITIAL_PAGE2_POLICIES,
  INITIAL_REAL_RELATIONS,
  NETWORK_ASSETS,
  NETWORK_SUBNETS,
  NETWORK_ZONES,
  POTENTIAL_EDGES,
} from './networkDataset';

export type ScalePreset = 14 | 500 | 1000 | 2000 | 3000;
export type ZoneCountPreset = 1 | 2 | 4 | 6 | 8;
export type SubnetCountPreset = 'auto' | 1 | 2 | 3 | 4 | 6 | 8 | 'mixed';

export type AdaptiveLayoutMode =
  | 'single_zone_galaxy'
  | 'dual_axis_bridge'
  | 'multi_zone_orbital';

export interface GeneratedTopologyScenario {
  scale: ScalePreset;
  zoneCount: ZoneCountPreset;
  subnetCountPreset: SubnetCountPreset;
  layoutMode: AdaptiveLayoutMode;
  layoutModeLabel: string;
  layoutModeDesc: string;
  worldRadius: number;
  defaultCamera: [number, number, number];
  defaultTarget: [number, number, number];
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  potentialEdges: PotentialEdge[];
  realRelations: RealAccessRelation[];
  initialPolicies: PolicyRule[];
  auxAttackPaths: AuxiliaryAttackPath[];
}

function createRng(seed: number): () => number {
  let s = seed % 2147483647;
  if (s <= 0) s += 2147483646;
  return () => {
    s = (s * 16807) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

const ZONE_CATALOG: Array<{
  code: string;
  name: string;
  color: string;
  description: string;
  cidrPrefix: string;
  isExposureZone?: boolean;
}> = [
  {
    code: 'ZONE-CORE',
    name: '核心数据区',
    color: '#A78BFA',
    description: '承载核心交易主库、缓存集群与账务核心系统的高敏安全域',
    cidrPrefix: '10.20',
  },
  {
    code: 'ZONE-DMZ',
    name: '互联网 DMZ 区',
    color: '#FB923C',
    description: '面向公网暴露的边缘接入、API 网关与负载均衡边界区',
    cidrPrefix: '172.16',
    isExposureZone: true,
  },
  {
    code: 'ZONE-BIZ',
    name: '业务应用区',
    color: '#818CF8',
    description: '承载核心业务微服务、支付网关与消息中间件的应用集群区',
    cidrPrefix: '10.10',
  },
  {
    code: 'ZONE-OPS',
    name: '办公与运维管理区',
    color: '#34D399',
    description: '运维堡垒机、域控节点、研发终端与监控管理平台区',
    cidrPrefix: '10.30',
  },
  {
    code: 'ZONE-CLOUD',
    name: '云原生容器区',
    color: '#38BDF8',
    description: 'Kubernetes 生产集群、Ingress 网关与镜像仓库运行区',
    cidrPrefix: '10.40',
  },
  {
    code: 'ZONE-AI',
    name: '大数据与计算区',
    color: '#C084FC',
    description: '离线数仓、实时流计算与模型推理服务集群区',
    cidrPrefix: '10.50',
  },
  {
    code: 'ZONE-PARTNER',
    name: '第三方专线互联区',
    color: '#F59E0B',
    description: '面向外部合作机构、渠道前置与专线接入的隔离边界区',
    cidrPrefix: '172.24',
    isExposureZone: true,
  },
  {
    code: 'ZONE-TEST',
    name: '研发测试与预发区',
    color: '#60A5FA',
    description: 'CI/CD 流水线、自动化测试与灰度预发验证环境区',
    cidrPrefix: '10.60',
  },
];

const SUBNET_ROLE_NAMES = [
  '核心接入网段',
  '微服务集群网段',
  '数据库主从网段',
  '中间件缓存网段',
  '运维管理网段',
  '容器 Pod 网段',
  '对外暴露网段',
  '存储备份网段',
  '日志审计网段',
  '计算调度网段',
  '边缘代理网段',
  '终端办公网段',
];

const SERVICE_TEMPLATES: Array<{
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  isHighRisk: boolean;
  highRiskReason?: string;
}> = [
  { port: 443, protocol: 'TCP', service: 'HTTPS', version: 'Nginx 1.24', isHighRisk: false },
  { port: 8080, protocol: 'TCP', service: 'HTTP-API', version: 'Tomcat 9.0', isHighRisk: false },
  { port: 22, protocol: 'TCP', service: 'OpenSSH', version: '8.4p1', isHighRisk: true, highRiskReason: '远程 SSH 管理入口' },
  { port: 3306, protocol: 'TCP', service: 'MySQL', version: '8.0.28', isHighRisk: true, highRiskReason: '核心数据库端口直接暴露' },
  { port: 6379, protocol: 'TCP', service: 'Redis', version: '6.2.6', isHighRisk: true, highRiskReason: '内存缓存高危未授权访问面' },
  { port: 9090, protocol: 'TCP', service: 'Admin-RPC', version: 'gRPC 1.48', isHighRisk: true, highRiskReason: '内部管理面与调度 RPC 接口' },
  { port: 445, protocol: 'TCP', service: 'SMB', version: 'SMBv3', isHighRisk: true, highRiskReason: '内网横向移动高危文件共享端口' },
  { port: 5432, protocol: 'TCP', service: 'PostgreSQL', version: '14.5', isHighRisk: true, highRiskReason: '关系型数据库高危服务端口' },
  { port: 9200, protocol: 'TCP', service: 'Elasticsearch', version: '7.17', isHighRisk: true, highRiskReason: '检索引擎高危数据暴露端口' },
  { port: 8443, protocol: 'TCP', service: 'Kube-API', version: 'K8s 1.27', isHighRisk: true, highRiskReason: '容器编排控制面高危接口' },
];

const CRIT_VULNS = [
  { cve: 'CVE-2024-21626', name: '容器运行时逃逸高危漏洞', summary: '攻击者可通过特制请求越权访问宿主机敏感文件并执行代码。' },
  { cve: 'CVE-2023-46604', name: '远程反序列化代码执行漏洞', summary: '未经认证的远端请求可触发类加载实现远程命令执行。' },
  { cve: 'CVE-2024-3094', name: '远程认证绕过与代码执行', summary: '攻击者可在认证阶段植入恶意载荷接管目标主机权限。' },
  { cve: 'CVE-2023-38545', name: '缓冲区溢出远程利用漏洞', summary: '特定代理转发流量可引发堆溢出进而导致权限接管。' },
  { cve: 'CVE-2024-23897', name: '任意文件读取与凭据泄露', summary: '未授权用户可读取关键配置文件及管理员令牌。' },
];

const HIGH_MEDIUM_VULNS: Array<{
  cve: string;
  name: string;
  severity: 'high' | 'medium';
  summary: string;
}> = [
  {
    cve: 'CVE-2024-6387',
    name: 'OpenSSH 信号竞争远程高危漏洞',
    severity: 'high',
    summary: '在特定超时条件下存在信号处理竞争风险，建议收敛 SSH 来源白名单。',
  },
  {
    cve: 'CVE-2023-50164',
    name: '路径遍历与受限接口越权访问',
    severity: 'high',
    summary: '构造特殊路径参数可绕过鉴权访问内部管理接口或上传恶意文件。',
  },
  {
    cve: 'CVE-2024-21096',
    name: '数据库协议解析拒绝服务与信息泄露',
    severity: 'high',
    summary: '低权限连接可触发服务端异常并泄露部分运行态配置信息。',
  },
  {
    cve: 'CVE-2023-44487',
    name: 'HTTP/2 Rapid Reset 协议层拒绝服务',
    severity: 'medium',
    summary: '高频取消流请求可耗尽服务端连接资源，建议限流并收敛访问来源。',
  },
  {
    cve: 'CVE-2024-0727',
    name: 'TLS 证书解析中危稳定性缺陷',
    severity: 'medium',
    summary: '畸形证书或握手报文可能导致服务进程异常重启。',
  },
];

const DATA_SOURCES: Array<'旁路流量探针' | '主机 Agent 上报'> = [
  '主机 Agent 上报',
  '旁路流量探针',
];

export function getLayoutModeInfo(zoneCount: ZoneCountPreset): {
  mode: AdaptiveLayoutMode;
  label: string;
  desc: string;
} {
  if (zoneCount === 1) {
    return {
      mode: 'single_zone_galaxy',
      label: '单区同心星盘模式',
      desc: '单安全域自动铺展全部网段环带与星云节点，跳过多余区域层级点击',
    };
  }
  if (zoneCount === 2) {
    return {
      mode: 'dual_axis_bridge',
      label: '双区对峙桥接模式',
      desc: '左右对称双核布局，清晰呈现跨区东西向流量与边界安全闸门',
    };
  }
  return {
    mode: 'multi_zone_orbital',
    label: zoneCount <= 4 ? '多区象限轨道模式' : '多区星座双环模式',
    desc: '按区域数量自适应分配极坐标轨道半径，保障跨区连线与节点清晰不重叠',
  };
}

/**
 * 构建指定 IP 规模、区域数量与每区网段数的完整三维拓扑场景数据
 * - 当 scale === 14、zoneCount === 4 且 subnetCountPreset 为 auto 或 2 时，完整返回精雕细琢的默认业务演示集
 * - 其他任意组合（1/2/4/6/8 区域 × 自动/1/2/3/4/6/8/混合 网段 × 14/500/1000/2000/3000 IP）确定性生成
 */
export function generateScaleScenario(
  scale: ScalePreset,
  zoneCount: ZoneCountPreset,
  subnetCountPreset: SubnetCountPreset = 'auto'
): GeneratedTopologyScenario {
  const layoutMeta = getLayoutModeInfo(zoneCount);

  // Preserve the exact curated baseline dataset for default 14 IPs / 4 Zones / auto(2) Subnets
  if (
    scale === 14 &&
    zoneCount === 4 &&
    (subnetCountPreset === 'auto' || subnetCountPreset === 2)
  ) {
    return {
      scale,
      zoneCount,
      subnetCountPreset,
      layoutMode: layoutMeta.mode,
      layoutModeLabel: layoutMeta.label,
      layoutModeDesc: layoutMeta.desc,
      worldRadius: 48,
      defaultCamera: [0, 34, 62],
      defaultTarget: [0, 1, 2],
      zones: NETWORK_ZONES,
      subnets: NETWORK_SUBNETS,
      assets: NETWORK_ASSETS,
      potentialEdges: POTENTIAL_EDGES,
      realRelations: INITIAL_REAL_RELATIONS,
      initialPolicies: INITIAL_PAGE2_POLICIES,
      auxAttackPaths: AUXILIARY_ATTACK_PATHS,
    };
  }

  const subnetSeedOffset =
    subnetCountPreset === 'auto'
      ? 0
      : subnetCountPreset === 'mixed'
      ? 7919
      : subnetCountPreset * 353;
  const rng = createRng(scale * 97 + zoneCount * 1313 + subnetSeedOffset + 42);

  // 1. Adaptive spatial geometry according to zoneCount & scale (generous spacing so L1/L2/L3 never crowd!)
  const scaleFactor =
    scale <= 14 ? 1.0 : scale <= 500 ? 1.55 : scale <= 1000 ? 1.9 : scale <= 2000 ? 2.25 : 2.55;

  const zones: NetworkZone[] = [];
  const zoneRadii = new Map<string, number>();

  if (zoneCount === 1) {
    // Single-zone flat enterprise galaxy: centered at [0,0,0] with wide radial span!
    const zInfo = {
      code: 'ZONE-UNIFIED',
      name: '全网扁平内网域（单区域）',
      color: '#A78BFA',
      description: '未划分多安全域的扁平化企业内网，按网段功能与风险等级在同心极坐标星盘上展开',
      cidrPrefix: '10.100',
    };
    const r = Math.round(36 * scaleFactor);
    zones.push({
      id: 'zone-single-0',
      code: zInfo.code,
      name: zInfo.name,
      color: zInfo.color,
      center: [0, 0, 0],
      description: zInfo.description,
    });
    zoneRadii.set('zone-single-0', r);
  } else if (zoneCount === 2) {
    // Dual-axis symmetric bridge layout with wide separation for crisp L2 subnet rings
    const sep = Math.round(28 * scaleFactor);
    const r = Math.round(19.5 * scaleFactor);
    [ZONE_CATALOG[1], ZONE_CATALOG[0]].forEach((info, i) => {
      const zid = `zone-gen-${i}`;
      zones.push({
        id: zid,
        code: info.code,
        name: info.name,
        color: info.color,
        center: [i === 0 ? -sep : sep, 0, 0],
        description: info.description,
      });
      zoneRadii.set(zid, r);
    });
  } else if (zoneCount <= 6) {
    // Single ring orbital constellation
    const orbitR = Math.round((zoneCount === 4 ? 28 : 36) * scaleFactor);
    const zRadius = Math.round((zoneCount === 4 ? 16.5 : 15.0) * scaleFactor);
    for (let i = 0; i < zoneCount; i++) {
      const info = ZONE_CATALOG[i % ZONE_CATALOG.length];
      const angle = (i / zoneCount) * Math.PI * 2 - Math.PI * 0.75;
      const zid = `zone-gen-${i}`;
      zones.push({
        id: zid,
        code: info.code,
        name: info.name,
        color: info.color,
        center: [
          Number((Math.cos(angle) * orbitR).toFixed(2)),
          0,
          Number((Math.sin(angle) * orbitR).toFixed(2)),
        ],
        description: info.description,
      });
      zoneRadii.set(zid, zRadius);
    }
  } else {
    // 8 Zones: Inner 2 core hubs + Outer 6 perimeter zones (double-ring constellation)
    const innerR = Math.round(20 * scaleFactor);
    const outerR = Math.round(46 * scaleFactor);
    const zRadius = Math.round(13.5 * scaleFactor);
    for (let i = 0; i < zoneCount; i++) {
      const info = ZONE_CATALOG[i % ZONE_CATALOG.length];
      const zid = `zone-gen-${i}`;
      let cx = 0;
      let cz = 0;
      if (i < 2) {
        const a = i * Math.PI;
        cx = Math.cos(a) * innerR;
        cz = Math.sin(a) * innerR;
      } else {
        const a = ((i - 2) / (zoneCount - 2)) * Math.PI * 2 - Math.PI / 6;
        cx = Math.cos(a) * outerR;
        cz = Math.sin(a) * outerR;
      }
      zones.push({
        id: zid,
        code: info.code,
        name: info.name,
        color: info.color,
        center: [Number(cx.toFixed(2)), 0, Number(cz.toFixed(2))],
        description: info.description,
      });
      zoneRadii.set(zid, zRadius);
    }
  }

  // 2. Generate Subnets per Zone (clean non-overlapping concentric placement!)
  const subnets: NetworkSubnet[] = [];
  const subnetRadii = new Map<string, number>();

  const autoSubnetsPerZone =
    zoneCount === 1
      ? scale <= 14
        ? 4
        : scale <= 500
        ? 8
        : scale <= 1000
        ? 12
        : 16
      : scale <= 14
      ? 2
      : scale <= 500
      ? Math.max(2, Math.round(12 / zoneCount))
      : scale <= 1000
      ? Math.max(3, Math.round(16 / zoneCount))
      : Math.max(4, Math.round(24 / zoneCount));

  // Ensure every generated subnet can receive at least 1 IP even at small scales (e.g. 14 IP)
  const maxSubnetsPerZoneForScale = Math.max(1, Math.floor(scale / Math.max(1, zoneCount)));
  const mixedPattern = [1, 2, 3, 1, 4, 2, 1, 3];

  const zoneSubnetCounts = zones.map((_, zIdx) => {
    let desired: number;
    if (subnetCountPreset === 'auto') {
      desired = autoSubnetsPerZone;
    } else if (subnetCountPreset === 'mixed') {
      desired = zoneCount === 1 ? 1 : mixedPattern[zIdx % mixedPattern.length];
    } else {
      desired = subnetCountPreset;
    }
    return Math.max(1, Math.min(desired, maxSubnetsPerZoneForScale));
  });

  const plannedTotalSubnets = zoneSubnetCounts.reduce((acc, c) => acc + c, 0);
  const estPerSub = Math.ceil(scale / Math.max(1, plannedTotalSubnets));
  const cidrMask = estPerSub > 960 ? 20 : estPerSub > 240 ? 22 : 24;

  zones.forEach((zone, zIdx) => {
    const zR = zoneRadii.get(zone.id) ?? 16;
    const prefix =
      zoneCount === 1
        ? '10.100'
        : ZONE_CATALOG[zIdx % ZONE_CATALOG.length].cidrPrefix;
    const subnetsForZone = zoneSubnetCounts[zIdx];

    for (let s = 0; s < subnetsForZone; s++) {
      const sid = `sub-gen-${zIdx}-${s}`;
      let sx = zone.center[0];
      let sz = zone.center[2];
      let sRadius = 5.2;

      if (subnetsForZone === 1) {
        // Single-subnet zone: anchor dead-center on the zone origin with generous radius
        sx = zone.center[0];
        sz = zone.center[2];
        sRadius = Math.max(6.2, zR * 0.72);
      } else if (subnetsForZone >= 6) {
        // Two spacious concentric polar rings inside the zone so ZERO subnet rings overlap!
        const innerCount = Math.max(2, Math.min(4, Math.floor(subnetsForZone * 0.34)));
        if (s < innerCount) {
          const a = (s / innerCount) * Math.PI * 2 - Math.PI / 2 + zIdx * 0.4;
          const r = zR * 0.36;
          sx = zone.center[0] + Math.cos(a) * r;
          sz = zone.center[2] + Math.sin(a) * r;
          sRadius = Math.max(5.5, (zR * 0.24) / Math.sqrt(innerCount / 2.6));
        } else {
          const outerCount = subnetsForZone - innerCount;
          const a = ((s - innerCount) / outerCount) * Math.PI * 2 + zIdx * 0.25;
          const r = zR * 0.8;
          sx = zone.center[0] + Math.cos(a) * r;
          sz = zone.center[2] + Math.sin(a) * r;
          sRadius = Math.max(5.2, (zR * 0.21) / Math.sqrt(outerCount / 5.5));
        }
      } else {
        // 2..5 subnets in zone: cleanly spaced single ring
        const a = (s / subnetsForZone) * Math.PI * 2 + zIdx * 0.5;
        const dist = zR * 0.56;
        sx = zone.center[0] + Math.cos(a) * dist;
        sz = zone.center[2] + Math.sin(a) * dist;
        sRadius = Math.max(5.0, (zR * 0.38) / Math.sqrt(Math.max(1, subnetsForZone / 2.4)));
      }

      const thirdOctetBase = (zIdx * 24 + s * (cidrMask === 20 ? 16 : cidrMask === 22 ? 4 : 1) + 1) % 240;
      subnets.push({
        id: sid,
        zoneId: zone.id,
        cidr: `${prefix}.${thirdOctetBase}.0/${cidrMask}`,
        name: `${SUBNET_ROLE_NAMES[(zIdx * 3 + s) % SUBNET_ROLE_NAMES.length]} #${s + 1}`,
        center: [Number(sx.toFixed(2)), 0, Number(sz.toFixed(2))],
      });
      subnetRadii.set(sid, sRadius);
    }
  });

  // 3. Distribute exactly `scale` IPs across subnets using Golden-Angle phyllotaxis spirals (zero overlap!)
  const assets: NetworkAsset[] = [];
  const totalSubnets = subnets.length;
  const basePerSubnet = Math.floor(scale / totalSubnets);
  const remainder = scale % totalSubnets;
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));

  // Target realistic risk distribution: ~3% critical, ~4% weak pwd, ~14% high-risk port
  let assetCounter = 0;

  subnets.forEach((sub, sIdx) => {
    const countInSub = basePerSubnet + (sIdx < remainder ? 1 : 0);
    const sR = subnetRadii.get(sub.id) ?? 5.5;
    const parentZoneIdx = zones.findIndex((z) => z.id === sub.zoneId);
    const isExposureSubnet =
      (zoneCount === 1 && sIdx >= Math.floor(totalSubnets * 0.75)) ||
      (zoneCount > 1 && parentZoneIdx === 1) ||
      (zoneCount >= 7 && parentZoneIdx === 6);

    const cidrBase = sub.cidr.replace(/\.0\/\d+$/, '');

    for (let i = 0; i < countInSub; i++) {
      assetCounter++;
      const aid = `asset-gen-${assetCounter}`;
      // Host octet 10..249 (if >240 hosts in one subnet, increment third octet safely)
      const thirdOverflow = Math.floor(i / 240);
      const hostOctet = 10 + (i % 240);
      const parts = cidrBase.split('.');
      const ip = `${parts[0]}.${parts[1]}.${(Number(parts[2]) + thirdOverflow) % 254}.${hostOctet}`;

      // Golden-angle spiral inside subnet circle with subtle Y-elevation stratification
      const frac = countInSub <= 1 ? 0 : Math.sqrt((i + 0.5) / countInSub);
      const theta = i * goldenAngle + sIdx * 1.1;
      const px = sub.center[0] + Math.cos(theta) * frac * (sR * 0.9);
      const pz = sub.center[2] + Math.sin(theta) * frac * (sR * 0.9);
      const py = (rng() - 0.5) * 1.1;

      // Deterministic realistic risk & port profile (guarantee rich top-priority targets!)
      const roll = rng();
      const isHeroTarget =
        (sIdx < Math.min(6, totalSubnets) && i === 0) || roll < 0.025;
      const hasWeakPwd = !isHeroTarget ? roll >= 0.025 && roll < 0.062 : rng() < 0.55;
      const hasHighRiskPort = isHeroTarget || hasWeakPwd || roll < 0.18;

      // Build 2-3 ports per asset
      const ports: AssetPort[] = [];
      const p1Tpl = SERVICE_TEMPLATES[0]; // 443 HTTPS
      ports.push({
        id: `${ip}:TCP:${p1Tpl.port}`,
        assetId: aid,
        ip,
        protocol: p1Tpl.protocol,
        port: p1Tpl.port,
        service: p1Tpl.service,
        version: p1Tpl.version,
        state: 'open',
        isHighRisk: false,
      });

      if (hasHighRiskPort) {
        // Choose a high-risk port deterministically
        const hrIdx = 2 + ((assetCounter + sIdx) % (SERVICE_TEMPLATES.length - 2));
        const hrTpl = SERVICE_TEMPLATES[hrIdx];
        ports.push({
          id: `${ip}:${hrTpl.protocol}:${hrTpl.port}`,
          assetId: aid,
          ip,
          protocol: hrTpl.protocol,
          port: hrTpl.port,
          service: hrTpl.service,
          version: hrTpl.version,
          state: 'open',
          isHighRisk: true,
          highRiskReason: hrTpl.highRiskReason,
        });
        if (isHeroTarget) {
          // Ensure a second recognizable port (e.g. 3306 or 9090) for shield demos
          const extraTpl = assetCounter % 2 === 0 ? SERVICE_TEMPLATES[3] : SERVICE_TEMPLATES[5];
          if (!ports.some((p) => p.port === extraTpl.port)) {
            ports.push({
              id: `${ip}:${extraTpl.protocol}:${extraTpl.port}`,
              assetId: aid,
              ip,
              protocol: extraTpl.protocol,
              port: extraTpl.port,
              service: extraTpl.service,
              version: extraTpl.version,
              state: 'open',
              isHighRisk: true,
              highRiskReason: extraTpl.highRiskReason,
            });
          }
        }
      } else {
        const stdTpl = SERVICE_TEMPLATES[1];
        ports.push({
          id: `${ip}:TCP:${stdTpl.port}`,
          assetId: aid,
          ip,
          protocol: stdTpl.protocol,
          port: stdTpl.port,
          service: stdTpl.service,
          version: stdTpl.version,
          state: 'open',
          isHighRisk: false,
        });
      }

      const targetPort = ports.find((p) => p.isHighRisk) ?? ports[0];

      // Vulnerabilities (critical on hero targets + realistic high/medium bound to open ports)
      const vulnerabilities: Vulnerability[] = [];
      if (isHeroTarget) {
        const vCount = rng() < 0.35 ? 2 : 1;
        for (let vi = 0; vi < vCount; vi++) {
          const vTpl = CRIT_VULNS[(assetCounter + vi) % CRIT_VULNS.length];
          vulnerabilities.push({
            id: `vuln-${aid}-${vi}`,
            cve: vTpl.cve,
            name: vTpl.name,
            severity: 'critical',
            portId: targetPort.id,
            serviceName: targetPort.service,
            summary: vTpl.summary,
            detectedAt: '2026-12-05 18:40',
          });
        }
      }
      if (hasHighRiskPort && (isHeroTarget || rng() < 0.38)) {
        const hmTpl = HIGH_MEDIUM_VULNS[assetCounter % 3];
        vulnerabilities.push({
          id: `vuln-${aid}-h1`,
          cve: hmTpl.cve,
          name: hmTpl.name,
          severity: hmTpl.severity,
          portId: targetPort.id,
          serviceName: targetPort.service,
          summary: hmTpl.summary,
          detectedAt: '2026-12-06 09:15',
        });
      }
      if (ports[0] && (isHeroTarget || rng() < 0.22)) {
        const medTpl = HIGH_MEDIUM_VULNS[3 + (assetCounter % 2)];
        vulnerabilities.push({
          id: `vuln-${aid}-m1`,
          cve: medTpl.cve,
          name: medTpl.name,
          severity: medTpl.severity,
          portId: ports[0].id,
          serviceName: ports[0].service,
          summary: medTpl.summary,
          detectedAt: '2026-12-06 11:20',
        });
      }

      // Weak passwords
      const weakPasswords: WeakPasswordEntry[] = [];
      if (hasWeakPwd) {
        weakPasswords.push({
          id: `wp-${aid}`,
          portId: targetPort.id,
          account: targetPort.port === 3306 ? 'root' : targetPort.port === 22 ? 'opsadmin' : 'admin',
          service: targetPort.service,
          detectedAt: '2026-12-05 20:10',
        });
      }

      // Raw risk score (some > 1000 to verify 1000 cap)
      const rawRiskScore = isHeroTarget
        ? Math.round(820 + rng() * 340)
        : hasWeakPwd
        ? Math.round(580 + rng() * 260)
        : hasHighRiskPort
        ? Math.round(320 + rng() * 240)
        : Math.round(60 + rng() * 220);

      // Agent status distribution (~78% online_capable, 9% not_installed, 7% offline, 6% abnormal)
      const aRoll = rng();
      let agentStatus: AgentStatus = 'online_capable';
      let statusDetail = '在线，支持目标端入站与出站精准端口阻断';
      if (isHeroTarget) {
        // Keep primary hero targets Agent-capable so Port Shield / ALL blacklist works immediately
        agentStatus = 'online_capable';
      } else if (aRoll > 0.94) {
        agentStatus = 'abnormal';
        statusDetail = '防火墙内核模块异常，需排查后恢复策略下发';
      } else if (aRoll > 0.87) {
        agentStatus = 'offline';
        statusDetail = 'Agent 心跳离线，暂不可执行下发';
      } else if (aRoll > 0.78) {
        agentStatus = 'not_installed';
        statusDetail = '未部署主机防护 Agent，将回退源端校验';
      }

      const exposureTags: string[] = [];
      if (isExposureSubnet && i < 3) exposureTags.push('外网/边界暴露入口');
      if (isHeroTarget && targetPort.isHighRisk) exposureTags.push('高危端口跨网段暴露');

      assets.push({
        id: aid,
        ip,
        hostname: `${zones[parentZoneIdx].code.toLowerCase().replace('zone-', '')}-node-${String(assetCounter).padStart(4, '0')}`,
        role: isHeroTarget
          ? '核心高敏服务节点'
          : isExposureSubnet
          ? '边界接入网关'
          : hasHighRiskPort
          ? '数据与中间件主机'
          : '常规业务容器节点',
        zoneId: sub.zoneId,
        subnetId: sub.id,
        position: [Number(px.toFixed(2)), Number(py.toFixed(2)), Number(pz.toFixed(2))],
        ports,
        vulnerabilities,
        weakPasswords,
        rawRiskScore,
        integrity: {
          criticalVuln: vulnerabilities.length > 0 ? 'detected_risk' : 'detected_clean',
          weakPwd: weakPasswords.length > 0 ? 'detected_risk' : 'detected_clean',
          highRiskPort: hasHighRiskPort ? 'detected_risk' : 'detected_clean',
          riskScore: 'detected_risk',
        },
        exposureTags,
        isExposureSource: isExposureSubnet && i < 2,
        agent: {
          status: agentStatus,
          version: agentStatus !== 'not_installed' ? 'v3.8.2' : undefined,
          lastHeartbeat: agentStatus === 'online_capable' ? '12 秒前' : undefined,
          capabilities: {
            inboundDeny: agentStatus === 'online_capable',
            outboundDeny: agentStatus === 'online_capable',
          },
          statusDetail,
        },
      });
    }
  });

  // Ensure at least 3 exposure source hosts exist (critical for Page 1 multi-hop path reachability!)
  let exposureSources = assets.filter((a) => a.isExposureSource);
  if (exposureSources.length < 3) {
    for (let i = 0; i < Math.min(4, assets.length); i++) {
      const idx = Math.floor(((i + 1) / 5) * assets.length);
      assets[idx].isExposureSource = true;
      if (!assets[idx].exposureTags.includes('外网/边界暴露入口')) {
        assets[idx].exposureTags.push('外网/边界暴露入口');
      }
    }
    exposureSources = assets.filter((a) => a.isExposureSource);
  }
  // Keep exposure sources capped at 6 for snappy BFS evaluation
  if (exposureSources.length > 6) {
    exposureSources.slice(6).forEach((a) => {
      a.isExposureSource = false;
    });
    exposureSources = exposureSources.slice(0, 6);
  }

  // 4. Build Realistic Potential Edges (structured multi-hop graph targeting priority assets + cross-subnet backbone)
  const potentialEdges: PotentialEdge[] = [];
  const seenEdge = new Set<string>();
  const addPotentialEdge = (src: NetworkAsset, dst: NetworkAsset, dstPort: AssetPort, reason: string) => {
    if (src.id === dst.id) return;
    const key = `${src.ip}->${dstPort.id}`;
    if (seenEdge.has(key)) return;
    seenEdge.add(key);
    potentialEdges.push({
      id: `pe-gen-${potentialEdges.length + 1}`,
      srcIp: src.ip,
      dstIp: dst.ip,
      dstPortId: dstPort.id,
      protocol: dstPort.protocol,
      dstPort: dstPort.port,
      reason,
    });
  };

  // Pick top critical/weak-pwd targets & stepping-stone relays so Page 1 Smart Blocking works with rich bypass paths!
  const critTargets = assets.filter((a) => a.vulnerabilities.length > 0 && !a.isExposureSource).slice(0, 24);
  const relays = assets
    .filter((a) => !a.isExposureSource && a.vulnerabilities.length === 0)
    .filter((_, idx) => idx % Math.max(1, Math.floor(assets.length / 28)) === 0)
    .slice(0, 24);

  // Connect exposure sources -> relays -> critical targets (multi-hop paths + alternative bypasses!)
  exposureSources.forEach((src, sIdx) => {
    for (let k = 0; k < 3; k++) {
      const relay = relays[(sIdx * 3 + k) % relays.length];
      if (relay) {
        const rp = relay.ports[0];
        addPotentialEdge(src, relay, rp, '边界入口至业务中继节点可达');
      }
    }
  });

  critTargets.forEach((target, tIdx) => {
    const riskPort = target.ports.find((p) => p.isHighRisk) ?? target.ports[0];
    // 2 relay paths + 1 direct/alternate path to test alternative bypass checking
    const r1 = relays[tIdx % relays.length];
    const r2 = relays[(tIdx + 5) % relays.length];
    const exp = exposureSources[tIdx % exposureSources.length];
    if (r1) addPotentialEdge(r1, target, riskPort, '业务中继横向可达高敏目标端口');
    if (r2) addPotentialEdge(r2, target, riskPort, '备用跳板替代路径可达目标端口');
    if (exp && tIdx < 8) addPotentialEdge(exp, target, riskPort, '跨区策略宽松导致的直接暴露路径');
  });

  // Add realistic background mesh edges across subnets/zones (~160-320 edges total so graph feels rich & fast)
  const targetEdgeTotal = scale <= 14 ? 26 : scale <= 500 ? 150 : scale <= 1000 ? 210 : 280;
  let guard = 0;
  while (potentialEdges.length < targetEdgeTotal && guard < targetEdgeTotal * 6) {
    guard++;
    const src = assets[Math.floor(rng() * assets.length)];
    const dst = assets[Math.floor(rng() * assets.length)];
    if (src.id === dst.id) continue;
    const pt = dst.ports[Math.floor(rng() * dst.ports.length)];
    addPotentialEdge(src, dst, pt, '网段路由可达与常规业务调用关系');
  }

  // 5. Build Realistic Page 2 Observed Real Access Relations & Pre-Enforced Port Shields (ALL Blacklist + Targeted)
  const realRelations: RealAccessRelation[] = [];
  const initialPolicies: PolicyRule[] = [];
  const auxAttackPaths: AuxiliaryAttackPath[] = [];

  // Guarantee first two Agent-online critical targets have BOTH allowed + denied relations + pre-enforced Port Shields!
  const shieldDemoTargets = critTargets.filter((a) => a.agent.status === 'online_capable').slice(0, 2);

  shieldDemoTargets.forEach((target, idx) => {
    const shieldedPort = target.ports.find((p) => p.isHighRisk) ?? target.ports[0];
    const allowedSrc = relays[(idx * 2) % relays.length] ?? assets[0];
    const deniedSrc = exposureSources[idx % exposureSources.length] ?? assets[1];
    const pendingSrc = relays[(idx * 2 + 3) % relays.length] ?? assets[2];

    // Allowed relation (green flowing directly into the port)
    realRelations.push({
      id: `rel-gen-allow-${idx}`,
      srcIp: allowedSrc.ip,
      dstIp: target.ip,
      dstPortId: shieldedPort.id,
      protocol: shieldedPort.protocol,
      dstPort: shieldedPort.port,
      status: 'allowed',
      firstSeen: '2026-12-01 08:30',
      lastSeen: '2026-12-06 01:50',
      hitCount: 2480 + idx * 910,
      dataSource: DATA_SOURCES[0],
    });

    // Denied relation (red + X static stopping at shield outer rim)
    const deniedRelId = `rel-gen-deny-${idx}`;
    realRelations.push({
      id: deniedRelId,
      srcIp: deniedSrc.ip,
      dstIp: target.ip,
      dstPortId: shieldedPort.id,
      protocol: shieldedPort.protocol,
      dstPort: shieldedPort.port,
      status: 'denied',
      firstSeen: '2026-12-05 22:14',
      lastSeen: '2026-12-06 01:42',
      hitCount: 164 + idx * 53,
      dataSource: DATA_SOURCES[1],
    });

    // Pending relation (gray flowing)
    if (pendingSrc.id !== target.id && pendingSrc.id !== allowedSrc.id && pendingSrc.id !== deniedSrc.id) {
      realRelations.push({
        id: `rel-gen-pend-${idx}`,
        srcIp: pendingSrc.ip,
        dstIp: target.ip,
        dstPortId: shieldedPort.id,
        protocol: shieldedPort.protocol,
        dstPort: shieldedPort.port,
        status: 'pending',
        firstSeen: '2026-12-05 15:20',
        lastSeen: '2026-12-06 01:28',
        hitCount: 72,
        dataSource: DATA_SOURCES[1],
      });
    }

    // Pre-enforced policy: idx 0 = ALL Blacklist shield (violet/emerald dual-tone), idx 1 = Targeted deny shield (emerald)
    if (idx === 0) {
      initialPolicies.push({
        id: `pol-gen-all-${idx}`,
        dedupeKey: `ALL|${target.ip}|${shieldedPort.protocol}|${shieldedPort.port}`,
        sourceRelationIds: [deniedRelId],
        scopeMode: 'all_blacklist',
        srcIps: ['ALL (0.0.0.0/0)'],
        dstIp: target.ip,
        dstPortId: shieldedPort.id,
        protocol: shieldedPort.protocol,
        dstPort: shieldedPort.port,
        action: 'DENY',
        executorSide: 'target',
        executorIp: target.ip,
        executorNote: `目标主机 ${target.ip} Agent 在线，已在 ${shieldedPort.protocol}/${shieldedPort.port} 生效 ALL 黑名单端口防护罩`,
        status: 'enforced',
        updatedAt: '01:20:00',
      });
    } else {
      initialPolicies.push({
        id: `pol-gen-dir-${idx}`,
        dedupeKey: `${deniedSrc.ip}|${target.ip}|${shieldedPort.protocol}|${shieldedPort.port}`,
        sourceRelationIds: [deniedRelId],
        scopeMode: 'specific_src',
        srcIps: [deniedSrc.ip],
        dstIp: target.ip,
        dstPortId: shieldedPort.id,
        protocol: shieldedPort.protocol,
        dstPort: shieldedPort.port,
        action: 'DENY',
        executorSide: 'target',
        executorIp: target.ip,
        executorNote: `目标主机 ${target.ip} Agent 在线，已生效针对 ${deniedSrc.ip} 的定向端口拒绝策略`,
        status: 'enforced',
        updatedAt: '01:25:00',
      });
    }

    // Auxiliary attack path for single-IP inspection
    auxAttackPaths.push({
      id: `aux-gen-${idx}`,
      targetIp: target.ip,
      title: `边界暴露至 ${target.ip}:${shieldedPort.port} 辅助风险链路`,
      severity: 'critical',
      hops: [
        { ip: deniedSrc.ip, technique: '边界暴露入口初始接入' },
        { ip: allowedSrc.ip, port: 'TCP/443', technique: '业务节点横向跳转' },
        { ip: target.ip, port: `${shieldedPort.protocol}/${shieldedPort.port}`, technique: '高危端口与漏洞利用尝试' },
      ],
      edgePairs: [
        [deniedSrc.ip, allowedSrc.ip],
        [allowedSrc.ip, target.ip],
      ],
      note: '仅作单 IP 详情内的辅助分析视角，不替代真实观测访问关系主视图。',
    });
  });

  // Populate additional real observed relations from potentialEdges (capped nicely for responsive interaction)
  const targetRelCount = scale <= 14 ? 18 : scale <= 500 ? 90 : scale <= 1000 ? 130 : 180;
  const usedRelPair = new Set(realRelations.map((r) => `${r.srcIp}->${r.dstPortId}`));

  for (let i = 0; i < potentialEdges.length && realRelations.length < targetRelCount; i++) {
    const pe = potentialEdges[i];
    const sig = `${pe.srcIp}->${pe.dstPortId}`;
    if (usedRelPair.has(sig)) continue;
    usedRelPair.add(sig);

    const stRoll = rng();
    const status: RealAccessRelation['status'] =
      stRoll < 0.42 ? 'pending' : stRoll < 0.78 ? 'allowed' : 'denied';

    realRelations.push({
      id: `rel-gen-${realRelations.length + 1}`,
      srcIp: pe.srcIp,
      dstIp: pe.dstIp,
      dstPortId: pe.dstPortId,
      protocol: pe.protocol,
      dstPort: pe.dstPort,
      status,
      firstSeen: '2026-12-03 10:15',
      lastSeen: '2026-12-06 01:40',
      hitCount: Math.round(18 + rng() * 4800),
      dataSource: DATA_SOURCES[i % DATA_SOURCES.length],
    });
  }

  // 6. Compute worldRadius & ideal initial camera framing so ALL zones fit effortlessly in frame
  let maxDist = 20;
  zones.forEach((z) => {
    const r = zoneRadii.get(z.id) ?? 12;
    const d = Math.hypot(z.center[0], z.center[2]) + r;
    if (d > maxDist) maxDist = d;
  });

  const worldRadius = Math.max(46, Math.round(maxDist * 1.15));
  const camHeight = Math.round(maxDist * 0.92 + 12);
  const camZ = Math.round(maxDist * 1.55 + 16);

  return {
    scale,
    zoneCount,
    subnetCountPreset,
    layoutMode: layoutMeta.mode,
    layoutModeLabel: layoutMeta.label,
    layoutModeDesc: layoutMeta.desc,
    worldRadius,
    defaultCamera: [0, camHeight, camZ],
    defaultTarget: [0, 0, 0],
    zones,
    subnets,
    assets,
    potentialEdges,
    realRelations,
    initialPolicies,
    auxAttackPaths,
  };
}
