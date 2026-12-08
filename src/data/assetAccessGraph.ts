export interface AccessPeer {
  ip: string;
  host?: string;
  port?: number;
}

export interface AssetPortGraph {
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  highRisk?: boolean;
  /** 访问源：谁在访问该开放端口（按端口维度） */
  visitors: AccessPeer[];
}

export interface AccessAnalyzeGraph {
  kind: 'asset' | 'service';
  id: string;
  title: string;
  ip: string;
  hostname?: string;
  /** 开放端口 + 各端口访问源 */
  ports: AssetPortGraph[];
  /** 访问目的：本资产/主机主动连出（资产维度，不挂在端口下） */
  destinations: AccessPeer[];
}

/** 新资产分析图：端口看访问源，资产看访问目的 */
export const ASSET_ACCESS_GRAPHS: Record<string, AccessAnalyzeGraph> = {
  'na-1': {
    kind: 'asset',
    id: 'na-1',
    title: 'k8s-worker-node-29',
    ip: '10.48.12.29',
    hostname: 'k8s-worker-node-29',
    ports: [
      {
        port: 22,
        protocol: 'TCP',
        service: 'SSH',
        visitors: [
          { ip: '10.16.8.10', host: 'ops-jumper-01' },
          { ip: '185.220.101.44', host: 'unknown-ext' },
        ],
      },
      {
        port: 10250,
        protocol: 'TCP',
        service: 'kubelet',
        highRisk: true,
        visitors: [
          { ip: '10.48.12.2', host: 'k8s-master-01' },
          { ip: '203.0.113.88', host: 'scanner' },
        ],
      },
      {
        port: 3000,
        protocol: 'TCP',
        service: 'NodePort',
        visitors: [
          { ip: '10.20.8.17', host: 'billing-api-07' },
          { ip: '203.0.113.77', host: 'cdn-edge-bj-07' },
        ],
      },
      {
        port: 9100,
        protocol: 'TCP',
        service: 'node-exporter',
        visitors: [{ ip: '10.48.20.5', host: 'prometheus' }],
      },
    ],
    destinations: [
      { ip: '10.48.12.1', host: 'gw-k8s', port: 22 },
      { ip: '10.48.12.100', host: 'api-server', port: 6443 },
      { ip: '10.96.0.1', host: 'svc-kubernetes', port: 443 },
      { ip: '10.40.2.88', host: 'cache-redis-04', port: 6379 },
    ],
  },
  'na-2': {
    kind: 'asset',
    id: 'na-2',
    title: 'cdn-edge-bj-07',
    ip: '203.0.113.77',
    hostname: 'cdn-edge-bj-07',
    ports: [
      {
        port: 80,
        protocol: 'TCP',
        service: 'HTTP',
        visitors: [
          { ip: '198.51.100.12', host: 'internet-client' },
          { ip: '203.0.113.200', host: 'lb-public' },
        ],
      },
      {
        port: 443,
        protocol: 'TCP',
        service: 'HTTPS',
        visitors: [
          { ip: '185.199.108.153', host: 'ext-browser' },
          { ip: '45.33.32.156', host: 'scanner' },
        ],
      },
      {
        port: 22,
        protocol: 'TCP',
        service: 'SSH',
        highRisk: true,
        visitors: [{ ip: '10.16.8.10', host: 'ops-jumper-01' }],
      },
    ],
    destinations: [
      { ip: '10.16.22.41', host: 'web-tomcat-prod-03', port: 8080 },
      { ip: '10.20.8.17', host: 'billing-api-07', port: 8443 },
    ],
  },
  'na-3': {
    kind: 'asset',
    id: 'na-3',
    title: 'etl-flink-job-12',
    ip: '10.22.6.112',
    hostname: 'etl-flink-job-12',
    ports: [
      {
        port: 8081,
        protocol: 'TCP',
        service: 'Flink UI',
        visitors: [
          { ip: '10.16.8.10', host: 'ops-jumper-01' },
          { ip: '10.22.6.1', host: 'etl-gateway' },
        ],
      },
      {
        port: 6123,
        protocol: 'TCP',
        service: 'Flink RPC',
        highRisk: true,
        visitors: [
          { ip: '10.22.6.20', host: 'flink-jm-01' },
          { ip: '198.51.100.90', host: 'ext-probe' },
        ],
      },
      {
        port: 22,
        protocol: 'TCP',
        service: 'SSH',
        visitors: [{ ip: '10.16.8.10', host: 'ops-jumper-01' }],
      },
    ],
    destinations: [
      { ip: '10.20.8.17', host: 'billing-api-07', port: 9200 },
      { ip: '10.40.2.88', host: 'cache-redis-04', port: 6379 },
      { ip: '10.22.6.21', host: 'flink-tm-02', port: 6123 },
    ],
  },
  'na-4': {
    kind: 'asset',
    id: 'na-4',
    title: 'oss-sync-gw-03',
    ip: '10.55.1.33',
    hostname: 'oss-sync-gw-03',
    ports: [
      {
        port: 443,
        protocol: 'TCP',
        service: 'HTTPS',
        visitors: [
          { ip: '10.55.1.10', host: 'oss-scheduler' },
          { ip: '10.20.8.17', host: 'billing-api-07' },
        ],
      },
      {
        port: 9000,
        protocol: 'TCP',
        service: 'MinIO API',
        highRisk: true,
        visitors: [
          { ip: '10.55.1.10', host: 'oss-scheduler' },
          { ip: '185.220.101.44', host: 'unknown-ext' },
        ],
      },
      {
        port: 22,
        protocol: 'TCP',
        service: 'SSH',
        visitors: [
          { ip: '10.16.8.10', host: 'ops-jumper-01' },
          { ip: '203.0.113.88', host: 'scanner' },
        ],
      },
    ],
    destinations: [
      { ip: '47.96.0.12', host: 'aliyun-oss-endpoint', port: 443 },
      { ip: '10.55.1.50', host: 'oss-meta-db', port: 3306 },
      { ip: '10.55.1.40', host: 'object-store-01', port: 9000 },
    ],
  },
};

/** 新服务分析图：端口看访问源，主机看访问目的 */
export const SERVICE_ACCESS_GRAPHS: Record<string, AccessAnalyzeGraph> = {
  'ns-1': {
    kind: 'service',
    id: 'ns-1',
    title: 'Apache Tomcat :8080',
    ip: '10.16.22.41',
    hostname: 'web-tomcat-prod-03',
    ports: [
      {
        port: 8080,
        protocol: 'TCP',
        service: 'Apache Tomcat',
        visitors: [
          { ip: '203.0.113.77', host: 'cdn-edge-bj-07' },
          { ip: '10.20.8.17', host: 'billing-api-07' },
          { ip: '198.51.100.66', host: 'ext-probe' },
        ],
      },
    ],
    destinations: [
      { ip: '10.40.2.88', host: 'cache-redis-04', port: 6379 },
      { ip: '10.16.8.55', host: 'db-mysql-prod-02', port: 3306 },
    ],
  },
  'ns-2': {
    kind: 'service',
    id: 'ns-2',
    title: 'Redis :6379',
    ip: '10.40.2.88',
    hostname: 'cache-redis-04',
    ports: [
      {
        port: 6379,
        protocol: 'TCP',
        service: 'Redis',
        highRisk: true,
        visitors: [
          { ip: '10.16.22.41', host: 'web-tomcat-prod-03' },
          { ip: '10.20.8.17', host: 'billing-api-07' },
          { ip: '10.40.2.19', host: 'batch-worker' },
        ],
      },
    ],
    destinations: [{ ip: '10.40.2.90', host: 'redis-replica', port: 6379 }],
  },
  'ns-3': {
    kind: 'service',
    id: 'ns-3',
    title: 'RDP :3389',
    ip: '10.30.5.66',
    hostname: 'jump-win2012-01',
    ports: [
      {
        port: 3389,
        protocol: 'TCP',
        service: 'RDP',
        highRisk: true,
        visitors: [
          { ip: '10.16.8.10', host: 'ops-jumper-01' },
          { ip: '185.220.101.44', host: 'unknown-ext' },
        ],
      },
    ],
    destinations: [{ ip: '10.30.5.1', host: 'ad-dc', port: 445 }],
  },
  'ns-4': {
    kind: 'service',
    id: 'ns-4',
    title: 'GlobalProtect :443',
    ip: '203.0.113.22',
    hostname: 'vpn-gateway-01',
    ports: [
      {
        port: 443,
        protocol: 'TCP',
        service: 'HTTPS / GlobalProtect',
        visitors: [
          { ip: '198.51.100.23', host: 'remote-user' },
          { ip: '203.0.113.88', host: 'partner-vpn' },
        ],
      },
    ],
    destinations: [
      { ip: '10.16.8.10', host: 'ops-jumper-01', port: 22 },
      { ip: '10.20.8.17', host: 'billing-api-07', port: 443 },
    ],
  },
  'ns-5': {
    kind: 'service',
    id: 'ns-5',
    title: 'Elasticsearch :9200',
    ip: '10.20.8.17',
    hostname: 'billing-api-07',
    ports: [
      {
        port: 9200,
        protocol: 'TCP',
        service: 'Elasticsearch',
        highRisk: true,
        visitors: [
          { ip: '10.22.6.112', host: 'etl-flink-job-12' },
          { ip: '10.16.22.41', host: 'web-tomcat-prod-03' },
        ],
      },
    ],
    destinations: [{ ip: '10.20.8.18', host: 'es-node-02', port: 9300 }],
  },
};

export function getAccessGraph(
  kind: 'asset' | 'service',
  id: string,
): AccessAnalyzeGraph | null {
  if (kind === 'asset') return ASSET_ACCESS_GRAPHS[id] ?? null;
  return SERVICE_ACCESS_GRAPHS[id] ?? null;
}

export type AgentInstallStatus = '在线' | '离线' | '未部署';

export interface PortVisitorRelation {
  ip: string;
  host?: string;
  lastSeen: string;
}

export interface ExistingAgentRule {
  id: string;
  src: string;
  srcHost?: string;
  action: 'ALLOW' | 'DENY';
  createdAt: string;
  note?: string;
}

/** 高危端口收敛：仅被访问关系 + Agent 状态 */
export interface PortConvergeTarget {
  id: string;
  ip: string;
  hostname: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  exposure: string;
  owner: string;
  agentStatus: AgentInstallStatus;
  agentVersion?: string;
  visitors: PortVisitorRelation[];
  /** 主机上已存在的 AGENT 规则 */
  existingRules: ExistingAgentRule[];
}

export const PORT_CONVERGE_TARGETS: Record<string, PortConvergeTarget> = {
  'hp-1': {
    id: 'hp-1',
    ip: '10.40.2.88',
    hostname: 'cache-redis-04',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    exposure: '内网可达',
    owner: '中间件组',
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.1',
    visitors: [
      { ip: '10.16.22.41', host: 'web-tomcat-prod-03', lastSeen: '2026-03-07 09:12:08' },
      { ip: '10.20.8.17', host: 'billing-api-07', lastSeen: '2026-03-07 09:08:41' },
      { ip: '10.40.2.19', host: 'batch-worker', lastSeen: '2026-03-07 08:55:22' },
      { ip: '198.51.100.66', host: 'ext-probe', lastSeen: '2026-03-07 07:41:03' },
    ],
    existingRules: [
      {
        id: 'er-hp1-1',
        src: '10.16.22.41',
        srcHost: 'web-tomcat-prod-03',
        action: 'ALLOW',
        createdAt: '2026-02-18 14:22:10',
        note: '业务调用白名单',
      },
      {
        id: 'er-hp1-2',
        src: '0.0.0.0/0',
        action: 'DENY',
        createdAt: '2026-02-18 14:22:11',
        note: '默认拒绝其余来源',
      },
    ],
  },
  'hp-2': {
    id: 'hp-2',
    ip: '10.30.5.66',
    hostname: 'jump-win2012-01',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    exposure: '内网可达',
    owner: '桌面运维',
    agentStatus: '离线',
    agentVersion: 'Agent 3.1.8',
    visitors: [
      { ip: '10.16.8.10', host: 'ops-jumper-01', lastSeen: '2026-03-07 08:20:15' },
      { ip: '185.220.101.44', host: 'unknown-ext', lastSeen: '2026-03-07 06:33:49' },
      { ip: '172.16.40.84', host: 'FIN-WS-084', lastSeen: '2026-03-06 22:18:07' },
    ],
    existingRules: [
      {
        id: 'er-hp2-1',
        src: '10.16.8.10',
        srcHost: 'ops-jumper-01',
        action: 'ALLOW',
        createdAt: '2026-01-09 10:05:33',
      },
    ],
  },
  'hp-3': {
    id: 'hp-3',
    ip: '10.20.8.17',
    hostname: 'billing-api-07',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    exposure: '内网可达',
    owner: '计费研发',
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.1',
    visitors: [
      { ip: '10.22.6.112', host: 'etl-flink-job-12', lastSeen: '2026-03-07 09:01:44' },
      { ip: '10.16.22.41', host: 'web-tomcat-prod-03', lastSeen: '2026-03-07 08:47:12' },
      { ip: '10.24.12.9', host: 'sec-scanner-01', lastSeen: '2026-03-07 05:12:30' },
    ],
    existingRules: [
      {
        id: 'er-hp3-1',
        src: '10.16.22.41',
        srcHost: 'web-tomcat-prod-03',
        action: 'ALLOW',
        createdAt: '2026-02-28 16:40:02',
      },
      {
        id: 'er-hp3-2',
        src: '10.22.6.112',
        srcHost: 'etl-flink-job-12',
        action: 'ALLOW',
        createdAt: '2026-02-28 16:40:03',
      },
    ],
  },
  'hp-4': {
    id: 'hp-4',
    ip: '203.0.113.10',
    hostname: 'edge-fw-01',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    exposure: '公网暴露',
    owner: '网络组',
    agentStatus: '未部署',
    visitors: [
      { ip: '198.51.100.23', host: 'internet-scan', lastSeen: '2026-03-07 09:05:01' },
      { ip: '45.33.32.156', host: 'scanner', lastSeen: '2026-03-07 08:22:18' },
      { ip: '10.16.8.10', host: 'ops-jumper-01', lastSeen: '2026-03-06 19:40:55' },
    ],
    existingRules: [],
  },
  'hp-5': {
    id: 'hp-5',
    ip: '10.16.8.55',
    hostname: 'db-mysql-prod-02',
    port: 3306,
    protocol: 'TCP',
    service: 'MySQL',
    exposure: '内网可达',
    owner: 'DBA',
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.0',
    visitors: [
      { ip: '10.16.22.41', host: 'web-tomcat-prod-03', lastSeen: '2026-03-07 08:11:26' },
      { ip: '10.20.8.17', host: 'billing-api-07', lastSeen: '2026-03-07 07:58:09' },
    ],
    existingRules: [
      {
        id: 'er-hp5-1',
        src: '10.16.22.41',
        srcHost: 'web-tomcat-prod-03',
        action: 'ALLOW',
        createdAt: '2026-03-01 09:15:40',
      },
    ],
  },
  'hp-6': {
    id: 'hp-6',
    ip: '10.48.12.29',
    hostname: 'k8s-worker-node-29',
    port: 2379,
    protocol: 'TCP',
    service: 'etcd',
    exposure: '仅本地',
    owner: '容器平台',
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.1',
    visitors: [
      { ip: '10.48.12.2', host: 'k8s-master-01', lastSeen: '2026-03-07 09:10:33' },
      { ip: '10.48.12.3', host: 'k8s-master-02', lastSeen: '2026-03-07 09:10:31' },
    ],
    existingRules: [
      {
        id: 'er-hp6-1',
        src: '10.48.12.2',
        srcHost: 'k8s-master-01',
        action: 'ALLOW',
        createdAt: '2026-02-11 11:08:19',
      },
      {
        id: 'er-hp6-2',
        src: '10.48.12.3',
        srcHost: 'k8s-master-02',
        action: 'ALLOW',
        createdAt: '2026-02-11 11:08:19',
      },
    ],
  },
  'as-2': {
    id: 'as-2',
    ip: '10.16.22.41',
    hostname: 'web-tomcat-prod-03',
    port: 8080,
    protocol: 'TCP',
    service: 'Tomcat',
    exposure: '公网映射',
    owner: '应用运维一组',
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.1',
    visitors: [
      { ip: '198.51.100.12', host: 'ext-cdn', lastSeen: '2026-03-07 09:10:02' },
      { ip: '10.16.8.10', host: 'ops-jumper-01', lastSeen: '2026-03-07 08:44:19' },
    ],
    existingRules: [
      {
        id: 'er-as2-1',
        src: '10.16.8.10',
        srcHost: 'ops-jumper-01',
        action: 'ALLOW',
        createdAt: '2026-02-20 11:12:08',
      },
    ],
  },
  'as-3': {
    id: 'as-3',
    ip: '203.0.113.22',
    hostname: 'vpn-gateway-01',
    port: 443,
    protocol: 'TCP',
    service: 'GlobalProtect',
    exposure: '公网暴露',
    owner: '网络组',
    agentStatus: '未部署',
    visitors: [
      { ip: '45.33.32.156', host: 'scanner', lastSeen: '2026-03-07 08:55:11' },
      { ip: '10.16.8.10', host: 'ops-jumper-01', lastSeen: '2026-03-07 07:20:44' },
    ],
    existingRules: [],
  },
  'as-7': {
    id: 'as-7',
    ip: '203.0.113.77',
    hostname: 'cdn-edge-77',
    port: 80,
    protocol: 'TCP',
    service: 'HTTP',
    exposure: '公网暴露',
    owner: 'CDN 团队',
    agentStatus: '未部署',
    visitors: [
      { ip: '198.51.100.90', host: 'internet-user', lastSeen: '2026-03-07 07:48:20' },
    ],
    existingRules: [],
  },
};

/** 攻击面条目 id → 高危端口收敛目标 id（同 IP+端口复用同一套收敛数据） */
const ATTACK_SURFACE_CONVERGE_ALIAS: Record<string, string> = {
  'as-1': 'hp-4',
  'as-4': 'hp-1',
  'as-5': 'hp-3',
  'as-6': 'hp-2',
};

export function getPortConvergeTarget(id: string): PortConvergeTarget | null {
  const resolved = ATTACK_SURFACE_CONVERGE_ALIAS[id] ?? id;
  if (PORT_CONVERGE_TARGETS[resolved]) return PORT_CONVERGE_TARGETS[resolved];

  // 按 IP:端口兜底匹配，便于攻击面 / 高危端口共用收敛能力
  const [ipHint, portHint] = id.includes(':') ? id.split(':') : [null, null];
  if (ipHint && portHint) {
    const port = Number(portHint);
    const hit = Object.values(PORT_CONVERGE_TARGETS).find(
      (t) => t.ip === ipHint && t.port === port,
    );
    if (hit) return hit;
  }

  return null;
}

export function resolvePortConvergeId(input: {
  id: string;
  ip: string;
  port: number;
}): string {
  if (ATTACK_SURFACE_CONVERGE_ALIAS[input.id]) return ATTACK_SURFACE_CONVERGE_ALIAS[input.id];
  if (PORT_CONVERGE_TARGETS[input.id]) return input.id;
  const hit = Object.values(PORT_CONVERGE_TARGETS).find(
    (t) => t.ip === input.ip && t.port === input.port,
  );
  return hit?.id ?? input.id;
}

export function toConvergeAccessGraph(target: PortConvergeTarget): AccessAnalyzeGraph {
  return {
    kind: 'service',
    id: target.id,
    title: `${target.service} :${target.port}`,
    ip: target.ip,
    hostname: target.hostname,
    ports: [
      {
        port: target.port,
        protocol: target.protocol,
        service: target.service,
        highRisk: true,
        visitors: target.visitors.map((v) => ({ ip: v.ip, host: v.host })),
      },
    ],
    destinations: [],
  };
}

export function isAgentInstalled(status: AgentInstallStatus): boolean {
  return status === '在线' || status === '离线';
}

/** 策略阻断 · 源侧出站访问关系（查看源 IP 访问过的目的） */
const SOURCE_EGRESS_SEED: Record<string, AccessPeer[]> = {
  '10.16.8.55': [
    { ip: '185.220.101.44', host: 'ext-rdp-probe', port: 3389 },
    { ip: '198.51.100.66', host: 'c2-suspect', port: 443 },
    { ip: '10.40.2.88', host: 'cache-redis-04', port: 6379 },
    { ip: '203.0.113.10', host: 'file-share', port: 445 },
  ],
  '10.20.8.17': [
    { ip: '198.51.100.66', host: 'c2-suspect', port: 443 },
    { ip: '185.199.108.153', host: 'cdn-edge', port: 443 },
    { ip: '10.16.22.41', host: 'bastion-ssh', port: 22 },
  ],
  '203.0.113.88': [
    { ip: '10.16.22.41', host: 'bastion-ssh', port: 22 },
    { ip: '10.16.8.55', host: 'jump-win', port: 3389 },
    { ip: '10.30.5.66', host: 'jump-win2012-01', port: 3389 },
  ],
  '10.40.2.19': [
    { ip: '10.40.2.88', host: 'cache-redis-04', port: 6379 },
    { ip: '10.40.2.90', host: 'cache-redis-05', port: 6379 },
    { ip: '10.48.12.100', host: 'api-server', port: 6443 },
  ],
  '45.33.32.156': [
    { ip: '203.0.113.10', host: 'file-share', port: 445 },
    { ip: '203.0.113.22', host: 'smb-lab', port: 445 },
    { ip: '10.16.8.55', host: 'jump-win', port: 3389 },
    { ip: '10.16.22.41', host: 'bastion-ssh', port: 22 },
  ],
};

function peerKey(peer: AccessPeer) {
  return `${peer.ip}:${peer.port ?? 0}`;
}

/**
 * 构建「源 IP → 访问目的」分析图。
 * 与端口收敛相反：中心为源，右侧列出其主动连出的目的 IP。
 */
export function buildSourceEgressGraph(
  srcIp: string,
  seed?: { dstIp: string; dstPort: number; host?: string },
): AccessAnalyzeGraph {
  const merged = new Map<string, AccessPeer>();
  for (const peer of SOURCE_EGRESS_SEED[srcIp] ?? []) {
    merged.set(peerKey(peer), peer);
  }
  if (seed?.dstIp) {
    const peer: AccessPeer = {
      ip: seed.dstIp,
      port: seed.dstPort,
      host: seed.host,
    };
    merged.set(peerKey(peer), peer);
  }
  if (merged.size === 0) {
    merged.set(
      peerKey({ ip: '198.51.100.10', port: 443 }),
      { ip: '198.51.100.10', host: 'unknown-egress', port: 443 },
    );
    merged.set(
      peerKey({ ip: '10.0.0.1', port: 53 }),
      { ip: '10.0.0.1', host: 'dns-resolver', port: 53 },
    );
  }

  return {
    kind: 'asset',
    id: `src-egress-${srcIp}`,
    title: srcIp,
    ip: srcIp,
    ports: [],
    destinations: Array.from(merged.values()),
  };
}
