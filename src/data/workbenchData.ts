import { Severity } from '../types/navigation';

export type VulnLevel = 'key-vuln' | 'urgent' | 'high' | 'medium' | 'low';
export type RiskRating = '严重' | '高危' | '中危' | '低危' | '安全';

export const OVERVIEW_STATS = {
  riskRatedAssets: {
    total: 1286,
    byRating: [
      { rating: '严重' as RiskRating, count: 42, tone: 'rose' },
      { rating: '高危' as RiskRating, count: 186, tone: 'amber' },
      { rating: '中危' as RiskRating, count: 421, tone: 'violet' },
      { rating: '低危' as RiskRating, count: 398, tone: 'slate' },
      { rating: '安全' as RiskRating, count: 239, tone: 'emerald' },
    ],
  },
  vulnTotal: 3842,
  vulnByLevel: [
    { level: 'key-vuln' as VulnLevel, count: 27 },
    { level: 'urgent' as VulnLevel, count: 96 },
    { level: 'high' as VulnLevel, count: 512 },
    { level: 'medium' as VulnLevel, count: 1688 },
    { level: 'low' as VulnLevel, count: 1519 },
  ],
  agentInstalled: 1094,
  agentOnline: 1048,
  agentOffline: 46,
  agentCoverage: 85.1,
  exposedServices: 318,
  exposedHighRiskPorts: 67,
  exposedPublic: 124,
};

export type WorkbenchTrafficRange = '1d' | '7d' | '30d';

export interface WorkbenchTrafficPoint {
  time: string;
  trafficMb: number;
}

/** 工作台流量趋势：24h 按小时，7 天按天，30 天按天 */
function buildHourly24h(): WorkbenchTrafficPoint[] {
  // 典型业务日曲线：凌晨低、上班爬升、午后峰值、晚间回落
  const profile = [
    1.1, 0.9, 0.8, 0.7, 0.85, 1.2, 2.0, 3.1, 4.2, 4.8, 5.1, 5.4, 4.9, 5.6, 5.9, 5.5, 4.8, 4.1, 3.4, 2.8,
    2.2, 1.8, 1.5, 1.3,
  ];
  return profile.map((trafficMb, hour) => ({
    time: `${String(hour).padStart(2, '0')}:00`,
    trafficMb,
  }));
}

function buildDaily7d(): WorkbenchTrafficPoint[] {
  const days = ['03-02', '03-03', '03-04', '03-05', '03-06', '03-07', '03-08'];
  const values = [62, 71, 68, 84, 79, 91, 76];
  return days.map((time, i) => ({ time, trafficMb: values[i] }));
}

function buildDaily30d(): WorkbenchTrafficPoint[] {
  const base = [
    58, 61, 55, 63, 70, 66, 72, 69, 74, 81, 77, 68, 64, 71, 79, 83, 76, 72, 85, 88, 82, 75, 69, 78, 86,
    91, 84, 80, 87, 79,
  ];
  return base.map((trafficMb, i) => {
    const day = i + 1;
    return {
      time: `02-${String(day).padStart(2, '0')}`,
      trafficMb,
    };
  });
}

export const WORKBENCH_TRAFFIC_TREND: Record<
  WorkbenchTrafficRange,
  {
    summary: { trafficLabel: string };
    points: WorkbenchTrafficPoint[];
    /** X 轴刻度间隔：1=全显示 */
    tickEvery: number;
  }
> = {
  '1d': {
    summary: { trafficLabel: '7.2 万 MB' },
    points: buildHourly24h(),
    tickEvery: 1,
  },
  '7d': {
    summary: { trafficLabel: '46.8 万 MB' },
    points: buildDaily7d(),
    tickEvery: 1,
  },
  '30d': {
    summary: { trafficLabel: '192.1 万 MB' },
    points: buildDaily30d(),
    tickEvery: 5,
  },
};

export interface LatestVulnIntel {
  id: string;
  cve: string;
  title: string;
  severity: Severity;
  level: VulnLevel;
  source: string;
  publishedAt: string;
  affectedAssets: number;
  exploitedInWild: boolean;
}

export interface PendingVerifyVuln {
  id: string;
  cve: string;
  title: string;
  assetIp: string;
  assetPort: number;
  assetName: string;
  /** 影响范围 = 命中指纹 */
  fingerprint: string;
  /** 影响范围 = 命中版本 */
  version: string;
  hasPoc: boolean;
  level: VulnLevel;
  discoveredAt: string;
  scanner: string;
  status: '待验证' | '验证中' | '已确认' | '误报' | '已入库';
}

export interface PolicyBlockLog {
  id: string;
  time: string;
  policyName: string;
  action: '阻断' | '告警并阻断' | '隔离';
  srcIp: string;
  dstIp: string;
  dstPort: number;
  reason: string;
  sensor: 'AGENT' | 'NDR';
}

export interface NewAssetItem {
  id: string;
  name: string;
  ip: string;
  os: string;
  source: 'AGENT' | 'NDR' | '扫描' | '云同步';
  criticality: '核心' | '重要' | '一般';
  discoveredAt: string;
  subnet: string;
}

export interface NewServiceItem {
  id: string;
  ip: string;
  hostname: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  exposure: '公网暴露' | '内网可达' | '仅本地';
  highRiskPort: boolean;
  discoveredAt: string;
}

export const LATEST_VULN_INTEL: LatestVulnIntel[] = [
  {
    id: 'intel-6',
    cve: 'CVE-2025-33188',
    title: '',
    severity: 'high',
    level: 'high',
    source: '厂商初报（标题待补）',
    publishedAt: '2026-03-07 07:10',
    affectedAssets: 0,
    exploitedInWild: false,
  },
  {
    id: 'intel-7',
    cve: '',
    title: '某国产 VPN 网关未授权访问',
    severity: 'critical',
    level: 'urgent',
    source: '内部情报同步',
    publishedAt: '2026-03-07 06:40',
    affectedAssets: 1,
    exploitedInWild: true,
  },
  {
    id: 'intel-1',
    cve: 'CVE-2025-24813',
    title: 'Apache Tomcat Partial PUT 远程代码执行',
    severity: 'critical',
    level: 'key-vuln',
    source: 'NVD / 奇安信威胁情报',
    publishedAt: '2026-03-06 09:20',
    affectedAssets: 14,
    exploitedInWild: true,
  },
  {
    id: 'intel-2',
    cve: 'CVE-2025-29927',
    title: 'Next.js Middleware 鉴权绕过',
    severity: 'high',
    level: 'urgent',
    source: '厂商通告',
    publishedAt: '2026-03-05 18:40',
    affectedAssets: 6,
    exploitedInWild: true,
  },
  {
    id: 'intel-3',
    cve: 'CVE-2024-4577',
    title: 'PHP CGI Argument Injection 远程代码执行',
    severity: 'critical',
    level: 'key-vuln',
    source: '在野利用追踪',
    publishedAt: '2026-03-05 11:05',
    affectedAssets: 9,
    exploitedInWild: true,
  },
  {
    id: 'intel-4',
    cve: 'CVE-2025-0282',
    title: 'Ivanti Connect Secure 栈溢出',
    severity: 'critical',
    level: 'urgent',
    source: 'CISA KEV',
    publishedAt: '2026-03-04 16:22',
    affectedAssets: 2,
    exploitedInWild: true,
  },
  {
    id: 'intel-5',
    cve: 'CVE-2024-53677',
    title: 'Apache Struts File Upload 路径穿越',
    severity: 'high',
    level: 'high',
    source: '内部情报同步',
    publishedAt: '2026-03-04 10:18',
    affectedAssets: 3,
    exploitedInWild: false,
  },
];

export const PENDING_VERIFY_VULNS: PendingVerifyVuln[] = [
  {
    id: 'pv-6',
    cve: 'CVE-2025-33102',
    title: '',
    assetIp: '10.18.4.21',
    assetPort: 22,
    assetName: 'ops-bastion-02',
    fingerprint: 'OpenSSH',
    version: '8.9p1',
    hasPoc: false,
    level: 'high',
    discoveredAt: '2026-03-07 09:02',
    scanner: '指纹匹配（名称待补）',
    status: '待验证',
  },
  {
    id: 'pv-7',
    cve: '',
    title: '未识别组件高危指纹命中',
    assetIp: '10.55.1.33',
    assetPort: 443,
    assetName: 'oss-sync-gw-03',
    fingerprint: 'Unknown-HTTP',
    version: '未知',
    hasPoc: false,
    level: 'urgent',
    discoveredAt: '2026-03-07 08:48',
    scanner: 'AGENT 主动探测',
    status: '待验证',
  },
  {
    id: 'pv-1',
    cve: 'CVE-2025-24813',
    title: 'Tomcat Partial PUT RCE',
    assetIp: '10.16.22.41',
    assetPort: 8080,
    assetName: 'web-tomcat-prod-03',
    fingerprint: 'Apache Tomcat',
    version: '9.0.98',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-07 08:12',
    scanner: '漏洞扫描任务 #S-8821',
    status: '待验证',
  },
  {
    id: 'pv-2',
    cve: 'CVE-2021-44228',
    title: 'Log4Shell JNDI 注入',
    assetIp: '10.20.8.17',
    assetPort: 8088,
    assetName: 'billing-api-07',
    fingerprint: 'Log4j',
    version: '2.14.1',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-07 07:45',
    scanner: 'AGENT 主动探测',
    status: '验证中',
  },
  {
    id: 'pv-3',
    cve: 'CVE-2023-44487',
    title: 'HTTP/2 Rapid Reset DoS',
    assetIp: '172.18.3.90',
    assetPort: 443,
    assetName: 'edge-nginx-02',
    fingerprint: 'nginx',
    version: '1.24.0',
    hasPoc: true,
    level: 'high',
    discoveredAt: '2026-03-06 22:31',
    scanner: '暴露面巡检',
    status: '待验证',
  },
  {
    id: 'pv-4',
    cve: 'CVE-2024-3400',
    title: 'PAN-OS GlobalProtect 命令注入',
    assetIp: '203.0.113.22',
    assetPort: 443,
    assetName: 'vpn-gateway-01',
    fingerprint: 'PAN-OS',
    version: '10.2.3',
    hasPoc: true,
    level: 'urgent',
    discoveredAt: '2026-03-06 19:08',
    scanner: '外部情报匹配',
    status: '待验证',
  },
  {
    id: 'pv-5',
    cve: 'CVE-2019-0708',
    title: 'BlueKeep RDP 远程代码执行',
    assetIp: '10.30.5.66',
    assetPort: 3389,
    assetName: 'jump-win2012-01',
    fingerprint: 'Microsoft RDP',
    version: '6.3.9600',
    hasPoc: false,
    level: 'high',
    discoveredAt: '2026-03-06 15:40',
    scanner: '端口+指纹复核',
    status: '误报',
  },
];

/** 实时阻断五元组记录（工作台数据概览） */
export interface LiveBlockRecord {
  id: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  blockedAt: string;
  reason: string;
}

export const INITIAL_LIVE_BLOCKS: LiveBlockRecord[] = [
  {
    id: 'lb-1',
    srcIp: '185.220.101.44',
    srcPort: 49218,
    dstIp: '10.16.8.55',
    dstPort: 3389,
    protocol: 'TCP',
    blockedAt: '09:41:12',
    reason: '高危端口外联',
  },
  {
    id: 'lb-2',
    srcIp: '10.20.8.17',
    srcPort: 53102,
    dstIp: '198.51.100.66',
    dstPort: 443,
    protocol: 'TCP',
    blockedAt: '09:38:06',
    reason: 'C2 回连',
  },
  {
    id: 'lb-3',
    srcIp: '203.0.113.88',
    srcPort: 41822,
    dstIp: '10.16.22.41',
    dstPort: 22,
    protocol: 'TCP',
    blockedAt: '09:22:51',
    reason: 'SSH 爆破',
  },
  {
    id: 'lb-4',
    srcIp: '10.40.2.19',
    srcPort: 39011,
    dstIp: '10.40.2.88',
    dstPort: 6379,
    protocol: 'TCP',
    blockedAt: '08:57:33',
    reason: 'Redis 横向',
  },
  {
    id: 'lb-5',
    srcIp: '45.33.32.156',
    srcPort: 0,
    dstIp: '203.0.113.10',
    dstPort: 445,
    protocol: 'TCP',
    blockedAt: '08:41:18',
    reason: '端口扫描',
  },
];

export const LIVE_BLOCK_POOL: Omit<LiveBlockRecord, 'id' | 'blockedAt'>[] = [
  {
    srcIp: '91.219.237.12',
    srcPort: 50122,
    dstIp: '10.30.5.66',
    dstPort: 3389,
    protocol: 'TCP',
    reason: 'RDP 暴力尝试',
  },
  {
    srcIp: '10.48.12.29',
    srcPort: 44781,
    dstIp: '185.199.108.153',
    dstPort: 443,
    protocol: 'TCP',
    reason: '可疑外联',
  },
  {
    srcIp: '198.51.100.23',
    srcPort: 0,
    dstIp: '203.0.113.22',
    dstPort: 443,
    protocol: 'TCP',
    reason: '扫描探测',
  },
  {
    srcIp: '10.22.6.112',
    srcPort: 55201,
    dstIp: '10.16.8.55',
    dstPort: 3306,
    protocol: 'TCP',
    reason: '数据库越权访问',
  },
];

export const POLICY_BLOCK_LOGS: PolicyBlockLog[] = [
  {
    id: 'blk-1',
    time: '2026-03-07 09:41:12',
    policyName: '阻断高危端口外联-3389',
    action: '阻断',
    srcIp: '10.16.8.55',
    dstIp: '185.220.101.44',
    dstPort: 3389,
    reason: '命中高危端口外联策略',
    sensor: 'AGENT',
  },
  {
    id: 'blk-2',
    time: '2026-03-07 09:38:06',
    policyName: 'NDR-C2 域名阻断',
    action: '告警并阻断',
    srcIp: '10.20.8.17',
    dstIp: '198.51.100.66',
    dstPort: 443,
    reason: '疑似 C2 回连（威胁情报命中）',
    sensor: 'NDR',
  },
  {
    id: 'blk-3',
    time: '2026-03-07 09:22:51',
    policyName: '弱口令爆破防护',
    action: '隔离',
    srcIp: '203.0.113.88',
    dstIp: '10.16.22.41',
    dstPort: 22,
    reason: 'SSH 暴力破解阈值阈值',
    sensor: 'NDR',
  },
  {
    id: 'blk-4',
    time: '2026-03-07 08:57:33',
    policyName: 'Redis 未授权访问阻断',
    action: '阻断',
    srcIp: '10.40.2.19',
    dstIp: '10.40.2.88',
    dstPort: 6379,
    reason: '内网高危端口横向访问',
    sensor: 'AGENT',
  },
  {
    id: 'blk-5',
    time: '2026-03-07 08:41:18',
    policyName: '扫描探测 RST 阻断',
    action: '阻断',
    srcIp: '45.33.32.156',
    dstIp: '203.0.113.10',
    dstPort: 445,
    reason: '端口扫描行为识别',
    sensor: 'NDR',
  },
];

export const NEW_ASSETS: NewAssetItem[] = [
  {
    id: 'na-1',
    name: 'k8s-worker-node-29',
    ip: '10.48.12.29',
    os: 'Ubuntu 22.04',
    source: 'AGENT',
    criticality: '重要',
    discoveredAt: '2026-03-07 09:05',
    subnet: '10.48.12.0/24',
  },
  {
    id: 'na-2',
    name: 'cdn-edge-bj-07',
    ip: '203.0.113.77',
    os: 'CentOS 7.9',
    source: 'NDR',
    criticality: '核心',
    discoveredAt: '2026-03-07 08:26',
    subnet: '203.0.113.0/24',
  },
  {
    id: 'na-3',
    name: 'etl-flink-job-12',
    ip: '10.22.6.112',
    os: 'Rocky 9.3',
    source: '扫描',
    criticality: '一般',
    discoveredAt: '2026-03-06 21:14',
    subnet: '10.22.6.0/24',
  },
  {
    id: 'na-4',
    name: 'oss-sync-gw-03',
    ip: '10.55.1.33',
    os: 'Alibaba Cloud Linux 3',
    source: '云同步',
    criticality: '重要',
    discoveredAt: '2026-03-06 17:48',
    subnet: '10.55.1.0/24',
  },
];

export const NEW_SERVICES: NewServiceItem[] = [
  {
    id: 'ns-1',
    ip: '10.16.22.41',
    hostname: 'web-tomcat-prod-03',
    port: 8080,
    protocol: 'TCP',
    service: 'Apache Tomcat',
    version: '9.0.98',
    exposure: '公网暴露',
    highRiskPort: false,
    discoveredAt: '2026-03-07 09:12',
  },
  {
    id: 'ns-2',
    ip: '10.40.2.88',
    hostname: 'cache-redis-04',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    version: '6.2.14',
    exposure: '内网可达',
    highRiskPort: true,
    discoveredAt: '2026-03-07 08:51',
  },
  {
    id: 'ns-3',
    ip: '10.30.5.66',
    hostname: 'jump-win2012-01',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    version: 'Windows Server 2012',
    exposure: '内网可达',
    highRiskPort: true,
    discoveredAt: '2026-03-07 08:20',
  },
  {
    id: 'ns-4',
    ip: '203.0.113.22',
    hostname: 'vpn-gateway-01',
    port: 443,
    protocol: 'TCP',
    service: 'HTTPS / GlobalProtect',
    version: 'PAN-OS 10.2',
    exposure: '公网暴露',
    highRiskPort: false,
    discoveredAt: '2026-03-06 23:06',
  },
  {
    id: 'ns-5',
    ip: '10.20.8.17',
    hostname: 'billing-api-07',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    version: '7.17.21',
    exposure: '内网可达',
    highRiskPort: true,
    discoveredAt: '2026-03-06 20:33',
  },
];

export interface HighRiskVulnRow {
  id: string;
  cve: string;
  title: string;
  level: VulnLevel;
  cvss: number;
  assetIp: string;
  assetPort: number;
  assetName: string;
  owner: string;
  status: '未处置' | '修复中' | '已修复' | '已忽略';
  firstSeen: string;
  exposure: '公网暴露' | '内网' | '未知';
  /** 关联检测规则 ID；无则不可下发 */
  linkedRuleId?: string;
}

/** 工作台下发用的关联规则目录（按规则 ID 拉回名称） */
export const VULN_RULE_CATALOG: Record<string, { id: string; name: string; protocol: string }> = {
  'RULE-1001': {
    id: 'RULE-1001',
    name: 'PAN-OS GlobalProtect 未授权命令注入检测',
    protocol: 'http',
  },
  'RULE-1002': {
    id: 'RULE-1002',
    name: 'Apache Tomcat 路径穿越与任意文件写入检测',
    protocol: 'http',
  },
  'RULE-1004': {
    id: 'RULE-1004',
    name: 'Fastjson / Log4j 类 JNDI 注入检测',
    protocol: 'http',
  },
  'RULE-1005': {
    id: 'RULE-1005',
    name: 'Spring 表达式注入与反序列化检测',
    protocol: 'http',
  },
  'RULE-1006': {
    id: 'RULE-1006',
    name: 'Redis 未授权与恶意模块加载检测',
    protocol: 'tcp',
  },
  'RULE-1010': {
    id: 'RULE-1010',
    name: 'ActiveMQ OpenWire 反序列化利用检测',
    protocol: 'tcp',
  },
};

export function getVulnLinkedRule(ruleId?: string) {
  if (!ruleId) return null;
  return VULN_RULE_CATALOG[ruleId] ?? null;
}

export interface HighRiskPortRow {
  id: string;
  ip: string;
  hostname: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  portType: string;
  exposure: '公网暴露' | '内网可达' | '仅本地';
  linkedVulns: number;
  owner: string;
  status: '暴露中' | '已收敛' | '白名单';
}

export interface WeakPasswordRow {
  id: string;
  assetIp: string;
  hostname: string;
  service: string;
  account: string;
  strength: '极弱' | '弱' | '可猜测';
  lastProbe: string;
  owner: string;
  status: '待整改' | '整改中' | '已整改';
}

export interface AttackSurfaceRow {
  id: string;
  ip: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  keyVulnCount: number;
  vulnCount: number;
  weakPasswordCount: number;
  highRiskPort: boolean;
  exposed: boolean;
  exposureLabel: '公网暴露' | '公网映射' | '内网可达';
  owner: string;
  lastSeen: string;
}

export const HIGH_RISK_VULNS: HighRiskVulnRow[] = [
  {
    id: 'hv-1',
    cve: 'CVE-2025-24813',
    title: 'Tomcat Partial PUT RCE',
    level: 'key-vuln',
    cvss: 9.8,
    assetIp: '10.16.22.41',
    assetPort: 8080,
    assetName: 'web-tomcat-prod-03',
    owner: '应用运维一组',
    status: '未处置',
    firstSeen: '2026-03-07',
    exposure: '公网暴露',
    linkedRuleId: 'RULE-1002',
  },
  {
    id: 'hv-2',
    cve: 'CVE-2021-44228',
    title: 'Log4Shell',
    level: 'key-vuln',
    cvss: 10,
    assetIp: '10.20.8.17',
    assetPort: 8443,
    assetName: 'billing-api-07',
    owner: '计费研发',
    status: '修复中',
    firstSeen: '2026-03-05',
    exposure: '内网',
    linkedRuleId: 'RULE-1004',
  },
  {
    id: 'hv-3',
    cve: 'CVE-2024-3400',
    title: 'PAN-OS Command Injection',
    level: 'urgent',
    cvss: 9.8,
    assetIp: '203.0.113.22',
    assetPort: 443,
    assetName: 'vpn-gateway-01',
    owner: '网络组',
    status: '未处置',
    firstSeen: '2026-03-06',
    exposure: '公网暴露',
    linkedRuleId: 'RULE-1001',
  },
  {
    id: 'hv-4',
    cve: 'CVE-2017-0144',
    title: 'EternalBlue SMB',
    level: 'high',
    cvss: 8.1,
    assetIp: '10.30.5.66',
    assetPort: 445,
    assetName: 'jump-win2012-01',
    owner: '桌面运维',
    status: '未处置',
    firstSeen: '2026-03-02',
    exposure: '内网',
    // 无关联规则
  },
  {
    id: 'hv-5',
    cve: 'CVE-2022-22965',
    title: 'Spring4Shell',
    level: 'urgent',
    cvss: 9.8,
    assetIp: '10.22.6.44',
    assetPort: 8080,
    assetName: 'crm-spring-02',
    owner: '业务中台',
    status: '已忽略',
    firstSeen: '2026-02-28',
    exposure: '内网',
    linkedRuleId: 'RULE-1005',
  },
  {
    id: 'hv-6',
    cve: 'CVE-2023-46604',
    title: 'ActiveMQ RCE',
    level: 'key-vuln',
    cvss: 9.8,
    assetIp: '10.40.9.12',
    assetPort: 61616,
    assetName: 'mq-activemq-01',
    owner: '中间件组',
    status: '修复中',
    firstSeen: '2026-03-01',
    exposure: '内网',
    linkedRuleId: 'RULE-1010',
  },
  {
    id: 'hv-7',
    cve: 'CVE-2025-27891',
    title: '',
    level: 'high',
    cvss: 8.6,
    assetIp: '10.18.4.21',
    assetPort: 22,
    assetName: 'ops-bastion-02',
    owner: '运维安全',
    status: '未处置',
    firstSeen: '2026-03-07',
    exposure: '内网',
    // 无关联规则
  },
  {
    id: 'hv-8',
    cve: '',
    title: '未知中间件反序列化风险',
    level: 'urgent',
    cvss: 9.1,
    assetIp: '10.40.2.88',
    assetPort: 6379,
    assetName: 'cache-redis-04',
    owner: '中间件组',
    status: '未处置',
    firstSeen: '2026-03-07',
    exposure: '内网',
    linkedRuleId: 'RULE-1006',
  },
];

export const HIGH_RISK_PORTS: HighRiskPortRow[] = [
  {
    id: 'hp-1',
    ip: '10.40.2.88',
    hostname: 'cache-redis-04',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    portType: '缓存中间件',
    exposure: '内网可达',
    linkedVulns: 2,
    owner: '中间件组',
    status: '暴露中',
  },
  {
    id: 'hp-2',
    ip: '10.30.5.66',
    hostname: 'jump-win2012-01',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    portType: '远程管理',
    exposure: '内网可达',
    linkedVulns: 1,
    owner: '桌面运维',
    status: '暴露中',
  },
  {
    id: 'hp-3',
    ip: '10.20.8.17',
    hostname: 'billing-api-07',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    portType: '数据库',
    exposure: '内网可达',
    linkedVulns: 3,
    owner: '计费研发',
    status: '暴露中',
  },
  {
    id: 'hp-4',
    ip: '203.0.113.10',
    hostname: 'edge-fw-01',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    portType: '文件共享',
    exposure: '公网暴露',
    linkedVulns: 4,
    owner: '网络组',
    status: '暴露中',
  },
  {
    id: 'hp-5',
    ip: '10.16.8.55',
    hostname: 'db-mysql-prod-02',
    port: 3306,
    protocol: 'TCP',
    service: 'MySQL',
    portType: '数据库',
    exposure: '内网可达',
    linkedVulns: 1,
    owner: 'DBA',
    status: '已收敛',
  },
  {
    id: 'hp-6',
    ip: '10.48.12.29',
    hostname: 'k8s-worker-node-29',
    port: 2379,
    protocol: 'TCP',
    service: 'etcd',
    portType: '容器编排',
    exposure: '仅本地',
    linkedVulns: 0,
    owner: '容器平台',
    status: '白名单',
  },
];

export const WEAK_PASSWORDS: WeakPasswordRow[] = [
  {
    id: 'wp-1',
    assetIp: '10.40.2.88',
    hostname: 'cache-redis-04',
    service: 'Redis',
    account: 'default',
    strength: '极弱',
    lastProbe: '2026-03-07 07:20',
    owner: '中间件组',
    status: '待整改',
  },
  {
    id: 'wp-2',
    assetIp: '10.16.8.55',
    hostname: 'db-mysql-prod-02',
    service: 'MySQL',
    account: 'root',
    strength: '弱',
    lastProbe: '2026-03-06 22:11',
    owner: 'DBA',
    status: '整改中',
  },
  {
    id: 'wp-3',
    assetIp: '10.30.5.66',
    hostname: 'jump-win2012-01',
    service: 'RDP',
    account: 'Administrator',
    strength: '可猜测',
    lastProbe: '2026-03-06 18:40',
    owner: '桌面运维',
    status: '待整改',
  },
  {
    id: 'wp-4',
    assetIp: '10.22.6.112',
    hostname: 'etl-flink-job-12',
    service: 'SSH',
    account: 'admin',
    strength: '弱',
    lastProbe: '2026-03-05 14:02',
    owner: '大数据组',
    status: '已整改',
  },
  {
    id: 'wp-5',
    assetIp: '172.18.3.90',
    hostname: 'edge-nginx-02',
    service: 'Tomcat Manager',
    account: 'tomcat',
    strength: '极弱',
    lastProbe: '2026-03-05 09:33',
    owner: '应用运维一组',
    status: '待整改',
  },
];

export const ATTACK_SURFACE_ROWS: AttackSurfaceRow[] = [
  {
    id: 'as-1',
    ip: '203.0.113.10',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    keyVulnCount: 2,
    vulnCount: 4,
    weakPasswordCount: 0,
    highRiskPort: true,
    exposed: true,
    exposureLabel: '公网暴露',
    owner: '网络组',
    lastSeen: '2026-03-07 09:30',
  },
  {
    id: 'as-2',
    ip: '10.16.22.41',
    port: 8080,
    protocol: 'TCP',
    service: 'Tomcat',
    keyVulnCount: 1,
    vulnCount: 5,
    weakPasswordCount: 1,
    highRiskPort: false,
    exposed: true,
    exposureLabel: '公网映射',
    owner: '应用运维一组',
    lastSeen: '2026-03-07 09:12',
  },
  {
    id: 'as-3',
    ip: '203.0.113.22',
    port: 443,
    protocol: 'TCP',
    service: 'GlobalProtect',
    keyVulnCount: 1,
    vulnCount: 2,
    weakPasswordCount: 0,
    highRiskPort: false,
    exposed: true,
    exposureLabel: '公网暴露',
    owner: '网络组',
    lastSeen: '2026-03-07 08:55',
  },
  {
    id: 'as-4',
    ip: '10.40.2.88',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    keyVulnCount: 0,
    vulnCount: 2,
    weakPasswordCount: 1,
    highRiskPort: true,
    exposed: false,
    exposureLabel: '内网可达',
    owner: '中间件组',
    lastSeen: '2026-03-07 08:51',
  },
  {
    id: 'as-5',
    ip: '10.20.8.17',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    keyVulnCount: 1,
    vulnCount: 3,
    weakPasswordCount: 0,
    highRiskPort: true,
    exposed: false,
    exposureLabel: '内网可达',
    owner: '计费研发',
    lastSeen: '2026-03-06 20:33',
  },
  {
    id: 'as-6',
    ip: '10.30.5.66',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    keyVulnCount: 1,
    vulnCount: 1,
    weakPasswordCount: 1,
    highRiskPort: true,
    exposed: false,
    exposureLabel: '内网可达',
    owner: '桌面运维',
    lastSeen: '2026-03-07 08:20',
  },
  {
    id: 'as-7',
    ip: '203.0.113.77',
    port: 80,
    protocol: 'TCP',
    service: 'HTTP',
    keyVulnCount: 0,
    vulnCount: 1,
    weakPasswordCount: 0,
    highRiskPort: false,
    exposed: true,
    exposureLabel: '公网暴露',
    owner: 'CDN 团队',
    lastSeen: '2026-03-07 07:48',
  },
];
