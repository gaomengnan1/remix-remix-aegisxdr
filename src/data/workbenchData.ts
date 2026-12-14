import { Severity } from '../types/navigation';

export type VulnLevel = 'key-vuln' | 'urgent' | 'high' | 'medium' | 'low';
export type RiskRating = '高风险' | '中风险' | '低风险';

export const OVERVIEW_STATS = {
  riskRatedAssets: {
    total: 1286,
    byRating: [
      { rating: '高风险' as RiskRating, scoreRange: '> 500', count: 228, tone: 'danger' },
      { rating: '中风险' as RiskRating, scoreRange: '100 ~ 500', count: 421, tone: 'warn' },
      { rating: '低风险' as RiskRating, scoreRange: '< 100', count: 637, tone: 'success' },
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

export interface WorkbenchSeriesPoint {
  label: string;
  primary: number;
  secondary: number;
}

/** 关键工作台队列按时间维度的真实语义序列 */
export const WORKBENCH_TAB_SERIES: Record<
  'pending-verify' | 'threat-alerts' | 'policy-blocks' | 'new-discovery' | 'weak-passwords' | 'attack-surface',
  Record<WorkbenchTrafficRange, { badge: string; primaryName: string; secondaryName: string; unit: string; points: WorkbenchSeriesPoint[] }>
> = {
  'pending-verify': {
    '1d': {
      badge: '待验积压 7 项',
      primaryName: '手动验证完成',
      secondaryName: '新增待验证',
      unit: '项',
      points: [
        { label: '00:00', primary: 3, secondary: 4 },
        { label: '04:00', primary: 2, secondary: 3 },
        { label: '08:00', primary: 7, secondary: 9 },
        { label: '12:00', primary: 11, secondary: 13 },
        { label: '16:00', primary: 14, secondary: 16 },
        { label: '20:00', primary: 9, secondary: 11 },
        { label: '24:00', primary: 6, secondary: 7 },
      ],
    },
    '7d': {
      badge: '人工处置均值 3.8 分钟',
      primaryName: '手动验证完成',
      secondaryName: '新增待验证',
      unit: '项',
      points: [
        { label: '03-02', primary: 14, secondary: 18 },
        { label: '03-03', primary: 19, secondary: 22 },
        { label: '03-04', primary: 17, secondary: 21 },
        { label: '03-05', primary: 26, secondary: 29 },
        { label: '03-06', primary: 24, secondary: 27 },
        { label: '03-07', primary: 31, secondary: 34 },
        { label: '03-08', primary: 22, secondary: 25 },
      ],
    },
    '30d': {
      badge: '累计手动验证 584 项',
      primaryName: '手动验证完成',
      secondaryName: '新增待验证',
      unit: '项',
      points: [
        { label: 'W1', primary: 112, secondary: 136 },
        { label: 'W2', primary: 138, secondary: 159 },
        { label: 'W3', primary: 154, secondary: 171 },
        { label: 'W4', primary: 180, secondary: 194 },
      ],
    },
  },
  'threat-alerts': {
    '1d': {
      badge: '高频源聚合 24h',
      primaryName: '漏洞利用',
      secondaryName: '扫描探测',
      unit: '次',
      points: [
        { label: '00:00', primary: 2, secondary: 4 },
        { label: '04:00', primary: 1, secondary: 3 },
        { label: '08:00', primary: 5, secondary: 8 },
        { label: '12:00', primary: 9, secondary: 11 },
        { label: '16:00', primary: 12, secondary: 14 },
        { label: '20:00', primary: 6, secondary: 7 },
        { label: '24:00', primary: 4, secondary: 5 },
      ],
    },
    '7d': {
      badge: '7 日利用与探测',
      primaryName: '漏洞利用',
      secondaryName: '扫描探测',
      unit: '次',
      points: [
        { label: '11-20', primary: 8, secondary: 13 },
        { label: '11-21', primary: 11, secondary: 16 },
        { label: '11-22', primary: 9, secondary: 12 },
        { label: '11-23', primary: 15, secondary: 21 },
        { label: '11-24', primary: 13, secondary: 18 },
        { label: '11-25', primary: 18, secondary: 24 },
        { label: '11-26', primary: 14, secondary: 19 },
      ],
    },
    '30d': {
      badge: '月度威胁处置',
      primaryName: '漏洞利用',
      secondaryName: '扫描探测',
      unit: '次',
      points: [
        { label: 'W1', primary: 48, secondary: 74 },
        { label: 'W2', primary: 62, secondary: 89 },
        { label: 'W3', primary: 71, secondary: 96 },
        { label: 'W4', primary: 88, secondary: 123 },
      ],
    },
  },
  'policy-blocks': {
    '1d': {
      badge: '7.2 万 MB · NDR',
      primaryName: '阻断拦截次数',
      secondaryName: '旁路采样流量',
      unit: '次',
      points: [
        { label: '00:00', primary: 18, secondary: 12 },
        { label: '04:00', primary: 14, secondary: 9 },
        { label: '08:00', primary: 42, secondary: 29 },
        { label: '12:00', primary: 67, secondary: 48 },
        { label: '16:00', primary: 84, secondary: 56 },
        { label: '20:00', primary: 51, secondary: 35 },
        { label: '24:00', primary: 29, secondary: 19 },
      ],
    },
    '7d': {
      badge: '46.8 万 MB · NDR',
      primaryName: '阻断拦截次数',
      secondaryName: '旁路采样流量',
      unit: '次',
      points: [
        { label: '03-02', primary: 186, secondary: 134 },
        { label: '03-03', primary: 224, secondary: 158 },
        { label: '03-04', primary: 205, secondary: 149 },
        { label: '03-05', primary: 298, secondary: 201 },
        { label: '03-06', primary: 264, secondary: 186 },
        { label: '03-07', primary: 332, secondary: 224 },
        { label: '03-08', primary: 249, secondary: 175 },
      ],
    },
    '30d': {
      badge: '192.1 万 MB',
      primaryName: '阻断拦截次数',
      secondaryName: '旁路采样流量',
      unit: '次',
      points: [
        { label: 'W1', primary: 1120, secondary: 840 },
        { label: 'W2', primary: 1390, secondary: 980 },
        { label: 'W3', primary: 1510, secondary: 1090 },
        { label: 'W4', primary: 1680, secondary: 1180 },
      ],
    },
  },
  'new-discovery': {
    '1d': {
      badge: '今日发现 9 项',
      primaryName: '新增服务端口',
      secondaryName: '新增主机资产',
      unit: '项',
      points: [
        { label: '00:00', primary: 1, secondary: 0 },
        { label: '04:00', primary: 0, secondary: 1 },
        { label: '08:00', primary: 2, secondary: 1 },
        { label: '12:00', primary: 1, secondary: 1 },
        { label: '16:00', primary: 1, secondary: 1 },
        { label: '20:00', primary: 0, secondary: 0 },
      ],
    },
    '7d': {
      badge: '7 日新增 47 项',
      primaryName: '新增服务端口',
      secondaryName: '新增主机资产',
      unit: '项',
      points: [
        { label: '03-02', primary: 4, secondary: 2 },
        { label: '03-03', primary: 5, secondary: 3 },
        { label: '03-04', primary: 3, secondary: 2 },
        { label: '03-05', primary: 7, secondary: 3 },
        { label: '03-06', primary: 6, secondary: 4 },
        { label: '03-07', primary: 5, secondary: 3 },
        { label: '03-08', primary: 4, secondary: 2 },
      ],
    },
    '30d': {
      badge: '30 日新增 162 项',
      primaryName: '新增服务端口',
      secondaryName: '新增主机资产',
      unit: '项',
      points: [
        { label: 'W1', primary: 24, secondary: 11 },
        { label: 'W2', primary: 29, secondary: 13 },
        { label: 'W3', primary: 26, secondary: 15 },
        { label: 'W4', primary: 31, secondary: 13 },
      ],
    },
  },
  'weak-passwords': {
    '1d': {
      badge: '爆破探测 142 次',
      primaryName: '高危爆破拦截',
      secondaryName: '弱口令命中',
      unit: '次',
      points: [
        { label: '00:00', primary: 18, secondary: 4 },
        { label: '04:00', primary: 24, secondary: 5 },
        { label: '08:00', primary: 31, secondary: 7 },
        { label: '12:00', primary: 22, secondary: 4 },
        { label: '16:00', primary: 29, secondary: 6 },
        { label: '20:00', primary: 18, secondary: 3 },
      ],
    },
    '7d': {
      badge: '7 日爆破 918 次',
      primaryName: '高危爆破拦截',
      secondaryName: '待整改口令',
      unit: '次',
      points: [
        { label: '03-02', primary: 112, secondary: 18 },
        { label: '03-03', primary: 134, secondary: 21 },
        { label: '03-04', primary: 121, secondary: 19 },
        { label: '03-05', primary: 168, secondary: 24 },
        { label: '03-06', primary: 142, secondary: 16 },
        { label: '03-07', primary: 151, secondary: 14 },
        { label: '03-08', primary: 90, secondary: 11 },
      ],
    },
    '30d': {
      badge: '整改降幅 38%',
      primaryName: '高危爆破拦截',
      secondaryName: '待整改口令',
      unit: '次',
      points: [
        { label: 'W1', primary: 680, secondary: 46 },
        { label: 'W2', primary: 610, secondary: 38 },
        { label: 'W3', primary: 520, secondary: 29 },
        { label: 'W4', primary: 410, secondary: 21 },
      ],
    },
  },
  'attack-surface': {
    '1d': {
      badge: '公网收敛 -1 点',
      primaryName: '公网暴露端点',
      secondaryName: '内网高危暴露',
      unit: '个',
      points: [
        { label: '00:00', primary: 5, secondary: 4 },
        { label: '04:00', primary: 5, secondary: 4 },
        { label: '08:00', primary: 4, secondary: 4 },
        { label: '12:00', primary: 4, secondary: 3 },
        { label: '16:00', primary: 4, secondary: 3 },
        { label: '20:00', primary: 4, secondary: 3 },
      ],
    },
    '7d': {
      badge: '7 日净收敛 -5 点',
      primaryName: '公网暴露端点',
      secondaryName: '内网高危暴露',
      unit: '个',
      points: [
        { label: '03-02', primary: 9, secondary: 7 },
        { label: '03-03', primary: 8, secondary: 7 },
        { label: '03-04', primary: 8, secondary: 6 },
        { label: '03-05', primary: 6, secondary: 5 },
        { label: '03-06', primary: 5, secondary: 4 },
        { label: '03-07', primary: 4, secondary: 3 },
        { label: '03-08', primary: 4, secondary: 3 },
      ],
    },
    '30d': {
      badge: '暴露面收窄 42%',
      primaryName: '公网暴露端点',
      secondaryName: '内网高危暴露',
      unit: '个',
      points: [
        { label: 'W1', primary: 14, secondary: 11 },
        { label: 'W2', primary: 11, secondary: 9 },
        { label: 'W3', primary: 7, secondary: 6 },
        { label: 'W4', primary: 4, secondary: 3 },
      ],
    },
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
  /** POC 验证结果：仅在执行验证后填充，验证后不会自动入库，由用户决定入库或忽略误报 */
  verifyResult?: 'exists' | 'not_exists';
  /** 最近一次 POC 验证完成时间 */
  verifiedAt?: string;
  /** POC 验证结果说明 */
  verifyNote?: string;
  /** 演示用预期 POC 验证结论（区分存在与不存在两类结果） */
  expectedVerifyResult?: 'exists' | 'not_exists';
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
  osHost: string;
  source: 'Agent 上报' | '流量嗅探' | '主动扫描' | '云 API 同步';
  criticality: '核心' | '重要' | '一般';
  agentStatus: '在线' | '离线' | '未部署';
  openPorts: number;
  discoveredAt: string;
  subnet: string;
  owner: string;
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
  agentStatus: '在线' | '离线' | '未部署';
  highRiskPort: boolean;
  discoveredAt: string;
  subnet: string;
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
    level: 'key-vuln',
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
    level: 'key-vuln',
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
    expectedVerifyResult: 'exists',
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
    status: '待验证',
    expectedVerifyResult: 'not_exists',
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
    level: 'key-vuln',
    discoveredAt: '2026-03-06 22:31',
    scanner: '暴露面巡检',
    status: '待验证',
    expectedVerifyResult: 'not_exists',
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
    level: 'key-vuln',
    discoveredAt: '2026-03-06 19:08',
    scanner: '外部情报匹配',
    status: '待验证',
    expectedVerifyResult: 'exists',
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
    level: 'key-vuln',
    discoveredAt: '2026-03-06 15:40',
    scanner: '端口+指纹复核',
    status: '误报',
  },
  {
    id: 'pv-8',
    cve: 'CVE-2025-29927',
    title: 'Next.js Middleware 鉴权绕过',
    assetIp: '10.22.6.48',
    assetPort: 3000,
    assetName: 'portal-next-prod-01',
    fingerprint: 'Next.js',
    version: '14.2.3',
    hasPoc: true,
    level: 'urgent',
    discoveredAt: '2026-03-07 10:18',
    scanner: '漏洞扫描任务 #S-8834',
    status: '待验证',
  },
  {
    id: 'pv-9',
    cve: 'CVE-2024-4577',
    title: 'PHP CGI Argument Injection RCE',
    assetIp: '10.14.9.72',
    assetPort: 8080,
    assetName: 'crm-php-legacy-02',
    fingerprint: 'PHP-CGI',
    version: '8.1.12',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-07 09:55',
    scanner: 'AGENT 主动探测',
    status: '待验证',
  },
  {
    id: 'pv-10',
    cve: 'CVE-2024-53677',
    title: 'Apache Struts File Upload 路径穿越',
    assetIp: '10.41.2.15',
    assetPort: 8443,
    assetName: 'erp-struts-gw-01',
    fingerprint: 'Apache Struts',
    version: '2.5.30',
    hasPoc: true,
    level: 'high',
    discoveredAt: '2026-03-07 09:41',
    scanner: '外部情报匹配',
    status: '待验证',
  },
  {
    id: 'pv-11',
    cve: 'CVE-2025-0282',
    title: 'Ivanti Connect Secure 栈溢出',
    assetIp: '203.0.113.45',
    assetPort: 443,
    assetName: 'sslvpn-ivanti-02',
    fingerprint: 'Ivanti Connect Secure',
    version: '22.7R2.3',
    hasPoc: true,
    level: 'urgent',
    discoveredAt: '2026-03-07 09:20',
    scanner: '暴露面巡检',
    status: '验证中',
  },
  {
    id: 'pv-12',
    cve: 'CVE-2023-22515',
    title: 'Confluence 权限提升致 RCE',
    assetIp: '10.33.8.90',
    assetPort: 8090,
    assetName: 'wiki-confluence-01',
    fingerprint: 'Atlassian Confluence',
    version: '8.5.1',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-07 08:56',
    scanner: '漏洞扫描任务 #S-8821',
    status: '待验证',
  },
  {
    id: 'pv-13',
    cve: 'CVE-2024-21762',
    title: 'FortiOS 越界写入 RCE',
    assetIp: '198.51.100.18',
    assetPort: 443,
    assetName: 'fw-fortigate-edge-01',
    fingerprint: 'FortiOS',
    version: '7.4.2',
    hasPoc: true,
    level: 'urgent',
    discoveredAt: '2026-03-07 08:33',
    scanner: '外部情报匹配',
    status: '待验证',
  },
  {
    id: 'pv-14',
    cve: 'CVE-2022-22965',
    title: 'Spring4Shell 远程代码执行',
    assetIp: '10.28.11.64',
    assetPort: 8080,
    assetName: 'order-spring-api-04',
    fingerprint: 'Spring Framework',
    version: '5.3.17',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-07 07:58',
    scanner: 'AGENT 主动探测',
    status: '待验证',
  },
  {
    id: 'pv-15',
    cve: 'CVE-2024-27198',
    title: 'JetBrains TeamCity 认证绕过',
    assetIp: '10.50.3.27',
    assetPort: 8111,
    assetName: 'ci-teamcity-01',
    fingerprint: 'TeamCity',
    version: '2023.11.3',
    hasPoc: false,
    level: 'high',
    discoveredAt: '2026-03-07 07:22',
    scanner: '指纹匹配',
    status: '待验证',
  },
  {
    id: 'pv-16',
    cve: 'CVE-2023-50164',
    title: 'Apache Struts 文件上传漏洞',
    assetIp: '10.41.2.88',
    assetPort: 8080,
    assetName: 'oa-struts-web-03',
    fingerprint: 'Apache Struts',
    version: '6.3.0',
    hasPoc: true,
    level: 'urgent',
    discoveredAt: '2026-03-06 23:45',
    scanner: '漏洞扫描任务 #S-8810',
    status: '待验证',
  },
  {
    id: 'pv-17',
    cve: 'CVE-2024-6387',
    title: 'OpenSSH regreSSHion 竞态 RCE',
    assetIp: '10.18.4.55',
    assetPort: 22,
    assetName: 'ops-bastion-05',
    fingerprint: 'OpenSSH',
    version: '9.6p1',
    hasPoc: false,
    level: 'high',
    discoveredAt: '2026-03-06 21:16',
    scanner: '端口+指纹复核',
    status: '待验证',
  },
  {
    id: 'pv-18',
    cve: 'CVE-2025-24813',
    title: 'Tomcat Partial PUT RCE',
    assetIp: '10.16.22.58',
    assetPort: 8080,
    assetName: 'web-tomcat-stage-01',
    fingerprint: 'Apache Tomcat',
    version: '10.1.34',
    hasPoc: true,
    level: 'key-vuln',
    discoveredAt: '2026-03-06 20:04',
    scanner: '漏洞扫描任务 #S-8821',
    status: '待验证',
  },
  {
    id: 'pv-19',
    cve: '',
    title: 'Redis 未授权访问风险',
    assetIp: '10.60.7.12',
    assetPort: 6379,
    assetName: 'cache-redis-shard-02',
    fingerprint: 'Redis',
    version: '6.2.14',
    hasPoc: false,
    level: 'medium',
    discoveredAt: '2026-03-06 18:37',
    scanner: 'AGENT 主动探测',
    status: '待验证',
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
    os: 'Ubuntu 22.04 LTS',
    osHost: 'linux-ubuntu-2204',
    source: 'Agent 上报',
    criticality: '重要',
    agentStatus: '在线',
    openPorts: 6,
    discoveredAt: '2026-03-07 09:05',
    subnet: '10.48.12.0/24',
    owner: '容器平台组',
  },
  {
    id: 'na-2',
    name: 'cdn-edge-bj-07',
    ip: '203.0.113.77',
    os: 'CentOS 7.9',
    osHost: 'linux-centos-7.9',
    source: '流量嗅探',
    criticality: '核心',
    agentStatus: '未部署',
    openPorts: 3,
    discoveredAt: '2026-03-07 08:26',
    subnet: '203.0.113.0/24',
    owner: 'CDN 运维组',
  },
  {
    id: 'na-3',
    name: 'etl-flink-job-12',
    ip: '10.22.6.112',
    os: 'Rocky Linux 9.3',
    osHost: 'linux-rocky-9.3',
    source: '主动扫描',
    criticality: '一般',
    agentStatus: '离线',
    openPorts: 5,
    discoveredAt: '2026-03-06 21:14',
    subnet: '10.22.6.0/24',
    owner: '大数据组',
  },
  {
    id: 'na-4',
    name: 'oss-sync-gw-03',
    ip: '10.55.1.33',
    os: 'Alibaba Cloud Linux 3',
    osHost: 'linux-alinux-3.0',
    source: '云 API 同步',
    criticality: '重要',
    agentStatus: '在线',
    openPorts: 4,
    discoveredAt: '2026-03-06 17:48',
    subnet: '10.55.1.0/24',
    owner: '存储平台组',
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
    agentStatus: '在线',
    highRiskPort: false,
    discoveredAt: '2026-03-07 09:12',
    subnet: '10.16.22.0/24',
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
    agentStatus: '在线',
    highRiskPort: true,
    discoveredAt: '2026-03-07 08:51',
    subnet: '10.40.2.0/24',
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
    agentStatus: '未部署',
    highRiskPort: true,
    discoveredAt: '2026-03-07 08:20',
    subnet: '10.30.5.0/24',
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
    agentStatus: '未部署',
    highRiskPort: false,
    discoveredAt: '2026-03-06 23:06',
    subnet: '203.0.113.0/24',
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
    agentStatus: '在线',
    highRiskPort: true,
    discoveredAt: '2026-03-06 20:33',
    subnet: '10.20.8.0/24',
  },
];

export interface HighRiskVulnRow {
  id: string;
  cve: string;
  title: string;
  level: VulnLevel;
  cvss: number;
  hasExp: boolean;
  component: string;
  businessUnit: string;
  assetIp: string;
  assetPort: number;
  assetName: string;
  owner: string;
  ruleAction: '暂无规则' | '告警' | '阻断';
  lifecycleState: '未处置' | '已下发规则' | '修复中' | '暴露面已收敛';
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
  version: string;
  portType: string;
  exposure: '公网暴露' | '内网可达' | '仅本地';
  agentInstalled: boolean;
  linkedVulns: number;
  businessUnit: string;
  owner: string;
  reason: string;
  status: '暴露中' | '已收敛' | '白名单';
}

export interface WeakPasswordRow {
  id: string;
  title: string;
  assetIp: string;
  hostname: string;
  protocol: string;
  service: string;
  account: string;
  maskedSecret: string;
  strength: '极弱' | '弱' | '可猜测';
  notified: boolean;
  lastProbe: string;
  businessUnit: string;
  owner: string;
  status: '待整改' | '整改中' | '已整改';
}

export interface AttackSurfaceRow {
  id: string;
  ip: string;
  hostname: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  agentStatus: '在线' | '离线' | '未部署';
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
    hasExp: true,
    component: 'Apache Tomcat 9.0.98',
    businessUnit: '交易核心域',
    assetIp: '10.16.22.41',
    assetPort: 8080,
    assetName: 'web-tomcat-prod-03',
    owner: '应用运维一组',
    ruleAction: '暂无规则',
    lifecycleState: '未处置',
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
    hasExp: true,
    component: 'Apache Log4j 2.14.1',
    businessUnit: '账务结算域',
    assetIp: '10.20.8.17',
    assetPort: 8443,
    assetName: 'billing-api-07',
    owner: '计费研发',
    ruleAction: '阻断',
    lifecycleState: '已下发规则',
    status: '修复中',
    firstSeen: '2026-03-05',
    exposure: '内网',
    linkedRuleId: 'RULE-1004',
  },
  {
    id: 'hv-3',
    cve: 'CVE-2024-3400',
    title: 'PAN-OS Command Injection',
    level: 'key-vuln',
    cvss: 9.8,
    hasExp: true,
    component: 'PAN-OS 10.2.3',
    businessUnit: '边界接入域',
    assetIp: '203.0.113.22',
    assetPort: 443,
    assetName: 'vpn-gateway-01',
    owner: '网络组',
    ruleAction: '告警',
    lifecycleState: '未处置',
    status: '未处置',
    firstSeen: '2026-03-06',
    exposure: '公网暴露',
    linkedRuleId: 'RULE-1001',
  },
  {
    id: 'hv-4',
    cve: 'CVE-2017-0144',
    title: 'EternalBlue SMB',
    level: 'key-vuln',
    cvss: 8.1,
    hasExp: true,
    component: 'Windows SMBv1',
    businessUnit: '办公跳板域',
    assetIp: '10.30.5.66',
    assetPort: 445,
    assetName: 'jump-win2012-01',
    owner: '桌面运维',
    ruleAction: '暂无规则',
    lifecycleState: '未处置',
    status: '未处置',
    firstSeen: '2026-03-02',
    exposure: '内网',
  },
  {
    id: 'hv-5',
    cve: 'CVE-2022-22965',
    title: 'Spring4Shell',
    level: 'key-vuln',
    cvss: 9.8,
    hasExp: false,
    component: 'Spring Framework 5.3.17',
    businessUnit: 'CRM 业务域',
    assetIp: '10.22.6.44',
    assetPort: 8080,
    assetName: 'crm-spring-02',
    owner: '业务中台',
    ruleAction: '阻断',
    lifecycleState: '暴露面已收敛',
    status: '已修复',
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
    hasExp: true,
    component: 'Apache ActiveMQ 5.15.9',
    businessUnit: '消息中台域',
    assetIp: '10.40.9.12',
    assetPort: 61616,
    assetName: 'mq-activemq-01',
    owner: '中间件组',
    ruleAction: '告警',
    lifecycleState: '修复中',
    status: '修复中',
    firstSeen: '2026-03-01',
    exposure: '内网',
    linkedRuleId: 'RULE-1010',
  },
  {
    id: 'hv-7',
    cve: 'CVE-2025-27891',
    title: '',
    level: 'key-vuln',
    cvss: 8.6,
    hasExp: false,
    component: 'OpenSSH 8.9p1',
    businessUnit: '基础运维域',
    assetIp: '10.18.4.21',
    assetPort: 22,
    assetName: 'ops-bastion-02',
    owner: '运维安全',
    ruleAction: '暂无规则',
    lifecycleState: '未处置',
    status: '未处置',
    firstSeen: '2026-03-07',
    exposure: '内网',
  },
  {
    id: 'hv-8',
    cve: '',
    title: '未知中间件反序列化风险',
    level: 'key-vuln',
    cvss: 9.1,
    hasExp: false,
    component: 'Redis / Lua 模块',
    businessUnit: '缓存中台域',
    assetIp: '10.40.2.88',
    assetPort: 6379,
    assetName: 'cache-redis-04',
    owner: '中间件组',
    ruleAction: '暂无规则',
    lifecycleState: '未处置',
    status: '未处置',
    firstSeen: '2026-03-07',
    exposure: '内网',
    linkedRuleId: 'RULE-1006',
  },
  {
    id: 'hv-9',
    cve: 'CVE-2024-21762',
    title: 'FortiOS 越界写入 RCE',
    level: 'urgent',
    cvss: 9.6,
    hasExp: false,
    component: 'FortiOS 7.2.5',
    businessUnit: '边界接入域',
    assetIp: '198.51.100.18',
    assetPort: 443,
    assetName: 'fw-fortigate-edge-01',
    owner: '网络组',
    ruleAction: '阻断',
    lifecycleState: '暴露面已收敛',
    status: '已修复',
    firstSeen: '2026-02-20',
    exposure: '公网暴露',
    linkedRuleId: 'RULE-1001',
  },
  {
    id: 'hv-10',
    cve: 'CVE-2023-22515',
    title: 'Confluence 权限提升致 RCE',
    level: 'key-vuln',
    cvss: 10,
    hasExp: false,
    component: 'Atlassian Confluence 8.5.1',
    businessUnit: '协作办公域',
    assetIp: '10.33.8.90',
    assetPort: 8090,
    assetName: 'wiki-confluence-01',
    owner: '办公系统组',
    ruleAction: '告警',
    lifecycleState: '暴露面已收敛',
    status: '已修复',
    firstSeen: '2026-02-18',
    exposure: '内网',
    linkedRuleId: 'RULE-1012',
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
    version: '6.2.14',
    portType: '缓存中间件',
    exposure: '内网可达',
    agentInstalled: true,
    linkedVulns: 2,
    businessUnit: '缓存中台域',
    owner: '中间件组',
    reason: '内网全通未配置白名单，易引发未授权与横向利用',
    status: '暴露中',
  },
  {
    id: 'hp-2',
    ip: '10.30.5.66',
    hostname: 'jump-win2012-01',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    version: 'Windows Server 2012',
    portType: '远程管理',
    exposure: '内网可达',
    agentInstalled: false,
    linkedVulns: 1,
    businessUnit: '办公跳板域',
    owner: '桌面运维',
    reason: '远程桌面暴露在跨网段访问区，存在凭证爆破风险',
    status: '暴露中',
  },
  {
    id: 'hp-3',
    ip: '10.20.8.17',
    hostname: 'billing-api-07',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    version: '7.17.21',
    portType: '数据库',
    exposure: '内网可达',
    agentInstalled: true,
    linkedVulns: 3,
    businessUnit: '账务结算域',
    owner: '计费研发',
    reason: 'ES REST 接口未收敛访问源，关联多个高危组件漏洞',
    status: '暴露中',
  },
  {
    id: 'hp-4',
    ip: '203.0.113.10',
    hostname: 'edge-fw-01',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    version: 'SMBv1/v2',
    portType: '文件共享',
    exposure: '公网暴露',
    agentInstalled: false,
    linkedVulns: 4,
    businessUnit: '边界接入域',
    owner: '网络组',
    reason: '高危文件共享端口直接暴露于公网边界',
    status: '暴露中',
  },
  {
    id: 'hp-5',
    ip: '10.16.8.55',
    hostname: 'db-mysql-prod-02',
    port: 3306,
    protocol: 'TCP',
    service: 'MySQL',
    version: '8.0.34',
    portType: '数据库',
    exposure: '内网可达',
    agentInstalled: true,
    linkedVulns: 1,
    businessUnit: '交易核心域',
    owner: 'DBA',
    reason: '已完成核心应用节点白名单微隔离收敛',
    status: '已收敛',
  },
  {
    id: 'hp-6',
    ip: '10.48.12.29',
    hostname: 'k8s-worker-node-29',
    port: 2379,
    protocol: 'TCP',
    service: 'etcd',
    version: '3.5.10',
    portType: '容器编排',
    exposure: '仅本地',
    agentInstalled: true,
    linkedVulns: 0,
    businessUnit: '容器平台域',
    owner: '容器平台',
    reason: '已加入控制平面内部安全基线白名单',
    status: '白名单',
  },
];

export const WEAK_PASSWORDS: WeakPasswordRow[] = [
  {
    id: 'wp-1',
    title: 'Redis 未授权 / 极弱认证口令',
    assetIp: '10.40.2.88',
    hostname: 'cache-redis-04',
    protocol: 'RESP / TCP',
    service: 'Redis',
    account: 'default',
    maskedSecret: 're****23',
    strength: '极弱',
    notified: false,
    lastProbe: '2026-03-07 07:20',
    businessUnit: '缓存中台域',
    owner: '中间件组',
    status: '待整改',
  },
  {
    id: 'wp-2',
    title: 'MySQL Root 弱口令',
    assetIp: '10.16.8.55',
    hostname: 'db-mysql-prod-02',
    protocol: 'MySQL',
    service: 'MySQL',
    account: 'root',
    maskedSecret: 'my****88',
    strength: '弱',
    notified: true,
    lastProbe: '2026-03-06 22:11',
    businessUnit: '交易核心域',
    owner: 'DBA',
    status: '整改中',
  },
  {
    id: 'wp-3',
    title: 'Windows RDP 可猜测密码',
    assetIp: '10.30.5.66',
    hostname: 'jump-win2012-01',
    protocol: 'RDP',
    service: 'RDP',
    account: 'Administrator',
    maskedSecret: 'Ad****20',
    strength: '可猜测',
    notified: false,
    lastProbe: '2026-03-06 18:40',
    businessUnit: '办公跳板域',
    owner: '桌面运维',
    status: '待整改',
  },
  {
    id: 'wp-4',
    title: 'SSH 运维账户弱口令',
    assetIp: '10.22.6.112',
    hostname: 'etl-flink-job-12',
    protocol: 'SSH',
    service: 'SSH',
    account: 'admin',
    maskedSecret: 'ad****26',
    strength: '弱',
    notified: true,
    lastProbe: '2026-03-05 14:02',
    businessUnit: '大数据域',
    owner: '大数据组',
    status: '已整改',
  },
  {
    id: 'wp-5',
    title: 'Tomcat 管理后台默认弱口令',
    assetIp: '172.18.3.90',
    hostname: 'edge-nginx-02',
    protocol: 'HTTP',
    service: 'Tomcat Manager',
    account: 'tomcat',
    maskedSecret: 'to****at',
    strength: '极弱',
    notified: false,
    lastProbe: '2026-03-05 09:33',
    businessUnit: '交易接入域',
    owner: '应用运维一组',
    status: '待整改',
  },
];

export const ATTACK_SURFACE_ROWS: AttackSurfaceRow[] = [
  {
    id: 'as-1',
    ip: '203.0.113.10',
    hostname: 'edge-fw-01',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    agentStatus: '未部署',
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
    hostname: 'web-tomcat-prod-03',
    port: 8080,
    protocol: 'TCP',
    service: 'Tomcat',
    agentStatus: '在线',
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
    hostname: 'vpn-gateway-01',
    port: 443,
    protocol: 'TCP',
    service: 'GlobalProtect',
    agentStatus: '未部署',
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
    hostname: 'cache-redis-04',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    agentStatus: '在线',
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
    hostname: 'billing-api-07',
    port: 9200,
    protocol: 'TCP',
    service: 'Elasticsearch',
    agentStatus: '在线',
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
    hostname: 'jump-win2012-01',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    agentStatus: '未部署',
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
    hostname: 'cdn-edge-bj-07',
    port: 80,
    protocol: 'TCP',
    service: 'HTTP',
    agentStatus: '离线',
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
