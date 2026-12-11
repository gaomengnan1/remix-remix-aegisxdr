import {
  AssetListRecord,
  matchAssetExposures,
  matchPortExposures,
} from './assetListData';
import { ExposureAssetRecord, INITIAL_EXPOSURE_ASSETS } from './exposureAssets';
import { parseCidrOrIp } from './baselineLearning';

export type SubnetNetworkType = '内网' | '公网';

export interface SubnetCatalogItem {
  id: string;
  name: string;
  cidr: string;
  zone: string;
  networkType?: SubnetNetworkType;
  vlan?: string;
  passiveDiscovery?: boolean;
}

export interface PortTemplateOption {
  id: string;
  name: string;
  isRecommended?: boolean;
  totalCount: number;
  tcpCount: number;
  udpCount: number;
  tcpPorts: number[];
  udpPorts: number[];
  tcpSummary: string;
  udpSummary: string;
}

export interface HostDiscoveryOption {
  id: string;
  label: string;
  isDefault?: boolean;
}

export interface ParamTemplateOption {
  id: string;
  name: string;
  isDefault?: boolean;
  description: string;
}

/** 资产扫描：主机发现方式（接口下拉选项） */
export const ASSET_HOST_DISCOVERY_OPTIONS: HostDiscoveryOption[] = [
  { id: 'default', label: '默认', isDefault: true },
  { id: 'icmp_ping', label: 'ICMP Ping' },
  { id: 'arp_probe', label: 'ARP 探测' },
  { id: 'tcp_syn_ping', label: 'TCP SYN Ping' },
  { id: 'tcp_ack_ping', label: 'TCP ACK Ping' },
  { id: 'skip_ping', label: '无 Ping 直接扫描' },
];

function generatePortsRange(start: number, count: number, exclude: Set<number> = new Set()): number[] {
  const out: number[] = [];
  let p = start;
  while (out.length < count && p <= 65535) {
    if (!exclude.has(p)) {
      out.push(p);
    }
    p += 1;
  }
  return out;
}

const CORE_TCP_PORTS = [
  20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 873,
  993, 995, 1080, 1433, 1521, 2049, 2181, 2375, 2379, 3000, 3128, 3306, 3389, 4443, 5000, 5432,
  5601, 5900, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9092, 9200, 9300,
  10000, 11211, 27017, 50070,
];

const CORE_UDP_PORTS = [
  53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 389, 443, 500, 514, 520, 623, 1194, 1434, 1645,
  1701, 1812, 1900, 2049, 4500, 4789, 5060, 5353, 5355, 11211, 47808,
];

const COMMON_1010_TCP = Array.from(
  new Set([...CORE_TCP_PORTS, ...generatePortsRange(1, 960, new Set(CORE_TCP_PORTS))])
)
  .slice(0, 960)
  .sort((a, b) => a - b);

const COMMON_1010_UDP = Array.from(
  new Set([...CORE_UDP_PORTS, ...generatePortsRange(1024, 50, new Set(CORE_UDP_PORTS))])
)
  .slice(0, 50)
  .sort((a, b) => a - b);

const VULN_1002_TCP = Array.from(
  new Set([...CORE_TCP_PORTS, ...generatePortsRange(1, 1002, new Set(CORE_TCP_PORTS))])
)
  .slice(0, 1002)
  .sort((a, b) => a - b);

/** 资产扫描：目标端口模板 */
export const ASSET_PORT_TEMPLATES: PortTemplateOption[] = [
  {
    id: 'common-1010',
    name: '常用端口(推荐)',
    isRecommended: true,
    totalCount: 1010,
    tcpCount: 960,
    udpCount: 50,
    tcpPorts: COMMON_1010_TCP,
    udpPorts: COMMON_1010_UDP,
    tcpSummary: `20, 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017 等共 960 个`,
    udpSummary: `53, 67, 68, 69, 111, 123, 137, 138, 161, 162, 500, 514, 1194, 1434, 1900, 4500, 5060, 5353, 11211 等共 50 个`,
  },
  {
    id: 'core-87',
    name: '核心高危与数据库端口',
    totalCount: 87,
    tcpCount: 57,
    udpCount: 30,
    tcpPorts: CORE_TCP_PORTS,
    udpPorts: CORE_UDP_PORTS,
    tcpSummary: CORE_TCP_PORTS.join(', '),
    udpSummary: CORE_UDP_PORTS.join(', '),
  },
  {
    id: 'web-24',
    name: 'Web 与中间件常用端口',
    totalCount: 24,
    tcpCount: 22,
    udpCount: 2,
    tcpPorts: [80, 81, 443, 3000, 4443, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9080, 9090, 9200, 9443, 10000],
    udpPorts: [80, 443],
    tcpSummary: '80, 81, 443, 3000, 4443, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9080, 9090, 9200, 9443, 10000',
    udpSummary: '80, 443（HTTP/3 QUIC）',
  },
  {
    id: 'full-65535',
    name: '全端口扫描 (1-65535)',
    totalCount: 65535,
    tcpCount: 65535,
    udpCount: 1000,
    tcpPorts: COMMON_1010_TCP,
    udpPorts: COMMON_1010_UDP,
    tcpSummary: '1 - 65535 全量 TCP 端口',
    udpSummary: '常见 1 - 1024 及高危服务 UDP 端口（共 1000 个）',
  },
];

/** 漏洞扫描：扫描引擎（当前仅 LANHU，不可修改） */
export const VULN_SCAN_ENGINE = 'LANHU';

/** 漏洞扫描：参数模版（来自接口） */
export const VULN_PARAM_TEMPLATES: ParamTemplateOption[] = [
  {
    id: 'lanhu-default',
    name: 'LANHU 默认综合漏洞探测模板',
    isDefault: true,
    description: '兼顾精准度与并发速率，覆盖系统服务、中间件及常见 Web 漏洞插件',
  },
  {
    id: 'lanhu-web-middleware',
    name: 'Web 与中间件专项探测模板',
    description: '重点探测 HTTP/HTTPS 服务、API、反序列化及组件历史高危漏洞',
  },
  {
    id: 'lanhu-fast-baseline',
    name: '高并发快速基线扫描模板',
    description: '高并发低超时配置，适合大规模内网网段例行快速排查',
  },
  {
    id: 'lanhu-low-intrusive',
    name: '核心业务低侵入安全模板',
    description: '禁用高负载与破坏性 Payload，适用于核心生产业务时段',
  },
];

/** 漏洞扫描：主机探测方式（可多选，不选也能提交） */
export const VULN_HOST_PROBE_METHODS = [
  'ARP',
  'ICMP PING',
  'TCP PING',
  'TCP-SYN PING',
  'TCP-ACK PING',
  'UDP PING',
] as const;

/** 漏洞扫描：端口扫描方式（单选，可不选） */
export const VULN_PORT_SCAN_METHODS = [
  'TCP SYN',
  'TCP Connect',
  'TCP ACK',
  'TCP Null',
  'TCP Xmas',
  'TCP Window',
  'TCP Fin',
] as const;

/** 漏洞扫描：目标端口模板（只读展示 TCP 端口） */
export const VULN_PORT_TEMPLATES: PortTemplateOption[] = [
  {
    id: 'vuln-recommended-1002',
    name: '推荐高危服务端口(推荐)',
    isRecommended: true,
    totalCount: 1002,
    tcpCount: 1002,
    udpCount: 0,
    tcpPorts: VULN_1002_TCP,
    udpPorts: [],
    tcpSummary: `21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 873, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 7001, 8080, 8443, 9200, 27017 等共 1002 个 TCP 端口`,
    udpSummary: '',
  },
  {
    id: 'vuln-top-100',
    name: 'Top 100 高危暴露端口',
    totalCount: 100,
    tcpCount: 100,
    udpCount: 0,
    tcpPorts: VULN_1002_TCP.slice(0, 100),
    udpPorts: [],
    tcpSummary: VULN_1002_TCP.slice(0, 100).join(', '),
    udpSummary: '',
  },
  {
    id: 'vuln-all-tcp',
    name: '全 TCP 端口 (1-65535)',
    totalCount: 65535,
    tcpCount: 65535,
    udpCount: 0,
    tcpPorts: VULN_1002_TCP,
    udpPorts: [],
    tcpSummary: '1 - 65535 全量 TCP 端口',
    udpSummary: '',
  },
];

const CRITICAL_HIGH_RISK_PORTS = [
  22, 80, 443, 445, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 7001, 8080, 8443, 9200, 27017,
];

const WEAKPASS_AUTH_PORTS = [
  21, 22, 23, 25, 110, 143, 389, 445, 465, 587, 636, 873, 993, 995, 1080, 1433, 1521, 2049, 2181,
  2375, 3306, 3389, 5432, 5900, 6379, 7001, 8080, 8443, 9000, 9200, 11211, 27017,
];

/** 关键漏洞扫描：目标端口模板 */
export const CRITICAL_VULN_PORT_TEMPLATES: PortTemplateOption[] = [
  {
    id: 'critical-high-16',
    name: '关键漏洞常用高危端口(推荐)',
    isRecommended: true,
    totalCount: CRITICAL_HIGH_RISK_PORTS.length,
    tcpCount: CRITICAL_HIGH_RISK_PORTS.length,
    udpCount: 0,
    tcpPorts: CRITICAL_HIGH_RISK_PORTS,
    udpPorts: [],
    tcpSummary: CRITICAL_HIGH_RISK_PORTS.join(', '),
    udpSummary: '',
  },
  {
    id: 'critical-common-1002',
    name: '常用端口',
    totalCount: 1002,
    tcpCount: 1002,
    udpCount: 0,
    tcpPorts: VULN_1002_TCP,
    udpPorts: [],
    tcpSummary: `21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 873, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 7001, 8080, 8443, 9200, 27017 等共 1002 个端口`,
    udpSummary: '',
  },
];

/** 弱口令扫描：目标端口模板 */
export const WEAKPASS_PORT_TEMPLATES: PortTemplateOption[] = [
  {
    id: 'weakpass-auth-32',
    name: '弱口令认证服务端口(推荐)',
    isRecommended: true,
    totalCount: WEAKPASS_AUTH_PORTS.length,
    tcpCount: WEAKPASS_AUTH_PORTS.length,
    udpCount: 0,
    tcpPorts: WEAKPASS_AUTH_PORTS,
    udpPorts: [],
    tcpSummary: WEAKPASS_AUTH_PORTS.join(', '),
    udpSummary: '',
  },
  {
    id: 'weakpass-common-1002',
    name: '常用端口',
    totalCount: 1002,
    tcpCount: 1002,
    udpCount: 0,
    tcpPorts: VULN_1002_TCP,
    udpPorts: [],
    tcpSummary: `21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 873, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 7001, 8080, 8443, 9200, 27017 等共 1002 个端口`,
    udpSummary: '',
  },
];

/** 弱口令扫描：内置字典预览（编辑入口提示） */
export const WEAKPASS_BUILTIN_DICTIONARY = {
  label: '内置字典',
  editHint: '弱口令字典请在「设置 → Hawk 管理」中编辑，保存后需重启引擎生效',
  usernames: [
    'user',
    'root',
    'ceshi',
    'super1',
    'ceshi123',
    'admin123',
    'sysadmin',
    'test',
    'admin',
    'xadmin',
  ],
  passwords: [
    '123456',
    'password',
    '12345678',
    '1234',
    'admin@123',
    '12345',
    'dragon',
    'admin888',
    'root@123',
    'P@ssw0rd',
    'qwerty',
    'Aa123456',
  ],
};

/** 漏洞扫描按资产筛选：固定 4 个级别 */
export const VULN_ASSET_LEVEL_OPTIONS = ['一级', '二级', '三级', '重点'] as const;
export type VulnAssetLevel = (typeof VULN_ASSET_LEVEL_OPTIONS)[number];

export interface EnrichedVulnAsset {
  asset: AssetListRecord;
  level: VulnAssetLevel;
  department: string;
  owner: string;
  tags: string[];
}

const DEPARTMENT_BY_CATEGORY: Record<AssetListRecord['category'], string> = {
  主机: '基础架构部',
  容器: '云原生平台部',
  数据库: '数据平台部',
  网关: '网络与边界安全部',
  中间件: '中间件运维部',
};

export function enrichAssetForVulnFilter(
  asset: AssetListRecord,
  exposureAssets: readonly ExposureAssetRecord[] = INITIAL_EXPOSURE_ASSETS
): EnrichedVulnAsset {
  const matchedExposures = matchAssetExposures(asset, exposureAssets);
  const hasExposedPort = asset.ports.some(
    (p) => matchPortExposures(p.port, matchedExposures).length > 0
  );
  const level: VulnAssetLevel =
    asset.criticality === '核心'
      ? hasExposedPort
        ? '重点'
        : '一级'
      : asset.criticality === '重要'
        ? '二级'
        : '三级';

  const department = DEPARTMENT_BY_CATEGORY[asset.category] ?? '安全运营部';
  const tags: string[] = [asset.category];
  if (hasExposedPort) {
    tags.push('已暴露');
  } else {
    tags.push('未暴露');
  }
  if (asset.os.toLowerCase().includes('windows')) {
    tags.push('Windows');
  } else {
    tags.push('Linux');
  }
  if (asset.agentStatus === '未部署') {
    tags.push('未装Agent');
  }

  return {
    asset,
    level,
    department,
    owner: asset.owner,
    tags,
  };
}

export function isValidSubnetCidr(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed.includes('/')) return false;
  const parsed = parseCidrOrIp(trimmed);
  return Boolean(parsed && parsed.prefix >= 8 && parsed.prefix <= 32);
}

/** 校验自定义漏洞扫描目标行：支持 单个 IP / IP 范围 (10.10.10.10-10.10.10.20) / 子网 (10.10.10.0/24) */
export function isValidVulnCustomTargetLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (trimmed.includes('/')) {
    const parsed = parseCidrOrIp(trimmed);
    return Boolean(parsed && parsed.prefix >= 8 && parsed.prefix <= 32);
  }
  if (trimmed.includes('-')) {
    const parts = trimmed.split('-').map((p) => p.trim());
    if (parts.length !== 2) return false;
    const start = parseCidrOrIp(parts[0]);
    const end = parseCidrOrIp(parts[1]);
    if (!start || !end || start.prefix !== 32 || end.prefix !== 32) return false;
    return start.ipInt <= end.ipInt;
  }
  const single = parseCidrOrIp(trimmed);
  return Boolean(single && single.prefix === 32);
}

export function parseVulnCustomTargets(raw: string): { valid: string[]; invalid: string[] } {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const line of lines) {
    if (isValidVulnCustomTargetLine(line)) {
      if (!valid.includes(line)) valid.push(line);
    } else {
      invalid.push(line);
    }
  }
  return { valid, invalid };
}
