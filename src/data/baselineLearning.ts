export type LearningPhase = 'not_started' | 'learning' | 'ended';

export const RFC1918_CIDRS = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
] as const;

/** 公网访问源允许存储的最大数量 X */
export const MAX_PUBLIC_ACCESS_SOURCES = 20;

export interface PublicAccessSource {
  id: string;
  /** 支持单个 IPv4（按 /32 匹配）或 CIDR（如 203.0.113.0/24） */
  value: string;
  label: string;
  updatedAt: string;
}

export interface BaselineAccessRelation {
  id: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  appProtocol?: string;
  confirmStatus: 'confirmed' | 'unconfirmed';
  scopeHint: string;
  firstSeenAt: string;
  lastSeenAt: string;
  hitCount: number;
  createdPhase: LearningPhase;
}

export interface LearningScopeEvent {
  id: string;
  timestamp: string;
  type:
    | 'phase_change'
    | 'asset_added'
    | 'public_source_changed'
    | 'flow_learned'
    | 'flow_anomaly'
    | 'flow_ignored';
  summary: string;
  detail: string;
}

export function formatBaselineTime(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

export function ipv4ToInt(ip: string): number | null {
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    result = (result << 8) | num;
  }
  return result >>> 0;
}

export function isValidIpv4(ip: string): boolean {
  return ipv4ToInt(ip) !== null;
}

export function parseCidrOrIp(input: string): { ipInt: number; prefix: number; normalized: string } | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (trimmed.includes('/')) {
    const [ipPart, prefixPart, ...rest] = trimmed.split('/');
    if (rest.length > 0) return null;
    const ipInt = ipv4ToInt(ipPart);
    if (ipInt === null) return null;
    if (!/^\d{1,2}$/.test(prefixPart)) return null;
    const prefix = Number(prefixPart);
    if (prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const networkInt = (ipInt & mask) >>> 0;
    const a = (networkInt >>> 24) & 255;
    const b = (networkInt >>> 16) & 255;
    const c = (networkInt >>> 8) & 255;
    const d = networkInt & 255;
    return {
      ipInt: networkInt,
      prefix,
      normalized: `${a}.${b}.${c}.${d}/${prefix}`,
    };
  }
  const ipInt = ipv4ToInt(trimmed);
  if (ipInt === null) return null;
  return {
    ipInt,
    prefix: 32,
    normalized: trimmed,
  };
}

export function isIpInRule(ip: string, rule: string): boolean {
  const target = ipv4ToInt(ip);
  const parsed = parseCidrOrIp(rule);
  if (target === null || !parsed) return false;
  if (parsed.prefix === 0) return true;
  const mask = (0xffffffff << (32 - parsed.prefix)) >>> 0;
  return ((target & mask) >>> 0) === ((parsed.ipInt & mask) >>> 0);
}

export function inferSubnet24FromIp(ip: string): string {
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return '';
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

export function isRfc1918Ip(ip: string): boolean {
  return RFC1918_CIDRS.some((cidr) => isIpInRule(ip, cidr));
}

export interface ScopeMatchResult {
  matched: boolean;
  sourceType?: 'RFC1918' | '资产子网' | '公网访问源';
  matchedRule?: string;
}

export function matchIpInLearningScope(
  ip: string,
  assetSubnets: string[],
  publicAccessSources: PublicAccessSource[]
): ScopeMatchResult {
  for (const cidr of RFC1918_CIDRS) {
    if (isIpInRule(ip, cidr)) {
      return { matched: true, sourceType: 'RFC1918', matchedRule: cidr };
    }
  }
  for (const subnet of assetSubnets) {
    if (isIpInRule(ip, subnet)) {
      return { matched: true, sourceType: '资产子网', matchedRule: subnet };
    }
  }
  for (const src of publicAccessSources) {
    if (isIpInRule(ip, src.value)) {
      return { matched: true, sourceType: '公网访问源', matchedRule: src.value };
    }
  }
  return { matched: false };
}

export const INITIAL_PUBLIC_ACCESS_SOURCES: PublicAccessSource[] = [
  {
    id: 'pub-src-1',
    value: '203.0.113.0/24',
    label: 'DMZ 公网边缘加速段',
    updatedAt: '2026-12-08 09:00:00',
  },
  {
    id: 'pub-src-2',
    value: '47.104.88.192',
    label: '北京运维跳板出口 IP',
    updatedAt: '2026-12-08 09:00:00',
  },
  {
    id: 'pub-src-3',
    value: '198.51.100.24',
    label: '第三方支付回调白名单源',
    updatedAt: '2026-12-08 09:00:00',
  },
];

export const INITIAL_BASELINE_RELATIONS: BaselineAccessRelation[] = [
  {
    id: 'br-001',
    srcIp: '10.24.18.14',
    dstIp: '10.24.50.8',
    dstPort: 3306,
    protocol: 'TCP',
    appProtocol: 'MySQL',
    confirmStatus: 'confirmed',
    scopeHint: 'RFC1918 → RFC1918',
    firstSeenAt: '2026-12-08 09:12:04',
    lastSeenAt: '2026-12-08 13:15:22',
    hitCount: 148,
    createdPhase: 'learning',
  },
  {
    id: 'br-002',
    srcIp: '10.24.31.109',
    dstIp: '10.24.66.21',
    dstPort: 6379,
    protocol: 'TCP',
    appProtocol: 'Redis',
    confirmStatus: 'confirmed',
    scopeHint: 'RFC1918 → RFC1918',
    firstSeenAt: '2026-12-08 09:18:30',
    lastSeenAt: '2026-12-08 13:18:04',
    hitCount: 92,
    createdPhase: 'learning',
  },
  {
    id: 'br-003',
    srcIp: '47.104.88.192',
    dstIp: '10.24.18.14',
    dstPort: 22,
    protocol: 'TCP',
    appProtocol: 'SSH',
    confirmStatus: 'confirmed',
    scopeHint: '公网访问源 → RFC1918',
    firstSeenAt: '2026-12-08 10:05:11',
    lastSeenAt: '2026-12-08 13:02:45',
    hitCount: 19,
    createdPhase: 'learning',
  },
  {
    id: 'br-004',
    srcIp: '198.51.100.24',
    dstIp: '203.0.113.18',
    dstPort: 443,
    protocol: 'TCP',
    appProtocol: 'HTTPS',
    confirmStatus: 'confirmed',
    scopeHint: '公网访问源 → 资产子网',
    firstSeenAt: '2026-12-08 10:22:40',
    lastSeenAt: '2026-12-08 13:11:09',
    hitCount: 64,
    createdPhase: 'learning',
  },
  {
    id: 'br-005',
    srcIp: '172.16.40.84',
    dstIp: '10.24.24.211',
    dstPort: 8080,
    protocol: 'TCP',
    appProtocol: 'HTTP',
    confirmStatus: 'confirmed',
    scopeHint: 'RFC1918 → RFC1918',
    firstSeenAt: '2026-12-08 11:04:18',
    lastSeenAt: '2026-12-08 12:49:10',
    hitCount: 31,
    createdPhase: 'learning',
  },
];

export const INITIAL_LEARNING_EVENTS: LearningScopeEvent[] = [
  {
    id: 'evt-init-1',
    timestamp: '2026-12-08 09:00:00',
    type: 'phase_change',
    summary: '已手动开启基线学习期（不设到期日）',
    detail: '学习范围自动覆盖默认私网（RFC1918）、资产子网与公网访问源（最多 20 个），需手动点击「结束学习」才会结束。',
  },
];
