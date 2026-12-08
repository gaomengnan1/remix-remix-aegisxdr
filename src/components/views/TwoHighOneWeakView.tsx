import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { motion, useReducedMotion } from 'motion/react';
import {
  ArrowDown,
  ArrowRight,
  Award,
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  Flame,
  Globe,
  History,
  KeyRound,
  ListFilter,
  Minimize2,
  Network,
  PanelLeftOpen,
  Radar,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Undo2,
  Wrench,
  X,
} from 'lucide-react';
import { VULN_LEVEL_META, VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import {
  AttackPath3DTopology,
  SubnetId,
  SubnetSummary,
  VerticalAttackPathTopology,
} from './AttackPath3DTopology';
import {
  ConvergenceMethod,
  ConvergenceOutcomeStats,
  MicroSegmentationDrawer,
  MicroSegTargetAsset,
  Neo4jInboundPeer,
} from './MicroSegmentationDrawer';
import { microSegPolicyKey, normalizePolicySource } from './microSegPolicies';
import type { MicroSegDispatch, MicroSegPolicy, MicroSegPolicyInput } from './microSegPolicies';

type PortType = '缓存中间件' | '数据库' | '远程管理' | '容器编排' | 'Web服务';

function FullscreenFocusIcon({ className = 'w-3.5 h-3.5' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M2.5 5.75V3.5a1 1 0 0 1 1-1H5.75" />
      <path d="M10.25 2.5h2.25a1 1 0 0 1 1 1v2.25" />
      <path d="M13.5 10.25v2.25a1 1 0 0 1-1 1h-2.25" />
      <path d="M5.75 13.5H3.5a1 1 0 0 1-1-1v-2.25" />
      <rect x="5.5" y="5.5" width="5" height="5" rx="1" strokeWidth="1.25" />
    </svg>
  );
}
type RuleMode = 'alert' | 'block';
type VulnRuleType = '暂无规则' | '告警' | '阻断';
type VulnLifecycleState =
  | '未处置'
  | '已下发规则'
  | '工单处置中'
  | '暴露面已收敛'
  | '已忽略'
  | '已修复';

function getVulnRuleType(vuln: IpVulnRisk): VulnRuleType {
  if (vuln.ruleType) return vuln.ruleType;
  if (vuln.ruleAction === 'block') return '阻断';
  if (vuln.ruleAction === 'alert') return '告警';
  return '暂无规则';
}

interface IpPortRisk {
  id: string;
  port: number;
  service?: string;
  protocol: string;
  version?: string;
  portType: PortType;
  exposureLabel: '公网直连' | '公网映射' | '边缘暴露';
  publicEndpoints?: readonly string[];
  reason: string;
  remediation: string;
  linkedVulnIds: string[];
  inboundTrafficPeers: Neo4jInboundPeer[];
  convergenceMethod?: ConvergenceMethod;
  whitelistCidrs?: string[];
  status: 'exposed' | 'converged';
}

function getPortDisplayMeta(port: IpPortRisk, asset: IpRiskAsset) {
  const compTokens = asset.component.split(' ');
  const fallbackVer =
    compTokens.length > 1 && /\d/.test(compTokens[compTokens.length - 1])
      ? compTokens[compTokens.length - 1]
      : '—';
  const fallbackService =
    compTokens.length > 1 && /\d/.test(compTokens[compTokens.length - 1])
      ? compTokens.slice(0, -1).join(' ')
      : asset.component;

  return {
    service: port.service || fallbackService || port.portType,
    protocol: port.protocol,
    version: port.version || fallbackVer,
  };
}

const PORT_EXPOSURE_POPOVER_WIDTH = 456;

function getPortExposurePopoverPosition(bounds: DOMRect) {
  const margin = 12;
  const gap = 8;
  const width = Math.min(PORT_EXPOSURE_POPOVER_WIDTH, window.innerWidth - margin * 2);
  const spaceBelow = window.innerHeight - bounds.bottom - gap - margin;
  const spaceAbove = bounds.top - gap - margin;
  const above = spaceBelow < 320 && spaceAbove > spaceBelow;

  return {
    left: Math.max(margin, Math.min(bounds.right - width, window.innerWidth - width - margin)),
    top: above ? bounds.top - gap : bounds.bottom + gap,
    above,
    maxHeight: Math.max(0, above ? spaceAbove : spaceBelow),
  };
}

function PortExposureDiagram({
  endpoints,
  destination,
}: {
  endpoints: readonly string[];
  destination: string;
}) {
  const [query, setQuery] = useState('');
  const keyword = query.trim().toLowerCase();
  const visibleEndpoints = keyword
    ? endpoints.filter((endpoint) => endpoint.toLowerCase().includes(keyword))
    : endpoints;

  return (
    <div
      role="group"
      aria-label={`公网入口指向内网端点 ${destination}`}
      className="@container flex min-h-0 flex-col gap-2.5"
    >
      {endpoints.length > 8 && (
        <AegisInput
          aria-label="筛选公网入口"
          placeholder="搜索 IP 或端口"
          prefixIcon={<Search className="h-3.5 w-3.5" aria-hidden="true" />}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onClear={() => setQuery('')}
          containerClassName="shrink-0"
        />
      )}

      <div className="grid min-h-0 gap-1.5 @min-[350px]:grid-cols-[minmax(0,1.35fr)_1.75rem_minmax(0,1fr)] @min-[350px]:items-center @min-[350px]:gap-0">
        <div className="min-w-0 overflow-hidden rounded-lg border border-slate-200 dark:border-white/10">
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-2.5 py-2 text-xs dark:border-white/10 dark:bg-white/[0.04]">
            <span className="flex min-w-0 items-center gap-1.5 font-medium text-slate-800 dark:text-slate-100">
              <Globe className="h-3.5 w-3.5 shrink-0 text-violet-600 dark:text-violet-300" aria-hidden="true" />
              公网入口
            </span>
            <span aria-live="polite" className="shrink-0 tabular-nums text-slate-500 dark:text-slate-400">
              {keyword ? `${visibleEndpoints.length} / ${endpoints.length}` : `${endpoints.length} 个`}
            </span>
          </div>
          {visibleEndpoints.length > 0 ? (
            <ul
              role="list"
              aria-label="公网地址"
              tabIndex={visibleEndpoints.length > 4 ? 0 : undefined}
              className="max-h-[min(12rem,28dvh)] divide-y divide-slate-100 overflow-y-auto overscroll-contain workspace-scroll focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-violet-500 dark:divide-white/[0.06]"
            >
              {visibleEndpoints.map((endpoint) => (
                <li key={endpoint} className="wrap-anywhere px-2.5 py-2 font-mono text-xs font-medium tabular-nums text-slate-900 dark:text-slate-100">
                  {endpoint}
                </li>
              ))}
            </ul>
          ) : (
            <p className="px-2.5 py-3 text-xs text-slate-600 dark:text-slate-400">没有匹配的公网入口</p>
          )}
        </div>

        <span aria-hidden="true" className="flex justify-center text-slate-500 dark:text-slate-400">
          <ArrowDown className="h-4 w-4 @min-[350px]:hidden" />
          <ArrowRight className="hidden h-4 w-4 @min-[350px]:block" />
        </span>

        <div className="min-w-0 rounded-lg border border-teal-200/80 bg-teal-50 px-2.5 py-2.5 dark:border-teal-400/25 dark:bg-teal-500/10">
          <p className="flex items-center gap-1.5 text-xs font-medium text-teal-800 dark:text-teal-200">
            <Server className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            内网端点
          </p>
          <p className="mt-1 wrap-anywhere font-mono text-xs font-semibold tabular-nums text-teal-950 dark:text-teal-100">
            {destination}
          </p>
        </div>
      </div>
    </div>
  );
}

function getPortVulnStatusMeta(status: IpVulnRisk['status']) {
  switch (status) {
    case 'converged':
      return {
        label: '已收敛',
        className: 'bg-violet-500/10 text-violet-700 dark:text-violet-300',
      };
    case 'ignored':
      return {
        label: '忽略',
        className: 'bg-slate-100 dark:bg-white/[0.08] text-slate-500 dark:text-slate-400',
      };
    case 'resolved':
      return {
        label: '已修复',
        className: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
      };
    default:
      return {
        label: '未修复',
        className: 'bg-rose-500/10 text-rose-700 dark:text-rose-300',
      };
  }
}

interface IpVulnRisk {
  id: string;
  cve: string;
  title: string;
  severity: VulnLevel;
  cvss: number;
  hasExp: boolean;
  component: string;
  linkedPort?: number;
  description: string;
  remediation: string;
  ruleAction?: RuleMode;
  ruleType?: VulnRuleType;
  ticketCreated?: boolean;
  lifecycleState: VulnLifecycleState;
  lastVerifyResult?: 'still-exists' | 'fixed';
  lastVerifyAt?: string;
  status: 'open' | 'mitigated' | 'converged' | 'resolved' | 'ignored';
}

interface IpWeakPwdRisk {
  id: string;
  title: string;
  protocol: string;
  account: string;
  maskedSecret: string;
  rawSecret: string;
  description: string;
  remediation: string;
  notified: boolean;
  status: 'open' | 'resolved';
}

interface GovernanceAuditLog {
  id: string;
  time: string;
  operator: string;
  action: string;
}

interface IpRiskAsset {
  id: string;
  ip: string;
  subnet: SubnetId;
  hostname: string;
  businessUnit: string;
  component: string;
  protocol: string;
  owner: string;
  discoveredAt: string;
  agentInstalled: boolean;
  agentVersion?: string;
  ports: IpPortRisk[];
  vulns: IpVulnRisk[];
  weakPasswords: IpWeakPwdRisk[];
  logs: GovernanceAuditLog[];
}

function getAssetExternalEndpoint(asset: IpRiskAsset) {
  return asset.ports.find((port) => port.publicEndpoints?.length)?.publicEndpoints?.[0] ?? '未记录';
}

const SUBNET_LABELS: Record<SubnetId, string> = {
  '10.24.0.0/16': '生产业务网段',
  '172.16.0.0/16': '核心网关与日志域',
  '192.168.40.0/24': '办公业务网段',
};

const SUBNET_ORDER: SubnetId[] = ['10.24.0.0/16', '172.16.0.0/16', '192.168.40.0/24'];

function buildPeersForPort(seed: number, businessUnit: string): Neo4jInboundPeer[] {
  const third = 10 + (seed % 30);
  const basePeers: Neo4jInboundPeer[] = [
    {
      id: `peer-${seed}-1`,
      sourceIp: `10.24.${third}.15`,
      sourceLabel: `${businessUnit}主业务网关节点`,
      hits24h: 18420 + (seed % 7) * 1240,
      stability: 'high',
      lastSeen: '2 分钟前',
      recommendedAllow: true,
    },
    {
      id: `peer-${seed}-2`,
      sourceIp: `10.24.${third + 2}.18`,
      sourceLabel: '可信应用容器 Pod-01',
      hits24h: 6320 + (seed % 5) * 410,
      stability: 'high',
      lastSeen: '5 分钟前',
      recommendedAllow: true,
    },
    {
      id: `peer-${seed}-3`,
      sourceIp: `172.16.4.22`,
      sourceLabel: 'Prometheus / 运维巡检采集节点',
      hits24h: 890 + (seed % 4) * 90,
      stability: 'medium',
      lastSeen: '18 分钟前',
      recommendedAllow: seed % 2 === 0,
    },
    {
      id: `peer-${seed}-4`,
      sourceIp: `45.155.205.${40 + (seed % 160)}`,
      sourceLabel: '公网未授权扫描探测源',
      hits24h: 342 + (seed % 9) * 27,
      stability: 'anomalous',
      lastSeen: '1 分钟前',
      recommendedAllow: false,
    },
  ];

  // 高并发/核心入口端口模拟多源 IP 访问关系，验证大量独立 IP 展示与快速筛选交互
  if (seed === 11 || seed % 10 === 1) {
    const extraPeers: Neo4jInboundPeer[] = [
      {
        id: `peer-${seed}-5`,
        sourceIp: `10.24.${third}.16`,
        sourceLabel: `${businessUnit}备业务网关节点`,
        hits24h: 15980 + (seed % 5) * 610,
        stability: 'high',
        lastSeen: '1 分钟前',
        recommendedAllow: true,
      },
      {
        id: `peer-${seed}-6`,
        sourceIp: `10.24.${third + 2}.24`,
        sourceLabel: '可信应用容器 Pod-02',
        hits24h: 5840 + (seed % 6) * 290,
        stability: 'high',
        lastSeen: '3 分钟前',
        recommendedAllow: true,
      },
      {
        id: `peer-${seed}-7`,
        sourceIp: `10.24.${third + 3}.31`,
        sourceLabel: '结算网关微服务节点-04',
        hits24h: 4920 + (seed % 4) * 320,
        stability: 'high',
        lastSeen: '4 分钟前',
        recommendedAllow: true,
      },
      {
        id: `peer-${seed}-8`,
        sourceIp: `172.16.4.29`,
        sourceLabel: 'Zabbix 监控轮询探针',
        hits24h: 760 + (seed % 5) * 45,
        stability: 'medium',
        lastSeen: '12 分钟前',
        recommendedAllow: false,
      },
      {
        id: `peer-${seed}-9`,
        sourceIp: `172.16.8.105`,
        sourceLabel: '离线对账批处理调度机',
        hits24h: 520 + (seed % 3) * 80,
        stability: 'medium',
        lastSeen: '35 分钟前',
        recommendedAllow: false,
      },
      {
        id: `peer-${seed}-10`,
        sourceIp: `192.168.40.76`,
        sourceLabel: '研发测试临时调试终端',
        hits24h: 185 + (seed % 7) * 18,
        stability: 'medium',
        lastSeen: '1 小时前',
        recommendedAllow: false,
      },
      {
        id: `peer-${seed}-11`,
        sourceIp: `185.220.101.${30 + (seed % 80)}`,
        sourceLabel: 'Tor 出口高危探测源',
        hits24h: 268 + (seed % 8) * 19,
        stability: 'anomalous',
        lastSeen: '4 分钟前',
        recommendedAllow: false,
      },
      {
        id: `peer-${seed}-12`,
        sourceIp: `91.240.118.${110 + (seed % 70)}`,
        sourceLabel: '外部口令爆破尝试源',
        hits24h: 146 + (seed % 6) * 21,
        stability: 'anomalous',
        lastSeen: '9 分钟前',
        recommendedAllow: false,
      },
    ];
    return [...basePeers, ...extraPeers];
  }

  return basePeers;
}

const INITIAL_IP_ASSETS: IpRiskAsset[] = [
  {
    id: 'IP-01',
    ip: '10.24.92.11',
    subnet: '10.24.0.0/16',
    hostname: 'redis-cache-prod-03',
    businessUnit: '核心交易缓存集群',
    component: 'Redis 6.2.6',
    protocol: 'TCP / RESP',
    owner: '陈思琪',
    discoveredAt: '今天 10:24',
    agentInstalled: true,
    agentVersion: 'AegisAgent v3.4.2',
    ports: [
      {
        id: 'p-101',
        port: 6379,
        service: 'Redis',
        protocol: 'TCP / RESP',
        version: '6.2.6',
        portType: '缓存中间件',
        exposureLabel: '公网映射',
        publicEndpoints: ['203.0.113.18:6379', '198.51.100.118:6380'],
        reason: '高危缓存端口通过 NAT 规则映射至公网且未配置来源 IP 白名单',
        remediation: '基于 Neo4j 流量基线生成白名单并通过微隔离收敛 6379 暴露面',
        linkedVulnIds: ['v-101', 'v-102', 'v-103', 'v-104', 'v-105', 'v-106'],
        inboundTrafficPeers: buildPeersForPort(11, '核心交易缓存集群'),
        status: 'exposed',
      },
      {
        id: 'p-102',
        port: 26379,
        service: 'Redis Sentinel',
        protocol: 'TCP / Sentinel',
        version: '6.2.6',
        portType: '缓存中间件',
        exposureLabel: '公网映射',
        reason: 'Redis Sentinel 哨兵控制端口暴露公网，可被直接查询主从拓扑与配置篡改',
        remediation: '通过微隔离仅放行集群内部哨兵节点互信，拒绝其余来源访问',
        linkedVulnIds: ['v-105', 'v-107'],
        inboundTrafficPeers: buildPeersForPort(12, '哨兵集群'),
        status: 'exposed',
      },
      {
        id: 'p-103',
        port: 16379,
        service: 'Redis Cluster',
        protocol: 'TCP / ClusterBus',
        version: '6.2.6',
        portType: '缓存中间件',
        exposureLabel: '边缘暴露',
        reason: 'Redis 集群总线端口开放至边界区，外部探测流量可直接发起 Gossip 探测',
        remediation: '收敛 16379 仅放通交易缓存集群节点互信白名单',
        linkedVulnIds: ['v-108'],
        inboundTrafficPeers: buildPeersForPort(13, '集群总线'),
        status: 'exposed',
      },
      {
        id: 'p-104',
        port: 9121,
        service: 'Redis Exporter',
        protocol: 'HTTP / Exporter',
        version: 'v1.54.0',
        portType: 'Web服务',
        exposureLabel: '边缘暴露',
        reason: 'Prometheus Redis Exporter 未启用 BasicAuth，边界区可直接抓取实例指标',
        remediation: '启用微隔离策略仅放通监控采集节点访问 :9121',
        linkedVulnIds: ['v-107', 'v-108'],
        inboundTrafficPeers: buildPeersForPort(14, '监控采集'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-101',
        cve: 'CVE-2022-0543',
        title: 'Redis Lua 沙箱逃逸远程代码执行',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: 'Lua 引擎暴露 package 全局库，攻击者可通过 EVAL 脚本执行宿主机任意命令。',
        remediation: '优先下发检测/阻断规则并升级至 Redis >= 7.0.15，同时收敛 6379 暴露面',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-102',
        cve: 'CVE-2024-31449',
        title: 'Redis Lua bitop 库栈缓冲区溢出远程代码执行',
        severity: 'key-vuln',
        cvss: 9.4,
        hasExp: true,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '特制 Lua 脚本调用 bit 库参数可导致栈溢出并触发任意指令执行。',
        remediation: '下发 Lua 命令入向阻断策略并排期升级至 Redis 7.2.6+',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-103',
        cve: 'CVE-2023-28856',
        title: 'Redis HINCRBYFLOAT 命令内存越界写入',
        severity: 'key-vuln',
        cvss: 9.1,
        hasExp: false,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '执行特制 HINCRBYFLOAT 参数可触发堆内存越界写入与权限提升风险。',
        remediation: '升级 Redis 至 >= 6.2.12 并禁用公网映射入口',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-104',
        cve: 'CVE-2022-24834',
        title: 'Redis Lua cjson 库整数溢出导致堆越界写入',
        severity: 'urgent',
        cvss: 8.8,
        hasExp: true,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '构造畸形 JSON 字符串调用 cjson.encode 可造成进程崩溃或 RCE。',
        remediation: '使用 ACL 禁用非必要 EVAL/EVALSHA 命令权限并收敛端口',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-105',
        cve: 'CVE-2023-41056',
        title: 'Redis 内存缓冲边界检查绕过信息泄露',
        severity: 'high',
        cvss: 7.7,
        hasExp: false,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '特定协议解析分支未校验跨页长度边界，可能导致敏感缓存数据越界回显。',
        remediation: '配置业务窗口平滑升级并收敛外部访问白名单',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-106',
        cve: 'CVE-2023-41053',
        title: 'Redis 整数溢出导致的缓冲区越界读取',
        severity: 'medium',
        cvss: 6.4,
        hasExp: false,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '处理超长协议字符串长度字段时存在整数计算溢出，可读取服务端内存。',
        remediation: '启用 ACL 最小权限控制并规划业务窗口升级版本',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-107',
        cve: 'CVE-2023-36824',
        title: 'Redis Sentinel 配置查询未授权拓扑信息泄露',
        severity: 'medium',
        cvss: 5.3,
        hasExp: false,
        component: 'Redis Sentinel',
        linkedPort: 26379,
        description: '未鉴权查询哨兵接口可返回后端主从节点内网 IP 与端口拓扑。',
        remediation: '收敛 26379 / 9121 暴露面至运维白名单',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-108',
        cve: 'CVE-2022-35951',
        title: 'Redis 指标接口响应头信息暴露服务端版本',
        severity: 'low',
        cvss: 3.7,
        hasExp: false,
        component: 'Redis Exporter',
        linkedPort: 9121,
        description: 'HTTP 采集端点明文暴露运行版本与构建环境指纹。',
        remediation: '通过微隔离限制仅监控采集网段可达',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [
      {
        id: 'w-101',
        title: 'Redis 主实例未启用 AUTH 强认证（空口令访问）',
        protocol: 'TCP / RESP',
        account: 'default',
        maskedSecret: '<空密码>',
        rawSecret: '<空密码（无需认证）>',
        description: '未配置 requirepass 与 ACL 强口令校验，边界流量已捕获匿名 INFO 探测。',
        remediation: '配置 >= 16 位高强度 requirepass 并启用 ACL 用户隔离',
        notified: false,
        status: 'open',
      },
      {
        id: 'w-102',
        title: 'Sentinel 哨兵管理账户命中常用运维弱口令',
        protocol: 'TCP / Sentinel',
        account: 'sentinel_ops',
        maskedSecret: 'Se••••24',
        rawSecret: 'Sentinel2024',
        description: '哨兵配置文件 sentinel-auth-pass 使用年限组合字典弱口令。',
        remediation: '生成随机 20 位哨兵认证密钥并同步刷新集群配置',
        notified: false,
        status: 'open',
      },
      {
        id: 'w-103',
        title: '只读监控账号使用简单字典口令',
        protocol: 'TCP / RESP',
        account: 'monitor',
        maskedSecret: 'mo••••23',
        rawSecret: 'monitor123',
        description: 'ACL 只读账号口令长度不足且包含连续数字序列，存在撞库破解风险。',
        remediation: '重置 monitor 账户为高强度随机密码并限制来源 IP',
        notified: true,
        status: 'open',
      },
    ],
    logs: [
      {
        id: 'l-1',
        time: '10:24:18',
        operator: '暴露面联动测绘',
        action: '发现公网入口 203.0.113.18:6379 映射至节点 10.24.92.11，关联 4 个高危端口 / 8 个漏洞 / 3 个弱口令',
      },
    ],
  },
  {
    id: 'IP-04',
    ip: '192.168.40.25',
    subnet: '192.168.40.0/24',
    hostname: 'erp-win-app-04',
    businessUnit: '财务 ERP 办公域',
    component: 'Windows Server 2019',
    protocol: 'RDP / TLS',
    owner: '王宇航',
    discoveredAt: '昨天 14:30',
    agentInstalled: false,
    ports: [
      {
        id: 'p-401',
        port: 3389,
        service: 'Remote Desktop',
        protocol: 'RDP / TLS',
        version: '10.0.17763',
        portType: '远程管理',
        exposureLabel: '公网映射',
        publicEndpoints: ['203.0.113.88:3389'],
        reason: 'Windows 远程桌面端口映射公网，极易成为勒索病毒入网跳板',
        remediation: '移除公网 3389 端口映射，未装 Agent 节点默认采用旁路策略收敛至堡垒机白名单',
        linkedVulnIds: ['v-401', 'v-404'],
        inboundTrafficPeers: buildPeersForPort(41, '运维堡垒机'),
        status: 'exposed',
      },
      {
        id: 'p-402',
        port: 445,
        service: 'Windows SMB',
        protocol: 'SMBv3',
        version: '3.1.1',
        portType: '远程管理',
        exposureLabel: '公网映射',
        reason: '边缘 NAT 转发策略误放通 445 文件共享端口，存在外部勒索蠕虫利用风险',
        remediation: '立即采用旁路策略收敛 445 映射，仅放通核心文件网关',
        linkedVulnIds: ['v-402', 'v-403', 'v-405'],
        inboundTrafficPeers: buildPeersForPort(42, '财务文件服务'),
        status: 'exposed',
      },
      {
        id: 'p-403',
        port: 5985,
        service: 'Windows WinRM',
        protocol: 'HTTP / WinRM',
        version: '3.0',
        portType: '远程管理',
        exposureLabel: '边缘暴露',
        reason: 'WinRM 明文远程管理端口对公网网关段开放，未限制运维堡垒机固定源 IP',
        remediation: '限制仅运维堡垒机访问 :5985 或切换 5986 HTTPS',
        linkedVulnIds: ['v-406'],
        inboundTrafficPeers: buildPeersForPort(43, '自动化运维平台'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-401',
        cve: 'CVE-2024-38077',
        title: 'Windows Remote Desktop Licensing 远程代码执行',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Windows Server 2019',
        linkedPort: 3389,
        description: 'RDL 服务在解码许可请求数据包时存在缓冲区溢出，可无需认证远程代码执行。',
        remediation: '立即安装微软安全更新补丁，并在边缘防火墙拦截外部 3389 入向流量',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-402',
        cve: 'CVE-2020-0796',
        title: 'SMBv3 压缩机制整数溢出远程代码执行（SMBGhost）',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Windows SMBv3',
        linkedPort: 445,
        description: '处理特制压缩 SMBv3 数据包时发生内存越界写入，可致蠕虫级远程代码执行。',
        remediation: '立即收敛 445 暴露面并安装 KB4551762 累计更新',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-403',
        cve: 'CVE-2023-23397',
        title: 'Windows NTLM 凭证中继与权限提升漏洞',
        severity: 'urgent',
        cvss: 9.1,
        hasExp: true,
        component: 'Windows Server 2019',
        linkedPort: 445,
        description: '恶意构造 SMB 路径请求可诱使服务端自动外发 Net-NTLMv2 哈希凭证。',
        remediation: '收敛 445 访问白名单并启用 SMB 签名',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-404',
        cve: 'CVE-2024-21338',
        title: 'Windows Kernel 内核驱动本地权限提升',
        severity: 'high',
        cvss: 7.8,
        hasExp: false,
        component: 'appid.sys',
        linkedPort: 3389,
        description: 'AppLocker 驱动存在内核对象权限校验缺陷，可从服务账号提权至 SYSTEM。',
        remediation: '排期财务维护窗口安装累积安全补丁',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-405',
        cve: 'CVE-2022-26925',
        title: 'Windows LSA 域控认证欺骗漏洞（PetitPotam 变种）',
        severity: 'medium',
        cvss: 6.5,
        hasExp: false,
        component: 'Windows LSA',
        linkedPort: 445,
        description: '攻击者可利用未认证 RPC 调用强制目标主机向外部节点发起 NTLM 认证。',
        remediation: '收敛 SMB/RPC 外部暴露并配置 EPA 通道绑定',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-406',
        cve: 'CVE-2021-38647',
        title: 'WinRM 明文协议指纹与弱加密协商提示',
        severity: 'low',
        cvss: 3.5,
        hasExp: false,
        component: 'Windows WinRM',
        linkedPort: 5985,
        description: 'WinRM 监听未强制 TLS 加密传输，存在管理会话信息泄露风险。',
        remediation: '收敛 5985 访问白名单或启用 HTTPS 5986',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [
      {
        id: 'w-401',
        title: '本地 Administrator 账户使用常见字典弱口令',
        protocol: 'RDP / TLS',
        account: 'administrator',
        maskedSecret: 'P@••••rd',
        rawSecret: 'P@ssw0rd',
        description: '主机基线巡检发现默认管理账号仍使用弱口令且未开启失败锁定策略。',
        remediation: '开启 GPO >= 14 位复杂口令及 5 次失败锁定策略并立即改密',
        notified: false,
        status: 'open',
      },
      {
        id: 'w-402',
        title: 'ERP 数据同步服务账号存在弱口令风险',
        protocol: 'WinRM / SMB',
        account: 'erp_sync',
        maskedSecret: 'Er••••23',
        rawSecret: 'Erp@2023',
        description: '业务同步账号口令与系统缩写高度关联，容易在暴力猜解中命中。',
        remediation: '变更为随机托管服务账号（gMSA）并收回交互式远程登录权限',
        notified: false,
        status: 'open',
      },
    ],
    logs: [],
  },
  {
    id: 'IP-02',
    ip: '10.24.31.109',
    subnet: '10.24.0.0/16',
    hostname: 'k8s-build-runner-09',
    businessUnit: 'CI/CD 持续集成平台',
    component: 'Docker Engine 20.10.9',
    protocol: 'HTTP / Docker API',
    owner: '周子昂',
    discoveredAt: '今天 08:50',
    agentInstalled: true,
    agentVersion: 'AegisAgent v3.4.2',
    ports: [
      {
        id: 'p-201',
        port: 2375,
        service: 'Docker Engine',
        protocol: 'HTTP / Docker API',
        version: '20.10.9',
        portType: '容器编排',
        exposureLabel: '公网直连',
        publicEndpoints: ['203.0.113.24:2375'],
        reason: 'Docker Daemon 2375 明文控制端口暴露公网，可直接创建特权容器接管宿主机',
        remediation: '立即通过 Agent 微隔离封堵 2375 外部访问，仅允许 CI 调度器访问',
        linkedVulnIds: ['v-201', 'v-202', 'v-203'],
        inboundTrafficPeers: buildPeersForPort(21, 'CI/CD 调度中心'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-201',
        cve: 'CVE-2024-21626',
        title: 'runc 工作目录文件描述符泄露容器逃逸',
        severity: 'key-vuln',
        cvss: 8.6,
        hasExp: true,
        component: 'Docker Engine 20.10.9',
        linkedPort: 2375,
        description: 'runc 启动容器时未关闭宿主机文件描述符，恶意镜像可读写宿主机根目录。',
        remediation: '升级 runc >= 1.1.12，同时通过微隔离阻断外部对构建节点的入向访问',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-202',
        cve: 'CVE-2023-28840',
        title: 'Docker Swarm 加密覆盖网络数据包明文泄露',
        severity: 'urgent',
        cvss: 8.1,
        hasExp: false,
        component: 'Docker Engine 20.10.9',
        linkedPort: 2375,
        description: 'Swarm overlay 网络在部分转发路径下未强制加密，外部探测节点可嗅探流量。',
        remediation: '升级 Docker Engine >= 20.10.24 并关闭非必要外部控制接口',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-203',
        cve: 'CVE-2023-28841',
        title: 'Docker API 未启用 mTLS 客户端证书校验信息暴露',
        severity: 'medium',
        cvss: 5.8,
        hasExp: false,
        component: 'Docker Daemon',
        linkedPort: 2375,
        description: '明文接口可枚举宿主机镜像列表与容器元数据。',
        remediation: '收紧 2375 微隔离白名单至 CI 调度节点',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [],
    logs: [
      {
        id: 'l-2',
        time: '08:50:41',
        operator: 'NDR 旁路传感器',
        action: '捕获外部 IP 对 2375 端口发起 /containers/json 枚举试探请求',
      },
    ],
  },
  {
    id: 'IP-05',
    ip: '172.16.19.44',
    subnet: '172.16.0.0/16',
    hostname: 'es-audit-log-01',
    businessUnit: '安全日志分析中台',
    component: 'Elasticsearch 7.10.2',
    protocol: 'HTTP / REST',
    owner: '周子昂',
    discoveredAt: '2 天前',
    agentInstalled: false,
    ports: [
      {
        id: 'p-501',
        port: 9200,
        service: 'Elasticsearch',
        protocol: 'HTTP / REST',
        version: '7.10.2',
        portType: '数据库',
        exposureLabel: '公网映射',
        publicEndpoints: ['203.0.113.62:9200'],
        reason: '检索集群 9200 端口经测试网关映射至公网且未开启 X-Pack 鉴权',
        remediation: '采用旁路策略收敛公网 9200 映射，仅保留日志采集白名单',
        linkedVulnIds: ['v-501', 'v-502', 'v-503'],
        inboundTrafficPeers: buildPeersForPort(51, '日志采集网关'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-501',
        cve: 'CVE-2021-44228',
        title: 'Apache Log4j2 JNDI 注入远程代码执行',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Elasticsearch 7.10.2',
        linkedPort: 9200,
        description: '老旧日志集群依赖的 Log4j2 组件未打补丁，外部恶意请求可触发远程加载执行。',
        remediation: '升级集群至 Elasticsearch >= 7.17.16 并下发边界 IPS 阻断规则',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-502',
        cve: 'CVE-2023-31415',
        title: 'Elasticsearch 聚合查询内存耗尽拒绝服务',
        severity: 'high',
        cvss: 7.5,
        hasExp: false,
        component: 'Elasticsearch 7.10.2',
        linkedPort: 9200,
        description: '构造深层嵌套聚合 DSL 请求可导致 JVM 堆内存溢出并中断检索服务。',
        remediation: '配置查询熔断阈值并排期升级集群版本',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-503',
        cve: 'CVE-2022-23712',
        title: 'Elasticsearch 节点状态接口低危信息泄露',
        severity: 'low',
        cvss: 3.1,
        hasExp: false,
        component: 'Elasticsearch 7.10.2',
        linkedPort: 9200,
        description: '未鉴权访问 /_cluster/health 可获取索引分片与集群版本信息。',
        remediation: '开启 X-Pack 鉴权并收敛 9200 访问白名单',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [],
    logs: [],
  },
  {
    id: 'IP-03',
    ip: '10.24.12.6',
    subnet: '10.24.0.0/16',
    hostname: 'bastion-jump-01',
    businessUnit: '运维安全跳板区',
    component: 'OpenSSH 9.3p1',
    protocol: 'SSHv2',
    owner: '林致远',
    discoveredAt: '昨天 19:15',
    agentInstalled: true,
    agentVersion: 'AegisAgent v3.4.2',
    ports: [
      {
        id: 'p-301',
        port: 22,
        service: 'OpenSSH',
        protocol: 'SSHv2',
        version: '9.3p1',
        portType: '远程管理',
        exposureLabel: '公网直连',
        publicEndpoints: ['198.51.100.72:22'],
        reason: 'SSH 管理端口直接暴露公网，存在持续自动化撞库与口令爆破试探',
        remediation: '通过 Agent 微隔离收敛公网 22 端口，仅放行零信任 VPN 网关 IP',
        linkedVulnIds: ['v-301', 'v-302'],
        inboundTrafficPeers: buildPeersForPort(31, '零信任 VPN 网关'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-301',
        cve: 'CVE-2024-6387',
        title: 'OpenSSH regreSSHion 条件竞争远程代码执行',
        severity: 'urgent',
        cvss: 8.1,
        hasExp: true,
        component: 'OpenSSH 9.3p1',
        linkedPort: 22,
        description: 'sshd 信号处理器存在条件竞争，可触发未授权远程代码执行。',
        remediation: '升级 OpenSSH 至 >= 9.8p1，同时收敛 22 端口白名单',
        lifecycleState: '未处置',
        status: 'open',
      },
      {
        id: 'v-302',
        cve: 'CVE-2023-48795',
        title: 'SSH Terrapin 握手前缀截断中间人攻击',
        severity: 'medium',
        cvss: 5.9,
        hasExp: false,
        component: 'OpenSSH 9.3p1',
        linkedPort: 22,
        description: '允许中间人篡改握手消息序列号以静默降级部分扩展安全特性。',
        remediation: '升级 OpenSSH 并禁用弱加密套件',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [
      {
        id: 'w-301',
        title: 'OpenSSH 管理员账号命中高频弱口令',
        protocol: 'SSHv2',
        account: 'admin',
        maskedSecret: 'ad••••23',
        rawSecret: 'admin123',
        description: 'NDR 审计识别到外部源使用弱口令成功完成 SSH 交互认证尝试。',
        remediation: '禁用口令登录并强制启用 SSH 公钥 + MFA 双因子认证，立即重置 admin 密码',
        notified: true,
        status: 'open',
      },
    ],
    logs: [
      {
        id: 'l-3',
        time: '昨天 19:20',
        operator: '林致远',
        action: '已向运维值班组发送弱口令改密通知，待确认收敛公网 SSH 暴露面',
      },
    ],
  },
  {
    id: 'IP-06',
    ip: '10.24.58.19',
    subnet: '10.24.0.0/16',
    hostname: 'mysql-bi-replica-02',
    businessUnit: '商业智能数仓',
    component: 'MySQL 8.0.32',
    protocol: 'MySQL',
    owner: '陈思琪',
    discoveredAt: '3 天前',
    agentInstalled: true,
    agentVersion: 'AegisAgent v3.3.9',
    ports: [
      {
        id: 'p-601',
        port: 3306,
        service: 'MySQL',
        protocol: 'TCP / MySQL',
        version: '8.0.32',
        portType: '数据库',
        exposureLabel: '公网映射',
        publicEndpoints: ['203.0.113.71:3306'],
        reason: '数据库端口通过边界 SLB 暴露公网，允许外部非授权来源发起直连握手',
        remediation: '基于 Neo4j 流量基线通过微隔离收敛 3306，仅放通 BI 报表网关',
        linkedVulnIds: ['v-601'],
        inboundTrafficPeers: buildPeersForPort(61, 'BI 报表平台'),
        status: 'exposed',
      },
    ],
    vulns: [
      {
        id: 'v-601',
        cve: 'CVE-2024-20960',
        title: 'MySQL Server 优化器子查询异常崩溃漏洞',
        severity: 'high',
        cvss: 7.2,
        hasExp: false,
        component: 'MySQL 8.0.32',
        linkedPort: 3306,
        description: '低权限认证用户执行特定关联子查询可能导致数据库实例异常挂起。',
        remediation: '升级至 MySQL 8.0.36 CPU 季度补丁版本并收敛暴露面',
        lifecycleState: '未处置',
        status: 'open',
      },
    ],
    weakPasswords: [
      {
        id: 'w-601',
        title: 'BI 只读测试账号保留默认简单数字口令',
        protocol: 'MySQL',
        account: 'bi_readonly',
        maskedSecret: '12••56',
        rawSecret: '123456',
        description: '数据库口令巡检命中常用弱口令字典，存在公网暴露面拖库风险。',
        remediation: '注销历史测试账号或启用 validate_password 强口令插件后重新设密',
        notified: false,
        status: 'open',
      },
    ],
    logs: [],
  },
  {
    id: 'IP-07',
    ip: '172.16.8.14',
    subnet: '172.16.0.0/16',
    hostname: 'prod-api-gw-02',
    businessUnit: '外部 API 接入网关',
    component: 'OpenSSL 3.0.13 + Nginx 1.24.0',
    protocol: 'HTTPS / TLSv1.3',
    owner: '陈思琪',
    discoveredAt: '4 天前',
    agentInstalled: true,
    agentVersion: 'AegisAgent v3.4.2',
    ports: [
      {
        id: 'p-701',
        port: 8443,
        service: 'Nginx Gateway',
        protocol: 'HTTPS / TLSv1.3',
        version: '1.24.0',
        portType: 'Web服务',
        exposureLabel: '公网映射',
        publicEndpoints: ['203.0.113.45:443'],
        reason: '已收敛至仅对前置负载均衡 SLB 开放，其余外部访问由 all 黑名单拒绝',
        remediation: '保持当前最小化微隔离白名单策略即可',
        linkedVulnIds: ['v-701'],
        inboundTrafficPeers: buildPeersForPort(71, '前置 SLB 集群'),
        convergenceMethod: 'agent-microseg',
        whitelistCidrs: ['10.24.11.15', '10.24.13.18'],
        status: 'converged',
      },
    ],
    vulns: [
      {
        id: 'v-701',
        cve: 'CVE-2023-0286',
        title: 'OpenSSL X.509 策略校验越界读取漏洞',
        severity: 'high',
        cvss: 7.4,
        hasExp: false,
        component: 'OpenSSL 3.0.7',
        linkedPort: 8443,
        description: '解析特制 X.400 地址 ASN.1 结构时可能引发类型混淆。',
        remediation: '已完成 8443 微隔离暴露面收敛',
        lifecycleState: '暴露面已收敛',
        status: 'converged',
      },
    ],
    weakPasswords: [],
    logs: [
      {
        id: 'l-7',
        time: '1 天前 16:40',
        operator: '陈思琪',
        action: '通过 Agent 微隔离完成 8443 白名单收敛，关联漏洞标记为「暴露面已收敛」',
      },
    ],
  },
];

const SCALE_PROFILES: Array<{
  service: string;
  hostPrefix: string;
  businessUnit: string;
  port: number;
  protocol: string;
  portType: PortType;
  cve: string;
  vulnTitle: string;
  severity: VulnLevel;
  cvss: number;
  hasExp: boolean;
}> = [
  {
    service: 'Nginx 1.22.1',
    hostPrefix: 'edge-proxy',
    businessUnit: '互联网入口网关组',
    port: 8080,
    protocol: 'HTTP / Proxy',
    portType: 'Web服务',
    cve: 'CVE-2023-44487',
    vulnTitle: 'HTTP/2 快速重置拒绝服务漏洞',
    severity: 'high',
    cvss: 7.5,
    hasExp: false,
  },
  {
    service: 'PostgreSQL 14.6',
    hostPrefix: 'pg-order-db',
    businessUnit: '订单交易数据库域',
    port: 5432,
    protocol: 'PostgreSQL',
    portType: '数据库',
    cve: 'CVE-2024-0985',
    vulnTitle: 'PostgreSQL REFRESH MATERIALIZED VIEW 权限提升',
    severity: 'urgent',
    cvss: 8.0,
    hasExp: false,
  },
  {
    service: 'RabbitMQ 3.11.4',
    hostPrefix: 'mq-broker',
    businessUnit: '异步消息总线集群',
    port: 15672,
    protocol: 'HTTP / AMQP',
    portType: '缓存中间件',
    cve: 'CVE-2023-46118',
    vulnTitle: 'RabbitMQ Management HTTP API 未授权配置篡改',
    severity: 'high',
    cvss: 7.8,
    hasExp: false,
  },
  {
    service: 'Jenkins 2.414',
    hostPrefix: 'ci-jenkins',
    businessUnit: '研发构建流水线',
    port: 8081,
    protocol: 'HTTP / Jenkins',
    portType: '容器编排',
    cve: 'CVE-2024-23897',
    vulnTitle: 'Jenkins CLI 任意文件读取导致凭据泄露',
    severity: 'key-vuln',
    cvss: 9.8,
    hasExp: true,
  },
  {
    service: 'Harbor 2.8.2',
    hostPrefix: 'reg-harbor',
    businessUnit: '容器镜像仓库集群',
    port: 5000,
    protocol: 'HTTPS / OCI',
    portType: '容器编排',
    cve: 'CVE-2023-2045',
    vulnTitle: 'Harbor 镜像拉取凭证越权读取风险',
    severity: 'high',
    cvss: 7.4,
    hasExp: false,
  },
  {
    service: 'Apache Kafka 3.4.0',
    hostPrefix: 'kafka-stream',
    businessUnit: '实时风控数据流',
    port: 9092,
    protocol: 'TCP / Kafka',
    portType: '缓存中间件',
    cve: 'CVE-2023-25194',
    vulnTitle: 'Kafka Connect SASL JAAS JNDI 远程代码执行',
    severity: 'urgent',
    cvss: 8.8,
    hasExp: true,
  },
  {
    service: 'MinIO RELEASE.2023-03',
    hostPrefix: 'oss-minio',
    businessUnit: '对象存储服务池',
    port: 9001,
    protocol: 'HTTP / S3 Console',
    portType: '数据库',
    cve: 'CVE-2023-28432',
    vulnTitle: 'MinIO 集群环境变量与 Root 密钥信息泄露',
    severity: 'key-vuln',
    cvss: 9.1,
    hasExp: true,
  },
  {
    service: 'OpenSSH 8.9p1',
    hostPrefix: 'app-worker',
    businessUnit: '核心计算工作节点',
    port: 22,
    protocol: 'SSHv2',
    portType: '远程管理',
    cve: 'CVE-2023-38408',
    vulnTitle: 'OpenSSH ssh-agent 转发远程代码执行',
    severity: 'urgent',
    cvss: 8.4,
    hasExp: false,
  },
];

const SCALE_OWNERS = ['陈思琪', '周子昂', '林致远', '王宇航', '赵明轩', '许嘉欣'];

function buildScaleIpAssets(base: IpRiskAsset[], extraCount = 233): IpRiskAsset[] {
  const generated: IpRiskAsset[] = [];

  for (let idx = 0; idx < extraCount; idx++) {
    const seq = idx + 8;
    const subnet = SUBNET_ORDER[idx % SUBNET_ORDER.length];
    const profile = SCALE_PROFILES[idx % SCALE_PROFILES.length];
    const owner = SCALE_OWNERS[(idx + 2) % SCALE_OWNERS.length];
    const thirdOctet = 10 + ((idx * 7 + 13) % 210);
    const fourthOctet = 12 + ((idx * 11 + 5) % 230);
    const ipPrefix =
      subnet === '10.24.0.0/16'
        ? `10.24.${thirdOctet}`
        : subnet === '172.16.0.0/16'
        ? `172.16.${thirdOctet}`
        : '192.168.40';
    const ip = `${ipPrefix}.${fourthOctet}`;

    const isDirectPublic = idx % 4 === 0;
    const isConvergedAsset = idx % 6 === 5;
    const agentInstalled = idx % 4 !== 1;
    const hasSecondPort = idx % 3 === 0;
    const hasVuln = idx % 4 !== 3;
    const hasSecondVuln = idx % 5 === 0;
    const hasThirdVuln = idx % 9 === 0;
    const hasWeakPwd = idx % 3 === 1 && !isConvergedAsset;

    const id = `IP-${String(seq).padStart(3, '0')}`;
    const extPort = profile.port;
    const externalEndpoint = `${isDirectPublic ? '198.51.100' : '203.0.113'}.${
      30 + (idx % 180)
    }:${extPort}`;

    const vulns: IpVulnRisk[] = [];
    const primaryLinkedIds: string[] = [];

    if (hasVuln) {
      const vId1 = `v-gen-${seq}-1`;
      primaryLinkedIds.push(vId1);
      vulns.push({
        id: vId1,
        cve: profile.cve,
        title: profile.vulnTitle,
        severity: isDirectPublic && profile.severity === 'high' ? 'urgent' : profile.severity,
        cvss: profile.cvss,
        hasExp: profile.hasExp && idx % 2 === 0,
        component: profile.service,
        linkedPort: profile.port,
        description: `${profile.service} 当前版本存在已知安全缺陷，建议联动阻断并利用微隔离收敛端口暴露面。`,
        remediation: `收敛 :${profile.port} 暴露面并升级 ${profile.service.split(' ')[0]} 至最新安全基线版本`,
        lifecycleState: isConvergedAsset ? '暴露面已收敛' : '未处置',
        status: isConvergedAsset ? 'converged' : 'open',
      });
    }

    if (hasSecondVuln) {
      const vId2 = `v-gen-${seq}-2`;
      primaryLinkedIds.push(vId2);
      vulns.push({
        id: vId2,
        cve: 'CVE-2023-4863',
        title: '基础运行库内存越界写入高危缺陷',
        severity: 'medium',
        cvss: 6.4,
        hasExp: false,
        component: profile.service,
        linkedPort: profile.port,
        description: '解析外部异常载荷时存在堆缓冲区溢出风险。',
        remediation: '收敛端口访问源或纳入常规补丁窗口更新',
        lifecycleState: isConvergedAsset ? '暴露面已收敛' : '未处置',
        status: isConvergedAsset ? 'converged' : 'open',
      });
    }

    if (hasThirdVuln) {
      const vId3 = `v-gen-${seq}-3`;
      primaryLinkedIds.push(vId3);
      vulns.push({
        id: vId3,
        cve: 'CVE-2022-37434',
        title: '服务端协议响应版本指纹泄露',
        severity: 'low',
        cvss: 3.5,
        hasExp: false,
        component: profile.service,
        linkedPort: profile.port,
        description: '默认响应头返回详细组件版本号，易被自动化测绘识别。',
        remediation: '收敛边界访问来源并隐藏响应版本号',
        lifecycleState: isConvergedAsset ? '暴露面已收敛' : '未处置',
        status: isConvergedAsset ? 'converged' : 'open',
      });
    }

    const serviceTokens = profile.service.split(' ');
    const parsedVersion =
      serviceTokens.length > 1 ? serviceTokens[serviceTokens.length - 1] : 'latest';
    const parsedServiceName =
      serviceTokens.length > 1 ? serviceTokens.slice(0, -1).join(' ') : profile.service;

    const ports: IpPortRisk[] = [
      {
        id: `p-gen-${seq}-1`,
        port: profile.port,
        service: parsedServiceName,
        protocol: profile.protocol,
        version: parsedVersion,
        portType: profile.portType,
        exposureLabel: isDirectPublic ? '公网直连' : '公网映射',
        publicEndpoints: [externalEndpoint],
        reason: isDirectPublic
          ? `服务端口 :${profile.port} 直接暴露公网且未配置源 IP 白名单`
          : `边界 NAT 将 :${profile.port} 映射至公网出口，缺乏访问控制策略`,
        remediation: `基于 Neo4j 流量基线生成白名单并收敛 :${profile.port}`,
        linkedVulnIds: primaryLinkedIds,
        inboundTrafficPeers: buildPeersForPort(seq, profile.businessUnit),
        convergenceMethod: isConvergedAsset
          ? agentInstalled
            ? 'agent-microseg'
            : 'bypass-policy'
          : undefined,
        status: isConvergedAsset ? 'converged' : 'exposed',
      },
    ];

    if (hasSecondPort) {
      const auxPort = profile.port === 22 ? 9100 : 22;
      const auxVulnIds: string[] = [];
      if (hasVuln) {
        const auxVulnId = `v-gen-${seq}-aux`;
        auxVulnIds.push(auxVulnId);
        vulns.push(
          auxPort === 22
            ? {
                id: auxVulnId,
                cve: 'CVE-2024-6387',
                title: 'OpenSSH regreSSHion 信号处理条件竞争远程代码执行',
                severity: 'key-vuln',
                cvss: 8.1,
                hasExp: true,
                component: 'OpenSSH 8.9p1',
                linkedPort: 22,
                description:
                  'sshd 信号处理器存在条件竞争漏洞；虽无公网直连入口，但在同机跳板或内网横向可达情况下仍可触发远程代码执行。',
                remediation: '升级 OpenSSH 至安全版本，并通过微隔离限制仅运维堡垒机访问 :22',
                lifecycleState: isConvergedAsset ? '暴露面已收敛' : '未处置',
                status: isConvergedAsset ? 'converged' : 'open',
              }
            : {
                id: auxVulnId,
                cve: 'CVE-2023-45142',
                title: 'Node Exporter 监控指标端点未授权主机信息泄露',
                severity: 'high',
                cvss: 7.5,
                hasExp: false,
                component: 'Node Exporter 1.6.1',
                linkedPort: 9100,
                description: '未鉴权指标接口可在内网横向探测中暴露系统内核与进程信息。',
                remediation: '通过微隔离限制仅监控采集节点访问 :9100',
                lifecycleState: isConvergedAsset ? '暴露面已收敛' : '未处置',
                status: isConvergedAsset ? 'converged' : 'open',
              }
        );
      }

      ports.push({
        id: `p-gen-${seq}-2`,
        port: auxPort,
        service: auxPort === 22 ? 'OpenSSH' : 'Node Exporter',
        protocol: auxPort === 22 ? 'SSHv2' : 'HTTP / Exporter',
        version: auxPort === 22 ? '8.9p1' : '1.6.1',
        portType: auxPort === 22 ? '远程管理' : 'Web服务',
        exposureLabel: '边缘暴露',
        reason: `辅助管理端口 :${auxPort} 未对公网直连开放，但未配置微隔离白名单，存在同机跳板与内网横向利用风险`,
        remediation: `限制仅运维堡垒机 / 采集节点访问 :${auxPort}`,
        linkedVulnIds: auxVulnIds,
        inboundTrafficPeers: buildPeersForPort(seq + 100, '运维堡垒机'),
        convergenceMethod: isConvergedAsset
          ? agentInstalled
            ? 'agent-microseg'
            : 'bypass-policy'
          : undefined,
        status: isConvergedAsset ? 'converged' : 'exposed',
      });
    }

    const weakPasswords: IpWeakPwdRisk[] = hasWeakPwd
      ? [
          {
            id: `w-gen-${seq}-1`,
            title: `${profile.service.split(' ')[0]} 运维账号使用简单字典口令`,
            protocol: profile.protocol,
            account: idx % 2 === 0 ? 'ops_admin' : 'service_ro',
            maskedSecret: 'Op••••24',
            rawSecret: 'Ops@2024',
            description: '基线巡检命中常用年限组合弱口令字典。',
            remediation: '立即变更为 >= 16 位随机强口令并开启登录失败锁定',
            notified: idx % 4 === 1,
            status: 'open',
          },
        ]
      : [];

    generated.push({
      id,
      ip,
      subnet,
      hostname: `${profile.hostPrefix}-${String(seq).padStart(3, '0')}`,
      businessUnit: profile.businessUnit,
      component: profile.service,
      protocol: profile.protocol,
      owner,
      discoveredAt: `${(idx % 6) + 1} 天前`,
      agentInstalled,
      agentVersion: agentInstalled ? 'AegisAgent v3.4.2' : undefined,
      ports,
      vulns,
      weakPasswords,
      logs: isConvergedAsset
        ? [
            {
              id: `l-gen-${seq}`,
              time: '昨天 18:10',
              operator: owner,
              action: '完成微隔离白名单收敛，关联漏洞生命周期标记为「暴露面已收敛」',
            },
          ]
        : [],
    });
  }

  return [...base, ...generated];
}

const ALL_SEED_ASSETS: IpRiskAsset[] = buildScaleIpAssets(INITIAL_IP_ASSETS, 233);

function getPortPolicyInputs(asset: IpRiskAsset, port: IpPortRisk, whitelist: readonly string[]): MicroSegPolicyInput[] {
  const scope = {
    assetId: asset.id,
    portId: port.id,
    destinationPort: port.port,
    protocol: port.protocol,
    direction: 'inbound' as const,
  };
  return [
    ...Array.from(new Set(whitelist), (sourceIp) => ({ ...scope, sourceIp, action: 'allow' as const })),
    { ...scope, sourceIp: 'all', action: 'deny' },
  ];
}

const SEED_MICRO_SEG_POLICIES = ALL_SEED_ASSETS.flatMap((asset) => asset.ports.flatMap((port) => {
  if (port.status === 'converged' && port.convergenceMethod === 'agent-microseg' && port.whitelistCidrs) {
    return getPortPolicyInputs(asset, port, port.whitelistCidrs);
  }
  if (asset.id === 'IP-01' && port.id === 'p-101') {
    const trustedPeer = port.inboundTrafficPeers.find((peer) => peer.stability === 'high' && peer.recommendedAllow);
    if (trustedPeer) return getPortPolicyInputs(asset, port, [trustedPeer.sourceIp]).filter((rule) => rule.action === 'allow');
  }
  return [];
})).map((policy) => ({
  ...policy,
  sourceIp: normalizePolicySource(policy.sourceIp) ?? policy.sourceIp,
  id: `agent-microseg:${microSegPolicyKey(policy)}`,
  method: 'agent-microseg' as const,
}));

function isDefaultDeny(policy: MicroSegPolicyInput) {
  return policy.action === 'deny' && (policy.sourceIp === 'all' || policy.sourceIp === '0.0.0.0/0');
}

function computeAssetMetrics(asset: IpRiskAsset) {
  const openPorts = asset.ports.filter((p) => p.status === 'exposed');
  const openPublicPortsCount = openPorts.filter((p) => Boolean(p.publicEndpoints?.length)).length;
  const openLateralPortsCount = openPorts.length - openPublicPortsCount;
  const openVulns = asset.vulns.filter((v) => v.status === 'open');
  const mitigatedVulns = asset.vulns.filter((v) => v.status === 'mitigated');
  const convergedVulns = asset.vulns.filter((v) => v.status === 'converged');
  const openWeakPwds = asset.weakPasswords.filter((w) => w.status === 'open');

  const openExpCount = openVulns.filter((v) => v.hasExp).length;
  const openKeyVulnCount = openVulns.filter((v) => v.severity === 'key-vuln').length;
  const ruledKeyVulnCount = mitigatedVulns.filter((v) => v.severity === 'key-vuln').length;
  const unfixedKeyVulnCount = openKeyVulnCount + ruledKeyVulnCount;
  const resolvedKeyVulnCount = asset.vulns.filter(
    (v) => v.severity === 'key-vuln' && v.status === 'resolved'
  ).length;
  const openOtherVulnCount = openVulns.filter((v) => v.severity !== 'key-vuln').length;
  const hasAnyOpenOrMitigatedKeyVuln = unfixedKeyVulnCount > 0;

  // 计算端口关联的最大漏洞数（针对未收敛端口所关联的未修复/未收敛漏洞）
  const activeVulnIdsSet = new Set(
    asset.vulns
      .filter((v) => v.status === 'open' || v.status === 'mitigated')
      .map((v) => v.id)
  );
  let maxPortLinkedVulns = 0;
  const totalPortLinkedVulnSet = new Set<string>();
  openPorts.forEach((p) => {
    const activeLinked = p.linkedVulnIds.filter((vid) => activeVulnIdsSet.has(vid));
    if (activeLinked.length > maxPortLinkedVulns) {
      maxPortLinkedVulns = activeLinked.length;
    }
    activeLinked.forEach((vid) => totalPortLinkedVulnSet.add(vid));
  });

  // 已下发规则的关键漏洞仍未实际修复，计入待处置风险项（直至验证通过标记已修复或端口收敛）
  const activeRiskCount =
    openPorts.length + openVulns.length + ruledKeyVulnCount + openWeakPwds.length;
  const totalRiskItems =
    asset.ports.length + asset.vulns.length + asset.weakPasswords.length;
  const handledRiskItems = Math.max(0, totalRiskItems - activeRiskCount);
  const completionPct =
    totalRiskItems > 0 ? Math.round((handledRiskItems / totalRiskItems) * 100) : 100;
  const inProgressCount =
    mitigatedVulns.length + convergedVulns.length + openWeakPwds.filter((w) => w.notified).length;

  let riskScore = 0;
  if (activeRiskCount > 0) {
    riskScore += 30;
    riskScore += openPorts.length * 24;
    openVulns.forEach((v) => {
      const base =
        v.severity === 'key-vuln'
          ? 30
          : v.severity === 'urgent'
          ? 20
          : v.severity === 'high'
          ? 12
          : v.severity === 'medium'
          ? 6
          : 3;
      riskScore += base + (v.hasExp ? 22 : 0);
    });
    // 已下发告警/阻断规则但尚未人工修复验证的关键漏洞保留残余风险分
    mitigatedVulns
      .filter((v) => v.severity === 'key-vuln')
      .forEach((v) => {
        const factor = v.ruleAction === 'block' ? 0.45 : 0.7;
        riskScore += Math.round((30 + (v.hasExp ? 22 : 0)) * factor);
      });
    riskScore += openWeakPwds.length * 22;
  }

  let highestLevel: VulnLevel | null = null;
  const candidateLevels: VulnLevel[] = [];
  if (openPorts.length > 0) {
    candidateLevels.push('key-vuln');
  }
  openVulns.forEach((v) => candidateLevels.push(v.severity));
  if (ruledKeyVulnCount > 0) {
    candidateLevels.push('key-vuln');
  }
  if (openWeakPwds.length > 0) {
    candidateLevels.push('urgent');
  }

  candidateLevels.forEach((lvl) => {
    if (!highestLevel || VULN_LEVEL_META[lvl].rank > VULN_LEVEL_META[highestLevel].rank) {
      highestLevel = lvl;
    }
  });

  return {
    openPortsCount: openPorts.length,
    openPublicPortsCount,
    openLateralPortsCount,
    openVulnsCount: openVulns.length,
    openWeakPwdsCount: openWeakPwds.length,
    openExpCount,
    openKeyVulnCount,
    ruledKeyVulnCount,
    unfixedKeyVulnCount,
    resolvedKeyVulnCount,
    openOtherVulnCount,
    hasKeyVulnAlert: hasAnyOpenOrMitigatedKeyVuln,
    maxPortLinkedVulns,
    totalPortLinkedVulns: totalPortLinkedVulnSet.size,
    convergedVulnsCount: convergedVulns.length,
    activeRiskCount,
    totalRiskItems,
    handledRiskItems,
    completionPct,
    inProgressCount,
    riskScore,
    highestLevel,
    isFullyConverged: activeRiskCount === 0,
  };
}

function sortAssetVulns(vulns: IpVulnRisk[]): IpVulnRisk[] {
  const statusRank: Record<IpVulnRisk['status'], number> = {
    open: 4,
    mitigated: 3,
    converged: 2,
    ignored: 1,
    resolved: 0,
  };
  return [...vulns].sort((a, b) => {
    const rankDiff = statusRank[b.status] - statusRank[a.status];
    if (rankDiff !== 0) return rankDiff;

    const expDiff = (b.hasExp ? 1 : 0) - (a.hasExp ? 1 : 0);
    if (expDiff !== 0) return expDiff;

    const levelDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (levelDiff !== 0) return levelDiff;

    return b.cvss - a.cvss;
  });
}

export function TwoHighOneWeakView() {
  const prefersReducedMotion = Boolean(useReducedMotion());
  const [assets, setAssets] = useState<IpRiskAsset[]>(ALL_SEED_ASSETS);
  const [policies, setPolicies] = useState<MicroSegPolicy[]>(SEED_MICRO_SEG_POLICIES);
  const policiesRef = useRef(policies);
  const [trackedAssetId, setTrackedAssetId] = useState<string>(ALL_SEED_ASSETS[0].id);
  const [expandedAssetId, setExpandedAssetId] = useState<string | null>(null);
  const [showAllInCard, setShowAllInCard] = useState(false);
  const [cardFocusMap, setCardFocusMap] = useState<
    Record<string, 'all' | 'ports' | 'vulns' | 'weak'>
  >({});
  const [cardExpandedListsMap, setCardExpandedListsMap] = useState<
    Record<string, { ports?: boolean; vulns?: boolean; weak?: boolean }>
  >({});

  // 多维筛选、排序与分页
  const [search, setSearch] = useState('');
  const [filterKeyVuln, setFilterKeyVuln] = useState(false);
  const [filterHighPort, setFilterHighPort] = useState(false);
  const [filterWeakPwd, setFilterWeakPwd] = useState(false);
  const [vulnLevelFilter, setVulnLevelFilter] = useState<'all' | VulnLevel>('all');
  const [portTypeFilter, setPortTypeFilter] = useState<'all' | PortType>('all');
  const [agentFilter, setAgentFilter] = useState<'all' | 'installed'>('all');
  const [subnetFilter, setSubnetFilter] = useState<'all' | SubnetId>('all');
  const [sortBy, setSortBy] = useState<'risk' | 'linked-vulns' | 'count'>('risk');
  const [onlyUnresolved, setOnlyUnresolved] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  // 交互与提示状态
  const [revealedSecretIds, setRevealedSecretIds] = useState<Record<string, boolean>>({});
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  // 最近一次微隔离收敛战果统计（支持单端口 / 批量一键收敛汇报展示）
  const [lastOutcome, setLastOutcome] = useState<ConvergenceOutcomeStats | null>(null);

  // 微隔离收敛抽屉状态
  const [microSegState, setMicroSegState] = useState<{
    open: boolean;
    mode: 'single-port' | 'asset-ports';
    assetIds: string[];
    portId?: string;
    publicOnly?: boolean;
    startView?: 'policies';
  }>({
    open: false,
    mode: 'single-port',
    assetIds: [],
  });

  // 整机一键止血确认弹框
  const [containModal, setContainModal] = useState<{
    mode: 'single';
    targetIds: string[];
  } | null>(null);

  // 单 IP 卡片全屏专注观看与处置模式
  const [fullscreenAssetId, setFullscreenAssetId] = useState<string | null>(null);
  const [fullscreenTopologyCollapsed, setFullscreenTopologyCollapsed] = useState(false);

  const [verifyModal, setVerifyModal] = useState<{
    assetId: string;
    riskId: string;
    kind: 'vuln' | 'weak-password';
    result: 'pending' | 'exists' | 'not-exists';
  } | null>(null);

  // 关键漏洞单按钮规则策略选择菜单（阻断 / 告警）
  const [rulePickerMenu, setRulePickerMenu] = useState<{
    assetId: string;
    vulnId: string;
    top: number;
    left: number;
    placement: 'bottom' | 'top';
  } | null>(null);

  // 高危端口关联漏洞 Popover 弹出框
  const [portVulnPopover, setPortVulnPopover] = useState<{
    assetId: string;
    portId: string;
    top: number;
    left: number;
    placement: 'bottom' | 'top';
  } | null>(null);

  const [portExposurePopover, setPortExposurePopover] = useState<{
    assetId: string;
    portId: string;
    inFullscreen: boolean;
    trigger: HTMLButtonElement;
    top: number;
    left: number;
    above: boolean;
    maxHeight: number;
  } | null>(null);
  const portExposureRef = useRef<HTMLDivElement>(null);
  const portExposureAsset = portExposurePopover
    ? assets.find((asset) => asset.id === portExposurePopover.assetId)
    : undefined;
  const portExposurePort = portExposureAsset?.ports.find((port) => port.id === portExposurePopover?.portId);
  const portExposureEndpoints = portExposurePort?.publicEndpoints ?? [];

  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  useEffect(() => {
    if (!fullscreenAssetId) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const handleKeyDown = (e: KeyboardEvent) => {
      if (
        e.key === 'Escape' &&
        !microSegState.open &&
        !containModal &&
        !verifyModal &&
        !rulePickerMenu &&
        !portVulnPopover &&
        !portExposurePopover
      ) {
        setFullscreenAssetId(null);
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [
    fullscreenAssetId,
    microSegState.open,
    containModal,
    verifyModal,
    rulePickerMenu,
    portVulnPopover,
    portExposurePopover,
  ]);

  useEffect(() => {
    if (!portExposurePopover) return;
    if (!portExposureRef.current?.contains(document.activeElement)) {
      portExposureRef.current?.focus({ preventScroll: true });
    }

    const dismiss = () => setPortExposurePopover(null);
    const handlePointerDown = (e: PointerEvent) => {
      if (e.target instanceof Element && e.target.closest('[data-port-exposure-popover]')) return;
      dismiss();
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      dismiss();
      portExposurePopover.trigger.focus({ preventScroll: true });
    };
    const updatePosition = (e: Event) => {
      if (e.target instanceof Node && portExposureRef.current?.contains(e.target)) return;
      const { trigger } = portExposurePopover;
      const bounds = trigger.getBoundingClientRect();
      const scrollBounds = e.target instanceof Element && e.target.contains(trigger)
        ? e.target.getBoundingClientRect()
        : null;
      const visibleTop = Math.max(0, scrollBounds?.top ?? 0);
      const visibleBottom = Math.min(window.innerHeight, scrollBounds?.bottom ?? window.innerHeight);
      if (!trigger.isConnected || bounds.bottom <= visibleTop || bounds.top >= visibleBottom) {
        dismiss();
        return;
      }

      const position = getPortExposurePopoverPosition(bounds);
      if (position.top === portExposurePopover.top && position.left === portExposurePopover.left &&
        position.maxHeight === portExposurePopover.maxHeight && position.above === portExposurePopover.above) return;
      setPortExposurePopover({ ...portExposurePopover, ...position });
    };

    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('scroll', updatePosition, true);
    window.addEventListener('resize', updatePosition);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('scroll', updatePosition, true);
      window.removeEventListener('resize', updatePosition);
    };
  }, [portExposurePopover]);

  useEffect(() => {
    if (!rulePickerMenu) return;
    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest('[data-rule-picker="true"]')) return;
      setRulePickerMenu(null);
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setRulePickerMenu(null);
    };
    const handleScrollOrResize = () => setRulePickerMenu(null);

    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('resize', handleScrollOrResize);
    window.addEventListener('scroll', handleScrollOrResize, true);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('resize', handleScrollOrResize);
      window.removeEventListener('scroll', handleScrollOrResize, true);
    };
  }, [rulePickerMenu]);

  useEffect(() => {
    if (!portVulnPopover) return;
    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest('[data-port-vuln-popover="true"]')) return;
      setPortVulnPopover(null);
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setPortVulnPopover(null);
    };
    const handleResize = () => setPortVulnPopover(null);

    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('resize', handleResize);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('resize', handleResize);
    };
  }, [portVulnPopover]);

  useEffect(() => {
    if (!verifyModal) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setVerifyModal(null);
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [verifyModal]);

  const openFullscreenAsset = (assetId: string) => {
    setTrackedAssetId(assetId);
    setFullscreenTopologyCollapsed(false);
    setFullscreenAssetId(assetId);
  };

  const scheduleTimer = (fn: () => void, ms: number) => {
    const id = window.setTimeout(fn, ms);
    timersRef.current.push(id);
  };

  const pushToast = (
    tone: AegisToastTone,
    title: string,
    description?: string,
    duration = 3800
  ) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-4),
      {
        id,
        variant: description ? 'aurora-pill-detail' : 'aurora-pill',
        tone,
        title,
        description,
        duration,
      },
    ]);
  };

  const assetsWithMetrics = useMemo(
    () =>
      assets.map((asset) => ({
        asset,
        metrics: computeAssetMetrics(asset),
      })),
    [assets]
  );

  // 全局态势与网段统计（供顶部拓扑 + 头号优先止血 + 累计战果条使用）
  const posture = useMemo(() => {
    const unresolvedAssets = assetsWithMetrics.filter((x) => !x.metrics.isFullyConverged);
    const topPriority = [...unresolvedAssets].sort(
      (a, b) => b.metrics.riskScore - a.metrics.riskScore
    )[0];

    const subnets: SubnetSummary[] = SUBNET_ORDER.map((id) => {
      const members = assetsWithMetrics.filter((x) => x.asset.subnet === id);
      const publicExposedIps = members.filter((x) => x.metrics.openPublicPortsCount > 0).length;
      const lateralOnlyIps = members.filter(
        (x) => x.metrics.openPublicPortsCount === 0 && x.metrics.openLateralPortsCount > 0
      ).length;
      const lateralExposedPorts = members.reduce(
        (sum, x) => sum + x.metrics.openLateralPortsCount,
        0
      );
      return {
        id,
        name: SUBNET_LABELS[id],
        totalIps: members.length,
        unresolvedIps: members.filter((x) => !x.metrics.isFullyConverged).length,
        hasExp: members.some((x) => x.metrics.openExpCount > 0),
        publicExposedIps,
        lateralOnlyIps,
        lateralExposedPorts,
      };
    });

    // 全网「暴露面已收敛」战果聚合统计（按漏洞等级）
    let convergedPortsTotal = 0;
    let criticalConverged = 0;
    let highConverged = 0;
    let mediumConverged = 0;
    let lowConverged = 0;

    assets.forEach((a) => {
      convergedPortsTotal += a.ports.filter((p) => p.status === 'converged').length;
      a.vulns.forEach((v) => {
        if (v.status === 'converged') {
          if (v.severity === 'key-vuln') criticalConverged += 1;
          else if (v.severity === 'urgent' || v.severity === 'high') highConverged += 1;
          else if (v.severity === 'medium') mediumConverged += 1;
          else lowConverged += 1;
        }
      });
    });

    return {
      totalAssets: assets.length,
      unresolvedIpCount: unresolvedAssets.length,
      topPriority,
      subnets,
      convergedPortsTotal,
      convergedVulnsTotal:
        criticalConverged + highConverged + mediumConverged + lowConverged,
      convergedByLevel: {
        critical: criticalConverged,
        high: highConverged,
        medium: mediumConverged,
        low: lowConverged,
      },
    };
  }, [assetsWithMetrics, assets]);

  const filteredIpList = useMemo(() => {
    const q = search.trim().toLowerCase();

    const list = assetsWithMetrics.filter(({ asset, metrics }) => {
      if (onlyUnresolved && metrics.isFullyConverged) return false;
      if (subnetFilter !== 'all' && asset.subnet !== subnetFilter) return false;

      // 多维风险勾选过滤（满足 1.6.3-1.3）
      if (filterKeyVuln && !metrics.hasKeyVulnAlert) return false;
      if (filterHighPort && metrics.openPortsCount === 0) return false;
      if (filterWeakPwd && metrics.openWeakPwdsCount === 0) return false;

      // 漏洞等级过滤
      if (
        vulnLevelFilter !== 'all' &&
        !asset.vulns.some((v) => v.status === 'open' && v.severity === vulnLevelFilter)
      ) {
        return false;
      }

      // 端口类型过滤
      if (
        portTypeFilter !== 'all' &&
        !asset.ports.some((p) => p.status === 'exposed' && p.portType === portTypeFilter)
      ) {
        return false;
      }

      // Agent 安装状态过滤
      if (agentFilter === 'installed' && !asset.agentInstalled) return false;

      // 关键词搜索（IP、系统/主机名、组件、漏洞名称/CVE、端口、责任人）
      if (q) {
        const hit =
          asset.ip.toLowerCase().includes(q) ||
          asset.subnet.toLowerCase().includes(q) ||
          asset.hostname.toLowerCase().includes(q) ||
          asset.protocol.toLowerCase().includes(q) ||
          asset.component.toLowerCase().includes(q) ||
          asset.owner.toLowerCase().includes(q) ||
          asset.vulns.some(
            (v) => v.cve.toLowerCase().includes(q) || v.title.toLowerCase().includes(q)
          ) ||
          asset.ports.some(
            (port) => String(port.port).includes(q) ||
              port.publicEndpoints?.some((endpoint) => endpoint.toLowerCase().includes(q))
          );
        if (!hit) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortBy === 'linked-vulns') {
        const diff = b.metrics.maxPortLinkedVulns - a.metrics.maxPortLinkedVulns;
        if (diff !== 0) return diff;
        const totalDiff = b.metrics.totalPortLinkedVulns - a.metrics.totalPortLinkedVulns;
        if (totalDiff !== 0) return totalDiff;
      }
      if (sortBy === 'count') {
        const diff = b.metrics.activeRiskCount - a.metrics.activeRiskCount;
        if (diff !== 0) return diff;
      }
      return b.metrics.riskScore - a.metrics.riskScore;
    });
  }, [
    assetsWithMetrics,
    search,
    filterKeyVuln,
    filterHighPort,
    filterWeakPwd,
    vulnLevelFilter,
    portTypeFilter,
    agentFilter,
    subnetFilter,
    sortBy,
    onlyUnresolved,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredIpList.length / pageSize));
  const safePage = Math.min(page, totalPages);

  const paginatedIpList = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredIpList.slice(start, start + pageSize);
  }, [filteredIpList, safePage, pageSize]);

  const pageStartIdx = filteredIpList.length === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const pageEndIdx = Math.min(filteredIpList.length, safePage * pageSize);

  useEffect(() => {
    setPage(1);
  }, [
    search,
    filterKeyVuln,
    filterHighPort,
    filterWeakPwd,
    vulnLevelFilter,
    portTypeFilter,
    agentFilter,
    subnetFilter,
    sortBy,
    onlyUnresolved,
  ]);

  const trackedAssetEntry = useMemo(() => {
    const found = filteredIpList.find((item) => item.asset.id === trackedAssetId);
    if (found) return found;
    if (paginatedIpList.length > 0) return paginatedIpList[0];
    if (filteredIpList.length > 0) return filteredIpList[0];
    return assetsWithMetrics[0];
  }, [filteredIpList, paginatedIpList, trackedAssetId, assetsWithMetrics]);

  useEffect(() => {
    if (paginatedIpList.length > 0 && !paginatedIpList.some((x) => x.asset.id === trackedAssetId)) {
      const firstOnPage = paginatedIpList[0];
      setTrackedAssetId(firstOnPage.asset.id);
    }
  }, [paginatedIpList, trackedAssetId]);

  const fullscreenEntry = useMemo(
    () =>
      fullscreenAssetId
        ? assetsWithMetrics.find((item) => item.asset.id === fullscreenAssetId) ?? null
        : null,
    [fullscreenAssetId, assetsWithMetrics]
  );
  const fullscreenAllPorts = fullscreenEntry?.asset.ports ?? [];
  const fullscreenExposedVulns = new Set(
    fullscreenAllPorts.filter((port) => port.status === 'exposed').flatMap((port) => port.linkedVulnIds)
  );

  const activeFilterCount = [
    Boolean(search.trim()),
    filterKeyVuln,
    filterHighPort,
    filterWeakPwd,
    vulnLevelFilter !== 'all',
    portTypeFilter !== 'all',
    agentFilter !== 'all',
    subnetFilter !== 'all',
    onlyUnresolved,
  ].filter(Boolean).length;

  const hasFilters = activeFilterCount > 0;

  const resetFilters = () => {
    setSearch('');
    setFilterKeyVuln(false);
    setFilterHighPort(false);
    setFilterWeakPwd(false);
    setVulnLevelFilter('all');
    setPortTypeFilter('all');
    setAgentFilter('all');
    setSubnetFilter('all');
    setOnlyUnresolved(false);
    setPage(1);
  };

  // --- 微隔离抽屉数据映射 ---
  const microSegTargets = useMemo<MicroSegTargetAsset[]>(() => {
    if (!microSegState.open) return [];
    const idSet = new Set(microSegState.assetIds);
    return assets
      .filter((a) => idSet.has(a.id))
      .map((a) => {
        const m = computeAssetMetrics(a);
        return {
          assetId: a.id,
          ip: a.ip,
          hostname: a.hostname,
          agentInstalled: a.agentInstalled,
          agentVersion: a.agentVersion,
          currentRiskScore: m.riskScore,
          ports: a.ports.map((p) => ({
            id: p.id,
            port: p.port,
            protocol: p.protocol,
            portType: p.portType,
            externalEndpoint: p.publicEndpoints?.[0] ?? '未记录',
            isPublicExposed: Boolean(p.publicEndpoints?.length),
            convergenceEligible:
              p.status === 'exposed' &&
              (!microSegState.publicOnly || Boolean(p.publicEndpoints?.length)) &&
              (microSegState.mode !== 'single-port' || p.id === microSegState.portId),
            linkedVulns: p.linkedVulnIds
              .map((vid) => a.vulns.find((v) => v.id === vid))
              .filter((v): v is IpVulnRisk => Boolean(v))
              .map((v) => ({
                id: v.id,
                cve: v.cve,
                title: v.title,
                severity: v.severity,
                status: v.status,
              })),
            peers: p.inboundTrafficPeers,
          })),
        };
      })
      .filter((t) => t.ports.length > 0);
  }, [microSegState, assets]);

  const scopedPolicies = useMemo(() => {
    const assetIds = new Set(microSegState.assetIds);
    return policies.filter((policy) => assetIds.has(policy.assetId));
  }, [microSegState.assetIds, policies]);

  // --- 治理操作 Handlers ---
  const appendAuditLog = (
    asset: IpRiskAsset,
    actionText: string,
    operator = '林致远'
  ): IpRiskAsset => ({
    ...asset,
    logs: [
      {
        id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        time: new Date().toTimeString().slice(0, 8),
        operator,
        action: actionText,
      },
      ...asset.logs,
    ],
  });

  const openMicroSegForSinglePort = (assetId: string, portId: string) => {
    setTrackedAssetId(assetId);
    setMicroSegState({
      open: true,
      mode: 'single-port',
      assetIds: [assetId],
      portId,
    });
  };

  const openMicroSegForAssetPorts = (assetId: string, publicOnly = false) => {
    const targetAsset = assets.find((asset) => asset.id === assetId);
    if (!targetAsset?.agentInstalled) {
      pushToast(
        'warning',
        '未安装 Agent 暂不支持微隔离收敛',
        '仅已安装 AegisAgent 的资产可进行微隔离收敛与策略管理。'
      );
      return;
    }
    setTrackedAssetId(assetId);
    setMicroSegState({
      open: true,
      mode: 'asset-ports',
      assetIds: [assetId],
      publicOnly,
    });
  };

  const openMicroSegPolicies = (assetId: string) => {
    if (!assets.some((asset) => asset.id === assetId && asset.agentInstalled)) {
      pushToast(
        'warning',
        '未安装 Agent 暂不支持查看策略台账',
        '仅已安装 AegisAgent 的资产可查看与管理微隔离策略台账。'
      );
      return;
    }
    setTrackedAssetId(assetId);
    setMicroSegState({ open: true, mode: 'asset-ports', assetIds: [assetId], startView: 'policies' });
  };

  const issuePolicies = (inputs: MicroSegPolicyInput[], method: ConvergenceMethod) => {
    const next = new Map(policiesRef.current.map((policy) => [policy.id, policy]));
    let issued = 0;
    for (const input of inputs) {
      const sourceIp = normalizePolicySource(input.sourceIp);
      if (!sourceIp) continue;
      const policy = { ...input, sourceIp };
      const id = `${method}:${microSegPolicyKey(policy)}`;
      if (next.has(id)) continue;
      next.set(id, { ...policy, id, method });
      issued += 1;
    }
    if (issued) {
      policiesRef.current = Array.from(next.values());
      setPolicies(policiesRef.current);
    }
    return issued;
  };

  const handleIssuePolicies = (inputs: MicroSegPolicyInput[]) => {
    const agentPolicies: MicroSegPolicyInput[] = [];
    const bypassPolicies: MicroSegPolicyInput[] = [];
    for (const input of inputs) {
      if (!microSegState.assetIds.includes(input.assetId)) continue;
      const target = assets.find((asset) => asset.id === input.assetId);
      const port = target?.ports.find((port) => port.id === input.portId);
      if (!target || !port || port.port !== input.destinationPort || port.protocol !== input.protocol) continue;
      (target.agentInstalled ? agentPolicies : bypassPolicies).push(input);
    }
    return issuePolicies(agentPolicies, 'agent-microseg') + issuePolicies(bypassPolicies, 'bypass-policy');
  };

  const handleDeletePolicy = (id: string) => {
    const policy = policiesRef.current.find((rule) => rule.id === id && microSegState.assetIds.includes(rule.assetId));
    if (!policy || isDefaultDeny(policy)) return;
    const next = policiesRef.current.filter((rule) => rule.id !== id);
    policiesRef.current = next;
    setPolicies(next);

    const port = assets.find((asset) => asset.id === policy.assetId)?.ports.find((port) => port.id === policy.portId);
    if (port?.status !== 'converged' || policy.method !== port.convergenceMethod || !isDefaultDeny(policy)) return;

    const remainingDefault = next.find((rule) => rule.assetId === policy.assetId && rule.portId === port.id && isDefaultDeny(rule));
    if (!remainingDefault) {
      handleReopenPort(policy.assetId, policy.portId);
      setLastOutcome(null);
    } else if (remainingDefault.method !== port.convergenceMethod) {
      setAssets((previous) => previous.map((asset) => asset.id === policy.assetId ? {
        ...asset,
        ports: asset.ports.map((item) => item.id === port.id ? { ...item, convergenceMethod: remainingDefault.method } : item),
      } : asset));
    }
  };

  const handleSimulateInstallAgent = (assetIds: string[]) => {
    const idSet = new Set(assetIds);
    setAssets((prev) =>
      prev.map((a) => {
        if (!idSet.has(a.id)) return a;
        return appendAuditLog(
          { ...a, agentInstalled: true, agentVersion: 'AegisAgent v3.4.2' },
          '已完成 AegisAgent 安装并上线微隔离内核驱动，支持主机级暴露面收敛'
        );
      })
    );
    pushToast(
      'success',
      '检测到 Agent 已上线',
      '已自动为您切换为推荐的「Agent 微隔离收敛」执行方案。'
    );
  };

  const handleExecuteMicroSegConvergence = (payload: MicroSegDispatch): ConvergenceOutcomeStats => {
    const targetPorts = new Map(
      microSegTargets.map((target) => [
        target.assetId,
        new Set(
          target.ports
            .filter(
              (port) =>
                port.convergenceEligible ||
                Object.prototype.hasOwnProperty.call(payload.selectedPeerIdsByPort, port.id)
            )
            .map((port) => port.id)
        ),
      ])
    );

    let riskScoreBefore = 0;
    let riskScoreAfter = 0;
    let convergedPortsCount = 0;
    const convergedPortLabels: string[] = [];
    const convergedVulnUnique = new Map<string, VulnLevel>();
    const issuedPolicies: MicroSegPolicyInput[] = [];
    const syncedScopeKeys = new Set<string>();
    const approvedPolicies = new Set(payload.policies.map(microSegPolicyKey));

    const nextAssets = assets.map((asset) => {
      const targetPortIds = targetPorts.get(asset.id);
      if (!targetPortIds?.size || (payload.method === 'agent-microseg' && !asset.agentInstalled)) return asset;

      const beforeMetrics = computeAssetMetrics(asset);
      riskScoreBefore += beforeMetrics.riskScore;

      const newlyLinkedVulnIds = new Set<string>();
      const newlyConvergedPortNums: number[] = [];
      const updatedPortNums: number[] = [];

      const nextPorts = asset.ports.map((p) => {
        if (!targetPortIds.has(p.id) || (p.status !== 'exposed' && p.status !== 'converged')) return p;
        if (
          p.status === 'converged' &&
          !Object.prototype.hasOwnProperty.call(payload.selectedPeerIdsByPort, p.id)
        ) {
          return p;
        }
        const peerIps = (payload.selectedPeerIdsByPort[p.id] || [])
          .map((pid) => p.inboundTrafficPeers.find((peer) => peer.id === pid)?.sourceIp)
          .filter((x): x is string => Boolean(x));
        const whitelist = Array.from(new Set([...peerIps, ...payload.customCidrs]));
        const portPolicies = getPortPolicyInputs(asset, p, whitelist);
        if (portPolicies.some((policy) => !approvedPolicies.has(microSegPolicyKey(policy)))) return p;
        issuedPolicies.push(...portPolicies);
        syncedScopeKeys.add(`${asset.id}:${p.id}`);
        convergedPortsCount += 1;
        if (p.status === 'exposed') {
          newlyConvergedPortNums.push(p.port);
        } else {
          updatedPortNums.push(p.port);
        }
        convergedPortLabels.push(`${asset.ip}:${p.port}`);
        p.linkedVulnIds.forEach((vid) => newlyLinkedVulnIds.add(vid));

        return {
          ...p,
          status: 'converged' as const,
          convergenceMethod: payload.method,
          whitelistCidrs: whitelist,
        };
      });

      if (!newlyConvergedPortNums.length && !updatedPortNums.length) {
        riskScoreAfter += beforeMetrics.riskScore;
        return asset;
      }

      const nextVulns = asset.vulns.map((v) => {
        if (
          newlyLinkedVulnIds.has(v.id) &&
          (v.status === 'open' || v.status === 'mitigated')
        ) {
          convergedVulnUnique.set(`${asset.id}::${v.id}`, v.severity);
          return {
            ...v,
            status: 'converged' as const,
            lifecycleState: '暴露面已收敛' as const,
          };
        }
        return v;
      });

      const updatedAsset: IpRiskAsset = {
        ...asset,
        ports: nextPorts,
        vulns: nextVulns,
      };
      const afterMetrics = computeAssetMetrics(updatedAsset);
      riskScoreAfter += afterMetrics.riskScore;

      const methodText =
        payload.method === 'agent-microseg' ? 'Agent 微隔离策略' : '旁路策略收敛';
      const allTouchedNums = [...newlyConvergedPortNums, ...updatedPortNums];
      const actionVerb = newlyConvergedPortNums.length > 0 ? '收敛端口' : '更新微隔离端口';
      return appendAuditLog(
        updatedAsset,
        `通过${methodText}${actionVerb} ${allTouchedNums.map((n) => `:${n}`).join(', ')}（白名单 ${
          payload.whitelistSummary.length
        } 条 + ALL 黑名单），关联漏洞生命周期已标记为「暴露面已收敛」`
      );
    });

    setAssets(nextAssets);
    if (syncedScopeKeys.size > 0) {
      const nextPoliciesMap = new Map<string, MicroSegPolicy>();
      for (const existing of policiesRef.current) {
        const scopeKey = `${existing.assetId}:${existing.portId}`;
        const existingMethod = existing.method ?? 'agent-microseg';
        if (syncedScopeKeys.has(scopeKey) && existingMethod === payload.method && existing.action === 'allow') {
          continue;
        }
        nextPoliciesMap.set(existing.id, existing);
      }
      for (const input of issuedPolicies) {
        const sourceIp = normalizePolicySource(input.sourceIp);
        if (!sourceIp) continue;
        const policy = { ...input, sourceIp };
        const id = `${payload.method}:${microSegPolicyKey(policy)}`;
        nextPoliciesMap.set(id, { ...policy, id, method: payload.method });
      }
      policiesRef.current = Array.from(nextPoliciesMap.values());
      setPolicies(policiesRef.current);
    }
    const issuedPolicyCount = issuedPolicies.length;

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    convergedVulnUnique.forEach((sev) => {
      if (sev === 'key-vuln') critical += 1;
      else if (sev === 'urgent' || sev === 'high') high += 1;
      else if (sev === 'medium') medium += 1;
      else low += 1;
    });

    const outcomeStats: ConvergenceOutcomeStats = {
      convergedPortsCount,
      totalLinkedVulnsConverged: convergedVulnUnique.size,
      byLevel: { critical, high, medium, low },
      method: payload.method,
      whitelistCount: payload.whitelistSummary.length,
      riskScoreBefore,
      riskScoreAfter,
      convergedPortLabels,
      issuedPolicyCount,
    };

    if (!convergedPortsCount) return outcomeStats;

    setLastOutcome(outcomeStats);

    pushToast(
      'success',
      '策略已下发 · 暴露面已收敛',
      `已生效 ${convergedPortsCount} 个端口策略（共 ${issuedPolicyCount} 条入站规则），隔绝 ${convergedVulnUnique.size} 项关联漏洞暴露面，列表风险值已重算。`
    );

    return outcomeStats;
  };

  const handleVulnRuleDispatch = (assetId: string, vulnId: string, mode: RuleMode) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetVuln = targetAsset?.vulns.find((v) => v.id === vulnId);
    if (!targetAsset || !targetVuln) return;

    const modeLabel = mode === 'block' ? '联动阻断规则' : '流量告警规则';

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.id === vulnId
              ? {
                  ...v,
                  ruleAction: mode,
                  ruleType: mode === 'block' ? ('阻断' as const) : ('告警' as const),
                  lifecycleState: '已下发规则',
                  status: 'mitigated',
                }
              : v
          ),
        };
        return appendAuditLog(
          updated,
          `对关键漏洞 ${targetVuln.cve} 下发${modeLabel}，持续拦截对应攻击载荷`
        );
      })
    );

    pushToast(
      mode === 'block' ? 'success' : 'warning',
      `已下发${modeLabel}`,
      `${targetAsset.ip} · ${targetVuln.cve} 规则已生效；漏洞仍存在于列表，人工修复后请点击「验证」。`
    );
  };

  const handleCreateVulnTicket = (assetId: string, vulnId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetVuln = targetAsset?.vulns.find((v) => v.id === vulnId);
    if (!targetAsset || !targetVuln || targetVuln.ticketCreated) return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.id === vulnId
              ? {
                  ...v,
                  ticketCreated: true,
                  lifecycleState: '工单处置中',
                  status: 'mitigated',
                }
              : v
          ),
        };
        return appendAuditLog(
          updated,
          `已为 ${targetVuln.cve} 生成修复工单并指派资产责任人 ${targetAsset.owner}`
        );
      })
    );

    pushToast(
      'info',
      '已生成漏洞修复工单',
      `${targetVuln.cve} 整改任务已派发至 ${targetAsset.owner}。`
    );
  };

  const handleNotifyWeakPwd = (assetId: string, weakId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetWeak = targetAsset?.weakPasswords.find((w) => w.id === weakId);
    if (!targetAsset || !targetWeak) return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          weakPasswords: a.weakPasswords.map((w) =>
            w.id === weakId ? { ...w, notified: true } : w
          ),
        };
        return appendAuditLog(
          updated,
          `已向 ${targetAsset.owner} 发送「${targetWeak.account}」弱口令限期改密通知`
        );
      })
    );

    pushToast(
      'warning',
      '已发送弱口令整改通知',
      `已通知 ${targetAsset.owner} 尽快修改 ${targetAsset.ip} (${targetWeak.account}) 口令。`
    );
  };

  const handleVerifyWeakPwdOutcome = (assetId: string, weakId: string, outcome: 'fixed' | 'still-exists') => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetWeak = targetAsset?.weakPasswords.find((w) => w.id === weakId);
    if (!targetAsset || !targetWeak || targetWeak.status === 'resolved') return;

    const fixed = outcome === 'fixed';
    const result = fixed ? '不存在弱口令' : '存在弱口令';
    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = fixed ? {
          ...a,
          weakPasswords: a.weakPasswords.map((w) =>
            w.id === weakId ? { ...w, status: 'resolved' } : w
          ),
        } : a;
        return appendAuditLog(
          updated,
          `验证结果：${result}，账号「${targetWeak.account}」${fixed ? '的弱口令风险已关闭' : '保留在待治理列表中'}`
        );
      })
    );

    setVerifyModal({ assetId, riskId: weakId, kind: 'weak-password', result: fixed ? 'not-exists' : 'exists' });
    pushToast(
      fixed ? 'success' : 'warning',
      result,
      `${targetAsset.ip} · ${targetWeak.account} ${fixed ? '已验证关闭弱口令风险。' : '仍有弱口令风险，继续保留在待治理列表中。'}`
    );
  };

  const handleBlockAllKeyVulns = (assetId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    if (!targetAsset) return;
    const openKeyVulns = targetAsset.vulns.filter(
      (v) => v.status === 'open' && v.severity === 'key-vuln'
    );
    if (openKeyVulns.length === 0) return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.status === 'open' && v.severity === 'key-vuln'
              ? {
                  ...v,
                  ruleAction: 'block',
                  ruleType: '阻断' as const,
                  lifecycleState: '已下发规则',
                  status: 'mitigated',
                }
              : v
          ),
        };
        return appendAuditLog(
          updated,
          `对 ${openKeyVulns.length} 项关键漏洞批量下发入向阻断规则 (${openKeyVulns.map((v) => v.cve).join(', ')})`
        );
      })
    );

    pushToast(
      'success',
      `已对 ${targetAsset.ip} ${openKeyVulns.length} 项关键漏洞下发阻断规则`,
      '流量层阻断规则已生效；相关关键漏洞仍保留在列表，待人工修复并点击「验证」。'
    );
  };

  const handleNotifyAllWeakPwds = (assetId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    if (!targetAsset) return;
    const unnotified = targetAsset.weakPasswords.filter(
      (w) => w.status === 'open' && !w.notified
    );
    if (unnotified.length === 0) return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          weakPasswords: a.weakPasswords.map((w) =>
            w.status === 'open' ? { ...w, notified: true } : w
          ),
        };
        return appendAuditLog(
          updated,
          `向 ${targetAsset.owner} 批量发送 ${unnotified.length} 项弱口令限期改密催办通知`
        );
      })
    );

    pushToast(
      'warning',
      `已催办 ${unnotified.length} 项弱口令改密`,
      `已向责任人 ${targetAsset.owner} 下发 ${targetAsset.ip} 全量弱口令整改通知。`
    );
  };

  const handleReopenPort = (assetId: string, portId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetPort = targetAsset?.ports.find((p) => p.id === portId);
    if (!targetAsset || !targetPort || targetPort.status === 'exposed') return;

    const linkedSet = new Set(targetPort.linkedVulnIds);

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          ports: a.ports.map((p) =>
            p.id === portId
              ? { ...p, status: 'exposed', convergenceMethod: undefined, whitelistCidrs: undefined }
              : p
          ),
          vulns: a.vulns.map((v) => {
            if (!linkedSet.has(v.id) || v.status !== 'converged') return v;
            if (v.ruleAction) return { ...v, status: 'mitigated', lifecycleState: '已下发规则' };
            if (v.ticketCreated) return { ...v, status: 'mitigated', lifecycleState: '工单处置中' };
            return { ...v, status: 'open', lifecycleState: '未处置' };
          }),
        };
        return appendAuditLog(
          updated,
          `已撤销端口 :${targetPort.port} 微隔离收敛状态，恢复待治理监控`
        );
      })
    );

    pushToast('info', `已恢复端口 :${targetPort.port} 为待收敛状态`);
  };

  const handleUndoVulnAction = (assetId: string, vulnId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetVuln = targetAsset?.vulns.find((v) => v.id === vulnId);
    if (!targetAsset || !targetVuln || targetVuln.status === 'open') return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.id === vulnId
              ? {
                  ...v,
                  ruleAction: undefined,
                  ruleType: undefined,
                  ticketCreated: false,
                  lifecycleState: '未处置',
                  status: 'open',
                }
              : v
          ),
        };
        return appendAuditLog(updated, `已撤回漏洞 ${targetVuln.cve} 的当前防护/收敛状态`);
      })
    );

    pushToast('info', `已撤回 ${targetVuln.cve} 处置状态`);
  };

  const handleResolveVulnTicket = (assetId: string, vulnId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetVuln = targetAsset?.vulns.find((v) => v.id === vulnId);
    if (!targetAsset || !targetVuln || targetVuln.status === 'resolved') return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.id === vulnId ? { ...v, status: 'resolved', lifecycleState: '已修复' } : v
          ),
        };
        return appendAuditLog(updated, `确认补丁已修复并关闭漏洞 ${targetVuln.cve}`);
      })
    );

    pushToast('success', `${targetVuln.cve} 已确认修复关闭`);
  };

  const handleOpenVerifyModal = (assetId: string, riskId: string, kind: 'vuln' | 'weak-password' = 'vuln') => {
    setRulePickerMenu(null);
    setPortVulnPopover(null);
    setVerifyModal({ assetId, riskId, kind, result: 'pending' });
  };

  const togglePortExposurePopover = (
    trigger: HTMLButtonElement,
    assetId: string,
    portId: string,
    inFullscreen: boolean
  ) => {
    if (portExposurePopover?.trigger === trigger) {
      setPortExposurePopover(null);
      return;
    }

    setPortExposurePopover({
      assetId,
      portId,
      inFullscreen,
      trigger,
      ...getPortExposurePopoverPosition(trigger.getBoundingClientRect()),
    });
  };

  const handleTogglePortVulnPopover = (
    e: React.MouseEvent<HTMLButtonElement>,
    assetId: string,
    portId: string
  ) => {
    e.stopPropagation();
    setRulePickerMenu(null);
    if (
      portVulnPopover &&
      portVulnPopover.assetId === assetId &&
      portVulnPopover.portId === portId
    ) {
      setPortVulnPopover(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const popWidth = Math.min(440, window.innerWidth - 24);
    const openUp = window.innerHeight - rect.bottom < 320 && rect.top > 320;
    const left = Math.max(12, Math.min(window.innerWidth - popWidth - 12, rect.left));
    const top = openUp ? rect.top - 8 : rect.bottom + 8;
    setPortVulnPopover({
      assetId,
      portId,
      top,
      left,
      placement: openUp ? 'top' : 'bottom',
    });
  };

  const handleToggleRulePicker = (
    e: React.MouseEvent<HTMLButtonElement>,
    assetId: string,
    vulnId: string
  ) => {
    e.stopPropagation();
    if (
      rulePickerMenu &&
      rulePickerMenu.assetId === assetId &&
      rulePickerMenu.vulnId === vulnId
    ) {
      setRulePickerMenu(null);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const menuWidth = 220;
    const openUp = window.innerHeight - rect.bottom < 176 && rect.top > 176;
    const left = Math.max(12, Math.min(window.innerWidth - menuWidth - 12, rect.right - menuWidth));
    const top = openUp ? rect.top - 6 : rect.bottom + 6;
    setRulePickerMenu({
      assetId,
      vulnId,
      top,
      left,
      placement: openUp ? 'top' : 'bottom',
    });
  };

  const handleVerifyVulnOutcome = (
    assetId: string,
    vulnId: string,
    outcome: 'fixed' | 'still-exists'
  ) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetVuln = targetAsset?.vulns.find((v) => v.id === vulnId);
    if (!targetAsset || !targetVuln) return;

    const verifiedAt = new Date().toTimeString().slice(0, 5);

    if (outcome === 'fixed') {
      setAssets((prev) =>
        prev.map((a) => {
          if (a.id !== assetId) return a;
          const updated: IpRiskAsset = {
            ...a,
            vulns: a.vulns.map((v) =>
              v.id === vulnId
                ? {
                    ...v,
                    status: 'resolved',
                    lifecycleState: '已修复',
                    lastVerifyResult: 'fixed',
                    lastVerifyAt: verifiedAt,
                  }
                : v
            ),
          };
          return appendAuditLog(
            updated,
            `验证结果：不存在漏洞 ${targetVuln.cve}，该漏洞已经修复，系统已自动将漏洞状态标记为「已修复」`
          );
        })
      );

      setVerifyModal({ assetId, riskId: vulnId, kind: 'vuln', result: 'not-exists' });
      pushToast(
        'success',
        '不存在漏洞',
        `${targetVuln.cve} 该漏洞已经修复，系统已自动将漏洞状态标记为已修复。`
      );
    } else {
      // 验证结果：存在漏洞 -> 保持原 status、lifecycleState、ruleAction、ruleType 完全不变，继续留在列表中
      setAssets((prev) =>
        prev.map((a) => {
          if (a.id !== assetId) return a;
          const updated: IpRiskAsset = {
            ...a,
            vulns: a.vulns.map((v) =>
              v.id === vulnId
                ? {
                    ...v,
                    lastVerifyResult: 'still-exists',
                    lastVerifyAt: verifiedAt,
                  }
                : v
            ),
          };
          return appendAuditLog(
            updated,
            `验证结果：存在漏洞 ${targetVuln.cve}，继续保留在列表中且漏洞状态（${targetVuln.lifecycleState}）与规则类型（${getVulnRuleType(targetVuln)}）保持不变`
          );
        })
      );

      setVerifyModal({ assetId, riskId: vulnId, kind: 'vuln', result: 'exists' });
      pushToast(
        'warning',
        '存在漏洞',
        `${targetVuln.cve} 仍存在漏洞，继续保留在列表中且原漏洞状态保持不变。`
      );
    }
  };

  const handleCreateRemainingTickets = (assetId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    if (!targetAsset) return;
    const targets = targetAsset.vulns.filter(
      (v) => v.status === 'open' && v.severity !== 'key-vuln'
    );
    if (targets.length === 0) return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          vulns: a.vulns.map((v) =>
            v.status === 'open' && v.severity !== 'key-vuln'
              ? {
                  ...v,
                  ticketCreated: true,
                  lifecycleState: '工单处置中',
                  status: 'mitigated',
                }
              : v
          ),
        };
        return appendAuditLog(
          updated,
          `批量将 ${targets.length} 项非关键漏洞转派修复工单至责任人 ${targetAsset.owner}`
        );
      })
    );

    pushToast(
      'info',
      `已派发 ${targets.length} 项漏洞修复工单`,
      `已全部指派至 ${targetAsset.owner} 排期升级修复。`
    );
  };

  const handleUndoWeakPwd = (assetId: string, weakId: string) => {
    const targetAsset = assets.find((a) => a.id === assetId);
    const targetWeak = targetAsset?.weakPasswords.find((w) => w.id === weakId);
    if (!targetAsset || !targetWeak || targetWeak.status === 'open') return;

    setAssets((prev) =>
      prev.map((a) => {
        if (a.id !== assetId) return a;
        const updated: IpRiskAsset = {
          ...a,
          weakPasswords: a.weakPasswords.map((w) =>
            w.id === weakId ? { ...w, status: 'open' } : w
          ),
        };
        return appendAuditLog(updated, `已撤销「${targetWeak.account}」的弱口令关闭状态`);
      })
    );

    pushToast('info', `已恢复「${targetWeak.account}」为待改密状态`);
  };

  const executeContainment = (targetIds: string[]) => {
    const idSet = new Set(targetIds);
    let convergedPorts = 0;
    let blockedVulns = 0;
    let ticketVulns = 0;
    let notifiedPwds = 0;
    let riskBefore = 0;
    let riskAfter = 0;
    const convergedPortLabels: string[] = [];
    const convergedVulnUnique = new Map<string, VulnLevel>();
    const agentPolicies: MicroSegPolicyInput[] = [];
    const bypassPolicies: MicroSegPolicyInput[] = [];

    const nextAssets = assets.map((a) => {
      if (!idSet.has(a.id)) return a;
      riskBefore += computeAssetMetrics(a).riskScore;

      const convergedLinkedIds = new Set<string>();
      const nextPorts = a.ports.map((p) => {
        if (p.status === 'exposed') {
          convergedPorts += 1;
          convergedPortLabels.push(`${a.ip}:${p.port}`);
          p.linkedVulnIds.forEach((vid) => convergedLinkedIds.add(vid));
          const whitelistCidrs = p.inboundTrafficPeers
            .filter((peer) => peer.recommendedAllow)
            .map((peer) => peer.sourceIp);
          (a.agentInstalled ? agentPolicies : bypassPolicies).push(...getPortPolicyInputs(a, p, whitelistCidrs));
          return {
            ...p,
            status: 'converged' as const,
            convergenceMethod: a.agentInstalled
              ? ('agent-microseg' as const)
              : ('bypass-policy' as const),
            whitelistCidrs,
          };
        }
        return p;
      });

      const nextVulns = a.vulns.map((v) => {
        if (v.status !== 'open') return v;
        if (v.severity === 'key-vuln') {
          blockedVulns += 1;
          if (convergedLinkedIds.has(v.id)) {
            convergedVulnUnique.set(`${a.id}::${v.id}`, v.severity);
            return {
              ...v,
              ruleAction: 'block' as const,
              ruleType: '阻断' as const,
              lifecycleState: '暴露面已收敛' as const,
              status: 'converged' as const,
            };
          }
          return {
            ...v,
            ruleAction: 'block' as const,
            ruleType: '阻断' as const,
            lifecycleState: '已下发规则' as const,
            status: 'mitigated' as const,
          };
        }
        if (convergedLinkedIds.has(v.id)) {
          convergedVulnUnique.set(`${a.id}::${v.id}`, v.severity);
          return {
            ...v,
            lifecycleState: '暴露面已收敛' as const,
            status: 'converged' as const,
          };
        }
        ticketVulns += 1;
        return {
          ...v,
          ticketCreated: true,
          lifecycleState: '工单处置中' as const,
          status: 'mitigated' as const,
        };
      });

      const nextWeak = a.weakPasswords.map((w) => {
        if (w.status === 'open' && !w.notified) {
          notifiedPwds += 1;
          return { ...w, notified: true };
        }
        return w;
      });

      const updated: IpRiskAsset = {
        ...a,
        ports: nextPorts,
        vulns: nextVulns,
        weakPasswords: nextWeak,
      };
      riskAfter += computeAssetMetrics(updated).riskScore;

      return appendAuditLog(
        updated,
        '执行整机一键止血：高危端口已微隔离收敛、关键漏洞已下发阻断规则，关联漏洞标记为「暴露面已收敛」'
      );
    });
    setAssets(nextAssets);
    const issuedPolicyCount = issuePolicies(agentPolicies, 'agent-microseg') + issuePolicies(bypassPolicies, 'bypass-policy');

    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    convergedVulnUnique.forEach((sev) => {
      if (sev === 'key-vuln') critical += 1;
      else if (sev === 'urgent' || sev === 'high') high += 1;
      else if (sev === 'medium') medium += 1;
      else low += 1;
    });

    if (convergedPorts > 0) {
      setLastOutcome({
        convergedPortsCount: convergedPorts,
        totalLinkedVulnsConverged: convergedVulnUnique.size,
        byLevel: { critical, high, medium, low },
        method: agentPolicies.length ? 'agent-microseg' : 'bypass-policy',
        whitelistCount: new Set([...agentPolicies, ...bypassPolicies].filter((policy) => policy.action === 'allow').map((policy) => policy.sourceIp)).size,
        riskScoreBefore: riskBefore,
        riskScoreAfter: riskAfter,
        convergedPortLabels,
        issuedPolicyCount,
      });
    }

    setContainModal(null);

    pushToast(
      'success',
      '整机一键止血执行成功',
      `收敛端口 ${convergedPorts} 个（隔绝暴露面 ${convergedVulnUnique.size} 项漏洞）、阻断关键漏洞 ${blockedVulns} 项、派发工单 ${ticketVulns} 项、催办弱口令 ${notifiedPwds} 项。`
    );
  };

  const handleTriggerInspection = () => {
    if (scanning) return;
    setScanning(true);
    pushToast(
      'info',
      '已发起全网两高一弱专项核查',
      '正在核验公网暴露映射、Neo4j 入向流量基线、Agent 状态与弱口令基线。'
    );
    scheduleTimer(() => {
      setScanning(false);
      pushToast(
        'success',
        '专项核查完成',
        `当前 ${posture.unresolvedIpCount}/${posture.totalAssets} 台公网暴露资产仍存在待收敛项。`
      );
    }, 1100);
  };

  const handleExportCsv = () => {
    const headers = [
      'IP地址',
      '所属网段',
      '公网入口',
      'Agent状态',
      '主机名',
      '业务归属',
      '高危端口待治',
      '端口最高关联漏洞数',
      '待处置漏洞',
      '已收敛漏洞',
      '弱口令待治',
      '综合风险值',
      '责任人',
    ];
    const escapeCell = (val: string | number) =>
      `"${String(val).replace(/"/g, '""')}"`;

    const rows = filteredIpList.map(({ asset, metrics }) => [
      asset.ip,
      asset.subnet,
      getAssetExternalEndpoint(asset),
      asset.agentInstalled ? '已安装' : '未安装',
      asset.hostname,
      asset.businessUnit,
      metrics.openPortsCount,
      metrics.maxPortLinkedVulns,
      metrics.openVulnsCount,
      metrics.convergedVulnsCount,
      metrics.openWeakPwdsCount,
      metrics.riskScore,
      asset.owner,
    ]);

    const csv =
      '\uFEFF' + [headers, ...rows].map((r) => r.map(escapeCell).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegis-two-high-one-weak-ip-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    pushToast(
      'success',
      'IP 风险台账导出成功',
      `已导出当前列表中的 ${filteredIpList.length} 台公网暴露资产治理记录。`
    );
  };

  const handleCopyIp = (ip: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(ip).catch(() => {});
    }
    setCopiedIp(ip);
    scheduleTimer(() => setCopiedIp(null), 1500);
  };

  const handleCopyRemediationChecklist = (asset: IpRiskAsset) => {
    const lines: string[] = [
      `【两高一弱专项整改清单】${asset.ip} (${asset.hostname}) · 责任人: ${asset.owner} · Agent: ${
        asset.agentInstalled ? '已安装' : '未安装（旁路收敛）'
      }`,
      `所属网段: ${asset.subnet} (${SUBNET_LABELS[asset.subnet]}) | 公网入口: ${getAssetExternalEndpoint(asset)}`,
      '',
    ];
    asset.ports
      .filter((p) => p.status === 'exposed')
      .forEach((p, idx) => {
        lines.push(
          `[高危端口 ${idx + 1}] :${p.port} (${p.portType} · 关联 ${p.linkedVulnIds.length} 漏洞) -> ${p.remediation}`
        );
      });
    asset.vulns
      .filter((v) => v.status === 'open')
      .forEach((v, idx) => {
        lines.push(
          `[漏洞 ${idx + 1}] ${v.cve} (${VULN_LEVEL_META[v.severity].label}, CVSS ${v.cvss.toFixed(1)}) -> ${v.remediation}`
        );
      });
    asset.weakPasswords
      .filter((w) => w.status === 'open')
      .forEach((w, idx) => {
        lines.push(`[弱口令 ${idx + 1}] 账号 ${w.account} (${w.protocol}) -> ${w.remediation}`);
      });

    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(lines.join('\n')).catch(() => {});
    }
    pushToast(
      'success',
      '整改清单已复制到剪贴板',
      `${asset.ip} 的两高一弱处置步骤可直接转发至运维工单。`
    );
  };

  const modalImpactSummary = useMemo(() => {
    if (!containModal) return null;
    const idSet = new Set(containModal.targetIds);
    const targets = assets.filter((a) => idSet.has(a.id));
    let ports = 0;
    let keyVulns = 0;
    let otherVulns = 0;
    let weakPwds = 0;
    targets.forEach((a) => {
      ports += a.ports.filter((p) => p.status === 'exposed').length;
      keyVulns += a.vulns.filter((v) => v.status === 'open' && v.severity === 'key-vuln').length;
      otherVulns += a.vulns.filter((v) => v.status === 'open' && v.severity !== 'key-vuln').length;
      weakPwds += a.weakPasswords.filter((w) => w.status === 'open' && !w.notified).length;
    });
    return { targets, ports, keyVulns, otherVulns, weakPwds };
  }, [containModal, assets]);

  const handlePageChange = (nextPage: number) => {
    const clamped = Math.max(1, Math.min(totalPages, nextPage));
    setPage(clamped);
    const start = (clamped - 1) * pageSize;
    const firstOnNewPage = filteredIpList[start];
    if (firstOnNewPage) {
      setTrackedAssetId(firstOnNewPage.asset.id);
    }
    setExpandedAssetId(null);
    if (typeof document !== 'undefined') {
      document
        .getElementById('asset-governance-stage')
        ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handlePageSizeChange = (nextSize: number) => {
    setPageSize(nextSize);
    setPage(1);
    if (filteredIpList[0]) {
      setTrackedAssetId(filteredIpList[0].asset.id);
    }
    setExpandedAssetId(null);
  };

  const focusAssetCard = (assetId: string) => {
    const idxInFiltered = filteredIpList.findIndex((x) => x.asset.id === assetId);
    if (idxInFiltered >= 0) {
      const targetPage = Math.floor(idxInFiltered / pageSize) + 1;
      if (targetPage !== safePage) setPage(targetPage);
    }
    setTrackedAssetId(assetId);
    setExpandedAssetId(assetId);
    if (typeof document !== 'undefined') {
      window.setTimeout(() => {
        const targetEl =
          document.getElementById(`asset-card-${assetId}`) ||
          document.getElementById('asset-governance-stage');
        targetEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 60);
    }
  };

  return (
    <div className="space-y-3.5">
      {/* 紧凑页头 */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 min-w-0">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display">
            两高一弱专项治理
          </h1>
          <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
            Neo4j 基线微隔离收敛 · 关键漏洞阻断 · 战果按等级实时量化
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<Download className="w-3.5 h-3.5" />}
            onClick={handleExportCsv}
          >
            导出台账
          </AegisButton>
          <AegisButton
            variant="primary"
            size="table"
            loading={scanning}
            leftIcon={<Radar className="w-3.5 h-3.5" />}
            onClick={handleTriggerInspection}
          >
            {scanning ? '核查中...' : '发起专项核查'}
          </AegisButton>
        </div>
      </div>

      {/* 顶部一体化舞台：左侧紧凑 2.5D 拓扑 + 右侧融合「头号优先止血」与「收敛战果」 */}
      <section
        aria-label="2.5D 外部攻击路径与头号优先止血"
        className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] overflow-hidden grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_336px] xl:grid-cols-[minmax(0,1fr)_360px]"
      >
        <div className="p-3.5 min-w-0">
          <AttackPath3DTopology
            activeIp={trackedAssetEntry.asset.ip}
            activeHostname={trackedAssetEntry.asset.hostname}
            activeSubnet={trackedAssetEntry.asset.subnet}
            activeExternalEndpoint={getAssetExternalEndpoint(trackedAssetEntry.asset)}
            activeProtocol={trackedAssetEntry.asset.protocol}
            isEntryExposed={trackedAssetEntry.metrics.openPublicPortsCount > 0}
            isLateralExposed={trackedAssetEntry.metrics.openLateralPortsCount > 0}
            lateralExposedPortsCount={trackedAssetEntry.metrics.openLateralPortsCount}
            hasActivePublicEndpoint={trackedAssetEntry.asset.ports.some((p) =>
              Boolean(p.publicEndpoints?.length)
            )}
            isFullyConverged={trackedAssetEntry.metrics.isFullyConverged}
            subnets={posture.subnets}
            selectedSubnetFilter={subnetFilter}
            isExposedEntryFilterActive={filterHighPort}
            onSelectSubnet={(id) =>
              setSubnetFilter((prev) => (prev === id ? 'all' : id))
            }
            onToggleExposedEntryFilter={() => setFilterHighPort((prev) => !prev)}
            onResetTopologyFilters={resetFilters}
          />
        </div>

        {/* 右侧融合区：仅保留「头号优先止血」与「实时收敛战果」 */}
        <div className="p-3.5 border-t lg:border-t-0 lg:border-l border-slate-200/75 dark:border-white/[0.08] bg-slate-50/55 dark:bg-white/[0.015] flex flex-col justify-between gap-3">
          {posture.topPriority ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-600 dark:text-rose-400">
                  <Flame className="w-3.5 h-3.5 shrink-0" />
                  <span>头号优先止血</span>
                </span>
                <span className="font-mono text-[11px] font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                  风险值 {posture.topPriority.metrics.riskScore}
                </span>
              </div>

              <div className="space-y-0.5 min-w-0">
                <div className="flex items-center gap-1.5 text-xs min-w-0">
                  <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums shrink-0">
                    {posture.topPriority.asset.ip}
                  </span>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="text-slate-600 dark:text-slate-300 truncate">
                    {posture.topPriority.asset.hostname}
                  </span>
                </div>
                <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums truncate">
                  公网 {getAssetExternalEndpoint(posture.topPriority.asset)} · 端口最高关联{' '}
                  {posture.topPriority.metrics.maxPortLinkedVulns} 漏洞
                </p>
              </div>

              <div className="flex items-center gap-1.5 pt-0.5">
                <AegisButton
                  variant="outline"
                  size="table"
                  onClick={() => focusAssetCard(posture.topPriority!.asset.id)}
                >
                  定位
                </AegisButton>
                {posture.topPriority.metrics.openPortsCount > 0 &&
                  posture.topPriority.asset.agentInstalled && (
                    <AegisButton
                      variant="primary"
                      size="table"
                      leftIcon={<ShieldBan className="w-3 h-3" />}
                      onClick={() => openMicroSegForAssetPorts(posture.topPriority!.asset.id)}
                    >
                      微隔离收敛
                    </AegisButton>
                  )}
                <AegisButton
                  variant="danger"
                  size="table"
                  onClick={() => {
                    const topId = posture.topPriority!.asset.id;
                    setTrackedAssetId(topId);
                    setExpandedAssetId(topId);
                    setContainModal({
                      mode: 'single',
                      targetIds: [topId],
                    });
                  }}
                >
                  整机止血
                </AegisButton>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-600 dark:text-emerald-400 py-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>全网公网入口与高危漏洞均已受控闭环</span>
            </div>
          )}

          {/* 漏洞收敛战果实时量化（按关键、高、中、低分级统计） */}
          <div className="pt-2.5 border-t border-slate-200/75 dark:border-white/[0.07] space-y-1.5">
            {(() => {
              const displayStats = lastOutcome
                ? lastOutcome.byLevel
                : posture.convergedByLevel;
              const displayPorts = lastOutcome
                ? lastOutcome.convergedPortsCount
                : posture.convergedPortsTotal;
              const displayVulns = lastOutcome
                ? lastOutcome.totalLinkedVulnsConverged
                : posture.convergedVulnsTotal;

              return (
                <>
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-400">
                      <Award className="w-3.5 h-3.5 shrink-0" />
                      <span>{lastOutcome ? '最近单次战果' : '累计已收敛战果'}</span>
                    </span>
                    {lastOutcome ? (
                      <button
                        type="button"
                        onClick={() => setLastOutcome(null)}
                        className="text-[11px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 underline underline-offset-2"
                      >
                        切回累计
                      </button>
                    ) : (
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                        端口 <strong className="text-slate-900 dark:text-white">{displayPorts}</strong> · 漏洞{' '}
                        <strong className="text-emerald-600 dark:text-emerald-400">{displayVulns}</strong>
                      </span>
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {lastOutcome && (
                      <span>
                        端口 <strong className="text-slate-900 dark:text-white">{displayPorts}</strong> · 漏洞{' '}
                        <strong className="text-emerald-600 dark:text-emerald-400">{displayVulns}</strong>
                      </span>
                    )}
                    <span className="text-slate-500 dark:text-slate-400">
                      关键 <strong className="text-rose-600 dark:text-rose-400">{displayStats.critical}</strong> · 高{' '}
                      <strong className="text-amber-600 dark:text-amber-400">{displayStats.high}</strong> · 中{' '}
                      <strong className="text-violet-600 dark:text-violet-300">{displayStats.medium}</strong> · 低{' '}
                      <strong>{displayStats.low}</strong>
                    </span>
                  </div>
                </>
              );
            })()}
          </div>
        </div>
      </section>

      {/* 底部：风险资产总览 + 紧凑双排多维筛选排序 + 重构治理卡片列表 */}
      <section
        id="asset-governance-stage"
        aria-label="公网暴露资产总览与微隔离内联治理"
        className="space-y-3"
      >
        <div className="relative z-20 rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08]">
          {/* 第一排：标题总览 + 网段联动状态 + 搜索 / 排序 / 批量操作 */}
          <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
                风险资产总览
              </h2>
              <span className="text-xs text-slate-400 dark:text-slate-500 tabular-nums whitespace-nowrap">
                {hasFilters
                  ? `已筛 ${filteredIpList.length} / ${posture.totalAssets} 台 · 待治 ${posture.unresolvedIpCount}`
                  : `共 ${filteredIpList.length} 台 · 待治 ${posture.unresolvedIpCount}`}
              </span>

              {subnetFilter !== 'all' && (
                <button
                  type="button"
                  onClick={() => setSubnetFilter('all')}
                  title="点击清除网段筛选"
                  className="inline-flex items-center gap-1 h-[24px] px-2 rounded-lg bg-violet-500/10 dark:bg-violet-500/15 border border-violet-400/35 text-[11px] font-mono font-medium text-violet-700 dark:text-violet-300 hover:bg-violet-500/15 transition-colors whitespace-nowrap"
                >
                  <span>网段 {subnetFilter}</span>
                  <X className="w-3 h-3 shrink-0" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <AegisInput
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索 IP、主机名、CVE 或端口"
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                onClear={() => setSearch('')}
                containerClassName="w-60 sm:w-64"
              />

              <AegisSelect
                value={sortBy}
                onChange={(val) =>
                  setSortBy(val as 'risk' | 'linked-vulns' | 'count')
                }
                variant="standard"
                options={[
                  { value: 'risk', label: '按风险值降序' },
                  { value: 'count', label: '按待治风险项' },
                  { value: 'linked-vulns', label: '按关联漏洞数' },
                ]}
                className="w-[138px]"
              />
            </div>
          </div>

          {/* 第二排：去繁留简多维筛选（两高一弱分段切换 + 核心属性下拉 + 视图范围切换与一键重置） */}
          <div className="px-4 py-2.5 border-t border-slate-200/70 dark:border-white/[0.06] bg-slate-50/45 dark:bg-white/[0.015] rounded-b-2xl flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <div
                role="group"
                aria-label="两高一弱风险维度筛选"
                className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]"
              >
                {(
                  [
                    {
                      id: 'key-vuln',
                      label: '关键漏洞',
                      active: filterKeyVuln,
                      toggle: () => setFilterKeyVuln((v) => !v),
                    },
                    {
                      id: 'high-port',
                      label: '高危端口',
                      active: filterHighPort,
                      toggle: () => setFilterHighPort((v) => !v),
                    },
                    {
                      id: 'weak-pwd',
                      label: '弱口令',
                      active: filterWeakPwd,
                      toggle: () => setFilterWeakPwd((v) => !v),
                    },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={item.active}
                    onClick={item.toggle}
                    className={`h-[27px] px-2.5 rounded-[9px] text-xs inline-flex items-center gap-1 transition-all duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                      item.active
                        ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                        : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/60 dark:hover:bg-white/[0.04]'
                    }`}
                  >
                    {item.active && <Check className="w-3 h-3 shrink-0" />}
                    <span>{item.label}</span>
                  </button>
                ))}
              </div>

              <span className="hidden sm:block h-4 w-px bg-slate-200/85 dark:bg-white/[0.08] mx-0.5" />

              <div className="flex flex-wrap items-center gap-1.5">
                <AegisSelect
                  value={vulnLevelFilter}
                  active={vulnLevelFilter !== 'all'}
                  onChange={(val) => setVulnLevelFilter(val as 'all' | VulnLevel)}
                  variant="standard"
                  options={[
                    { value: 'all', label: '漏洞等级' },
                    { value: 'key-vuln', label: '关键漏洞' },
                    { value: 'urgent', label: '紧急' },
                    { value: 'high', label: '高危' },
                    { value: 'medium', label: '中危' },
                    { value: 'low', label: '低危' },
                  ]}
                  className="w-[110px]"
                />

                <AegisSelect
                  value={portTypeFilter}
                  active={portTypeFilter !== 'all'}
                  onChange={(val) => setPortTypeFilter(val as 'all' | PortType)}
                  variant="standard"
                  options={[
                    { value: 'all', label: '端口类型' },
                    { value: '缓存中间件', label: '缓存中间件' },
                    { value: '数据库', label: '数据库' },
                    { value: '远程管理', label: '远程管理' },
                    { value: '容器编排', label: '容器编排' },
                    { value: 'Web服务', label: 'Web服务' },
                  ]}
                  className="w-[116px]"
                />

                <div
                  role="tablist"
                  aria-label="Agent 安装状态筛选"
                  className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]"
                >
                  {(
                    [
                      { id: 'all', label: '全部' },
                      { id: 'installed', label: '已安装 Agent' },
                    ] as const
                  ).map((tab) => {
                    const active = agentFilter === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setAgentFilter(tab.id)}
                        className={`h-[27px] px-2.5 rounded-[9px] text-xs inline-flex items-center gap-1 transition-all duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                          active
                            ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                            : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100 hover:bg-white/60 dark:hover:bg-white/[0.04]'
                        }`}
                      >
                        <span>{tab.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                aria-pressed={onlyUnresolved}
                onClick={() => setOnlyUnresolved((v) => !v)}
                className={`h-[31px] px-2.5 rounded-xl border text-xs font-medium inline-flex items-center gap-1.5 transition-all duration-150 whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                  onlyUnresolved
                    ? 'bg-violet-50/80 dark:bg-violet-500/15 border-violet-400/75 dark:border-violet-400/50 text-violet-700 dark:text-violet-200'
                    : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {onlyUnresolved && <Check className="w-3 h-3 shrink-0" />}
                <span>
                  {onlyUnresolved ? `仅待治 · ${posture.unresolvedIpCount}` : '仅待治'}
                </span>
              </button>

              <button
                type="button"
                aria-pressed={showAllInCard}
                onClick={() => setShowAllInCard((v) => !v)}
                className={`h-[31px] px-2.5 rounded-xl border text-xs font-medium inline-flex items-center gap-1.5 transition-all duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
                  showAllInCard
                    ? 'bg-violet-50/80 dark:bg-violet-500/15 border-violet-400/75 dark:border-violet-400/50 text-violet-700 dark:text-violet-200'
                    : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {showAllInCard ? (
                  <Eye className="w-3.5 h-3.5 shrink-0" />
                ) : (
                  <EyeOff className="w-3.5 h-3.5 shrink-0 text-slate-400 dark:text-slate-500" />
                )}
                <span>显示已处置</span>
              </button>

              {hasFilters && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="h-[31px] px-2.5 rounded-xl text-xs font-medium inline-flex items-center gap-1 text-slate-500 hover:text-violet-700 dark:text-slate-400 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap shrink-0 tabular-nums"
                >
                  <RotateCcw className="w-3 h-3 shrink-0" />
                  <span>{activeFilterCount > 1 ? `重置 (${activeFilterCount})` : '重置'}</span>
                </button>
              )}
            </div>
          </div>
        </div>

        {/* 资产治理卡片列表与全屏单 IP 专注工作台 */}
        {(() => {
          const renderAssetGovernanceBody = (
            asset: IpRiskAsset,
            metrics: ReturnType<typeof computeAssetMetrics>,
            isTracked: boolean,
            inFullscreen = false
          ) => {
            const openPortsList = asset.ports.filter((p) => p.status === 'exposed');
            const cardFocus = cardFocusMap[asset.id] || 'all';
            const expandedLists = cardExpandedListsMap[asset.id] || {};

            // 已收敛的端口不出现在两高一弱高危端口列表中
            const visiblePorts = openPortsList;
            const sortedVulns = sortAssetVulns(asset.vulns);
            const keyVulnsList = sortedVulns.filter((v) => v.severity === 'key-vuln');
            const baseVisibleVulns = showAllInCard
              ? keyVulnsList
              : keyVulnsList.filter((v) => v.status === 'open' || v.status === 'mitigated');
            const filteredVulns = baseVisibleVulns;
            const convergedKeyVulnCount = keyVulnsList.filter(
              (v) => v.status === 'converged'
            ).length;
            const visibleWeak = showAllInCard
              ? asset.weakPasswords
              : asset.weakPasswords.filter((w) => w.status === 'open');

            const unnotifiedWeakCount = asset.weakPasswords.filter(
              (w) => w.status === 'open' && !w.notified
            ).length;

            const PORT_CAP = 3;
            const VULN_CAP = 4;
            const WEAK_CAP = 4;

            const portsExpanded =
              inFullscreen || cardFocus === 'ports' || Boolean(expandedLists.ports);
            const vulnsExpanded =
              inFullscreen || cardFocus === 'vulns' || Boolean(expandedLists.vulns);
            const weakExpanded =
              inFullscreen || cardFocus === 'weak' || Boolean(expandedLists.weak);

            const displayedPorts = portsExpanded
              ? visiblePorts
              : visiblePorts.slice(0, PORT_CAP);
            const displayedVulns = vulnsExpanded
              ? filteredVulns
              : filteredVulns.slice(0, VULN_CAP);
            const displayedWeak = weakExpanded
              ? visibleWeak
              : visibleWeak.slice(0, WEAK_CAP);

            const tabsList = [
              {
                id: 'all' as const,
                label: '全部维度',
                count: visiblePorts.length + baseVisibleVulns.length + visibleWeak.length,
              },
              { id: 'vulns' as const, label: '关键漏洞', count: baseVisibleVulns.length },
              { id: 'ports' as const, label: '高危端口', count: visiblePorts.length },
              { id: 'weak' as const, label: '弱口令', count: visibleWeak.length },
            ];

            return (
              <>
                {/* 展开态统一调度栏 */}
                <div className="px-5 py-3 bg-slate-50/75 dark:bg-white/[0.02] border-b border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-3">
                  <div className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-200/60 dark:bg-white/[0.05] overflow-x-auto max-w-full">
                    {tabsList.map((tab) => {
                      const active = cardFocus === tab.id;
                      return (
                        <button
                          key={tab.id}
                          type="button"
                          onClick={() =>
                            setCardFocusMap((prev) => ({
                              ...prev,
                              [asset.id]: tab.id,
                            }))
                          }
                          className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 transition-colors tabular-nums ${
                            active
                              ? 'bg-white dark:bg-[#1E2942] text-slate-900 dark:text-white shadow-xs'
                              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                          }`}
                        >
                          {tab.label}
                          <span
                            className={`ml-1.5 font-mono text-[11px] ${
                              active
                                ? 'text-violet-600 dark:text-violet-300'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                          >
                            {tab.count}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {!inFullscreen && (
                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <button
                        type="button"
                        onClick={() => {
                          setTrackedAssetId(asset.id);
                          pushToast(
                            'info',
                            `已在 2.5D 拓扑锁定 ${asset.ip}`,
                            '顶部外部穿透路径已切换至该节点的实时映射链。'
                          );
                        }}
                        className={`inline-flex items-center gap-1 font-medium whitespace-nowrap transition-colors ${
                          isTracked
                            ? 'text-violet-700 dark:text-violet-300'
                            : 'text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300'
                        }`}
                      >
                        <Radar className="w-3.5 h-3.5" />
                        <span>{isTracked ? '拓扑已追踪' : '追踪攻击路径'}</span>
                      </button>

                      <span className="text-slate-300 dark:text-slate-600">·</span>

                      <button
                        type="button"
                        onClick={() => handleCopyRemediationChecklist(asset)}
                        className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 font-medium whitespace-nowrap"
                      >
                        <Copy className="w-3.5 h-3.5" />
                        <span>复制整改清单</span>
                      </button>

                      <span className="text-slate-300 dark:text-slate-600">·</span>

                      <button
                        type="button"
                        onClick={() => openFullscreenAsset(asset.id)}
                        className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 font-medium whitespace-nowrap"
                      >
                        <FullscreenFocusIcon className="w-3.5 h-3.5" />
                        <span>全屏专注</span>
                      </button>

                      <span className="hidden sm:inline text-slate-300 dark:text-slate-600">
                        ·
                      </span>

                      <div className="flex items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                        <span>
                          闭环{' '}
                          <strong className="font-mono font-semibold text-slate-700 dark:text-slate-200">
                            {metrics.handledRiskItems}/{metrics.totalRiskItems}
                          </strong>
                        </span>
                        <div className="w-20 h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.08] overflow-hidden">
                          <div
                            style={{ width: `${metrics.completionPct}%` }}
                            className={`h-full rounded-full transition-all duration-300 ${
                              metrics.completionPct === 100
                                ? 'bg-emerald-500'
                                : 'bg-violet-500'
                            }`}
                          />
                        </div>
                        <span className="font-mono text-slate-400 dark:text-slate-500">
                          {metrics.completionPct}%
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                  {/* 分层发丝线治理工作区（单层平铺，无嵌套框） */}
                  <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                    {/* 带 1：关键漏洞（仅展示关键漏洞，下发检测/阻断规则 · 端口收敛同步标记为暴露面已收敛） */}
                    {(cardFocus === 'all' || cardFocus === 'vulns') && (
                      <div className="px-5 py-4 space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2.5">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <Flame className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                            <span className="font-semibold text-slate-800 dark:text-slate-100">
                              关键漏洞
                            </span>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                              共 {keyVulnsList.length} 项
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {metrics.openKeyVulnCount > 1 && (
                              <AegisButton
                                variant="danger"
                                size="table"
                                leftIcon={<ShieldCheck className="w-3 h-3" />}
                                onClick={() => handleBlockAllKeyVulns(asset.id)}
                              >
                                一键阻断关键漏洞 ({metrics.openKeyVulnCount})
                              </AegisButton>
                            )}
                          </div>
                        </div>

                        {filteredVulns.length === 0 ? (
                          <p className="text-xs text-emerald-600 dark:text-emerald-400 py-1">
                            {keyVulnsList.length === 0
                              ? '该节点未检出关键漏洞'
                              : '当前关键漏洞均已验证修复或收敛暴露面'}
                          </p>
                        ) : (
                          <>
                            <div
                              className={`divide-y divide-slate-200/70 dark:divide-white/[0.06] border-t border-slate-200/70 dark:border-white/[0.06] ${
                                !inFullscreen && vulnsExpanded && filteredVulns.length > 5
                                  ? 'max-h-[420px] overflow-y-auto workspace-scroll pr-1'
                                  : ''
                              }`}
                            >
                              {displayedVulns.map((vuln) => {
                                const ruleType = getVulnRuleType(vuln);
                                const statusText = vuln.lifecycleState || '未处置';
                                const isConvergedOrFixed =
                                  statusText === '暴露面已收敛' || statusText === '已修复';
                                const isRuleDispatched = statusText === '已下发规则';
                                const isRuleMenuOpen =
                                  rulePickerMenu?.assetId === asset.id &&
                                  rulePickerMenu?.vulnId === vuln.id;

                                return (
                                  <div
                                    key={vuln.id}
                                    className="py-3.5 px-2.5 -mx-2.5 rounded-lg flex flex-col lg:flex-row lg:items-start justify-between gap-4 transition-colors hover:bg-slate-50/80 dark:hover:bg-white/[0.02]"
                                  >
                                    <div className="min-w-0 flex-1 space-y-2">
                                      {/* 第 1 层：漏洞名称 + 漏洞编号 */}
                                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                                        <h4 className="text-[13.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                                          {vuln.title}
                                        </h4>
                                        <span className="font-mono text-xs font-medium text-slate-500 dark:text-slate-400 tabular-nums">
                                          {vuln.cve}
                                        </span>
                                      </div>

                                      {/* 第 2 层：漏洞描述 + 修复建议 */}
                                      <div className="space-y-1 text-xs leading-relaxed">
                                        <p className="text-slate-600 dark:text-slate-300">
                                          <span className="text-slate-400 dark:text-slate-500 mr-1.5">
                                            漏洞描述
                                          </span>
                                          {vuln.description}
                                        </p>
                                        <p className="text-slate-600 dark:text-slate-300">
                                          <span className="text-slate-400 dark:text-slate-500 mr-1.5">
                                            修复建议
                                          </span>
                                          {vuln.remediation}
                                        </p>
                                      </div>

                                      {/* 第 3 层：端口号 · 漏洞状态 · 规则类型 */}
                                      <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5 pt-0.5 text-[11.5px]">
                                        <div className="inline-flex items-center gap-1.5">
                                          <span className="text-slate-400 dark:text-slate-500">
                                            端口
                                          </span>
                                          <span className="font-mono font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                                            {vuln.linkedPort ? `:${vuln.linkedPort}` : '通用组件'}
                                          </span>
                                        </div>

                                        <span className="text-slate-200 dark:text-white/10">|</span>

                                        <div className="inline-flex items-center gap-1.5">
                                          <span className="text-slate-400 dark:text-slate-500">
                                            漏洞状态
                                          </span>
                                          <span
                                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-medium ${
                                              isConvergedOrFixed
                                                ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                                : isRuleDispatched
                                                ? 'bg-violet-500/10 text-violet-700 dark:text-violet-300'
                                                : 'bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300'
                                            }`}
                                          >
                                            <span
                                              className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                                                isConvergedOrFixed
                                                  ? 'bg-emerald-500'
                                                  : isRuleDispatched
                                                  ? 'bg-violet-500'
                                                  : 'bg-slate-400 dark:bg-slate-500'
                                              }`}
                                            />
                                            {statusText}
                                          </span>
                                        </div>

                                        <span className="text-slate-200 dark:text-white/10">|</span>

                                        <div className="inline-flex items-center gap-1.5">
                                          <span className="text-slate-400 dark:text-slate-500">
                                            规则类型
                                          </span>
                                          <span
                                            className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] ${
                                              ruleType === '阻断'
                                                ? 'font-semibold bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                                                : ruleType === '告警'
                                                ? 'font-semibold bg-amber-500/12 text-amber-700 dark:text-amber-300'
                                                : 'font-normal bg-slate-100 dark:bg-white/[0.06] text-slate-400 dark:text-slate-500'
                                            }`}
                                          >
                                            {ruleType}
                                          </span>
                                        </div>

                                        {vuln.lastVerifyResult === 'still-exists' &&
                                          (vuln.status === 'open' || vuln.status === 'mitigated') && (
                                            <>
                                              <span className="text-slate-200 dark:text-white/10">
                                                |
                                              </span>
                                              <span className="text-[11px] font-medium text-amber-600 dark:text-amber-400">
                                                验证结果：存在漏洞（{vuln.lastVerifyAt || '刚刚'}）
                                              </span>
                                            </>
                                          )}
                                      </div>
                                    </div>

                                    {/* 右侧动作区：单一规则动作按钮 + 无图标「验证」按钮 */}
                                    <div className="shrink-0 flex flex-wrap items-center justify-end gap-2 lg:pt-0.5">
                                      {vuln.status === 'converged' ? (
                                        <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400">
                                          <CheckCircle2 className="w-3.5 h-3.5" />
                                          <span>已收敛</span>
                                        </span>
                                      ) : vuln.status === 'resolved' ? (
                                        <div className="inline-flex items-center gap-1.5">
                                          <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                                            <CheckCircle2 className="w-3.5 h-3.5" />
                                            <span>已修复</span>
                                          </span>
                                          <button
                                            type="button"
                                            title="撤回状态"
                                            onClick={() => handleUndoVulnAction(asset.id, vuln.id)}
                                            className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                                          >
                                            <Undo2 className="w-3 h-3" />
                                          </button>
                                        </div>
                                      ) : (
                                        <>
                                          <button
                                            type="button"
                                            data-rule-picker="true"
                                            aria-haspopup="menu"
                                            aria-expanded={isRuleMenuOpen}
                                            onClick={(e) =>
                                              handleToggleRulePicker(e, asset.id, vuln.id)
                                            }
                                            className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium whitespace-nowrap transition-colors border ${
                                              vuln.ruleAction === 'block'
                                                ? 'bg-emerald-500/10 border-emerald-300/80 dark:border-emerald-500/35 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/18'
                                                : vuln.ruleAction === 'alert'
                                                ? 'bg-amber-500/10 border-amber-300/80 dark:border-amber-500/35 text-amber-700 dark:text-amber-300 hover:bg-amber-500/18'
                                                : 'bg-gradient-to-b from-violet-500 via-violet-600 to-purple-700 hover:from-violet-500 hover:to-purple-600 text-white border-violet-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.34),0_4px_12px_-4px_rgba(124,58,237,0.45)]'
                                            }`}
                                          >
                                            <span>
                                              {vuln.ruleAction === 'block'
                                                ? '规则：阻断'
                                                : vuln.ruleAction === 'alert'
                                                ? '规则：告警'
                                                : '下发规则'}
                                            </span>
                                            <ChevronDown
                                              className={`w-3 h-3 transition-transform duration-150 ${
                                                isRuleMenuOpen ? 'rotate-180' : ''
                                              }`}
                                            />
                                          </button>

                                          <AegisButton
                                            variant="outline"
                                            size="table"
                                            onClick={() => handleOpenVerifyModal(asset.id, vuln.id)}
                                          >
                                            验证
                                          </AegisButton>
                                        </>
                                      )}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>

                            {cardFocus === 'all' && filteredVulns.length > VULN_CAP && (
                              <button
                                type="button"
                                onClick={() =>
                                  setCardExpandedListsMap((prev) => ({
                                    ...prev,
                                    [asset.id]: {
                                      ...prev[asset.id],
                                      vulns: !prev[asset.id]?.vulns,
                                    },
                                  }))
                                }
                                className="inline-flex items-center gap-1 text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline underline-offset-2"
                              >
                                <ChevronDown
                                  className={`w-3.5 h-3.5 transition-transform ${
                                    vulnsExpanded ? 'rotate-180' : ''
                                  }`}
                                />
                                <span>
                                  {vulnsExpanded
                                    ? '收起部分关键漏洞'
                                    : `展开其余 ${filteredVulns.length - VULN_CAP} 项关键漏洞（已按 CVSS 排序）`}
                                </span>
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    )}

                    {/* 带 2：高危端口（基于微隔离与 Neo4j 流量基线收敛） */}
                    {(cardFocus === 'all' || cardFocus === 'ports') && (
                      <div className="px-5 py-4 space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <Network className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                            <span className="font-semibold text-slate-800 dark:text-slate-100">
                              高危端口 · 微隔离收敛
                            </span>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                              共 {visiblePorts.length} 个
                            </span>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span
                              className={`text-[11px] font-medium ${
                                asset.agentInstalled
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-amber-600 dark:text-amber-400'
                              }`}
                            >
                              {asset.agentInstalled
                                ? '已安装 Agent（推荐微隔离）'
                                : '未安装 Agent（点击端口「微隔离收敛」安装后可收敛）'}
                            </span>
                          </div>

                          {metrics.openPortsCount > 1 && asset.agentInstalled && (
                            <AegisButton
                              variant="primary"
                              size="table"
                              leftIcon={<ShieldBan className="w-3 h-3" />}
                              onClick={() => openMicroSegForAssetPorts(asset.id)}
                            >
                              全端口微隔离收敛 ({metrics.openPortsCount})
                            </AegisButton>
                          )}
                        </div>

                        {visiblePorts.length === 0 ? (
                          <p className="text-xs text-emerald-600 dark:text-emerald-400 py-1">
                            当前没有待收敛的高危端口
                          </p>
                        ) : (
                          <>
                            <div
                              className={`grid grid-cols-1 md:grid-cols-2 ${
                                !inFullscreen || fullscreenTopologyCollapsed
                                  ? 'xl:grid-cols-3'
                                  : '2xl:grid-cols-3'
                              } gap-3 ${
                                !inFullscreen && portsExpanded && visiblePorts.length > 9
                                  ? 'max-h-[360px] overflow-y-auto workspace-scroll pr-1'
                                  : ''
                              }`}
                            >
                              {displayedPorts.map((port) => {
                                const portInfo = getPortDisplayMeta(port, asset);
                                const publicEndpointCount = port.publicEndpoints?.length ?? 0;
                                const isExposurePopoverOpen =
                                  portExposurePopover?.assetId === asset.id &&
                                  portExposurePopover.portId === port.id &&
                                  portExposurePopover.inFullscreen === inFullscreen;
                                const linkedSet = new Set(port.linkedVulnIds);
                                const portVulns = sortAssetVulns(
                                  asset.vulns.filter((v) => linkedSet.has(v.id))
                                );
                                const isVulnPopoverOpen =
                                  portVulnPopover?.assetId === asset.id &&
                                  portVulnPopover?.portId === port.id;

                                return (
                                  <div
                                    key={port.id}
                                    className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] hover:border-slate-300/90 dark:hover:border-white/[0.14] px-4 py-3.5 flex flex-col justify-between gap-3 transition-colors"
                                  >
                                    <div className="space-y-2.5">
                                      {/* 头部：端口号 + 暴露标签 + 微隔离收敛按钮 */}
                                      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
                                        <div className="flex items-center gap-2 min-w-0">
                                          <span className="font-mono text-[16px] font-semibold text-slate-900 dark:text-white tabular-nums tracking-tight">
                                            :{port.port}
                                          </span>
                                          {publicEndpointCount > 0 ? (
                                            <button
                                              type="button"
                                              data-port-exposure-popover
                                              aria-haspopup="dialog"
                                              aria-expanded={isExposurePopoverOpen}
                                              aria-controls={isExposurePopoverOpen ? 'port-exposure-popover' : undefined}
                                              aria-label={`端口 ${port.port} 互联网暴露，${publicEndpointCount} 个公网入口`}
                                              onClick={(e) => togglePortExposurePopover(e.currentTarget, asset.id, port.id, inFullscreen)}
                                              className="inline-flex min-h-6 items-center gap-1 whitespace-nowrap rounded-md bg-rose-500/10 px-1.5 text-[11px] font-medium text-rose-700 hover:bg-rose-500/20 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rose-600 aria-expanded:bg-rose-500/20 dark:text-rose-300 dark:focus-visible:outline-rose-400"
                                            >
                                              <Globe className="h-3 w-3 shrink-0" aria-hidden="true" />
                                              互联网暴露
                                            </button>
                                          ) : port.status === 'exposed' &&
                                            portVulns.some((v) => v.status === 'open') ? (
                                            <span
                                              title="无互联网直连入口，但端口未做微隔离且关联未修复漏洞，仍存在同机跳板或内网横向攻击风险"
                                              className="inline-flex min-h-6 items-center whitespace-nowrap rounded-md bg-amber-500/10 px-1.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
                                            >
                                              无公网 · 横向风险
                                            </span>
                                          ) : port.status === 'converged' ? (
                                            <span className="inline-flex min-h-6 items-center whitespace-nowrap rounded-md bg-emerald-500/10 px-1.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                                              无公网 · 已微隔离
                                            </span>
                                          ) : (
                                            <span className="text-[11px] whitespace-nowrap text-slate-500 dark:text-slate-400">
                                              无公网暴露
                                            </span>
                                          )}
                                        </div>

                                        <AegisButton
                                          variant="primary"
                                          size="table"
                                          leftIcon={<ShieldBan className="w-3 h-3" />}
                                          onClick={() =>
                                            openMicroSegForSinglePort(asset.id, port.id)
                                          }
                                        >
                                          微隔离收敛
                                        </AegisButton>
                                      </div>

                                      {/* 属性网格：服务 · 协议 · 版本号 */}
                                      <div className="grid grid-cols-3 gap-2 rounded-lg bg-white/85 dark:bg-[#0F172A]/55 border border-slate-200/65 dark:border-white/[0.06] px-2.5 py-2">
                                        <div className="min-w-0">
                                          <span className="block text-[10.5px] text-slate-400 dark:text-slate-500">
                                            服务
                                          </span>
                                          <span
                                            className="mt-0.5 block text-xs font-medium text-slate-800 dark:text-slate-100 truncate"
                                            title={portInfo.service}
                                          >
                                            {portInfo.service}
                                          </span>
                                        </div>
                                        <div className="min-w-0">
                                          <span className="block text-[10.5px] text-slate-400 dark:text-slate-500">
                                            协议
                                          </span>
                                          <span
                                            className="mt-0.5 block font-mono text-[11.5px] font-medium text-slate-700 dark:text-slate-200 truncate"
                                            title={portInfo.protocol}
                                          >
                                            {portInfo.protocol}
                                          </span>
                                        </div>
                                        <div className="min-w-0">
                                          <span className="block text-[10.5px] text-slate-400 dark:text-slate-500">
                                            版本号
                                          </span>
                                          <span
                                            className="mt-0.5 block font-mono text-[11.5px] font-medium text-slate-700 dark:text-slate-200 truncate tabular-nums"
                                            title={portInfo.version}
                                          >
                                            {portInfo.version}
                                          </span>
                                        </div>
                                      </div>

                                      {/* 漏洞数量（点击弹出 Popover 查看明细） */}
                                      <div className="flex items-center justify-between gap-2 text-xs">
                                        <span className="text-slate-400 dark:text-slate-500">
                                          端口漏洞
                                        </span>
                                        <button
                                          type="button"
                                          data-port-vuln-popover="true"
                                          disabled={portVulns.length === 0}
                                          onClick={(e) =>
                                            handleTogglePortVulnPopover(e, asset.id, port.id)
                                          }
                                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-xs font-medium transition-colors tabular-nums ${
                                            portVulns.length > 0
                                              ? isVulnPopoverOpen
                                                ? 'bg-violet-600 text-white'
                                                : 'bg-violet-500/10 hover:bg-violet-500/18 text-violet-700 dark:text-violet-300 cursor-pointer'
                                              : 'bg-slate-100 dark:bg-white/[0.05] text-slate-400 dark:text-slate-500 cursor-default'
                                          }`}
                                        >
                                          <span className="font-mono font-semibold">
                                            {portVulns.length}
                                          </span>
                                          <span>个漏洞</span>
                                          {portVulns.length > 0 && (
                                            <ChevronDown
                                              className={`w-3 h-3 transition-transform duration-150 ${
                                                isVulnPopoverOpen ? 'rotate-180' : ''
                                              }`}
                                            />
                                          )}
                                        </button>
                                      </div>
                                    </div>

                                    {/* 底部：处置建议 */}
                                    <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06]">
                                      <span className="text-slate-400 dark:text-slate-500 mr-1">
                                        建议：
                                      </span>
                                      <span className="text-slate-600 dark:text-slate-300">
                                        {port.remediation}
                                      </span>
                                    </p>
                                  </div>
                                );
                              })}
                            </div>

                            {cardFocus === 'all' && visiblePorts.length > PORT_CAP && (
                              <button
                                type="button"
                                onClick={() =>
                                  setCardExpandedListsMap((prev) => ({
                                    ...prev,
                                    [asset.id]: {
                                      ...prev[asset.id],
                                      ports: !prev[asset.id]?.ports,
                                    },
                                  }))
                                }
                                className="inline-flex items-center gap-1 text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline underline-offset-2"
                              >
                                <ChevronDown
                                  className={`w-3.5 h-3.5 transition-transform ${
                                    portsExpanded ? 'rotate-180' : ''
                                  }`}
                                />
                                <span>
                                  {portsExpanded
                                    ? '收起部分高危端口'
                                    : `展开其余 ${visiblePorts.length - PORT_CAP} 个高危端口`}
                                </span>
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    )}

                    {/* 带 3：弱口令 */}
                    {(cardFocus === 'all' || cardFocus === 'weak') && (
                      <div className="px-5 py-4 space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 text-xs">
                            <KeyRound className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                            <span className="font-semibold text-slate-800 dark:text-slate-100">
                              弱口令
                            </span>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                              共 {asset.weakPasswords.length} 项
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {unnotifiedWeakCount > 1 && (
                              <AegisButton
                                variant="outline"
                                size="table"
                                leftIcon={<BellRing className="w-3 h-3" />}
                                onClick={() => handleNotifyAllWeakPwds(asset.id)}
                              >
                                全部通知改密 ({unnotifiedWeakCount})
                              </AegisButton>
                            )}
                          </div>
                        </div>

                        {visibleWeak.length === 0 ? (
                          <p className="text-xs text-slate-500 dark:text-slate-400 py-1">
                            {asset.weakPasswords.length === 0
                              ? '该节点未检出弱口令风险'
                              : '所有弱口令风险已验证关闭'}
                          </p>
                        ) : (
                          <>
                            <div
                              className={`grid grid-cols-1 lg:grid-cols-2 gap-3 ${
                                !inFullscreen && weakExpanded && visibleWeak.length > 6
                                  ? 'max-h-[360px] overflow-y-auto workspace-scroll pr-1'
                                  : ''
                              }`}
                            >
                              {displayedWeak.map((weak) => {
                                const isRevealed = Boolean(revealedSecretIds[weak.id]);
                                const isResolved = weak.status === 'resolved';
                                return (
                                  <div
                                    key={weak.id}
                                    className={`rounded-xl px-4 py-3 flex flex-col justify-between gap-2.5 transition-colors ${
                                      isResolved
                                        ? 'bg-emerald-500/[0.045] dark:bg-emerald-500/[0.06]'
                                        : 'bg-slate-50/85 dark:bg-white/[0.03]'
                                    }`}
                                  >
                                    <div className="space-y-1.5">
                                      <div className="flex items-start justify-between gap-3">
                                        <p className="text-xs font-medium text-slate-900 dark:text-white leading-snug">
                                          {weak.title}
                                        </p>

                                        <div className="flex items-center gap-1.5 shrink-0">
                                          {isResolved ? (
                                            <div className="inline-flex items-center gap-1.5">
                                              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                                                <CheckCircle2 className="w-3.5 h-3.5" />
                                                <span>已验证关闭</span>
                                              </span>
                                              <button
                                                type="button"
                                                title="重新打开弱口令风险"
                                                onClick={() => handleUndoWeakPwd(asset.id, weak.id)}
                                                className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                                              >
                                                <Undo2 className="w-3 h-3" />
                                              </button>
                                            </div>
                                          ) : (
                                            <>
                                              <AegisButton
                                                variant={weak.notified ? 'subtle' : 'default'}
                                                size="table"
                                                leftIcon={<BellRing className="w-3 h-3" />}
                                                onClick={() =>
                                                  handleNotifyWeakPwd(asset.id, weak.id)
                                                }
                                              >
                                                {weak.notified ? '已通知' : '通知改密'}
                                              </AegisButton>
                                              <AegisButton
                                                variant="outline"
                                                size="table"
                                                onClick={() => handleOpenVerifyModal(asset.id, weak.id, 'weak-password')}
                                              >
                                                验证
                                              </AegisButton>
                                            </>
                                          )}
                                        </div>
                                      </div>

                                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                                        <span>账号: {weak.account}</span>
                                        <span className="text-slate-300 dark:text-slate-600">·</span>
                                        <span>{weak.protocol}</span>
                                        <span className="text-slate-300 dark:text-slate-600">·</span>
                                        <span className="inline-flex items-center gap-1">
                                          口令: {isRevealed ? weak.rawSecret : weak.maskedSecret}
                                          <button
                                            type="button"
                                            aria-label={isRevealed ? '隐藏弱口令' : '查看弱口令'}
                                            onClick={() =>
                                              setRevealedSecretIds((prev) => ({
                                                ...prev,
                                                [weak.id]: !prev[weak.id],
                                              }))
                                            }
                                            className="text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
                                          >
                                            {isRevealed ? (
                                              <EyeOff className="w-3 h-3" />
                                            ) : (
                                              <Eye className="w-3 h-3" />
                                            )}
                                          </button>
                                        </span>
                                      </div>
                                    </div>

                                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed pt-2 border-t border-slate-200/60 dark:border-white/[0.06]">
                                      整改：{weak.remediation}
                                    </p>
                                  </div>
                                );
                              })}
                            </div>

                            {cardFocus === 'all' && visibleWeak.length > WEAK_CAP && (
                              <button
                                type="button"
                                onClick={() =>
                                  setCardExpandedListsMap((prev) => ({
                                    ...prev,
                                    [asset.id]: {
                                      ...prev[asset.id],
                                      weak: !prev[asset.id]?.weak,
                                    },
                                  }))
                                }
                                className="inline-flex items-center gap-1 text-xs font-medium text-violet-700 dark:text-violet-300 hover:underline underline-offset-2"
                              >
                                <ChevronDown
                                  className={`w-3.5 h-3.5 transition-transform ${
                                    weakExpanded ? 'rotate-180' : ''
                                  }`}
                                />
                                <span>
                                  {weakExpanded
                                    ? '收起部分弱口令'
                                    : `展开其余 ${visibleWeak.length - WEAK_CAP} 项弱口令`}
                                </span>
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    )}

                    {/* 带 4：最新治理审计记录 */}
                    {asset.logs.length > 0 && (
                      <div className="px-5 py-2.5 bg-slate-50/60 dark:bg-white/[0.015] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                        <div className="flex items-center gap-2 min-w-0">
                          <History className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          <span className="font-mono text-slate-400 dark:text-slate-500 shrink-0 tabular-nums">
                            {asset.logs[0].time}
                          </span>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="font-medium text-slate-700 dark:text-slate-300 shrink-0">
                            {asset.logs[0].operator}
                          </span>
                          <span className="truncate">{asset.logs[0].action}</span>
                        </div>
                        <span className="font-mono text-slate-400 dark:text-slate-500 shrink-0 tabular-nums">
                          共 {asset.logs.length} 条处置记录
                        </span>
                      </div>
                    )}
                  </div>
                </>
              );
            };

            return (
              <>
                {filteredIpList.length === 0 ? (
                  <div className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] p-8">
                    <AegisEmptyState
                      variant="inline"
                      title="没有符合筛选条件的公网暴露资产"
                      description="尝试清除风险维度、端口类型或 Agent 状态筛选，恢复展示全部纳管主机。"
                      actionLabel={hasFilters ? '重置全部筛选' : undefined}
                      onAction={hasFilters ? resetFilters : undefined}
                    />
                  </div>
                ) : (
                  <div className="space-y-4 pt-2 pr-2">
                    {paginatedIpList.map(({ asset, metrics }) => {
                  const isExpanded = expandedAssetId === asset.id;
                  const isTracked = trackedAssetEntry.asset.id === asset.id;

                  return (
                    <article
                      key={asset.id}
                      id={`asset-card-${asset.id}`}
                      className={`relative group/card rounded-2xl bg-white/95 dark:bg-[#161F33]/90 backdrop-blur-xl border transition-all duration-150 ${
                        isExpanded
                          ? 'border-violet-500/70 dark:border-violet-400/55 shadow-[0_12px_32px_-16px_rgba(124,58,237,0.22)]'
                          : isTracked
                          ? 'border-violet-300/85 dark:border-violet-500/40 shadow-[0_8px_24px_-16px_rgba(124,58,237,0.16)]'
                          : 'border-slate-200/90 dark:border-white/[0.08] hover:border-slate-300 hover:shadow-[0_8px_24px_-16px_rgba(15,23,42,0.12)] dark:hover:border-white/[0.16]'
                      }`}
                    >
                      {/* 卡片右上角悬浮全屏按钮（圆形角标略微探出边角，悬停显露文字提示） */}
                      <div className="absolute -top-2.5 -right-2.5 z-10 group/fs flex items-center">
                        <span className="pointer-events-none mr-1.5 px-2 py-0.5 rounded-md bg-slate-900/90 dark:bg-slate-800 text-white text-[11px] font-medium whitespace-nowrap shadow-sm opacity-0 translate-x-1 group-hover/fs:opacity-100 group-hover/fs:translate-x-0 transition-all duration-150">
                          全屏专注
                        </span>
                        <button
                          type="button"
                          aria-label={`全屏专注处置 ${asset.ip}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            openFullscreenAsset(asset.id);
                          }}
                          className="w-7 h-7 rounded-full flex items-center justify-center bg-white/95 dark:bg-[#1B263B] border border-slate-200/95 dark:border-white/[0.15] text-slate-500 dark:text-slate-300 hover:bg-violet-600 hover:border-violet-600 hover:text-white dark:hover:bg-violet-500 dark:hover:border-violet-400 shadow-[0_4px_12px_-2px_rgba(15,23,42,0.14)] dark:shadow-[0_4px_14px_-2px_rgba(0,0,0,0.5)] hover:shadow-[0_6px_16px_-2px_rgba(124,58,237,0.38)] hover:scale-105 transition-all duration-150"
                        >
                          <FullscreenFocusIcon className="w-3.5 h-3.5" />
                        </button>
                      </div>

                      <div className="rounded-2xl overflow-hidden">
                      {/* 关键漏洞资产专属警示引导条（中性浅灰微条 + 局部点缀强调） */}
                      {metrics.hasKeyVulnAlert && (
                        <div className="px-5 py-1.5 pr-9 bg-slate-50/85 dark:bg-white/[0.03] border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 font-medium">
                            <Flame
                              className={`w-3.5 h-3.5 shrink-0 ${
                                metrics.openKeyVulnCount > 0
                                  ? 'text-rose-500 dark:text-rose-400'
                                  : 'text-amber-500 dark:text-amber-400'
                              }`}
                            />
                            <span>
                              {metrics.openKeyVulnCount > 0 ? (
                                <>
                                  包含{' '}
                                  <strong className="font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                                    {metrics.openKeyVulnCount}
                                  </strong>{' '}
                                  项关键漏洞待下发规则，建议优先下发检测/阻断规则并在人工修复后点击验证
                                </>
                              ) : (
                                <>
                                  存在{' '}
                                  <strong className="font-mono font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
                                    {metrics.unfixedKeyVulnCount}
                                  </strong>{' '}
                                  项关键漏洞已下发规则，人工修复后请点击「验证」确认闭环
                                </>
                              )}
                            </span>
                          </div>
                          {metrics.openKeyVulnCount > 0 && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleBlockAllKeyVulns(asset.id);
                              }}
                              className="text-[11px] font-semibold text-violet-700 dark:text-violet-300 hover:underline underline-offset-2 whitespace-nowrap"
                            >
                              一键下发阻断规则
                            </button>
                          )}
                        </div>
                      )}

                      {/* 卡片主头部 */}
                      <div
                        role="button"
                        tabIndex={0}
                        aria-expanded={isExpanded}
                        onClick={() => {
                          setTrackedAssetId(asset.id);
                          setExpandedAssetId((prev) => (prev === asset.id ? null : asset.id));
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setTrackedAssetId(asset.id);
                            setExpandedAssetId((prev) => (prev === asset.id ? null : asset.id));
                          }
                        }}
                        className="px-5 py-4 grid grid-cols-1 lg:grid-cols-12 gap-4 items-center cursor-pointer transition-colors hover:bg-slate-50/70 dark:hover:bg-white/[0.02]"
                      >
                        {/* 左 5 栏：资产身份、Agent 状态与归属信息 */}
                        <div className="lg:col-span-5 flex items-center gap-3 min-w-0">
                          <div className="min-w-0 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-[15px] font-semibold text-slate-900 dark:text-white tracking-tight tabular-nums">
                                {asset.ip}
                              </span>
                              <button
                                type="button"
                                aria-label={`复制 ${asset.ip}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleCopyIp(asset.ip);
                                }}
                                className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                              >
                                {copiedIp === asset.ip ? (
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>

                              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                              <span
                                className={`inline-flex items-center gap-1 text-xs font-medium ${
                                  asset.agentInstalled
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-amber-600 dark:text-amber-400'
                                }`}
                              >
                                <Server className="w-3.5 h-3.5 shrink-0" />
                                <span>{asset.agentInstalled ? 'Agent 在线' : '未装 Agent'}</span>
                              </span>

                              {isTracked && (
                                <>
                                  <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                                  <span className="text-[11px] font-medium text-violet-700 dark:text-violet-300">
                                    路径追踪中
                                  </span>
                                </>
                              )}
                            </div>

                            <p className="text-xs text-slate-500 dark:text-slate-400 truncate tabular-nums">
                              <span className="text-slate-700 dark:text-slate-200 font-medium">
                                {asset.hostname}
                              </span>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              <span>{asset.component}</span>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              <span>{asset.businessUnit}</span>
                              <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                              <span>责任人 {asset.owner}</span>
                            </p>
                          </div>
                        </div>

                        {/* 中 4 栏：关键漏洞、高危端口、弱口令读数 */}
                        <div className="lg:col-span-4 lg:px-5 lg:border-x lg:border-slate-200/75 dark:lg:border-white/[0.07]">
                          <div className="grid grid-cols-3 divide-x divide-slate-200/60 dark:divide-white/[0.06] text-center lg:text-left">
                            <div className="min-w-0 pr-3">
                              <span className="text-[11px] text-slate-500 dark:text-slate-400 block">
                                关键漏洞
                              </span>
                              <div
                                className={`mt-1 font-mono tabular-nums whitespace-nowrap flex items-baseline justify-center lg:justify-start gap-1 ${
                                  metrics.openKeyVulnCount > 0
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : metrics.unfixedKeyVulnCount > 0
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                <span className="text-base font-semibold leading-none">
                                  {metrics.unfixedKeyVulnCount}
                                </span>
                                <span className="text-[11px] font-sans font-medium opacity-80">项</span>
                              </div>
                            </div>

                            <div className="min-w-0 px-3">
                              <span className="text-[11px] text-slate-500 dark:text-slate-400 block">
                                高危端口
                              </span>
                              <div
                                className={`mt-1 font-mono tabular-nums whitespace-nowrap flex items-baseline justify-center lg:justify-start gap-1 ${
                                  metrics.openPortsCount > 0
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                <span className="text-base font-semibold leading-none">
                                  {metrics.openPortsCount}
                                </span>
                                <span className="text-[11px] font-sans font-medium opacity-80">项</span>
                              </div>
                            </div>

                            <div className="min-w-0 pl-3">
                              <span className="text-[11px] text-slate-500 dark:text-slate-400 block">
                                弱口令
                              </span>
                              <div
                                className={`mt-1 font-mono tabular-nums whitespace-nowrap flex items-baseline justify-center lg:justify-start gap-1 ${
                                  metrics.openWeakPwdsCount > 0
                                    ? 'text-violet-700 dark:text-violet-300'
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                <span className="text-base font-semibold leading-none">
                                  {metrics.openWeakPwdsCount}
                                </span>
                                <span className="text-[11px] font-sans font-medium opacity-80">项</span>
                              </div>
                            </div>
                          </div>
                        </div>

                        {/* 右 3 栏：微隔离收敛操作与最右侧综合风险值 */}
                        <div
                          className="lg:col-span-3 flex items-center justify-end gap-3"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {(asset.agentInstalled || metrics.openPortsCount === 0) && (
                            <div className="mr-auto lg:mr-0 flex flex-wrap items-center justify-end gap-2">
                              {metrics.openPortsCount > 0 ? (
                                asset.agentInstalled && (
                                  <AegisButton
                                    variant="primary"
                                    size="table"
                                    leftIcon={<ShieldBan className="w-3 h-3" />}
                                    onClick={() => openMicroSegForAssetPorts(asset.id)}
                                  >
                                    微隔离收敛
                                  </AegisButton>
                                )
                              ) : !metrics.isFullyConverged ? (
                                <AegisButton
                                  variant="danger"
                                  size="table"
                                  onClick={() => {
                                    setTrackedAssetId(asset.id);
                                    setContainModal({
                                      mode: 'single',
                                      targetIds: [asset.id],
                                    });
                                  }}
                                >
                                  一键止血
                                </AegisButton>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  <span>已收敛</span>
                                </span>
                              )}

                              {asset.agentInstalled && (
                                <AegisButton
                                  variant="outline"
                                  size="table"
                                  leftIcon={<ListFilter className="w-3 h-3" />}
                                  aria-label={`查看 ${asset.ip} 的策略台账`}
                                  onClick={() => openMicroSegPolicies(asset.id)}
                                >
                                  策略台账
                                </AegisButton>
                              )}
                            </div>
                          )}

                          <div className="flex items-center gap-3 shrink-0">
                            <div className="text-right min-w-[60px]">
                              <span
                                className={`font-mono text-lg font-semibold tabular-nums block leading-tight ${
                                  metrics.riskScore >= 120
                                    ? 'text-rose-600 dark:text-rose-400'
                                    : metrics.riskScore > 0
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-emerald-600 dark:text-emerald-400'
                                }`}
                              >
                                {metrics.riskScore}
                              </span>
                              <span className="text-[10px] text-slate-400 dark:text-slate-500 mt-0.5 block">
                                综合风险值
                              </span>
                            </div>

                            <button
                              type="button"
                              aria-label={isExpanded ? '收起治理工作区' : '展开治理工作区'}
                              aria-expanded={isExpanded}
                              title={isExpanded ? '收起治理工作区' : '展开治理工作区'}
                              onClick={() => {
                                setTrackedAssetId(asset.id);
                                setExpandedAssetId((prev) => (prev === asset.id ? null : asset.id));
                              }}
                              className={`inline-flex items-center justify-center w-7 h-7 rounded-lg transition-colors shrink-0 ${
                                isExpanded
                                  ? 'bg-violet-500/10 text-violet-600 dark:text-violet-300'
                                  : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.06]'
                              }`}
                            >
                              <ChevronRight
                                className={`w-4 h-4 transition-transform duration-200 ${
                                  isExpanded ? 'rotate-90' : ''
                                }`}
                              />
                            </button>
                          </div>
                        </div>
                      </div>

                      {isExpanded && (
                        <motion.div
                          initial={prefersReducedMotion ? false : { opacity: 0, y: -4 }}
                          animate={{ opacity: 1, y: 0 }}
                          transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
                          className="border-t border-slate-200/75 dark:border-white/[0.07]"
                        >
                          {renderAssetGovernanceBody(asset, metrics, isTracked)}
                        </motion.div>
                      )}
                      </div>
                    </article>
                  );
                })}

                    <AegisPagination
                      variant="capsule-bar"
                      currentPage={safePage}
                      totalPages={totalPages}
                      totalItems={filteredIpList.length}
                      pageSize={pageSize}
                      pageSizeOptions={[10, 20, 50, 100]}
                      onPageChange={handlePageChange}
                      onPageSizeChange={handlePageSizeChange}
                    />
                  </div>
                )}

                {/* 单 IP 全屏专注处置模式（同步展示 2.5D 攻击路径与逐跳链路） */}
                {fullscreenEntry &&
                  typeof document !== 'undefined' &&
                  createPortal(
                    <div
                      role="dialog"
                      aria-modal="true"
                      aria-label={`全屏专注处置 ${fullscreenEntry.asset.ip}`}
                      className="fixed inset-0 z-[650] bg-slate-50/96 dark:bg-[#0B1120]/97 backdrop-blur-2xl flex flex-col"
                    >
                      {/* 全屏顶部指令栏 */}
                      <header className="px-6 py-3.5 bg-white/92 dark:bg-[#11192C]/92 border-b border-slate-200/85 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-4 shrink-0">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="text-[11px] font-semibold text-violet-700 dark:text-violet-300">
                              全屏专注处置
                            </span>
                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span className="font-mono text-base font-semibold text-slate-900 dark:text-white tabular-nums">
                              {fullscreenEntry.asset.ip}
                            </span>
                            <button
                              type="button"
                              aria-label={`复制 ${fullscreenEntry.asset.ip}`}
                              onClick={() => handleCopyIp(fullscreenEntry.asset.ip)}
                              className="p-1 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                            >
                              {copiedIp === fullscreenEntry.asset.ip ? (
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>

                            {fullscreenEntry.metrics.highestLevel ? (
                              <VulnLevelText
                                level={fullscreenEntry.metrics.highestLevel}
                                showIcon={false}
                              />
                            ) : (
                              <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                                已受控
                              </span>
                            )}

                            <span className="text-slate-300 dark:text-slate-600">·</span>
                            <span
                              className={`inline-flex items-center gap-1 text-xs font-medium ${
                                fullscreenEntry.asset.agentInstalled
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-amber-600 dark:text-amber-400'
                              }`}
                            >
                              <Server className="w-3.5 h-3.5 shrink-0" />
                              <span>
                                {fullscreenEntry.asset.agentInstalled
                                  ? `Agent 在线 (${fullscreenEntry.asset.agentVersion || '已安装'})`
                                  : '未装 Agent（暂不支持微隔离）'}
                              </span>
                            </span>
                          </div>

                          <p className="text-xs text-slate-500 dark:text-slate-400 truncate tabular-nums">
                            {fullscreenEntry.asset.hostname} · {fullscreenEntry.asset.component} ·{' '}
                            {fullscreenEntry.asset.businessUnit} · 责任人{' '}
                            {fullscreenEntry.asset.owner} · 网段 {fullscreenEntry.asset.subnet}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                          <div className="pr-2 border-r border-slate-200/80 dark:border-white/[0.08] text-right">
                            <span className="text-[10px] text-slate-400 dark:text-slate-500 block">
                              综合风险值
                            </span>
                            <span
                              className={`font-mono text-base font-semibold tabular-nums leading-tight ${
                                fullscreenEntry.metrics.riskScore >= 120
                                  ? 'text-rose-600 dark:text-rose-400'
                                  : fullscreenEntry.metrics.riskScore > 0
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-emerald-600 dark:text-emerald-400'
                              }`}
                            >
                              {fullscreenEntry.metrics.riskScore}
                            </span>
                          </div>

                          {fullscreenEntry.metrics.openPortsCount > 0 &&
                            fullscreenEntry.asset.agentInstalled && (
                              <AegisButton
                                variant="primary"
                                size="table"
                                leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
                                onClick={() => openMicroSegForAssetPorts(fullscreenEntry.asset.id)}
                              >
                                微隔离收敛 ({fullscreenEntry.metrics.openPortsCount})
                              </AegisButton>
                            )}

                          {!fullscreenEntry.metrics.isFullyConverged && (
                            <AegisButton
                              variant="danger"
                              size="table"
                              onClick={() =>
                                setContainModal({
                                  mode: 'single',
                                  targetIds: [fullscreenEntry.asset.id],
                                })
                              }
                            >
                              整机止血
                            </AegisButton>
                          )}

                          {fullscreenEntry.asset.agentInstalled && (
                            <AegisButton
                              variant="outline"
                              size="table"
                              leftIcon={<ListFilter className="w-3.5 h-3.5" />}
                              onClick={() => openMicroSegPolicies(fullscreenEntry.asset.id)}
                            >
                              策略台账
                            </AegisButton>
                          )}

                          <AegisButton
                            variant="outline"
                            size="table"
                            leftIcon={<Copy className="w-3.5 h-3.5" />}
                            onClick={() =>
                              handleCopyRemediationChecklist(fullscreenEntry.asset)
                            }
                          >
                            复制清单
                          </AegisButton>

                          {fullscreenTopologyCollapsed && (
                            <AegisButton
                              variant="outline"
                              size="table"
                              leftIcon={<PanelLeftOpen className="w-3.5 h-3.5" />}
                              onClick={() => setFullscreenTopologyCollapsed(false)}
                            >
                              展开攻击路径
                            </AegisButton>
                          )}

                          <AegisButton
                            variant="default"
                            size="table"
                            leftIcon={<Minimize2 className="w-3.5 h-3.5" />}
                            onClick={() => setFullscreenAssetId(null)}
                          >
                            退出全屏
                          </AegisButton>
                        </div>
                      </header>

                      {/* 全屏主工作区：左侧瘦身纵向攻击拓扑链（可收起），右侧为主处置工作台 */}
                      <div className="flex-1 min-h-0 overflow-y-auto xl:overflow-hidden px-5 sm:px-6 py-4">
                        <div
                          className={`max-w-[1680px] mx-auto xl:h-full grid grid-cols-1 gap-4 items-stretch ${
                            fullscreenTopologyCollapsed
                              ? ''
                              : 'xl:grid-cols-[304px_minmax(0,1fr)] 2xl:grid-cols-[324px_minmax(0,1fr)]'
                          }`}
                        >
                          {/* 左侧：瘦身纵向攻击路径拓扑 */}
                          {!fullscreenTopologyCollapsed && (
                            <aside
                              aria-label="单机外部攻击路径透视"
                              className="rounded-2xl bg-white/95 dark:bg-[#161F33]/92 border border-slate-200/90 dark:border-white/[0.08] overflow-hidden xl:h-full flex flex-col"
                            >
                              {fullscreenAllPorts.length > 0 ? <VerticalAttackPathTopology
                                ip={fullscreenEntry.asset.ip}
                                hostname={fullscreenEntry.asset.hostname}
                                subnet={fullscreenEntry.asset.subnet}
                                subnetLabel={SUBNET_LABELS[fullscreenEntry.asset.subnet]}
                                externalEndpoint={getAssetExternalEndpoint(fullscreenEntry.asset)}
                                protocol={fullscreenEntry.asset.protocol}
                                agentInstalled={fullscreenEntry.asset.agentInstalled}
                                ports={fullscreenAllPorts.map((p) => {
                                  const linkedSet = new Set(p.linkedVulnIds);
                                  const isDirectPublic = Boolean(p.publicEndpoints?.length);
                                  return {
                                    id: p.id,
                                    port: p.port,
                                    portType: p.portType,
                                    exposureChannel: isDirectPublic ? 'direct-public' : 'lateral-jump',
                                    exposureLabel: p.exposureLabel,
                                    publicEndpoint: p.publicEndpoints?.[0],
                                    linkedVulnCount: p.linkedVulnIds.length,
                                    linkedVulns: fullscreenEntry.asset.vulns
                                      .filter((v) => linkedSet.has(v.id))
                                      .map((v) => ({
                                        id: v.id,
                                        cve: v.cve,
                                        title: v.title,
                                        severity: v.severity,
                                        cvss: v.cvss,
                                        hasExp: v.hasExp,
                                      })),
                                    status: p.status,
                                    whitelistCount: policies.filter((policy) =>
                                      policy.assetId === fullscreenEntry.asset.id && policy.portId === p.id &&
                                      policy.method === p.convergenceMethod && policy.action === 'allow'
                                    ).length,
                                    convergenceMethod: p.convergenceMethod,
                                  };
                                })}
                                openExpCount={fullscreenEntry.asset.vulns.filter(
                                  (v) => v.status === 'open' && v.hasExp && fullscreenExposedVulns.has(v.id)
                                ).length}
                                isFullyConverged={fullscreenAllPorts.every((p) => p.status === 'converged')}
                                onConvergePort={(portId) =>
                                  openMicroSegForSinglePort(fullscreenEntry.asset.id, portId)
                                }
                                onConvergeAllPorts={() =>
                                  openMicroSegForAssetPorts(fullscreenEntry.asset.id, false)
                                }
                                onCollapse={() => setFullscreenTopologyCollapsed(true)}
                              /> : (
                                <div className="flex items-center justify-between gap-2 px-4 py-3">
                                  <p className="text-xs font-medium text-slate-600 dark:text-slate-300">该主机暂无待治理端口</p>
                                  <AegisButton variant="text" size="table" onClick={() => setFullscreenTopologyCollapsed(true)}>
                                    收起
                                  </AegisButton>
                                </div>
                              )}
                            </aside>
                          )}

                          {/* 右侧：主专项治理处置工作台（占 ~78%-100% 宽度） */}
                          <section
                            aria-label="单机专项治理任务"
                            className="rounded-2xl bg-white/95 dark:bg-[#161F33]/92 border border-slate-200/90 dark:border-white/[0.08] min-h-0 xl:h-full xl:overflow-y-auto workspace-scroll flex flex-col"
                          >
                            {fullscreenEntry.metrics.hasKeyVulnAlert && (
                              <div className="px-5 py-2.5 bg-slate-50/85 dark:bg-white/[0.03] border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs shrink-0">
                                <div className="inline-flex items-center gap-2 text-slate-600 dark:text-slate-300 font-medium">
                                  <Flame
                                    className={`w-3.5 h-3.5 shrink-0 ${
                                      fullscreenEntry.metrics.openKeyVulnCount > 0
                                        ? 'text-rose-500 dark:text-rose-400'
                                        : 'text-amber-500 dark:text-amber-400'
                                    }`}
                                  />
                                  <span>
                                    {fullscreenEntry.metrics.openKeyVulnCount > 0 ? (
                                      <>
                                        包含{' '}
                                        <strong className="font-mono font-semibold text-rose-600 dark:text-rose-400 tabular-nums">
                                          {fullscreenEntry.metrics.openKeyVulnCount}
                                        </strong>{' '}
                                        项关键漏洞待下发规则，建议优先下发检测/阻断规则并在人工修复后点击验证
                                      </>
                                    ) : (
                                      <>
                                        存在{' '}
                                        <strong className="font-mono font-semibold text-amber-600 dark:text-amber-400 tabular-nums">
                                          {fullscreenEntry.metrics.unfixedKeyVulnCount}
                                        </strong>{' '}
                                        项关键漏洞已下发规则，人工修复后请点击「验证」确认闭环
                                      </>
                                    )}
                                  </span>
                                </div>
                                {fullscreenEntry.metrics.openKeyVulnCount > 0 && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      handleBlockAllKeyVulns(fullscreenEntry.asset.id)
                                    }
                                    className="text-[11px] font-semibold text-violet-700 dark:text-violet-300 hover:underline underline-offset-2 whitespace-nowrap"
                                  >
                                    一键下发阻断规则
                                  </button>
                                )}
                              </div>
                            )}

                            {renderAssetGovernanceBody(
                              fullscreenEntry.asset,
                              fullscreenEntry.metrics,
                              true,
                              true
                            )}
                          </section>
                        </div>
                      </div>
                    </div>,
                    document.body
                  )}
              </>
            );
          })()}
      </section>

      {/* 基于微隔离与 Neo4j 流量基线的暴露面收敛向导抽屉 */}
      <MicroSegmentationDrawer
        open={microSegState.open}
        mode={microSegState.mode}
        startView={microSegState.startView}
        targets={microSegTargets}
        policies={scopedPolicies}
        onIssuePolicies={handleIssuePolicies}
        onDeletePolicy={handleDeletePolicy}
        onClose={() => setMicroSegState((prev) => ({ ...prev, open: false }))}
        onSimulateInstallAgent={handleSimulateInstallAgent}
        onExecuteConvergence={handleExecuteMicroSegConvergence}
      />

      {/* 整机一键止血确认弹框 */}
      <AegisModal
        open={Boolean(containModal)}
        onClose={() => setContainModal(null)}
        variant="danger"
        size="standard"
        title="确认执行整机一键止血"
        subtitle="公网高危端口立即微隔离收敛，关键漏洞同步下发入向阻断，关联漏洞生命周期标记为「暴露面已收敛」。"
        footer={
          containModal && (
            <>
              <AegisButton variant="outline" onClick={() => setContainModal(null)}>
                取消
              </AegisButton>
              <AegisButton
                variant="danger"
                onClick={() => executeContainment(containModal.targetIds)}
              >
                确认执行止血
              </AegisButton>
            </>
          )
        }
      >
        {modalImpactSummary && (
          <div className="space-y-4">
            <div className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
              <p>即将对以下 {modalImpactSummary.targets.length} 台公网暴露资产同步生效策略：</p>
              <div className="font-mono text-slate-900 dark:text-white leading-relaxed">
                {modalImpactSummary.targets
                  .slice(0, 8)
                  .map((t) => `${t.ip} (${t.hostname})`)
                  .join(' · ')}
                {modalImpactSummary.targets.length > 8 &&
                  ` 等共 ${modalImpactSummary.targets.length} 台资产`}
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-slate-200/80 dark:border-white/[0.08]">
              <div>
                <p className="text-[11px] text-slate-400">收敛高危端口</p>
                <p className="mt-0.5 font-mono text-base font-semibold text-rose-600 dark:text-rose-400">
                  {modalImpactSummary.ports} 个
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">阻断关键漏洞</p>
                <p className="mt-0.5 font-mono text-base font-semibold text-amber-600 dark:text-amber-400">
                  {modalImpactSummary.keyVulns} 项
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">派发修复工单</p>
                <p className="mt-0.5 font-mono text-base font-semibold text-slate-900 dark:text-white">
                  {modalImpactSummary.otherVulns} 项
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-400">催办弱口令</p>
                <p className="mt-0.5 font-mono text-base font-semibold text-violet-700 dark:text-violet-300">
                  {modalImpactSummary.weakPwds} 项
                </p>
              </div>
            </div>
          </div>
        )}
      </AegisModal>

      {portExposurePopover && portExposureAsset && portExposurePort && portExposureEndpoints.length > 0 &&
        createPortal(
          <div
            id="port-exposure-popover"
            ref={portExposureRef}
            data-port-exposure-popover
            role="dialog"
            aria-label={`端口 ${portExposurePort.port} 的公网暴露面`}
            tabIndex={-1}
            style={{
              top: portExposurePopover.top,
              left: portExposurePopover.left,
              width: PORT_EXPOSURE_POPOVER_WIDTH,
              maxHeight: portExposurePopover.maxHeight,
              transform: portExposurePopover.above ? 'translateY(-100%)' : undefined,
            }}
            className="fixed z-[1060] flex max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-xl border border-slate-200 bg-white shadow-[0_16px_40px_-12px_rgba(15,23,42,0.3)] outline-none dark:border-white/12 dark:bg-[#131C31]"
          >
            <header className="flex shrink-0 items-center justify-between gap-3 border-b border-slate-200/80 bg-slate-50/80 px-4 py-2.5 dark:border-white/10 dark:bg-white/[0.03]">
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">公网暴露面</h3>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {portExposurePort.exposureLabel}
                </span>
              </div>
              <button
                type="button"
                aria-label="关闭公网暴露面"
                onClick={() => {
                  setPortExposurePopover(null);
                  portExposurePopover.trigger.focus({ preventScroll: true });
                }}
                className="shrink-0 rounded-md p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-white/10 dark:hover:text-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </header>
            <div className="min-h-0 space-y-3 overflow-y-auto overscroll-contain px-4 py-3 workspace-scroll">
              <PortExposureDiagram
                key={`${portExposureAsset.id}:${portExposurePort.id}`}
                endpoints={portExposureEndpoints}
                destination={`${portExposureAsset.ip}:${portExposurePort.port}`}
              />
              <p className="border-t border-slate-200/80 pt-2.5 text-xs leading-relaxed text-slate-600 dark:border-white/10 dark:text-slate-400">
                {portExposurePort.reason}
              </p>
            </div>
          </div>,
          document.body
        )}

      {/* 关键漏洞规则动作选择浮层（阻断 / 告警） */}
      {rulePickerMenu &&
        typeof document !== 'undefined' &&
        (() => {
          const pickerAsset = assets.find((a) => a.id === rulePickerMenu.assetId);
          const pickerVuln = pickerAsset?.vulns.find((v) => v.id === rulePickerMenu.vulnId);
          if (!pickerAsset || !pickerVuln) return null;

          return createPortal(
            <div
              data-rule-picker="true"
              role="menu"
              style={{
                top: rulePickerMenu.top,
                left: rulePickerMenu.left,
                transform:
                  rulePickerMenu.placement === 'top' ? 'translateY(-100%)' : undefined,
              }}
              className="fixed z-[1050] w-[220px] rounded-xl bg-white/98 dark:bg-[#131C31]/98 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.1] shadow-[0_14px_34px_-10px_rgba(15,23,42,0.22)] p-1.5 space-y-0.5"
            >
              <div className="px-2.5 py-1 text-[10.5px] font-medium text-slate-400 dark:text-slate-500">
                选择规则下发动作
              </div>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  handleVulnRuleDispatch(pickerAsset.id, pickerVuln.id, 'block');
                  setRulePickerMenu(null);
                }}
                className={`w-full flex items-start justify-between gap-2 px-2.5 py-2 rounded-lg text-left transition-colors ${
                  pickerVuln.ruleAction === 'block'
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'hover:bg-slate-100/85 dark:hover:bg-white/[0.06] text-slate-700 dark:text-slate-200'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold">
                    <ShieldBan className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    <span>阻断</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    拦截漏洞利用流量
                  </p>
                </div>
                {pickerVuln.ruleAction === 'block' && (
                  <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                )}
              </button>

              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  handleVulnRuleDispatch(pickerAsset.id, pickerVuln.id, 'alert');
                  setRulePickerMenu(null);
                }}
                className={`w-full flex items-start justify-between gap-2 px-2.5 py-2 rounded-lg text-left transition-colors ${
                  pickerVuln.ruleAction === 'alert'
                    ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                    : 'hover:bg-slate-100/85 dark:hover:bg-white/[0.06] text-slate-700 dark:text-slate-200'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold">
                    <BellRing className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                    <span>告警</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    放行业务并触发告警
                  </p>
                </div>
                {pickerVuln.ruleAction === 'alert' && (
                  <Check className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                )}
              </button>

              {pickerVuln.ruleAction && (
                <>
                  <div className="my-1 border-t border-slate-200/75 dark:border-white/[0.08]" />
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      handleUndoVulnAction(pickerAsset.id, pickerVuln.id);
                      setRulePickerMenu(null);
                    }}
                    className="w-full flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:bg-slate-100/85 dark:hover:bg-white/[0.06] hover:text-slate-800 dark:hover:text-slate-200 transition-colors"
                  >
                    <Undo2 className="w-3 h-3" />
                    <span>撤回规则</span>
                  </button>
                </>
              )}
            </div>,
            document.body
          );
        })()}

      {/* 风险验证结果弹框 */}
      {verifyModal &&
        typeof document !== 'undefined' &&
        (() => {
          const { assetId, riskId, kind, result } = verifyModal;
          const verifyAsset = assets.find((a) => a.id === assetId);
          if (!verifyAsset) return null;
          const isWeakPassword = kind === 'weak-password';
          const risk = isWeakPassword
            ? verifyAsset.weakPasswords.find((weak) => weak.id === riskId)
            : verifyAsset.vulns.find((vuln) => vuln.id === riskId);
          if (!risk) return null;

          const identifier = 'account' in risk ? risk.account : risk.cve;
          const riskLabel = isWeakPassword ? '弱口令' : '漏洞';
          const applyOutcome = isWeakPassword ? handleVerifyWeakPwdOutcome : handleVerifyVulnOutcome;
          const closed = result === 'not-exists';
          const resultText = closed ? `不存在${riskLabel}` : `存在${riskLabel}`;
          const resultDetails = isWeakPassword
            ? closed ? '该账号的弱口令风险已关闭。' : '该账号仍有弱口令风险，继续保留在待治理列表中。'
            : closed ? '该漏洞已经修复，系统已自动将漏洞状态标记为已修复。' : '漏洞仍存在，继续保留在列表中且原漏洞状态与规则类型保持不变。';

          return createPortal(
            <div
              role="dialog"
              aria-modal="true"
              aria-label={`${identifier} 验证结果`}
              className="fixed inset-0 z-[1000] flex items-center justify-center p-4 bg-slate-950/35 backdrop-blur-xs"
              onClick={() => setVerifyModal(null)}
            >
              <div
                onClick={(e) => e.stopPropagation()}
                className="w-full max-w-[400px] rounded-2xl bg-white dark:bg-[#131C31] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_24px_60px_-15px_rgba(15,23,42,0.28)] p-5 space-y-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {identifier}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      {verifyAsset.ip}
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                    {risk.title}
                  </h3>
                </div>

                {result === 'pending' ? (
                  <div className="grid grid-cols-2 gap-2.5 pt-1">
                    <button
                      type="button"
                      onClick={() => applyOutcome(assetId, riskId, 'still-exists')}
                      className="py-3 px-3 rounded-xl border border-amber-200/90 dark:border-amber-500/30 bg-amber-500/[0.06] hover:bg-amber-500/[0.12] text-amber-700 dark:text-amber-300 text-xs font-semibold transition-colors"
                    >
                      存在{riskLabel}
                    </button>
                    <button
                      type="button"
                      onClick={() => applyOutcome(assetId, riskId, 'fixed')}
                      className="py-3 px-3 rounded-xl border border-emerald-200/90 dark:border-emerald-500/30 bg-emerald-500/[0.07] hover:bg-emerald-500/[0.14] text-emerald-700 dark:text-emerald-300 text-xs font-semibold transition-colors"
                    >
                      不存在{riskLabel}
                    </button>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div className={`rounded-xl border p-3.5 space-y-1 text-xs ${closed
                      ? 'bg-emerald-500/[0.08] border-emerald-200/80 text-emerald-700 dark:border-emerald-500/30 dark:text-emerald-300'
                      : 'bg-amber-500/[0.08] border-amber-200/80 text-amber-700 dark:border-amber-500/30 dark:text-amber-300'}`}>
                      <p className="font-semibold">
                        验证结果：{resultText}
                      </p>
                      <p className="leading-relaxed opacity-90">{resultDetails}</p>
                    </div>
                    <div className="flex justify-end">
                      <AegisButton
                        variant={closed ? 'primary' : 'outline'}
                        size="table"
                        onClick={() => setVerifyModal(null)}
                      >
                        确定
                      </AegisButton>
                    </div>
                  </div>
                )}
              </div>
            </div>,
            document.body
          );
        })()}

      {/* 高危端口关联漏洞详情 Popover 弹出框 */}
      {portVulnPopover &&
        typeof document !== 'undefined' &&
        (() => {
          const popAsset = assets.find((a) => a.id === portVulnPopover.assetId);
          const popPort = popAsset?.ports.find((p) => p.id === portVulnPopover.portId);
          if (!popAsset || !popPort) return null;

          const popInfo = getPortDisplayMeta(popPort, popAsset);
          const linkedSet = new Set(popPort.linkedVulnIds);
          const popVulns = sortAssetVulns(
            popAsset.vulns.filter((v) => linkedSet.has(v.id))
          );

          return createPortal(
            <div
              data-port-vuln-popover="true"
              role="dialog"
              aria-label={`端口 :${popPort.port} 关联漏洞列表`}
              style={{
                top: portVulnPopover.top,
                left: portVulnPopover.left,
                transform:
                  portVulnPopover.placement === 'top' ? 'translateY(-100%)' : undefined,
              }}
              className="fixed z-[1060] w-[440px] max-w-[calc(100vw-24px)] rounded-2xl bg-white/98 dark:bg-[#131C31]/98 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.12] shadow-[0_22px_54px_-14px_rgba(15,23,42,0.28)] overflow-hidden"
            >
              <div className="px-4 py-3 border-b border-slate-200/80 dark:border-white/[0.08] flex items-center justify-between gap-2 bg-slate-50/75 dark:bg-white/[0.02]">
                <div className="min-w-0 flex items-center gap-2 text-xs">
                  <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                    :{popPort.port}
                  </span>
                  <span className="text-slate-400 dark:text-slate-500">·</span>
                  <span className="text-slate-600 dark:text-slate-300 truncate">
                    {popInfo.service} {popInfo.version}
                  </span>
                  <span className="text-slate-400 dark:text-slate-500">·</span>
                  <span className="font-mono text-[11px] font-semibold text-violet-700 dark:text-violet-300 tabular-nums shrink-0">
                    共 {popVulns.length} 个漏洞
                  </span>
                </div>
                <button
                  type="button"
                  aria-label="关闭漏洞详情"
                  onClick={() => setPortVulnPopover(null)}
                  className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-white/[0.08] transition-colors shrink-0"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="max-h-[300px] overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.07]">
                {popVulns.map((vuln) => {
                  const statusMeta = getPortVulnStatusMeta(vuln.status);
                  return (
                    <div
                      key={vuln.id}
                      className="px-4 py-3 flex items-start justify-between gap-3 hover:bg-slate-50/70 dark:hover:bg-white/[0.02] transition-colors"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <p className="text-xs font-medium text-slate-900 dark:text-white leading-snug">
                          {vuln.title}
                        </p>
                        <div className="flex flex-wrap items-center gap-2 text-[11px]">
                          <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                            {vuln.cve}
                          </span>
                          <span className="text-slate-300 dark:text-slate-600">·</span>
                          <VulnLevelText level={vuln.severity} showIcon={false} />
                        </div>
                      </div>

                      <span
                        className={`shrink-0 inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium whitespace-nowrap ${statusMeta.className}`}
                      >
                        {statusMeta.label}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>,
            document.body
          );
        })()}

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
