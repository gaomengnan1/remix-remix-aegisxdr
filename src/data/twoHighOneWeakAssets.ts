import type { VulnLevel } from '../components/common/SecurityPrimitives';
import type { SubnetId } from '../components/views/AttackPath3DTopology';
import type { ConvergenceMethod, Neo4jInboundPeer } from '../components/views/MicroSegmentationDrawer';

export type PortType = '缓存中间件' | '数据库' | '远程管理' | '容器编排' | 'Web服务';
export type RuleMode = 'alert' | 'block';
export type VulnRuleType = '暂无规则' | '告警' | '阻断';
export const SUBNET_ORDER: SubnetId[] = ['10.24.0.0/16', '172.16.0.0/16', '192.168.40.0/24'];

type VulnLifecycleState =
  | '未处置'
  | '已下发规则'
  | '工单处置中'
  | '暴露面已收敛'
  | '已忽略'
  | '已修复';

export interface IpPortRisk {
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

export interface IpVulnRisk {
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
  pocId?: string;
  hasRuleCapability?: boolean;
  ruleAction?: RuleMode;
  ruleType?: VulnRuleType;
  ticketCreated?: boolean;
  lifecycleState: VulnLifecycleState;
  lastVerifyResult?: 'still-exists' | 'fixed';
  lastVerifyAt?: string;
  status: 'open' | 'mitigated' | 'converged' | 'resolved' | 'ignored';
}

export interface IpWeakPwdRisk {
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

export interface IpRiskAsset {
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
        pocId: 'POC-2022-0543',
        hasRuleCapability: true,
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
        pocId: 'POC-2024-31449',
        hasRuleCapability: true,
        ruleAction: 'block',
        ruleType: '阻断',
        lifecycleState: '已下发规则',
        status: 'mitigated',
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
        pocId: 'POC-2023-28856',
        hasRuleCapability: true,
        ruleAction: 'alert',
        ruleType: '告警',
        lifecycleState: '已下发规则',
        status: 'mitigated',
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
        remediation: '当前暂无可用 POC 与防护规则，建议提交厂商反馈并尽快安装微软安全更新补丁',
        pocId: undefined,
        hasRuleCapability: false,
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
        pocId: 'POC-2020-0796',
        hasRuleCapability: true,
        ruleAction: 'block',
        ruleType: '阻断',
        lifecycleState: '已下发规则',
        status: 'mitigated',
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
        remediation: '升级 runc >= 1.1.12，当前规则库暂无匹配检测规则，可向厂商反馈补充',
        pocId: 'POC-2024-21626',
        hasRuleCapability: false,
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
        pocId: 'POC-2021-44228',
        hasRuleCapability: true,
        ruleAction: 'alert',
        ruleType: '告警',
        lifecycleState: '已下发规则',
        status: 'mitigated',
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
      const sev1: VulnLevel =
        isDirectPublic && profile.severity === 'high' ? 'urgent' : profile.severity;
      const isKeyVulnFixed = sev1 === 'key-vuln' && idx % 9 === 0;
      // 后端默认自动匹配下发规则（约 82% 已下发，仅少数暂无规则，并细分为：可下发 / 有POC无规则 / 无POC无规则）
      const keyBucket1 = seq % 16;
      const pocId1 =
        sev1 === 'key-vuln'
          ? keyBucket1 === 15
            ? undefined
            : `POC-${profile.cve.replace('CVE-', '')}`
          : undefined;
      const hasRuleCap1 =
        sev1 === 'key-vuln' ? keyBucket1 !== 14 && keyBucket1 !== 15 : undefined;
      const seedRule1: RuleMode | undefined =
        sev1 === 'key-vuln' && !isKeyVulnFixed && pocId1 && hasRuleCap1
          ? keyBucket1 === 13
            ? undefined
            : keyBucket1 % 3 === 0
            ? 'block'
            : 'alert'
          : undefined;
      vulns.push({
        id: vId1,
        cve: profile.cve,
        title: profile.vulnTitle,
        severity: sev1,
        cvss: profile.cvss,
        hasExp: profile.hasExp && idx % 2 === 0,
        component: profile.service,
        linkedPort: profile.port,
        description: `${profile.service} 当前版本存在已知安全缺陷，建议联动阻断并利用微隔离收敛端口暴露面。`,
        remediation: `收敛 :${profile.port} 暴露面并升级 ${profile.service.split(' ')[0]} 至最新安全基线版本`,
        pocId: pocId1,
        hasRuleCapability: hasRuleCap1,
        ruleAction: seedRule1,
        ruleType: seedRule1 === 'block' ? '阻断' : seedRule1 === 'alert' ? '告警' : undefined,
        lifecycleState: isKeyVulnFixed
          ? '已修复'
          : seedRule1
          ? '已下发规则'
          : isConvergedAsset
          ? '暴露面已收敛'
          : '未处置',
        lastVerifyResult: isKeyVulnFixed ? 'fixed' : undefined,
        lastVerifyAt: isKeyVulnFixed ? '09:42' : undefined,
        status: isKeyVulnFixed
          ? 'resolved'
          : seedRule1
          ? 'mitigated'
          : isConvergedAsset
          ? 'converged'
          : 'open',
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
        const auxBucket = (seq + 3) % 15;
        const auxPocId = auxPort === 22 && auxBucket !== 14 ? 'POC-2024-6387' : undefined;
        const auxHasRuleCap = auxPort === 22 ? auxBucket !== 13 && auxBucket !== 14 : undefined;
        const auxSeedRule: RuleMode | undefined =
          !isConvergedAsset && auxPort === 22 && auxPocId && auxHasRuleCap
            ? auxBucket === 12
              ? undefined
              : auxBucket % 3 === 0
              ? 'block'
              : 'alert'
            : undefined;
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
                pocId: auxPocId,
                hasRuleCapability: auxHasRuleCap,
                ruleAction: auxSeedRule,
                ruleType:
                  auxSeedRule === 'block' ? '阻断' : auxSeedRule === 'alert' ? '告警' : undefined,
                lifecycleState: isConvergedAsset
                  ? '暴露面已收敛'
                  : auxSeedRule
                  ? '已下发规则'
                  : '未处置',
                status: isConvergedAsset ? 'converged' : auxSeedRule ? 'mitigated' : 'open',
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

    const isWeakPwdResolved = hasWeakPwd && idx % 11 === 0;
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
            notified: isWeakPwdResolved || idx % 4 === 1,
            status: isWeakPwdResolved ? 'resolved' : 'open',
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

export const ALL_SEED_ASSETS: IpRiskAsset[] = buildScaleIpAssets(INITIAL_IP_ASSETS, 233);
