import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldBan,
  Undo2,
} from 'lucide-react';
import {
  getPortConvergeTarget,
  resolvePortConvergeId,
  type AgentInstallStatus,
} from '../../data/assetAccessGraph';
import { ATTACK_SURFACE_ROWS } from '../../data/workbenchData';
import { VULN_LEVEL_META, VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import { AegisButton, AegisDrawer } from '../ui';

export interface AttackSurfaceVuln {
  id: string;
  cve: string;
  title: string;
  severity: VulnLevel;
  cvss: number;
  hasExp: boolean;
  component: string;
  ruleLabel: '暂无规则' | '告警' | '阻断';
  lifecycleState: '未处置' | '已下发规则' | '暴露面已收敛' | '已修复';
  description: string;
  remediation: string;
}

export interface AttackSurfaceWeakPwd {
  id: string;
  title: string;
  protocol: string;
  account: string;
  maskedSecret: string;
  rawSecret: string;
  description: string;
  remediation: string;
  status: 'open' | 'resolved';
}

export interface AttackSurfaceInboundPeer {
  id: string;
  sourceIp: string;
  sourceLabel: string;
  hits24h: number;
  stability: 'high' | 'medium' | 'anomalous';
  lastSeen: string;
  recommendedAllow: boolean;
}

export interface AttackSurfaceItem {
  id: string;
  ip: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  portType: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  lastSeen: string;
  highRiskPort: boolean;
  exposed: boolean;
  exposureLabel: '公网暴露' | '公网映射' | '内网可达' | '仅本地';
  publicEndpoints: string[];
  agentStatus: AgentInstallStatus;
  agentVersion?: string;
  reason: string;
  remediation: string;
  vulns: AttackSurfaceVuln[];
  weakPasswords: AttackSurfaceWeakPwd[];
  inboundPeers: AttackSurfaceInboundPeer[];
  status: 'pending' | 'converged';
  convergenceMethod?: 'agent-microseg' | 'bypass-policy';
  convergedAt?: string;
  whitelistCidrs?: string[];
  deployedRuleCount?: number;
}

interface SeedEnrichment {
  hostname: string;
  businessUnit: string;
  version: string;
  portType: string;
  publicEndpoints: string[];
  reason: string;
  remediation: string;
  vulns: AttackSurfaceVuln[];
  weakPasswords: AttackSurfaceWeakPwd[];
}

const SEED_ENRICHMENT_BY_ID: Record<string, SeedEnrichment> = {
  'as-1': {
    hostname: 'edge-fw-01',
    businessUnit: '边界网络与共享存储域',
    version: 'SMBv3 / Windows Server 2019',
    portType: '文件共享 / 远程管理',
    publicEndpoints: ['203.0.113.10:445'],
    reason: '边界共享主机 445 端口直接对公网开放，近 24 小时捕获多次公网扫描与永恒之蓝探测流量。',
    remediation: '立即通过边界策略或微隔离阻断公网 445 入站，仅保留运维跳板机内网白名单。',
    vulns: [
      {
        id: 'as1-v1',
        cve: 'CVE-2020-0796',
        title: 'SMBv3 压缩机制整数溢出远程代码执行（SMBGhost）',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Windows SMBv3',
        ruleLabel: '阻断',
        lifecycleState: '已下发规则',
        description: 'SMBv3 协议处理恶意压缩数据包时存在整数溢出，公网攻击者可无需认证远程执行代码。',
        remediation: '收敛 445 端口暴露面并安装 KB4551762 安全更新，临时禁用 SMBv3 压缩。',
      },
      {
        id: 'as1-v2',
        cve: 'CVE-2017-0144',
        title: 'SMBv1 远程代码执行漏洞（EternalBlue）',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Windows SMBv1',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '主机仍兼容 SMBv1 协议栈，存在高成熟度自动化蠕虫利用风险。',
        remediation: '彻底禁用 SMBv1 协议，并在网络边界封禁 445 端口公网入站连接。',
      },
      {
        id: 'as1-v3',
        cve: 'CVE-2022-24500',
        title: 'Windows SMB 远程代码执行漏洞',
        severity: 'high',
        cvss: 8.8,
        hasExp: false,
        component: 'Windows SMBv3',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: 'SMB 服务在处理特制协商请求时可触发堆内存越界写。',
        remediation: '安装微软月度累积安全补丁并收紧内网 SMB 访问源。',
      },
      {
        id: 'as1-v4',
        cve: 'CVE-2021-36942',
        title: 'SMB 签名未强制启用导致中继风险',
        severity: 'medium',
        cvss: 6.5,
        hasExp: false,
        component: 'SMB Policy',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '未开启强制 SMB 签名，内网横向阶段可能被用于 NTLM 中继攻击。',
        remediation: '通过组策略强制要求客户端与服务端 SMB 签名。',
      },
    ],
    weakPasswords: [],
  },
  'as-2': {
    hostname: 'web-tomcat-prod-03',
    businessUnit: '核心交易应用域',
    version: 'Apache Tomcat 9.0.82',
    portType: 'Web服务',
    publicEndpoints: ['203.0.113.41:8080', 'trade-portal.corp.example:8080'],
    reason: '生产 Tomcat 8080 端口通过 NAT 映射对外暴露，且管理端未限制来源 IP。',
    remediation: '通过 Agent 微隔离仅放行入口网关与运维跳板机，回收公网直连映射并升级 Tomcat。',
    vulns: [
      {
        id: 'as2-v1',
        cve: 'CVE-2025-24813',
        title: 'Apache Tomcat Partial PUT 远程代码执行',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Apache Tomcat 9.0.82',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '开启部分 PUT 写入且结合会话持久化反序列化链路时，攻击者可直接写入恶意载荷触发 RCE。',
        remediation: '升级至 Tomcat 9.0.99+，关闭 readonly=false 配置并收敛 8080 端口访问来源。',
      },
      {
        id: 'as2-v2',
        cve: 'CVE-2024-50379',
        title: 'Apache Tomcat 大小写不敏感文件系统条件竞争 RCE',
        severity: 'urgent',
        cvss: 9.1,
        hasExp: true,
        component: 'Apache Tomcat 9.0.82',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: '并发读写 JSP 文件存在 TOCTOU 条件竞争，可能绕过静态资源限制执行代码。',
        remediation: '升级 Tomcat 版本并禁止默认 Servlet 写权限。',
      },
      {
        id: 'as2-v3',
        cve: 'CVE-2024-21733',
        title: 'Apache Tomcat HTTP 请求走私信息泄露',
        severity: 'high',
        cvss: 7.5,
        hasExp: false,
        component: 'Apache Tomcat 9.0.82',
        ruleLabel: '阻断',
        lifecycleState: '已下发规则',
        description: '不完整的 POST 请求报错响应可能携带此前其他请求的残留缓冲区数据。',
        remediation: '升级至 9.0.85 及以上版本。',
      },
      {
        id: 'as2-v4',
        cve: 'CVE-2023-46589',
        title: 'Apache Tomcat HTTP/2 Trailer 解析走私',
        severity: 'high',
        cvss: 7.5,
        hasExp: false,
        component: 'Apache Tomcat 9.0.82',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '恶意构造的 HTTP trailer 头可绕过前置反向代理的访问控制规则。',
        remediation: '升级 Tomcat 并在网关侧统一校验 HTTP/1.1 与 HTTP/2 报文格式。',
      },
      {
        id: 'as2-v5',
        cve: 'CVE-2023-45648',
        title: 'Tomcat Manager 接口目录暴露',
        severity: 'medium',
        cvss: 5.8,
        hasExp: false,
        component: 'Tomcat Manager',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '管理后台 /manager/html 路径可被公网探测访问。',
        remediation: '移除生产环境 manager 应用或仅允许跳板机内网访问。',
      },
    ],
    weakPasswords: [
      {
        id: 'as2-w1',
        title: 'Tomcat Manager 后台使用默认运维弱口令',
        protocol: 'HTTP / Tomcat',
        account: 'tomcat',
        maskedSecret: 'to••••23',
        rawSecret: 'tomcat2023',
        description: '资产巡检命中 Tomcat Manager 常用字典口令，结合公网映射存在直接部署 WAR 包风险。',
        remediation: '立即禁用或移除 /manager 管理端，变更 16 位以上随机高强度密钥。',
        status: 'open',
      },
    ],
  },
  'as-3': {
    hostname: 'vpn-gateway-01',
    businessUnit: '远程接入与边缘网关域',
    version: 'GlobalProtect 10.2.7',
    portType: 'VPN / 边缘接入',
    publicEndpoints: ['203.0.113.22:443', 'vpn.corp.example:443'],
    reason: '公网 VPN 接入网关 443 端口暴露在野高危命令注入漏洞，已检测到境外扫描器探测。',
    remediation: '在边界 WAF/IPS 下发虚拟补丁阻断规则，并尽快窗口期升级 PAN-OS 固件版本。',
    vulns: [
      {
        id: 'as3-v1',
        cve: 'CVE-2024-3400',
        title: 'GlobalProtect 网关命令注入远程代码执行',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'GlobalProtect 10.2.7',
        ruleLabel: '阻断',
        lifecycleState: '已下发规则',
        description: 'GlobalProtect 特性处理 SESSID Cookie 时存在任意文件创建与命令注入，攻击者可以 root 权限执行指令。',
        remediation: '应用官方紧急热修补丁并启用威胁防护签名拦截，限制管理面来源 IP。',
      },
      {
        id: 'as3-v2',
        cve: 'CVE-2024-0012',
        title: '网关管理接口鉴权绕过风险',
        severity: 'high',
        cvss: 8.6,
        hasExp: true,
        component: 'PAN-OS Management',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: '未隔离的管理面端口可能被未认证请求绕过身份校验获取管理员会话。',
        remediation: '禁止将管理接口暴露至互联网，仅保留专线运维跳板机访问。',
      },
    ],
    weakPasswords: [],
  },
  'as-4': {
    hostname: 'cache-redis-04',
    businessUnit: '核心缓存中间件集群',
    version: 'Redis 6.2.6',
    portType: '缓存中间件',
    publicEndpoints: [],
    reason: '6379 端口面向整段内网可达，监测到异常主机 198.51.100.66 探测尝试，且主实例未启用强口令认证。',
    remediation: '通过 Agent 微隔离仅放行业务应用节点（10.16.22.41、10.20.8.17、10.40.2.19），并开启 ACL 强认证。',
    vulns: [
      {
        id: 'as4-v1',
        cve: 'CVE-2022-24735',
        title: 'Redis Lua 脚本执行环境权限逃逸',
        severity: 'high',
        cvss: 7.8,
        hasExp: true,
        component: 'Redis 6.2.6',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: '恶意构造的 Lua 脚本可向其他客户端注入执行上下文并绕过 ACL 约束。',
        remediation: '升级 Redis 至 6.2.7+ 并收敛 6379 端口仅允许受信任业务节点访问。',
      },
      {
        id: 'as4-v2',
        cve: 'CVE-2023-28856',
        title: 'Redis HINCRBYFLOAT 认证后拒绝服务漏洞',
        severity: 'medium',
        cvss: 6.5,
        hasExp: false,
        component: 'Redis 6.2.6',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '已认证客户端发送特制命令可触发服务进程崩溃。',
        remediation: '升级 Redis 小版本并收紧客户端白名单范围。',
      },
    ],
    weakPasswords: [
      {
        id: 'as4-w1',
        title: 'Redis 主实例未启用 AUTH 强认证（空口令访问）',
        protocol: 'TCP / RESP',
        account: 'default',
        maskedSecret: '<空密码>',
        rawSecret: '(无密码 / 未认证直连)',
        description: '未配置 requirepass 与 ACL 强口令校验，内网任意可达主机均可直接读写缓存数据。',
        remediation: '配置 >= 16 位高强度 requirepass 并启用 ACL 用户隔离，同步收敛微隔离白名单。',
        status: 'open',
      },
    ],
  },
  'as-5': {
    hostname: 'billing-api-07',
    businessUnit: '计费与账务检索域',
    version: 'Elasticsearch 7.10.2',
    portType: '数据库',
    publicEndpoints: [],
    reason: 'Elasticsearch REST 9200 端口面向跨网段开放，存在关键组件漏洞，易被横向渗透拖库。',
    remediation: '通过 Agent 微隔离仅放行上游应用与 ETL 节点（10.16.22.41、10.22.6.112），升级 Log4j 与 ES 版本。',
    vulns: [
      {
        id: 'as5-v1',
        cve: 'CVE-2021-44228',
        title: 'Apache Log4j2 JNDI 注入远程代码执行',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Elasticsearch 7.10.2 / Log4j2',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: '检索请求触发日志记录时可利用 JNDI lookup 远程加载恶意类导致主机沦陷。',
        remediation: '升级 Elasticsearch 至 7.17.16+，收紧 9200 端口微隔离白名单并禁绝出网 LDAP/RMI。',
      },
      {
        id: 'as5-v2',
        cve: 'CVE-2023-31419',
        title: 'Elasticsearch 检索解析栈溢出拒绝服务',
        severity: 'high',
        cvss: 7.5,
        hasExp: false,
        component: 'Elasticsearch 7.10.2',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '构造深层嵌套 DSL 查询可引发节点 JVM 堆栈溢出宕机。',
        remediation: '升级 ES 版本并配置查询复杂度阈值与微隔离白名单。',
      },
      {
        id: 'as5-v3',
        cve: 'CVE-2022-23712',
        title: 'Elasticsearch 未开启 TLS 双向传输加密',
        severity: 'medium',
        cvss: 5.9,
        hasExp: false,
        component: 'ES HTTP Transport',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '9200 端口 HTTP 接口明文传输账务索引数据。',
        remediation: '开启 xpack.security.http.ssl 并仅允许受信任业务节点调用。',
      },
    ],
    weakPasswords: [],
  },
  'as-6': {
    hostname: 'jump-win2012-01',
    businessUnit: '运维管理与桌面跳板域',
    version: 'Windows Server 2012 R2 RDP',
    portType: '远程管理',
    publicEndpoints: [],
    reason: '3389 远程桌面端口未收敛访问源，捕获异常外部跳板 185.220.101.44 爆破记录且存在默认管理员弱口令。',
    remediation: '通过微隔离将 3389 严格收敛至运维堡垒机 10.16.8.10，修复 BlueKeep 漏洞并强制更换管理员密码。',
    vulns: [
      {
        id: 'as6-v1',
        cve: 'CVE-2019-0708',
        title: 'Windows 远程桌面服务远程代码执行（BlueKeep）',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Windows RDP',
        ruleLabel: '暂无规则',
        lifecycleState: '未处置',
        description: '无需用户交互即可在 RDP 认证前触发内核释放后重用，导致高危蠕虫式传播风险。',
        remediation: '立即启用网络级别身份验证（NLA），安装官方安全补丁并仅放行堡垒机入站。',
      },
    ],
    weakPasswords: [
      {
        id: 'as6-w1',
        title: 'Windows RDP 管理员账户命中常见运维弱口令',
        protocol: 'RDP / TCP',
        account: 'Administrator',
        maskedSecret: 'Ad••••24',
        rawSecret: 'Admin@2024',
        description: '基线巡检命中年份组合弱口令字典，存在被内网横向爆破接管跳板机的风险。',
        remediation: '强制修改为 16 位以上随机复杂密码，开启账户登录失败锁定策略与 MFA。',
        status: 'open',
      },
    ],
  },
  'as-7': {
    hostname: 'cdn-edge-77',
    businessUnit: '公网 CDN 边缘分发节点',
    version: 'Nginx 1.24.0',
    portType: 'Web服务',
    publicEndpoints: ['203.0.113.77:80'],
    reason: '边缘节点 80 明文 HTTP 端口对外开放，存在旧版头部解析中危风险，建议强制跳转 HTTPS 并收敛非业务源。',
    remediation: '将 80 端口配置为仅 301 重定向至 443 HTTPS，并升级 Nginx 边缘分发镜像。',
    vulns: [
      {
        id: 'as7-v1',
        cve: 'CVE-2023-44487',
        title: 'HTTP/2 Rapid Reset 拒绝服务漏洞',
        severity: 'medium',
        cvss: 6.5,
        hasExp: false,
        component: 'Nginx 1.24.0',
        ruleLabel: '告警',
        lifecycleState: '已下发规则',
        description: '恶意客户端高频发送流重置帧可消耗边缘代理 CPU 与连接池资源。',
        remediation: '升级 Nginx 至 1.25.3+ 并配置单连接流速率限制。',
      },
    ],
    weakPasswords: [],
  },
};

const PRE_CONVERGED_ITEMS: AttackSurfaceItem[] = [
  {
    id: 'hp-5',
    ip: '10.16.8.55',
    port: 3306,
    protocol: 'TCP',
    service: 'MySQL',
    version: 'MySQL 8.0.32',
    portType: '数据库',
    hostname: 'db-mysql-prod-02',
    businessUnit: '核心交易数据库集群',
    owner: 'DBA',
    lastSeen: '2026-03-07 08:11',
    highRiskPort: true,
    exposed: false,
    exposureLabel: '内网可达',
    publicEndpoints: [],
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.0',
    reason: '核心生产数据库 3306 端口原存在宽泛内网段开放策略，已完成最小权限微隔离收敛。',
    remediation: '持续保持仅放行上游应用节点白名单，定期审计 DBA 临时变更申请。',
    vulns: [
      {
        id: 'hp5-v1',
        cve: 'CVE-2024-20961',
        title: 'MySQL Server Optimizer 权限提升与拒绝服务',
        severity: 'high',
        cvss: 7.2,
        hasExp: false,
        component: 'MySQL 8.0.32',
        ruleLabel: '阻断',
        lifecycleState: '暴露面已收敛',
        description: '攻击者通过网络访问 3306 端口可执行恶意查询造成实例异常。',
        remediation: '端口暴露面已通过微隔离收敛，建议于下次维护窗口升级至 8.0.36+。',
      },
    ],
    weakPasswords: [],
    inboundPeers: [
      {
        id: 'hp5-peer-1',
        sourceIp: '10.16.22.41',
        sourceLabel: 'web-tomcat-prod-03',
        hits24h: 18420,
        stability: 'high',
        lastSeen: '2026-03-07 08:11:26',
        recommendedAllow: true,
      },
      {
        id: 'hp5-peer-2',
        sourceIp: '10.20.8.17',
        sourceLabel: 'billing-api-07',
        hits24h: 9640,
        stability: 'high',
        lastSeen: '2026-03-07 07:58:09',
        recommendedAllow: true,
      },
    ],
    status: 'converged',
    convergenceMethod: 'agent-microseg',
    convergedAt: '2026-03-06 16:40',
    whitelistCidrs: ['10.16.22.41', '10.20.8.17'],
    deployedRuleCount: 2,
  },
  {
    id: 'hp-6',
    ip: '10.48.12.29',
    port: 2379,
    protocol: 'TCP',
    service: 'etcd',
    version: 'etcd 3.5.9',
    portType: '容器编排',
    hostname: 'k8s-worker-node-29',
    businessUnit: '容器云平台底座',
    owner: '容器平台',
    lastSeen: '2026-03-07 09:10',
    highRiskPort: true,
    exposed: false,
    exposureLabel: '仅本地',
    publicEndpoints: [],
    agentStatus: '在线',
    agentVersion: 'Agent 3.2.1',
    reason: '容器编排核心组件 etcd 2379 端口已完成白名单微隔离收敛，仅允许 K8s Master 节点通信。',
    remediation: '保持 mTLS 证书校验与微隔离白名单同步，禁止工作节点直连 2379 端口。',
    vulns: [],
    weakPasswords: [],
    inboundPeers: [
      {
        id: 'hp6-peer-1',
        sourceIp: '10.48.12.2',
        sourceLabel: 'k8s-master-01',
        hits24h: 42180,
        stability: 'high',
        lastSeen: '2026-03-07 09:10:33',
        recommendedAllow: true,
      },
      {
        id: 'hp6-peer-2',
        sourceIp: '10.48.12.3',
        sourceLabel: 'k8s-master-02',
        hits24h: 39850,
        stability: 'high',
        lastSeen: '2026-03-07 09:10:31',
        recommendedAllow: true,
      },
    ],
    status: 'converged',
    convergenceMethod: 'agent-microseg',
    convergedAt: '2026-03-05 11:20',
    whitelistCidrs: ['10.48.12.2', '10.48.12.3'],
    deployedRuleCount: 2,
  },
];

function isSuspiciousSource(ip: string, host?: string) {
  const lower = (host ?? '').toLowerCase();
  if (
    lower.includes('scan') ||
    lower.includes('probe') ||
    lower.includes('unknown') ||
    lower.includes('internet') ||
    lower.includes('ext-')
  ) {
    return true;
  }
  return !ip.startsWith('10.') && !ip.startsWith('172.16.') && !ip.startsWith('192.168.');
}

export function buildInitialAttackSurfaceItems(): AttackSurfaceItem[] {
  const pendingItems: AttackSurfaceItem[] = ATTACK_SURFACE_ROWS.map((row) => {
    const convergeId = resolvePortConvergeId({ id: row.id, ip: row.ip, port: row.port });
    const target = getPortConvergeTarget(convergeId);
    const seed = SEED_ENRICHMENT_BY_ID[row.id];

    const inboundPeers: AttackSurfaceInboundPeer[] = (target?.visitors ?? []).map((v, idx) => {
      const suspicious = isSuspiciousSource(v.ip, v.host);
      return {
        id: `${row.id}-peer-${idx}`,
        sourceIp: v.ip,
        sourceLabel: v.host ?? '未知来源主机',
        hits24h: suspicious ? 120 + idx * 45 : 4800 + (idx + 1) * 1650,
        stability: suspicious ? 'anomalous' : idx === 0 ? 'high' : 'medium',
        lastSeen: v.lastSeen,
        recommendedAllow: !suspicious,
      };
    });

    return {
      id: row.id,
      ip: row.ip,
      port: row.port,
      protocol: row.protocol,
      service: row.service,
      version: seed?.version ?? row.service,
      portType: seed?.portType ?? (row.highRiskPort ? '高危服务' : '业务服务'),
      hostname: target?.hostname ?? seed?.hostname ?? row.ip,
      businessUnit: seed?.businessUnit ?? row.owner,
      owner: row.owner,
      lastSeen: row.lastSeen,
      highRiskPort: row.highRiskPort,
      exposed: row.exposed,
      exposureLabel: row.exposureLabel,
      publicEndpoints: seed?.publicEndpoints ?? (row.exposed ? [`${row.ip}:${row.port}`] : []),
      agentStatus: target?.agentStatus ?? '未部署',
      agentVersion: target?.agentVersion,
      reason: seed?.reason ?? `${row.ip}:${row.port} 当前处于${row.exposureLabel}状态，建议按最小权限原则收敛。`,
      remediation: seed?.remediation ?? '建议通过微隔离策略仅放行必要业务访问源。',
      vulns: seed?.vulns ?? [],
      weakPasswords: seed?.weakPasswords ?? [],
      inboundPeers,
      status: 'pending',
    };
  });

  return [...pendingItems, ...PRE_CONVERGED_ITEMS];
}

function sortAttackSurfaceVulns(vulns: AttackSurfaceVuln[]): AttackSurfaceVuln[] {
  return [...vulns].sort((a, b) => {
    const expDiff = (b.hasExp ? 1 : 0) - (a.hasExp ? 1 : 0);
    if (expDiff !== 0) return expDiff;
    const levelDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (levelDiff !== 0) return levelDiff;
    return b.cvss - a.cvss;
  });
}

function getVulnLifecycleClass(state: AttackSurfaceVuln['lifecycleState']) {
  switch (state) {
    case '已修复':
      return 'text-emerald-700 dark:text-emerald-300';
    case '暴露面已收敛':
      return 'text-violet-700 dark:text-violet-300';
    case '已下发规则':
      return 'text-sky-700 dark:text-sky-300';
    default:
      return 'text-rose-600 dark:text-rose-400';
  }
}

interface AttackSurfaceDetailDrawerProps {
  item: AttackSurfaceItem | null;
  onClose: () => void;
  copiedIp: string | null;
  onCopyIp: (ip: string) => void;
  onOpenMicroSeg: (item: AttackSurfaceItem) => void;
  onOpenMicroSegPolicies: (item: AttackSurfaceItem) => void;
  onReopenConverge: (item: AttackSurfaceItem) => void;
}

export function AttackSurfaceDetailDrawer({
  item,
  onClose,
  copiedIp,
  onCopyIp,
  onOpenMicroSeg,
  onOpenMicroSegPolicies,
  onReopenConverge,
}: AttackSurfaceDetailDrawerProps) {
  const [expandedVulnId, setExpandedVulnId] = useState<string | null>(null);
  const [revealedWeakIds, setRevealedWeakIds] = useState<Record<string, boolean>>({});

  if (!item) {
    return (
      <AegisDrawer open={false} onClose={onClose} title="攻击面端口详情" size="lg">
        {null}
      </AegisDrawer>
    );
  }

  const isConverged = item.status === 'converged';
  const sortedVulns = sortAttackSurfaceVulns(item.vulns);
  const severityCounts = sortedVulns.reduce(
    (acc, v) => {
      if (v.severity === 'key-vuln') acc.critical += 1;
      else if (v.severity === 'urgent' || v.severity === 'high') acc.high += 1;
      else if (v.severity === 'medium') acc.medium += 1;
      else acc.low += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0 }
  );

  const agentInstalled = item.agentStatus === '在线' || item.agentStatus === '离线';

  return (
    <AegisDrawer
      open={Boolean(item)}
      onClose={onClose}
      title={`${item.ip}:${item.port} 攻击面端口详情`}
      subtitle={`${item.service} · ${item.protocol} · ${item.portType} · ${item.hostname}`}
      size="lg"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {agentInstalled && (
            <AegisButton
              variant="outline"
              size="table"
              onClick={() => {
                onClose();
                onOpenMicroSegPolicies(item);
              }}
            >
              策略台账
            </AegisButton>
          )}
          {!isConverged ? (
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
              onClick={() => {
                onClose();
                onOpenMicroSeg(item);
              }}
            >
              微隔离收敛
            </AegisButton>
          ) : (
            <>
              {!agentInstalled && (
                <AegisButton
                  variant="outline"
                  size="table"
                  onClick={() => {
                    onClose();
                    onOpenMicroSeg(item);
                  }}
                >
                  调整收敛
                </AegisButton>
              )}
              <AegisButton
                variant="outline"
                size="table"
                leftIcon={<Undo2 className="w-3.5 h-3.5" />}
                onClick={() => onReopenConverge(item)}
              >
                撤销收敛
              </AegisButton>
            </>
          )}
        </div>
      }
    >
      <div className="space-y-6">
        {/* 1. 端口与暴露面基础信息（样式对齐两高一弱高危端口详情） */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.08]">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Network className="w-3.5 h-3.5 text-violet-500" />
              <span className="font-mono font-semibold text-slate-900 dark:text-white">
                {item.ip}:{item.port}
              </span>
              <button
                type="button"
                onClick={() => onCopyIp(item.ip)}
                title="复制资产 IP"
                className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
              >
                {copiedIp === item.ip ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
              </button>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span className="text-slate-600 dark:text-slate-300">{item.portType}</span>
              {item.highRiskPort && (
                <>
                  <span className="text-slate-300 dark:text-slate-600">·</span>
                  <span className="text-rose-600 dark:text-rose-400 font-medium">高危端口</span>
                </>
              )}
            </div>
            <span
              className={`text-xs font-semibold ${
                isConverged
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : item.exposed
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {isConverged
                ? `已收敛（${item.convergenceMethod === 'bypass-policy' ? '旁路策略' : 'Agent 微隔离'}）`
                : item.exposureLabel}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">服务 / 协议 / 版本</dt>
              <dd className="mt-0.5 font-mono text-slate-900 dark:text-white">
                {item.service} · {item.protocol}
                {item.version && item.version !== item.service ? ` · ${item.version}` : ''}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">Agent 状态</dt>
              <dd
                className={`mt-0.5 font-medium ${
                  item.agentStatus === '在线'
                    ? 'text-teal-700 dark:text-teal-300'
                    : item.agentStatus === '离线'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {agentInstalled
                  ? `${item.agentStatus}（${item.agentVersion ?? 'AegisAgent'}）`
                  : '未安装 Agent'}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">主机名 / 业务域</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {item.hostname} · {item.businessUnit}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] text-slate-400 dark:text-slate-500">资产责任人 / 最近观测</dt>
              <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                {item.owner} · <span className="font-mono text-[11px] text-slate-500">{item.lastSeen}</span>
              </dd>
            </div>
          </dl>

          {/* 公网暴露入口明细 */}
          {item.exposed && item.publicEndpoints.length > 0 && !isConverged && (
            <div className="rounded-xl bg-rose-500/[0.05] dark:bg-rose-500/[0.08] border border-rose-200/80 dark:border-rose-500/25 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-700 dark:text-rose-300">
                  <Globe className="w-3.5 h-3.5 shrink-0" />
                  <span>公网暴露入口（{item.publicEndpoints.length} 条）</span>
                </span>
                <span className="text-[11px] text-rose-600/80 dark:text-rose-300/80">
                  {item.exposureLabel}
                </span>
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11.5px] text-slate-800 dark:text-slate-200">
                {item.publicEndpoints.map((ep) => (
                  <span key={ep} className="tabular-nums">
                    {ep} → {item.ip}:{item.port}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* 已收敛策略摘要卡片 */}
          {isConverged && (
            <div className="rounded-xl bg-emerald-500/[0.06] border border-emerald-200/80 dark:border-emerald-500/30 p-3 text-xs text-emerald-800 dark:text-emerald-200 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    {item.convergenceMethod === 'bypass-policy'
                      ? '旁路阻断与收敛策略已生效'
                      : '微隔离白名单策略已生效'}
                  </span>
                </span>
                {item.convergedAt && (
                  <span className="font-mono text-[11px] opacity-80 tabular-nums">
                    收敛于 {item.convergedAt}
                  </span>
                )}
              </div>
              <p className="font-mono text-[11px] opacity-90">
                放行源：
                {item.whitelistCidrs?.length
                  ? item.whitelistCidrs.join('、')
                  : '仅放行基线业务访问源'}
                {item.deployedRuleCount ? `（共生效 ${item.deployedRuleCount} 条入站规则）` : ''}；其余来源默认拦截。
              </p>
            </div>
          )}
        </section>

        {/* 2. 该端口下全部关联漏洞 */}
        <section className="space-y-3 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white inline-flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
              <span>该端口下全部关联漏洞（{sortedVulns.length}）</span>
            </h3>
            {sortedVulns.length > 0 && (
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                关键 <strong className="text-rose-600 dark:text-rose-400">{severityCounts.critical}</strong> · 高{' '}
                <strong className="text-amber-600 dark:text-amber-400">{severityCounts.high}</strong> · 中{' '}
                <strong className="text-violet-600 dark:text-violet-300">{severityCounts.medium}</strong> · 低{' '}
                <strong>{severityCounts.low}</strong>
              </span>
            )}
          </div>

          {sortedVulns.length === 0 ? (
            <p className="text-xs text-slate-400 dark:text-slate-500 py-2">
              该端口暂未检测到关联漏洞，建议按最小权限原则持续收敛访问暴露面。
            </p>
          ) : (
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.08] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
              {sortedVulns.map((v) => {
                const isExpanded = expandedVulnId === v.id;
                const displayLifecycle = isConverged && v.lifecycleState !== '已修复' ? '暴露面已收敛' : v.lifecycleState;
                return (
                  <div
                    key={v.id}
                    role="button"
                    tabIndex={0}
                    onClick={() => setExpandedVulnId(isExpanded ? null : v.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setExpandedVulnId(isExpanded ? null : v.id);
                      }
                    }}
                    className="p-3.5 bg-white/70 dark:bg-white/[0.02] hover:bg-slate-50/90 dark:hover:bg-white/[0.05] transition-colors cursor-pointer space-y-1.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <VulnLevelText level={v.severity} />
                          <span className="font-semibold text-slate-900 dark:text-white leading-snug">
                            {v.title}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                          <span>{v.cve}</span>
                          <span>·</span>
                          <span className="text-rose-600 dark:text-rose-400 font-semibold">
                            CVSS {v.cvss.toFixed(1)}
                          </span>
                          {v.hasExp && (
                            <>
                              <span>·</span>
                              <span className="text-rose-600 dark:text-rose-400 font-semibold">
                                含 EXP
                              </span>
                            </>
                          )}
                          <span>·</span>
                          <span>规则：{v.ruleLabel}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className={`text-[11px] font-medium ${getVulnLifecycleClass(displayLifecycle)}`}>
                          {displayLifecycle}
                        </span>
                        <ChevronDown
                          className={`w-3.5 h-3.5 text-slate-400 transition-transform ${
                            isExpanded ? 'rotate-180' : ''
                          }`}
                        />
                      </div>
                    </div>
                    <p
                      className={`text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed ${
                        isExpanded ? '' : 'line-clamp-2'
                      }`}
                    >
                      {v.description}
                    </p>
                    {isExpanded && (
                      <div className="pt-2 mt-1.5 border-t border-slate-200/60 dark:border-white/[0.06] text-[11.5px] space-y-1">
                        <p className="text-slate-500 dark:text-slate-400">
                          <span className="font-medium text-slate-700 dark:text-slate-200">命中组件：</span>
                          <span className="font-mono">{v.component}</span>
                        </p>
                        <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                          <span className="font-medium text-slate-700 dark:text-slate-200">处置建议：</span>
                          {v.remediation}
                        </p>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* 3. 该端口下关联弱口令 */}
        {item.weakPasswords.length > 0 && (
          <section className="space-y-3 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white inline-flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-amber-500" />
              <span>该端口下关联弱口令（{item.weakPasswords.length}）</span>
            </h3>
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.08] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
              {item.weakPasswords.map((weak) => {
                const revealed = Boolean(revealedWeakIds[weak.id]);
                return (
                  <div
                    key={weak.id}
                    className="p-3.5 bg-amber-500/[0.03] dark:bg-amber-500/[0.05] space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-slate-900 dark:text-white">{weak.title}</span>
                      <span className="font-mono text-[11px] text-amber-700 dark:text-amber-300">
                        {weak.protocol}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] font-mono text-slate-600 dark:text-slate-300">
                      <span>
                        账号 <strong className="text-slate-900 dark:text-white">{weak.account}</strong>
                      </span>
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-white/90 dark:bg-white/[0.06] border border-slate-200/80 dark:border-white/[0.08]">
                        <span>{revealed ? weak.rawSecret : weak.maskedSecret}</span>
                        <button
                          type="button"
                          onClick={() =>
                            setRevealedWeakIds((prev) => ({ ...prev, [weak.id]: !prev[weak.id] }))
                          }
                          aria-label={revealed ? '隐藏口令明文' : '查看口令明文'}
                          className="p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        >
                          {revealed ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                        </button>
                      </span>
                    </div>
                    <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      {weak.description} 建议：{weak.remediation}
                    </p>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* 4. 观测到的入向访问源 */}
        {item.inboundPeers.length > 0 && (
          <section className="space-y-2.5 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
              观测到的入向访问源（{item.inboundPeers.length}）
            </h3>
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07] rounded-xl border border-slate-200/75 dark:border-white/[0.08] overflow-hidden">
              {item.inboundPeers.map((peer) => {
                const isAllowed = isConverged
                  ? (item.whitelistCidrs ?? []).includes(peer.sourceIp)
                  : peer.recommendedAllow;
                return (
                  <div
                    key={peer.id}
                    className="px-3 py-2.5 flex items-center justify-between gap-2 text-xs bg-slate-50/50 dark:bg-white/[0.015]"
                  >
                    <div className="min-w-0">
                      <p className="font-mono font-medium text-slate-800 dark:text-slate-100 truncate">
                        {peer.sourceIp}{' '}
                        <span className="font-sans text-slate-500 dark:text-slate-400 font-normal">
                          · {peer.sourceLabel}
                        </span>
                      </p>
                      <p className="text-[11px] text-slate-400 dark:text-slate-500">
                        最近活跃 {peer.lastSeen}
                      </p>
                    </div>
                    <span
                      className={`text-[11px] font-medium shrink-0 ${
                        isAllowed
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {isConverged
                        ? isAllowed
                          ? '已放行白名单'
                          : '已默认拦截'
                        : peer.recommendedAllow
                        ? '建议放行白名单'
                        : '建议阻断'}
                    </span>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* 5. 暴露原因与收敛建议 */}
        <section className="space-y-2 pt-4 border-t border-slate-200/75 dark:border-white/[0.08]">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">暴露原因与收敛建议</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">{item.reason}</p>
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            建议：{item.remediation}
          </p>
        </section>
      </div>
    </AegisDrawer>
  );
}
