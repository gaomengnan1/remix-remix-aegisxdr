import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ClipboardPlus,
  Eye,
  EyeOff,
  KeyRound,
  ShieldBan,
} from 'lucide-react';
import {
  getPortConvergeTarget,
  resolvePortConvergeId,
  type AgentInstallStatus,
} from '../../data/assetAccessGraph';
import { ATTACK_SURFACE_ROWS } from '../../data/workbenchData';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import {
  DeployedRuleAction,
  PriorityLevel,
  SeverityLevel,
  VulnerabilityRecord,
} from '../../types/aegis';
import { VulnLevel } from '../common/SecurityPrimitives';
import { useAegisToast } from '../aegis/AegisToast';
import { AegisButton } from '../ui';
import { PortDetailDrawer, type UnifiedPortDetailData } from './PortDetailDrawer';
import { VulnDetailDrawer } from './VulnDetailDrawer';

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

function getVulnLifecycleClass(state: AttackSurfaceVuln['lifecycleState']) {
  switch (state) {
    case '已修复':
      return 'text-emerald-600 dark:text-emerald-400';
    case '暴露面已收敛':
      return 'text-slate-600 dark:text-slate-300';
    case '已下发规则':
      return 'text-slate-600 dark:text-slate-300';
    default:
      return 'text-rose-600 dark:text-rose-400';
  }
}

function mapLevelToSeverityPriority(level: VulnLevel): {
  severity: SeverityLevel;
  priority: PriorityLevel;
} {
  switch (level) {
    case 'key-vuln':
      return { severity: 'critical', priority: 'urgent' };
    case 'urgent':
      return { severity: 'critical', priority: 'high' };
    case 'high':
      return { severity: 'high', priority: 'high' };
    case 'medium':
      return { severity: 'medium', priority: 'track' };
    default:
      return { severity: 'low', priority: 'track' };
  }
}

interface AttackSurfaceDetailDrawerProps {
  item: AttackSurfaceItem | null;
  onClose: () => void;
  copiedIp: string | null;
  onCopyIp: (ip: string) => void;
  onOpenMicroSeg: (item: AttackSurfaceItem) => void;
  onCreateTicket?: (item: AttackSurfaceItem) => void;
}

export function AttackSurfaceDetailDrawer({
  item,
  onClose,
  copiedIp,
  onCopyIp,
  onOpenMicroSeg,
  onCreateTicket,
}: AttackSurfaceDetailDrawerProps) {
  const { intelList, vulnRecords } = useRiskDiscovery();
  const { pushToast } = useAegisToast();
  const [drilldown, setDrilldown] = useState<
    | { kind: 'vuln'; vulnId: string }
    | { kind: 'weak-pwd'; weakId: string }
    | null
  >(null);
  const [revealedWeakIds, setRevealedWeakIds] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setDrilldown(null);
  }, [item?.id]);

  const handleCloseAll = () => {
    setDrilldown(null);
    onClose();
  };

  const agentInstalled = item
    ? item.agentStatus === '在线' || item.agentStatus === '离线'
    : false;
  const isConverged = item?.status === 'converged';

  const unifiedPortData = useMemo<UnifiedPortDetailData | null>(() => {
    if (!item) return null;
    return {
      ip: item.ip,
      port: item.port,
      service: item.service,
      protocol: item.protocol,
      version: item.version,
      hostname: item.hostname,
      businessUnit: item.businessUnit,
      owner: item.owner,
      lastSeen: item.lastSeen,
      highRiskPort: item.highRiskPort,
      exposed: item.exposed,
      exposureLabel: item.exposed ? item.exposureLabel : undefined,
      publicEndpoints: item.publicEndpoints,
      agentInstalled,
      agentVersion: item.agentVersion,
      isConverged: item.status === 'converged',
      convergenceMethod: item.convergenceMethod,
      convergedAt: item.convergedAt,
      whitelistCidrs: item.whitelistCidrs,
      deployedRuleCount: item.deployedRuleCount,
      reason: item.reason,
      remediation: item.remediation,
      vulns: item.vulns.map((v) => {
        const displayLifecycle =
          item.status === 'converged' && v.lifecycleState !== '已修复'
            ? '暴露面已收敛'
            : v.lifecycleState;
        return {
          id: v.id,
          cve: v.cve,
          title: v.title,
          severity: v.severity,
          component: v.component,
          ruleLabel: v.ruleLabel,
          statusLabel: displayLifecycle,
          statusClassName: getVulnLifecycleClass(displayLifecycle),
          description: v.description,
          remediation: v.remediation,
        };
      }),
      weakPasswords: item.weakPasswords,
      inboundPeers: item.inboundPeers.map((peer) => ({
        id: peer.id,
        sourceIp: peer.sourceIp,
        sourceLabel: peer.sourceLabel,
        hits24h: peer.hits24h,
        lastSeen: peer.lastSeen,
      })),
    };
  }, [item, agentInstalled]);

  // 当用户在端口详情中点击关联漏洞或弱口令时，切换至与漏洞列表统一的 VulnDetailDrawer
  const selectedVulnRecord = useMemo<VulnerabilityRecord | null>(() => {
    if (!item || !drilldown) return null;

    if (drilldown.kind === 'vuln') {
      const v = item.vulns.find((x) => x.id === drilldown.vulnId);
      if (!v) return null;
      const targetCve = v.cve.trim().toUpperCase();
      const matchedRecord =
        vulnRecords.find(
          (r) => r.assetIp === item.ip && r.cveId.trim().toUpperCase() === targetCve
        ) ?? vulnRecords.find((r) => r.cveId.trim().toUpperCase() === targetCve);
      const matchedIntel = intelList.find((x) => x.cveId.trim().toUpperCase() === targetCve);
      const { severity, priority } = mapLevelToSeverityPriority(v.severity);
      const deployedRuleAction: DeployedRuleAction | null =
        v.ruleLabel === '阻断' ? 'BLOCK' : v.ruleLabel === '告警' ? 'ALERT' : null;

      return {
        id: matchedRecord?.id ?? `as-vuln-${item.id}-${v.id}`,
        cveId: v.cve,
        cnvdId: matchedRecord?.cnvdId,
        cnnvdId: matchedRecord?.cnnvdId,
        title: v.title,
        severity,
        cvss: matchedRecord?.cvss ?? v.cvss,
        cvssVector: matchedRecord?.cvssVector ?? '',
        status: v.lifecycleState === '已修复' ? 'fixed' : 'unfixed',
        priority,
        assetName: item.hostname,
        assetIp: item.ip,
        os: matchedRecord?.os ?? 'Linux',
        ports: [String(item.port)],
        protocol: item.protocol,
        vulnType: matchedRecord?.vulnType,
        tags: matchedRecord?.tags,
        managed: agentInstalled,
        businessUnit: item.businessUnit,
        exposure: item.exposed ? '公网暴露' : '内网核心',
        owner: item.owner,
        slaRemainingHours: matchedRecord?.slaRemainingHours ?? 24,
        discoveredAt: matchedRecord?.discoveredAt ?? item.lastSeen,
        fixedAt: v.lifecycleState === '已修复' ? '已修复' : matchedRecord?.fixedAt,
        cwe: matchedRecord?.cwe ?? 'CWE-000',
        affectedPackage: v.component,
        fixedVersion: matchedRecord?.fixedVersion ?? '建议升级至官方安全版本',
        remediationCmd: matchedRecord?.remediationCmd ?? '',
        mitigation: v.remediation || matchedRecord?.mitigation || matchedIntel?.remediation,
        summary: v.description || matchedRecord?.summary || matchedIntel?.description || '',
        attachments: matchedRecord?.attachments ?? [],
        timeline: matchedRecord?.timeline ?? [],
        deployedRuleAction,
        ruleId: matchedRecord?.ruleId,
        ruleName: matchedRecord?.ruleName ?? matchedIntel?.detectionRule,
        ruleEngine: matchedRecord?.ruleEngine ?? 'Aegis 流量深度检测 / 虚拟补丁引擎',
        exploitInWild: matchedRecord?.exploitInWild ?? (v.severity === 'key-vuln'),
        hasPublicPoc: matchedRecord?.hasPublicPoc ?? v.hasExp,
        sourceType: 'scan',
        sourceLabel: '攻击面聚合 · 资产扫描',
        sourceIntelId: matchedIntel?.id,
      };
    }

    const weak = item.weakPasswords.find((x) => x.id === drilldown.weakId);
    if (!weak) return null;
    const protoSlug = weak.protocol.toUpperCase().replace(/[^A-Z0-9]/g, '') || 'AUTH';
    const suffix = weak.id.replace(/[^0-9A-Za-z]/g, '').slice(-4).toUpperCase() || '0001';
    return {
      id: `as-weak-${item.id}-${weak.id}`,
      cveId: `WEAK-${protoSlug}-${suffix}`,
      title: weak.title,
      severity: 'high',
      cvss: 7.5,
      cvssVector: '',
      status: weak.status === 'resolved' ? 'fixed' : 'unfixed',
      priority: 'high',
      assetName: item.hostname,
      assetIp: item.ip,
      os: 'Linux',
      ports: [String(item.port)],
      protocol: weak.protocol,
      vulnType: '弱口令',
      tags: [weak.protocol, '弱口令治理'],
      managed: agentInstalled,
      businessUnit: item.businessUnit,
      exposure: item.exposed ? '公网暴露' : '内网核心',
      owner: item.owner,
      slaRemainingHours: 48,
      discoveredAt: item.lastSeen,
      cwe: 'CWE-521',
      affectedPackage: `${item.service} · 账号 ${weak.account}`,
      fixedVersion: '强口令策略（≥12位含大小写/数字/符号）',
      remediationCmd: '',
      mitigation: weak.remediation,
      summary: weak.description,
      attachments: [],
      timeline: [],
      deployedRuleAction: null,
      exploitInWild: false,
      hasPublicPoc: false,
      sourceType: 'scan',
      sourceLabel: '攻击面聚合 · 弱口令巡检',
    };
  }, [item, drilldown, vulnRecords, intelList, agentInstalled]);

  const activeWeakPwd =
    item && drilldown?.kind === 'weak-pwd'
      ? item.weakPasswords.find((w) => w.id === drilldown.weakId)
      : undefined;

  const portFooter = item ? (
    <div className="flex flex-wrap items-center justify-end gap-2">
      {onCreateTicket && (
        <AegisButton
          variant="outline"
          size="table"
          leftIcon={<ClipboardPlus className="w-3.5 h-3.5" />}
          onClick={() => onCreateTicket(item)}
        >
          生成工单
        </AegisButton>
      )}
      {!isConverged ? (
        <AegisButton
          variant="primary"
          size="table"
          leftIcon={<ShieldBan className="w-3.5 h-3.5" />}
          onClick={() => {
            handleCloseAll();
            onOpenMicroSeg(item);
          }}
        >
          收敛
        </AegisButton>
      ) : (
        <AegisButton variant="default" size="table" onClick={handleCloseAll}>
          关闭
        </AegisButton>
      )}
    </div>
  ) : null;

  return (
    <>
      {/* 统一 IP+端口详情抽屉（与两高一弱高危端口共用同一 PortDetailDrawer 组件） */}
      <PortDetailDrawer
        open={Boolean(item && !drilldown)}
        data={unifiedPortData}
        onClose={handleCloseAll}
        copiedIp={copiedIp}
        onCopyIp={onCopyIp}
        onSelectVuln={(v) => setDrilldown({ kind: 'vuln', vulnId: v.id })}
        onSelectWeakPwd={(w) => setDrilldown({ kind: 'weak-pwd', weakId: w.id })}
        footer={portFooter}
      />

      {/* 统一漏洞 / 弱口令详情抽屉（与漏洞列表复用同一 VulnDetailDrawer 组件） */}
      <VulnDetailDrawer
        vuln={selectedVulnRecord}
        intelList={intelList}
        onClose={handleCloseAll}
        onNotify={(tone, title, description) =>
          pushToast({ tone: tone === 'error' ? 'warning' : tone, title, description })
        }
        topBanner={
          item ? (
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => setDrilldown(null)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-600 dark:text-violet-400 hover:text-violet-700 dark:hover:text-violet-300 transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5 shrink-0" />
                <span>
                  返回 {item.ip}:{item.port} 端口详情
                </span>
              </button>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                {drilldown?.kind === 'weak-pwd' ? '端口关联弱口令详情' : '端口关联漏洞详情'}
              </span>
            </div>
          ) : undefined
        }
        extraSection={
          activeWeakPwd ? (
            <section className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03] px-4 py-3.5 space-y-2.5">
              <div className="inline-flex items-center gap-1.5 text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                <KeyRound className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <span>命中弱口令凭证</span>
              </div>
              <dl className="grid grid-cols-1 sm:grid-cols-3 gap-x-5 gap-y-2 text-xs pt-2 border-t border-slate-200/75 dark:border-white/[0.07]">
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">认证协议</dt>
                  <dd className="mt-0.5 font-mono font-medium text-slate-900 dark:text-white truncate">
                    {activeWeakPwd.protocol}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">风险账号</dt>
                  <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white truncate">
                    {activeWeakPwd.account}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="text-[11px] text-slate-400 dark:text-slate-500">命中口令</dt>
                  <dd className="mt-0.5 inline-flex items-center gap-1.5 font-mono text-slate-900 dark:text-white">
                    <span>
                      {revealedWeakIds[activeWeakPwd.id]
                        ? activeWeakPwd.rawSecret
                        : activeWeakPwd.maskedSecret}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setRevealedWeakIds((prev) => ({
                          ...prev,
                          [activeWeakPwd.id]: !prev[activeWeakPwd.id],
                        }))
                      }
                      aria-label={revealedWeakIds[activeWeakPwd.id] ? '隐藏口令明文' : '查看口令明文'}
                      className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                    >
                      {revealedWeakIds[activeWeakPwd.id] ? (
                        <EyeOff className="w-3.5 h-3.5" />
                      ) : (
                        <Eye className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </dd>
                </div>
              </dl>
            </section>
          ) : undefined
        }
        customFooter={
          <div className="flex items-center justify-between gap-2 w-full">
            <AegisButton
              variant="outline"
              size="table"
              leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
              onClick={() => setDrilldown(null)}
            >
              返回端口详情
            </AegisButton>
            <AegisButton variant="default" size="table" onClick={handleCloseAll}>
              关闭
            </AegisButton>
          </div>
        }
      />
    </>
  );
}
