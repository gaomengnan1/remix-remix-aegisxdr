import React, { createContext, useCallback, useContext, useState } from 'react';
import { VulnLevel } from '../components/common/SecurityPrimitives';

export type IncidentScope = 'ip-comprehensive' | 'single-vuln' | 'exposure-risk';
export type IncidentSourceModule = '两高一弱' | '暴露面' | '主动协同';
export type IncidentStatus = 'pending' | 'in-progress' | 'notified' | 'completed';
export type IncidentPriority = 'critical' | 'high' | 'medium';
export type RiskDimension = 'vuln' | 'port' | 'weak-password';
export type VulnRuleAction = 'none' | 'alert' | 'block';

export interface IncidentVulnRisk {
  id: string;
  dimension: 'vuln';
  cve: string;
  title: string;
  severity: VulnLevel;
  cvss: number;
  hasExp?: boolean;
  component: string;
  linkedPort?: number;
  description: string;
  remediation: string;
  ruleAction: VulnRuleAction;
  status: 'open' | 'ruled' | 'converged' | 'resolved';
  verifyResult?: 'exists' | 'not-exists';
  verifiedAt?: string;
}

export interface IncidentPortRisk {
  id: string;
  dimension: 'port';
  port: number;
  protocol: string;
  service: string;
  portType: '高危端口' | '常规端口';
  exposureLabel: string;
  liveness: 'alive' | 'dead' | 'unknown';
  linkedVulnCves: string[];
  reason: string;
  remediation: string;
  status: 'open' | 'converged' | 'resolved';
  convergenceMode?: string;
  verifiedAt?: string;
}

export interface IncidentWeakPwdRisk {
  id: string;
  dimension: 'weak-password';
  title: string;
  account: string;
  protocol: string;
  maskedSecret: string;
  rawSecret?: string;
  remediation: string;
  notified: boolean;
  status: 'open' | 'resolved';
  verifiedAt?: string;
}

export type IncidentRiskItem =
  | IncidentVulnRisk
  | IncidentPortRisk
  | IncidentWeakPwdRisk;

export type IncidentActivityCategory =
  | 'created'
  | 'rule'
  | 'converge'
  | 'verify'
  | 'notify'
  | 'note'
  | 'complete';

export interface IncidentActivityLog {
  id: string;
  time: string;
  actor: string;
  category: IncidentActivityCategory;
  summary: string;
  detail?: string;
}

export interface IncidentTicket {
  id: string;
  assetIp: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  ticketScope: IncidentScope;
  sourceModule: IncidentSourceModule;
  status: IncidentStatus;
  priority: IncidentPriority;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  slaDeadline: string;
  lastNotifiedAt?: string;
  notifiedChannel?: string;
  notifiedTo?: string;
  summaryNote?: string;
  riskItems: IncidentRiskItem[];
  activities: IncidentActivityLog[];
}

export type OperationCategory =
  | '工单流转'
  | '端口收敛'
  | '策略下发'
  | '邮件通知'
  | '漏洞验证'
  | '扫描任务';

export interface OperationRecordLog {
  id: string;
  time: string;
  category: OperationCategory;
  title: string;
  targetIp: string;
  summary: string;
  ticketId?: string;
  status: 'info' | 'success' | 'warning' | 'error';
  read: boolean;
}

export interface CreateIpIncidentPayload {
  assetIp: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  sourceModule: IncidentSourceModule;
  priority?: IncidentPriority;
  summaryNote?: string;
  vulns: Omit<IncidentVulnRisk, 'dimension'>[];
  ports: Omit<IncidentPortRisk, 'dimension'>[];
  weakPasswords: Omit<IncidentWeakPwdRisk, 'dimension'>[];
}

export interface CreateSingleRiskPayload {
  assetIp: string;
  hostname: string;
  businessUnit: string;
  owner: string;
  sourceModule: IncidentSourceModule;
  scope?: Exclude<IncidentScope, 'ip-comprehensive'>;
  priority?: IncidentPriority;
  riskItem: IncidentRiskItem;
  extraNote?: string;
}

export function formatNowTimestamp(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(
    now.getHours()
  )}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

export function computeTicketProgress(ticket: IncidentTicket) {
  const items = ticket.riskItems;
  const vulns = items.filter((i): i is IncidentVulnRisk => i.dimension === 'vuln');
  const ports = items.filter((i): i is IncidentPortRisk => i.dimension === 'port');
  const weakPwds = items.filter(
    (i): i is IncidentWeakPwdRisk => i.dimension === 'weak-password'
  );

  const isClosedItem = (item: IncidentRiskItem) =>
    item.status === 'resolved' || item.status === 'converged';

  const openVulns = vulns.filter((v) => v.status === 'open' || v.status === 'ruled').length;
  const openPorts = ports.filter((p) => p.status === 'open').length;
  const openWeakPwds = weakPwds.filter((w) => w.status === 'open').length;

  const totalCount = items.length;
  const closedCount = items.filter(isClosedItem).length;
  const pct = totalCount > 0 ? Math.round((closedCount / totalCount) * 100) : 100;

  return {
    totalCount,
    closedCount,
    openCount: totalCount - closedCount,
    pct,
    vulnTotal: vulns.length,
    vulnOpen: openVulns,
    portTotal: ports.length,
    portOpen: openPorts,
    weakTotal: weakPwds.length,
    weakOpen: openWeakPwds,
  };
}

const SEED_TICKETS: IncidentTicket[] = [
  {
    id: 'INC-20261123-031',
    assetIp: '10.20.66.31',
    hostname: 'win-dc-legacy-02',
    businessUnit: '内部办公域 / 终端认证节点',
    owner: '陈明哲',
    ticketScope: 'ip-comprehensive',
    sourceModule: '两高一弱',
    status: 'pending',
    priority: 'critical',
    createdAt: '2026-11-23 15:46:03',
    updatedAt: '2026-11-27 11:31:08',
    slaDeadline: '2026-12-05 18:00:00',
    summaryNote: '整机存在永恒之蓝 / BlueKeep 关键漏洞及 445/3389 高危端口与 SMB 默认弱口令。',
    riskItems: [
      {
        id: 'r-6631-v1',
        dimension: 'vuln',
        cve: 'MS17-010 (CVE-2017-0144)',
        title: 'Microsoft Windows SMBv1 MS17-010 多个远程代码执行漏洞',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Windows SMBv1 Service',
        linkedPort: 445,
        description: 'SMBv1 协议处理特制请求存在缓冲区溢出，可被远程投递载荷获取 SYSTEM 权限。',
        remediation: '禁用 SMBv1 协议并安装 MS17-010 安全补丁，同步微隔离收敛 445 端口。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-6631-v2',
        dimension: 'vuln',
        cve: 'CVE-2019-0708',
        title: 'Microsoft Windows 远程桌面服务 BlueKeep 远程代码执行漏洞',
        severity: 'key-vuln',
        cvss: 9.8,
        hasExp: true,
        component: 'Windows Remote Desktop Services',
        linkedPort: 3389,
        description: 'RDP 预认证阶段通道释放后重利用漏洞，可实现蠕虫级无交互远程代码执行。',
        remediation: '启用网络级身份验证（NLA）并安装安全更新，限制 3389 仅堡垒机源访问。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-6631-v3',
        dimension: 'vuln',
        cve: 'CVE-2020-0796',
        title: 'SMBv3 压缩报文头整数溢出远程代码执行（SMBGhost）',
        severity: 'urgent',
        cvss: 9.0,
        hasExp: false,
        component: 'srv2.sys',
        linkedPort: 445,
        description: 'Windows SMBv3 协议处理压缩数据头时存在整数溢出缺陷。',
        remediation: '安装 KB4551762 补丁或关闭 SMBv3 压缩特性。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-6631-v4',
        dimension: 'vuln',
        cve: 'CVE-2021-34527',
        title: 'Windows Print Spooler 远程代码执行漏洞（PrintNightmare）',
        severity: 'high',
        cvss: 8.8,
        hasExp: false,
        component: 'Print Spooler',
        linkedPort: 135,
        description: '非域控主机未禁用打印后台服务导致 RPC 远程驱动加载提权风险。',
        remediation: '若无打印需求请直接停用 Spooler 服务并收敛 135/445 RPC 访问。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-6631-p1',
        dimension: 'port',
        port: 445,
        protocol: 'TCP / SMB',
        service: 'Microsoft-DS',
        portType: '高危端口',
        exposureLabel: '公网映射',
        liveness: 'dead',
        linkedVulnCves: ['MS17-010 (CVE-2017-0144)', 'CVE-2020-0796'],
        reason: '445 文件共享高危端口未设置入向白名单，直接关联永恒之蓝等远程代码执行漏洞。',
        remediation: '收敛 445 端口入向流量，仅放通域控及运维白名单网段。',
        status: 'open',
      },
      {
        id: 'r-6631-p2',
        dimension: 'port',
        port: 3389,
        protocol: 'TCP / RDP',
        service: 'ms-wbt-server',
        portType: '高危端口',
        exposureLabel: '公网映射',
        liveness: 'alive',
        linkedVulnCves: ['CVE-2019-0708'],
        reason: '3389 远程桌面管理端口暴露于边界域，存在暴力破解与 BlueKeep 攻击面。',
        remediation: '通过微隔离收敛仅允许堡垒机 IP（10.20.1.50/32）接入。',
        status: 'open',
      },
      {
        id: 'r-6631-p3',
        dimension: 'port',
        port: 135,
        protocol: 'TCP / DCERPC',
        service: 'epmap',
        portType: '常规端口',
        exposureLabel: '边缘暴露',
        liveness: 'dead',
        linkedVulnCves: ['CVE-2021-34527'],
        reason: 'DCERPC 端口映射服务开放至办公域边界，可能被用于枚举内部接口。',
        remediation: '收窄 135 端口仅允许内网管理子网互信。',
        status: 'open',
      },
      {
        id: 'r-6631-w1',
        dimension: 'weak-password',
        title: 'SMB 默认凭据 / 弱口令登录风险',
        account: 'administrator',
        protocol: 'SMB / 445',
        maskedSecret: 'Ad•••••23',
        rawSecret: 'Admin@123',
        remediation: '立即修改本地管理员复杂口令并启用多因素认证（MFA）。',
        notified: false,
        status: 'open',
      },
    ],
    activities: [
      {
        id: 'act-1',
        time: '2026-11-27 11:31:08',
        actor: '林致远',
        category: 'verify',
        summary: '执行漏洞验证（CVE-2019-0708）',
        detail: '关键漏洞 · BlueKeep 远程代码执行漏洞 仍需结合 NLA 与端口收敛闭环。',
      },
      {
        id: 'act-2',
        time: '2026-11-27 11:28:56',
        actor: '林致远',
        category: 'verify',
        summary: '执行端口探测（:445 / :135）',
        detail: '当前边界探测显示 :445 与 :135 临时不可达，建议补齐微隔离策略防止规则回漂。',
      },
      {
        id: 'act-3',
        time: '2026-11-23 15:46:03',
        actor: '系统协同',
        category: 'created',
        summary: '生成整机两高一弱综合工单',
        detail: '自动聚合 10.20.66.31 下 4 项漏洞、3 个暴露端口及 1 项弱口令风险。',
      },
    ],
  },
  {
    id: 'INC-20261202-018',
    assetIp: '10.24.92.11',
    hostname: 'prod-redis-core-01',
    businessUnit: '核心交易域 / 交易缓存集群',
    owner: '张伟',
    ticketScope: 'ip-comprehensive',
    sourceModule: '两高一弱',
    status: 'in-progress',
    priority: 'critical',
    createdAt: '2026-12-02 09:15:22',
    updatedAt: '2026-12-03 14:20:10',
    slaDeadline: '2026-12-04 18:00:00',
    summaryNote: '核心 Redis 缓存集群暴露 6379/26379 端口且存在未授权与 Lua 沙箱逃逸风险。',
    riskItems: [
      {
        id: 'r-9211-v1',
        dimension: 'vuln',
        cve: 'CVE-2022-0543',
        title: 'Redis Lua 沙箱逃逸远程代码执行',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: 'Lua 引擎暴露 package 全局库，攻击者可通过 EVAL 脚本执行宿主机任意命令。',
        remediation: '下发阻断规则并升级至 Redis >= 7.0.15，同时收敛 6379 暴露面。',
        ruleAction: 'block',
        status: 'ruled',
      },
      {
        id: 'r-9211-v2',
        dimension: 'vuln',
        cve: 'CVE-2024-31449',
        title: 'Redis Lua bitop 库栈缓冲区溢出远程代码执行',
        severity: 'key-vuln',
        cvss: 9.4,
        hasExp: true,
        component: 'Redis 6.2.6',
        linkedPort: 6379,
        description: '特制 Lua 脚本调用 bit 库参数可导致栈溢出并触发任意指令执行。',
        remediation: '下发 Lua 命令入向阻断策略并排期升级至 Redis 7.2.6+。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-9211-v3',
        dimension: 'vuln',
        cve: 'CVE-2023-28856',
        title: 'Redis HINCRBYFLOAT 命令内存越界写入',
        severity: 'urgent',
        cvss: 8.6,
        component: 'Redis 6.2.6',
        linkedPort: 26379,
        description: '执行特制 HINCRBYFLOAT 参数可触发堆内存越界写入与权限提升风险。',
        remediation: '升级 Redis 至 >= 6.2.12 并禁用公网映射入口。',
        ruleAction: 'none',
        status: 'open',
      },
      {
        id: 'r-9211-p1',
        dimension: 'port',
        port: 6379,
        protocol: 'TCP / RESP',
        service: 'Redis Server',
        portType: '高危端口',
        exposureLabel: '公网直连',
        liveness: 'alive',
        linkedVulnCves: ['CVE-2022-0543', 'CVE-2024-31449'],
        reason: '核心 Redis 缓存端口通过边界网关直接映射到公网 47.108.19.84:6379。',
        remediation: '通过 Agent 微隔离仅放行交易网关白名单节点，其余来源 ALL 拒绝。',
        status: 'open',
      },
      {
        id: 'r-9211-p2',
        dimension: 'port',
        port: 26379,
        protocol: 'TCP / Sentinel',
        service: 'Redis Sentinel',
        portType: '高危端口',
        exposureLabel: '公网映射',
        liveness: 'dead',
        linkedVulnCves: ['CVE-2023-28856'],
        reason: 'Sentinel 哨兵端口已收敛至哨兵集群互信白名单。',
        remediation: '保持集群内部白名单互信策略，定期巡检基线漂移。',
        status: 'converged',
        convergenceMode: 'Agent 微隔离（白名单+ALL黑名单）',
        verifiedAt: '2026-12-03 14:20:10',
      },
      {
        id: 'r-9211-w1',
        dimension: 'weak-password',
        title: 'Redis requirepass 使用常见字典弱口令',
        account: 'default (requirepass)',
        protocol: 'RESP / 6379',
        maskedSecret: 're•••••23',
        rawSecret: 'redis123',
        remediation: '启用 Redis ACL 并配置 24 位以上随机强口令。',
        notified: true,
        status: 'open',
      },
    ],
    activities: [
      {
        id: 'act-9211-3',
        time: '2026-12-03 14:20:10',
        actor: '林致远',
        category: 'converge',
        summary: '完成端口 :26379 微隔离收敛',
        detail: '已下发哨兵集群白名单放通规则 + ALL 兜底拒绝策略。',
      },
      {
        id: 'act-9211-2',
        time: '2026-12-02 15:10:44',
        actor: '林致远',
        category: 'rule',
        summary: '对 CVE-2022-0543 下发入向阻断规则',
        detail: '已在边界 NDR/IPS 节点下发 Lua 恶意载荷实时阻断规则，待版本升级后验证关闭。',
      },
      {
        id: 'act-9211-1',
        time: '2026-12-02 09:15:22',
        actor: '林致远',
        category: 'created',
        summary: '从「两高一弱」整机生成修复工单',
        detail: '覆盖 10.24.92.11 全量漏洞、高危端口与弱口令风险，责任人张伟。',
      },
    ],
  },
  {
    id: 'INC-20261202-009',
    assetIp: '47.108.19.84',
    hostname: 'edge-nat-redis-gw',
    businessUnit: '公网边界网关 / NAT 映射入口',
    owner: '王磊',
    ticketScope: 'exposure-risk',
    sourceModule: '暴露面',
    status: 'notified',
    priority: 'high',
    createdAt: '2026-12-02 10:23:47',
    updatedAt: '2026-12-03 10:05:12',
    slaDeadline: '2026-12-05 12:00:00',
    lastNotifiedAt: '2026-12-03 10:05:12',
    notifiedChannel: '企业微信 + 邮件',
    notifiedTo: '王磊',
    summaryNote: '暴露面 EASM 扫描检出公网 47.108.19.84:6379 映射穿透内网缓存实例。',
    riskItems: [
      {
        id: 'r-84-v1',
        dimension: 'vuln',
        cve: 'CVE-2024-6387',
        title: 'OpenSSH regreSSHion 信号处理远程代码执行漏洞',
        severity: 'urgent',
        cvss: 8.1,
        hasExp: false,
        component: 'OpenSSH 8.9p1',
        linkedPort: 22,
        description: 'sshd 在 SIGALRM 信号处理函数中存在竞争条件，可导致未认证远程代码执行。',
        remediation: '升级 OpenSSH 至 >= 9.8p1 或配置 LoginGraceTime 0 缓解。',
        ruleAction: 'alert',
        status: 'ruled',
      },
      {
        id: 'r-84-p1',
        dimension: 'port',
        port: 22,
        protocol: 'TCP / SSH',
        service: 'OpenSSH',
        portType: '高危端口',
        exposureLabel: '公网直连',
        liveness: 'alive',
        linkedVulnCves: ['CVE-2024-6387'],
        reason: 'SSH 管理端口直接对互联网开放，存在暴力破解与 OpenSSH 漏洞暴露面。',
        remediation: '关闭公网 SSH 映射，切换至 VPN + 堡垒机单点接入。',
        status: 'open',
      },
      {
        id: 'r-84-w1',
        dimension: 'weak-password',
        title: 'SSH ops 运维账号口令复杂度不足',
        account: 'ops-deploy',
        protocol: 'SSH / 22',
        maskedSecret: 'op•••••88',
        rawSecret: 'ops202488',
        remediation: '禁用密码登录，强制改用 ED25519 密钥认证。',
        notified: true,
        status: 'open',
      },
    ],
    activities: [
      {
        id: 'act-84-2',
        time: '2026-12-03 10:05:12',
        actor: '林致远',
        category: 'notify',
        summary: '已发送限期整改通知（企业微信 + 邮件）',
        detail: '已催办责任人王磊于 2026-12-05 12:00 前关闭公网 SSH 映射并启用密钥登录。',
      },
      {
        id: 'act-84-1',
        time: '2026-12-02 10:23:47',
        actor: '系统协同',
        category: 'created',
        summary: '由「暴露面」生成公网暴露整改工单',
        detail: '命中公网 SSH 高危端口暴露及 CVE-2024-6387 风险。',
      },
    ],
  },
  {
    id: 'INC-20261124-012',
    assetIp: '10.10.10.36',
    hostname: 'fin-settlement-api-03',
    businessUnit: '支付结算域 / 核心网关',
    owner: '赵敏',
    ticketScope: 'single-vuln',
    sourceModule: '暴露面',
    status: 'completed',
    priority: 'critical',
    createdAt: '2026-11-24 17:26:11',
    updatedAt: '2026-12-02 18:34:14',
    completedAt: '2026-12-02 18:34:14',
    slaDeadline: '2026-12-03 18:00:00',
    riskItems: [
      {
        id: 'r-1036-v1',
        dimension: 'vuln',
        cve: 'CVE-2021-44228',
        title: 'Apache Log4j2 JNDI 远程代码执行漏洞（Log4Shell）',
        severity: 'key-vuln',
        cvss: 10.0,
        hasExp: true,
        component: 'log4j-core 2.14.1',
        linkedPort: 8443,
        description: 'JNDI lookup 解析未限制远程类加载，导致攻击者构造 Header 即可触发 RCE。',
        remediation: '升级 log4j-core 至 2.17.1+ 并开启格式消息禁止查找。',
        ruleAction: 'block',
        status: 'resolved',
        verifyResult: 'not-exists',
        verifiedAt: '2026-12-02 18:30:02',
      },
    ],
    activities: [
      {
        id: 'act-1036-3',
        time: '2026-12-02 18:34:14',
        actor: '林致远',
        category: 'complete',
        summary: '确认完成并归档工单',
        detail: '全部风险项已验证修复并通过复扫，工单正式闭环。',
      },
      {
        id: 'act-1036-2',
        time: '2026-12-02 18:30:02',
        actor: '赵敏',
        category: 'verify',
        summary: '复测验证通过（不存在漏洞）',
        detail: '已升级 log4j-core 至 2.17.2，主动载荷验证未复现。',
      },
      {
        id: 'act-1036-1',
        time: '2026-11-24 17:26:11',
        actor: '系统协同',
        category: 'created',
        summary: '生成关键漏洞专项工单',
        detail: '由暴露面检出 CVE-2021-44228 后自动建单并下发边界阻断规则。',
      },
    ],
  },
];

const SEED_OPERATION_LOGS: OperationRecordLog[] = [
  {
    id: 'op-01',
    time: '2026-12-03 14:20:10',
    category: '端口收敛',
    title: '微隔离端口收敛生效',
    targetIp: '10.24.92.11',
    summary: '已收敛 :26379 Sentinel 端口，下发哨兵互信白名单并启用 ALL 兜底拒绝。',
    ticketId: 'INC-20261202-018',
    status: 'success',
    read: false,
  },
  {
    id: 'op-02',
    time: '2026-12-03 10:05:12',
    category: '邮件通知',
    title: '弱口令与暴露面整改催办',
    targetIp: '47.108.19.84',
    summary: '已通过企业微信与邮件通知责任人王磊限期关闭公网 :22 映射。',
    ticketId: 'INC-20261202-009',
    status: 'info',
    read: false,
  },
  {
    id: 'op-03',
    time: '2026-12-02 18:34:14',
    category: '工单流转',
    title: '漏洞治理工单闭环归档',
    targetIp: '10.10.10.36',
    summary: 'Log4j2 关键漏洞复测通过并完成工单 INC-20261124-012 归档。',
    ticketId: 'INC-20261124-012',
    status: 'success',
    read: false,
  },
  {
    id: 'op-04',
    time: '2026-12-02 15:10:44',
    category: '策略下发',
    title: '关键漏洞阻断规则下发',
    targetIp: '10.24.92.11',
    summary: '已针对 CVE-2022-0543 下发入向阻断规则，等待开发升级后复测关闭。',
    ticketId: 'INC-20261202-018',
    status: 'success',
    read: true,
  },
  {
    id: 'op-05',
    time: '2026-12-02 14:41:53',
    category: '扫描任务',
    title: '关键漏洞定向核查异常',
    targetIp: '10.0.0.0/8',
    summary: '专项核查任务「边界基线巡检」部分跨网段节点探测超时，已自动重试。',
    status: 'warning',
    read: true,
  },
  {
    id: 'op-06',
    time: '2026-11-27 11:31:08',
    category: '漏洞验证',
    title: 'BlueKeep 漏洞可达性复核',
    targetIp: '10.20.66.31',
    summary: '已执行工单 INC-20261123-031 关联项 CVE-2019-0708 验证，仍待关闭 :3389。',
    ticketId: 'INC-20261123-031',
    status: 'info',
    read: true,
  },
  {
    id: 'op-07',
    time: '2026-11-26 11:38:06',
    category: '端口收敛',
    title: '边界端口批量收敛完成',
    targetIp: '10.10.10.223',
    summary: '通过旁路收敛策略关闭 :443 / :80 非白名单入向会话。',
    status: 'success',
    read: true,
  },
];

interface IncidentContextValue {
  tickets: IncidentTicket[];
  operationLogs: OperationRecordLog[];
  selectedTicketId: string | null;
  setSelectedTicketId: React.Dispatch<React.SetStateAction<string | null>>;
  createOrUpdateIpIncident: (
    payload: CreateIpIncidentPayload
  ) => { ticket: IncidentTicket; isNew: boolean; addedItems: number };
  createSingleRiskIncident: (
    payload: CreateSingleRiskPayload
  ) => { ticket: IncidentTicket; isNew: boolean };
  deployVulnRule: (
    ticketId: string,
    riskId: string,
    mode: Exclude<VulnRuleAction, 'none'>,
    actor?: string
  ) => void;
  verifyRiskItem: (
    ticketId: string,
    riskId: string,
    outcome: 'fixed' | 'still-exists',
    actor?: string
  ) => void;
  convergePortItem: (
    ticketId: string,
    portRiskId: string,
    convergenceMode: string,
    actor?: string
  ) => void;
  probePortLiveness: (
    ticketId: string,
    portRiskId: string,
    liveness: 'alive' | 'dead',
    actor?: string
  ) => void;
  notifyWeakPwdItem: (ticketId: string, weakId: string, actor?: string) => void;
  batchUpdateRisks: (
    ticketId: string,
    riskIds: string[],
    action: 'block-vulns' | 'converge-ports' | 'verify-fixed',
    actor?: string
  ) => number;
  sendTicketNotification: (
    ticketId: string,
    channel: string,
    recipient: string,
    slaDeadline: string,
    note: string,
    actor?: string
  ) => void;
  addTicketActivityNote: (ticketId: string, content: string, actor?: string) => void;
  completeTicket: (
    ticketId: string,
    autoCloseRemaining: boolean,
    closingSummary?: string,
    actor?: string
  ) => void;
  reopenTicket: (ticketId: string, actor?: string) => void;
  markOperationRead: (opId: string) => void;
  markAllOperationsRead: () => void;
}

const IncidentContext = createContext<IncidentContextValue | null>(null);

function makeTicketId(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const datePart = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}`;
  const rand = Math.floor(100 + Math.random() * 900);
  return `INC-${datePart}-${rand}`;
}

export function IncidentProvider({ children }: { children: React.ReactNode }) {
  const [tickets, setTickets] = useState<IncidentTicket[]>(SEED_TICKETS);
  const [operationLogs, setOperationLogs] =
    useState<OperationRecordLog[]>(SEED_OPERATION_LOGS);
  const [selectedTicketId, setSelectedTicketId] = useState<string | null>(null);

  const pushOpLog = useCallback(
    (entry: Omit<OperationRecordLog, 'id' | 'time' | 'read'>) => {
      const id = `op-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setOperationLogs((prev) => [
        {
          id,
          time: formatNowTimestamp(),
          read: false,
          ...entry,
        },
        ...prev,
      ]);
    },
    []
  );

  const createOrUpdateIpIncident = useCallback(
    (payload: CreateIpIncidentPayload) => {
      const nowStr = formatNowTimestamp();
      const incomingItems: IncidentRiskItem[] = [
        ...payload.vulns.map((v) => ({ ...v, dimension: 'vuln' as const })),
        ...payload.ports.map((p) => ({ ...p, dimension: 'port' as const })),
        ...payload.weakPasswords.map((w) => ({
          ...w,
          dimension: 'weak-password' as const,
        })),
      ];

      const existing = tickets.find(
        (t) =>
          t.assetIp === payload.assetIp &&
          t.ticketScope === 'ip-comprehensive' &&
          t.status !== 'completed'
      );

      if (existing) {
        const existingKeys = new Set(
          existing.riskItems.map((item) => {
            if (item.dimension === 'vuln') return `v:${item.cve}`;
            if (item.dimension === 'port') return `p:${item.port}`;
            return `w:${item.account}:${item.protocol}`;
          })
        );
        const added = incomingItems.filter((item) => {
          const k =
            item.dimension === 'vuln'
              ? `v:${item.cve}`
              : item.dimension === 'port'
              ? `p:${item.port}`
              : `w:${item.account}:${item.protocol}`;
          return !existingKeys.has(k);
        });

        const updatedTicket: IncidentTicket = {
          ...existing,
          updatedAt: nowStr,
          riskItems: [...existing.riskItems, ...added],
          activities: [
            {
              id: `act-${Date.now()}`,
              time: nowStr,
              actor: '林致远',
              category: 'created',
              summary:
                added.length > 0
                  ? `同步并补录 ${added.length} 项两高一弱风险`
                  : `从「${payload.sourceModule}」再次同步整机风险台账`,
              detail:
                added.length > 0
                  ? `已将 ${payload.assetIp} 最新检出项并入当前综合工单。`
                  : `工单已覆盖当前最新两高一弱清单，无需重复派单。`,
            },
            ...existing.activities,
          ],
        };

        setTickets((prev) =>
          prev.map((t) => (t.id === existing.id ? updatedTicket : t))
        );
        pushOpLog({
          category: '工单流转',
          title: `同步整机工单 ${existing.id}`,
          targetIp: payload.assetIp,
          summary:
            added.length > 0
              ? `已向 ${existing.id} 补录 ${added.length} 项新风险。`
              : `定位到已存在的整机工单 ${existing.id}。`,
          ticketId: existing.id,
          status: 'info',
        });

        return { ticket: updatedTicket, isNew: false, addedItems: added.length };
      }

      const ticketId = makeTicketId();
      const hasKeyOrCritical =
        payload.vulns.some(
          (v) => v.severity === 'key-vuln' || v.severity === 'urgent'
        ) || payload.ports.some((p) => p.portType === '高危端口');

      const newTicket: IncidentTicket = {
        id: ticketId,
        assetIp: payload.assetIp,
        hostname: payload.hostname,
        businessUnit: payload.businessUnit,
        owner: payload.owner,
        ticketScope: 'ip-comprehensive',
        sourceModule: payload.sourceModule,
        status: 'pending',
        priority: payload.priority ?? (hasKeyOrCritical ? 'critical' : 'high'),
        createdAt: nowStr,
        updatedAt: nowStr,
        slaDeadline: '2026-12-06 18:00:00',
        summaryNote:
          payload.summaryNote ||
          `聚合 ${payload.assetIp} 全部两高一弱风险（漏洞 ${payload.vulns.length}、端口 ${payload.ports.length}、弱口令 ${payload.weakPasswords.length}）。`,
        riskItems: incomingItems,
        activities: [
          {
            id: `act-${Date.now()}`,
            time: nowStr,
            actor: '林致远',
            category: 'created',
            summary: `创建整机两高一弱综合工单（来源：${payload.sourceModule}）`,
            detail: `共纳入 ${payload.vulns.length} 项漏洞、${payload.ports.length} 个暴露端口与 ${payload.weakPasswords.length} 项弱口令，指派责任人 ${payload.owner}。`,
          },
        ],
      };

      setTickets((prev) => [newTicket, ...prev]);
      pushOpLog({
        category: '工单流转',
        title: `新建整机工单 ${ticketId}`,
        targetIp: payload.assetIp,
        summary: `已由「${payload.sourceModule}」汇总 ${incomingItems.length} 项风险建单并指派 ${payload.owner}。`,
        ticketId,
        status: 'success',
      });

      return { ticket: newTicket, isNew: true, addedItems: incomingItems.length };
    },
    [tickets, pushOpLog]
  );

  const createSingleRiskIncident = useCallback(
    (payload: CreateSingleRiskPayload) => {
      const nowStr = formatNowTimestamp();
      const scope = payload.scope ?? 'single-vuln';
      const itemKey =
        payload.riskItem.dimension === 'vuln'
          ? payload.riskItem.cve
          : payload.riskItem.dimension === 'port'
          ? `:${payload.riskItem.port}`
          : payload.riskItem.account;

      const existing = tickets.find(
        (t) =>
          t.assetIp === payload.assetIp &&
          t.status !== 'completed' &&
          t.riskItems.some((r) => {
            if (r.dimension === 'vuln' && payload.riskItem.dimension === 'vuln') {
              return r.cve === payload.riskItem.cve;
            }
            if (r.dimension === 'port' && payload.riskItem.dimension === 'port') {
              return r.port === payload.riskItem.port;
            }
            return false;
          })
      );

      if (existing) {
        return { ticket: existing, isNew: false };
      }

      const ticketId = makeTicketId();
      const newTicket: IncidentTicket = {
        id: ticketId,
        assetIp: payload.assetIp,
        hostname: payload.hostname,
        businessUnit: payload.businessUnit,
        owner: payload.owner,
        ticketScope: scope,
        sourceModule: payload.sourceModule,
        status: 'pending',
        priority: payload.priority ?? 'high',
        createdAt: nowStr,
        updatedAt: nowStr,
        slaDeadline: '2026-12-06 18:00:00',
        summaryNote:
          payload.extraNote || `针对 ${payload.assetIp} · ${itemKey} 发起专项闭环整改。`,
        riskItems: [payload.riskItem],
        activities: [
          {
            id: `act-${Date.now()}`,
            time: nowStr,
            actor: '林致远',
            category: 'created',
            summary: `生成单风险专项工单（${itemKey}）`,
            detail: `来源「${payload.sourceModule}」，已同步派发至责任人 ${payload.owner}。`,
          },
        ],
      };

      setTickets((prev) => [newTicket, ...prev]);
      pushOpLog({
        category: '工单流转',
        title: `生成漏洞事件工单 ${ticketId}`,
        targetIp: payload.assetIp,
        summary: `已为 ${payload.assetIp} 的 ${itemKey} 创建修复工单并派发至 ${payload.owner}。`,
        ticketId,
        status: 'success',
      });

      return { ticket: newTicket, isNew: true };
    },
    [tickets, pushOpLog]
  );

  const deployVulnRule = useCallback(
    (
      ticketId: string,
      riskId: string,
      mode: Exclude<VulnRuleAction, 'none'>,
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      const modeLabel = mode === 'block' ? '阻断规则' : '告警规则';
      let targetIp = '';
      let cveLabel = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const nextItems = t.riskItems.map((item) => {
            if (item.id !== riskId || item.dimension !== 'vuln') return item;
            cveLabel = item.cve;
            const nextStatus =
              item.status === 'resolved' || item.status === 'converged'
                ? item.status
                : ('ruled' as const);
            return { ...item, ruleAction: mode, status: nextStatus };
          });
          return {
            ...t,
            status: t.status === 'pending' ? 'in-progress' : t.status,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'rule',
                summary: `已下发${modeLabel}（${cveLabel || riskId}）`,
                detail: `边界防御与探针检测规则已下发，待业务修复后执行漏洞验证即可闭环。`,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '策略下发',
          title: `工单 ${ticketId} 下发${modeLabel}`,
          targetIp,
          summary: `已为 ${cveLabel} 下发${modeLabel}。`,
          ticketId,
          status: 'success',
        });
      }
    },
    [pushOpLog]
  );

  const verifyRiskItem = useCallback(
    (
      ticketId: string,
      riskId: string,
      outcome: 'fixed' | 'still-exists',
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      const fixed = outcome === 'fixed';
      let targetIp = '';
      let itemLabel = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const nextItems = t.riskItems.map((item) => {
            if (item.id !== riskId) return item;
            if (item.dimension === 'vuln') {
              itemLabel = `${item.cve} · ${item.title}`;
              return {
                ...item,
                status: fixed
                  ? ('resolved' as const)
                  : item.ruleAction !== 'none'
                  ? ('ruled' as const)
                  : ('open' as const),
                verifyResult: fixed ? ('not-exists' as const) : ('exists' as const),
                verifiedAt: nowStr,
              };
            }
            if (item.dimension === 'port') {
              itemLabel = `端口 :${item.port}`;
              return {
                ...item,
                liveness: fixed ? ('dead' as const) : ('alive' as const),
                status: fixed ? ('resolved' as const) : item.status,
                verifiedAt: nowStr,
              };
            }
            itemLabel = `弱口令 (${item.account})`;
            return {
              ...item,
              status: fixed ? ('resolved' as const) : ('open' as const),
              verifiedAt: nowStr,
            };
          });

          return {
            ...t,
            status: t.status === 'pending' ? 'in-progress' : t.status,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'verify',
                summary: fixed
                  ? `复测验证通过，已关闭（${itemLabel}）`
                  : `复测仍存在风险（${itemLabel}）`,
                detail: fixed
                  ? `验证未再命中载荷或端口暴露，该项已标记闭环。`
                  : `复测仍检出暴露或弱口令特征，请继续推动责任人整改。`,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '漏洞验证',
          title: fixed ? '风险复测验证通过' : '复测仍检出风险',
          targetIp,
          summary: `${itemLabel} ${fixed ? '已确认闭环' : '仍存在待整改风险'}。`,
          ticketId,
          status: fixed ? 'success' : 'warning',
        });
      }
    },
    [pushOpLog]
  );

  const convergePortItem = useCallback(
    (
      ticketId: string,
      portRiskId: string,
      convergenceMode: string,
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      let targetIp = '';
      let portNum = 0;
      let cascadedVulns = 0;

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const portItem = t.riskItems.find(
            (i): i is IncidentPortRisk => i.id === portRiskId && i.dimension === 'port'
          );
          if (!portItem) return t;
          portNum = portItem.port;
          const linkedSet = new Set(portItem.linkedVulnCves);

          const nextItems = t.riskItems.map((item) => {
            if (item.id === portRiskId && item.dimension === 'port') {
              return {
                ...item,
                status: 'converged' as const,
                liveness: 'dead' as const,
                convergenceMode,
                verifiedAt: nowStr,
              };
            }
            if (
              item.dimension === 'vuln' &&
              (item.linkedPort === portItem.port || linkedSet.has(item.cve)) &&
              item.status !== 'resolved'
            ) {
              cascadedVulns += 1;
              return {
                ...item,
                status: 'converged' as const,
              };
            }
            return item;
          });

          return {
            ...t,
            status: t.status === 'pending' ? 'in-progress' : t.status,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'converge',
                summary: `已完成端口 :${portNum} 暴露面收敛`,
                detail: `采用「${convergenceMode}」策略收敛入向访问${
                  cascadedVulns > 0
                    ? `，同步将 ${cascadedVulns} 项关联漏洞标记为「暴露面已收敛」`
                    : ''
                }。`,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp && portNum) {
        pushOpLog({
          category: '端口收敛',
          title: `端口 :${portNum} 已收敛`,
          targetIp,
          summary: `通过「${convergenceMode}」完成收敛${
            cascadedVulns > 0 ? `，同步收敛 ${cascadedVulns} 项关联漏洞` : ''
          }。`,
          ticketId,
          status: 'success',
        });
      }
    },
    [pushOpLog]
  );

  const probePortLiveness = useCallback(
    (
      ticketId: string,
      portRiskId: string,
      liveness: 'alive' | 'dead',
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      let portNum = 0;
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const nextItems = t.riskItems.map((item) => {
            if (item.id !== portRiskId || item.dimension !== 'port') return item;
            portNum = item.port;
            return {
              ...item,
              liveness,
              verifiedAt: nowStr,
            };
          });
          return {
            ...t,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'verify',
                summary: `端口探测 :${portNum}（${
                  liveness === 'alive' ? '存活开放' : '不可达 / 不存活'
                }）`,
                detail:
                  liveness === 'alive'
                    ? '外部探针仍可握手连通，建议立即执行微隔离收敛或边界封禁。'
                    : '边界探测未建立 TCP 会话，端口已停止对外响应。',
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp && portNum) {
        pushOpLog({
          category: '漏洞验证',
          title: `端口 :${portNum} 存活性探测`,
          targetIp,
          summary: `探测结果：${liveness === 'alive' ? '存活开放' : '不存活'}。`,
          ticketId,
          status: liveness === 'alive' ? 'warning' : 'success',
        });
      }
    },
    [pushOpLog]
  );

  const notifyWeakPwdItem = useCallback(
    (ticketId: string, weakId: string, actor = '林致远') => {
      const nowStr = formatNowTimestamp();
      let targetIp = '';
      let account = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const nextItems = t.riskItems.map((item) => {
            if (item.id !== weakId || item.dimension !== 'weak-password') return item;
            account = item.account;
            return { ...item, notified: true };
          });
          return {
            ...t,
            status: t.status === 'pending' ? 'notified' : t.status,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'notify',
                summary: `已催办账号「${account}」弱口令整改`,
                detail: `已向资产责任人 ${t.owner} 下发限期改密提醒，改密后请执行验证闭环。`,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '邮件通知',
          title: `弱口令限期改密催办`,
          targetIp,
          summary: `已提醒整改账号「${account}」弱口令。`,
          ticketId,
          status: 'info',
        });
      }
    },
    [pushOpLog]
  );

  const batchUpdateRisks = useCallback(
    (
      ticketId: string,
      riskIds: string[],
      action: 'block-vulns' | 'converge-ports' | 'verify-fixed',
      actor = '林致远'
    ) => {
      if (riskIds.length === 0) return 0;
      const nowStr = formatNowTimestamp();
      const idSet = new Set(riskIds);
      let affectedCount = 0;
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const convergedPorts = new Set<number>();

          let nextItems = t.riskItems.map((item) => {
            if (!idSet.has(item.id)) return item;
            if (
              action === 'block-vulns' &&
              item.dimension === 'vuln' &&
              item.status !== 'resolved' &&
              item.status !== 'converged'
            ) {
              affectedCount += 1;
              return { ...item, ruleAction: 'block' as const, status: 'ruled' as const };
            }
            if (
              action === 'converge-ports' &&
              item.dimension === 'port' &&
              item.status === 'open'
            ) {
              affectedCount += 1;
              convergedPorts.add(item.port);
              return {
                ...item,
                status: 'converged' as const,
                liveness: 'dead' as const,
                convergenceMode: '批量微隔离收敛',
                verifiedAt: nowStr,
              };
            }
            if (
              action === 'verify-fixed' &&
              item.status !== 'resolved' &&
              item.status !== 'converged'
            ) {
              affectedCount += 1;
              if (item.dimension === 'vuln') {
                return {
                  ...item,
                  status: 'resolved' as const,
                  verifyResult: 'not-exists' as const,
                  verifiedAt: nowStr,
                };
              }
              if (item.dimension === 'port') {
                return {
                  ...item,
                  status: 'resolved' as const,
                  liveness: 'dead' as const,
                  verifiedAt: nowStr,
                };
              }
              return { ...item, status: 'resolved' as const, verifiedAt: nowStr };
            }
            return item;
          });

          if (convergedPorts.size > 0) {
            nextItems = nextItems.map((item) =>
              item.dimension === 'vuln' &&
              item.linkedPort &&
              convergedPorts.has(item.linkedPort) &&
              item.status !== 'resolved'
                ? { ...item, status: 'converged' as const }
                : item
            );
          }

          if (affectedCount === 0) return t;

          const labelMap = {
            'block-vulns': `批量下发阻断规则（${affectedCount} 项漏洞）`,
            'converge-ports': `批量收敛暴露端口（${affectedCount} 个端口）`,
            'verify-fixed': `批量复测验证闭环（${affectedCount} 项风险）`,
          };

          return {
            ...t,
            status: t.status === 'pending' ? 'in-progress' : t.status,
            updatedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category:
                  action === 'block-vulns'
                    ? 'rule'
                    : action === 'converge-ports'
                    ? 'converge'
                    : 'verify',
                summary: labelMap[action],
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp && affectedCount > 0) {
        pushOpLog({
          category:
            action === 'block-vulns'
              ? '策略下发'
              : action === 'converge-ports'
              ? '端口收敛'
              : '漏洞验证',
          title: `工单 ${ticketId} 批量处置`,
          targetIp,
          summary: `已批量处置 ${affectedCount} 项风险。`,
          ticketId,
          status: 'success',
        });
      }

      return affectedCount;
    },
    [pushOpLog]
  );

  const sendTicketNotification = useCallback(
    (
      ticketId: string,
      channel: string,
      recipient: string,
      slaDeadline: string,
      note: string,
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          return {
            ...t,
            status: t.status === 'completed' ? 'completed' : 'notified',
            updatedAt: nowStr,
            lastNotifiedAt: nowStr,
            notifiedChannel: channel,
            notifiedTo: recipient,
            slaDeadline,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'notify',
                summary: `已通过「${channel}」通知责任人 ${recipient}`,
                detail: `${note || '请按限期整改清单尽快完成闭环。'}（截止 SLA：${slaDeadline}）`,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '邮件通知',
          title: `已发送工单整改通知`,
          targetIp,
          summary: `通过 ${channel} 催办 ${recipient} 处理工单 ${ticketId}。`,
          ticketId,
          status: 'info',
        });
      }
    },
    [pushOpLog]
  );

  const addTicketActivityNote = useCallback(
    (ticketId: string, content: string, actor = '林致远') => {
      const trimmed = content.trim();
      if (!trimmed) return;
      const nowStr = formatNowTimestamp();
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          return {
            ...t,
            updatedAt: nowStr,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'note',
                summary: '添加处置记录',
                detail: trimmed,
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '工单流转',
          title: `更新工单 ${ticketId} 处置记录`,
          targetIp,
          summary: trimmed,
          ticketId,
          status: 'info',
        });
      }
    },
    [pushOpLog]
  );

  const completeTicket = useCallback(
    (
      ticketId: string,
      autoCloseRemaining: boolean,
      closingSummary?: string,
      actor = '林致远'
    ) => {
      const nowStr = formatNowTimestamp();
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          const nextItems = autoCloseRemaining
            ? t.riskItems.map((item) => {
                if (item.status === 'resolved' || item.status === 'converged') return item;
                if (item.dimension === 'vuln') {
                  return {
                    ...item,
                    status: 'resolved' as const,
                    verifyResult: 'not-exists' as const,
                    verifiedAt: nowStr,
                  };
                }
                if (item.dimension === 'port') {
                  return {
                    ...item,
                    status: 'converged' as const,
                    liveness: 'dead' as const,
                    verifiedAt: nowStr,
                  };
                }
                return { ...item, status: 'resolved' as const, verifiedAt: nowStr };
              })
            : t.riskItems;

          return {
            ...t,
            status: 'completed',
            updatedAt: nowStr,
            completedAt: nowStr,
            riskItems: nextItems,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'complete',
                summary: '确认完成并归档工单',
                detail:
                  closingSummary?.trim() ||
                  (autoCloseRemaining
                    ? '已核验剩余待治项并统一归档闭环。'
                    : '工单内全部两高一弱风险已处置闭环。'),
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '工单流转',
          title: `工单 ${ticketId} 已完成闭环`,
          targetIp,
          summary: closingSummary?.trim() || `资产 ${targetIp} 处置工单已确认完成归档。`,
          ticketId,
          status: 'success',
        });
      }
    },
    [pushOpLog]
  );

  const reopenTicket = useCallback(
    (ticketId: string, actor = '林致远') => {
      const nowStr = formatNowTimestamp();
      let targetIp = '';

      setTickets((prev) =>
        prev.map((t) => {
          if (t.id !== ticketId) return t;
          targetIp = t.assetIp;
          return {
            ...t,
            status: 'in-progress',
            completedAt: undefined,
            updatedAt: nowStr,
            activities: [
              {
                id: `act-${Date.now()}`,
                time: nowStr,
                actor,
                category: 'created',
                summary: '重新打开工单进行复核',
              },
              ...t.activities,
            ],
          };
        })
      );

      if (targetIp) {
        pushOpLog({
          category: '工单流转',
          title: `重开工单 ${ticketId}`,
          targetIp,
          summary: `工单已重新激活进入处置流程。`,
          ticketId,
          status: 'warning',
        });
      }
    },
    [pushOpLog]
  );

  const markOperationRead = useCallback((opId: string) => {
    setOperationLogs((prev) =>
      prev.map((op) => (op.id === opId ? { ...op, read: true } : op))
    );
  }, []);

  const markAllOperationsRead = useCallback(() => {
    setOperationLogs((prev) => prev.map((op) => ({ ...op, read: true })));
  }, []);

  return (
    <IncidentContext.Provider
      value={{
        tickets,
        operationLogs,
        selectedTicketId,
        setSelectedTicketId,
        createOrUpdateIpIncident,
        createSingleRiskIncident,
        deployVulnRule,
        verifyRiskItem,
        convergePortItem,
        probePortLiveness,
        notifyWeakPwdItem,
        batchUpdateRisks,
        sendTicketNotification,
        addTicketActivityNote,
        completeTicket,
        reopenTicket,
        markOperationRead,
        markAllOperationsRead,
      }}
    >
      {children}
    </IncidentContext.Provider>
  );
}

export function useOptionalIncident(): IncidentContextValue | null {
  return useContext(IncidentContext);
}

export function useIncident(): IncidentContextValue {
  const ctx = useContext(IncidentContext);
  if (!ctx) {
    throw new Error('useIncident must be used within IncidentProvider');
  }
  return ctx;
}

