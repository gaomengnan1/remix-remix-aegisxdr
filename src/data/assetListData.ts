/**
 * 资产列表静态台账数据（Mock）
 * 字段：资产IP / 名称 / 开放端口数 / 来源 / 安全域(子网) / 操作系统 / os_host / 发现时间
 */

export type AssetSource = 'agent' | 'scan' | 'traffic' | 'cmdb' | 'cloud';

export type AssetCategory = '主机' | '容器' | '数据库' | '网关' | '中间件';

export type AssetCriticality = '核心' | '重要' | '一般';

export interface AssetPortRecord {
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  exposure: '公网暴露' | '内网可达' | '仅本地';
}

export interface AssetListRecord {
  id: string;
  /** 资产 IP */
  ip: string;
  /** 资产名称 */
  name: string;
  /** 安全域（子网） */
  subnet: string;
  /** 操作系统 */
  os: string;
  /** os_host 主机指纹 */
  osHost: string;
  /** 来源 */
  source: AssetSource;
  /** 发现时间（展示文本） */
  discoveredAt: string;
  /** 距今小时数，用于时间快筛 */
  discoveredHoursAgo: number;
  category: AssetCategory;
  criticality: AssetCriticality;
  owner: string;
  agentStatus: '在线' | '离线' | '未部署';
  ports: AssetPortRecord[];
}

export const SOURCE_LABEL: Record<AssetSource, string> = {
  agent: 'Agent 上报',
  scan: '主动扫描',
  traffic: '流量嗅探',
  cmdb: 'CMDB 同步',
  cloud: '云 API 同步',
};

export const SOURCE_META: Record<
  AssetSource,
  { textClass: string; dotClass: string }
> = {
  agent: {
    textClass: 'text-violet-700 dark:text-violet-300',
    dotClass: 'bg-violet-500',
  },
  scan: {
    textClass: 'text-emerald-700 dark:text-emerald-400',
    dotClass: 'bg-emerald-500',
  },
  traffic: {
    textClass: 'text-amber-700 dark:text-amber-400',
    dotClass: 'bg-amber-500',
  },
  cmdb: {
    textClass: 'text-slate-600 dark:text-slate-300',
    dotClass: 'bg-slate-400',
  },
  cloud: {
    textClass: 'text-orange-600 dark:text-orange-400',
    dotClass: 'bg-orange-500',
  },
};

export const CATEGORY_LABEL: Record<AssetCategory, string> = {
  主机: '主机',
  容器: '容器',
  数据库: '数据库',
  网关: '网关',
  中间件: '中间件',
};

const PORT_POOL: AssetPortRecord[] = [
  { port: 22, protocol: 'TCP', service: 'ssh', exposure: '仅本地' },
  { port: 80, protocol: 'TCP', service: 'http', exposure: '公网暴露' },
  { port: 443, protocol: 'TCP', service: 'https', exposure: '公网暴露' },
  { port: 3306, protocol: 'TCP', service: 'mysql', exposure: '内网可达' },
  { port: 6379, protocol: 'TCP', service: 'redis', exposure: '公网暴露' },
  { port: 8080, protocol: 'TCP', service: 'http-alt', exposure: '内网可达' },
  { port: 9090, protocol: 'TCP', service: 'prometheus', exposure: '内网可达' },
  { port: 5432, protocol: 'TCP', service: 'postgresql', exposure: '内网可达' },
  { port: 27017, protocol: 'TCP', service: 'mongodb', exposure: '内网可达' },
  { port: 9200, protocol: 'TCP', service: 'elasticsearch', exposure: '内网可达' },
  { port: 21, protocol: 'TCP', service: 'ftp', exposure: '公网暴露' },
  { port: 23, protocol: 'TCP', service: 'telnet', exposure: '公网暴露' },
  { port: 3389, protocol: 'TCP', service: 'rdp', exposure: '内网可达' },
  { port: 1521, protocol: 'TCP', service: 'oracle', exposure: '仅本地' },
  { port: 445, protocol: 'TCP', service: 'smb', exposure: '内网可达' },
  { port: 11211, protocol: 'TCP', service: 'memcached', exposure: '公网暴露' },
];

interface AssetSeed {
  name: string;
  ip: string;
  subnet: string;
  os: string;
  osHost: string;
  source: AssetSource;
  category: AssetCategory;
  criticality: AssetCriticality;
  owner: string;
  agentStatus: '在线' | '离线' | '未部署';
  portCount: number;
  hoursAgo: number;
}

const ASSET_SEEDS: AssetSeed[] = [
  { name: 'prod-api-gw-02', ip: '10.24.18.14', subnet: '10.24.18.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'agent', category: '网关', criticality: '核心', owner: '架构平台组', agentStatus: '在线', portCount: 4, hoursAgo: 3 },
  { name: 'prod-api-gw-01', ip: '10.24.18.13', subnet: '10.24.18.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'agent', category: '网关', criticality: '核心', owner: '架构平台组', agentStatus: '在线', portCount: 4, hoursAgo: 5 },
  { name: 'k8s-worker-node-09', ip: '10.24.31.109', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'agent', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 9, hoursAgo: 8 },
  { name: 'k8s-worker-node-10', ip: '10.24.31.110', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'agent', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 7, hoursAgo: 9 },
  { name: 'k8s-master-01', ip: '10.24.31.7', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 11, hoursAgo: 12 },
  { name: 'db-ledger-primary', ip: '10.24.50.8', subnet: '10.24.50.0/24', os: 'Red Hat Enterprise 9.2', osHost: 'linux-rhel-9.2', source: 'agent', category: '数据库', criticality: '核心', owner: '数据基础设施组', agentStatus: '在线', portCount: 2, hoursAgo: 20 },
  { name: 'db-ledger-replica', ip: '10.24.50.9', subnet: '10.24.50.0/24', os: 'Red Hat Enterprise 9.2', osHost: 'linux-rhel-9.2', source: 'agent', category: '数据库', criticality: '核心', owner: '数据基础设施组', agentStatus: '在线', portCount: 2, hoursAgo: 22 },
  { name: 'redis-cache-prod-03', ip: '10.24.66.21', subnet: '10.24.66.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'scan', category: '中间件', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 3, hoursAgo: 26 },
  { name: 'redis-cache-prod-04', ip: '10.24.66.22', subnet: '10.24.66.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'scan', category: '中间件', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 3, hoursAgo: 27 },
  { name: 'jumpbox-bj-01', ip: '47.104.88.192', subnet: '47.104.88.0/24', os: 'Debian 12.6', osHost: 'linux-debian-12.6', source: 'traffic', category: '主机', criticality: '重要', owner: 'SRE 运维部', agentStatus: '在线', portCount: 3, hoursAgo: 30 },
  { name: 'jumpbox-bj-02', ip: '47.104.88.193', subnet: '47.104.88.0/24', os: 'Debian 12.6', osHost: 'linux-debian-12.6', source: 'traffic', category: '主机', criticality: '重要', owner: 'SRE 运维部', agentStatus: '在线', portCount: 3, hoursAgo: 31 },
  { name: 'FIN-WS-084', ip: '172.16.40.84', subnet: '172.16.40.0/24', os: 'Windows 11 Pro 24H2', osHost: 'windows-11-24h2', source: 'agent', category: '主机', criticality: '重要', owner: '财务中心', agentStatus: '在线', portCount: 5, hoursAgo: 36 },
  { name: 'FIN-WS-091', ip: '172.16.40.91', subnet: '172.16.40.0/24', os: 'Windows 11 Pro 24H2', osHost: 'windows-11-24h2', source: 'agent', category: '主机', criticality: '一般', owner: '财务中心', agentStatus: '在线', portCount: 4, hoursAgo: 38 },
  { name: 'HR-WS-212', ip: '172.16.41.212', subnet: '172.16.41.0/24', os: 'Windows 10 Enterprise 22H2', osHost: 'windows-10-22h2', source: 'agent', category: '主机', criticality: '一般', owner: '人力资源部', agentStatus: '离线', portCount: 6, hoursAgo: 44 },
  { name: 'ci-runner-legacy-04', ip: '10.24.90.44', subnet: '10.24.90.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'cmdb', category: '主机', criticality: '一般', owner: '研发效能组', agentStatus: '离线', portCount: 7, hoursAgo: 50 },
  { name: 'ci-runner-legacy-05', ip: '10.24.90.45', subnet: '10.24.90.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'cmdb', category: '主机', criticality: '一般', owner: '研发效能组', agentStatus: '未部署', portCount: 5, hoursAgo: 52 },
  { name: 'oss-static-01', ip: '203.0.113.18', subnet: '203.0.113.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'traffic', category: '中间件', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 3, hoursAgo: 58 },
  { name: 'oss-static-02', ip: '203.0.113.19', subnet: '203.0.113.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'traffic', category: '中间件', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 3, hoursAgo: 60 },
  { name: 'oss-portal-01', ip: '203.0.113.42', subnet: '203.0.113.0/24', os: 'Windows Server 2019', osHost: 'windows-server-2019', source: 'traffic', category: '主机', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 8, hoursAgo: 66 },
  { name: 'billing-service-11', ip: '10.24.24.211', subnet: '10.24.24.0/24', os: 'Ubuntu 20.04 LTS', osHost: 'linux-ubuntu-2004', source: 'agent', category: '主机', criticality: '核心', owner: '计费研发组', agentStatus: '在线', portCount: 6, hoursAgo: 70 },
  { name: 'billing-service-12', ip: '10.24.24.212', subnet: '10.24.24.0/24', os: 'Ubuntu 20.04 LTS', osHost: 'linux-ubuntu-2004', source: 'agent', category: '主机', criticality: '核心', owner: '计费研发组', agentStatus: '在线', portCount: 6, hoursAgo: 72 },
  { name: 'msg-center-01', ip: '10.24.27.33', subnet: '10.24.27.0/24', os: 'CentOS 8.5', osHost: 'linux-centos-8.5', source: 'scan', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '未部署', portCount: 9, hoursAgo: 76 },
  { name: 'msg-center-02', ip: '10.24.27.34', subnet: '10.24.27.0/24', os: 'CentOS 8.5', osHost: 'linux-centos-8.5', source: 'scan', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '未部署', portCount: 9, hoursAgo: 80 },
  { name: 'search-node-05', ip: '10.24.72.105', subnet: '10.24.72.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'cloud', category: '主机', criticality: '一般', owner: '搜索推荐组', agentStatus: '在线', portCount: 10, hoursAgo: 84 },
  { name: 'search-node-06', ip: '10.24.72.106', subnet: '10.24.72.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'cloud', category: '主机', criticality: '一般', owner: '搜索推荐组', agentStatus: '在线', portCount: 10, hoursAgo: 88 },
  { name: 'test-env-app-07', ip: '192.168.60.77', subnet: '192.168.60.0/24', os: 'Debian 11.9', osHost: 'linux-debian-11.9', source: 'scan', category: '主机', criticality: '一般', owner: '测试保障组', agentStatus: '未部署', portCount: 12, hoursAgo: 92 },
  { name: 'test-env-db-03', ip: '192.168.60.83', subnet: '192.168.60.0/24', os: 'Ubuntu 18.04 LTS', osHost: 'linux-ubuntu-1804', source: 'scan', category: '数据库', criticality: '一般', owner: '测试保障组', agentStatus: '未部署', portCount: 3, hoursAgo: 96 },
  { name: 'mgmt-nas-01', ip: '10.10.5.11', subnet: '10.10.5.0/24', os: 'TrueNAS SCALE 24.04', osHost: 'truenas-scale-24.04', source: 'cmdb', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 5, hoursAgo: 102 },
  { name: 'mgmt-bmc-11', ip: '10.10.9.21', subnet: '10.10.9.0/24', os: 'iDRAC9 固件 5.60', osHost: 'idrac9-5.60', source: 'cmdb', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '未部署', portCount: 2, hoursAgo: 108 },
  { name: 'mgmt-bmc-12', ip: '10.10.9.22', subnet: '10.10.9.0/24', os: 'iDRAC9 固件 5.60', osHost: 'idrac9-5.60', source: 'cmdb', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '未部署', portCount: 2, hoursAgo: 110 },
  { name: 'sec-scanner-01', ip: '10.24.12.9', subnet: '10.24.12.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'cloud', category: '主机', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 4, hoursAgo: 116 },
  { name: 'sec-scanner-02', ip: '10.24.12.10', subnet: '10.24.12.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'cloud', category: '主机', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 4, hoursAgo: 120 },
  { name: 'mq-broker-01', ip: '10.24.31.52', subnet: '10.24.31.0/24', os: 'OpenEuler 22.03', osHost: 'linux-openeuler-22.03', source: 'agent', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '在线', portCount: 6, hoursAgo: 128 },
  { name: 'mq-broker-02', ip: '10.24.31.53', subnet: '10.24.31.0/24', os: 'OpenEuler 22.03', osHost: 'linux-openeuler-22.03', source: 'agent', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '在线', portCount: 6, hoursAgo: 130 },
  { name: 'vpn-concentrator', ip: '47.104.88.5', subnet: '47.104.88.0/24', os: 'FortiOS 7.2.4', osHost: 'fortios-7.2.4', source: 'traffic', category: '网关', criticality: '核心', owner: '网络运维部', agentStatus: '未部署', portCount: 5, hoursAgo: 136 },
  { name: 'branch-router-bj', ip: '47.104.90.1', subnet: '47.104.90.0/24', os: 'Huawei VRP 8.21', osHost: 'vrp-8.21', source: 'traffic', category: '网关', criticality: '重要', owner: '网络运维部', agentStatus: '未部署', portCount: 4, hoursAgo: 140 },
  { name: 'branch-router-sh', ip: '47.104.91.1', subnet: '47.104.91.0/24', os: 'Huawei VRP 8.21', osHost: 'vrp-8.21', source: 'traffic', category: '网关', criticality: '重要', owner: '网络运维部', agentStatus: '未部署', portCount: 4, hoursAgo: 144 },
  { name: 'ai-train-01', ip: '10.24.80.11', subnet: '10.24.80.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'cloud', category: '主机', criticality: '重要', owner: '算法平台组', agentStatus: '在线', portCount: 7, hoursAgo: 150 },
  { name: 'ai-train-02', ip: '10.24.80.12', subnet: '10.24.80.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'cloud', category: '主机', criticality: '重要', owner: '算法平台组', agentStatus: '在线', portCount: 7, hoursAgo: 152 },
  { name: 'ai-infer-03', ip: '10.24.81.13', subnet: '10.24.81.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'cloud', category: '主机', criticality: '一般', owner: '算法平台组', agentStatus: '在线', portCount: 5, hoursAgo: 156 },
  { name: 'legacy-erp-app-01', ip: '10.24.15.31', subnet: '10.24.15.0/24', os: 'CentOS 6.10', osHost: 'linux-centos-6.10', source: 'cmdb', category: '主机', criticality: '重要', owner: 'ERP 实施组', agentStatus: '未部署', portCount: 13, hoursAgo: 164 },
  { name: 'legacy-erp-db-01', ip: '10.24.15.32', subnet: '10.24.15.0/24', os: 'CentOS 6.10', osHost: 'linux-centos-6.10', source: 'cmdb', category: '数据库', criticality: '重要', owner: 'ERP 实施组', agentStatus: '未部署', portCount: 4, hoursAgo: 166 },
  { name: 'log-collector-01', ip: '10.24.99.5', subnet: '10.24.99.0/24', os: 'openEuler 24.03', osHost: 'linux-openeuler-24.03', source: 'agent', category: '主机', criticality: '一般', owner: '安全运营部', agentStatus: '在线', portCount: 8, hoursAgo: 172 },
  { name: 'log-collector-02', ip: '10.24.99.6', subnet: '10.24.99.0/24', os: 'openEuler 24.03', osHost: 'linux-openeuler-24.03', source: 'agent', category: '主机', criticality: '一般', owner: '安全运营部', agentStatus: '在线', portCount: 8, hoursAgo: 176 },
  { name: 'office-nas-sh', ip: '172.16.52.9', subnet: '172.16.52.0/24', os: 'Synology DSM 7.2', osHost: 'dsm-7.2', source: 'cmdb', category: '主机', criticality: '一般', owner: 'IT 行政部', agentStatus: '离线', portCount: 6, hoursAgo: 182 },
  { name: 'office-printer-01', ip: '172.16.53.31', subnet: '172.16.53.0/24', os: 'HP LaserJet 固件 2.15', osHost: 'laserjet-2.15', source: 'traffic', category: '主机', criticality: '一般', owner: 'IT 行政部', agentStatus: '未部署', portCount: 3, hoursAgo: 190 },
  { name: 'waf-node-01', ip: '10.24.8.11', subnet: '10.24.8.0/24', os: 'CentOS 8.4', osHost: 'linux-centos-8.4', source: 'agent', category: '中间件', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 5, hoursAgo: 196 },
  { name: 'waf-node-02', ip: '10.24.8.12', subnet: '10.24.8.0/24', os: 'CentOS 8.4', osHost: 'linux-centos-8.4', source: 'agent', category: '中间件', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 5, hoursAgo: 200 },
  { name: 'jenkins-master-01', ip: '10.24.90.51', subnet: '10.24.90.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'agent', category: '主机', criticality: '重要', owner: '研发效能组', agentStatus: '在线', portCount: 4, hoursAgo: 206 },
];

const DISCOVERY_BASE = new Date('2026-12-04T10:30:00');

function formatDiscoveredAt(hoursAgo: number): string {
  const d = new Date(DISCOVERY_BASE.getTime() - hoursAgo * 3600 * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

function buildPorts(seed: AssetSeed, index: number): AssetPortRecord[] {
  const count = Math.min(seed.portCount, PORT_POOL.length);
  const start = index % Math.max(1, PORT_POOL.length - count);
  return PORT_POOL.slice(start, start + count).map((p) => ({ ...p }));
}

export const ASSET_LIST_RECORDS: AssetListRecord[] = ASSET_SEEDS.map((seed, index) => ({
  id: `AST-${String(index + 1).padStart(3, '0')}`,
  ip: seed.ip,
  name: seed.name,
  subnet: seed.subnet,
  os: seed.os,
  osHost: seed.osHost,
  source: seed.source,
  discoveredAt: formatDiscoveredAt(seed.hoursAgo),
  discoveredHoursAgo: seed.hoursAgo,
  category: seed.category,
  criticality: seed.criticality,
  owner: seed.owner,
  agentStatus: seed.agentStatus,
  ports: buildPorts(seed, index),
}));

export const ASSET_SUBNETS = Array.from(
  new Set(ASSET_LIST_RECORDS.map((r) => r.subnet))
).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));

export const ASSET_OS_FAMILIES = Array.from(
  new Set(ASSET_LIST_RECORDS.map((r) => r.os))
).sort((a, b) => a.localeCompare(b, 'zh-Hans-CN'));
