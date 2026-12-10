/** 对象模块静态台账（Mock） */

export type ObjectSubnetNetworkType = '内网' | '公网';

export interface ObjectSubnetRow {
  id: string;
  /** 子网名称，如 DEV10 */
  name: string;
  networkType: ObjectSubnetNetworkType;
  cidr: string;
  /** 安全域 */
  zone: string;
  /** VLAN（可选） */
  vlan?: string;
  /** 是否开启被动发现 */
  passiveDiscovery: boolean;
}

export interface ObjectDomainRow {
  id: string;
  domain: string;
  resolveIp: string;
  bizSystem: string;
  env: '生产' | '预发' | '测试';
  owner: string;
  updatedAt: string;
}

export interface ObjectHighRiskPortRow {
  id: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  riskLevel: '紧急' | '高危' | '中危';
  reason: string;
  enabled: boolean;
}

export interface ObjectCategoryRow {
  id: string;
  field: string;
  values: string[];
}

export interface ObjectOwnerRow {
  id: string;
  name: string;
  department: string;
  email: string;
  phone: string;
  assetCount: number;
}

export const OBJECT_SUBNETS: ObjectSubnetRow[] = [
  {
    id: 'sn-1',
    name: 'DEV10',
    networkType: '内网',
    cidr: '10.10.10.0/24',
    zone: 'DEV',
    vlan: '10',
    passiveDiscovery: true,
  },
  {
    id: 'sn-2',
    name: 'DC90',
    networkType: '内网',
    cidr: '192.168.90.0/24',
    zone: 'DC',
    vlan: '90',
    passiveDiscovery: true,
  },
  {
    id: 'sn-3',
    name: '单主机',
    networkType: '内网',
    cidr: '172.16.66.16/32',
    zone: 'DEV',
    passiveDiscovery: true,
  },
  {
    id: 'sn-4',
    name: 'test',
    networkType: '内网',
    cidr: '1.1.1.1/32',
    zone: 'DC',
    passiveDiscovery: false,
  },
  {
    id: 'sn-5',
    name: 'PROD-CORE',
    networkType: '内网',
    cidr: '10.24.18.0/24',
    zone: 'PROD',
    vlan: '18',
    passiveDiscovery: true,
  },
  {
    id: 'sn-6',
    name: 'DMZ-EDGE',
    networkType: '公网',
    cidr: '203.0.113.0/24',
    zone: 'DMZ',
    vlan: '200',
    passiveDiscovery: true,
  },
];

export const OBJECT_DOMAINS: ObjectDomainRow[] = [
  {
    id: 'dm-1',
    domain: 'pay.internal.aegis.io',
    resolveIp: '10.24.18.14',
    bizSystem: '支付网关',
    env: '生产',
    owner: '赵启明',
    updatedAt: '2026-12-06',
  },
  {
    id: 'dm-2',
    domain: 'api.billing.aegis.io',
    resolveIp: '10.20.8.17',
    bizSystem: '计费中台',
    env: '生产',
    owner: '陈思琪',
    updatedAt: '2026-12-05',
  },
  {
    id: 'dm-3',
    domain: 'console-stg.aegis.io',
    resolveIp: '10.70.70.120',
    bizSystem: '运营控制台',
    env: '预发',
    owner: '林致远',
    updatedAt: '2026-12-01',
  },
  {
    id: 'dm-4',
    domain: 'cdn-edge.aegis.io',
    resolveIp: '203.0.113.77',
    bizSystem: '边缘加速',
    env: '生产',
    owner: '韩若水',
    updatedAt: '2026-11-28',
  },
];

export const OBJECT_HIGH_RISK_PORTS: ObjectHighRiskPortRow[] = [
  {
    id: 'hp-1',
    port: 6379,
    protocol: 'TCP',
    service: 'Redis',
    riskLevel: '紧急',
    reason: '未认证缓存端口，易被远程写入',
    enabled: true,
  },
  {
    id: 'hp-2',
    port: 2375,
    protocol: 'TCP',
    service: 'Docker API',
    riskLevel: '紧急',
    reason: '未加密 Docker Remote API',
    enabled: true,
  },
  {
    id: 'hp-3',
    port: 3389,
    protocol: 'TCP',
    service: 'RDP',
    riskLevel: '高危',
    reason: '远程桌面暴力破解面大',
    enabled: true,
  },
  {
    id: 'hp-4',
    port: 22,
    protocol: 'TCP',
    service: 'SSH',
    riskLevel: '高危',
    reason: '公网暴露需限制来源',
    enabled: true,
  },
  {
    id: 'hp-5',
    port: 445,
    protocol: 'TCP',
    service: 'SMB',
    riskLevel: '中危',
    reason: '横向移动常见入口',
    enabled: false,
  },
];

export const OBJECT_CATEGORIES: ObjectCategoryRow[] = [
  {
    id: 'cat-1',
    field: '操作系统',
    values: [
      'windows7',
      'windows10',
      'Windows server 2012',
      'Windows server 2016',
      'Windows server 2019',
      'centos7',
      'centos8',
      'unix',
      'windows 12',
      'windows XP',
    ],
  },
  {
    id: 'cat-2',
    field: '资产级别',
    values: ['一级', '二级', '三级', '重点'],
  },
  {
    id: 'cat-3',
    field: '资产类型',
    values: ['网络设备', '安全设备', '服务器', '终端', '监控设备'],
  },
  {
    id: 'cat-4',
    field: '资产形态',
    values: ['虚拟机', '物理机'],
  },
];

export const OBJECT_OWNERS: ObjectOwnerRow[] = [
  {
    id: 'ow-1',
    name: '林致远',
    department: '安全运营部',
    email: 'linzy@aegis.io',
    phone: '137****8812',
    assetCount: 126,
  },
  {
    id: 'ow-2',
    name: '赵启明',
    department: '中间件 SRE',
    email: 'zhaoqm@aegis.io',
    phone: '136****4419',
    assetCount: 58,
  },
  {
    id: 'ow-3',
    name: '陈思琪',
    department: '支付研发',
    email: 'chensq@aegis.io',
    phone: '135****2207',
    assetCount: 41,
  },
  {
    id: 'ow-4',
    name: '韩若水',
    department: '接入层运维',
    email: 'hanrs@aegis.io',
    phone: '158****9033',
    assetCount: 73,
  },
];
