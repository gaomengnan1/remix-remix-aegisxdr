/**
 * 资产列表静态台账数据（Mock）
 * 字段：资产IP / 名称 / 开放端口数 / 来源 / 安全域(子网) / 操作系统 / os_host / 发现时间
 */

import { INITIAL_EXPOSURE_ASSETS, type ExposureAssetRecord } from './exposureAssets';

export type AssetSource = 'traffic' | 'scan' | 'manual';

export type AssetCategory = '主机' | '容器' | '数据库' | '网关' | '中间件';

export type AssetCriticality = '核心' | '重要' | '一般';

export type AssetImportanceLevel = '一级' | '二级' | '三级' | '重点';

export const ASSET_IMPORTANCE_LEVELS: AssetImportanceLevel[] = [
  '重点',
  '一级',
  '二级',
  '三级',
];

export function mapCriticalityToImportance(
  criticality: AssetCriticality
): AssetImportanceLevel {
  if (criticality === '核心') return '重点';
  if (criticality === '重要') return '二级';
  return '三级';
}

export function mapImportanceToCriticality(
  level: AssetImportanceLevel
): AssetCriticality {
  if (level === '重点' || level === '一级') return '核心';
  if (level === '二级') return '重要';
  return '一般';
}

export type AssetCustomFieldType = 'text' | 'textarea' | 'select' | 'number' | 'date';

export const DEFAULT_CUSTOM_FIELD_CATEGORIES = [
  '业务属性',
  '运维管理',
  '安全合规',
  '其他扩展',
] as const;

export interface AssetCustomFieldDef {
  id: string;
  key: string;
  label: string;
  category: string;
  fieldType: AssetCustomFieldType;
  options?: string[];
  required: boolean;
  placeholder?: string;
  defaultValue?: string;
  description?: string;
  createdAt: string;
  updatedAt: string;
}

export interface SystemAssetFieldDef {
  key: string;
  label: string;
  category: '核心标识' | '台账属性' | '安全态势';
  fieldTypeLabel: string;
  showInTable: boolean;
  showInForm: boolean;
  showInDetail: boolean;
  note: string;
}

export const SYSTEM_ASSET_FIELDS: SystemAssetFieldDef[] = [
  {
    key: 'ip',
    label: '资产 IP',
    category: '核心标识',
    fieldTypeLabel: 'IPv4 地址',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '台账唯一检索与流量定位主键',
  },
  {
    key: 'subnet',
    label: '安全域',
    category: '核心标识',
    fieldTypeLabel: '安全域 / 网段',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '关联网络分区与基线学习范围',
  },
  {
    key: 'systemName',
    label: '系统名称',
    category: '台账属性',
    fieldTypeLabel: '单行文本',
    showInTable: false,
    showInForm: true,
    showInDetail: true,
    note: '资产所属业务系统或应用平台名称',
  },
  {
    key: 'owner',
    label: '资产负责人',
    category: '台账属性',
    fieldTypeLabel: '人员 / 团队',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '安全响应与漏洞工单默认责任主体',
  },
  {
    key: 'importanceLevel',
    label: '资产重要等级',
    category: '台账属性',
    fieldTypeLabel: '等级枚举',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '一级 / 二级 / 三级 / 重点，影响风险权重',
  },
  {
    key: 'name',
    label: '资产名称',
    category: '核心标识',
    fieldTypeLabel: '主机 / 实例名',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '主机名、容器节点名或设备标识',
  },
  {
    key: 'riskScore',
    label: '风险值',
    category: '安全态势',
    fieldTypeLabel: '动态评分 (0-1000)',
    showInTable: true,
    showInForm: false,
    showInDetail: true,
    note: '结合端口暴露、Agent 状态与等级实时计算（满分 1000）',
  },
  {
    key: 'ports',
    label: '开放端口',
    category: '安全态势',
    fieldTypeLabel: '端口协议清单',
    showInTable: true,
    showInForm: false,
    showInDetail: true,
    note: '探针与主动扫描自动汇总',
  },
  {
    key: 'os',
    label: '操作系统',
    category: '台账属性',
    fieldTypeLabel: '系统文本',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '资产操作系统信息',
  },
  {
    key: 'agentStatus',
    label: 'Agent 状态',
    category: '安全态势',
    fieldTypeLabel: '状态枚举',
    showInTable: true,
    showInForm: true,
    showInDetail: true,
    note: '在线 / 离线 / 未部署，终端安全探针状态',
  },
  {
    key: 'source',
    label: '发现方式',
    category: '安全态势',
    fieldTypeLabel: '来源枚举',
    showInTable: true,
    showInForm: false,
    showInDetail: true,
    note: '流量发现 / 主动扫描 / 手动录入三种入库渠道',
  },
  {
    key: 'discoveredAt',
    label: '发现时间',
    category: '安全态势',
    fieldTypeLabel: '时间戳',
    showInTable: true,
    showInForm: false,
    showInDetail: true,
    note: '首次纳入资产台账时间',
  },
  {
    key: 'updatedAt',
    label: '更新时间',
    category: '安全态势',
    fieldTypeLabel: '时间戳',
    showInTable: true,
    showInForm: false,
    showInDetail: true,
    note: '最近一次属性或状态变更时间',
  },
];

export const INITIAL_ASSET_CUSTOM_FIELDS: AssetCustomFieldDef[] = [
  {
    id: 'cf-biz-line',
    key: 'biz_line',
    label: '所属业务条线',
    category: '业务属性',
    fieldType: 'select',
    options: ['核心交易线', '支付清结算', '数据中台', '内部办公支撑'],
    required: false,
    placeholder: '请选择所属业务条线',
    description: '用于业务维度统计与变更通知抄送',
    createdAt: '2026-12-01 10:00',
    updatedAt: '2026-12-01 10:00',
  },
  {
    id: 'cf-idc-location',
    key: 'idc_location',
    label: '机房 / 可用区',
    category: '运维管理',
    fieldType: 'text',
    required: false,
    placeholder: '如：华北2-可用区A / B04 机柜',
    description: '记录物理部署机房或云可用区位置',
    createdAt: '2026-12-01 10:05',
    updatedAt: '2026-12-01 10:05',
  },
  {
    id: 'cf-mlps-level',
    key: 'mlps_level',
    label: '等保定级',
    category: '安全合规',
    fieldType: 'select',
    options: ['等保三级', '等保二级', '等保一级', '等保四级', '暂未定级'],
    required: false,
    placeholder: '请选择等保定级',
    description: '等保合规基线核查依据',
    createdAt: '2026-12-02 14:20',
    updatedAt: '2026-12-02 14:20',
  },
  {
    id: 'cf-maint-note',
    key: 'maint_note',
    label: '运维备注',
    category: '运维管理',
    fieldType: 'textarea',
    required: false,
    placeholder: '补充维护窗口、联系人或特殊放行说明',
    createdAt: '2026-12-03 09:30',
    updatedAt: '2026-12-03 09:30',
  },
];

export interface AssetPortRecord {
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  /** 端口探活状态（僵尸面板「端口」弹窗懒加载详情） */
  probeStatus: '存活' | '失活' | '已收敛';
  /** 连续无访问天数 */
  noAccessDays: number;
  /** 连续探活失败天数 */
  probeFailDays: number;
  /** 最后访问时间 */
  lastAccessAt: string;
  /** 最近探活时间 */
  lastProbeAt: string;
}

export interface ZombieConfig {
  /** 连续无访问天数阈值（触发「无访问流量」，建议 >= 7 天） */
  noAccessThresholdDays: number;
  /** 连续探活失败天数阈值（触发「无活跃端口」，建议 >= 7 天，最低不宜低于 3） */
  inactivePortThresholdDays: number;
  /** 探活开关：关时失败天数冻结；开时不通继续累加，通了清零 */
  probeEnabled: boolean;
}

export const DEFAULT_ZOMBIE_CONFIG: ZombieConfig = {
  noAccessThresholdDays: 14,
  inactivePortThresholdDays: 14,
  probeEnabled: true,
};

export interface AssetListRecord {
  id: string;
  /** 资产 IP */
  ip: string;
  /** 资产名称 */
  name: string;
  /** 所属系统名称 */
  systemName: string;
  /** 安全域名称（如 生产核心 / DMZ 接入 / 办公网） */
  securityZone: string;
  /** 安全域（子网） */
  subnet: string;
  /** 操作系统 */
  os: string;
  /** 操作系统指纹标识（原 os_host） */
  osHost: string;
  /** 来源 */
  source: AssetSource;
  /** 基础风险评分（不受无活跃端口清零影响，用于解除时恢复） */
  baseRiskScore: number;
  /** 综合风险评分（0-1000；带「无活跃端口」时清零为 0） */
  riskScore: number;
  /** 发现时间（展示文本） */
  discoveredAt: string;
  /** 距今小时数，用于时间快筛 */
  discoveredHoursAgo: number;
  /** 最近更新时间（展示文本） */
  updatedAt: string;
  /** 距今更新分钟数 */
  updatedMinutesAgo: number;
  category: AssetCategory;
  criticality: AssetCriticality;
  /** 资产重要等级（一级 / 二级 / 三级 / 重点） */
  importanceLevel: AssetImportanceLevel;
  owner: string;
  agentStatus: '在线' | '离线' | '未部署';
  ports: AssetPortRecord[];
  /** 用户自定义扩展字段值（按自定义字段 ID 存储，详情与编辑弹框联动） */
  customFields: Record<string, string>;
  /** 是否僵尸资产（后端按阈值算好：0 / 1） */
  isZombie: 0 | 1;
  /** 原因一：无访问流量（0 / 1） */
  noAccessZombie: 0 | 1;
  /** 原因二：无活跃端口（0 / 1；带这个才清风险分、移出攻击面） */
  inactivePortZombie: 0 | 1;
  /** 全部端口连续无访问天数（后端累计值） */
  noAccessDays: number;
  /** 全部端口连续探活失败天数（后端累计值） */
  probeFailDays: number;
  /** 最近一次有效访问时间 */
  lastAccessAt: string;
}

export const SOURCE_LABEL: Record<AssetSource, string> = {
  traffic: '流量发现',
  scan: '主动扫描',
  manual: '手动录入',
};

export const SOURCE_META: Record<
  AssetSource,
  { textClass: string; dotClass: string }
> = {
  traffic: {
    textClass: 'text-amber-700 dark:text-amber-400',
    dotClass: 'bg-amber-500',
  },
  scan: {
    textClass: 'text-emerald-700 dark:text-emerald-400',
    dotClass: 'bg-emerald-500',
  },
  manual: {
    textClass: 'text-slate-600 dark:text-slate-300',
    dotClass: 'bg-slate-400',
  },
};

export const CATEGORY_LABEL: Record<AssetCategory, string> = {
  主机: '主机',
  容器: '容器',
  数据库: '数据库',
  网关: '网关',
  中间件: '中间件',
};

type PortTemplate = Pick<AssetPortRecord, 'port' | 'protocol' | 'service'>;

const PORT_POOL: PortTemplate[] = [
  { port: 22, protocol: 'TCP', service: 'ssh' },
  { port: 80, protocol: 'TCP', service: 'http' },
  { port: 443, protocol: 'TCP', service: 'https' },
  { port: 3306, protocol: 'TCP', service: 'mysql' },
  { port: 6379, protocol: 'TCP', service: 'redis' },
  { port: 8080, protocol: 'TCP', service: 'http-alt' },
  { port: 9090, protocol: 'TCP', service: 'prometheus' },
  { port: 5432, protocol: 'TCP', service: 'postgresql' },
  { port: 27017, protocol: 'TCP', service: 'mongodb' },
  { port: 9200, protocol: 'TCP', service: 'elasticsearch' },
  { port: 21, protocol: 'TCP', service: 'ftp' },
  { port: 23, protocol: 'TCP', service: 'telnet' },
  { port: 3389, protocol: 'TCP', service: 'rdp' },
  { port: 1521, protocol: 'TCP', service: 'oracle' },
  { port: 445, protocol: 'TCP', service: 'smb' },
  { port: 11211, protocol: 'TCP', service: 'memcached' },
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
  { name: 'prod-api-gw-02', ip: '10.24.18.14', subnet: '10.24.18.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'traffic', category: '网关', criticality: '核心', owner: '架构平台组', agentStatus: '在线', portCount: 4, hoursAgo: 3 },
  { name: 'prod-api-gw-01', ip: '10.24.18.13', subnet: '10.24.18.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'traffic', category: '网关', criticality: '核心', owner: '架构平台组', agentStatus: '在线', portCount: 4, hoursAgo: 5 },
  { name: 'k8s-worker-node-09', ip: '10.24.31.109', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 9, hoursAgo: 8 },
  { name: 'k8s-worker-node-10', ip: '10.24.31.110', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 7, hoursAgo: 9 },
  { name: 'k8s-master-01', ip: '10.24.31.7', subnet: '10.24.31.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '容器', criticality: '核心', owner: '容器平台组', agentStatus: '在线', portCount: 11, hoursAgo: 12 },
  { name: 'db-ledger-primary', ip: '10.24.50.8', subnet: '10.24.50.0/24', os: 'Red Hat Enterprise 9.2', osHost: 'linux-rhel-9.2', source: 'traffic', category: '数据库', criticality: '核心', owner: '数据基础设施组', agentStatus: '在线', portCount: 2, hoursAgo: 20 },
  { name: 'db-ledger-replica', ip: '10.24.50.9', subnet: '10.24.50.0/24', os: 'Red Hat Enterprise 9.2', osHost: 'linux-rhel-9.2', source: 'traffic', category: '数据库', criticality: '核心', owner: '数据基础设施组', agentStatus: '在线', portCount: 2, hoursAgo: 22 },
  { name: 'redis-cache-prod-03', ip: '10.24.66.21', subnet: '10.24.66.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'scan', category: '中间件', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 3, hoursAgo: 26 },
  { name: 'redis-cache-prod-04', ip: '10.24.66.22', subnet: '10.24.66.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'scan', category: '中间件', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 3, hoursAgo: 27 },
  { name: 'jumpbox-bj-01', ip: '47.104.88.192', subnet: '47.104.88.0/24', os: 'Debian 12.6', osHost: 'linux-debian-12.6', source: 'traffic', category: '主机', criticality: '重要', owner: 'SRE 运维部', agentStatus: '在线', portCount: 3, hoursAgo: 30 },
  { name: 'jumpbox-bj-02', ip: '47.104.88.193', subnet: '47.104.88.0/24', os: 'Debian 12.6', osHost: 'linux-debian-12.6', source: 'traffic', category: '主机', criticality: '重要', owner: 'SRE 运维部', agentStatus: '在线', portCount: 3, hoursAgo: 31 },
  { name: 'FIN-WS-084', ip: '172.16.40.84', subnet: '172.16.40.0/24', os: 'Windows 11 Pro 24H2', osHost: 'windows-11-24h2', source: 'traffic', category: '主机', criticality: '重要', owner: '财务中心', agentStatus: '在线', portCount: 5, hoursAgo: 36 },
  { name: 'FIN-WS-091', ip: '172.16.40.91', subnet: '172.16.40.0/24', os: 'Windows 11 Pro 24H2', osHost: 'windows-11-24h2', source: 'traffic', category: '主机', criticality: '一般', owner: '财务中心', agentStatus: '在线', portCount: 4, hoursAgo: 38 },
  { name: 'HR-WS-212', ip: '172.16.41.212', subnet: '172.16.41.0/24', os: 'Windows 10 Enterprise 22H2', osHost: 'windows-10-22h2', source: 'scan', category: '主机', criticality: '一般', owner: '人力资源部', agentStatus: '离线', portCount: 6, hoursAgo: 44 },
  { name: 'ci-runner-legacy-04', ip: '10.24.90.44', subnet: '10.24.90.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'manual', category: '主机', criticality: '一般', owner: '研发效能组', agentStatus: '离线', portCount: 7, hoursAgo: 50 },
  { name: 'ci-runner-legacy-05', ip: '10.24.90.45', subnet: '10.24.90.0/24', os: 'CentOS 7.9', osHost: 'linux-centos-7.9', source: 'manual', category: '主机', criticality: '一般', owner: '研发效能组', agentStatus: '未部署', portCount: 5, hoursAgo: 52 },
  { name: 'oss-static-01', ip: '203.0.113.18', subnet: '203.0.113.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'traffic', category: '中间件', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 3, hoursAgo: 58 },
  { name: 'oss-static-02', ip: '203.0.113.19', subnet: '203.0.113.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'traffic', category: '中间件', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 3, hoursAgo: 60 },
  { name: 'oss-portal-01', ip: '203.0.113.42', subnet: '203.0.113.0/24', os: 'Windows Server 2019', osHost: 'windows-server-2019', source: 'traffic', category: '主机', criticality: '重要', owner: '内容运营部', agentStatus: '在线', portCount: 8, hoursAgo: 66 },
  { name: 'billing-service-11', ip: '10.24.24.211', subnet: '10.24.24.0/24', os: 'Ubuntu 20.04 LTS', osHost: 'linux-ubuntu-2004', source: 'traffic', category: '主机', criticality: '核心', owner: '计费研发组', agentStatus: '在线', portCount: 6, hoursAgo: 70 },
  { name: 'billing-service-12', ip: '10.24.24.212', subnet: '10.24.24.0/24', os: 'Ubuntu 20.04 LTS', osHost: 'linux-ubuntu-2004', source: 'traffic', category: '主机', criticality: '核心', owner: '计费研发组', agentStatus: '在线', portCount: 6, hoursAgo: 72 },
  { name: 'msg-center-01', ip: '10.24.27.33', subnet: '10.24.27.0/24', os: 'CentOS 8.5', osHost: 'linux-centos-8.5', source: 'scan', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '未部署', portCount: 9, hoursAgo: 76 },
  { name: 'msg-center-02', ip: '10.24.27.34', subnet: '10.24.27.0/24', os: 'CentOS 8.5', osHost: 'linux-centos-8.5', source: 'scan', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '未部署', portCount: 9, hoursAgo: 80 },
  { name: 'search-node-05', ip: '10.24.72.105', subnet: '10.24.72.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '主机', criticality: '一般', owner: '搜索推荐组', agentStatus: '在线', portCount: 10, hoursAgo: 84 },
  { name: 'search-node-06', ip: '10.24.72.106', subnet: '10.24.72.0/24', os: 'Alibaba Cloud Linux 3', osHost: 'linux-alinux-3.0', source: 'scan', category: '主机', criticality: '一般', owner: '搜索推荐组', agentStatus: '在线', portCount: 10, hoursAgo: 88 },
  { name: 'test-env-app-07', ip: '192.168.60.77', subnet: '192.168.60.0/24', os: 'Debian 11.9', osHost: 'linux-debian-11.9', source: 'scan', category: '主机', criticality: '一般', owner: '测试保障组', agentStatus: '未部署', portCount: 12, hoursAgo: 92 },
  { name: 'test-env-db-03', ip: '192.168.60.83', subnet: '192.168.60.0/24', os: 'Ubuntu 18.04 LTS', osHost: 'linux-ubuntu-1804', source: 'scan', category: '数据库', criticality: '一般', owner: '测试保障组', agentStatus: '未部署', portCount: 3, hoursAgo: 96 },
  { name: 'mgmt-nas-01', ip: '10.10.5.11', subnet: '10.10.5.0/24', os: 'TrueNAS SCALE 24.04', osHost: 'truenas-scale-24.04', source: 'manual', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '离线', portCount: 5, hoursAgo: 102 },
  { name: 'mgmt-bmc-11', ip: '10.10.9.21', subnet: '10.10.9.0/24', os: 'iDRAC9 固件 5.60', osHost: 'idrac9-5.60', source: 'manual', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '未部署', portCount: 2, hoursAgo: 108 },
  { name: 'mgmt-bmc-12', ip: '10.10.9.22', subnet: '10.10.9.0/24', os: 'iDRAC9 固件 5.60', osHost: 'idrac9-5.60', source: 'manual', category: '主机', criticality: '重要', owner: '基础运维部', agentStatus: '未部署', portCount: 2, hoursAgo: 110 },
  { name: 'sec-scanner-01', ip: '10.24.12.9', subnet: '10.24.12.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 4, hoursAgo: 116 },
  { name: 'sec-scanner-02', ip: '10.24.12.10', subnet: '10.24.12.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 4, hoursAgo: 120 },
  { name: 'mq-broker-01', ip: '10.24.31.52', subnet: '10.24.31.0/24', os: 'OpenEuler 22.03', osHost: 'linux-openeuler-22.03', source: 'traffic', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '在线', portCount: 6, hoursAgo: 128 },
  { name: 'mq-broker-02', ip: '10.24.31.53', subnet: '10.24.31.0/24', os: 'OpenEuler 22.03', osHost: 'linux-openeuler-22.03', source: 'traffic', category: '中间件', criticality: '重要', owner: '消息中台组', agentStatus: '在线', portCount: 6, hoursAgo: 130 },
  { name: 'vpn-concentrator', ip: '47.104.88.5', subnet: '47.104.88.0/24', os: 'FortiOS 7.2.4', osHost: 'fortios-7.2.4', source: 'traffic', category: '网关', criticality: '核心', owner: '网络运维部', agentStatus: '未部署', portCount: 5, hoursAgo: 136 },
  { name: 'branch-router-bj', ip: '47.104.90.1', subnet: '47.104.90.0/24', os: 'Huawei VRP 8.21', osHost: 'vrp-8.21', source: 'traffic', category: '网关', criticality: '重要', owner: '网络运维部', agentStatus: '未部署', portCount: 4, hoursAgo: 140 },
  { name: 'branch-router-sh', ip: '47.104.91.1', subnet: '47.104.91.0/24', os: 'Huawei VRP 8.21', osHost: 'vrp-8.21', source: 'traffic', category: '网关', criticality: '重要', owner: '网络运维部', agentStatus: '未部署', portCount: 4, hoursAgo: 144 },
  { name: 'ai-train-01', ip: '10.24.80.11', subnet: '10.24.80.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '重要', owner: '算法平台组', agentStatus: '在线', portCount: 7, hoursAgo: 150 },
  { name: 'ai-train-02', ip: '10.24.80.12', subnet: '10.24.80.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '重要', owner: '算法平台组', agentStatus: '在线', portCount: 7, hoursAgo: 152 },
  { name: 'ai-infer-03', ip: '10.24.81.13', subnet: '10.24.81.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '一般', owner: '算法平台组', agentStatus: '在线', portCount: 5, hoursAgo: 156 },
  { name: 'legacy-erp-app-01', ip: '10.24.15.31', subnet: '10.24.15.0/24', os: 'CentOS 6.10', osHost: 'linux-centos-6.10', source: 'manual', category: '主机', criticality: '重要', owner: 'ERP 实施组', agentStatus: '未部署', portCount: 13, hoursAgo: 164 },
  { name: 'legacy-erp-db-01', ip: '10.24.15.32', subnet: '10.24.15.0/24', os: 'CentOS 6.10', osHost: 'linux-centos-6.10', source: 'manual', category: '数据库', criticality: '重要', owner: 'ERP 实施组', agentStatus: '未部署', portCount: 4, hoursAgo: 166 },
  { name: 'log-collector-01', ip: '10.24.99.5', subnet: '10.24.99.0/24', os: 'openEuler 24.03', osHost: 'linux-openeuler-24.03', source: 'traffic', category: '主机', criticality: '一般', owner: '安全运营部', agentStatus: '在线', portCount: 8, hoursAgo: 172 },
  { name: 'log-collector-02', ip: '10.24.99.6', subnet: '10.24.99.0/24', os: 'openEuler 24.03', osHost: 'linux-openeuler-24.03', source: 'traffic', category: '主机', criticality: '一般', owner: '安全运营部', agentStatus: '在线', portCount: 8, hoursAgo: 176 },
  { name: 'office-nas-sh', ip: '172.16.52.9', subnet: '172.16.52.0/24', os: 'Synology DSM 7.2', osHost: 'dsm-7.2', source: 'manual', category: '主机', criticality: '一般', owner: 'IT 行政部', agentStatus: '离线', portCount: 6, hoursAgo: 182 },
  { name: 'office-printer-01', ip: '172.16.53.31', subnet: '172.16.53.0/24', os: 'HP LaserJet 固件 2.15', osHost: 'laserjet-2.15', source: 'traffic', category: '主机', criticality: '一般', owner: 'IT 行政部', agentStatus: '未部署', portCount: 3, hoursAgo: 190 },
  { name: 'waf-node-01', ip: '10.24.8.11', subnet: '10.24.8.0/24', os: 'CentOS 8.4', osHost: 'linux-centos-8.4', source: 'traffic', category: '中间件', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 5, hoursAgo: 196 },
  { name: 'waf-node-02', ip: '10.24.8.12', subnet: '10.24.8.0/24', os: 'CentOS 8.4', osHost: 'linux-centos-8.4', source: 'traffic', category: '中间件', criticality: '核心', owner: '安全运营部', agentStatus: '在线', portCount: 5, hoursAgo: 200 },
  { name: 'jenkins-master-01', ip: '10.24.90.51', subnet: '10.24.90.0/24', os: 'Ubuntu 22.04 LTS', osHost: 'linux-ubuntu-2204', source: 'scan', category: '主机', criticality: '重要', owner: '研发效能组', agentStatus: '在线', portCount: 4, hoursAgo: 206 },
];

const DISCOVERY_BASE = new Date('2026-12-08T18:30:00');
const UPDATE_BASE = new Date('2026-12-09T01:30:00');

function formatDateTimeShort(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
    d.getHours()
  )}:${pad(d.getMinutes())}`;
}

function formatDiscoveredAt(hoursAgo: number): string {
  return formatDateTimeShort(new Date(DISCOVERY_BASE.getTime() - hoursAgo * 3600 * 1000));
}

function computeSeedUpdated(seed: AssetSeed, index: number): {
  updatedAt: string;
  updatedMinutesAgo: number;
} {
  const discoveredMs = DISCOVERY_BASE.getTime() - seed.hoursAgo * 3600 * 1000;
  const maxMinutesAgo = Math.max(
    10,
    Math.floor((UPDATE_BASE.getTime() - discoveredMs) / (60 * 1000))
  );
  const rawMinutesAgo =
    seed.agentStatus === '在线'
      ? 12 + ((index * 37) % 240)
      : seed.agentStatus === '离线'
      ? 60 * (8 + ((index * 5) % 48))
      : 60 * (4 + ((index * 7) % 72));
  const updatedMinutesAgo = Math.min(rawMinutesAgo, maxMinutesAgo);
  const updatedDate = new Date(UPDATE_BASE.getTime() - updatedMinutesAgo * 60 * 1000);
  return {
    updatedAt: formatDateTimeShort(updatedDate),
    updatedMinutesAgo,
  };
}

export function matchAssetExposures(
  asset: { ip: string; name?: string },
  exposureAssets: readonly ExposureAssetRecord[]
): ExposureAssetRecord[] {
  return exposureAssets.filter(
    (exp) =>
      exp.internalIp === asset.ip ||
      exp.externalIp === asset.ip ||
      (Boolean(exp.assetName) && Boolean(asset.name) && exp.assetName === asset.name)
  );
}

export function matchPortExposures(
  port: number,
  matchedAssetExposures: readonly ExposureAssetRecord[]
): ExposureAssetRecord[] {
  return matchedAssetExposures.filter(
    (exp) => exp.internalPort === port || exp.externalPort === port
  );
}

export const ASSET_RISK_MAX = 1000;
export const ASSET_RISK_HIGH_THRESHOLD = 500;
export const ASSET_RISK_MEDIUM_THRESHOLD = 100;

export function computeAssetRiskScore(params: {
  criticality: AssetCriticality;
  ports: Array<Pick<AssetPortRecord, 'port'>>;
  exposedPortCount?: number;
  agentStatus: AssetListRecord['agentStatus'];
  os: string;
}): number {
  let score = params.criticality === '核心' ? 240 : params.criticality === '重要' ? 120 : 20;
  const exposedCount = params.exposedPortCount ?? 0;
  score += Math.min(360, exposedCount * 180);
  score += Math.min(180, params.ports.length * 12);
  if (params.agentStatus === '未部署') score += 230;
  else if (params.agentStatus === '离线') score += 140;
  if (/CentOS 6|CentOS 7|Ubuntu 18|Windows Server 2019|FortiOS|iDRAC/i.test(params.os)) {
    score += 120;
  }
  return Math.max(0, Math.min(ASSET_RISK_MAX, score));
}

function computeSeedRiskScore(seed: AssetSeed, ports: AssetPortRecord[]): number {
  const matchedExposures = matchAssetExposures(seed, INITIAL_EXPOSURE_ASSETS);
  const exposedPortCount = ports.filter(
    (p) => matchPortExposures(p.port, matchedExposures).length > 0
  ).length;
  return computeAssetRiskScore({
    criticality: seed.criticality,
    ports,
    exposedPortCount,
    agentStatus: seed.agentStatus,
    os: seed.os,
  });
}

/** 统一僵尸原因文案列表 */
export function getZombieReasonLabels(
  asset: Pick<AssetListRecord, 'isZombie' | 'noAccessZombie' | 'inactivePortZombie'>
): Array<'无访问流量' | '无活跃端口'> {
  if (asset.isZombie !== 1) return [];
  const reasons: Array<'无访问流量' | '无活跃端口'> = [];
  if (asset.noAccessZombie === 1) reasons.push('无访问流量');
  if (asset.inactivePortZombie === 1) reasons.push('无活跃端口');
  return reasons;
}

export function formatZombieReasons(
  asset: Pick<AssetListRecord, 'isZombie' | 'noAccessZombie' | 'inactivePortZombie'>,
  separator = ' · '
): string {
  return getZombieReasonLabels(asset).join(separator);
}

/** 后端判定逻辑：根据已有累计天数与配置阈值重算三个字段及风险分（不清零累计天数） */
export function evaluateZombieFields(
  params: {
    noAccessDays: number;
    probeFailDays: number;
    baseRiskScore: number;
  },
  config: ZombieConfig
): {
  isZombie: 0 | 1;
  noAccessZombie: 0 | 1;
  inactivePortZombie: 0 | 1;
  riskScore: number;
} {
  const noAccessZombie: 0 | 1 =
    params.noAccessDays >= config.noAccessThresholdDays ? 1 : 0;
  const inactivePortZombie: 0 | 1 =
    params.probeFailDays >= config.inactivePortThresholdDays ? 1 : 0;
  const isZombie: 0 | 1 = noAccessZombie === 1 || inactivePortZombie === 1 ? 1 : 0;
  const riskScore = inactivePortZombie === 1 ? 0 : params.baseRiskScore;
  return {
    isZombie,
    noAccessZombie,
    inactivePortZombie,
    riskScore,
  };
}

export function getAssetRiskMeta(score: number): {
  level: '高风险' | '中风险' | '低风险';
  textClass: string;
  barClass: string;
  subtleBgClass: string;
  borderClass: string;
  dividerClass: string;
} {
  if (score > ASSET_RISK_HIGH_THRESHOLD) {
    return {
      level: '高风险',
      textClass: 'text-[var(--c-danger)]',
      barClass: 'bg-[var(--c-danger)]',
      subtleBgClass: 'bg-[var(--c-danger-bg)] text-[var(--c-danger)]',
      borderClass: 'border-[color-mix(in_srgb,var(--c-danger)_24%,transparent)]',
      dividerClass: 'bg-[color-mix(in_srgb,var(--c-danger)_24%,transparent)]',
    };
  }
  if (score >= ASSET_RISK_MEDIUM_THRESHOLD) {
    return {
      level: '中风险',
      textClass: 'text-[var(--c-warn)]',
      barClass: 'bg-[var(--c-warn)]',
      subtleBgClass: 'bg-[var(--c-warn-bg)] text-[var(--c-warn)]',
      borderClass: 'border-[color-mix(in_srgb,var(--c-warn)_28%,transparent)]',
      dividerClass: 'bg-[color-mix(in_srgb,var(--c-warn)_26%,transparent)]',
    };
  }
  return {
    level: '低风险',
    textClass: 'text-[var(--c-success)]',
    barClass: 'bg-[var(--c-success)]',
    subtleBgClass: 'bg-[var(--c-success-bg)] text-[var(--c-success)]',
    borderClass: 'border-[color-mix(in_srgb,var(--c-success)_24%,transparent)]',
    dividerClass: 'bg-[color-mix(in_srgb,var(--c-success)_24%,transparent)]',
  };
}

interface ZombieSeedProfile {
  noAccessDays: number;
  probeFailDays: number;
}

const ZOMBIE_PROFILE_BY_NAME: Record<string, ZombieSeedProfile> = {
  // 仅无访问流量（仍算风险分，仍在攻击面）
  'ci-runner-legacy-04': { noAccessDays: 19, probeFailDays: 0 },
  'test-env-app-07': { noAccessDays: 23, probeFailDays: 2 },
  'test-env-db-03': { noAccessDays: 16, probeFailDays: 0 },
  'office-nas-sh': { noAccessDays: 21, probeFailDays: 4 },
  // 仅无活跃端口（风险分清零，移出攻击面）
  'mgmt-bmc-12': { noAccessDays: 5, probeFailDays: 18 },
  'office-printer-01': { noAccessDays: 3, probeFailDays: 16 },
  // 双原因（按无活跃端口处理：清风险分、移出攻击面）
  'ci-runner-legacy-05': { noAccessDays: 27, probeFailDays: 22 },
  'legacy-erp-app-01': { noAccessDays: 34, probeFailDays: 19 },
  'legacy-erp-db-01': { noAccessDays: 31, probeFailDays: 17 },
  // 临界观察样本（调低阈值至 7~10 天时立即触发）
  'redis-cache-prod-04': { noAccessDays: 10, probeFailDays: 0 },
  'mgmt-nas-01': { noAccessDays: 11, probeFailDays: 9 },
  'ai-infer-03': { noAccessDays: 8, probeFailDays: 8 },
};

function formatDaysAgoDateTime(daysAgo: number, hourOffset = 0): string {
  const target = new Date(
    UPDATE_BASE.getTime() - daysAgo * 24 * 3600 * 1000 - hourOffset * 3600 * 1000
  );
  return formatDateTimeShort(target);
}

function buildPorts(
  seed: AssetSeed,
  index: number,
  profile: ZombieSeedProfile
): AssetPortRecord[] {
  const count = Math.min(seed.portCount, PORT_POOL.length);
  const start = index % Math.max(1, PORT_POOL.length - count);
  const lastProbeAt = formatDateTimeShort(
    new Date(UPDATE_BASE.getTime() - ((index * 13) % 50) * 60 * 1000)
  );
  return PORT_POOL.slice(start, start + count).map((p, pIdx) => {
    const portNoAccessDays =
      profile.noAccessDays > 0
        ? profile.noAccessDays + (pIdx % 3)
        : (index + pIdx) % 4;
    const portFailDays =
      profile.probeFailDays > 0 ? profile.probeFailDays + (pIdx % 2) : 0;
    const probeStatus: AssetPortRecord['probeStatus'] =
      portFailDays > 0
        ? '失活'
        : (p.port === 22 || p.port === 1521) && seed.agentStatus === '在线'
        ? '已收敛'
        : '存活';
    return {
      ...p,
      probeStatus,
      noAccessDays: portNoAccessDays,
      probeFailDays: portFailDays,
      lastAccessAt: formatDaysAgoDateTime(portNoAccessDays, pIdx * 2),
      lastProbeAt,
    };
  });
}

function inferSeedSecurityZone(seed: AssetSeed): string {
  if (seed.subnet.startsWith('47.104.') || seed.subnet.startsWith('203.0.113.')) {
    return 'DMZ 接入区';
  }
  if (seed.subnet.startsWith('172.16.')) return '办公接入网';
  if (seed.subnet.startsWith('192.168.')) return '研发测试区';
  if (seed.subnet === '10.24.31.0/24') return '容器平台区';
  if (seed.subnet.startsWith('10.10.')) return '带外管理区';
  return '生产核心区';
}

function inferSeedSystemName(seed: AssetSeed): string {
  if (seed.name.startsWith('prod-api-gw')) return '统一 API 网关系统';
  if (seed.name.startsWith('k8s-')) return '容器云调度平台';
  if (seed.name.startsWith('db-ledger')) return '核心账务数据库系统';
  if (seed.name.startsWith('redis-cache')) return '分布式缓存服务';
  if (seed.name.startsWith('jumpbox-')) return '堡垒机与运维跳板系统';
  if (seed.name.startsWith('FIN-WS-') || seed.name.startsWith('HR-WS-')) return '企业终端办公系统';
  if (seed.name.startsWith('ci-runner') || seed.name.startsWith('jenkins')) return 'CI/CD 持续集成平台';
  if (seed.name.startsWith('oss-')) return '对象存储与静态门户系统';
  if (seed.name.startsWith('billing-')) return '计费与清结算系统';
  if (seed.name.startsWith('msg-center') || seed.name.startsWith('mq-broker')) return '企业消息中间件平台';
  if (seed.name.startsWith('search-node')) return '智能检索与推荐系统';
  if (seed.name.startsWith('test-env')) return '集成测试验证环境';
  if (seed.name.startsWith('mgmt-')) return '基础设施带外管理平台';
  if (seed.name.startsWith('sec-scanner') || seed.name.startsWith('waf-')) return '安全防御与探测平台';
  if (seed.name.startsWith('vpn-') || seed.name.startsWith('branch-router')) return '广域网边界接入系统';
  if (seed.name.startsWith('ai-')) return 'AI 算法训练与推理平台';
  if (seed.name.startsWith('legacy-erp')) return 'ERP 核心业务系统';
  if (seed.name.startsWith('log-collector')) return '统一日志审计平台';
  return '办公内网通用系统';
}

function inferSeedImportanceLevel(seed: AssetSeed, index: number): AssetImportanceLevel {
  if (seed.criticality === '核心') {
    return index < 3 ? '重点' : '一级';
  }
  if (seed.criticality === '重要') return '二级';
  return '三级';
}

function inferSeedCustomFields(seed: AssetSeed, index: number): Record<string, string> {
  if (index > 11) return {};
  const bizLine =
    seed.owner.includes('架构') || seed.owner.includes('计费')
      ? '核心交易线'
      : seed.owner.includes('数据')
      ? '支付清结算'
      : seed.owner.includes('财务') || seed.owner.includes('人力')
      ? '内部办公支撑'
      : '数据中台';
  const idc =
    seed.subnet.startsWith('47.104.') || seed.subnet.startsWith('203.0.113.')
      ? '华东1-边界机房 / E02 机柜'
      : '华北2-可用区A / B04 机柜';
  const mlps =
    seed.criticality === '核心'
      ? '等保三级'
      : seed.criticality === '重要'
      ? '等保二级'
      : '等保一级';
  return {
    'cf-biz-line': bizLine,
    'cf-idc-location': idc,
    'cf-mlps-level': mlps,
    ...(index < 4
      ? { 'cf-maint-note': '核心生产节点，变更需提前在每周四 02:00 窗口审批执行。' }
      : {}),
  };
}

export const ASSET_LIST_RECORDS: AssetListRecord[] = ASSET_SEEDS.map((seed, index) => {
  const profile = ZOMBIE_PROFILE_BY_NAME[seed.name] ?? {
    noAccessDays: index % 5,
    probeFailDays: 0,
  };
  const ports = buildPorts(seed, index, profile);
  const { updatedAt, updatedMinutesAgo } = computeSeedUpdated(seed, index);
  const baseRiskScore = computeSeedRiskScore(seed, ports);
  const evaluated = evaluateZombieFields(
    {
      noAccessDays: profile.noAccessDays,
      probeFailDays: profile.probeFailDays,
      baseRiskScore,
    },
    DEFAULT_ZOMBIE_CONFIG
  );

  return {
    id: `AST-${String(index + 1).padStart(3, '0')}`,
    ip: seed.ip,
    name: seed.name,
    systemName: inferSeedSystemName(seed),
    securityZone: inferSeedSecurityZone(seed),
    subnet: seed.subnet,
    os: seed.os,
    osHost: seed.osHost,
    source: seed.source,
    baseRiskScore,
    riskScore: evaluated.riskScore,
    discoveredAt: formatDiscoveredAt(seed.hoursAgo),
    discoveredHoursAgo: seed.hoursAgo,
    updatedAt,
    updatedMinutesAgo,
    category: seed.category,
    criticality: seed.criticality,
    importanceLevel: inferSeedImportanceLevel(seed, index),
    owner: seed.owner,
    agentStatus: seed.agentStatus,
    ports,
    customFields: inferSeedCustomFields(seed, index),
    isZombie: evaluated.isZombie,
    noAccessZombie: evaluated.noAccessZombie,
    inactivePortZombie: evaluated.inactivePortZombie,
    noAccessDays: profile.noAccessDays,
    probeFailDays: profile.probeFailDays,
    lastAccessAt: formatDaysAgoDateTime(profile.noAccessDays, index % 6),
  };
});

export const ASSET_SUBNETS = Array.from(
  new Set(ASSET_LIST_RECORDS.map((r) => r.subnet))
).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));

export const ASSET_OS_FAMILIES = Array.from(
  new Set(ASSET_LIST_RECORDS.map((r) => r.os))
).sort((a, b) => a.localeCompare(b, 'zh-Hans-CN'));
