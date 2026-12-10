export type PrimaryMenuId =
  | 'workbench'
  | 'risk-governance'
  | 'risk'
  | 'assets'
  | 'objects'
  | 'incident'
  | 'config';

export type SecondaryMenuId =
  | 'vuln-intel'
  | 'scan-tasks'
  | 'two-high-one-weak'
  | 'attack-surface'
  | 'exposure'
  | 'asset-list'
  | 'vuln-list'
  | 'policy-table'
  | 'network-traffic'
  | 'obj-asset-subnet'
  | 'obj-domain-resource'
  | 'obj-high-risk-port'
  | 'obj-asset-category'
  | 'obj-asset-owner'
  | 'detection-rules'
  | 'alert-logs'
  | 'block-logs'
  | 'block-logs-policy'
  | 'block-logs-ndr'
  | 'scan-defense'
  | 'threat-detection'
  | 'system-status'
  | 'component-monitor'
  | 'ndr-config'
  | 'agent-management'
  | 'hawk-management'
  | 'general-config'
  | 'model-management'
  | 'user-management'
  | 'operation-logs'
  | 'ui-kit';

/** 顶栏一级导航不展示的模块（通过右侧设置进入） */
export const PRIMARY_NAV_HIDDEN_IDS: PrimaryMenuId[] = ['config'];

export interface SecondaryMenuItem {
  id: SecondaryMenuId;
  label: string;
  description: string;
  count?: number;
}

export interface PrimaryMenuItem {
  id: PrimaryMenuId;
  label: string;
  englishLabel?: string;
  hasSubmenu: boolean;
  subtitle: string;
  secondaryItems: SecondaryMenuItem[];
}

export const MENU_STRUCTURE: PrimaryMenuItem[] = [
  {
    id: 'workbench',
    label: '工作台',
    englishLabel: 'Operations Hub',
    hasSubmenu: false,
    subtitle: '关键信息汇总与快捷处置入口',
    secondaryItems: [],
  },
  {
    id: 'risk-governance',
    label: '风险治理',
    englishLabel: 'Risk Governance',
    hasSubmenu: true,
    subtitle: '两高一弱、攻击面、暴露面及威胁告警与阻断日志治理',
    secondaryItems: [
      {
        id: 'two-high-one-weak',
        label: '两高一弱',
        description: '高危端口、关键漏洞与弱口令专项排查治理',
      },
      {
        id: 'attack-surface',
        label: '攻击面',
        description: 'IP+端口维度漏洞、关键漏洞、弱口令与暴露状态收敛',
        count: 7,
      },
      {
        id: 'exposure',
        label: '暴露面',
        description: '互联网可达资产发现、双向 NAT 补盲与风险闭环',
      },
      {
        id: 'alert-logs',
        label: '威胁告警',
        description: '漏洞利用与扫描探测合并监测，按类型区分处置',
        count: 14,
      },
      {
        id: 'block-logs',
        label: '阻断日志',
        description: '策略阻断与 NDR 实时阻断五元组审计',
      },
    ],
  },
  {
    id: 'risk',
    label: '风险发现',
    englishLabel: 'Risk Discovery',
    hasSubmenu: true,
    subtitle: '外部漏洞情报与扫描任务管理',
    secondaryItems: [
      { id: 'vuln-intel', label: '漏洞情报', description: 'CVE 威胁情报与在野利用追踪', count: 4 },
      { id: 'scan-tasks', label: '扫描任务', description: '漏洞与风险扫描任务管理' },
    ],
  },
  {
    id: 'assets',
    label: '资产',
    hasSubmenu: true,
    subtitle: '资产测绘、台账与流量全景',
    secondaryItems: [
      { id: 'asset-list', label: '资产列表', description: '主机、容器与云工作负载台账' },
      { id: 'vuln-list', label: '漏洞列表', description: '资产维度待修复 CVE 清单' },
      { id: 'policy-table', label: '策略列表', description: 'Agent 微隔离源/目的/端口策略与命中统计' },
      { id: 'network-traffic', label: '网络流量', description: '访问关系与原始流量五元组审计' },
    ],
  },
  {
    id: 'objects',
    label: '对象',
    englishLabel: 'Object Catalog',
    hasSubmenu: true,
    subtitle: '网段、域名、端口、字典与检测规则对象管理',
    secondaryItems: [
      { id: 'obj-asset-subnet', label: '资产网段', description: '手动维护子网、安全域与 VLAN' },
      { id: 'obj-domain-resource', label: '域名资源', description: '业务域名与解析/归属管理' },
      { id: 'obj-high-risk-port', label: '高风险端口配置', description: '高危端口清单与处置策略' },
      { id: 'obj-asset-category', label: '资产分类', description: '资产字段字典与取值范围' },
      { id: 'obj-asset-owner', label: '资产负责人', description: '责任人、部门与联系方式' },
      {
        id: 'detection-rules',
        label: '检测规则库',
        description: 'WAF/IPS 配置指引、模拟流量验证与厂商反馈',
        count: 6,
      },
    ],
  },
  {
    id: 'incident',
    label: '事件管理',
    hasSubmenu: false,
    subtitle: '安全事件生命周期编排与遏制',
    secondaryItems: [],
  },
  {
    id: 'config',
    label: '设置',
    englishLabel: 'System Settings',
    hasSubmenu: true,
    subtitle: '系统状态、引擎与 Agent 生命周期配置',
    secondaryItems: [
      {
        id: 'system-status',
        label: '系统状态',
        description: '服务健康、系统信息与授权状态',
      },
      {
        id: 'component-monitor',
        label: '组件监控',
        description: '绿盟漏扫与内置漏洞扫描器联动监控',
      },
      { id: 'ndr-config', label: 'NDR 配置', description: '旁路镜像网卡、协议解析与保留策略' },
      { id: 'agent-management', label: 'Agent 管理', description: '版本更新推送与多平台安装卸载' },
      {
        id: 'hawk-management',
        label: 'Hawk 管理',
        description: '扫描引擎状态、授权激活、插件更新与参数维护',
      },
      {
        id: 'general-config',
        label: '通用配置',
        description: '定时任务、时间、登录、密码策略与 OEM 定制',
      },
      {
        id: 'model-management',
        label: '模型管理',
        description: '流量检测基线、语义识别与研判模型配置',
      },
      {
        id: 'user-management',
        label: '用户管理',
        description: '系统账号与四权分立角色权限体系',
      },
      {
        id: 'operation-logs',
        label: '操作日志',
        description: '全平台跨模块安全操作与变更审计日志',
      },
      { id: 'ui-kit', label: '组件规范', description: '14 类交互组件多变体样式规范库' },
    ],
  },
];

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityTask {
  id: string;
  title: string;
  severity: Severity;
  source: string;
  asset: string;
  assignee: string;
  due: string;
  status: 'pending' | 'in_progress' | 'resolved';
  summary: string;
  steps: string[];
}

export interface VulnIntelItem {
  cve: string;
  title: string;
  cvss: number;
  epss: string;
  severity: Severity;
  exploitedInWild: boolean;
  affectedAssets: number;
  publishedAt: string;
  vendor: string;
  remediation: string;
}

export interface CloudPentestFinding {
  id: string;
  account: string;
  provider: 'AWS' | 'Aliyun' | 'Tencent' | 'K8s';
  attackPath: string;
  severity: Severity;
  blastRadius: string;
  status: 'open' | 'verifying' | 'remediated';
  lastScan: string;
}

export interface AssetExposure {
  id: string;
  target: string;
  type: '公网域名' | '公网 IP' | '对象存储' | 'API 网关';
  portProtocol: string;
  certExpiry: string;
  riskTag: string;
  severity: Severity;
  discoveredAt: string;
}

export interface AssetRecord {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  group: string;
  criticality: '核心' | '重要' | '一般';
  agentStatus: '在线' | '离线' | '未部署';
  openPorts: number;
  vulnCount: number;
  owner: string;
}

export interface PortRecord {
  id: string;
  host: string;
  ip: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  bindAddress: string;
  exposure: '公网暴露' | '内网可达' | '仅本地';
}

export interface AssetVulnRecord {
  id: string;
  cve: string;
  assetName: string;
  ip: string;
  package: string;
  severity: Severity;
  cvss: number;
  slaRemaining: string;
  patchStatus: '待修复' | '已下发补丁' | '已忽略';
}

export interface AgentRecord {
  id: string;
  hostname: string;
  ip: string;
  os: string;
  version: string;
  cpu: string;
  memory: string;
  policyGroup: string;
  status: '在线' | '离线' | '升级中';
  lastHeartbeat: string;
}

export interface PolicyRecord {
  id: string;
  name: string;
  type: 'EDR 防护' | '微隔离' | '勒索诱饵' | '基线审计';
  targetGroup: string;
  action: '阻断并告警' | '仅告警' | '隔离';
  hitCount24h: number;
  enabled: boolean;
  updatedAt: string;
}

export type NetworkL4Protocol = 'TCP' | 'UDP' | 'ICMP';

export interface NetworkFlowRecord {
  id: string;
  /** 最近发现时间，如 2026-12-08 13:18:04 */
  timestamp: string;
  /** 首次发现时间，如 2026-08-24 17:28:44（缺省时回退到 timestamp） */
  firstSeen?: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: NetworkL4Protocol;
  appProtocol?: string;
  direction: '东西向' | '出向' | '入向';
  bytes: string;
  verdict: '正常' | '异常外连' | '扫描探测';
}

export interface AlertLogRecord {
  id: string;
  timestamp: string;
  title: string;
  severity: Severity;
  tactic: string;
  techniqueId: string;
  sourceAsset: string;
  sourceIp: string;
  destIp: string;
  sensor: 'EDR' | 'NDR' | 'CloudSec';
  status: '未处置' | '已确认' | '误报';
  rawCommand: string;
}

export interface IncidentRecord {
  id: string;
  title: string;
  severity: Severity;
  status: '处置中' | '待研判' | '已遏制' | '已关闭';
  affectedHosts: string[];
  alertCount: number;
  leadAnalyst: string;
  slaCountdown: string;
  createdAt: string;
  attackSummary: string;
  timeline: { time: string; actor: string; action: string }[];
}
