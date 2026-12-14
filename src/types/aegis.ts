export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';

export type RiskStatus = 'fixed' | 'pending' | 'unfixed' | 'contained' | 'ignored';

export type PriorityLevel = 'urgent' | 'high' | 'track';

/** 已下发的威胁检测规则动作；空值表示尚未下发规则 */
export type DeployedRuleAction = 'ALERT' | 'BLOCK' | 'PASS';

export type ScanTabType = 'asset' | 'vuln' | 'critical_vuln' | 'weakpass';

export type ScanScheduleMode = 'manual' | 'periodic' | 'scheduled';

export type ScanTaskStatus = 'completed' | 'running' | 'failed' | 'idle';

export type TableDensity = 'compact' | 'default' | 'relaxed';

export type TableViewState = 'populated' | 'loading' | 'empty' | 'error';

export type NavSection = 'components' | 'foundations' | 'workbench' | 'prompts';

export type ComponentDocId =
  | 'button'
  | 'badge'
  | 'select'
  | 'input'
  | 'upload'
  | 'table'
  | 'pagination'
  | 'tabs'
  | 'dialog'
  | 'drawer'
  | 'toast'
  | 'timeline'
  | 'empty'
  | 'navigation';

export interface TimelineEvent {
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  action: string;
  detail: string;
  tone: 'neutral' | 'warning' | 'success' | 'danger';
}

export interface VulnAttachment {
  id: string;
  name: string;
  size: number;
  mimeType: string;
  ext: string;
  uploadedAt: string;
  dataUrl?: string;
}

export interface VulnerabilityRecord {
  id: string;
  cveId: string;
  cnvdId?: string;
  cnnvdId?: string;
  title: string;
  severity: SeverityLevel;
  cvss: number;
  cvssVector: string;
  status: RiskStatus;
  priority: PriorityLevel;
  assetName: string;
  assetIp: string;
  os: string;
  ports: string[];
  protocol?: string;
  vulnType?: string;
  tags?: string[];
  managed: boolean;
  businessUnit: string;
  exposure: '公网暴露' | '内网核心' | '边界网关';
  owner: string;
  slaRemainingHours: number;
  discoveredAt: string;
  fixedAt?: string;
  cwe: string;
  affectedPackage: string;
  fixedVersion: string;
  remediationCmd: string;
  mitigation?: string;
  summary: string;
  attachments?: VulnAttachment[];
  timeline: TimelineEvent[];
  /**
   * 已下发的威胁检测规则动作类型。
   * - ALERT / BLOCK / PASS：已下发对应动作规则
   * - null / undefined：未下发规则
   */
  deployedRuleAction?: DeployedRuleAction | null;
  ruleId?: string;
  ruleName?: string;
  ruleEngine?: string;
  ruleHitCount?: number;
  verified?: boolean;
  exploitInWild?: boolean;
  hasPublicPoc?: boolean;
  sourceType?: 'scan' | 'intel-triage' | 'manual';
  sourceLabel?: string;
  verificationHint?: string;
  sourceIntelId?: string;
  sourceTaskId?: string;
  /** 用户自定义扩展字段值（按自定义字段 ID 存储，与添加漏洞弹框及漏洞详情联动） */
  customFields?: Record<string, string>;
}

export interface PortDiffRow {
  port: string;
  service: string;
  taskA: '开放' | '关闭';
  taskB: '开放' | '关闭';
  isNew: boolean;
}

export interface ScanVulnBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScanSubTaskRecord {
  id: string;
  name: string;
  progress: number;
  status: Exclude<ScanTaskStatus, 'idle'>;
  createdAt: string;
  /** 资产扫描子任务字段：存活主机数 */
  aliveHosts?: number;
  /** 资产扫描子任务字段：最近执行时间 */
  lastExecutedAt?: string;
  /** 漏洞扫描子任务字段：漏洞总数 */
  vulnCount?: number;
  /** 漏洞扫描子任务字段：5 级漏洞分布（严重/高危/中危/低危/信息） */
  vulnBreakdown?: ScanVulnBreakdown;
}

export interface ScanTaskRecord {
  id: string;
  tab: ScanTabType;
  name: string;
  target: string;
  targetAssets: string[];
  portCount: number;
  targetPorts: number[];
  scheduleMode: ScanScheduleMode;
  scheduleSummary?: string;
  status: ScanTaskStatus;
  createdAt: string;
  subTasks: ScanSubTaskRecord[];
  /** 资产/漏洞扫描扩展配置字段 */
  engine?: string;
  hostDiscoveryMethod?: string;
  portTemplateName?: string;
  targetType?: 'subnet' | 'asset' | 'custom';
  paramTemplate?: string;
  hostProbeMethods?: string[];
  portScanMethod?: string;
  dictionaryMode?: string;
  targetCount?: number;
  progress?: number;
  duration?: string;
  findings?: { critical: number; high: number; total: number };
  timeline?: TimelineEvent[];
  portDiffs?: PortDiffRow[];
}

export interface PropSpec {
  name: string;
  type: string;
  defaultValue: string;
  description: string;
}

export interface GuidelineItem {
  title: string;
  description: string;
}

export interface ComponentDocItem {
  id: ComponentDocId;
  category: '基础交互' | '表单与导航' | '数据展示' | '反馈浮层';
  name: string;
  chineseName: string;
  uniClass: string;
  summary: string;
  usageScenario: string;
  vue2Code: string;
  elementUiCode: string;
  aiPrompt: string;
  props: PropSpec[];
  dos: GuidelineItem[];
  donts: GuidelineItem[];
}

export interface PromptTemplate {
  id: string;
  category: '全局系统' | '数据表格' | '浮层处置' | '语义徽章' | 'Design Tokens';
  title: string;
  subtitle: string;
  targetStack: string;
  promptVue2: string;
  promptElement: string;
  keyConstraints: string[];
}
