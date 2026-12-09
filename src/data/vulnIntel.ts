import { SeverityLevel } from '../types/aegis';

/** 情报生命周期：云端删除的情报在 RGP 标记为「已下线」，不物理删除 */
export type IntelLifecycleStatus = 'active' | 'offline';

/** 主状态（严格 4 态：待排查 / 排查中 / 已完成 / 排查异常） */
export type TriageMainStatus = 'pending' | 'running' | 'completed' | 'error';

/**
 * 结论子状态（仅在「已完成」下展示，由后端按三项结构化结果确定性计算，不靠前端解析文本）：
 * - affected：发现受影响资产（matchedAssets.length > 0；若同时存在未装 Agent 盲区会在旁标注）
 * - blind_spot：存在未确认盲区（matchedAssets.length === 0 且 unconfirmedCount > 0，含全量未装 Agent 场景）
 * - unaffected：确认不受影响（matchedAssets.length === 0 且 unconfirmedCount === 0，未命中资产 100% 已装 Agent）
 */
export type TriageConclusion = 'affected' | 'blind_spot' | 'unaffected';

/**
 * 异常/中断子状态（仅在「排查异常」下展示，直接说明无法比对，绝不补假数字）：
 * - api_failed：工具接口查询失败或返回非成功 code，无法比对
 * - ws_disconnected：supervisorAgent WebSocket 断开或超时
 * - user_aborted：用户手动中止排查
 */
export type TriageExceptionSubStatus = 'api_failed' | 'ws_disconnected' | 'user_aborted';

/** 任务入队来源 */
export type TriageEntrySource = 'auto-sync' | 'manual-condition';

/** 真实后端仅有的 2 个情报子 Agent 工具（不跑 POC，不上主机执行命令） */
export type AgentToolKey = 'query_assets_by_finger' | 'query_agent_install_exclude_ids';

export type ToolExecStatus = 'running' | 'done' | 'failed';

export interface ToolEvidenceRecord {
  id: string;
  tool: AgentToolKey;
  toolLabel: string;
  endpoint: string;
  status: ToolExecStatus;
  resultTag: string;
  requestSummary: string;
  responseSummary: string;
  duration: string;
  executedAt: string;
}

/** 单台疑似命中资产的定向 POC 验证状态 */
export type AssetPocVerifyStatus = 'unverified' | 'scanning' | 'confirmed' | 'not_detected';

/** 工具 1 返回并经模型筛选版本范围后的疑似命中资产明细（或由盲区 POC 扫描自动入库回流） */
export interface MatchedAssetItem {
  id: string;
  ip: string;
  port: number;
  service: string;
  version: string;
  fingerprint: string;
  versionCheckNote: string;
  /** 发现来源：fingerprint = 情报指纹比对命中；blind_spot_scan = 盲区 POC 扫描检出并已自动入库 */
  discoverySource?: 'fingerprint' | 'blind_spot_scan';
  pocStatus?: AssetPocVerifyStatus;
  pocNote?: string;
  pocScanTaskId?: string;
  /** 定向 POC 验证返回「不存在」后，由运营标记排除误报，从待入库分母中剔除 */
  dismissedAsFalsePositive?: boolean;
}

/** 未装 Agent 盲区主机的远程 POC 扫描状态 */
export type BlindSpotScanStatus = 'unscanned' | 'scanning' | 'vuln_found' | 'not_detected';

/** 未确认盲区主机明细（未安装 Agent，按 /24 网段分组勾选精准 IP 下发至漏洞扫描） */
export interface BlindSpotAssetItem {
  id: string;
  ip: string;
  subnet: string;
  assetName: string;
  businessUnit: string;
  scanStatus?: BlindSpotScanStatus;
  scanTaskId?: string;
  scanNote?: string;
}

/** 从情报详情「未确认盲区」推送至「漏洞扫描」模块的专项扫描批次记录 */
export interface LinkedBlindSpotScanBatch {
  id: string;
  batchLabel: string;
  subnetSummary: string;
  targetIps: string[];
  status: 'running' | 'completed';
  foundCount: number;
  notDetectedCount: number;
  createdAt: string;
}

/** 调度 Agent 随 WS 推送的实时下一步建议（event: next_actions，不入库） */
export interface NextActionItem {
  label: string;
  ask: string;
}

/** 按 session_id 持久化保存的会话问答正文 */
export interface SessionMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  createdAt: string;
}

export interface IntelFeedbackEntry {
  id: string;
  type: 'false-positive' | 'severity-adjust' | 'version-fix' | 'mitigated';
  typeLabel: string;
  comment: string;
  operator: string;
  createdAt: string;
  reportedUpstream: boolean;
}

export interface IntelVerificationEntry {
  id: string;
  verifiedAt: string;
  triggerSource: '单条发起' | '批量发起' | '条件发起' | '同步触发';
  matched: boolean;
  matchedCount: number;
  summary: string;
}

/** 漏洞情报库记录（纯云端情报元数据，不含排查状态） */
export interface VulnIntelRecord {
  id: string;
  cveId: string;
  title: string;
  severity: SeverityLevel;
  description: string;
  impact: string;
  component: string;
  fingerprint: string;
  updatedAt: string;
  lifecycleStatus: IntelLifecycleStatus;
  syncedAfterAuth: boolean;
  hasPoc: boolean;
  pocSummary: string;
  detectionRule: string;
  remediation: string;
  feedbackHistory: IntelFeedbackEntry[];
  verificationHistory?: IntelVerificationEntry[];
}

export interface TriageQueueTask {
  id: string;
  intelId: string;
  cveId: string;
  vulnTitle: string;
  severity: SeverityLevel;
  component: string;
  fingerprint: string;
  entrySource: TriageEntrySource;
  enqueuedAt: string;
  /** 对应 supervisorAgent WebSocket 的 session_id */
  sessionId: string;
  mainStatus: TriageMainStatus;
  /** 仅 mainStatus === 'completed' 时存在 */
  conclusion?: TriageConclusion;
  /** 仅 mainStatus === 'error' 时存在 */
  exceptionSubStatus?: TriageExceptionSubStatus;
  exceptionDetail?: string;
  /** 摘要说明（失败时明确说明无法比对） */
  summary: string;
  /** 两步查询工具执行记录 */
  toolRecords: ToolEvidenceRecord[];
  /** ① 命中资产及明细（经模型筛选版本范围后留下） */
  matchedAssets: MatchedAssetItem[];
  /** ② 未命中资产中已装 Agent 数量（确认不受影响），失败时为 null（绝不补数字） */
  unaffectedCount: number | null;
  /** ② 未命中资产中已装 Agent 占比（分母：未命中资产总数），失败时为 null */
  unaffectedRatio: string | null;
  /** ③ 未命中资产中未装 Agent 数量（无法确认），失败时为 null */
  unconfirmedCount: number | null;
  /** ③ 未装 Agent 盲区资产明细（支持按 /24 网段分组勾选精准 IP 下发漏洞扫描） */
  blindSpotAssets?: BlindSpotAssetItem[];
  /** 已从本任务「未确认盲区」下发至「漏洞扫描」模块的关联扫描批次 */
  linkedBlindSpotScans?: LinkedBlindSpotScanBatch[];
  /** 未命中资产总数（用于口径核对） */
  excludedTotalCount: number | null;
  /** 按 session_id 持久化保存的问题与结论正文 */
  messages: SessionMessage[];
  /** 实时 WS 推送的 next_actions（不入库：切换会话、断开重连、回看历史均为空） */
  liveNextActions: NextActionItem[];
}

export interface BlindSpotSubnetSpec {
  prefix: string;
  businessUnit: string;
  namePrefix: string;
  count: number;
  startOctet?: number;
}

/** 生成按 /24 网段分组的未装 Agent 盲区资产明细（确保 IP 离散精准、绝不盲目扩段） */
export function buildBlindSpotAssets(
  taskKey: string,
  specs: BlindSpotSubnetSpec[]
): BlindSpotAssetItem[] {
  const result: BlindSpotAssetItem[] = [];
  let seq = 1;
  for (const spec of specs) {
    const start = spec.startOctet ?? 11;
    const subnet = `${spec.prefix}.0/24`;
    for (let i = 0; i < spec.count; i++) {
      const octet = Math.min(250, start + i * 2 + (i % 3 === 2 ? 1 : 0));
      result.push({
        id: `bs-${taskKey}-${seq}`,
        ip: `${spec.prefix}.${octet}`,
        subnet,
        assetName: `${spec.namePrefix}-${String(i + 1).padStart(2, '0')}`,
        businessUnit: spec.businessUnit,
        scanStatus: 'unscanned',
      });
      seq += 1;
    }
  }
  return result;
}

/** 1.1.4 同步状态：同步中、同步成功、同步失败、部分成功 */
export type SyncLogStatus = 'syncing' | 'success' | 'partial' | 'failed';
export type SyncTriggerMode = 'scheduled' | 'manual' | 'offline';

export interface IntelSyncLog {
  id: string;
  mode: SyncTriggerMode;
  status: SyncLogStatus;
  cursorBefore: string;
  cursorAfter: string;
  addedCount: number;
  updatedCount: number;
  offlinedCount: number;
  skippedErrorCount: number;
  duration: string;
  syncedAt: string;
  operator: string;
  message: string;
}

export const AUTH_EFFECTIVE_AT = '2026-11-20 00:00:00';
export const INITIAL_SYNC_CURSOR = '20261130T000215Z_9842';

export const INITIAL_VULN_INTEL: VulnIntelRecord[] = [
  {
    id: 'intel-001',
    cveId: 'CVE-2026-2148',
    title: 'OpenSSH 服务端条件竞争远程代码执行漏洞',
    severity: 'critical',
    description:
      'OpenSSH 服务端处理登录超时信号时存在异步信号不安全调用，高并发连接下可触发条件竞争实现 root 权限远程代码执行。',
    impact: 'OpenSSH Server 8.5p1 ~ 9.7p1（含默认启用 LoginGraceTime 的 Linux 主机）',
    component: 'OpenSSH',
    fingerprint: 'OpenSSH',
    updatedAt: '2026-11-30 00:02',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带验证参考（当前平台仅做指纹与 Agent 覆盖面比对）',
    detectionRule: 'finger: OpenSSH && version in [8.5p1, 9.7p1]',
    remediation: '升级 OpenSSH 至 9.8p1+，或临时将 sshd_config 中 LoginGraceTime 设为 0 并限制 22 端口访问来源。',
    feedbackHistory: [],
    verificationHistory: [
      {
        id: 'ver-init-001',
        verifiedAt: '2026-11-30 00:05:12',
        triggerSource: '同步触发',
        matched: true,
        matchedCount: 2,
        summary: '命中 2 台资产（10.18.4.21:22、47.104.88.192:22）',
      },
    ],
  },
  {
    id: 'intel-002',
    cveId: 'CVE-2026-1982',
    title: 'Apache Struts2 文件上传路径穿越与远程命令执行',
    severity: 'critical',
    description:
      '攻击者可利用大小写敏感参数绕过文件上传拦截器，覆盖服务端受控变量并将恶意 JSP 写入 Web 目录实现未授权 RCE。',
    impact: 'Apache Struts2 2.5.0 ~ 2.5.33 / 6.0.0 ~ 6.4.0',
    component: 'Apache Struts2',
    fingerprint: 'Struts2',
    updatedAt: '2026-11-29 22:18',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带验证参考（当前平台仅做指纹与 Agent 覆盖面比对）',
    detectionRule: 'finger: Struts2 && version in [2.5.0..2.5.33, 6.0.0..6.4.0]',
    remediation: '升级至 Apache Struts 6.4.1+，并检查网关 WAF 对 multipart 大小写参数的拦截策略。',
    feedbackHistory: [],
  },
  {
    id: 'intel-003',
    cveId: 'CVE-2026-1844',
    title: 'Nginx HTTP/3 QUIC 协议栈内存越界读取漏洞',
    severity: 'high',
    description:
      '启用 ngx_http_v3_module 且处理畸形 QUIC 帧分片时触发堆缓冲区越界读取，可造成 Worker 进程崩溃或敏感会话数据泄漏。',
    impact: 'Nginx 1.25.0 ~ 1.27.2（需开启 http3 / QUIC 监听）',
    component: 'Nginx',
    fingerprint: 'nginx',
    updatedAt: '2026-11-29 18:40',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带检测规则（当前平台基于端口指纹与版本范围筛查）',
    detectionRule: 'finger: nginx && version in [1.25.0, 1.27.2]',
    remediation: '升级 Nginx 至 1.27.3+，或临时关闭 QUIC / HTTP3 监听配置。',
    feedbackHistory: [],
    verificationHistory: [
      {
        id: 'ver-init-003',
        verifiedAt: '2026-11-29 18:45:03',
        triggerSource: '同步触发',
        matched: false,
        matchedCount: 0,
        summary: '未命中受影响资产',
      },
    ],
  },
  {
    id: 'intel-004',
    cveId: 'CVE-2026-1710',
    title: 'PostgreSQL PL/Perl 扩展沙箱逃逸与提权漏洞',
    severity: 'high',
    description:
      '具有普通数据库用户权限的攻击者可借助环境变量注入绕过 PL/Perl 受限执行沙箱，以数据库服务进程权限执行系统命令。',
    impact: 'PostgreSQL 13.x ~ 16.4（已安装并启用 plperl 扩展的实例）',
    component: 'PostgreSQL',
    fingerprint: 'PostgreSQL',
    updatedAt: '2026-11-29 14:15',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: false,
    pocSummary: '无远程 POC，基于端口指纹匹配与版本范围核验',
    detectionRule: 'finger: PostgreSQL && version in [13.0, 16.4]',
    remediation: '升级 PostgreSQL 至 16.5+ 并移除非必要的 PL/Perl 扩展授权。',
    feedbackHistory: [],
  },
  {
    id: 'intel-005',
    cveId: 'CVE-2026-1635',
    title: 'Redis Lua 沙箱整型溢出导致任意代码执行漏洞',
    severity: 'critical',
    description:
      '特制 Lua 脚本在解析高维表结构时触发堆整型溢出，可在已认证连接下突破 Lua 沙箱并在宿主机执行任意原生代码。',
    impact: 'Redis 6.2.x / 7.0.x / 7.2.0 ~ 7.2.5',
    component: 'Redis',
    fingerprint: 'Redis',
    updatedAt: '2026-11-29 10:05',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带检测规则（当前平台基于端口指纹与 Agent 覆盖面比对）',
    detectionRule: 'finger: Redis && version in [6.2.x, 7.0.x, 7.2.0..7.2.5]',
    remediation: '升级 Redis 至 7.2.6+，并通过 ACL 禁用普通业务账号的 EVAL / SCRIPT 权限。',
    feedbackHistory: [],
  },
  {
    id: 'intel-006',
    cveId: 'CVE-2026-1522',
    title: 'Kubernetes Ingress-NGINX 注解注入导致密钥泄露',
    severity: 'high',
    description:
      '具备 Ingress 创建权限的租户可通过特定自定义注解注入 Nginx 配置片段，读取集群内任意 Secret 凭据。',
    impact: 'Ingress-NGINX Controller v1.9.0 ~ v1.11.2',
    component: 'Ingress-NGINX',
    fingerprint: 'ingress-nginx',
    updatedAt: '2026-11-28 21:30',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: false,
    pocSummary: '无远程 POC，基于端口指纹归纳与版本范围比对',
    detectionRule: 'finger: ingress-nginx && version in [1.9.0, 1.11.2]',
    remediation: '升级至 v1.11.3+ 并关闭 allow-snippet-annotations 参数。',
    feedbackHistory: [],
  },
  {
    id: 'intel-007',
    cveId: 'CVE-2026-1290',
    title: 'Grafana 代理接口 SSRF 触发内网元数据探测',
    severity: 'medium',
    description:
      '数据源健康探测接口未严格限制重定向目标地址，已登录只读用户可借此探测云主机元数据及内网管理端口。',
    impact: 'Grafana 10.2.0 ~ 11.1.3',
    component: 'Grafana',
    fingerprint: 'Grafana',
    updatedAt: '2026-11-25 16:10',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带检测规则（当前平台基于端口指纹与 Agent 覆盖面比对）',
    detectionRule: 'finger: Grafana && version in [10.2.0, 11.1.3]',
    remediation: '升级 Grafana 至 11.1.4+ 并配置出口代理白名单。',
    feedbackHistory: [],
  },
  {
    id: 'intel-008',
    cveId: 'CVE-2025-9841',
    title: 'Spring Framework 静态资源路径规范化绕过（历史情报）',
    severity: 'medium',
    description:
      '授权生效前同步的历史漏洞情报：特定 Servlet 容器配置下静态资源处理器存在路径规范化差异，可能泄露非公开静态文件。',
    impact: 'Spring Framework 6.0.0 ~ 6.0.21 / 6.1.0 ~ 6.1.11',
    component: 'Spring Framework',
    fingerprint: 'Spring',
    updatedAt: '2026-11-12 09:30',
    lifecycleStatus: 'active',
    syncedAfterAuth: false,
    hasPoc: true,
    pocSummary: '历史情报，可按需通过「基于条件的排查」发起比对',
    detectionRule: 'finger: Spring && version in [6.0.0..6.0.21, 6.1.0..6.1.11]',
    remediation: '升级 Spring Framework 至 6.1.12+；历史情报保留在情报库，可按需手动发起排查。',
    feedbackHistory: [],
  },
  {
    id: 'intel-009',
    cveId: 'CVE-2025-8712',
    title: 'Fastjson 旧版反序列化兼容模式绕过（云端已下线）',
    severity: 'low',
    description:
      '云端研究员核实该条目与既有编号重复并已从云端下线，RGP 按规范标记为「已下线」并保留完整历史记录以便审计追溯。',
    impact: 'Fastjson 1.2.83 及以下历史兼容分支',
    component: 'Fastjson',
    fingerprint: 'Fastjson',
    updatedAt: '2026-11-18 14:22',
    lifecycleStatus: 'offline',
    syncedAfterAuth: false,
    hasPoc: false,
    pocSummary: '云端已下线，不再参与自动排查',
    detectionRule: 'deprecated_by_cloud_intel',
    remediation: '请参考合并后的主条目并升级至 Fastjson2 2.0.50+。',
    feedbackHistory: [],
  },
];

export const INITIAL_TRIAGE_QUEUE: TriageQueueTask[] = [
  {
    id: 'tq-101',
    intelId: 'intel-002',
    cveId: 'CVE-2026-1982',
    vulnTitle: 'Apache Struts2 文件上传路径穿越与远程命令执行',
    severity: 'critical',
    component: 'Apache Struts2',
    fingerprint: 'Struts2',
    entrySource: 'auto-sync',
    enqueuedAt: '2026-11-29 22:18:12',
    sessionId: 'sess-intel-1982-pending',
    mainStatus: 'pending',
    summary: '已入队等待通过 supervisorAgent 执行两步查询（指纹匹配 + 未命中资产 Agent 覆盖统计）。',
    toolRecords: [],
    matchedAssets: [],
    unaffectedCount: null,
    unaffectedRatio: null,
    unconfirmedCount: null,
    excludedTotalCount: null,
    messages: [],
    liveNextActions: [],
  },
  {
    id: 'tq-102',
    intelId: 'intel-006',
    cveId: 'CVE-2026-1522',
    vulnTitle: 'Kubernetes Ingress-NGINX 注解注入导致密钥泄露',
    severity: 'high',
    component: 'Ingress-NGINX',
    fingerprint: 'ingress-nginx',
    entrySource: 'manual-condition',
    enqueuedAt: '2026-11-29 22:42:05',
    sessionId: 'sess-intel-1522-pending',
    mainStatus: 'pending',
    summary: '通过「基于条件的排查」手动下发入队，等待执行两步查询。',
    toolRecords: [],
    matchedAssets: [],
    unaffectedCount: null,
    unaffectedRatio: null,
    unconfirmedCount: null,
    excludedTotalCount: null,
    messages: [],
    liveNextActions: [],
  },
  {
    id: 'tq-103',
    intelId: 'intel-001',
    cveId: 'CVE-2026-2148',
    vulnTitle: 'OpenSSH 服务端条件竞争远程代码执行漏洞',
    severity: 'critical',
    component: 'OpenSSH',
    fingerprint: 'OpenSSH',
    entrySource: 'auto-sync',
    enqueuedAt: '2026-11-30 00:02:18',
    sessionId: 'sess-intel-2148-001',
    mainStatus: 'completed',
    conclusion: 'affected',
    summary:
      '命中受影响资产 3 台（指纹共查到 4 台，经模型筛除 1 台已升级至 9.8p1）；其余 329 台未命中资产中 312 台（94.8%）已装 Agent 确认不受影响，17 台未装 Agent 无法确认。',
    toolRecords: [
      {
        id: 'tr-103-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'done',
        resultTag: '命中 3 台（初查 4 台）',
        requestSummary: 'finger="OpenSSH"（忽略大小写包含匹配）',
        responseSummary: '接口返回 4 条端口指纹记录，模型比对 8.5p1~9.7p1 范围后确认 3 台落入受影响版本。',
        duration: '0.8s',
        executedAt: '00:02:20',
      },
      {
        id: 'tr-103-2',
        tool: 'query_agent_install_exclude_ids',
        toolLabel: '未命中资产 Agent 统计',
        endpoint: 'POST /api/assets/manage/agentInstallExclude',
        status: 'done',
        resultTag: '已装 94.8% · 未装 17 台',
        requestSummary: 'exclude_ids=["ast-1018","ast-1024","ast-1031"]',
        responseSummary: '排除 3 台命中资产后剩余 329 台：已安装 Agent 312 台（94.8%，确认不受影响），未安装 17 台（无法确认）。',
        duration: '0.5s',
        executedAt: '00:02:21',
      },
    ],
    matchedAssets: [
      {
        id: 'ast-1018',
        ip: '10.42.12.18',
        port: 22,
        service: 'ssh',
        version: 'OpenSSH 9.3p1',
        fingerprint: 'OpenSSH_9.3p1 Debian-1',
        versionCheckNote: '9.3p1 落入受影响区间 [8.5p1, 9.7p1]',
      },
      {
        id: 'ast-1024',
        ip: '10.42.12.24',
        port: 22,
        service: 'ssh',
        version: 'OpenSSH 8.9p1',
        fingerprint: 'OpenSSH_8.9p1 Ubuntu-3',
        versionCheckNote: '8.9p1 落入受影响区间 [8.5p1, 9.7p1]',
      },
      {
        id: 'ast-1031',
        ip: '10.42.15.31',
        port: 2222,
        service: 'ssh',
        version: 'OpenSSH 9.1p1',
        fingerprint: 'OpenSSH_9.1p1 Alpine',
        versionCheckNote: '9.1p1 落入受影响区间 [8.5p1, 9.7p1]',
      },
    ],
    unaffectedCount: 312,
    unaffectedRatio: '94.8%',
    unconfirmedCount: 17,
    blindSpotAssets: buildBlindSpotAssets('103', [
      { prefix: '10.42.18', businessUnit: '支付核心区', namePrefix: 'pay-legacy', count: 10, startOctet: 12 },
      { prefix: '10.42.19', businessUnit: '运维跳板区', namePrefix: 'ops-bastion', count: 7, startOctet: 21 },
    ]),
    linkedBlindSpotScans: [],
    excludedTotalCount: 329,
    messages: [
      {
        id: 'msg-103-u1',
        role: 'user',
        content: 'CVE-2026-2148 OpenSSH 服务端条件竞争远程代码执行漏洞，受影响版本 OpenSSH Server 8.5p1 ~ 9.7p1，产品指纹 OpenSSH。',
        createdAt: '00:02:18',
      },
      {
        id: 'msg-103-a1',
        role: 'assistant',
        content:
          '已完成两步资产比对（按端口指纹 OpenSSH 匹配并筛选 8.5p1 ~ 9.7p1 版本范围）：\n1. 命中受影响资产：3 台（10.42.12.18:22、10.42.12.24:22、10.42.15.31:2222），另 1 台 OpenSSH 9.8p1 已超出受影响版本范围予以排除；\n2. 未命中资产中确认不受影响：312 台，占比 94.8%（均已安装 Agent）；\n3. 无法确认数量：17 台（未命中且未安装 Agent，建议尽快补装 Agent 后复核）。',
        createdAt: '00:02:22',
      },
    ],
    liveNextActions: [],
  },
  {
    id: 'tq-104',
    intelId: 'intel-003',
    cveId: 'CVE-2026-1844',
    vulnTitle: 'Nginx HTTP/3 QUIC 协议栈内存越界读取漏洞',
    severity: 'high',
    component: 'Nginx',
    fingerprint: 'nginx',
    entrySource: 'auto-sync',
    enqueuedAt: '2026-11-29 18:40:22',
    sessionId: 'sess-intel-1844-002',
    mainStatus: 'completed',
    conclusion: 'blind_spot',
    summary:
      '指纹初查 2 台 Nginx 但版本均为 1.24.0（不在 1.25.0~1.27.2 范围内），最终命中 0 台；其余 332 台未命中资产中 284 台（85.5%）确认不受影响，仍有 48 台未装 Agent 无法确认。',
    toolRecords: [
      {
        id: 'tr-104-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'done',
        resultTag: '命中 0 台（版本均排除）',
        requestSummary: 'finger="nginx"（忽略大小写包含匹配）',
        responseSummary: '接口返回 2 台 nginx/1.24.0 资产，经模型核对不在 1.25.0~1.27.2 受影响区间，保留命中 ID 为空。',
        duration: '0.7s',
        executedAt: '18:40:24',
      },
      {
        id: 'tr-104-2',
        tool: 'query_agent_install_exclude_ids',
        toolLabel: '未命中资产 Agent 统计',
        endpoint: 'POST /api/assets/manage/agentInstallExclude',
        status: 'done',
        resultTag: '已装 85.5% · 未装 48 台',
        requestSummary: 'exclude_ids=[]',
        responseSummary: '统计全部 332 台未命中资产：已装 Agent 284 台（85.5%，确认不受影响），未装 48 台（无法确认）。',
        duration: '0.4s',
        executedAt: '18:40:25',
      },
    ],
    matchedAssets: [],
    unaffectedCount: 284,
    unaffectedRatio: '85.5%',
    unconfirmedCount: 48,
    blindSpotAssets: buildBlindSpotAssets('104', [
      { prefix: '10.42.31', businessUnit: '边缘接入区', namePrefix: 'edge-gw', count: 18, startOctet: 11 },
      { prefix: '10.42.32', businessUnit: '交易网关区', namePrefix: 'trade-proxy', count: 16, startOctet: 14 },
      { prefix: '172.16.12', businessUnit: '测试预发区', namePrefix: 'stage-web', count: 14, startOctet: 20 },
    ]),
    linkedBlindSpotScans: [],
    excludedTotalCount: 332,
    messages: [
      {
        id: 'msg-104-u1',
        role: 'user',
        content: 'CVE-2026-1844 Nginx HTTP/3 QUIC 内存越界读取漏洞，影响 Nginx 1.25.0 ~ 1.27.2，指纹 nginx。',
        createdAt: '18:40:22',
      },
      {
        id: 'msg-104-a1',
        role: 'assistant',
        content:
          '已完成两步比对：\n1. 命中受影响资产：0 台（库中 2 台 Nginx 版本为 1.24.0，不在 1.25.0 ~ 1.27.2 范围内）；\n2. 未命中资产确认不受影响：284 台，占比 85.5%（已装 Agent）；\n3. 无法确认数量：48 台（未装 Agent 存在盲区，不能直接视作全网无风险）。',
        createdAt: '18:40:26',
      },
    ],
    liveNextActions: [],
  },
  {
    id: 'tq-107',
    intelId: 'intel-007',
    cveId: 'CVE-2026-1290',
    vulnTitle: 'Grafana 代理接口 SSRF 触发内网元数据探测',
    severity: 'medium',
    component: 'Grafana',
    fingerprint: 'Grafana',
    entrySource: 'manual-condition',
    enqueuedAt: '2026-11-25 16:22:08',
    sessionId: 'sess-intel-1290-003',
    mainStatus: 'completed',
    conclusion: 'blind_spot',
    summary:
      '按指纹未命中受影响资产（0 台）；工具 2 正常调用完毕，当前目标分组 120 台未命中资产均未安装 Agent（0% 确认不受影响，120 台无法确认）——属业务盲区而非工具异常。',
    toolRecords: [
      {
        id: 'tr-107-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'done',
        resultTag: '命中 0 台',
        requestSummary: 'finger="Grafana"（忽略大小写包含匹配）',
        responseSummary: '未查询到匹配 Grafana 端口指纹的资产记录。',
        duration: '0.6s',
        executedAt: '16:22:10',
      },
      {
        id: 'tr-107-2',
        tool: 'query_agent_install_exclude_ids',
        toolLabel: '未命中资产 Agent 统计',
        endpoint: 'POST /api/assets/manage/agentInstallExclude',
        status: 'done',
        resultTag: '已装 0% · 未装 120 台',
        requestSummary: 'exclude_ids=[]',
        responseSummary: '接口调用成功：120 台未命中资产中已安装 Agent 0 台（0%），未安装 120 台（全部无法确认）。',
        duration: '0.4s',
        executedAt: '16:22:11',
      },
    ],
    matchedAssets: [],
    unaffectedCount: 0,
    unaffectedRatio: '0%',
    unconfirmedCount: 120,
    blindSpotAssets: buildBlindSpotAssets('107', [
      { prefix: '10.48.10', businessUnit: '监控平台区', namePrefix: 'mon-node', count: 42, startOctet: 10 },
      { prefix: '10.48.11', businessUnit: '大数据分析区', namePrefix: 'bi-worker', count: 46, startOctet: 12 },
      { prefix: '172.18.20', businessUnit: '研发测试网段', namePrefix: 'dev-lab', count: 32, startOctet: 15 },
    ]),
    linkedBlindSpotScans: [],
    excludedTotalCount: 120,
    messages: [
      {
        id: 'msg-107-u1',
        role: 'user',
        content: 'CVE-2026-1290 Grafana 代理接口 SSRF，影响 Grafana 10.2.0 ~ 11.1.3，指纹 Grafana。',
        createdAt: '16:22:08',
      },
      {
        id: 'msg-107-a1',
        role: 'assistant',
        content:
          '已完成两步比对（接口均调用成功）：\n1. 命中受影响资产：0 台；\n2. 未命中资产确认不受影响：0 台（0%）；\n3. 无法确认数量：120 台（均未安装 Agent，建议先部署 Agent 补齐采集视角后再复查）。',
        createdAt: '16:22:12',
      },
    ],
    liveNextActions: [],
  },
  {
    id: 'tq-105',
    intelId: 'intel-004',
    cveId: 'CVE-2026-1710',
    vulnTitle: 'PostgreSQL PL/Perl 扩展沙箱逃逸与提权漏洞',
    severity: 'high',
    component: 'PostgreSQL',
    fingerprint: 'PostgreSQL',
    entrySource: 'auto-sync',
    enqueuedAt: '2026-11-29 14:15:30',
    sessionId: 'sess-intel-1710-004',
    mainStatus: 'completed',
    conclusion: 'unaffected',
    summary:
      '命中受影响资产 0 台（库内实例均为 PostgreSQL 16.5+）；其余 332 台资产 100% 已安装 Agent，全部确认不受影响（0 台盲区）。',
    toolRecords: [
      {
        id: 'tr-105-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'done',
        resultTag: '命中 0 台',
        requestSummary: 'finger="PostgreSQL"（忽略大小写包含匹配）',
        responseSummary: '查询到 4 台 PostgreSQL 16.5 实例，均已高于 16.4 安全边界，命中留空。',
        duration: '0.6s',
        executedAt: '14:15:32',
      },
      {
        id: 'tr-105-2',
        tool: 'query_agent_install_exclude_ids',
        toolLabel: '未命中资产 Agent 统计',
        endpoint: 'POST /api/assets/manage/agentInstallExclude',
        status: 'done',
        resultTag: '已装 100% · 未装 0 台',
        requestSummary: 'exclude_ids=[]',
        responseSummary: '全部 332 台未命中资产均已安装 Agent（100%），未装 Agent 数量为 0。',
        duration: '0.4s',
        executedAt: '14:15:33',
      },
    ],
    matchedAssets: [],
    unaffectedCount: 332,
    unaffectedRatio: '100%',
    unconfirmedCount: 0,
    excludedTotalCount: 332,
    messages: [
      {
        id: 'msg-105-u1',
        role: 'user',
        content: 'CVE-2026-1710 PostgreSQL PL/Perl 沙箱逃逸，影响 PostgreSQL 13.x ~ 16.4，指纹 PostgreSQL。',
        createdAt: '14:15:30',
      },
      {
        id: 'msg-105-a1',
        role: 'assistant',
        content:
          '已完成两步比对：\n1. 命中受影响资产：0 台（现有 4 台实例均为 16.5，已修复）；\n2. 未命中资产确认不受影响：332 台，占比 100%；\n3. 无法确认数量：0 台。结论：当前授权资产全部确认不受影响。',
        createdAt: '14:15:34',
      },
    ],
    liveNextActions: [],
  },
  {
    id: 'tq-106',
    intelId: 'intel-005',
    cveId: 'CVE-2026-1635',
    vulnTitle: 'Redis Lua 沙箱整型溢出导致任意代码执行漏洞',
    severity: 'critical',
    component: 'Redis',
    fingerprint: 'Redis',
    entrySource: 'auto-sync',
    enqueuedAt: '2026-11-29 10:05:19',
    sessionId: 'sess-intel-1635-005',
    mainStatus: 'error',
    exceptionSubStatus: 'api_failed',
    exceptionDetail:
      '资产覆盖率统计服务暂时不可用，本次无法完成影响比对（未补写估算数字），请稍后点击「重试」。',
    summary: '资产查询服务暂时不可用，无法完成资产影响比对，请点击「重试」重新发起排查。',
    toolRecords: [
      {
        id: 'tr-106-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'done',
        resultTag: '初查命中 2 台',
        requestSummary: 'finger="Redis"（忽略大小写包含匹配）',
        responseSummary: '查到 2 台 Redis 7.2.4 资产，准备进入未命中资产 Agent 覆盖统计。',
        duration: '0.7s',
        executedAt: '10:05:21',
      },
      {
        id: 'tr-106-2',
        tool: 'query_agent_install_exclude_ids',
        toolLabel: '未命中资产 Agent 统计',
        endpoint: 'POST /api/assets/manage/agentInstallExclude',
        status: 'failed',
        resultTag: '接口返回失败',
        requestSummary: 'exclude_ids=["ast-2012","ast-2013"]',
        responseSummary: '返回 code=50301（xgre-dma 查询超时），终止比对且不输出估算数字。',
        duration: '10.0s',
        executedAt: '10:05:31',
      },
    ],
    matchedAssets: [],
    unaffectedCount: null,
    unaffectedRatio: null,
    unconfirmedCount: null,
    excludedTotalCount: null,
    messages: [
      {
        id: 'msg-106-u1',
        role: 'user',
        content: 'CVE-2026-1635 Redis Lua 沙箱整型溢出，影响 Redis 6.2.x / 7.0.x / 7.2.0 ~ 7.2.5，指纹 Redis。',
        createdAt: '10:05:19',
      },
      {
        id: 'msg-106-a1',
        role: 'assistant',
        content:
          '调用资产管理接口 POST /api/assets/manage/agentInstallExclude 返回非成功状态码（code=50301），本次无法完成完整资产比对，未补充估算数字，请待资产服务恢复后重试。',
        createdAt: '10:05:32',
      },
    ],
    liveNextActions: [],
  },
  {
    id: 'tq-108',
    intelId: 'intel-008',
    cveId: 'CVE-2025-9841',
    vulnTitle: 'Spring Framework 静态资源路径规范化绕过（历史情报）',
    severity: 'medium',
    component: 'Spring Framework',
    fingerprint: 'Spring',
    entrySource: 'manual-condition',
    enqueuedAt: '2026-11-29 09:12:04',
    sessionId: 'sess-intel-9841-006',
    mainStatus: 'error',
    exceptionSubStatus: 'user_aborted',
    exceptionDetail: '运营人员在比对完成前手动中止了本次排查，未生成完整结论（绝不默认判为不受影响）。',
    summary: '用户手动中止排查，未输出最终比对结果，可点击「重新排查」发起新查询。',
    toolRecords: [
      {
        id: 'tr-108-1',
        tool: 'query_assets_by_finger',
        toolLabel: '按指纹找资产',
        endpoint: 'POST /api/assets/manage/assetsByFinger',
        status: 'failed',
        resultTag: '已中止',
        requestSummary: 'finger="Spring"',
        responseSummary: '查询过程中连接被用户手动中止。',
        duration: '0.4s',
        executedAt: '09:12:05',
      },
    ],
    matchedAssets: [],
    unaffectedCount: null,
    unaffectedRatio: null,
    unconfirmedCount: null,
    excludedTotalCount: null,
    messages: [],
    liveNextActions: [],
  },
];

export const INITIAL_SYNC_LOGS: IntelSyncLog[] = [
  {
    id: 'slog-01',
    mode: 'scheduled',
    status: 'success',
    cursorBefore: '20261129T000210Z_9824',
    cursorAfter: INITIAL_SYNC_CURSOR,
    addedCount: 12,
    updatedCount: 6,
    offlinedCount: 1,
    skippedErrorCount: 0,
    duration: '11s',
    syncedAt: '2026-11-30 00:02:15',
    operator: '定时调度器 (24h)',
    message: '增量拉取成功，新增 12 条（已全部自动加入待排查列表），标记 1 条云端下线情报。',
  },
  {
    id: 'slog-02',
    mode: 'manual',
    status: 'partial',
    cursorBefore: '20261128T000208Z_9811',
    cursorAfter: '20261129T000210Z_9824',
    addedCount: 11,
    updatedCount: 4,
    offlinedCount: 0,
    skippedErrorCount: 2,
    duration: '14s',
    syncedAt: '2026-11-29 00:02:10',
    operator: '周明轩',
    message: '跳过 2 条缺少 CVE/影响版本必填字段的异常数据并已记录日志，其余 15 条正常入库。',
  },
  {
    id: 'slog-03',
    mode: 'scheduled',
    status: 'failed',
    cursorBefore: '20261128T000208Z_9811',
    cursorAfter: '20261128T000208Z_9811',
    addedCount: 0,
    updatedCount: 0,
    offlinedCount: 0,
    skippedErrorCount: 0,
    duration: '30s',
    syncedAt: '2026-11-28 12:00:31',
    operator: '定时调度器 (24h)',
    message: '云端情报网关返回 503 Service Unavailable，已保留游标 20261128T000208Z_9811 等待下次增量续传。',
  },
  {
    id: 'slog-04',
    mode: 'offline',
    status: 'success',
    cursorBefore: '20261127T091500Z_9798',
    cursorAfter: '20261128T000208Z_9811',
    addedCount: 8,
    updatedCount: 5,
    offlinedCount: 0,
    skippedErrorCount: 0,
    duration: '6s',
    syncedAt: '2026-11-28 00:02:08',
    operator: '林知夏',
    message: '离线签名包 rgp-cloud-intel-20261128.zip 校验通过并增量入库。',
  },
];

/** 供「立即同步」演示拉取的新云端漏洞情报池 */
export const CLOUD_INCOMING_POOL: Omit<VulnIntelRecord, 'id' | 'updatedAt' | 'feedbackHistory'>[] = [
  {
    cveId: 'CVE-2026-2319',
    title: 'Apache Tomcat AJP 连接器请求走私与越权访问漏洞',
    severity: 'high',
    description:
      'AJP 协议解析异常边界请求头时触发代理层请求走私，攻击者可绕过前置鉴权访问内网受保护管理接口。',
    impact: 'Apache Tomcat 9.0.0 ~ 9.0.95 / 10.1.0 ~ 10.1.30',
    component: 'Apache Tomcat',
    fingerprint: 'Tomcat',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: true,
    pocSummary: '云端附带规则参考（基于端口指纹 Tomcat 与版本区间比对）',
    detectionRule: 'finger: Tomcat && version in [9.0.0..9.0.95, 10.1.0..10.1.30]',
    remediation: '升级 Apache Tomcat 至 10.1.31+，或关闭未使用的 AJP 8009 端口监听。',
  },
  {
    cveId: 'CVE-2026-2354',
    title: 'Keycloak OAuth 重定向 URI 校验绕过漏洞',
    severity: 'high',
    description:
      '特定通配符回调配置下对路径斜杠编码校验不严，攻击者可构造恶意链接窃取授权码实现会话劫持。',
    impact: 'Keycloak 23.0.0 ~ 25.0.4',
    component: 'Keycloak',
    fingerprint: 'Keycloak',
    lifecycleStatus: 'active',
    syncedAfterAuth: true,
    hasPoc: false,
    pocSummary: '基于端口指纹 Keycloak 与版本区间比对',
    detectionRule: 'finger: Keycloak && version in [23.0.0, 25.0.4]',
    remediation: '升级 Keycloak 至 25.0.5+ 并收敛所有客户端的回调地址白名单。',
  },
];
